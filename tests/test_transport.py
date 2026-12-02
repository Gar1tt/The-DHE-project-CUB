"""Can anyone read or impersonate the connection?"""

import contextlib
import datetime
import pathlib
import socket
import tempfile

import support
from support import (AttackCase, connect, describe, error_of, lab, record, root_sql,
                     temporary_account, tls_context)

import secure_connect  # noqa: E402  (path set up by support)

SECTION = "Transport (TLS)"


@contextlib.contextmanager
def plaintext_allowed():
    root_sql("SET GLOBAL require_secure_transport = OFF;")
    try:
        yield
    finally:
        root_sql("SET GLOBAL require_secure_transport = ON;")


@contextlib.contextmanager
def account_without_require_ssl():
    with temporary_account("atk_plain", role="doctor") as password:
        root_sql("ALTER USER atk_plain@'%' REQUIRE NONE;")
        yield password


def unrelated_ca(folder):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Somebody else's CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
                   .sign(key, hashes.SHA256()))
    path = pathlib.Path(folder) / "other-ca.pem"
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return path


def failure_of(function):
    try:
        function().close()
    except Exception as error:  # TLS errors are not MySQL errors
        return str(error)
    return ""


class Transport(AttackCase):
    def test_login_without_tls(self):
        with account_without_require_ssl() as password:
            server_wide = error_of(connect, "atk_plain", password, ssl=None)
            with plaintext_allowed():
                no_control = error_of(connect, "atk_plain", password, ssl=None)
        self.assertEqual((server_wide, no_control), (3159, 0))
        record(SECTION, "require_secure_transport=ON", "connect without TLS",
               describe(no_control), describe(server_wide))

    def test_require_ssl_holds_on_its_own(self):
        with plaintext_allowed():
            refused = error_of(connect, "atk_doctor", ssl=None)
        self.assertEqual(refused, 1045)
        record(SECTION, "REQUIRE SSL on the account",
               "connect without TLS while the server-wide switch is off",
               "-", describe(refused))

    def test_client_refuses_an_unknown_certificate_authority(self):
        with tempfile.TemporaryDirectory() as folder:
            other = unrelated_ca(folder)
            verified = failure_of(lambda: secure_connect.connect(
                lab.HOST, lab.PORT, "atk_doctor", support.PASSWORDS["atk_doctor"], str(other)))
            blind = failure_of(lambda: connect("atk_doctor",
                                               ssl=tls_context(other, verify=False)))
        self.assertIn("CERTIFICATE_VERIFY_FAILED", verified)
        self.assertEqual(blind, "")
        record(SECTION, "client verifies the CA", "server certificate not signed by the trusted CA",
               "client connects anyway", "client aborts before sending a login")

    def test_client_refuses_the_wrong_host_name(self):
        def dial(context):
            # Same server, but the client believes it is talking to another name.
            connection = connect("atk_doctor", host="records.hospital.example",
                                 ssl=context, defer_connect=True)
            connection.connect(socket.create_connection((lab.HOST, lab.PORT), timeout=10))
            return connection

        verified = failure_of(lambda: dial(tls_context()))
        unchecked = failure_of(lambda: dial(tls_context(check_hostname=False)))
        self.assertIn("CERTIFICATE_VERIFY_FAILED", verified)
        self.assertEqual(unchecked, "")
        record(SECTION, "client verifies the host name", "valid certificate, wrong server name",
               "client connects anyway", "client aborts")

    def test_what_is_readable_on_the_wire(self):
        query = "SELECT diagnosis FROM hospital.medical_records WHERE record_id = 1"

        def capture(user, password, context):
            with lab.relay(lab.PORT) as (port, captured):
                with connect(user, password, port=port, ssl=context) as connection:
                    secret = support.run(connection, query)[0][0].encode()
                return secret, bytes(captured)

        secret, encrypted = capture("atk_doctor", None, tls_context())
        with account_without_require_ssl() as password, plaintext_allowed():
            same, clear = capture("atk_plain", password, None)

        self.assertEqual(secret, same)
        # Positive control: the recorder does see the diagnosis without TLS.
        self.assertIn(secret, clear)
        self.assertIn(b"medical_records", clear)
        self.assertNotIn(secret, encrypted)
        self.assertNotIn(b"medical_records", encrypted)
        record(SECTION, "TLS encryption", "record the bytes of a query for a diagnosis",
               "query and diagnosis readable", "neither readable")

    def test_session_is_modern_tls(self):
        with connect("atk_doctor") as connection:
            version = support.run(connection, "SHOW SESSION STATUS LIKE 'Ssl_version'")[0][1]
        self.assertIn(version, ("TLSv1.2", "TLSv1.3"))
