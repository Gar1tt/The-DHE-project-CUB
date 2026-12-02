#!/usr/bin/env python3
"""One entry point for the hospital access-control project.

  python3 demo.py up         start MariaDB, create certificates and demo logins
  python3 demo.py app        open the Hospital Keycard Terminal
  python3 demo.py test       attack every control and write reports/
  python3 demo.py bench      time the login methods (repeated runs, with spread)
  python3 demo.py tutorial   walk through DENY on a scratch database
  python3 demo.py passwords  give the demo logins new passwords
  python3 demo.py down       stop the server (--volumes also erases the data)

Needs Docker with Compose v2 and Python 3.10 or newer. Everything else is
installed into .venv/ inside this folder.
"""

import argparse
import datetime
import getpass
import ipaddress
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import venv

ROOT = pathlib.Path(__file__).resolve().parent
VENV = ROOT / ".venv"
CERTS = ROOT / "certs"


def ensure_environment():
    """Create .venv with the pinned requirements and restart inside it."""
    python = VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if pathlib.Path(sys.prefix).resolve() == VENV.resolve():
        return
    if not python.exists():
        print("Creating .venv ...", flush=True)
        venv.EnvBuilder(with_pip=True).create(VENV)
    stamp = VENV / "requirements.installed"
    wanted = (ROOT / "requirements.txt").read_text()
    if not stamp.exists() or stamp.read_text() != wanted:
        print("Installing Python requirements ...", flush=True)
        subprocess.run([str(python), "-m", "pip", "install", "--quiet", "-r",
                        str(ROOT / "requirements.txt")], check=True)
        stamp.write_text(wanted)
    sys.exit(subprocess.run([str(python), str(pathlib.Path(__file__).resolve()),
                             *sys.argv[1:]]).returncode)


def warn_if_expiring(path):
    from cryptography import x509
    certificate = x509.load_pem_x509_certificate(path.read_bytes())
    left = certificate.not_valid_after_utc - datetime.datetime.now(datetime.timezone.utc)
    if left < datetime.timedelta(days=7):
        print("WARNING: the server certificate %s (%s).\n  Renew it:  python3 demo.py down, "
              "delete the folder certs/, then python3 demo.py up\n  (the data is kept)."
              % ("has expired" if left.total_seconds() < 0 else "expires soon",
                 certificate.not_valid_after_utc.date()))


def make_certificates():
    """A local CA and a server certificate for localhost / 127.0.0.1.

    Written once. The CA private key is deliberately NOT saved: after signing
    the server certificate nobody can issue another one that clients trust.
    """
    wanted = [CERTS / name for name in ("ca.pem", "server.pem", "server.key")]
    if all(path.exists() for path in wanted):
        warn_if_expiring(CERTS / "server.pem")
        return
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.timezone.utc)

    def name(common_name):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])

    def builder(subject, issuer, public_key, days):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
                .public_key(public_key).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(days=days))
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), False))

    def usage(**enabled):
        names = ("digital_signature", "content_commitment", "key_encipherment",
                 "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign",
                 "encipher_only", "decipher_only")
        return x509.KeyUsage(**{item: enabled.get(item, False) for item in names})

    ca_key = ec.generate_private_key(ec.SECP256R1())
    server_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = name("Hospital Demo CA")
    ca = (builder(ca_name, ca_name, ca_key.public_key(), 365)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
          .add_extension(usage(key_cert_sign=True, crl_sign=True), True)
          .sign(ca_key, hashes.SHA256()))
    server = (builder(name("localhost"), ca_name, server_key.public_key(), 90)
              .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
              .add_extension(usage(digital_signature=True), True)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
              .add_extension(x509.SubjectAlternativeName(
                  [x509.DNSName("localhost"),
                   x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
              .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                  ca_key.public_key()), False)
              .sign(ca_key, hashes.SHA256()))

    CERTS.mkdir(exist_ok=True)
    pem = serialization.Encoding.PEM
    (CERTS / "ca.pem").write_bytes(ca.public_bytes(pem))
    (CERTS / "server.pem").write_bytes(server.public_bytes(pem))
    key_file = CERTS / "server.key"
    key_file.touch(mode=0o600)
    key_file.write_bytes(server_key.private_bytes(
        pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    print("Created certificates in certs/ (server certificate valid for 90 days).")


def make_sql_readable():
    """The container reads these files as an unprivileged user."""
    if os.name != "nt":
        for path in [ROOT / "hospital_full.sql", *(ROOT / "database").glob("*.sql")]:
            path.chmod(path.stat().st_mode | stat.S_IRGRP | stat.S_IROTH)


def start_server():
    import lab
    make_certificates()
    make_sql_readable()
    print("Starting MariaDB (the first start imports the data; about a minute) ...", flush=True)
    started = lab.compose("up", "--detach", "--wait", "db", check=False)
    if started.returncode:
        logs = lab.compose("logs", "--tail", "40", "db", check=False)
        raise SystemExit("MariaDB did not become healthy.\n%s\n%s" % (started.stderr, logs.stdout))
    try:
        ready = lab.root_sql(
            "SELECT VERSION(), (SELECT COUNT(*) FROM hospital.patients), "
            "(SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = 'hospital');")[0]
    except lab.RootError as error:
        raise SystemExit(
            "The database is running but the first-start import did not finish:\n  %s\n"
            "Run  python3 demo.py down --volumes  and then  python3 demo.py up" % error)
    if ready[2] != "6":
        raise SystemExit("Incomplete setup. Run  python3 demo.py down --volumes  and try again.")
    print("MariaDB %s is ready: %s patients, 6 audit triggers." % (ready[0], ready[1]))


def set_passwords(only_missing, ask):
    import lab
    printed = []
    for name, (role, plugin) in lab.ACCOUNTS.items():
        exists = lab.account_exists(name)
        if exists and only_missing:
            continue
        while True:
            if ask:
                password = getpass.getpass("New password for %s (12+ characters, upper, "
                                           "lower, digit, symbol): " % name)
            else:
                password = lab.new_password()
            try:
                if exists:
                    lab.root_sql("SET PASSWORD FOR '%s'@'%%' = PASSWORD(%s); FLUSH PRIVILEGES;"
                                 % (lab.identifier(name), lab.literal(password)))
                else:
                    lab.create_account(
                        name, role, password, plugin,
                        "WITH MAX_USER_CONNECTIONS 5 PASSWORD EXPIRE INTERVAL 180 DAY")
                break
            except lab.RootError as error:
                if not ask or error.code not in (1396, 1819):
                    raise
                print("  The server rejected that password: %s" % error)
        if not ask:
            printed.append((name, role, plugin, password))
    if printed:
        print("\nDemo logins. Shown once and not saved anywhere:\n")
        for name, role, plugin, password in printed:
            print("  %-15s %-15s %-8s %s" % (name, role, plugin, password))
        print("\n(Forgot them?  python3 demo.py passwords)")


def require_server(lab, timeout=30):
    """Stop with a plain message instead of a traceback or a silent wait."""
    try:
        result = subprocess.run(["docker", "compose", "ps", "--status", "running", "--services"],
                                cwd=ROOT, capture_output=True, text=True, timeout=timeout,
                                encoding="utf-8", errors="replace")
    except FileNotFoundError:
        sys.exit("Docker is not installed, or not on the PATH.")
    except subprocess.TimeoutExpired:
        sys.exit("Docker does not answer. Restart Docker Desktop (or the Docker service), wait "
                 "until it says the engine is running, then try again.")
    if "db" not in result.stdout.split():
        lines = result.stderr.strip().splitlines()
        sys.exit("The database is not running.\n%sStart it first:  python3 demo.py up"
                 % (lines[0][:300] + "\n" if result.returncode and lines else ""))


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("up", "passwords"):
        sub = commands.add_parser(name)
        sub.add_argument("--ask", action="store_true", help="type the passwords yourself")
        if name == "up":
            sub.add_argument("--no-accounts", action="store_true",
                             help="server only, no demo logins (used by CI)")
    app = commands.add_parser("app")
    app.add_argument("rest", nargs=argparse.REMAINDER, help="passed to app/hospital.py")
    test = commands.add_parser("test")
    test.add_argument("--repeat", type=int, default=1, metavar="N",
                      help="run the whole suite N times and compare the outcomes")
    bench = commands.add_parser("bench")
    bench.add_argument("--samples", type=int, default=200, help="logins per variant and round")
    bench.add_argument("--rounds", type=int, default=5, help="measured rounds")
    commands.add_parser("tutorial")
    down = commands.add_parser("down")
    down.add_argument("--volumes", action="store_true", help="also erase the database")
    options = parser.parse_args()

    if sys.version_info < (3, 10):
        parser.error("Python 3.10 or newer is required")
    if not shutil.which("docker"):
        parser.error("Docker with Compose v2 is required: https://docs.docker.com/get-docker/")
    ensure_environment()
    sys.path.insert(0, str(ROOT))
    import lab

    if options.command not in ("up", "down"):
        require_server(lab)

    if options.command == "up":
        start_server()
        if not options.no_accounts:
            set_passwords(only_missing=True, ask=options.ask)
        print("\nNext:  python3 demo.py app    or    python3 demo.py test")
    elif options.command == "passwords":
        set_passwords(only_missing=False, ask=options.ask)
    elif options.command == "app":
        return subprocess.run([sys.executable, str(ROOT / "app" / "hospital.py"),
                               "--port", str(lab.PORT), *options.rest]).returncode
    elif options.command == "test":
        return subprocess.run([sys.executable, str(ROOT / "tests" / "run.py"),
                               "--repeat", str(options.repeat)], cwd=ROOT).returncode
    elif options.command == "bench":
        return subprocess.run([sys.executable, str(ROOT / "tests" / "bench.py"),
                               "--samples", str(options.samples),
                               "--rounds", str(options.rounds)], cwd=ROOT).returncode
    elif options.command == "tutorial":
        print(lab.tutorial_output(), end="")
    elif options.command == "down":
        lab.compose("down", *(["--volumes"] if options.volumes else []))
        print("Stopped." + (" Database erased." if options.volumes else " Data kept."))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
