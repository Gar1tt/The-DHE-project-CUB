"""Helpers for the attack suite.

Every test attacks the running server from the outside, as a client would.
The suite creates its own temporary logins (atk_*) with the real roles, so it
needs no password from anybody and leaves the demo logins untouched.
"""

import contextlib
import pathlib
import ssl
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "app")]

import pymysql  # noqa: E402

import lab  # noqa: E402
from lab import root_sql  # noqa: E402,F401  (re-exported for the tests)

# temporary login -> role
ROLES = {
    "atk_doctor": "doctor",
    "atk_nurse": "nurse",
    "atk_reception": "receptionist",
    "atk_admin": "hospital_admin",
    "atk_auditor": "auditor",
}
PASSWORDS = {}
REPORT = []   # (section, control, attack, without the control, with the control)


def record(section, control, attack, without, with_control):
    REPORT.append((section, control, attack, without, with_control))


def create_logins():
    for name, role in ROLES.items():
        lab.drop_account(name)
        PASSWORDS[name] = lab.new_password()
        lab.create_account(name, role, PASSWORDS[name], options="")


def drop_logins():
    for name in ROLES:
        lab.drop_account(name)


@contextlib.contextmanager
def temporary_account(name, role="nurse", plugin="ed25519", options="", password=None):
    password = password or lab.new_password()
    lab.drop_account(name)
    lab.create_account(name, role, password, plugin, options)
    try:
        yield password
    finally:
        lab.drop_account(name)


def tls_context(ca_file=lab.CA_FILE, verify=True, check_hostname=True):
    context = ssl.create_default_context(cafile=str(ca_file))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    elif not check_hostname:
        context.check_hostname = False
    return context


def connect(user, password=None, **overrides):
    options = dict(host=lab.HOST, port=lab.PORT, user=user,
                   password=PASSWORDS[user] if password is None else password,
                   ssl=tls_context(), autocommit=True, connect_timeout=10,
                   read_timeout=20, write_timeout=20, charset="utf8mb4")
    options.update(overrides)
    if options.get("ssl") is None:
        del options["ssl"]
        options["ssl_disabled"] = True
    return pymysql.connect(**options)


def error_of(function, *args, **kwargs):
    """MariaDB error number raised by the call, or 0 when it succeeded."""
    try:
        result = function(*args, **kwargs)
    except pymysql.MySQLError as error:
        return error.args[0]
    except lab.RootError as error:
        return error.code
    if isinstance(result, pymysql.connections.Connection):
        result.close()
    return 0


def run(connection, sql, args=None):
    with connection.cursor() as cursor:
        cursor.execute(sql, args)
        return cursor.fetchall()


def run_as(user, sql, password=None, args=None):
    """(error number, rows) for one statement on a fresh connection."""
    try:
        with connect(user, password) as connection:
            return 0, run(connection, sql, args)
    except pymysql.MySQLError as error:
        return error.args[0], ()


def purge_test_events():
    """Remove the audit events our own test logins caused.

    The live trail is immutable (DENY ... TO PUBLIC), so the only way is the
    administrator's way: lift the DENY, delete, put it back. server_audit
    records all three statements. The DENY is restored even if the delete fails.
    """
    rules = "UPDATE, DELETE, DROP, ALTER, TRIGGER ON hospital_audit.*"
    root_sql("REVOKE DENY %s FROM PUBLIC; FLUSH PRIVILEGES;" % rules)
    try:
        root_sql("DELETE FROM hospital_audit.events WHERE actor LIKE 'atk\\_%';")
    finally:
        root_sql("DENY %s TO PUBLIC; FLUSH PRIVILEGES;" % rules)
    if error_of(root_sql, "DELETE FROM hospital_audit.events WHERE event_id < 0;") not in (1142, 1044):
        raise RuntimeError("the DENY on hospital_audit was not restored")


def describe(code):
    return "succeeds" if code == 0 else "refused (%d)" % code


class AttackCase(unittest.TestCase):
    """Common assertions. 1044/1142/1143 are database, table, column denied."""

    DENIED = (1044, 1142, 1143)

    def assertRefused(self, user, sql, codes=DENIED, password=None):
        code, _ = run_as(user, sql, password)
        self.assertIn(code, codes, "%s should be refused for %s" % (sql, user))
        return code

    def assertAllowed(self, user, sql, password=None):
        code, rows = run_as(user, sql, password)
        self.assertEqual(code, 0, "%s should work for %s" % (sql, user))
        return rows

    def assertRolledBack(self, user, sql, codes=(0,)):
        """Run a write inside a transaction and undo it."""
        with connect(user) as connection:
            connection.begin()
            try:
                code = error_of(run, connection, sql)
                self.assertIn(code, codes, sql)
                return code
            finally:
                connection.rollback()
