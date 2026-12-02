"""Who are you? Attacks on logging in."""

import contextlib
import secrets

import support
from support import (AttackCase, connect, describe, error_of, lab, record, root_sql,
                     temporary_account)

SECTION = "Authentication"


def guess(user, times):
    for _ in range(times):
        error_of(connect, user, lab.new_password())


def container_client(*args, os_user=None, password=None):
    """The mariadb command-line client inside the database container."""
    command = ["exec", "-T"]
    if os_user:
        command += ["--user", os_user]
    env = None
    if password is not None:
        # Hand the password over in the environment, not on a command line.
        command += ["--env", "MYSQL_PWD"]
        env = {"MYSQL_PWD": password}
    return lab.compose(*command, "db", "mariadb", *args, check=False, env=env)


@contextlib.contextmanager
def without_plugin(name, restore=""):
    root_sql("UNINSTALL SONAME '%s';" % name)
    try:
        yield
    finally:
        root_sql("INSTALL SONAME '%s';\n%s" % (name, restore))


class Authentication(AttackCase):
    def test_wrong_password(self):
        code = error_of(connect, "atk_doctor", lab.new_password())
        self.assertEqual(code, 1045)
        self.assertEqual(error_of(connect, "atk_doctor"), 0)
        record(SECTION, "ED25519 password", "wrong password", "-", describe(code))

    def test_password_guessing_blocks_the_account(self):
        with temporary_account("atk_guess") as password:
            root_sql("SET GLOBAL max_password_errors = 4294967295;")
            try:
                guess("atk_guess", 5)
                unlimited = error_of(connect, "atk_guess", password)
            finally:
                root_sql("SET GLOBAL max_password_errors = 5; FLUSH PRIVILEGES;")
            guess("atk_guess", 5)
            blocked = error_of(connect, "atk_guess", password)
            root_sql("FLUSH PRIVILEGES;")
            after_unblock = error_of(connect, "atk_guess", password)
        self.assertEqual((unlimited, blocked, after_unblock), (0, 4150, 0))
        record(SECTION, "max_password_errors=5", "5 wrong guesses, then the right password",
               "login " + describe(unlimited), "account blocked (%d)" % blocked)

    def test_weak_password(self):
        def create():
            # A new 9-character password each time: the reuse history must not
            # be what refuses it.
            return ("CREATE USER atk_weak@'%%' IDENTIFIED VIA ed25519 USING PASSWORD(%s);"
                    % lab.literal("Aa1!" + secrets.token_hex(3)[:5]))

        refused = error_of(root_sql, create())
        with without_plugin("simple_password_check",
                            "SET GLOBAL simple_password_check_minimal_length = 12;"):
            accepted = error_of(root_sql, create() + " DROP USER atk_weak@'%';")
        self.assertEqual((refused, accepted), (1819, 0))
        record(SECTION, "simple_password_check", "set a 9-character password",
               describe(accepted), describe(refused))

    def test_password_reuse(self):
        with temporary_account("atk_reuse") as first:
            change = "SET PASSWORD FOR atk_reuse@'%%' = PASSWORD(%s);"
            root_sql(change % lab.literal(lab.new_password()))
            refused = error_of(root_sql, change % lab.literal(first))
            with without_plugin("password_reuse_check"):
                accepted = error_of(root_sql, change % lab.literal(first))
        self.assertEqual((refused, accepted), (1819, 0))
        record(SECTION, "password_reuse_check", "go back to the previous password",
               describe(accepted), describe(refused))

    def test_password_history_survives_drop_user(self):
        password = lab.new_password()
        with temporary_account("atk_again", password=password):
            pass
        code = error_of(lab.create_account, "atk_again", "nurse", password)
        lab.drop_account("atk_again")
        self.assertEqual(code, 1819)
        record(SECTION, "password_reuse_check",
               "re-create a dropped account with its old password", "-", describe(code))

    def test_prehashed_password_cannot_skip_the_policy(self):
        statement = ("CREATE USER atk_hash@'%' IDENTIFIED VIA ed25519 "
                     "USING 'ZIgUREUg5PVgQ6LskhXmO+eZLS0nC8be6HPjYWR4YJY';")
        refused = error_of(root_sql, statement)
        root_sql("SET GLOBAL strict_password_validation = OFF;")
        try:
            accepted = error_of(root_sql, statement + " DROP USER atk_hash@'%';")
        finally:
            root_sql("SET GLOBAL strict_password_validation = ON;")
        self.assertEqual((refused, accepted), (1290, 0))
        record(SECTION, "strict_password_validation", "supply a ready-made hash",
               describe(accepted), describe(refused))

    def test_root_needs_the_operating_system_account(self):
        owner = container_client("--user=root", "--execute=SELECT 1")
        other = container_client("--user=root", "--execute=SELECT 1", os_user="mysql")
        self.assertEqual(owner.returncode, 0, owner.stderr)
        self.assertIn("ERROR 1698", other.stderr)
        record(SECTION, "unix_socket for root", "another OS user runs mariadb -u root",
               "-", "refused (1698)")
        network = error_of(connect, "root", "")
        self.assertIn(network, (1045, 1698))
        record(SECTION, "no network root account", "log in as root over TCP",
               "-", describe(network))

    def test_no_account_depends_on_a_weak_method(self):
        rows = root_sql(
            "SELECT User, Host, JSON_VALUE(Priv, '$.plugin'), "
            "COALESCE(JSON_VALUE(Priv, '$.ssl_type'), 0) FROM mysql.global_priv "
            "WHERE COALESCE(JSON_VALUE(Priv, '$.is_role'), 'false') IN ('false', '0') "
            "AND User <> 'PUBLIC';")
        self.assertTrue(rows)
        for user, host, plugin, ssl_type in rows:
            self.assertNotEqual(user, "", "anonymous account")
            if user in ("healthcheck", "mariadb.sys"):
                self.assertIn(host, ("localhost", "127.0.0.1", "::1"))
            elif user == "root":
                self.assertEqual((host, plugin), ("localhost", "unix_socket"))
            elif user == "hospital_audit_writer":
                self.assertEqual((host, plugin), ("localhost", "unix_socket"))
            else:
                self.assertIn(plugin, ("ed25519", "parsec"), user)
                self.assertNotEqual(ssl_type, "0", "%s does not require TLS" % user)

    def test_trigger_owner_cannot_log_in(self):
        result = container_client("--user=hospital_audit_writer", "--execute=SELECT 1")
        self.assertNotEqual(result.returncode, 0)
        locked = root_sql("SELECT JSON_VALUE(Priv, '$.account_locked') FROM mysql.global_priv "
                          "WHERE User = 'hospital_audit_writer';")
        self.assertIn(locked[0][0], ("true", "1"))
        record(SECTION, "ACCOUNT LOCK on the trigger definer", "log in as the definer",
               "-", "refused")

    def test_departed_employee(self):
        with temporary_account("atk_left") as password:
            before = error_of(connect, "atk_left", password)
            root_sql("ALTER USER atk_left@'%' ACCOUNT LOCK;")
            after = error_of(connect, "atk_left", password)
        self.assertEqual((before, after), (0, 4151))
        record(SECTION, "ACCOUNT LOCK", "former employee uses the old password",
               describe(before), describe(after))

    def test_expired_password(self):
        with temporary_account("atk_old") as password:
            root_sql("ALTER USER atk_old@'%' PASSWORD EXPIRE;")
            code, _ = support.run_as("atk_old", "SELECT COUNT(*) FROM hospital.patients",
                                     password)
        self.assertIn(code, (1820, 1862))
        record(SECTION, "PASSWORD EXPIRE", "keep working with an expired password",
               "-", describe(code))

    def test_shared_login_is_limited(self):
        with temporary_account("atk_many", options="WITH MAX_USER_CONNECTIONS 1") as password:
            with connect("atk_many", password):
                refused = error_of(connect, "atk_many", password)
                root_sql("ALTER USER atk_many@'%' WITH MAX_USER_CONNECTIONS 0;")
                accepted = error_of(connect, "atk_many", password)
        self.assertEqual((refused, accepted), (1226, 0))
        record(SECTION, "MAX_USER_CONNECTIONS", "open one connection too many",
               describe(accepted), describe(refused))

    def test_parsec_login(self):
        client = ("--protocol=tcp", "--host=127.0.0.1",
                  "--ssl-ca=/etc/mysql/hospital-tls/ca.pem", "--ssl-verify-server-cert",
                  "--user=atk_parsec")
        with temporary_account("atk_parsec", role="auditor", plugin="parsec") as password:
            good = container_client(*client, "--execute=SELECT COUNT(*) FROM hospital.audit_log",
                                    password=password)
            wrong = container_client(*client, "--execute=SELECT 1", password=lab.new_password())
            reach = container_client(*client, "--execute=SELECT 1 FROM hospital.patients",
                                     password=password)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertIn("ERROR 1045", wrong.stderr)
        self.assertIn("ERROR 1142", reach.stderr)
        record(SECTION, "PARSEC password", "wrong password", "-", "refused (1045)")

    def test_what_a_stolen_user_table_reveals(self):
        """Finding: ED25519 stores no salt, PARSEC does."""
        stored = {}
        for plugin in ("mysql_native_password", "ed25519", "parsec"):
            password = lab.new_password()  # shared by the two users of this round
            with temporary_account("atk_same_a", plugin=plugin, password=password), \
                    temporary_account("atk_same_b", plugin=plugin, password=password):
                rows = root_sql(
                    "SELECT JSON_VALUE(Priv, '$.authentication_string') "
                    "FROM mysql.global_priv WHERE User IN ('atk_same_a', 'atk_same_b');")
            stored[plugin] = rows[0][0] == rows[1][0]
        self.assertEqual(stored, {"mysql_native_password": True, "ed25519": True,
                                  "parsec": False})
        for plugin, identical in stored.items():
            record("Stored credentials", plugin, "two users choose the same password",
                   "-", "identical entries (visible)" if identical else "different entries (salted)")
