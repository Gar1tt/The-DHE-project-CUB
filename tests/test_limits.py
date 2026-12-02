"""What these controls do NOT stop.

Each test shows a gap that really exists on MariaDB 13.1.2, so that the
documentation stays honest. If one starts failing after a server upgrade,
the behaviour changed: update the README.
"""

import contextlib

import support
from support import (AttackCase, connect, describe, error_of, lab, record, root_sql, run,
                     run_as, temporary_account)
import test_policy

SECTION = "Limits (what is NOT stopped)"


@contextlib.contextmanager
def scratch():
    """A throw-away schema with a role chain: base -> job -> user."""
    cleanup = ("DROP DATABASE IF EXISTS atk_lab; DROP DATABASE IF EXISTS atk_lab_one;\n"
               "DROP USER IF EXISTS atk_lab_user; DROP ROLE IF EXISTS atk_base, atk_job;\n"
               "FLUSH PRIVILEGES;")
    password = lab.new_password()
    root_sql(cleanup)
    root_sql(
        "CREATE DATABASE atk_lab; CREATE TABLE atk_lab.secret (a INT);\n"
        "INSERT INTO atk_lab.secret VALUES (42);\n"
        "CREATE ROLE atk_base; CREATE ROLE atk_job; GRANT atk_base TO atk_job;\n"
        "CREATE USER atk_lab_user@'%%' IDENTIFIED VIA ed25519 USING PASSWORD(%s);\n"
        "GRANT atk_job TO atk_lab_user@'%%'; SET DEFAULT ROLE atk_job FOR atk_lab_user@'%%';\n"
        "GRANT SELECT ON atk_lab.* TO atk_base;" % lab.literal(password))
    try:
        yield password
    finally:
        root_sql(cleanup)


class Limits(AttackCase):
    def probe(self, password, table="atk_lab.secret"):
        return run_as("atk_lab_user", "SELECT a FROM %s" % table, password)[0]

    def test_new_deny_on_an_inherited_role_waits_for_flush(self):
        with scratch() as password:
            root_sql("DENY SELECT ON atk_lab.secret TO atk_base;")
            before = self.probe(password)
            root_sql("FLUSH PRIVILEGES;")
            after = self.probe(password)
        self.assertEqual(before, 0, "13.1.2 behaviour changed: update the documentation")
        self.assertIn(after, self.DENIED)
        record(SECTION, "DENY on an inherited role", "read before FLUSH PRIVILEGES",
               "-", "STILL READABLE; refused (%d) after FLUSH" % after)

    def test_deny_on_the_users_own_role_is_immediate(self):
        with scratch() as password:
            root_sql("DENY SELECT ON atk_lab.secret TO atk_job;")
            self.assertIn(self.probe(password), self.DENIED)

    def test_deny_does_not_follow_a_rename(self):
        with scratch() as password:
            root_sql("DENY SELECT ON atk_lab.secret TO atk_base; FLUSH PRIVILEGES;")
            self.assertIn(self.probe(password), self.DENIED)
            root_sql("RENAME TABLE atk_lab.secret TO atk_lab.secret_old; FLUSH PRIVILEGES;")
            renamed = self.probe(password, "atk_lab.secret_old")
        self.assertEqual(renamed, 0)
        record(SECTION, "DENY is tied to the name", "read the table after RENAME TABLE",
               "-", "readable")

    def test_specific_database_grant_escapes_a_pattern_deny(self):
        with scratch() as password:
            root_sql("CREATE DATABASE atk_lab_one; CREATE TABLE atk_lab_one.secret (a INT);\n"
                     "GRANT SELECT ON `atk\\_lab%`.* TO atk_base;\n"
                     "DENY SELECT ON `atk\\_lab%`.* TO atk_base; FLUSH PRIVILEGES;")
            denied = self.probe(password, "atk_lab_one.secret")
            root_sql("GRANT SELECT ON `atk\\_lab\\_one`.* TO atk_base; FLUSH PRIVILEGES;")
            escaped = self.probe(password, "atk_lab_one.secret")
            root_sql("REVOKE SELECT ON `atk\\_lab\\_one`.* FROM atk_base;\n"
                     "REVOKE SELECT ON `atk\\_lab%`.* FROM atk_base;\n"
                     "REVOKE DENY SELECT ON `atk\\_lab%`.* FROM atk_base;")
        self.assertIn(denied, self.DENIED)
        self.assertEqual(escaped, 0)
        record(SECTION, "DENY on a database name pattern", "add a grant on one exact database",
               "-", "readable (documented MariaDB exception)")

    def test_a_new_table_is_readable_until_classified(self):
        root_sql("CREATE TABLE hospital.atk_payroll (salary INT);")
        try:
            readable, _ = run_as("atk_nurse", "SELECT * FROM hospital.atk_payroll")
            unclassified = test_policy.unclassified_tables()
        finally:
            root_sql("DROP TABLE hospital.atk_payroll;")
        self.assertEqual(readable, 0)
        self.assertEqual(unclassified, ["atk_payroll"])
        record(SECTION, "schema-wide GRANT", "read a table added later", "-",
               "readable; the policy test reports the table")

    def test_a_view_with_a_powerful_definer_bypasses_a_column_deny(self):
        root_sql("CREATE VIEW hospital.atk_view AS SELECT insurance_no FROM hospital.patients;")
        try:
            leaked, _ = run_as("atk_reception", "SELECT * FROM hospital.atk_view LIMIT 1")
        finally:
            root_sql("DROP VIEW hospital.atk_view;")
        self.assertEqual(leaked, 0)
        views = root_sql("SELECT COUNT(*) FROM information_schema.VIEWS "
                         "WHERE TABLE_SCHEMA = 'hospital';")
        self.assertEqual(views[0][0], "0", "the shipped schema must stay free of views")
        record(SECTION, "DENY and SQL SECURITY DEFINER", "read through a root-owned view",
               "-", "readable (so the project ships no views)")

    def test_hidden_column_names_still_show_in_show_create_table(self):
        rows = self.assertAllowed("atk_reception", "SHOW CREATE TABLE hospital.patients")
        self.assertIn("insurance_no", rows[0][1])
        record(SECTION, "column DENY", "SHOW CREATE TABLE", "-",
               "the column NAME is visible, its values are not")

    def test_no_row_level_security(self):
        self.assertRolledBack("atk_reception",
                              "UPDATE hospital.patients SET phone = '000' WHERE patient_id <= 50")
        record(SECTION, "table and column privileges", "receptionist changes 50 patients' numbers",
               "-", "allowed (no per-row rules); each change is logged")

    def test_the_tutorial_still_says_what_the_server_does(self):
        expected = (support.ROOT / "examples" / "deny_tutorial.expected.txt").read_text(
            encoding="utf-8")
        self.assertEqual(lab.tutorial_output(), expected,
                         "examples/deny_tutorial.expected.txt is out of date; "
                         "run  python3 demo.py tutorial > examples/deny_tutorial.expected.txt")

    def test_a_deny_that_is_not_the_first_in_its_database_is_immediate(self):
        """Why the tutorial warns: whether a DENY on an inherited role needs FLUSH depends
        on whether that role already denies the same privilege in the same database."""
        with scratch() as password:
            root_sql("CREATE TABLE atk_lab.other (a INT); DENY SELECT ON atk_lab.other TO atk_base;"
                     " FLUSH PRIVILEGES;")
            root_sql("DENY SELECT ON atk_lab.secret TO atk_base;")
            code = self.probe(password)
        self.assertIn(code, self.DENIED)

    def test_deny_applies_to_open_sessions(self):
        """Not a gap: a column DENY on the user's own role takes effect at once."""
        with scratch() as password, connect("atk_lab_user", password) as connection:
            self.assertEqual(error_of(run, connection, "SELECT a FROM atk_lab.secret"), 0)
            root_sql("DENY SELECT (a) ON atk_lab.secret TO atk_job;")
            code = error_of(run, connection, "SELECT a FROM atk_lab.secret")
        self.assertIn(code, self.DENIED)
        record("DENY", "DENY during an open session", "keep querying on the old connection",
               "-", describe(code))
