"""What may you do? Attacks on roles, GRANT and DENY.

Where a control can be taken away safely, the test does so, shows that the
attack then works, and puts the control back. That proves it is this control,
and not something else, that stops the attack.
"""

import contextlib

import support
from support import (AttackCase, connect, describe, error_of, record, root_sql, run,
                     run_as)

ROLES_SECTION = "Roles"
DENY_SECTION = "DENY"


@contextlib.contextmanager
def without_deny(privileges, target, role):
    """Lift one DENY for a moment. FLUSH makes the change effective (see Limits)."""
    root_sql("REVOKE DENY %s ON %s FROM %s; FLUSH PRIVILEGES;" % (privileges, target, role))
    try:
        yield
    finally:
        root_sql("DENY %s ON %s TO %s; FLUSH PRIVILEGES;" % (privileges, target, role))


INSURANCE = "SELECT (insurance_no), INSERT (insurance_no), UPDATE (insurance_no)"


class Roles(AttackCase):
    def test_privileges_come_only_from_the_role(self):
        with connect("atk_doctor") as connection:
            self.assertEqual(error_of(run, connection, "SELECT 1 FROM hospital.patients LIMIT 1"), 0)
            run(connection, "SET ROLE NONE")
            code = error_of(run, connection, "SELECT 1 FROM hospital.patients LIMIT 1")
        self.assertIn(code, self.DENIED)
        record(ROLES_SECTION, "no direct grants to people", "use the login with its role switched off",
               "-", describe(code))

    def test_cannot_take_another_role(self):
        code = self.assertRefused("atk_doctor", "SET ROLE hospital_admin", codes=(1959,))
        record(ROLES_SECTION, "role membership", "doctor runs SET ROLE hospital_admin",
               "-", describe(code))

    def test_cannot_change_the_rules(self):
        attacks = (
            "GRANT SELECT ON hospital.accounts TO CURRENT_USER",
            "REVOKE DENY SELECT ON hospital.accounts FROM hospital_staff",
            "CREATE USER atk_made_up",
            "SET GLOBAL require_secure_transport = OFF",
        )
        for attack in attacks:
            code = self.assertRefused("atk_doctor", attack, codes=(1044, 1045, 1142, 1227, 1410))
            record(ROLES_SECTION, "no administrative privileges", "doctor: " + attack,
                   "-", describe(code))

    def test_each_role_writes_only_its_own_things(self):
        appointment = ("INSERT INTO hospital.appointments (patient_id, staff_id, appointment_date, "
                       "status) VALUES (1, 1, '2027-01-01 10:00', 'Scheduled')")
        diagnosis = ("INSERT INTO hospital.medical_records (patient_id, staff_id, diagnosis, "
                     "record_date) VALUES (1, 1, 'attack', CURDATE())")
        for user, statement in (("atk_doctor", diagnosis), ("atk_nurse", appointment),
                                ("atk_reception", appointment)):
            self.assertRolledBack(user, statement)
        for user, statement, label in (
                ("atk_nurse", diagnosis, "nurse adds a diagnosis"),
                ("atk_reception", diagnosis, "receptionist adds a diagnosis"),
                ("atk_doctor", appointment, "doctor books an appointment"),
                ("atk_doctor", "DELETE FROM hospital.medical_records WHERE record_id = 1",
                 "doctor deletes a record")):
            code = self.assertRefused(user, statement)
            record(ROLES_SECTION, "role grants", label, "-", describe(code))


class TableDeny(AttackCase):
    def test_deny_is_what_protects_the_accounts_table(self):
        query = "SELECT username FROM hospital.accounts LIMIT 1"
        refused = self.assertRefused("atk_doctor", query)
        with without_deny("ALL PRIVILEGES", "hospital.accounts", "hospital_staff"):
            exposed, _ = run_as("atk_doctor", query)
        self.assertEqual(exposed, 0, "the schema-wide grant should cover accounts")
        self.assertRefused("atk_doctor", query)
        record(DENY_SECTION, "DENY on accounts (under a schema-wide GRANT)", "doctor reads accounts",
               describe(exposed), describe(refused))

    def test_deny_beats_grants_added_later(self):
        grants = ("SELECT ON hospital.accounts TO doctor",
                  "SELECT ON hospital.accounts TO atk_doctor@'%'",
                  "SELECT ON hospital.* TO atk_doctor@'%'",
                  "SELECT ON *.* TO atk_doctor@'%'")
        root_sql("".join("GRANT %s;\n" % grant for grant in grants) + "FLUSH PRIVILEGES;")
        try:
            code = self.assertRefused("atk_doctor", "SELECT username FROM hospital.accounts")
        finally:
            root_sql("".join("REVOKE %s;\n" % grant.replace(" TO ", " FROM ") for grant in grants)
                     + "FLUSH PRIVILEGES;")
        record(DENY_SECTION, "DENY beats GRANT",
               "someone grants it back to the role, the user, the schema and *.*",
               "-", describe(code))

    def test_every_staff_role_inherits_the_base_denies(self):
        for user in ("atk_doctor", "atk_nurse", "atk_reception"):
            for table in ("accounts", "audit_log", "permissions", "role_permissions"):
                self.assertRefused(user, "SELECT 1 FROM hospital.%s LIMIT 1" % table)

    def test_receptionist_and_clinical_records(self):
        code = self.assertRefused("atk_reception", "SELECT diagnosis FROM hospital.medical_records")
        record(DENY_SECTION, "DENY on medical_records", "receptionist reads diagnoses",
               "-", describe(code))


class ColumnDeny(AttackCase):
    ATTACKS = (
        ("read the column", "SELECT insurance_no FROM hospital.patients"),
        ("SELECT *", "SELECT * FROM hospital.patients"),
        ("guess it through WHERE",
         "SELECT patient_id FROM hospital.patients WHERE insurance_no LIKE 'A%'"),
        ("leak it through ORDER BY", "SELECT patient_id FROM hospital.patients ORDER BY insurance_no"),
        ("injected UNION",
         "SELECT first_name FROM hospital.patients WHERE last_name = '' UNION "
         "SELECT insurance_no FROM hospital.patients"),
        ("injected subquery",
         "SELECT (SELECT MAX(insurance_no) FROM hospital.patients) AS x"),
        ("overwrite it", "UPDATE hospital.patients SET insurance_no = 'x' WHERE patient_id = 1"),
        ("set it on a new patient",
         "INSERT INTO hospital.patients (first_name, last_name, insurance_no) VALUES ('a','b','c')"),
    )

    def test_insurance_number_cannot_be_reached(self):
        for label, statement in self.ATTACKS:
            code = self.assertRefused("atk_reception", statement)
            record(DENY_SECTION, "column DENY on patients.insurance_no",
                   "receptionist: " + label, "-", describe(code))
        self.assertAllowed("atk_reception",
                           "SELECT first_name, last_name, phone FROM hospital.patients LIMIT 1")
        hidden = self.assertAllowed(
            "atk_reception", "SELECT COLUMN_NAME FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = 'hospital' AND TABLE_NAME = 'patients'")
        self.assertNotIn(("insurance_no",), hidden)

    def test_column_deny_is_what_protects_it(self):
        query = "SELECT insurance_no FROM hospital.patients LIMIT 1"
        refused = self.assertRefused("atk_reception", query)
        with without_deny(INSURANCE, "hospital.patients", "receptionist"):
            exposed, _ = run_as("atk_reception", query)
        self.assertEqual(exposed, 0)
        self.assertRefused("atk_reception", query)
        record(DENY_SECTION, "column DENY on patients.insurance_no",
               "receptionist reads the column (deny lifted for comparison)",
               describe(exposed), describe(refused))

    def test_doctor_cannot_move_or_backdate_a_record(self):
        self.assertRolledBack("atk_doctor", "UPDATE hospital.medical_records "
                                            "SET notes = 'reviewed' WHERE record_id = 1")
        for column, value in (("patient_id", "2"), ("record_date", "'2000-01-01'"),
                              ("staff_id", "2")):
            code = self.assertRefused(
                "atk_doctor", "UPDATE hospital.medical_records SET %s = %s WHERE record_id = 1"
                % (column, value))
            record(DENY_SECTION, "column DENY on medical_records",
                   "doctor changes " + column, "-", describe(code))

    def test_staff_private_columns(self):
        self.assertAllowed("atk_nurse", "SELECT first_name, last_name FROM hospital.staff LIMIT 1")
        code = self.assertRefused("atk_nurse", "SELECT email FROM hospital.staff")
        record(DENY_SECTION, "column DENY on staff", "nurse harvests staff e-mail addresses",
               "-", describe(code))


class AdminDeny(AttackCase):
    LOG_ATTACKS = (
        ("forge an entry", "INSERT INTO hospital.audit_log (account_id, action, action_time, "
                           "ip_address) VALUES (1, 'LOGIN', NOW(), '10.0.0.1')"),
        ("edit an entry", "UPDATE hospital.audit_log SET action = 'x' WHERE log_id = 1"),
        ("delete an entry", "DELETE FROM hospital.audit_log WHERE log_id = 1"),
        ("empty the log", "TRUNCATE TABLE hospital.audit_log"),
        ("change its structure", "ALTER TABLE hospital.audit_log ADD COLUMN x INT"),
        ("drop it", "DROP TABLE hospital.audit_log"),
    )

    def test_admin_is_not_all_powerful(self):
        self.assertAllowed("atk_admin", "SELECT username, is_active FROM hospital.accounts LIMIT 1")
        for label, statement in (
                ("read a diagnosis", "SELECT diagnosis FROM hospital.medical_records"),
                ("read password hashes", "SELECT password_hash FROM hospital.accounts"),
                ("overwrite a password hash",
                 "UPDATE hospital.accounts SET password_hash = 'x' WHERE account_id = 1")):
            code = self.assertRefused("atk_admin", statement)
            record(DENY_SECTION, "admin exceptions", "admin: " + label, "-", describe(code))

    def test_history_stays_closed_even_after_a_careless_grant(self):
        careless = "DROP, ALTER, TRIGGER, CREATE ON hospital.*"
        root_sql("GRANT %s TO hospital_admin;\n"
                 "GRANT ALL PRIVILEGES ON hospital.audit_log TO hospital_admin;\n"
                 "FLUSH PRIVILEGES;" % careless)
        try:
            for label, statement in self.LOG_ATTACKS:
                code = self.assertRefused("atk_admin", statement)
                record(DENY_SECTION, "DENY on audit_log",
                       "admin holding ALL PRIVILEGES on it tries to " + label, "-", describe(code))
        finally:
            root_sql("REVOKE %s FROM hospital_admin;\n"
                     "REVOKE ALL PRIVILEGES ON hospital.audit_log FROM hospital_admin;\n"
                     "FLUSH PRIVILEGES;" % careless.replace(" ON ", " ON ", 1))


class PublicDeny(AttackCase):
    def test_not_even_root_rewrites_the_live_audit_trail(self):
        for label, statement in (
                ("delete entries", "DELETE FROM hospital_audit.events"),
                ("rewrite entries", "UPDATE hospital_audit.events SET actor = 'someone else'"),
                ("empty the table", "TRUNCATE TABLE hospital_audit.events"),
                ("change its structure", "ALTER TABLE hospital_audit.events ADD COLUMN x INT"),
                ("add a trigger to it", "CREATE TRIGGER hospital_audit.atk AFTER INSERT "
                                        "ON hospital_audit.events FOR EACH ROW SET @x = 1"),
                ("drop the table", "DROP TABLE hospital_audit.events"),
                ("drop the database", "DROP DATABASE hospital_audit")):
            code = error_of(root_sql, statement + ";")
            self.assertIn(code, self.DENIED, statement)
            record(DENY_SECTION, "DENY ... TO PUBLIC on hospital_audit", "root tries to " + label,
                   "-", describe(code))

    def test_public_deny_is_what_stops_root(self):
        root_sql("CREATE OR REPLACE DATABASE atk_public; CREATE TABLE atk_public.t (a INT);\n"
                 "DENY DELETE ON atk_public.* TO PUBLIC; FLUSH PRIVILEGES;")
        try:
            refused = error_of(root_sql, "DELETE FROM atk_public.t;")
            root_sql("REVOKE DENY DELETE ON atk_public.* FROM PUBLIC; FLUSH PRIVILEGES;")
            allowed = error_of(root_sql, "DELETE FROM atk_public.t;")
        finally:
            error_of(root_sql, "REVOKE DENY DELETE ON atk_public.* FROM PUBLIC;")
            root_sql("DROP DATABASE atk_public; FLUSH PRIVILEGES;")
        self.assertIn(refused, self.DENIED)
        self.assertEqual(allowed, 0)
        record(DENY_SECTION, "DENY ... TO PUBLIC", "root deletes rows (scratch table)",
               describe(allowed), describe(refused))
