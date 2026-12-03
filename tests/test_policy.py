"""Do the database, the data model, the application and the repository agree?"""

import builtins
import contextlib
import io
import re
import unittest.mock

import matrix
import support
from support import AttackCase, ROOT, error_of, lab, record, root_sql, run_as

import hospital  # noqa: E402  (the application, app/hospital.py)

# Every table in the schema must be listed here, with who may NOT read it.
# A new table fails the test until somebody decides who may see it.
CLASSIFICATION = {
    "accounts": "staff roles denied",
    "appointments": "all staff roles",
    "audit_log": "staff roles denied",
    "departments": "all staff roles",
    "medical_records": "receptionist and admin denied",
    "patients": "all roles; insurance_no denied to receptionist",
    "permissions": "staff roles denied",
    "role_permissions": "staff roles denied",
    "roles": "all staff roles",
    "staff": "all roles; email and hire_date denied to staff roles",
}

# permission name in the data model -> a statement that needs exactly that right.
# None of the probes returns or changes a row.
PROBES = {
    "read_patient": "SELECT first_name, last_name FROM hospital.patients LIMIT 0",
    "write_patient": "UPDATE hospital.patients SET phone = phone WHERE patient_id < 0",
    "read_medical_record": "SELECT diagnosis FROM hospital.medical_records LIMIT 0",
    "write_medical_record": "UPDATE hospital.medical_records SET notes = notes WHERE record_id < 0",
    "read_appointment": "SELECT status FROM hospital.appointments LIMIT 0",
    "write_appointment": "UPDATE hospital.appointments SET status = status WHERE appointment_id < 0",
    "read_audit_log": "SELECT action FROM hospital.audit_log LIMIT 0",
    "manage_accounts": "UPDATE hospital.accounts SET is_active = is_active WHERE account_id < 0",
}
TEST_LOGIN = {"Doctor": "atk_doctor", "Nurse": "atk_nurse",
              "Receptionist": "atk_reception", "Admin": "atk_admin"}


def unclassified_tables():
    rows = root_sql("SELECT TABLE_NAME FROM information_schema.TABLES "
                    "WHERE TABLE_SCHEMA = 'hospital' ORDER BY TABLE_NAME;")
    return [row[0] for row in rows if row[0] not in CLASSIFICATION]


class DataModel(AttackCase):
    def test_grants_match_the_permission_tables(self):
        rows = root_sql(
            "SELECT r.role_name, p.permission_name FROM hospital.role_permissions rp "
            "JOIN hospital.roles r USING (role_id) "
            "JOIN hospital.permissions p USING (permission_id);")
        documented = {(role, permission) for role, permission in rows}
        permissions = root_sql("SELECT permission_name FROM hospital.permissions;")
        self.assertEqual({row[0] for row in permissions}, set(PROBES))
        actual = {(role, permission)
                  for role, user in TEST_LOGIN.items()
                  for permission, probe in PROBES.items()
                  if run_as(user, probe)[0] == 0}
        self.assertEqual(actual, documented,
                         "the server's privileges and hospital.role_permissions disagree")

    def test_every_table_is_classified(self):
        self.assertEqual(unclassified_tables(), [])


class Application(AttackCase):
    LOCKED = {
        "atk_doctor": {"staff.email, hire_date", "accounts", "accounts.password_hash",
                       "audit_log", "hospital_audit.events"},
        "atk_nurse": {"staff.email, hire_date", "accounts", "accounts.password_hash",
                      "audit_log", "hospital_audit.events"},
        "atk_reception": {"patients.insurance_no", "medical_records", "staff.email, hire_date",
                          "accounts", "accounts.password_hash", "audit_log",
                          "hospital_audit.events"},
        "atk_admin": {"medical_records", "accounts.password_hash"},
    }

    def session(self, user):
        session = hospital.Session(lab.HOST, lab.PORT, user, support.PASSWORDS[user],
                                   str(lab.CA_FILE))
        self.addCleanup(session.connection.close)
        return session

    def use(self, user, action, *answers):
        """Run a menu entry with typed answers; return (result, printed text)."""
        output = io.StringIO()
        with unittest.mock.patch.object(builtins, "input", side_effect=list(answers)), \
                contextlib.redirect_stdout(output):
            result = hospital.open_door(self.session(user), action)
        return result, output.getvalue()

    def test_keycard_of_every_role(self):
        for user, expected in self.LOCKED.items():
            doors = hospital.read_keycard(self.session(user))
            self.assertEqual({name for name, state, _ in doors if state == "LOCKED"},
                             expected, user)

    def test_search_treats_input_as_data(self):
        session = self.session("atk_reception")
        for hostile in ("' OR '1'='1", "x'; DROP TABLE patients; --", "\\"):
            self.assertEqual(hospital.search_patients(session, hostile), ())
        self.assertTrue(hospital.search_patients(session, "a"))

    def test_screens_open_or_stay_locked(self):
        allowed = (("atk_doctor", hospital.medical_file, ("1",)),
                   ("atk_nurse", hospital.appointments, ("1",)),
                   ("atk_reception", hospital.staff_directory, ()),
                   ("atk_admin", hospital.staff_logins, ()),
                   ("atk_admin", hospital.live_audit, ()))
        for user, action, answers in allowed:
            result, text = self.use(user, action, *answers)
            self.assertIsNone(result, "%s %s: %s" % (user, action.__name__, text))
        refused = (("atk_reception", hospital.insurance, ("1",)),
                   ("atk_reception", hospital.medical_file, ("1",)),
                   ("atk_admin", hospital.medical_file, ("1",)),
                   ("atk_nurse", hospital.add_diagnosis, ("1", "1", "x", "y", "y")),
                   ("atk_doctor", hospital.book_appointment, ("1", "1", "2027-01-01 10:00", "y")),
                   ("atk_doctor", hospital.register_patient, ("A", "B", "2000-01-01", "1", "y")),
                   ("atk_doctor", hospital.login_history, ()))
        for user, action, answers in refused:
            result, text = self.use(user, action, *answers)
            self.assertEqual(result, 1)
            self.assertIn("LOCKED by the database", text, "%s %s" % (user, action.__name__))

    def test_reception_registers_a_patient(self):
        result, text = self.use("atk_reception", hospital.register_patient,
                                "Test", "Patient", "2000-01-01", "555-0199", "y")
        self.assertIsNone(result, text)
        number = int(re.search(r"patient (\d+)", text).group(1))
        root_sql("DELETE FROM hospital.patients WHERE patient_id = %d;" % number)


class Repository(AttackCase):
    def test_no_password_is_written_down(self):
        files = [*ROOT.glob("database/*.sql"), ROOT / "docker-compose.yml",
                 *ROOT.glob("examples/*.sql")]
        pattern = re.compile(r"IDENTIFIED\s+BY|PASSWORD\s*\(\s*'|MARIADB(_ROOT)?_PASSWORD\s*:", re.I)
        for path in files:
            self.assertIsNone(pattern.search(path.read_text(encoding="utf-8")), path.name)

    def test_server_is_pinned_and_local_only(self):
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertEqual(set(re.findall(r"image: (\S+)", compose)), {"${MARIADB_IMAGE:-mariadb:13.1.2}"})
        self.assertIn('"127.0.0.1:${HOSPITAL_DB_PORT:-3306}:3306"', compose)

    def test_readme_shows_the_measured_access_matrix(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for line in matrix.access_matrix():
            self.assertIn(line, readme, "README.md is out of date; copy the matrix from "
                                        "reports/attack-report.md")

    def test_readme_agrees_with_the_files_it_shows(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")

        with self.subTest("area on the first line"):
            first = readme.splitlines()[0]
            self.assertIn("area 5", first)
            self.assertIn("https://mariadb.org/bachelor_hackathon_2026-09/", first)

        with self.subTest("ER diagram is the one in docs/DESIGN.md, one entity per table"):
            diagram = re.compile(r"```mermaid\n(erDiagram\n.*?)\n```", re.S)
            design = (ROOT / "docs" / "DESIGN.md").read_text(encoding="utf-8")
            in_readme, in_design = diagram.findall(readme), diagram.findall(design)
            self.assertEqual((len(in_readme), len(in_design)), (1, 1))
            self.assertEqual(in_readme, in_design)
            for table in CLASSIFICATION:
                self.assertRegex(in_readme[0], r"\n    %s \{\n" % table, "no entity for " + table)

        with self.subTest("tutorial excerpts are copied from the committed transcript"):
            transcript = (ROOT / "examples" / "deny_tutorial.expected.txt").read_text(encoding="utf-8")
            excerpts = re.findall(r"<!-- transcript -->\n```\n(.*?)\n```\n<!-- /transcript -->", readme, re.S)
            self.assertGreaterEqual(len(excerpts), 2)
            for excerpt in excerpts:
                self.assertIn(excerpt, transcript, "README excerpt is not in the committed transcript")

        with self.subTest("every script at the top level is described"):
            for path in [*ROOT.glob("*.py"), ROOT / "requirements.txt"]:
                self.assertIn(path.name + " ", readme, "%s is not in the repository section" % path.name)
