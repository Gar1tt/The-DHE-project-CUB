"""Can somebody act, or try to, without leaving a trace?"""

import time

import support
from support import (AttackCase, connect, error_of, lab, record, root_sql, run,
                     temporary_account)

SECTION = "Audit"


def server_log():
    """The server_audit log, including rotated files."""
    return lab.compose("exec", "-T", "db", "sh", "-c",
                       "cat /var/lib/mysql/server_audit.log*").stdout


def log_lines(*needles):
    for _ in range(20):
        found = [line for line in server_log().splitlines()
                 if all(needle in line for needle in needles)]
        if found:
            return found
        time.sleep(0.1)
    return []


class LiveTrail(AttackCase):
    def test_changes_are_recorded_with_the_real_user(self):
        with connect("atk_doctor") as connection:
            run(connection, "INSERT INTO hospital.medical_records (patient_id, staff_id, "
                            "diagnosis, record_date) VALUES (1, 1, 'audit probe', CURDATE())")
            number = run(connection, "SELECT LAST_INSERT_ID()")[0][0]
            run(connection, "UPDATE hospital.medical_records SET diagnosis = 'changed' "
                            "WHERE record_id = %s", (number,))
        try:
            rows = root_sql("SELECT action_name, actor FROM hospital_audit.events "
                            "WHERE object_id = %d AND action_name LIKE 'DIAGNOSIS%%' "
                            "ORDER BY event_id;" % number)
        finally:
            root_sql("DELETE FROM hospital.medical_records WHERE record_id = %d;" % number)
        self.assertEqual([row[0] for row in rows], ["DIAGNOSIS_ADDED", "DIAGNOSIS_CHANGED"])
        for _, actor in rows:
            self.assertTrue(actor.startswith("atk_doctor@"), rows)
        record(SECTION, "triggers with a locked definer", "doctor adds, then changes a diagnosis",
               "-", "both recorded as atk_doctor@...")

    def test_staff_can_neither_read_nor_forge_the_trail(self):
        for user in ("atk_doctor", "atk_nurse", "atk_reception"):
            self.assertRefused(user, "SELECT * FROM hospital_audit.events")
        code = self.assertRefused(
            "atk_doctor", "INSERT INTO hospital_audit.events (actor, action_name, object_id) "
                          "VALUES ('atk_nurse@x', 'DIAGNOSIS_ADDED', 1)")
        record(SECTION, "no grants on hospital_audit", "doctor forges an event in a colleague's name",
               "-", support.describe(code))


class ServerAudit(AttackCase):
    def test_refused_attempts_leave_a_trace(self):
        marker = "marker_%d" % time.time_ns()
        attack = "SELECT username AS %s FROM hospital.accounts"
        root_sql("SET GLOBAL server_audit_logging = OFF;")
        try:
            self.assertRefused("atk_nurse", attack % (marker + "_off"))
        finally:
            root_sql("SET GLOBAL server_audit_logging = ON;")
        self.assertRefused("atk_nurse", attack % (marker + "_on"))
        self.assertTrue(log_lines("atk_nurse", marker + "_on", ",1142"))
        self.assertNotIn(marker + "_off", server_log())
        record(SECTION, "server_audit plugin", "nurse probes the accounts table",
               "nothing recorded", "statement recorded with error 1142")

    def test_lifting_a_public_deny_is_recorded(self):
        marker = "atk_trail_%d" % time.time_ns()
        root_sql("CREATE DATABASE %s; DENY DELETE ON %s.* TO PUBLIC; FLUSH PRIVILEGES;"
                 % (marker, marker))
        try:
            root_sql("REVOKE DENY DELETE ON %s.* FROM PUBLIC; FLUSH PRIVILEGES;" % marker)
        finally:
            root_sql("DROP DATABASE %s;" % marker)
        self.assertTrue(log_lines("REVOKE DENY DELETE ON " + marker))
        record(SECTION, "server_audit plugin", "root lifts a DENY ... TO PUBLIC",
               "-", "the REVOKE DENY statement is recorded")

    def test_failed_logins_leave_a_trace(self):
        with temporary_account("atk_noisy") as password:
            self.assertEqual(error_of(connect, "atk_noisy", lab.new_password()), 1045)
            self.assertTrue(log_lines(",atk_noisy,", "FAILED_CONNECT", ",1045"))
            self.assertEqual(error_of(connect, "atk_noisy", password), 0)
        record(SECTION, "server_audit plugin", "wrong password", "-",
               "FAILED_CONNECT recorded (1045)")

    def test_passwords_are_masked_in_the_log(self):
        secret = lab.new_password()
        with temporary_account("atk_masked", password=secret):
            self.assertTrue(log_lines("atk_masked", "PASSWORD(*****)"))
        self.assertNotIn(secret, server_log())
