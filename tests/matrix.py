"""The access matrix, measured on the live server instead of copied from the SQL.

Each cell is built from probes that change nothing: a SELECT or UPDATE that can
match no row, an INSERT that is rolled back, a DELETE of no row. A privilege
error (1044, 1142, 1143) means "not allowed". Only success means "allowed";
an invalid probe or an unrelated server error must fail the measurement.
"""

import support
from support import connect, error_of, run

LOGINS = (("doctor", "atk_doctor"), ("nurse", "atk_nurse"), ("receptionist", "atk_reception"),
          ("hospital_admin", "atk_admin"), ("auditor", "atk_auditor"))

# label, SELECT probe, INSERT probe, UPDATE probe, DELETE probe (None = no such probe)
OBJECTS = (
    ("patients (name, phone, ...)", "SELECT first_name FROM hospital.patients LIMIT 0",
     "INSERT INTO hospital.patients (first_name) VALUES ('x')",
     "UPDATE hospital.patients SET phone = phone WHERE patient_id < 0",
     "DELETE FROM hospital.patients WHERE patient_id < 0"),
    ("patients.insurance_no", "SELECT insurance_no FROM hospital.patients LIMIT 0",
     "INSERT INTO hospital.patients (insurance_no) VALUES ('x')",
     "UPDATE hospital.patients SET insurance_no = insurance_no WHERE patient_id < 0", None),
    ("appointments", "SELECT status FROM hospital.appointments LIMIT 0",
     "INSERT INTO hospital.appointments (status) VALUES ('x')",
     "UPDATE hospital.appointments SET status = status WHERE appointment_id < 0",
     "DELETE FROM hospital.appointments WHERE appointment_id < 0"),
    ("medical_records", "SELECT diagnosis FROM hospital.medical_records LIMIT 0",
     "INSERT INTO hospital.medical_records (notes) VALUES ('x')",
     "UPDATE hospital.medical_records SET notes = notes WHERE record_id < 0",
     "DELETE FROM hospital.medical_records WHERE record_id < 0"),
    ("medical_records: change patient_id, staff_id or record_date", None, None,
     "UPDATE hospital.medical_records SET patient_id = patient_id WHERE record_id < 0", None),
    ("staff (name, role, department)", "SELECT first_name FROM hospital.staff LIMIT 0",
     "INSERT INTO hospital.staff (first_name) VALUES ('x')",
     "UPDATE hospital.staff SET first_name = first_name WHERE staff_id < 0",
     "DELETE FROM hospital.staff WHERE staff_id < 0"),
    ("staff.email, hire_date", "SELECT email FROM hospital.staff LIMIT 0",
     "INSERT INTO hospital.staff (email) VALUES ('x')",
     "UPDATE hospital.staff SET email = email WHERE staff_id < 0", None),
    ("departments, roles", "SELECT NAME FROM hospital.departments LIMIT 0",
     "INSERT INTO hospital.departments (NAME) VALUES ('x')",
     "UPDATE hospital.departments SET NAME = NAME WHERE dept_id < 0",
     "DELETE FROM hospital.departments WHERE dept_id < 0"),
    ("accounts (user name, active)", "SELECT username FROM hospital.accounts LIMIT 0",
     "INSERT INTO hospital.accounts (username) VALUES ('x')",
     "UPDATE hospital.accounts SET is_active = is_active WHERE account_id < 0",
     "DELETE FROM hospital.accounts WHERE account_id < 0"),
    ("accounts.password_hash", "SELECT password_hash FROM hospital.accounts LIMIT 0",
     "INSERT INTO hospital.accounts (password_hash) VALUES ('x')",
     "UPDATE hospital.accounts SET password_hash = password_hash WHERE account_id < 0", None),
    ("permissions, role_permissions", "SELECT permission_name FROM hospital.permissions LIMIT 0",
     "INSERT INTO hospital.permissions (permission_name) VALUES ('x')",
     "UPDATE hospital.permissions SET permission_name = permission_name WHERE permission_id < 0",
     "DELETE FROM hospital.permissions WHERE permission_id < 0"),
    ("audit_log (imported history)", "SELECT action FROM hospital.audit_log LIMIT 0",
     "INSERT INTO hospital.audit_log (action) VALUES ('x')",
     "UPDATE hospital.audit_log SET action = action WHERE log_id < 0",
     "DELETE FROM hospital.audit_log WHERE log_id < 0"),
    ("hospital_audit.events (live trail)", "SELECT actor FROM hospital_audit.events LIMIT 0",
     "INSERT INTO hospital_audit.events (actor, action_name, object_id) VALUES ('x', 'probe', 0)",
     "UPDATE hospital_audit.events SET actor = actor WHERE event_id < 0",
     "DELETE FROM hospital_audit.events WHERE event_id < 0"),
)
PRIVILEGE_ERRORS = (1044, 1142, 1143)


def probe_allowed(code, sql):
    if code == 0:
        return True
    if code in PRIVILEGE_ERRORS:
        return False
    raise RuntimeError(f"Access probe failed with unexpected error {code}: {sql}")


def allowed(connection, sql):
    if sql is None:
        return None
    connection.begin()
    try:
        return probe_allowed(error_of(run, connection, sql), sql)
    finally:
        connection.rollback()


def access_matrix():
    """Markdown lines: S select, I insert, U update, D delete; a dash means nothing allowed."""
    connections = {role: connect(user) for role, user in LOGINS}
    try:
        lines = ["| Object | " + " | ".join(role for role, _ in LOGINS) + " |",
                 "|---|" + "---|" * len(LOGINS)]
        for label, *probes in OBJECTS:
            cells = []
            for role, _ in LOGINS:
                letters = "".join(letter for letter, sql in zip("SIUD", probes)
                                  if allowed(connections[role], sql))
                cells.append(letters or "–")
            lines.append("| %s | %s |" % (label, " | ".join(cells)))
        return lines
    finally:
        for connection in connections.values():
            connection.close()
