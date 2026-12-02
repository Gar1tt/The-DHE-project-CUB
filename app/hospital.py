#!/usr/bin/env python3
"""Hospital keycard terminal.

A small terminal application for the hospital database. Your database login
is your keycard: every door of the hospital is on the menu for everybody, and
the database decides which doors open. The application itself contains no
"who may do what" rules, so a changed or hostile copy of it gains nothing.

Run it from the project folder:

    python3 demo.py app                              (menu)
    python3 demo.py app keycard --user nurse_test    (print the keycard)

The password is asked on the terminal. It is not read from a file, an option
or an environment variable.
"""

import argparse
import datetime
import getpass
import os
import pathlib
import ssl
import sys
import warnings

import pymysql

import secure_connect

# MariaDB errors that mean "you have no right to do this"
# (no access to the database, to the table, to the column).
DENIED = (1044, 1142, 1143)

# The doors. Each has its own fixed query, so no identifier is ever built from
# strings. LIMIT 0 makes MariaDB check the privilege without returning a row.
DOORS = [
    ("patients (contact data)", "names, birth date, phone, address",
     "SELECT patient_id, first_name, last_name, birth_date, phone, address FROM patients LIMIT 0"),
    ("patients.insurance_no", "insurance numbers (column)",
     "SELECT insurance_no FROM patients LIMIT 0"),
    ("medical_records", "diagnoses and notes", "SELECT diagnosis FROM medical_records LIMIT 0"),
    ("appointments", "appointments", "SELECT appointment_id FROM appointments LIMIT 0"),
    ("staff (directory)", "names, job and department",
     "SELECT staff_id, first_name, last_name, role_id, dept_id FROM staff LIMIT 0"),
    ("staff.email, hire_date", "private staff columns",
     "SELECT email, hire_date FROM staff LIMIT 0"),
    ("departments", "departments", "SELECT dept_id FROM departments LIMIT 0"),
    ("roles", "job roles", "SELECT role_id FROM roles LIMIT 0"),
    ("accounts", "staff logins", "SELECT account_id, username FROM accounts LIMIT 0"),
    ("accounts.password_hash", "legacy password hashes (column)",
     "SELECT password_hash FROM accounts LIMIT 0"),
    ("audit_log", "login history", "SELECT log_id FROM audit_log LIMIT 0"),
    ("hospital_audit.events", "live audit trail of changes",
     "SELECT event_id FROM hospital_audit.events LIMIT 0"),
]

APP_LOGINS = ("dr_test", "nurse_test", "reception_test", "admin_test")
DEFAULT_CA = pathlib.Path(__file__).resolve().parent.parent / "certs" / "ca.pem"

class Session:
    def __init__(self, host, port, user, password, ca_file):
        self.host, self.port = host, port
        self.connection = secure_connect.connect(host, port, user, password, ca_file)
        try:
            _, rows, _ = self.query("SELECT CURRENT_USER(), CURRENT_ROLE()")
            self.account, self.role = rows[0]
            self.tls, self.cipher = (
                self.query("SHOW SESSION STATUS LIKE %s", (name,))[1][0][1]
                for name in ("Ssl_version", "Ssl_cipher")
            )
            if not self.tls or not self.cipher:
                raise secure_connect.ServerIdentityError("no TLS session was negotiated")
        except Exception:
            self.connection.close()
            raise

    def query(self, sql, args=None):
        """Run one statement. Values in args are escaped by the driver."""
        with self.connection.cursor() as cursor:
            cursor.execute(sql, args)
            headers = [column[0] for column in cursor.description or ()]
            return headers, cursor.fetchall(), cursor.lastrowid


# ---------------------------------------------------------------- output

def table(headers, rows, width=44):
    if not rows:
        print("  (no rows)")
        return
    cells = [["" if value is None else "".join(c if c.isprintable() else " "
                                              for c in str(value)) for value in row]
             for row in rows]
    cells = [[text if len(text) <= width else text[:width - 3] + "..." for text in row]
             for row in cells]
    sizes = [max(len(headers[i]), max(len(row[i]) for row in cells))
             for i in range(len(headers))]
    line = "  " + "  ".join("{:<%d}" % size for size in sizes)
    print(line.format(*headers).rstrip())
    print(line.format(*["-" * size for size in sizes]))
    for row in cells:
        print(line.format(*row).rstrip())


def ask(prompt):
    return input("  " + prompt + ": ").strip()


def ask_number(prompt):
    text = ask(prompt)
    if not text.isascii() or not text.isdigit() or int(text) < 1:
        raise ValueError("enter a positive whole number")
    return int(text)


# ---------------------------------------------------------------- keycard

def read_keycard(session):
    """Check read access without retrieving any rows or changing the database."""
    doors = []
    for name, description, probe in DOORS:
        try:
            session.query(probe)
        except pymysql.MySQLError as error:
            if error.args[0] not in DENIED:
                raise
            doors.append((name, "LOCKED", description))
        else:
            doors.append((name, "OPEN", description))
    return doors


def keycard(session):
    print("  KEYCARD of %s, role %s" % (session.account, session.role))
    print("  Read access checked by MariaDB just now; no rows retrieved.\n")
    table(["door", "read access", "behind it"], read_keycard(session))


# ---------------------------------------------------------------- doors

PATIENT_COLUMNS = ["patient_id", "first_name", "last_name", "birth_date", "phone", "address"]


def search_patients(session, text):
    """Patients whose first or last name contains text (at most 20)."""
    return session.query(
        "SELECT patient_id, first_name, last_name, birth_date, phone, address FROM patients "
        "WHERE first_name LIKE %s OR last_name LIKE %s "
        "ORDER BY last_name, first_name LIMIT 20",
        ("%" + text + "%", "%" + text + "%"))[1]


def find_patient(session):
    table(PATIENT_COLUMNS, search_patients(session, ask("Name or part of a name")))


def insurance(session):
    headers, rows, _ = session.query(
        "SELECT patient_id, first_name, last_name, insurance_no "
        "FROM patients WHERE patient_id = %s", (ask_number("Patient id"),))
    table(headers, rows)


def medical_file(session):
    headers, rows, _ = session.query(
        "SELECT record_id, record_date, diagnosis, staff_id, notes "
        "FROM medical_records WHERE patient_id = %s ORDER BY record_date DESC LIMIT 20",
        (ask_number("Patient id"),))
    table(headers, rows)


def add_diagnosis(session):
    patient, staff = ask_number("Patient id"), ask_number("Treating staff id")
    diagnosis, notes = ask("Diagnosis"), ask("Notes")
    if not diagnosis:
        raise ValueError("diagnosis cannot be empty")
    if ask("Save this diagnosis? [y/N]").lower() != "y":
        return
    record = session.query(
        "INSERT INTO medical_records (patient_id, staff_id, diagnosis, notes, record_date) "
        "VALUES (%s, %s, %s, %s, CURDATE())", (patient, staff, diagnosis, notes))[2]
    print("  Saved as medical record %d." % record)


def appointments(session):
    headers, rows, _ = session.query(
        "SELECT appointment_id, appointment_date, staff_id, status "
        "FROM appointments WHERE patient_id = %s ORDER BY appointment_date DESC LIMIT 20",
        (ask_number("Patient id"),))
    table(headers, rows)


def book_appointment(session):
    patient, staff = ask_number("Patient id"), ask_number("Staff id")
    when = datetime.datetime.strptime(ask("Date and time (YYYY-MM-DD HH:MM)"),
                                      "%Y-%m-%d %H:%M")
    if ask("Book this appointment? [y/N]").lower() != "y":
        return
    number = session.query(
        "INSERT INTO appointments (patient_id, staff_id, appointment_date, status) "
        "VALUES (%s, %s, %s, 'Scheduled')", (patient, staff, when))[2]
    print("  Booked as appointment %d." % number)


def change_phone(session):
    patient, phone = ask_number("Patient id"), ask("New phone number")
    if not phone:
        raise ValueError("phone number cannot be empty")
    if ask("Save this phone number? [y/N]").lower() != "y":
        return
    session.query("UPDATE patients SET phone = %s WHERE patient_id = %s",
                  (phone, patient))
    headers, rows, _ = session.query(
        "SELECT patient_id, first_name, last_name, phone FROM patients "
        "WHERE patient_id = %s", (patient,))
    table(headers, rows)


def register_patient(session):
    first, last = ask("First name"), ask("Last name")
    born = datetime.datetime.strptime(ask("Birth date (YYYY-MM-DD)"), "%Y-%m-%d").date()
    phone = ask("Phone number")
    if not first or not last:
        raise ValueError("first and last name are required")
    if ask("Register this patient? [y/N]").lower() != "y":
        return
    number = session.query(
        "INSERT INTO patients (first_name, last_name, birth_date, phone) "
        "VALUES (%s, %s, %s, %s)", (first, last, born, phone))[2]
    print("  Registered as patient %d." % number)


def live_audit(session):
    headers, rows, _ = session.query(
        "SELECT event_id, occurred_at, actor, action_name, object_id "
        "FROM hospital_audit.events ORDER BY event_id DESC LIMIT 10")
    table(headers, rows)


def staff_directory(session):
    headers, rows, _ = session.query(
        "SELECT s.staff_id, s.first_name, s.last_name, r.role_name, d.name AS department "
        "FROM staff s LEFT JOIN roles r ON r.role_id = s.role_id "
        "LEFT JOIN departments d ON d.dept_id = s.dept_id ORDER BY s.staff_id")
    table(headers, rows)


def login_history(session):
    headers, rows, _ = session.query(
        "SELECT log_id, account_id, action, action_time, ip_address "
        "FROM audit_log ORDER BY action_time DESC, log_id DESC LIMIT 10")
    table(headers, rows)


def staff_logins(session):
    headers, rows, _ = session.query(
        "SELECT account_id, staff_id, username, is_active, last_login "
        "FROM accounts ORDER BY account_id LIMIT 10")
    table(headers, rows)


def connection_details(session):
    print("  Signed in as     %s, role %s" % (session.account, session.role))
    print("  Server           %s:%d" % (session.host, session.port))
    print("  Encryption       %s, %s" % (session.tls, session.cipher))
    print("  Server identity  verified against the supplied CA and host")


MENU = [
    ("My keycard: what can I read?", keycard),
    ("Find a patient", find_patient),
    ("Insurance number of a patient", insurance),
    ("Medical file of a patient", medical_file),
    ("Add a diagnosis", add_diagnosis),
    ("Appointments of a patient", appointments),
    ("Book an appointment", book_appointment),
    ("Change a patient's phone number", change_phone),
    ("Register a new patient", register_patient),
    ("Staff directory", staff_directory),
    ("Login history (audit log)", login_history),
    ("Live audit trail (who changed what)", live_audit),
    ("Staff logins (accounts)", staff_logins),
    ("Connection details", connection_details),
]
COMMANDS = {"keycard": keycard, "connection": connection_details}


def open_door(session, action):
    """Run one menu entry and report what the database answered."""
    try:
        return action(session)
    except pymysql.MySQLError as error:
        code, message = error.args[0], error.args[-1]
        if code in DENIED:
            print("  LOCKED by the database: %s (error %d)" % (message, code))
        else:
            print("  The database reported: %s (error %s)" % (message, code))
    except pymysql.err.Error as error:
        print("  The connection failed: %s" % error)
    except ValueError as error:
        print("  Not done: %s" % error)
    return 1


def menu(session):
    while True:
        print()
        for number, (title, _) in enumerate(MENU, 1):
            print("  %2d  %s" % (number, title))
        print("   0  Leave")
        try:
            choice = ask("Door")
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if choice == "0":
            return
        if choice.isascii() and choice.isdigit() and len(choice) <= 2 and 1 <= int(choice) <= len(MENU):
            print()
            try:
                open_door(session, MENU[int(choice) - 1][1])
            except (EOFError, KeyboardInterrupt):
                print()
        else:
            print("  Please type a number from the list.")


def main():
    parser = argparse.ArgumentParser(description="Hospital keycard terminal")
    parser.add_argument("command", nargs="?", choices=sorted(COMMANDS),
                        help="run one command and exit instead of showing the menu")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int,
                        default=int(os.environ.get("HOSPITAL_DB_PORT", "3306")))
    parser.add_argument("--ca", default=str(DEFAULT_CA),
                        help="trusted CA certificate in PEM format (default: certs/ca.pem)")
    parser.add_argument("--user", choices=APP_LOGINS, help="hospital demo account")
    options = parser.parse_args()

    print("+------------------------------------------------------------+")
    print("|  HOSPITAL KEYCARD TERMINAL                                 |")
    print("|  Every door is on the menu. The database decides which     |")
    print("|  doors open for you.                                       |")
    print("+------------------------------------------------------------+")
    try:
        user = options.user or input("Staff login: ").strip()
        if user not in APP_LOGINS:
            parser.error("choose one of the four hospital demo accounts")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("Password: ")
    except getpass.GetPassWarning:
        print("A terminal with hidden password input is required.", file=sys.stderr)
        return 2
    except (EOFError, KeyboardInterrupt):
        print()
        return 1

    try:
        session = Session(options.host, options.port, user, password, options.ca)
    except (secure_connect.ServerIdentityError, OSError, ssl.SSLError) as error:
        print("Connection stopped: %s." % error)
        return 2
    except pymysql.MySQLError as error:
        print("Login refused: %s" % error.args[-1])
        return 1
    finally:
        del password

    print()
    try:
        if options.command != "connection":
            connection_details(session)
        if options.command:
            print()
            return 1 if open_door(session, COMMANDS[options.command]) else 0
        menu(session)
        return 0
    finally:
        session.connection.close()


if __name__ == "__main__":
    sys.exit(main())
