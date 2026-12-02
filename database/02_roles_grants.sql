-- ============================================================
-- Roles, grants and denies (MariaDB 13.1.2)
--
-- Pattern: GRANT broadly, then DENY the exceptions.
-- A DENY beats every GRANT, through any role, and only REVOKE DENY removes it.
--
-- This file creates NO login accounts and contains NO passwords.
-- Logins are created by:  python3 demo.py up
-- ============================================================
USE hospital;

CREATE ROLE hospital_staff;   -- shared base role, never given to a person
CREATE ROLE doctor;
CREATE ROLE nurse;
CREATE ROLE receptionist;
CREATE ROLE hospital_admin;   -- operations, NOT the database administrator
CREATE ROLE auditor;

GRANT hospital_staff TO doctor;
GRANT hospital_staff TO nurse;
GRANT hospital_staff TO receptionist;

-- ------------------------------------------------------------
-- hospital_staff: read the whole schema, EXCEPT ...
-- ------------------------------------------------------------
GRANT SELECT ON hospital.* TO hospital_staff;

-- ... four tables,
DENY ALL PRIVILEGES ON hospital.accounts         TO hospital_staff;
DENY ALL PRIVILEGES ON hospital.audit_log        TO hospital_staff;
DENY ALL PRIVILEGES ON hospital.permissions      TO hospital_staff;
DENY ALL PRIVILEGES ON hospital.role_permissions TO hospital_staff;

-- ... and two private columns of the staff register.
DENY SELECT (email, hire_date), INSERT (email, hire_date), UPDATE (email, hire_date)
    ON hospital.staff TO hospital_staff;

-- ------------------------------------------------------------
-- doctor: also writes medical records, but cannot move a record to
-- another patient, re-attribute it or backdate it.
-- ------------------------------------------------------------
GRANT INSERT, UPDATE ON hospital.medical_records TO doctor;
DENY UPDATE (record_id, patient_id, staff_id, record_date)
    ON hospital.medical_records TO doctor;

-- ------------------------------------------------------------
-- nurse: also books and changes appointments
-- ------------------------------------------------------------
GRANT INSERT, UPDATE ON hospital.appointments TO nurse;

-- ------------------------------------------------------------
-- receptionist: appointments and patient registration, EXCEPT clinical
-- records and the insurance number.
-- ------------------------------------------------------------
GRANT INSERT, UPDATE ON hospital.appointments TO receptionist;
GRANT INSERT, UPDATE ON hospital.patients     TO receptionist;

DENY ALL PRIVILEGES ON hospital.medical_records TO receptionist;
DENY SELECT (insurance_no), INSERT (insurance_no), UPDATE (insurance_no)
    ON hospital.patients TO receptionist;

-- ------------------------------------------------------------
-- hospital_admin: manages the schema's data, EXCEPT clinical records,
-- password hashes and any change to the login history.
-- ------------------------------------------------------------
GRANT SELECT, INSERT, UPDATE, DELETE ON hospital.* TO hospital_admin;

DENY ALL PRIVILEGES ON hospital.medical_records TO hospital_admin;
DENY SELECT (password_hash), INSERT (password_hash), UPDATE (password_hash)
    ON hospital.accounts TO hospital_admin;
-- DROP, ALTER and TRIGGER are not granted today. Denying them anyway means a
-- careless "GRANT ALL ON hospital.*" tomorrow still cannot touch the log.
DENY INSERT, UPDATE, DELETE, DROP, ALTER, TRIGGER
    ON hospital.audit_log TO hospital_admin;

-- ------------------------------------------------------------
-- auditor: reads the two logs and nothing else
-- ------------------------------------------------------------
GRANT SELECT ON hospital.audit_log TO auditor;

-- REQUIRED on 13.1.2: a DENY added to a role that other roles already inherit
-- is not enforced for them until the privileges are reloaded.
-- docs/DENY_TUTORIAL.md, "Limits", shows this happening.
FLUSH PRIVILEGES;
