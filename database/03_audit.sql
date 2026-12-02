-- ============================================================
-- Live audit trail, written by the server, not by the application
-- ============================================================
CREATE DATABASE hospital_audit;

CREATE TABLE hospital_audit.events (
    event_id    BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    occurred_at TIMESTAMP(6)    NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    actor       VARCHAR(384)    NOT NULL,
    action_name VARCHAR(32)     NOT NULL,
    object_id   INT             NOT NULL
) ENGINE=InnoDB;

-- Nobody can log in as this account. It exists only as the triggers' DEFINER,
-- so that staff need no privilege at all on the audit table.
CREATE USER 'hospital_audit_writer'@'localhost' IDENTIFIED VIA unix_socket ACCOUNT LOCK;
GRANT INSERT ON hospital_audit.events TO 'hospital_audit_writer'@'localhost';
GRANT TRIGGER, SELECT ON hospital.medical_records TO 'hospital_audit_writer'@'localhost';
GRANT TRIGGER, SELECT ON hospital.appointments    TO 'hospital_audit_writer'@'localhost';
GRANT TRIGGER, SELECT ON hospital.patients        TO 'hospital_audit_writer'@'localhost';

-- USER() is the login that ran the statement. CURRENT_USER() would name the definer.
CREATE DEFINER='hospital_audit_writer'@'localhost' TRIGGER hospital.audit_record_added
AFTER INSERT ON hospital.medical_records FOR EACH ROW
    INSERT INTO hospital_audit.events (actor, action_name, object_id)
    VALUES (USER(), 'DIAGNOSIS_ADDED', NEW.record_id);

CREATE DEFINER='hospital_audit_writer'@'localhost' TRIGGER hospital.audit_record_changed
AFTER UPDATE ON hospital.medical_records FOR EACH ROW
    INSERT INTO hospital_audit.events (actor, action_name, object_id)
    VALUES (USER(), 'DIAGNOSIS_CHANGED', NEW.record_id);

CREATE DEFINER='hospital_audit_writer'@'localhost' TRIGGER hospital.audit_appointment_added
AFTER INSERT ON hospital.appointments FOR EACH ROW
    INSERT INTO hospital_audit.events (actor, action_name, object_id)
    VALUES (USER(), 'APPOINTMENT_BOOKED', NEW.appointment_id);

CREATE DEFINER='hospital_audit_writer'@'localhost' TRIGGER hospital.audit_appointment_changed
AFTER UPDATE ON hospital.appointments FOR EACH ROW
    INSERT INTO hospital_audit.events (actor, action_name, object_id)
    VALUES (USER(), 'APPOINTMENT_CHANGED', NEW.appointment_id);

CREATE DEFINER='hospital_audit_writer'@'localhost' TRIGGER hospital.audit_patient_added
AFTER INSERT ON hospital.patients FOR EACH ROW
    INSERT INTO hospital_audit.events (actor, action_name, object_id)
    VALUES (USER(), 'PATIENT_REGISTERED', NEW.patient_id);

CREATE DEFINER='hospital_audit_writer'@'localhost' TRIGGER hospital.audit_patient_changed
AFTER UPDATE ON hospital.patients FOR EACH ROW
    INSERT INTO hospital_audit.events (actor, action_name, object_id)
    VALUES (USER(), 'PATIENT_CHANGED', NEW.patient_id);

GRANT SELECT ON hospital_audit.events TO hospital_admin;
GRANT SELECT ON hospital_audit.events TO auditor;

-- A deny to PUBLIC binds EVERY account, root included. To rewrite history even
-- the administrator must first run REVOKE DENY, which server_audit records.
-- It is set on the database so that DROP DATABASE is refused as well.
DENY UPDATE, DELETE, DROP, ALTER, TRIGGER ON hospital_audit.* TO PUBLIC;

FLUSH PRIVILEGES;
