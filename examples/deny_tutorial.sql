-- DENY in MariaDB 13.1: "everything in this schema except that table".
--
--   python3 demo.py tutorial
--
-- It works in a throw-away schema (deny_demo) and removes it at the end.
-- Nothing in the hospital database is touched.
--
-- The tutorial accounts have no password and are LOCKED: nobody can log in as
-- them. The administrator "becomes" one with SET SESSION AUTHORIZATION, and the
-- client command `connect` opens a new session to become root again.
-- Statements that are supposed to fail say so; the script carries on (--force).

DROP DATABASE IF EXISTS deny_demo;
DROP USER IF EXISTS deny_demo_anna@localhost;
DROP ROLE IF EXISTS deny_demo_staff, deny_demo_base, deny_demo_clerk;

CREATE DATABASE deny_demo;
CREATE TABLE deny_demo.patients (id INT PRIMARY KEY, name VARCHAR(40), insurance_no VARCHAR(20));
CREATE TABLE deny_demo.visits   (id INT PRIMARY KEY, patient_id INT, reason VARCHAR(60));
CREATE TABLE deny_demo.salaries (id INT PRIMARY KEY, amount INT);
INSERT INTO deny_demo.patients VALUES (1, 'Ada', 'AB123456'), (2, 'Grace', 'CD654321');
INSERT INTO deny_demo.visits   VALUES (1, 1, 'check-up');
INSERT INTO deny_demo.salaries VALUES (1, 5000);

CREATE ROLE deny_demo_staff;
CREATE USER deny_demo_anna@localhost IDENTIFIED VIA unix_socket ACCOUNT LOCK;
GRANT deny_demo_staff TO deny_demo_anna@localhost;

-- ===== STEP 1: one grant for the whole schema =====
GRANT SELECT ON deny_demo.* TO deny_demo_staff;

SET SESSION AUTHORIZATION deny_demo_anna@localhost;
SET ROLE deny_demo_staff;
-- Anna can read everything, salaries included. That is too much.
SELECT * FROM deny_demo.salaries;
connect
-- (back as the administrator)

-- ===== STEP 2: take one table out again =====
-- Without DENY you would have to drop the schema grant and list every other
-- table by hand, and remember to do it again for each new table.
DENY SELECT ON deny_demo.salaries TO deny_demo_staff;

SET SESSION AUTHORIZATION deny_demo_anna@localhost;
SET ROLE deny_demo_staff;
-- EXPECTED ERROR 1142: the table is excluded.
SELECT * FROM deny_demo.salaries;
-- The rest of the schema still works.
SELECT * FROM deny_demo.visits;
connect
-- (back as the administrator)

-- ===== STEP 3: DENY wins over GRANT =====
-- REVOKE would only remove a privilege until somebody grants it again.
-- A DENY stays in force whatever is granted later.
GRANT SELECT ON deny_demo.salaries TO deny_demo_staff;
GRANT SELECT ON deny_demo.salaries TO deny_demo_anna@localhost;

SET SESSION AUTHORIZATION deny_demo_anna@localhost;
SET ROLE deny_demo_staff;
-- EXPECTED ERROR 1142: still refused.
SELECT * FROM deny_demo.salaries;
connect
-- (back as the administrator)

-- ===== STEP 4: a single column =====
DENY SELECT (insurance_no) ON deny_demo.patients TO deny_demo_staff;

SET SESSION AUTHORIZATION deny_demo_anna@localhost;
SET ROLE deny_demo_staff;
SELECT id, name FROM deny_demo.patients;
-- EXPECTED ERROR 1143: the column cannot be selected ...
SELECT insurance_no FROM deny_demo.patients;
-- EXPECTED ERROR 1143: ... not through SELECT * ...
SELECT * FROM deny_demo.patients;
-- EXPECTED ERROR 1143: ... and not used to filter either.
SELECT id FROM deny_demo.patients WHERE insurance_no LIKE 'AB%';
connect
-- (back as the administrator)

-- ===== STEP 5: how to see and remove a DENY =====
SHOW GRANTS FOR deny_demo_staff;
-- GRANT does not undo a DENY. REVOKE DENY does.
REVOKE DENY SELECT (insurance_no) ON deny_demo.patients FROM deny_demo_staff;
FLUSH PRIVILEGES;
SHOW GRANTS FOR deny_demo_staff;

-- ===== LIMIT 1: the first DENY on an INHERITED role (seen on 13.1.2) =====
-- Anna's role "clerk" inherits "base", which has a grant but no DENY yet.
CREATE ROLE deny_demo_base;
CREATE ROLE deny_demo_clerk;
GRANT SELECT ON deny_demo.* TO deny_demo_base;
GRANT deny_demo_base TO deny_demo_clerk;
GRANT deny_demo_clerk TO deny_demo_anna@localhost;
FLUSH PRIVILEGES;

-- Now deny one table to "base", the role at the bottom of the chain.
DENY SELECT ON deny_demo.visits TO deny_demo_base;

SET SESSION AUTHORIZATION deny_demo_anna@localhost;
SET ROLE deny_demo_clerk;
-- On 13.1.2 this STILL RETURNS ROWS, although the DENY was accepted.
SELECT * FROM deny_demo.visits;
connect
-- (back as the administrator)

FLUSH PRIVILEGES;

SET SESSION AUTHORIZATION deny_demo_anna@localhost;
SET ROLE deny_demo_clerk;
-- EXPECTED ERROR 1142: after FLUSH PRIVILEGES it holds.
SELECT * FROM deny_demo.visits;
connect
-- (back as the administrator)

-- Rule for your scripts: end every change to roles or denies with
-- FLUSH PRIVILEGES, then TEST the refusal as the affected user.
-- (If a role in the chain already denies SELECT in the same database, a new
-- DENY is enforced at once. Whether that is the case is easy to forget, so
-- do not rely on it. docs/DENY_TUTORIAL.md has the full table.)

-- ===== LIMIT 2: DENY is tied to the name =====
RENAME TABLE deny_demo.salaries TO deny_demo.salaries_2026;
FLUSH PRIVILEGES;

SET SESSION AUTHORIZATION deny_demo_anna@localhost;
SET ROLE deny_demo_staff;
-- The schema grant now applies and no DENY names this table: rows come back.
SELECT * FROM deny_demo.salaries_2026;
connect
-- (back as the administrator)

-- ===== LIMIT 3: a view runs with its definer's rights =====
DENY SELECT (insurance_no) ON deny_demo.patients TO deny_demo_staff;
CREATE VIEW deny_demo.leak AS SELECT name, insurance_no FROM deny_demo.patients;
FLUSH PRIVILEGES;

SET SESSION AUTHORIZATION deny_demo_anna@localhost;
SET ROLE deny_demo_staff;
-- The view was created by root, so the denied column comes through.
SELECT * FROM deny_demo.leak;
connect
-- (back as the administrator)

-- ===== Clean up =====
DROP DATABASE deny_demo;
DROP USER deny_demo_anna@localhost;
DROP ROLE deny_demo_staff, deny_demo_base, deny_demo_clerk;
FLUSH PRIVILEGES;
