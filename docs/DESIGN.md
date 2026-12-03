# Design notes

A project for area 5, "Authentication and access control". Back to the [README](../README.md).

Why the schema, the roles, the logins and the transport look the way they do,
what we tried first, and what we rejected.

## 1. The schema

The business data is the hospital model from the first version of the project
(fake records generated with Mockaroo). The tables are normalised: nothing is
stored twice, every relationship is a foreign key.

```mermaid
erDiagram
    departments ||--o{ staff : employs
    roles ||--o{ staff : "job role"
    roles ||--o{ role_permissions : has
    permissions ||--o{ role_permissions : "granted in"
    staff ||--o| accounts : "may have"
    accounts ||--o{ audit_log : "login history"
    patients ||--o{ appointments : books
    staff ||--o{ appointments : attends
    patients ||--o{ medical_records : has
    staff ||--o{ medical_records : writes

    departments {
        int dept_id PK
        varchar NAME
    }
    roles {
        int role_id PK
        varchar role_name
    }
    permissions {
        int permission_id PK
        varchar permission_name
    }
    role_permissions {
        int role_id PK, FK
        int permission_id PK, FK
    }
    staff {
        int staff_id PK
        varchar first_name
        varchar last_name
        int role_id FK
        int dept_id FK
        varchar email "DENY: staff roles"
        date hire_date "DENY: staff roles"
    }
    accounts {
        int account_id PK
        int staff_id FK
        varchar username
        varchar password_hash "DENY: administrator too"
        tinyint is_active
        datetime last_login
    }
    audit_log {
        int log_id PK
        int account_id FK
        varchar action
        datetime action_time
        varchar ip_address
    }
    patients {
        int patient_id PK
        varchar first_name
        varchar last_name
        date birth_date
        varchar gender
        varchar phone
        varchar address
        varchar insurance_no "DENY: receptionist"
    }
    appointments {
        int appointment_id PK
        int patient_id FK
        int staff_id FK
        datetime appointment_date
        varchar status
    }
    medical_records {
        int record_id PK
        int patient_id FK
        int staff_id FK
        varchar diagnosis
        text notes
        date record_date
    }
```

| Table | Rows | Purpose and the reasoning behind it |
|---|---:|---|
| `departments`, `roles` | 8, 4 | Small look-up tables. Not sensitive, readable by every role. |
| `staff` | 30 | The staff register. `email` and `hire_date` are personal data nobody needs to browse, so they are denied *per column* to every staff role. The register itself stays readable because appointments and records refer to it. |
| `patients` | 200 | Contact data (name, birth date, phone, address) plus `insurance_no`. The insurance number identifies a person to third parties and is the one thing a receptionist never needs, so the column alone is denied to that role. |
| `appointments` | 500 | Booked by nurses, receptionists and administrators. |
| `medical_records` | 500 | Diagnoses and notes. The most sensitive table: doctors write, nurses read, receptionists and administrators have **no** access. |
| `accounts` | 30 | The *application's* staff accounts from the first version, including a `password_hash` column of sample hashes. It is **not** how anybody logs in to the database (see section 3). We kept it as a realistic sensitive table: every staff role is denied the whole table, and the administrator may manage it except the hash column. |
| `audit_log` | 1000 | Imported login history. Readable by administrators and the auditor, immutable for everybody except by changing the rules (`DENY` on `INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `TRIGGER`). |
| `permissions`, `role_permissions` | 8, 18 | The access policy *as data*: which job role may read or write what. Denied to staff roles. A test reads these rows and compares them with what the server actually allows (`test_grants_match_the_permission_tables`), so the data model and the privileges cannot drift apart. |
| `hospital_audit.events` | live | A second, separate schema: who inserted or changed a diagnosis, an appointment or a patient, written by triggers. See section 4. |

Two decisions worth stating:

* **No views.** The first version exposed a patient's contact data through a
  view so that the insurance number stayed out of reach. A view runs with its
  creator's rights, so a view over a denied column leaks it
  (`test_a_view_with_a_powerful_definer_bypasses_a_column_deny`). Column `DENY`
  does the same job without the loophole, and the suite fails if a view appears
  in the schema.
* **The administrator cannot read clinical records.** The first version let the
  administrator read and write them, which is not what "operations staff" need.
  `role_permissions` was corrected to match.

Indexes are the primary keys and the indexes MariaDB creates for the foreign
keys. The data set is small (hundreds of rows) and the application looks things
up by key; its name search uses `LIKE '%text%'`, which no index could serve.

## 2. Roles: grant broadly, deny the exceptions

```mermaid
flowchart TD
    subgraph shared["Roles that share the base role"]
        direction TB
        staff["hospital_staff (never given to a person)<br/>GRANT SELECT on hospital.*<br/>DENY accounts, audit_log, permissions, role_permissions<br/>DENY staff.email, staff.hire_date"]
        doctor["doctor<br/>+ INSERT, UPDATE medical_records<br/>DENY UPDATE of record_id, patient_id,<br/>staff_id, record_date"]
        nurse["nurse<br/>+ INSERT, UPDATE appointments"]
        rec["receptionist<br/>+ INSERT, UPDATE appointments, patients<br/>DENY medical_records<br/>DENY patients.insurance_no"]
        staff --> doctor
        staff --> nurse
        staff --> rec
    end
    subgraph alone["Roles that stand alone"]
        direction TB
        admin["hospital_admin<br/>GRANT SELECT, INSERT, UPDATE, DELETE on hospital.*<br/>DENY medical_records, accounts.password_hash<br/>DENY changes to audit_log"]
        auditor["auditor<br/>SELECT on audit_log and hospital_audit.events"]
    end
```

Why this shape:

* **Roles hold all privileges; people hold only a role.** A login has no grants of
  its own. `SET ROLE NONE` leaves it with nothing (`test_privileges_come_only_from_the_role`).
  Joining or leaving a job is one `GRANT` or `REVOKE` of a role.
* **A shared base role.** Doctors, nurses and receptionists read the same schema.
  The common denies live once, in `hospital_staff`, and the three job roles
  inherit them. A new job role gets them for free and cannot forget them.
* **DENY instead of enumerated grants.** The same policy written with grants only
  would need a column list for `staff` and `patients` per role, and every new
  column would be invisible until somebody added it. With `DENY` the intent is
  readable in one line: "everything, except this".
* **DENY for things that must stay true under a careless future `GRANT`.** The
  administrator is not granted `DROP`, `ALTER` or `TRIGGER` on `audit_log`, and is
  denied them as well. `test_history_stays_closed_even_after_a_careless_grant`
  grants `ALL PRIVILEGES` and shows the log stays closed.
* **The cost** is Limit 2 in [DENY_TUTORIAL.md](DENY_TUTORIAL.md#limits): a new
  table is readable by default. We chose that deliberately, because denying
  everything by default would bring back an explicit grant list per table and per
  column for every role, and we added a test that fails until each new table has
  been classified.

## 3. Logins

| Account | Method | Why |
|---|---|---|
| Staff logins (`dr_test`, `nurse_test`, `reception_test`, `admin_test`) | `ed25519`, `REQUIRE SSL`, 5 connections, password expires after 180 days | ED25519 is a modern password hash and the Python driver supports it. |
| `auditor_test` | `parsec` | PARSEC is salted (two users with one password store different values) and ED25519 is not (`test_what_a_stolen_user_table_reveals`). PyMySQL cannot speak PARSEC, so the auditor uses the `mariadb` command-line client. |
| `root` | `unix_socket`, `localhost` only | There is no root password to steal, guess or commit. Only the operating-system user `root` inside the container gets in (`test_root_needs_the_operating_system_account`). |
| `hospital_audit_writer` | `unix_socket`, **locked** | Owns the audit triggers (`DEFINER`). Nobody can log in as it, yet the triggers run with its rights. |

*No password is written in any file.* `python3 demo.py up` generates 20-character
random passwords, shows them once and stores them nowhere except as hashes in the
server. `python3 demo.py up --ask` lets you type your own, and
`python3 demo.py passwords` replaces forgotten ones. The server bootstraps with
`MARIADB_RANDOM_ROOT_PASSWORD` and `database/99_root_socket.sql` switches root to
`unix_socket` as the last step. A test searches the SQL and compose files for
password literals.

Protection around the logins:

| Setting | Effect | Test |
|---|---|---|
| `simple_password_check` (12 characters minimum, and the plugin's default mix of classes) | refuses weak passwords | `test_weak_password` |
| `password_reuse_check` | refuses an old password, even after `DROP USER` | `test_password_reuse`, `test_password_history_survives_drop_user` |
| `strict_password_validation` (default `ON`) | a ready-made hash cannot bypass the two plugins | `test_prehashed_password_cannot_skip_the_policy` |
| `max_password_errors=5` | the account is blocked after five wrong guesses | `test_password_guessing_blocks_the_account` |
| `ACCOUNT LOCK`, `PASSWORD EXPIRE` | offboarding, rotation | `test_departed_employee`, `test_expired_password` |
| `MAX_USER_CONNECTIONS` | one shared login cannot exhaust the server | `test_shared_login_is_limited` |

The plugins are installed by `database/00_plugins.sql` at start-up, not through
`--plugin-load`, so that the password policy is not active while the container
creates its own bootstrap accounts.

**Known gap:** the official image creates `healthcheck@localhost`
(`127.0.0.1`, `::1`) with a `mysql_native_password` hash for its health probe. It
has no privileges beyond `USAGE`, is reachable from inside the container only,
and `test_no_account_depends_on_a_weak_method` lists it as the single accepted
exception.

## 4. Transport and audit

**TLS is verified, not assumed.** `demo.py` creates a throw-away certificate
authority and a server certificate for `localhost` and `127.0.0.1`. The CA's
private key is not saved, so nobody can mint another certificate that clients
trust. The server runs with `require_secure_transport=ON`, TLS 1.2 or 1.3 only,
and every account also carries `REQUIRE SSL`, so the rule holds even if the
global switch is turned off (`test_require_ssl_holds_on_its_own`). The tests
then check each claim from the client side:

* the client verifies the certificate chain and refuses an unknown CA;
* it verifies the host name and refuses a valid certificate for another name;
* a recording relay captures our own test connection: **with TLS** neither the
  query text nor the diagnosis appears in the bytes; **without TLS** (switched
  on only for the test) both do. The second half proves the recorder works.

**Audit has two layers.**

1. *Triggers* write `hospital_audit.events` for every diagnosis, appointment and
   patient change, with the real caller from `USER()` (not the trigger definer).
   Staff roles have no access to it, and `DENY ... TO PUBLIC` removes
   `UPDATE`, `DELETE`, `DROP`, `ALTER` and `TRIGGER`, even for root (the tests
   try delete, update, truncate, alter, add trigger, drop table and drop
   database), so rewriting history first needs a `REVOKE DENY` that the next
   layer records (`test_lifting_a_public_deny_is_recorded`).
2. *`server_audit`* logs every connection and statement with its error code,
   which includes refused attempts and failed logins. Passwords are masked in
   its log (`test_passwords_are_masked_in_the_log`).

## 5. Running on a server you already have

Docker is the supported path, but nothing in the SQL is Docker-specific. On your
own MariaDB 13.1 server:

1. Put the server option lines from `docker-compose.yml` (`command:`) into an option file, with
   your own certificate paths.
2. As root, run `database/00_plugins.sql`, `hospital_full.sql`,
   `database/02_roles_grants.sql`, `database/03_audit.sql` in that order.
3. Create logins with `CREATE USER ... IDENTIFIED VIA ed25519 USING PASSWORD(...) REQUIRE SSL;`
   `GRANT <role> TO ...;` `SET DEFAULT ROLE <role> FOR ...;`
4. Skip `database/99_root_socket.sql` unless you intend to remove root's password.

`python3 demo.py test` and `python3 demo.py app` work against any server that
`lab.py` can reach, but `lab.py` runs administrative SQL through
`docker compose exec`, so for another server adapt `root_sql()` first.
