A project for area 5, "Authentication and access control" for the [MariaDB student database projects, 2026-09](https://mariadb.org/bachelor_hackathon_2026-09/).

# A hospital database that is secure by configuration, and attacks that prove it

[![attack-suite on main](https://github.com/Gar1tt/The-DHE-project-CUB/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Gar1tt/The-DHE-project-CUB/actions/workflows/ci.yml?query=branch%3Amain)

**MariaDB 13.1.2** (official image `mariadb:13.1.2`, pinned). Constructor University, team of three.

[Get the source and verify a run](#source-and-test-evidence) · [Run locally](#quick-start) · [See the tutorial output](#what-the-tutorial-prints)

## What it is, and what we found

A hospital records database (patients, appointments, diagnoses, staff) whose protection comes from
the **server configuration**, not from the application:

* **Roles and `DENY` do the work.** Six roles; people hold only a role. "Everything in the schema
  except these tables and these columns" is a few lines of `DENY`, not a list of grants per table and column.
* **No password in any file.** Logins use named methods (ED25519, PARSEC, `unix_socket`); passwords are
  generated at start-up and shown once. `root` has no password at all.
* **TLS is verified, not assumed.** Own CA, no plaintext connections, and tests that check the
  certificate chain, the host name and the bytes on the wire.
* **Every control has an attack.** The 63-test suite covers server behavior, the application and repository checks. Where a control can be
  removed safely, the test removes it, shows the attack working, and puts it back
  ([attack report](reports/attack-report.md)).

![The same keycard command for four roles. The database, not the application, decides which doors open.](docs/img/keycards.png)

What we learned about MariaDB 13.1.2 while attacking it (details and reproductions in the
[DENY tutorial](docs/DENY_TUTORIAL.md)):

1. **The first deny of a privilege in a database can need `FLUSH PRIVILEGES` when the role is inherited.**
   On 13.1.2 we saw an accepted deny listed in `SHOW GRANTS` before it was enforced for the inheriting
   login. This is not a rule for every deny: [the comparison table](docs/DENY_TUTORIAL.md#limits)
   separates direct roles from inherited roles and first denies from subsequent ones. Our role setup
   finishes with a flush; the tests check the refusal as the affected user.
2. **A `DENY` is tied to a name.** After `RENAME TABLE` the rows are readable again, and a new table falls
   under the schema-wide grant until somebody classifies it.
3. **A definer-security view can expose a column its reader is denied** if the definer can read it.
   The first version used two views; the current hospital schema uses column denies instead.
4. **`DENY ... TO PUBLIC` binds root.** We use it so that not even the administrator can rewrite the
   live audit trail. Root can still `REVOKE DENY`, and the audit log records that.
5. **ED25519 verifiers are unsalted, PARSEC verifiers are salted.** Two users with the same password
   have identical entries in `mysql.global_priv` under ED25519 and different ones under PARSEC.
6. **`password_reuse_check` remembers a password after `DROP USER`.**
7. **Cost.** Opening a TLS connection takes roughly two and a half times as long as a plaintext one
   (1.9 ms → 5.1 ms in the committed run), and ED25519 adds another 10–15 % over a native password.
   Per-query time with 100 column denies on another table, or a column deny on the queried table, is
   indistinguishable from none: every variant sits inside the 0.28–0.32 ms spread between rounds
   ([benchmark](reports/benchmark.md)). Absolute times move by up to about 30 % between runs on a busy
   machine, so compare variants inside one run, never across runs.

## Source and test evidence

The [download of the complete `main` branch (ZIP)](https://codeload.github.com/Gar1tt/The-DHE-project-CUB/zip/refs/heads/main)
includes the SQL, seed data, application, tests, tutorial and `.github/workflows/ci.yml` in one request.
Extract it to run the [quick start](#quick-start); no GitHub account or API token is required. For
a particular main-branch run, use its tested commit SHA instead of `refs/heads/main` in the ZIP URL.
The checkout contains 15 Python files, 6 SQL files, 2 YAML files and 5 Markdown files.
The [schema and seed data](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/hospital_full.sql),
[terminal application](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/app/hospital.py) and
[setup entry point](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/demo.py) are also readable directly.

| What to inspect | Implementation (plain text on `main`) | Independent check (plain text on `main`) |
|---|---|---|
| Roles, inheritance and column exceptions | [role SQL](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/database/02_roles_grants.sql) | [role tests](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/tests/test_authorization.py); [policy data vs. live grants](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/tests/test_policy.py) |
| Login methods and verified TLS | [account creation](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/lab.py), [application TLS client](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/app/secure_connect.py) | [authentication tests](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/tests/test_authentication.py), [TLS assertions](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/tests/test_transport.py) |
| Audit and server-specific limits | [audit SQL](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/database/03_audit.sql), [DENY tutorial](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/docs/DENY_TUTORIAL.md) | [audit tests](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/tests/test_audit.py), [limits and transcript checks](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/tests/test_limits.py) |
| Reproduce the measurements | [Compose](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/docker-compose.yml), [CI workflow](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/.github/workflows/ci.yml) | [test runner](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/tests/run.py), [measured access matrix](https://raw.githubusercontent.com/Gar1tt/The-DHE-project-CUB/main/tests/matrix.py) |

For example, the receptionist rule is actual SQL from `database/02_roles_grants.sql`:

<!-- excerpt: database/02_roles_grants.sql -->
```sql
DENY SELECT (insurance_no), INSERT (insurance_no), UPDATE (insurance_no)
    ON hospital.patients TO receptionist;
```

The client creates its TLS context using the project CA (`app/secure_connect.py`):

<!-- excerpt: app/secure_connect.py -->
```python
    context = ssl.create_default_context(cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
```

The TLS test checks both outcomes, so a client failing for an unrelated reason is not enough:

<!-- excerpt: tests/test_transport.py -->
```python
        self.assertIn("CERTIFICATE_VERIFY_FAILED", verified)
        self.assertEqual(blind, "")
```

**Recorded run, not a prediction:** on 3 December 2026, [CI for `abeae24`](https://github.com/Gar1tt/The-DHE-project-CUB/actions/runs/47088455435)
started MariaDB 13.1.2, passed 63 tests on each of three runs and completed the benchmark.
For a different revision, use its own [Actions run](https://github.com/Gar1tt/The-DHE-project-CUB/actions/workflows/ci.yml?query=branch%3Amain).
New runs display the tested SHA, image digest, server version, number of tests and repeat results
in the job summary. The full generated reports are attached to successful runs.
The committed [attack report](reports/attack-report.md) and [benchmark](reports/benchmark.md) are
example measurements; they are not proof that a later checkout passed.

## Quick start

You need:

* **Docker** (Engine or Desktop, running) with **Compose v2**: `docker compose version` must work.
* **Python 3.10 or newer** with the `venv` module (on Debian/Ubuntu: `sudo apt install python3-venv`).
* **Internet access on the first run**: Docker pulls `mariadb:13.1.2`, pip installs three packages
  (`requirements.txt`, pinned) into a `.venv/` inside the project folder.
* About 1 GB of disk and a free port 3306 on localhost. Nothing else, and no database installed on the host.

On Windows use `py demo.py ...` instead of `python3 demo.py ...`.

```
git clone https://github.com/Gar1tt/The-DHE-project-CUB.git
cd The-DHE-project-CUB
python3 demo.py up          # certificates, server, data, roles, logins (about a minute the first time)
```

`up` ends by printing the demo logins once (20 random characters each, stored nowhere):

```
MariaDB 13.1.2-MariaDB is ready: 200 patients, 6 audit triggers.

Demo logins. Shown once and not saved anywhere:

  dr_test         doctor          ed25519  <random>
  nurse_test      nurse           ed25519  <random>
  reception_test  receptionist    ed25519  <random>
  admin_test      hospital_admin  ed25519  <random>
  auditor_test    auditor         parsec   <random>
```

| Command | What it does |
|---|---|
| `python3 demo.py app` | Opens the Keycard Terminal. Log in as a role and try every door; the database answers. |
| `python3 demo.py app keycard --user reception_test` | Prints that login's keycard and exits. |
| `python3 demo.py test` | Attacks every control (63 tests, under a minute) and writes `reports/attack-report.md`. |
| `python3 demo.py test --repeat 5` | Runs the whole suite five times and fails if any outcome differs. |
| `python3 demo.py bench` | Times logins and queries, repeated rounds, and writes `reports/benchmark.md` and `.svg`. |
| `python3 demo.py tutorial` | A guided `DENY` walk-through on a scratch schema. |
| `python3 demo.py passwords` | New passwords for the demo logins (`up --ask` lets you type your own). |
| `python3 demo.py down` | Stops the server (`--volumes` also erases the database). |

If port 3306 is taken, `export HOSPITAL_DB_PORT=3307` before every command. The server listens on
`127.0.0.1` only. The certificates last 90 days; `demo.py` tells you how to renew them.

Run `up` first. Every other command except `down` stops with a clear message if the server is not running.

### What the tutorial prints

After `python3 demo.py up`, run `python3 demo.py tutorial`. Here Anna's role can read visits
but is denied the salaries table. This is an excerpt of the [expected transcript](examples/deny_tutorial.expected.txt);
the live suite compares the entire transcript with the server output.

<!-- excerpt: examples/deny_tutorial.expected.txt -->
```text
> SELECT * FROM deny_demo.salaries;
ERROR 1142: SELECT command denied to user 'deny_demo_anna'@'localhost' for table `deny_demo`.`salaries`
-- The rest of the schema still works.
> SELECT * FROM deny_demo.visits;
+----+------------+----------+
| id | patient_id | reason   |
+----+------------+----------+
|  1 |          1 | check-up |
+----+------------+----------+
```

### Log in by hand

```
docker compose exec db mariadb --user=root        # administrator shell: only inside the container, via unix_socket

docker compose exec db mariadb --protocol=tcp --host=127.0.0.1 --user=auditor_test --password \
    --ssl-ca=/etc/mysql/hospital-tls/ca.pem --ssl-verify-server-cert        # a login, TLS verified
```

Use any demo login (`dr_test`, `nurse_test`, `reception_test`, `admin_test`, `auditor_test`) and the
password `up` printed. Try `SELECT insurance_no FROM hospital.patients;` as `reception_test`
(error 1143), or add `--skip-ssl` and watch the server refuse the plaintext login (error 3159).

### If something goes wrong

| Symptom | Fix |
|---|---|
| `The database is not running` | `python3 demo.py up` |
| `Cannot connect to the Docker daemon` | Start Docker Desktop or the Docker service, then retry |
| `Docker does not answer`, or `500 Internal Server Error ... dockerDesktopLinuxEngine` (Windows) | Docker Desktop is open but its engine is stuck. Quit Docker Desktop from the tray icon, start it again, wait until it says the engine is running (`docker info` prints a server section), then repeat the command. Your data stays in the Docker volume |
| `ports are not available` / `bind: ... forbidden by its access permissions` (Windows) or port 3306 already in use | Something else owns port 3306, or Windows has reserved it. Choose another port **before every command**: `set HOSPITAL_DB_PORT=3307` (cmd), `$env:HOSPITAL_DB_PORT=3307` (PowerShell) or `export HOSPITAL_DB_PORT=3307` (Linux, macOS). Run `demo.py down` once, then `up` again. If 3307 fails the same way, try 33061 |
| Forgot the demo passwords | `python3 demo.py passwords` |
| You edited a `.sql` file and nothing changed | The SQL files run only when the data volume is empty: `python3 demo.py down --volumes`, then `up` |
| Want a clean slate | `python3 demo.py down --volumes`, delete `certs/` and `.venv/`, then `up` |
| Certificate expired (after 90 days) | `python3 demo.py down`, delete `certs/`, `up` (data is kept) |
| `ensurepip` or `venv` error | Install the `venv` module for your Python (see above) |
| Image pull fails | The [official 13.1.2 tag](https://hub.docker.com/v2/repositories/library/mariadb/tags/13.1.2) exists. Try `docker compose pull db` to see the registry error directly. Check the registry mirror, network, rate limit or platform named in that error; do not silently substitute `latest`. Setting `MARIADB_IMAGE` intentionally tests a different image, not the pinned result. |

The same commands run in [GitHub Actions](.github/workflows/ci.yml) on every push (`up`, `test --repeat 3`,
`bench`), so a fresh server reproduces the results without any local state.

## How the pieces fit

```mermaid
flowchart LR
    app["Keycard Terminal<br/>app/hospital.py<br/>no access rules inside"]
    tests["Attack suite<br/>tests/"]
    subgraph docker["Docker: mariadb:13.1.2"]
      tls["TLS 1.2/1.3, own CA<br/>require_secure_transport"]
      auth["ed25519 / parsec / unix_socket<br/>password policy, lock-out"]
      rbac["roles + DENY"]
      data[("hospital<br/>hospital_audit")]
      log[["server_audit log"]]
    end
    app -- "verified TLS" --> tls
    tests -- "verified TLS, and deliberately wrong clients" --> tls
    tests -. "root over unix_socket (docker exec)" .-> auth
    tls --> auth --> rbac --> data
    rbac -. "every statement and error" .-> log
```

What runs when the container starts for the first time (in this order, from `docker-entrypoint-initdb.d`):

| File | Does |
|---|---|
| `database/00_plugins.sql` | Installs `auth_ed25519`, `auth_parsec`, `simple_password_check`, `password_reuse_check`, `server_audit` |
| `hospital_full.sql` | Creates the `hospital` schema and loads about 2,300 rows of fake data |
| `database/02_roles_grants.sql` | Six roles, their grants and every `DENY` (no logins, no passwords) |
| `database/03_audit.sql` | The `hospital_audit` schema, six triggers with a locked definer, `DENY ... TO PUBLIC` |
| `database/99_root_socket.sql` | Switches `root` to `unix_socket`; the bootstrap password stops working |

`demo.py up` then creates the five demo logins with `CREATE USER ... IDENTIFIED VIA ... REQUIRE SSL`.

## Who can do what

Measured on the running server by one real login per role, using probes that change nothing
(S select, I insert, U update, D delete; – nothing). This table is generated into the
[attack report](reports/attack-report.md) on every run.

| Object | doctor | nurse | receptionist | hospital_admin | auditor |
|---|---|---|---|---|---|
| patients (name, phone, ...) | S | S | SIU | SIUD | – |
| patients.insurance_no | S | S | – | SIU | – |
| appointments | S | SIU | SIU | SIUD | – |
| medical_records | SIU | S | – | – | – |
| medical_records: change patient_id, staff_id or record_date | – | – | – | – | – |
| staff (name, role, department) | S | S | S | SIUD | – |
| staff.email, hire_date | – | – | – | SIU | – |
| departments, roles | S | S | S | SIUD | – |
| accounts (user name, active) | – | – | – | SIUD | – |
| accounts.password_hash | – | – | – | – | – |
| permissions, role_permissions | – | – | – | SIUD | – |
| audit_log (imported history) | – | – | – | S | S |
| hospital_audit.events (live trail) | – | – | – | S | S |

## Which control stops which attack, and what is left

Each row is backed by tests in `tests/`; "without" means the test took that control away and the attack worked.

| Attack | Control | Result with the control | What remains unprotected |
|---|---|---|---|
| Guess a password | `max_password_errors=5` | After 5 failures the right password is refused too (error 4150); without the limit the same guesses end in a login | An attacker can lock a real user out until `FLUSH PRIVILEGES` |
| Set a weak or reused password | `simple_password_check` (12+), `password_reuse_check`, `strict_password_validation` | Refused (1819); a pre-hashed value is refused (1290); history survives `DROP USER` | No dictionary check |
| Reach root | `unix_socket` for root, no network root | Another OS user: error 1698; TCP: refused | Whoever is OS `root` in the container (or can `docker exec`) is database root |
| Log in unencrypted | `require_secure_transport`, `REQUIRE SSL` on every account | Refused (3159 / 1045), and the account rule holds even with the server switch off | – |
| Read the traffic | TLS 1.2/1.3 | A recorder sees the query and the diagnosis without TLS, neither with it | Data at rest and backups are not encrypted |
| Pose as the server | Client verifies CA and host name (`app/secure_connect.py`) | Unknown CA and wrong host name both abort before a password is sent | A client that does not verify still connects (the tests show one); the server cannot force clients to verify |
| Steal `mysql.global_priv` | PARSEC (salted) for the auditor | Identical passwords give different entries | ED25519 and native entries are unsalted, so equal passwords are visible |
| Former employee, expired password | `ACCOUNT LOCK`, `PASSWORD EXPIRE` | 4151, 1820 | Locking is manual |
| Open too many sessions | `MAX_USER_CONNECTIONS` | 1226 | – |
| Take another role | role membership | `SET ROLE hospital_admin` as doctor: 1959 | – |
| Change the rules | no administrative privileges on roles | `GRANT`, `REVOKE DENY`, `CREATE USER`, `SET GLOBAL`: refused | – |
| Read `accounts` | `DENY` under a schema-wide `GRANT` | Refused (1142); without the `DENY` the same query returns rows | A new table is readable until classified (a test fails until it is) |
| Read or change one column | Column `DENY` (`insurance_no`, `email`, `password_hash`, ...) | Direct read, `SELECT *`, `WHERE`, `ORDER BY`, `UNION`, subquery, `UPDATE`, `INSERT` all refused (1143); column absent from `information_schema` | `SHOW CREATE TABLE` still shows the column name; a root-owned view would leak the values |
| Undo a `DENY` with a `GRANT` | `DENY` beats `GRANT` | Grant on role, user, schema and `*.*`: still refused | Only `REVOKE DENY` removes it |
| Rewrite history | `DENY` on `audit_log`; `DENY ... TO PUBLIC` on `hospital_audit` | An administrator holding `ALL PRIVILEGES` and even root: refused (1142 / 1044) | Root can `REVOKE DENY`; it is logged, not impossible |
| Move or backdate a record | Column `DENY` on `medical_records` | Doctor's `UPDATE` of `patient_id`, `staff_id`, `record_date`: 1143 | A doctor can still edit diagnosis text; the trigger log records who |
| Act without a trace | Triggers + `server_audit` | Changes logged with the real caller; refused attempts and failed logins logged with error codes; passwords masked | The log is on the same server; ship it elsewhere in production |
| Change many rows | – | – | Not stopped: there is no row-level security; a receptionist may update all patients |
| New `DENY` on an inherited role | `FLUSH PRIVILEGES` in every script | Enforced after the flush | **Not enforced before it** (MariaDB 13.1.2) |

## The data model and why it looks like this

The ten tables below are in `hospital`. The two foreign keys in `role_permissions` are mandatory;
the other foreign keys in the seed schema are nullable. The separate `hospital_audit.events` table is
written by triggers rather than linked by a foreign key.

<!-- excerpt: docs/DESIGN.md -->
```mermaid
erDiagram
    departments |o--o{ staff : employs
    roles |o--o{ staff : "job role"
    roles ||--o{ role_permissions : has
    permissions ||--o{ role_permissions : "granted in"
    staff |o--o| accounts : "may have"
    accounts |o--o{ audit_log : "login history"
    patients |o--o{ appointments : books
    staff |o--o{ appointments : attends
    patients |o--o{ medical_records : has
    staff |o--o{ medical_records : writes
```

The reasoning per table, the decision to drop the views and why the administrator cannot read diagnoses are
in [docs/DESIGN.md](docs/DESIGN.md). Short version: each sensitive object is either a whole table (`accounts`,
`audit_log`, `permissions`, `role_permissions`) or a single column (`insurance_no`, `email`, `hire_date`,
`password_hash`) so that it can be removed from an otherwise readable table with one `DENY`. The
`role_permissions` table records the intended policy. A test compares its eight named permissions with
live probes for four job roles; an unexpected database error fails the check instead of counting as a decision.

## How it was made

1. **Audit the first version** against the area's goals. We attacked the earlier submission by hand
   (published demo passwords, plaintext logins accepted, an administrator who could forge the audit log
   and read diagnoses, a view that leaked a column) and wrote down what worked.
2. **Fix it, one control at a time**, and give each control a test that attacks it.
3. **Measure instead of trusting the documentation.** The limits above were found by experiments
   against the server, then turned into tests that notice if a newer server changes them.
4. **Make it reproducible.** One command starts everything from a pinned image. The suite runs
   `--repeat 3` in CI and compares the outcomes of the runs.

What changed from the first version:

| First version | Now |
|---|---|
| Demo passwords in the repository; `02_roles_grants.sql` could silently replace them | No password anywhere; logins are created by `demo.py` with random passwords |
| Root password in `.env`, `root@'%'` | `root` on `unix_socket`, `localhost` only |
| Plaintext logins accepted, unlimited guesses, no password policy | `require_secure_transport`, `REQUIRE SSL`, `max_password_errors=5`, two password plugins |
| Administrator could read and write diagnoses, forge the audit log, overwrite hashes | Those are `DENY`s that survive a careless `GRANT ALL` |
| Two views to hide columns (they leak) | Column `DENY`; the suite fails if a view appears |
| 19 happy-path checks | 63 attack tests with a control-removed comparison, repeated runs, a live access matrix |
| ~15 manual steps, unpinned image build | `python3 demo.py up`, image `mariadb:13.1.2` |
| Screenshots of an old model | Screenshot generated from the current server |

**Method of the measurements.** Attack tests compare the same attack with the control removed and in place.
The benchmark changes one variable at a time, interleaves the variants in shuffled order inside each
round, discards a warm-up round, and reports the median of five round medians with the lowest and highest
round, so the reader sees the spread. The numbers describe one machine; run `python3 demo.py bench` to get yours.

![Median time per connection and per query](reports/benchmark.svg)

## Limits of this project

* The `DENY` behaviours listed above, in particular the flush requirement, are what we measured on 13.1.2 only.
* Data at rest, backups, row-level security and an off-box audit log are out of scope.
* The certificates come from a throw-away CA made by `demo.py`; production needs a real CA and renewal.
* The Python client has no PARSEC support, so the auditor login works only with the `mariadb` client.
* The official image's `healthcheck` accounts use a native password hash. They have `USAGE` only and answer from
  inside the container.
* The data is fake (Mockaroo).

## Team

| Member | Contribution |
|---|---|
| Huseyn Bakir Amirli | `DENY` access model, documentation, Keycard Terminal application |
| Enrico Prado | Docker set-up, ED25519 and TLS set-up, hardening and tests |
| Dushko Novakoski | Database scripts, data set, set-up documentation |

## Repository

```
demo.py                     one command for everything (up, app, test, bench, tutorial, down)
lab.py                      shared account, Compose, socket SQL and tutorial helpers
docker-compose.yml          pinned server and its security options
hospital_full.sql           schema and fake data
database/                   plugins, roles and DENY rules, audit triggers, root switch
app/                        the Keycard Terminal (verified TLS, parameterised queries)
tests/                      the attack suite, the matrix and the benchmark
checks/                     README evidence and access-probe regression checks (no database required)
examples/                   the DENY tutorial and its expected transcript
docs/                       DENY tutorial, design notes, screenshot
reports/                    attack report and benchmark, regenerated by the commands above
.github/workflows/ci.yml    the same commands on every push
```

## References

* [MariaDB student database projects, 2026-09, area 5](https://mariadb.org/bachelor_hackathon_2026-09/#5-authentication-and-access-control)
* [Authentication plugins](https://mariadb.com/docs/server/reference/plugins/authentication-plugins) and [user account management](https://mariadb.com/docs/server/security/user-account-management)
* [`DENY` in the MariaDB documentation](https://mariadb.com/docs/server/reference/sql-statements/account-management-sql-statements/deny)
