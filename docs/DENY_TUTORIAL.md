# DENY in MariaDB 13.1 — a hands-on tutorial

A project for area 5, "Authentication and access control". Back to the [README](../README.md).

Before MariaDB 13.1 you could only *add* privileges. To give somebody
"everything in this schema except that table" you had to list every other table,
and list the next one too when it appeared. `DENY` turns this around: grant
broadly, then *subtract* the exceptions, and a subtraction cannot be undone by a
later `GRANT`.

This page is the guided version of `examples/deny_tutorial.sql`. Run it yourself,
it takes a second and touches only a scratch schema:

```
python3 demo.py up          # once, starts the server
python3 demo.py tutorial    # prints the transcript below
```

The complete, real transcript is committed as
[`examples/deny_tutorial.expected.txt`](../examples/deny_tutorial.expected.txt),
and the test suite fails if the server ever stops producing exactly that
output, so this page cannot silently go out of date.

Every account in the tutorial is `LOCKED`. The administrator becomes one with
`SET SESSION AUTHORIZATION`, so no password is involved.

## 1. One grant, one exception

```sql
GRANT SELECT ON deny_demo.*           TO deny_demo_staff;   -- the whole schema
DENY  SELECT ON deny_demo.salaries    TO deny_demo_staff;   -- ... except this table
```

```
> SELECT * FROM deny_demo.salaries;
ERROR 1142: SELECT command denied to user 'deny_demo_anna'@'localhost' for table `deny_demo`.`salaries`
> SELECT * FROM deny_demo.visits;       -- the rest still works
```

The same pattern runs the hospital: `hospital_staff` may read the schema and is
denied four tables and two columns (`database/02_roles_grants.sql`).

## 2. A DENY beats every GRANT

```sql
GRANT SELECT ON deny_demo.salaries TO deny_demo_staff;          -- on the role
GRANT SELECT ON deny_demo.salaries TO deny_demo_anna@localhost; -- on the user
```

Anna is still refused (error 1142). The test suite repeats this with a grant on
the role, on the user, on the whole schema and on `*.*`
(`test_deny_beats_grants_added_later`). The only way back is `REVOKE DENY`.

## 3. One column

```sql
DENY SELECT (insurance_no) ON deny_demo.patients TO deny_demo_staff;
```

`SELECT id, name` works. These are all refused with error 1143: selecting the
column, `SELECT *`, and using the column in `WHERE`, `ORDER BY`, a `UNION` or a
subquery. The column also disappears from `information_schema.COLUMNS` for that
user. Use it for anything that is sensitive *inside* an otherwise readable table.

## 4. Seeing and removing a DENY

`SHOW GRANTS FOR role` lists denies next to grants. `REVOKE DENY ...` removes
one, and only that statement does. A `DENY` is visible only to accounts that can
`SELECT` on the `mysql` schema.

## Limits

These are the things that surprised us. Each is demonstrated in the tutorial
(so you can watch it happen) and pinned by a test in `tests/test_limits.py`
(so we notice if a newer server changes it). Measured on MariaDB 13.1.2.

### Limit 1 — a new DENY on a role that another role inherits waits for `FLUSH PRIVILEGES`

Set up a chain `user → clerk → base`, where `base` has the grant. Issue
`DENY SELECT ON schema.table TO base`. The statement succeeds, `SHOW GRANTS`
shows it, **and the user can still read the table** until somebody runs
`FLUSH PRIVILEGES`:

```
> DENY SELECT ON deny_demo.visits TO deny_demo_base;
> SET ROLE deny_demo_clerk;
> SELECT * FROM deny_demo.visits;       -- returns the rows
> FLUSH PRIVILEGES;
> SELECT * FROM deny_demo.visits;
ERROR 1142: SELECT command denied ...
```

What we measured, so you know when it bites:

| Situation | Enforced at once? |
|---|---|
| DENY on the role the user holds directly | yes |
| DENY on the user | yes |
| DENY issued *before* the role chain exists | yes |
| DENY on an inherited role, first DENY of that privilege in that database | **no, until `FLUSH PRIVILEGES`** |
| the same, but some role in the chain already has a `SELECT` DENY in that database | yes |
| the earlier DENY is in another database, or for another privilege, or was revoked | **no** |
| table DENY or column DENY | same behaviour for both |
| a column DENY on a role the user holds directly, while the user is connected | yes, even in an open session |

Because the outcome depends on what happens to exist already, **do not reason
about it, flush**: every script in this project ends with `FLUSH PRIVILEGES`,
and the tests check the refusal as the affected user rather than trusting the
statement. We have not looked for the cause in the server source.

### Limit 2 — a DENY is tied to a name, not to the data

```
> RENAME TABLE deny_demo.salaries TO deny_demo.salaries_2026;
> SELECT * FROM deny_demo.salaries_2026;     -- readable: no DENY names this table
```

A new table also falls under the schema-wide `GRANT`. With "grant broadly, deny
the exceptions" a forgotten classification is a *leak*, not a lockout. The test
`test_every_table_is_classified` fails as soon as a table exists that is not
listed in `tests/test_policy.py`, and the matching decision is documented in
`docs/DESIGN.md`.

### Limit 3 — a view runs with its creator's rights

```
> CREATE VIEW deny_demo.leak AS SELECT name, insurance_no FROM deny_demo.patients;  -- as root
> SELECT * FROM deny_demo.leak;               -- as a denied user: both columns come back
```

The view is evaluated in its definer's context, and the definer is not denied.
That is why the hospital schema contains **no views** (the first version of this
project used two) and a test fails if one appears.

### Smaller points

* A database name in a `DENY` is a pattern. If a pattern DENY and a grant on one
  exact database both match, the grant on the exact name wins (documented by
  MariaDB; reproduced in `test_specific_database_grant_escapes_a_pattern_deny`).
* Column denies hide the column's *values* and its entry in
  `information_schema`, but `SHOW CREATE TABLE` still prints the full
  definition.
* A DENY has no notion of rows. A receptionist who may update patients may update
  all of them (`test_no_row_level_security`); the answer here is the audit trail,
  not DENY.
* `DENY ... TO PUBLIC` binds **root** as well. We use that for the live audit
  trail (`hospital_audit`): `DELETE`, `UPDATE`, `DROP`, `ALTER` and `TRIGGER` fail
  even for the administrator. It is a guard rail, not a lock: root can still run
  `REVOKE DENY ... FROM PUBLIC`, and `server_audit` records that statement.
* Careless scripts can lock themselves out: `DENY SELECT ... TO PUBLIC` stops root
  from granting `SELECT` at all. Try it on a scratch schema first.

## Further reading

* MariaDB documentation for [`DENY`](https://mariadb.com/docs/server/reference/sql-statements/account-management-sql-statements/deny)
* The project area: [MariaDB student database projects, 2026-09](https://mariadb.org/bachelor_hackathon_2026-09/#5-authentication-and-access-control)
