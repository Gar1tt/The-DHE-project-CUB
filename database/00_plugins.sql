-- Server plugins used by the access-control model.
-- Installed at runtime (not on the server command line) so that the password
-- policy is not yet active while the container sets its own bootstrap
-- passwords. MariaDB records them in mysql.plugin and reloads them on restart.
INSTALL SONAME 'auth_ed25519';          -- staff logins
INSTALL SONAME 'auth_parsec';           -- auditor login (salted)
INSTALL SONAME 'simple_password_check'; -- minimum length and character classes
INSTALL SONAME 'password_reuse_check';  -- no returning to an old password
INSTALL SONAME 'server_audit';          -- logins, failed logins, refused queries
