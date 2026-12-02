-- Last step of the bootstrap: root has no password at all afterwards.
-- Only the operating-system user "root" inside the database container can log
-- in as MariaDB root, over the local socket:  docker compose exec db mariadb
ALTER USER 'root'@'localhost' IDENTIFIED VIA unix_socket;
FLUSH PRIVILEGES;
