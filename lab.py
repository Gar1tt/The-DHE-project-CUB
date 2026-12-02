"""Shared plumbing for demo.py, the tests and the benchmark.

Administrative SQL runs through the mariadb client inside the database
container, as root over the Unix socket. There is no root password anywhere.
"""

import contextlib
import os
import pathlib
import re
import secrets
import socket
import string
import subprocess

from pymysql.converters import escape_string

ROOT = pathlib.Path(__file__).resolve().parent
CA_FILE = ROOT / "certs" / "ca.pem"
HOST = "127.0.0.1"
PORT = int(os.environ.get("HOSPITAL_DB_PORT", "3306"))

# login -> (role, authentication plugin)
ACCOUNTS = {
    "dr_test": ("doctor", "ed25519"),
    "nurse_test": ("nurse", "ed25519"),
    "reception_test": ("receptionist", "ed25519"),
    "admin_test": ("hospital_admin", "ed25519"),
    "auditor_test": ("auditor", "parsec"),
}

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


class RootError(Exception):
    def __init__(self, code, message):
        super().__init__("ERROR %s: %s" % (code, message))
        self.code = code


def compose(*args, input_text=None, check=True, env=None):
    result = subprocess.run(["docker", "compose", *args], cwd=ROOT, input=input_text,
                            env=None if env is None else {**os.environ, **env},
                            capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and result.returncode:
        raise RuntimeError("docker compose %s failed:\n%s" % (" ".join(args), result.stderr.strip()))
    return result


def root_sql(sql):
    """Run SQL as MariaDB root (unix_socket). Returns rows as lists of strings.

    SQL is sent on standard input so that it never shows up in a process list.
    """
    result = compose("exec", "-T", "db", "mariadb", "--user=root", "--batch",
                     "--skip-column-names", "--skip-print-query-on-error",
                     input_text=sql, check=False)
    if result.returncode:
        message = result.stderr.strip()
        found = re.search(r"ERROR (\d+)", message)
        raise RootError(int(found.group(1)) if found else 0, message.splitlines()[-1] if message else "")
    return [line.split("\t") for line in result.stdout.splitlines()]


def literal(value):
    """A quoted SQL string literal, escaped by the driver.

    CREATE USER and SET PASSWORD run through the command-line client here, so
    there is no bound parameter to use.
    """
    return "'" + escape_string(value) + "'"


def identifier(name):
    """Account and role names come from this repository; refuse anything else."""
    if not _IDENTIFIER.fullmatch(name):
        raise ValueError("not a safe identifier: %r" % name)
    return name


def new_password():
    """20 random characters with every class that simple_password_check wants."""
    classes = [string.ascii_lowercase, string.ascii_uppercase, string.digits, "_%+=-"]
    chosen = [secrets.choice(group) for group in classes]
    chosen += [secrets.choice("".join(classes)) for _ in range(16)]
    secrets.SystemRandom().shuffle(chosen)
    return "".join(chosen)


def create_account(name, role, password, plugin="ed25519", options="WITH MAX_USER_CONNECTIONS 5"):
    name, role, plugin = identifier(name), identifier(role), identifier(plugin)
    root_sql(
        f"CREATE USER '{name}'@'%' IDENTIFIED VIA {plugin} USING PASSWORD({literal(password)}) "
        f"REQUIRE SSL {options};\n"
        f"GRANT {role} TO '{name}'@'%';\n"
        f"SET DEFAULT ROLE {role} FOR '{name}'@'%';\n"
    )


def drop_account(name):
    root_sql(f"DROP USER IF EXISTS '{identifier(name)}'@'%';")


def account_exists(name):
    rows = root_sql(f"SELECT COUNT(*) FROM mysql.user WHERE User = {literal(name)} AND Host = '%';")
    return rows[0][0] != "0"


def tutorial_output():
    """Run examples/deny_tutorial.sql as root and return a readable transcript."""
    lines = (ROOT / "examples" / "deny_tutorial.sql").read_text(encoding="utf-8").splitlines()
    while lines and (lines[0].startswith("--") or not lines[0].strip()):
        lines.pop(0)  # the file header is for people, not for the server
    command = "exec mariadb --user=root --table --force --comments --verbose --unbuffered 2>&1"
    raw = compose("exec", "-T", "db", "sh", "-c", command, input_text="\n".join(lines) + "\n",
                  check=False).stdout

    # --verbose prints  ----- / statement / -----  around each statement.
    # Results follow their statement; an error is printed just BEFORE it.
    parts = re.split(r"^-{14}\n(.*?)\n-{14}\n", raw, flags=re.S | re.M)
    out, error = [], None
    for number, part in enumerate(parts):
        if number % 2:  # a statement or a comment
            if part.startswith("--"):
                if part.startswith("-- ====="):
                    out.append("")
                out.append(part)
            else:
                out.append("> " + part + ";")
                if error:
                    out.append(error)
                    error = None
            continue
        results = []
        for line in part.splitlines():
            if line.startswith("ERROR "):
                error = re.sub(r"^ERROR (\d+) \(\w+\) at line \d+: ", r"ERROR \1: ", line)
            else:
                results.append(line)
        out.extend(line for line in results if line.strip())
    return "\n".join(out).rstrip() + "\n"


@contextlib.contextmanager
def relay(target_port):
    """A local TCP relay that records the bytes of OUR OWN test connection.

    Used to show what is readable on the wire with and without TLS.
    Yields (port, captured_bytes).
    """
    import threading

    captured = bytearray()
    server = socket.create_server((HOST, 0))
    sockets = [server]

    def pump(source, sink):
        try:
            while data := source.recv(65536):
                captured.extend(data)
                sink.sendall(data)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                sink.shutdown(socket.SHUT_WR)

    def accept():
        try:
            client, _ = server.accept()
        except OSError:
            return
        upstream = socket.create_connection((HOST, target_port))
        sockets.extend([client, upstream])
        for pair in ((client, upstream), (upstream, client)):
            threading.Thread(target=pump, args=pair, daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    try:
        yield server.getsockname()[1], captured
    finally:
        for open_socket in sockets:
            open_socket.close()
