"""What do the controls cost? Writes reports/benchmark.md.

    python3 demo.py bench [--samples 200] [--rounds 5]

Method
* One variable changes at a time; everything else (server, client, query,
  network path, account options) is identical.
* The variants take turns in shuffled order inside every round, so that a
  slow moment of the machine does not land on one variant only.
* One warm-up round is thrown away.
* Reported: the median of the round medians, and the lowest and highest round
  median, which shows how far the numbers move between rounds.
"""

import argparse
import datetime
import importlib.metadata
import os
import platform
import random
import statistics
import time

import support
from support import connect, lab, root_sql, run

LOGIN_VARIANTS = ("mysql_native_password, no TLS", "mysql_native_password, TLS",
                  "ed25519, TLS")
QUERY_VARIANTS = ("table grant only", "schema grant, no DENY", "DENY on another table",
                  "100 column DENYs on another table", "column DENY on the queried table")


def timed(function):
    started = time.perf_counter()
    function()
    return (time.perf_counter() - started) * 1000


def measure(variants, samples, rounds, operation):
    """{variant: [median of each round]} with the variants interleaved."""
    medians = {name: [] for name in variants}
    shuffle = random.Random(5)
    for number in range(rounds + 1):  # round 0 is the warm-up
        times = {name: [] for name in variants}
        order = [name for name in variants for _ in range(samples)]
        shuffle.shuffle(order)
        for name in order:
            times[name].append(timed(lambda: operation(name)))
        if number:
            for name in variants:
                medians[name].append(statistics.median(times[name]))
    return medians


def table(medians, baseline):
    reference = statistics.median(medians[baseline])
    lines = ["| Variant | Median (ms) | Lowest round | Highest round | Compared with %s |" % baseline,
             "|---|---:|---:|---:|---:|"]
    for name, values in medians.items():
        middle = statistics.median(values)
        lines.append("| %s | %.3f | %.3f | %.3f | %+.1f %% |"
                     % (name, middle, min(values), max(values), (middle / reference - 1) * 100))
    return lines


def logins(samples, rounds):
    password = lab.new_password()
    accounts = {LOGIN_VARIANTS[0]: ("atk_bench_native", "mysql_native_password", False),
                LOGIN_VARIANTS[1]: ("atk_bench_native", "mysql_native_password", True),
                LOGIN_VARIANTS[2]: ("atk_bench_ed25519", "ed25519", True)}
    for name, plugin in {(name, plugin) for name, plugin, _ in accounts.values()}:
        lab.drop_account(name)
        lab.create_account(name, "nurse", password, plugin, options="")
        root_sql("ALTER USER %s@'%%' REQUIRE NONE;" % name)
    root_sql("SET GLOBAL require_secure_transport = OFF;")
    context = support.tls_context()

    def login(variant):
        user, _, tls = accounts[variant]
        connect(user, password, ssl=context if tls else None).close()

    try:
        return measure(LOGIN_VARIANTS, samples, rounds, login)
    finally:
        root_sql("SET GLOBAL require_secure_transport = ON;")
        for name, _, _ in accounts.values():
            lab.drop_account(name)


def queries(samples, rounds):
    """The same one-row query by users that differ only in grants and denies."""
    password = lab.new_password()
    users = {name: "atk_bench_%d" % number for number, name in enumerate(QUERY_VARIANTS)}
    columns = ", ".join("c%d INT" % number for number in range(100))
    setup = ["DROP DATABASE IF EXISTS atk_bench;", "CREATE DATABASE atk_bench;",
             "CREATE TABLE atk_bench.t (id INT PRIMARY KEY, a INT, hidden INT);",
             "INSERT INTO atk_bench.t VALUES (1, 1, 1);",
             "CREATE TABLE atk_bench.other (%s);" % columns]
    for variant, user in users.items():
        scope = "atk_bench.t" if variant == QUERY_VARIANTS[0] else "atk_bench.*"
        setup += ["DROP USER IF EXISTS %s;" % user,
                  "CREATE USER %s@'%%' IDENTIFIED VIA ed25519 USING PASSWORD(%s) REQUIRE SSL;"
                  % (user, lab.literal(password)),
                  "GRANT SELECT ON %s TO %s@'%%';" % (scope, user)]
    setup += ["DENY SELECT ON atk_bench.other TO %s@'%%';" % users[QUERY_VARIANTS[2]],
              "DENY SELECT (hidden) ON atk_bench.t TO %s@'%%';" % users[QUERY_VARIANTS[4]]]
    setup += ["DENY SELECT (c%d) ON atk_bench.other TO %s@'%%';" % (number, users[QUERY_VARIANTS[3]])
              for number in range(100)]
    setup.append("FLUSH PRIVILEGES;")
    root_sql("\n".join(setup))

    connections = {variant: connect(user, password) for variant, user in users.items()}

    def query(variant):
        run(connections[variant], "SELECT a FROM atk_bench.t WHERE id = 1")

    try:
        return measure(QUERY_VARIANTS, samples * 5, rounds, query)
    finally:
        for connection in connections.values():
            connection.close()
        root_sql("DROP DATABASE atk_bench;\n"
                 + "".join("DROP USER %s;\n" % user for user in users.values())
                 + "FLUSH PRIVILEGES;")


def svg_chart(sections):
    """Horizontal bars (median) with a thin whisker (lowest to highest round median).

    Plain SVG, no dependency. One hue, because every bar measures the same thing.
    Colours follow the viewer's light or dark setting.
    """
    from xml.sax.saxutils import escape

    width, left, right, row, bar = 760, 270, 70, 30, 14
    height = 24 + sum(70 + row * len(medians) for _, medians in sections)
    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" '
        'role="img" aria-label="Login and query timings; details in the table below">' % (
            width, height, width, height),
        "<style>"
        ".bg{fill:#fff}.t{fill:#191919}.s{fill:#666}.bar{fill:#257de0}.w{stroke:#666}.g{stroke:#e3e3e3}"
        "text{font:13px system-ui,sans-serif}.h{font-weight:600;font-size:14px}"
        "@media (prefers-color-scheme:dark){.bg{fill:#191919}.t{fill:#efefef}.s{fill:#9c9c9c}"
        ".bar{fill:#338ced}.w{stroke:#9c9c9c}.g{stroke:#333}}"
        "</style>",
        '<rect class="bg" width="%d" height="%d"/>' % (width, height),
    ]
    y = 24
    for title, medians in sections:
        top = max(max(values) for values in medians.values()) * 1.15
        scale = (width - left - right) / top
        parts.append('<text class="t h" x="16" y="%d">%s</text>' % (y, escape(title)))
        y += 22
        plot_top = y
        for name, values in medians.items():
            middle = statistics.median(values)
            centre = y + row / 2
            parts.append('<text class="t" x="%d" y="%.1f" text-anchor="end">%s</text>'
                         % (left - 12, centre + 4.5, escape(name)))
            parts.append('<path class="bar" d="M%d %.1f h%.1f a4 4 0 0 1 4 4 v%d a4 4 0 0 1 -4 4 '
                         'h-%.1f z"><title>%s: median %.3f ms, rounds %.3f to %.3f</title></path>'
                         % (left, centre - bar / 2, max(middle * scale - 4, 1), bar - 8,
                            max(middle * scale - 4, 1), escape(name), middle, min(values), max(values)))
            low, high = left + min(values) * scale, left + max(values) * scale
            parts.append('<path class="w" fill="none" stroke-width="1.5" d="M%.1f %.1f v%d M%.1f %.1f v%d '
                         'M%.1f %.1f H%.1f"/>' % (low, centre - 5, 10, high, centre - 5, 10,
                                                  low, centre, high))
            parts.append('<text class="s" x="%.1f" y="%.1f">%.2f ms</text>'
                         % (high + 8, centre + 4.5, middle))
            y += row
        parts.append('<line class="g" x1="%d" y1="%d" x2="%d" y2="%d"/>' % (left, plot_top, left, y))
        parts.append('<text class="s" x="%d" y="%d">0</text>' % (left - 3, y + 16))
        y += 48
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def processor():
    try:
        for line in open("/proc/cpuinfo", encoding="utf-8"):
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def main():
    parser = argparse.ArgumentParser(description="measure the cost of the controls")
    parser.add_argument("--samples", type=int, default=100)
    parser.add_argument("--rounds", type=int, default=5)
    options = parser.parse_args()
    if options.samples < 1 or options.rounds < 2:
        parser.error("need --samples >= 1 and --rounds >= 2")

    # The audit plugin writes every statement to a file; keep it out of the timing.
    root_sql("SET GLOBAL server_audit_logging = OFF;")
    try:
        login_times = logins(options.samples, options.rounds)
        query_times = queries(options.samples, options.rounds)
    finally:
        root_sql("SET GLOBAL server_audit_logging = ON;")

    lines = [
        "# What the controls cost", "",
        "Generated by `python3 demo.py bench` — do not edit by hand.", "",
        "| | |", "|---|---|",
        "| Server | MariaDB %s in Docker |" % root_sql("SELECT VERSION();")[0][0],
        "| Date | %s |" % datetime.date.today().isoformat(),
        "| Client | Python %s, PyMySQL %s, same machine |"
        % (platform.python_version(), importlib.metadata.version("PyMySQL")),
        "| Machine | %s, %s CPUs, %s |" % (processor(), os.cpu_count(), platform.system()),
        "| Rounds | %d measured + 1 warm-up |" % options.rounds,
        "| Samples per variant and round | %d logins, %d queries |"
        % (options.samples, options.samples * 5),
        "| Held constant | server_audit off; same client, query and network path |", "",
        "![Median time per connection and per query, with the range between rounds]"
        "(benchmark.svg)", "",
        "## Opening a connection", "",
        *table(login_times, LOGIN_VARIANTS[0]), "",
        "## One primary-key query on an open connection", "",
        *table(query_times, QUERY_VARIANTS[0]), "",
        "## Reading these numbers", "",
        "A difference smaller than the distance between the lowest and highest round is noise.",
        "The numbers describe this machine only; run the command to get yours.",
        "PARSEC is not measured: the Python client has no PARSEC support.",
    ]
    path = lab.ROOT / "reports" / "benchmark.md"
    path.parent.mkdir(exist_ok=True)
    (path.parent / "benchmark.svg").write_text(
        svg_chart([("Opening a connection (ms)", login_times),
                   ("One primary-key query on an open connection (ms)", query_times)]),
        encoding="utf-8")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
