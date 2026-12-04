"""Fast evidence checks; install requirements.txt, then run unittest discover -s checks."""

import pathlib
import re
import sys
import unittest
from unittest.mock import Mock, patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import matrix


class ReadmeEvidence(unittest.TestCase):
    def test_excerpts_match_source_lines(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        blocks = re.findall(
            r"^<!-- excerpt: ([\w./-]+) -->\n```\w+\n(.+?)\n```$",
            readme, flags=re.MULTILINE | re.DOTALL,
        )
        self.assertEqual(len(blocks), readme.count("<!-- excerpt:"))
        self.assertEqual({name for name, _ in blocks}, {
            "database/02_roles_grants.sql", "app/secure_connect.py", "tests/test_transport.py",
            "examples/deny_tutorial.expected.txt", "docs/DESIGN.md",
        })
        for name, excerpt in blocks:
            with self.subTest(path=name):
                source = (ROOT / name).read_text(encoding="utf-8")
                self.assertIn("\n" + excerpt + "\n", "\n" + source + "\n")


class AccessProbes(unittest.TestCase):
    def test_only_success_is_a_grant(self):
        self.assertTrue(matrix.probe_allowed(0, "probe"))
        for code in (1044, 1142, 1143):
            with self.subTest(code=code):
                self.assertFalse(matrix.probe_allowed(code, "probe"))

    def test_unrelated_errors_abort_the_measurement_and_roll_back(self):
        for code in (1054, 1064, 2006):  # unknown column, syntax, connection lost
            with self.subTest(code=code), patch.object(matrix, "error_of", return_value=code):
                connection = Mock()
                with self.assertRaisesRegex(RuntimeError, str(code)):
                    matrix.allowed(connection, "probe")
                connection.rollback.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
