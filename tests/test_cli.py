from __future__ import annotations

import contextlib
import io
import json
import unittest
from pathlib import Path
from typing import Tuple

from gatepost.cli import main
from tests.support import write_tree

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def run(*args: str) -> Tuple[int, str]:
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream):
        code = main(list(args))
    return code, stream.getvalue()


class AuditTests(unittest.TestCase):
    def test_clean_config_exits_zero(self):
        code, output = run("audit", str(EXAMPLES / "hardened.conf"), "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("no findings", output)

    def test_broken_config_exits_one(self):
        code, output = run("audit", str(EXAMPLES / "broken.conf"), "--no-color")
        self.assertEqual(code, 1)
        self.assertIn("unknown-directive", output)

    def test_fail_on_never_suppresses_the_exit_code(self):
        code, _ = run("audit", str(EXAMPLES / "broken.conf"), "--no-color", "--fail-on", "never")
        self.assertEqual(code, 0)

    def test_fail_on_critical_ignores_high(self):
        code, _ = run("audit", str(EXAMPLES / "broken.conf"), "--no-color", "--fail-on", "critical")
        self.assertEqual(code, 0)

    def test_image_root_expands_includes(self):
        code, output = run(
            "audit",
            "/etc/ssh/sshd_config",
            "--root",
            str(EXAMPLES / "root"),
            "--no-color",
        )
        self.assertEqual(code, 1)
        self.assertIn("50-cloud-init.conf", output)
        self.assertIn("2 include(s)", output)

    def test_json_output_is_parseable(self):
        code, output = run(
            "audit", str(EXAMPLES / "root" / "etc" / "ssh" / "sshd_config"), "--json"
        )
        payload = json.loads(output)
        self.assertEqual(payload["tool"], "gatepost")
        self.assertIn("findings", payload)
        self.assertIn("contexts", payload)
        self.assertEqual(code, 1)

    def test_json_reports_config_shape(self):
        _, output = run(
            "audit",
            "/etc/ssh/sshd_config",
            "--root",
            str(EXAMPLES / "root"),
            "--json",
        )
        config = json.loads(output)["config"]
        self.assertEqual(config["match_blocks"], 2)
        self.assertEqual(len(config["includes"]), 2)

    def test_contexts_are_evaluated_separately(self):
        _, output = run(
            "audit",
            "/etc/ssh/sshd_config",
            "--root",
            str(EXAMPLES / "root"),
            "--no-color",
            "--context",
            "user=backup,addr=10.1.2.3",
            "--context",
            "user=alice,addr=8.8.8.8",
        )
        self.assertIn("backup @10.1.2.3", output)
        self.assertIn("alice @8.8.8.8", output)

    def test_user_db_resolves_group_blocks(self):
        root = write_tree(
            {
                "main.conf": (
                    "PasswordAuthentication yes\nMatch Group wheel\n    PasswordAuthentication no\n"
                )
            }
        )
        users = root / "users.json"
        users.write_text(json.dumps({"bob": ["wheel"]}), encoding="utf-8")
        code, output = run(
            "audit",
            str(root / "main.conf"),
            "--no-color",
            "--context",
            "user=bob",
            "--user-db",
            str(users),
        )
        self.assertEqual(code, 0)
        self.assertNotIn("password-authentication", output)

    def test_bad_user_db_is_an_error(self):
        root = write_tree({"main.conf": "Port 22\n", "users.json": "not json"})
        code, _ = run("audit", str(root / "main.conf"), "--user-db", str(root / "users.json"))
        self.assertEqual(code, 2)

    def test_missing_config_is_an_error(self):
        code, _ = run("audit", "/nonexistent/sshd_config")
        self.assertEqual(code, 2)

    def test_values_flag_prints_effective_settings(self):
        _, output = run("audit", str(EXAMPLES / "hardened.conf"), "--no-color", "--values")
        self.assertIn("effective values  global", output)
        self.assertIn("permitrootlogin", output)

    def test_ignore_drops_a_rule(self):
        code, output = run(
            "audit", str(EXAMPLES / "broken.conf"), "--no-color", "--ignore", "unknown-directive"
        )
        self.assertNotIn("PermitRootLogins", output)
        self.assertEqual(code, 1)

    def test_missing_match_facts_are_noted(self):
        _, output = run(
            "audit", "/etc/ssh/sshd_config", "--root", str(EXAMPLES / "root"), "--no-color"
        )
        self.assertIn("no --context was given", output)


class DiffTests(unittest.TestCase):
    def test_identical_files_have_no_changes(self):
        code, output = run(
            "diff",
            str(EXAMPLES / "hardened.conf"),
            str(EXAMPLES / "hardened.conf"),
            "--no-color",
        )
        self.assertEqual(code, 0)
        self.assertIn("no effective value changed", output)

    def test_changed_value_is_reported(self):
        root = write_tree(
            {
                "old.conf": "PasswordAuthentication yes\n",
                "new.conf": "PasswordAuthentication no\n",
            }
        )
        code, output = run("diff", str(root / "old.conf"), str(root / "new.conf"), "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("passwordauthentication", output)
        self.assertIn("yes", output)
        self.assertIn("no", output)

    def test_new_finding_fails_the_check(self):
        root = write_tree(
            {
                "old.conf": "PasswordAuthentication no\n",
                "new.conf": "PasswordAuthentication yes\n",
            }
        )
        code, output = run(
            "diff", str(root / "old.conf"), str(root / "new.conf"), "--no-color", "--fail-on-new"
        )
        self.assertEqual(code, 1)
        self.assertIn("password-authentication", output)

    def test_removed_finding_does_not_fail(self):
        root = write_tree(
            {
                "old.conf": "PasswordAuthentication yes\n",
                "new.conf": "PasswordAuthentication no\n",
            }
        )
        code, _ = run(
            "diff", str(root / "old.conf"), str(root / "new.conf"), "--no-color", "--fail-on-new"
        )
        self.assertEqual(code, 0)

    def test_json_diff(self):
        root = write_tree(
            {
                "old.conf": "MaxAuthTries 6\n",
                "new.conf": "MaxAuthTries 3\n",
            }
        )
        _, output = run("diff", str(root / "old.conf"), str(root / "new.conf"), "--json")
        payload = json.loads(output)
        changes = payload["contexts"][0]["changes"]
        self.assertEqual(changes[0]["keyword"], "maxauthtries")
        self.assertEqual((changes[0]["old"], changes[0]["new"]), ("6", "3"))


class SurfaceTests(unittest.TestCase):
    def test_no_command_prints_help(self):
        code, output = run()
        self.assertEqual(code, 2)
        self.assertIn("audit", output)

    def test_version(self):
        with contextlib.redirect_stdout(io.StringIO()) as stream:
            with self.assertRaises(SystemExit) as raised:
                main(["--version"])
        self.assertEqual(raised.exception.code, 0)
        self.assertIn("gatepost", stream.getvalue())

    def test_schema_lists_keywords(self):
        code, output = run("schema")
        self.assertEqual(code, 0)
        self.assertIn("permitrootlogin", output)

    def test_schema_describes_one_keyword(self):
        code, output = run("schema", "port")
        self.assertEqual(code, 0)
        self.assertIn("inside Match no", output)

    def test_unknown_schema_keyword(self):
        _, output = run("schema", "nonsense")
        self.assertIn("not a directive", output)


if __name__ == "__main__":
    unittest.main()
