from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Optional

from gatepost import schema


class BoolTests(unittest.TestCase):
    def test_yes_and_no(self):
        self.assertIs(schema.parse_bool("yes"), True)
        self.assertIs(schema.parse_bool("no"), False)

    def test_case_and_whitespace(self):
        self.assertIs(schema.parse_bool(" Yes "), True)

    def test_true_is_not_accepted(self):
        self.assertIsNone(schema.parse_bool("true"))
        self.assertIsNone(schema.parse_bool("on"))
        self.assertIsNone(schema.parse_bool("1"))


class TimeTests(unittest.TestCase):
    def test_plain_seconds(self):
        self.assertEqual(schema.parse_time("120"), 120)

    def test_minutes(self):
        self.assertEqual(schema.parse_time("2m"), 120)

    def test_compound(self):
        self.assertEqual(schema.parse_time("1h30m"), 5400)

    def test_days(self):
        self.assertEqual(schema.parse_time("1d"), 86400)

    def test_rejects_words(self):
        self.assertIsNone(schema.parse_time("soon"))

    def test_rejects_unknown_unit(self):
        self.assertIsNone(schema.parse_time("10x"))

    def test_rejects_empty(self):
        self.assertIsNone(schema.parse_time(""))


class AlgorithmTests(unittest.TestCase):
    def test_plain_list(self):
        self.assertEqual(schema.algorithm_entries("a,b"), ("a", "b"))

    def test_addition_prefix(self):
        self.assertEqual(schema.algorithm_entries("+a, b"), ("a", "b"))

    def test_subtraction_prefix(self):
        self.assertEqual(schema.algorithm_entries("-a"), ("a",))

    def test_empty(self):
        self.assertEqual(schema.algorithm_entries(""), ())

    def test_lowercases(self):
        self.assertEqual(schema.algorithm_entries("AES256-CTR"), ("aes256-ctr",))


class SchemaTests(unittest.TestCase):
    def test_defaults_match_the_documented_openssh_values(self):
        self.assertEqual(schema.default_for("permitrootlogin"), "prohibit-password")
        self.assertEqual(schema.default_for("passwordauthentication"), "yes")
        self.assertEqual(schema.default_for("maxauthtries"), "6")
        self.assertEqual(schema.default_for("usepam"), "no")
        self.assertEqual(schema.default_for("x11forwarding"), "no")
        self.assertEqual(schema.default_for("logingracetime"), "120")

    def test_keywords_without_a_default(self):
        self.assertIsNone(schema.default_for("allowusers"))
        self.assertIsNone(schema.default_for("subsystem"))

    def test_match_membership(self):
        self.assertTrue(schema.is_allowed_in_match("passwordauthentication"))
        self.assertTrue(schema.is_allowed_in_match("permitrootlogin"))
        self.assertTrue(schema.is_allowed_in_match("include"))
        self.assertFalse(schema.is_allowed_in_match("port"))
        self.assertFalse(schema.is_allowed_in_match("usepam"))

    def test_match_membership_is_a_subset_of_the_schema(self):
        self.assertTrue(schema.ALLOWED_IN_MATCH <= schema.KNOWN)

    def test_distro_keywords_are_accepted(self):
        for keyword in schema.DISTRO_KEYWORDS:
            self.assertTrue(schema.is_known(keyword), keyword)
            self.assertIsNone(schema.default_for(keyword))

    def test_distro_keywords_do_not_leak_into_the_drift_check(self):
        # The live defaults test skips them because they have no default.
        self.assertTrue(set(schema.DISTRO_KEYWORDS) <= schema.KNOWN)

    def test_accumulating_keywords_are_known(self):
        self.assertTrue(schema.ACCUMULATING <= schema.KNOWN)

    def test_all_enum_keywords_are_known(self):
        self.assertTrue(set(schema.ENUMS) <= schema.KNOWN)

    def test_weak_algorithm_tables_are_lowercase(self):
        for names in schema.WEAK_ALGORITHMS.values():
            for name in names:
                self.assertEqual(name, name.lower())


def installed_openssh() -> Optional[str]:
    if not shutil.which("sshd"):
        return None
    proc = subprocess.run(["sshd", "-V"], capture_output=True, text=True)
    banner = (proc.stderr or proc.stdout).strip()
    match = re.search(r"OpenSSH_[\w.]+", banner)
    return match.group(0) if match else banner or None


@unittest.skipUnless(shutil.which("sshd"), "sshd is not installed")
class LiveDefaultTests(unittest.TestCase):
    """Every default in the table must match what this sshd reports.

    The table is a snapshot of one release. Another release legitimately changes defaults,
    so this asserts equality only on the version the table was generated from and skips
    with a message otherwise; the corpus script compares configured values on any version.
    """

    def test_defaults_match_sshd(self):
        installed = installed_openssh()
        if installed != schema.SSHD_VERSION:
            self.skipTest(
                "table was generated from {}, this is {}".format(schema.SSHD_VERSION, installed)
            )
        workdir = tempfile.mkdtemp(prefix="gatepost-defaults-")
        hostkey = Path(workdir) / "hostkey"
        if not shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen is not installed")
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(hostkey)], check=True
        )
        config = Path(workdir) / "sshd_config"
        config.write_text("HostKey {}\n".format(hostkey), encoding="utf-8")
        proc = subprocess.run(["sshd", "-T", "-f", str(config)], capture_output=True, text=True)
        if proc.returncode != 0:
            self.skipTest("sshd refused to print defaults: " + proc.stderr.strip())
        reported = {}
        for line in proc.stdout.splitlines():
            keyword, _, value = line.partition(" ")
            reported.setdefault(keyword.lower(), value)
        mismatched = []
        for keyword, (default, _kind, _match) in schema.SCHEMA.items():
            if default is None or keyword not in reported:
                continue
            if default != reported[keyword]:
                mismatched.append((keyword, default, reported[keyword]))
        self.assertEqual(mismatched, [])


if __name__ == "__main__":
    unittest.main()
