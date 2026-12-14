from __future__ import annotations

import unittest
from pathlib import Path

from gatepost import parse, rules
from gatepost.effective import resolve
from gatepost.match import Context, StaticUserDatabase, parse_context
from gatepost.model import Severity

BASE = """Port 22
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PermitUserEnvironment no
PermitTunnel no
GatewayPorts no
UsePAM yes
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
AllowGroups ssh-users
ClientAliveInterval 300
ClientAliveCountMax 2
LogLevel VERBOSE
LoginGraceTime 30
MaxAuthTries 4
StrictModes yes
HostbasedAuthentication no
IgnoreRhosts yes
"""

GROUPS = {"backup": ["backup", "wheel"], "alice": ["ssh-users"]}


def replace(keyword: str, value: str, text: str = BASE) -> str:
    lines = []
    replaced = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and stripped.split()[0].lower() == keyword.lower():
            lines.append("{} {}".format(keyword, value))
            replaced = True
        else:
            lines.append(line)
    if not replaced:
        lines.append("{} {}".format(keyword, value))
    return "\n".join(lines) + "\n"


def drop(keyword: str, text: str = BASE) -> str:
    kept = [
        line
        for line in text.splitlines()
        if not (line.strip() and line.strip().split()[0].lower() == keyword.lower())
    ]
    return "\n".join(kept) + "\n"


def findings(text: str, spec: str = "", ignored=()):
    config = parse.parse_text(text)
    context = parse_context(spec) if spec else Context()
    resolution = resolve(config, context, StaticUserDatabase(GROUPS))
    return rules.all_findings(config, [resolution], ignored)


def rule_ids(text: str, spec: str = "") -> set:
    return {finding.rule for finding in findings(text, spec)}


def by_rule(text: str, rule: str, spec: str = ""):
    return [finding for finding in findings(text, spec) if finding.rule == rule]


class BaselineTests(unittest.TestCase):
    def test_hardened_baseline_is_clean(self):
        self.assertEqual(rule_ids(BASE), set())

    def test_shipped_hardened_example_is_clean(self):
        path = Path(__file__).resolve().parent.parent / "examples" / "hardened.conf"
        config = parse.load(str(path))
        resolution = resolve(config, Context(), StaticUserDatabase({}))
        self.assertEqual(rules.all_findings(config, [resolution]), [])

    def test_findings_are_sorted_by_severity(self):
        text = replace("PasswordAuthentication", "yes", replace("X11Forwarding", "yes"))
        severities = [finding.severity for finding in findings(text)]
        self.assertEqual(severities, sorted(severities, reverse=True))

    def test_counts_and_worst(self):
        text = replace("PermitRootLogin", "yes")
        found = findings(text)
        self.assertEqual(rules.counts(found)[Severity.CRITICAL], 1)
        self.assertEqual(rules.worst(found), Severity.CRITICAL)


class AuthenticationRulesTests(unittest.TestCase):
    def test_root_login_with_password(self):
        self.assertIn("root-login-password", rule_ids(replace("PermitRootLogin", "yes")))

    def test_root_login_prohibit_password_is_quiet(self):
        self.assertNotIn("root-login-password", rule_ids(BASE))

    def test_empty_passwords(self):
        self.assertIn("empty-passwords", rule_ids(replace("PermitEmptyPasswords", "yes")))

    def test_lockout_when_every_method_is_off(self):
        text = replace("PubkeyAuthentication", "no", replace("PasswordAuthentication", "no"))
        self.assertIn("no-usable-auth-method", rule_ids(text))

    def test_password_authentication_mentions_pam(self):
        found = by_rule(replace("PasswordAuthentication", "yes"), "password-authentication")
        self.assertEqual(len(found), 1)
        self.assertIn("UsePAM is yes", found[0].detail)

    def test_password_authentication_without_pam(self):
        text = replace("PasswordAuthentication", "yes", replace("UsePAM", "no"))
        found = by_rule(text, "password-authentication")
        self.assertIn("PAM's account controls are skipped", found[0].detail)

    def test_keyboard_interactive_keeps_the_password_path(self):
        text = replace("KbdInteractiveAuthentication", "yes")
        self.assertIn("keyboard-interactive-bypass", rule_ids(text))

    def test_keyboard_interactive_needs_usepam(self):
        text = replace("KbdInteractiveAuthentication", "yes", replace("UsePAM", "no"))
        self.assertNotIn("keyboard-interactive-bypass", rule_ids(text))

    def test_keyboard_interactive_is_fine_when_passwords_are_on(self):
        text = replace(
            "KbdInteractiveAuthentication", "yes", replace("PasswordAuthentication", "yes")
        )
        self.assertNotIn("keyboard-interactive-bypass", rule_ids(text))

    def test_pam_disabled_with_passwords(self):
        text = replace("UsePAM", "no", replace("PasswordAuthentication", "yes"))
        self.assertIn("pam-disabled", rule_ids(text))

    def test_pam_disabled_without_passwords_is_quiet(self):
        self.assertNotIn("pam-disabled", rule_ids(replace("UsePAM", "no")))

    def test_authentication_methods_with_password(self):
        text = replace("AuthenticationMethods", "publickey,password")
        self.assertIn("authentication-methods-password", rule_ids(text))

    def test_authentication_methods_publickey_only(self):
        text = replace("AuthenticationMethods", "publickey")
        self.assertNotIn("authentication-methods-password", rule_ids(text))


class AlgorithmTests(unittest.TestCase):
    def test_added_3des_is_reported(self):
        found = by_rule(replace("Ciphers", "+aes256-ctr,3des-cbc"), "weak-algorithm")
        self.assertEqual(len(found), 1)
        self.assertIn("3des-cbc", found[0].title)

    def test_subtracting_3des_is_not_reported(self):
        self.assertNotIn("weak-algorithm", rule_ids(replace("Ciphers", "-3des-cbc")))

    def test_replacing_with_a_weak_cipher_is_reported(self):
        self.assertIn("weak-algorithm", rule_ids(replace("Ciphers", "aes128-cbc")))

    def test_md5_mac_is_reported(self):
        self.assertIn("weak-algorithm", rule_ids(replace("MACs", "hmac-sha2-256,hmac-md5")))

    def test_sha1_kex_is_reported(self):
        self.assertIn(
            "weak-algorithm",
            rule_ids(replace("KexAlgorithms", "curve25519-sha256,diffie-hellman-group1-sha1")),
        )

    def test_modern_list_is_quiet(self):
        text = replace("Ciphers", "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com")
        self.assertNotIn("weak-algorithm", rule_ids(text))


class SurfaceRulesTests(unittest.TestCase):
    def test_strict_modes_off(self):
        self.assertIn("strict-modes-off", rule_ids(replace("StrictModes", "no")))

    def test_user_environment(self):
        self.assertIn("permit-user-environment", rule_ids(replace("PermitUserEnvironment", "yes")))

    def test_tunnel(self):
        self.assertIn("tunnel-allowed", rule_ids(replace("PermitTunnel", "point-to-point")))

    def test_gateway_ports(self):
        self.assertIn("gateway-ports", rule_ids(replace("GatewayPorts", "yes")))

    def test_x11(self):
        self.assertIn("x11-forwarding", rule_ids(replace("X11Forwarding", "yes")))

    def test_rhosts_trust(self):
        text = replace("HostbasedAuthentication", "yes", replace("IgnoreRhosts", "no"))
        self.assertIn("rhosts-trust", rule_ids(text))

    def test_hostbased_with_ignore_rhosts_is_quiet(self):
        self.assertNotIn("rhosts-trust", rule_ids(replace("HostbasedAuthentication", "yes")))

    def test_authorized_keys_absolute_path(self):
        found = by_rule(
            replace("AuthorizedKeysFile", "/etc/ssh/keys/%u"), "authorized-keys-absolute"
        )
        self.assertEqual(len(found), 1)

    def test_authorized_keys_relative_path_is_quiet(self):
        self.assertNotIn(
            "authorized-keys-absolute",
            rule_ids(replace("AuthorizedKeysFile", ".ssh/authorized_keys")),
        )


class TimingAndLoggingTests(unittest.TestCase):
    def test_zero_grace_time(self):
        self.assertIn("login-grace-time", rule_ids(replace("LoginGraceTime", "0")))

    def test_long_grace_time(self):
        self.assertIn("login-grace-time", rule_ids(replace("LoginGraceTime", "180")))

    def test_default_grace_time_is_quiet(self):
        self.assertNotIn("login-grace-time", rule_ids(drop("LoginGraceTime")))

    def test_high_auth_tries(self):
        found = by_rule(replace("MaxAuthTries", "9"), "max-auth-tries")
        self.assertEqual(found[0].severity, Severity.MEDIUM)

    def test_low_auth_tries_is_a_lockout_risk(self):
        found = by_rule(replace("MaxAuthTries", "2"), "max-auth-tries")
        self.assertEqual(found[0].severity, Severity.LOW)

    def test_quiet_log_level(self):
        self.assertIn("quiet-logging", rule_ids(replace("LogLevel", "ERROR")))

    def test_no_keepalive(self):
        self.assertIn("no-client-keepalive", rule_ids(replace("ClientAliveInterval", "0")))

    def test_forwarding_open_when_nothing_limits_it(self):
        self.assertIn("forwarding-open", rule_ids(replace("AllowTcpForwarding", "yes")))

    def test_permit_open_silences_the_forwarding_rule(self):
        text = (
            replace("AllowTcpForwarding", "yes") + "Match User alice\n    PermitOpen 10.0.0.5:22\n"
        )
        self.assertNotIn("forwarding-open", rule_ids(text, "user=alice"))

    def test_unrestricted_principals(self):
        self.assertIn("unrestricted-principals", rule_ids(drop("AllowGroups")))

    def test_allow_users_counts_as_a_restriction(self):
        text = drop("AllowGroups") + "AllowUsers alice\n"
        self.assertNotIn("unrestricted-principals", rule_ids(text))


class FileRulesTests(unittest.TestCase):
    def test_shadowed_global_value(self):
        text = BASE + "PasswordAuthentication yes\n"
        found = by_rule(text, "shadowed-value")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, Severity.INFO)
        self.assertIn("at <config>:4", found[0].detail)

    def test_shadowed_value_inside_a_match(self):
        text = BASE + "Match User alice\n    MaxAuthTries 2\n    MaxAuthTries 8\n"
        found = by_rule(text, "shadowed-value", "user=alice")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].origin.line, 25)

    def test_accumulating_keyword_is_not_shadowed(self):
        text = BASE + "AllowUsers bob\n"
        self.assertNotIn("shadowed-value", rule_ids(text))

    def test_unknown_directive(self):
        self.assertIn("unknown-directive", rule_ids(BASE + "PermitRootLogins no\n"))

    def test_directive_not_allowed_in_match(self):
        text = BASE + "Match User alice\n    Port 2222\n"
        self.assertIn("directive-not-in-match", rule_ids(text))

    def test_ignore_removes_a_rule(self):
        text = replace("PasswordAuthentication", "yes")
        self.assertIn("password-authentication", rule_ids(text))
        kept = {finding.rule for finding in findings(text, "", ["password-authentication"])}
        self.assertNotIn("password-authentication", kept)


if __name__ == "__main__":
    unittest.main()
