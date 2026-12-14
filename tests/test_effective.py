from __future__ import annotations

import unittest

from gatepost import parse
from gatepost.effective import collect, effective_difference, resolve
from gatepost.match import Context, EmptyUserDatabase, StaticUserDatabase


def resolved(text: str, spec: str = "", users=None):
    config = parse.parse_text(text)
    context = (
        Context()
        if not spec
        else __import__("gatepost.match", fromlist=["parse_context"]).parse_context(spec)
    )
    return config, resolve(config, context, users or StaticUserDatabase({}))


class GlobalScopeTests(unittest.TestCase):
    def test_first_occurrence_wins(self):
        _, resolution = resolved("PasswordAuthentication no\nPasswordAuthentication yes\n")
        self.assertEqual(resolution.get("passwordauthentication"), "no")
        self.assertEqual(resolution.setting("passwordauthentication").origin.line, 1)

    def test_later_duplicate_is_reported_as_shadowed(self):
        config, _ = resolved("MaxAuthTries 2\nMaxAuthTries 6\n")
        _, duplicates = collect(config.globals)
        self.assertEqual(len(duplicates), 1)
        self.assertEqual(duplicates[0].winner.line, 1)
        self.assertEqual(duplicates[0].loser.line, 2)

    def test_accumulating_keywords_keep_every_value(self):
        _, resolution = resolved("ListenAddress 10.0.0.1\nListenAddress 10.0.0.2\n")
        self.assertEqual(resolution.get("listenaddress"), "10.0.0.1 10.0.0.2")

    def test_accumulating_keywords_are_not_duplicates(self):
        config, _ = resolved("AllowUsers alice\nAllowUsers bob\n")
        _, duplicates = collect(config.globals)
        self.assertEqual(duplicates, [])

    def test_default_is_used_when_nothing_sets_the_keyword(self):
        _, resolution = resolved("Port 22\n")
        entry = resolution.setting("permitrootlogin")
        self.assertEqual(entry.value, "prohibit-password")
        self.assertEqual(entry.scope, "default")
        self.assertFalse(entry.configured)

    def test_keyword_without_a_default_is_unset(self):
        _, resolution = resolved("Port 22\n")
        self.assertEqual(resolution.setting("allowusers").scope, "unset")
        self.assertEqual(resolution.get("allowusers"), "")


class MatchScopeTests(unittest.TestCase):
    def test_match_overrides_an_earlier_global(self):
        _, resolution = resolved(
            "PasswordAuthentication yes\nMatch User bob\n    PasswordAuthentication no\n",
            "user=bob",
        )
        self.assertEqual(resolution.get("passwordauthentication"), "no")
        self.assertEqual(resolution.setting("passwordauthentication").scope, "match")

    def test_match_overrides_a_later_global(self):
        _, resolution = resolved(
            "Match User bob\n    PasswordAuthentication no\nPasswordAuthentication yes\n",
            "user=bob",
        )
        self.assertEqual(resolution.get("passwordauthentication"), "no")

    def test_match_all_overrides_the_global_value(self):
        _, resolution = resolved("X11Forwarding yes\nMatch all\n    X11Forwarding no\n", "user=bob")
        self.assertEqual(resolution.get("x11forwarding"), "no")

    def test_match_all_applies_without_connection_facts(self):
        _, resolution = resolved(
            "PasswordAuthentication yes\nMatch all\n    PasswordAuthentication no\n"
        )
        self.assertEqual(resolution.get("passwordauthentication"), "no")

    def test_only_all_applies_without_connection_facts(self):
        _, resolution = resolved(
            "PasswordAuthentication yes\nMatch User *\n    PasswordAuthentication no\n"
        )
        self.assertEqual(resolution.get("passwordauthentication"), "yes")
        self.assertEqual(resolution.matched_blocks, [])

    def test_unmatched_block_is_ignored(self):
        _, resolution = resolved(
            "Match User nobody\n    PasswordAuthentication no\nPasswordAuthentication yes\n",
            "user=bob",
        )
        self.assertEqual(resolution.get("passwordauthentication"), "yes")

    def test_two_matching_blocks_first_value_wins(self):
        _, resolution = resolved(
            "Match User bob\n    MaxAuthTries 3\n"
            "Match User bob\n    MaxAuthTries 8\n    MaxSessions 2\n",
            "user=bob",
        )
        self.assertEqual(resolution.get("maxauthtries"), "3")
        self.assertEqual(resolution.get("maxsessions"), "2")
        self.assertEqual(resolution.matched_blocks, [0, 1])

    def test_match_list_replaces_the_global_list(self):
        _, resolution = resolved(
            "AllowUsers alice\nMatch User bob\n    AllowUsers bob\n", "user=bob"
        )
        self.assertEqual(resolution.get("allowusers"), "bob")

    def test_match_list_does_not_leak_to_other_users(self):
        _, resolution = resolved(
            "AllowUsers alice\nMatch User bob\n    AllowUsers bob\n", "user=carol"
        )
        self.assertEqual(resolution.get("allowusers"), "alice")

    def test_group_block_is_undecided_without_a_database(self):
        config = parse.parse_text(
            "PasswordAuthentication yes\nMatch Group wheel\n    PasswordAuthentication no\n"
        )
        resolution = resolve(config, Context(user="bob"), EmptyUserDatabase())
        self.assertEqual(resolution.get("passwordauthentication"), "yes")
        self.assertEqual(resolution.undecided_blocks, [0])

    def test_group_block_resolves_with_a_database(self):
        config = parse.parse_text(
            "PasswordAuthentication yes\nMatch Group wheel\n    PasswordAuthentication no\n"
        )
        resolution = resolve(config, Context(user="bob"), StaticUserDatabase({"bob": ["wheel"]}))
        self.assertEqual(resolution.get("passwordauthentication"), "no")
        self.assertEqual(resolution.undecided_blocks, [])

    def test_explicit_groups_on_the_context_win(self):
        config = parse.parse_text("Match Group sudo\n    X11Forwarding yes\n")
        resolution = resolve(
            config, Context(user="bob", groups=frozenset({"sudo"})), EmptyUserDatabase()
        )
        self.assertEqual(resolution.get("x11forwarding"), "yes")


class DifferenceTests(unittest.TestCase):
    def test_reports_only_changed_values(self):
        old = parse.parse_text("PasswordAuthentication yes\nMaxAuthTries 6\n")
        new = parse.parse_text("PasswordAuthentication no\nMaxAuthTries 6\n")
        users = EmptyUserDatabase()
        changes = effective_difference(
            resolve(old, Context(), users), resolve(new, Context(), users)
        )
        self.assertEqual([keyword for keyword, _, _ in changes], ["passwordauthentication"])
        self.assertEqual(changes[0][1].value, "yes")
        self.assertEqual(changes[0][2].value, "no")

    def test_identical_configs_have_no_changes(self):
        text = "PasswordAuthentication no\n"
        users = EmptyUserDatabase()
        changes = effective_difference(
            resolve(parse.parse_text(text), Context(), users),
            resolve(parse.parse_text(text), Context(), users),
        )
        self.assertEqual(changes, [])


if __name__ == "__main__":
    unittest.main()
