from __future__ import annotations

import unittest
from pathlib import Path

from gatepost import parse
from tests.support import write_tree


class CommentTests(unittest.TestCase):
    def test_full_line_comment_is_dropped(self):
        self.assertEqual(parse.strip_comment("# Port 22"), "")

    def test_indented_comment_is_dropped(self):
        self.assertEqual(parse.strip_comment("    # note").strip(), "")

    def test_trailing_comment_needs_whitespace(self):
        config = parse.parse_text("PasswordAuthentication no # disabled\n")
        self.assertEqual(config.globals[0].value, "no")

    def test_hash_without_space_stays_in_the_value(self):
        # sshd: unsupported option "no#nospace"
        config = parse.parse_text("PasswordAuthentication no#nospace\n")
        self.assertEqual(config.globals[0].value, "no#nospace")
        self.assertEqual([d.code for d in config.diagnostics], ["bad-value"])

    def test_hash_inside_quotes_is_not_a_comment(self):
        config = parse.parse_text('ForceCommand echo "#notacomment"\n')
        self.assertEqual(config.globals[0].value, "echo #notacomment")

    def test_hash_inside_path_is_not_a_comment(self):
        config = parse.parse_text("Banner /etc/ssh/banner#1\n")
        self.assertEqual(config.globals[0].value, "/etc/ssh/banner#1")


class KeywordTests(unittest.TestCase):
    def test_keyword_and_value(self):
        config = parse.parse_text("Port 2222\n")
        directive = config.globals[0]
        self.assertEqual((directive.keyword, directive.value), ("port", "2222"))

    def test_equals_form(self):
        config = parse.parse_text("PasswordAuthentication=no\n")
        self.assertEqual(config.globals[0].value, "no")

    def test_spaced_equals_form(self):
        config = parse.parse_text("PasswordAuthentication = no\n")
        self.assertEqual(config.globals[0].value, "no")

    def test_keyword_is_case_insensitive_but_spelling_is_kept(self):
        config = parse.parse_text("passwordAUTHENTICATION no\n")
        self.assertEqual(config.globals[0].keyword, "passwordauthentication")
        self.assertEqual(config.globals[0].written, "passwordAUTHENTICATION")

    def test_tabs_separate_words(self):
        config = parse.parse_text("MaxAuthTries\t4\n")
        self.assertEqual(config.globals[0].value, "4")

    def test_quoted_value_is_unquoted(self):
        config = parse.parse_text('Banner "/etc/ssh/banner file"\n')
        self.assertEqual(config.globals[0].value, "/etc/ssh/banner file")

    def test_unbalanced_quote_is_reported(self):
        config = parse.parse_text('Banner "/etc/ssh/banner\n')
        self.assertEqual([d.code for d in config.diagnostics], ["bad-value"])

    def test_line_numbers_are_one_based(self):
        config = parse.parse_text("# heading\n\nPort 22\n")
        self.assertEqual(config.globals[0].origin.line, 3)

    def test_blank_lines_are_ignored(self):
        config = parse.parse_text("\n\n   \n\t\n")
        self.assertEqual(config.globals, [])
        self.assertEqual(config.diagnostics, [])


class ValidationTests(unittest.TestCase):
    def codes(self, text: str):
        return [diagnostic.code for diagnostic in parse.parse_text(text).diagnostics]

    def test_unknown_directive(self):
        self.assertEqual(self.codes("PermitRootLogins no\n"), ["unknown-directive"])

    def test_bad_boolean(self):
        self.assertEqual(self.codes("PermitEmptyPasswords maybe\n"), ["bad-value"])

    def test_true_is_not_a_boolean(self):
        self.assertEqual(self.codes("PasswordAuthentication true\n"), ["bad-value"])

    def test_bad_integer(self):
        self.assertEqual(self.codes("MaxAuthTries two\n"), ["bad-value"])

    def test_bad_time(self):
        self.assertEqual(self.codes("LoginGraceTime soon\n"), ["bad-value"])

    def test_bad_enum(self):
        self.assertEqual(self.codes("PermitRootLogin maybe\n"), ["bad-value"])

    def test_enum_is_case_insensitive(self):
        self.assertEqual(self.codes("LogLevel info\n"), [])

    def test_missing_argument(self):
        self.assertEqual(self.codes("PasswordAuthentication\n"), ["missing-argument"])

    def test_port_inside_match_is_rejected(self):
        text = "Match User bob\n    Port 2222\n"
        self.assertEqual(self.codes(text), ["directive-not-in-match"])

    def test_usepam_inside_match_is_rejected(self):
        text = "Match User bob\n    UsePAM yes\n"
        self.assertEqual(self.codes(text), ["directive-not-in-match"])

    def test_permitrootlogin_inside_match_is_allowed(self):
        text = "Match User bob\n    PermitRootLogin no\n"
        self.assertEqual(self.codes(text), [])

    def test_include_inside_match_is_allowed(self):
        text = "Match User bob\n    Include /nonexistent/*.conf\n"
        self.assertEqual(self.codes(text), [])

    def test_bad_address_is_reported_but_not_rejected(self):
        text = "Match Address 10.0.0.999/8\n    PasswordAuthentication no\n"
        config = parse.parse_text(text)
        self.assertEqual([d.code for d in config.diagnostics], ["bad-address"])
        self.assertEqual(len(config.blocks), 1)


class MatchParsingTests(unittest.TestCase):
    def test_bare_match(self):
        self.assertEqual([d.code for d in parse.parse_text("Match\n").diagnostics], ["match-error"])

    def test_all_cannot_be_combined(self):
        text = "Match All User bob\n    PasswordAuthentication no\n"
        self.assertEqual([d.code for d in parse.parse_text(text).diagnostics], ["match-error"])

    def test_unknown_attribute(self):
        text = "Match Colour blue\n    PasswordAuthentication no\n"
        self.assertEqual([d.code for d in parse.parse_text(text).diagnostics], ["match-error"])

    def test_criteria_and_patterns(self):
        config = parse.parse_text("Match User alice,bob LocalPort 2222\n")
        block = config.blocks[0]
        self.assertEqual([c.kind for c in block.criteria], ["user", "localport"])
        self.assertEqual([p.text for p in block.criteria[0].patterns], ["alice", "bob"])
        self.assertTrue(block.criteria[0].patterns[0].negated is False)

    def test_negated_pattern(self):
        config = parse.parse_text("Match User *,!backup\n")
        patterns = config.blocks[0].criteria[0].patterns
        self.assertEqual([(p.text, p.negated) for p in patterns], [("*", False), ("backup", True)])

    def test_directives_belong_to_the_block(self):
        text = "Port 22\nMatch User bob\n    MaxAuthTries 2\n    MaxSessions 3\n"
        config = parse.parse_text(text)
        self.assertEqual([d.keyword for d in config.globals], ["port"])
        self.assertEqual(
            [d.keyword for d in config.blocks[0].directives], ["maxauthtries", "maxsessions"]
        )
        self.assertEqual(config.blocks[0].directives[0].block, 0)
        self.assertIsNone(config.globals[0].block)


class IncludeTests(unittest.TestCase):
    def build(self, files):
        root = write_tree(files)
        return root

    def main_config(self, root: Path, text: str) -> Path:
        path = root / "main.conf"
        path.write_text(text.format(base=root), encoding="utf-8")
        return path

    def test_absolute_include_is_expanded_in_place(self):
        root = self.build({"conf.d/10-x.conf": "MaxAuthTries 3\n"})
        path = self.main_config(root, "PasswordAuthentication no\nInclude {base}/conf.d/*.conf\n")
        config = parse.load(str(path))
        self.assertEqual(
            [d.keyword for d in config.globals], ["passwordauthentication", "maxauthtries"]
        )
        self.assertEqual(len(config.includes), 1)

    def test_glob_matches_are_read_in_lexical_order(self):
        root = self.build(
            {
                "etc/ssh/conf.d/20-b.conf": "MaxSessions 3\n",
                "etc/ssh/conf.d/10-a.conf": "MaxAuthTries 2\n",
            }
        )
        self.main_config(root, "Include conf.d/*.conf\n")
        config = parse.load("/main.conf", root=root)
        self.assertEqual([d.keyword for d in config.globals], ["maxauthtries", "maxsessions"])

    def test_relative_include_is_anchored_at_etc_ssh(self):
        root = self.build({"etc/ssh/drop-in.conf": "MaxAuthTries 2\n"})
        self.main_config(root, "Include drop-in.conf\n")
        config = parse.load("/main.conf", root=root)
        self.assertEqual([d.keyword for d in config.globals], ["maxauthtries"])
        self.assertEqual(config.globals[0].origin.path, "/etc/ssh/drop-in.conf")

    def test_relative_include_does_not_resolve_against_the_config_directory(self):
        root = self.build(
            {"etc/ssh/rel.conf": "MaxAuthTries 2\n", "other/rel.conf": "MaxAuthTries 9\n"}
        )
        self.main_config(root, "Include rel.conf\n")
        config = parse.load("/main.conf", root=root)
        self.assertEqual(config.globals[0].value, "2")

    def test_missing_include_without_wildcard_is_reported(self):
        root = self.build({})
        self.main_config(root, "Include /nope/missing.conf\n")
        config = parse.load("/main.conf", root=root)
        self.assertEqual([d.code for d in config.diagnostics], ["include-missing"])

    def test_glob_matching_nothing_is_silent(self):
        root = self.build({})
        self.main_config(root, "Include /nope/*.conf\n")
        config = parse.load("/main.conf", root=root)
        self.assertEqual(config.diagnostics, [])

    def test_include_loop_is_reported(self):
        root = self.build(
            {
                "etc/ssh/a.conf": "Include b.conf\n",
                "etc/ssh/b.conf": "Include a.conf\n",
            }
        )
        config = parse.load("/etc/ssh/a.conf", root=root)
        self.assertEqual([d.code for d in config.diagnostics], ["include-cycle"])

    def test_unreadable_top_level_file(self):
        with self.assertRaises(parse.ParseError):
            parse.load("/nonexistent/sshd_config")

    def test_missing_config_under_root_names_the_resolved_path(self):
        # The logical path exists on the host; the message has to say where it looked.
        with self.assertRaises(parse.ParseError) as raised:
            parse.load("/etc/ssh/sshd_config", root=Path("/nonexistent-root"))
        self.assertIn("/nonexistent-root/etc/ssh/sshd_config", str(raised.exception))


class AccumulateTests(unittest.TestCase):
    def test_listen_address_keeps_every_occurrence(self):
        config = parse.parse_text("ListenAddress 10.0.0.1\nListenAddress 10.0.0.2\n")
        self.assertEqual(len(config.globals), 2)

    def test_host_key_keeps_every_occurrence(self):
        config = parse.parse_text("HostKey /a\nHostKey /b\n")
        self.assertEqual(len(config.globals), 2)


if __name__ == "__main__":
    unittest.main()
