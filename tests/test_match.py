from __future__ import annotations

import unittest

from gatepost.match import (
    Context,
    EmptyUserDatabase,
    MatchError,
    StaticUserDatabase,
    evaluate_block,
    evaluate_criterion,
    glob_match,
    parse_context,
    parse_criteria,
    render_context,
)
from gatepost.model import Origin

ORIGIN = Origin("test.conf", 1)


def criteria(text: str):
    return parse_criteria(text.split(), ORIGIN)


def verdict(text: str, spec: str = "") -> str:
    return evaluate_criterion(criteria(text)[0], parse_context(spec), EmptyUserDatabase())


class GlobTests(unittest.TestCase):
    def test_star(self):
        self.assertTrue(glob_match("*", "anything"))
        self.assertTrue(glob_match("b*", "backup"))
        self.assertFalse(glob_match("b*d", "bob"))

    def test_question_mark(self):
        self.assertTrue(glob_match("b?b", "bob"))
        self.assertFalse(glob_match("b?b", "boob"))

    def test_character_classes_are_literal(self):
        # OpenSSH's match_pattern supports only * and ?, unlike fnmatch.
        self.assertFalse(glob_match("[ab]ob", "bob"))
        self.assertTrue(glob_match("[ab]ob", "[ab]ob"))

    def test_case(self):
        self.assertFalse(glob_match("Bob", "bob"))
        self.assertTrue(glob_match("WEB*", "web01", ignore_case=True))


class ContextTests(unittest.TestCase):
    def test_full_spec(self):
        context = parse_context("user=bob,host=web01,addr=10.0.0.5,lport=2222")
        self.assertEqual(context.user, "bob")
        self.assertEqual(context.lport, 2222)
        self.assertEqual(render_context(context), "bob @10.0.0.5 host=web01 port=2222")

    def test_groups_can_be_given_explicitly(self):
        context = parse_context("user=bob,groups=sudo,wheel")
        self.assertEqual(sorted(context.groups or ()), ["sudo", "wheel"])

    def test_missing_equals(self):
        with self.assertRaises(MatchError):
            parse_context("bob")

    def test_unknown_key(self):
        with self.assertRaises(MatchError):
            parse_context("colour=blue")

    def test_bad_address(self):
        with self.assertRaises(MatchError):
            parse_context("addr=not-an-ip")

    def test_bad_port(self):
        with self.assertRaises(MatchError):
            parse_context("lport=ssh")

    def test_no_facts(self):
        self.assertFalse(Context().has_facts)
        self.assertEqual(Context().name, "global")


class CriterionTests(unittest.TestCase):
    def test_user_match_is_case_sensitive(self):
        self.assertEqual(verdict("User bob", "user=bob"), "yes")
        self.assertEqual(verdict("User Bob", "user=bob"), "no")

    def test_host_match_ignores_case(self):
        self.assertEqual(verdict("Host WEB01", "host=web01"), "yes")

    def test_host_falls_back_to_the_address(self):
        self.assertEqual(verdict("Host 10.0.0.0/8", "addr=10.1.2.3"), "yes")

    def test_negation_beats_a_star_that_came_first(self):
        self.assertEqual(verdict("User *,!backup", "user=backup"), "no")
        self.assertEqual(verdict("User *,!backup", "user=alice"), "yes")

    def test_negation_beats_a_star_that_came_last(self):
        self.assertEqual(verdict("User !backup,*", "user=backup"), "no")

    def test_lone_negation_matches_nothing(self):
        self.assertEqual(verdict("User !backup", "user=alice"), "no")

    def test_address_cidr(self):
        self.assertEqual(verdict("Address 10.0.0.0/8", "addr=10.9.9.9"), "yes")
        self.assertEqual(verdict("Address 10.0.0.0/8", "addr=11.0.0.1"), "no")

    def test_address_without_mask_is_a_single_host(self):
        self.assertEqual(verdict("Address 10.0.0.5", "addr=10.0.0.5"), "yes")
        self.assertEqual(verdict("Address 10.0.0.5", "addr=10.0.0.6"), "no")

    def test_address_wildcard(self):
        self.assertEqual(verdict("Address *", "addr=203.0.113.9"), "yes")

    def test_address_negation(self):
        self.assertEqual(verdict("Address *,!10.0.0.0/8", "addr=10.1.1.1"), "no")
        self.assertEqual(verdict("Address *,!10.0.0.0/8", "addr=8.8.8.8"), "yes")

    def test_ipv6(self):
        self.assertEqual(verdict("Address 2001:db8::/32", "addr=2001:db8::1"), "yes")
        self.assertEqual(verdict("Address 2001:db8::/32", "addr=10.0.0.1"), "no")

    def test_local_port(self):
        self.assertEqual(verdict("LocalPort 2222", "lport=2222"), "yes")
        self.assertEqual(verdict("LocalPort 2222", "lport=22"), "no")
        self.assertEqual(verdict("LocalPort *", "lport=22"), "yes")

    def test_group_lookup(self):
        users = StaticUserDatabase({"bob": ["wheel", "sudo"]})
        self.assertEqual(
            evaluate_criterion(criteria("Group wheel")[0], parse_context("user=bob"), users),
            "yes",
        )
        self.assertEqual(
            evaluate_criterion(criteria("Group admins")[0], parse_context("user=bob"), users),
            "no",
        )

    def test_unknown_group_is_undecided(self):
        self.assertEqual(verdict("Group wheel", "user=bob"), "unknown")

    def test_all_ignores_the_connection(self):
        self.assertEqual(verdict("All"), "yes")
        self.assertEqual(verdict("All", "user=bob"), "yes")

    def test_without_facts_only_all_applies(self):
        self.assertEqual(verdict("User *"), "no")
        self.assertEqual(verdict("Address *"), "no")
        self.assertEqual(verdict("All"), "yes")


class BlockTests(unittest.TestCase):
    def test_criteria_are_a_conjunction(self):
        line = criteria("User alice Address 10.0.0.0/8")
        self.assertEqual(
            evaluate_block(line, parse_context("user=alice,addr=10.1.1.1"), EmptyUserDatabase()),
            "yes",
        )
        self.assertEqual(
            evaluate_block(line, parse_context("user=alice,addr=8.8.8.8"), EmptyUserDatabase()),
            "no",
        )

    def test_one_no_beats_an_unknown(self):
        line = criteria("User alice Group wheel")
        users = EmptyUserDatabase()
        self.assertEqual(evaluate_block(line, parse_context("user=alice"), users), "unknown")
        self.assertEqual(evaluate_block(line, parse_context("user=bob"), users), "no")


class MatchSyntaxTests(unittest.TestCase):
    def test_bare_match(self):
        with self.assertRaises(MatchError):
            criteria("")

    def test_all_alone(self):
        self.assertEqual(criteria("All")[0].kind, "all")

    def test_all_with_another_criterion(self):
        with self.assertRaises(MatchError):
            criteria("All User bob")

    def test_all_with_a_pattern(self):
        with self.assertRaises(MatchError):
            criteria("All bob")

    def test_unknown_attribute(self):
        with self.assertRaises(MatchError):
            criteria("Colour blue")

    def test_empty_pattern_after_comma(self):
        with self.assertRaises(MatchError):
            criteria("User bob,")

    def test_empty_negation(self):
        with self.assertRaises(MatchError):
            criteria("User !")

    def test_localport_needs_a_number(self):
        with self.assertRaises(MatchError):
            criteria("LocalPort ssh")

    def test_pattern_without_a_criterion(self):
        with self.assertRaises(MatchError):
            criteria("bob")

    def test_text_is_presentable(self):
        self.assertEqual(criteria("User alice,bob")[0].text, "User alice,bob")


if __name__ == "__main__":
    unittest.main()
