#!/usr/bin/env python
# Impacket - Collection of Python classes for working with network protocols.
#
# Copyright Fortra, LLC and its affiliated companies
#
# All rights reserved.
#
# This software is provided under a slightly modified version
# of the Apache Software License. See the accompanying LICENSE file
# for more information.
#
# Description:
#   Offline tests for the ntlmrelayx relay-user allowlist (--relay-user /
#   --relay-users-file). Only the config parsing and matching are exercised here;
#   the per-server drop is wired against a live DC.
#
import os
import tempfile
import unittest

from impacket.examples.ntlmrelayx.utils.config import NTLMRelayxConfig, _parse_user_filter_entry


class ParseUserFilterEntryTests(unittest.TestCase):
    def test_bare_username_is_domainless(self):
        self.assertEqual(_parse_user_filter_entry('administrator'), (None, 'ADMINISTRATOR'))

    def test_forward_slash_keeps_the_domain(self):
        self.assertEqual(_parse_user_filter_entry('CORP/alice'), ('CORP', 'ALICE'))

    def test_backslash_keeps_the_domain(self):
        self.assertEqual(_parse_user_filter_entry('CORP\\bob'), ('CORP', 'BOB'))

    def test_upn_splits_on_the_last_at(self):
        self.assertEqual(_parse_user_filter_entry('carol@corp.local'), ('CORP.LOCAL', 'CAROL'))

    def test_machine_account_username_is_kept(self):
        self.assertEqual(_parse_user_filter_entry('WS01$'), (None, 'WS01$'))

    def test_empty_domain_part_is_treated_as_domainless(self):
        self.assertEqual(_parse_user_filter_entry('/dave'), (None, 'DAVE'))
        self.assertEqual(_parse_user_filter_entry('dave@'), (None, 'DAVE'))

    def test_blank_and_comment_entries_are_ignored(self):
        self.assertIsNone(_parse_user_filter_entry('   '))
        self.assertIsNone(_parse_user_filter_entry('# a comment'))
        self.assertIsNone(_parse_user_filter_entry('CORP/'))


class UserFilterConfigTests(unittest.TestCase):
    def test_no_filter_by_default_allows_everyone(self):
        config = NTLMRelayxConfig()

        self.assertIsNone(config.allowedUsers)
        self.assertTrue(config.isUserAllowed('CORP/ADMINISTRATOR'))

    def test_neither_option_set_leaves_filter_off(self):
        config = NTLMRelayxConfig()
        config.setUserFilter(None, None)

        self.assertIsNone(config.allowedUsers)
        self.assertTrue(config.isUserAllowed('CORP/ANYONE'))

    def test_only_blank_and_comment_entries_leave_filter_off(self):
        config = NTLMRelayxConfig()
        config.setUserFilter(['   ', '# nothing'], None)

        self.assertIsNone(config.allowedUsers)

    def test_domainless_entry_matches_any_domain(self):
        config = NTLMRelayxConfig()
        config.setUserFilter(['administrator'], None)

        self.assertTrue(config.isUserAllowed('CORP/ADMINISTRATOR'))
        self.assertTrue(config.isUserAllowed('OTHER/ADMINISTRATOR'))
        self.assertTrue(config.isUserAllowed('/ADMINISTRATOR'))
        self.assertFalse(config.isUserAllowed('CORP/ALICE'))

    def test_domain_qualified_entry_requires_both(self):
        config = NTLMRelayxConfig()
        config.setUserFilter(['CORP/alice'], None)

        self.assertTrue(config.isUserAllowed('CORP/ALICE'))
        self.assertFalse(config.isUserAllowed('OTHER/ALICE'))
        self.assertFalse(config.isUserAllowed('CORP/BOB'))

    def test_matching_is_case_insensitive(self):
        config = NTLMRelayxConfig()
        config.setUserFilter(['Corp/Alice'], None)

        self.assertTrue(config.isUserAllowed('CORP/ALICE'))

    def test_repeated_option_and_comma_separation(self):
        config = NTLMRelayxConfig()
        config.setUserFilter(['alice,bob', 'corp/carol'], None)

        self.assertEqual(config.allowedUsers,
                         [(None, 'ALICE'), (None, 'BOB'), ('CORP', 'CAROL')])

    def test_duplicate_entries_are_collapsed(self):
        config = NTLMRelayxConfig()
        config.setUserFilter(['alice', 'ALICE', 'corp\\alice'], None)

        self.assertEqual(config.allowedUsers, [(None, 'ALICE'), ('CORP', 'ALICE')])

    def test_file_entries_with_comments_and_blanks(self):
        fd, path = tempfile.mkstemp()
        try:
            with os.fdopen(fd, 'w') as f:
                f.write('# allowed relay users\n')
                f.write('CORP/svc_backup\n')
                f.write('\n')
                f.write('helpdesk\n')
            config = NTLMRelayxConfig()
            config.setUserFilter(None, path)
        finally:
            os.remove(path)

        self.assertEqual(config.allowedUsers, [('CORP', 'SVC_BACKUP'), (None, 'HELPDESK')])
        self.assertTrue(config.isUserAllowed('CORP/SVC_BACKUP'))
        self.assertTrue(config.isUserAllowed('ANY/HELPDESK'))
        self.assertFalse(config.isUserAllowed('CORP/ADMINISTRATOR'))

    def test_option_and_file_combine(self):
        fd, path = tempfile.mkstemp()
        try:
            with os.fdopen(fd, 'w') as f:
                f.write('corp/fromfile\n')
            config = NTLMRelayxConfig()
            config.setUserFilter(['fromflag'], path)
        finally:
            os.remove(path)

        self.assertTrue(config.isUserAllowed('ANY/FROMFLAG'))
        self.assertTrue(config.isUserAllowed('CORP/FROMFILE'))
        self.assertFalse(config.isUserAllowed('CORP/SOMEONEELSE'))


if __name__ == '__main__':
    unittest.main(verbosity=1)
