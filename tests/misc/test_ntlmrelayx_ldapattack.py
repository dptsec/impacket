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
# Tests for ntlmrelayx LDAPAttack.validatePrivileges when an LDAP search
# returns no entries. Regression test for the IndexError crash:
#
#     user = self.client.entries[0]
#     IndexError: list index out of range
#
# These are offline unit tests: LDAPAttack is built without running its
# network __init__, and the ldap3 client is replaced with a fake whose
# search() leaves entries empty.
#
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from impacket.examples.ntlmrelayx.attacks.ldapattack import LDAPAttack


class _FakeAttr(object):
    def __init__(self, value):
        self.value = value
        self.values = [value]
        self.raw_values = [value]


class _FakeEntry(object):
    def __init__(self, dn, **attrs):
        self.entry_dn = dn
        self._attrs = {name: _FakeAttr(value) for name, value in attrs.items()}

    def __getitem__(self, name):
        return self._attrs[name]


class _FakeLDAPClient(object):
    """Returns a queued result list for each search() call, in order.

    Each queued item is the list of entries that search() should expose on
    self.entries. When the queue runs out, searches return no entries.
    """

    def __init__(self, results):
        self._results = list(results)
        self.entries = []

    def search(self, *args, **kwargs):
        self.entries = self._results.pop(0) if self._results else []
        return self.entries


def _make_attack(results):
    attack = LDAPAttack.__new__(LDAPAttack)
    attack.client = _FakeLDAPClient(results)
    return attack


class ValidatePrivilegesMissingEntriesTests(unittest.TestCase):
    """validatePrivileges must not raise IndexError when a search is empty."""

    domain_dumper = SimpleNamespace(root="DC=example,DC=test")

    def _assert_safe_result(self, result):
        self.assertIsInstance(result, tuple)
        sid, privs = result
        # The caller unpacks (userSid, privs) and immediately reads these keys.
        self.assertFalse(privs["create"])
        self.assertFalse(privs["escalateViaGroup"])
        self.assertFalse(privs["aclEscalate"])

    def test_missing_user_does_not_crash(self):
        # The sAMAccountName lookup returns nothing (the reported traceback).
        attack = _make_attack([[]])
        result = attack.validatePrivileges("ghost", self.domain_dumper)
        self._assert_safe_result(result)

    def test_missing_domain_object_does_not_crash(self):
        user = _FakeEntry("CN=bob,DC=example,DC=test",
                          objectSid="S-1-5-21-1-2-3-1104",
                          primaryGroupId=513)
        # 1: user found, 2: group membership empty, 3: domain object empty.
        attack = _make_attack([[user], [], []])
        result = attack.validatePrivileges("bob", self.domain_dumper)
        self._assert_safe_result(result)

    def test_missing_primary_group_does_not_crash(self):
        user = _FakeEntry("CN=bob,DC=example,DC=test",
                          objectSid="S-1-5-21-1-2-3-1104",
                          primaryGroupId=513)
        domain = _FakeEntry("DC=example,DC=test", objectSid="S-1-5-21-1-2-3")
        # 1: user, 2: group membership empty, 3: domain, 4: primary group empty.
        attack = _make_attack([[user], [], [domain], []])
        result = attack.validatePrivileges("bob", self.domain_dumper)
        self._assert_safe_result(result)


class RunRejectsAnonymousSessionTests(unittest.TestCase):
    """run() must not run attacks when the relayed LDAP bind is anonymous.

    The decision is driven by the LDAP "Who Am I?" authorization identity:
    empty means anonymous, a 'u:DOMAIN\\user' value means authenticated.
    """

    def _attack(self, whoami_value):
        attack = LDAPAttack.__new__(LDAPAttack)
        attack.config = SimpleNamespace(lootdir=".", interactive=False, validateprivs=True)
        attack.username = "victim"
        attack.target = None
        attack.relay_client = None
        attack.client = Mock()
        attack.client.extend.standard.who_am_i.return_value = whoami_value
        return attack

    def test_anonymous_identity_skips_attacks(self):
        attack = self._attack("")
        attack.validatePrivileges = Mock()
        with patch("impacket.examples.ntlmrelayx.attacks.ldapattack.ldapdomaindump"):
            self.assertIsNone(attack.run())
        attack.validatePrivileges.assert_not_called()

    def test_authenticated_identity_proceeds(self):
        attack = self._attack("u:CONTOSO\\victim")
        reached = RuntimeError("reached validatePrivileges")
        attack.validatePrivileges = Mock(side_effect=reached)
        with patch("impacket.examples.ntlmrelayx.attacks.ldapattack.ldapdomaindump"):
            with self.assertRaises(RuntimeError):
                attack.run()
        attack.validatePrivileges.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=1)
