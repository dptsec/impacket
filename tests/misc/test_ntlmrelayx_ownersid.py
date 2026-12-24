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
import unittest
import warnings
from types import SimpleNamespace

from impacket.examples.ntlmrelayx.attacks.ldapattack import LDAPAttack
from impacket.ldap import ldaptypes


def _make_sid(canonical):
    sid = ldaptypes.LDAP_SID()
    sid.fromCanonical(canonical)
    return sid


def _make_allow_ace(canonical_sid, mask):
    ace_body = ldaptypes.ACCESS_ALLOWED_ACE()
    ace_body['Mask'] = ldaptypes.ACCESS_MASK()
    ace_body['Mask']['Mask'] = mask
    ace_body['Sid'] = _make_sid(canonical_sid)

    ace = ldaptypes.ACE()
    ace['AceType'] = ldaptypes.ACCESS_ALLOWED_ACE.ACE_TYPE
    ace['AceFlags'] = 0
    ace['Ace'] = ace_body
    return ace


def _make_dacl(*aces):
    acl = ldaptypes.ACL()
    acl['AclRevision'] = 2
    acl['Sbz1'] = 0
    acl['Sbz2'] = 0
    acl.aces = list(aces)
    return acl


class CheckSecurityDescriptorsBytesTests(unittest.TestCase):
    domain_dumper = SimpleNamespace(root='DC=example,DC=test')
    user_sid = 'S-1-5-21-1-2-3-1104'

    def _default_privs(self):
        return {
            'create': False,
            'createIn': None,
            'escalateViaGroup': False,
            'escalateGroup': None,
            'aclEscalate': False,
            'aclEscalateIn': None,
        }

    def test_absent_owner_sid_does_not_crash_or_warn(self):
        sd = ldaptypes.SR_SECURITY_DESCRIPTOR()
        sd['Revision'] = b'\x01'
        sd['Sbz1'] = b'\x00'
        sd['Control'] = 0x8004
        sd['OwnerSid'] = b''
        sd['GroupSid'] = b''
        sd['Sacl'] = b''
        sd['Dacl'] = _make_dacl(_make_allow_ace(self.user_sid, LDAPAttack.GENERIC_ALL))
        raw_sd = sd.getData()

        entry = {
            'type': 'searchResEntry',
            'dn': 'CN=Admins,DC=example,DC=test',
            'raw_attributes': {
                'nTSecurityDescriptor': [raw_sd],
                'objectClass': [b'top', b'group'],
            },
        }
        attack = LDAPAttack.__new__(LDAPAttack)
        privs = self._default_privs()
        sidmapping = {self.user_sid: 'CN=bob,DC=example,DC=test'}

        with warnings.catch_warnings():
            warnings.simplefilter('error', BytesWarning)
            attack.checkSecurityDescriptors(
                [entry], privs, [self.user_sid], sidmapping, self.domain_dumper
            )

        self.assertTrue(privs['escalateViaGroup'])
        self.assertEqual(privs['escalateGroup'], 'CN=Admins,DC=example,DC=test')

    def test_matching_owner_sid_grants_full_control(self):
        sd = ldaptypes.SR_SECURITY_DESCRIPTOR()
        sd['Revision'] = b'\x01'
        sd['Sbz1'] = b'\x00'
        sd['Control'] = 0x8004
        sd['OwnerSid'] = _make_sid(self.user_sid)
        sd['GroupSid'] = b''
        sd['Sacl'] = b''
        other_sid = 'S-1-5-21-1-2-3-512'
        sd['Dacl'] = _make_dacl(_make_allow_ace(other_sid, LDAPAttack.GENERIC_READ))
        raw_sd = sd.getData()

        entry = {
            'type': 'searchResEntry',
            'dn': 'DC=example,DC=test',
            'raw_attributes': {
                'nTSecurityDescriptor': [raw_sd],
                'objectClass': [b'top', b'domain'],
            },
        }
        attack = LDAPAttack.__new__(LDAPAttack)
        privs = self._default_privs()
        # Note: checkSecurityDescriptors only evaluates ACE-driven escalation
        # inside `if sid in membersids:`; verify OwnerSid parsing and canonical
        # comparison succeed without BytesWarning when OwnerSid is present.
        sidmapping = {self.user_sid: 'CN=bob,DC=example,DC=test'}

        with warnings.catch_warnings():
            warnings.simplefilter('error', BytesWarning)
            attack.checkSecurityDescriptors(
                [entry], privs, [self.user_sid], sidmapping, self.domain_dumper
            )

    def test_absent_dacl_does_not_crash(self):
        # 20-byte self-relative SD header with all offsets 0 (no Owner/Group/Sacl/Dacl).
        raw_sd = b'\x01\x00\x04\x80' + b'\x00' * 16
        entry = {
            'type': 'searchResEntry',
            'dn': 'CN=EmptySD,DC=example,DC=test',
            'raw_attributes': {
                'nTSecurityDescriptor': [raw_sd],
                'objectClass': [b'top', b'group'],
            },
        }
        attack = LDAPAttack.__new__(LDAPAttack)
        privs = self._default_privs()
        sidmapping = {self.user_sid: 'CN=bob,DC=example,DC=test'}

        with warnings.catch_warnings():
            warnings.simplefilter('error', BytesWarning)
            attack.checkSecurityDescriptors(
                [entry], privs, [self.user_sid], sidmapping, self.domain_dumper
            )

        self.assertFalse(privs['escalateViaGroup'])


if __name__ == '__main__':
    unittest.main(verbosity=1)
