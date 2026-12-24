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

from impacket import http, ntlm


class NTLMEmptyBytesHashTests(unittest.TestCase):
    def setUp(self):
        self._orig_test_case = ntlm.TEST_CASE
        ntlm.TEST_CASE = True

    def tearDown(self):
        ntlm.TEST_CASE = self._orig_test_case

    def test_owf_helpers_treat_empty_bytes_as_missing_hash(self):
        with warnings.catch_warnings():
            warnings.simplefilter('error', BytesWarning)
            self.assertEqual(
                ntlm.LMOWFv1('Password', lmhash=b'', nthash=b'\x11' * 16),
                ntlm.compute_lmhash('Password'),
            )
            self.assertEqual(
                ntlm.NTOWFv1('Password', lmhash=b'\x11' * 16, nthash=b''),
                ntlm.compute_nthash('Password'),
            )
            self.assertEqual(
                ntlm.NTOWFv2('User', 'Password', 'Domain', hash=b''),
                ntlm.NTOWFv2('User', 'Password', 'Domain', hash=''),
            )

    def test_ntlmv1_with_empty_bytes_lmhash_derives_valid_lm_response(self):
        # Simulates `-hashes :NTHASH` after `unhexlify('') -> b''`.
        nthash = ntlm.compute_nthash('Password')
        flags = (
            ntlm.NTLMSSP_NEGOTIATE_NTLM
            | ntlm.NTLMSSP_NEGOTIATE_UNICODE
            | ntlm.NTLMSSP_NEGOTIATE_KEY_EXCH
        )
        with warnings.catch_warnings():
            warnings.simplefilter('error', BytesWarning)
            nt_resp, lm_resp, session_key = ntlm.computeResponseNTLMv1(
                flags, b'\x01' * 8, b'\x02' * 8, b'', 'Domain', 'User', '',
                lmhash=b'', nthash=nthash, use_ntlmv2=False,
            )
        self.assertEqual(len(lm_resp), 24)
        self.assertEqual(len(nt_resp), 24)
        self.assertEqual(len(session_key), 16)

    def test_anonymous_type3_with_empty_bytes_hashes_zeros_key_exchange_key(self):
        type1 = ntlm.getNTLMSSPType1()
        chall = ntlm.NTLMAuthChallenge()
        chall['flags'] = (
            ntlm.NTLMSSP_NEGOTIATE_NTLM
            | ntlm.NTLMSSP_NEGOTIATE_UNICODE
            | ntlm.NTLMSSP_NEGOTIATE_TARGET_INFO
        )
        chall['domain_name'] = b''
        chall['domain_offset'] = 48
        chall['challenge'] = b'\x11' * 8
        chall['Version'] = b''
        chall['TargetInfoFields'] = b'\x00' * 4
        chall['TargetInfoFields_offset'] = 48
        with warnings.catch_warnings():
            warnings.simplefilter('error', BytesWarning)
            _, exported_key = ntlm.getNTLMSSPType3(
                type1, chall.getData(), '', '', '', lmhash=b'', nthash=b''
            )
        self.assertEqual(exported_key, b'\x00' * 16)

    def test_signkey_and_sealkey_accept_bytes_and_str_modes(self):
        flags = ntlm.NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY | ntlm.NTLMSSP_NEGOTIATE_128
        session_key = b'\x55' * 16
        with warnings.catch_warnings():
            warnings.simplefilter('error', BytesWarning)
            self.assertEqual(
                ntlm.SIGNKEY(flags, session_key, b'Client'),
                ntlm.SIGNKEY(flags, session_key, 'Client'),
            )
            self.assertEqual(
                ntlm.SIGNKEY(flags, session_key, b'Server'),
                ntlm.SIGNKEY(flags, session_key, 'Server'),
            )
            self.assertEqual(
                ntlm.SEALKEY(flags, session_key, b'Client'),
                ntlm.SEALKEY(flags, session_key, 'Client'),
            )
            self.assertEqual(
                ntlm.SEALKEY(flags, session_key, b'Server'),
                ntlm.SEALKEY(flags, session_key, 'Server'),
            )

    def test_http_basic_auth_allows_empty_bytes_hashes(self):
        provider = http.HTTPClientSecurityProvider(http.AUTH_BASIC)
        with warnings.catch_warnings():
            warnings.simplefilter('error', BytesWarning)
            provider.set_credentials('alice', 'secret', 'CORP', lmhash=b'', nthash=b'', aesKey=b'')
            headers, _ = provider.get_auth_headers_basic(None, 'GET', '/', {})
        self.assertIn('Authorization', headers)
        self.assertTrue(headers['Authorization'].startswith('Basic '))


if __name__ == '__main__':
    unittest.main(verbosity=1)
