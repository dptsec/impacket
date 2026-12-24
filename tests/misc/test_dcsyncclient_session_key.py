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
from unittest import mock

from impacket import ntlm
from impacket.examples.ntlmrelayx.clients import dcsyncclient
from impacket.spnego import SPNEGO_NegTokenResp


def _build_auth_blob(flags, session_key_bytes):
    av = ntlm.AV_PAIRS()
    av[ntlm.NTLMSSP_AV_HOSTNAME] = 'DC01'.encode('utf-16le')
    # 44-byte NTLMv2 header prefix before AV_PAIRS
    nt_resp = b'\x01' * 44 + av.getData()

    auth = ntlm.NTLMAuthChallengeResponse()
    auth['flags'] = flags
    auth['domain_name'] = 'CORP'.encode('utf-16le')
    auth['user_name'] = 'alice'.encode('utf-16le')
    auth['host_name'] = 'WS01'.encode('utf-16le')
    auth['lanman'] = b'\x00' * 24
    auth['ntlm'] = nt_resp
    auth['session_key'] = session_key_bytes

    spnego = SPNEGO_NegTokenResp()
    spnego['ResponseToken'] = auth.getData()
    return spnego.getData()


class DCSyncClientSessionKeyTests(unittest.TestCase):
    def _run_netlogon_session_key(self, flags, session_key_bytes, user_session_key):
        client = dcsyncclient.DCSYNCRelayClient.__new__(dcsyncclient.DCSYNCRelayClient)
        client.target = SimpleNamespace(netloc='dc01.corp.local')
        client.session = SimpleNamespace()

        fake_dce = mock.Mock()
        fake_dce.request.return_value = {
            'ValidationInformation': {
                'ValidationSam4': {
                    'UserSessionKey': user_session_key,
                }
            }
        }
        fake_transport = mock.Mock()
        fake_transport.get_dce_rpc.return_value = fake_dce

        blob = _build_auth_blob(flags, session_key_bytes)

        with mock.patch.object(dcsyncclient.epm, 'hept_map', return_value='ncacn_ip_tcp:127.0.0.1[1234]'), \
             mock.patch.object(dcsyncclient.transport, 'DCERPCTransportFactory', return_value=fake_transport), \
             mock.patch.object(dcsyncclient.nrpc, 'hNetrServerReqChallenge', return_value={'ServerChallenge': b'\x11' * 8}), \
             mock.patch.object(dcsyncclient.nrpc, 'hNetrServerAuthenticate3', return_value={}):
            with warnings.catch_warnings():
                warnings.simplefilter('error', BytesWarning)
                return client.netlogonSessionKey(b'\x22' * 8, blob)

    def test_empty_session_key_uses_user_session_key_without_bytes_warning(self):
        user_session_key = b'\x42' * 16
        flags = ntlm.NTLMSSP_NEGOTIATE_NTLM | ntlm.NTLMSSP_NEGOTIATE_UNICODE
        signing_key = self._run_netlogon_session_key(flags, b'', user_session_key)
        self.assertEqual(signing_key, user_session_key)

    def test_non_empty_session_key_decrypts_exported_session_key(self):
        user_session_key = b'\x42' * 16
        exported_key = b'\x99' * 16
        encrypted_session_key = ntlm.generateEncryptedSessionKey(user_session_key, exported_key)
        flags = (
            ntlm.NTLMSSP_NEGOTIATE_NTLM
            | ntlm.NTLMSSP_NEGOTIATE_UNICODE
            | ntlm.NTLMSSP_NEGOTIATE_KEY_EXCH
            | ntlm.NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
            | ntlm.NTLMSSP_NEGOTIATE_128
        )
        signing_key = self._run_netlogon_session_key(flags, encrypted_session_key, user_session_key)
        self.assertEqual(signing_key, exported_key)


if __name__ == '__main__':
    unittest.main(verbosity=1)
