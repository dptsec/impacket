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
from unittest import mock

from impacket import crypto, ntlm
from impacket.dcerpc.v5 import samr
from impacket.examples.ntlmrelayx.clients.smbrelayclient import SMBRelayClient
from impacket.nt_errors import STATUS_ACCESS_DENIED
from impacket.smb import (
    SMB,
    SMBCommand,
    SMBNTTransaction_Parameters,
    SMBSessionSetupAndX_Data,
)


class SamrSmbBytesBoundariesTests(unittest.TestCase):
    def test_samr_change_password_helpers_accept_empty_bytes_hashes(self):
        dce = mock.Mock()
        dce.request.side_effect = lambda req: req
        transport = dce.get_rpc_transport.return_value
        transport.get_smb_connection.return_value.getSessionKey.return_value = b'\x55' * 16

        handle = b'\x00' * 20
        old_pw = 'OldPass123!'
        new_pw = 'NewPass456!'

        with warnings.catch_warnings():
            warnings.simplefilter('error', BytesWarning)

            req1 = samr.hSamrChangePasswordUser(
                dce, handle, old_pw, new_pw,
                oldPwdHashNT=b'', newPwdHashLM=b'', newPwdHashNT=b''
            )
            req2 = samr.hSamrUnicodeChangePasswordUser2(
                dce, '\x00', 'alice', old_pw, new_pw,
                oldPwdHashLM=b'', oldPwdHashNT=b''
            )
            # Also verify LM-only hash (`-hashes LMHASH:`) where oldPwdHashNT is b''
            req2_lm_only = samr.hSamrUnicodeChangePasswordUser2(
                dce, '\x00', 'alice', old_pw, new_pw,
                oldPwdHashLM=ntlm.LMOWFv1(old_pw), oldPwdHashNT=b''
            )
            req3 = samr.hSamrSetNTInternal1(
                dce, handle, new_pw, hashNT=b''
            )

        expected_old_nt = ntlm.NTOWFv1(old_pw)
        expected_new_nt = ntlm.NTOWFv1(new_pw)
        self.assertEqual(
            req1['OldNtEncryptedWithNewNt'],
            crypto.SamEncryptNTLMHash(expected_old_nt, expected_new_nt),
        )
        self.assertEqual(
            req2['OldNtOwfPasswordEncryptedWithNewNt'],
            crypto.SamEncryptNTLMHash(expected_old_nt, expected_new_nt),
        )
        self.assertEqual(
            req2_lm_only['OldNtOwfPasswordEncryptedWithNewNt'],
            crypto.SamEncryptNTLMHash(expected_old_nt, expected_new_nt),
        )
        self.assertEqual(
            req3['Buffer']['Internal1']['EncryptedNtOwfPassword'],
            crypto.SamEncryptNTLMHash(expected_new_nt, b'\x55' * 16),
        )

    def test_smb_send_nt_trans_handles_empty_str_empty_bytes_and_zero_setup(self):
        smb_obj = SMB.__new__(SMB)
        smb_obj._dialects_parameters = {'MaxBufferSize': 16644}
        sent_packets = []
        smb_obj.sendSMB = lambda pkt: sent_packets.append(pkt.getData())

        with warnings.catch_warnings():
            warnings.simplefilter('error', BytesWarning)
            smb_obj.send_nt_trans(1, subcommand=0x0006, max_param_count=4, setup='', param=b'ABCD', data=b'')
            smb_obj.send_nt_trans(1, subcommand=0x0006, max_param_count=4, setup=b'', param=b'ABCD', data=b'')
            smb_obj.send_nt_trans(1, subcommand=0x0006, max_param_count=4, setup=0, param=b'ABCD', data=b'')

        self.assertEqual(sent_packets[0], sent_packets[1])

        # Verify setup=0 actually packed a 1-word (2-byte) setup of 0x0000
        from impacket.smb import NewSMBPacket
        pkt_zero = NewSMBPacket(data=sent_packets[2])
        cmd_zero = SMBCommand(pkt_zero['Data'][0])
        params_zero = SMBNTTransaction_Parameters(cmd_zero['Parameters'])
        self.assertEqual(params_zero['SetupCount'], 1)
        self.assertEqual(params_zero['Setup'], b'\x00\x00')

    def test_smb_login_standard_handles_empty_bytes_hashes(self):
        smb_obj = SMB.__new__(SMB)
        smb_obj._SMB__flags2 = 0
        smb_obj._dialects_parameters = {
            'ChallengeLength': 8,
            'MaxBufferSize': 16644,
            'Capabilities': 0,
            'SessionKey': 0,
        }
        smb_obj._dialects_data = {'Challenge': b'\x11\x22\x33\x44\x55\x66\x77\x88'}
        smb_obj._SignatureRequired = False
        smb_obj._SignSequenceNumber = 0
        smb_obj._SignatureEnabled = False

        sent = []
        smb_obj.sendSMB = lambda pkt: sent.append(pkt)
        resp_pkt = mock.Mock()
        resp_pkt.isValidAnswer.return_value = False
        smb_obj.recvSMB = mock.Mock(return_value=resp_pkt)

        with warnings.catch_warnings():
            warnings.simplefilter('error', BytesWarning)
            # Both hashes empty bytes + password -> should fall back to computing hashes from password
            with self.assertRaisesRegex(Exception, 'Could not login successfully'):
                smb_obj.login('alice', 'Secret123!', 'CORP', lmhash=b'', nthash=b'')
            # NT-only bytes hash (`lmhash=b''`) -> should not crash expand_DES_key on empty lmhash
            with self.assertRaisesRegex(Exception, 'Could not login successfully'):
                smb_obj.login('alice', '', 'CORP', lmhash=b'', nthash=ntlm.compute_nthash('Secret123!'))

        self.assertEqual(len(sent), 2)

    def test_smbrelayclient_standard_security_auth_rejects_unicode_anonymous_account(self):
        unicode_data = SMBSessionSetupAndX_Data(flags=SMB.FLAGS2_UNICODE)
        unicode_data['AnsiPwd'] = b''
        unicode_data['UnicodePwd'] = b''
        unicode_data['Account'] = b''
        unicode_data['PrimaryDomain'] = b''
        unicode_data['NativeOS'] = b''
        unicode_data['NativeLanMan'] = b''
        raw = unicode_data.getData()

        parsed = SMBSessionSetupAndX_Data(flags=SMB.FLAGS2_UNICODE)
        parsed['AnsiPwdLength'] = 0
        parsed['UnicodePwdLength'] = 0
        parsed.fromString(raw)
        # Parsed Unicode empty string field is b'', not ''
        self.assertEqual(parsed['Account'], b'')

        client = SMBRelayClient.__new__(SMBRelayClient)
        v1client = mock.Mock()
        v1client.get_flags.return_value = (0, SMB.FLAGS2_UNICODE | SMB.FLAGS2_EXTENDED_SECURITY)
        client.session = mock.Mock()
        client.session.getSMBServer.return_value = v1client

        with warnings.catch_warnings():
            warnings.simplefilter('error', BytesWarning)
            resp, status = client.sendStandardSecurityAuth(parsed)

        self.assertIsNone(resp)
        self.assertEqual(status, STATUS_ACCESS_DENIED)
        v1client.sendSMB.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=1)
