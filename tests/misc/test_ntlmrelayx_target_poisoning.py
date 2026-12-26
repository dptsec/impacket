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
#   Offline regression tests for the ntlmrelayx target-list poisoning bug. A policy
#   drop -- a relay-user allowlist miss (--relay-user) or a refused anonymous auth --
#   must NOT register the target as a failed attack. Otherwise TargetsProcessor records
#   the host in failedAttacks and, when generalCandidates refills, strips the username
#   and excludes the bare host, so a subsequent *allowed* user is silently skipped with
#   "no more targets left". These tests drive the real SMB2 SmbSessionSetup handler.
#
import unittest
from unittest.mock import Mock

from impacket import ntlm, smb3
from impacket.nt_errors import STATUS_SUCCESS, STATUS_ACCESS_DENIED, STATUS_LOGON_FAILURE
from impacket.examples.ntlmrelayx.servers.smbrelayserver import SMBRelayServer
from impacket.examples.ntlmrelayx.utils.config import NTLMRelayxConfig
from impacket.examples.ntlmrelayx.utils.targetsutils import TargetsProcessor


def _auth_blob(user_name, domain_name=b""):
    """A raw NTLM AUTHENTICATE (type 3) message carrying the given identity."""
    msg = ntlm.NTLMAuthChallengeResponse()
    msg["flags"] = ntlm.NTLMSSP_NEGOTIATE_UNICODE
    msg["user_name"] = user_name
    msg["domain_name"] = domain_name
    return msg.getData()


def _session_setup_packet(auth_blob):
    # Raw NTLMSSP (no SPNEGO wrapper) is the simplest input the handler accepts.
    ss = smb3.SMB2SessionSetup()
    ss["Buffer"] = auth_blob
    ss["SecurityBufferLength"] = len(auth_blob)
    return {"Data": ss.getData()}


def _config(allowed):
    config = NTLMRelayxConfig()
    config.setUserFilter(allowed, None)
    return config


def _make_server(targetprocessor, target, config):
    srv = SMBRelayServer.__new__(SMBRelayServer)
    srv.target = target
    srv.targetprocessor = targetprocessor
    srv.config = config
    srv.server = Mock()
    srv.server.getDumpHashes.return_value = False
    srv.server.getJTRdumpPath.return_value = ""
    srv.authUser = None
    return srv


def _run_session_setup(srv, auth_blob, client=None):
    connData = {
        "relayToHost": True,
        "ClientIP": "10.0.0.99",
        "SMBClient": client or Mock(),
        "CHALLENGE_MESSAGE": {"challenge": b"A" * 8},
        "Uid": 1234,
    }
    smbServer = Mock()
    smbServer.getConnectionData.return_value = connData
    return srv.SmbSessionSetup("conn1", smbServer, _session_setup_packet(auth_blob))


class Smb2PolicyDropTargetPoisoningTests(unittest.TestCase):
    def test_disallowed_user_does_not_poison_target(self):
        tp = TargetsProcessor(singleTarget="smb://10.0.0.10")
        target = tp.getTarget()  # the in-flight connection already claimed this target
        srv = _make_server(tp, target, _config(["alloweduser"]))

        _, _, errorCode = _run_session_setup(
            srv, _auth_blob("victim".encode("utf-16le"), "CORP".encode("utf-16le")))

        self.assertEqual(errorCode, STATUS_ACCESS_DENIED)
        self.assertEqual(tp.failedAttacks, [])
        # A later allowed user must still be offered the host.
        self.assertIsNotNone(tp.getTarget(identity="CORP/ALLOWEDUSER"))

    def test_anonymous_auth_does_not_poison_target(self):
        tp = TargetsProcessor(singleTarget="smb://10.0.0.10")
        target = tp.getTarget()
        srv = _make_server(tp, target, _config(None))  # no filter -> everyone allowed

        _, _, errorCode = _run_session_setup(srv, _auth_blob(b""))  # anonymous

        self.assertEqual(errorCode, STATUS_ACCESS_DENIED)
        self.assertEqual(tp.failedAttacks, [])
        self.assertIsNotNone(tp.getTarget(identity="CORP/SOMEONE"))

    def test_genuine_auth_failure_still_registers_target(self):
        # An allowed user whose relay actually fails MUST still be recorded as a failed
        # attack -- the fix only skips registration for policy drops, not real failures.
        tp = TargetsProcessor(singleTarget="smb://10.0.0.10")
        target = tp.getTarget()
        srv = _make_server(tp, target, _config(["victim"]))
        srv.do_ntlm_auth = Mock(return_value=(None, STATUS_LOGON_FAILURE))
        client = Mock()

        _, _, errorCode = _run_session_setup(
            srv, _auth_blob("victim".encode("utf-16le"), "CORP".encode("utf-16le")), client=client)

        self.assertEqual(errorCode, STATUS_LOGON_FAILURE)
        self.assertEqual(len(tp.failedAttacks), 1)
        client.killConnection.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=1)
