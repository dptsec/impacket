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
#   Offline regression tests that the WinRM and WinRMS relay servers build authUser
#   via NTLMAuthChallengeResponse.getUserString(). A UPN logon arrives with an empty
#   domain field and user_name "user@domain"; getUserString() normalizes that to
#   DOMAIN/USER, matching how the SMB and RPC servers build authUser, so the relay-user
#   allowlist compares like for like. The previous manual "DOMAIN/USER" construction
#   produced "/USER@DOMAIN" for a UPN logon, which isUserAllowed() could never match,
#   silently dropping an allowed user.
#
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from impacket import ntlm
from impacket.examples.ntlmrelayx.utils.config import NTLMRelayxConfig
from impacket.examples.ntlmrelayx.servers.winrmrelayserver import WinRMRelayServer
from impacket.examples.ntlmrelayx.servers.winrmsrelayserver import WinRMSRelayServer


def _upn_auth_token(user, domain=""):
    msg = ntlm.NTLMAuthChallengeResponse()
    msg["flags"] = ntlm.NTLMSSP_NEGOTIATE_UNICODE
    msg["user_name"] = user.encode("utf-16le")
    msg["domain_name"] = domain.encode("utf-16le")
    return msg.getData()


def _handler(handler_cls, allowed):
    handler = handler_cls.__new__(handler_cls)
    config = NTLMRelayxConfig()
    config.setUserFilter(allowed, None)
    config.target = Mock()
    config.target.getTarget.return_value = SimpleNamespace(scheme="smb", netloc="10.0.0.10")
    handler.server = SimpleNamespace(config=config)
    handler.client_address = ("10.0.0.5", 5985)
    handler.send_not_found = Mock()
    handler.do_REDIRECT = Mock()
    return handler


class WinRMUpnAllowlistTests(unittest.TestCase):
    def _assert_upn_user_allowed(self, handler_cls):
        handler = _handler(handler_cls, ["victim"])  # domainless allowlist entry
        handler.do_local_auth(3, _upn_auth_token("victim@corp.local"), proxy=False)

        self.assertEqual(handler.authUser, "CORP.LOCAL/VICTIM")
        # Allowed -> the handler selects a target and redirects, it does not 404.
        handler.send_not_found.assert_not_called()
        handler.do_REDIRECT.assert_called_once()

    def _assert_upn_user_dropped(self, handler_cls):
        handler = _handler(handler_cls, ["someoneelse"])
        handler.do_local_auth(3, _upn_auth_token("victim@corp.local"), proxy=False)

        self.assertEqual(handler.authUser, "CORP.LOCAL/VICTIM")
        handler.send_not_found.assert_called_once()
        handler.do_REDIRECT.assert_not_called()

    def test_winrm_upn_user_is_allowed(self):
        self._assert_upn_user_allowed(WinRMRelayServer.HTTPHandler)

    def test_winrm_upn_user_not_in_list_is_dropped(self):
        self._assert_upn_user_dropped(WinRMRelayServer.HTTPHandler)

    def test_winrms_upn_user_is_allowed(self):
        self._assert_upn_user_allowed(WinRMSRelayServer.HTTPHandler)

    def test_winrms_upn_user_not_in_list_is_dropped(self):
        self._assert_upn_user_dropped(WinRMSRelayServer.HTTPHandler)


if __name__ == "__main__":
    unittest.main(verbosity=1)
