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
# Tests that the HTTP relay server refuses to relay an anonymous NTLM
# authentication (empty user_name), forcing the client to send real
# credentials instead. Regression test for the bytes-vs-str comparison:
# authenticateMessage['user_name'] is bytes, so comparing it against the
# str '' is always true and the anonymous-rejection branch was dead code
# (introduced by the HTTP multi-relay refactor, commit c2379624).
#
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from impacket import ntlm
from impacket.nt_errors import STATUS_SUCCESS
from impacket.examples.ntlmrelayx.servers.httprelayserver import HTTPRelayServer


def _auth_message(user_name):
    message = ntlm.NTLMAuthChallengeResponse()
    message["user_name"] = user_name
    return message


def _handler(hostname):
    handler = HTTPRelayServer.HTTPHandler.__new__(HTTPRelayServer.HTTPHandler)
    handler.target = SimpleNamespace(hostname=hostname)
    handler.client = Mock()
    # A relayed auth would report success; the anonymous path must not reach it.
    handler.client.sendAuth.return_value = (None, STATUS_SUCCESS)
    return handler


class HTTPAnonymousRelayTests(unittest.TestCase):
    def test_anonymous_auth_is_not_relayed(self):
        handler = _handler("10.0.0.10")
        result = handler.do_ntlm_auth(b"token", _auth_message(b""))
        self.assertFalse(result)
        handler.client.sendAuth.assert_not_called()

    def test_named_user_is_relayed(self):
        handler = _handler("10.0.0.10")
        result = handler.do_ntlm_auth(b"token", _auth_message("victim".encode("utf-16le")))
        self.assertTrue(result)
        handler.client.sendAuth.assert_called_once_with(b"token")

    def test_anonymous_from_localhost_is_still_relayed(self):
        # The loopback exemption (local-call reflection) must be preserved.
        handler = _handler("127.0.0.1")
        result = handler.do_ntlm_auth(b"token", _auth_message(b""))
        self.assertTrue(result)
        handler.client.sendAuth.assert_called_once_with(b"token")


if __name__ == "__main__":
    unittest.main(verbosity=1)
