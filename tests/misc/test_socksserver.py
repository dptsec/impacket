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

import base64
import io
import socket
import struct
import unittest
import warnings
from types import SimpleNamespace
from unittest import mock

from impacket import ntlm
from impacket.examples.ntlmrelayx.clients.imaprelayclient import IMAPRelayClient
from impacket.examples.ntlmrelayx.servers.socksplugins.http import HTTPSocksRelay
from impacket.examples.ntlmrelayx.servers.socksplugins.imap import IMAPSocksRelay
from impacket.examples.ntlmrelayx.servers.socksplugins.smtp import SMTPSocksRelay
from impacket.examples.ntlmrelayx.servers.socksserver import SocksRequestHandler


class _SuccessfulRelay:
    def __init__(self, targetHost, targetPort, socksSocket, activeRelays):
        self.username = "USER"

    def initConnection(self):
        pass

    def skipAuthentication(self):
        return True

    def tunnelConnection(self):
        return True


class SocksRequestHandlerTests(unittest.TestCase):
    def test_successful_tunnel_does_not_send_final_error_reply(self):
        conn = mock.Mock(spec=socket.socket)
        conn.recv.side_effect = [
            b"\x05\x01\x00",
            b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", 1433),
        ]
        conn.getsockname.return_value = ("127.0.0.1", 1080)

        server = mock.Mock()
        server.activeRelays = {
            "127.0.0.1": {
                1433: {
                    "scheme": "MSSQL",
                    "data": {},
                    "USER": {
                        "inUse": False,
                    },
                }
            }
        }
        server.socksPlugins = {"MSSQL": _SuccessfulRelay}

        handler = SocksRequestHandler.__new__(SocksRequestHandler)
        handler._SocksRequestHandler__socksServer = server
        handler._SocksRequestHandler__ip = "127.0.0.1"
        handler._SocksRequestHandler__port = 50000
        handler._SocksRequestHandler__connSocket = conn
        handler._SocksRequestHandler__socksVersion = 5
        handler.targetHost = None
        handler.targetPort = None
        handler._SocksRequestHandler__NBSession = None

        handler.handle()

        self.assertEqual(conn.sendall.call_count, 2)
        self.assertFalse(server.activeRelays["127.0.0.1"][1433]["USER"]["inUse"])

    def test_socks4a_hostname_request_resolves_target_host(self):
        conn = mock.Mock(spec=socket.socket)
        socks4a_pkt = (
            b"\x04\x01"
            + struct.pack(">H", 1433)
            + b"\x00\x00\x00\x01"
            + b"alice\x00sql.corp.local\x00"
        )
        conn.recv.side_effect = [socks4a_pkt]

        server = mock.Mock()
        server.activeRelays = {
            "sql.corp.local": {
                1433: {
                    "scheme": "MSSQL",
                    "data": {},
                    "USER": {"inUse": False},
                }
            }
        }
        server.socksPlugins = {"MSSQL": _SuccessfulRelay}

        handler = SocksRequestHandler.__new__(SocksRequestHandler)
        handler._SocksRequestHandler__socksServer = server
        handler._SocksRequestHandler__ip = "127.0.0.1"
        handler._SocksRequestHandler__port = 50001
        handler._SocksRequestHandler__connSocket = conn
        handler._SocksRequestHandler__socksVersion = 4
        handler.targetHost = None
        handler.targetPort = None
        handler._SocksRequestHandler__NBSession = None

        with warnings.catch_warnings():
            warnings.simplefilter("error", BytesWarning)
            handler.handle()

        self.assertEqual(handler.targetHost, "sql.corp.local")
        self.assertEqual(handler.targetPort, 1433)
        self.assertEqual(conn.sendall.call_count, 1)


class SocksPluginsBytesTests(unittest.TestCase):
    def test_http_prepare_request_does_not_duplicate_body_and_handles_eof(self):
        socks_sock = mock.Mock(spec=socket.socket)
        relay = HTTPSocksRelay("web.corp.local", 80, socks_sock, {"data": {}})
        body = b'{"hello":"world"}\r\nsecond-line'
        raw_req = (
            b"POST /api HTTP/1.1\r\n"
            b"Host: web.corp.local\r\n"
            b"Authorization: Basic Ym9iOnNlY3JldA==\r\n"
            b"Connection: close\r\n"
            + (b"Content-Length: %d\r\n\r\n" % len(body))
            + body
        )
        with warnings.catch_warnings():
            warnings.simplefilter("error", BytesWarning)
            prepared = relay.prepareRequest(raw_req)

            socks_sock.recv.return_value = b""
            relay.relaySocket = mock.Mock(spec=socket.socket)
            relay.tunnelConnection()

        self.assertNotIn(b"Authorization:", prepared)
        self.assertIn(b"Connection: Keep-Alive\r\n", prepared)
        self.assertEqual(prepared.split(b"\r\n\r\n", 1)[1], body)
        relay.relaySocket.send.assert_not_called()

    def test_imap_socks_auth_and_tunnel_eof(self):
        socks_sock = mock.Mock(spec=socket.socket)
        plain_auth = base64.b64encode(b"\x00corp/alice\x00ignored")
        socks_sock.recv.side_effect = [
            b"1 CAPABILITY\r\n",
            b"2 AUTHENTICATE PLAIN\r\n",
            plain_auth + b"\r\n",
            b"3 NOOP\r\n",
            b"",
        ]

        relay_sock = mock.Mock(spec=socket.socket)
        relay_file = io.BytesIO(b"3 OK NOOP completed.\r\n4 OK CLOSE completed.\r\n")
        fake_session = SimpleNamespace(
            capabilities=("IMAP4REV1", "AUTH=NTLM"),
            sock=relay_sock,
            file=relay_file,
            tagnum=1,
        )
        active_relays = {
            "data": {},
            "scheme": "IMAP",
            "CORP/ALICE": {
                "inUse": False,
                "protocolClient": SimpleNamespace(session=fake_session),
            },
        }
        relay = IMAPSocksRelay("mail.corp.local", 143, socks_sock, active_relays)

        with warnings.catch_warnings():
            warnings.simplefilter("error", BytesWarning)
            self.assertTrue(relay.skipAuthentication())
            relay.tunnelConnection()

        self.assertEqual(fake_session.tagnum, 5)

    def test_smtp_socks_auth_login_and_data_terminator(self):
        socks_sock = mock.Mock(spec=socket.socket)
        b64_user = base64.b64encode(b"corp/alice")
        b64_pass = base64.b64encode(b"ignored")
        socks_sock.recv.side_effect = [
            b"EHLO client.local\r\n",
            b"AUTH LOGIN\r\n",
            b64_user + b"\r\n",
            b64_pass + b"\r\n",
            b"DATA\r\n",
            b"Subject: Test\r\n\r\nHello\r\n.\r\n",
            b"",
        ]

        relay_sock = mock.Mock(spec=socket.socket)
        relay_sock.recv.side_effect = [
            b"354 Start mail input\r\n",
            b"250 2.6.0 Queued\r\n",
        ]
        fake_session = SimpleNamespace(
            ehlo_resp=b"mail.corp.local\nAUTH NTLM",
            sock=relay_sock,
            file=io.BytesIO(),
        )
        active_relays = {
            "data": {},
            "scheme": "SMTP",
            "CORP/ALICE": {
                "inUse": False,
                "protocolClient": SimpleNamespace(session=fake_session),
            },
        }
        relay = SMTPSocksRelay("mail.corp.local", 25, socks_sock, active_relays)

        with warnings.catch_warnings():
            warnings.simplefilter("error", BytesWarning)
            self.assertTrue(relay.skipAuthentication())
            relay.tunnelConnection()

        self.assertEqual(relay_sock.send.call_count, 2)

    def test_imap_relay_client_send_negotiate_accepts_bytes_continuation(self):
        chall = ntlm.NTLMAuthChallenge()
        chall["flags"] = ntlm.NTLMSSP_NEGOTIATE_NTLM | ntlm.NTLMSSP_NEGOTIATE_UNICODE
        chall["domain_name"] = b""
        chall["domain_offset"] = 48
        chall["challenge"] = b"\x33" * 8
        chall["Version"] = b""
        chall["TargetInfoFields"] = b""
        chall["TargetInfoFields_offset"] = 48
        b64_chall = base64.b64encode(chall.getData())

        fake_imap = mock.Mock()
        fake_imap.readline.side_effect = [b"+\r\n", b"+ " + b64_chall + b"\r\n"]

        client = IMAPRelayClient.__new__(IMAPRelayClient)
        client.session = fake_imap
        client.authTag = b"A001"

        with warnings.catch_warnings():
            warnings.simplefilter("error", BytesWarning)
            parsed = client.sendNegotiate(b"NTLMSSP\x00\x01\x00\x00\x00")

        self.assertEqual(parsed["challenge"], b"\x33" * 8)


if __name__ == "__main__":
    unittest.main(verbosity=1)
