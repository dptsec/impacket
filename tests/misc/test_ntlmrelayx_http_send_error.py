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
# Tests for the HTTP / WinRM / WinRMS relay servers' send_error overrides,
# RPC-over-HTTP body handling, keep-alive body draining, and NTLM header parsing.
#
import base64
import http.server
import io
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from impacket import ntlm
from impacket.examples.ntlmrelayx.servers.httprelayserver import HTTPRelayServer
from impacket.examples.ntlmrelayx.servers.winrmrelayserver import WinRMRelayServer
from impacket.examples.ntlmrelayx.servers.winrmsrelayserver import WinRMSRelayServer


def _handler(cls=HTTPRelayServer.HTTPHandler):
    handler = cls.__new__(cls)
    handler.do_GET = Mock()
    return handler


def _live_handler(raw_bytes, cls=HTTPRelayServer.HTTPHandler, config_overrides=None):
    handler = cls.__new__(cls)
    handler.rfile = io.BytesIO(raw_bytes)
    handler.wfile = io.BytesIO()
    handler.client_address = ("10.0.0.25", 54321)
    handler.protocol_version = "HTTP/1.1"
    handler.default_request_version = "HTTP/0.9"
    handler.close_connection = True
    handler.relayToHost = False
    handler.challengeMessage = None
    handler.target = None
    handler.client = None
    handler.authUser = None
    if cls is not HTTPRelayServer.HTTPHandler:
        handler.server_version = "Microsoft-HTTPAPI/2.0"
        handler.sys_version = ""
        handler.auth_scheme = "Negotiate"
        handler.client_uses_spnego = False

    cfg = SimpleNamespace(
        mode="RELAY",
        serve_wpad=False,
        wpad_host="attacker",
        wpad_auth_num=1,
        disableMulti=True,
        keepRelaying=False,
        target=Mock(getTarget=Mock(return_value=None)),
        protocolClients={},
    )
    if config_overrides:
        for k, v in config_overrides.items():
            setattr(cfg, k, v)
    handler.server = SimpleNamespace(config=cfg, wpad_counters={})
    return handler


class HTTPSendErrorTests(unittest.TestCase):
    def test_bad_request_syntax_is_not_routed_to_do_GET(self):
        for cls in (HTTPRelayServer.HTTPHandler, WinRMRelayServer.HTTPHandler, WinRMSRelayServer.HTTPHandler):
            with self.subTest(handler=cls.__qualname__):
                handler = _handler(cls)
                with patch.object(http.server.SimpleHTTPRequestHandler, "send_error") as base:
                    handler.send_error(400, "Bad request syntax ('\\x16\\x03\\x01')")
                handler.do_GET.assert_not_called()
                base.assert_called_once_with(handler, 400, "Bad request syntax ('\\x16\\x03\\x01')", None)

    def test_none_message_is_not_routed_to_do_GET(self):
        for cls in (HTTPRelayServer.HTTPHandler, WinRMRelayServer.HTTPHandler, WinRMSRelayServer.HTTPHandler):
            with self.subTest(handler=cls.__qualname__):
                handler = _handler(cls)
                with patch.object(http.server.SimpleHTTPRequestHandler, "send_error") as base:
                    handler.send_error(414)
                handler.do_GET.assert_not_called()
                base.assert_called_once_with(handler, 414, None, None)

    def test_explain_third_argument_is_accepted_and_forwarded(self):
        for cls in (HTTPRelayServer.HTTPHandler, WinRMRelayServer.HTTPHandler, WinRMSRelayServer.HTTPHandler):
            with self.subTest(handler=cls.__qualname__):
                handler = _handler(cls)
                with patch.object(http.server.SimpleHTTPRequestHandler, "send_error") as base:
                    handler.send_error(431, "Too many headers", "got more than 100 headers")
                handler.do_GET.assert_not_called()
                base.assert_called_once_with(
                    handler, 431, "Too many headers", "got more than 100 headers"
                )

    def test_malformed_request_containing_rpc_in_or_out_is_not_routed_to_do_GET(self):
        malformed_requests = [
            b"RPC_IN_DATA\r\n",
            b"RPC_OUT_DATA\r\n",
            b"RPC_IN_DATA /rpc/rpcproxy.dll\r\n",
            b"GET /rpc RPC_IN\r\n",
            b"RPC_IN_DATA /rpc/rpcproxy.dll HTTP/1.1\r\n" + (b"X-Hdr: 1\r\n" * 105) + b"\r\n",
        ]
        for cls in (HTTPRelayServer.HTTPHandler, WinRMRelayServer.HTTPHandler, WinRMSRelayServer.HTTPHandler):
            for raw in malformed_requests:
                with self.subTest(handler=cls.__qualname__, raw=raw[:32]):
                    handler = _live_handler(raw, cls=cls)
                    handler.do_GET = Mock(side_effect=AssertionError("do_GET must not run on non-501 error"))
                    http.server.BaseHTTPRequestHandler.handle_one_request(handler)
                    handler.do_GET.assert_not_called()
                    resp = handler.wfile.getvalue()
                    self.assertTrue(
                        resp.startswith(b"HTTP/1.1 400 ") or resp.startswith(b"HTTP/1.1 431 ") or resp.startswith(b"HTTP/0.9 400 ") or b" 400 " in resp[:32] or b" 431 " in resp[:32],
                        f"Expected 400/431 error response, got {resp[:64]!r}",
                    )

    def test_non_rpch_unsupported_method_containing_rpc_in_substring_returns_501(self):
        handler = _live_handler(b"FOO_RPC_IN_DATA_BAR / HTTP/1.1\r\nHost: example\r\n\r\n")
        handler.do_GET = Mock()
        http.server.BaseHTTPRequestHandler.handle_one_request(handler)
        handler.do_GET.assert_not_called()
        self.assertIn(b"501", handler.wfile.getvalue().splitlines()[0])

    def test_rpc_in_data_is_routed_to_do_GET(self):
        for cls in (HTTPRelayServer.HTTPHandler, WinRMRelayServer.HTTPHandler, WinRMSRelayServer.HTTPHandler):
            with self.subTest(handler=cls.__qualname__):
                handler = _handler(cls)
                with patch.object(http.server.SimpleHTTPRequestHandler, "send_error") as base:
                    handler.send_error(501, "Unsupported method ('RPC_IN_DATA')")
                handler.do_GET.assert_called_once()
                base.assert_not_called()

    def test_rpc_out_data_is_routed_to_do_GET(self):
        for cls in (HTTPRelayServer.HTTPHandler, WinRMRelayServer.HTTPHandler, WinRMSRelayServer.HTTPHandler):
            with self.subTest(handler=cls.__qualname__):
                handler = _handler(cls)
                with patch.object(http.server.SimpleHTTPRequestHandler, "send_error") as base:
                    handler.send_error(501, "Unsupported method ('RPC_OUT_DATA')")
                handler.do_GET.assert_called_once()
                base.assert_not_called()

    def test_rpc_in_data_does_not_attempt_to_read_1gb_streaming_content_length(self):
        type1 = ntlm.getNTLMSSPType1().getData()
        auth_b64 = base64.b64encode(type1).decode("ascii")
        raw = (
            "RPC_IN_DATA /rpc/rpcproxy.dll?srv:6001 HTTP/1.1\r\n"
            "Host: relay\r\n"
            "Content-Length: 1073741824\r\n"
            f"Authorization: NTLM {auth_b64}\r\n"
            "\r\n"
        ).encode("ascii")

        handler = _live_handler(raw)
        # Fail immediately if drain_request_body tries to read 1 GB from rfile
        orig_read = handler.rfile.read

        def guarded_read(size=-1):
            if size == 1073741824 or size < 0:
                raise AssertionError(f"Unexpected blocking rfile.read({size})")
            return orig_read(size)

        handler.rfile.read = guarded_read
        handler.do_multirelay = Mock()

        http.server.BaseHTTPRequestHandler.handle_one_request(handler)
        handler.do_multirelay.assert_called_once_with(1, type1, False)

    def test_negative_content_length_does_not_read_until_eof(self):
        raw = (
            b"GET /test HTTP/1.1\r\n"
            b"Host: relay\r\n"
            b"Content-Length: -1\r\n"
            b"\r\n"
            b"GET /second HTTP/1.1\r\n"
        )
        handler = _live_handler(raw)
        http.server.BaseHTTPRequestHandler.handle_one_request(handler)
        # The trailing bytes after headers must remain unread rather than drained via read(-1)
        self.assertEqual(handler.rfile.read(), b"GET /second HTTP/1.1\r\n")

    def test_propfind_drains_xml_body_preserving_keepalive_stream(self):
        xml_body = b'<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
        type1 = ntlm.getNTLMSSPType1().getData()
        auth_b64 = base64.b64encode(type1).decode("ascii")
        stream = (
            f"PROPFIND /dav HTTP/1.1\r\nHost: relay\r\nContent-Length: {len(xml_body)}\r\n\r\n".encode("ascii")
            + xml_body
            + (
                f"PROPFIND /dav HTTP/1.1\r\nHost: relay\r\nContent-Length: {len(xml_body)}\r\n"
                f"Authorization: NTLM {auth_b64}\r\n\r\n"
            ).encode("ascii")
            + xml_body
        )
        handler = _live_handler(stream)
        calls = []
        handler.do_multirelay = lambda msg_type, tok, proxy, content=None: calls.append((msg_type, tok))

        http.server.BaseHTTPRequestHandler.handle_one_request(handler)
        http.server.BaseHTTPRequestHandler.handle_one_request(handler)

        self.assertEqual(calls, [(0, None), (1, type1)])

    def test_strip_blob_handles_non_ntlm_short_tokens_and_embedded_ntlm_substring(self):
        # 1. Non-NTLM Authorization (Negotiate / Basic) must prompt 401 without UnboundLocalError
        for hdr in ("Negotiate YII=", "Basic dXNlcjpwYXNz", "NTLM", "NTLM !!!not-b64!!!", "NTLM AA=="):
            with self.subTest(header=hdr):
                raw = f"GET / HTTP/1.1\r\nHost: relay\r\nAuthorization: {hdr}\r\n\r\n".encode("ascii")
                handler = _live_handler(raw)
                http.server.BaseHTTPRequestHandler.handle_one_request(handler)
                resp = handler.wfile.getvalue()
                self.assertIn(b"401", resp.splitlines()[0])
                self.assertIn(b"WWW-Authenticate: NTLM", resp)

        # 2. Valid NTLM Type 1 token whose base64 contains 'NTLM' (\x35\x32\xcc) and lowercase scheme
        # Appending b'\x35\x32\xcc' at a 3-byte boundary produces exact 'NTLM' in base64!
        base_t1 = ntlm.getNTLMSSPType1().getData()
        pad_len = (3 - (len(base_t1) % 3)) % 3
        crafted_t1 = base_t1 + (b"\x00" * pad_len) + b"\x35\x32\xcc"
        crafted_b64 = base64.b64encode(crafted_t1).decode("ascii")
        self.assertIn("NTLM", crafted_b64)

        raw = f"GET / HTTP/1.1\r\nHost: relay\r\nAuthorization: ntlm {crafted_b64}\r\n\r\n".encode("ascii")
        handler = _live_handler(raw)
        handler.do_multirelay = Mock()
        http.server.BaseHTTPRequestHandler.handle_one_request(handler)
        handler.do_multirelay.assert_called_once_with(1, crafted_t1, False)

    def test_winrm_wsmanidentify_drains_soap_body_on_keepalive(self):
        soap_body = b'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>'
        stream = (
            (
                f"POST /wsman HTTP/1.1\r\nHost: relay\r\nWSMANIDENTIFY: unauthenticated\r\n"
                f"Content-Length: {len(soap_body)}\r\n\r\n"
            ).encode("ascii")
            + soap_body
            + (
                f"POST /wsman HTTP/1.1\r\nHost: relay\r\nContent-Length: {len(soap_body)}\r\n\r\n"
            ).encode("ascii")
            + soap_body
        )
        handler = _live_handler(stream, cls=WinRMRelayServer.HTTPHandler)
        http.server.BaseHTTPRequestHandler.handle_one_request(handler)
        http.server.BaseHTTPRequestHandler.handle_one_request(handler)

        raw_responses = handler.wfile.getvalue()
        self.assertIn(b"HTTP/1.1 200 ", raw_responses)
        self.assertIn(b"HTTP/1.1 401 ", raw_responses)
        self.assertNotIn(b"400 Bad", raw_responses)


if __name__ == "__main__":
    unittest.main(verbosity=1)
