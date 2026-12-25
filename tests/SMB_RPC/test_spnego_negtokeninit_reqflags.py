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
#   Regression tests for SPNEGO_NegTokenInit.fromString() parsing the OPTIONAL
#   reqFlags [1] field. Per RFC 4178 a NegTokenInit is:
#
#       NegTokenInit ::= SEQUENCE {
#           mechTypes       [0] MechTypeList,
#           reqFlags        [1] ContextFlags OPTIONAL,
#           mechToken       [2] OCTET STRING  OPTIONAL,
#           mechListMIC     [3] OCTET STRING  OPTIONAL,
#       }
#
#   The parser used to look only for mechToken (0xa2) immediately after mechTypes,
#   so a client that sent the optional reqFlags (0xa1) first had its mechToken
#   silently dropped (self['MechToken'] left unset, no exception). This verifies the
#   token is parsed whether or not reqFlags is present.
#
import unittest
from struct import pack

from impacket.spnego import (SPNEGO_NegTokenInit, asn1encode, ASN1_AID, ASN1_OID,
                             ASN1_SEQUENCE, ASN1_MECH_TYPE, ASN1_MECH_TOKEN,
                             ASN1_OCTET_STRING, ASN1_SUPPORTED_MECH, GSS_API_SPNEGO_UUID,
                             TypesMech)

NTLM = TypesMech['NTLMSSP - Microsoft NTLM Security Support Provider']
# A ContextFlags BIT STRING (0x03), as a real GSS-API client would emit for reqFlags.
REQ_FLAGS = pack('B', 0x03) + asn1encode(b'\x05\xe0')


def build_negtokeninit(mech_oids, mech_token=None, req_flags=None):
    """DER-encode a NegTokenInit, optionally inserting reqFlags [1] before mechToken.

    SPNEGO_NegTokenInit.getData() never emits reqFlags, so the token has to be built
    by hand to exercise that optional field.
    """
    mechtypes = b''
    for oid in mech_oids:
        mechtypes += pack('B', ASN1_OID) + asn1encode(oid)
    inner = pack('B', ASN1_MECH_TYPE) + asn1encode(
        pack('B', ASN1_SEQUENCE) + asn1encode(mechtypes))
    if req_flags is not None:
        inner += pack('B', ASN1_SUPPORTED_MECH) + asn1encode(req_flags)  # [1] reqFlags
    if mech_token is not None:
        inner += pack('B', ASN1_MECH_TOKEN) + asn1encode(
            pack('B', ASN1_OCTET_STRING) + asn1encode(mech_token))
    payload = pack('B', SPNEGO_NegTokenInit.SPNEGO_NEG_TOKEN_INIT) + asn1encode(
        pack('B', ASN1_SEQUENCE) + asn1encode(inner))
    return pack('B', ASN1_AID) + asn1encode(
        pack('B', ASN1_OID) + asn1encode(GSS_API_SPNEGO_UUID) + payload)


class NegTokenInitReqFlagsTests(unittest.TestCase):
    def test_builder_matches_getdata_without_reqflags(self):
        # Sanity check that the hand-built encoding matches the library's own output
        # when reqFlags is absent, so the reqFlags case differs only by that field.
        ref = SPNEGO_NegTokenInit()
        ref['MechTypes'] = [NTLM]
        ref['MechToken'] = b'FAKE_NTLM_TOKEN'
        self.assertEqual(build_negtokeninit([NTLM], mech_token=b'FAKE_NTLM_TOKEN'),
                         ref.getData())

    def test_mechtoken_parsed_without_reqflags(self):
        token = SPNEGO_NegTokenInit(build_negtokeninit([NTLM], mech_token=b'FAKE_NTLM_TOKEN'))
        self.assertEqual(token['MechTypes'], [NTLM])
        self.assertEqual(token['MechToken'], b'FAKE_NTLM_TOKEN')

    def test_mechtoken_parsed_with_reqflags(self):
        # The regression: reqFlags present before mechToken must not hide the token.
        token = SPNEGO_NegTokenInit(
            build_negtokeninit([NTLM], mech_token=b'FAKE_NTLM_TOKEN', req_flags=REQ_FLAGS))
        self.assertEqual(token['MechTypes'], [NTLM])
        self.assertEqual(token['MechToken'], b'FAKE_NTLM_TOKEN')

    def test_reqflags_without_mechtoken_does_not_crash(self):
        token = SPNEGO_NegTokenInit(build_negtokeninit([NTLM], req_flags=REQ_FLAGS))
        self.assertEqual(token['MechTypes'], [NTLM])
        self.assertNotIn('MechToken', token.fields)


if __name__ == '__main__':
    unittest.main(verbosity=1)
