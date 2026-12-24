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
import datetime
import unittest
import warnings
from binascii import hexlify
from unittest import mock

from pyasn1.codec.der import decoder, encoder
from pyasn1.type.univ import noValue

from examples import getPac, goldenPac
from impacket import ntlm
from impacket.dcerpc.v5.dtypes import SID
from impacket.krb5 import constants
from impacket.krb5.asn1 import AS_REP, ETYPE_INFO2_ENTRY, EncASRepPart, TGS_REP, seq_set
from impacket.krb5.crypto import Enctype, Key, _enctype_table
from impacket.krb5.kerberosv5 import KerberosError
from impacket.krb5.types import KerberosTime, Principal


def _build_encoded_tgt(enctype, user_key, session_key_bytes, realm='CORP.LOCAL', user='alice'):
    cipher = _enctype_table[enctype]
    now = KerberosTime.to_asn1(datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc))

    enc_as = EncASRepPart()
    enc_as['key'] = noValue
    enc_as['key']['keytype'] = enctype
    enc_as['key']['keyvalue'] = session_key_bytes
    enc_as['last-req'] = noValue
    enc_as['last-req'][0] = noValue
    enc_as['last-req'][0]['lr-type'] = 0
    enc_as['last-req'][0]['lr-value'] = now
    enc_as['nonce'] = 1
    enc_as['flags'] = constants.encodeFlags([])
    enc_as['authtime'] = now
    enc_as['endtime'] = now
    enc_as['srealm'] = realm
    sname = Principal('krbtgt/%s' % realm, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    seq_set(enc_as, 'sname', sname.components_to_asn1)

    as_rep = AS_REP()
    as_rep['pvno'] = 5
    as_rep['msg-type'] = int(constants.ApplicationTagNumbers.AS_REP.value)
    as_rep['padata'] = noValue
    as_rep['padata'][0] = noValue
    as_rep['padata'][0]['padata-type'] = 0
    as_rep['padata'][0]['padata-value'] = b''
    as_rep['crealm'] = realm
    cname = Principal(user, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    seq_set(as_rep, 'cname', cname.components_to_asn1)

    as_rep['ticket'] = noValue
    as_rep['ticket']['tkt-vno'] = 5
    as_rep['ticket']['realm'] = realm
    seq_set(as_rep['ticket'], 'sname', sname.components_to_asn1)
    as_rep['ticket']['enc-part'] = noValue
    as_rep['ticket']['enc-part']['etype'] = enctype
    as_rep['ticket']['enc-part']['cipher'] = b'\xaa' * 32

    as_rep['enc-part'] = noValue
    as_rep['enc-part']['etype'] = enctype
    as_rep['enc-part']['cipher'] = cipher.encrypt(user_key, 3, encoder.encode(enc_as), None)
    return encoder.encode(as_rep), cipher, Key(enctype, session_key_bytes)


def _build_encoded_tgs_for_getpac(enctype, ticket_key, plaintext_pac_payload, realm='CORP.LOCAL', user='alice'):
    cipher = _enctype_table[enctype]
    tgs_rep = TGS_REP()
    tgs_rep['pvno'] = 5
    tgs_rep['msg-type'] = int(constants.ApplicationTagNumbers.TGS_REP.value)
    tgs_rep['crealm'] = realm
    cname = Principal(user, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    seq_set(tgs_rep, 'cname', cname.components_to_asn1)

    sname = Principal(user, type=constants.PrincipalNameType.NT_UNKNOWN.value)
    tgs_rep['ticket'] = noValue
    tgs_rep['ticket']['tkt-vno'] = 5
    tgs_rep['ticket']['realm'] = realm
    seq_set(tgs_rep['ticket'], 'sname', sname.components_to_asn1)
    tgs_rep['ticket']['enc-part'] = noValue
    tgs_rep['ticket']['enc-part']['etype'] = enctype
    tgs_rep['ticket']['enc-part']['cipher'] = cipher.encrypt(ticket_key, 2, plaintext_pac_payload, None)

    tgs_rep['enc-part'] = noValue
    tgs_rep['enc-part']['etype'] = enctype
    tgs_rep['enc-part']['cipher'] = b'\xbb' * 32
    return encoder.encode(tgs_rep)


class PacExamplesHashComparisonsTests(unittest.TestCase):
    def test_getpac_uses_nthash_when_hashes_supplied(self):
        nthash_bytes = ntlm.compute_nthash('Secret123!')
        nthash_hex = hexlify(nthash_bytes).decode('ascii')
        user_key = Key(Enctype.RC4, nthash_bytes)
        tgt_bytes, cipher, session_key = _build_encoded_tgt(
            Enctype.RC4, user_key, b'\x22' * 16
        )
        tgs_bytes = _build_encoded_tgs_for_getpac(
            Enctype.RC4, user_key, b'PLAIN_TICKET_PAYLOAD'
        )

        dumper = getPac.S4U2SELF(
            'Administrator', username='alice', password='',
            domain='CORP.LOCAL', hashes=':%s' % nthash_hex
        )
        dumper.printPac = mock.Mock()

        with mock.patch.object(getPac, 'getKerberosTGT', return_value=(tgt_bytes, cipher, session_key, session_key)), \
             mock.patch.object(getPac, 'sendReceive', return_value=tgs_bytes):
            with warnings.catch_warnings():
                warnings.simplefilter('error', BytesWarning)
                dumper.dump()

        dumper.printPac.assert_called_once_with(b'PLAIN_TICKET_PAYLOAD')

    def test_goldenpac_empty_bytes_nthash_falls_back_to_password_and_handles_bytes_hashes(self):
        # `-hashes AAD3B435B51404EEAAD3B435B51404EE:` leaves self.__nthash == b''.
        # It must derive the key from self.__password without comparing bytes != ''.
        password = 'Password123!'
        rc4_cipher = _enctype_table[Enctype.RC4]
        user_key = rc4_cipher.string_to_key(password, '', None)
        tgt_bytes, cipher, session_key = _build_encoded_tgt(
            Enctype.RC4, user_key, b'\x33' * 16
        )

        domain_sid = SID()
        domain_sid.fromCanonical('S-1-5-21-1-2-3')

        exp = goldenPac.MS14_068(
            'dc01.corp.local', username='alice', password=password,
            domain='CORP.LOCAL', hashes='aad3b435b51404eeaad3b435b51404ee:',
            kdcHost='dc01.corp.local', writeTGT=None,
        )
        exp.getUserSID = mock.Mock(return_value=(domain_sid, 1104))
        exp.getForestSid = mock.Mock(return_value=None)
        exp.getKerberosTGS = mock.Mock(return_value=(b'GOLDEN_TGS', cipher, session_key, session_key))

        etype_err = KerberosError.__new__(KerberosError)
        etype_err.error = constants.ErrorCodes.KDC_ERR_ETYPE_NOSUPP.value
        etype_err.getErrorCode = mock.Mock(
            return_value=constants.ErrorCodes.KDC_ERR_ETYPE_NOSUPP.value
        )

        with mock.patch.multiple(
            goldenPac,
            create=True,
            domain='CORP.LOCAL',
            Principal=Principal,
            constants=constants,
            KerberosError=KerberosError,
            AS_REP=AS_REP,
            EncASRepPart=EncASRepPart,
            ETYPE_INFO2_ENTRY=ETYPE_INFO2_ENTRY,
            Key=Key,
            decoder=decoder,
            getKerberosTGT=mock.Mock(return_value=(tgt_bytes, cipher, session_key, session_key)),
            getKerberosTGS=mock.Mock(side_effect=etype_err),
        ):
            with warnings.catch_warnings():
                warnings.simplefilter('error', BytesWarning)
                exp.exploit()

        exp.getKerberosTGS.assert_called_once()

    def test_goldenpac_bytes_nthash_decrypts_tgt_and_handles_etype_nosupp_under_bytes_warnings(self):
        nthash_bytes = ntlm.compute_nthash('Secret123!')
        nthash_hex = hexlify(nthash_bytes).decode('ascii')
        user_key = Key(Enctype.RC4, nthash_bytes)
        tgt_bytes, cipher, session_key = _build_encoded_tgt(
            Enctype.RC4, user_key, b'\x44' * 16
        )

        domain_sid = SID()
        domain_sid.fromCanonical('S-1-5-21-1-2-3')

        exp = goldenPac.MS14_068(
            'dc01.corp.local', username='alice', password='',
            domain='CORP.LOCAL', hashes=':%s' % nthash_hex,
            kdcHost='dc01.corp.local', writeTGT=None,
        )
        exp.getUserSID = mock.Mock(return_value=(domain_sid, 1104))
        exp.getForestSid = mock.Mock(return_value=None)
        exp.getKerberosTGS = mock.Mock(return_value=(b'GOLDEN_TGS', cipher, session_key, session_key))

        etype_err = KerberosError.__new__(KerberosError)
        etype_err.error = constants.ErrorCodes.KDC_ERR_ETYPE_NOSUPP.value
        etype_err.getErrorCode = mock.Mock(
            return_value=constants.ErrorCodes.KDC_ERR_ETYPE_NOSUPP.value
        )

        with mock.patch.multiple(
            goldenPac,
            create=True,
            domain='CORP.LOCAL',
            Principal=Principal,
            constants=constants,
            KerberosError=KerberosError,
            AS_REP=AS_REP,
            EncASRepPart=EncASRepPart,
            ETYPE_INFO2_ENTRY=ETYPE_INFO2_ENTRY,
            Key=Key,
            decoder=decoder,
            getKerberosTGT=mock.Mock(side_effect=[etype_err]),
            getKerberosTGS=mock.Mock(side_effect=etype_err),
        ):
            with warnings.catch_warnings():
                warnings.simplefilter('error', BytesWarning)
                exp.exploit()

        exp2 = goldenPac.MS14_068(
            'dc01.corp.local', username='alice', password='',
            domain='CORP.LOCAL', hashes=':%s' % nthash_hex,
            kdcHost='dc01.corp.local', writeTGT=None,
        )
        exp2.getUserSID = mock.Mock(return_value=(domain_sid, 1104))
        exp2.getForestSid = mock.Mock(return_value=None)
        exp2.getKerberosTGS = mock.Mock(return_value=(b'GOLDEN_TGS', cipher, session_key, session_key))

        with mock.patch.multiple(
            goldenPac,
            create=True,
            domain='CORP.LOCAL',
            Principal=Principal,
            constants=constants,
            KerberosError=KerberosError,
            AS_REP=AS_REP,
            EncASRepPart=EncASRepPart,
            ETYPE_INFO2_ENTRY=ETYPE_INFO2_ENTRY,
            Key=Key,
            decoder=decoder,
            getKerberosTGT=mock.Mock(return_value=(tgt_bytes, cipher, session_key, session_key)),
            getKerberosTGS=mock.Mock(side_effect=etype_err),
        ):
            with warnings.catch_warnings():
                warnings.simplefilter('error', BytesWarning)
                exp2.exploit()

        exp2.getKerberosTGS.assert_called_once()


if __name__ == '__main__':
    unittest.main(verbosity=1)
