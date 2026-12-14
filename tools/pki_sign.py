#!/usr/bin/env python3
"""Sign a file with a selected FlipIAM PKI CCID lease and an expected certificate.
Requires pyscard and cryptography. No private key or PIN is sent to the PC.
The output is a raw RSA or DER ECDSA signature, not a CMS container.
"""
import argparse
from datetime import datetime, timezone
import os
import sys
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding, utils
from pki_verify import load_cert
from ssh_agent import exclusive_card
from safe_input import digest_file

SELECT = bytes.fromhex('00a404000ba00000030800001000010000')
SIGNING_SLOTS = {'9a': (0x9a, 0x05), '9c': (0x9c, 0x0a), '9e': (0x9e, 0x01)}
GET_CERT = bytes.fromhex('00cb3fff055c035fc10a00')  # Défaut PKI / PIV 9C
HASHES = {'sha256': hashes.SHA256, 'sha384': hashes.SHA384, 'sha512': hashes.SHA512}


def tlv(tag, value):
    n = len(value)
    length = bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else b'\x82' + n.to_bytes(2, 'big')
    return bytes([tag]) + length + value


def take(data, tag):
    if len(data) < 2 or data[0] != tag:
        raise ValueError('unexpected TLV')
    n, start = data[1], 2
    if n >= 128:
        k = n & 127
        if k not in (1, 2) or len(data) < 2+k or not data[2]:
            raise ValueError('invalid TLV length')
        n, start = int.from_bytes(data[2:2+k], 'big'), 2+k
        if n < 128 or (k == 2 and n < 256):
            raise ValueError('noncanonical TLV')
    if len(data) < start+n:
        raise ValueError('truncated TLV')
    return data[start:start+n], data[start+n:]


def exchange(connection, request, max_size=2048):
    result = bytearray()
    for _ in range(16):
        data, sw1, sw2 = connection.transmit(list(request))
        if len(data) > 256 or len(result)+len(data) > max_size:
            raise ValueError('oversized card reply')
        result.extend(data)
        if (sw1, sw2) == (0x90, 0):
            return bytes(result)
        if sw1 != 0x61 or not data:
            raise ValueError('card rejected operation')
        request = bytes([0, 0xc0, 0, 0, sw2])
    raise ValueError('too many card fragments')


def check_validity(cert):
    now = datetime.now(timezone.utc)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        raise ValueError('certificate is not currently valid')


def sign_digest(reader, expected, digest, algorithm='sha256', slot='9c'):
    if slot not in SIGNING_SLOTS:
        raise ValueError('select a signing slot: 9a, 9c or 9e (not 9d)')
    key_ref, cert_ref = SIGNING_SLOTS[slot]
    get_cert = bytes([0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, cert_ref, 0])
    h = HASHES[algorithm]()
    if len(digest) != h.digest_size:
        raise ValueError('wrong digest length')
    check_validity(expected)
    key = expected.public_key()
    if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
        code, block = 0x11, digest
    elif isinstance(key, rsa.RSAPublicKey) and key.key_size in (2048, 3072) and key.public_numbers().e == 65537:
        code = 0x07 if key.key_size == 2048 else 0x05
        di = bytes.fromhex('3031300d060960864801650304020105000420')
        if algorithm == 'sha384': di = bytes.fromhex('3041300d060960864801650304020205000430')
        if algorithm == 'sha512': di = bytes.fromhex('3051300d060960864801650304020305000440')
        di += digest
        block = b'\0\x01' + b'\xff' * (key.key_size//8 - len(di)-3) + b'\0' + di
    else:
        raise ValueError('unsupported certificate key/hash')
    try:
        usage = expected.extensions.get_extension_for_class(x509.KeyUsage).value
        if not usage.digital_signature and not usage.content_commitment:
            raise ValueError('certificate does not permit signatures')
    except x509.ExtensionNotFound:
        pass
    with exclusive_card(reader) as conn:
        exchange(conn, SELECT, 256)
        obj, rest = take(exchange(conn, get_cert), 0x53)
        der, tail = take(obj, 0x70)
        if rest or tail != b'\x71\x01\0\xfe\0' or der != expected.public_bytes(serialization.Encoding.DER):
            raise ValueError('selected certificate differs from expected certificate')
        body = tlv(0x7c, b'\x82\0' + tlv(0x81, block))
        while len(body) > 255:
            if exchange(conn, bytes([0x10, 0x87, code, key_ref, 255])+body[:255], 0):
                raise ValueError('unexpected chain acknowledgement')
            body = body[255:]
        reply = exchange(conn, bytes([0, 0x87, code, key_ref, len(body)])+body+b'\0', 512)
        value, rest = take(reply, 0x7c)
        signature, tail = take(value, 0x82)
        if rest or tail:
            raise ValueError('unexpected signature data')
        if isinstance(key, rsa.RSAPublicKey):
            if len(signature) != key.key_size//8: raise ValueError('invalid signature size')
            key.verify(signature, digest, padding.PKCS1v15(), utils.Prehashed(h))
        else:
            key.verify(signature, digest, ec.ECDSA(utils.Prehashed(h)))
        check_validity(expected)
        return signature


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--reader', type=int, help='explicit PC/SC reader index; omit to list readers')
    p.add_argument('--certificate', type=Path)
    p.add_argument('--input', type=Path)
    p.add_argument('--output', type=Path)
    p.add_argument('--hash', choices=HASHES, default='sha256')
    p.add_argument('--slot', type=str.lower, choices=SIGNING_SLOTS, default='9c', help='explicit PIV signing slot (default 9c; PKI lease also uses 9c)')
    args = p.parse_args()
    try:
        from smartcard.System import readers
        devices = readers()
        if args.reader is None:
            for i, reader in enumerate(devices): print(f'{i}: {reader}')
            return 0
        if not 0 <= args.reader < len(devices) or not all((args.certificate, args.input, args.output)):
            p.error('select a reader, certificate, input and new output')
        if args.output.exists(): raise ValueError('output already exists')
        cert = load_cert(args.certificate)
        digest = digest_file(args.input, args.hash)
        print('Check the selected key, then approve on FlipIAM and enter its local PIN.', file=sys.stderr)
        sig = sign_digest(devices[args.reader], cert, digest, args.hash, args.slot)
        with os.fdopen(os.open(args.output, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600), 'wb') as f: f.write(sig)
        return 0
    except Exception as exc:
        print(f'Signing failed: {exc}', file=sys.stderr)
        return 1

if __name__ == '__main__': sys.exit(main())
