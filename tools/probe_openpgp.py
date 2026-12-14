#!/usr/bin/env python3
"""Optional physical CCID probe; only sends a fresh public test digest.
Requires pyscard, cryptography and an active PC/SC service. No secrets exported.
"""
import argparse
import hashlib
import os
from ssh_agent import exclusive_card


def main():
    from smartcard.System import readers
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reader', type=int, help='PC/SC reader index (list if omitted)')
    args = parser.parse_args()
    devices = readers()
    if args.reader is None:
        for i, reader in enumerate(devices):
            print(f'{i}: {reader}')
        print('Select the FlipIAM CCID reader explicitly with --reader INDEX.')
        return
    if not 0 <= args.reader < len(devices):
        parser.error('reader index out of range')
    with exclusive_card(devices[args.reader]) as connection:
        def exchange(apdu):
            value, sw1, sw2 = connection.transmit(list(apdu))
            if (sw1, sw2) != (0x90, 0):
                raise RuntimeError(f'APDU {apdu[1]:02x}: SW={sw1:02x}{sw2:02x}')
            return bytes(value)

        exchange(bytes.fromhex('00a4040c06d27600012401'))
        aid = exchange(bytes.fromhex('00ca004f00'))
        if len(aid) != 16 or aid[:6] != bytes.fromhex('d27600012401'):
            raise RuntimeError('Unexpected application identifier')
        encoded = exchange(bytes.fromhex('0047810002b60000'))
        if len(encoded) != 70 or encoded[:5] != bytes.fromhex('7f49438641'):
            raise RuntimeError('Unexpected public key encoding')
        public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), encoded[5:])
        digest = hashlib.sha256(b'FlipIAM CCID probe\0' + os.urandom(32)).digest()
        print('Confirm this test signature physically and enter the profile PIN on the Flipper.', flush=True)
        sig = exchange(bytes.fromhex('002a9e9a20') + digest + b'\0')
        if len(sig) != 64:
            raise RuntimeError('Unexpected signature size')
        der = utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big'))
        public.verify(der, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        print('PASS: OpenPGP CCID public key and signature verified.')


if __name__ == '__main__':
    main()
