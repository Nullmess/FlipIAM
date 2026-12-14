#!/usr/bin/env python3
"""Offline OATH QR conversion. QR images contain plaintext seeds; treat as passwords."""
import argparse
import base64
import getpass
import io
import hmac
import os
from pathlib import Path
import re
from safe_input import read_bounded
import sys
import warnings
from urllib.parse import unquote_to_bytes

MAX_URI = 383
MAX_IMAGE = 4 * 1024 * 1024


def validate(uri):
    if not isinstance(uri, str) or not 0 < len(uri) <= MAX_URI or not uri.isascii() or any(ord(c) < 32 or ord(c) > 126 for c in uri):
        raise ValueError('Invalid URI')
    if '#' in uri or re.search(r'%(?![0-9a-fA-F]{2})', uri):
        raise ValueError('Invalid URI encoding')
    def component(raw, limit):
        value = unquote_to_bytes(raw)
        if not 0 < len(value) <= limit or any(not 32 <= c <= 126 for c in value):
            raise ValueError('Invalid URI component')
        return value.decode('ascii')
    if uri.startswith('otpauth://totp/'):
        kind = 'totp'
    elif uri.startswith('otpauth://hotp/'):
        kind = 'hotp'
    else:
        raise ValueError('Unsupported URI')
    raw_label, sep, query = uri[15:].partition('?')
    if not sep or not query:
        raise ValueError('Missing query')
    label = component(raw_label, 24)
    if not label.strip():
        raise ValueError('Invalid FlipIAM label')
    data = {}
    for field in query.split('&'):
        key, sep, value = field.partition('=')
        if not sep:
            raise ValueError('Missing parameter value')
        key, value = component(key, 15), component(value, 160)
        if key in data or key not in {'secret', 'algorithm', 'digits', 'period', 'counter', 'issuer'}:
            raise ValueError('Invalid parameters')
        data[key] = value
    # Matcher décodeur Base32 du device, groupement lisible inclus
    seed = data.get('secret', '').upper().replace(' ', '').replace('-', '')
    if not re.fullmatch(r'[A-Z2-7]+={0,6}', seed):
        raise ValueError('Invalid seed')
    bare = seed.rstrip('=')
    padded = bare + '=' * (-len(bare) % 8)
    if '=' in seed and seed != padded:
        raise ValueError('Invalid padding')
    decoded = base64.b32decode(padded)
    if not 1 <= len(decoded) <= 96 or base64.b32encode(decoded).decode().rstrip('=') != bare:
        raise ValueError('Invalid seed length or padding bits')
    alg = data.get('algorithm', 'SHA1')
    if alg not in ('SHA1', 'SHA256', 'SHA512'):
        raise ValueError('Unsupported algorithm')
    def number(key, default, lo, hi):
        value = data.get(key, default)
        if not re.fullmatch(r'[0-9]+', value) or not lo <= int(value) <= hi:
            raise ValueError('Invalid number')
    number('digits', '6', 6, 8)
    if kind == 'hotp':
        if 'period' in data or alg != 'SHA1' or 'counter' not in data:
            raise ValueError('Invalid HOTP parameters')
        number('counter', '', 0, (1 << 64) - 2)
    else:
        if 'counter' in data:
            raise ValueError('Unexpected counter')
        number('period', '30', 1, 86400)
    if 'issuer' in data:
        issuer = data['issuer']
        if not issuer.strip() or ':' in issuer:
            raise ValueError('Invalid issuer')
        if ':' in label:
            if label.split(':', 1)[0] != issuer:
                raise ValueError('Conflicting issuer')
        elif len(issuer) + 1 + len(label) > 24:
            raise ValueError('Issuer and label exceed device limit')
    return uri


def encode(uri, target):
    import qrcode
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=8, border=4)
    qr.add_data(validate(uri), optimize=0)
    qr.make(fit=True)
    buffer = io.BytesIO()
    qr.make_image(fill_color='black', back_color='white').save(buffer, format='PNG')
    # Création exclusive ; pas d'écrasement ni de suivi symlink ; perms user seul
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(buffer.getvalue())


def decode(source):
    import cv2
    import numpy as np
    from PIL import Image
    raw = read_bounded(source, MAX_IMAGE)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(raw)) as pic:
                if pic.width > 4096 or pic.height > 4096 or pic.width * pic.height > 8_000_000:
                    raise ValueError('Image dimensions too large')
                if getattr(pic, 'n_frames', 1) != 1:
                    raise ValueError('Exactly one image frame is required')
                image = np.array(pic.convert('L'))
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise ValueError('Image dimensions too large') from exc
    # QR denses échouent au multi-détecteur OpenCV ; pas de repli mono-symbole (ignore le 2e QR)
    found = set()
    for scale in (1, 0.75, 0.5):
        frame = image if scale == 1 else cv2.resize(image, None, fx=scale, fy=scale, interpolation=cv2.INTER_NEAREST)
        ok, values, points, _ = cv2.QRCodeDetector().detectAndDecodeMulti(frame)
        if points is not None and len(points) > 1:
            raise ValueError('Multiple QR symbols detected')
        if ok and len(values) == 1 and values[0]:
            found.add(values[0])
    if len(found) != 1:
        raise ValueError('Exactly one readable QR is required')
    return validate(found.pop())



PROVISION_DOMAIN = b'FlipIAM OATH provisioning v1'


def provision(uri, transfer_code, target):
    """Create a one-attempt FIP1 envelope for the unlocked device's QR screen."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    uri = validate(uri).encode('ascii')
    if not re.fullmatch(r'[0-9a-fA-F]{32}', transfer_code):
        raise ValueError('Invalid one-time transfer key')
    key = hmac.digest(bytes.fromhex(transfer_code), PROVISION_DOMAIN, 'sha256')
    nonce = os.urandom(12)
    packet = b'FIP1' + nonce + AESGCM(key).encrypt(nonce, uri, b'FIP1')
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(packet)
        output.flush()
        os.fsync(output.fileno())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    enc = sub.add_parser('encode', help='read URI privately from terminal and write a new PNG')
    enc.add_argument('png', type=Path)
    dec = sub.add_parser('decode', help='read PNG and explicitly reveal the URI on the terminal')
    dec.add_argument('png', type=Path)
    dec.add_argument('--reveal', action='store_true', required=True, help='acknowledge that output exposes the seed')
    prov = sub.add_parser('provision', help='encrypt QR for the device one-time import screen')
    prov.add_argument('png', type=Path)
    prov.add_argument('output', type=Path, nargs='?', default=Path('provision.fip'))
    uri_prov = sub.add_parser('provision-uri', help='privately enter an OATH URI and encrypt it for the device')
    uri_prov.add_argument('output', type=Path, nargs='?', default=Path('provision.fip'))
    args = parser.parse_args()
    try:
        if args.command == 'encode':
            if not sys.stdin.isatty():
                raise ValueError('Interactive terminal required')
            with warnings.catch_warnings():
                warnings.simplefilter('error', getpass.GetPassWarning)
                uri = getpass.getpass('OATH URI (private): ')
            encode(uri, args.png)
            print('QR written; protect the image as a private key.', file=sys.stderr)
        elif args.command in ('provision', 'provision-uri'):
            if not sys.stdin.isatty():
                raise ValueError('Interactive terminal required')
            with warnings.catch_warnings():
                warnings.simplefilter('error', getpass.GetPassWarning)
                uri = decode(args.png) if args.command == 'provision' else validate(getpass.getpass('OATH URI (private): '))
                code = getpass.getpass('One-time key (both hex lines, no spaces): ')
            provision(uri, code, args.output)
            print('Copy encrypted file to /ext/apps_data/flipiam/provision.fip, then confirm on device.', file=sys.stderr)
        else:
            if not sys.stdout.isatty():
                raise ValueError('Interactive terminal required')
            print(decode(args.png))
    except (ValueError, OSError, ImportError, getpass.GetPassWarning):
        print('OATH QR operation failed; check format, dependencies and file permissions.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
