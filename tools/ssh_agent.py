#!/usr/bin/env python3
"""Foreground SSH agent for explicitly selected FlipIAM OpenPGP auth keys.
Requires pyscard, cryptography, a PC/SC service and Unix-domain sockets.
The Flipper retains the private key and requires physical approval + PIN.
"""
import argparse
import base64
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import shlex
import socket
import struct
import tempfile
import time
from safe_input import read_bounded

MAX_MESSAGE = 1024 * 1024
FAILURE = b'\x05'
KEY_TYPE = b'ecdsa-sha2-nistp256'
CURVE = b'nistp256'
CERT_TYPE = b'ecdsa-sha2-nistp256-cert-v01@openssh.com'
ED_TYPE = b'ssh-ed25519'
ED_CERT_TYPE = b'ssh-ed25519-cert-v01@openssh.com'
RSA_TYPE = b'ssh-rsa'
RSA_CERT_TYPE = b'ssh-rsa-cert-v01@openssh.com'
RSA_SHA2 = {2: (b'rsa-sha2-256', 'sha256', 1), 4: (b'rsa-sha2-512', 'sha512', 3)}
ED_MESSAGE_MAX = 1024
SELECT = bytes.fromhex('00a4040c06d27600012401')
SSH_SELECT = bytes.fromhex('00a4040c09f04649414d53534801')
SSH_COUNT = bytes.fromhex('8010000000')
SSH_MAX_KEYS = 4
# Valeurs PC/SC dwShareMode/dwDisposition standard ; explicites pour tests host sans pyscard
SCARD_SHARE_EXCLUSIVE = 1
SCARD_RESET_CARD = 1
GET_ATTR = bytes.fromhex('00ca00c300')
GET_PUBLIC = bytes.fromhex('0047810002a40000')


def u32(n):
    return struct.pack('>I', n)


def string(data):
    return u32(len(data)) + data


def mpint(n):
    raw = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return string((b'\0' if raw and raw[0] & 128 else b'') + raw)


class Reader:
    def __init__(self, data):
        self.data = memoryview(data)

    def take(self, n):
        if n > len(self.data):
            raise ValueError('truncated request')
        value, self.data = self.data[:n], self.data[n:]
        return bytes(value)

    def uint(self):
        return struct.unpack('>I', self.take(4))[0]

    def string(self):
        return self.take(self.uint())

    def end(self):
        if self.data:
            raise ValueError('trailing data')


@contextmanager
def exclusive_card(reader):
    """Keep SELECT, public-key pinning, signing and GET RESPONSE atomic.

    Do not fall back to a shared connection if a reader is busy. Request a
    warm reset on disconnect, including failures during APDU chaining.
    """
    connection = reader.createConnection()
    connection.connect(mode=SCARD_SHARE_EXCLUSIVE, disposition=SCARD_RESET_CARD)
    try:
        yield connection
    finally:
        connection.disconnect()


class Card:
    def __init__(self, reader, index=None):
        if index is not None and not 0 <= index < SSH_MAX_KEYS:
            raise ValueError('invalid card key index')
        self.reader = reader
        self.index = index

    @staticmethod
    def exchange(connection, apdu):
        result = bytearray()
        for _ in range(4):
            data, sw1, sw2 = connection.transmit(list(apdu))
            if len(data) > 256 or len(result) + len(data) > 512:
                raise ValueError('oversized card reply')
            result.extend(data)
            if (sw1, sw2) == (0x90, 0):
                return bytes(result)
            if sw1 != 0x61 or not data:
                break
            apdu = bytes([0, 0xc0, 0, 0, sw2])
        raise ValueError('card operation rejected or incomplete')

    def public(self, connection):
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
        if self.index is None:
            self.exchange(connection, SELECT)
        else:
            self.exchange(connection, SSH_SELECT)
            self.exchange(connection, bytes([0x80, 0x11, self.index, 0]))
        attr = self.exchange(connection, GET_ATTR)
        if attr == bytes.fromhex('162b06010401da470f01'):
            encoded = self.exchange(connection, GET_PUBLIC)
            if len(encoded) != 37 or encoded[:5] != bytes.fromhex('7f49228620'):
                raise ValueError('invalid Ed25519 public key')
            point = encoded[5:]
            return string(ED_TYPE) + string(point), ed25519.Ed25519PublicKey.from_public_bytes(point)
        if len(attr) == 6 and attr[0] == 1 and attr[3:] == b'\x00\x20\x00':
            bits = int.from_bytes(attr[1:3], 'big')
            if bits not in (2048, 3072):
                raise ValueError('unsupported RSA width')
            width = bits // 8
            encoded = self.exchange(connection, GET_PUBLIC)
            prefix = b'\x7f\x49\x82' + (width+9).to_bytes(2, 'big') + b'\x81\x82' + width.to_bytes(2, 'big')
            if len(encoded) != width+14 or not encoded.startswith(prefix) or encoded[-5:] != b'\x82\x03\x01\x00\x01':
                raise ValueError('invalid RSA public key')
            modulus = int.from_bytes(encoded[9:9+width], 'big')
            if modulus.bit_length() != bits or not modulus & 1:
                raise ValueError('invalid RSA modulus')
            public = rsa.RSAPublicNumbers(65537, modulus).public_key()
            return string(RSA_TYPE) + mpint(65537) + mpint(modulus), public
        if attr != bytes.fromhex('132a8648ce3d030107'):
            raise ValueError('unsupported authentication key')
        encoded = self.exchange(connection, GET_PUBLIC)
        if len(encoded) != 70 or encoded[:5] != bytes.fromhex('7f49438641'):
            raise ValueError('invalid public key')
        point = encoded[5:]
        public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
        return string(KEY_TYPE) + string(CURVE) + string(point), public

    def identity(self):
        with exclusive_card(self.reader) as connection:
            key, _ = self.public(connection)
            return key

    def sign(self, expected, message, flags=0):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils, padding
        with exclusive_card(self.reader) as connection:
            key, public = self.public(connection)
            if key != expected:
                raise ValueError('selected card key changed')
            kind = Reader(key).string()
            if kind == RSA_TYPE:
                if flags not in RSA_SHA2:
                    raise ValueError('RSA requires SHA-2 flags')
                name, hash_name, oid = RSA_SHA2[flags]
                digest = hashlib.new(hash_name, message).digest()
                di = bytes([0x30, 17+len(digest)]) + bytes.fromhex('300d06096086480165030402') + bytes([oid, 5, 0, 4, len(digest)]) + digest
                result = self.exchange(connection, bytes([0, 0x88, 0, 0, len(di)]) + di + b'\0')
                if len(result) != public.key_size // 8:
                    raise ValueError('invalid RSA signature size')
                public.verify(result, digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256() if flags == 2 else hashes.SHA512()))
                return string(name) + string(result)
            if flags:
                raise ValueError('unexpected signature flags')
            if kind == ED_TYPE:
                if not 0 < len(message) <= ED_MESSAGE_MAX:
                    raise ValueError('Ed25519 message exceeds card limit')
                # Chaining ISO 7816 ; seule la dernière APDU demande PIN + consent
                for offset in range(0, len(message), 255):
                    chunk = message[offset:offset+255]
                    more = offset + len(chunk) < len(message)
                    apdu = bytes([0x10 if more else 0, 0x88, 0, 0, len(chunk)]) + chunk
                    result = self.exchange(connection, apdu if more else apdu + b'\0')
                    if more and result:
                        raise ValueError('unexpected chaining reply')
                if len(result) != 64:
                    raise ValueError('invalid Ed25519 signature size')
                public.verify(result, message)
                return string(ED_TYPE) + string(result)
            digest = hashlib.sha256(message).digest()
            signature = self.exchange(connection, bytes.fromhex('0088000020') + digest + b'\0')
            if len(signature) != 64:
                raise ValueError('invalid signature size')
            r, s = int.from_bytes(signature[:32], 'big'), int.from_bytes(signature[32:], 'big')
            public.verify(utils.encode_dss_signature(r, s), digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            return string(KEY_TYPE) + string(mpint(r) + mpint(s))


def profile_cards(reader):
    """Enroll a locally leased SSH profile, no legacy fallback or silent key addition."""
    with exclusive_card(reader) as connection:
        Card.exchange(connection, SSH_SELECT)
        count = Card.exchange(connection, SSH_COUNT)
        if len(count) != 1 or not 1 <= count[0] <= SSH_MAX_KEYS:
            raise ValueError('invalid SSH profile key count')
        return [Card(reader, index) for index in range(count[0])]


def load_certificate(path, ca_path):
    """Load an explicitly trusted, signed user certificate; no private key."""
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PublicFormat, SSHCertificate, SSHCertificateType,
        load_ssh_public_identity, load_ssh_public_key,
    )
    def bounded(p):
        return read_bounded(p, 65536).strip()
    cert = load_ssh_public_identity(bounded(path))
    ca = load_ssh_public_key(bounded(ca_path))
    if not isinstance(cert, SSHCertificate) or cert.type != SSHCertificateType.USER:
        raise ValueError('user SSH certificate required')
    def public_bytes(key):
        return key.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
    if public_bytes(cert.signature_key()) != public_bytes(ca):
        raise ValueError('certificate CA mismatch')
    cert.verify_cert_signature()
    fields = cert.public_bytes().split()
    raw = public_bytes(cert.public_key()).split()
    if (fields[0], raw[0]) not in ((CERT_TYPE, KEY_TYPE), (ED_CERT_TYPE, ED_TYPE), (RSA_CERT_TYPE, RSA_TYPE)):
        raise ValueError('unsupported certificate key type')
    identity = base64.b64decode(fields[1], validate=True)
    key = base64.b64decode(raw[1], validate=True)
    if not cert.valid_after <= time.time() < cert.valid_before:
        raise ValueError('certificate not currently valid')
    return identity, key, cert.valid_after, cert.valid_before


class KeyRing:
    """Explicit startup enrollment. Never auto-enroll a replacement card."""
    def __init__(self, cards, certificates=()):
        self.cards = {}
        self.certificates = {}
        for card in cards:
            key = card.identity()
            if key in self.cards:
                raise ValueError('duplicate public key')
            self.cards[key] = card
        if not self.cards or len(self.cards) > 8:
            raise ValueError('one to eight enrolled keys required')
        for path, ca_path in certificates:
            identity, key, start, end = load_certificate(path, ca_path)
            if key not in self.cards or identity in self.certificates or len(self.certificates) >= 8:
                raise ValueError('certificate must match an enrolled key; maximum eight unique certificates')
            self.certificates[identity] = (key, start, end)

    def identities(self):
        result = []
        for key, card in self.cards.items():
            try:
                if card.identity() == key:
                    result.append(key)
            except Exception:
                continue
        active = set(result)
        now = time.time()
        result.extend(identity for identity, (key, start, end) in self.certificates.items()
                      if key in active and start <= now < end)
        return result

    def sign(self, key, message, flags=0):
        certificate = self.certificates.get(key)
        if certificate is not None:
            key, start, end = certificate
            if not start <= time.time() < end:
                raise ValueError('certificate not currently valid')
        if key not in self.cards:
            raise ValueError('unknown key')
        signature = self.cards[key].sign(key, message, flags) if flags else self.cards[key].sign(key, message)
        if certificate is not None and not start <= time.time() < end:
            raise ValueError('certificate expired during signing')
        return signature


def identity_comment(key):
    kind = Reader(key).string()
    if kind == CERT_TYPE:
        return b'FlipIAM P-256 user certificate'
    if kind == ED_CERT_TYPE:
        return b'FlipIAM Ed25519 user certificate'
    if kind == ED_TYPE:
        return b'FlipIAM Ed25519 authentication'
    if kind == RSA_TYPE:
        return b'FlipIAM RSA authentication'
    if kind == RSA_CERT_TYPE:
        return b'FlipIAM RSA user certificate'
    return b'FlipIAM P-256 authentication'


def handle(card, request, expected=None):
    """List and sign only startup-pinned identities (legacy single-card compatible)."""
    try:
        if not request or len(request) > MAX_MESSAGE:
            return FAILURE
        r = Reader(request)
        command = r.take(1)
        if command == b'\x0b':
            r.end()
            if isinstance(card, KeyRing):
                keys = card.identities()
            else:
                if card.identity() != expected:
                    return FAILURE
                keys = [expected]
            return b'\x0c' + u32(len(keys)) + b''.join(string(key) + string(identity_comment(key)) for key in keys)
        if command == b'\x0d':
            key, message, flags = r.string(), r.string(), r.uint()
            r.end()
            if not isinstance(card, KeyRing) and key != expected:
                return FAILURE
            kind = Reader(key).string()
            if (kind in (RSA_TYPE, RSA_CERT_TYPE) and flags not in RSA_SHA2) or (kind not in (RSA_TYPE, RSA_CERT_TYPE) and flags != 0):
                return FAILURE
            return b'\x0e' + string(card.sign(key, message, flags) if flags else card.sign(key, message))
    except Exception:
        # Pas de credential, PIN ni payload signé ds logs ; erreurs PC/SC fail closed
        return FAILURE
    return FAILURE


def read_exact(connection, n, deadline=None):
    data = bytearray()
    while len(data) < n:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('SSH frame expired')
            connection.settimeout(remaining)
        part = connection.recv(n - len(data))
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError('SSH frame expired')
        if not part:
            if not data:
                return None
            raise ValueError('truncated frame')
        data.extend(part)
    return bytes(data)


def serve_client(connection, card, expected=None):
    connection.settimeout(15)
    while True:
        deadline = time.monotonic() + 15
        header = read_exact(connection, 4, deadline)
        if header is None:
            return
        n = struct.unpack('>I', header)[0]
        if not 0 < n <= MAX_MESSAGE:
            return
        request = read_exact(connection, n, deadline)
        if request is None:
            return
        response = handle(card, request, expected)
        connection.settimeout(15)
        connection.sendall(u32(len(response)) + response)


def main():
    from smartcard.System import readers
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reader', type=int, action='append', help='explicit PC/SC reader index (repeat for multiple readers)')
    parser.add_argument('--profile-reader', type=int, action='append', default=[], help='explicit reader running FlipIAM SSH keys CCID (repeatable)')
    parser.add_argument('--certificate', nargs=2, action='append', default=[], metavar=('CERT', 'CA_PUBLIC_KEY'), help='enroll a signed user certificate and its explicit CA public key (repeatable; cryptography >= 40)')
    args = parser.parse_args()
    devices = readers()
    if args.reader is None and not args.profile_reader:
        if args.certificate:
            parser.error('certificates require explicit --reader selection')
        for i, reader in enumerate(devices):
            print(f'{i}: {reader}')
        print('Single OpenPGP auth key: start CCID and use --reader INDEX.')
        print('Multiple auth keys: start SSH keys CCID and use --profile-reader INDEX.')
        return
    selected = (args.reader or []) + args.profile_reader
    if len(selected) > 8 or len(set(selected)) != len(selected) or any(not 0 <= i < len(devices) for i in selected):
        parser.error('select one to eight distinct valid reader indices')
    if os.name != 'posix' or not hasattr(socket, 'AF_UNIX'):
        parser.error('Unix-domain sockets on Linux/macOS are required')
    try:
        cards = [Card(devices[i]) for i in (args.reader or [])]
        for i in args.profile_reader:
            cards.extend(profile_cards(devices[i]))
        card = KeyRing(cards, args.certificate)
    except Exception as error:
        parser.error(f'could not enroll selected readers: {type(error).__name__}')
    # mkdtemp crée mode 0700 ; pas de socket accessible à tous ni préexistant
    with tempfile.TemporaryDirectory(prefix='flipiam-') as directory:
        sock = str(Path(directory) / 'agent.sock')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(sock)
            os.chmod(sock, 0o600)
            server.listen(4)
            print('SSH_AUTH_SOCK=' + shlex.quote(sock), flush=True)
            print('Agent running in foreground. Use Ctrl-C to stop.', flush=True)
            try:
                while True:
                    connection, _ = server.accept()
                    with connection:
                        try:
                            serve_client(connection, card)
                        except (OSError, ValueError):
                            pass
            except KeyboardInterrupt:
                pass


if __name__ == '__main__':
    main()
