#!/usr/bin/env python3
"""Local Yubico OTP verification building block (Python + cryptography).
The caller supplies a provisioned public ID, AES key and private ID from its
secret store. Only public ID and replay state are stored in SQLite. This is
not YubiCloud, an HTTP service or a complete user authentication service.
Use a protected database directory; never restore stale replay databases.
"""
import argparse
import getpass
import hmac
import os
from pathlib import Path
import sqlite3
import stat
import sys
from contextlib import closing
from dataclasses import dataclass

ALPHABET = 'cbdefghijklnrtuv'
HEX = '0123456789abcdef'


def modhex(data):
    return data.hex().translate(str.maketrans(HEX, ALPHABET))


def unmodhex(text):
    if len(text) % 2 or any(c not in ALPHABET for c in text):
        raise ValueError('invalid ModHex')
    return bytes.fromhex(text.translate(str.maketrans(ALPHABET, HEX)))


@dataclass(frozen=True, repr=False)
class Credential:
    public_id: bytes
    key: bytes
    private_id: bytes

    def __post_init__(self):
        if (not all(isinstance(x, bytes) for x in (self.public_id, self.key, self.private_id))
                or not 1 <= len(self.public_id) <= 16 or len(self.key) != 16 or len(self.private_id) != 6):
            raise ValueError('invalid credential lengths')

    def binding(self):
        # Clé AES haute entropie supposée ; lier état replay au seed, pas juste ID public
        return hmac.digest(self.key, b'FlipIAM Yubico replay v1\0' + self.private_id, 'sha256')


def decode(credential, otp):
    """Return (usage counter, session counter, timestamp); reject invalid OTPs."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    if not isinstance(otp, str) or len(otp) != len(credential.public_id)*2 + 32:
        raise ValueError('invalid OTP')
    raw = unmodhex(otp)
    if not hmac.compare_digest(raw[:-16], credential.public_id):
        raise ValueError('invalid OTP')
    decryptor = Cipher(algorithms.AES(credential.key), modes.ECB()).decryptor()
    block = decryptor.update(raw[-16:]) + decryptor.finalize()
    crc = 0xffff
    for byte in block:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x8408 if crc & 1 else 0)
    counter = int.from_bytes(block[6:8], 'little')
    # Compteur usage Yubico OTP normal = 15 bits, part de 1
    if not hmac.compare_digest(block[:6], credential.private_id) or crc != 0xf0b8 or not 1 <= counter <= 0x7fff:
        raise ValueError('invalid OTP')
    return counter, block[11], int.from_bytes(block[8:11], 'little')


class ReplayStore:
    """Single authoritative database; use a local filesystem with SQLite locking.
    A successful authentication is returned only after durable commit.
    Never auto-create a missing replay database or auto-enroll on verification.
    """
    def __init__(self, path):
        self.path = Path(path).absolute()

    def _check_parent(self):
        if os.name != 'posix':
            raise OSError('private POSIX state directory required')
        st = self.path.parent.stat()
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise OSError('state directory must be owned by current user and private (0700)')

    def _open(self):
        self._check_parent()
        st = self.path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise OSError('invalid replay database permissions')
        con = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True, timeout=5, isolation_level=None)
        try:
            con.execute('PRAGMA synchronous=FULL')
            return con
        except Exception:
            con.close()
            raise

    def initialize(self):
        self._check_parent()
        # Création explicite seule ; jamais remplacer une base compteur existante
        fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        with closing(self._open()) as con:
            con.execute('CREATE TABLE replay (public_id BLOB PRIMARY KEY, seed BLOB UNIQUE NOT NULL, '
                        'counter INTEGER NOT NULL CHECK(counter BETWEEN 0 AND 32767), '
                        'session INTEGER NOT NULL CHECK(session BETWEEN 0 AND 255)) WITHOUT ROWID')

    def enroll(self, credential, counter, session):
        """Trusted provisioning only, with a known last accepted counter pair."""
        if type(counter) is not int or type(session) is not int or not 0 <= counter <= 32767 or not 0 <= session <= 255 or (counter == 0 and session != 0):
            raise ValueError('invalid initial replay state')
        with closing(self._open()) as con:
            con.execute('INSERT INTO replay VALUES (?, ?, ?, ?)',
                        (credential.public_id, credential.binding(), counter, session))

    def verify(self, credential, otp):
        try:
            counter, session, _ = decode(credential, otp)
        except ValueError:
            return False
        with closing(self._open()) as con:
            # Update conditionnel + write lock évitent double dépense en parallèle
            con.execute('BEGIN IMMEDIATE')
            result = con.execute('UPDATE replay SET counter=?, session=? WHERE public_id=? AND seed=? '
                                 'AND (counter<? OR (counter=? AND session<?))',
                                 (counter, session, credential.public_id, credential.binding(), counter, counter, session))
            accepted = result.rowcount == 1
            con.execute('COMMIT')
            return accepted


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--database', required=True, help='state file inside an existing private 0700 directory')
    commands = p.add_subparsers(dest='command', required=True)
    commands.add_parser('init')
    enroll = commands.add_parser('enroll')
    enroll.add_argument('--public-id', required=True, help='hexadecimal, as provisioned on FlipIAM')
    enroll.add_argument('--last-counter', required=True, type=int)
    enroll.add_argument('--last-session', required=True, type=int)
    verify = commands.add_parser('verify')
    verify.add_argument('--public-id', required=True, help='hexadecimal, as provisioned on FlipIAM')
    args = p.parse_args()
    store = ReplayStore(args.database)
    try:
        if args.command == 'init':
            store.initialize()
            print('INITIALIZED')
            return 0
        # Pas de credentials ni OTP ds args shell, logs ou SQLite
        if not sys.stdin.isatty():
            raise OSError('interactive terminal required; use Python API for integration')
        credential = Credential(bytes.fromhex(args.public_id), bytes.fromhex(getpass.getpass('AES key (hex): ')),
                                bytes.fromhex(getpass.getpass('Private ID (hex): ')))
        if args.command == 'enroll':
            store.enroll(credential, args.last_counter, args.last_session)
            print('ENROLLED')
            return 0
        accepted = store.verify(credential, getpass.getpass('OTP: '))
        print('OK' if accepted else 'REJECTED')
        return 0 if accepted else 1
    except (ValueError, OSError, sqlite3.Error, ImportError):
        print('Verification/provisioning unavailable or rejected', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
