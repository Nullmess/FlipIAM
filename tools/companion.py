#!/usr/bin/env python3
"""FlipIAM Companion file transfers, CDC/BLE OATH provisioning and authorized downloads.
Use an explicit local directory or copy via a trusted Flipper file-transfer
client. No remote PIN, private-key export, or unattended device operations.
"""
import argparse
import asyncio
import getpass
import hashlib
import hmac
import os
from pathlib import Path
import re
import struct
import sys
import time
import tempfile
import warnings

from oath_qr import decode, validate, MAX_URI
from safe_input import read_bounded

REQUEST_DOMAIN = b'FlipIAM OATH provisioning v2'
RECEIPT_DOMAIN = b'FlipIAM OATH receipt v2'
MAX_PACKET = MAX_URI + 32
BACKUP_HEADER, BACKUP_RECORD, MAX_ENTRIES = 152, 176, 64
MAX_CERT = 1536
BLE_SERVICE = '8d4c1600-3e72-4f91-ae35-6e8c9af1d642'
BLE_WRITE = '8d4c1601-3e72-4f91-ae35-6e8c9af1d642'
BLE_RECEIPT = '8d4c1602-3e72-4f91-ae35-6e8c9af1d642'
BLE_PACKET = 20
EXPORT_KINDS = {'backup': 1, 'certificate': 2, 'csr': 3, 'spki': 4, 'inventory': 5}
EXPORT_REQUEST_DOMAIN = b'FlipIAM export request v1'
EXPORT_SESSION_DOMAIN = b'FlipIAM export session v1'
EXPORT_CHUNK = 256
EXPORT_HEADER = 71


def read_file(path, limit):
    return read_bounded(path, limit)

def write_new(path, data):
    # Jamais remplacer paquet, reçu, backup ou cert existant
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        if stream.write(data) != len(data):
            raise OSError('short write')
        stream.flush()
        os.fsync(stream.fileno())
    if read_file(path, len(data)) != data:
        raise OSError('destination readback mismatch')


def transfer_key(code, domain):
    if not isinstance(code, str) or not re.fullmatch(r'[0-9a-fA-F]{32}', code):
        raise ValueError('invalid one-time key')
    return hmac.digest(bytes.fromhex(code), domain, 'sha256')


def request(uri, code):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    plain = validate(uri).encode('ascii')
    nonce = os.urandom(12)
    return b'FIP2' + nonce + AESGCM(transfer_key(code, REQUEST_DOMAIN)).encrypt(nonce, plain, b'FIP2')


def verify_receipt(packet, receipt, code):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if not 32 < len(packet) <= MAX_PACKET or packet[:4] != b'FIP2' or len(receipt) != 36 or receipt[:4] != b'FIC2':
        raise ValueError('invalid request or receipt framing')
    try:
        validate(AESGCM(transfer_key(code, REQUEST_DOMAIN)).decrypt(packet[4:16], packet[16:], b'FIP2').decode('ascii'))
    except (InvalidTag, UnicodeError) as exc:
        raise ValueError('request authentication failed') from exc
    expected = hmac.digest(transfer_key(code, RECEIPT_DOMAIN), packet, 'sha256')
    if not hmac.compare_digest(receipt[4:], expected):
        raise ValueError('receipt authentication failed')


def live_exchange(port, packet, code, timeout=120):
    """One request on a dedicated CDC stream. Never automatically retry."""
    if not 32 < len(packet) <= MAX_PACKET or packet[:4] != b'FIP2':
        raise ValueError('invalid live request')
    if not 0 < timeout <= 120:
        raise ValueError('invalid timeout')
    deadline = time.monotonic() + timeout
    frame = struct.pack('>H', len(packet)) + packet
    # Chunks CDC < 64 o et polling 25 ms ; éviter de saturer la file firmware finie
    for offset in range(0, len(frame), 64):
        if time.monotonic() >= deadline:
            raise OSError('request expired')
        chunk = frame[offset:offset + 64]
        if port.write(chunk) != len(chunk):
            raise OSError('short request write')
        if offset + len(chunk) < len(frame):
            time.sleep(0.05)
    receipt = bytearray()
    while len(receipt) < 36:
        if time.monotonic() >= deadline:
            raise OSError('receipt timed out')
        chunk = port.read(36 - len(receipt))
        if len(chunk) > 36 - len(receipt):
            raise ValueError('oversized receipt')
        receipt.extend(chunk)
    if time.monotonic() >= deadline:
        raise OSError('receipt expired')
    verify_receipt(packet, bytes(receipt), code)
    # ACK seulement après MAC reçu vérifié ; échec écriture peut être importé ; jamais retry
    if port.write(receipt) != len(receipt):
        raise OSError('short acknowledgement write')
    return bytes(receipt)


def provision_usb(device, uri, code):
    import serial  # Dépendance pyserial optionnelle ; CDC dédié, pas RPC
    packet = request(uri, code)
    with serial.Serial(device, baudrate=115200, timeout=0.25, write_timeout=2) as port:
        return live_exchange(port, packet, code)


async def ble_exchange(client, packet, code, timeout=120):
    """One authenticated request over ordered GATT writes and indications."""
    if not 32 < len(packet) <= MAX_PACKET or packet[:4] != b'FIP2' or not 0 < timeout <= 120:
        raise ValueError('invalid BLE request or timeout')
    service = client.services.get_service(BLE_SERVICE)
    if service is None:
        raise ValueError('Companion service missing')
    write = service.get_characteristic(BLE_WRITE)
    indication = service.get_characteristic(BLE_RECEIPT)
    if write is None or indication is None or 'write' not in write.properties or 'indicate' not in indication.properties:
        raise ValueError('Companion characteristic contract mismatch')
    queue = asyncio.Queue(maxsize=2)
    invalid = False
    received = 0
    def on_receipt(sender, data):
        nonlocal invalid, received
        # 2 valeurs ATT ordonnées exactes ; pas de file de données arbitraires
        if invalid or received >= 36 or len(data) != min(BLE_PACKET, 36-received) or queue.full():
            invalid = True
            return
        received += len(data)
        queue.put_nowait(bytes(data))
    async def exchange():
        await client.start_notify(indication, on_receipt)
        try:
            frame = struct.pack('>H', len(packet)) + packet
            async def send(data):
                for offset in range(0, len(data), BLE_PACKET):
                    if invalid or not client.is_connected:
                        raise OSError('BLE session lost')
                    await client.write_gatt_char(write, data[offset:offset+BLE_PACKET], response=True)
                    # Firmware poll une file finie, pas le thread radio
                    if offset+BLE_PACKET < len(data):
                        await asyncio.sleep(0.05)
            await send(frame)
            receipt = bytearray()
            while len(receipt) < 36:
                if invalid or not client.is_connected:
                    raise OSError('BLE receipt invalid or disconnected')
                try:
                    receipt.extend(await asyncio.wait_for(queue.get(), 0.25))
                except asyncio.TimeoutError:
                    continue
            if invalid or not client.is_connected:
                raise OSError('BLE receipt invalid or disconnected')
            verify_receipt(packet, bytes(receipt), code)
            await send(receipt)
            return bytes(receipt)
        finally:
            if client.is_connected:
                # Firmware libère service dès écho ; preuve = reçu authentifié, pas unsubscribe
                try:
                    await asyncio.wait_for(client.stop_notify(indication), 2)
                except Exception:
                    pass
    return await asyncio.wait_for(exchange(), timeout)


async def provision_ble(device, uri, code):
    from bleak import BleakClient  # Dépendance optionnelle ; pair explicite seul
    from bleak.exc import BleakError
    packet = request(uri, code)
    async def connect():
        async with BleakClient(device, timeout=45, pair=True) as client:
            return await ble_exchange(client, packet, code)
    try:
        return await asyncio.wait_for(connect(), 120)
    except BleakError as exc:
        raise OSError('BLE operation failed') from exc


def validate_backup(data):
    if len(data) < BACKUP_HEADER or data[:4] != b'FIB1':
        raise ValueError('not a FIB1 backup')
    rounds, count = struct.unpack_from('<II', data, 112)
    if not 10000 <= rounds <= 2000000 or count > MAX_ENTRIES or len(data) != BACKUP_HEADER + count * BACKUP_RECORD:
        raise ValueError('invalid FIB1 framing')
    ids = [data[i:i+16] for i in range(BACKUP_HEADER, len(data), BACKUP_RECORD)]
    if not re.fullmatch(rb'[0-9a-f]{16}', data[4:20]) or any(not re.fullmatch(rb'[0-9a-f]{16}', i) for i in ids) or len(set(ids)) != count:
        raise ValueError('invalid FIB1 identifiers')


def copy_backup(source, target):
    data = read_file(source, BACKUP_HEADER + MAX_ENTRIES * BACKUP_RECORD)
    validate_backup(data)
    write_new(target, data)
    return hashlib.sha256(data).hexdigest()


def public_object(source, kind):
    return parse_public_object(read_file(source, 1024 * 1024), kind)


def parse_public_object(raw, kind):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from pki_verify import strict_der
    if kind == 'csr':
        obj = strict_der(raw, (b'CERTIFICATE REQUEST', b'NEW CERTIFICATE REQUEST'), x509.load_der_x509_csr)
        if not obj.is_signature_valid:
            raise ValueError('invalid CSR signature')
        return obj.public_bytes(serialization.Encoding.DER), obj.public_key()
    if kind == 'certificate':
        obj = strict_der(raw, (b'CERTIFICATE',), x509.load_der_x509_certificate)
        return obj.public_bytes(serialization.Encoding.DER), obj.public_key()
    if kind != 'spki':
        raise ValueError('unsupported public object')
    key = serialization.load_der_public_key(raw)
    if key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != raw:
        raise ValueError('expected one canonical DER SPKI')
    return raw, key


def stage_certificate(source, identity, kind, target):
    from cryptography.hazmat.primitives import serialization
    der, key = public_object(source, 'certificate')
    if len(der) > MAX_CERT:
        raise ValueError('certificate exceeds FlipIAM limit')
    if kind not in ('csr', 'spki'):
        raise ValueError('expected CSR or SPKI')
    _, expected = public_object(identity, kind)
    def spki(k):
        return k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if spki(key) != spki(expected):
        raise ValueError('certificate and identity do not match')
    write_new(target, der)


def export_request(kind, code):
    if kind not in EXPORT_KINDS:
        raise ValueError('invalid export kind')
    prefix = b'FIX1' + bytes([EXPORT_KINDS[kind]]) + os.urandom(16)
    return prefix + hmac.digest(transfer_key(code, EXPORT_REQUEST_DOMAIN), prefix, 'sha256')


class ExportDownload:
    """Verify a request-bound header, ordered AEAD records and whole-file digest."""
    def __init__(self, kind, code, packet, header):
        if (kind not in EXPORT_KINDS or len(packet) != 53 or
                packet[:5] != b'FIX1' + bytes([EXPORT_KINDS[kind]]) or
                not hmac.compare_digest(packet[21:], hmac.digest(transfer_key(code, EXPORT_REQUEST_DOMAIN), packet[:21], 'sha256'))):
            raise ValueError('invalid export request')
        session = hmac.digest(transfer_key(code, EXPORT_SESSION_DOMAIN), packet, 'sha256')
        key = lambda label: hmac.digest(session, label, 'sha256')
        if (len(header) != EXPORT_HEADER or header[:5] != b'FIX2' + packet[4:5] or
                not hmac.compare_digest(header[39:], hmac.digest(key(b'header'), header[:39], 'sha256'))):
            raise ValueError('invalid export header')
        self.size = int.from_bytes(header[5:7], 'big')
        if kind == 'backup':
            valid = BACKUP_HEADER <= self.size <= BACKUP_HEADER + MAX_ENTRIES * BACKUP_RECORD and (self.size - BACKUP_HEADER) % BACKUP_RECORD == 0
        elif kind == 'inventory':
            valid = 5 <= self.size <= 5+42*MAX_ENTRIES and (self.size-5)%42 == 0
        else:
            valid = 0 < self.size <= (MAX_CERT if kind == 'certificate' else 1024)
        if not valid:
            raise ValueError('export exceeds bounds')
        self.kind, self.header, self.seq = kind, header, 0
        self.key = key(b'data')
        self.ack = b'FIX3' + hmac.digest(key(b'ack'), header, 'sha256')
        self.data = bytearray()

    def next_size(self):
        return min(EXPORT_CHUNK, self.size - len(self.data))

    def record(self, ciphertext):
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        n = self.next_size()
        if not n or len(ciphertext) != n + 16:
            raise ValueError('invalid export record size')
        seq = (self.seq + 1).to_bytes(4, 'big')
        try:
            plain = AESGCM(self.key).decrypt(bytes(8) + seq, ciphertext, self.header[:39] + seq)
        except InvalidTag as exc:
            raise ValueError('export record authentication failed') from exc
        self.data.extend(plain)
        self.seq += 1

    def publish(self, target):
        if len(self.data) != self.size or not hmac.compare_digest(hashlib.sha256(self.data).digest(), self.header[7:39]):
            raise ValueError('export digest mismatch')
        data = bytes(self.data)
        if self.kind == 'backup':
            validate_backup(data)
        elif self.kind == 'inventory':
            parse_inventory(data)
        else:
            der, _ = parse_public_object(data, self.kind)
            if der != data:
                raise ValueError('noncanonical public export')
        # Staging ds dossier cible, fsync + relecture, publier sans écraser ; pas de nom partiel
        target = Path(target)
        with tempfile.TemporaryDirectory(prefix='.flipiam-', dir=target.parent) as tmp:
            staged = Path(tmp) / 'verified'
            write_new(staged, data)
            os.link(staged, target)
        return self.ack


def download_exchange(port, kind, code, target, timeout=120):
    if not 0 < timeout <= 120:
        raise ValueError('invalid timeout')
    packet = export_request(kind, code)
    deadline = time.monotonic() + timeout
    def send(data):
        if time.monotonic() >= deadline or port.write(data) != len(data):
            raise OSError('export write failed or expired')
    def read(n):
        data = bytearray()
        while len(data) < n:
            if time.monotonic() >= deadline:
                raise OSError('export timed out')
            chunk = port.read(n - len(data))
            if len(chunk) > n - len(data):
                raise ValueError('oversized export read')
            data.extend(chunk)
        if time.monotonic() >= deadline:
            raise OSError('export expired')
        return bytes(data)
    send(struct.pack('>H', len(packet)) + packet)
    download = ExportDownload(kind, code, packet, read(EXPORT_HEADER))
    while download.next_size():
        download.record(read(download.next_size() + 16))
    if time.monotonic() >= deadline:
        raise OSError('export expired')
    ack = download.publish(target)
    send(ack)
    return hashlib.sha256(download.data).hexdigest()


async def download_ble_exchange(client, kind, code, target, timeout=120):
    if not 0 < timeout <= 120:
        raise ValueError('invalid timeout')
    packet = export_request(kind, code)
    service = client.services.get_service(BLE_SERVICE)
    if service is None:
        raise ValueError('Companion service missing')
    write, indication = service.get_characteristic(BLE_WRITE), service.get_characteristic(BLE_RECEIPT)
    if write is None or indication is None or 'write' not in write.properties or 'indicate' not in indication.properties:
        raise ValueError('Companion characteristic contract mismatch')
    queue, pending = asyncio.Queue(maxsize=32), bytearray()
    invalid = False
    def on_data(sender, data):
        nonlocal invalid
        if invalid or not 0 < len(data) <= BLE_PACKET or queue.full():
            invalid = True
            return
        queue.put_nowait(bytes(data))
    def check():
        if invalid or not client.is_connected:
            raise OSError('BLE session lost or invalid')
    async def send(data):
        for offset in range(0, len(data), BLE_PACKET):
            check()
            await client.write_gatt_char(write, data[offset:offset+BLE_PACKET], response=True)
            if offset+BLE_PACKET < len(data):
                await asyncio.sleep(0.05)
    async def read(n):
        while len(pending) < n:
            check()
            try:
                pending.extend(await asyncio.wait_for(queue.get(), 0.25))
            except asyncio.TimeoutError:
                continue
        check()
        data = bytes(pending[:n]); del pending[:n]
        return data
    async def exchange():
        await client.start_notify(indication, on_data)
        try:
            await send(struct.pack('>H', len(packet)) + packet)
            download = ExportDownload(kind, code, packet, await read(EXPORT_HEADER))
            while download.next_size():
                download.record(await read(download.next_size() + 16))
            check()
            if pending or not queue.empty():
                raise ValueError('trailing export data')
            ack = download.publish(target)
            await send(ack)
            return hashlib.sha256(download.data).hexdigest()
        finally:
            if client.is_connected:
                try:
                    await asyncio.wait_for(client.stop_notify(indication), 2)
                except Exception:
                    pass
    return await asyncio.wait_for(exchange(), timeout)


def download_usb(device, kind, code, target):
    import serial
    with serial.Serial(device, baudrate=115200, timeout=0.25, write_timeout=2) as port:
        return download_exchange(port, kind, code, target)


async def download_ble(device, kind, code, target):
    from bleak import BleakClient
    from bleak.exc import BleakError
    async def connect():
        async with BleakClient(device, timeout=45, pair=True) as client:
            return await download_ble_exchange(client, kind, code, target)
    try:
        return await asyncio.wait_for(connect(), 120)
    except BleakError as exc:
        raise OSError('BLE operation failed') from exc


def parse_inventory(data):
    if len(data) < 5 or data[:4] != b'FII1' or data[4] > MAX_ENTRIES or len(data) != 5+42*data[4]:
        raise ValueError('invalid inventory framing')
    kinds = {6:'FIDO', 7:'PKI', 8:'SSH SK', 9:'PIV', 10:'OpenPGP'}
    result, seen = [], set()
    for offset in range(5, len(data), 42):
        kind, ident, name = data[offset], data[offset+1:offset+17], data[offset+17:offset+42]
        if kind not in kinds or not re.fullmatch(rb'[0-9a-f]{16}', ident) or ident in seen or b'\0' not in name:
            raise ValueError('invalid inventory record')
        seen.add(ident)
        result.append({'kind': kinds[kind], 'id': ident.decode('ascii'), 'name': name.split(b'\0',1)[0].decode('utf-8',errors='replace')})
    return result


UPLOAD_KINDS = {'backup':1,'certificate':2}
UPLOAD_REQUEST_DOMAIN = b'FlipIAM upload request v1'
UPLOAD_SESSION_DOMAIN = b'FlipIAM upload session v1'


class Upload:
    """One locally approved upload. FIU3 acknowledges staging, never restore."""
    def __init__(self, kind, data, code):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        if kind == 'backup':
            validate_backup(data)
        elif kind == 'certificate':
            der, _ = parse_public_object(data, kind)
            if der != data or len(data) > MAX_CERT:
                raise ValueError('expected bounded DER certificate')
        else:
            raise ValueError('invalid upload kind')
        self.data = bytes(data)
        self.header = b'FIU1' + bytes([UPLOAD_KINDS[kind]]) + struct.pack('>H',len(data)) + os.urandom(16) + hashlib.sha256(data).digest()
        self.packet = self.header + hmac.digest(transfer_key(code, UPLOAD_REQUEST_DOMAIN),self.header,'sha256')
        session = hmac.digest(transfer_key(code,UPLOAD_SESSION_DOMAIN),self.packet,'sha256')
        subkey = lambda label: hmac.digest(session,label,'sha256')
        self.aead = AESGCM(subkey(b'data'))
        self.ready = b'FIU2'+hmac.digest(subkey(b'ready'),self.header,'sha256')
        self.receipt = b'FIU3'+hmac.digest(subkey(b'staged'),self.header,'sha256')

    def records(self):
        for offset in range(0,len(self.data),EXPORT_CHUNK):
            seq = (offset//EXPORT_CHUNK+1).to_bytes(4,'big')
            yield self.aead.encrypt(bytes(8)+seq,self.data[offset:offset+EXPORT_CHUNK],self.header+seq)

    def check(self, actual, expected):
        if not hmac.compare_digest(actual,expected):
            raise ValueError('upload response authentication failed')


def upload_exchange(port, kind, data, code, timeout=120):
    if not 0 < timeout <= 120:
        raise ValueError('invalid timeout')
    u=Upload(kind,data,code); deadline=time.monotonic()+timeout
    def send(message):
        for offset in range(0,len(message),64):
            part=message[offset:offset+64]
            if time.monotonic()>=deadline or port.write(part)!=len(part):
                raise OSError('upload write failed or expired')
            time.sleep(0.05)
    def read(n):
        result=bytearray()
        while len(result)<n:
            if time.monotonic()>=deadline:
                raise OSError('upload expired')
            part=port.read(n-len(result))
            if len(part)>n-len(result):
                raise ValueError('oversized upload response')
            result.extend(part)
        if time.monotonic()>=deadline:
            raise OSError('upload expired')
        return bytes(result)
    send(struct.pack('>H',len(u.packet))+u.packet)
    u.check(read(36),u.ready)
    for record in u.records():
        send(record)
    u.check(read(36),u.receipt)
    send(u.receipt)
    return hashlib.sha256(data).hexdigest()


async def upload_ble_exchange(client,kind,data,code,timeout=120):
    if not 0 < timeout <= 120:
        raise ValueError('invalid timeout')
    u=Upload(kind,data,code)
    service=client.services.get_service(BLE_SERVICE)
    if service is None:
        raise ValueError('Companion service missing')
    write, indication=service.get_characteristic(BLE_WRITE),service.get_characteristic(BLE_RECEIPT)
    if write is None or indication is None or 'write' not in write.properties or 'indicate' not in indication.properties:
        raise ValueError('Companion characteristic contract mismatch')
    queue=asyncio.Queue(maxsize=8); pending=bytearray(); invalid=False
    def on_data(sender,part):
        nonlocal invalid
        if invalid or not 0<len(part)<=BLE_PACKET or queue.full():
            invalid=True
        else:
            queue.put_nowait(bytes(part))
    def check():
        if invalid or not client.is_connected:
            raise OSError('BLE session lost or invalid')
    async def send(message):
        for offset in range(0,len(message),BLE_PACKET):
            check()
            await client.write_gatt_char(write,message[offset:offset+BLE_PACKET],response=True)
            await asyncio.sleep(0.05)
    async def read(n):
        while len(pending)<n:
            check()
            try:
                pending.extend(await asyncio.wait_for(queue.get(),0.25))
            except asyncio.TimeoutError:
                continue
        check()
        result=bytes(pending[:n]);del pending[:n]
        if pending or not queue.empty():
            raise ValueError('trailing upload response')
        return result
    async def exchange():
        await client.start_notify(indication,on_data)
        try:
            await send(struct.pack('>H',len(u.packet))+u.packet)
            u.check(await read(36),u.ready)
            for record in u.records():
                await send(record)
            u.check(await read(36),u.receipt)
            # Renvoyer le reçu vérifié pour fermer la session device
            await send(u.receipt)
            return hashlib.sha256(data).hexdigest()
        finally:
            if client.is_connected:
                try:
                    await asyncio.wait_for(client.stop_notify(indication),2)
                except Exception:
                    pass
    return await asyncio.wait_for(exchange(),timeout)


def upload_usb(device,kind,data,code):
    import serial
    with serial.Serial(device,baudrate=115200,timeout=0.25,write_timeout=2) as port:
        return upload_exchange(port,kind,data,code)


async def upload_ble(device,kind,data,code):
    from bleak import BleakClient
    from bleak.exc import BleakError
    async def connect():
        async with BleakClient(device,timeout=45,pair=True) as client:
            return await upload_ble_exchange(client,kind,data,code)
    try:
        return await asyncio.wait_for(connect(),120)
    except BleakError as exc:
        raise OSError('BLE operation failed') from exc


def secret(prompt):
    if not sys.stdin.isatty():
        raise ValueError('interactive terminal required')
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        return getpass.getpass(prompt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    create = sub.add_parser('provision', help='prepare encrypted FIP2 from QR or private URI input')
    create.add_argument('--qr', type=Path)
    create.add_argument('output', type=Path, nargs='?', default=Path('provision.fip'))
    live = sub.add_parser('provision-usb', help='send FIP2 on the dedicated Weave CDC port')
    live.add_argument('port', help='explicit CDC device, e.g. /dev/ttyACM0 or COM4')
    live.add_argument('--qr', type=Path)
    ble = sub.add_parser('provision-ble', help='send FIP2 to an explicit Weave Companion BLE peer')
    ble.add_argument('device', help='explicit BLE address or platform UUID')
    ble.add_argument('--qr', type=Path)
    for command in ('download-usb', 'download-ble'):
        download = sub.add_parser(command, help='receive a freshly PIN-exported file after local approval')
        download.add_argument('device', help='explicit CDC port or BLE address/platform UUID')
        download.add_argument('kind', choices=EXPORT_KINDS)
        download.add_argument('target', type=Path)
    for command in ('upload-usb', 'upload-ble'):
        upload = sub.add_parser(command, help='stage a backup or certificate after local approval')
        upload.add_argument('device')
        upload.add_argument('kind', choices=UPLOAD_KINDS)
        upload.add_argument('source', type=Path)
    inv = sub.add_parser('inventory-show', help='display an authorized identity metadata inventory')
    inv.add_argument('source', type=Path)
    check = sub.add_parser('receipt', help='verify FIC2 against retained FIP2 and one-time key')
    check.add_argument('request', type=Path)
    check.add_argument('receipt', type=Path)
    backup = sub.add_parser('backup-copy', help='copy opaque FIB1 without unlocking it')
    backup.add_argument('source', type=Path)
    backup.add_argument('target', type=Path)
    pub = sub.add_parser('public-copy', help='copy one validated public PKI object as DER')
    pub.add_argument('kind', choices=('csr', 'certificate', 'spki'))
    pub.add_argument('source', type=Path)
    pub.add_argument('target', type=Path)
    cert = sub.add_parser('certificate-stage', help='stage matching certificate; does not validate CA trust')
    cert.add_argument('certificate', type=Path)
    group = cert.add_mutually_exclusive_group(required=True)
    group.add_argument('--csr', type=Path)
    group.add_argument('--spki', type=Path)
    cert.add_argument('target', type=Path, nargs='?', default=Path('certificate.der'))
    args = parser.parse_args()
    try:
        if args.command == 'provision':
            uri = decode(args.qr) if args.qr else secret('OATH URI (private): ')
            code = secret('One-time key (both hex lines): ')
            write_new(args.output, request(uri, code))
            print('Keep an encrypted local copy. Transfer as provision.fip; remove any old provision.fir first. Confirm on device.')
        elif args.command in ('provision-usb', 'provision-ble'):
            uri = decode(args.qr) if args.qr else secret('OATH URI (private): ')
            code = secret('One-time key (both hex lines): ')
            print('Confirm the account and profile on FlipIAM. Do not disconnect until verified.')
            if args.command == 'provision-usb':
                provision_usb(args.port, uri, code)
            else:
                asyncio.run(provision_ble(args.device, uri, code))
            print('Authenticated import receipt verified. No hardware attestation.')
        elif args.command in ('download-usb', 'download-ble'):
            if os.path.lexists(args.target):
                raise ValueError('destination already exists')
            code = secret('One-time export key (both hex lines): ')
            print('Verify the file and profile on FlipIAM and confirm locally.')
            digest = (download_usb(args.device, args.kind, code, args.target) if args.command == 'download-usb'
                      else asyncio.run(download_ble(args.device, args.kind, code, args.target)))
            print('Verified file SHA-256:', digest)
        elif args.command in ('upload-usb','upload-ble'):
            if args.kind == 'backup':
                data = read_file(args.source, BACKUP_HEADER + MAX_ENTRIES*BACKUP_RECORD)
                validate_backup(data)
            else:
                data, _ = public_object(args.source,'certificate')
                if len(data)>MAX_CERT:
                    raise ValueError('certificate exceeds FlipIAM limit')
            code = secret('One-time upload key (both hex lines): ')
            digest = (upload_usb(args.device,args.kind,data,code) if args.command == 'upload-usb' else asyncio.run(upload_ble(args.device,args.kind,data,code)))
            print('File staged, SHA-256:',digest)
            print('Complete the PIN-authorized restore or certificate import locally. The receipt does not confirm import.')
        elif args.command == 'inventory-show':
            import json
            print(json.dumps(parse_inventory(read_file(args.source,5+42*MAX_ENTRIES)),ensure_ascii=True,indent=2))
        elif args.command == 'receipt':
            verify_receipt(read_file(args.request, MAX_PACKET), read_file(args.receipt, 36), secret('One-time key: '))
            print('Receipt matches the request. This is shared-key confirmation, not device attestation.')
        elif args.command == 'backup-copy':
            print('SHA-256:', copy_backup(args.source, args.target))
            print('Framing and copy checked; authenticity requires the device restore and source PIN.')
        elif args.command == 'public-copy':
            der, _ = public_object(args.source, args.kind)
            write_new(args.target, der)
            print('Public object copied; certificate trust is not checked.')
        else:
            stage_certificate(args.certificate, args.csr or args.spki, 'csr' if args.csr else 'spki', args.target)
            print('Public key matches. Validate CA trust separately, then confirm import on device.')
    except (ValueError, OSError, ImportError, getpass.GetPassWarning, EOFError, TimeoutError):
        print('Companion operation failed. Check device and destination before retrying; a verified file may already exist.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
