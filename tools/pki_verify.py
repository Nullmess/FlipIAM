#!/usr/bin/env python3
"""Host-side validation of public FlipIAM CSR or SPKI and X.509 chain before import.
Trust anchors must be supplied explicitly; no system trust or network fetching.
This does not modify the Flipper or handle private keys.
"""
import argparse
import base64
import ipaddress
import re
from pathlib import Path
import subprocess
import tempfile
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from safe_input import read_bounded

MAX_FILE = 1024 * 1024

def read(path):
    return read_bounded(path, MAX_FILE)

def strict_der(data, labels, loader):
    # Décoder exactement 1 objet PEM ; pas d'ignore silencieux des données voisines
    if data.lstrip().startswith(b'-----BEGIN'):
        match = re.fullmatch(rb'-----BEGIN ([A-Z ]+)-----\s+([A-Za-z0-9+/=\r\n]+)\s*-----END \1-----', data.strip())
        if not match or match[1] not in labels:
            raise ValueError('one PEM object of the expected type required')
        data = base64.b64decode(b''.join(match[2].split()), validate=True)
    obj = loader(data)
    if obj.public_bytes(Encoding.DER) != data:
        raise ValueError('noncanonical or trailing DER data')
    return obj


def load_cert(path):
    return strict_der(read(path), (b'CERTIFICATE',), x509.load_der_x509_certificate)


def tls_identity(leaf, hostname):
    # RFC 9525, SAN seul, IP exacte, wildcard label gauche entier seul
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise ValueError('TLS certificate requires subjectAltName') from exc
    if '%' in hostname:
        raise ValueError('scoped IP addresses are not certificate identities')
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address is not None:
        if address not in san.get_values_for_type(x509.IPAddress):
            raise ValueError('IP address does not match SAN')
        return ['-verify_ip', str(address)]
    if not hostname.isascii():
        raise ValueError('expected ASCII DNS name (IDNA A-label) or IP address')
    name = hostname.removesuffix('.').lower()
    label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    if len(name) > 253 or not re.fullmatch(label + r'(?:\.' + label + r')*', name, re.ASCII):
        raise ValueError('expected ASCII DNS name (IDNA A-label) or IP address')
    for value in san.get_values_for_type(x509.DNSName):
        if not value.isascii():
            continue
        pattern = value.lower()
        if pattern == name or (pattern.startswith('*.') and pattern.count('*') == 1 and
                name.count('.') == pattern.count('.') and name.split('.', 1)[-1] == pattern[2:]):
            return ['-verify_hostname', name]
    raise ValueError('DNS name does not match SAN')


def load_spki(path):
    raw = read(path)
    if raw.lstrip().startswith(b'-----BEGIN'):
        match = re.fullmatch(rb'-----BEGIN PUBLIC KEY-----\s+([A-Za-z0-9+/=\r\n]+)\s*-----END PUBLIC KEY-----', raw.strip())
        if not match:
            raise ValueError('one SPKI public key required')
        raw = base64.b64decode(b''.join(match[1].split()), validate=True)
    key = load_der_public_key(raw)
    if key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo) != raw:
        raise ValueError('noncanonical or trailing SPKI data')
    return key


def verify(csr_path, leaf_path, roots, intermediates=(), purpose='sslclient', crls=(), hostname=None, *, spki_path=None):
    if not roots or len(roots) > 16 or len(intermediates) > 16 or len(crls) > 16:
        raise ValueError('explicit trust anchors and bounded chain required')
    if purpose not in ('sslclient', 'sslserver', 'smimesign', 'smimeencrypt', 'any'):
        raise ValueError('unsupported certificate purpose')
    if purpose == 'sslserver' and not hostname:
        raise ValueError('server certificate verification requires hostname')
    if hostname and purpose != 'sslserver':
        raise ValueError('hostname only applies to server certificates')
    if (csr_path is None) == (spki_path is None):
        raise ValueError('exactly one CSR or SPKI reference required')
    if spki_path is not None:
        key = load_spki(spki_path)
    else:
        csr = strict_der(read(csr_path), (b'CERTIFICATE REQUEST', b'NEW CERTIFICATE REQUEST'), x509.load_der_x509_csr)
        if not csr.is_signature_valid:
            raise ValueError('invalid CSR signature')
        key = csr.public_key()
    leaf = load_cert(leaf_path)
    try:
        if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError('expected an end-entity certificate, not a CA')
    except x509.ExtensionNotFound:
        pass
    identity_args = tls_identity(leaf, hostname) if hostname else []
    if not ((isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)) or
            (isinstance(key, rsa.RSAPublicKey) and key.key_size in (2048, 3072) and key.public_numbers().e == 65537)):
        raise ValueError('FlipIAM P-256 or RSA-2048/3072 public key required')
    def spki(key): return key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    if spki(key) != spki(leaf.public_key()):
        raise ValueError('certificate does not match the reference key')
    if len(leaf.public_bytes(Encoding.DER)) > 1536:
        raise ValueError('certificate exceeds device storage limit')
    # Env ne choisit pas le trust store ; OpenSSL vérifie sigs, dates, extensions
    with tempfile.TemporaryDirectory(prefix='flipiam-pki-') as directory:
        root = Path(directory)
        for name, certs in [('roots', [load_cert(p) for p in roots]), ('chain', [load_cert(p) for p in intermediates]), ('leaf', [leaf])]:
            (root/name).write_bytes(b''.join(c.public_bytes(Encoding.PEM) for c in certs))
        command = ['openssl', 'verify', '-no-CAfile', '-no-CApath', '-no-CAstore', '-x509_strict', '-auth_level', '2', '-purpose', purpose, '-CAfile', str(root/'roots')]
        if intermediates: command += ['-untrusted', str(root/'chain')]
        command += identity_args
        if crls:
            pem = []
            for path in crls:
                crl = strict_der(read(path), (b'X509 CRL',), x509.load_der_x509_crl)
                pem.append(crl.public_bytes(Encoding.PEM))
            (root/'crls').write_bytes(b''.join(pem))
            command += ['-CRLfile', str(root/'crls'), '-crl_check_all']
        result = subprocess.run(command + [str(root/'leaf')], capture_output=True, timeout=30)
        if result.returncode:
            raise ValueError('certificate chain, purpose, time or revocation check failed')
    return leaf.public_bytes(Encoding.DER)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    reference = parser.add_mutually_exclusive_group(required=True)
    reference.add_argument('--csr', help='signed PKCS#10 request')
    reference.add_argument('--spki', help='exported public key (no proof of possession)')
    parser.add_argument('--leaf', required=True)
    parser.add_argument('--ca', action='append', required=True)
    parser.add_argument('--intermediate', action='append', default=[])
    parser.add_argument('--crl', action='append', default=[])
    parser.add_argument('--purpose', default='sslclient', choices=['sslclient','sslserver','smimesign','smimeencrypt','any'])
    parser.add_argument('--hostname', help='TLS server DNS name (ASCII/IDNA) or IP address; SAN required')
    parser.add_argument('--output', help='create a new DER file for manual import (never overwrite)')
    args = parser.parse_args()
    try:
        der = verify(args.csr, args.leaf, args.ca, args.intermediate, args.purpose, args.crl, args.hostname, spki_path=args.spki)
        if args.output:
            with open(args.output, 'xb') as stream: stream.write(der)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'Validation failed: {exc}\n')
    if args.spki:
        print('SPKI key binding and X.509 trust path verified; no proof of private-key possession.')
    else:
        print('CSR signature, key binding and X.509 trust path verified.')
    if not args.crl: print('Revocation NOT checked (no CRLs supplied).')

if __name__ == '__main__':
    main()
