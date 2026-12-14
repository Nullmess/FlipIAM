#!/usr/bin/env python3
"""Analyze numeric FIHW1 diagnostics; prepare a manual hardware campaign.

Logs are observations, not authenticated hardware or release evidence. Use test
profiles only; do not capture production credentials or raw protocol traffic.
"""
import argparse
import json
from pathlib import Path
import re
import sys

from evidence import ROOT, source_digest, write_report

MAX_BYTES = 16 * 1024 * 1024
MAX_EVENTS = 20000
ANSI = re.compile(r'\x1b\[[0-9;]*m')
PREFIX = re.compile(r'^(?:\d+\s+)?\[[IWE]\]\[(FlipIAM|FlipIAMModules)\]\s+FIHW1 (.*)$')
SCHEMA = {
    'start': 'free largest app job',
    'snapshot': 'free largest stack hz recognized version_ok security_version caps kdf oath vault keystore hid ccid cdc ble nfc',
    'worker_alloc': 'op requested free largest',
    'worker_low_memory': 'op requested free largest',
    'worker_begin': 'op',
    'worker_end': 'op ticks stack',
    'module': 'id phase free largest',
    'exit': 'free largest',
}
FLAGS = set('recognized version_ok oath vault keystore hid ccid cdc ble nfc'.split())
MODULES = ('fido', 'cards', 'backup', 'companion', 'card_setup')
PHASES = ('load_begin', 'load_end', 'load_fail', 'unload_begin', 'unload_end')
OPERATIONS = ('create', 'unlock', 'rewrap', 'export', 'restore', 'fido', 'pki_create', 'pki_csr', 'card', 'cert_import', 'cert_export', 'cert_delete', 'route', 'fido_sign', 'agreement', 'vault_test', 'native_delete')


def parse(line):
    m = PREFIX.fullmatch(ANSI.sub('', line).strip())
    if not m:
        return None
    tag, payload = m.groups()
    parts = payload.split(' ')
    event = parts[0]
    keys = SCHEMA.get(event, '').split()
    if not keys or len(parts) != len(keys) + 1 or (event == 'module') != (tag == 'FlipIAMModules'):
        raise ValueError('invalid diagnostic event')
    result = {'event': event}
    for key, part in zip(keys, parts[1:]):
        name, sep, value = part.partition('=')
        if not sep or name != key:
            raise ValueError('invalid diagnostic field')
        if key in ('id', 'phase'):
            if value not in (MODULES if key == 'id' else PHASES):
                raise ValueError('invalid module diagnostic')
        else:
            if not re.fullmatch(r'[0-9]{1,10}', value):
                raise ValueError('invalid diagnostic number')
            value = int(value)
            if value > 0xffffffff or (key in FLAGS and value > 1) or (key == 'kdf' and value > 2) or (key == 'op' and value >= len(OPERATIONS)):
                raise ValueError('diagnostic value out of range')
        result[key] = value
    if 'largest' in result and result['largest'] > result['free']:
        raise ValueError('inconsistent heap sample')
    if event == 'snapshot' and result['hz'] == 0:
        raise ValueError('zero tick frequency')
    if 'requested' in result and result['requested'] not in (5120, 7168):
        raise ValueError('unexpected worker stack budget')
    return result


def analyze(lines):
    events, issues, workers, modules = [], [], [], []
    pending = None
    active = {}
    hz = None
    started = ended = False
    for number, line in enumerate(lines, 1):
        try:
            e = parse(line)
        except ValueError as exc:
            issues.append(f'line {number}: {exc}')
            continue
        if e is None:
            continue
        if len(events) >= MAX_EVENTS:
            raise ValueError('too many diagnostic events; capture a shorter session')
        events.append(e)
        kind = e['event']
        if kind == 'start':
            if started:
                raise ValueError('multiple launches; use one capture per launch')
            started = True
        elif not started or ended:
            issues.append(f'line {number}: event outside launch')
        if kind == 'snapshot':
            if hz is not None and hz != e['hz']:
                issues.append(f'line {number}: tick frequency changed')
            hz = e['hz']
        elif kind == 'worker_alloc':
            if pending is not None:
                issues.append(f'line {number}: previous worker incomplete')
            pending = {**e, 'began': False}
        elif kind == 'worker_begin':
            if pending is None or pending['op'] != e['op'] or pending['began']:
                issues.append(f'line {number}: unmatched worker begin')
            else:
                pending['began'] = True
        elif kind == 'worker_end':
            if pending is None or pending['op'] != e['op'] or not pending['began']:
                issues.append(f'line {number}: unmatched worker end')
            else:
                workers.append({'operation': OPERATIONS[e['op']], 'ticks': e['ticks'],
                                'elapsed_ms': round(1000 * e['ticks'] / hz, 3) if hz else None,
                                'requested_stack_bytes': pending['requested'], 'reported_stack_free': e['stack'],
                                'heap_before_alloc_bytes': pending['free']})
                pending = None
        elif kind == 'module':
            mid, phase = e['id'], e['phase']
            previous = active.get(mid)
            if phase == 'load_begin' and previous is None:
                active[mid] = e
            elif phase in ('load_end', 'load_fail') and previous and previous['phase'] == 'load_begin':
                modules.append({'module': mid, 'phase': phase, 'heap_before_bytes': previous['free'], 'heap_after_bytes': e['free'], 'heap_delta_bytes': e['free'] - previous['free']})
                if phase == 'load_end':
                    active[mid] = e
                else:
                    del active[mid]
            elif phase == 'unload_begin' and previous and previous['phase'] == 'load_end':
                active[mid] = e
            elif phase == 'unload_end' and previous and previous['phase'] == 'unload_begin':
                modules.append({'module': mid, 'phase': phase, 'heap_before_bytes': previous['free'], 'heap_after_bytes': e['free'], 'heap_delta_bytes': e['free'] - previous['free']})
                del active[mid]
            else:
                issues.append(f'line {number}: unmatched module transition')
        elif kind == 'exit':
            ended = True
    if not started:
        issues.append('missing launch start')
    if not ended:
        issues.append('missing clean exit')
    if hz is None:
        issues.append('missing runtime snapshot')
    if pending is not None:
        issues.append('incomplete worker')
    if active:
        issues.append('incomplete module lifecycle')
    return {'format': 'FIHW1', 'capture_complete': not issues, 'issues': issues,
            'events': events, 'workers': workers, 'modules': modules,
            'min_sampled_heap_bytes': min((e['free'] for e in events if 'free' in e), default=None),
            'min_sampled_largest_block_bytes': min((e['largest'] for e in events if 'largest' in e), default=None),
            'low_memory_rejections': sum(e['event'] == 'worker_low_memory' for e in events),
            'release_certified': False, 'hardware_validated': False,
            'limitations': ['Untrusted log; not proof of firmware, build or successful cryptographic operation.',
                            'Heap snapshots include other firmware activity; not a leak detector or continuous minimum.',
                            'Stack value is the firmware-reported remaining stack; verify units against the actual SDK.',
                            'Tick durations include scheduling and diagnostics overhead.']}


CAMPAIGN = [
    ('boot', 'Build with the matching Weave SDK; record firmware, FAP SHA-256 and source digest. Launch and exit a disposable profile. Capture FIHW1 startup, snapshot and exit.'),
    ('memory', 'Repeat PIN unlock, backup, FIDO and card operations on disposable credentials. Repeat 20 load/unload cycles per module. Compare free heap, largest block, and remaining stack. Investigate crashes and low-memory refusals.'),
    ('oath_otp', 'Compare test HOTP/TOTP vectors with an independent client; verify counter advance, clock handling, static typing and cancellation. Test Yubico and challenge-response only with a disposable validator.'),
    ('fido_hid', 'Enroll and authenticate test ES256 and Ed25519 credentials, resident and nonresident. Test U2F, credential management, wrong RP, cancellation, expiry and disconnect with real clients.'),
    ('fido_ble_nfc', 'Repeat supported FIDO2 operations on BLE and NFC independently. Test reconnect and cancellation. Verify no late response after disconnect.'),
    ('cards_ssh_pki', 'Use real PC/SC, GnuPG, OpenSSH and OpenSSL clients; verify signatures, CSR, certificate binding, supported ECDH and profile isolation. Exercise refusal of unsupported operations.'),
    ('vault_keystore', 'Use disposable secrets and keys; test native migration, read, disable, delete, stale references and corrupt data. Check nonexportable keys are excluded from backup.'),
    ('companion', 'Test CDC FIP2/FIC2 with the Python client, local approval, cancellation, replay refusal, unplug before approval, and USB mode recovery. BLE companion remains unimplemented.'),
    ('backup_recovery', 'Export a disposable FIB1 and restore to a test profile. Verify supported Merge/Replace and refusal for native objects. Test interrupted migration only with expendable data and a recovery path.'),
    ('broker_security', 'Test physical-only approval, wrong profile/PIN, lockout, auto-lock, overlapping transport requests, cancellation and lease cleanup; never use production credentials.'),
]


def plan():
    return {'format': 'FIHW1-campaign', 'local_source_sha256': source_digest(), 'firmware': 'Weave 1.0.7', 'sdk_abi': '88.2',
            'device_observed': None, 'fap_sha256': None, 'release_certified': False,
            'capture_guidance': 'Use one launch per log. USB CLI may disconnect during exclusive USB leases; use a separate supported UART log capture where available. Keep raw logs private and use test credentials only.',
            'cases': [{'id': key, 'procedure': procedure, 'status': 'NOT_RUN', 'evidence': None} for key, procedure in CAMPAIGN]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument('--log', type=Path, help='one device launch, log exported as text')
    group.add_argument('--plan', action='store_true', help='generate unexecuted manual campaign')
    p.add_argument('--json', type=Path, required=True, help='output outside source directories (e.g. build/hardware.json)')
    args = p.parse_args()
    dest = args.json.resolve()
    if dest.is_relative_to(ROOT) and not dest.is_relative_to(ROOT/'build'):
        p.error('output must be outside source directories (or inside build/)')
    if args.log and dest == args.log.resolve():
        p.error('input and output must differ')
    try:
        # Jamais laisser un rapport OK précédent au chemin d'un appel raté
        dest.unlink(missing_ok=True)
        if args.plan:
            report = plan()
        else:
            if not args.log.is_file():
                raise ValueError('log must be a regular file')
            with args.log.open('rb') as stream:
                raw = stream.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError('log exceeds 16 MiB')
            report = analyze(raw.decode('utf-8', errors='replace').splitlines())
            report['local_source_sha256'] = source_digest()
        write_report(dest, report)
    except (OSError, ValueError) as exc:
        print(f'Hardware check: {exc}', file=sys.stderr)
        return 1
    print('Manual campaign prepared; no tests run.' if args.plan else f"Capture complete: {report['capture_complete']}; hardware NOT CERTIFIED")
    return 0 if args.plan or report['capture_complete'] else 1


if __name__ == '__main__':
    sys.exit(main())
