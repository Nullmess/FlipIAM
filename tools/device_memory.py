#!/usr/bin/env python3
"""Bounded, read-only Flipper CLI memory probe; no app launch or device writes."""
import argparse
import json
import os
from pathlib import Path
import re
import sys
import time

PROMPT = b'>: '
MAX_OUTPUT = 65536
BLOCK = re.compile(r'^\s*A\s+(?:0x)?[0-9a-fA-F]+\s+S\s+(\d+)\s*$', re.M)


class PromptTimeout(TimeoutError):
    def __init__(self, received):
        self.received = received
        super().__init__(f'Flipper CLI prompt timeout ({received} bytes received)')


def read_prompt(port, timeout=8):
    deadline = time.monotonic() + timeout
    data = bytearray()
    while time.monotonic() < deadline:
        data.extend(port.read(min(4096, max(1, port.in_waiting))))
        if len(data) > MAX_OUTPUT:
            raise ValueError('CLI response exceeds diagnostic limit')
        if data.endswith(PROMPT):
            return data[:-len(PROMPT)].decode('utf-8', errors='replace')
    raise PromptTimeout(len(data))


def start_cli(port):
    """Weave opens a new shell on the CDC DTR rising edge.

    Reset only the control line of our exclusive connection; never inject a
    newline, command, or interrupt into a protocol that has not identified
    itself with a CLI prompt. Retry once only if the first session is silent.
    """
    port.dtr = False
    time.sleep(0.35)
    port.dtr = True
    try:
        return read_prompt(port, timeout=5)
    except PromptTimeout as exc:
        if exc.received:
            raise
    port.dtr = False
    time.sleep(0.6)
    port.dtr = True
    return read_prompt(port, timeout=8)


def command(port, text):
    if text not in ('free', 'free_blocks', 'device_info', 'top 0'):
        raise ValueError('not a read-only memory command')
    port.write((text + '\r').encode('ascii'))
    try:
        return read_prompt(port)
    except PromptTimeout as exc:
        raise TimeoutError(f'CLI did not complete read-only command {text!r}: {exc}') from exc


FIRMWARE_KEYS = {"firmware_version", "firmware_api_major", "firmware_api_minor", "firmware_origin_fork", "firmware_target"}

def firmware_identity(output):
    """Only retain non-personal firmware fields; never publish UID or MAC."""
    result = {}
    for line in output.splitlines():
        key, sep, value = line.partition(":")
        key = key.strip()
        if sep and key in FIRMWARE_KEYS:
            if key in result:
                raise ValueError("Duplicate firmware identity field")
            result[key] = value.strip()
    return result


# Weave 1.0.7 premier loader acceptant FAP portable, toute API majeure
WEAVE_MINIMUM = (1, 0, 7)


def matches_weave(identity):
    version = identity.get("firmware_version", "")
    if not re.fullmatch(r"\d{1,5}\.\d{1,5}\.\d{1,5}", version):
        return False
    return (tuple(map(int, version.split("."))) >= WEAVE_MINIMUM
            and identity.get("firmware_origin_fork") == "Weave" and identity.get("firmware_target") == "7"
            and identity.get("firmware_api_major", "").isdigit() and identity.get("firmware_api_minor", "").isdigit())


def block_stats(output):
    # memmgr_heap_printf_free_blocks upstream affiche A adresse S octets
    blocks = [int(x) for x in BLOCK.findall(output) if int(x) > 0]
    if not blocks or sum(blocks) > 256 * 1024:
        raise ValueError('Unrecognized free_blocks response; inspect raw CLI output')
    return {'free_bytes': sum(blocks), 'largest_block_bytes': max(blocks),
            'block_count': len(blocks)}


# Threads présents seulement pendant cette mesure, pas en usage normal
CLI_SESSION_THREADS = ('top', 'CliShell')


def cli_session_stack_bytes(output):
    total = 0
    for line in output.replace('\x1b[0K', '').splitlines():
        fields = line.split()
        if len(fields) >= 7 and fields[0] == 'cli_vcp' and fields[1] in CLI_SESSION_THREADS and fields[5].isdigit():
            total += int(fields[5])
    return total


def assess(stats, metrics):
    main = metrics['images']['flipiam.fap']
    lower_bound = max(main['preload_bytes'], main['loadable_bytes'] + metrics['main_stack_bytes'])
    lower_bound = max(lower_bound, metrics.get('mode_lower_bounds_bytes',{}).get('startup',0))
    # Marge supplémentaire explicite, PAS un coût loader mesuré
    margin = 16 * 1024
    required_block = main['preload_largest_section_bytes'] + 1024
    reasons = []
    if stats['free_bytes'] < lower_bound + margin:
        reasons.append('insufficient conservative heap budget')
    if stats['largest_block_bytes'] < required_block:
        reasons.append('largest free block below section precheck')
    over=[name for name,value in metrics.get('mode_lower_bounds_bytes',{}).items() if value+margin>stats['free_bytes']]
    mode_blocks={}
    if metrics.get('fido_execution')=='exclusive-fap':
        child=metrics['images']['runtime/flipiam.fap']
        child_block=max(required_block,child['preload_largest_section_bytes']+1024)
        mode_blocks={mode:child_block for mode in ('fido_usb','fido_ble','fido_nfc')}
    if metrics.get('card_execution')=='exclusive-fap':
        child=metrics['images']['runtime/cards.fap']
        child_block=max(required_block,child['preload_largest_section_bytes']+1024)
        mode_blocks.update({mode:child_block for mode in ('cards','piv_single','pki_single','openpgp_single','piv_profile','openpgp_profile','ssh_profile')})
    for mode,block in mode_blocks.items():
        if stats['largest_block_bytes']<block and mode not in over:over.append(mode)
    return {'mode_minimum_largest_block_bytes': mode_blocks,'static_lower_bound_bytes': lower_bound, 'headroom_policy_bytes': margin,
            'recommended_minimum_bytes': lower_bound + margin,
            'minimum_largest_block_bytes': required_block, 'launch_preflight_ok': not reasons,
            'mode_recommended_bytes': {name:value+margin for name,value in metrics.get('mode_lower_bounds_bytes',{}).items()},
            'modes_over_budget': over,
            'full_scope_preflight_ok': not reasons and not over and bool(metrics.get('mode_lower_bounds_bytes')),
            'reasons': reasons, 'limitations': 'Snapshot and policy only, not a RAM-fit guarantee; loader caches, application heap and other services can consume more.'}


def resolve_port(requested, list_ports):
    if requested != 'auto':
        return requested
    candidates = list(list_ports.grep('flip_'))
    if len(candidates) == 1:
        return candidates[0].device
    fallback = os.environ.get('FLIPPER_PATH')
    if not candidates and fallback and os.path.exists(fallback):
        return fallback
    raise ValueError('Connect exactly one Flipper or specify --port')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', default='auto')
    parser.add_argument('--fap', type=Path)
    parser.add_argument('--threads', action='store_true', help='read a single thread memory snapshot')
    args = parser.parse_args()
    try:
        import serial
        from serial.tools import list_ports
        portname = resolve_port(args.port, list_ports)
        options = {'timeout': 0.2, 'write_timeout': 2, 'baudrate': 115200}
        if os.name == 'posix':
            options['exclusive'] = True
        port = serial.Serial(port=None, **options)
        try:
            port.dtr = False
            port.port = portname
            port.open()
            try:
                start_cli(port)
            except PromptTimeout as exc:
                raise TimeoutError(
                    f'{portname}: {exc}; CDC opened but no CLI prompt. '
                    'Exit FlipIAM/other USB apps on the Flipper, close qFlipper '
                    'and serial clients, reconnect USB, then run fbt.py diagnose. '
                    'If necessary restart the Flipper normally.'
                ) from exc
            identity = firmware_identity(command(port, 'device_info'))
            threads = command(port, 'top 0') if args.threads else None
            # Échantillonner après le rapport threads, juste avant fermer la CLI
            free = command(port, 'free')
            blocks = command(port, 'free_blocks')
        finally:
            # Fin session shell pour prompt d'accueil neuf ; ne pas masquer l'échec initial
            if port.is_open:
                try:
                    port.dtr = False
                except OSError:
                    pass
                finally:
                    port.close()
        report = {'port': portname, 'free_output': free, 'free_blocks_output': blocks,
                  'firmware': identity, 'firmware_match': matches_weave(identity)}
        if threads is not None:
            report['threads_output'] = threads
            # Indicatif, verdict calculé sur le tas mesuré
            report['cli_session_stack_bytes'] = cli_session_stack_bytes(threads)
        try:
            report.update(block_stats(blocks))
        except ValueError as exc:
            report['parse_error'] = str(exc)
        if args.fap and 'free_bytes' in report:
            from memory_report import build_metrics
            report['assessment'] = assess(report, build_metrics(args.fap.read_bytes(), weave_streaming=report['firmware_match']))
        print(json.dumps(report))
        return 0
    except (ImportError, OSError, ValueError, KeyError, TimeoutError) as exc:
        print(f'FlipIAM memory diagnostic: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
