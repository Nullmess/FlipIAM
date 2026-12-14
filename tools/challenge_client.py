#!/usr/bin/env python3
"""FlipIAM HMAC-SHA1 client over PC/SC (requires pyscard).
Select the intended HMAC entry and start its CCID listener on FlipIAM.
This is not a YubiKey HID emulation. Every request requires local approval/PIN.
"""
import argparse
import sys
from ssh_agent import exclusive_card

SELECT = bytes.fromhex('00a4040c09f0464c495049414d01')


def challenge_response(reader, challenge):
    if not isinstance(challenge, bytes) or not 1 <= len(challenge) <= 64:
        raise ValueError('challenge must contain 1 to 64 bytes')
    with exclusive_card(reader) as connection:
        data, sw1, sw2 = connection.transmit(list(SELECT))
        if data or (sw1, sw2) != (0x90, 0):
            raise ValueError('FlipIAM challenge application unavailable')
        request = bytes((0x80, 0x10, 0, 0, len(challenge))) + challenge + b'\x14'
        data, sw1, sw2 = connection.transmit(list(request))
        if (sw1, sw2) != (0x90, 0) or len(data) != 20:
            raise ValueError('challenge rejected or invalid response')
        return bytes(data)


def main():
    from smartcard.System import readers
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reader', type=int, help='explicit PC/SC reader index')
    args = parser.parse_args()
    devices = readers()
    if args.reader is None:
        for i, reader in enumerate(devices):
            print(f'{i}: {reader}')
        return 0
    if not 0 <= args.reader < len(devices):
        parser.error('invalid reader index')
    try:
        if sys.stdin.isatty():
            print('Enter hexadecimal challenge:', file=sys.stderr)
        line = sys.stdin.readline(260)
        if len(line) > 258:
            raise ValueError('challenge input too long')
        print(challenge_response(devices[args.reader], bytes.fromhex(line.strip())).hex())
        return 0
    except Exception:
        print('Challenge failed or denied', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
