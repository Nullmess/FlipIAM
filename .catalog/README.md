# FlipIAM

Universal identity and access management for Flipper Zero. All your credentials live in PIN-protected profiles with encrypted storage.

## Features

- **Profiles** protected by a PIN, with encrypted storage.
- **OATH** TOTP and HOTP codes, passwords and an encrypted Vault.
- **Security keys** FIDO2, U2F and SSH over USB.
- **Smart card** PIV and OpenPGP.
- **PKI** identities and certificates.
- **Backups** encrypted backup and restore.
- **Typing** USB keyboard typing and companion transfers.

## Usage

- Open FlipIAM and create a profile with a PIN.
- Pick a category (FIDO, OATH, OTP, PIV, OpenPGP, SSH, Vault, PKI).
- Press OK to add an entry, use Options to manage it.
- Connect the Flipper over USB to use it as a key, a smart card or a keyboard.

## Compatibility

- **Official firmware** core features work, Weave-only categories show "Requires Weave firmware".
- **Weave firmware** 1.0.7 or later unlocks every category, native Vault and Keystore, faster PIN processing and companion apps.

## Links

- Source code and documentation [github.com/Nullmess/FlipIAM](https://github.com/Nullmess/FlipIAM)
- Weave firmware [github.com/Nullmess/Weave](https://github.com/Nullmess/Weave)
