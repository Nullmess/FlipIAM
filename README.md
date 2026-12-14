<p align="center">
  <img src="assets/flipiam_logo.png" width="160" alt="FlipIAM logo" style="image-rendering: pixelated;">
</p>

<h1 align="center">
    <strong>FlipIAM</strong>
</h1>

<p align="center">🐬 Universal identity and access management for Flipper Zero. Enhanced by Weave.</p>

<p align="center">
    <a href="https://github.com/nullmess/FlipIAM/releases/latest">
        <img src="https://img.shields.io/github/v/release/nullmess/FlipIAM?style=flat&label=release" alt="Release">
    </a>
    <a href="LICENSE">
        <img src="https://img.shields.io/github/license/nullmess/FlipIAM?style=flat" alt="License">
    </a>
    <img src="https://hits.sh/github.com/nullmess/FlipIAM.svg?label=views" alt="Views">
</p>

<p align="center">
    <img src=".github/assets/demo.gif" width="512" alt="FlipIAM demo">
</p>

---

## ✨ Features

- PIN-protected profiles with encrypted storage.
- OATH TOTP/HOTP, passwords and encrypted Vault.
- FIDO2, U2F and SSH security keys.
- PIV and OpenPGP smart card.
- PKI identities and certificates.
- Encrypted backups and restore.
- USB keyboard typing and companion transfers.

---

## 🧩 Compatibility

FlipIAM is a single `flipiam.fap` that runs on both firmwares:

| Firmware | Support |
|---|---|
| [Weave](https://github.com/Nullmess/Weave) 1.0.7 or later | All categories, native Vault and Keystore, faster PIN processing, companion apps |
| Official Flipper Zero firmware | Weave-only categories show "Requires Weave firmware" |

---

## 🚀 Commands

### Linux / macOS

```sh
python3 fbt.py build
python3 fbt.py launch
python3 fbt.py clean
```

### Windows

```powershell
py -3 fbt.py build
py -3 fbt.py launch
py -3 fbt.py clean
```

---

## 👤 Author

Developed by [Nullmess](https://github.com/Nullmess).

## 📄 License

GPL-3.0-or-later. See [LICENSE](LICENSE).
