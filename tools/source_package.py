#!/usr/bin/env python3
"""Create a reproducible development source archive, never a certified release."""
import argparse
import hashlib
import importlib.metadata as metadata
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import zipfile

from evidence import ROOT, source_digest

ROOT_FILES = frozenset(('application.fam', 'fbt.py', 'README.md',
                        'CHANGELOG.md', 'LICENSE', '.gitignore'))
SOURCE_DIRS = frozenset(('src', 'tools', 'assets'))
GENERATED = frozenset(('build', 'dist', '.build', '.ufbt', '.venv', '.git',
                       '__pycache__', '.sconsign.dblite', '.sconsign.tmp',
                       'flipiam.fap', 'flipiam.elf', 'flipiam.fap.elf'))
SUFFIXES = frozenset(('.c', '.h', '.inc', '.py', '.sh', '.json', '.png'))
DEPENDENCIES = {
    'cryptography': 'Host cryptographic tools',
    'pyscard': 'Physical PC/SC clients',
    'pyserial': 'Companion USB CDC',
    'bleak': 'Companion BLE GATT',
    'qrcode': 'QR generation',
    'Pillow': 'QR image validation',
    'numpy': 'QR decoding',
    'opencv-python': 'QR decoding (alternative to headless)',
    'opencv-python-headless': 'QR decoding (alternative to desktop)',
    'ufbt': 'Target firmware application build',
    'colorlog': 'SDK launcher logging',
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def snapshot(root):
    """Fail closed on unexpected inputs; do not traverse generated directories."""
    files = {}
    def visit(path):
        rel = path.relative_to(root).as_posix()
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            raise ValueError(f'Symlink in source: {rel}')
        if stat.S_ISDIR(mode):
            if path.name == '__pycache__':
                return
            for child in sorted(path.iterdir()):
                visit(child)
            return
        if not stat.S_ISREG(mode):
            raise ValueError(f'Non-regular source: {rel}')
        if path.suffix in ('.pyc', '.pyo'):
            return
        if rel not in ROOT_FILES and rel not in ('src/backends/weave/SOURCE', 'tools/sdk/flipiam-f7-sdk-1.5.1.zip') and path.suffix not in SUFFIXES:
            raise ValueError(f'Unexpected source file: {rel}')
        files[rel] = path.read_bytes()
    for path in sorted(root.iterdir()):
        if path.name in GENERATED:
            continue
        if path.name not in ROOT_FILES | SOURCE_DIRS:
            raise ValueError(f'Unexpected project root entry: {path.name}')
        if path.name in ROOT_FILES and not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError(f'Invalid root file: {path.name}')
        if path.name in SOURCE_DIRS and not stat.S_ISDIR(path.lstat().st_mode):
            raise ValueError(f'Invalid source directory: {path.name}')
        visit(path)
    if not ROOT_FILES <= files.keys() or not all(any(p.startswith(d+'/') for p in files) for d in SOURCE_DIRS):
        raise ValueError('Missing required project sources')
    return files


def digest_snapshot(files):
    digest = hashlib.sha256()
    for name, data in sorted(files.items(), key=lambda item: Path(item[0])):
        digest.update(name.encode() + b'\0')
        digest.update(hashlib.sha256(data).digest())
    return digest.hexdigest()


def verify_archive(path, files):
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        expected = ['FlipIAM/'+name for name in sorted(files)]
        if names != expected or archive.testzip() is not None:
            raise ValueError('Archive layout or CRC mismatch')
        for name, data in sorted(files.items()):
            if archive.read('FlipIAM/'+name) != data:
                raise ValueError(f'Archive content mismatch: {name}')


def inventory():
    result = {}
    for name, purpose in DEPENDENCIES.items():
        try:
            dist = metadata.distribution(name)
            result[name] = {'version': dist.version, 'license_expression': dist.metadata.get('License-Expression'),
                            'license_metadata': dist.metadata.get('License'), 'purpose': purpose}
        except metadata.PackageNotFoundError:
            result[name] = {'version': None, 'purpose': purpose}
    return result


def package(root, archive, report):
    root, archive, report = root.resolve(), archive.resolve(), report.resolve()
    for target in (archive, report):
        if target.is_relative_to(root) and not target.is_relative_to(root/'build'):
            raise ValueError('Outputs must be outside sources or under build/')
    if archive == report or archive.suffix != '.zip' or report.suffix != '.json':
        raise ValueError('Distinct .zip and .json destinations required')
    if archive.exists() or report.exists():
        raise FileExistsError('Choose new output paths; existing artifacts are never overwritten')
    files = snapshot(root)
    digest = digest_snapshot(files)
    if digest != source_digest(root):
        raise ValueError('Source snapshot differs from validator scope')
    target = json.loads(files['tools/release_target.json'])
    archive.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=archive.parent, prefix='.source-') as tmp:
        staged = Path(tmp)/'sources.zip'
        with zipfile.ZipFile(staged, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as out:
            for name, data in sorted(files.items()):
                info = zipfile.ZipInfo('FlipIAM/'+name, date_time=(1980,1,1,0,0,0))
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | 0o644) << 16
                out.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        verify_archive(staged, files)
        if snapshot(root) != files or source_digest(root) != digest:
            raise ValueError('Sources changed during packaging')
        evidence = {
            'version': target['version'], 'distribution': 'DEVELOPMENT_SOURCE_WITH_BUILD_SDK',
            'release_certified': False, 'source_sha256': digest,
            'archive_sha256': sha(staged.read_bytes()), 'archive': archive.name,
            'files': {name: {'sha256': sha(data), 'bytes': len(data)} for name,data in sorted(files.items())},
            'declared_license': 'GPL-3.0-or-later',
            'license_review': 'Root GPL text and vendored Weave attribution present; not a legal clearance',
            'dependency_inventory': inventory(), 'dependency_vulnerability_scan': 'NOT RUN',
            'external_tools': {name: bool(shutil.which(name)) for name in ('ufbt','arm-none-eabi-gcc','openssl','gpg','ssh-add','ssh-keygen','fido2-token','opensc-tool','clang','cc')},
            'acceptance_criteria': target['acceptance_criteria'],
            'release_blockers': ['Actual ARM build and SDK validation', 'Physical hardware and external client interoperability',
                                 'Independent security and family acceptance review'],
        }
        # Staging des 2 fichiers ; hard links exclusifs, pas d'écrasement
        report.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=report.parent, prefix='.manifest-') as report_tmp:
            staged_report = Path(report_tmp)/'manifest.json'
            staged_report.write_text(json.dumps(evidence, indent=2, sort_keys=True)+'\n', encoding='utf-8')
            os.link(staged, archive)
            try:
                os.link(staged_report, report)
            except BaseException:
                archive.unlink(missing_ok=True)
                raise
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--manifest', type=Path, required=True)
    args = parser.parse_args()
    try:
        evidence = package(ROOT, args.output, args.manifest)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        parser.exit(1, f'Source packaging failed: {exc}\n')
    print(f"Development source archive: {len(evidence['files'])} files")
    print('SHA-256:', evidence['archive_sha256'])
    print('Release acceptance: NOT CERTIFIED')


if __name__ == '__main__':
    main()
