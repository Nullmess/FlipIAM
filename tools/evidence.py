"""Empreinte des sources et écriture atomique des rapports de build."""
import hashlib
import json
import os
from pathlib import Path
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def source_digest(root=ROOT):
    """Fingerprint shipped source paths and contents, not generated build files."""
    paths = [root/name for name in ('application.fam', 'fbt.py', 'README.md',
                                    'CHANGELOG.md', 'LICENSE', '.gitignore')]
    for directory in ('src', 'tools', 'assets'):
        paths.extend(p for p in (root/directory).rglob('*') if p.is_file()
                     and '__pycache__' not in p.parts and p.suffix not in ('.pyc', '.pyo'))
    digest = hashlib.sha256()
    for path in sorted(paths):
        if path.is_symlink():
            raise ValueError(f'Unexpected source symlink: {path}')
        digest.update(path.relative_to(root).as_posix().encode() + b'\0')
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def write_report(path, report):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Fichier tmp unique ; rapports périmés/partiels pas pris pour preuve
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                     prefix='.release-', delete=False) as stream:
        tmp = Path(stream.name)
        try:
            json.dump(report, stream, indent=2, sort_keys=True)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    try:
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)
