"""Bounded reads of local files; no devices or blocking pipes on POSIX.

Metadata checks detect ordinary concurrent changes, not a hostile filesystem
or a writer capable of restoring metadata. Use trusted, quiescent directories.
"""
import hashlib
import os
import stat
from contextlib import contextmanager


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def regular_input(path):
    # Pré-check évite devices spéciaux ; check descripteur reste requis (TOCTOU)
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise ValueError('regular input file required')
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0))
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError('regular input file required')
        yield stream, before
        if stamp(os.fstat(stream.fileno())) != stamp(before) or stamp(os.stat(path)) != stamp(before):
            raise ValueError('input changed during read')


def read_bounded(path, limit):
    with regular_input(path) as (stream, before):
        if not 0 < before.st_size <= limit:
            raise ValueError('empty or oversized input')
        data = stream.read(before.st_size + 1)
        if len(data) != before.st_size:
            raise ValueError('input changed during read')
    return data


def digest_file(path, algorithm):
    """Hash exactly the initial size; never follow an indefinitely growing file."""
    digest = hashlib.new(algorithm)
    with regular_input(path) as (stream, before):
        remaining = before.st_size
        while remaining:
            chunk = stream.read(min(65536, remaining))
            if not chunk:
                raise ValueError('input truncated during read')
            digest.update(chunk)
            remaining -= len(chunk)
        if stream.read(1):
            raise ValueError('input grew during read')
    return digest.digest()
