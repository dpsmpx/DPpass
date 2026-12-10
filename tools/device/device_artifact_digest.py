"""Bounded local artifact hashing shared by offline field journals."""
import hashlib
import os
import stat

MAX_ARTIFACT_BYTES = 4 * 1024 ** 3
HASH_BLOCK_BYTES = 1024 * 1024


def file_identity(info):
    return (info.st_dev, info.st_ino, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def read_bounded_file(path, limit):
    """Read a stable, nonempty regular file within a caller-defined byte limit.

    Nonblocking open avoids waiting on a FIFO where the OS supports it.
    Metadata checks detect ordinary concurrent changes, not malicious writers.
    No decoding, decompression or execution occurs here.
    """
    if type(limit) is not int or limit <= 0:
        raise ValueError("invalid file limit")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
            raise ValueError("invalid bounded file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(before.st_size)
            if len(raw) != before.st_size or stream.read(1):
                raise ValueError("file length changed during read")
            after = os.fstat(fd)
            current = os.stat(path)
            if file_identity(before) != file_identity(after) or file_identity(after) != file_identity(current):
                raise ValueError("file changed during read")
            return raw
    finally:
        os.close(fd)


def artifact_digest(path):
    """Hash a local regular file, never unpack or run it.
    Check basic file identity/metadata before and after the bounded read.
    This is not a signature check or proof of the installed package.
    """
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_ARTIFACT_BYTES:
            raise ValueError("invalid artifact file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            digest = hashlib.sha256()
            remaining = before.st_size
            while remaining:
                block = stream.read(min(HASH_BLOCK_BYTES, remaining))
                if not block:
                    raise ValueError("artifact shortened during read")
                digest.update(block)
                remaining -= len(block)
            if stream.read(1):
                raise ValueError("artifact grew during read")
            after = os.fstat(fd)
            current = os.stat(path)
            if file_identity(before) != file_identity(after) or file_identity(after) != file_identity(current):
                raise ValueError("artifact changed during read")
            return digest.hexdigest()
    finally:
        os.close(fd)
