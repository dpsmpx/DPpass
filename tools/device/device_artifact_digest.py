"""Bounded local artifact hashing shared by offline field journals."""
import hashlib
import os
import stat

MAX_ARTIFACT_BYTES = 4 * 1024 ** 3
HASH_BLOCK_BYTES = 1024 * 1024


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
            def identity(info):
                return (info.st_dev, info.st_ino, info.st_size,
                        info.st_mtime_ns, info.st_ctime_ns)
            if identity(before) != identity(after) or identity(after) != identity(current):
                raise ValueError("artifact changed during read")
            return digest.hexdigest()
    finally:
        os.close(fd)
