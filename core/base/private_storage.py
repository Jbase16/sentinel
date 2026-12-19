"""Private local files used by Sentinel's scan and evidence stores."""

from __future__ import annotations

import os
import stat
from pathlib import Path


def private_directory(path: Path, *, parents: bool = False) -> None:
    """Create or tighten an owned directory without following its final link."""

    if path == path.parent:
        raise OSError("private storage cannot use a filesystem root")
    if parents and not path.parent.is_dir():
        private_directory(path.parent, parents=True)
    path.mkdir(mode=0o700, exist_ok=True)
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
    )
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise OSError("private storage directory is unsafe")
        os.fchmod(descriptor, 0o700)
    finally:
        os.close(descriptor)


def private_file(path: Path, *, flags: int = os.O_RDWR | os.O_CREAT) -> int:
    """Open an owned regular file at 0600; the caller owns the returned fd."""

    descriptor = os.open(
        path,
        flags | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
        ):
            raise OSError("private storage file is unsafe")
        os.fchmod(descriptor, 0o600)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise
