"""Private URL and file-permission boundaries for application logging."""

from __future__ import annotations

import logging
import os
import stat
import subprocess
import sys

from core.base.config import _PrivateRotatingFileHandler


_PRIVATE_PATH = "SENTINEL_PRIVATE_PATH_SENTINEL"


def test_debug_logging_suppresses_transport_records_and_secures_legacy_files(tmp_path):
    log_dir = tmp_path / "logs"
    log_dir.mkdir(mode=0o755)
    current = log_dir / "system.log"
    backup = log_dir / "system.log.1"
    for path in (current, backup):
        path.write_text("legacy app event\n")
        path.chmod(0o644)
    script = r'''
import logging
import sys
from pathlib import Path
from types import SimpleNamespace
import httpx
from core.base.config import setup_logging

config = SimpleNamespace(
    storage=SimpleNamespace(base_dir=Path(sys.argv[1])),
    log=SimpleNamespace(
        file_enabled=True, log_dir="logs", system_log_name="system.log",
        max_file_size_mb=1, backup_count=2,
        level="DEBUG", format="%(levelname)s:%(message)s",
    ),
)
setup_logging(config)
private = httpx.URL(
    "https://researcher:password@share.doppler.com/s/"
    "SENTINEL_PRIVATE_PATH_SENTINEL'part?token=private#fragment"
)
with httpx.Client(
    transport=httpx.MockTransport(lambda request: httpx.Response(200)),
    trust_env=False,
) as client:
    client.post(private)
for level in (logging.DEBUG, logging.INFO, logging.WARNING,
              logging.ERROR, logging.CRITICAL):
    logging.getLogger("httpx").log(level, "HTTP private URL %s", private)
    logging.getLogger("httpcore.http11").log(
        level, "third party Set-Cookie path=/s/SENTINEL_PRIVATE_PATH_SENTINEL"
    )
try:
    raise ValueError("exception at /s/SENTINEL_PRIVATE_PATH_SENTINEL")
except ValueError:
    logging.getLogger("httpx").error(
        "exception at %s", private, exc_info=True, stack_info=True,
    )
httpcore_child = logging.getLogger("httpcore.http11")
child_effective_level = httpcore_child.getEffectiveLevel()
httpcore_child.setLevel(logging.DEBUG)
httpcore_child.error("explicit child path=/s/SENTINEL_PRIVATE_PATH_SENTINEL")
logging.getLogger("sentinel.probe").debug("ordinary DEBUG remains available")
for handler in logging.getLogger().handlers:
    handler.flush()
print(logging.getLogger("httpx").getEffectiveLevel())
print(child_effective_level)
'''
    completed = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path)],
        capture_output=True, text=True, check=False,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines() == [str(logging.CRITICAL + 1)] * 2
    assert stat.S_IMODE(log_dir.stat().st_mode) == 0o700
    assert backup.exists()  # The old backup was secured without a rotation.
    for path in (current, backup):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    for output in (completed.stderr, current.read_text(), backup.read_text()):
        assert "ordinary DEBUG remains available" in output or output == "legacy app event\n"
        for private in (_PRIVATE_PATH, "researcher", "password", "Set-Cookie", "exception at"):
            assert private not in output


def test_rotated_system_logs_remain_private(tmp_path):
    current = tmp_path / "system.log"
    current.write_text("legacy app event\n")
    current.chmod(0o644)
    handler = _PrivateRotatingFileHandler(current, maxBytes=180, backupCount=2)
    handler.setFormatter(logging.Formatter("%(message)s"))
    try:
        for index in range(12):
            handler.emit(logging.LogRecord(
                "sentinel.probe", logging.WARNING, __file__, 1,
                "rotation %d %s", (index, "x" * 56), None,
            ))
        handler.flush()
    finally:
        handler.close()

    log_files = sorted(tmp_path.glob("system.log*"))
    assert len(log_files) == 3
    for path in log_files:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_system_log_symlink_is_refused(tmp_path):
    backing = tmp_path / "backing.log"
    backing.write_text("unrelated\n")
    backing.chmod(0o644)
    link = tmp_path / "system.log"
    link.symlink_to(backing)

    try:
        _PrivateRotatingFileHandler(link, maxBytes=100, backupCount=1)
    except OSError:
        pass
    else:
        raise AssertionError("symlinked system log was opened")
    assert backing.read_text() == "unrelated\n"
    assert stat.S_IMODE(backing.stat().st_mode) != 0o600
