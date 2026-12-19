"""Private custody for generic artifacts in a Sentinel data root."""

from __future__ import annotations

import os
import shutil
import stat
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from core.base.config import SentinelConfig, StorageConfig
from core.base.private_storage import private_directory, private_file
from core.base.session import ScanSession
from core.data.db import Database
from core.data.migrations.migration_runner import MigrationRunner
from core.foundry.authorization import AuthorizationEnvelope, save_envelope


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_private_storage_repairs_legacy_modes_and_refuses_unsafe_files(tmp_path):
    directory = tmp_path / "private"
    directory.mkdir(mode=0o755)
    private_directory(directory)
    assert _mode(directory) == 0o700

    legacy = directory / "legacy"
    legacy.write_text("owned")
    legacy.chmod(0o644)
    os.close(private_file(legacy))
    assert legacy.read_text() == "owned"
    assert _mode(legacy) == 0o600

    symlink = directory / "link"
    symlink.symlink_to(legacy)
    with pytest.raises(OSError):
        private_file(symlink)
    linked_dir = tmp_path / "linked-dir"
    linked_dir.symlink_to(directory, target_is_directory=True)
    with pytest.raises(OSError):
        private_directory(linked_dir)
    nested = tmp_path / "new" / "nested"
    private_directory(nested, parents=True)
    assert _mode(nested.parent) == _mode(nested) == 0o700
    hardlink = directory / "hardlink"
    os.link(legacy, hardlink)
    with pytest.raises(OSError):
        private_file(hardlink)


def test_config_and_envelope_private_paths(tmp_path, monkeypatch):
    root = tmp_path / "data"
    root.mkdir(mode=0o755)
    for name in ("evidence", "reports"):
        (root / name).mkdir(mode=0o755)
    token = root / "api_token"
    token.write_text("legacy-token")
    token.chmod(0o644)

    config = SentinelConfig(storage=StorageConfig(base_dir=root))
    assert all(_mode(path) == 0o700 for path in (
        root, root / "evidence", root / "reports",
    ))
    assert _mode(token) == 0o600
    assert token.read_text() == config.security.api_token

    auth_dir = root / "authorizations"
    auth_dir.mkdir(mode=0o755)
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(auth_dir))
    envelope = AuthorizationEnvelope(
        envelope_id=uuid.uuid4().hex,
        researcher_identity="owned-researcher",
        target_handle="owned-lab",
        authorized_origins=["https://example.test"],
        authorization_basis="local test",
        disclosure_attestation=True,
    )
    saved = save_envelope(envelope)
    assert _mode(auth_dir) == 0o700
    assert _mode(saved) == 0o600
    assert not list(auth_dir.glob("*.tmp"))

    saved.chmod(0o644)
    auth_dir.chmod(0o755)
    save_envelope(envelope)
    assert _mode(auth_dir) == 0o700
    assert _mode(saved) == 0o600

    outside = tmp_path / "outside-envelope"
    outside.write_text("unrelated")
    saved.unlink()
    saved.symlink_to(outside)
    with pytest.raises(OSError):
        save_envelope(envelope)
    assert outside.read_text() == "unrelated"


def test_config_refuses_symlinked_generated_directory(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "evidence").symlink_to(outside, target_is_directory=True)
    with pytest.raises(OSError):
        SentinelConfig(storage=StorageConfig(base_dir=root))
    assert not (root / "api_token").exists()


def test_config_refuses_symlinked_api_token(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    outside = tmp_path / "outside-token"
    outside.write_text("unrelated")
    (root / "api_token").symlink_to(outside)
    with pytest.raises(OSError):
        SentinelConfig(storage=StorageConfig(base_dir=root))
    assert outside.read_text() == "unrelated"


def test_scan_log_is_private_even_without_setup_logging(tmp_path, monkeypatch):
    config = SentinelConfig(storage=StorageConfig(base_dir=tmp_path / "data"))
    log_dir = config.storage.base_dir / "logs"
    log_dir.mkdir(mode=0o755)
    monkeypatch.setattr("core.base.config.get_config", lambda: config)
    session = object.__new__(ScanSession)
    session.id = str(uuid.uuid4())
    session.target = "https://example.test"
    session.status = "Complete"
    session._log_file = None
    session._log_file_handle = None
    session._logging_handler = None
    try:
        session._init_log_file()
        assert session._log_file is not None
        assert _mode(log_dir) == 0o700
        assert _mode(session._log_file) == 0o600
    finally:
        session.close_log_file()


def test_scan_log_refuses_linked_log_directory(tmp_path, monkeypatch):
    config = SentinelConfig(storage=StorageConfig(base_dir=tmp_path / "data"))
    outside = tmp_path / "outside"
    outside.mkdir()
    (config.storage.base_dir / "logs").symlink_to(
        outside, target_is_directory=True,
    )
    monkeypatch.setattr("core.base.config.get_config", lambda: config)
    session = object.__new__(ScanSession)
    session.id = str(uuid.uuid4())
    session.target = "https://example.test"
    session._log_file = None
    session._log_file_handle = None
    session._logging_handler = None
    with pytest.raises(OSError):
        session._init_log_file()
    assert list(outside.iterdir()) == []


@pytest.mark.asyncio
async def test_database_and_migration_backup_are_private(tmp_path, monkeypatch):
    config = SentinelConfig(storage=StorageConfig(base_dir=tmp_path / "data"))
    database_path = config.storage.db_path
    database_path.write_bytes(b"")
    database_path.chmod(0o644)
    monkeypatch.setattr("core.data.db.get_config", lambda: config)
    monkeypatch.setattr(
        "core.data.blackbox.BlackBox.instance",
        lambda: SimpleNamespace(start=lambda: None),
    )
    database = Database()
    monkeypatch.setattr(database, "_create_tables", AsyncMock())
    monkeypatch.setattr(database, "_run_migrations", AsyncMock())
    try:
        await database.init()
    finally:
        await database.close()
    assert _mode(database_path) == 0o600

    runner = MigrationRunner(str(database_path))
    backup = await runner.create_backup(label="private_test")
    assert _mode(runner.backup_dir) == 0o700
    assert _mode(backup) == 0o600

    backup.chmod(0o644)
    database_path.chmod(0o644)
    await runner.restore_from_backup(backup)
    assert _mode(backup) == 0o600
    assert _mode(database_path) == 0o600
    await runner.restore_from_backup(backup)
    assert _mode(database_path) == 0o600

    stale_safety = database_path.parent / f"{database_path.name}.pre_restore"
    stale_safety.write_text("prior interrupted restore")
    with pytest.raises(FileExistsError):
        await runner.restore_from_backup(backup)
    assert stale_safety.read_text() == "prior interrupted restore"
    stale_safety.unlink()

    original_database = database_path.read_bytes()
    original_copyfile = shutil.copyfile

    def fail_partial_safety_copy(source, destination):
        if Path(destination) == stale_safety:
            Path(destination).write_bytes(b"partial safety copy")
            raise OSError("safety copy failed")
        return original_copyfile(source, destination)

    with monkeypatch.context() as patch:
        patch.setattr(
            "core.data.migrations.migration_runner.shutil.copyfile",
            fail_partial_safety_copy,
        )
        with pytest.raises(OSError, match="safety copy failed"):
            await runner.restore_from_backup(backup)
    assert not stale_safety.exists()
    assert database_path.read_bytes() == original_database
    await runner.restore_from_backup(backup)

    before = set(runner.backup_dir.iterdir())
    with monkeypatch.context() as patch:
        patch.setattr(
            "core.data.migrations.migration_runner.aiosqlite.connect",
            lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("backup failed")),
        )
        with pytest.raises(RuntimeError, match="backup failed"):
            await runner.create_backup(label="failed_private_test")
    assert set(runner.backup_dir.iterdir()) == before

    unsafe = runner.backup_dir / "linked.backup"
    unsafe.symlink_to(backup)
    with pytest.raises(OSError):
        await runner.restore_from_backup(unsafe)
