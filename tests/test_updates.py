import base64
import hashlib
import io
import json
import os
import sqlite3
import tarfile
import time
from configparser import ConfigParser
from contextlib import closing
from graphlib import TopologicalSorter
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app.main import Settings, create_app
from app.models import Configuration
from app.storage import Store
from app.update_worker import (
    SystemdControl,
    UpdateWorker,
    extract_package,
    installed_version,
    router_ready,
    sync_snapshot,
    validate_requirements,
)
from app.updates import (
    API_ROOT,
    MANIFEST_ASSET,
    REPOSITORY,
    SIGNATURE_ASSET,
    GitHubReleaseClient,
    ReleaseManifest,
    ReleaseOffer,
    UpdateConfig,
    UpdateError,
    UpdateJob,
    UpdateService,
    atomic_json,
    installed_commit,
    private_json,
    valid_download_url,
)
from app.version import VERSION

PASSWORD = "test-only-update-administrator-password"
COMMIT = "a" * 40
HEADERS = {"X-NAT-Request": "1"}


def test_early_recovery_dependency_graph_has_no_network_boot_cycle() -> None:
    deploy = Path(__file__).resolve().parents[1] / "deploy"
    recovery = "openmikrorout-update-recover.service"
    firewall = "openmikrorout-firewall.service"
    application = "openmikrorout.service"
    # PVE's cloud-init-network precedes sysinit. A normal service's implicit
    # After=basic.target would therefore make recovery-before-networking cyclic.
    graph: dict[str, set[str]] = {
        "basic.target": {"sysinit.target"},
        "sysinit.target": {"cloud-init-network.service"},
        "cloud-init-network.service": {"networking.service"},
        "networking.service": {firewall, "network-pre.target"},
        "network-online.target": {"networking.service"},
    }
    dropin = ConfigParser(interpolation=None, strict=False)
    dropin.read(deploy / "openmikrorout-update-recovery.conf")
    assert recovery in dropin["Unit"]["Requires"].split()
    for name in (recovery, firewall, application):
        unit = ConfigParser(interpolation=None, strict=False)
        unit.read(deploy / name)
        dependencies = graph.setdefault(name, set())
        dependencies.update(unit["Unit"].get("After", "").split())
        if unit["Unit"].get("DefaultDependencies", "yes") != "no":
            dependencies.update({"sysinit.target", "basic.target"})
        if name in (firewall, application):
            dependencies.update(dropin["Unit"].get("After", "").split())
        for successor in unit["Unit"].get("Before", "").split():
            graph.setdefault(successor, set()).add(name)
    order = list(TopologicalSorter(graph).static_order())
    assert (
        order.index(recovery)
        < order.index(firewall)
        < order.index("networking.service")
        < order.index(application)
    )


def archive_bytes(files: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        for name, data in files.items():
            item = tarfile.TarInfo(name)
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))
    return output.getvalue()


def release(version: str = "0.4.0") -> tuple[ReleaseManifest, bytes, bytes]:
    files = {
        "app/main.py": b"# signed code\n",
        "app/version.py": f'VERSION="{version}"\n'.encode(),
        "app/update_worker.py": b"# signed worker\n",
        "requirements.lock": b"example==1.0\n",
        "release.json": json.dumps({"version": version, "commit": COMMIT}).encode(),
    }
    archive = archive_bytes(files)
    manifest = ReleaseManifest(
        version=version,
        commit=COMMIT,
        archive=f"openmikrorout-{version}.tar.gz",
        sha256=hashlib.sha256(archive).hexdigest(),
        size=len(archive),
    )
    return manifest, manifest.model_dump_json().encode(), archive


class Source:
    def __init__(self) -> None:
        self.manifest, self.raw, self.archive = release()

    def release(self, version: str | None = None) -> tuple[ReleaseManifest, bytes, str]:
        return (
            self.manifest,
            self.raw,
            f"https://github.com/{REPOSITORY}/releases/download/v{self.manifest.version}/package",
        )

    def download(self, url: str, limit: int) -> bytes:
        return self.archive


class Control:
    def __init__(self, config: UpdateConfig, *, fail_new: bool = False) -> None:
        self.config, self.fail_new = config, fail_new
        self.calls: list[str] = []

    def stop(self) -> None:
        self.calls.append("stop")

    def start(self) -> None:
        version = installed_version(self.config.install_dir)
        self.calls.append("start:" + version)
        if version == "0.4.0":
            with closing(sqlite3.connect(self.config.data_dir / "auth.sqlite3")) as db, db:
                db.execute("INSERT INTO test VALUES ('new-migration')")
            (self.config.data_dir / "new-migration-file").write_text("new")

    def healthy(self, expected: str) -> bool:
        self.calls.append("health:" + expected)
        return not (expected == "0.4.0" and self.fail_new)


def installation(tmp_path: Path) -> tuple[UpdateConfig, Source]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    data, releases = tmp_path / "data", tmp_path / "releases"
    data.mkdir()
    releases.mkdir()
    Store(data / "linux.sqlite3", Configuration())
    with closing(sqlite3.connect(data / "auth.sqlite3")) as db, db:
        db.execute("CREATE TABLE test (value TEXT)")
        db.execute("INSERT INTO test VALUES ('original-user')")
    (data / "totp.key").write_bytes(b"k" * 32)
    (data / "totp.key").chmod(0o600)
    old = releases / "old"
    old.mkdir()
    (old / "release.json").write_text(json.dumps({"version": "0.3.0", "commit": "b" * 40}))
    current = tmp_path / "current"
    current.symlink_to(old, target_is_directory=True)
    config = UpdateConfig(
        public_key=tmp_path / "public",
        state_dir=data / "updates",
        data_dir=data,
        install_dir=current,
        releases_dir=releases,
        backup_dir=tmp_path / "backups",
    )
    source = Source()
    job = UpdateJob(
        id="c" * 32,
        version="0.4.0",
        manifest_sha256=hashlib.sha256(source.raw).hexdigest(),
        requested_at=time.time(),
        updated_at=time.time(),
        phase="queued",
    )
    atomic_json(config.state_dir / "job.json", job.model_dump())
    return config, source


def test_signed_release_is_required_and_metadata_is_bound(tmp_path: Path) -> None:
    signing = Ed25519PrivateKey.generate()
    public = tmp_path / "public"
    public.write_bytes(
        signing.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    source = Source()
    prefix = "https://github.com/" + REPOSITORY + "/releases/download/v0.4.0/"
    assets = [
        {"name": name, "browser_download_url": prefix + name}
        for name in [MANIFEST_ASSET, SIGNATURE_ASSET, source.manifest.archive]
    ]
    metadata = {
        "tag_name": "v0.4.0",
        "draft": False,
        "prerelease": False,
        "assets": assets,
    }
    values = {
        API_ROOT + "/releases/latest": json.dumps(metadata).encode(),
        prefix + MANIFEST_ASSET: source.raw,
        prefix + SIGNATURE_ASSET: base64.b64encode(signing.sign(source.raw)),
    }
    client = GitHubReleaseClient(public)
    with (
        patch.object(client, "download", return_value=b"null"),
        pytest.raises(UpdateError, match="metadata"),
    ):
        client.release()
    for invalid in (
        {**metadata, "draft": None},
        {**metadata, "prerelease": 0},
        {**metadata, "assets": assets + [assets[0]]},
        {**metadata, "assets": assets[:-1]},
        {**metadata, "tag_name": "v0.5.0"},
        {
            **metadata,
            "assets": [*assets[:2], {**assets[2], "browser_download_url": prefix + "other"}],
        },
    ):
        with (
            patch.object(client, "download", return_value=json.dumps(invalid).encode()) as download,
            pytest.raises(UpdateError),
        ):
            client.release()
        download.assert_called_once_with(API_ROOT + "/releases/latest", 262144)
    with patch.object(client, "download", side_effect=lambda url, limit: values[url]):
        assert client.release()[0] == source.manifest
        values[prefix + MANIFEST_ASSET] = source.raw.replace(b"0.4.0", b"0.5.0")
        with pytest.raises(UpdateError, match="signature"):
            client.release()


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/x",
        "file:///etc/passwd",
        "https://127.0.0.1/x",
        "https://github.com.evil.test/x",
        "https://user:pass@github.com/x",
        "https://github.com:444/x",
        "https://example.com/",
        "https://[github.com/",
        "https://github.com:not-a-port/",
    ],
)
def test_download_origin_restrictions(url: str) -> None:
    assert not valid_download_url(url)


@pytest.mark.parametrize(
    "name",
    [
        "../../etc/passwd",
        "/tmp/outside",
        "app/../../outside",
        ".venv/bin/python",
        "app\\..\\outside",
    ],
)
def test_archive_path_traversal_is_rejected(tmp_path: Path, name: str) -> None:
    package = tmp_path / "test.tar.gz"
    package.write_bytes(archive_bytes({name: b"malicious"}))
    target = tmp_path / "target"
    target.mkdir()
    with pytest.raises(UpdateError):
        extract_package(package, target)
    assert not (tmp_path / "outside").exists()


def test_archive_symlink_is_rejected(tmp_path: Path) -> None:
    package = tmp_path / "test.tar.gz"
    with tarfile.open(package, "w:gz") as archive:
        item = tarfile.TarInfo("app/link")
        item.type = tarfile.SYMTYPE
        item.linkname = "/etc"
        archive.addfile(item)
    target = tmp_path / "target"
    target.mkdir()
    with pytest.raises(UpdateError, match="Unsafe"):
        extract_package(package, target)


@pytest.mark.parametrize(
    "line",
    [
        "--index-url https://evil.test",
        "package @ https://evil.test/a.whl",
        "-e .",
        "package>=1.0",
        "git+https://evil.test/repo",
        "package==1.0 --global-option=run",
    ],
)
def test_dependency_command_injection_is_rejected(tmp_path: Path, line: str) -> None:
    path = tmp_path / "requirements.lock"
    path.write_text(line)
    with pytest.raises(UpdateError):
        validate_requirements(path)


def database_snapshot(path: Path) -> tuple[str, ...]:
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        return tuple(db.iterdump())


def test_successful_update_preserves_users_keys_and_configuration(tmp_path: Path) -> None:
    config, source = installation(tmp_path)
    control = Control(config)
    # Closing a WAL connection may checkpoint committed pages into the main file.
    # Compare complete schema and records, independent of physical page layout.
    before = database_snapshot(config.data_dir / "linux.sqlite3")
    users_before = database_snapshot(config.data_dir / "auth.sqlite3")
    worker = UpdateWorker(config, control, client=source, installer=lambda path, manifest: None)
    worker.run()
    assert installed_version(config.install_dir) == "0.4.0"
    assert private_json(config.state_dir / "job.json")["phase"] == "succeeded"
    assert not worker.journal.exists()
    assert (config.data_dir / "totp.key").read_bytes() == b"k" * 32
    assert database_snapshot(config.data_dir / "linux.sqlite3") == before
    backup = config.backup_dir / ("c" * 32) / "data"
    assert database_snapshot(backup / "linux.sqlite3") == before
    assert database_snapshot(backup / "auth.sqlite3") == users_before
    with closing(sqlite3.connect(config.data_dir / "auth.sqlite3")) as db:
        assert db.execute("SELECT value FROM test ORDER BY rowid").fetchall() == [
            ("original-user",),
            ("new-migration",),
        ]
    assert control.calls == ["stop", "start:0.4.0", "health:0.4.0"]


def test_worker_finishes_archive_cleanup_before_installing(tmp_path: Path) -> None:
    config, source = installation(tmp_path)
    control = Control(config)

    def installer(target: Path, manifest: ReleaseManifest) -> None:
        assert not list(config.state_dir.glob("*.tar.gz"))
        assert not control.calls
        assert installed_version(target) == manifest.version
        raise UpdateError("test install error")

    with pytest.raises(UpdateError, match="test install error"):
        UpdateWorker(config, control, client=source, installer=installer).run()
    assert not control.calls
    assert installed_version(config.install_dir) == "0.3.0"
    assert private_json(config.state_dir / "job.json")["phase"] == "failed"


def test_health_waits_for_new_linux_service_and_valid_json(tmp_path: Path) -> None:
    config, _ = installation(tmp_path)
    replies = [
        io.BytesIO(b"null"),
        io.BytesIO(b'{"version":"0.3.0","mode":"linux","status":"ok"}'),
        io.BytesIO(b'{"version":"0.4.0","mode":"demo","status":"ok"}'),
        io.BytesIO(b'{"version":"0.4.0","mode":"linux","status":"ok"}'),
    ]
    with (
        patch("app.update_worker.urllib.request.urlopen", side_effect=replies) as fetch,
        patch("app.update_worker.time.sleep"),
    ):
        assert SystemdControl(config).healthy("0.4.0")
    assert fetch.call_count == len(replies)


def test_backup_closes_wal_connections_before_syncing_snapshot(tmp_path: Path) -> None:
    config, source = installation(tmp_path)
    worker = UpdateWorker(config, Control(config), client=source)
    backup = config.backup_dir / "closed-connections"
    original_connect = sqlite3.connect
    retained: list[sqlite3.Connection] = []

    def retain_connection(path: Path) -> sqlite3.Connection:
        connection = original_connect(path)
        retained.append(connection)
        return connection

    def check_closed_then_sync(path: Path) -> None:
        assert retained
        # Retain handles so garbage collection cannot hide missing explicit closes.
        for connection in retained:
            with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
                connection.execute("SELECT 1")
        assert not list((path / "data").glob("*.sqlite3-wal"))
        assert not list((path / "data").glob("*.sqlite3-shm"))
        sync_snapshot(path)

    # Keep the source open with committed records still in its WAL throughout the backup.
    with closing(original_connect(config.data_dir / "wal.sqlite3")) as source_db:
        source_db.execute("PRAGMA journal_mode=WAL")
        source_db.execute("CREATE TABLE records (value TEXT)")
        source_db.execute("INSERT INTO records VALUES ('committed in WAL')")
        source_db.commit()
        assert (config.data_dir / "wal.sqlite3-wal").exists()
        with (
            patch("app.update_worker.sqlite3.connect", side_effect=retain_connection),
            patch("app.update_worker.sync_snapshot", side_effect=check_closed_then_sync),
        ):
            worker._backup(backup)
    with closing(original_connect(backup / "data/wal.sqlite3")) as restored:
        assert restored.execute("SELECT value FROM records").fetchall() == [("committed in WAL",)]


@pytest.mark.parametrize("key", ["config", "applied", "pending", "runtime_error"])
def test_updater_rejects_incomplete_router_state(tmp_path: Path, key: str) -> None:
    config, _ = installation(tmp_path)
    with closing(sqlite3.connect(config.data_dir / "linux.sqlite3")) as db, db:
        db.execute("DELETE FROM state WHERE key=?", (key,))
    assert not router_ready(config.data_dir)


def test_updater_rejects_unreadable_metadata(tmp_path: Path) -> None:
    config, _ = installation(tmp_path)
    with closing(sqlite3.connect(config.data_dir / "linux.sqlite3")) as db, db:
        db.execute("UPDATE state SET value=? WHERE key='pending'", ("[" * 2000 + "]" * 2000,))
    assert not router_ready(config.data_dir)


def test_updater_rejects_staged_restore_even_with_unchanged_config(tmp_path: Path) -> None:
    config, _ = installation(tmp_path)
    store = Store(config.data_dir / "linux.sqlite3", Configuration())
    store.write({"restore_plan": {"revision": 1}}, "restore_staged")
    assert not router_ready(config.data_dir)
    store.write({"restore_plan": None}, "discarded")
    assert router_ready(config.data_dir)


def test_router_readiness_closes_its_database_handle(tmp_path: Path) -> None:
    config, _ = installation(tmp_path)
    connection = sqlite3.connect(config.data_dir / "linux.sqlite3")
    with patch("app.update_worker.sqlite3.connect", return_value=connection):
        assert router_ready(config.data_dir)
    with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
        connection.execute("SELECT 1")


def test_staged_release_sync_failure_keeps_running_version(tmp_path: Path) -> None:
    config, source = installation(tmp_path)
    control = Control(config)
    worker = UpdateWorker(config, control, client=source, installer=lambda path, manifest: None)
    original_sync = os.fsync

    def fail_release_sync(descriptor: int) -> None:
        for target in config.releases_dir.glob("v*/requirements.lock"):
            if os.fstat(descriptor).st_ino == target.stat().st_ino:
                raise OSError("injected staged release sync failure")
        original_sync(descriptor)

    with (
        patch("app.update_worker.os.fsync", side_effect=fail_release_sync),
        pytest.raises(OSError, match="injected staged release sync failure"),
    ):
        worker.run()
    assert not control.calls
    assert installed_version(config.install_dir) == "0.3.0"
    assert not worker.journal.exists()
    assert not config.backup_dir.exists()
    assert private_json(config.state_dir / "job.json")["phase"] == "failed"


def test_release_sync_does_not_follow_virtualenv_symlinks(tmp_path: Path) -> None:
    target, external = tmp_path / "release", tmp_path / "external"
    target.mkdir()
    external.mkdir()
    (external / "python").write_bytes(b"outside release")
    (target / "python").symlink_to(external / "python")
    (target / "lib").symlink_to(external, target_is_directory=True)
    (target / "missing").symlink_to(external / "missing")
    (target / "cycle").symlink_to(target, target_is_directory=True)
    forbidden = {external.stat().st_ino, (external / "python").stat().st_ino}
    original_sync = os.fsync

    def reject_external_sync(descriptor: int) -> None:
        assert os.fstat(descriptor).st_ino not in forbidden
        original_sync(descriptor)

    with patch("app.update_worker.os.fsync", side_effect=reject_external_sync):
        sync_snapshot(target)


def test_failed_health_rolls_back_code_and_database_migration(tmp_path: Path) -> None:
    config, source = installation(tmp_path)
    control = Control(config, fail_new=True)
    worker = UpdateWorker(config, control, client=source, installer=lambda path, manifest: None)
    with pytest.raises(UpdateError, match="health check"):
        worker.run()
    assert installed_version(config.install_dir) == "0.3.0"
    assert private_json(config.state_dir / "job.json")["phase"] == "failed"
    with sqlite3.connect(config.data_dir / "auth.sqlite3") as db:
        assert db.execute("SELECT value FROM test").fetchall() == [("original-user",)]
    assert not (config.data_dir / "new-migration-file").exists()
    assert not worker.journal.exists()
    assert "start:0.3.0" in control.calls


@pytest.mark.parametrize("failure_target", ["data/totp.key", "."])
def test_snapshot_sync_failure_keeps_old_code_and_original_data(
    tmp_path: Path, failure_target: str
) -> None:
    config, source = installation(tmp_path)
    control = Control(config)
    worker = UpdateWorker(config, control, client=source, installer=lambda path, manifest: None)
    backup = config.backup_dir / ("c" * 32)
    original_sync = os.fsync
    ready_at_failure: list[bool] = []

    def fail_snapshot_sync(descriptor: int) -> None:
        target = backup / failure_target
        if target.exists() and os.fstat(descriptor).st_ino == target.stat().st_ino:
            ready_at_failure.append(private_json(worker.journal)["backup_ready"])
            # An incomplete snapshot must never replace the authoritative data.
            (backup / "data/totp.key").write_bytes(b"incomplete snapshot")
            raise OSError("injected snapshot sync failure")
        original_sync(descriptor)

    with (
        patch("app.update_worker.os.fsync", side_effect=fail_snapshot_sync),
        patch.object(worker, "_switch", wraps=worker._switch) as switch,
        pytest.raises(OSError, match="injected snapshot sync failure"),
    ):
        worker.run()
    assert ready_at_failure == [False]
    assert switch.call_args_list == [((config.releases_dir / "old",), {})]
    assert installed_version(config.install_dir) == "0.3.0"
    assert (config.data_dir / "totp.key").read_bytes() == b"k" * 32
    with sqlite3.connect(config.data_dir / "auth.sqlite3") as db:
        assert db.execute("SELECT value FROM test").fetchall() == [("original-user",)]
    assert not (config.data_dir / "new-migration-file").exists()
    assert private_json(config.state_dir / "job.json")["phase"] == "failed"
    assert not worker.journal.exists()
    assert "start:0.4.0" not in control.calls


def test_tampered_package_never_stops_the_running_service(tmp_path: Path) -> None:
    config, source = installation(tmp_path)
    source.archive += b"tamper"
    control = Control(config)
    with pytest.raises(UpdateError, match="checksum"):
        UpdateWorker(config, control, client=source, installer=lambda path, manifest: None).run()
    assert not control.calls and installed_version(config.install_dir) == "0.3.0"


def test_restore_sync_failure_retains_recovery_journal_and_snapshot(tmp_path: Path) -> None:
    config, source = installation(tmp_path)
    control = Control(config, fail_new=True)
    worker = UpdateWorker(config, control, client=source, installer=lambda path, manifest: None)
    original_sync = os.fsync

    def fail_restored_key_sync(descriptor: int) -> None:
        target = config.data_dir / "totp.key"
        if target.exists() and os.fstat(descriptor).st_ino == target.stat().st_ino:
            raise OSError("injected restore sync failure")
        original_sync(descriptor)

    with (
        patch("app.update_worker.os.fsync", side_effect=fail_restored_key_sync),
        pytest.raises(OSError, match="injected restore sync failure"),
    ):
        worker.run()
    assert worker.journal.exists()
    assert private_json(worker.journal)["backup_ready"] is True
    assert (config.backup_dir / ("c" * 32) / "data/totp.key").read_bytes() == b"k" * 32
    assert "start:0.3.0" not in control.calls
    worker.recover()
    assert installed_version(config.install_dir) == "0.3.0"
    assert not worker.journal.exists()
    assert control.calls[-2:] == ["start:0.3.0", "health:0.3.0"]


def test_crash_before_backup_recovers_without_replacing_data(tmp_path: Path) -> None:
    config, source = installation(tmp_path)
    control = Control(config)
    journal = {
        "job_id": "c" * 32,
        "old_release": str(config.install_dir.resolve()),
        "old_version": "0.3.0",
        "backup": str(config.backup_dir / ("c" * 32)),
        "backup_ready": False,
        "committed": False,
    }
    worker = UpdateWorker(config, control, client=source)
    atomic_json(worker.journal, journal)
    worker.recover()
    assert installed_version(config.install_dir) == "0.3.0" and not worker.journal.exists()
    with sqlite3.connect(config.data_dir / "auth.sqlite3") as db:
        assert db.execute("SELECT value FROM test").fetchall() == [("original-user",)]


def test_update_queue_is_single_use_and_requires_a_fresh_verified_offer(tmp_path: Path) -> None:
    config, source = installation(tmp_path)
    (config.state_dir / "job.json").unlink()
    launched = []
    service = UpdateService(False, tmp_path / "none", runner=lambda: launched.append(True))
    service.config = config
    service.error = ""
    service.manifest, service.raw_manifest = source.manifest, source.raw
    service.latest = ReleaseOffer(
        version="0.4.0", commit=COMMIT, available=True, check_id="d" * 32, checked_at=time.time()
    )
    with pytest.raises(UpdateError):
        service.queue("e" * 32)
    job = service.queue("d" * 32)
    assert job.phase == "queued" and launched == [True]
    assert service.status().latest is None
    with pytest.raises(UpdateError):
        service.queue("d" * 32)
    for phase in ("succeeded", "failed"):
        finished = job.model_copy(update={"phase": phase})
        atomic_json(config.state_dir / "job.json", finished.model_dump())
        assert service.status().latest is None
        with pytest.raises(UpdateError, match="Check for a newer signed release"):
            service.queue("d" * 32)
    assert launched == [True]


def test_invalid_verification_key_disables_updates_but_keeps_job_visible(tmp_path: Path) -> None:
    config, _ = installation(tmp_path)
    with patch.object(UpdateConfig, "load", return_value=config):
        service = UpdateService(True, tmp_path / "none")
    status = service.status()
    assert not status.enabled and status.error and status.latest is None
    assert status.job and status.job.phase == "queued"
    assert service.active()
    with pytest.raises(UpdateError):
        service.check()


def test_update_check_cache_and_expiry(tmp_path: Path) -> None:
    config, source = installation(tmp_path)
    (config.state_dir / "job.json").unlink()
    now = 1000.0
    with (
        patch.object(UpdateConfig, "load", return_value=config),
        patch("app.updates.GitHubReleaseClient") as github,
        patch("app.updates.VERSION", "0.3.0"),
    ):
        service = UpdateService(True, tmp_path / "none", clock=lambda: now)
        fetch = github.return_value.release
        fetch.return_value = source.release()
        latest = service.check().latest
        assert latest and latest.available and not latest.expired
        assert latest.expires_at == now + 600
        now += 59
        assert service.check().latest == latest
        fetch.assert_called_once()
        now = latest.expires_at
        expired = service.status().latest
        assert expired and expired.expired and not expired.available and not expired.check_id
        with pytest.raises(UpdateError, match="Check for a newer signed release"):
            service.queue(latest.check_id)
        now -= 1
        assert service.status().latest == expired
        fresh = service.check().latest
        assert fresh and fresh.check_id != latest.check_id and not fresh.expired
        now -= 1
        assert service.status().latest != fresh
        with pytest.raises(UpdateError, match="Check for a newer signed release"):
            service.queue(fresh.check_id)
        assert not service.job()


def test_failed_recheck_and_failed_launch_both_invalidate_old_offers(tmp_path: Path) -> None:
    config, source = installation(tmp_path)
    (config.state_dir / "job.json").unlink()
    now = 1000.0

    def start() -> None:
        raise UpdateError("test launch failed")

    with (
        patch.object(UpdateConfig, "load", return_value=config),
        patch("app.updates.GitHubReleaseClient") as github,
        patch("app.updates.VERSION", "0.3.0"),
    ):
        service = UpdateService(True, tmp_path / "none", clock=lambda: now, runner=start)
        fetch = github.return_value.release
        fetch.side_effect = [source.release(), UpdateError("test unavailable"), source.release()]
        latest = service.check().latest
        assert latest
        now += 60
        with pytest.raises(UpdateError, match="test unavailable"):
            service.check()
        assert service.status().latest is None
        with pytest.raises(UpdateError, match="Check for a newer signed release"):
            service.queue(latest.check_id)
        fresh = service.check().latest
        assert fresh and fresh.check_id != latest.check_id
        with pytest.raises(UpdateError, match="test launch failed"):
            service.queue(fresh.check_id)
        status = service.status()
        assert status.latest is None and status.job and status.job.phase == "failed"
        with pytest.raises(UpdateError, match="Check for a newer signed release"):
            service.queue(fresh.check_id)


def test_release_metadata_tracks_running_version_only(tmp_path: Path) -> None:
    metadata = tmp_path / "release.json"
    assert not installed_commit(tmp_path)
    metadata.write_text("invalid-json")
    assert not installed_commit(tmp_path)
    atomic_json(metadata, {"version": VERSION, "commit": "invalid"})
    assert not installed_commit(tmp_path)
    atomic_json(metadata, {"version": "0.0.1", "commit": COMMIT})
    assert not installed_commit(tmp_path)
    atomic_json(metadata, {"version": VERSION, "commit": COMMIT})
    assert installed_commit(tmp_path) == COMMIT


def test_web_update_from_0_11_2_restarts_and_rechecks_current_release(tmp_path: Path) -> None:
    config, source = installation(tmp_path)
    (config.state_dir / "job.json").unlink()
    atomic_json(config.install_dir / "release.json", {"version": "0.11.2", "commit": "b" * 40})
    source.manifest, source.raw, source.archive = release(VERSION)
    control = Control(config)
    database = config.data_dir / "linux.sqlite3"
    before = database_snapshot(database)
    with (
        patch.object(UpdateConfig, "load", return_value=config),
        patch("app.updates.GitHubReleaseClient", return_value=source),
        patch("app.updates.load_acceptance") as consent,
        patch("app.updates.VERSION", "0.11.2"),
    ):
        service = UpdateService(True, tmp_path / "none", runner=lambda: None)
        checked = service.check()
        assert checked.current_version == "0.11.2"
        assert checked.latest and checked.latest.available and checked.latest.version == VERSION
        job = service.queue(checked.latest.check_id)
        consent.assert_called_once()
        assert job.version == VERSION and service.status().latest is None
        with pytest.raises(UpdateError, match="already in progress"):
            service.check()
    worker = UpdateWorker(config, control, client=source, installer=lambda path, manifest: None)
    worker.run()
    assert control.calls == ["stop", f"start:{VERSION}", f"health:{VERSION}"]
    assert database_snapshot(database) == before
    assert installed_commit(config.install_dir) == COMMIT
    with (
        patch.object(UpdateConfig, "load", return_value=config),
        patch("app.updates.GitHubReleaseClient", return_value=source),
    ):
        restarted = UpdateService(True, tmp_path / "none")
        status = restarted.status()
        assert status.current_version == VERSION and status.latest is None
        assert status.job and status.job.phase == "succeeded"
        checked_again = restarted.check()
        assert checked_again.latest and not checked_again.latest.available
        with pytest.raises(UpdateError, match="Check for a newer signed release"):
            restarted.queue(checked_again.latest.check_id)


def test_update_api_roles_reauthentication_and_maintenance_lock(tmp_path: Path) -> None:
    settings = Settings(
        data_dir=tmp_path / "app", auth_enabled=True, password=PASSWORD, read_password=PASSWORD
    )
    app = create_app(settings)
    config, source = installation(tmp_path / "installation")
    (config.state_dir / "job.json").unlink()
    updates = app.state.updates
    updates.config = config
    updates.error = ""
    updates.runner = lambda: None
    updates.manifest, updates.raw_manifest = source.manifest, source.raw
    updates.latest = ReleaseOffer(
        version="0.4.0", commit=COMMIT, available=True, check_id="d" * 32, checked_at=time.time()
    )
    with TestClient(app) as client:
        client.post(
            "/api/login", headers=HEADERS, json={"username": "viewer", "password": PASSWORD}
        )
        assert client.get("/api/updates").status_code == 403
        assert client.post("/api/updates/apply", headers=HEADERS, json={}).status_code == 403
        client.post("/api/login", headers=HEADERS, json={"username": "admin", "password": PASSWORD})
        assert (
            client.post(
                "/api/updates/apply",
                headers=HEADERS,
                json={"check_id": "d" * 32, "password": "wrong"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/updates/apply",
                headers=HEADERS,
                json={"check_id": "d" * 32, "password": PASSWORD, "url": "file:///etc/passwd"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/updates/apply",
                headers=HEADERS,
                json={"check_id": "d" * 32, "password": PASSWORD},
            ).status_code
            == 202
        )
        assert client.put("/api/config", headers=HEADERS, json={}).status_code == 423
        assert (
            client.post(
                "/api/me/totp/setup", headers=HEADERS, json={"password": PASSWORD}
            ).status_code
            == 423
        )
        assert client.get("/api/updates").status_code == 200


def test_nested_application_catalog_backup_includes_uncheckpointed_wal(tmp_path: Path) -> None:
    config, source = installation(tmp_path)
    nested = config.data_dir / "applications"
    nested.mkdir()
    with closing(sqlite3.connect(nested / "catalog.sqlite3")) as writer:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("CREATE TABLE catalogs (version TEXT)")
        writer.execute("INSERT INTO catalogs VALUES ('signed-data-v2')")
        writer.commit()
        assert (nested / "catalog.sqlite3-wal").is_file()
        backup = config.backup_dir / "nested"
        UpdateWorker(config, Control(config), client=source)._backup(backup)
        copied = backup / "data/applications/catalog.sqlite3"
        with closing(sqlite3.connect(copied)) as reader:
            assert reader.execute("SELECT version FROM catalogs").fetchall() == [
                ("signed-data-v2",)
            ]
        assert copied.stat().st_mode & 0o777 == 0o600
        assert not list((backup / "data").rglob("*.sqlite3-wal"))
        assert not list((backup / "data").rglob("*.sqlite3-shm"))


def test_backup_rejects_nested_symbolic_link_before_copy(tmp_path: Path) -> None:
    config, source = installation(tmp_path)
    external = tmp_path / "external.sqlite3"
    external.write_text("do not copy")
    nested = config.data_dir / "applications"
    nested.mkdir()
    (nested / "catalog.sqlite3").symlink_to(external)
    backup = config.backup_dir / "nested-link"
    with pytest.raises(UpdateError, match="symbolic link"):
        UpdateWorker(config, Control(config), client=source)._backup(backup)
    assert not (backup / "data").exists()


def test_verified_native_release_requires_license_before_installer_and_cutover(
    tmp_path: Path,
) -> None:
    from app.third_party_license import LicenseError

    config, source = installation(tmp_path)
    control = Control(config)
    installer_calls: list[Path] = []
    worker = UpdateWorker(
        config,
        control,
        client=source,
        installer=lambda target, manifest: installer_calls.append(target),
    )
    with (
        patch(
            "app.third_party_license.require_installation_acceptance",
            side_effect=LicenseError("explicit acceptance required"),
        ) as gate,
        pytest.raises(UpdateError, match="explicit acceptance"),
    ):
        worker.run()
    gate.assert_called_once()
    assert installer_calls == [] and control.calls == []
    assert installed_version(config.install_dir) == "0.3.0"
    assert private_json(config.state_dir / "job.json")["phase"] == "failed"
    assert not (config.backup_dir / ("c" * 32)).exists()
