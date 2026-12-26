import os
import sqlite3
import sys
import tempfile

os.environ.setdefault("CAIRN_DB", os.path.join(tempfile.mkdtemp(), "cairn-test.db"))
os.environ.setdefault("CAIRN_ADMIN_TOKEN", "test-admin-token")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "phase1"))
import api  # noqa: E402

_REAL_DB = api.DB


def _setup(tmp_path, monkeypatch, keep=2):
    db = tmp_path / "cairn.db"
    c = sqlite3.connect(db)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE t (x)")
    c.execute("INSERT INTO t VALUES (42)")
    c.commit()
    c.close()
    bk = tmp_path / "backups"
    monkeypatch.setattr(api, "DB", str(db))
    monkeypatch.setattr(api, "DB_BACKUP_DIR", str(bk))
    monkeypatch.setattr(api, "DB_BACKUP_KEEP", keep)
    return bk


def test_snapshot_is_consistent_and_written_once_per_day(tmp_path, monkeypatch):
    bk = _setup(tmp_path, monkeypatch)
    path = api._db_backup_once(force=True)
    assert path and os.path.exists(path)
    assert sqlite3.connect(path).execute("SELECT x FROM t").fetchone() == (42,)
    assert api._db_backup_once(force=True) is None      # today's already there
    assert not [f for f in os.listdir(bk) if f.endswith(".tmp")]


def test_keeps_only_newest(tmp_path, monkeypatch):
    bk = _setup(tmp_path, monkeypatch, keep=2)
    bk.mkdir()
    for d in ("2020-01-01", "2020-01-02", "2020-01-03"):
        (bk / f"cairn-{d}.db").write_bytes(b"old")
    api._db_backup_once(force=True)
    left = sorted(os.listdir(bk))
    assert len(left) == 2 and "cairn-2020-01-03.db" in left


def test_skips_when_disk_is_short(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)

    class St:
        f_bavail = 0
        f_frsize = 4096
    monkeypatch.setattr(api.os, "statvfs", lambda p: St())
    assert api._db_backup_once(force=True) is None


def test_waits_for_the_hour_and_honours_off(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    monkeypatch.setattr(api, "DB_BACKUP_HOUR", None)
    assert api._db_backup_once() is None
    monkeypatch.setattr(api, "DB_BACKUP_HOUR", 24)        # never reached
    assert api._db_backup_once() is None


def _backup_findings():
    mine = api.DB
    api.DB = _REAL_DB          # the doctor reads the app's own schema, not the scratch copy
    try:
        with api.db() as conn:
            return [f for f in api.fleet_doctor(conn) if f["kind"] == "db-backup"]
    finally:
        api.DB = mine


def test_skipped_copy_shows_in_the_doctor_and_clears_on_success(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    api._db_backup_note(None)

    class St:
        f_bavail = 0
        f_frsize = 4096
    real_statvfs = os.statvfs
    monkeypatch.setattr(api.os, "statvfs", lambda p: St())
    assert api._db_backup_once(force=True) is None
    f = _backup_findings()
    assert len(f) == 1 and f[0]["severity"] == "WARN" and "skipped" in f[0]["problem"]
    monkeypatch.setattr(api.os, "statvfs", real_statvfs)
    assert api._db_backup_once(force=True)
    assert _backup_findings() == []


def test_failed_integrity_check_shows_in_the_doctor(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    api._db_backup_note(None)
    real = api.sqlite3.connect

    class Chk:
        def __init__(self, c): self.c = c
        def execute(self, q, *a):
            if q == "PRAGMA quick_check":
                class R:
                    def fetchone(self): return ("corrupt",)
                return R()
            return self.c.execute(q, *a)
        def close(self): self.c.close()
    n = []
    def fake(path, *a, **k):
        c = real(path, *a, **k)
        n.append(1)
        return Chk(c) if len(n) == 2 else c
    monkeypatch.setattr(api.sqlite3, "connect", fake)
    assert api._db_backup_once(force=True) is None
    f = _backup_findings()
    assert len(f) == 1 and "integrity" in f[0]["problem"]
    api._db_backup_note(None)


def test_quiet_success_and_already_done_add_no_finding(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    api._db_backup_note("old")
    assert api._db_backup_once(force=True)
    assert _backup_findings() == []
    api._db_backup_note("stale")
    assert api._db_backup_once(force=True) is None       # today's is there: problem cleared
    assert _backup_findings() == []
