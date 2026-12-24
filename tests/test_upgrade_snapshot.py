"""The copy of the database taken when a new version starts, before it touches the schema."""
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

PHASE1 = Path(__file__).resolve().parent.parent / "phase1"
sys.path.insert(0, str(PHASE1))
import upgrade  # noqa: E402


@pytest.fixture
def box(tmp_path):
    """A database written by some earlier version, and where its snapshots go."""
    db = tmp_path / "cairn.db"
    _write(db, 1)
    return str(db), str(tmp_path / "backups")


def _write(db, x):
    c = sqlite3.connect(db)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE IF NOT EXISTS t (x)")
    c.execute("INSERT INTO t VALUES (?)", (x,))
    c.commit()
    c.close()


def _rows(path):
    c = sqlite3.connect(path)
    try:
        return [r[0] for r in c.execute("SELECT x FROM t ORDER BY x")]
    finally:
        c.close()


def _snaps(bk):
    return sorted(os.listdir(bk)) if os.path.isdir(bk) else []


def _start(box, version, keep=2):
    upgrade.before(*box, version, keep)
    upgrade.done(box[0], version)
    return upgrade.last(box[0])


def test_first_start_with_this_feature_takes_one(box):
    r = _start(box, "0.65.0")
    assert (r["from"], r["to"], r["status"]) == (None, "0.65.0", "ok")
    assert _snaps(box[1]) == ["pre-upgrade-unknown-to-0.65.0.db"]
    assert _rows(os.path.join(box[1], r["file"])) == [1]


def test_same_version_again_takes_none(box):
    first = _start(box, "0.65.0")
    _write(box[0], 2)
    assert _start(box, "0.65.0") == first
    assert _rows(os.path.join(box[1], first["file"])) == [1]


def test_each_new_version_takes_one_and_old_ones_go(box):
    for v in ("1", "2", "3"):
        r = _start(box, v)
        os.utime(os.path.join(box[1], r["file"]), (int(v), int(v)))
    r = _start(box, "4")
    assert (r["from"], r["to"]) == ("3", "4")
    assert _snaps(box[1]) == ["pre-upgrade-2-to-3.db", "pre-upgrade-3-to-4.db"]


def test_a_start_that_died_mid_upgrade_keeps_the_good_copy(box):
    _start(box, "1")
    upgrade.before(*box, "2", 2)            # snapshot taken, then the schema change crashes: no done()
    _write(box[0], 99)                      # half-finished work
    r = _start(box, "2")
    assert r["status"] == "ok" and _rows(os.path.join(box[1], r["file"])) == [1]


def test_going_back_and_up_again_takes_a_new_copy(box):
    _start(box, "1"); _start(box, "2"); _start(box, "1")
    _write(box[0], 7)
    r = _start(box, "2")
    assert _rows(os.path.join(box[1], r["file"])) == [1, 7]


def test_new_install_has_nothing_to_copy(tmp_path):
    box = str(tmp_path / "cairn.db"), str(tmp_path / "backups")
    assert _start(box, "1") is None and _snaps(box[1]) == []
    _write(box[0], 1)
    assert _start(box, "2")["from"] == "1"


def test_short_disk_is_said_and_nothing_is_removed(box, monkeypatch):
    _start(box, "1")
    before = _snaps(box[1])

    class St:
        f_bavail, f_frsize = 0, 4096
    monkeypatch.setattr(upgrade.os, "statvfs", lambda p: St())
    assert _start(box, "2", keep=1)["status"] == "skipped"
    assert _snaps(box[1]) == before


def test_a_failure_never_stops_cairn_from_starting(box):
    Path(box[1]).write_text("a file where the folder should be")
    assert _start(box, "2")["status"] == "failed"


def test_a_damaged_marker_counts_as_unknown(box):
    Path(box[0] + ".version").write_text("{not json")
    r = _start(box, "2")
    assert (r["from"], r["status"]) == (None, "ok")


def test_off(box):
    assert _start(box, "2", keep=0)["status"] == "off" and _snaps(box[1]) == []


def test_odd_version_text_stays_inside_the_folder(box):
    r = _start(box, "../../x y")
    assert r["status"] == "ok" and _snaps(box[1]) == [r["file"]] and "/" not in r["file"]


def test_real_start_copies_before_the_schema_and_identify_says_so(box):
    code = ("import api, json; r = api.identify()['upgrade_snapshot'];"
            "assert set(r) == {'from', 'to', 'status', 'ts'}, r;"        # public: no paths, no reasons
            "assert (r['from'], r['to'], r['status']) == (None, '9.9.9', 'ok'), r")
    env = dict(os.environ, CAIRN_DB=box[0], CAIRN_VERSION="9.9.9", CAIRN_ADMIN_TOKEN="t")
    env.pop("CAIRN_DB_BACKUP_DIR", None)
    p = subprocess.run([sys.executable, "-c", code], cwd=PHASE1, env=env, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    tables = lambda f: {r[0] for r in sqlite3.connect(f).execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert tables(os.path.join(box[1], "pre-upgrade-unknown-to-9.9.9.db")) == {"t"}
    assert "drive_places" in tables(box[0])


def test_the_nightly_cleanup_leaves_upgrade_copies_alone(box, monkeypatch):
    import api
    _start(box, "1")
    monkeypatch.setattr(api, "DB", box[0])
    monkeypatch.setattr(api, "DB_BACKUP_DIR", box[1])
    monkeypatch.setattr(api, "DB_BACKUP_KEEP", 1)
    assert api._db_backup_once(force=True)
    assert "pre-upgrade-unknown-to-1.db" in _snaps(box[1]) and len(_snaps(box[1])) == 2
