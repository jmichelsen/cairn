"""A copy of the database from just before a new version touches it.

On start, when the running version isn't the one that last opened the database, before() copies the whole
database into the backups folder; the schema changes come after it, and done() then records the version. The
record is a small JSON file beside the database (cairn.db.version), not a table, so it can be read and written
before the schema is touched.

A copy that can't be made never stops cairn from starting: a backup monitor that is down is worse. The outcome is
logged and kept in the record, and /api/v1/identify shows it.
"""
import json
import os
import re
import sqlite3
import time

PREFIX = "pre-upgrade-"         # not "cairn-": the nightly snapshots are pruned by that name


def _marker(db):
    return db + ".version"


def _read(db):
    try:
        with open(_marker(db)) as f:
            m = json.load(f)
        return m if isinstance(m, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(db, m):
    tmp = _marker(db) + ".tmp"
    try:
        with open(tmp, "w") as f:
            json.dump(m, f)
        os.replace(tmp, _marker(db))
    except OSError as e:
        print(f"[upgrade-snapshot] could not write {_marker(db)}: {e}", flush=True)


def last(db):
    """The latest upgrade's record {from, to, status, ts, file}, or None. status: ok, skipped, failed, off."""
    r = _read(db).get("snapshot")
    return r if isinstance(r, dict) else None


def before(db, folder, version, keep):
    """Call before any schema change. Copies the database if `version` hasn't opened it before."""
    m = _read(db)
    old = m.get("version")
    if old == version or not os.path.exists(db) or not os.path.getsize(db):
        return                                          # same version, or a new install with nothing to copy
    prev = last(db) or {}
    if prev.get("status") == "ok" and (prev.get("from"), prev.get("to")) == (old, version) \
            and os.path.exists(os.path.join(folder, prev.get("file") or "")):
        # This upgrade was started before and died before done(): the database may be half changed by now,
        # so the copy from the first try is the good one.
        print(f"[upgrade-snapshot] keeping {prev['file']} from the first try", flush=True)
        return
    rec = {"from": old, "to": version, "ts": int(time.time()), "file": None}
    try:
        rec["status"], rec["file"] = _copy(db, folder, old, version, keep)
    except Exception as e:
        rec["status"] = "failed"
        print(f"[upgrade-snapshot] FAILED, starting without one: {e}", flush=True)
    _write(db, dict(m, snapshot=rec))


def done(db, version):
    """Call once the schema is in place: from here on this version owns the database."""
    m = _read(db)
    if m.get("version") != version:
        _write(db, dict(m, version=version))


def _copy(db, folder, old, version, keep):
    if keep < 1:
        print("[upgrade-snapshot] CAIRN_UPGRADE_SNAPSHOT_KEEP=0 - no copy before this upgrade", flush=True)
        return "off", None
    os.makedirs(folder, exist_ok=True)
    size = sum(os.path.getsize(p) for p in (db, db + "-wal") if os.path.exists(p))
    st = os.statvfs(folder)
    free = st.f_bavail * st.f_frsize
    if free < 2 * size:
        print(f"[upgrade-snapshot] SKIPPED: {free >> 20} MiB free, need {2 * size >> 20} MiB", flush=True)
        return "skipped", None
    safe = lambda v: re.sub(r"[^0-9A-Za-z.+-]", "_", str(v or "unknown"))
    name = f"{PREFIX}{safe(old)}-to-{safe(version)}.db"
    dest, tmp = os.path.join(folder, name), os.path.join(folder, PREFIX + "copy.tmp")
    print(f"[upgrade-snapshot] copying the database ({size >> 20} MiB) before {old or 'unknown'} -> {version}",
          flush=True)
    t0 = time.time()
    try:
        if os.path.exists(tmp):
            os.remove(tmp)
        src, out = sqlite3.connect(db, timeout=60), sqlite3.connect(tmp)
        try:
            src.backup(out)
            out.execute("PRAGMA journal_mode=DELETE")   # one self-contained file, no -wal beside it
            ok = out.execute("PRAGMA quick_check").fetchone()[0]
        finally:
            out.close()
            src.close()
        if ok != "ok":
            raise RuntimeError(f"quick_check on the copy: {ok}")
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    print(f"[upgrade-snapshot] wrote {dest} ({time.time() - t0:.0f}s)", flush=True)
    try:
        path = lambda f: os.path.join(folder, f)
        rest = sorted((f for f in os.listdir(folder) if f.startswith(PREFIX) and f.endswith(".db") and f != name),
                      key=lambda f: os.path.getmtime(path(f)), reverse=True)
        for f in rest[keep - 1:]:
            os.remove(path(f))
    except OSError as e:                                # the copy itself is good
        print(f"[upgrade-snapshot] could not remove an old copy: {e}", flush=True)
    return "ok", name
