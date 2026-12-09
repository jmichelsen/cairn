"""The restore drill (phase1/drill.py): pass, mismatch and unreachable copy, and the promise that it
only reads the dataset and the copy (its one write is the scratch directory, which may not be inside
either). Real files in tmp dirs; ZFS and the drive probe are stubbed."""
import hashlib
import os
import random
import stat
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "phase1"))
import collector as C  # noqa: E402
import drill as D  # noqa: E402


def _tree(root, files):
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return root


FILES = {f"d{i % 3}/sub{i % 2}/f{i}.bin": os.urandom(2000 + i) for i in range(12)}


def _snapshot_of(root):
    """Every path under root with its type, size, mtime and content hash: to prove nothing changed."""
    out = {}
    for d, dirs, files in os.walk(root):
        for n in dirs + files:
            p = os.path.join(d, n); st = os.lstat(p)
            h = hashlib.sha256(open(p, "rb").read()).hexdigest() if stat.S_ISREG(st.st_mode) else None
            out[os.path.relpath(p, root)] = (st.st_mode, st.st_size, st.st_mtime_ns, h)
    return out


def _lock(root):
    """Make a tree unwritable, so any write into it raises instead of passing unnoticed."""
    for d, _dirs, files in os.walk(root, topdown=False):
        for n in files:
            os.chmod(os.path.join(d, n), 0o444)
        os.chmod(d, 0o555)


def _unlock(root):
    for d, _dirs, _files in os.walk(root):
        os.chmod(d, 0o755)


@pytest.fixture
def pair(tmp_path, monkeypatch):
    """A source tree, an identical copy, and scratch space beside them."""
    src = _tree(tmp_path / "data" / "src", FILES)
    copy = _tree(tmp_path / "backup" / "copy", FILES)
    for rel in FILES:                                   # a real copy keeps the source's mtimes
        st = os.stat(src / rel); os.utime(copy / rel, ns=(st.st_atime_ns, st.st_mtime_ns))
    scratch = tmp_path / "scratch"
    monkeypatch.setenv("CAIRN_DRILL_SCRATCH", str(scratch))
    monkeypatch.setenv("CAIRN_HTTM_SCOPE", "0")         # no systemd scope in tests
    return src, copy, scratch


def _plan(src, copy, live_ref=False):
    return {"copy_root": str(copy), "ref_root": str(src), "live_ref": live_ref,
            "avoid": [str(src), str(copy)]}


# ---- pass --------------------------------------------------------------------------------------
def test_pass_reads_back_files_and_matches(pair):
    src, copy, scratch = pair
    res = D.execute(_plan(src, copy), files=5, isolated=False)
    assert res["status"] == "pass"
    assert res["files"] == 5 and res["checked"] == 5 and res["bad"] == []
    assert res["bytes"] >= 5 * 2000


def test_pass_through_the_child_process(pair):
    """The agent's real path: drill.py --tree in a child, result parsed from its last line."""
    src, copy, _ = pair
    res = D.execute(_plan(src, copy), files=4)
    assert res["status"] == "pass" and res["files"] == 4


def test_drill_writes_nothing_into_the_dataset_or_the_copy(pair):
    src, copy, scratch = pair
    _lock(src); _lock(copy)
    before = (_snapshot_of(src), _snapshot_of(copy))
    try:
        res = D.execute(_plan(src, copy), files=6, isolated=False)
    finally:
        after = (_snapshot_of(src), _snapshot_of(copy))
        _unlock(src); _unlock(copy)
    assert res["status"] == "pass" and res["files"] == 6
    assert before == after
    assert os.listdir(scratch) == []                    # the restored files and the run folder are gone


def test_scratch_is_emptied_after_a_mismatch_too(pair):
    src, copy, scratch = pair
    for rel in FILES:
        (copy / rel).write_bytes(b"x" * len(FILES[rel]))
    res = D.execute(_plan(src, copy), files=3, isolated=False)
    assert res["status"] == "mismatch"
    assert os.listdir(scratch) == []


# ---- mismatch ----------------------------------------------------------------------------------
def test_mismatch_when_a_copied_file_has_other_bytes_of_the_same_size(pair):
    src, copy, _ = pair
    for rel, data in FILES.items():                     # same size, same mtime, one flipped byte: bit rot
        st = os.stat(copy / rel)
        (copy / rel).write_bytes(bytes([data[0] ^ 0xFF]) + data[1:])
        os.utime(copy / rel, ns=(st.st_atime_ns, st.st_mtime_ns))
    res = D.execute(_plan(src, copy, live_ref=True), files=5, isolated=False)
    assert res["status"] == "mismatch"
    assert res["files"] == 0 and len(res["bad"]) == 5
    assert all(b["path"] in FILES and "differs" in b["why"] for b in res["bad"])


def test_one_bad_file_among_good_ones_fails_the_drill(pair):
    src, copy, _ = pair
    only = _tree(copy.parent / "one", {"a.bin": FILES["d0/sub0/f0.bin"], "b.bin": b"good" * 500})
    ref = _tree(src.parent / "one", {"a.bin": FILES["d0/sub0/f0.bin"], "b.bin": b"BAD!" * 500})
    res = D.execute(_plan(ref, only), files=5, isolated=False)
    assert res["status"] == "mismatch"
    assert res["files"] == 1 and res["checked"] == 2
    assert [b["path"] for b in res["bad"]] == ["b.bin"]


def test_file_missing_from_the_source_snapshot_is_a_mismatch(pair):
    """Both sides are the same snapshot for a ZFS copy: a file only the copy has is wrong."""
    src, copy, _ = pair
    for rel in FILES:
        os.remove(src / rel)
    res = D.execute(_plan(src, copy), files=2, isolated=False)
    assert res["status"] == "mismatch" and "not in the source" in res["bad"][0]["why"]


def test_unreadable_file_in_the_copy_is_a_mismatch(pair, monkeypatch):
    src, copy, _ = pair
    def boom(s, d, limit):
        raise D._ReadError(OSError(5, "Input/output error"))
    monkeypatch.setattr(D, "_restore", boom)
    res = D.execute(_plan(src, copy), files=2, isolated=False)
    assert res["status"] == "mismatch" and "could not be read back" in res["bad"][0]["why"]


# ---- a removable drive is compared with the live dataset -----------------------------------------
def test_files_edited_since_the_backup_are_skipped_not_failed(pair):
    src, copy, _ = pair
    changed = sorted(FILES)[:8]
    for rel in changed:
        (src / rel).write_bytes(b"edited after the backup")
    res = D.execute(_plan(src, copy, live_ref=True), files=4, isolated=False)
    assert res["status"] == "pass" and res["files"] == 4 and res["bad"] == []


def test_stale_copy_with_nothing_left_to_compare_is_unreachable(pair):
    src, copy, _ = pair
    for rel in FILES:
        os.remove(src / rel)
    res = D.execute(_plan(src, copy, live_ref=True), files=3, isolated=False)
    assert res["status"] == "unreachable" and "could be compared" in res["reason"]


# ---- unreachable copy ----------------------------------------------------------------------------
def test_missing_copy_folder_is_unreachable(pair):
    src, copy, _ = pair
    res = D.execute(_plan(src, copy.parent / "gone"), isolated=False)
    assert res["status"] == "unreachable" and "can't open the copy" in res["reason"]
    assert res["files"] == 0


def test_empty_copy_is_unreachable(pair, tmp_path):
    src, _, _ = pair
    empty = tmp_path / "empty"; empty.mkdir()
    res = D.execute(_plan(src, empty), isolated=False)
    assert res["status"] == "unreachable" and "no files" in res["reason"]


def _zfs(monkeypatch, props, snaps):
    monkeypatch.setattr(C, "zfs_props", lambda ds, want: dict(props.get(ds, {})))
    monkeypatch.setattr(C, "zfs_snapshots", lambda ds: list(snaps.get(ds, [])))


REPL = {"name": "photos", "type": "zfs-repl", "source": "tank/photos", "dest": "backup/photos", "tier": "A"}


def test_zfs_copy_on_another_agent_is_unreachable(monkeypatch):
    res = D.drill_zfs(dict(REPL, dest_agent="vault"))
    assert res["status"] == "unreachable" and "agent 'vault'" in res["reason"]


def test_zfs_copy_whose_pool_is_absent_is_unreachable(monkeypatch):
    _zfs(monkeypatch, {}, {})
    res = D.drill_zfs(REPL)
    assert res["status"] == "unreachable" and "not on this host" in res["reason"]


def test_unmounted_zfs_copy_is_unreachable_and_is_never_mounted(monkeypatch):
    ran = []
    monkeypatch.setattr(C, "run", lambda cmd, **kw: ran.append(cmd) or (0, "", ""))
    _zfs(monkeypatch, {"backup/photos": {"mounted": "no", "mountpoint": "/backup/photos"}}, {})
    res = D.drill_zfs(REPL)
    assert res["status"] == "unreachable" and "not mounted" in res["reason"]
    assert ran == []                                     # no `zfs mount`, no command at all


def test_locked_encrypted_copy_is_unreachable(monkeypatch):
    _zfs(monkeypatch, {"backup/photos": {"mounted": "no", "mountpoint": "/backup/photos",
                                         "encryption": "aes-256-gcm", "keystatus": "unavailable"}}, {})
    res = D.drill_zfs(REPL)
    assert res["status"] == "unreachable" and "key is not loaded" in res["reason"]


def test_no_common_snapshot_is_unreachable(monkeypatch):
    m = {"mounted": "yes", "mountpoint": "/x"}
    _zfs(monkeypatch, {"tank/photos": m, "backup/photos": m},
         {"tank/photos": [("tank/photos@a", "1", 10)], "backup/photos": [("backup/photos@b", "2", 10)]})
    res = D.drill_zfs(REPL)
    assert res["status"] == "unreachable" and "no snapshot in common" in res["reason"]


def test_zfs_drill_reads_the_newest_shared_snapshot_on_both_sides(pair, monkeypatch):
    src, copy, _ = pair
    smp, dmp = src.parent / "smp", copy.parent / "dmp"
    (smp / ".zfs" / "snapshot").mkdir(parents=True); (dmp / ".zfs" / "snapshot").mkdir(parents=True)
    os.rename(src, smp / ".zfs" / "snapshot" / "auto-2")
    os.rename(copy, dmp / ".zfs" / "snapshot" / "auto-2")
    _zfs(monkeypatch,
         {"tank/photos": {"mounted": "yes", "mountpoint": str(smp)},
          "backup/photos": {"mounted": "yes", "mountpoint": str(dmp)}},
         {"tank/photos": [("tank/photos@auto-1", "g1", 100), ("tank/photos@auto-2", "g2", 200),
                          ("tank/photos@auto-3", "g3", 300)],            # auto-3 not replicated yet
          "backup/photos": [("backup/photos@auto-1", "g1", 100), ("backup/photos@auto-2", "g2", 200)]})
    res = D.drill_zfs(REPL, files=3, isolated=False)
    assert res["status"] == "pass" and res["files"] == 3
    assert res["snapshot"] == "auto-2" and res["snap_ts"] == 200


def _drive(monkeypatch, attached=True, mounted=True, mount="/mnt/x"):
    monkeypatch.setattr(C, "removable_probe", lambda t: dict(attached=attached, mounted=mounted, ro=False,
                                                              mount=mount, dev="/dev/sdz1"))


def test_unplugged_drive_is_unreachable(monkeypatch):
    _drive(monkeypatch, attached=False, mounted=False)
    res = D.drill_removable({"name": "wd", "mount": "/mnt/x"}, "cairn/h/photos", "/tank/photos")
    assert res["status"] == "unreachable" and res["reason"] == "drive not attached"


def test_drive_folder_outside_the_drive_is_refused(pair, monkeypatch):
    src, copy, _ = pair
    _drive(monkeypatch, mount=str(copy))
    res = D.drill_removable({"name": "wd", "mount": str(copy)}, "../../data/src", str(src))
    assert res["status"] == "unreachable" and "refused" in res["reason"]


def test_removable_drill_passes_against_the_live_dataset(pair, monkeypatch):
    src, copy, _ = pair
    drive = copy.parent
    _drive(monkeypatch, mount=str(drive))
    res = D.drill_removable({"name": "wd", "mount": str(drive)}, "copy", str(src), files=3, isolated=False)
    assert res["status"] == "pass" and res["files"] == 3


# ---- scratch space -------------------------------------------------------------------------------
def test_scratch_inside_the_dataset_or_the_copy_is_refused(pair, monkeypatch):
    src, copy, _ = pair
    for inside in (src / "tmp", copy / ".cairn-restores" / "drill", copy):
        monkeypatch.setenv("CAIRN_DRILL_SCRATCH", str(inside))
        d, why = D.scratch_dir([str(src), str(copy)])
        assert d is None and "no scratch space outside" in why
        res = D.execute(_plan(src, copy), isolated=False)
        assert res["status"] == "error" and "scratch" in res["reason"]
    assert not (src / "tmp").exists()                    # refused before anything was created there
    assert not (copy / ".cairn-restores").exists()


def test_scratch_through_a_symlink_into_the_copy_is_refused(pair, monkeypatch, tmp_path):
    src, copy, _ = pair
    link = tmp_path / "looks-harmless"
    os.symlink(copy, link)
    monkeypatch.setenv("CAIRN_DRILL_SCRATCH", str(link / "s"))
    assert D.scratch_dir([str(copy)])[0] is None


def test_scratch_on_the_same_mounted_filesystem_is_refused(pair, monkeypatch):
    """A dataset is its own filesystem: scratch on that device is in the dataset, whatever its path."""
    src, copy, scratch = pair
    monkeypatch.setattr(D.os.path, "ismount", lambda p: p == str(copy))
    assert D.scratch_dir([str(copy)])[0] is None         # tmp dirs share one device


def test_default_scratch_is_the_cache_dir(monkeypatch, tmp_path):
    monkeypatch.delenv("CAIRN_DRILL_SCRATCH", raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    d, why = D.scratch_dir(["/nowhere"])
    assert why is None and d == str(tmp_path / "cache" / "cairn" / "drill")


def test_config_avoid_lists_every_dataset_copy_drive_and_repo(monkeypatch):
    monkeypatch.setattr(C, "_mountpoint", lambda ds: ("/" + ds, None))
    cfg = {"targets": [REPL,
                       {"name": "v", "type": "zfs-repl", "source": "tank/docs", "dest": "vault/docs",
                        "dest_agent": "vault"},
                       {"name": "wd", "type": "removable", "mount": "/mnt/wd"},
                       {"name": "borg", "type": "borg-repo", "source": "/srv/borg"},
                       {"name": "pool", "type": "zfs-local", "source": "tank"}]}
    assert D.config_avoid(cfg) == ["/tank/photos", "/backup/photos", "/tank/docs", "/mnt/wd", "/srv/borg"]


# ---- the picker ----------------------------------------------------------------------------------
def test_picker_skips_markers_symlinks_and_empty_files(tmp_path):
    root = _tree(tmp_path / "r", {"keep/a.bin": b"a" * 10, ".zfs/snapshot/s/x": b"x" * 10,
                                 ".cairn-lastbackup": b"1700000000", "empty.bin": b""})
    os.symlink(root / "keep" / "a.bin", root / "link.bin")
    for seed in range(20):
        assert [p for p, _ in D.pick_files(str(root), 5, random.Random(seed))] == ["keep/a.bin"]


def test_big_file_is_compared_by_its_first_part(pair):
    src, copy, _ = pair
    big = os.urandom(5000)
    one_c = _tree(copy.parent / "big", {"vm.img": big}); one_s = _tree(src.parent / "big", {"vm.img": big})
    run = copy.parent / "run"; run.mkdir()
    res = D.drill_tree(str(one_c), str(one_s), str(run), n=1, max_file=1000)
    assert res["status"] == "pass" and res["bytes"] == 1000 and res["partial"] == 1


def test_describe_lines():
    assert D.describe({"status": "pass", "files": 5, "bytes": 2048}, "backup/photos").startswith("PASS: 5 file(s)")
    bad = {"status": "mismatch", "checked": 5, "bad": [{"path": "a/b.jpg", "why": "content differs from the source"}]}
    assert "FAILED: 1 of 5" in D.describe(bad, "removable:wd") and "a/b.jpg" in D.describe(bad, "removable:wd")
    assert D.describe({"status": "unreachable", "reason": "drive not attached"}, "removable:wd") == \
        "NOT RUN: removable:wd: drive not attached"
