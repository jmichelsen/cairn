"""Unit tests for the pure collector logic - command building, zpool/zfs output parsing, and the
per-target capability probes. No ZFS host required: the `run` helper is monkeypatched with canned
command output, so these run anywhere (CI included)."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "phase1"))
import collector  # noqa: E402


# ---- build_command ---------------------------------------------------------------------------
def test_scrub_goes_through_the_sudo_wrapper(monkeypatch):
    monkeypatch.setattr(collector.os, "geteuid", lambda: 1000)   # CI runs as root
    monkeypatch.delenv("CAIRN_ZPOOL_WRAPPER", raising=False)
    cmd, err = collector.build_command("scrub", {"name": "iwolf", "type": "zfs-local",
                                                 "source": "iwolf"}, {})
    assert err is None
    assert cmd == ["sudo", "-n", "/opt/cairn/phase1/zpool-scrub.sh", "iwolf"]


def test_scrub_honours_wrapper_env(monkeypatch):
    monkeypatch.setattr(collector.os, "geteuid", lambda: 1000)
    monkeypatch.setenv("CAIRN_ZPOOL_WRAPPER", "/custom/wrap.sh")
    cmd, err = collector.build_command("scrub", {"name": "p", "type": "zfs-local",
                                                 "source": "p/child"}, {})
    assert err is None and cmd == ["sudo", "-n", "/custom/wrap.sh", "p"]  # pool root taken from source


def test_root_agent_scrubs_without_sudo(monkeypatch):
    monkeypatch.setattr(collector.os, "geteuid", lambda: 0)
    cmd, err = collector.build_command("scrub", {"name": "p", "type": "zfs-local", "source": "p"}, {})
    assert err is None and cmd == ["zpool", "scrub", "p"]


def test_scrub_rejected_on_non_local():
    cmd, err = collector.build_command("scrub", {"name": "x", "type": "zfs-repl",
                                                 "source": "a/b", "dest": "c/d"}, {})
    assert cmd is None and "not allowed" in err


def test_snapshot_is_bare_zfs_snapshot():
    cmd, err = collector.build_command("snapshot", {"name": "mcz", "type": "zfs-local",
                                                    "source": "mcz"}, {})
    assert err is None and cmd[:2] == ["zfs", "snapshot"] and cmd[2].startswith("mcz@cairn-manual-")


def test_recover_points_is_readonly_snapshot_list():
    cmd, err = collector.build_command("recover-points", {"name": "p", "type": "zfs-local",
                                                          "source": "pool/ds"}, {})
    assert err is None and cmd[:3] == ["zfs", "list", "-Hp"] and cmd[-1] == "pool/ds"


def test_restore_is_verbose_copy_only(monkeypatch):
    # restore must copy (never move/overwrite) and be verbose so stdout reveals the dest path.
    monkeypatch.setattr(collector, "run", _canned("/mnt/pool\n"))   # _mountpoint lookup
    cmd, err = collector.build_command(
        "restore", {"name": "p", "type": "zfs-local", "source": "pool"},
        {"version": "/mnt/pool/.zfs/snapshot/s1/file.txt"})
    assert err is None
    assert cmd[0] == "sh" and "cp -av --no-clobber" in cmd[2] and "mkdir -p" in cmd[2]
    assert cmd[-3].endswith("/.cairn-restores") and cmd[-2].endswith("file.txt")
    assert "/.cairn-restores/" in cmd[-1] and ".restored-" in cmd[-1]


def test_restore_dest_must_stay_inside_the_dataset(monkeypatch):
    monkeypatch.setattr(collector, "run", _canned("/mnt/pool\n"))
    t = {"name": "p", "type": "zfs-local", "source": "pool"}
    v = "/mnt/pool/.zfs/snapshot/s1/file.txt"
    cmd, err = collector.build_command("restore", t, {"version": v, "dest": "/etc"})
    assert cmd is None and "bad restore dest" in err
    cmd, err = collector.build_command("restore", t, {"version": v, "dest": "/mnt/pool/restored"})
    assert err is None and cmd[-3] == "/mnt/pool/restored"


def test_restore_creates_staging_and_never_clobbers(tmp_path, monkeypatch):
    mp = tmp_path / "pool"; snap = mp / ".zfs" / "snapshot" / "s1"; snap.mkdir(parents=True)
    (snap / "file.txt").write_text("old")
    monkeypatch.setattr(collector, "run", _canned(str(mp) + "\n"))
    cmd, err = collector.build_command("restore", {"name": "p", "type": "zfs-local", "source": "pool"},
                                       {"version": str(snap / "file.txt")})
    assert err is None
    import subprocess as sp
    r = sp.run(cmd, capture_output=True, text=True)
    assert r.returncode == 0 and (mp / ".cairn-restores").is_dir()
    assert open(cmd[-1]).read() == "old"


# ---- zpool_scrub_progress --------------------------------------------------------------------
_INPROG = """  pool: iwolf
 state: ONLINE
  scan: scrub in progress since Sun Sep 13 09:00:00 2026
\t2.50T scanned at 1.00G/s, 2.00T issued at 800M/s, 5.00T total
\t0B repaired, 40.00% done, 01:05:00 to go
config:
errors: No known data errors
"""
_DONE = """  scan: scrub repaired 0B in 04:30:12 with 0 errors on Sun Sep 13 13:30:00 2026
errors: No known data errors
"""
_NEVER = "  scan: none requested\nerrors: No known data errors\n"
_BAD = """  scan: scrub repaired 1.5M in 04:30:12 with 3 errors on Sun Sep 13 2026
errors: Permanent errors have been detected in the following files:
"""


def _canned(out):
    return lambda *a, **k: (0, out, "")


def test_scrub_progress_in_progress(monkeypatch):
    monkeypatch.setattr(collector, "run", _canned(_INPROG))
    d = collector.zpool_scrub_progress("iwolf")
    assert d["state"] == "in_progress" and d["pct"] == 40.0 and d["eta"] == "01:05:00"


def test_scrub_progress_finished_clean(monkeypatch):
    monkeypatch.setattr(collector, "run", _canned(_DONE))
    d = collector.zpool_scrub_progress("iwolf")
    assert d["state"] == "finished" and d["scrub_errors"] == 0 and "No known" in d["errors"]


def test_scrub_progress_never(monkeypatch):
    monkeypatch.setattr(collector, "run", _canned(_NEVER))
    assert collector.zpool_scrub_progress("rpool")["state"] == "never"


def test_scrub_progress_errors_surface(monkeypatch):
    monkeypatch.setattr(collector, "run", _canned(_BAD))
    d = collector.zpool_scrub_progress("iwolf")
    assert d["scrub_errors"] == 3 and "Permanent errors" in d["errors"]


def test_scrub_progress_unreadable(monkeypatch):
    monkeypatch.setattr(collector, "run", lambda *a, **k: (1, "", "no such pool"))
    assert collector.zpool_scrub_progress("nope") == {}


# ---- zfs_delegated ---------------------------------------------------------------------------
_ALLOW = """---- Permissions on mcz/mclife/wyze_backups ----
Local+Descendent permissions:
\tuser jmichelsen create,destroy,mount,snapshot,hold
\tgroup staff snapshot
\teveryone send
"""


def test_delegated_user(monkeypatch):
    monkeypatch.setattr(collector, "run", _canned(_ALLOW))
    assert collector.zfs_delegated("ds", "snapshot", "jmichelsen") is True
    assert collector.zfs_delegated("ds", "destroy", "jmichelsen") is True


def test_delegated_missing_perm(monkeypatch):
    monkeypatch.setattr(collector, "run", _canned(_ALLOW))
    assert collector.zfs_delegated("ds", "rollback", "jmichelsen") is False


def test_delegated_via_group(monkeypatch):
    monkeypatch.setattr(collector, "run", _canned(_ALLOW))
    assert collector.zfs_delegated("ds", "snapshot", "someoneelse", groups=["staff"]) is True
    assert collector.zfs_delegated("ds", "snapshot", "someoneelse", groups=["adm"]) is False


def test_delegated_everyone(monkeypatch):
    monkeypatch.setattr(collector, "run", _canned(_ALLOW))
    assert collector.zfs_delegated("ds", "send", "nobody") is True


def test_delegated_unreadable_is_false(monkeypatch):
    monkeypatch.setattr(collector, "run", lambda *a, **k: (1, "", "permission denied"))
    assert collector.zfs_delegated("ds", "snapshot", "jmichelsen") is False


# ---- recovery walk / manifest reduction --------------------------------------------------------
def test_recovery_walk_is_bounded_readonly(monkeypatch):
    monkeypatch.setattr(collector, "run", _canned("/mnt/pool\n"))   # _mountpoint lookup
    cmd, err = collector.build_recovery_walk("deleted", {"name": "p", "type": "zfs-local",
                                                         "source": "pool/ds"})
    assert err is None
    # a nice/ionice politeness prefix may lead the argv, so assert membership, not position
    assert "httm" in cmd and cmd[-1] == "/mnt/pool"
    for flag in ("--deleted=only", "--recursive", "--one-filesystem", "--no-live", "--json"):
        assert flag in cmd


def test_recovery_walk_rejects_unknown_kind():
    cmd, err = collector.build_recovery_walk("points", {"name": "p", "source": "pool"})
    assert cmd is None and "unknown recovery-walk kind" in err


_DELJSON = """{
  "/mnt/pool/a.txt": [
    {"path":"/mnt/pool/.zfs/snapshot/s1/a.txt","metadata":{"size":"10 bytes","modify_time":"Mon Sep 07 01:00:00 2026"}},
    {"path":"/mnt/pool/.zfs/snapshot/s3/a.txt","metadata":{"size":"30 bytes","modify_time":"Wed Sep 09 01:00:00 2026"}},
    {"path":"/mnt/pool/.zfs/snapshot/s2/a.txt","metadata":{"size":"20 bytes","modify_time":"Tue Sep 08 01:00:00 2026"}}
  ],
  "/mnt/pool/b.txt": [
    {"path":"/mnt/pool/.zfs/snapshot/s1/b.txt","metadata":{"size":"5 bytes","modify_time":"Mon Sep 07 01:00:00 2026"}}
  ]
}"""


def test_reduce_keeps_newest_version_per_file():
    js, count = collector.reduce_deleted_manifest(_DELJSON)
    import json as _j
    out = _j.loads(js)
    assert count == 2
    # a.txt: newest is s3 (Sep 09) regardless of list order
    assert out["/mnt/pool/a.txt"]["path"].endswith("/s3/a.txt")
    assert out["/mnt/pool/a.txt"]["versions"] == 3
    assert out["/mnt/pool/b.txt"]["path"].endswith("/s1/b.txt")


def test_reduce_handles_empty_and_garbage():
    assert collector.reduce_deleted_manifest("") == ("{}", 0)
    assert collector.reduce_deleted_manifest("not json") == ("{}", 0)
    assert collector.reduce_deleted_manifest("{}") == ("{}", 0)


def test_reduce_parses_concatenated_objects_and_caps():
    # httm's recursive json is a STREAM of pretty-printed objects joined by "}\n{", not one object.
    import json as _j

    def _obj(i):
        day = (i % 9) + 1
        return _j.dumps({f"/mnt/pool/f{i}.txt": [
            {"path": f"/mnt/pool/.zfs/snapshot/s1/f{i}.txt",
             "metadata": {"size": "1 bytes", "modify_time": f"Mon Sep 0{day} 01:00:00 2026"}}]}, indent=2)

    stream = "\n".join(_obj(i) for i in range(10))
    js, total = collector.reduce_deleted_manifest(stream, cap=3)
    out = _j.loads(js)
    assert total == 10 and len(out) == 3          # all 10 parsed from the stream, capped to 3
    # newest-first: the top entry must carry the max day present (day 9, from i=8)
    first = next(iter(out.values()))
    assert first["modify_time"].split()[2] == "09"


def test_reduce_versions_keeps_history_drops_live_only():
    merged = {
        "/mnt/pool/a.txt": [
            {"path": "/mnt/pool/a.txt", "metadata": {"size": "3", "modify_time": "Wed Sep 09 01:00:00 2026"}},
            {"path": "/mnt/pool/.zfs/snapshot/s1/a.txt",
             "metadata": {"size": "2", "modify_time": "Mon Sep 07 01:00:00 2026"}},
        ],
        "/mnt/pool/b.txt": [   # only a live version -> nothing to restore -> dropped
            {"path": "/mnt/pool/b.txt", "metadata": {"size": "1", "modify_time": "Mon Sep 07 01:00:00 2026"}},
        ],
    }
    files, total = collector._reduce_versions(merged, "/mnt/pool", 100, 10)
    assert total == 1 and set(files) == {"a.txt"}          # relative to mountpoint, b.txt dropped
    vs = files["a.txt"]
    assert vs[0]["live"] is True and vs[0]["modify_time"].startswith("Wed")   # newest-first
    assert any(not v["live"] for v in vs)                  # a restorable snapshot version is present


def test_reduce_versions_caps_files_and_versions():
    merged = {}
    for i in range(10):
        merged[f"/mnt/pool/f{i}.txt"] = [
            {"path": f"/mnt/pool/f{i}.txt", "metadata": {"size": "1", "modify_time": "Wed Sep 09 01:00:00 2026"}},
            {"path": f"/mnt/pool/.zfs/snapshot/s1/f{i}.txt",
             "metadata": {"size": "1", "modify_time": "Mon Sep 07 01:00:00 2026"}},
        ]
    files, total = collector._reduce_versions(merged, "/mnt/pool", 3, 1)
    assert total == 10 and len(files) == 3                 # file show-cap
    assert all(len(v) == 1 for v in files.values())        # per-file version cap


def test_scan_files_enumerates_and_skips(tmp_path):
    (tmp_path / "a.txt").write_text("x")
    sub = tmp_path / "sub"; sub.mkdir(); (sub / "b.txt").write_text("y")
    zfs = tmp_path / ".zfs"; zfs.mkdir(); (zfs / "hidden.txt").write_text("z")
    bm = tmp_path / ".cairn-restores"; bm.mkdir(); (bm / "r.txt").write_text("w")
    files, trunc, scanned = collector._scan_files(str(tmp_path), 100)
    assert sorted(os.path.basename(f) for f in files) == ["a.txt", "b.txt"]   # .zfs + .cairn-restores skipped
    assert trunc is False


def test_scan_files_respects_cap(tmp_path):
    for i in range(5):
        (tmp_path / f"f{i}").write_text("x")
    files, trunc, scanned = collector._scan_files(str(tmp_path), 2)
    assert len(files) == 2 and trunc is True


def test_build_dirtree_folders_only(monkeypatch, tmp_path):
    (tmp_path / "docs").mkdir(); (tmp_path / "docs" / "2020").mkdir()
    (tmp_path / "pics").mkdir()
    (tmp_path / "a.txt").write_text("x")     # a file: not in the tree
    (tmp_path / ".zfs").mkdir()              # skipped
    monkeypatch.setattr(collector, "run", lambda *a, **k: (0, str(tmp_path) + "\n", ""))
    res, err = collector.build_dirtree({"source": "p"}, cap=1000)
    assert err is None
    assert set(res["tree"]) == {"docs", "pics"}          # files + .zfs excluded
    assert set(res["tree"]["docs"]) == {"2020"} and res["tree"]["pics"] == {}
    assert res["truncated"] is False and res["count"] == 3


def test_reduce_accepts_future_array_form():
    # the recursive framing is undocumented; be robust if a future httm emits a top-level ARRAY of the
    # per-directory objects instead of concatenating them.
    import json as _j
    arr = _j.dumps([
        {"/mnt/pool/a.txt": [{"path": "/s/a.txt",
                              "metadata": {"size": "1 bytes", "modify_time": "Mon Sep 08 01:00:00 2026"}}]},
        {"/mnt/pool/b.txt": [{"path": "/s/b.txt",
                              "metadata": {"size": "2 bytes", "modify_time": "Mon Sep 09 01:00:00 2026"}}]},
    ])
    js, total = collector.reduce_deleted_manifest(arr)
    out = _j.loads(js)
    assert total == 2 and set(out) == {"/mnt/pool/a.txt", "/mnt/pool/b.txt"}


# ---- removable 2nd-leg -----------------------------------------------------------------------
_REMOVABLE_T = {"name": "ext", "type": "removable", "tool": "rsync",
                "uuid": "1234-abcd", "mount": "/mnt/ext", "source": "/tank/photos",
                "dest_subpath": "photos", "tier": "B", "location": "removable"}


def test_backup_now_builds_incremental_rsync():
    cmd, err = collector.build_command("backup-now", _REMOVABLE_T)
    assert err is None
    assert cmd[:3] == ["rsync", "-aHXh", "--stats"]  # -X user.b3sig; -H hardlinks; -h human-readable stats
    assert cmd[-3:] == ["--", "/tank/photos/", "/mnt/ext/photos/"]   # contents-of via trailing slash
    assert "--delete" not in cmd            # additive by default: never auto-clobbers


def test_backup_now_logs_to_a_persistent_file_on_real_runs():
    cmd, _ = collector.build_command("backup-now", _REMOVABLE_T)
    assert "--log-file" in cmd
    log = cmd[cmd.index("--log-file") + 1]
    assert log.endswith("removable-ext.rsync.log")
    # a dry run does NOT write the persistent log (its output would pollute the real record)
    dcmd, _ = collector.build_command("backup-now", _REMOVABLE_T, {"dryrun": True})
    assert "--log-file" not in dcmd and "-n" in dcmd


def test_backup_now_emits_progress_on_real_runs_only():
    # real runs get --info=progress2 so the detached reaper can post % / ETA to the dashboard
    assert "--info=progress2" in collector.build_command("backup-now", _REMOVABLE_T)[0]
    # a dry run stays quiet (it is quick and its output is the intent result, not parsed for progress)
    assert "--info=progress2" not in collector.build_command("backup-now", _REMOVABLE_T, {"dryrun": True})[0]


def test_removable_last_backup_uses_freshest_per_link_stamp(tmp_path, monkeypatch):
    monkeypatch.setattr(collector.socket, "gethostname", lambda: "mclife")
    # link-driven drive: no target-level dest_subpath; each dataset writes its own stamp under cairn/
    mount = tmp_path
    d1 = mount / "cairn" / "mclife" / "mcz_mclife_Pics"; d1.mkdir(parents=True)
    d2 = mount / "cairn" / "mclife" / "mcz_mclife_karly"; d2.mkdir(parents=True)
    (d1 / ".cairn-lastbackup").write_text("1700000000")
    (d2 / ".cairn-lastbackup").write_text("1700009999")   # the freshest -> should win
    t = {"name": "seagate", "type": "removable", "mount": str(mount)}
    pr = {"mounted": True, "mount": str(mount)}
    assert collector._removable_last_backup(t, pr) == 1700009999
    # nothing on the drive -> falls back (no stamps) to host-side state: the stamp read above
    empty = tmp_path / "empty"; empty.mkdir()
    assert collector._removable_last_backup(t, {"mounted": True, "mount": str(empty)}) == 1700009999
    other = {"name": "never-synced", "type": "removable", "mount": str(empty)}
    assert collector._removable_last_backup(other, {"mounted": True, "mount": str(empty)}) is None


def test_rsync_census_lists_all_top_level_source_folders(tmp_path, monkeypatch):
    # a fully in-sync dataset: rsync -ni itemizes NOTHING, so by_folder is empty - but src_folders must
    # still enumerate every top-level source entry so the UI can offer any of them for exclusion.
    src = tmp_path / "src"
    (src / "2019").mkdir(parents=True)
    (src / "2020").mkdir()
    (src / "RAW").mkdir()
    (src / "note.txt").write_text("x")
    out = ("Number of files: 4 (reg: 1, dir: 3)\n"
           "Number of regular files transferred: 0\n"
           "Number of created files: 0\n"
           "Total transferred file size: 0 bytes\n")
    monkeypatch.setattr(collector, "run", lambda *a, **k: (0, out, ""))
    cen, err = collector.rsync_census(str(src), str(tmp_path / "dest"))
    assert err is None
    assert cen["by_folder"] == []                                      # nothing differs
    assert cen["src_folders"] == ["2019", "2020", "note.txt", "RAW"]   # case-insensitive sort


def test_rsync_census_protects_and_hides_the_lastbackup_marker(tmp_path, monkeypatch):
    # cairn's own dest-side marker must never surface in the diff UI nor be flagged for deletion.
    src = tmp_path / "src"
    (src / "2019").mkdir(parents=True)
    (src / ".cairn-lastbackup").write_text("1700000000")   # even if one lands in the source, hide it
    captured = {}
    monkeypatch.setattr(collector, "run", lambda c, **k: (captured.setdefault("cmd", c),
                                                          (0, "Number of files: 1 (reg: 0, dir: 1)\n", ""))[1])
    cen, err = collector.rsync_census(str(src), str(tmp_path / "dest"))
    assert err is None
    assert ".cairn-lastbackup" not in cen["src_folders"]                       # kept out of the pick-list
    assert "--filter=protect .cairn-lastbackup" in captured["cmd"]             # protected in the census scan


def test_lastbackup_marker_protected_even_when_pruning_excludes():
    # protect survives --delete AND --delete-excluded, so the marker persists through any real sync.
    cmd, _ = collector.build_command("backup-now", dict(_REMOVABLE_T, mirror=True, exclude=["junk"]),
                                     {"prune_excluded": True})
    assert "--filter=protect .cairn-lastbackup" in cmd
    assert "--delete-excluded" in cmd                                          # prune still happens
    # the protect filter precedes --delete so it wins (first-match-wins in rsync filter rules)
    assert cmd.index("--filter=protect .cairn-lastbackup") < cmd.index("--delete")


def test_removable_reminder_hint_when_detached_and_overdue(monkeypatch):
    # detached + last sync older than detach_warn_d -> WARN carrying a notify_hint so the API pushes
    # (not just emails) and re-nudges every remind_every_d days.
    now = 1_800_000_000
    t = {"name": "seagate", "type": "removable", "tool": "rsync", "mount": "/mnt/ext",
         "detach_warn_d": 30, "remind_every_d": 7}
    monkeypatch.setattr(collector, "removable_probe",
                        lambda tt: {"attached": False, "mounted": False, "mount": "/mnt/ext", "ro": False})
    monkeypatch.setattr(collector, "_removable_last_backup", lambda tt, pr: now - 31 * 86400)
    st = collector.adapter_removable(t, collector.DEFAULT_THRESHOLDS, now)[0]
    assert st["severity"] == "WARN"
    d = json.loads(st["detail_json"])
    assert d["notify_hint"] == {"force_gotify": True, "cooldown": 7 * 86400}
    assert any("plug it in" in r for r in d["reasons"])


def test_removable_no_reminder_when_recently_synced(monkeypatch):
    # detached but within the grace -> calm neutral OK, no push nudge.
    now = 1_800_000_000
    t = {"name": "seagate", "type": "removable", "tool": "rsync", "mount": "/mnt/ext", "detach_warn_d": 30}
    monkeypatch.setattr(collector, "removable_probe",
                        lambda tt: {"attached": False, "mounted": False, "mount": "/mnt/ext", "ro": False})
    monkeypatch.setattr(collector, "_removable_last_backup", lambda tt, pr: now - 5 * 86400)
    st = collector.adapter_removable(t, collector.DEFAULT_THRESHOLDS, now)[0]
    assert st["severity"] == "OK"
    assert "notify_hint" not in json.loads(st["detail_json"])


def test_dev_is_removable_skips_usb(monkeypatch):
    # USB/removable transport (sysfs path contains /usb) -> excluded from SMART discovery
    monkeypatch.setattr(collector.os.path, "realpath",
                        lambda p: "/sys/devices/pci0000:00/usb2/2-3/2-3:1.0/host11/block/sdk")
    assert collector._dev_is_removable("/dev/sdk") is True
    # internal SATA (no /usb in path, and no /sys/block/<fake>/removable) -> kept
    monkeypatch.setattr(collector.os.path, "realpath",
                        lambda p: "/sys/devices/pci0000:00/ata1/host0/block/sdzz")
    assert collector._dev_is_removable("/dev/sdzz") is False


def test_parse_rsync_progress():
    # human-formatted (-h) progress2 line
    p = collector.parse_rsync_progress("stuff\r        1.23G  45%   12.34MB/s    0:12:34\r")
    assert p == {"bytes": "1.23G", "pct": 45, "rate": "12.34MB/s", "eta": "0:12:34"}
    # last (freshest) sample wins when several are present
    assert collector.parse_rsync_progress(
        "  10M   1%  1MB/s 0:10:00\r  900M  90%  5MB/s 0:00:20")["pct"] == 90
    # raw-byte form (no -h) still parses
    assert collector.parse_rsync_progress("1,234,567  12%  3.00kB/s 1:02:03")["pct"] == 12
    assert collector.parse_rsync_progress("no progress here") is None
    assert collector.parse_rsync_progress("") is None


def test_backup_now_mirror_and_excludes_and_dryrun():
    t = dict(_REMOVABLE_T, mirror=True, exclude=["*.tmp", "cache"])
    cmd, _ = collector.build_command("backup-now", t, {"dryrun": True})
    assert "--delete" in cmd and "-n" in cmd
    assert cmd.count("--exclude") == 2 and "*.tmp" in cmd and "cache" in cmd
    assert "--delete-excluded" not in cmd      # prune is OPT-IN, not implied by mirror+excludes


def test_backup_now_per_link_mirror_via_target_flag():
    # a plain Back up now (no opts.mirror) falls back to the target/link's own mirror flag
    t = dict(_REMOVABLE_T, mirror=True)
    assert "--delete" in collector.build_command("backup-now", t)[0]
    # opts.mirror=False (explicit additive) overrides a link mirror flag
    assert "--delete" not in collector.build_command("backup-now", t, {"mirror": False})[0]
    # opts.mirror=True (card 'Mirror' button) forces it regardless
    assert "--delete" in collector.build_command("backup-now", dict(_REMOVABLE_T), {"mirror": True})[0]


def test_dataset_size_info(monkeypatch):
    monkeypatch.setattr(collector, "run", lambda c, **k: (
        0, "logicalreferenced\t281912738304\nused\t264548249600\nmounted\tno\n"
           "encryption\taes-256-gcm\nkeystatus\tunavailable\n", ""))
    info = collector.dataset_size_info("mcz/mclife/michxps")
    assert info["src_bytes"] == 281912738304 and info["src_mounted"] is False
    assert info["src_locked"] is True                     # encrypted + key not loaded
    monkeypatch.setattr(collector, "run", lambda c, **k: (
        0, "logicalreferenced\t100\nused\t120\nmounted\tyes\nencryption\toff\nkeystatus\t-\n", ""))
    info2 = collector.dataset_size_info("mcz/mclife/Pics")
    assert info2["src_mounted"] is True and info2["src_locked"] is False


def test_delete_excluded_is_opt_in():
    t = dict(_REMOVABLE_T, mirror=True, exclude=["x"])
    # mirror + excludes but no prune_excluded -> --delete but NOT --delete-excluded
    cmd, _ = collector.build_command("backup-now", t)
    assert "--delete" in cmd and "--delete-excluded" not in cmd
    # opt in -> --delete-excluded
    cmd, _ = collector.build_command("backup-now", t, {"prune_excluded": True})
    assert "--delete-excluded" in cmd
    # prune opt without excludes is a no-op
    cmd, _ = collector.build_command("backup-now", dict(_REMOVABLE_T, mirror=True), {"prune_excluded": True})
    assert "--delete-excluded" not in cmd


def test_backup_now_mirror_opt_overrides_config():
    # per-click opts.mirror wins over the target default (both directions)
    on, _ = collector.build_command("backup-now", _REMOVABLE_T, {"mirror": True})
    assert "--delete" in on                                   # opt turns it on
    off, _ = collector.build_command("backup-now", dict(_REMOVABLE_T, mirror=True), {"mirror": False})
    assert "--delete" not in off                              # opt turns a config default back off


def test_backup_now_rejected_on_non_removable():
    cmd, err = collector.build_command("backup-now", {"type": "zfs-local", "source": "tank"})
    assert cmd is None and "not allowed" in err


def test_backup_now_needs_source_and_mount():
    cmd, err = collector.build_command("backup-now", {"type": "removable", "tool": "rsync",
                                                      "mount": "/mnt/ext"})
    assert cmd is None and "source" in err


def _probe(monkeypatch, **kw):
    base = {"attached": True, "mounted": True, "ro": False, "mount": "/mnt/ext", "dev": "/dev/sdz1"}
    monkeypatch.setattr(collector, "removable_probe", lambda t: dict(base, **kw))


def test_removable_detached_is_neutral_not_crit(monkeypatch):
    _probe(monkeypatch, attached=False, mounted=False)
    monkeypatch.setattr(collector, "_removable_last_backup", lambda t, pr: None)
    st = collector.adapter_removable(_REMOVABLE_T, collector.DEFAULT_THRESHOLDS, 1_000_000)[0]
    assert st["severity"] == "OK"
    import json
    d = json.loads(st["detail_json"])
    assert d["caps"]["backupable"] is False and "detached" in d["reasons"][0]


def test_removable_detached_long_grace_warns(monkeypatch):
    _probe(monkeypatch, attached=False, mounted=False)
    now = 100 * 86400
    monkeypatch.setattr(collector, "_removable_last_backup", lambda t, pr: now - 60 * 86400)
    st = collector.adapter_removable(dict(_REMOVABLE_T, detach_warn_d=45),
                                     collector.DEFAULT_THRESHOLDS, now)[0]
    assert st["severity"] == "WARN"        # 60d detached, past the 45d grace


def test_removable_readonly_warns_and_blocks_backup(monkeypatch):
    _probe(monkeypatch, ro=True)
    monkeypatch.setattr(collector, "_removable_last_backup", lambda t, pr: None)
    st = collector.adapter_removable(_REMOVABLE_T, collector.DEFAULT_THRESHOLDS, 1_000_000)[0]
    import json
    d = json.loads(st["detail_json"])
    assert st["severity"] == "WARN" and d["caps"]["backupable"] is False
    assert any("READ-ONLY" in r for r in d["reasons"])


def test_removable_attached_rw_fresh_is_ok_and_backupable(monkeypatch):
    _probe(monkeypatch)                    # attached, mounted, rw
    now = 1_000_000
    monkeypatch.setattr(collector, "_removable_last_backup", lambda t, pr: now - 3600)  # 1h old
    st = collector.adapter_removable(_REMOVABLE_T, collector.DEFAULT_THRESHOLDS, now)[0]
    import json
    d = json.loads(st["detail_json"])
    assert st["severity"] == "OK" and d["caps"]["backupable"] is True
    assert st["last_run_ts"] == now - 3600


# ---- removable discovery (structural tree matching) ------------------------------------------
def test_discover_matches_dataset_by_directory_structure(tmp_path):
    import os
    # dataset root has 5 children; the drive holds 4 of them under bk/Pics (drift) => score 0.8
    ds = tmp_path / "live" / "Pics"
    for n in ["a", "b", "c", "d", "e"]:
        os.makedirs(ds / n)
    drive = tmp_path / "drive"
    for n in ["a", "b", "c", "d"]:
        os.makedirs(drive / "bk" / "Pics" / n)
    # an unrelated dataset that is NOT on the drive
    karly = tmp_path / "live" / "karly"
    for n in ["k1", "k2", "k3"]:
        os.makedirs(karly / n)
    res = collector.discover_removable_links(
        str(drive), [{"name": "Pics", "path": str(ds)}, {"name": "karly", "path": str(karly)}])
    assert len(res) == 1
    m = res[0]
    assert m["dataset"] == "Pics" and m["subpath"] == "bk/Pics"
    assert 0.79 <= m["score"] <= 0.81 and m["matched"] == 4 and m["total"] == 5
    assert m["added"] == ["e"]                      # the drift = exactly what a sync would add


def test_discover_ignores_weak_matches(tmp_path):
    import os
    ds = tmp_path / "Pics"
    for n in ["a", "b", "c", "d", "e"]:
        os.makedirs(ds / n)
    drive = tmp_path / "drive"
    for n in ["a", "zzz"]:                          # only 1 of 5 overlaps -> below min_score
        os.makedirs(drive / "x" / n)
    assert collector.discover_removable_links(str(drive), [{"name": "Pics", "path": str(ds)}]) == []


# ---- removable phase (a): cairn subpath, relocate, rsync census ------------------------------
def test_cairn_subpath_slugs_source():
    assert collector.cairn_subpath("mcz/mclife/Pics") == "cairn/mcz_mclife_Pics"    # no host
    assert collector.cairn_subpath("/tank/photos/") == "cairn/tank_photos"
    assert collector.cairn_subpath("") == "cairn/dataset"
    assert collector.cairn_subpath("mcz/mclife/Pics", "mclife") == "cairn/mclife/mcz_mclife_Pics"
    assert collector.cairn_subpath("evo500", "mclife") == "cairn/mclife/evo500"


def test_removable_relocate_moves_within_drive(tmp_path):
    import os
    mount = tmp_path / "mnt"; os.makedirs(mount / "old" / "Pics")
    (mount / "old" / "Pics" / "a.jpg").write_text("x")
    ok, msg = collector.removable_relocate(str(mount), "old/Pics", "cairn/mcz_Pics")
    assert ok, msg
    assert (mount / "cairn" / "mcz_Pics" / "a.jpg").exists()
    assert not (mount / "old" / "Pics").exists()
    assert not (mount / "old").exists()          # now-empty parent pruned
    assert (mount).exists()                       # but never the mount itself


def test_removable_relocate_refuses_existing_dest_and_escape(tmp_path):
    import os
    mount = tmp_path / "mnt"; os.makedirs(mount / "a"); os.makedirs(mount / "cairn" / "x")
    ok, _ = collector.removable_relocate(str(mount), "a", "cairn/x"); assert not ok
    ok, _ = collector.removable_relocate(str(mount), "a", "../escape"); assert not ok


def test_rsync_census_parses_counts(monkeypatch):
    canned = (">f+++++++++ new1.jpg\n>f..t...... changed1.jpg\n*deleting old/gone.jpg\n\n"
              "Number of files: 1,000 (reg: 950, dir: 50)\n"
              "Number of created files: 10 (reg: 8, dir: 2)\n"
              "Number of regular files transferred: 12\n"
              "Total transferred file size: 4,200,000 bytes\n")
    monkeypatch.setattr(collector, "run", lambda *a, **k: (0, canned, ""))
    cen, err = collector.rsync_census("/src", "/dst")
    assert err is None
    assert cen["reg_total"] == 950 and cen["transfer"] == 12
    assert cen["add"] == 8 and cen["update"] == 4 and cen["delete"] == 1
    assert cen["bytes_add"] == 4200000 and abs(cen["pct"] - 938/950) < 0.001


# ---- removable phase (b): xattr tier-2 content verify -----------------------------------------
def test_xattr_verify_flags_mismatch_and_missing(tmp_path):
    import os
    import pytest
    src = tmp_path / "src"; dst = tmp_path / "dst"; os.makedirs(src); os.makedirs(dst)
    for n in ("a", "b", "c"):
        (src / n).write_text(n)
    (dst / "a").write_text("a"); (dst / "b").write_text("b")   # c missing on dst
    try:
        os.setxattr(str(src / "a"), "user.b3sig", b"Faaa")
        os.setxattr(str(src / "b"), "user.b3sig", b"Fbbb")
        os.setxattr(str(src / "c"), "user.b3sig", b"Fccc")
        os.setxattr(str(dst / "a"), "user.b3sig", b"Faaa")     # match
        os.setxattr(str(dst / "b"), "user.b3sig", b"Fzzz")     # mismatch
    except OSError:
        pytest.skip("filesystem does not support user xattrs")
    # content coverage is PATH-INDEPENDENT: a=aaa is on the drive (present); b=bbb and c=ccc are not.
    res, err = collector.xattr_verify(str(src), str(dst))
    assert err is None
    assert res["present"] == 1 and res["missing"] == 2 and res["clean"] is False


def test_xattr_verify_content_present_ignores_path(tmp_path):
    import os
    import pytest
    # same content on both sides but at DIFFERENT paths -> still counts as present (path-independent)
    src = tmp_path / "s"; dst = tmp_path / "d"; os.makedirs(src); os.makedirs(dst / "elsewhere")
    (src / "x").write_text("x"); (dst / "elsewhere" / "renamed").write_text("x")
    try:
        os.setxattr(str(src / "x"), "user.b3sig", b"Fxxx")
        os.setxattr(str(dst / "elsewhere" / "renamed"), "user.b3sig", b"Fxxx")
    except OSError:
        pytest.skip("filesystem does not support user xattrs")
    res, _ = collector.xattr_verify(str(src), str(dst))
    assert res["clean"] is True and res["pct"] == 1.0 and res["present"] == 1 and res["missing"] == 0


def test_xattr_verify_excludes_apply_to_hashed_files(tmp_path):
    import os
    import pytest
    src = tmp_path / "s"; dst = tmp_path / "d"; os.makedirs(src / "cache"); os.makedirs(dst)
    (src / "keep").write_text("k"); (src / "cache" / "big").write_text("b"); (src / "x.tmp").write_text("t")
    (dst / "keep").write_text("k")
    try:
        os.setxattr(str(src / "keep"), "user.b3sig", b"Fkkk")
        os.setxattr(str(dst / "keep"), "user.b3sig", b"Fkkk")
        os.setxattr(str(src / "cache" / "big"), "user.b3sig", b"Fbbb")
        os.setxattr(str(src / "x.tmp"), "user.b3sig", b"Fttt")
    except OSError:
        pytest.skip("filesystem does not support user xattrs")
    res, _ = collector.xattr_verify(str(src), str(dst))
    assert res["missing"] == 2 and res["clean"] is False
    res, _ = collector.xattr_verify(str(src), str(dst), excludes=["cache/", "*.tmp"])
    assert res["missing"] == 0 and res["present"] == 1 and res["clean"] is True


# ---- removable phase (c): full-hash ledger tier-3 ---------------------------------------------
def test_hash_ledger_verify_compares_to_source_sig(tmp_path, monkeypatch):
    import os
    import pytest
    src = tmp_path / "src"; dst = tmp_path / "dst"; os.makedirs(src); os.makedirs(dst)
    for n in ("a", "b", "c"):
        (src / n).write_text(n); (dst / n).write_text(n)
    ha, hb, hc = "a" * 64, "b" * 64, "c" * 64
    try:
        os.setxattr(str(src / "a"), "user.b3sig", ("F" + ha).encode())   # will match
        os.setxattr(str(src / "b"), "user.b3sig", ("F" + ("9" * 64)).encode())  # will mismatch
        os.setxattr(str(src / "c"), "user.b3sig", b"Q123:deadbeef")      # edge-sig -> unverifiable
    except OSError:
        pytest.skip("filesystem does not support user xattrs")
    monkeypatch.setattr(collector, "_have", lambda c: True)
    hashes = {os.path.join(str(dst), "a"): ha, os.path.join(str(dst), "b"): hb,
              os.path.join(str(dst), "c"): hc}
    def fake_run(cmd, timeout=None, env=None):        # canned b3sum: "<hash>  <path>" per file
        paths = cmd[cmd.index("--") + 1:]
        return 0, "".join(f"{hashes[p]}  {p}\n" for p in paths), ""
    monkeypatch.setattr(collector, "run", fake_run)
    monkeypatch.setattr(collector, "NICE", [])
    led = tmp_path / "l.tsv"
    # drive set (from b3sum) = {ha,hb,hc}. source coverage: a(ha) present, b(wrong) missing, c(Q) unverifiable
    res, err = collector.hash_ledger_verify(str(src), str(dst), ledger_path=str(led))
    assert err is None
    assert res["present"] == 1 and res["missing"] == 1 and res["no_src_sig"] == 1
    assert res["clean"] is False and res["hashed"] == 3
    assert led.exists() and "\tb" in led.read_text()


def test_drive_tagged_fraction(tmp_path):
    import os
    import pytest
    d = tmp_path / "d"; os.makedirs(d)
    for n in ("a", "b", "c", "e"):
        (d / n).write_text(n)
    try:
        os.setxattr(str(d / "a"), "user.b3sig", b"Fa")
        os.setxattr(str(d / "b"), "user.b3sig", b"Fb")
        os.setxattr(str(d / "c"), "user.b3sig", b"Fc")   # 3 of 4 tagged
    except OSError:
        pytest.skip("filesystem does not support user xattrs")
    assert abs(collector.drive_tagged_fraction(str(d)) - 0.75) < 0.01


def test_human_bytes():
    assert collector.human_bytes(210261472793) == "210.3 GB"
    assert collector.human_bytes(1500000000000) == "1.5 TB"
    assert collector.human_bytes(4200000) == "4 MB"
    assert collector.human_bytes(0) == "0 B"


def test_spawn_detached_runs_and_writes_markers(tmp_path):
    import time as _t
    out = str(tmp_path / "j.out"); done = str(tmp_path / "j.done")
    pid = collector.spawn_detached('echo hello; exit 0', out, done)
    assert pid
    for _ in range(50):                       # setsid child finishes async; poll briefly
        if os.path.exists(done):
            break
        _t.sleep(0.1)
    assert open(done).read().strip() == "0"   # exit code captured
    assert "hello" in open(out).read()        # stdout captured
    assert os.path.exists(out + ".sh")        # script written 0700


def test_spawn_detached_propagates_failure_rc(tmp_path):
    import time as _t
    out = str(tmp_path / "f.out"); done = str(tmp_path / "f.done")
    collector.spawn_detached('exit 7', out, done)
    for _ in range(50):
        if os.path.exists(done):
            break
        _t.sleep(0.1)
    assert open(done).read().strip() == "7"


# ---- declared home->vault pair (dest_agent): paired state, not UNKNOWN ------------------------
def _repl(**over):
    t = {"name": "Pics", "type": "zfs-repl", "source": "mcz/mclife/Pics", "dest": "iwolf/Pics"}
    t.update(over)
    return t


def _patch_repl(monkeypatch, src_snaps, age):
    monkeypatch.setattr(collector, "zfs_snapshots",
                        lambda ds: [("s", "g", 1)] if ("mcz" in ds and src_snaps) else [])
    monkeypatch.setattr(collector, "dataset_size_info", lambda ds: {})
    monkeypatch.setattr(collector, "newest_age", lambda snaps, now: age if snaps else None)


def test_declared_pair_reports_paired_not_unknown(monkeypatch):
    import json
    _patch_repl(monkeypatch, src_snaps=True, age=3600)          # 1h old source snap
    st = collector.adapter_zfs_repl(_repl(dest_agent="vault"),
                                    collector.DEFAULT_THRESHOLDS, 100000, {"mcz"})[0]
    assert st["severity"] == "OK"
    assert not st.get("last_error")
    assert json.loads(st["detail_json"])["paired"] == "vault"


def test_declared_pair_source_stale_crits(monkeypatch):
    _patch_repl(monkeypatch, src_snaps=True, age=60 * 3600)     # 60h > crit 50h
    st = collector.adapter_zfs_repl(_repl(dest_agent="vault"),
                                    collector.DEFAULT_THRESHOLDS, 100000, {"mcz"})[0]
    assert st["severity"] == "CRIT"


def test_declared_pair_no_source_snaps_warns(monkeypatch):
    import json
    _patch_repl(monkeypatch, src_snaps=False, age=None)
    st = collector.adapter_zfs_repl(_repl(dest_agent="vault"),
                                    collector.DEFAULT_THRESHOLDS, 100000, {"mcz"})[0]
    assert st["severity"] == "WARN"
    assert json.loads(st["detail_json"])["paired"] == "vault"


def test_undeclared_remote_dest_stays_unknown(monkeypatch):
    _patch_repl(monkeypatch, src_snaps=True, age=3600)
    st = collector.adapter_zfs_repl(_repl(), collector.DEFAULT_THRESHOLDS, 100000, {"mcz"})[0]
    assert st["severity"] == "UNKNOWN"          # no dest_agent -> legacy behavior preserved


# ---- zfs_snapshots: transient-failure cache (stops the "source has NO snapshots" flap) ---------
def test_zfs_snapshots_serves_last_good_on_transient_failure_but_surfaces_sustained(monkeypatch):
    seq = {"n": 0}
    def fake_run(cmd, timeout=60, env=None):
        seq["n"] += 1
        if seq["n"] == 1:
            return (0, "tank@a\t111\t1000\ntank@b\t222\t2000\n", "")   # first call succeeds
        return (1, "", "zfs: dataset busy")                            # later calls fail
    monkeypatch.setattr(collector, "run", fake_run)
    collector._SNAP_CACHE.clear()
    monkeypatch.setattr(collector, "_SNAP_CACHE_TTL", 1800)
    good = collector.zfs_snapshots("tank")
    assert [x[0] for x in good] == ["tank@a", "tank@b"]               # parsed + cached
    assert collector.zfs_snapshots("tank") == good                    # transient failure -> last good
    collector._SNAP_CACHE["tank"] = (0, good)                         # age the cache far past the TTL
    assert collector.zfs_snapshots("tank") == []                     # sustained failure -> surfaces empty


def test_zfs_snapshots_empty_success_is_genuine_not_cached_stale(monkeypatch):
    monkeypatch.setattr(collector, "run", lambda *a, **k: (0, "", ""))  # succeeds with zero snapshots
    collector._SNAP_CACHE.clear()
    assert collector.zfs_snapshots("emptytank") == []                # a real empty result, no false cache


# ---- schedules: a DISABLED timer is intentionally off -> OK, not a stale WARN ------------------
def test_schedules_disabled_timer_reports_ok_not_warn(monkeypatch):
    def fake_show(unit, props):
        if unit.endswith(".timer"):
            return {"UnitFileState": "disabled", "ActiveState": "inactive", "Result": "success"}
        return {"Result": "success", "ExecMainStatus": "2"}   # a FAILED last run - must be ignored when off
    monkeypatch.setattr(collector, "_sd_show", fake_show)
    monkeypatch.setattr(collector, "_syncoid_pairs", lambda *a: [("mcz/x", "iwolf/x")])
    monkeypatch.setattr(collector, "_timer_oncalendar", lambda u: "*-*-* 00:00:00")
    monkeypatch.setattr(collector, "_pretty_cal", lambda s: s)
    monkeypatch.setattr(collector, "_last_run_journal", lambda s: ["CRITICAL ERROR: boom"])
    monkeypatch.setattr(collector, "_sd_epoch", lambda v: None)
    import json
    out = collector.adapter_schedules({}, collector.DEFAULT_THRESHOLDS, 1000)
    syncoid = next(s for s in out if s.get("name_suffix") == "syncoid")
    assert syncoid["severity"] == "OK" and syncoid["last_error"] is None
    d = json.loads(syncoid["detail_json"])
    assert d.get("disabled") is True and "journal" not in d   # old failure NOT surfaced for a disabled timer


# ---- zed timeline collapsing -----------------------------------------------------------------
def _ev(ts, cls, pool="mcz", vdev=None, vstate=None):
    return dict(ts=ts, cls=cls, pool=pool, vdev=vdev, vstate=vstate, pstate=None, err=None, delay=None)


def test_zed_drop_and_resilver_collapse_to_one_line():
    v = "scsi-35000-part1"
    evs = [_ev(100, "statechange", vdev=v, vstate="REMOVED"), _ev(101, "removed", vdev=v, vstate="REMOVED"),
           _ev(101, "config_sync"), _ev(105, "statechange", vdev=v, vstate="ONLINE"),
           _ev(105, "vdev_online", vdev=v, vstate="ONLINE"), _ev(105, "resilver_start"),
           _ev(107, "resilver_finish"), _ev(107, "config_sync")]
    tl = collector._zed_timeline(evs)
    assert len(tl) == 1
    assert "REMOVED, back ONLINE after 5s, resilvered in 2s" in tl[0]


def test_zed_restarted_resilvers_and_scrub_pairing():
    v = "d-part1"
    evs = [_ev(0, "scrub_start"), _ev(3700, "scrub_finish"),
           _ev(5000, "statechange", vdev=v, vstate="REMOVED"), _ev(5004, "statechange", vdev=v, vstate="ONLINE"),
           _ev(5005, "resilver_start"),
           _ev(5060, "statechange", vdev=v, vstate="REMOVED"), _ev(5066, "statechange", vdev=v, vstate="ONLINE"),
           _ev(5067, "resilver_start"), _ev(5100, "resilver_finish")]
    tl = collector._zed_timeline(evs)
    assert len(tl) == 3
    assert tl[0].endswith("resilvered in 33s")          # newest first
    assert tl[1].endswith("resilver restarted")
    assert tl[2].endswith("scrub  mcz  1h01m")


def test_zed_unreturned_drop_and_unknown_events_kept():
    evs = [_ev(10, "statechange", vdev="x-part1", vstate="FAULTED"), _ev(20, "checksum", vdev="y")]
    tl = collector._zed_timeline(evs)
    assert tl[0].split("  ", 1)[1].startswith("checksum")
    assert tl[1].endswith("FAULTED, not back yet")


# ---- pre/post action hooks -------------------------------------------------------------------
def _hook_target(**kw):
    return dict(name="vms", type="zfs-local", source="tank/vms", **kw)


def test_hooks_absent_is_plain_run():
    rc, out = collector.run_hooked(_hook_target(), "snapshot", ["sh", "-c", "echo hi"], 10)
    assert rc == 0 and out.strip() == "hi"


def test_hooks_wrap_in_order_and_see_env(tmp_path):
    log = tmp_path / "log"
    t = _hook_target(pre_cmd=f'echo "pre $CAIRN_ACTION $CAIRN_TARGET" >> {log}',
                     post_cmd=f'echo "post $CAIRN_RESULT" >> {log}')
    rc, out = collector.run_hooked(t, "snapshot", ["sh", "-c", f"echo action >> {log}"], 10)
    assert rc == 0
    assert log.read_text().split("\n")[:3] == ["pre snapshot vms", "action", "post ok"]


def test_failed_pre_skips_action_but_runs_post(tmp_path):
    log = tmp_path / "log"
    t = _hook_target(pre_cmd="exit 3", post_cmd=f'echo "post $CAIRN_RESULT" >> {log}')
    rc, out = collector.run_hooked(t, "snapshot", ["sh", "-c", f"echo action >> {log}"], 10)
    assert rc == 3 and "action skipped" in out
    assert log.read_text().strip() == "post skipped"


def test_failed_post_fails_a_successful_action():
    rc, out = collector.run_hooked(_hook_target(post_cmd="exit 5"), "sync", ["true"], 10)
    assert rc == 5 and "post_cmd failed" in out


def test_hooks_only_wrap_data_moving_and_selected_actions():
    t = _hook_target(pre_cmd="x", hook_actions=["snapshot"], hook_timeout_s=30)
    assert collector.hook_argv(t, "pre", "snapshot") == ["timeout", "30", "sh", "-c", "x"]
    assert collector.hook_argv(t, "pre", "sync") is None            # not selected
    assert collector.hook_argv(_hook_target(pre_cmd="x"), "pre", "scrub") is None   # never hookable


def test_hook_shell_for_detached_scripts():
    t = _hook_target(post_cmd="virsh domfsthaw web")
    line = collector.hook_shell(t, "post", "backup-now", '"$r"')
    assert line.startswith("CAIRN_ACTION=backup-now CAIRN_TARGET=vms CAIRN_SOURCE=tank/vms CAIRN_RESULT=\"$r\" ")
    assert line.endswith("timeout 600 sh -c 'virsh domfsthaw web'")


# ---- AIDE integrity target -------------------------------------------------------------------
def test_aide_pending_list_drives_severity(monkeypatch):
    out = "2026-10-09\tchanged\t/etc/hosts\n2026-10-09\tadded (again 2026-10-10)\t/usr/local/bin/x\n"
    monkeypatch.setattr(collector, "run", _canned(out))
    st = collector.adapter_aide({"name": "aide", "type": "aide"}, {}, 0)[0]
    d = json.loads(st["detail_json"])
    assert st["severity"] == "WARN" and d["aide_total"] == 2
    assert d["aide_pending"][1] == {"first": "2026-10-09", "kind": "added (again 2026-10-10)",
                                    "path": "/usr/local/bin/x"}


def test_aide_empty_is_ok_and_unreadable_is_unknown(monkeypatch):
    monkeypatch.setattr(collector, "run", _canned(""))
    assert collector.adapter_aide({"name": "aide", "type": "aide"}, {}, 0)[0]["severity"] == "OK"
    monkeypatch.setattr(collector, "run", lambda *a, **k: (1, "", "sudo: a password is required"))
    st = collector.adapter_aide({"name": "aide", "type": "aide"}, {}, 0)[0]
    assert st["severity"] == "UNKNOWN" and "sudoers" in st["last_error"]


def test_aide_accept_command():
    t = {"name": "aide", "type": "aide"}
    assert collector.build_command("aide-accept", t, {})[0] == \
        ["sudo", "-n", "/usr/local/sbin/aide-check.sh", "--accept"]
    assert collector.build_command("aide-accept", t, {"path": "/etc/hosts"})[0][-1] == "/etc/hosts"
    assert collector.build_command("aide-accept", t, {"path": "--evil"})[0] is None
    assert collector.build_command("aide-accept", {"type": "zfs-local", "source": "p"}, {})[0] is None


# ---- httm isolation / opt-out ----
def _fake_proc(tmp_path, pid, comm, cgroup, state=None, ppid=1):
    d = tmp_path / str(pid)
    d.mkdir()
    (d / "comm").write_text(comm + "\n")
    (d / "cgroup").write_text(cgroup + "\n")
    if state:
        (d / "stat").write_text(f"{pid} ({comm}) {state} {ppid} 0 0\n")


def test_stuck_httm_finds_only_cairn_owned_httm(tmp_path):
    base = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
    _fake_proc(tmp_path, 101, "httm", base + "cairn-agent.service")       # pre-scope leftover
    _fake_proc(tmp_path, 102, "httm", base + "cairn-httm-5-123.scope")    # scoped, still alive
    _fake_proc(tmp_path, 103, "httm", base + "vte-spawn-1.scope")         # user's own shell httm
    _fake_proc(tmp_path, 104, "python3", base + "cairn-agent.service")    # not httm
    (tmp_path / "self").mkdir()
    assert collector.stuck_httm(str(tmp_path)) == [101, 102]


def test_httm_an_agent_is_waiting_on_is_not_stuck(tmp_path):
    base = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
    _fake_proc(tmp_path, 200, "python3", base + "cairn-agent.service", "S", 1)       # the agent
    _fake_proc(tmp_path, 201, "httm", base + "cairn-httm-200-1.scope", "R", 200)     # its scan, in flight
    _fake_proc(tmp_path, 202, "httm", base + "cairn-httm-9-1.scope", "S", 1500)      # orphan (agent gone)
    _fake_proc(tmp_path, 203, "httm", base + "cairn-httm-9-2.scope", "D", 1500)      # hung in the kernel
    _fake_proc(tmp_path, 204, "httm", base + "cairn-httm-9-3.scope", "Z", 1500)      # dead, unreaped
    assert collector.stuck_httm(str(tmp_path)) == [202, 203]


def test_reap_kills_orphans_but_not_inflight_or_hung(tmp_path, monkeypatch):
    base = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
    _fake_proc(tmp_path, 200, "python3", base + "cairn-agent.service", "S", 1)
    _fake_proc(tmp_path, 201, "httm", base + "cairn-httm-200-1.scope", "R", 200)
    _fake_proc(tmp_path, 202, "httm", base + "cairn-httm-9-1.scope", "S", 1500)
    _fake_proc(tmp_path, 203, "httm", base + "cairn-httm-9-2.scope", "D", 1500)
    sent = []
    monkeypatch.setattr(collector.os, "kill", lambda pid, sig: sent.append((pid, sig)))
    assert collector.reap_orphan_httm(str(tmp_path), wait=0) == [202]
    assert sent == [(202, collector.signal.SIGKILL)]


def test_run_httm_kills_its_child_when_interrupted(monkeypatch):
    monkeypatch.setenv("CAIRN_HTTM_SCOPE", "0")
    monkeypatch.setattr(collector, "httm_unavailable", lambda: None)
    procs = []
    real = collector.subprocess.Popen

    class P(real):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            procs.append(self)

        def communicate(self, *a, **k):
            raise SystemExit(0)          # what the agent's SIGTERM handler raises mid-wait
    monkeypatch.setattr(collector.subprocess, "Popen", P)
    try:
        collector.run_httm(["sleep", "30"], timeout=60)
    except SystemExit:
        pass
    procs[0].wait(timeout=5)
    assert procs[0].returncode == -9


def test_httm_opt_out_skips_without_running(monkeypatch):
    monkeypatch.setenv("CAIRN_HTTM", "0")
    rc, out, err = collector.run(["nice", "-n19", "httm", "--json", "/x"])
    assert rc == 125 and out == "" and "CAIRN_HTTM=0" in err
    res, err = collector.scan_versions({"source": "pool/ds"}, "")
    assert res is None and "disabled" in err


def test_httm_skipped_while_earlier_one_is_stuck(monkeypatch):
    monkeypatch.delenv("CAIRN_HTTM", raising=False)
    monkeypatch.setattr(collector.shutil, "which", lambda b: "/usr/bin/" + b)
    monkeypatch.setattr(collector, "stuck_httm", lambda proc="/proc": [4242])
    rc, _, err = collector.run(["httm", "--json", "/x"])
    assert rc == 125 and "4242" in err and "stuck" in err


def test_run_httm_times_out_without_hanging(monkeypatch):
    monkeypatch.setenv("CAIRN_HTTM_SCOPE", "0")
    monkeypatch.setattr(collector, "httm_unavailable", lambda: None)
    rc, _, err = collector.run_httm(["sleep", "5"], timeout=1)
    assert rc == 124 and err == "timeout"


def test_non_httm_commands_bypass_the_httm_path(monkeypatch):
    monkeypatch.setenv("CAIRN_HTTM", "0")
    rc, out, _ = collector.run(["echo", "hi"])
    assert rc == 0 and out.strip() == "hi"


def test_load_env_strips_inline_comments(tmp_path, monkeypatch):
    f = tmp_path / "cairn.env"
    f.write_text("A_X=0   # turn it off\nB_X=pa#ss\nC_X=v\t# tab comment\n# full comment\n")
    for k in ("A_X", "B_X", "C_X"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("CAIRN_ENV", str(f))
    collector.load_env()
    assert (os.environ["A_X"], os.environ["B_X"], os.environ["C_X"]) == ("0", "pa#ss", "v")


def test_zfs_events_unreadable_journal_is_unknown_not_ok(monkeypatch):
    monkeypatch.setattr(collector, "run", lambda *a, **k: (127, "", "No such file"))
    st = collector.adapter_zfs_events({"name": "zfs-events", "type": "zfs-events"}, {}, 0)[0]
    assert st["severity"] == "UNKNOWN" and "journal" in st["last_error"]


def test_sync_refused_for_vault_pulled_pair():
    t = {"name": "wiki", "type": "zfs-repl", "source": "rpool/wiki", "dest": "tank/wiki",
         "dest_agent": "offsite-vault"}
    cmd, err = collector.build_command("sync", t, {})
    assert cmd is None and "offsite-vault" in err


def test_snapshot_refused_on_a_received_copy():
    cmd, err = collector.build_command("snapshot", {"name": "g", "type": "zfs-local", "source": "tank/g",
                                                     "source_agent": "local"})
    assert cmd is None and "break the next pull" in err
    cmd, err = collector.build_command("snapshot", {"name": "g", "type": "zfs-local", "source": "tank/g"})
    assert cmd[:2] == ["zfs", "snapshot"] and err is None


# ---- pool root that sanoid ignores: pool health only, no dataset checks -------------------------
def _patch_pool(monkeypatch, snaps):
    monkeypatch.setattr(collector, "zpool_status_detail",
                        lambda p: {"resilver": None, "resilver_ts": None, "bad_vdevs": [], "err_vdevs": []})
    monkeypatch.setattr(collector, "zpool_scrub_ts", lambda p: ("ok", 99000))
    monkeypatch.setattr(collector, "zpool_scrub_progress", lambda p: {"errors": "1 data errors"})
    monkeypatch.setattr(collector, "zfs_props", lambda ds, props: {})
    monkeypatch.setattr(collector, "zfs_snapshots", lambda ds: snaps)
    monkeypatch.setattr(collector, "_whoami", lambda: ("u", []))
    monkeypatch.setattr(collector, "zfs_delegated", lambda *a, **k: True)
    monkeypatch.setattr(collector, "can_sudo", lambda p: True)
    monkeypatch.setattr(collector, "_mountpoint", lambda ds: ("/mnt/tank", None))
    monkeypatch.setattr(collector, "zpool_error_files", lambda p: [])   # never shell out to sudo/zpool


def _local(**over):
    t = {"name": "tank", "type": "zfs-local", "source": "tank"}
    t.update(over)
    return t


POOLS = {"tank": {"health": "ONLINE", "cap": 50}}


def test_ignored_pool_root_reports_pool_health_only(monkeypatch):
    import json
    _patch_pool(monkeypatch, snaps=[])
    t = _local(fresh_suppress=True, fresh_reason="sanoid monitor=no (e.g. use_template=ignore)")
    st = collector.adapter_zfs_local(t, collector.DEFAULT_THRESHOLDS, {}, 100000, POOLS)[0]
    d = json.loads(st["detail_json"])
    assert d["pool_only"] is True
    assert st["severity"] == "CRIT"                              # pool data errors still alert
    assert not any("sanoid" in r for r in d["reasons"])          # no policy note on every alert
    assert d["caps"]["snapshot"] is False and d["caps"]["recoverable"] is False
    assert d["caps"]["scrub"] is True                            # scrub is a pool action, kept


def test_monitored_pool_root_keeps_dataset_checks(monkeypatch):
    import json
    _patch_pool(monkeypatch, snaps=[("s", "g", 1)])
    monkeypatch.setattr(collector, "newest_age", lambda snaps, now: 60 * 3600 if snaps else None)
    st = collector.adapter_zfs_local(_local(), collector.DEFAULT_THRESHOLDS, {}, 100000, POOLS)[0]
    d = json.loads(st["detail_json"])
    assert "pool_only" not in d
    assert any("newest snap" in r for r in d["reasons"])
    assert d["caps"]["snapshot"] is True


def test_ignored_child_dataset_is_not_pool_only(monkeypatch):
    import json
    _patch_pool(monkeypatch, snaps=[])
    t = _local(source="tank/child", fresh_suppress=True, fresh_reason="sanoid monitor=no")
    st = collector.adapter_zfs_local(t, collector.DEFAULT_THRESHOLDS, {}, 100000, POOLS)[0]
    d = json.loads(st["detail_json"])
    assert "pool_only" not in d and "sanoid monitor=no" in d["reasons"]


# ---- accepted pool-error baseline ---------------------------------------------------------------
def _patch_errs(monkeypatch, tmp_path, scrub_errors=0, data="No known data errors", vdevs=()):
    _patch_pool(monkeypatch, snaps=[("s", "g", 1)])
    monkeypatch.setenv("CAIRN_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(collector, "newest_age", lambda snaps, now: 60)
    monkeypatch.setattr(collector, "zpool_status_detail",
                        lambda p: {"resilver": None, "resilver_ts": None, "bad_vdevs": [],
                                   "err_vdevs": list(vdevs)})
    sc = {"state": "finished", "scrub_errors": scrub_errors, "errors": data}
    monkeypatch.setattr(collector, "zpool_scrub_progress", lambda p: dict(sc))
    monkeypatch.setattr(collector, "zed_error_events", lambda p, since: [])


def _eval():
    import json
    st = collector.adapter_zfs_local(_local(), collector.DEFAULT_THRESHOLDS, {}, 100000, POOLS)[0]
    return st, json.loads(st["detail_json"])


def test_scrub_error_alerts_and_is_acceptable_without_a_baseline(monkeypatch, tmp_path):
    _patch_errs(monkeypatch, tmp_path, scrub_errors=1)
    st, d = _eval()
    assert st["severity"] == "CRIT" and "last scrub found 1 error(s)" in d["reasons"]
    assert d["caps"]["accept_errors"] is True


def test_accepted_errors_stop_alerting_but_stay_visible(monkeypatch, tmp_path):
    v = [("disk-a", "0", "0", "6"), ("disk-b", "0", "0", "6")]
    _patch_errs(monkeypatch, tmp_path, scrub_errors=1, data="3 data errors, use '-v' for a list", vdevs=v)
    msg = collector.accept_pool_baseline("tank", 50000)
    assert "1 scrub error(s), 3 data error(s)" in msg
    st, d = _eval()
    assert st["severity"] == "OK" and d["reasons"] == []
    assert d["caps"]["accept_errors"] is False
    acc = d["scrub"]["accepted"]
    assert acc["ts"] == 50000 and "1 scrub error(s)" in acc["items"] and "3 data error(s)" in acc["items"]


def test_counts_above_the_baseline_alert(monkeypatch, tmp_path):
    _patch_errs(monkeypatch, tmp_path, scrub_errors=1, vdevs=[("disk-a", "0", "0", "6")])
    collector.accept_pool_baseline("tank", 50000)
    _patch_errs(monkeypatch, tmp_path, scrub_errors=2, vdevs=[("disk-a", "0", "0", "7")])
    st, d = _eval()
    assert st["severity"] == "CRIT"
    assert "last scrub found 2 error(s) (accepted baseline 1)" in d["reasons"]
    assert any(r.startswith("vdev I/O errors: disk-a(r0/w0/c7)") for r in d["reasons"])
    assert d["caps"]["accept_errors"] is True


def test_a_new_disk_with_errors_alerts_even_with_a_baseline(monkeypatch, tmp_path):
    _patch_errs(monkeypatch, tmp_path, vdevs=[("disk-a", "0", "0", "6")])
    collector.accept_pool_baseline("tank", 50000)
    _patch_errs(monkeypatch, tmp_path, vdevs=[("disk-a", "0", "0", "6"), ("disk-b", "1", "0", "0")])
    st, d = _eval()
    assert st["severity"] == "CRIT" and any("disk-b" in r and "disk-a" not in r for r in d["reasons"])


def test_baseline_ratchets_down_when_counts_drop(monkeypatch, tmp_path):
    _patch_errs(monkeypatch, tmp_path, scrub_errors=1, vdevs=[("disk-a", "0", "0", "6")])
    collector.accept_pool_baseline("tank", 50000)
    _patch_errs(monkeypatch, tmp_path, scrub_errors=0)        # clean scrub + zpool clear
    st, _ = _eval()
    assert st["severity"] == "OK"
    b = collector.pool_baseline("tank")
    assert b["scrub_errors"] == 0 and b["vdevs"] == {}
    _patch_errs(monkeypatch, tmp_path, scrub_errors=1, vdevs=[("disk-a", "0", "0", "1")])
    st, d = _eval()                                           # the same errors coming back alert again
    assert st["severity"] == "CRIT" and "last scrub found 1 error(s)" in d["reasons"]


def test_unparseable_data_error_line_still_alerts(monkeypatch, tmp_path):
    _patch_errs(monkeypatch, tmp_path, data="something new")
    collector.accept_pool_baseline("tank", 50000)
    st, d = _eval()
    assert st["severity"] == "CRIT" and "data errors: something new" in d["reasons"]


def test_zpool_counter_parsing():
    assert collector._zcount("6") == 6 and collector._zcount("1.2K") == 1200 and collector._zcount("x") is None
    assert collector._data_error_count("No known data errors") == 0
    assert collector._data_error_count("12 data errors, use '-v' for a list") == 12


# ---- removable drive behind an x-systemd.automount ----------------------------------------------
def _probe_with(monkeypatch, findmnt_out):
    monkeypatch.setattr(collector.os.path, "exists", lambda p: False)
    monkeypatch.setattr(collector, "run", lambda cmd, **k: (0, findmnt_out, ""))
    return collector.removable_probe({"name": "ext", "uuid": "u", "mount": "/mnt/ext"})


def test_autofs_placeholder_is_not_a_mounted_drive(monkeypatch):
    pr = _probe_with(monkeypatch, "autofs rw,relatime,fd=73,direct\n")
    assert pr["mounted"] is False and pr["attached"] is False


def test_real_fs_under_autofs_counts_as_mounted(monkeypatch):
    pr = _probe_with(monkeypatch, "autofs rw,relatime,fd=73,direct\next4 ro,relatime\n")
    assert pr["mounted"] is True and pr["ro"] is True


# ---- which files a pool's errors are in -------------------------------------------------------
def test_error_files_grouped_per_file():
    lines = ["/mnt/tank/pics/a.jpg",
             "tank/pics@s1:/a.jpg", "tank/pics@s2:/a.jpg", "tank/pics@s1:/old.jpg",
             "tank/other:/b.jpg", "<metadata>:<0x1>"]
    out = collector.summarize_error_files(lines, mountpoint=lambda ds: "/mnt/tank/pics" if ds == "tank/pics" else None)
    assert out[0] == {"dataset": "tank/pics", "path": "/a.jpg", "live": True, "snaps": 2}
    assert {"dataset": "tank/other", "path": "/b.jpg", "live": True, "snaps": 0} in out
    assert {"dataset": "tank/pics", "path": "/old.jpg", "live": False, "snaps": 1} in out
    assert out[-1]["path"] == "<metadata>:<0x1>"


def test_error_file_list_survives_zpool_clear(monkeypatch, tmp_path):
    monkeypatch.setenv("CAIRN_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(collector, "_mountpoint", lambda ds: (None, "x"))
    monkeypatch.setattr(collector, "zpool_error_files", lambda p: ["tank/pics@s1:/a.jpg"])
    ef = collector.pool_error_files("tank", 1000, active=True)
    assert ef["current"] is True and ef["items"][0]["path"] == "/a.jpg"
    monkeypatch.setattr(collector, "zpool_error_files", lambda p: [])       # zpool clear emptied it
    ef = collector.pool_error_files("tank", 2000, active=True)
    assert ef["current"] is False and ef["ts"] == 1000 and ef["items"][0]["path"] == "/a.jpg"
    assert collector.pool_error_files("tank", 3000, active=False) is None   # counts back to 0: forget it
    assert collector.pool_error_files("tank", 4000, active=True) is None


def test_zpool_error_files_parses_the_list(monkeypatch):
    out = "  pool: tank\nerrors: Permanent errors have been detected in the following files:\n\n        /mnt/a\n        tank@s:/a\n"
    monkeypatch.setattr(collector, "run", lambda cmd, **k: (0, out, ""))
    assert collector.zpool_error_files("tank") == ["/mnt/a", "tank@s:/a"]
    monkeypatch.setattr(collector, "run", lambda cmd, **k: (0, "errors: No known data errors\n", ""))
    assert collector.zpool_error_files("tank") == []


def test_accept_keeps_a_note(monkeypatch, tmp_path):
    _patch_errs(monkeypatch, tmp_path, scrub_errors=1)
    monkeypatch.setattr(collector, "zpool_error_files", lambda p: [])
    collector.accept_pool_baseline("tank", 50000, note="  restored live copy; snapshots keep the bad block ")
    _, d = _eval()
    assert d["scrub"]["accepted"]["note"] == "restored live copy; snapshots keep the bad block"


# ---- known bad blocks (ZED events) --------------------------------------------------------------
def test_zed_events_parsed_per_pool(monkeypatch):
    out = ("1000.5 h zed[1]: eid=1 class=checksum pool='tank' vdev=d1 size=131072 offset=4096 err=52 bookmark=9:77:0:12\n"
           "1000.6 h zed[1]: eid=2 class=data pool='tank' priority=4 err=52 bookmark=8:77:0:12\n"
           "1000.7 h zed[1]: eid=3 class=checksum pool='other' vdev=d9 offset=1 bookmark=1:1:0:1\n"
           "1000.8 h zed[1]: eid=4 class=scrub_finish pool='tank'\n")
    monkeypatch.setattr(collector, "_have", lambda c: True)
    monkeypatch.setattr(collector, "run", lambda cmd, **k: (0, out, ""))
    assert collector.zed_error_events("tank", 0) == [(1000.5, "off:4096"), (1000.6, "blk:77:0:12")]
    monkeypatch.setattr(collector, "run", lambda cmd, **k: (0, "", "No journal files were opened due to insufficient permissions."))
    assert collector.zed_error_events("tank", 0) is None


def _known_block_pool(monkeypatch, tmp_path):
    """tank with one bad block (offset 4096) accepted at ts 50000, c=2 on both disks."""
    v = [("disk-a", "0", "0", "2"), ("disk-b", "0", "0", "2")]
    _patch_errs(monkeypatch, tmp_path, scrub_errors=1, vdevs=v)
    monkeypatch.setattr(collector, "zed_error_events", lambda p, since: [(40000.0, "off:4096"), (40000.0, "blk:77:0:12")])
    msg = collector.accept_pool_baseline("tank", 50000)
    assert "1 known bad block(s)" in msg


def test_known_bad_block_reread_does_not_alert(monkeypatch, tmp_path):
    _known_block_pool(monkeypatch, tmp_path)
    _patch_errs(monkeypatch, tmp_path, scrub_errors=1, vdevs=[("disk-a", "0", "0", "3"), ("disk-b", "0", "0", "3")])
    monkeypatch.setattr(collector, "zed_error_events", lambda p, since: [(90000.0, "off:4096")])
    st, d = _eval()
    assert st["severity"] == "OK" and d["reasons"] == []
    assert "1 known bad block(s), re-read again" in d["scrub"]["accepted"]["items"]
    assert collector.pool_baseline("tank")["vdevs"]["disk-a"] == [0, 0, 3]
    # the next scrub re-reads it again: still quiet
    _patch_errs(monkeypatch, tmp_path, scrub_errors=1, vdevs=[("disk-a", "0", "0", "4"), ("disk-b", "0", "0", "4")])
    monkeypatch.setattr(collector, "zed_error_events", lambda p, since: [(100090.0, "off:4096")])
    import json
    st = collector.adapter_zfs_local(_local(), collector.DEFAULT_THRESHOLDS, {}, 100100, POOLS)[0]
    assert st["severity"] == "OK", json.loads(st["detail_json"])["reasons"]


def test_a_different_bad_block_alerts_until_accepted(monkeypatch, tmp_path):
    _known_block_pool(monkeypatch, tmp_path)
    _patch_errs(monkeypatch, tmp_path, scrub_errors=2, vdevs=[("disk-a", "0", "0", "4"), ("disk-b", "0", "0", "4")])
    monkeypatch.setattr(collector, "zed_error_events", lambda p, since: [(90000.0, "off:4096"), (90001.0, "off:8192")])
    st, d = _eval()
    assert st["severity"] == "CRIT"
    assert "errors in 1 block(s) besides the accepted bad block(s)" in d["reasons"]
    assert d["caps"]["accept_errors"] is True
    # it stays loud even once the journal no longer shows it
    monkeypatch.setattr(collector, "zed_error_events", lambda p, since: [])
    st, _ = _eval()
    assert st["severity"] == "CRIT"
    monkeypatch.setattr(collector, "zed_error_events", lambda p, since: [(90001.0, "off:8192")])
    collector.accept_pool_baseline("tank", 100050)
    assert collector.pool_baseline("tank")["known"] == ["blk:77:0:12", "off:4096", "off:8192"]


def test_a_rise_without_a_known_block_event_still_alerts(monkeypatch, tmp_path):
    _known_block_pool(monkeypatch, tmp_path)
    _patch_errs(monkeypatch, tmp_path, scrub_errors=1, vdevs=[("disk-a", "0", "0", "3"), ("disk-b", "0", "0", "2")])
    monkeypatch.setattr(collector, "zed_error_events", lambda p, since: None)     # journal unreadable
    st, d = _eval()
    assert st["severity"] == "CRIT" and any(r.startswith("vdev I/O errors: disk-a") for r in d["reasons"])


def test_read_errors_are_never_explained_by_a_known_block(monkeypatch, tmp_path):
    _known_block_pool(monkeypatch, tmp_path)
    _patch_errs(monkeypatch, tmp_path, scrub_errors=1, vdevs=[("disk-a", "1", "0", "3"), ("disk-b", "0", "0", "3")])
    monkeypatch.setattr(collector, "zed_error_events", lambda p, since: [(90000.0, "off:4096")])
    st, d = _eval()
    assert st["severity"] == "CRIT" and any("disk-a(r1/w0/c3)" in r for r in d["reasons"])
    assert not any("disk-b" in r for r in d["reasons"])


def test_known_block_hit_mid_scrub_covers_the_scrub_finish(monkeypatch, tmp_path):
    # mcz 2026-11-02: accepted with counters cleared (no vdevs) and 1 scrub error; the next scrub
    # re-read the known block mid-way, then finished with the same 1 error hours later
    _patch_errs(monkeypatch, tmp_path, scrub_errors=1)
    monkeypatch.setattr(collector, "zed_error_events", lambda p, since: [(40000.0, "off:4096")])
    collector.accept_pool_baseline("tank", 50000)
    v = [("disk-a", "0", "0", "2"), ("disk-b", "0", "0", "2")]
    _patch_errs(monkeypatch, tmp_path, vdevs=v)
    monkeypatch.setattr(collector, "zpool_scrub_progress",
                        lambda p: {"state": "in_progress", "pct": 40.0, "errors": "No known data errors"})
    monkeypatch.setattr(collector, "zed_error_events", lambda p, since: [(90000.0, "off:4096")])
    import json
    for now in (90010, 95000):
        st = collector.adapter_zfs_local(_local(), collector.DEFAULT_THRESHOLDS, {}, now, POOLS)[0]
        assert st["severity"] == "OK", json.loads(st["detail_json"])["reasons"]
    assert collector.pool_baseline("tank")["scrub_errors"] == 1      # not lowered mid-scrub
    _patch_errs(monkeypatch, tmp_path, scrub_errors=1, vdevs=v)
    monkeypatch.setattr(collector, "zed_error_events", lambda p, since: [(90000.0, "off:4096")])
    st = collector.adapter_zfs_local(_local(), collector.DEFAULT_THRESHOLDS, {}, 100000, POOLS)[0]
    assert st["severity"] == "OK", json.loads(st["detail_json"])["reasons"]
    # the hit is used up once the scrub is done: a later rise with no new event alerts
    _patch_errs(monkeypatch, tmp_path, scrub_errors=1, vdevs=[("disk-a", "0", "0", "3"), ("disk-b", "0", "0", "2")])
    st = collector.adapter_zfs_local(_local(), collector.DEFAULT_THRESHOLDS, {}, 110000, POOLS)[0]
    assert st["severity"] == "CRIT"


def test_removable_remembers_last_backup_for_when_it_is_unplugged(tmp_path, monkeypatch):
    monkeypatch.setattr(collector.socket, "gethostname", lambda: "mclife")
    mount = tmp_path / "drive"
    d = mount / "cairn" / "mclife" / "mcz_mclife_Pics"; d.mkdir(parents=True)
    (d / ".cairn-lastbackup").write_text("1700000000")
    t = {"name": "seagate", "type": "removable", "mount": str(mount)}
    assert collector._removable_last_backup(t, {"mounted": True, "mount": str(mount)}) == 1700000000
    # drive detached: nothing to read on it, the host-side memory answers
    assert collector._removable_last_backup(t, {"mounted": False, "mount": None}) == 1700000000


def test_aide_summary_does_not_repeat_the_count(monkeypatch):
    out = "2026-10-11\tchanged\t/etc/hosts\n2026-10-09\tadded\t/usr/local/bin/x\n"
    monkeypatch.setattr(collector, "run", _canned(out))
    st = collector.adapter_aide({"name": "aide", "type": "aide"}, {}, 0)[0]
    assert st["last_error"] == "2 unacknowledged integrity change(s)"
    assert json.loads(st["detail_json"])["summary"] == "oldest pending since 2026-10-09"


def test_reachability_without_ssh_is_unknown_not_crit(monkeypatch):
    monkeypatch.setattr(collector, "_have", lambda c: False)
    monkeypatch.setattr(collector, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("ran ssh")))
    st = collector.adapter_reachability({"name": "vault", "type": "reachability", "host": "vault"}, {}, 0)[0]
    assert st["severity"] == "UNKNOWN" and "ssh" in st["last_error"]


def test_kernel_log_fallback_honours_window(monkeypatch, tmp_path):
    import datetime as _dt
    now = int(_dt.datetime(2026, 10, 24, 12, 0, 0).timestamp())
    log = tmp_path / "kern.log"
    log.write_text("Oct 20 09:00:00 host kernel: sd 1:0:0:0: [sdb] I/O error, dev sdb\n"
                   "2026-10-24T11:00:00.000000-06:00 host kernel: ata7: hard resetting link\n"
                   "Oct 24 11:30:00 host kernel: blk_update_request: I/O error, dev sdc\n")
    monkeypatch.setattr(collector, "run", lambda *a, **k: (1, "", "no journal"))
    st = collector.adapter_kernel_errors({"name": "k", "type": "kernel-errors", "log_file": str(log),
                                          "window_h": 24}, {}, now)[0]
    assert json.loads(st["detail_json"])["errors"] == 2       # the Oct 20 line is outside 24h


def test_schedules_custom_units_label_and_do_not_collide(monkeypatch):
    monkeypatch.setattr(collector, "_sd_show", lambda u, p: {"UnitFileState": "enabled", "ActiveState": "active",
                                                            "Result": "success", "ExecMainStatus": "0"})
    monkeypatch.setattr(collector, "_timer_oncalendar", lambda u: "daily")
    monkeypatch.setattr(collector, "_pretty_cal", lambda s: s)
    monkeypatch.setattr(collector, "_last_run_journal", lambda s: [])
    monkeypatch.setattr(collector, "_sd_epoch", lambda v: None)
    units = [{"kind": "borg", "timer": "borg-home.timer", "service": "borg-home.service", "label": "borg home"},
             {"kind": "borg", "timer": "borg-etc.timer", "service": "borg-etc.service", "label": "borg etc"}]
    out = collector.adapter_schedules({"units": units}, collector.DEFAULT_THRESHOLDS, 1000)
    assert [s["name_suffix"] for s in out] == ["borg-home", "borg-etc"]
    assert [json.loads(s["detail_json"])["backs_up"] for s in out] == ["borg home", "borg etc"]


# ---- S2 (2026-12-08 review): a link's folder must stay on the drive --------------------------------
def test_backup_now_refuses_a_folder_that_climbs_out_of_the_drive(tmp_path):
    mount = tmp_path / "mnt" / "usb"; mount.mkdir(parents=True)
    victim = tmp_path / "home" / "docs"; victim.mkdir(parents=True)
    t = dict(_REMOVABLE_T, mount=str(mount), dest_subpath="../../home/docs", mirror=True)
    cmd, err = collector.build_command("backup-now", t)
    assert cmd is None and "escapes the drive" in err
    assert collector._removable_dest(t) is None        # no caller can get the outside path either


def test_backup_now_refuses_a_symlink_on_the_drive_that_points_outside(tmp_path):
    mount = tmp_path / "usb"; mount.mkdir()
    victim = tmp_path / "docs"; victim.mkdir()
    os.symlink(str(victim), str(mount / "link"))
    for sub in ("link", "link/inner"):
        cmd, err = collector.build_command("backup-now", dict(_REMOVABLE_T, mount=str(mount), dest_subpath=sub))
        assert cmd is None and "escapes the drive" in err


def test_backup_now_keeps_folders_inside_the_drive(tmp_path):
    mount = tmp_path / "usb"; mount.mkdir()
    for sub in ("photos", "cairn/host/photos", "/photos/", "a/../photos"):
        cmd, err = collector.build_command("backup-now", dict(_REMOVABLE_T, mount=str(mount), dest_subpath=sub))
        assert err is None and cmd[-1].startswith(str(mount) + "/")


def test_subpath_error_names_dotdot_and_absolute_paths():
    assert collector.subpath_error("cairn/host/photos") is None
    assert collector.subpath_error("") is None
    for bad in ("..", "../x", "a/../../b", "a/..", "/etc", "/mnt/usb/photos", "a\x00b", "a\nb"):
        assert collector.subpath_error(bad), bad
    assert collector.subpath_error("my..photos") is None     # dots inside a name are fine
