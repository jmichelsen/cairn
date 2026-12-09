#!/usr/bin/env python3
"""Restore drill: prove a copy can be read back.

Cairn's other checks show that a copy exists and is fresh. This one restores a few files from the copy
and compares them with the source, because a backup nobody has restored from is a hope, not a backup.

One drill, for one copy of one dataset:
  1. pick a few files at random in the COPY (a local replica's newest replicated snapshot, or the
     dataset's folder on a removable drive);
  2. copy each one into scratch space (the restore), hash the restored file, delete it;
  3. hash the same file on the source side (the same snapshot for a ZFS copy, the live file for a
     removable drive, where a file that changed since the backup is skipped, not failed);
  4. report pass / mismatch / unreachable.

It only ever READS the dataset and the copy. The one place it writes is the scratch directory, and
scratch_dir() refuses any place inside the dataset, the copy or a backup repo. It never mounts,
unlocks, snapshots or repairs anything: a copy that can't be read as it stands is "unreachable".

The file reads run in a child process (run_isolated): reading .zfs/snapshot makes ZFS automount the
snapshot, and a wedged automount must not hang the agent (see collector.run_httm for the history).
"""
import errno, hashlib, json, os, random, shutil, stat, subprocess, sys, time

import collector as C

def _int_env(k, d):
    try:
        return int(os.environ.get(k, "") or d)
    except ValueError:
        return d

FILES      = max(1, _int_env("CAIRN_DRILL_FILES", 5))            # files restored per copy
MAX_FILE   = max(1, _int_env("CAIRN_DRILL_MAX_FILE_MB", 256)) * 1024 * 1024   # bigger files: first part only
TIMEOUT    = max(30, _int_env("CAIRN_DRILL_TIMEOUT", 900))       # one copy's drill, seconds
SCOPE_PREFIX = "cairn-drill-"
SKIP_NAMES = {".zfs", ".cairn-restores", ".bm-restores", C.LASTBACKUP_MARKER}
SCAN_CAP   = 5000          # entries read from one directory when choosing at random
FREE_MARGIN = 64 * 1024 * 1024
CHUNK = 1024 * 1024
STATUSES = ("pass", "mismatch", "unreachable", "error")


def _result(status, reason=None, **kw):
    r = {"status": status, "files": 0, "checked": 0, "bytes": 0, "bad": [], "skipped": 0}
    r.update(kw)
    if reason:
        r["reason"] = reason
    return r

def unreachable(reason, **kw):
    return _result("unreachable", reason, **kw)


def _text(p):
    """A path as text that is safe to store: bytes that aren't UTF-8 become U+FFFD."""
    return str(p).encode("utf-8", "surrogateescape").decode("utf-8", "replace")


# ---------- choosing files ----------
def pick_files(root, n, rng=None):
    """Up to n distinct regular, readable, non-empty files under root, chosen by random descent (at each
    folder pick one entry; a folder is entered, a file is taken). No full walk: a photo library has
    hundreds of thousands of files and a drill needs five. Stays on root's filesystem, follows no
    symlinks, skips .zfs and cairn's own markers. Returns [(relative path, size)]."""
    rng = rng or random.Random()
    try:
        root_dev = os.stat(root).st_dev
    except OSError:
        return []
    picked = {}
    for _ in range(max(40, n * 40)):
        if len(picked) >= n:
            break
        d = root
        for _depth in range(64):
            entries = []
            try:
                with os.scandir(d) as it:
                    for e in it:
                        if e.name in SKIP_NAMES:
                            continue
                        entries.append(e)
                        if len(entries) >= SCAN_CAP:
                            break
            except OSError:
                break
            if not entries:
                break
            e = rng.choice(entries)
            try:
                if e.is_symlink():
                    break
                st = e.stat(follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    if st.st_dev != root_dev:
                        break
                    d = e.path
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_size > 0 and os.access(e.path, os.R_OK):
                    picked.setdefault(os.path.relpath(e.path, root), st.st_size)
            except OSError:
                pass
            break
    return list(picked.items())


# ---------- scratch space ----------
def _inside(path, root):
    path = os.path.realpath(path); root = os.path.realpath(root)
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)

def scratch_candidates():
    env = os.environ.get("CAIRN_DRILL_SCRATCH", "").strip()
    if env:
        return [env]
    cache = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return [os.path.join(cache, "cairn", "drill"), f"/var/tmp/cairn-drill-{os.getuid()}"]

def scratch_dir(avoid):
    """A directory to restore into that is NOT inside any path in `avoid` (the dataset, its copies, the
    removable drive, backup repos). Checked by resolved path, and by device when the avoided root is a
    mountpoint (a ZFS dataset and a mounted drive each have their own). Returns (dir, None) or
    (None, why)."""
    avoid = [a for a in (avoid or []) if a]
    for cand in scratch_candidates():
        # Decide BEFORE creating anything: a refused candidate must leave no folder behind.
        real = os.path.realpath(cand)
        if any(_inside(real, a) for a in avoid):
            continue
        anc = real
        while not os.path.exists(anc) and os.path.dirname(anc) != anc:
            anc = os.path.dirname(anc)
        try:
            dev = os.stat(anc).st_dev
            if any(os.path.ismount(a) and os.stat(a).st_dev == dev for a in avoid if os.path.exists(a)):
                continue
            os.makedirs(real, mode=0o700, exist_ok=True)
        except OSError:
            continue
        if os.access(real, os.W_OK):
            return real, None
    return None, ("no scratch space outside the dataset and its copies "
                  f"(tried {', '.join(scratch_candidates())}); set CAIRN_DRILL_SCRATCH")

def _sweep(scratch, max_age=86400):
    """Remove run folders an interrupted drill left behind (flat: a run folder holds only files)."""
    try:
        runs = [e for e in os.scandir(scratch) if e.name.startswith("run-") and e.is_dir(follow_symlinks=False)]
    except OSError:
        return
    now = time.time()
    for e in runs:
        try:
            if now - e.stat(follow_symlinks=False).st_mtime > max_age:
                _empty(e.path)
        except OSError:
            pass

def _empty(run_dir):
    try:
        for e in os.scandir(run_dir):
            try:
                os.remove(e.path)
            except OSError:
                pass
        os.rmdir(run_dir)
    except OSError:
        pass


# ---------- restore + compare ----------
class _ReadError(Exception):
    def __init__(self, e):
        super().__init__(e.strerror or str(e))
        self.denied = e.errno in (errno.EACCES, errno.EPERM)

class _ScratchError(Exception):
    pass

def _restore(src, dst, limit):
    """Copy up to `limit` bytes of src (in the copy) to dst (in scratch). Returns bytes written."""
    n = 0
    try:
        fin = open(src, "rb")
    except OSError as e:
        raise _ReadError(e) from e
    with fin:
        try:
            fout = open(dst, "wb")
        except OSError as e:
            raise _ScratchError(e.strerror or str(e)) from e
        with fout:
            while n < limit:
                try:
                    buf = fin.read(min(CHUNK, limit - n))
                except OSError as e:
                    raise _ReadError(e) from e
                if not buf:
                    break
                try:
                    fout.write(buf)
                except OSError as e:
                    raise _ScratchError(e.strerror or str(e)) from e
                n += len(buf)
    return n

def _sha(path, limit):
    h = hashlib.sha256(); n = 0
    with open(path, "rb") as f:
        while n < limit:
            buf = f.read(min(CHUNK, limit - n))
            if not buf:
                break
            h.update(buf); n += len(buf)
    return h.hexdigest(), n

def drill_tree(copy_root, ref_root, run_dir, n=None, max_file=None, live_ref=False, seed=None):
    """Restore up to n random files from copy_root into run_dir and compare each with the same path
    under ref_root. live_ref: the reference is the live dataset (removable drive), so a file that is
    gone or has another size/mtime there changed since the backup and is skipped. Otherwise both sides
    are the same snapshot and any difference is a failure. Reads copy_root and ref_root, writes only
    run_dir. Returns the result dict."""
    n = n or FILES; max_file = max_file or MAX_FILE
    t0 = time.time()
    if not os.path.isdir(copy_root):
        return unreachable(f"can't open the copy at {_text(copy_root)}")
    if not os.path.isdir(ref_root):
        return unreachable(f"can't open the source side at {_text(ref_root)} to compare against")
    rng = random.Random(seed)
    ok = nbytes = skipped = partial = 0
    bad = []; scratch_err = None
    def fail(rel, why):
        bad.append({"path": _text(rel)[:400], "why": why[:200]})
    for i, (rel, _size) in enumerate(pick_files(copy_root, n * 3, rng)):
        if ok + len(bad) >= n:
            break
        cp = os.path.join(copy_root, rel); rp = os.path.join(ref_root, rel)
        try:
            cst = os.lstat(cp)
        except OSError as e:
            fail(rel, f"could not be read back from the copy: {e.strerror}"); continue
        try:
            rst = os.lstat(rp)
        except FileNotFoundError:
            if live_ref:
                skipped += 1            # deleted from the source since the backup
            else:
                fail(rel, "in the copy's snapshot but not in the source's")
            continue
        except OSError:
            skipped += 1; continue
        if not stat.S_ISREG(rst.st_mode):
            skipped += 1; continue
        if live_ref and (rst.st_size != cst.st_size or int(rst.st_mtime) != int(cst.st_mtime)):
            skipped += 1; continue      # edited since the backup: nothing to compare it with
        if not live_ref and rst.st_size != cst.st_size:
            fail(rel, f"size differs ({cst.st_size} in the copy, {rst.st_size} in the source)"); continue
        want = min(cst.st_size, max_file)
        try:
            if shutil.disk_usage(run_dir).free < want + FREE_MARGIN:
                scratch_err = "not enough free scratch space"; skipped += 1; continue
        except OSError as e:
            scratch_err = e.strerror; skipped += 1; continue
        tmp = os.path.join(run_dir, str(i))
        try:
            got = _restore(cp, tmp, max_file)
            restored, _ = _sha(tmp, max_file)
        except _ReadError as e:
            if e.denied:
                skipped += 1            # not this user's file: says nothing about the copy
            else:
                fail(rel, f"could not be read back from the copy: {e}")
            continue
        except (_ScratchError, OSError) as e:
            scratch_err = str(e); skipped += 1; continue
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass
        try:
            source, _ = _sha(rp, max_file)
        except OSError:
            skipped += 1; continue      # the source can't be read: not this copy's failure
        if restored != source:
            fail(rel, "content differs from the source")
            continue
        ok += 1; nbytes += got
        if cst.st_size > max_file:
            partial += 1
    res = _result("mismatch" if bad else ("pass" if ok else "unreachable"),
                  files=ok, checked=ok + len(bad), bytes=nbytes, bad=bad[:20], skipped=skipped,
                  secs=round(time.time() - t0, 1))
    if partial:
        res["partial"] = partial
    if res["status"] == "unreachable":
        if scratch_err:
            res["status"] = "error"; res["reason"] = f"scratch space: {scratch_err}"
        elif skipped:
            res["reason"] = (f"none of the {skipped} sampled files could be compared (changed since the "
                             "backup, or not readable by the agent's user)")
        else:
            res["reason"] = "found no files in the copy to read"
    return res


# ---------- running it out of process ----------
def run_isolated(job, timeout=None):
    """drill_tree(**job) in a child process, in its own systemd scope when there is one, so a wedged
    snapshot automount can't hang the agent or its restart. Never blocks on a kill that can't land."""
    timeout = timeout or TIMEOUT
    cmd = [sys.executable, os.path.abspath(__file__), "--tree", json.dumps(job)]
    if C._scope_ok():
        unit = f"{SCOPE_PREFIX}{os.getpid()}-{time.time_ns()}"
        cmd = ["systemd-run", "--user", "--scope", "--quiet", "--collect", f"--unit={unit}"] + cmd
    try:
        p = subprocess.Popen(C.NICE + cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
    except OSError as e:
        return _result("error", f"could not start the drill: {e}")
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        try:
            p.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            return unreachable(f"timed out after {timeout}s and the reader (pid {p.pid}) is stuck in the "
                               "kernel, usually a wedged .zfs/snapshot automount")
        return unreachable(f"timed out after {timeout}s reading the copy")
    finally:
        if p.poll() is None:
            try:
                p.kill()
            except OSError:
                pass
    try:
        res = json.loads(out.strip().splitlines()[-1])
        if res.get("status") in STATUSES:
            return res
    except (ValueError, IndexError, AttributeError):
        pass
    return _result("error", f"the drill ended without a result (rc={p.returncode}): {(err or out).strip()[-200:]}")


# ---------- what to drill ----------
def _mounted_at(ds):
    """(mountpoint, None) for a mounted dataset whose key (if any) is loaded, else (None, why)."""
    p = C.zfs_props(ds, ["mounted", "mountpoint", "encryption", "keystatus"])
    if not p:
        return None, f"{ds} is not on this host (or this user can't read it)"
    enc = p.get("encryption", "off") not in ("off", "", "-", None)
    if enc and p.get("keystatus") != "available":
        return None, (f"{ds} is encrypted and its key is not loaded here, so its files can't be read "
                      "on this host")
    mp = p.get("mountpoint") or ""
    if p.get("mounted") != "yes" or not mp.startswith("/"):
        return None, f"{ds} is not mounted, so its files can't be read (cairn never mounts a copy itself)"
    return mp, None

def zfs_plan(t):
    """How to drill a zfs-repl target's copy: the newest snapshot the source and the copy share, read
    through each side's .zfs/snapshot. Returns (plan, None) or (None, why it is unreachable)."""
    src, dst = t.get("source"), t.get("dest")
    if not src or not dst:
        return None, "target has no source and dest"
    if t.get("dest_agent"):
        return None, f"the copy is held by agent '{t['dest_agent']}' and can't be read from this host"
    dmp, why = _mounted_at(dst)
    if why:
        return None, "copy " + why
    smp, why = _mounted_at(src)
    if why:
        return None, "source " + why
    ssnaps = C.zfs_snapshots(src); dsnaps = C.zfs_snapshots(dst)
    dby = {g: n for n, g, _ in dsnaps}
    common = [(n, g, c) for n, g, c in ssnaps if g in dby]
    if not common:
        return None, "the source and the copy have no snapshot in common"
    sname, guid, created = max(common, key=lambda x: x[2])
    s_snap = sname.split("@", 1)[-1]; d_snap = dby[guid].split("@", 1)[-1]
    return {"copy_root": os.path.join(dmp, ".zfs", "snapshot", d_snap),
            "ref_root": os.path.join(smp, ".zfs", "snapshot", s_snap),
            "live_ref": False, "snapshot": s_snap, "snap_ts": created, "avoid": [smp, dmp]}, None

def removable_plan(rt, dest_subpath, src_path):
    """How to drill one dataset's folder on a removable drive, compared with the live dataset."""
    pr = C.removable_probe(rt)
    if not pr["attached"]:
        return None, "drive not attached"
    if not pr["mounted"]:
        return None, f"drive attached but not mounted at {pr['mount']}"
    dest, why = C.removable_confine(pr["mount"], dest_subpath)   # the folder comes from the API
    if why:
        return None, f"refused: {why}"
    if not os.path.isdir(dest):
        return None, f"folder '{dest_subpath}' is not on the drive"
    if not src_path or not os.path.isdir(src_path):
        return None, "the source dataset is not mounted on this agent"
    return {"copy_root": dest, "ref_root": src_path, "live_ref": True, "avoid": [pr["mount"], src_path]}, None

def config_avoid(cfg):
    """Every place in this agent's config that holds data or a backup: scratch must be outside all of
    them. Tier-A and other replicated datasets (both ends), removable mounts, and repo/dir sources."""
    out = []
    for t in (cfg or {}).get("targets", []):
        typ = t.get("type")
        if typ == "removable":
            if t.get("mount"):
                out.append(t["mount"])
        elif typ == "zfs-repl":
            for ds in (t.get("source"), t.get("dest")):
                if ds and not (ds == t.get("dest") and t.get("dest_agent")):
                    mp, err = C._mountpoint(ds)
                    if mp and not err:
                        out.append(mp)
        elif typ != "zfs-local":
            for k in ("source", "repo", "path"):
                v = t.get(k)
                if isinstance(v, str) and v.startswith("/"):
                    out.append(v)
    return out

def execute(plan, avoid=None, files=None, timeout=None, isolated=True):
    """Run one planned drill: find scratch space, restore and compare, clean up. Returns the result."""
    scratch, why = scratch_dir(list(plan.get("avoid") or []) + list(avoid or []))
    if not scratch:
        return _result("error", why)
    _sweep(scratch)
    run_dir = os.path.join(scratch, f"run-{os.getpid()}-{time.time_ns()}")
    try:
        os.mkdir(run_dir, 0o700)
    except OSError as e:
        return _result("error", f"scratch space: {e.strerror}")
    job = {"copy_root": plan["copy_root"], "ref_root": plan["ref_root"], "run_dir": run_dir,
           "n": files or FILES, "live_ref": bool(plan.get("live_ref"))}
    try:
        res = run_isolated(job, timeout) if isolated else drill_tree(**job)
    finally:
        _empty(run_dir)
    if plan.get("snapshot"):
        res["snapshot"] = plan["snapshot"]; res["snap_ts"] = plan.get("snap_ts")
    return res

def drill_zfs(t, avoid=None, **kw):
    plan, why = zfs_plan(t)
    if not plan:
        return unreachable(why)
    return execute(plan, avoid, **kw)

def drill_removable(rt, dest_subpath, src_path, avoid=None, **kw):
    plan, why = removable_plan(rt, dest_subpath, src_path)
    if not plan:
        return unreachable(why)
    return execute(plan, avoid, **kw)

def describe(res, copy):
    """One line for the action log."""
    s = res.get("status")
    if s == "pass":
        part = f", {res['partial']} of them by their first part" if res.get("partial") else ""
        return (f"PASS: {res.get('files', 0)} file(s), {C.human_bytes(res.get('bytes') or 0)}, read back "
                f"from {copy} and matched the source{part}")
    if s == "mismatch":
        names = "; ".join(f"{b.get('path')}: {b.get('why')}" for b in (res.get("bad") or [])[:5])
        return (f"FAILED: {len(res.get('bad') or [])} of {res.get('checked', 0)} file(s) read back from "
                f"{copy} did not match ({names})")
    return f"{'NOT RUN' if s == 'unreachable' else 'ERROR'}: {copy}: {res.get('reason') or 'no reason given'}"


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--tree":
        print(json.dumps(drill_tree(**json.loads(sys.argv[2]))))
    else:
        sys.exit("usage: drill.py --tree '<job json>'   (run by the agent)")
