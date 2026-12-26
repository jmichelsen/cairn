#!/usr/bin/env python3
"""cairn Phase 1 collector.

Reads targets.yaml, runs one adapter per target type, computes severity, and writes
a status row per target into SQLite. Read-only against all backups. Designed to run
as root at deploy (borg repos + backupninja reports + smartctl are root-only); degrades
each unreadable signal to UNKNOWN (with last_error) rather than crashing, so it also
runs partially as an unprivileged user for testing.

Usage:
  collector.py [--once] [--db PATH] [--targets PATH] [--alert]
Env (or /etc/cairn/cairn.env): CAIRN_DB, CAIRN_TARGETS, BORG_PASSPHRASE_*
"""
import argparse, datetime, json, os, re, shlex, shutil, signal, socket, sqlite3, stat, subprocess, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sanoid_parser   # derive per-dataset freshness thresholds + suppression from sanoid.conf

try:
    import yaml
except ImportError:
    sys.exit("PyYAML required: pip install pyyaml  (see requirements.txt)")

HERE = Path(__file__).resolve().parent
NOTIFY = HERE.parent / "phase0" / "notify.sh"
DAY = 86400

# cairn's own dest-side marker (written by the agent after a removable backup to stamp last-sync
# time - see agent.py). It lives ON the drive, not in the source, so a --delete census/sync would
# otherwise flag it for deletion and the diff UI would list it. It must always exist and must never
# be touched, so every census/sync carries a `protect` filter for it (protect survives both --delete
# and --delete-excluded, and keeps it out of the itemized diff).
LASTBACKUP_MARKER = ".cairn-lastbackup"
PROTECT_MARKER_FILTER = f"protect {LASTBACKUP_MARKER}"
RSYNC_VANISHED = 24     # rsync's exit code when files were deleted from the source while it ran

# ---------- small shell helpers ----------
def run(cmd, timeout=60, env=None):
    """Return (rc, stdout, stderr). Never raises on nonzero. httm commands go through run_httm()."""
    if "httm" in cmd:
        return run_httm(cmd, timeout=timeout, env=env)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           env={**os.environ, **(env or {})})
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError as e:
        return 127, "", str(e)

# ---------- httm isolation ----------
# httm reads snapshots through .zfs/snapshot, which makes ZFS automount each one. If an automount wedges
# in the kernel, httm sits in uninterruptible sleep and survives SIGKILL. Inside cairn-agent.service's
# cgroup that turned every agent stop/restart into a 3-minute wait (90s SIGTERM + 90s SIGKILL timeouts),
# and each nightly walk could add another stuck process. So: run every httm in its own transient
# `systemd-run --user --scope` (agent restarts no longer wait on it), never block on a kill that can't
# land, and skip new httm runs while an earlier one is still wedged.
HTTM_SCOPE_PREFIX = "cairn-httm-"
_scope_probe = None

def httm_disabled():
    """CAIRN_HTTM=0 (or off/no/false) opts this agent out of httm entirely."""
    return os.environ.get("CAIRN_HTTM", "1").strip().lower() in ("0", "off", "no", "false")

def _scope_ok():
    """True if `systemd-run --user --scope` works here (needs a user bus). Probed once and cached.
    CAIRN_HTTM_SCOPE=0 forces it off (tests, hosts where scopes misbehave)."""
    global _scope_probe
    if os.environ.get("CAIRN_HTTM_SCOPE", "1") == "0":
        return False
    if _scope_probe is None:
        _scope_probe = False
        if shutil.which("systemd-run"):
            try:
                _scope_probe = subprocess.run(
                    ["systemd-run", "--user", "--scope", "--quiet", "--collect", "true"],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=15).returncode == 0
            except (subprocess.SubprocessError, OSError):
                pass
    return _scope_probe

def _proc_stat(d):
    """(state, ppid) from /proc/<pid>/stat, or ("?", 0) when unreadable."""
    try:
        with open(os.path.join(d, "stat")) as f:
            rest = f.read().rsplit(")", 1)[1].split()
        return rest[0], int(rest[1])
    except (OSError, IndexError, ValueError):
        return "?", 0

def _cgroup(d):
    try:
        with open(os.path.join(d, "cgroup")) as f:
            return f.read()
    except OSError:
        return ""

def httm_procs(proc="/proc"):
    """THIS user's cairn-owned httm processes: comm 'httm' in a cairn-httm-* scope or (agents before the
    scope change) in cairn-agent.service. Each is {pid, state, inflight}: inflight means its parent is a
    live process in cairn-agent.service, i.e. an agent is waiting on it right now (a scan in progress,
    not a leftover). Zombies are skipped (already dead, waiting to be reaped)."""
    out, uid = [], os.getuid()
    try:
        entries = os.listdir(proc)
    except OSError:
        return out
    for e in entries:
        if not e.isdigit():
            continue
        d = os.path.join(proc, e)
        try:
            if os.stat(d).st_uid != uid:
                continue
            with open(os.path.join(d, "comm")) as f:
                if f.read().strip() != "httm":
                    continue
        except OSError:
            continue
        cg = _cgroup(d)
        if HTTM_SCOPE_PREFIX not in cg and "cairn-agent.service" not in cg:
            continue
        state, ppid = _proc_stat(d)
        if state == "Z":
            continue
        inflight = bool(ppid) and "cairn-agent.service" in _cgroup(os.path.join(proc, str(ppid)))
        out.append({"pid": int(e), "state": state, "inflight": inflight})
    return sorted(out, key=lambda x: x["pid"])

def stuck_httm(proc="/proc"):
    """PIDs of cairn httm processes no agent is waiting on: left behind by an agent that was stopped or
    restarted mid-scan, or wedged in the kernel. A scan in progress is not counted."""
    return [x["pid"] for x in httm_procs(proc) if not x["inflight"]]

def reap_orphan_httm(proc="/proc", wait=3.0):
    """SIGKILL leftover cairn httm processes (nobody reads their output) unless they're in D state, where
    a kill can't land until the kernel lets go. Returns the PIDs signalled."""
    killed = []
    for x in httm_procs(proc):
        if x["inflight"] or x["state"] == "D":
            continue
        try:
            os.kill(x["pid"], signal.SIGKILL)
            killed.append(x["pid"])
        except OSError:
            pass
    deadline = time.time() + (wait if killed else 0)
    while killed and time.time() < deadline and set(killed) & set(stuck_httm(proc)):
        time.sleep(0.2)
    return killed

def httm_unavailable():
    """None if httm may run now, else a one-line reason (shown on the dashboard as the action's error)."""
    if httm_disabled():
        return "httm is disabled on this agent (CAIRN_HTTM=0)"
    if not shutil.which("httm"):
        return "httm is not installed on this agent (optional, see AGENT.md)"
    reap_orphan_httm()
    stuck = stuck_httm()
    if stuck:
        return (f"skipped: an earlier httm (pid {', '.join(map(str, stuck))}) is stuck in the kernel, "
                "usually a wedged .zfs/snapshot automount; a reboot clears it")
    return None

def run_httm(cmd, timeout=900, env=None):
    """run() for httm: refuse when unavailable, isolate in a transient scope, and never hang the agent
    on a kill that can't land. Returns (rc, stdout, stderr); rc 125 = not run."""
    why = httm_unavailable()
    if why:
        return 125, "", why
    full = list(cmd)
    if _scope_ok():
        unit = f"{HTTM_SCOPE_PREFIX}{os.getpid()}-{time.time_ns()}"
        full = ["systemd-run", "--user", "--scope", "--quiet", "--collect", f"--unit={unit}"] + full
    try:
        p = subprocess.Popen(full, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, env={**os.environ, **(env or {})})
    except FileNotFoundError as e:
        return 127, "", str(e)
    try:
        out, err = p.communicate(timeout=timeout)
        return p.returncode, out, err
    except subprocess.TimeoutExpired:
        p.kill()
        try:
            p.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            return 124, "", (f"timeout after {timeout}s, and httm (pid {p.pid}) ignored SIGKILL: stuck "
                             "in the kernel, abandoned")
        return 124, "", "timeout"
    finally:
        # leaving early (the agent got SIGTERM, or anything raised): don't leave httm running in its
        # scope with nobody reading it. No wait here: a process in D state can't be waited on.
        if p.poll() is None:
            try:
                p.kill()
            except OSError:
                pass

def load_env(path="/etc/cairn/cairn.env"):
    p = Path(os.environ.get("CAIRN_ENV", path))
    if p.is_file():
        for line in p.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            # drop a trailing "  # comment" (cairn.env.example uses them; compose and notify.sh's
            # shell `.` both ignore them, so the agent must too) - a '#' inside a value is kept.
            v = re.split(r"\s+#", v, maxsplit=1)[0]
            os.environ.setdefault(k.strip(), v.strip())

# ---------- ZFS primitives ----------
def zpool_list():
    rc, out, _ = run(["zpool", "list", "-Hp", "-o", "name,health,capacity,size,alloc,free"])
    pools = {}
    if rc == 0:
        for ln in out.splitlines():
            f = ln.split("\t")
            if len(f) == 6:
                pools[f[0]] = dict(health=f[1], cap=int(f[2]), size=int(f[3]),
                                   alloc=int(f[4]), free=int(f[5]))
    return pools

def zpool_scrub_ts(pool):
    rc, out, _ = run(["zpool", "status", pool])
    if rc != 0:
        return None, None
    m = re.search(r"scan:\s*(.+)", out)
    if not m:
        return None, None
    line = m.group(1)
    if "in progress" in line:
        return "in_progress", None
    if "none requested" in line:
        return "never", None
    dm = re.search(r" on (.+)$", line.strip())
    if not dm:
        return line.strip(), None
    rc2, ep, _ = run(["date", "-d", dm.group(1), "+%s"])
    try:
        return line.strip(), int(ep.strip())
    except ValueError:
        return line.strip(), None

def zpool_scrub_progress(pool):
    """Live scrub state for the pool card: whether a scrub is running, how far (%), ETA, bytes
    repaired, and the pool's bottom-line data-error state. Returns {} when status is unreadable.
    Keys: state (in_progress|finished|never), pct, eta, repaired, scrub_errors, errors."""
    rc, out, _ = run(["zpool", "status", pool])
    if rc != 0:
        return {}
    d = {}
    m = re.search(r"scan:\s*(.+(?:\n[ \t]+.+)*)", out)   # scan line + its indented continuation lines
    scan = m.group(1) if m else ""
    if "in progress" in scan:
        d["state"] = "in_progress"
        pm = re.search(r"([\d.]+)%\s+done", scan)
        if pm: d["pct"] = float(pm.group(1))
        em = re.search(r"([\d:]+)\s+to go", scan)
        if em: d["eta"] = em.group(1)
        rm = re.search(r"([\d.]+\s*[BKMGTP]?)\s+repaired", scan)
        if rm: d["repaired"] = rm.group(1).strip()
    elif "none requested" in scan:
        d["state"] = "never"
    elif scan:
        d["state"] = "finished"
        rm = re.search(r"repaired\s+([\d.]+\s*[BKMGTP]?)\s+in", scan)
        if rm: d["repaired"] = rm.group(1).strip()
        ecm = re.search(r"with\s+(\d+)\s+errors?", scan)
        if ecm: d["scrub_errors"] = int(ecm.group(1))
    errm = re.search(r"errors:\s*(.+)", out)              # e.g. "No known data errors" or a corruption summary
    if errm:
        d["errors"] = errm.group(1).strip()
    return d

def zpool_status_detail(pool):
    """Parse `zpool status <pool>` for the health signals a resilver/flaky-link event produces:
    resilver state, non-ONLINE vdevs, and per-vdev READ/WRITE/CKSUM error counts. ZFS often
    self-heals a transient (0B resilver, counters cleared), so a *recent resilver* is itself a flag."""
    d = {"resilver": None, "resilver_ts": None, "bad_vdevs": [], "err_vdevs": []}
    rc, out, _ = run(["zpool", "status", pool])
    if rc != 0:
        return d
    in_table = False
    STATES = ("ONLINE", "DEGRADED", "FAULTED", "OFFLINE", "UNAVAIL", "REMOVED", "SPARE", "REPLACING")
    for ln in out.splitlines():
        s = ln.strip()
        if s.startswith("scan:"):
            if "resilver in progress" in s:
                d["resilver"] = "in_progress"
            elif "resilvered" in s:
                d["resilver"] = "done"
                m = re.search(r" on (.+)$", s)
                if m:
                    rc2, ep, _ = run(["date", "-d", m.group(1), "+%s"])
                    if rc2 == 0:
                        try:
                            d["resilver_ts"] = int(ep.strip())
                        except ValueError:
                            pass
        if s.startswith("NAME") and "STATE" in s:
            in_table = True; continue
        if in_table:
            if not s or s.startswith("errors:"):
                in_table = False; continue
            p = s.split()
            if len(p) >= 5 and p[1] in STATES:
                name, state, r, w, ck = p[0], p[1], p[2], p[3], p[4]
                if state != "ONLINE" and name != pool:
                    d["bad_vdevs"].append((name, state))
                if any(x not in ("0",) for x in (r, w, ck)):
                    d["err_vdevs"].append((name, r, w, ck))
    return d

# ---- accepted pool-error baseline -------------------------------------------------------------
# Some pool errors are permanent and known: a block every mirror side lost, still held by snapshots
# you keep, makes every future scrub report the same error. Accepting the pool's CURRENT error state
# stores it as a baseline (agent-side, per pool); after that only counts ABOVE the baseline alert.
# The baseline only ever ratchets DOWN by itself: a count that drops (a clean scrub, `zpool clear`,
# a reboot resetting vdev counters) lowers it, so a later rise from there alerts again. It only
# goes up when a human accepts again.
def _zcount(v):
    """zpool status counter -> int ('6' -> 6, '1.2K' -> 1200); None when unparseable."""
    m = re.fullmatch(r"([\d.]+)([KMGTP]?)", str(v).strip())
    if not m:
        return None
    return int(float(m.group(1)) * 1000 ** " KMGTP".index(m.group(2) or " "))

def _data_error_count(errline):
    """`errors:` line -> number of data errors (0 for 'No known data errors'); None if unparseable."""
    if not errline or "No known data errors" in errline:
        return 0
    m = re.match(r"(\d+)\s+data errors?", errline)
    return int(m.group(1)) if m else None

def _pool_baseline_path(pool):
    slug = re.sub(r"[^A-Za-z0-9_.-]", "_", str(pool))
    return os.path.join(_cairn_state_dir(), f"pool-baseline-{slug}.json")

def pool_baseline(pool):
    try:
        with open(_pool_baseline_path(pool)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}

def _write_state(path, data):
    """Replace one of the agent's own notes whole or not at all: writing over it in place would leave it
    empty when the disk is full, and what it said would be forgotten."""
    tmp = path + ".tmp"
    try:
        with open(tmp, "w") as f:
            f.write(json.dumps(data))
        os.replace(tmp, path)
    except OSError as e:
        print(f"could not write {path}: {e}")
        try:
            os.remove(tmp)
        except OSError:
            pass

def pool_write_baseline(pool, b):
    _write_state(_pool_baseline_path(pool), b)

def pool_error_counts(pool):
    """The pool's current error state, in the shape a baseline stores."""
    det, sc = zpool_status_detail(pool), zpool_scrub_progress(pool)
    return {"scrub_errors": sc.get("scrub_errors") or 0,
            "data_errors": _data_error_count(sc.get("errors")),
            "vdevs": {n: [_zcount(r), _zcount(w), _zcount(c)] for n, r, w, c in det["err_vdevs"]}}

def zpool_error_files(pool):
    """Lines of `zpool status -v`'s permanent-error list, or None when status is unreadable. Tries
    `sudo -n` first: as non-root, ZFS lists only object numbers instead of file paths."""
    for cmd in (["sudo", "-n", "zpool", "status", "-v", pool], ["zpool", "status", "-v", pool]):
        rc, out, _ = run(cmd, timeout=60)
        if rc == 0:
            break
    else:
        return None
    _, sep, tail = out.partition("following files:")
    return [ln.strip() for ln in tail.splitlines() if ln.strip()] if sep else []

def summarize_error_files(lines, mountpoint=None):
    """Group the per-snapshot error lines by file: a block shared by the live file and N snapshots is
    listed once per snapshot (and once live), which buries the one file that is actually damaged.
    Returns [{dataset, path, live, snaps}], live files first, then by snapshot count."""
    mountpoint = mountpoint or (lambda ds: _mountpoint(ds)[0])
    groups, live, other = {}, [], []
    for ln in lines:
        m = re.match(r"([^@\s:]+)@[^:]+:(/.*)$", ln)            # pool/ds@snap:/rel/path
        if m:
            g = groups.setdefault((m.group(1), m.group(2)),
                                  {"dataset": m.group(1), "path": m.group(2), "live": False, "snaps": 0})
            g["snaps"] += 1
        elif re.match(r"([^@\s:/]+(?:/[^@\s:]+)*):(/.*)$", ln) and not ln.startswith("/"):
            ds, _, rel = ln.partition(":")                       # pool/ds:/rel/path (live, not mounted)
            groups.setdefault((ds, rel), {"dataset": ds, "path": rel, "live": False, "snaps": 0})["live"] = True
        elif ln.startswith("/"):
            live.append(ln)                                      # /mountpoint/rel/path (live, mounted)
        else:
            other.append(ln)                                     # <metadata>:<0x..> / <0x..>:<0x..>
    mps = {}
    for ln in live:
        for ds in {k[0] for k in groups}:
            if ds not in mps:
                mps[ds] = mountpoint(ds)
            mp = mps[ds]
            if mp and ln.startswith(mp.rstrip("/") + "/"):
                rel = ln[len(mp.rstrip("/")):]
                groups.setdefault((ds, rel), {"dataset": ds, "path": rel, "live": False, "snaps": 0})["live"] = True
                break
        else:
            groups.setdefault(("", ln), {"dataset": "", "path": ln, "live": False, "snaps": 0})["live"] = True
    out = sorted(groups.values(), key=lambda g: (not g["live"], -g["snaps"], g["path"]))
    return out + [{"dataset": "", "path": x, "live": False, "snaps": 0} for x in other]

def _pool_errors_path(pool):
    slug = re.sub(r"[^A-Za-z0-9_.-]", "_", str(pool))
    return os.path.join(_cairn_state_dir(), f"pool-errors-{slug}.json")

def pool_error_files(pool, now, active):
    """The damaged files for the pool card. `zpool clear` (and a reboot) empty ZFS's list while the scrub
    result still counts the errors, so the last non-empty list is kept in the agent's state and shown
    with its date until the pool's error counts are back to zero. None when there is nothing to show."""
    path = _pool_errors_path(pool)
    if not active:
        try:
            os.remove(path)
        except OSError:
            pass
        return None
    lines = zpool_error_files(pool)
    if lines:
        items = summarize_error_files(lines)
        rec = {"ts": int(now), "entries": len(lines), "files": len(items), "items": items[:20]}
        _write_state(path, rec)
        return dict(rec, current=True)
    try:
        with open(path) as f:
            return dict(json.load(f), current=False)
    except (OSError, ValueError):
        return None

# ---- known bad blocks -------------------------------------------------------------------------
# A permanently bad block held by kept snapshots is re-read by every scrub, so the vdev checksum
# counters keep climbing past any accepted baseline. Accept therefore also records WHICH blocks are
# bad, from ZED's checksum/data events in the journal: a checksum event names the block by its vdev
# offset (the same on every mirror side and in every snapshot), a data event by object:level:blkid.
# A later rise is "explained" (rebased quietly) only when every new event is one of those blocks.
# Any other block failing is remembered as unexplained and keeps alerting until accepted.
KNOWN_BLOCK_WINDOW_D = 35      # accept looks back this far for the blocks currently failing

def zed_error_events(pool, since_ts):
    """[(ts, key)] for the pool's ZED checksum/data events since `since_ts`, oldest first; None when
    the journal can't be read (no journalctl, no permission). key = 'off:<offset>' for a checksum
    event, 'blk:<object>:<level>:<blkid>' for a data event (the objset varies per snapshot)."""
    if not _have("journalctl"):
        return None
    rc, out, err = run(["journalctl", "-t", "zed", "-o", "short-unix", "--no-pager",
                        "--since", f"@{int(since_ts)}"], timeout=60)
    if rc != 0 or "insufficient permissions" in (err or "") or "not seeing messages" in (err or ""):
        return None
    ev = []
    for ln in out.splitlines():
        kv = dict(re.findall(r"(\w+)=('[^']*'|\S+)", ln))
        if kv.get("class") not in ("checksum", "data") or kv.get("pool", "").strip("'") != pool:
            continue
        try:
            ts = float(ln.split(None, 1)[0])
        except ValueError:
            continue
        if kv["class"] == "checksum" and kv.get("offset", "").isdigit():
            ev.append((ts, f"off:{kv['offset']}"))
        elif kv["class"] == "data" and kv.get("bookmark", "").count(":") == 3:
            ev.append((ts, "blk:" + kv["bookmark"].split(":", 1)[1]))
    return ev

def _scan_known_blocks(pool, base, now):
    """Fold new ZED events into the baseline's known-block state. Returns True when it changed."""
    if not base.get("known"):
        return False
    ev = zed_error_events(pool, base.get("ev_ts") or base.get("accepted_ts") or now)
    if ev is None:
        return False
    known, unexp = set(base["known"]), set(base.get("unexplained") or [])
    hit = base.get("known_hit_ts") or 0
    for ts, key in ev:
        if key in known:
            hit = max(hit, ts)
        else:
            unexp.add(key)
    new = {"unexplained": sorted(unexp), "known_hit_ts": hit, "ev_ts": int(now) - 300}
    changed = any(base.get(k) != v for k, v in new.items() if k != "ev_ts")
    base.update(new)                    # 5 min overlap: a late-logged event is still seen next time
    return changed

def _rise_explained(base):
    """True when error counts above the baseline are all re-reads of accepted bad blocks: a known
    block failed again since the counts were last rebased, and no other block has failed."""
    return bool(base.get("known")) and not base.get("unexplained") \
        and (base.get("known_hit_ts") or 0) > (base.get("counts_ts") or base.get("accepted_ts") or 0)

def accept_pool_baseline(pool, now, note=None):
    """Store the pool's current error state as its accepted baseline. Returns a human summary."""
    cur = pool_error_counts(pool)
    if cur["data_errors"] is None:
        cur["data_errors"] = 0
    cur["vdevs"] = {n: [x or 0 for x in v] for n, v in cur["vdevs"].items()}
    cur["accepted_ts"] = int(now)
    if note and str(note).strip():
        cur["note"] = str(note).strip()[:300]
    ev = zed_error_events(pool, now - KNOWN_BLOCK_WINDOW_D * DAY) or []
    known = sorted(set(pool_baseline(pool).get("known") or []) | {k for _, k in ev})
    if known:
        cur.update(known=known, unexplained=[], ev_ts=int(now), known_hit_ts=0)
    pool_write_baseline(pool, cur)
    vd = ", ".join(f"{n}(r{r}/w{w}/c{c})" for n, (r, w, c) in cur["vdevs"].items())
    nb = len([k for k in known if k.startswith("off:")])
    return (f"accepted as {pool}'s baseline: {cur['scrub_errors']} scrub error(s), "
            f"{cur['data_errors']} data error(s)" + (f", vdev counters {vd}" if vd else "")
            + (f", {nb} known bad block(s) that may fail again" if nb else "")
            + ". Only counts above these, or errors in any other block, will alert.")

def _vdev_over(cur, base):
    """True when any of r/w/c is above the accepted value (unparseable counts never pass)."""
    return any(c is None or c > (b or 0) for c, b in zip(cur, base or [0, 0, 0]))


def _live_vdev_index():
    """(pool_health, vdev_bases): the CURRENT pool healths {pool: HEALTH} and the set of
    (pool, base-name) leaf vdevs in the live zpool config, with any trailing -partN stripped (zed
    events name the data PARTITION, e.g. wwn-...-part1, while `zpool status` names the whole disk).
    Used to suppress phantom zed alerts for a vdev NAME that is no longer a pool member: after a
    by-id rename (e.g. the 26.04 scsi-SATA_* -> wwn-* migration) zed logged the OLD name UNAVAIL and
    it never returned ONLINE under that name, so its net-current state reads UNAVAIL forever even
    though the disk is back ONLINE under the new name and the pool is healthy."""
    health, vdevs = {}, set()
    rc, out, _ = run(["zpool", "list", "-H", "-o", "name,health"])
    if rc == 0:
        for ln in out.splitlines():
            f = ln.split("\t")
            if len(f) >= 2:
                health[f[0]] = f[1].strip().upper()
    STATES = ("ONLINE", "DEGRADED", "FAULTED", "OFFLINE", "UNAVAIL", "REMOVED", "SPARE", "REPLACING")
    for pool in health:
        rc, out, _ = run(["zpool", "status", pool])
        if rc != 0:
            continue
        in_table = False
        for ln in out.splitlines():
            s = ln.strip()
            if s.startswith("NAME") and "STATE" in s:
                in_table = True; continue
            if in_table:
                if not s or s.startswith("errors:"):
                    in_table = False; continue
                p = s.split()
                if len(p) >= 5 and p[1] in STATES and p[0] != pool:
                    vdevs.add((pool, re.sub(r"-part\d+$", "", p[0])))
    return health, vdevs

_SNAP_CACHE = {}   # ds -> (ts, snaps): last SUCCESSFUL listing, served on a transient failure
_SNAP_CACHE_TTL = int(os.environ.get("CAIRN_SNAP_CACHE_TTL", "1800"))   # how long to serve last-good (s)

def zfs_snapshots(ds):
    """[(name, guid, creation_epoch)] oldest->newest for a dataset (non-recursive).

    A dataset with tens of thousands of snapshots (archive, autoprune=no) makes this list slow, so a
    transient failure under load would otherwise read as an EMPTY list - indistinguishable from 'zero
    snapshots' - and flap a false 'source has NO snapshots' alarm. So on a FAILED read we serve the last
    successful result for up to CAIRN_SNAP_CACHE_TTL (default 30m): long enough to ride out a blip, short
    enough that a REAL sustained failure still surfaces. And the served list's own newest-snapshot age
    still drives the freshness verdict, so a genuine 'snapshots stopped' is NOT hidden - only the false
    empty-on-blip is. A longer timeout also makes the read itself fail less often."""
    rc, out, _ = run(["zfs", "list", "-Hp", "-t", "snapshot", "-o", "name,guid,creation",
                      "-s", "creation", "-d", "1", ds], timeout=180)
    now = time.time()
    if rc == 0:
        snaps = []
        for ln in out.splitlines():
            f = ln.split("\t")
            if len(f) == 3:
                snaps.append((f[0], f[1], int(f[2])))
        _SNAP_CACHE[ds] = (now, snaps)
        return snaps
    cached = _SNAP_CACHE.get(ds)                       # read failed: last-good within TTL, else surface it
    if cached and (now - cached[0]) < _SNAP_CACHE_TTL:
        return cached[1]
    return []

def zfs_props(ds, props):
    rc, out, _ = run(["zfs", "get", "-Hp", "-o", "property,value", ",".join(props), ds])
    d = {}
    if rc == 0:
        for ln in out.splitlines():
            f = ln.split("\t")
            if len(f) == 2:
                d[f[0]] = f[1]
    return d

def dataset_size_info(ds):
    """Source dataset size + mount/lock state for a removable link's fit + fresh-add flow. Uses zfs
    props so it works even when the dataset is UNMOUNTED or its encryption key isn't loaded (where a
    file-level census sees nothing). logicalreferenced ~= the uncompressed bytes that land on an ext4
    external. locked = encrypted with its key not loaded (can't be file-backed-up)."""
    p = zfs_props(ds, ["logicalreferenced", "used", "mounted", "encryption", "keystatus"])
    def _int(k):
        try: return int(p[k])
        except (KeyError, ValueError): return None
    enc = p.get("encryption", "off") not in ("off", "", None)
    return {"src_bytes": _int("logicalreferenced"), "src_used": _int("used"),
            "src_mounted": p.get("mounted") == "yes",
            "src_locked": bool(enc and p.get("keystatus") != "available")}

def newest_age(snaps, now):
    return (now - snaps[-1][2]) if snaps else None

# ---------- adapters ----------
def worst(*sevs):
    order = {"OK": 0, "UNKNOWN": 1, "WARN": 2, "CRIT": 3}
    return max((s for s in sevs if s), key=lambda s: order.get(s, 0), default="OK")

def atmost(sev, cap):
    """Clamp a severity so it is never worse than `cap` (cap=None -> unchanged). Only lowers."""
    if not cap:
        return sev
    order = {"OK": 0, "UNKNOWN": 1, "WARN": 2, "CRIT": 3}
    return cap if order.get(sev, 0) > order.get(cap, 0) else sev

# Built-in thresholds so a minimal targets.yaml (no `defaults:` block, e.g. a fresh vault) still
# works. A user's `defaults:` overrides these key-by-key.
DEFAULT_THRESHOLDS = {
    "repl_warn_h": 28, "repl_crit_h": 50,
    "cap_warn_pct": 85, "cap_crit_pct": 92,
    "scrub_warn_d": 40, "scrub_crit_d": 70,
    "resilver_warn_h": 48,
    "fresh_warn_h": 28, "fresh_crit_h": 50,
}

def th(t, defaults, key):
    return t.get(key, defaults.get(key))

_WHOAMI = None
def _whoami():
    """(user, [groups]) for the agent process, cached. Used to read zfs delegation for THIS user."""
    global _WHOAMI
    if _WHOAMI is None:
        try:
            import getpass; u = getpass.getuser()
        except Exception:
            u = os.environ.get("USER") or ""
        rc, out, _ = run(["id", "-Gn"])
        _WHOAMI = (u, out.split() if rc == 0 else [])
    return _WHOAMI

_ZALLOW = {}            # dataset -> (ts, `zfs allow` output); short cache, the per-cycle check reads it
ZALLOW_TTL = 300

def _zfs_allow_out(ds):
    hit = _ZALLOW.get(ds)
    if hit and time.time() - hit[0] < ZALLOW_TTL:
        return hit[1]
    rc, out, _ = run(["zfs", "allow", ds])
    out = out if rc == 0 else None
    _ZALLOW[ds] = (time.time(), out)
    return out

def zfs_allowed(ds, user, groups=()):
    """Set of permissions `user` (directly, via a group, or everyone) holds on `ds` through `zfs allow`,
    including ones inherited from ancestors (zfs allow lists those too). Empty on any doubt."""
    out = _zfs_allow_out(ds)
    if out is None:
        return set()
    gset, have = set(groups), set()
    for raw in out.splitlines():
        toks = raw.strip().split()
        if len(toks) >= 3 and ((toks[0] == "user" and toks[1] == user) or (toks[0] == "group" and toks[1] in gset)):
            have.update(toks[2].split(","))
        elif len(toks) >= 2 and toks[0] == "everyone":
            have.update(toks[1].split(","))
    return have

def zfs_delegated(ds, perm, user, groups=()):
    """True if `user` (or a group they're in, or everyone) holds `perm` on `ds` via `zfs allow` -
    i.e. the user-mode agent can run that zfs verb WITHOUT sudo. Best-effort; False on any doubt."""
    return perm in zfs_allowed(ds, user, groups)

def zfs_perm_needs(t, local_pools):
    """The `zfs allow` grants ONE target needs on this host: [(dataset, essential, extra, why, required)].
    essential = without it the action fails; extra = granted alongside by zfs-perms.py --apply but not
    alerted on (hold, mountpoint). required=False only for the optional Snapshot-button grant. Send-side
    grants go on the dataset (covers its children); receive grants on the destination POOL, since
    receiving a dataset that doesn't exist yet needs `create` on its parent. Datasets on pools that
    aren't on this host are skipped (another agent's job). Shared by zfs-perms.py and the agent's
    per-cycle check, so the two can never disagree."""
    out = []
    typ, name, src, dst = t.get("type"), t.get("name", "?"), t.get("source"), t.get("dest")
    def add(ds, ess, extra, why, req=True):
        if ds and ds.split("/")[0] in local_pools:
            out.append((ds, tuple(ess), tuple(extra), why, req))
    recv = (("create", "mount", "receive"), ("mountpoint",))
    if typ == "zfs-local" and src:
        if t.get("source_agent"):
            # a replica: receive only. No Snapshot grant - a local snapshot on the receiving side
            # makes the next incremental pull fail ("destination has been modified").
            add(src.split("/")[0], *recv, f"{name}: receives replicas from '{t['source_agent']}'")
        else:
            add(src, ("snapshot",), (), f"{name}: Snapshot button", req=False)
    elif typ == "zfs-repl" and src and dst:
        if t.get("dest_agent"):   # the vault pulls with --no-sync-snap: only send is essential here
            add(src, ("send",), ("snapshot", "hold"), f"{name}: '{t['dest_agent']}' pulls it from here")
        else:
            add(src, ("snapshot", "send"), ("hold",), f"{name}: Replicate (send side)")
            add(dst.split("/")[0], *recv, f"{name}: Replicate (receive side, {dst})")
    return out

def perm_gaps(t, local_pools, user, groups):
    """[(dataset, missing_essential, why)] for this target's REQUIRED grants."""
    gaps = []
    for ds, ess, _, why, req in zfs_perm_needs(t, local_pools):
        if req:
            miss = [p for p in ess if p not in zfs_allowed(ds, user, groups)]
            if miss:
                gaps.append((ds, miss, why))
    return gaps

def _annotate_perm_gaps(st, t, pools):
    """Per-cycle: WARN a ZFS card whose agent user lacks a delegation its replication needs, with the
    fix. Skipped for root (needs no delegation)."""
    if os.geteuid() == 0:
        return
    user, groups = _whoami()
    gaps = perm_gaps(t, set(pools or {}), user, groups)
    if not gaps:
        return
    try:
        d = json.loads(st.get("detail_json") or "{}")
    except (ValueError, TypeError):
        d = {}
    rs = d.setdefault("reasons", [])
    for ds, miss, why in gaps:
        rs.append(f"ZFS permission missing: '{user}' lacks {','.join(miss)} on {ds} "
                  f"({why.split(': ', 1)[-1]}). Fix: run phase1/zfs-perms.py --apply on this host")
    d["perm_missing"] = [{"dataset": ds, "perms": miss} for ds, miss, _ in gaps]
    st["severity"] = worst(st.get("severity") or "OK", "WARN")
    st["detail_json"] = json.dumps(d)

def can_sudo(cmd_path):
    """True if the agent user may run cmd_path as root with NO password (a provisioned NOPASSWD rule).
    `sudo -n -l` only QUERIES the policy - it never runs the command, and -n never prompts."""
    rc, _, _ = run(["sudo", "-n", "-l", cmd_path])
    return rc == 0

def adapter_zfs_local(t, defaults, scrub_cad, now, pools):
    ds = t["source"]; pool = ds.split("/")[0]
    st = dict(severity="OK", detail_json=None, last_error=None)
    reasons = []
    scrub_info = {}
    acceptable = False
    # pool health/capacity (only when the target IS a pool root)
    if ds == pool and pool in pools:
        p = pools[pool]
        st["pool_health"] = p["health"]; st["pool_cap_pct"] = p["cap"]
        if p["health"] != "ONLINE":
            st["severity"] = worst(st["severity"], "CRIT"); reasons.append(f"health={p['health']}")
        cw, cc = th(t, defaults, "cap_warn_pct"), th(t, defaults, "cap_crit_pct")
        if p["cap"] >= cc:
            st["severity"] = worst(st["severity"], "CRIT"); reasons.append(f"cap {p['cap']}%>={cc}")
        elif p["cap"] >= cw:
            st["severity"] = worst(st["severity"], "WARN"); reasons.append(f"cap {p['cap']}%>={cw}")
        # resilver + per-vdev errors (catches the flaky-link/transient-drop class that ZFS self-heals)
        det = zpool_status_detail(pool)
        st["last_resilver_ts"] = det.get("resilver_ts")
        if det["resilver"] == "in_progress":
            st["severity"] = worst(st["severity"], "CRIT"); reasons.append("resilver IN PROGRESS")
        elif det["resilver_ts"]:
            rwh = th(t, defaults, "resilver_warn_h") * 3600
            age = now - det["resilver_ts"]
            if age < rwh:
                st["severity"] = worst(st["severity"], "WARN")
                reasons.append(f"resilvered {age // 3600}h ago (investigate a dropped/flaky disk)")
        if det["bad_vdevs"]:
            st["severity"] = worst(st["severity"], "CRIT")
            reasons.append("vdev not ONLINE: " + ", ".join(f"{n}={s}" for n, s in det["bad_vdevs"]))
        base = pool_baseline(pool); bvd = base.get("vdevs") or {}
        rebased = _scan_known_blocks(pool, base, now)
        explained = _rise_explained(base)
        # live scrub progress (%, ETA) + bottom-line data-error state, for the pool card + Scrub button
        scrub_info = zpool_scrub_progress(pool)
        scrubbing = scrub_info.get("state") == "in_progress"
        accepted, reread = [], False
        over = []
        for n, r, w, c in det["err_vdevs"]:
            cur = [_zcount(r), _zcount(w), _zcount(c)]
            ok = n in bvd and not _vdev_over(cur, bvd[n])
            bv = bvd.get(n) or [0, 0, 0]      # a disk missing from the baseline had zero counts
            if not ok and explained and None not in cur and cur[0] <= bv[0] and cur[1] <= bv[1]:
                ok = reread = True            # only checksums rose, from a known block: no alert
            if ok:
                accepted.append(f"{n}(r{r}/w{w}/c{c})")
                if cur != bvd.get(n):
                    bvd[n] = cur; rebased = True
            else:
                over.append((n, r, w, c))
        for n in [n for n in bvd if n not in {e[0] for e in det["err_vdevs"]}]:
            del bvd[n]; rebased = True            # counters back to 0 (clear/reboot): ratchet down
        if over:
            st["severity"] = worst(st["severity"], "CRIT")
            reasons.append("vdev I/O errors: " + ", ".join(f"{n}(r{r}/w{w}/c{c})" for n, r, w, c in over))
        # scrub age
        # a per-pool entry may set only one of the two; the other keeps its default
        cad = {"warn_d": defaults["scrub_warn_d"], "crit_d": defaults["scrub_crit_d"],
               **(scrub_cad.get(pool) or {})}
        line, sepoch = zpool_scrub_ts(pool)
        st["last_scrub_ts"] = sepoch
        if line == "never":
            st["severity"] = worst(st["severity"], "WARN"); reasons.append("never scrubbed")
        elif sepoch:
            age_d = (now - sepoch) // DAY
            if age_d >= cad["crit_d"]:
                st["severity"] = worst(st["severity"], "CRIT"); reasons.append(f"scrub {age_d}d>={cad['crit_d']}")
            elif age_d >= cad["warn_d"]:
                st["severity"] = worst(st["severity"], "WARN"); reasons.append(f"scrub {age_d}d>={cad['warn_d']}")
        errline = scrub_info.get("errors")
        nde = _data_error_count(errline)
        if explained and nde is not None and nde > (base.get("data_errors") or 0):
            base["data_errors"] = nde; rebased = reread = True
        if nde is None or nde > (base.get("data_errors") or 0):
            st["severity"] = worst(st["severity"], "CRIT"); reasons.append("data errors: " + errline)
        elif nde:
            accepted.append(f"{nde} data error(s)")
        if base and nde is not None and nde < (base.get("data_errors") or 0):
            base["data_errors"] = nde; rebased = True
        nse = scrub_info.get("scrub_errors") or 0
        if explained and nse > (base.get("scrub_errors") or 0):
            base["scrub_errors"] = nse; rebased = reread = True
        if nse > (base.get("scrub_errors") or 0):
            st["severity"] = worst(st["severity"], "CRIT")
            reasons.append(f"last scrub found {nse} error(s)"
                           + (f" (accepted baseline {base['scrub_errors']})" if base.get("scrub_errors") else ""))
        elif nse:
            accepted.append(f"{nse} scrub error(s)")
        if base and nse < (base.get("scrub_errors") or 0) and not scrubbing:
            base["scrub_errors"] = nse; rebased = True     # mid-scrub the count isn't shown, not 0
        if base.get("unexplained"):
            st["severity"] = worst(st["severity"], "CRIT")
            reasons.append(f"errors in {len(base['unexplained'])} block(s) besides the accepted bad block(s)")
        elif base.get("known"):
            nb = len([k for k in base["known"] if k.startswith("off:")])
            accepted.append(f"{nb} known bad block(s)" + (", re-read again" if reread else ""))
        if not det["err_vdevs"] and not nse and not nde and base.get("unexplained"):
            base["unexplained"] = []; rebased = True       # counts cleared: start the watch over
        if (reread or explained) and not scrubbing:
            # the hit is used up once counts settle; a running scrub's hit still covers its finish
            base["counts_ts"] = int(now); rebased = True
        if base and rebased:
            base["vdevs"] = bvd; pool_write_baseline(pool, base)
        if accepted:
            scrub_info["accepted"] = {"items": accepted, "ts": base.get("accepted_ts"), "note": base.get("note")}
        ef = pool_error_files(pool, now, bool(nde) or bool(nse))
        if ef:
            scrub_info["error_files"] = ef
        # something a human could accept as the new baseline (any error count above it)
        acceptable = bool(over) or (nde is not None and nde > (base.get("data_errors") or 0)) \
            or nse > (base.get("scrub_errors") or 0) or bool(base.get("unexplained"))
    # A pool root that sanoid leaves alone (use_template=ignore / process_children_only) is only a
    # container for its child datasets: report pool health and nothing about the root dataset itself
    # (no freshness, no snapshot/recovery actions, no "sanoid monitor=no" note on every alert).
    pool_only = ds == pool and pool in pools and bool(t.get("fresh_suppress"))
    # dataset props + snapshot freshness
    pr = zfs_props(ds, ["usedbysnapshots", "compressratio", "keystatus", "logicalreferenced", "used"])
    st["usedbysnapshots"] = int(pr["usedbysnapshots"]) if pr.get("usedbysnapshots", "").isdigit() else None
    st["logical_size"] = int(pr["logicalreferenced"]) if pr.get("logicalreferenced", "").lstrip("-").isdigit() else None
    st["physical_size"] = int(pr["used"]) if pr.get("used", "").lstrip("-").isdigit() else None
    try:
        st["compressratio"] = float(pr.get("compressratio", "").rstrip("x"))
    except ValueError:
        pass
    st["key_status"] = pr.get("keystatus")
    snaps = [] if pool_only else zfs_snapshots(ds)
    age = newest_age(snaps, now)
    st["snap_age_src_s"] = age
    if pool_only:
        pass
    elif t.get("fresh_suppress"):
        # sanoid doesn't monitor this dataset's freshness (use_template=ignore / process_children_only),
        # so a stale/absent snapshot here is expected, not an alarm - note the policy, skip the verdict.
        reasons.append(t.get("fresh_reason", "snapshot freshness not monitored by sanoid policy"))
    elif age is not None:
        fw, fc = th(t, defaults, "fresh_warn_h") * 3600, th(t, defaults, "fresh_crit_h") * 3600
        if age >= fc:
            st["severity"] = worst(st["severity"], "CRIT"); reasons.append(f"newest snap {age//3600}h old")
        elif age >= fw:
            st["severity"] = worst(st["severity"], "WARN"); reasons.append(f"newest snap {age//3600}h old")
    elif t.get("note", "").find("not in sanoid") >= 0 or ds != pool:
        # a dataset with no snapshots at all is worth noting (coverage signal)
        reasons.append("no snapshots")
    # Per-target action capabilities so the UI only offers actions this agent can actually perform
    # (snapshot needs zfs delegation; scrub needs a pool root + the provisioned sudo wrapper).
    user, groups = _whoami()
    wrapper = os.environ.get("CAIRN_ZPOOL_WRAPPER", "/opt/cairn/phase1/zpool-scrub.sh")
    _mp, _mperr = _mountpoint(ds)      # file-level recovery (Deleted/Versions/Restore) needs a real mount
    root = os.geteuid() == 0           # root needs neither `zfs allow` nor sudo (zfs allow never lists it)
    caps = {"snapshot": (not pool_only) and (root or zfs_delegated(ds, "snapshot", user, groups)),
            "scrub": (ds == pool) and (root or can_sudo(wrapper)),
            "recoverable": (not pool_only) and _mperr is None,   # e.g. an unmounted pool can't be browsed
            "accept_errors": ds == pool and pool in pools and acceptable}
    _det = dict(reasons=reasons, snap_count=len(snaps), scrub=scrub_info, caps=caps)
    if pool_only:
        _det["pool_only"] = True
    if t.get("fresh_src"):          # transparency: where the freshness thresholds came from (sanoid:<type>)
        _det["fresh_src"] = t["fresh_src"]
    st["detail_json"] = json.dumps(_det)
    return [st]

def adapter_zfs_repl(t, defaults, now, pools):
    src, dst = t["source"], t["dest"]
    st = dict(severity="OK", last_error=None)
    ssnaps = zfs_snapshots(src); dsnaps = zfs_snapshots(dst)
    st["snap_age_src_s"] = newest_age(ssnaps, now)
    st["snap_age_dst_s"] = newest_age(dsnaps, now)
    si = dataset_size_info(src)   # source dataset size for the pair card (plan what fits an external)
    st["logical_size"] = si.get("src_bytes"); st["physical_size"] = si.get("src_used")
    reasons = []
    if not ssnaps or not dsnaps:
        dpool = (dst or "").split("/")[0]
        if dpool and dpool not in pools:           # dest pool absent locally: on another host or gone
            # DECLARED pair (dest_agent set): this is the healthy SENDING half of a home->vault pair.
            # The receiver verifies delivery, so instead of a contradictory UNKNOWN we report home's own
            # SOURCE-snapshot freshness (a real local signal) and flag the pair. The dashboard renders it
            # as "paired -> <agent>", and pairing() still takes the pair's severity from the vault half.
            da = t.get("dest_agent")
            if da:
                age = st["snap_age_src_s"]          # newest_age(ssnaps) set above
                rs = [f"paired → {da}: sends to {dst}, verified on '{da}'"]
                if t.get("fresh_suppress"):         # sanoid doesn't monitor source freshness -> paired OK
                    st["severity"] = "OK"; rs.append(t.get("fresh_reason", "source freshness not monitored by sanoid policy"))
                elif age is None:
                    st["severity"] = "WARN"; rs.append("source has NO snapshots")
                else:
                    fw = th(t, defaults, "fresh_warn_h") * 3600
                    fc = th(t, defaults, "fresh_crit_h") * 3600
                    if age >= fc:
                        st["severity"] = "CRIT"; rs.append(f"source snapshot {age//3600}h old")
                    elif age >= fw:
                        st["severity"] = "WARN"; rs.append(f"source snapshot {age//3600}h old")
                    else:
                        st["severity"] = "OK"
                # The vault pulls this pair, so home's own syncoid (Replicate/no-snap) has nothing local
                # to send to: only Snapshot applies, and only with `zfs allow snapshot` on the source.
                user, groups = _whoami()
                _pd = dict(reasons=rs, paired=da, dst_on_agent=da, src_n=len(ssnaps),
                           caps={"snapshot": os.geteuid() == 0 or zfs_delegated(src, "snapshot", user, groups),
                                 "sync": False})
                if t.get("fresh_src"):
                    _pd["fresh_src"] = t["fresh_src"]
                st["detail_json"] = json.dumps(_pd)
                return [st]
            reason = f"dest '{dst}' not on this host"
        elif not dsnaps:
            reason = "dest has no snapshots (replication never ran?)"
        else:
            reason = "src has no snapshots"
        st["severity"] = "UNKNOWN"; st["last_error"] = reason
        st["detail_json"] = json.dumps(dict(reasons=[reason], src_n=len(ssnaps), dst_n=len(dsnaps)))
        return [st]
    dguids = {g for _, g, _ in dsnaps}
    common = [(n, g, c) for (n, g, c) in ssnaps if g in dguids]
    if not common:
        st["severity"] = "CRIT"; st["last_error"] = "no common snapshot (never replicated / diverged)"
        st["detail_json"] = json.dumps(dict(reasons=["no common snapshot"]))
        return [st]
    newest_common = max(common, key=lambda x: x[2])
    lag = now - newest_common[2]
    st["repl_lag_s"] = lag
    rw, rc = th(t, defaults, "repl_warn_h") * 3600, th(t, defaults, "repl_crit_h") * 3600
    if lag >= rc:
        st["severity"] = worst(st["severity"], "CRIT"); reasons.append(f"repl lag {lag//3600}h>={rc//3600}")
    elif lag >= rw:
        st["severity"] = worst(st["severity"], "WARN"); reasons.append(f"repl lag {lag//3600}h>={rw//3600}")
    # encrypted-vault key check: dest must stay 'unavailable' for zero-knowledge targets
    if t.get("encrypted"):
        ks = zfs_props(dst, ["keystatus"]).get("keystatus")
        st["key_status"] = ks
        exp = t.get("vault_keystatus_expected", "unavailable")
        if ks and ks != exp:
            st["severity"] = worst(st["severity"], "CRIT")
            reasons.append(f"dest keystatus={ks} (expected {exp}!)")
    st["detail_json"] = json.dumps(dict(reasons=reasons, common_snap=newest_common[0]))
    return [st]

def adapter_borg(t, defaults, now):
    repo = t["source"]
    st = dict(severity="UNKNOWN", last_error=None)
    if not os.path.isdir(repo):
        st["last_error"] = f"repo path not found: {repo}"; return [st]
    if os.path.exists(os.path.join(repo, "lock.exclusive")):
        st["lock_state"] = "locked"
    env = {}
    pe = t.get("passphrase_env")
    if pe and os.environ.get(pe):
        env["BORG_PASSPHRASE"] = os.environ[pe]
    env["BORG_RELOCATED_REPO_ACCESS_IS_OK"] = "yes"
    # borg 1.4 refuses non-interactive access to an unknown *unencrypted* repo; allow it.
    env["BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK"] = "yes"
    # keep borg's cache/security dirs on a writable path (repos are often mounted read-only).
    env["BORG_BASE_DIR"] = os.environ.get("BORG_BASE_DIR", "/tmp/borg-base")
    env["BORG_CACHE_DIR"] = os.environ.get("BORG_CACHE_DIR", "/tmp/borg-cache")
    rc, out, err = run(["borg", "info", "--json", "--bypass-lock", repo], timeout=120, env=env)
    if rc != 0:
        lines = [l.strip() for l in (err or out).splitlines() if l.strip()]
        keys = ("Permission denied", "does not exist", "passphrase", "not a valid repository",
                "acquire the lock", "No such file")
        msg = next((l for l in lines if any(k in l for k in keys)), lines[-1] if lines else f"rc={rc}")
        st["last_error"] = (("borg segments unreadable by the agent user - nightly root borg wrote them "
                             "root-only; run grant-access.sh (adds --umask 0027), see AGENT.md")
                            if "Permission denied" in msg else msg)[:170]
        # unreadable/needs-passphrase -> stays UNKNOWN (resolves once the 'backup' group can read)
        return [st]
    try:
        info = json.loads(out)
        cache = info.get("cache", {}).get("stats", {})
        st["logical_size"] = cache.get("total_size")
        st["physical_size"] = cache.get("unique_csize") or cache.get("total_unique_chunks")
        tot, uniq = cache.get("total_size"), cache.get("unique_csize")
        if tot and uniq:
            st["dedup_ratio"] = round(tot / uniq, 2)
        enc = info.get("encryption", {}).get("mode")
        st.setdefault("detail_json", None)
    except (ValueError, KeyError) as e:
        st["last_error"] = f"parse borg info: {e}"; return [st]
    rc2, out2, _ = run(["borg", "list", "--json", "--bypass-lock", "--last", "1", repo], timeout=120, env=env)
    last_ts = None; count = None
    if rc2 == 0:
        try:
            lst = json.loads(out2)
            archives = lst.get("archives", [])
            if archives:
                # borg 'start' like 2026-09-08T01:00:00.000000
                ts = archives[-1].get("start")
                rc3, ep, _ = run(["date", "-d", ts, "+%s"]) if ts else (1, "", "")
                if rc3 == 0:
                    last_ts = int(ep.strip())
        except (ValueError, KeyError):
            pass
    # full archive count
    rc4, out4, _ = run(["borg", "list", "--json", "--bypass-lock", repo], timeout=180, env=env)
    if rc4 == 0:
        try:
            count = len(json.loads(out4).get("archives", []))
        except ValueError:
            pass
    st["archive_count"] = count
    st["last_run_ts"] = last_ts
    st["severity"] = "OK"
    reasons = []
    if last_ts:
        age = now - last_ts
        fw, fc = th(t, defaults, "fresh_warn_h") * 3600, th(t, defaults, "fresh_crit_h") * 3600
        if age >= fc:
            st["severity"] = worst(st["severity"], "CRIT"); reasons.append(f"last archive {age//3600}h old")
        elif age >= fw:
            st["severity"] = worst(st["severity"], "WARN"); reasons.append(f"last archive {age//3600}h old")
    else:
        st["severity"] = "WARN"; reasons.append("no archives / can't read last archive time")
    if st.get("lock_state") == "locked":
        st["severity"] = worst(st["severity"], "WARN"); reasons.append("stale lock.exclusive")
    st["detail_json"] = json.dumps(dict(reasons=reasons, encryption=enc if 'enc' in dir() else None))
    return [st]

def _have(cmd):
    """True if `cmd` is an executable on PATH."""
    return shutil.which(cmd) is not None

def _epoch(s):
    """Parse a date string to unix epoch via `date -d` (handles ISO + snapper's 'YYYY-MM-DD HH:MM:SS')."""
    if not s:
        return None
    rc, ep, _ = run(["date", "-d", s, "+%s"])
    return int(ep.strip()) if rc == 0 and ep.strip().isdigit() else None

def _fresh(st, t, defaults, now, last_ts, noun, cap=None):
    """Shared freshness verdict: OK/WARN/CRIT off the fresh_warn_h/fresh_crit_h thresholds.
    `cap` (e.g. "WARN") clamps the worst severity this can contribute - a stale removable 2nd-leg is
    advisory, never critical."""
    reasons = []
    if last_ts:
        st["last_run_ts"] = last_ts
        age = now - last_ts
        fw, fc = th(t, defaults, "fresh_warn_h") * 3600, th(t, defaults, "fresh_crit_h") * 3600
        sev = "CRIT" if age >= fc else ("WARN" if age >= fw else None)
        if sev:
            st["severity"] = worst(st["severity"], atmost(sev, cap)); reasons.append(f"{noun} {age//3600}h old")
    else:
        st["severity"] = worst(st["severity"], atmost("WARN", cap)); reasons.append(f"no {noun} found")
    return reasons

def _errline(err, out, rc):
    lines = [l.strip() for l in ((err or out) or "").splitlines() if l.strip()]
    return (lines[-1] if lines else f"rc={rc}")[:170]

def adapter_restic(t, defaults, now):
    """restic repo: newest snapshot age (freshness) + snapshot count. Repo in `source`; the password
    comes from `passphrase_env` (env var name) or RESTIC_PASSWORD / `password_file`."""
    repo = t["source"]
    st = dict(severity="UNKNOWN", last_error=None)
    if not _have("restic"):
        st["last_error"] = "restic not installed"; return [st]
    env = {"RESTIC_REPOSITORY": repo}
    pe = t.get("passphrase_env") or "RESTIC_PASSWORD"
    if os.environ.get(pe):
        env["RESTIC_PASSWORD"] = os.environ[pe]
    if t.get("password_file"):
        env["RESTIC_PASSWORD_FILE"] = t["password_file"]
    rc, out, err = run(["restic", "snapshots", "--json", "--no-lock"], timeout=180, env=env)
    if rc != 0:
        st["last_error"] = _errline(err, out, rc)   # unreadable / locked / bad password -> UNKNOWN
        return [st]
    try:
        snaps = json.loads(out or "[]")
    except ValueError as e:
        st["last_error"] = f"parse restic snapshots: {e}"; return [st]
    last_ts = _epoch(snaps[-1].get("time")) if snaps else None
    st["archive_count"] = len(snaps)
    st["severity"] = "OK"
    reasons = _fresh(st, t, defaults, now, last_ts, "last snapshot")
    st["detail_json"] = json.dumps(dict(reasons=reasons, tool="restic"))
    return [st]

def adapter_rclone(t, defaults, now):
    """rclone remote: confirm the remote is configured + reachable; optional freshness from a `marker`
    file the sync job touches (rclone keeps no backup-time state of its own). Remote in `source`."""
    remote = t["source"]
    st = dict(severity="UNKNOWN", last_error=None)
    if not _have("rclone"):
        st["last_error"] = "rclone not installed"; return [st]
    rc, out, err = run(["rclone", "lsjson", "--max-depth", "0", remote], timeout=90)
    if rc != 0:
        st["severity"] = "CRIT"; st["last_error"] = f"remote unreachable: {_errline(err, out, rc)}"
        st["detail_json"] = json.dumps(dict(reasons=["remote unreachable"], tool="rclone")); return [st]
    st["severity"] = "OK"
    marker = t.get("marker")
    if marker and os.path.exists(marker):
        reasons = _fresh(st, t, defaults, now, int(os.path.getmtime(marker)), "last sync")
    elif marker:
        st["severity"] = "WARN"; reasons = ["sync marker missing"]
    else:
        reasons = ["remote reachable (no freshness marker configured)"]
    st["detail_json"] = json.dumps(dict(reasons=reasons, tool="rclone"))
    return [st]

# ---------------- removable 2nd-leg (an external drive as the 3-2-1 "2nd media") ----------------
# Monitoring is READ-ONLY and needs NO privilege: it reads /dev/disk/by-* symlinks and the mount
# table only. Backups run on demand via the 'backup-now' action (rsync incremental); absence of the
# drive is a NEUTRAL state, never CRIT (an unplugged 2nd-leg is expected).
def _cairn_state_dir():
    d = os.environ.get("CAIRN_STATE_DIR") or os.path.expanduser("~/.local/state/cairn")
    try:
        os.makedirs(d, exist_ok=True)
    except OSError:
        pass
    return d

def _removable_state_path(t):
    slug = re.sub(r"[^A-Za-z0-9_.-]", "_", str(t.get("name", "x")))
    return os.path.join(_cairn_state_dir(), f"removable-{slug}.json")

def removable_state(t):
    try:
        with open(_removable_state_path(t)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}

def removable_write_state(t, **kw):
    s = removable_state(t); s.update(kw)
    _write_state(_removable_state_path(t), s)

def name_error(name, shell=False):
    """Why a NEW target name is not acceptable, or None: quotes and control characters (line breaks
    included) end up in HTML, mail headers and commands, and no name needs them. shell=True also refuses
    what a shell gives a meaning, for a dataset name typed into a link. Callers let a name that is
    already stored through: refusing one would quietly stop watching it."""
    name = str(name)
    if any(ord(c) < 32 or 127 <= ord(c) < 160 or c in "\u2028\u2029" for c in name):
        return "the name has a control character"
    if any(c in "\"'`" for c in name):
        return "the name has a quote in it"
    if shell and any(c in "$\\;|&<>" for c in name):
        return "the name has a shell character in it ($ \\ ; | & < >)"
    return None

def subpath_error(sub):
    """Why a link's folder (a drive-relative path that arrives over the API) is not acceptable, or
    None. Pure text check, shared by the API (which has no drive to look at): no absolute path, no
    `..` segment, no control characters. The agent ALSO resolves the real path (removable_confine):
    this check alone can't see a symlink on the drive."""
    sub = str(sub or "")
    if any(ord(c) < 32 or ord(c) == 127 for c in sub):
        return "folder name has a control character"
    if sub.startswith("/"):
        return "folder must be a path on the drive, not an absolute path"
    if ".." in sub.split("/"):
        return "folder can't contain '..'"
    return None

def removable_confine(mount, sub):
    """Resolve <mount>/<sub> and make sure it is still on the drive. dest_subpath is the one value
    from the wire that becomes a path (rsync --delete writes into it), so it is resolved here, on
    the agent, symlinks included, and anything that lands outside the mount is refused.
    Returns (path, None) or (None, why)."""
    if not mount:
        return None, "no mount"
    sub = str(sub or "").strip("/")
    if not sub:
        return mount, None
    if "\0" in sub:
        return None, f"folder {sub!r} escapes the drive"
    path = os.path.join(mount, sub)
    root = os.path.realpath(mount); real = os.path.realpath(path)
    if real != root and not real.startswith(root.rstrip(os.sep) + os.sep):
        return None, f"folder '{sub}' escapes the drive ({mount})"
    return path, None

def _removable_dest(t):
    """Absolute path the backup writes INTO: <mount>/<dest_subpath>. None when there is no mount or
    the folder would leave the drive (removable_confine)."""
    return removable_confine(t.get("mount"), t.get("dest_subpath"))[0]

def _removable_log_path(t):
    """Persistent rsync log for this removable target - appended each real run so a backup can be
    inspected at any time (long after the intent output scrolled off). Lives off the drive so it
    survives the drive being unplugged."""
    slug = re.sub(r"[^A-Za-z0-9_.-]", "_", str(t.get("name", "x")))
    return os.path.join(_cairn_state_dir(), f"removable-{slug}.rsync.log")

RSYNC_LOG_MAX = 10_000_000      # bytes; about 100,000 copied files

def rotate_removable_log(t):
    """Before a backup starts: set a drive's rsync log aside as `.1` once it is over RSYNC_LOG_MAX, replacing
    the one before it. Never stops a backup."""
    p = _removable_log_path(t)
    try:
        if os.path.getsize(p) > RSYNC_LOG_MAX:
            os.replace(p, p + ".1")
    except OSError:
        pass

def removable_probe(t):
    """Locate the drive by a STABLE id (fs UUID or /dev/disk/by-id, never /dev/sdX) and read its mount.
    Returns dict(attached, mounted, ro, mount, dev). No root needed."""
    uuid = t.get("uuid"); byid = t.get("by_id"); dev = None
    if uuid and os.path.exists(f"/dev/disk/by-uuid/{uuid}"):
        dev = os.path.realpath(f"/dev/disk/by-uuid/{uuid}")
    elif byid and os.path.exists(f"/dev/disk/by-id/{byid}"):
        dev = os.path.realpath(f"/dev/disk/by-id/{byid}")
    mount = t.get("mount"); mounted = False; ro = False
    if mount:
        # An x-systemd.automount (autofs) placeholder sits on the mountpoint even with the drive
        # unplugged. It isn't the drive: count only a real filesystem there. Treating autofs as mounted
        # made the last-backup glob walk into it, which asks systemd to mount the absent device and
        # blocks ~90s (its device timeout) on every collection cycle.
        rc, out, _ = run(["findmnt", "-nr", "-o", "FSTYPE,OPTIONS", "-M", mount])
        real = [ln.split() for ln in out.splitlines() if ln.split() and ln.split()[0] != "autofs"] if rc == 0 else []
        if real:
            mounted = True
            opts = real[-1][-1] if len(real[-1]) > 1 else ""
            ro = "ro" in opts.split(",")
    return dict(attached=dev is not None, mounted=mounted, ro=ro, mount=mount, dev=dev)

def _removable_last_backup(t, pr):
    """Authoritative last-backup epoch = the FRESHEST on-drive stamp when present+mounted, else host-side
    state. A link-driven drive (no target-level dest_subpath) writes one `.cairn-lastbackup` per dataset
    under cairn/<host>/<slug>/, so the drive's 'last backup' is the newest of those - NOT the (absent)
    stamp at the drive root, which is why a freshly-backed-up drive used to read 'no last backup found'.
    Only THIS host's folder counts: a drive used on two hosts holds the other one's stamps too, and those
    say nothing about this host's files. The same goes for cairn/<slug>, which doesn't name its host."""
    if pr["mounted"] and pr["mount"]:
        import glob
        cands = []
        dest = _removable_dest(t)
        if dest:
            cands.append(os.path.join(dest, ".cairn-lastbackup"))          # single-source / target-level
        mine = os.path.dirname(cairn_subpath("x", socket.gethostname().split(".")[0]))   # cairn/<this host>
        cands += glob.glob(os.path.join(glob.escape(os.path.join(pr["mount"], mine)), "*", LASTBACKUP_MARKER))
        stamps = []
        for c in cands:
            try:
                with open(c) as f:
                    stamps.append(int(f.read().strip()))
            except (OSError, ValueError):
                pass
        if stamps:
            # A linked folder outside cairn/<host>/ isn't in the list above; the agent noted its date on the host
            # when the backup ended, so an older stamp from another dataset must not replace it.
            last = max(stamps + [int(removable_state(t).get("last_backup_ts") or 0)])
            if removable_state(t).get("last_backup_ts") != last:
                removable_write_state(t, last_backup_ts=last)   # remembered for when the drive is unplugged
            return last
    return removable_state(t).get("last_backup_ts")

def spawn_detached(script, out_path, done_path):
    """Run a shell SCRIPT fully detached so it does NOT block the agent's loop AND SURVIVES a restart of
    the agent service. Combined output -> out_path; the script's exit code lands in done_path when it
    finishes (the presence of done_path = 'job complete'). Returns a truthy handle (transient unit name
    or child pid), or None if it couldn't spawn.

    WHY a transient systemd --user unit, not just setsid: setsid gives a new session/PGID but does NOT
    move the process out of cairn-agent.service's cgroup, and the unit's default KillMode=control-group
    kills the WHOLE cgroup on stop/restart - so every agent update/restart would kill an in-flight
    backup. `systemd-run --user` puts the job in its OWN transient cgroup, independent of the agent's, so
    it keeps running across restarts. setsid stays as a fallback for hosts without a usable user bus."""
    sp = out_path + ".sh"
    try:
        with open(sp, "w") as f:
            f.write("#!/bin/sh\n" + script + "\n")
        os.chmod(sp, 0o700)
    except OSError:
        return None
    wrap = (f"sh {shlex.quote(sp)} > {shlex.quote(out_path)} 2>&1; "
            f"echo $? > {shlex.quote(done_path)}")
    if shutil.which("systemd-run"):
        unit = "cairn-job-" + re.sub(r"[^A-Za-z0-9_.-]", "_", os.path.basename(out_path).rsplit(".", 1)[0])
        try:
            subprocess.run(["systemd-run", "--user", "--collect", "--quiet", f"--unit={unit}",
                            "/bin/sh", "-c", wrap], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=True, timeout=30)
            return unit   # transient unit lives in its own cgroup -> survives an agent restart
        except (subprocess.SubprocessError, OSError):
            pass          # no usable user bus (e.g. CI) -> fall back to setsid
    try:
        p = subprocess.Popen(["setsid", "sh", "-c", wrap], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        return p.pid
    except OSError:
        return None

# rsync --info=progress2 whole-transfer line, e.g.  "  1.23G  45%   12.34MB/s    0:12:34"
# (with -h the byte + rate columns are human-formatted). progress2 rewrites one line via \r, so the
# LAST match in a chunk of output is the freshest sample.
_RSYNC_PROG_RE = re.compile(
    r'([\d.,]+[kKMGTP]?)\s+(\d+)%\s+([\d.,]+[kKMGTP]?B/s)\s+(\d+:\d{2}:\d{2})')

def parse_rsync_progress(text):
    """Return the newest rsync --info=progress2 sample as {bytes,pct,rate,eta}, or None. Splitting on \\r
    isn't needed - finditer scans the whole chunk and we keep the last match (the current progress)."""
    m = None
    for m in _RSYNC_PROG_RE.finditer(text or ""):
        pass
    if not m:
        return None
    return {"bytes": m.group(1), "pct": int(m.group(2)), "rate": m.group(3), "eta": m.group(4)}

def human_bytes(n):
    """1000-based human size (matches the dashboard's _cap), for result/log messages."""
    n = float(n or 0)
    if n >= 1e12: return f"{n/1e12:.1f} TB"
    if n >= 1e9: return f"{n/1e9:.1f} GB"
    if n >= 1e6: return f"{n/1e6:.0f} MB"
    if n >= 1e3: return f"{n/1e3:.0f} KB"
    return f"{n:.0f} B"

def cairn_subpath(dataset_source, host=None):
    """Where a cairn-managed copy of a dataset lives on a drive: cairn/<host>/<slugged-source>. Every
    cairn-written tree sits under one `cairn/` folder, namespaced by SOURCE HOST (so a drive used on
    two boxes can't collide - cairn/mclife/evo500 vs cairn/other/evo500) then per-dataset (so datasets
    never mix). E.g. host=mclife, source=mcz/mclife/Pics -> cairn/mclife/mcz_mclife_Pics."""
    def _slug(s):
        return re.sub(r"[^A-Za-z0-9._-]+", "_", (s or "").strip("/")).strip("_")
    ds = _slug(dataset_source) or "dataset"
    h = _slug(host)
    return f"cairn/{h}/{ds}" if h else f"cairn/{ds}"

def removable_relocate(mount, from_sub, to_sub):
    """Rename a subtree WITHIN a drive (from_sub -> to_sub) - an intra-filesystem move, so it's an
    instant metadata rename, not a copy. Guards: both paths stay under `mount`, source exists, dest
    does not (never overwrite). Returns (ok, message)."""
    mount = os.path.realpath(mount)
    src = os.path.realpath(os.path.join(mount, (from_sub or "").strip("/")))
    dst = os.path.abspath(os.path.join(mount, (to_sub or "").strip("/")))
    under = lambda p: p == mount or p.startswith(mount + os.sep)
    if not under(src):
        return False, "source escapes the drive"
    if not under(dst):
        return False, "destination escapes the drive"
    if not os.path.isdir(src):
        if from_sub and dst != mount and os.path.isdir(dst):
            # moved by an earlier try whose news never reached the server: let it be recorded now
            return True, f"'{from_sub}' was already moved to '{to_sub}'"
        return False, f"source '{from_sub}' not found on the drive"
    if os.path.exists(dst):
        return False, f"destination '{to_sub}' already exists - not overwriting"
    try:
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        os.rename(src, dst)                     # same filesystem => atomic, no data copy
    except OSError as e:
        return False, f"move failed: {e}"
    # prune the now-empty parent chain left behind (e.g. michlife_backup/ after moving its only child
    # Pics out). os.rmdir only removes an EMPTY dir, so a parent that still holds other things is kept.
    parent = os.path.dirname(src); pruned = 0
    while parent and parent != mount and parent.startswith(mount + os.sep):
        try:
            os.rmdir(parent); pruned += 1
        except OSError:
            break                               # not empty (or can't remove) -> stop climbing
        parent = os.path.dirname(parent)
    return True, (f"moved '{from_sub}' -> '{to_sub}'"
                  + (f" (removed {pruned} empty parent dir(s))" if pruned else ""))

def rsync_census(src, dest, excludes=None, timeout=1800):
    """Dry-run rsync to compare a dataset SOURCE against a drive SUBPATH - the honest diff + fit, with
    NO transfer and NO delete (both -n). dest need not exist (then everything is 'add'). Returns
    (summary, err). summary = counts (add/update/delete/unchanged of `reg_total`), match `pct`,
    `bytes_add` (what a real backup would write), and a few sample itemized lines for a diff view."""
    cmd = ["rsync", "-aHni", "--delete", "--stats", "--dry-run", "--filter=" + PROTECT_MARKER_FILTER]
    for ex in (excludes or []):
        cmd += ["--exclude", str(ex)]
    cmd += ["--", src.rstrip("/") + "/", dest.rstrip("/") + "/"]
    rc, out, err = run(cmd, timeout=timeout)
    if rc not in (0, RSYNC_VANISHED):           # a source file vanished mid-scan; harmless here
        return None, _errline(err, out, rc)

    def num(pat):
        m = re.search(pat, out)
        return int(m.group(1).replace(",", "")) if m else 0
    reg_total = num(r"Number of files:.*?reg:\s*([\d,]+)")
    transferred = num(r"Number of regular files transferred:\s*([\d,]+)")
    created_reg = num(r"Number of created files:.*?reg:\s*([\d,]+)")
    bytes_add = num(r"Total transferred file size:\s*([\d,]+)")
    deletes = len(re.findall(r"(?m)^\*deleting ", out))
    add = min(created_reg, transferred)
    update = max(transferred - add, 0)
    unchanged = max(reg_total - transferred, 0)
    pct = round(unchanged / reg_total, 4) if reg_total else 0.0
    # Aggregate the (up to 100k+) itemized lines by TOP-LEVEL folder, so the diff is a readable "where
    # is the churn" table instead of an unreadable per-file scroll.
    buckets = {}
    for line in out.splitlines():
        if line.startswith("*deleting"):
            p = line[9:].strip("/ \t"); cat = "delete"
        elif len(line) > 12 and line[1] == "f":            # a file entry: YXcstpoguax<space>path
            p = line[12:]; cat = "add" if set(line[2:11]) <= {"+"} else "update"
        else:
            continue
        top = p.split("/", 1)[0] or "(root)"
        b = buckets.setdefault(top, {"add": 0, "update": 0, "delete": 0})
        b[cat] += 1
    by_folder = sorted(({"folder": k, "add": v["add"], "update": v["update"], "delete": v["delete"]}
                        for k, v in buckets.items()),
                       key=lambda x: -(x["add"] + x["update"] + x["delete"]))
    # Full top-level source entry list, INDEPENDENT of the diff. rsync -ni only itemizes files that
    # DIFFER, so a fully-synced dataset (src == dest) yields an empty by_folder and the UI would offer
    # nothing to exclude. Enumerating the source's own top-level entries lets a user exclude ANY folder
    # at will, not just ones that currently churn.
    src_folders = []
    try:
        with os.scandir(src.rstrip("/") or "/") as it:
            src_folders = sorted((e.name for e in it if e.name != LASTBACKUP_MARKER),
                                 key=str.lower)[:500]
    except OSError:
        pass
    return {"pct": pct, "reg_total": reg_total, "transfer": transferred, "add": add,
            "update": update, "delete": deletes, "unchanged": unchanged, "bytes_add": bytes_add,
            "folders_total": len(by_folder), "by_folder": by_folder[:40], "src_folders": src_folders}, None

def _xattr_hashset(root):
    """Set of full-hash b3sig values (hex, F stripped) under a tree, via cached xattrs. Also returns
    how many files carried NO usable sig (untagged)."""
    hs = set(); untagged = 0
    for r, _d, files in os.walk(root):
        for f in files:
            try:
                s = os.getxattr(os.path.join(r, f), "user.b3sig").decode("ascii", "replace")
            except OSError:
                s = None
            if s and s[:1] == "F":
                hs.add(s[1:])
            else:
                untagged += 1
    return hs, untagged

def drive_tagged_fraction(dest, sample=300):
    """Quick probe: of the first `sample` files on the drive, what fraction carry a b3sig xattr? Used to
    auto-pick the content-verify method - xattrs (free) if the drive is tagged, else a full hash."""
    seen = tagged = 0
    for r, _d, files in os.walk(dest):
        for f in files:
            seen += 1
            try:
                if os.getxattr(os.path.join(r, f), "user.b3sig"):
                    tagged += 1
            except OSError:
                pass
            if seen >= sample:
                return tagged / seen
    return (tagged / seen) if seen else 0.0

def _exclude_regex(patterns):
    """One regex for a link's rsync exclude patterns, matched against a path relative to the source (a folder
    ends in "/"), or None. A pattern this can't read excludes nothing: the check then says too much, not
    too little."""
    out = []
    for p in patterns or []:
        p = str(p)
        if p.endswith("/***"):
            p = p[:-3]
        only_dir, anchored = p.endswith("/"), p.startswith("/")
        p = p.strip("/")
        if not p or "[:" in p or p.startswith(("+ ", "- ")):
            continue
        rx = ""; i = 0; wild = any(ch in p for ch in "*?[")
        while i < len(p):
            ch = p[i]; end = p.find("]", i + 2) if ch == "[" else -1
            if p.startswith("**", i):
                rx += ".*"; i += 2; continue
            if ch == "*":
                rx += "[^/]*"
            elif ch == "?":
                rx += "[^/]"
            elif end > 0:
                body = p[i + 1:end]; neg = body[0] in "!^"
                rx += "[" + ("^/" if neg else "") + body[neg:].replace("\\", "\\\\").replace("[", "\\[") + "]"
                i = end
            elif ch == "\\" and wild and i + 1 < len(p):
                i += 1; rx += re.escape(p[i])
            else:
                rx += re.escape(ch)
            i += 1
        rx = ("" if anchored else "(?:.*/)?") + rx + ("/" if only_dir else "/?")
        try:
            re.compile(rx)
        except re.error:
            continue
        out.append(rx)
    return re.compile("|".join(f"(?:{x})" for x in out), re.S) if out else None

def _tree_files(root):
    return (os.path.join(r, f) for r, _d, files in os.walk(root) for f in files)

def _content_coverage(src, drive, drive_files, excludes=None):
    """Is each SOURCE file's content on the drive? `drive` = the full hashes found there, `drive_files` = the
    paths of its files. The rule for a source file WITHOUT a full hash (never tagged, or only edge-signed):
    its content can't be compared, so it counts as missing unless the drive has a file of the same name and
    size, in any folder, and each drive file answers for one source file. Only regular files are held to
    that. The ones the link leaves out of the backup count nowhere, hashed or not. `unsigned_missing` says how many of
    `missing` came from there; `no_src_sig` is every file without a full hash."""
    skip = _exclude_regex(excludes)
    present = missing = no_src_sig = missing_bytes = 0
    unsigned = {}                               # (name, size) -> how many of them the source has
    for r, _d, files in os.walk(src):
        rel = os.path.relpath(r, src); rel = "" if rel == "." else rel + "/"
        out = bool(skip and rel and any(skip.fullmatch(rel[:m.end()]) for m in re.finditer("/", rel)))
        for f in files:
            p = os.path.join(r, f)
            try:
                s = os.getxattr(p, "user.b3sig").decode("ascii", "replace")
            except OSError:
                s = None
            if not s or s[:1] != "F":
                no_src_sig += 1
                if out or f == LASTBACKUP_MARKER or (skip and skip.fullmatch(rel + f)):
                    continue
                try:
                    st = os.lstat(p)
                except OSError:                 # deleted since the folder was listed
                    continue
                if stat.S_ISREG(st.st_mode):
                    unsigned[(f, st.st_size)] = unsigned.get((f, st.st_size), 0) + 1
                continue
            if out or (skip and skip.fullmatch(rel + f)):
                continue                        # left out of the backup: neither present nor missing
            if s[1:] in drive:
                present += 1
            else:
                missing += 1
                try:
                    missing_bytes += os.path.getsize(p)
                except OSError:
                    pass
    if unsigned:
        for p in drive_files:
            try:
                st = os.lstat(p)
            except OSError:
                continue
            k = (os.path.basename(p), st.st_size)
            if stat.S_ISREG(st.st_mode) and unsigned.get(k):
                unsigned[k] -= 1
    unsigned_missing = sum(unsigned.values())
    missing += unsigned_missing
    missing_bytes += sum(size * n for (_f, size), n in unsigned.items())
    total = present + missing
    return {"present": present, "missing": missing, "missing_bytes": missing_bytes, "no_src_sig": no_src_sig,
            "unsigned_missing": unsigned_missing, "pct": round(present / total, 4) if total else 0.0,
            "clean": missing == 0 and present > 0}

def xattr_verify(src, dest, excludes=None):
    """Tier-2 CONTENT coverage with NO file reads - PATH-INDEPENDENT: is each source file's content
    present ANYWHERE on the drive (by cached b3sig hash)? Ignores reorganization (unlike the path-based
    census). Needs both sides tagged (an -X sync or a hash-ledger apply seeds the drive). `clean` =
    every source file is on the drive (_content_coverage has the rule for one without a hash);
    `missing`/`missing_bytes` = the true content gap; `dest_untagged` flags a drive that isn't hash-tagged
    yet (=> re-sync with -X)."""
    src = src.rstrip("/"); dest = dest.rstrip("/")
    drive, dest_untagged = _xattr_hashset(dest)
    cov = _content_coverage(src, drive, _tree_files(dest), excludes)
    return dict(cov, method="xattr", dest_untagged=dest_untagged), None

def _ledger_path(removable, dataset):
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{removable}-{dataset}").strip("_")
    return os.path.join(_cairn_state_dir(), f"ledger-{slug}.b3.tsv")

def hash_ledger_verify(src, dest, ledger_path=None, batch=400, timeout=None, excludes=None):
    """Tier-3 DEFINITIVE verify: BLAKE3 every file on the drive (dest) and compare to the source's
    authoritative full-hash b3sig xattr (mcz carries F<hash>). Expensive (reads all bytes) - opt-in,
    NICE-throttled. Writes a durable ledger (F<hash>\\t<relpath>) so the work is reusable. Needs
    `b3sum`. Returns (summary, err). Source sigs that are edge-sigs (Q...) can't be full-compared and
    count as `no_src_sig`; _content_coverage has the rule for those."""
    if not _have("b3sum"):
        return None, "b3sum not installed on this host - can't build a full-hash ledger"
    dest = dest.rstrip("/"); src = src.rstrip("/")
    # 1) BLAKE3 every drive file -> the drive's content SET (+ a durable ledger, reusable later).
    rels = [os.path.relpath(os.path.join(r, f), dest) for r, _d, fs in os.walk(dest) for f in fs]
    drive = set(); lines = []; read = []
    for i in range(0, len(rels), batch):
        chunk = rels[i:i + batch]
        rc, out, err = run(NICE + ["b3sum", "--"] + [os.path.join(dest, r) for r in chunk],
                           timeout=timeout or 3600)
        hmap = {}
        for line in out.splitlines():
            m = re.match(r"^([0-9a-f]{64})\s{1,2}(.*)$", line)
            if m:
                hmap[m.group(2)] = m.group(1)
        for r in chunk:
            h = hmap.get(os.path.join(dest, r))
            if h:
                drive.add(h); lines.append(f"F{h}\t{r}"); read.append(r)
    if ledger_path:
        try:
            with open(ledger_path, "w") as fh:
                fh.write("\n".join(lines) + ("\n" if lines else ""))
        except OSError:
            pass
    # 2) content coverage: is each SOURCE file's content on the drive (path-independent)? Source (mcz)
    #    carries authoritative F<hash> xattrs, so trust those rather than re-reading the source.
    #    A drive file b3sum could not read vouches for nothing.
    cov = _content_coverage(src, drive, (os.path.join(dest, r) for r in read), excludes)
    return dict(cov, method="hash", hashed=len(lines), ledger=ledger_path), None

def _dir_children(path, cap=1000):
    """Immediate child names of a directory (the cheap structural fingerprint). None if unreadable."""
    try:
        with os.scandir(path) as it:
            out = set()
            for i, e in enumerate(it):
                if i >= cap:
                    break
                out.add(e.name)
            return out
    except OSError:
        return None

def discover_removable_links(mount, datasets, max_depth=3, min_score=0.6, min_children=3, dir_cap=6000):
    """Match subtrees on a removable drive to monitored datasets by DIRECTORY STRUCTURE - comparing
    immediate child-name sets (the rsync / bare-tree case; ZFS matches by snapshot GUID and borg/restic
    by repo metadata, which are exact and handled elsewhere). `datasets` = [{name, path}] where path is
    the dataset's live root (a zfs mountpoint, resolved by the caller). Returns the best match per
    dataset above `min_score`: {dataset, subpath, score, matched, total, added}. READ-ONLY.
      subpath : drive path relative to `mount` ('.' = the mount root itself).
      score   : |drive_children ∩ dataset_children| / |dataset_children| (fuzzy: a stale copy that has
                drifted still matches strongly; exact identity is NOT required).
      added   : dataset children absent from the drive = exactly what a sync would add (the delta)."""
    sigs = []
    for d in datasets:
        c = _dir_children(d["path"]) if d.get("path") else None
        if c and len(c) >= min_children:
            sigs.append((d["name"], c))
    if not sigs:
        return []
    mount = mount.rstrip("/"); base = mount.count(os.sep); best = {}; seen = 0
    for root, dirs, files in os.walk(mount):
        seen += 1
        if seen > dir_cap:
            break
        if (root.count(os.sep) - base) >= max_depth:
            dirs[:] = []                          # don't descend past max_depth
        here = set(dirs) | set(files)
        if len(here) < min_children:
            continue
        for name, sig in sigs:
            inter = len(here & sig); score = inter / len(sig)
            if score >= min_score and inter >= min_children and (
                    name not in best or score > best[name]["score"]):
                best[name] = {"dataset": name, "subpath": os.path.relpath(root, mount),
                              "score": round(score, 3), "matched": inter, "total": len(sig),
                              "added": sorted(sig - here)[:50]}
    return sorted(best.values(), key=lambda r: -r["score"])

def adapter_removable(t, defaults, now):
    """A removable external drive as a 2nd-media leg. Reports PRESENCE + freshness; the actual backup
    runs on demand (see the 'backup-now' action). Neither absence NOR staleness ever escalates past
    WARN (absence only after a long grace; freshness capped via _fresh cap="WARN"), so an unplugged or
    stale 2nd-leg drive is a calm 'detached'/advisory, not a CRIT."""
    tool = t.get("tool", "rsync")
    pr = removable_probe(t)
    last = _removable_last_backup(t, pr)
    detail = dict(tool=tool, removable=True, attached=pr["attached"], mounted=pr["mounted"],
                  mount=pr["mount"], location=t.get("location", "removable"),
                  detach_warn_d=int(t.get("detach_warn_d", defaults.get("removable_detach_warn_d", 45))),
                  remind_every_d=int(t.get("remind_every_d", 7)))
    if last:
        detail["last_backup_ts"] = last
    caps = {"backupable": False}
    st = dict(severity="OK", last_error=None, last_run_ts=last)
    reasons = []
    # Reminder: how many days since the last sync before we actively nudge you to plug it in + refresh.
    # A stale/detached 2nd-leg stays WARN (never CRIT), but once it crosses this grace we tag the status
    # with a `notify_hint` so the API pushes to your phone (not just email) and re-nudges weekly (not the
    # default daily WARN) - see dispatch_alert / notify.sh. remind_every_d controls the re-nudge cadence.
    dw = int(t.get("detach_warn_d", defaults.get("removable_detach_warn_d", 45)))
    remind_hint = {"force_gotify": True, "cooldown": int(t.get("remind_every_d", 7)) * 86400}
    overdue = last is not None and (now - last) >= dw * 86400
    if not pr["attached"]:
        # neutral detached state; only nudge WARN after a long grace since the last backup
        if last:
            age_d = (now - last) // 86400
            reasons.append(f"detached · last backup {age_d}d ago")
            if overdue:
                st["severity"] = "WARN"
                reasons.append(f"over {dw}d since last sync - plug it in to refresh the 2nd copy")
                detail["notify_hint"] = remind_hint
        else:
            reasons.append("detached · never backed up by cairn")
        st["detail_json"] = json.dumps(dict(detail, reasons=reasons, caps=caps)); return [st]
    if not pr["mounted"]:
        st["severity"] = "WARN"; reasons.append(f"attached but not mounted at {pr['mount']}")
        st["detail_json"] = json.dumps(dict(detail, reasons=reasons, caps=caps)); return [st]
    try:                                        # drive capacity, for the fit ("will it hold X?") check
        sv = os.statvfs(pr["mount"])
        detail["free_bytes"] = sv.f_bavail * sv.f_frsize
        detail["total_bytes"] = sv.f_blocks * sv.f_frsize
        # same used-% indicator the pool cards show (df-style, reserved-block aware). DISPLAY only - a full
        # 2nd-leg drive is expected and never escalates severity here (that stays presence/freshness driven).
        used_b = (sv.f_blocks - sv.f_bfree)
        denom = used_b + sv.f_bavail
        if denom > 0:
            st["pool_cap_pct"] = round(used_b / denom * 100)
    except OSError:
        pass
    try:                                        # is the drive hash-tagged? (lets the UI warn before a
        detail["tagged"] = round(drive_tagged_fraction(pr["mount"]), 3)   # slow full-hash verify)
    except OSError:
        pass
    reasons.append("attached (read-only)" if pr["ro"] else "attached")
    if pr["ro"]:
        st["severity"] = worst(st["severity"], "WARN"); reasons.append("mounted READ-ONLY - remount rw to back up")
    else:
        caps["backupable"] = True
    reasons += _fresh(st, t, defaults, now, last, "last backup", cap="WARN")
    if overdue and st["severity"] == "WARN":   # attached but the 2nd copy is still >dw old: same push nudge
        reasons.append(f"over {dw}d since last sync - refresh the 2nd copy")
        detail["notify_hint"] = remind_hint
    st["detail_json"] = json.dumps(dict(detail, reasons=reasons, caps=caps))
    return [st]

def adapter_snapper(t, defaults, now):
    """snapper (btrfs) config: newest snapshot age (freshness) + count. Config name in `source`
    (e.g. root, home). Uses snapper --jsonout (0.10+); needs read access to the config."""
    cfg = t["source"]
    st = dict(severity="UNKNOWN", last_error=None)
    if not _have("snapper"):
        st["last_error"] = "snapper not installed"; return [st]
    rc, out, err = run(["snapper", "--jsonout", "-c", cfg, "list"], timeout=60)
    if rc != 0:
        st["last_error"] = (f"needs permission for config '{cfg}'"
                            if "permission" in (err or "").lower() else _errline(err, out, rc))
        return [st]
    try:
        data = json.loads(out or "{}")
        snaps = data.get(cfg) if isinstance(data, dict) else (data or [])
        if snaps is None and isinstance(data, dict) and data:
            snaps = next(iter(data.values()))
        snaps = [s for s in (snaps or []) if s.get("number")]   # skip snapshot 0 (the live subvolume)
    except (ValueError, StopIteration):
        st["last_error"] = "parse snapper --jsonout"; return [st]
    last_ts = _epoch(snaps[-1].get("date")) if snaps else None   # jsonout list is chronological
    st["archive_count"] = len(snaps)
    st["severity"] = "OK"
    reasons = _fresh(st, t, defaults, now, last_ts, "newest snapshot")
    st["detail_json"] = json.dumps(dict(reasons=reasons, tool="snapper", config=cfg))
    return [st]

def _log_ts(line, now):
    """Epoch of a text log line's leading stamp: RFC 3339 (rsyslog's modern default) or classic
    'Mon DD HH:MM:SS' (no year: assume this year, last year if that lands in the future). None if
    the line has no stamp."""
    head = line.split(" ", 1)[0]
    try:
        return int(datetime.datetime.fromisoformat(head).timestamp())
    except ValueError:
        pass
    try:
        year = datetime.datetime.fromtimestamp(now).year
        d = datetime.datetime.strptime(f"{year} {line[:15]}", "%Y %b %d %H:%M:%S")
        if d.timestamp() > now + DAY:
            d = d.replace(year=year - 1)
        return int(d.timestamp())
    except ValueError:
        return None

def _since(lines, cutoff, now):
    """Lines stamped at or after cutoff. An unstamped line (a continuation) follows the line before it."""
    out, keep = [], True
    for ln in lines:
        ts = _log_ts(ln, now)
        if ts is not None:
            keep = ts >= cutoff
        if keep:
            out.append(ln)
    return out

def adapter_kernel_errors(t, defaults, now):
    """Scan the recent kernel log for disk I/O / link-reset / HBA-storm errors. This is the ONLY
    durable evidence when ZFS self-heals a transient (0B resilver, counters cleared) - e.g. a brief
    disk link reset that leaves the pool ONLINE. Source: `journalctl -k` if available (host agent), else a plain-text
    kernel log (rsyslog /var/log/kern.log or /var/log/syslog) - mount it ro into a container."""
    win = int(t.get("window_h", 24))
    lines, source = None, None
    # 1) journalctl (host agent, or a container with journalctl + /var/log/journal mounted)
    rc, out, err = run(["journalctl", "-k", "--since", f"-{win}h", "--no-pager"], timeout=60)
    if rc == 0 and out:
        lines, source = out.splitlines(), f"journalctl -k (last {win}h)"
    else:
        # 2) plain-text kernel log fallback (rsyslog) - mount it ro; container root reads it.
        cands = ([t["log_file"]] if t.get("log_file") else []) + ["/var/log/kern.log", "/var/log/syslog"]
        for f in cands:
            if f and os.path.isfile(f):
                try:
                    lines = _since(Path(f).read_text(errors="replace").splitlines()[-20000:],
                                   now - win * 3600, now)
                    source = f"{f} (last {win}h)"
                    break
                except OSError:
                    continue
    if lines is None:
        return [dict(severity="UNKNOWN",
                     last_error="no kernel log source: install journalctl + mount /var/log/journal, "
                                "or mount a plain-text /var/log/kern.log (rsyslog)")]
    hard = re.compile(r"I/O error|hard resetting link|exception Emask|failed command|"
                      r"medium error|Unrecovered read error|ATA bus error|"
                      r"link is slow to respond|READ FPDMA|WRITE FPDMA|offline uncorrect", re.I)
    rescan = re.compile(r"scsi \d+:\d+:\d+:\d+: .*(atapi|Direct-Access)|rejecting I/O to offline device", re.I)
    hits = [l for l in lines if hard.search(l)]
    rescans = sum(1 for l in lines if rescan.search(l))
    # which devices? pull /dev/sdX mentions from the error lines
    devs = sorted({m.group(0) for l in hits for m in re.finditer(r"sd[a-z]+", l)})
    st = dict(severity="OK",
              detail_json=json.dumps(dict(source=source, window_h=win, errors=len(hits),
                                          rescans=rescans, devices=devs, sample=hits[-3:])))
    crit_n = int(t.get("crit_count", 10))
    if len(hits) >= crit_n:
        st["severity"] = "CRIT"; st["last_error"] = f"{len(hits)} disk/link errors in {win}h ({','.join(devs)})"
    elif hits:
        st["severity"] = "WARN"; st["last_error"] = f"{len(hits)} disk/link error(s) in {win}h ({','.join(devs)})"
    elif rescans >= int(t.get("rescan_storm", 20)):
        st["severity"] = "WARN"; st["last_error"] = f"HBA rescan storm: {rescans} target rescans in {win}h"
    return [st]

def adapter_reachability(t, defaults, now):
    """Probe that a remote host answers over SSH - used on the VAULT to prove it can still reach HOME
    over the VPN. The vault reports this to cairn over the netbird-INDEPENDENT public HTTPS control
    plane, so a VPN/netbird outage BETWEEN vault and home is still deliverable as an alert (a WARN/CRIT
    status triggers dispatch_alert). Retries absorb a lazy-VPN cold-start blip (netbird drops the first
    packet on an idle tunnel); only a genuine outage fails every try -> CRIT. Config:
      { name: home-link, type: reachability, host: user@home, key: /path/key, tries: 3, retry_wait_s: 5 }
    `host` (or `ssh`) = user@host or host; `probe` defaults to `true` (permitted by pull-command.sh, so
    reusing the pull key + host tests the EXACT pull path: route -> sshd -> auth -> forced command)."""
    host = t.get("host") or t.get("ssh")
    if not host:
        return [dict(severity="UNKNOWN", last_error="reachability target needs 'host' (user@host)")]
    tries = int(t.get("tries", 3)); wait = int(t.get("retry_wait_s", 5))
    ctimeout = int(t.get("connect_timeout_s", 10)); probe = str(t.get("probe", "true"))
    if not _have("ssh"):   # can't test, so not known down: no retries, no false CRIT
        return [dict(severity="UNKNOWN", last_error="ssh client not installed")]
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={ctimeout}",
           "-p", str(t.get("port", 22))]
    if t.get("key"):
        cmd += ["-i", str(t["key"])]
    cmd += [host, probe]
    last = ""
    for i in range(1, tries + 1):
        rc, out, err = run(cmd, timeout=ctimeout + 5)
        if rc == 0:
            return [dict(severity="OK",
                         detail_json=json.dumps(dict(host=host, attempt=i, tries=tries, probe=probe)))]
        msg = (err or out or f"exit {rc}").strip()
        last = msg.splitlines()[-1] if msg else f"exit {rc}"
        if i < tries:
            time.sleep(wait)
    return [dict(severity="CRIT",
                 last_error=f"cannot reach {host} after {tries} tries: {last}",
                 detail_json=json.dumps(dict(host=host, tries=tries, probe=probe, last_error=last)))]

_ZED_NOISE = {"config_sync"}
_ZED_BAD_VSTATES = {"REMOVED", "FAULTED", "UNAVAIL", "OFFLINE", "DEGRADED"}

def _dur(secs):
    secs = max(0, int(secs))
    if secs < 60:
        return f"{secs}s"
    if secs < 3600:
        return f"{secs // 60}m{secs % 60:02d}s"
    return f"{secs // 3600}h{secs % 3600 // 60:02d}m"

def _zed_timeline(events):
    """Collapse raw zed events into one human line per real-world event, newest first. A transient
    disk drop is ~8 raw events (statechange REMOVED, removed, config_sync, statechange ONLINE,
    vdev_online, resilver_start, resilver_finish...) that read like several separate resilvers, so:
    pair each *_start with its *_finish into one line with a duration, fold a drop and its return
    into one line, attach the resilver that follows a drop to that drop, and drop config_sync."""
    items, open_ops, open_drops, last_drop = [], {}, {}, {}
    for e in sorted(events, key=lambda x: x["ts"]):
        cls, pool, vdev = e["cls"], e.get("pool"), e.get("vdev")
        vs = (e.get("vstate") or "").upper()
        if cls in _ZED_NOISE:
            continue
        m = re.fullmatch(r"(scrub|resilver|trim|initialize)_(\w+)", cls)
        if m:
            op, phase = m.groups()
            key = (pool, op, vdev)
            if phase == "start":
                prev = open_ops.pop(key, None)
                if prev:
                    prev["status"] = "restarted"
                it = dict(ts=e["ts"], kind="op", op=op, pool=pool, vdev=vdev, end=None, status=None)
                d = last_drop.get(pool)
                if op == "resilver" and d and d.get("end") and e["ts"] - d["end"] <= 120 \
                        and "resilver" not in d:
                    d["resilver"] = it                # the catch-up resilver of that drop
                else:
                    items.append(it)
                open_ops[key] = it
            else:
                it = open_ops.pop(key, None)
                if it:
                    it["end"], it["status"] = e["ts"], ("done" if phase == "finish" else phase)
                else:
                    items.append(dict(ts=e["ts"], kind="raw", e=e))
            continue
        if vdev and vs in _ZED_BAD_VSTATES:
            if (pool, vdev) not in open_drops:        # `removed` repeats the statechange - absorb it
                it = dict(ts=e["ts"], kind="drop", pool=pool, vdev=vdev, state=vs, end=None)
                open_drops[(pool, vdev)] = it
                items.append(it)
            continue
        if vdev and vs == "ONLINE" and cls in ("statechange", "vdev_online"):
            d = open_drops.pop((pool, vdev), None)
            if d:
                d["end"] = e["ts"]; last_drop[pool] = d
                continue
            d = last_drop.get(pool)
            if d and d["vdev"] == vdev and e["ts"] - d["end"] <= 60:
                continue                              # vdev_online echo of the return just recorded
        items.append(dict(ts=e["ts"], kind="raw", e=e))

    def _op_tail(it):
        if it["status"] == "done":
            return f"{_dur(it['end'] - it['ts'])}"
        if it["status"] == "restarted":
            return "restarted"
        if it["status"]:
            return f"{it['status']} after {_dur(it['end'] - it['ts'])}"
        return "in progress"

    def _fmt(it):
        when = time.strftime("%m-%d %H:%M", time.localtime(it["ts"])) if it["ts"] else "?"
        if it["kind"] == "drop":
            line = f"{when}  {it['pool'] or '?'}  vdev={it['vdev']} {it['state']}"
            if it["end"] is None:
                return line + ", not back yet"
            line += f", back ONLINE after {_dur(it['end'] - it['ts'])}"
            r = it.get("resilver")
            if r:
                line += (f", resilvered in {_dur(r['end'] - r['ts'])}" if r["status"] == "done"
                         else f", resilver {_op_tail(r)}")
            return line
        if it["kind"] == "op":
            bits = [when, it["op"], it["pool"] or "?"]
            if it.get("vdev"):
                bits.append(f"vdev={it['vdev']}")
            return "  ".join(bits + [_op_tail(it)])
        e = it["e"]
        bits = [when, e["cls"]]
        if e.get("pool"):   bits.append(e["pool"])
        if e.get("vdev"):   bits.append(f"vdev={e['vdev']}")
        if e.get("vstate"): bits.append(e["vstate"])
        if e.get("err"):    bits.append(f"err={e['err']}")
        if e.get("delay"):  bits.append(f"delay={e['delay']}ms")
        return "  ".join(bits)

    return [_fmt(it) for it in sorted(items, key=lambda x: x["ts"], reverse=True)]

AIDE_CHECK = "/usr/local/sbin/aide-check.sh"

def _aide_cmd(t):
    return str(t.get("check_cmd") or AIDE_CHECK)

def adapter_aide(t, defaults, now):
    """File-integrity changes from AIDE that nobody has acknowledged yet. Reads the pending list via
    `sudo -n <check_cmd> --list` (first_seen<TAB>kind<TAB>path per line); needs a sudoers rule for
    that one script, since AIDE's state is root-only. Package-update changes never reach the list
    (the checker absorbs them), so anything here is a change a human should look at. Severity while
    anything is pending = `severity` (default WARN). Accepting is the `aide-accept` action."""
    rc, out, err = run(["sudo", "-n", _aide_cmd(t), "--list"], timeout=30)
    if rc != 0:
        return [dict(severity="UNKNOWN",
                     last_error=f"can't read the AIDE pending list ({(err or out).strip()[-160:] or f'exit {rc}'}) "
                                f"- needs a sudoers rule for {_aide_cmd(t)}")]
    rows = []
    for ln in out.splitlines():
        f = ln.split("\t")
        if len(f) >= 3 and f[2].startswith("/"):
            rows.append({"first": f[0], "kind": f[1], "path": f[2]})
    n = len(rows)
    st = dict(severity="OK")
    if n:
        st["severity"] = str(t.get("severity", "WARN")).upper()
        st["last_error"] = f"{n} unacknowledged integrity change(s)"
    st["detail_json"] = json.dumps({"label": t.get("label") or "File integrity (AIDE)",
                                    "summary": (f"oldest pending since {min(r['first'] for r in rows)}" if n
                                                else "no unacknowledged changes"),
                                    "aide_pending": rows[:300], "aide_total": n})
    return [st]

def adapter_zfs_events(t, defaults, now):
    """A ZFS event timeline from zed's journal (the all-syslog.sh zedlet). Portable: needs only a
    default OpenZFS + systemd box, no custom script. Lists recent pool events (scrub/resilver,
    vdev state changes, checksum/io/data errors) and warns on genuinely bad ones in a recent window.
    Complements kernel-disk-errors (which sees SCSI/HBA-layer faults zed cannot)."""
    win = int(t.get("window_h", 168))          # timeline span (default 7d)
    alert_h = int(t.get("alert_h", 48))         # only recent bad events drive severity
    days = max(1, win // 24)
    rc, o, _ = run(["journalctl", "-t", "zed", "--since", f"{win} hours ago",
                    "-o", "short-unix", "--no-pager", "-q"])
    events = []
    for ln in o.splitlines():
        if "class=" not in ln:
            continue
        mt = re.match(r"(\d+)(?:\.\d+)?\s", ln)
        ts = int(mt.group(1)) if mt else 0
        def g(pat):
            m = re.search(pat, ln)
            return m.group(1) if m else None
        cls = (g(r"class=(\S+)") or "").split(".")[-1]
        if not cls or cls == "history_event":
            continue
        events.append(dict(ts=ts, cls=cls, pool=g(r"pool='([^']+)'"), vdev=g(r"vdev=(\S+)"),
                           vstate=g(r"vdev_state=(\S+)"), pstate=g(r"pool_state=(\S+)"),
                           err=g(r"\berr=(\d+)"), delay=g(r"delay=(\d+)ms")))
    st = dict(severity="OK", name_suffix="zed", last_error=None)
    if rc != 0 and not events:
        # no journalctl (e.g. the container agent) or no journal access: unknown, NOT "no events".
        st["severity"] = "UNKNOWN"
        st["last_error"] = f"can't read zed's journal (journalctl rc={rc})"
        st["detail_json"] = json.dumps({"label": "ZFS events (zed)", "log_label": "ZFS events",
                                        "summary": "journal unreadable"})
        return [st]
    if not events:
        st["detail_json"] = json.dumps({"label": "ZFS events (zed)", "log_label": "ZFS events",
                                        "summary": f"no ZFS events in {days}d"})
        return [st]
    # Severity reflects CURRENT concern, not historical churn: a vdev that flapped but ended ONLINE
    # is resolved (and the pool's resilver-WARN already flagged it) - don't re-alert on the history.
    sev, reasons, recent = "OK", [], now - alert_h * 3600
    pool_health, live_vdevs = _live_vdev_index()
    latest_vstate = {}
    for e in sorted(events, key=lambda x: x["ts"]):
        if "statechange" in e["cls"] and e.get("vstate"):
            latest_vstate[(e.get("pool"), e.get("vdev"))] = (e["vstate"].upper(), e["ts"])
    for (pool, vdev), (vs, ts) in latest_vstate.items():
        if ts < recent:
            continue                                   # the net-current state settled outside the window
        # Phantom-vdev guard: a bad state for a vdev NAME that is no longer a member of a currently-
        # ONLINE pool is a renamed/removed device (e.g. 26.04 scsi-SATA_* -> wwn-*), not a live fault.
        # Never suppresses a real fault: that leaves the pool non-ONLINE, or keeps the name a member.
        base = re.sub(r"-part\d+$", "", vdev) if vdev else vdev
        if vdev and (pool, base) not in live_vdevs and pool_health.get(pool, "ONLINE") == "ONLINE":
            continue
        if vs in ("FAULTED", "UNAVAIL", "REMOVED"):
            sev = worst(sev, "CRIT"); reasons.append(f"{vdev or '?'} {vs} on {pool or '?'}")
        elif vs == "DEGRADED":
            sev = worst(sev, "WARN"); reasons.append(f"{vdev or '?'} DEGRADED on {pool or '?'}")
    for e in events:                                   # corruption / latency signals in the window
        if e["ts"] >= recent and e["cls"] in ("checksum", "io", "data", "deadman", "delay", "io_failure"):
            sev = worst(sev, "WARN")
            t = f"{e['cls']} on {e.get('pool') or '?'}" + (f" vdev={e['vdev']}" if e.get("vdev") else "")
            reasons.append(t + (f" err={e['err']}" if e.get("err") else ""))
        if e["ts"] >= recent and (e.get("pstate") or "").upper() in ("SUSPENDED", "FAULTED"):
            sev = worst(sev, "CRIT"); reasons.append(f"pool {e.get('pool') or '?'} {e['pstate']}")
    st["severity"] = sev
    if reasons:
        st["last_error"] = "; ".join(dict.fromkeys(reasons))[:300]
    timeline = _zed_timeline(events)
    st["detail_json"] = json.dumps({"label": "ZFS events (zed)", "log_label": "ZFS events",
                                    "summary": f"{len(timeline)} event(s) in {days}d",
                                    "journal": timeline[:40]})
    return [st]

def _sd_show(unit, props):
    rc, o, _ = run(["systemctl", "show", unit, "-p", ",".join(props)])
    d = {}
    for ln in o.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            d[k] = v.strip()
    return d

def _sd_epoch(ts):
    """systemd prints timestamps like 'Mon 2026-09-07 00:00:04 MDT' - turn one into epoch secs."""
    if not ts or ts in ("n/a", "0"):
        return None
    rc, o, _ = run(["date", "-d", ts, "+%s"])
    return int(o.strip()) if rc == 0 and o.strip().lstrip("-").isdigit() else None

def _pretty_cal(c):
    if not c:
        return None
    c = c.strip()
    if c in ("weekly", "daily", "hourly", "monthly", "yearly"):
        return c
    m = re.fullmatch(r"\*:0?/(\d+)", c)
    if m:
        return f"every {m.group(1)} min"
    m = re.fullmatch(r"\*-\*-\* (\d\d):(\d\d)(?::\d\d)?", c)
    if m:
        return f"daily {m.group(1)}:{m.group(2)}"
    return c

def _timer_oncalendar(timer):
    rc, o, _ = run(["systemctl", "cat", timer])
    for ln in o.splitlines():
        s = ln.strip()
        if s.startswith("#"):
            continue
        m = re.match(r"OnCalendar=(.+)", s)
        if m:
            return m.group(1).strip()
    return None

def _syncoid_pairs(service="syncoid.service"):
    rc, o, _ = run(["systemctl", "cat", service])
    pairs = []
    for ln in o.splitlines():
        m = re.search(r"ExecStart=-?\S*syncoid\s+(\S+)\s+(\S+)", ln)
        if m and not m.group(1).startswith("-"):
            pairs.append((m.group(1), m.group(2)))
    return pairs

def _journal_lines(args, n=200):
    rc, o, _ = run(["journalctl", "-o", "cat", "--no-pager", "-q", "-n", str(n)] + args)
    return o.splitlines() if rc == 0 else []

def _last_run_journal(service):
    """Just the most recent invocation of a service (via its systemd InvocationID), so we show
    THIS run's failure - not lines bleeding in from older runs. Falls back to a tail by unit."""
    inv = _sd_show(service, ["InvocationID"]).get("InvocationID")
    if inv:
        ls = _journal_lines([f"_SYSTEMD_INVOCATION_ID={inv}"], 400)
        if ls:
            return ls
    return _journal_lines(["-u", service], 80)

_ERRPAT = re.compile(r"\b(CRITICAL|ERROR|Error|Fatal|FATAL|FAILED|failed|cannot|warning|WARN|denied|refused)\b")
def _error_lines(lines):
    seen, out = set(), []
    for l in lines:
        s = l.strip()
        if s and _ERRPAT.search(s) and s not in seen:
            seen.add(s); out.append(s)
    return out

def adapter_schedules(t, defaults, now):
    """Surface the systemd-timer backup jobs (syncoid replication, sanoid snapshots) as
    scheduled-job cards: WHAT each backs up + its schedule + next/last run. All readable
    without root (systemctl show/cat). Add/adjust units via the target's `units:` list."""
    specs = t.get("units") or [
        {"kind": "syncoid", "timer": "syncoid.timer", "service": "syncoid.service", "label": "ZFS replication (syncoid)"},
        {"kind": "sanoid",  "timer": "sanoid.timer",  "service": "sanoid.service",  "label": "ZFS snapshots (sanoid)"},
    ]
    out = []
    kinds = [sp["kind"] for sp in specs]
    for sp in specs:
        # card suffix: the kind (keeps the default syncoid/sanoid card names), unless two units share a
        # kind - then the timer name tells them apart, or an explicit `id` wins.
        suffix = sp.get("id") or (sp["kind"] if kinds.count(sp["kind"]) == 1
                                  else sp["timer"].removesuffix(".timer"))
        tp = _sd_show(sp["timer"], ["ActiveState", "UnitFileState", "NextElapseUSecRealtime",
                                    "LastTriggerUSec", "Result"])
        if not tp.get("UnitFileState") and not tp.get("ActiveState"):
            continue                                   # timer not installed on this host
        st = dict(severity="OK", name_suffix=suffix, last_error=None)
        detail = {"label": sp["label"],
                  "schedule": _pretty_cal(_timer_oncalendar(sp["timer"])) or "(schedule unknown)",
                  "next_ts": _sd_epoch(tp.get("NextElapseUSecRealtime")),
                  "last_ts": _sd_epoch(tp.get("LastTriggerUSec"))}
        st["last_run_ts"] = detail["last_ts"]
        if sp.get("backs_up"):
            detail["backs_up"] = sp["backs_up"]
        elif sp["kind"] == "syncoid":
            detail["backs_up"] = (", ".join(f"{s} → {d}" for s, d in _syncoid_pairs(sp.get("service") or
                                                                                   "syncoid.service"))
                                  or "(no syncoid jobs configured)")
        elif sp["kind"] == "sanoid":
            detail["backs_up"] = "ZFS snapshots per sanoid.conf"
        else:
            detail["backs_up"] = sp.get("label") or sp["kind"]
        # A DISABLED/masked timer is intentionally off - not a failure. Report OK with a note and do NOT
        # surface its last (possibly-failed) run or old journal errors: disabling a job you retired must
        # not keep nagging as a WARN.
        ufs = tp.get("UnitFileState")
        if ufs in ("disabled", "masked", "masked-runtime"):
            detail["disabled"] = True
            detail["note"] = f"timer {ufs} (intentionally off)"
            st["detail_json"] = json.dumps(detail)
            out.append(st)
            continue
        # --- enabled timer: surface real problems ---
        if sp["kind"] == "syncoid":
            sv = _sd_show(sp["service"], ["Result", "ExecMainStatus"])
            # ExecStart uses a '-' prefix so the timer stays 'success' even when syncoid itself errors -
            # surface a non-zero last exit as a warning, since it means a replication run had problems.
            if sv.get("ExecMainStatus") not in (None, "", "0"):
                st["severity"] = worst(st["severity"], "WARN")
                st["last_error"] = f"last run exited status {sv['ExecMainStatus']}"
        # pull the actual failure text from THIS run's journal (portable: journalctl, no custom log)
        if sp.get("service"):
            errs = _error_lines(_last_run_journal(sp["service"]))
            if errs:
                spec = [e for e in errs if re.search(r"CRITICAL|ERROR|Fatal|FATAL|FAILED|denied|refused", e)]
                warns = [e for e in errs if e not in spec]      # lead with real errors, then warnings
                keep = (spec + warns) if len(spec + warns) <= 20 else \
                    spec[:12] + warns[:6] + [f"… +{len(spec + warns) - 18} more line(s)"]
                detail["journal"] = keep
                if st["severity"] != "OK":                      # replace the vague exit code with the real reason
                    pick = (spec or errs)[:2]
                    st["last_error"] = "; ".join(x[:160] for x in pick)[:340]
        if tp.get("Result") not in (None, "", "success"):
            st["severity"] = worst(st["severity"], "WARN")
            st["last_error"] = f"timer result {tp.get('Result')}"
        st["detail_json"] = json.dumps(detail)
        out.append(st)
    if not out:
        return [dict(severity="UNKNOWN", last_error="no schedule timers found (syncoid/sanoid absent)")]
    return out

# Non-handler files that may appear beside real backupninja handlers (or in its error log): editor
# swap/backup files, package-manager leftovers, and this project's own *.bm-bak handler backups.
_BN_JUNK = re.compile(r"(\.bm-bak|\.bak|\.orig|\.tmp|\.disabled|\.save|\.swp|"
                      r"\.dpkg-(old|new|dist)|\.rpm(save|new|orig)|~)$", re.I)

def adapter_backupninja(t, defaults, now):
    """One status per handler, parsed from the log + reports dir (both adm-readable) so this
    works in user mode WITHOUT reading /etc/backup.d (root 0750, may hold DB passwords)."""
    cfgdir = Path(t["source"]); logf = Path(t.get("log", "/var/log/backupninja.log"))
    reportsdir = Path(t.get("reports", "/var/lib/backupninja/reports"))
    out = []
    logtxt = ""
    try:
        if logf.is_file():
            logtxt = logf.read_text(errors="replace")
    except PermissionError:
        pass
    # Enumerate handlers WITHOUT /etc/backup.d: prefer reports dir, else parse the log,
    # else fall back to /etc/backup.d if we happen to be able to read it (root mode).
    handlers = []
    try:
        if reportsdir.is_dir():
            handlers = sorted({p.name for p in reportsdir.iterdir() if p.is_file()})
    except PermissionError:
        pass
    if not handlers and logtxt:
        handlers = sorted({m.rstrip(".:") for m in re.findall(r"/etc/backup\.d/([\w.+-]+)", logtxt)})
    if not handlers:
        try:
            handlers = [p.name for p in sorted(cfgdir.iterdir())
                        if p.is_file() and not p.name.startswith(".") and not p.name.endswith(".disabled")]
        except (PermissionError, FileNotFoundError):
            return [dict(severity="UNKNOWN",
                         last_error="no handlers (log/reports unreadable; need adm group)")]
    # Drop non-handler files that can leak in via log-parsing: editor/package/backup junk (e.g. a
    # *.bm-bak that backupninja itself rejects). Real handlers are <NN>.<type>, never these suffixes.
    handlers = [h for h in handlers if not h.startswith(".")
                and not _BN_JUNK.search(h)]
    for h in handlers:
        htype = h.split(".")[-1]
        st = dict(severity="UNKNOWN", handler_type=htype, name_suffix=h, last_error=None)
        # backupninja logs lines like: "<ts> Info: Finished action /etc/backup.d/<h>."
        # and "Fatal:" / "Warning:" per handler. Grab last mention.
        mentions = [ln for ln in logtxt.splitlines() if h in ln]
        if mentions:
            last = mentions[-1]
            m = re.match(r"([A-Z][a-z]{2}\s+\d+\s+[\d:]+)", last) or re.match(r"(\d{4}-\d\d-\d\d[ T][\d:]+)", last)
            if m:
                rc, ep, _ = run(["date", "-d", m.group(1), "+%s"])
                if rc == 0:
                    st["last_run_ts"] = int(ep.strip())
            low = last.lower()
            if "fatal" in low:
                st["severity"], st["handler_result"] = "CRIT", "fatal"
            elif "warning" in low:
                st["severity"], st["handler_result"] = "WARN", "warning"
            elif "finished" in low or "info" in low:
                st["severity"], st["handler_result"] = "OK", "ok"
        detail = {}
        # schedule: backupninja logs "(because current time matches <when>)" on each handler's
        # "starting action" line - the effective schedule, without reading the root-only config.
        for ln in reversed(mentions):
            if "starting action" not in ln:
                continue
            ms = re.search(r"because current time matches ([^)]+)\)", ln)
            if ms:
                detail["schedule"] = ms.group(1).strip(); break
        jcfg = (t.get("jobs") or {}).get(h) or {}
        if jcfg.get("schedule"):
            detail["schedule"] = jcfg["schedule"]
        elif "schedule" not in detail and t.get("schedule"):
            detail["schedule"] = t["schedule"]
        # what it backs up: explicit config label wins; else scrape the repo path from the log if present
        if jcfg.get("backs_up"):
            detail["backs_up"] = jcfg["backs_up"]
        else:
            for ln in reversed(mentions):
                mr = re.search(r"[Rr]epository:\s*(\S+)", ln)
                if mr and "/" in mr.group(1):
                    detail["backs_up"] = mr.group(1); break
        # Surface the ACTUAL warning/error text from this handler's last run block, not just the
        # "finished ...: WARNING" bookkeeping line. (backupninja collapses a handler's multi-line
        # output onto single Warning:/Error: log lines, e.g. borg's "file changed while we backed
        # it up" for a live DB file.)
        if st.get("handler_result") in ("warning", "fatal"):
            lines = logtxt.splitlines()
            starts = [i for i, l in enumerate(lines) if "starting action" in l and h in l]
            if starts:
                s = starts[-1]
                ends = [i for i, l in enumerate(lines) if i > s and "finished action" in l and h in l]
                e = ends[0] if ends else len(lines) - 1
                msgs, seen = [], set()
                for l in lines[s:e + 1]:
                    ll = l.lower()
                    if "starting action" in ll or "finished action" in ll:
                        continue
                    m2 = re.search(r"\b(?:Warning|Error|Fatal):\s*(.+)", l)
                    if not m2:
                        continue
                    txt = re.split(r"\s-{3,}", m2.group(1).strip())[0].strip()[:200]  # trim borg's ---- summary
                    if txt and txt not in seen:
                        seen.add(txt); msgs.append(txt)
                specific = [m for m in msgs if "finished with warnings" not in m.lower()]
                use = (specific or msgs)[:4]   # prefer the specific message over the generic tail
                if use:
                    detail["reasons"] = use
                    detail["journal"] = use          # feed the collapsible "Job log" on the card
                    st["last_error"] = "; ".join(use)[:400]
        # freshness (daily schedule)
        if st.get("last_run_ts"):
            age = now - st["last_run_ts"]
            fw, fc = th(t, defaults, "fresh_warn_h") * 3600, th(t, defaults, "fresh_crit_h") * 3600
            if age >= fc:
                st["severity"] = worst(st["severity"], "CRIT")
            elif age >= fw:
                st["severity"] = worst(st["severity"], "WARN")
        # DB dumps are higher-consequence
        if htype in ("mysql", "pgsql") and st["severity"] in ("CRIT", "WARN"):
            detail["note"] = "DB dump - app-consistent backup at risk"
        if detail:
            st["detail_json"] = json.dumps(detail)
        out.append(st)
    if not out:
        out = [dict(severity="UNKNOWN", last_error="no handlers enumerated")]
    return out

def _smart_cache_path():
    d = os.environ.get("CAIRN_SMART_CACHE", os.path.expanduser("~/.cache/cairn"))
    return os.path.join(d, "smart-cache.json")

def _disk_byid(dev):
    """Stable per-drive identity from /dev/disk/by-id. A /dev/sdX letter is NOT stable - it shifts when
    disks are added/removed/reordered (that's what produced phantom smart:sdk/sdm rows after a reseat) -
    and it collides across hosts (every box has an sda). A by-id encodes model+serial: stable across
    reboots and globally unique. Prefer a readable model_serial 'ata-'/'nvme-' id; fall back to wwn,
    then scsi, then the bare device name if by-id is unavailable."""
    bydir = "/dev/disk/by-id"
    try:
        target = os.path.realpath(dev)
        cands = []
        for nm in os.listdir(bydir):
            if re.search(r"-part\d+$", nm):
                continue
            try:
                if os.path.realpath(os.path.join(bydir, nm)) == target:
                    cands.append(nm)
            except OSError:
                continue
    except OSError:
        return os.path.basename(dev)
    if not cands:
        return os.path.basename(dev)
    def rank(nm):
        if nm.startswith("nvme-eui."):                       return 5   # cryptic, last resort for nvme
        if nm.startswith(("ata-", "nvme-")):                 return 0   # model_serial, readable + stable
        if nm.startswith("wwn-"):                            return 3
        if nm.startswith(("scsi-SATA_", "scsi-1ATA_")):      return 2
        if nm.startswith("scsi-"):                           return 4
        return 6
    return sorted(cands, key=lambda nm: (rank(nm), len(nm)))[0]

def _smart_parse(dev, typ, o, err, now):
    """Normalize one smartctl -a JSON blob (ATA / NVMe / SCSI) into a status dict whose
    detail_json carries identity, key stats, and the full attribute table for the drive view."""
    st = dict(severity="UNKNOWN", name_suffix=_disk_byid(dev), last_error=None)
    try:
        d = json.loads(o)
    except ValueError:
        st["last_error"] = ((err or o).strip().splitlines()[-1] if (err or o) else "no json")[:120]
        return st
    if isinstance(d.get("error"), str):
        st["last_error"] = d["error"][:120]; return st
    proto = (d.get("device") or {}).get("protocol") or ""
    passed = (d.get("smart_status") or {}).get("passed")
    temp = (d.get("temperature") or {}).get("current")
    poh = (d.get("power_on_time") or {}).get("hours")
    cycles = d.get("power_cycle_count")
    cap = (d.get("user_capacity") or {}).get("bytes") or d.get("nvme_total_capacity")
    rot = d.get("rotation_rate")            # 0 => SSD
    realloc = pending = offline_unc = crc = pct_used = None
    rpt_unc = cmd_timeout = spin_retry = media_errors = None
    attrs = []
    for a in (d.get("ata_smart_attributes") or {}).get("table", []):
        aid = a.get("id"); raw = a.get("raw") or {}
        rawv = raw.get("value"); raws = raw.get("string")
        attrs.append(dict(id=aid, name=a.get("name"), value=a.get("value"), worst=a.get("worst"),
                          thresh=a.get("thresh"), raw=(raws if raws is not None else rawv),
                          when_failed=a.get("when_failed")))
        if aid == 5:   realloc = rawv
        if aid == 197: pending = rawv
        if aid == 198: offline_unc = rawv
        if aid == 199: crc = rawv           # UDMA CRC = cable/link/backplane, not disk surface
        # Backblaze's failure predictors beyond 5/197/198. Some vendors (Seagate) pack 188 and 10 as
        # several 16-bit counters, so count from the raw string's numbers rather than the packed value.
        if aid in (10, 187, 188):
            nums = [int(x) for x in re.findall(r"\d+", raws or "")] if isinstance(raws, str) else []
            cnt = sum(nums) if len(nums) > 1 and not re.search(r"[()]", raws) else rawv
            if aid == 10:  spin_retry = cnt
            if aid == 187: rpt_unc = cnt
            if aid == 188: cmd_timeout = cnt
        if aid in (231, 177, 202, 233) and pct_used is None and isinstance(a.get("value"), int):
            pct_used = max(0, 100 - a["value"])     # SSD wear/life-left → % used (best-effort)
    nl = d.get("nvme_smart_health_information_log") or {}
    if nl:
        pct_used = nl.get("percentage_used", pct_used)
        media_errors = nl.get("media_errors")
        if temp is None:   temp = nl.get("temperature")
        if poh is None:    poh = nl.get("power_on_hours")
        if cycles is None: cycles = nl.get("power_cycles")
        for k in ("critical_warning", "available_spare", "available_spare_threshold",
                  "percentage_used", "media_errors", "num_err_log_entries", "unsafe_shutdowns",
                  "data_units_written", "data_units_read", "controller_busy_time",
                  "warning_temp_time", "critical_comp_time"):
            if k in nl:
                attrs.append(dict(id=None, name=k, value=None, worst=None, thresh=None,
                                  raw=nl[k], when_failed=None))
    if passed is True:
        st["severity"] = "OK"
    elif passed is False:
        st["severity"] = "CRIT"; st["last_error"] = "SMART health FAILED"
    else:
        st["last_error"] = "no smart_status (needs root/sudo - grant smartctl sudoers)"
    if realloc or pending or offline_unc:
        st["severity"] = worst(st["severity"], "WARN")
        st["last_error"] = f"reallocated={realloc} pending={pending} offline_uncorrectable={offline_unc}"
    if crc:
        st["severity"] = worst(st["severity"], "WARN")
        st["last_error"] = f"UDMA CRC errors={crc} (cable/backplane/HBA link - not disk surface)"
    predictors = [(n, v) for n, v in (("reported uncorrectable (187)", rpt_unc),
                                       ("command timeouts (188)", cmd_timeout),
                                       ("spin retries (10)", spin_retry),
                                       ("NVMe media errors", media_errors)) if v]
    if predictors:
        st["severity"] = worst(st["severity"], "WARN")
        msg = ", ".join(f"{n}={v}" for n, v in predictors) + " (Backblaze failure predictors)"
        st["last_error"] = ((st["last_error"] + " · ") if st["last_error"] else "") + msg
    if nl.get("critical_warning"):
        st["severity"] = worst(st["severity"], "WARN")
        st["last_error"] = f"NVMe critical_warning={nl['critical_warning']}"
    sp, spt = nl.get("available_spare"), nl.get("available_spare_threshold")
    if sp is not None and spt is not None and sp <= spt:
        st["severity"] = worst(st["severity"], "WARN")
        st["last_error"] = f"NVMe available spare {sp}% ≤ threshold {spt}%"
    if pct_used is not None and pct_used >= 90:
        st["severity"] = worst(st["severity"], "WARN")
        st["last_error"] = ((st["last_error"] + " · ") if st["last_error"] else "") + f"SSD life {pct_used}% used"
    st["detail_json"] = json.dumps(dict(
        passed=passed, proto=proto,
        model=(d.get("model_name") or d.get("model_family") or d.get("scsi_model_name")),
        serial=d.get("serial_number"), firmware=d.get("firmware_version"),
        capacity=cap, rotation=rot, is_ssd=(rot == 0) or proto.upper() == "NVME",
        temp=temp, power_on_hours=poh, power_cycles=cycles, pct_used=pct_used,
        realloc=realloc, pending=pending, offline_unc=offline_unc, crc=crc,
        rpt_unc=rpt_unc, cmd_timeout=cmd_timeout, spin_retry=spin_retry, media_errors=media_errors,
        available_spare=nl.get("available_spare"),
        dev=dev, typ=typ, attrs=attrs, probed_ts=now))
    return st

def _smart_bare(st):
    """True if a probe didn't decode the drive's full ATA identity + attribute table - so we should
    try another device type. UNKNOWN (JSON failed), or a parsed blob missing the model or the
    attribute table (what `-d scsi` yields for a SATA disk behind an HBA: at best a bare health bit,
    no model and no attributes)."""
    if st.get("severity") == "UNKNOWN":
        return True
    try:
        d = json.loads(st.get("detail_json") or "{}")
    except ValueError:
        return True
    return not d.get("model") or not d.get("attrs")

def _dev_is_removable(dev):
    """A /dev/sdX on a USB/removable transport - SKIP it in SMART discovery. A come-and-go external is
    already monitored by its removable-target card, and its enclosure usually blocks SMART passthrough
    anyway (the Seagate Expansion returns nothing on any -d type), so a SMART row would sit permanently
    UNKNOWN and flap to missing whenever it's unplugged. Detected via sysfs - no command or privilege."""
    base = re.sub(r"\d+$", "", os.path.basename(dev))   # sdk1 -> sdk (scan yields whole-disk; be safe)
    if not base:
        return False
    try:
        if "/usb" in os.path.realpath("/sys/block/" + base):
            return True
    except OSError:
        pass
    try:
        with open("/sys/block/" + base + "/removable") as f:
            return f.read().strip() == "1"
    except OSError:
        return False

def _smart_probe_all(now):
    rc, out, _ = run(["smartctl", "--scan"])
    devs = []
    for ln in out.splitlines():
        m = re.match(r"(/dev/\S+)\s+-d\s+(\S+)", ln)
        if m and not _dev_is_removable(m.group(1)):   # removable/USB drives are covered by their own card
            devs.append((m.group(1), m.group(2)))
    if not devs:
        return [dict(severity="UNKNOWN", last_error="smartctl --scan found no devices")]
    is_root = os.geteuid() == 0
    # Non-root reads go through a root-OWNED wrapper that sudoers pins by absolute path - never the
    # user-writable repo copy (sudo-ing an editable script would be an escalation hole). grant-access.sh
    # deploys it to /opt; override with CAIRN_SMART_WRAPPER if you installed elsewhere.
    wrapper = os.environ.get("CAIRN_SMART_WRAPPER", "/opt/cairn/phase1/smart-probe.sh")

    def _read(dev, typ):
        cmd = (["smartctl", "-j", "-a", "-d", typ, dev] if is_root
               else ["sudo", "-n", wrapper, dev, typ])
        rc, o, err = run(cmd, timeout=30)
        return _smart_parse(dev, typ, o, err, now)

    results = []
    for dev, typ in devs:
        st = _read(dev, typ)
        # SATA disks behind a SAS/HBA controller enumerate as `-d scsi`, which can't decode ATA SMART
        # (no model, no health, no attributes). Retry once through SAT translation, which does.
        if typ not in ("sat", "nvme") and _smart_bare(st):
            st2 = _read(dev, "sat")
            if not _smart_bare(st2):
                st = st2
        results.append(st)
    return results

def _smartd_alerts(window_h=72):
    """Real-time SMART alerts from smartd's journal - the PORTABLE source (systemd + smartmontools,
    no custom wrapper), and free: smartd already polls every drive ~every 30 min, so reading its log
    costs zero extra drive access. Returns {device_basename: {sev, msgs, ts}}."""
    rc, o, _ = run(["journalctl", "-u", "smartd", "--since", f"{window_h} hours ago",
                    "-o", "short-unix", "--no-pager", "-q"])
    if rc != 0 or not o.strip():
        rc, o, _ = run(["journalctl", "-t", "smartd", "--since", f"{window_h} hours ago",
                        "-o", "short-unix", "--no-pager", "-q"])
    alerts = {}
    for ln in o.splitlines():
        mt = re.match(r"(\d+)(?:\.\d+)?\s", ln)
        ts = int(mt.group(1)) if mt else 0
        m = re.search(r"Device:\s*(/dev/\S+?)(?:\s*\[[^\]]*\])?,\s*(.+?)\s*$", ln)
        if not m:
            continue
        dev, msg = m.group(1), m.group(2).strip()
        low = msg.lower()
        # Skip the non-fault chatter smartd emits: self-test SUCCESS notices ("completed without
        # error") and attribute trend TRACKING ("... changed from A to B", e.g. Seagate
        # Raw_Read_Error_Rate, which fluctuates normally). Alert only on genuine failures.
        if "without error" in low or "completed without" in low or "no error" in low:
            continue
        if "changed" in low:
            continue
        if "failed smart" in low or "back up data now" in low:
            sev = "CRIT"
        elif re.search(r"currently unreadable|pending sector|offline uncorrectable|uncorrectable sector|"
                       r"error count increased|below threshold|failing_now|failing now|read failure|"
                       r"self-test.*(failed|failure)", low):
            sev = "WARN"
        else:
            continue
        # smartd names disks by their config path (often /dev/disk/by-id/...); resolve to the same
        # /dev/sdX basename our cards use so the alert attaches to the right drive.
        try:
            key = os.path.basename(os.path.realpath(dev))
        except OSError:
            key = os.path.basename(dev)
        a = alerts.setdefault(key, {"sev": "OK", "msgs": [], "ts": 0})
        a["sev"] = worst(a["sev"], sev)
        if msg not in a["msgs"]:
            a["msgs"].append(msg)
        a["ts"] = max(a["ts"], ts)
    return alerts

def _merge_smartd(results, alerts):
    # alerts are keyed by /dev basename; match on the result's device (from detail_json), not its
    # name_suffix, which is now a stable by-id rather than the sdX basename.
    for r in results:
        try:
            dev = json.loads(r.get("detail_json") or "{}").get("dev") or ""
        except (ValueError, TypeError):
            dev = ""
        a = alerts.get(os.path.basename(dev)) if dev else None
        if not a:
            continue
        r["severity"] = worst(r.get("severity", "OK"), a["sev"])
        note = "smartd: " + "; ".join(a["msgs"][:3])
        r["last_error"] = note[:300] if not r.get("last_error") else (r["last_error"] + " · " + note)[:400]
        try:
            d = json.loads(r.get("detail_json") or "{}")
        except (ValueError, TypeError):
            d = {}
        d["smartd"] = a["msgs"][:10]
        r["detail_json"] = json.dumps(d)

def _smart_scan_only():
    """Sudoless DEFAULT: enumerate SMART devices via `smartctl --scan` (works unprivileged) with NO
    privileged probe. Health/alerts are folded in from smartd's journal by _merge_smartd. The rich
    attribute table is opt-in (CAIRN_SMART_DETAIL=1 + the scoped smartctl wrapper via grant-access.sh
    --smart-detail)."""
    rc, out, _ = run(["smartctl", "--scan"])
    results = []
    for ln in out.splitlines():
        m = re.match(r"(/dev/\S+)\s+-d\s+(\S+)", ln)
        if m and not _dev_is_removable(m.group(1)):   # removable/USB drives are covered by their own card
            results.append(dict(severity="OK", name_suffix=_disk_byid(m.group(1)), last_error=None,
                                detail_json=json.dumps({"dev": m.group(1), "typ": m.group(2),
                                                        "detail_optin": True})))
    return results

def _hwmon_temps(root="/sys/class/hwmon"):
    """{device name: degrees C} for drives the kernel exposes through hwmon, readable without root:
    NVMe controllers always (hwmon name 'nvme', device 'nvme0'), SATA/SAS disks when the drivetemp
    module is loaded (device -> its SCSI device, whose block/ dir names sdX). Live, unlike the SMART
    snapshot, which is cached for a day."""
    out = {}
    try:
        hws = os.listdir(root)
    except OSError:
        return out
    for h in hws:
        d = os.path.join(root, h)
        try:
            with open(os.path.join(d, "name")) as f:
                kind = f.read().strip()
            with open(os.path.join(d, "temp1_input")) as f:
                c = int(f.read().strip()) / 1000
        except (OSError, ValueError):
            continue
        if kind == "nvme":
            dev = os.path.basename(os.path.realpath(os.path.join(d, "device")))
            if dev.startswith("nvme"):
                out[dev] = c
        elif kind == "drivetemp":
            try:
                blocks = os.listdir(os.path.join(d, "device", "block"))
            except OSError:
                continue
            for b in blocks:
                out[b] = c
    return out

TEMP_LIMITS = {"hdd": (50, 60), "ssd": (70, 80)}   # (warn, crit) degrees C, overridable per target

def _apply_temp(results, t, live):
    """Fold the live temperature into each drive's card and alert on heat. Limits: the target's
    temp_warn / temp_crit, else 50/60 C for spinning disks and 70/80 C for SSDs and NVMe."""
    for r in results:
        try:
            d = json.loads(r.get("detail_json") or "{}")
        except ValueError:
            continue
        dev = os.path.basename(d.get("dev") or "")
        if dev in live:
            d["temp"] = round(live[dev]); d["temp_live"] = True
        temp = d.get("temp")
        if not isinstance(temp, (int, float)):
            continue
        ssd = d.get("is_ssd") or dev.startswith("nvme")
        dw, dc = TEMP_LIMITS["ssd" if ssd else "hdd"]
        warn, crit = t.get("temp_warn", dw), t.get("temp_crit", dc)
        sev = "CRIT" if temp >= crit else "WARN" if temp >= warn else None
        if sev:
            r["severity"] = worst(r.get("severity") or "UNKNOWN", sev)
            msg = f"temperature {temp:g}°C (≥ {crit if sev == 'CRIT' else warn}°C)"
            r["last_error"] = ((r["last_error"] + " · ") if r.get("last_error") else "") + msg
        d["temp_warn"], d["temp_crit"] = warn, crit
        r["detail_json"] = json.dumps(d)

def adapter_smart(t, defaults, now):
    """Per-disk health, sudoless by default:
      • ALERTS + status come from smartd's journal (real-time, portable, free - smartd already polls
        every drive ~30 min), folded onto a device list from unprivileged `smartctl --scan`.
      • The DETAIL snapshot (identity + full attribute table) needs a privileged `smartctl -a`, so it
        is OPT-IN: set CAIRN_SMART_DETAIL=1 (and install the scoped wrapper via grant-access.sh
        --smart-detail). It's ~static, so it's cached long (CAIRN_SMART_TTL, default 24h) and only re-read
        when the cache is stale/missing or smartd just flagged a change.
    Default install therefore elevates NOTHING at runtime; the attribute table is simply absent until
    opted in."""
    if not shutil.which("smartctl"):
        return [dict(severity="UNKNOWN", last_error="smartctl isn't installed (package smartmontools)")]
    alerts = _smartd_alerts(int(t.get("smartd_window_h", 72)))
    detail_on = os.environ.get("CAIRN_SMART_DETAIL", "").lower() in ("1", "true", "yes", "on") \
        or os.geteuid() == 0
    if not detail_on:
        results = _smart_scan_only()
        _merge_smartd(results, alerts)
        _apply_temp(results, t, _hwmon_temps())
        return results or [dict(severity="UNKNOWN", last_error="smartctl --scan found no devices")]
    ttl = int(os.environ.get("CAIRN_SMART_TTL", str(24 * 3600)))
    newest_alert = max((a["ts"] for a in alerts.values()), default=0)
    cp = _smart_cache_path()
    cached = None
    try:
        if os.path.isfile(cp):
            cached = json.loads(Path(cp).read_text())
    except Exception:
        cached = None
    cache_fresh = bool(cached and cached.get("results") and (now - cached.get("ts", 0)) < ttl
                       and not (newest_alert and newest_alert > cached.get("ts", 0)))
    if cache_fresh:
        results = cached["results"]
    else:
        results = _smart_probe_all(now)                # re-read smartctl (stale / missing / smartd changed)
        if any(r.get("detail_json") for r in results):
            try:
                os.makedirs(os.path.dirname(cp), exist_ok=True)
                Path(cp).write_text(json.dumps({"ts": now, "results": results}))
            except Exception:
                pass
        elif cached and cached.get("results"):
            results = cached["results"]                # keep last-good detail if this probe couldn't read
    _merge_smartd(results, alerts)                     # fold real-time alerts onto whatever detail we have
    _apply_temp(results, t, _hwmon_temps())            # live temperature + heat alerts, every cycle
    return results

# ---------- persistence ----------
STATUS_COLS = ["snap_age_src_s","snap_age_dst_s","repl_lag_s","pool_health","pool_cap_pct",
    "last_scrub_ts","usedbysnapshots","compressratio","key_status","archive_count","dedup_ratio",
    "logical_size","physical_size","last_check_ts","last_check_result","lock_state","handler_type",
    "handler_result","last_run_ts","detail_json","last_error"]

def ensure_schema(conn):
    conn.executescript((HERE / "schema.sql").read_text())

def upsert_target(conn, t):
    meta = json.dumps(t)
    cur = conn.execute("""INSERT INTO targets(name,type,source,dest,tier,transport,location,
        cadence,encrypted,meta_json,enabled) VALUES(?,?,?,?,?,?,?,?,?,?,1)
        ON CONFLICT(name) DO UPDATE SET type=excluded.type,source=excluded.source,dest=excluded.dest,
        tier=excluded.tier,location=excluded.location,encrypted=excluded.encrypted,meta_json=excluded.meta_json
        RETURNING id""",
        (t["name"], t["type"], t.get("source"), t.get("dest"), t.get("tier"),
         t.get("transport"), t.get("location"), t.get("cadence"),
         1 if t.get("encrypted") else 0, meta))
    return cur.fetchone()[0]

def write_status(conn, tid, st, now):
    cols = ["ts","target_id","severity"] + STATUS_COLS
    vals = [now, tid, st.get("severity", "UNKNOWN")] + [st.get(c) for c in STATUS_COLS]
    conn.execute(f"INSERT INTO status({','.join(cols)}) VALUES({','.join('?'*len(cols))})", vals)

def alert(st, tname):
    if not NOTIFY.exists() or st.get("severity") not in ("WARN", "CRIT"):
        return
    reasons = ""
    try:
        reasons = ", ".join(json.loads(st.get("detail_json") or "{}").get("reasons", []))
    except ValueError:
        pass
    body = f"target={tname} severity={st['severity']} {reasons} {st.get('last_error') or ''}".strip()
    run(["bash", str(NOTIFY), st["severity"], f"{tname}: {st['severity']}", body, f"bm1-{tname}"], timeout=30)

# ---------- shared collection + action-command building (used by main() and the agent) ----------
def _apply_sanoid(targets):
    """Derive per-dataset freshness thresholds + suppression from the local sanoid.conf (a ZFS target's
    'is my newest snapshot too old?' should follow sanoid's actual schedule, not a fixed default).
    Disabled with CAIRN_SANOID_DERIVE=0; paths overridable via CAIRN_SANOID_CONF/CAIRN_SANOID_DEFAULTS.
    Never fatal - any error leaves targets on cairn's built-in thresholds."""
    if os.environ.get("CAIRN_SANOID_DERIVE", "1") == "0":
        return
    try:
        sanoid_parser.load_and_annotate(
            targets,
            os.environ.get("CAIRN_SANOID_CONF", "/etc/sanoid/sanoid.conf"),
            os.environ.get("CAIRN_SANOID_DEFAULTS") or sanoid_parser.defaults_path())
    except Exception:
        pass


def collect_all(cfg, now=None):
    """Run every target's adapter. Returns [(target_dict_with_name, status_dict), ...].
    Sub-status targets (borg/backupninja/smart yield several) get 'name:suffix' names."""
    if now is None:
        now = int(time.time())
    defaults = {**DEFAULT_THRESHOLDS, **cfg.get("defaults", {})}; scrub_cad = cfg.get("scrub_cadence", {})
    pools = zpool_list()
    _apply_sanoid(cfg.get("targets", []))
    out = []
    for t in cfg["targets"]:
        typ = t["type"]
        try:
            if typ == "zfs-local":
                sts = adapter_zfs_local(t, defaults, scrub_cad, now, pools)
            elif typ == "zfs-repl":
                sts = adapter_zfs_repl(t, defaults, now, pools)
            elif typ == "borg-repo":
                sts = adapter_borg(t, defaults, now)
            elif typ == "restic":
                sts = adapter_restic(t, defaults, now)
            elif typ == "rclone":
                sts = adapter_rclone(t, defaults, now)
            elif typ == "removable":
                sts = adapter_removable(t, defaults, now)
            elif typ == "snapper":
                sts = adapter_snapper(t, defaults, now)
            elif typ == "smart":
                sts = adapter_smart(t, defaults, now)
            elif typ == "kernel-errors":
                sts = adapter_kernel_errors(t, defaults, now)
            elif typ == "backupninja-handler":
                sts = adapter_backupninja(t, defaults, now)
            elif typ == "schedules":
                sts = adapter_schedules(t, defaults, now)
            elif typ == "zfs-events":
                sts = adapter_zfs_events(t, defaults, now)
            elif typ == "aide":
                sts = adapter_aide(t, defaults, now)
            elif typ == "reachability":
                sts = adapter_reachability(t, defaults, now)
            else:
                sts = [dict(severity="UNKNOWN", last_error=f"unknown type {typ}")]
        except Exception as e:
            sts = [dict(severity="UNKNOWN", last_error=f"adapter error: {e}")]
        if typ in ("zfs-local", "zfs-repl") and sts:
            try:
                _annotate_perm_gaps(sts[0], t, pools)
            except Exception:
                pass      # a delegation probe must never break a target's real status
        for i, st in enumerate(sts):
            # uniform passthrough: any target may advertise WHAT it backs up + its schedule; merge
            # into detail without overriding a value the adapter already derived (e.g. per-handler).
            extra = {k: t[k] for k in ("backs_up", "schedule", "source_agent", "dest_agent") if t.get(k)}
            if extra:
                try:
                    d = json.loads(st.get("detail_json") or "{}")
                except (ValueError, TypeError):
                    d = {}
                for k, v in extra.items():
                    d.setdefault(k, v)
                st["detail_json"] = json.dumps(d)
            name = t["name"] if len(sts) == 1 else f"{t['name']}:{st.get('name_suffix', i)}"
            out.append((dict(t, name=name), st))
    return out

# ---- pre/post action hooks --------------------------------------------------------------------
# A target may wrap its data-moving actions in its own commands, e.g. quiesce a VM before a snapshot
# and release it after:  { name: vms, type: zfs-local, source: tank/vms,
#                          pre_cmd: "virsh domfsfreeze web", post_cmd: "virsh domfsthaw web" }
# Hooks come ONLY from the trusted local targets.yaml (never the wire), run via `sh -c` under
# `timeout hook_timeout_s` (default 600), and see CAIRN_ACTION / CAIRN_TARGET / CAIRN_SOURCE (+
# CAIRN_RESULT=ok|fail|skipped for post). A failing pre_cmd SKIPS the action (no inconsistent copy);
# post_cmd ALWAYS runs once pre_cmd has run (so a frozen VM is never left frozen) and its failure fails
# the action. `hook_actions` narrows which actions are wrapped (default: all of HOOK_ACTIONS).
HOOK_ACTIONS = ("snapshot", "sync", "backup-now")

def hook_argv(t, which, action):
    """argv for the target's `pre_cmd`/`post_cmd` around `action`, or None when not configured or the
    action isn't hooked. Only data-moving actions can be hooked, whatever hook_actions says."""
    cmd = t.get(f"{which}_cmd")
    if not cmd or action not in HOOK_ACTIONS:
        return None
    acts = t.get("hook_actions") or HOOK_ACTIONS
    if isinstance(acts, str):
        acts = [acts]
    if action not in acts:
        return None
    return ["timeout", str(int(t.get("hook_timeout_s", 600))), "sh", "-c", str(cmd)]

def hook_env(t, action, result=None):
    env = {"CAIRN_ACTION": action, "CAIRN_TARGET": str(t.get("name") or ""),
           "CAIRN_SOURCE": str(t.get("source") or "")}
    if result:
        env["CAIRN_RESULT"] = result
    return env

def hook_shell(t, which, action, result_expr=None):
    """The hook as one shell line (for detached job scripts), or None. result_expr is inserted
    unquoted so it can be a shell variable like "$r"."""
    argv = hook_argv(t, which, action)
    if not argv:
        return None
    env = hook_env(t, action)
    pre = " ".join(f"{k}={shlex.quote(v)}" for k, v in env.items())
    if result_expr:
        pre += f" CAIRN_RESULT={result_expr}"
    return f"{pre} {shlex.join(argv)}"

def hook_note(t, action):
    """One line describing the hooks a dry-run did NOT run, or '' when none apply."""
    bits = [f"{w}_cmd: {t[w + '_cmd']}" for w in ("pre", "post") if hook_argv(t, w, action)]
    return ("hooks (not run in dry-run): " + "; ".join(bits)) if bits else ""

def run_hooked(t, action, cmd, timeout):
    """Run `cmd` wrapped by the target's pre/post hooks. Returns (rc, combined output). With no hooks
    this is exactly run(cmd) with stdout+stderr joined."""
    pre, post = hook_argv(t, "pre", action), hook_argv(t, "post", action)
    if not pre and not post:
        rc, so, se = run(cmd, timeout=timeout)
        return rc, so + se
    parts, rc, result = [], 0, "ok"
    if pre:
        prc, pso, pse = run(pre, timeout=int(pre[1]) + 5, env=hook_env(t, action))
        parts.append(f"[pre_cmd exit {prc}] {(pso + pse).strip()}".rstrip())
        if prc != 0:
            rc, result = prc, "skipped"
            parts.append("pre_cmd failed - action skipped")
    if result != "skipped":
        rc, so, se = run(cmd, timeout=timeout)
        parts.append((so + se).strip())
        result = "ok" if rc == 0 else "fail"
    if post:
        prc, pso, pse = run(post, timeout=int(post[1]) + 5, env=hook_env(t, action, result))
        parts.append(f"[post_cmd exit {prc}] {(pso + pse).strip()}".rstrip())
        if prc != 0 and rc == 0:
            rc = prc
            parts.append("post_cmd failed")
    return rc, "\n".join(x for x in parts if x)

# Restore $2 into the folder $1 as $3 (or $3-2, -3... when that name is taken: two files of one name can be
# restored in the same second). The version is looked for before the folder is made, because on an unmounted
# dataset that folder would land in the bare mountpoint. The copy gets its name once it is complete, so one
# cut short by a full disk can't pass for the real file; `timeout` ends it before the agent gives up on this
# shell, which would leave cp running. stdout is "'<src>' -> '<dest>'", which the dashboard reads.
_RESTORE_SH = """
[ -e "$2" ] || [ -L "$2" ] || { echo "$2 is not there (is the dataset mounted, and the snapshot still kept?)" >&2; exit 1; }
mkdir -p -- "$1" || exit 1
d=$3; n=1
while [ -e "$d" ] || [ -L "$d" ] || [ -e "$d.partial" ] || [ -L "$d.partial" ]; do n=$((n+1)); d=$3-$n; done
if timeout -k 10 %d cp -a -- "$2" "$d.partial" && mv -T -- "$d.partial" "$d"; then
  printf "'%%s' -> '%%s'\\n" "$2" "$d"
else
  if [ -d "$d.partial" ] && [ ! -L "$d.partial" ]; then
    echo "The restore did not finish. What was copied is in $d.partial" >&2
  else
    rm -f -- "$d.partial"
    echo "The restore did not finish. Nothing was kept" >&2
  fi
  exit 1
fi
"""

def build_command(action, t, opts=None):
    """Map (action, target) -> argv from the TRUSTED local target config. Never from the wire.
    Returns (argv|None, error|None). The action allowlist for the agent's executor."""
    opts = opts or {}
    typ = t.get("type"); src = t.get("source")
    if action == "aide-accept":
        # acknowledge AIDE pending changes: one path (opts.path) or all. The path is only ever an
        # ARGUMENT to the root-owned checker, which matches it against its own pending list.
        if typ != "aide":
            return None, f"'aide-accept' not allowed for type '{typ}'"
        p = opts.get("path")
        if p is not None and (not str(p).startswith("/") or "\n" in str(p) or "\x00" in str(p)):
            return None, "aide-accept path must be an absolute path"
        return ["sudo", "-n", _aide_cmd(t), "--accept"] + ([str(p)] if p else []), None
    if action == "snapshot":
        if not src:
            return None, "target has no source dataset"
        if t.get("source_agent"):   # a received copy: a local snapshot makes the next pull fail
            return None, (f"'{t.get('name')}' is a copy pulled from '{t['source_agent']}': snapshotting it here "
                          "would break the next pull. Snapshot the source instead")
        return ["zfs", "snapshot", f"{src}@cairn-manual-{time.strftime('%Y%m%dT%H%M%S')}"], None
    if action == "sync":
        if typ != "zfs-repl":
            return None, f"'sync' not allowed for type '{typ}'"
        dst = t.get("dest")
        if not src or not dst:
            return None, "target missing source/dest"
        if t.get("dest_agent"):
            return None, (f"'{t.get('name')}' is replicated by the '{t['dest_agent']}' agent, which pulls it: "
                          "use Replicate now on that agent's card")
        cmd = ["syncoid", "--no-privilege-elevation", "--no-stream"]
        if t.get("encrypted"):
            # raw send (-w) for zero-knowledge replicas: the destination stays encrypted with its
            # key unavailable. A non-raw send would need the dest key loaded ("inherited key must be
            # loaded") and would defeat the zero-knowledge property.
            cmd.append("--sendoptions=w")
        if not opts.get("create_snapshot", True):
            cmd.append("--no-sync-snap")
        return cmd + [src, dst], None
    if action == "backup-now":
        # Incremental backup of a live source onto a removable 2nd-leg drive. rsync only for now
        # (borg/restic later). ADDITIVE by default (no --delete): a stale/diverged drive is never
        # auto-clobbered - set `mirror: true` on the target to opt into --delete. The agent's handler
        # guards presence/rw and stamps the drive on success; here we only build the argv.
        if typ != "removable":
            return None, f"'backup-now' not allowed for type '{typ}'"
        tool = t.get("tool", "rsync")
        if tool != "rsync":
            return None, f"backup tool '{tool}' not supported yet (rsync only)"
        dest, why = removable_confine(t.get("mount"), t.get("dest_subpath"))
        if t.get("mount") and why:
            return None, why
        if not src or not dest:
            return None, "removable target needs source + mount"
        dry = bool(opts.get("dryrun"))
        # mirror (--delete) is opt-in and dangerous. Per-click `opts.mirror` wins; else the target's
        # `mirror` default; else off. A stale/diverged drive is never clobbered unless explicitly asked.
        mirror = opts.get("mirror")
        if mirror is None:
            mirror = t.get("mirror")
        # -X carries xattrs (mcz's user.b3sig hash-at-rest) onto the drive, so future verification is a
        # free xattr compare; -H preserves the dataset's internal hardlinks (space saving carries over);
        # -h makes the --stats sizes human-readable in the result/log (this rsync's output isn't parsed,
        # unlike the census, so -h is safe here).
        cmd = ["rsync", "-aHXh", "--stats", "--filter=" + PROTECT_MARKER_FILTER]
        # Persistent, appended rsync log (real runs only - a dry run's "would transfer" lines would
        # pollute the record of actual backups; dry output still comes back in the intent result).
        # --info=progress2 emits ONE running whole-transfer line (bytes / % / rate / ETA), rewritten via
        # \r; the detached runner's reaper parses its tail each loop and posts progress to the dashboard,
        # so a long backup shows an ETA instead of a static 'claimed'. Real runs only (a dry run is quick).
        if not dry:
            cmd += ["--info=progress2", "--log-file", _removable_log_path(t)]
        if dry:
            cmd.append("-n")
        exc = t.get("exclude") or []
        if mirror:
            cmd.append("--delete")
            if exc and opts.get("prune_excluded"):   # OPT-IN: also remove excluded folders from the
                cmd.append("--delete-excluded")       # drive (reclaim their space); default leaves them
        for ex in exc:
            cmd += ["--exclude", str(ex)]
        # trailing slashes: copy the CONTENTS of src into dest
        return cmd + ["--", src.rstrip("/") + "/", dest.rstrip("/") + "/"], None
    if action == "scrub":
        if typ != "zfs-local":
            return None, f"'scrub' not allowed for type '{typ}'"
        pool = (src or "").split("/")[0]
        if not pool:
            return None, "no pool for scrub"
        # `zpool scrub` needs root: ZFS delegation (`zfs allow`) covers dataset-level `zfs` verbs only,
        # never `zpool` sub-commands, so a bare `zpool scrub` fails "permission denied" for the user-mode
        # agent. Go through a root-owned, sudoers-pinned wrapper (same pattern as the SMART probe) that
        # hard-constrains to `zpool scrub <existing-pool>`. Provisioned by grant-access.sh --scrub.
        wrapper = os.environ.get("CAIRN_ZPOOL_WRAPPER", "/opt/cairn/phase1/zpool-scrub.sh")
        if os.geteuid() == 0:            # a root agent scrubs directly; the wrapper may not be installed
            return (["zpool", "scrub", pool], None)
        return (["sudo", "-n", wrapper, pool], None)
    if action == "pull":
        # Vault-side on-demand replication: pull THIS replica's set from home via the restricted key.
        # The set name is the target name (replication.conf SET names == the dataset targets), and the
        # runner only pulls a SET that exists in this host's own replication.conf - so the wire can't
        # make it pull anything unconfigured.
        name = t.get("name")
        if not name:
            return None, "pull needs a target name"
        runner = str(HERE.parent / "replication" / "vault-pull.sh")
        if not os.path.isfile(runner):
            return None, "no replication runner (this host isn't a pull vault)"
        return [runner, "--only", name], None

    # ---- Phase 4: recovery-point catalog (httm) + guarded restore ----
    # All read-only or copy-only; paths validated to stay within the target's dataset.
    if action in ("recover-points", "recover-search", "recover-deleted", "restore"):
        if not src:
            return None, "recovery requires a dataset-backed target"
        if action == "recover-points":
            # FAST: list recovery points (snapshots) - no snapshot automount.
            return ["zfs", "list", "-Hp", "-t", "snapshot", "-o", "name,creation", "-s", "creation",
                    "-d", "1", src], None
        mp, err = _mountpoint(src)
        if err:
            return None, err
        rel = (opts.get("path") or "").lstrip("/")
        target_path, err = _safe_join(mp, rel)
        if err:
            return None, err
        if action == "recover-search":   # versions of a file/dir across snapshots (SLOW: automount)
            return NICE + ["httm", "--json", "--recursive", target_path], None
        if action == "recover-deleted":  # files gone from live but present in snapshots
            return NICE + ["httm", "--deleted=only", "--recursive", "--json", target_path], None
        if action == "restore":
            # copy a chosen snapshot version to a staging dir; NEVER overwrite a live file.
            version = opts.get("version") or ""     # absolute path inside .zfs/snapshot/...
            # Only the folder is resolved: a version that is itself a link is restored as that link, not as
            # the file it points to, which may be today's live one.
            vdir, vname = os.path.split(version.rstrip("/"))
            rp, err = _validate_under(vdir, mp)
            if not err and vname in ("", ".", ".."):
                err = "not a file or folder"
            if err:
                return None, f"bad version path: {err}"
            rp = os.path.join(rp, vname)
            # dest (API-only; the dashboard always uses the default) must stay inside the dataset too.
            staging = opts.get("dest") or os.path.join(mp, ".cairn-restores")
            sp, err = _validate_under(staging, mp)
            if err:
                return None, f"bad restore dest: {err}"
            dest = os.path.join(sp, vname + f".restored-{time.strftime('%Y%m%dT%H%M%S')}")
            # Paths go in as positional args, never interpolated into the script.
            limit = max(60, int(os.environ.get("CAIRN_ACTION_TIMEOUT", "7200")) - 60)
            return ["sh", "-c", _RESTORE_SH % limit, "cairn-restore", sp, rp, dest], None
    return None, f"unknown action '{action}'"

def build_dryrun(action, t, opts=None):
    """A SAFE dry-run that shows the REAL projected result. Returns (argv, note):
      - argv set  -> run it; it uses a native dry-run flag (`zfs send -nvP` for replication) or a
        read-only probe (`zpool status` for scrub) - real output, zero side effects.
      - argv None -> no meaningful native dry-run; `note` explains what the real run would do.
    syncoid 2.2 has no --dryrun and `zfs snapshot`/`zpool scrub` have no -n, hence the split."""
    opts = opts or {}
    src = t.get("source")
    if action == "sync":
        dst = t.get("dest")
        if not src or not dst:
            return None, "target missing source/dest"
        ssnaps = zfs_snapshots(src)
        if not ssnaps:
            return None, "source has no snapshots to send"
        newest_src = ssnaps[-1][0]
        raw = ["-w"] if t.get("encrypted") else []                    # match the real (raw) send
        dsnaps = zfs_snapshots(dst)
        if not dsnaps:
            return ["zfs", "send", "-nvP"] + raw + [newest_src], None  # first sync = full send estimate
        dguids = {g for _, g, _ in dsnaps}
        common = [s for s in ssnaps if s[1] in dguids]
        if not common:
            return None, "no snapshot in common with the destination - diverged; needs a manual base"
        base = max(common, key=lambda x: x[2])[0]
        if base == newest_src:
            return None, "already up to date - 0 bytes pending to the destination"
        return ["zfs", "send", "-nvP"] + raw + ["-I", base, newest_src], None  # real incremental estimate
    if action == "scrub":
        pool = (src or "").split("/")[0]
        return (["zpool", "status", pool], None) if pool else (None, "no pool for scrub")
    if action == "snapshot":
        return None, f"'zfs snapshot' has no dry-run - would create {src}@cairn-manual-<timestamp>"
    if action == "pull":
        return None, f"would pull the '{t.get('name')}' replication set from home now (syncoid, resumable)"
    if action in ("recover-points", "recover-search", "recover-deleted"):
        return build_command(action, t, opts)                          # read-only anyway
    if action == "restore":
        return None, "would copy the chosen snapshot version into the staging dir (copy-only, never overwrites live)"
    if action == "aide-accept":
        return None, (f"would acknowledge AIDE pending change {opts['path']}" if opts.get("path")
                      else "would acknowledge ALL AIDE pending changes")
    return None, f"no dry-run for '{action}'"

def _nice_prefix():
    """CPU/IO politeness prefix for the heavy httm scans, so a walk yields to real work on the box.
    IMPORTANT: ionice's classes only affect the Linux CFQ/BFQ scheduler and are effectively a NO-OP on
    ZFS (ZFS uses its own ZIO scheduler), so on a ZFS pool the real disk-load control is cadence and
    off-peak scheduling (see the agent's walk window), NOT this. `nice` still helps the CPU-bound tree
    walk + JSON build, and ionice does help on any non-ZFS dataset, so include both when present."""
    pre = []
    if shutil.which("ionice"):
        pre += ["ionice", "-c3"]        # idle IO class (no-op on ZFS, helps ext4/btrfs/etc.)
    if shutil.which("nice"):
        pre += ["nice", "-n19"]         # lowest CPU priority
    return pre

NICE = _nice_prefix()

def build_recovery_walk(kind, t):
    """argv for a per-dataset recovery-manifest walk (read-only). 'deleted' = files gone from live but
    still in snapshots. --recursive to cover the tree, --one-filesystem so a parent dataset's walk does
    NOT descend into child datasets (each child dataset walks itself -> smaller, non-overlapping blobs),
    --no-live so only snapshot versions are returned."""
    if kind != "deleted":
        return None, f"unknown recovery-walk kind '{kind}'"
    src = t.get("source")
    if not src:
        return None, "recovery walk requires a dataset-backed target"
    mp, err = _mountpoint(src)
    if err:
        return None, err
    return NICE + ["httm", "--deleted=only", "--recursive", "--one-filesystem", "--no-live", "--json", mp], None

def reduce_deleted_manifest(raw_json, cap=2000):
    """Collapse httm's deleted-files output to ONE (newest) version per path, newest-modified first,
    capped to `cap` entries, so the stored manifest stays small (a dataset can have tens of thousands of
    deleted-in-snapshot files, e.g. after an rmlint pass).

    httm's RECURSIVE json is a STREAM of concatenated pretty-printed objects (one per directory), not a
    single object, so we raw_decode successively and merge. Each object is
    {"<path>": [ {"path":..., "metadata":{"size":..., "modify_time":...}}, ... ]}. This framing is
    UNDOCUMENTED (the README only shows a single-file --json giving one object), so we also accept a single
    object and a top-level array of such objects - if a future httm switches form, this still works.
    Returns (json_string, total_found): json holds up to `cap` newest entries as
    {"<path>": {"path","size","modify_time","versions"}}; total_found is the full count before the cap.
    Newest is by parsed modify_time (httm format "Tue Sep 08 08:35:48 2026"), -1 when it won't parse."""
    import datetime

    def _mt(v):
        s = ((v or {}).get("metadata") or {}).get("modify_time") or ""
        try:
            return datetime.datetime.strptime(s, "%a %b %d %H:%M:%S %Y").timestamp()
        except (ValueError, TypeError):
            return -1.0

    text = raw_json or ""
    dec = json.JSONDecoder()
    merged, i, n = {}, 0, len(text)
    while i < n:
        while i < n and text[i] in " \t\r\n":   # skip whitespace between concatenated objects
            i += 1
        if i >= n:
            break
        try:
            obj, i = dec.raw_decode(text, i)
        except ValueError:
            break   # partial/garbage tail - stop, keep what parsed
        # accept a per-directory object (today), or a future top-level array of such objects
        for chunk in (obj if isinstance(obj, list) else [obj]):
            if isinstance(chunk, dict):
                for path, vers in chunk.items():
                    if isinstance(vers, list) and vers:
                        merged.setdefault(path, []).extend(vers)

    rows = []
    for path, vers in merged.items():
        newest = max(vers, key=_mt)
        md = newest.get("metadata") or {}
        rows.append((_mt(newest), path, {"path": newest.get("path") or "", "size": md.get("size") or "",
                                         "modify_time": md.get("modify_time") or "", "versions": len(vers)}))
    rows.sort(key=lambda r: r[0], reverse=True)   # newest-modified first (most likely recovery targets)
    out = {path: rec for _, path, rec in rows[:cap]}
    return json.dumps(out), len(rows)

def _scan_files(base, cap):
    """DFS the live directory tree under `base`, staying on ONE filesystem (skip child-dataset mounts,
    like --one-filesystem) and NOT following symlinks. Returns (files, truncated, scanned). Skips .zfs and
    the .cairn-restores staging dir. Bounded to `cap` files. This replaces httm --recursive for versions,
    which panics outside interactive mode - we enumerate ourselves and hand explicit files to httm."""
    files, truncated, scanned = [], False, 0
    try:
        base_dev = os.stat(base).st_dev
    except OSError as e:
        return files, False, 0
    stack = [base]
    while stack and len(files) < cap:
        d = stack.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for e in entries:
            if e.name in (".zfs", ".cairn-restores", ".bm-restores"):
                continue
            try:
                if e.is_symlink():
                    continue
                if e.is_dir(follow_symlinks=False):
                    if e.stat(follow_symlinks=False).st_dev == base_dev:   # don't cross into child datasets
                        stack.append(e.path)
                elif e.is_file(follow_symlinks=False):
                    scanned += 1
                    files.append(e.path)
                    if len(files) >= cap:
                        truncated = True
                        break
            except OSError:
                continue
    return files, truncated, scanned

def build_dirtree(t, cap=20000):
    """CHEAP directory structure (folders only - no files, no httm) for navigation. os.scandir dirs on one
    filesystem, skipping .zfs and the restore staging dirs. Returns (result, err); result = {tree, count,
    truncated} where tree is a nested {dirname: subtree}. This is what seeds the Versions browser so you
    navigate real folders instead of guessing a path; version history is scanned per-folder on demand."""
    src = t.get("source")
    if not src:
        return None, "dirtree requires a dataset-backed target"
    mp, err = _mountpoint(src)
    if err:
        return None, err
    try:
        base_dev = os.stat(mp).st_dev
    except OSError as e:
        return None, str(e)
    root = {}
    stack = [(mp, root)]
    count, truncated = 0, False
    while stack and count < cap:
        d, node = stack.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for e in entries:
            if e.name in (".zfs", ".cairn-restores", ".bm-restores"):
                continue
            try:
                if e.is_symlink() or not e.is_dir(follow_symlinks=False):
                    continue
                if e.stat(follow_symlinks=False).st_dev != base_dev:   # don't cross into child datasets
                    continue
            except OSError:
                continue
            child = {}
            node[e.name] = child
            stack.append((e.path, child))
            count += 1
            if count >= cap:
                truncated = True
                break
    return {"tree": root, "count": count, "truncated": truncated}, None

def _reduce_versions(merged, mp, show_cap, ver_cap):
    """Pure: turn {abs_path: [version dicts]} (merged httm --json output) into the browsable result. Keep
    only files that have real HISTORY (at least one snapshot version, i.e. a version path != the live
    path); newest-first, capped. Returns (files_dict, total_with_history). files_dict is keyed by path
    relative to the mountpoint -> list of {path,size,modify_time,live}."""
    import datetime

    def _mt(v):
        s = ((v or {}).get("metadata") or {}).get("modify_time") or ""
        try:
            return datetime.datetime.strptime(s, "%a %b %d %H:%M:%S %Y").timestamp()
        except (ValueError, TypeError):
            return -1.0

    rows = []
    for p, vers in merged.items():
        if not isinstance(vers, list):
            continue
        if not any(isinstance(v, dict) and (v.get("path") or "") != p for v in vers):
            continue   # only a live version -> nothing to restore
        vs = sorted((v for v in vers if isinstance(v, dict)), key=_mt, reverse=True)[:ver_cap]
        entries = [{"path": v.get("path") or "", "size": (v.get("metadata") or {}).get("size") or "",
                    "modify_time": (v.get("metadata") or {}).get("modify_time") or "",
                    "live": (v.get("path") or "") == p} for v in vs]
        rel = os.path.relpath(p, mp) if mp else p
        rows.append((rel, entries))
    total = len(rows)
    rows.sort(key=lambda r: r[0].lower())
    return {rel: entries for rel, entries in rows[:show_cap]}, total

def scan_versions(t, rel, scan_cap=1500, show_cap=300, ver_cap=15, timeout=900, budget=None):
    """Folder-wide version history for a dataset-backed target, WITHOUT httm --recursive: enumerate the
    files under <mountpoint>/<rel> ourselves, then run `httm --json` on them in batches and merge. rel may
    also name a single file. `budget` (seconds) caps total wall-clock across batches so a whole-dataset
    nightly scan can't run away (it stops early and marks the result truncated). Returns (result_dict,
    err); result = {path, files, total, shown, truncated, scanned}."""
    why = httm_unavailable()
    if why:
        return None, why
    src = t.get("source")
    if not src:
        return None, "versions requires a dataset-backed target"
    mp, err = _mountpoint(src)
    if err:
        return None, err
    base, err = _safe_join(mp, rel or "")
    if err:
        return None, err
    if os.path.isfile(base):
        files, truncated, scanned = [base], False, 1
    elif os.path.isdir(base):
        files, truncated, scanned = _scan_files(base, scan_cap)
    else:
        return None, f"no such file or folder under the dataset: {rel or '/'}"
    merged = {}
    deadline = (time.time() + budget) if budget else None
    budget_hit = False
    for i in range(0, len(files), 400):                     # batch: keep argv well under ARG_MAX
        if deadline and time.time() > deadline:             # wall-clock budget (nightly whole-dataset scan)
            budget_hit = True
            break
        # --omit-ditto drops snapshot versions identical to live (same size+mtime), so an unchanged file
        # collapses to just its live version and gets filtered out below - only genuinely-changed files
        # survive. (--omit-ditto is safe here; it only panics when paired with --recursive.)
        rc, out, _ = run(NICE + ["httm", "--json", "--omit-ditto"] + files[i:i + 400], timeout=timeout)
        if not out:
            continue
        try:
            o = json.loads(out)
        except ValueError:
            continue
        if isinstance(o, dict):
            for p, vers in o.items():
                if isinstance(vers, list):
                    merged.setdefault(p, []).extend(vers)
    # key files relative to the SCANNED folder (not the mountpoint) so the dashboard tree starts cleanly
    # at the scan root; for a single-file scan, relative to its parent so the filename shows.
    treebase = base if os.path.isdir(base) else os.path.dirname(base)
    fdict, total = _reduce_versions(merged, treebase, show_cap, ver_cap)
    return {"path": rel or "", "files": fdict, "total": total, "shown": len(fdict),
            "truncated": truncated or budget_hit or (total > len(fdict)), "scanned": scanned}, None

def _mountpoint(ds):
    rc, out, _ = run(["zfs", "get", "-H", "-o", "value", "mountpoint", ds])
    mp = out.strip()
    if rc != 0 or not mp or mp in ("none", "legacy", "-"):
        return None, f"dataset {ds} has no usable mountpoint ({mp or 'unknown'})"
    return mp, None

def _safe_join(mp, rel):
    """Join a user-supplied RELATIVE path onto a mountpoint, refusing any escape."""
    full = os.path.realpath(os.path.join(mp, rel))
    root = os.path.realpath(mp)
    if full != root and not full.startswith(root + os.sep):
        return None, f"path escapes dataset root {root}"
    return full, None

def _validate_under(path, mp):
    if not path:
        return None, "empty path"
    full = os.path.realpath(path)
    root = os.path.realpath(mp)
    if full != root and not full.startswith(root + os.sep):
        return None, f"path {full} not under {root}"
    return full, None

# ---------- main ----------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--db", default=None)
    ap.add_argument("--targets", default=None)
    ap.add_argument("--alert", action="store_true", help="send notify.sh alerts for WARN/CRIT")
    ap.add_argument("--print", dest="pr", action="store_true", help="print a summary table")
    a = ap.parse_args()
    load_env()
    db = a.db or os.environ.get("CAIRN_DB", "/var/lib/cairn/cairn.db")
    tf = a.targets or os.environ.get("CAIRN_TARGETS", str(HERE.parent / "targets.yaml"))
    cfg = yaml.safe_load(Path(tf).read_text())
    defaults = {**DEFAULT_THRESHOLDS, **cfg.get("defaults", {})}; scrub_cad = cfg.get("scrub_cadence", {})
    now = int(time.time())

    Path(db).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db); ensure_schema(conn)
    rows = []
    for sub, st in collect_all(cfg, now):
        tid = upsert_target(conn, sub)
        write_status(conn, tid, st, now)
        if a.alert:
            alert(st, sub["name"])
        rows.append((sub["name"], st.get("severity", "UNKNOWN"), st))
    conn.commit()
    # prune status older than 90 days
    conn.execute("DELETE FROM status WHERE ts < ?", (now - 90 * DAY,))
    conn.commit(); conn.close()

    if a.pr or not a.alert:
        order = {"CRIT": 0, "WARN": 1, "UNKNOWN": 2, "OK": 3}
        for name, sev, st in sorted(rows, key=lambda r: order.get(r[1], 9)):
            extra = ""
            if st.get("repl_lag_s") is not None: extra += f" lag={st['repl_lag_s']//3600}h"
            if st.get("pool_cap_pct") is not None: extra += f" cap={st['pool_cap_pct']}%"
            if st.get("last_error"): extra += f" err={st['last_error'][:60]}"
            print(f"  {sev:8} {name:28}{extra}")
    ncrit = sum(1 for _, s, _ in rows if s == "CRIT")
    nwarn = sum(1 for _, s, _ in rows if s == "WARN")
    print(f"[collector] {len(rows)} targets  CRIT={ncrit} WARN={nwarn}  db={db}")
    return 1 if ncrit else 0

if __name__ == "__main__":
    sys.exit(main())
