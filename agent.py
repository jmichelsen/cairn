#!/usr/bin/env python3
"""cairn agent - one uniform agent for ANY host (local main host or remote vault).

Talks ONLY to the API over HTTP - localhost or a public URL + token. Same code regardless of
distance; the only difference is CAIRN_API_URL + CAIRN_API_TOKEN + CAIRN_AGENT_NAME. Two capabilities:

  report  (always)  - collect THIS host's backup status and POST it to the API.
  execute (opt-in)  - poll the API for intents assigned to this agent, run them, POST results.
                      Commands are built from THIS agent's TRUSTED local config (targets.yaml),
                      never from the wire. Needs root / zfs-delegation on this host.

Report-only agents need no privilege beyond reads. There is no file-based path - every host,
near or far, uses this one HTTP agent.

Env: CAIRN_API_URL, CAIRN_API_TOKEN, CAIRN_AGENT_NAME, CAIRN_TARGETS, CAIRN_CAN_EXECUTE(0/1),
     CAIRN_INTERVAL, CAIRN_DRYRUN(0/1), CAIRN_ACTION_TIMEOUT
Run: agent.py [--once]
"""
import base64, gzip, json, os, re, shlex, signal, socket, sys, time, urllib.request, urllib.error, urllib.parse
from pathlib import Path

HOSTNAME = socket.gethostname().split(".")[0]   # source-server namespace for cairn/<host>/<dataset>

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "phase1"))
import collector as C            # adapter library: collect_all, build_command, run, STATUS_COLS
import drill as D                # restore drill: read files back from a copy and compare (read-only)
try:
    import yaml
except ImportError:
    sys.exit("PyYAML required")

C.load_env()                     # pull /config/cairn.env if present
def _e(k, d=None): return os.environ.get(k, d)
API      = _e("CAIRN_API_URL", "http://localhost:8929").rstrip("/")
# Two ways to authenticate:
#  - CAIRN_ENROLL_SECRET (preferred): the long-lived per-agent secret; the agent trades it for a
#    short-lived access token via /enroll and auto-re-enrolls on 401 (so forced rotation self-heals).
#  - CAIRN_API_TOKEN (simple/legacy): a static access token, no rotation.
ENROLL_SECRET = _e("CAIRN_ENROLL_SECRET", "")
_access = {"token": _e("CAIRN_API_TOKEN", "")}
NAME     = _e("CAIRN_AGENT_NAME") or "local"   # empty counts as unset
TARGETS  = _e("CAIRN_TARGETS", str(HERE / "targets.yaml"))
CAN_EXEC = _e("CAIRN_CAN_EXECUTE", "0") == "1"
INTERVAL = int(_e("CAIRN_INTERVAL", "900"))
DRYRUN   = _e("CAIRN_DRYRUN", "0") == "1"
TIMEOUT  = int(_e("CAIRN_ACTION_TIMEOUT", "7200"))
# Nightly recovery-manifest walk. The walk is disk-heavy (it crosses every snapshot), and ionice does
# NOT throttle ZFS, so the real protection is OFF-PEAK scheduling + doing one dataset at a time:
#   RECOVER_WALK_HOURS  local-hour window the walk may run in, end-exclusive ("1-6" = 01:00-05:59; wraps,
#                       e.g. "22-6" = 22:00-05:59; "" = anytime). Keeps the walk off the disks by day.
#   RECOVER_WALK_MAX    datasets per loop (default 1, so load is spread across loops, not packed).
#   RECOVER_WALK_TIMEOUT per-dataset cap so one huge dataset can't run away.
RECOVER_WALK_HOURS   = _e("CAIRN_RECOVER_WALK_HOURS", "1-6")
RECOVER_WALK_MAX     = int(_e("CAIRN_RECOVER_WALK_MAX", "1"))
RECOVER_WALK_TIMEOUT = int(_e("CAIRN_RECOVER_WALK_TIMEOUT", "900"))
# Nightly the agent seeds a CHEAP directory tree (folders only, no httm) so Versions opens into real
# folders to browse; version history is scanned per-folder ON DEMAND. VERS_* bound those on-demand scans.
DIRTREE_CAP          = int(_e("CAIRN_DIRTREE_CAP", "20000"))
VERS_SCAN_CAP        = int(_e("CAIRN_VERS_SCAN_CAP", "6000"))
VERS_SHOW_CAP        = int(_e("CAIRN_VERS_SHOW_CAP", "1200"))
VERS_BUDGET          = int(_e("CAIRN_VERS_BUDGET", "300"))

# Restore drill (phase1/drill.py). The API says which copies are due (about monthly); a ZFS copy is
# drilled in the off-peak window above, a removable drive whenever it is plugged in.
#   DRILL      0 switches the scheduled drill off on this agent (the dashboard button still works).
#   DRILL_MAX  copies drilled per loop, so the reads are spread out.
DRILL                = _e("CAIRN_DRILL", "1").strip().lower() not in ("0", "off", "no", "false")
DRILL_MAX            = int(_e("CAIRN_DRILL_MAX", "2"))

def _in_walk_window():
    """True if now (agent-local time) is inside RECOVER_WALK_HOURS. Supports a wrapping window (22-6)."""
    spec = (RECOVER_WALK_HOURS or "").strip()
    if not spec:
        return True
    try:
        a, b = (int(x) for x in spec.split("-", 1))
    except ValueError:
        return True     # misconfigured window -> don't silently block walks forever
    h = time.localtime().tm_hour
    return (a <= h < b) if a <= b else (h >= a or h < b)
# Identify with a real User-Agent. urllib's default ("Python-urllib/X.Y") is a known-bot signature
# that CDNs/WAFs in front of the API (e.g. Cloudflare) reject with 403, so always send our own.
UA       = _e("CAIRN_USER_AGENT", "cairn-agent/1.0")
def _version():
    try:
        return _e("CAIRN_VERSION") or (HERE / "VERSION").read_text().strip() or "0.0.0"
    except Exception:
        return "0.0.0"
VERSION  = _version()

META_KEYS = ["type", "source", "dest", "tier", "location", "encrypted", "cadence"]

def enroll():
    """Trade the enrollment secret for a fresh short-lived access token."""
    if not ENROLL_SECRET:
        raise RuntimeError("got 401 and no CAIRN_ENROLL_SECRET to re-enroll with")
    req = urllib.request.Request(f"{API}/api/v1/backup/enroll", data=b"{}", method="POST",
          headers={"Content-Type": "application/json", "X-Backup-Enroll": ENROLL_SECRET, "User-Agent": UA})
    with urllib.request.urlopen(req, timeout=30) as r:
        j = json.loads(r.read())
    _access["token"] = j["access_token"]
    print(f"enrolled: fresh access token (expires_in {j.get('expires_in')}s)")

def api_call(method, path, body=None, _retry=True):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{API}{path}", data=data, method=method,
          headers={"Content-Type": "application/json", "X-Backup-Token": _access["token"], "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read() or "null")
    except urllib.error.HTTPError as e:
        # 401 with an enrollment secret => our access token was rotated/expired; re-enroll + retry once.
        if e.code == 401 and ENROLL_SECRET and _retry:
            enroll()
            return api_call(method, path, body, _retry=False)
        raise

def do_report(cfg):
    items = []
    for tgt, st in C.collect_all(cfg):
        item = {"name": tgt["name"], "severity": st.get("severity", "UNKNOWN")}
        for k in META_KEYS:
            if tgt.get(k) is not None:
                item[k] = tgt[k]
        for k in C.STATUS_COLS:
            if st.get(k) is not None:
                item[k] = st[k]
        items.append(item)
    resp = api_call("POST", "/api/v1/backup/report",
                    {"agent": NAME, "ts": int(time.time()), "can_execute": CAN_EXEC,
                     "interval": INTERVAL, "version": VERSION, "hostname": HOSTNAME, "statuses": items,
                     "update": _update_report()}) or {}
    for x in resp.get("refused") or []:
        print(f"  NOT MONITORED: the server refused target {x.get('name')!r}: {x.get('why')}. Rename it in targets.yaml")
    return len(items), resp.get("update")

UPDATE_GIVE_UP = 3600       # an updater still going after this long hangs: call it failed, allow another
_update_mem = {}            # the last update when it couldn't be written down

def _update_path():
    return os.path.join(C._cairn_state_dir(), "self-update.json")

def _update_rec():
    """The last update this agent was asked for: {id, from, started, out, done} or {id, error}; {} if none."""
    if _update_mem:
        return _update_mem
    try:
        with open(_update_path()) as f:
            d = json.load(f)
    except (OSError, ValueError):
        return {}
    whole = isinstance(d, dict) and isinstance(d.get("id"), int) and isinstance(d.get("started"), (int, float)) \
        and isinstance(d.get("out"), str) and isinstance(d.get("done"), str)
    return d if whole else {}

def _update_report():
    """What became of the last update, sent with every report: {id, state, output}. The id tells the server
    its request arrived (until then it asks again). {} = no update yet."""
    rec = _update_rec()
    if not rec:
        return {}
    age, note = time.time() - rec["started"], rec.get("error") or ""
    if rec.get("error"):
        state = "failed"
    elif os.path.exists(rec["done"]) and _tail(rec["done"], 64).strip():
        ok = _tail(rec["done"], 64).strip() == "0"
        # exit 0 on the version it started from: there was nothing newer to fetch
        state = "failed" if not ok else "ok" if VERSION != rec.get("from") else "unchanged"
    elif age < 60 or (age < UPDATE_GIVE_UP and _job_running(rec)):
        state = "running"
    elif VERSION != rec.get("from"):
        state = "ok"
    else:
        state = "failed"
        note = "the updater is still running after an hour" if _job_running(rec) else "the updater stopped before it finished"
    # colour codes out, and any password in a git remote's address
    text = re.sub(r"\x1b\[[0-9;]*m", "", _tail(rec.get("out"), 4096))
    text = re.sub(r"://[^/\s@]+@", "://", text)
    text = "\n".join([ln.strip() for ln in text.splitlines() if ln.strip()][-8:] + ([note] if note else []))
    return {"id": rec["id"], "state": state, "output": text[-1500:]}

def self_update(req=True):
    """The control plane asked this agent to update. Run install.sh --update detached, in its own cgroup, so
    the agent restart it performs doesn't kill the updater mid-flight. `req` is the id of the request; the
    server repeats it until a report carries it back, so each runs once (a server before 0.65.5 says True,
    once). Returns True when an updater was started."""
    global _update_mem
    prev, now = _update_rec(), int(time.time())
    rid = now if req is True else int(req)
    if rid == prev.get("id"):
        return False
    if prev and _update_report()["state"] == "running":
        print("update requested, but one is still running: waiting for it")
        return False
    out, done = (os.path.join(C._cairn_state_dir(), f"self-update-{rid}.{x}") for x in ("out", "done"))
    rec = {"id": rid, "from": VERSION, "started": now, "out": out, "done": done}
    print("update requested by control plane -> launching detached updater (install.sh --update)")
    # Written down before it starts: the restarted agent has to know which request it has already done.
    try:
        with open(_update_path() + ".tmp", "w") as f:
            json.dump(rec, f)
        os.replace(_update_path() + ".tmp", _update_path())
        _update_mem = {}
    except OSError as e:
        _update_mem = {"id": rid, "started": now, "error": f"the update was not started: can't write {_update_path()} ({e})"}
        return False
    _cleanup_job(prev)
    if not C.spawn_detached(f"exec bash {shlex.quote(str(HERE / 'install.sh'))} --update", out, done):
        _update_mem = {"id": rid, "started": now, "error": f"the updater could not be started (its files go in {C._cairn_state_dir()})"}
        return False
    return True

def _dataset_paths(cfg):
    """Monitored dataset-backed targets as [{name, path, source}]: path = the live root (zfs
    mountpoint resolved) rsync reads from; source = the dataset identity (e.g. mcz/mclife/Pics) used
    to slug its cairn/ subfolder. Feeds removable discovery, census, and link-driven backups."""
    out = []
    for t in cfg.get("targets", []):
        typ = t.get("type"); src = t.get("source")
        if not src or typ == "removable":
            continue
        if typ in ("zfs-local", "zfs-repl"):
            mp, err = C._mountpoint(src)
            if not err and mp:
                out.append({"name": t["name"], "path": mp, "source": src})
        elif os.path.isdir(src):
            out.append({"name": t["name"], "path": src, "source": src})
    return out

def _exlist(link):
    """Per-link rsync exclude patterns (JSON list on the link row), safe-parsed."""
    try:
        return json.loads((link or {}).get("excludes") or "[]")
    except (ValueError, TypeError):
        return []

def _jobs_path():
    return os.path.join(C._cairn_state_dir(), "detached-jobs.json")

def _jobs_load():
    try:
        with open(_jobs_path()) as f:
            return json.load(f) or {}
    except (OSError, ValueError):
        return {}

def _jobs_save(d):
    try:
        p = _jobs_path()
        with open(p + ".tmp", "w") as f:
            json.dump(d, f)
        os.replace(p + ".tmp", p)
        return True
    except OSError as e:
        print(f"  could not write {_jobs_path()}: {e}")
        return False

def _jobs_add(iid, rec):
    d = _jobs_load(); d[str(iid)] = rec; return _jobs_save(d)

def _jobs_del(iid):
    d = _jobs_load()
    if d.pop(str(iid), None) is not None:
        _jobs_save(d)

def _unsent_path():
    return os.path.join(C._cairn_state_dir(), "unsent-results.json")

def _unsent_load():
    try:
        with open(_unsent_path()) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}

def _unsent_save(d):
    try:
        with open(_unsent_path() + ".tmp", "w") as f:
            json.dump(d, f)
        os.replace(_unsent_path() + ".tmp", _unsent_path())
    except OSError as e:
        print(f"  could not write {_unsent_path()}: {e}")

def _refused(e):
    """The server answered and said no, so sending the same thing again can't help."""
    return isinstance(e, urllib.error.HTTPError) and 400 <= e.code < 500 and e.code not in (401, 408, 429)

def _post_result(iid, body):
    """Report how an action ended. Never raises: the action has already run and is not run again, so a
    result the server can't take now (it is restarting, the link is down) is kept on disk and sent later."""
    try:
        api_call("POST", f"/api/v1/backup/intents/{iid}/result", body)
        return
    except Exception as e:
        if _refused(e):
            print(f"  intent {iid}: the server refused the result: {e}")
            return
        print(f"  intent {iid}: result not delivered ({e}), will retry")
    d = _unsent_load(); d[str(iid)] = body; _unsent_save(d)

def _flush_results():
    """Send the results an earlier cycle could not deliver."""
    for iid, body in list(_unsent_load().items()):
        try:
            api_call("POST", f"/api/v1/backup/intents/{iid}/result", body)
        except Exception as e:
            if not _refused(e):
                raise                   # still down: keep this one and the rest
            print(f"  intent {iid}: the server refused the result: {e}")
        d = _unsent_load(); d.pop(iid, None); _unsent_save(d)

def _held_ids():
    """The actions this agent still has to report: backups running by themselves, and results the server
    couldn't take yet. Sent with every poll, so the server can tell a long backup from one that died before
    it started. None when a list is there but can't be read: say nothing rather than "none"."""
    ids = set()
    for path in (_jobs_path(), _unsent_path()):
        try:
            with open(path) as f:
                ids.update(int(i) for i in (json.load(f) or {}))
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError):
            return None
    return sorted(ids)

def _job_running(rec):
    """True while a detached job's shell is alive. The shell carries the done-marker's path in its own
    command line, so this holds across agent restarts and can't be fooled by a reused pid."""
    done = (rec.get("done") or "").encode()
    if not done:
        return False
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return False
    for pid in pids:
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                if done in f.read():
                    return True
        except OSError:
            pass
    return False

def _busy_drive(removable):
    """The id of a backup still writing to this drive, or None. A job younger than a minute counts even
    when its process isn't visible yet."""
    for iid, rec in _jobs_load().items():
        if rec.get("removable") != removable or os.path.exists(rec.get("done") or ""):
            continue
        if time.time() - int(rec.get("started") or 0) < 60 or _job_running(rec):
            return iid
    return None

def _tail(path, n=8192):
    """Last n bytes of a file as text (progress files grow with \\r spam - never read the whole thing)."""
    try:
        with open(path, "rb") as f:
            f.seek(0, 2); sz = f.tell(); f.seek(max(0, sz - n))
            return f.read().decode("utf-8", "replace")
    except (OSError, TypeError):
        return ""

def _report_progress(iid, rec):
    # Parse the rsync --info=progress2 tail + the current-dataset marker and post it, so a running
    # detached backup shows % / rate / ETA on the dashboard instead of a static 'claimed'.
    prog = C.parse_rsync_progress(_tail(rec.get("out")))
    label = _tail(rec.get("cur"), 256).strip() if rec.get("cur") else ""
    if not prog and not label:
        return
    body = {"label": label or None, "total": rec.get("nlinks")}
    if prog:
        body.update(prog)
    api_call("POST", f"/api/v1/backup/intents/{iid}/progress", body)

def _reap_detached():
    # Report any detached backup whose done-marker has appeared, and post live progress for those still
    # running. Survives an agent restart because the registry lives on disk. One job's error must not keep
    # the others from being reported; the job stays registered and is tried again next cycle.
    for iid, rec in list(_jobs_load().items()):
        try:
            _reap_job(iid, rec)
        except Exception as e:
            print(f"  reap: job {iid} not reported yet: {e}")

def _reap_job(iid, rec):
    now = int(time.time()); done, out = rec.get("done"), rec.get("out")
    if not (done and os.path.exists(done)):
        # 12h with no marker and no process -> the box went down mid-run: give up, stop tracking. A big
        # first copy to a slow drive can take longer than that, so a live process is never given up on.
        if now - int(rec.get("started", now)) > 43200 and not _job_running(rec) \
                and not (done and os.path.exists(done)):        # it may have finished while we looked
            _cleanup_job(rec); _jobs_del(iid)
            _post_result(iid, {"ok": False, "output": "detached backup produced no completion marker within 12h "
                                                      "(agent or box likely restarted mid-run)"})
            print(f"  reap: job {iid} abandoned (no marker in 12h)")
            return
        try:
            _report_progress(iid, rec)
        except Exception:
            pass   # progress is best-effort; never let it break the reap loop
        return
    try:
        finished = int(os.path.getmtime(done))
        code = open(done).read().strip()
    except OSError:
        finished, code = now, ""
    if not code and now - finished < 60:
        return      # the shell creates the marker a moment before it writes the exit code into it
    try:
        rc = int(code)
    except ValueError:
        rc = 1
    ok = rc == 0
    tail = _tail(out, 4096).strip()[-1600:]
    # Credit each dataset's freshness from the on-drive stamp the script wrote. When one dataset failed, the
    # others were still copied: a stamp from this run proves it. After a clean run an unreadable stamp only
    # means the drive was unplugged since, and the copy is as old as the end of the run, not as this check.
    stamps = []
    for ds in rec.get("datasets", []):
        try:
            ts = int(open(ds["stamp"]).read().strip())
        except (OSError, ValueError):
            ts = finished if ok else None
        if ts is not None and (ok or ts >= int(rec.get("started", now))):
            stamps.append((ds["name"], ts))
    # Remember the sync on the host too: the card's date when the drive is unplugged comes from this
    # file, and a collection cycle that still sees the drive mounted may never run before it's pulled.
    if stamps and rec.get("removable"):
        C.removable_write_state({"name": rec["removable"]}, last_backup_ts=max(ts for _, ts in stamps))
    for name, ts in stamps:
        try:
            api_call("POST", "/api/v1/backup/agent/removable-links",
                     {"agent": NAME, "removable": rec.get("removable"), "op": "stamp", "dataset": name, "ts": ts})
        except Exception as e:
            if not _refused(e):
                raise
            print(f"  reap: job {iid}: the server refused the date of {name}: {e}")
    _post_result(iid, {"ok": ok, "output": (tail or ("rc=" + str(rc)))[-1800:], "dryrun": False})
    _cleanup_job(rec); _jobs_del(iid)
    print(f"  reap: job {iid} {rec.get('removable')} backup-now -> {'ok' if ok else 'FAIL'} (rc={rc})")

def _removable_links(removable):
    """This agent's confirmed links on a drive. The names are escaped: a drive may be called "My disk"."""
    q = urllib.parse.urlencode({"agent": NAME, "removable": removable})
    return (api_call("GET", f"/api/v1/backup/agent/removable-links?{q}") or {}).get("links") or []

NO_SOURCE = "source not on this agent"

def _source_missing(props):
    """Why a ZFS source can't be copied right now, or None. A dataset that isn't mounted (its key isn't
    loaded, say) still has its mountpoint folder, and that folder is empty: copying it would count as a
    fresh backup, and a mirror would delete the drive's whole copy."""
    if props.get("mounted") == "no":
        return "the source dataset is not mounted, so there is nothing to copy; the drive was left alone"
    return None

def _backup_script(t, jobs, skipped_enc, opts, jcur):
    """The shell script of a real backup-now: (text, [{name, stamp}]). Dataset names come over the API
    and an error can quote a folder, so everything printed goes through say(), as one quoted word."""
    q = C.shlex.quote
    say = lambda text: f"printf '%s\\n' {q(text)}"     # not echo: sh's echo rewrites backslashes
    # bad: say what failed, and keep it for the end: only the end of the output is reported, and the next
    # dataset's hours of progress come after it.
    sl = ['ok=1; failed=', """bad() { ok=0; printf '%s\\n' "$1"; failed="$failed$1\n"; }"""]; ds_stamps = []
    bad = lambda text: f"bad {q(text)}"
    # The drive as it is now. Once it is unplugged or unmounted, its mountpoint is a plain folder on this
    # host's own disk, and a copy would go there and count as a backup.
    try:
        gone = f'[ "$(stat -L -c %d {q(t["mount"])} 2>/dev/null)" != {os.stat(t["mount"]).st_dev} ]'
    except (OSError, KeyError, TypeError):
        gone = "true"
    errs = jcur + ".err"
    _pre = C.hook_shell(t, "pre", "backup-now")
    _post_skip = C.hook_shell(t, "post", "backup-now", "skipped")
    if _pre:   # a failed pre_cmd skips the copy; post_cmd still runs to release what pre held
        sl.append(f'if ! {_pre}; then echo "pre_cmd FAILED - backup skipped"; '
                  f'{(_post_skip + "; ") if _post_skip else ""}exit 1; fi')
    for _ds in skipped_enc:
        sl.append(say(f"{_ds}: SKIPPED (encrypted dataset - refusing plaintext copy to removable)"))
    for ds, jt, have_src in jobs:
        label = ds or "source"
        if not have_src:
            sl.append(bad(f"{label}: FAIL ({jt.get('no_source') or NO_SOURCE})")); continue
        cmd, err = C.build_command("backup-now", jt, opts)
        if err:
            sl.append(bad(f"{label}: FAIL ({err})")); continue
        dest = C._removable_dest(jt); stamp = os.path.join(dest, ".cairn-lastbackup") if dest else None
        sl.append(say(f"=== {label} ==="))
        sl.append(f'{say(label)} > {q(jcur)}')   # which dataset is copying NOW
        # Looked at when its turn comes, hours later perhaps: an empty source is an unmounted one, and
        # copying it would stamp a fresh backup or, as a mirror, empty the drive's copy.
        src = jt.get("source")
        empty = f'[ -z "$(ls -A {q(src.rstrip("/") + "/")} 2>/dev/null | head -n 1)" ]' if src else "false"
        sl.append(f"if {gone}; then "
                  + bad(f"{label}: FAIL (the drive was unplugged or unmounted during the backup)"))
        sl.append(f"elif {empty}; then "
                  + bad(f"{label}: FAIL (the source folder is empty or can't be read; the drive was left alone)")
                  + "; else")
        # rsync's 24 = files were deleted from the source while it copied, the rest is on the drive. That is
        # a good backup, unless they went because the whole source did (unmounted halfway).
        sl.append(f'{C.shlex.join(cmd)} 2> {q(errs)}; rc=$?; cat {q(errs)}')
        sl.append(f'if [ "$rc" = {C.RSYNC_VANISHED} ] && ! {empty}; then rc=0; '
                  + say(f"{label}: note: some files were deleted from the source during the copy; "
                        "everything else was copied") + "; fi")
        # 1<> writes over the old date without emptying the file first: a full drive keeps the old one.
        sl.append('if [ "$rc" = 0 ]; then ' + (f"date +%s 1<> {q(stamp)} || " + bad(
                      f"{label}: FAIL (copied, but its date could not be written to the drive; is it full?)")
                      if stamp else ":"))
        sl.append(f"elif grep -q 'No space left on device' {q(errs)}; then "
                  f'bad {q(label + ": FAIL (the drive is full): ")}"$(grep -m 1 "No space left on device" {q(errs)} | cut -c 1-300)"')
        sl.append(f'else bad {q(label + ": FAIL (rsync exit ")}"$rc): $(grep -m 1 ^rsync {q(errs)} | cut -c 1-300)"; fi')
        if stamp and ds:
            ds_stamps.append({"name": ds, "stamp": stamp})
        sl.append("fi")
    _post = C.hook_shell(t, "post", "backup-now", '"$r"')
    if _post:  # always runs after the copies, told whether they succeeded
        sl.append('if [ "$ok" = 1 ]; then r=ok; else r=fail; fi')
        sl.append(f'{_post} || {{ echo "post_cmd FAILED"; ok=0; }}')
    if len(jobs) > 1:
        sl.append("""[ -z "$failed" ] || printf '\\nNot backed up:\\n%s' "$failed\"""")
    sl.append('[ "$ok" = 1 ]')   # the script's exit code = overall success
    return "\n".join(sl), ds_stamps

def _cleanup_job(rec):
    out = rec.get("out")
    for f in (out, (out + ".sh") if out else None, rec.get("done"), rec.get("cur"),
              (rec["cur"] + ".err") if rec.get("cur") else None):
        try:
            if f: os.remove(f)
        except OSError:
            pass

def do_execute(cfg):
    tmap = {t["name"]: t for t in cfg.get("targets", [])}
    held = _held_ids()
    res = api_call("GET", f"/api/v1/backup/intents?agent={NAME}"
                   + ("" if held is None else "&running=" + ",".join(map(str, held)))) or {}
    intents = res.get("intents", [])
    # The poll claimed all of them at once: whatever happens to one, the rest still have to run and report.
    for it in intents:
        try:
            _run_intent(cfg, tmap, it)
        except Exception as e:
            print(f"  intent {it.get('id')} {it.get('target')} {it.get('action')} -> ERROR {type(e).__name__}: {e}")
            _post_result(it.get("id"), {"ok": False, "output": f"the agent hit an error and stopped this action: "
                                                               f"{type(e).__name__}: {e}"[:1800]})
    return len(intents)

def _run_intent(cfg, tmap, it):
    """Run one claimed action and report its result (a real removable backup reports from _reap_detached)."""
    iid, target, action = it["id"], it.get("target"), it.get("action")
    opts = it.get("opts") or {"create_snapshot": it.get("create_snapshot", True)}
    t = tmap.get(target)
    if not t:
        _post_result(iid, {"ok": False, "output": f"agent '{NAME}' does not manage target '{target}'"})
        return
    if action == "recover-versions":
        # folder-wide version history: enumerate files ourselves + batch through httm (httm --recursive
        # panics for versions outside interactive mode). Result goes back as the intent output JSON.
        rel = opts.get("path") or ""
        result, err = C.scan_versions(t, rel, scan_cap=VERS_SCAN_CAP, show_cap=VERS_SHOW_CAP,
                                      timeout=RECOVER_WALK_TIMEOUT, budget=VERS_BUDGET)
        if err:
            _post_result(iid, {"ok": False, "output": err})
        else:
            _push_versions_manifest(t, rel, result)   # store/merge the tree; the UI reads it back
            # return only a small summary (the full tree can exceed the intent-result cap; it lives
            # in the manifest now, which the dashboard re-fetches once this completes).
            _post_result(iid, {"ok": True, "output": json.dumps({"path": rel, "total": result.get("total") or 0,
                                                         "truncated": bool(result.get("truncated"))})})
        print(f"  intent {iid} {target} recover-versions -> {'FAIL' if err else str(result.get('total'))+' file(s)'}")
        return
    if action == "recover-dirtree":
        # build the cheap folder tree NOW (first Versions open before any nightly walk). Stores the
        # dirtree manifest; the intent result is a small summary the UI ignores (it reads the manifest).
        dok, dcount, derr = _dirtree_and_push(t)
        _post_result(iid, {"ok": dok, "output": (f"folders: {dcount}" if dok else (derr or "dirtree failed"))})
        print(f"  intent {iid} {target} recover-dirtree -> {'ok' if dok else 'FAIL'} ({dcount})")
        return
    if action == "restore-drill":
        # read a few random files back from this card's copy (or copies) and compare them with the
        # source. Read-only; a dry-run only says what it would read.
        if t.get("type") not in ("zfs-repl", "removable"):
            _post_result(iid, {"ok": False, "output": "restore-drill needs a zfs-repl or removable target"}); return
        if DRYRUN or opts.get("dryrun"):
            what = (f"the copy {t.get('dest')}" if t.get("type") == "zfs-repl"
                    else f"each linked dataset folder on {t['name']}")
            _post_result(iid, {"ok": True, "dryrun": True,
                      "output": f"[DRY-RUN] would restore {D.FILES} random files from {what} into scratch "
                                "space, compare them with the source and delete them. Reads only."})
            print(f"  intent {iid} {target} restore-drill [dry]"); return
        results = _drill_target(cfg, t, opts, manual=True)
        lines = [D.describe(res, label) for label, res in results] or ["no dataset is linked to this drive"]
        ok = bool(results) and all(res.get("status") == "pass" for _, res in results)
        _post_result(iid, {"ok": ok, "output": "\n".join(lines)[-1800:]})
        print(f"  intent {iid} {target} restore-drill -> {'ok' if ok else 'FAIL'}"); return
    if action == "pool-accept":
        # store the pool's CURRENT error state as its accepted baseline (agent-side state file):
        # known permanent errors stop alerting, anything above them still does. No privilege needed.
        src = t.get("source") or ""
        if not src or "/" in src:
            _post_result(iid, {"ok": False, "output": "pool-accept needs a pool-root target"}); return
        if DRYRUN or opts.get("dryrun"):
            cur = C.pool_error_counts(src)
            _post_result(iid, {"ok": True, "dryrun": True,
                      "output": f"[DRY-RUN] would accept {src}'s current error state as baseline: {json.dumps(cur)}"})
            print(f"  intent {iid} {target} pool-accept [dry]"); return
        msg = C.accept_pool_baseline(src, time.time(), opts.get("note"))
        _post_result(iid, {"ok": True, "output": msg})
        print(f"  intent {iid} {target} pool-accept -> ok"); return
    if action == "recover-walk":
        # explicit UI refresh: walk this dataset now (bypassing the off-peak window) and STORE the
        # manifest, so the scan is kept, not discarded. The intent result is just a small summary.
        ok, count, err = _walk_and_push(t)
        _post_result(iid, {"ok": ok, "output": (f"manifest refreshed: {count} deleted file(s)" if ok
                                       else (err or "walk failed"))})
        print(f"  intent {iid} {target} recover-walk -> {'ok' if ok else 'FAIL'} ({count})")
        return
    if action == "removable-scan":
        # Discover which monitored datasets this drive already holds: structural match to LOCATE a
        # candidate subtree, then a dry-run rsync CENSUS on each hit for real file-level confidence
        # (size+mtime match %, add/update/delete, bytes-to-add). READ-ONLY. Push as suggestions.
        pr = C.removable_probe(t)
        if not pr["attached"] or not pr["mounted"]:
            _post_result(iid, {"ok": False, "output": f"drive not attached/mounted at {pr['mount']}"}); return
        dsp = _dataset_paths(cfg); pmap = {d["name"]: d["path"] for d in dsp}
        sugg = C.discover_removable_links(pr["mount"], dsp)
        for s in sugg:
            srcp = pmap.get(s["dataset"]); dest = os.path.join(pr["mount"], s["subpath"])
            if srcp:
                cen, err = C.rsync_census(srcp, dest, timeout=RECOVER_WALK_TIMEOUT * 4)
                if cen:
                    s["census"] = cen
        api_call("POST", "/api/v1/backup/agent/removable-links",
                 {"agent": NAME, "removable": target, "suggestions": sugg})
        msg = ("; ".join(f"{s['dataset']}->{s['subpath']} struct {s['score']}"
                         + (f" census {s['census']['pct']:.0%}" if s.get("census") else "") for s in sugg)
               or "no dataset trees recognized on this drive")
        _post_result(iid, {"ok": True, "output": f"{len(sugg)} match(es): {msg}"})
        print(f"  intent {iid} {target} removable-scan -> {len(sugg)} match(es)"); return
    if action == "removable-verify":
        # Verify one dataset link. tier=census (default): size+mtime diff/fit. tier=xattr: compare
        # cached user.b3sig on both sides (free content check; a clean pass marks freshness).
        # tier=hash (phase c): full BLAKE3. All READ-ONLY of the drive.
        pr = C.removable_probe(t)
        if not pr["attached"] or not pr["mounted"]:
            _post_result(iid, {"ok": False, "output": f"drive not attached/mounted at {pr['mount']}"}); return
        ds = opts.get("dataset") or ""; tier = opts.get("tier") or "census"
        links = _removable_links(target)
        link = next((L for L in links if L["dataset"] == ds), None)
        sub = (link or {}).get("dest_subpath") or opts.get("dest_subpath") or ""
        srcp = {d["name"]: d["path"] for d in _dataset_paths(cfg)}.get(ds)
        if not srcp or not sub:
            _post_result(iid, {"ok": False, "output": f"no source/subpath for dataset '{ds}'"}); return
        dest, why = C.removable_confine(pr["mount"], sub)   # the folder comes from the API: keep it on the drive
        if why:
            _post_result(iid, {"ok": False, "output": f"refused: {why}"}); return
        if tier in ("content", "auto"):     # one "Verify content": xattrs if tagged, else full hash
            tier = "xattr" if C.drive_tagged_fraction(dest) >= 0.8 else "hash"
        if tier in ("xattr", "hash"):
            if tier == "xattr":
                res, err = C.xattr_verify(srcp, dest, excludes=_exlist(link))
                detail = (f"{res['present']} present, {res['missing']} missing content "
                          f"({res['missing_bytes']/1e9:.1f} GB), {res['dest_untagged']} drive files untagged"
                          if res else "")
            else:
                res, err = C.hash_ledger_verify(srcp, dest, ledger_path=C._ledger_path(target, ds),
                                                timeout=RECOVER_WALK_TIMEOUT * 8, excludes=_exlist(link))
                detail = (f"{res['present']} present, {res['missing']} missing content "
                          f"({res['missing_bytes']/1e9:.1f} GB); ledger {res['ledger']}" if res else "")
            if err:
                _post_result(iid, {"ok": False, "output": err}); return
            api_call("POST", "/api/v1/backup/agent/removable-links",
                     {"agent": NAME, "removable": target, "op": "verify", "dataset": ds,
                      "method": tier, "result": res, "verified": res["clean"]})
            if res["no_src_sig"]:
                detail += (f"; {res['no_src_sig']} source files have no full hash, so only their name and size were "
                           f"looked for: {res['unsigned_missing']} of them not on the drive")
            note = "" if res["clean"] else " - NOT counted fresh"
            _post_result(iid, {"ok": True, "output": f"{tier}-verify {ds}: {res['pct']:.0%} content-matched "
                                            f"({detail}){note}"})
            print(f"  intent {iid} {target} removable-verify[{tier}] {ds} -> {res['pct']:.0%} clean={res['clean']}")
            return
        cen, err = C.rsync_census(srcp, dest, excludes=_exlist(link), timeout=RECOVER_WALK_TIMEOUT * 4)
        if err:
            _post_result(iid, {"ok": False, "output": err}); return
        # source dataset size + mount/lock (from zfs, reliable even when unmounted/empty) so a fresh
        # link with an empty census still shows its real size, fit, and a 'source locked' hint.
        srcds = next((d.get("source") for d in _dataset_paths(cfg) if d["name"] == ds), None)
        if srcds:
            cen.update(C.dataset_size_info(srcds))
        api_call("POST", "/api/v1/backup/agent/removable-links",
                 {"agent": NAME, "removable": target, "op": "census", "dataset": ds, "census": cen})
        _post_result(iid, {"ok": True, "output": f"{ds}: {cen['pct']:.0%} match, +{cen['add']} new / {cen['update']} "
                                        f"changed / {cen['delete']} extra, {C.human_bytes(cen['bytes_add'])} to add"})
        print(f"  intent {iid} {target} removable-verify {ds} -> {cen['pct']:.0%}"); return
    if action == "removable-relocate":
        # Move a top-level tree on the drive into cairn/<slug> - an intra-drive rename (instant, no
        # copy) - so cairn-managed data is namespaced and multiple datasets can share the drive.
        pr = C.removable_probe(t)
        if not pr["attached"] or not pr["mounted"] or pr["ro"]:
            _post_result(iid, {"ok": False, "output": f"drive not attached/mounted rw at {pr['mount']}"}); return
        ds = opts.get("dataset") or ""
        dmap = {d["name"]: d for d in _dataset_paths(cfg)}
        links = _removable_links(target)
        link = next((L for L in links if L["dataset"] == ds), None)
        if not link or ds not in dmap:
            _post_result(iid, {"ok": False, "output": f"no confirmed link for dataset '{ds}'"}); return
        busy = _busy_drive(target)
        if busy:
            _post_result(iid, {"ok": False, "output": f"a backup to this drive is still running (action {busy}): "
                                                      "nothing was moved. Try again when it's done."})
            print(f"  intent {iid} {target} removable-relocate -> SKIP (drive busy)"); return
        newsub = C.cairn_subpath(dmap[ds]["source"], HOSTNAME)   # cairn/<host>/<dataset-slug>
        if DRYRUN or opts.get("dryrun"):
            _post_result(iid, {"ok": True, "output": f"[DRY-RUN] would move {link['dest_subpath']} -> {newsub} on {pr['mount']}"})
            print(f"  intent {iid} {target} removable-relocate {ds} [dry]"); return
        ok2, msg = C.removable_relocate(pr["mount"], link["dest_subpath"], newsub)
        if ok2:
            api_call("POST", "/api/v1/backup/agent/removable-links",
                     {"agent": NAME, "removable": target, "op": "relocate", "dataset": ds, "dest_subpath": newsub})
        _post_result(iid, {"ok": ok2, "output": msg})
        print(f"  intent {iid} {target} removable-relocate {ds} -> {'ok' if ok2 else 'FAIL'}"); return
    if action == "backup-now":
        # Removable 2nd-leg incremental backup. Guard presence/rw HERE (a clear message beats an
        # opaque rsync failure). If the drive has CONFIRMED dataset links, back up each of them
        # (per-dataset stamp so the scorecard credits each copy); otherwise fall back to the
        # target's own single source/dest_subpath.
        dry = DRYRUN or bool(opts.get("dryrun"))
        pr = C.removable_probe(t)
        if not pr["attached"]:
            _post_result(iid, {"ok": False, "output": "drive not attached - plug in the 2nd-leg drive and retry"})
            print(f"  intent {iid} {target} backup-now -> SKIP (detached)"); return
        if not pr["mounted"]:
            _post_result(iid, {"ok": False, "output": f"drive attached but not mounted at {pr['mount']}"})
            print(f"  intent {iid} {target} backup-now -> SKIP (unmounted)"); return
        if pr["ro"] and not dry:
            _post_result(iid, {"ok": False, "output": f"{pr['mount']} is mounted READ-ONLY - remount rw to back up"})
            print(f"  intent {iid} {target} backup-now -> SKIP (read-only)"); return
        if not dry:
            busy = _busy_drive(target)
            if busy:
                _post_result(iid, {"ok": False, "output": f"a backup to this drive is still running (action {busy}): "
                                                          "this one was not started. Try again when it's done."})
                print(f"  intent {iid} {target} backup-now -> SKIP (drive busy)"); return
        links = _removable_links(target)
        # per-dataset link jobs, or a single fallback job from the target's own source/dest_subpath
        _dp = _dataset_paths(cfg)
        dsmap = {d["name"]: d["path"] for d in _dp}
        dsrc = {d["name"]: d["source"] for d in _dp}
        jobs, skipped_enc = [], []
        if links:
            for L in links:
                # SAFETY: never file-copy an ENCRYPTED dataset to a plain-filesystem removable - rsync
                # reads the decrypted plaintext, which would write the zero-knowledge data to the drive
                # in the clear. Belt-and-suspenders (link-add already refuses encrypted datasets); a
                # link may set allow_plaintext for a deliberately non-secret encrypted dataset.
                _sds = dsrc.get(L["dataset"])
                _props = C.zfs_props(_sds, ["encryption", "mounted"]) if _sds else {}
                _enc = _props.get("encryption") or "off"
                if _enc not in ("off", "", None) and not L.get("allow_plaintext"):
                    skipped_enc.append(L["dataset"]); continue
                srcp = dsmap.get(L["dataset"]); why = _source_missing(_props)
                # per-link mirror flag: a plain "Back up now" (opts.mirror unset) honors EACH link's
                # own mirror setting; the card's "Mirror" button (opts.mirror=True) still forces all.
                jobs.append((L["dataset"], dict(t, source=srcp, dest_subpath=L["dest_subpath"],
                                                exclude=_exlist(L), mirror=bool(L.get("mirror")), no_source=why),
                             srcp is not None and not why))
            if not jobs and skipped_enc:
                _post_result(iid, {"ok": False, "output": "refused: all linked dataset(s) are encrypted "
                          "(zero-knowledge); a plain-filesystem removable copy would be plaintext: "
                          + ", ".join(skipped_enc)})
                print(f"  intent {iid} {target} backup-now -> SKIP (all encrypted)"); return
        else:
            jobs = [(None, t, bool(t.get("source")))]
        if dry:   # dry-runs are quick and want immediate feedback -> stay synchronous
            oks, lines = [], []
            for ds, jt, have_src in jobs:
                label = ds or "source"
                if not have_src:
                    oks.append(False); lines.append(f"{label}: FAIL ({jt.get('no_source') or NO_SOURCE})"); continue
                cmd, err = C.build_command("backup-now", jt, opts)
                if err:
                    oks.append(False); lines.append(f"{label}: FAIL ({err})"); continue
                rc, so, se = C.run(cmd, timeout=min(TIMEOUT, 1800))
                good = rc in (0, C.RSYNC_VANISHED)
                oks.append(good); lines.append(f"{label}: {'ok' if good else 'FAIL'}\n{(so + se).strip()[-500:]}")
            for _ds in skipped_enc:
                lines.append(f"{_ds}: SKIPPED (encrypted - would be plaintext on the removable)")
            ok = all(oks) and bool(oks)
            if C.hook_note(t, "backup-now"):
                lines.insert(0, C.hook_note(t, "backup-now"))
            _post_result(iid, {"ok": ok, "output": ("[DRY-RUN] " + "\n".join(lines))[-1800:], "dryrun": True})
            print(f"  intent {iid} {target} backup-now [dry] -> {'ok' if ok else 'FAIL'}"); return
        # REAL backup: run ALL links in ONE detached shell script (setsid) so a long backup/mirror
        # does NOT block the agent's report+intent loop. Result + per-dataset stamps are posted later
        # by _reap_detached (survives an agent restart - the registry is on disk).
        sd = C._cairn_state_dir(); jout = os.path.join(sd, f"job-{iid}.out"); jdone = os.path.join(sd, f"job-{iid}.done")
        jcur = os.path.join(sd, f"job-{iid}.cur")   # current-dataset marker (reaper reads it for the label)
        script, ds_stamps = _backup_script(t, jobs, skipped_enc, opts, jcur)
        for ds, jt, have_src in jobs:   # rsync creates one missing folder level; a new link needs up to three
            jdest = C._removable_dest(jt) if have_src else None
            try:
                if jdest:
                    os.makedirs(jdest, exist_ok=True)
            except OSError as e:        # rsync says so in the result, and the other datasets still go
                print(f"  could not create {jdest}: {e}")
        # Listed before it starts: one that isn't on the list runs unseen and is never reported.
        listed = _jobs_add(iid, {"removable": target, "out": jout, "done": jdone, "cur": jcur, "nlinks": len(jobs),
                                 "datasets": ds_stamps, "started": int(time.time()), "log": C._removable_log_path(t)})
        if listed:
            C.rotate_removable_log(t)
        pid = C.spawn_detached(script, jout, jdone) if listed else None
        if not pid:
            _jobs_del(iid)
            _cleanup_job({"out": jout, "done": jdone, "cur": jcur})
            _post_result(iid, {"ok": False, "output": "the backup could not be started: the agent couldn't write "
                                                      f"its files in {sd} or run it. Nothing was copied."})
            print(f"  intent {iid} {target} backup-now -> FAIL (could not start)"); return
        print(f"  intent {iid} {target} backup-now -> DETACHED pid={pid} ({len(jobs)} dataset(s))")
        return   # result + stamps posted later by _reap_detached
    cmd, err = C.build_command(action, t, opts)
    if err:
        _post_result(iid, {"ok": False, "output": err})
        return
    # dry-run is per-action (opts.dryrun from the UI) OR agent-wide (CAIRN_DRYRUN). A dry-run runs
    # a native `-n`/read-only PROBE and returns its REAL output - never the mutating command.
    dry = DRYRUN or bool(opts.get("dryrun"))
    if dry:
        dcmd, note = C.build_dryrun(action, t, opts)
        header = f"[DRY-RUN] would run: {' '.join(cmd)}"
        if C.hook_note(t, action):
            header += f"\n{C.hook_note(t, action)}"
        if dcmd is None:
            rc, out = 0, f"{header}\n\n{note}"
        else:
            rc, so, se = C.run(dcmd, timeout=min(TIMEOUT, 900))
            out = f"{header}\n\nprobe: {' '.join(dcmd)}\n\n{(so + se).strip()}"
        body = {"ok": rc == 0, "output": out.strip()[-1800:], "cmd": " ".join(cmd), "dryrun": True}
    else:
        rc, full = C.run_hooked(t, action, cmd, TIMEOUT)
        full = full.strip()
        # Recovery LISTINGS are JSON / tab-separated tables that the dashboard parses, so they must
        # arrive whole and from the START (tail-truncated JSON is unparseable). Keep the head with a
        # generous cap for those; every other action keeps the compact last-1500 for the activity log.
        if action in ("recover-points", "recover-search", "recover-deleted"):
            out = full[:200000]
        else:
            out = full[-1500:]
        body = {"ok": rc == 0, "output": out, "cmd": " ".join(cmd)}
    _post_result(iid, body)
    print(f"  intent {iid} {target} {action}{' [dry]' if dry else ''} -> {'ok' if rc == 0 else 'FAIL'}")

def _push_versions_manifest(t, rel, result):
    """Store/refresh the browsable VERSIONS manifest for this dataset. The API merges by path: a
    whole-dataset scan (rel='') replaces it; a subpath scan replaces just that subtree - so a manual
    'Scan here' is kept, not thrown away, and reopening Versions shows a live tree, never an empty box."""
    api_call("POST", "/api/v1/backup/agent/recovery-manifest",
             {"agent": NAME, "target": t["name"], "kind": "versions", "ok": True, "path": rel or "",
              "files": result.get("files") or {}, "truncated": bool(result.get("truncated")),
              "total": result.get("total") or 0})

def _dirtree_and_push(t):
    """Nightly: build the CHEAP directory tree (folders only, no httm) and store it as the 'dirtree'
    manifest, so Versions opens into real folders to browse. Version history is scanned per-folder later."""
    result, err = C.build_dirtree(t, cap=DIRTREE_CAP)
    if err or not result:
        api_call("POST", "/api/v1/backup/agent/recovery-manifest",
                 {"agent": NAME, "target": t["name"], "kind": "dirtree", "ok": False, "error": err or "no result"})
        return False, 0, (err or "no result")
    raw = json.dumps(result).encode()
    api_call("POST", "/api/v1/backup/agent/recovery-manifest",
             {"agent": NAME, "target": t["name"], "kind": "dirtree", "ok": True,
              "gz_b64": base64.b64encode(gzip.compress(raw)).decode(),
              "entry_count": result.get("count") or 0, "raw_bytes": len(raw), "walked_ts": int(time.time())})
    return True, result.get("count") or 0, None

def _walk_and_push(t):
    """Walk ONE dataset's deleted files (httm, bounded to this dataset via --one-filesystem), reduce to
    the newest version per file, gzip, and push it as the stored manifest. Read-only. Returns (ok, count,
    err). Used by both the nightly walk and the on-demand 'recover-walk' intent, so a manual refresh fills
    the manifest instead of throwing the scan away."""
    cmd, err = C.build_recovery_walk("deleted", t)
    if err or not cmd:
        api_call("POST", "/api/v1/backup/agent/recovery-manifest",
                 {"agent": NAME, "target": t["name"], "kind": "deleted", "ok": False, "error": err or "no command"})
        return False, 0, (err or "no command")
    rc, so, se = C.run(cmd, timeout=RECOVER_WALK_TIMEOUT)
    if rc != 0:
        e = (se or so).strip()[-500:]
        api_call("POST", "/api/v1/backup/agent/recovery-manifest",
                 {"agent": NAME, "target": t["name"], "kind": "deleted", "ok": False, "error": e})
        return False, 0, e
    manifest, count = C.reduce_deleted_manifest(so)
    raw = manifest.encode()
    api_call("POST", "/api/v1/backup/agent/recovery-manifest",
             {"agent": NAME, "target": t["name"], "kind": "deleted", "ok": True,
              "gz_b64": base64.b64encode(gzip.compress(raw)).decode(),
              "entry_count": count, "raw_bytes": len(raw), "walked_ts": int(time.time())})
    return True, count, None

def do_recovery_walk(cfg):
    """Nightly-cadence 'deleted files' manifest builder. The API returns only the datasets whose manifest
    is missing or stale (walk interval), so this is a no-op most loops. Off-peak-gated (the disk-heavy
    walk stays off the pool during the day); an explicit UI 'recover-walk' bypasses this and runs now."""
    if not _in_walk_window():
        return 0                       # off-peak only: stay off the disks during the day
    tmap = {t["name"]: t for t in cfg.get("targets", [])}
    due = (api_call("GET", f"/api/v1/backup/agent/recovery-due?agent={NAME}") or {}).get("targets", [])
    walked = 0
    for d in due[:RECOVER_WALK_MAX]:
        t = tmap.get(d.get("name"))
        if not t:
            continue
        ok, count, _ = _walk_and_push(t)
        if ok:
            print(f"  recovery walk {t['name']} -> {count} deleted file(s)")
        dok, dcount, _ = _dirtree_and_push(t)              # cheap folder tree for the Versions browser
        if dok:
            print(f"  dirtree walk {t['name']} -> {dcount} folder(s)")
        if ok or dok:
            walked += 1
    return walked

def _post_drill(kind, target, result, dataset=None, manual=False):
    body = {"agent": NAME, "kind": kind, "target": target, "result": result}
    if dataset:
        body["dataset"] = dataset
    if manual:
        body["manual"] = True
    api_call("POST", "/api/v1/backup/agent/drill", body)

def _drill_target(cfg, t, opts=None, manual=False):
    """Drill every copy behind one card and post each result: a zfs-repl target's destination, or each
    confirmed dataset folder on a removable drive (opts.dataset picks one). Paths come from this
    agent's own targets.yaml; a drive folder comes from the API and is confined to the drive.
    Returns [(copy label, result)]."""
    opts = opts or {}; avoid = D.config_avoid(cfg); out = []
    if t.get("type") == "zfs-repl":
        res = D.drill_zfs(t, avoid)
        _post_drill("zfs", t["name"], res, manual=manual)
        return [(t.get("dest") or t["name"], res)]
    links = _removable_links(t['name'])
    srcp = {d["name"]: d["path"] for d in _dataset_paths(cfg)}
    for L in links:
        if opts.get("dataset") and L["dataset"] != opts["dataset"]:
            continue
        res = D.drill_removable(t, L.get("dest_subpath"), srcp.get(L["dataset"]), avoid)
        _post_drill("removable", t["name"], res, dataset=L["dataset"], manual=manual)
        out.append((f"{L['dataset']} on {t['name']}", res))
    return out

def do_restore_drills(cfg):
    """The scheduled restore drill. Asks the API which copies are due and drills up to DRILL_MAX of
    them. A drive that is not plugged in is reported once a day at most, and drilled as soon as it
    shows up. Returns how many copies were actually read."""
    if not DRILL:
        return 0
    try:
        due = (api_call("GET", f"/api/v1/backup/agent/drill-due?agent={NAME}") or {}).get("copies", [])
    except urllib.error.HTTPError as e:
        if e.code == 404:           # a control plane from before the drill: nothing to do
            return 0
        raise
    if not due:
        return 0
    tmap = {t["name"]: t for t in cfg.get("targets", [])}
    now = time.time(); ran = 0; avoid = None; srcp = None
    for job in due:
        if ran >= DRILL_MAX:
            break
        t = tmap.get(job.get("target")); kind = job.get("kind")
        may_retry = now >= (job.get("retry_ts") or 0)
        if not t:
            continue
        if kind == "zfs" and t.get("type") == "zfs-repl":
            if not may_retry or not _in_walk_window():
                continue
            avoid = D.config_avoid(cfg) if avoid is None else avoid
            res = D.drill_zfs(t, avoid)
            _post_drill("zfs", t["name"], res)
            label = t.get("dest")
        elif kind == "removable" and t.get("type") == "removable":
            pr = C.removable_probe(t)
            here = pr["attached"] and pr["mounted"]
            # not here: say so once a day. Here: go now if the last word was "unreachable" (it has just
            # been plugged in), otherwise wait out the retry like any other copy.
            if not may_retry and not (here and job.get("last_status") == "unreachable"):
                continue
            if srcp is None:
                srcp = {d["name"]: d["path"] for d in _dataset_paths(cfg)}
            avoid = D.config_avoid(cfg) if avoid is None else avoid
            res = D.drill_removable(t, job.get("dest_subpath"), srcp.get(job.get("dataset")), avoid)
            _post_drill("removable", t["name"], res, dataset=job.get("dataset"))
            label = f"{job.get('dataset')} on {t['name']}"
        else:
            continue
        print(f"  restore drill {t['name']}: {D.describe(res, label)}")
        if res.get("status") in ("pass", "mismatch"):
            ran += 1
    return ran

def _start_mdns():
    """Advertise the LOCAL API on the LAN via mDNS so clients (the Android app) discover it instantly,
    instead of subnet-scanning. Opt-in with CAIRN_MDNS=1 (set ONLY on the agent co-located with the API
    - never the off-site vault, which is on a different network). No-op + a note if python-zeroconf isn't
    installed (`sudo apt install python3-zeroconf`); the subnet-scan fallback works regardless. Returns
    the Zeroconf handle (kept alive for the process) or None."""
    if os.environ.get("CAIRN_MDNS", "0") != "1":
        return None
    try:
        from zeroconf import Zeroconf, ServiceInfo
    except Exception as e:
        print(f"[mdns] zeroconf unavailable ({e}); skipping advert - subnet scan still discovers cairn")
        return None
    port = int(os.environ.get("CAIRN_MDNS_PORT", "8929"))
    addr = os.environ.get("CAIRN_MDNS_ADDR")
    if not addr:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)      # pick the primary LAN source IP
        try:
            s.connect(("8.8.8.8", 80)); addr = s.getsockname()[0]
        except OSError:
            addr = "127.0.0.1"
        finally:
            s.close()
    label = os.environ.get("CAIRN_NAME") or socket.gethostname()
    try:
        info = ServiceInfo("_cairn._tcp.local.", f"cairn on {label}._cairn._tcp.local.",
                           addresses=[socket.inet_aton(addr)], port=port,
                           properties={"product": "cairn", "api": "v1", "path": "/", "name": label})
        zc = Zeroconf()
        zc.register_service(info)
        import atexit
        atexit.register(lambda: (zc.unregister_service(info), zc.close()))
        print(f"[mdns] advertising _cairn._tcp at {addr}:{port} as '{label}'")
        return zc
    except Exception as e:
        print(f"[mdns] advert failed ({e}); subnet scan still discovers cairn")
        return None


def main():
    once = "--once" in sys.argv
    # systemd stops the agent with SIGTERM. Turn it into SystemExit so cleanup runs: an httm in flight
    # lives in its own scope (outside this service's cgroup) and would otherwise outlive the agent.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    cfg = yaml.safe_load(Path(TARGETS).read_text())
    auth = "enroll" if ENROLL_SECRET else "static-token"
    print(f"agent '{NAME}' v{VERSION} -> {API}  (auth={auth}, execute={CAN_EXEC}, dryrun={DRYRUN}, interval={INTERVAL}s)")
    _mdns = _start_mdns()   # noqa: F841 - kept alive for the process lifetime
    if ENROLL_SECRET:
        try:
            enroll()
        except Exception as e:
            print(f"initial enroll failed (will retry on first 401): {e}")
    while True:
        try:
            n, want_update = do_report(cfg); print(f"reported {n} statuses")
            if want_update and self_update(want_update) and not once:
                time.sleep(INTERVAL); continue   # let the detached updater restart us
        except Exception as e:
            print(f"report failed: {e}")
        if CAN_EXEC:
            try:
                _reap_detached()   # post results for any detached backup that finished (before claiming new intents)
            except Exception as e:
                print(f"reap failed: {e}")
            try:
                _flush_results()   # before polling: the server gives up on an action whose agent asks for more
            except Exception as e:
                print(f"results still not delivered: {e}")
            try:
                do_execute(cfg)
            except urllib.error.HTTPError as e:
                print(f"poll failed: HTTP {e.code}")
            except Exception as e:
                print(f"execute failed: {e}")
            try:
                w = do_recovery_walk(cfg)
                if w:
                    print(f"recovery: refreshed {w} manifest(s)")
            except Exception as e:
                print(f"recovery walk failed: {e}")
            try:
                n = do_restore_drills(cfg)
                if n:
                    print(f"restore drill: read back {n} cop{'y' if n == 1 else 'ies'}")
            except Exception as e:
                print(f"restore drill failed: {e}")
        if once:
            break
        time.sleep(INTERVAL)

if __name__ == "__main__":
    main()
