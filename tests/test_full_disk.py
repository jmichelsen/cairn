"""A drive that fills or goes away during a backup, a restore onto a full disk, and an agent update that
only half arrives: what is on disk afterwards, and what the result says."""
import json
import os
import resource
import shutil
import sqlite3
import subprocess
import tempfile
import time

import pytest

from test_offline_sync import _backup, _fake_rsync, drive, needs_rsync, server  # noqa: F401
import agent
import api

ROOT = os.path.join(os.path.dirname(__file__), "..")
RSYNC = shutil.which("rsync")


def _two_datasets(s, tmp_path, second_folder="cairn/box/docs"):
    docs = tmp_path / "docs"; docs.mkdir(); (docs / "b.txt").write_text("docs")
    s.cfg["targets"].append({"name": "docs", "type": "dir", "source": str(docs)})
    s.links.append({"dataset": "docs", "dest_subpath": second_folder, "mirror": 0})


# ---- backup to a drive ---------------------------------------------------------------------------------
@needs_rsync
def test_a_drive_that_goes_away_between_datasets_is_not_written_around(drive, tmp_path, monkeypatch):
    """With the drive gone its mountpoint is a plain folder on the host's own disk."""
    if not os.path.isdir("/dev/shm") or os.stat("/dev/shm").st_dev == os.stat(tmp_path).st_dev:
        pytest.skip("needs a second filesystem")
    under = tempfile.mkdtemp(dir="/dev/shm")
    try:
        _two_datasets(drive, tmp_path, "Docs")
        _fake_rsync(tmp_path, monkeypatch, f'{RSYNC} "$@"; rc=$?\n[ -L {drive.mount} ] || '
                    f'{{ mv {drive.mount} {tmp_path}/gone; ln -s {under} {drive.mount}; }}\nexit $rc\n')
        r = _backup(drive, 1)
        assert os.listdir(under) == []
        assert r["ok"] is False and "docs: FAIL (the drive" in r["output"]
        assert "docs" not in drive.stamps()
    finally:
        shutil.rmtree(under, ignore_errors=True)


def test_the_result_names_what_failed_first(drive, tmp_path, monkeypatch):
    """The first dataset fills the drive, the second one's progress is hours of output after that."""
    _two_datasets(drive, tmp_path)
    _fake_rsync(tmp_path, monkeypatch, """for a in "$@"; do last=$a; done
case "$last" in */pics/)
  echo 'rsync: [receiver] write failed on "/x/a.txt": No space left on device (28)' >&2
  echo 'rsync error: error in file IO (code 11) at receiver.c(380)' >&2; exit 11;; esac
i=0; while [ $i -lt 400 ]; do printf '\\r  1.23G  45%%   12.34MB/s    0:12:34'; i=$((i+1)); done
""")
    r = _backup(drive, 1)
    assert r["ok"] is False and list(drive.stamps()) == ["docs"]
    assert "pics: FAIL (the drive is full" in r["output"] and "No space left on device" in r["output"]


def test_a_date_that_cannot_be_written_keeps_the_old_one(drive, tmp_path, monkeypatch):
    copy = drive.mount / "cairn/box/pics"; copy.mkdir(parents=True)
    (copy / ".cairn-lastbackup").write_text("1700000000\n")
    _fake_rsync(tmp_path, monkeypatch, "exit 0\n")
    d = tmp_path / "bin" / "date"; d.write_text("#!/bin/sh\nexit 1\n"); d.chmod(0o755)
    r = _backup(drive, 1)
    assert (copy / ".cairn-lastbackup").read_text() == "1700000000\n"
    assert r["ok"] is False and "date" in r["output"] and drive.stamps() == {}


def test_a_backup_nobody_could_report_is_not_started(drive, monkeypatch):
    (drive.state / "detached-jobs.json.tmp").mkdir()        # the list of running backups can't be written
    monkeypatch.setattr(agent.C, "spawn_detached", lambda *a: pytest.fail("started"))
    r = _backup(drive, 1)
    assert r and r["ok"] is False and "Nothing was copied" in r["output"]


@pytest.mark.parametrize("write, read", [
    (lambda: agent.C.removable_write_state({"name": "usb"}, last_backup_ts=2),
     lambda: agent.C.removable_state({"name": "usb"}).get("last_backup_ts")),
    (lambda: agent.C.pool_write_baseline("tank", {"last_backup_ts": 2}),
     lambda: agent.C.pool_baseline("tank").get("last_backup_ts"))])
def test_a_full_host_disk_does_not_empty_the_agents_notes(server, monkeypatch, write, read):
    for name in ("removable-usb.json", "pool-baseline-tank.json"):
        (server.state / name).write_text(json.dumps({"last_backup_ts": 1}))

    monkeypatch.setattr(agent.C, "print", lambda *a: None, raising=False)       # pytest keeps output in a file
    real = resource.getrlimit(resource.RLIMIT_FSIZE)
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, real[1]))     # opening works, writing doesn't
    try:
        write()
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, real)
    assert read() == 1
    assert not [f for f in os.listdir(server.state) if f.endswith(".tmp")]


# ---- the server's nightly copy of its database ---------------------------------------------------------
def test_a_copy_that_fills_the_disk_is_removed(tmp_path, monkeypatch):
    db, bk = tmp_path / "cairn.db", tmp_path / "backups"; bk.mkdir()
    c = sqlite3.connect(db); c.execute("CREATE TABLE t (x)")
    c.execute("INSERT INTO t VALUES (zeroblob(3000000))"); c.commit(); c.close()
    monkeypatch.setattr(api, "DB", str(db)); monkeypatch.setattr(api, "DB_BACKUP_DIR", str(bk))
    (bk / "cairn-2020-01-01.db.tmp").write_bytes(b"half")       # left behind when the server died mid-copy
    real = resource.getrlimit(resource.RLIMIT_FSIZE)
    resource.setrlimit(resource.RLIMIT_FSIZE, (1000000, real[1]))
    try:
        with pytest.raises(sqlite3.Error):
            api._db_backup_once(force=True)
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, real)
    assert os.listdir(bk) == []


# ---- restore -------------------------------------------------------------------------------------------
@pytest.fixture
def pool(tmp_path, monkeypatch):
    mp = tmp_path / "pool"; snap = mp / ".zfs/snapshot/s1"; snap.mkdir(parents=True)
    monkeypatch.setattr(agent.C, "_mountpoint", lambda ds: (str(mp), None))

    def restore(version):
        cmd, err = agent.C.build_command("restore", {"name": "p", "type": "zfs-local", "source": "pool"},
                                         {"version": str(version)})
        assert err is None, err
        return subprocess.run(cmd, capture_output=True, text=True)
    restore.mp, restore.snap = mp, snap
    return restore


def _restored(pool):
    d = pool.mp / ".cairn-restores"
    return sorted(d.iterdir()) if d.is_dir() else []


def test_two_files_of_one_name_restored_at_once_both_arrive(pool, monkeypatch):
    monkeypatch.setattr(agent.C.time, "strftime", lambda *a: "20261226T120000")
    for d in ("a", "b"):
        (pool.snap / d).mkdir(); (pool.snap / d / "notes.txt").write_text(d)
    outs = [pool(pool.snap / d / "notes.txt") for d in ("a", "b")]
    assert [r.returncode for r in outs] == [0, 0]
    assert sorted(f.read_text() for f in _restored(pool)) == ["a", "b"]
    for r, text in zip(outs, "ab"):                 # each result names its own file
        assert open(r.stdout.split("-> '")[1].split("'")[0]).read() == text


def test_a_restore_that_fails_halfway_does_not_look_finished(pool, tmp_path, monkeypatch):
    (pool.snap / "film.mkv").write_text("x" * 1000); (pool.snap / "trip").mkdir()
    b = tmp_path / "bin"; b.mkdir()
    (b / "cp").write_text('#!/bin/sh\nfor a in "$@"; do p=$s; s=$a; done\n[ -d "$p" ] && mkdir "$s" || printf half > "$s"\n'
                          "echo \"cp: error writing: No space left on device\" >&2; exit 1\n")
    (b / "cp").chmod(0o755)
    monkeypatch.setenv("PATH", f"{b}:{os.environ['PATH']}")
    r = pool(pool.snap / "film.mkv")
    assert r.returncode != 0 and "No space left" in r.stderr and _restored(pool) == []
    r = pool(pool.snap / "trip")
    assert r.returncode != 0 and ".partial" in r.stderr
    assert [f.name.endswith(".partial") for f in _restored(pool)] == [True]


def test_a_restore_from_an_unmounted_dataset_leaves_its_folder_empty(pool):
    """An empty folder is how a backup knows the dataset is not mounted."""
    shutil.rmtree(pool.mp / ".zfs")
    r = pool(pool.snap / "a.txt")
    assert r.returncode != 0 and "not there" in r.stderr
    assert os.listdir(pool.mp) == []


def test_a_restored_link_is_the_link_from_the_snapshot(pool):
    (pool.mp / "live.txt").write_text("today"); (pool.snap / "link").symlink_to(pool.mp / "live.txt")
    assert pool(pool.snap / "link").returncode == 0
    (got,) = _restored(pool)
    assert got.is_symlink() and got.name.startswith("link.restored-")


# ---- agent update --------------------------------------------------------------------------------------
def _modules(root):
    for m in ("collector", "drill", "sanoid_parser"):
        (root / "phase1" / f"{m}.py").write_text("")


def test_the_update_checks_every_module_the_agent_loads():
    import re
    body = open(os.path.join(ROOT, "install.sh")).read().split("code_runs() {")[1].split("\nPY\n")[0]
    todo, seen = ["agent.py"], set()
    while todo:
        f = todo.pop(); seen.add(f)
        for m in re.findall(r"^\s*(?:import|from) (\w+)", open(os.path.join(ROOT, f)).read(), re.M):
            if os.path.exists(os.path.join(ROOT, "phase1", m + ".py")) and f"phase1/{m}.py" not in seen:
                todo.append(f"phase1/{m}.py")
    assert set(re.findall(r'"([\w/]+\.py)"', body)) == seen


@pytest.fixture
def box(tmp_path):
    """An installed agent (a copy without .git), with stand-ins for what reaches outside."""
    here, home, b = tmp_path / "cairn", tmp_path / "home", tmp_path / "bin"
    unit = home / ".config/systemd/user"; unit.mkdir(parents=True); (unit / "cairn-agent.service").write_text("")
    (here / "phase1").mkdir(parents=True); (here / "config").mkdir(); b.mkdir()
    shutil.copy(os.path.join(ROOT, "install.sh"), here)
    (here / "agent.py").write_text("OLD = 1\n"); (here / "VERSION").write_text("1.0\n")
    (here / "config/cairn.env").write_text("MINE=1\n"); _modules(here)
    log = tmp_path / "systemctl.log"

    def tool(name, body):
        (b / name).write_text("#!/bin/bash\n" + body); (b / name).chmod(0o755)
    tool("systemctl", f'echo "$*" >> {log}\n'); tool("sleep", "exit 0\n")

    def update():
        r = subprocess.run(["bash", str(here / "install.sh"), "--update"], capture_output=True, text=True, timeout=60,
                           env={"PATH": f"{b}:{os.environ['PATH']}", "HOME": str(home), "TMPDIR": str(tmp_path)})
        r.restarted = log.exists() and "restart" in log.read_text()
        return r
    update.here, update.tool, update.tmp = here, tool, tmp_path
    return update


def _tarball(box, agent_py):
    src = box.tmp / "cairn-main"; (src / "phase1").mkdir(parents=True); (src / "config").mkdir()
    shutil.copy(os.path.join(ROOT, "install.sh"), src)
    (src / "agent.py").write_text(agent_py); (src / "VERSION").write_text("2.0\n")
    _modules(src); (src / "phase1/new.py").write_text("NEW = 1\n"); (src / "config/cairn.env").write_text("THEIRS=1\n")
    subprocess.run(["tar", "-czf", str(box.tmp / "c.tgz"), "-C", str(box.tmp), "cairn-main"], check=True)
    box.tool("curl", f'while [ "$1" != -o ]; do shift; done; cp {box.tmp}/c.tgz "$2"\n')


def test_an_update_installs_the_new_code_and_keeps_the_config(box):
    _tarball(box, "NEW = 1\n")
    r = box()
    assert r.returncode == 0 and r.restarted and "1.0 -> 2.0" in r.stdout, r.stdout + r.stderr
    assert (box.here / "agent.py").read_text() == "NEW = 1\n" and (box.here / "phase1/new.py").exists()
    assert (box.here / "config/cairn.env").read_text() == "MINE=1\n"
    assert sorted(os.listdir(box.here)) == ["VERSION", "agent.py", "config", "install.sh", "phase1"]


def test_an_update_that_fills_the_disk_leaves_the_agent_as_it_was(box):
    _tarball(box, "NEW = 1\n")
    box.tool("tar", 'while [ "$1" != -C ]; do shift; done; : > "$2/agent.py"; '
                    'echo "tar: agent.py: Wrote only 0 of 10240 bytes" >&2; exit 2\n')
    r = box()
    assert (box.here / "agent.py").read_text() == "OLD = 1\n"
    assert not r.restarted and r.returncode != 0 and "agent updated" not in r.stdout


def test_an_update_this_python_cannot_run_is_not_installed(box):
    _tarball(box, "def broken(:\n")
    r = box()
    assert (box.here / "agent.py").read_text() == "OLD = 1\n" and not r.restarted and r.returncode != 0


def test_a_failed_git_pull_does_not_restart_the_agent(box):
    (box.here / ".git").mkdir()
    box.tool("git", f': > {box.here}/agent.py; echo "fatal: cannot create file: No space left on device" >&2; exit 128\n')
    r = box()
    assert not r.restarted and r.returncode != 0 and "agent updated" not in r.stdout
    assert "No space left on device" in r.stdout + r.stderr
