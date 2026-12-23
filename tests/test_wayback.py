"""The way-back sheet: every copy with its age and commands, commands that survive odd names and never write over
the original, and no secret on the page. The DB is shared by every test module, so each test uses its own agent."""
import html
import json
import os
import re
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_drill_api import ADMIN, _web  # noqa: E402
from test_escape import EVIL, _assert_inert  # noqa: E402
from test_loss import DAY, H, _link, _t  # noqa: E402
import api  # noqa: E402
import wayback  # noqa: E402


def _model(*agents):
    """The sheet's model, cut down to these agents."""
    with api.db() as conn:
        m = api._way_back_model(conn)
    for k in ("datasets", "repos", "bare"):
        m[k] = [x for x in m[k] if x["agent"] in agents]
    m["machines"] = [x for x in m["machines"] if x["name"] in agents]
    return m


def _run(cmd, tmp_path, newest="bk/x@new"):
    """Run a command with stand-ins for the real tools; returns each call as its list of arguments. ssh runs
    what it is given in a shell of its own, like the far end does."""
    log = tmp_path / "calls"; log.write_text("")
    tools = tmp_path / "bin"; tools.mkdir(exist_ok=True)
    note = f'python3 -c \'import json,sys; open("{log}","a").write(json.dumps(sys.argv[1:])+"\\n")\' '
    for name in ("zfs", "rsync", "borg", "restic", "rclone"):
        (tools / name).write_text(f'#!/bin/sh\n{note}{name} "$@"\n[ "$1" = list ] && echo "{newest}"\n'
                                  '[ "$1" = get ] && echo /mnt/new\nexit 0\n')
    (tools / "sudo").write_text('#!/bin/sh\nexec "$@"\n')
    (tools / "ssh").write_text(f'#!/bin/sh\n{note}ssh "$1"\nexec sh -c "$2"\n')
    for t in tools.iterdir():
        t.chmod(0o755)
    p = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True, cwd=tmp_path,
                       env=dict(os.environ, PATH=f"{tools}:{os.environ['PATH']}", HOME=str(tmp_path)))
    assert p.returncode == 0, p.stderr
    return [json.loads(x) for x in log.read_text().splitlines()]


# ---- commands ---------------------------------------------------------------------------------------
NAMES = ["tank/photos", "tank/My Photos", "tank/a'b", "tank/$(reboot)"]


@pytest.mark.parametrize("src", NAMES)
@pytest.mark.parametrize("host", [None, "vault"])
def test_replica_commands_say_what_they_mean(tmp_path, src, host):
    copy = src.replace("tank", "bk")
    [cmd] = wayback.replica_commands(src, copy, False, host)
    calls = _run(cmd, tmp_path, newest="bk/x@new")
    assert ["zfs", "list", "-H", "-d", "1", "-t", "snapshot", "-o", "name", "-s", "creation", copy] in calls
    assert ["zfs", "send", "-v", "bk/x@new"] in calls
    assert ["zfs", "receive", src + "-restored"] in calls
    assert (["ssh", "vault"] in calls) == bool(host)


def test_an_encrypted_copy_travels_raw_and_is_opened_afterwards(tmp_path):
    get, open_ = wayback.replica_commands("tank/private", "bk/private", True)
    calls = _run(get, tmp_path)
    assert ["zfs", "send", "-w", "-v", "bk/x@new"] in calls
    assert ["zfs", "receive", "-u", "tank/private-restored"] in calls
    assert _run(open_, tmp_path) == [["zfs", "load-key", "-L", "prompt", "tank/private-restored"],
                                     ["zfs", "mount", "tank/private-restored"]]


@pytest.mark.parametrize("src", NAMES)
def test_drive_command_copies_into_a_new_dataset(tmp_path, src):
    [cmd] = wayback.drive_commands(src, "/mnt/my drive/cairn/h/x")
    calls = _run(cmd, tmp_path)
    assert calls[0] == ["zfs", "create", "-p", src + "-restored"]
    assert calls[-1] == ["rsync", "-aHX", "--info=progress2", "/mnt/my drive/cairn/h/x/", "/mnt/new/"]


def test_repo_commands_restore_into_the_home_directory(tmp_path):
    [cmd] = wayback.repo_commands("borg-repo", "borg:my home", "/repos/my home")
    assert _run(cmd, tmp_path, newest="arch 1")[-1] == ["borg", "extract", "--list", "/repos/my home::arch 1"]
    assert (tmp_path / "restored" / "borg-my-home").is_dir()
    [cmd] = wayback.repo_commands("restic", "../..", "/r")
    assert _run(cmd, tmp_path)[-1] == ["restic", "-r", "/r", "restore", "latest", "--target",
                                       str(tmp_path / "restored" / "backup")]
    [cmd] = wayback.repo_commands("rclone", "g", "gdrive:b")
    assert _run(cmd, tmp_path)[-1][:4] == ["rclone", "copy", "-P", "gdrive:b"]


def test_a_pool_root_is_restored_below_itself():
    assert wayback.restored("tank") == "tank/restored"


# ---- what is on the sheet ---------------------------------------------------------------------------
def test_every_copy_is_listed_best_first_with_its_age():
    _t("w1", "photos", "zfs-repl", "w1/photos", "w1bk/photos", tier="A", repl_lag_s=14 * H, logical_size=2.5e12)
    _t("w1", "photos-near", "zfs-repl", "w1/photos", "w1/near", repl_lag_s=60)
    _t("w1", "wd", "removable", detail={"mount": "/mnt/wd"})
    _link("w1", "wd", "photos", ago=20 * DAY, excludes=["Raw"])
    m = _model("w1"); [s] = m["datasets"]
    assert [c["where"] for c in s["copies"]] == ["w1bk/photos", "w1/near", "the drive wd"]
    page = html.unescape(wayback.page(m))
    assert "(14 hours before this was printed)" in page and "2.5 TB, irreplaceable" in page
    assert "On the same disks as the original" in page and "Not complete, left out: Raw" in page
    assert "/mnt/wd/x/" in page and "sudo mount /mnt/wd" in page


def test_a_copy_that_failed_its_restore_test_comes_last_and_says_so():
    _t("w2", "docs", "zfs-repl", "w2/docs", "w2bk/docs", repl_lag_s=60)
    _t("w2", "docs2", "zfs-repl", "w2/docs", "w2cc/docs", repl_lag_s=9 * DAY)
    with api.db() as conn:
        for copy, st in (("w2bk/docs", "mismatch"), ("w2cc/docs", "pass")):
            conn.execute("INSERT INTO restore_drills(agent,dataset,copy,kind,status,ts,seen_ts) "
                         "VALUES('w2','w2/docs',?,'replica',?,1700000000,1700000000)", (copy, st))
        conn.commit()
    m = _model("w2"); page = wayback.page(m)
    assert [c["where"] for c in m["datasets"][0]["copies"]] == ["w2cc/docs", "w2bk/docs"]
    assert "FAILED its restore test" in page and "Restore tested" in page


def test_the_copy_another_machine_holds_is_fetched_over_ssh():
    _t("w3", "priv", "zfs-repl", "w3/priv", "w3v/priv", sev="UNKNOWN")
    _t("w3-vault", "priv", "zfs-local", "w3v/priv", snap_age_src_s=9 * H, key_status="unavailable")
    with api.db() as conn:
        conn.execute("UPDATE agents SET hostname='faraway' WHERE name='w3-vault'"); conn.commit()
    m = _model("w3", "w3-vault"); [s] = m["datasets"]; [c] = s["copies"]
    assert c["where"] == "w3v/priv on w3-vault" and c["age"] == pytest.approx(9 * H, abs=5)
    assert c["commands"][0].startswith("ssh faraway ") and "send -w" in c["commands"][0]
    page = html.unescape(re.sub(r"</?span>", "", wayback.page(m)))
    assert 'sudo zfs allow -u "$USER" send w3v</code>' in page and "faraway" in page
    assert any(k.startswith("The key or passphrase of w3/priv") for k in m["keys"])
    assert not m["repos"]                                    # its receiving half is not listed again


def test_a_copy_on_a_machine_cairn_does_not_hear_from():
    _t("w4", "a", "zfs-repl", "w4/a", "w4v/a", detail={"dst_on_agent": "gone"})
    _t("w4", "b", "zfs-repl", "w4/b", "w4u/b", sev="UNKNOWN", last_error="dest 'w4u/b' not on this host")
    a, b = _model("w4")["datasets"]
    assert a["copies"][0]["where"] == "w4v/a on gone" and a["copies"][0]["commands"][0].startswith("ssh gone ")
    assert "zfs allow" in a["copies"][0]["how"]
    assert b["copies"][0]["commands"][0].startswith("ssh THAT-MACHINE ")
    assert "age not known" in wayback.page(_model("w4"))


def test_a_pulled_copy_is_listed_when_its_original_is_not_reported():
    _t("w5", "old", "zfs-local", "w5v/old", detail={"source_agent": "home"}, snap_age_src_s=H)
    [r] = _model("w5")["repos"]
    assert "from home" in r["copies"][0]["how"] and "w5v/old-restored" in r["copies"][0]["commands"][0]


def test_what_it_cannot_bring_back_is_said():
    _t("w6", "scratch", "zfs-local", "w6/scratch")
    _t("w6", "tree", "zfs-repl", "w6/tree", "w6bk/tree", repl_lag_s=60)
    _t("w6", "leaf", "zfs-local", "w6/tree/leaf")
    _t("w6", "w6", "zfs-local", "w6")
    _t("w6", "w6-ninja", "backupninja-handler")
    m = _model("w6"); page = wayback.page(m)
    assert [(b["source"], b["see"]) for b in m["bare"]] == [("w6/scratch", ""), ("w6/tree/leaf", "w6/tree")]
    assert "w6-ninja" in page and "No copy anywhere else" in page


def test_repos_and_a_drive_without_links():
    _t("w7", "bh", "borg-repo", "/repos/h", detail={"encryption": "keyfile-blake2"}, last_run_ts=1700000000)
    _t("w7", "bplain", "borg-repo", "/repos/p", detail={"encryption": "none"})
    _t("w7", "bwd", "removable", detail={"mount": "/mnt/b"}); _link("w7", "bwd", "bh", ago=DAY)
    _t("w7", "single", "removable", "/srv/stuff", detail={"mount": "/mnt/s"}, last_run_ts=1700000000)
    m = _model("w7"); by = {r["name"]: r for r in m["repos"]}
    assert set(by) == {"bh", "bplain", "single"}
    assert [c["where"] for c in by["bh"]["copies"]] == ["/repos/h", "the drive bwd"]
    assert "/mnt/b/x" in by["bh"]["copies"][1]["commands"][0]
    assert "The borg passphrase of bh, and its key file" in m["keys"]
    assert not any("bplain" in k for k in m["keys"])


# ---- no secrets, no markup, no strangers --------------------------------------------------------------
@pytest.mark.parametrize("typ,src", [
    ("restic", "rest:https://me:hunter2@host:8000/r"), ("restic", "rest:https://me:a/hunter2@x@host/r"),
    ("restic", "rest:https://:hunter2@host/r"), ("borg-repo", "ssh://me:hunter2@host:22/./r"),
    ("rclone", ":sftp,host=h,user=u,pass=hunter2:dir"), ("rclone", ':s3,secret_access_key="a,""hunter2":b'),
    ("rclone", ":webdav,pass='a,hunter2',url=x:b"), ("rclone", ":x,bearer_token=hunter2:b")])
def test_no_password_reaches_the_page(typ, src):
    ag = f"w8{abs(hash(src))}"
    _t(ag, "repo", typ, src)
    m = _model(ag); page = wayback.page(m)
    assert "hunter2" not in page and "hunter2" not in json.dumps(m) and "PASSWORD" in page
    assert any("password in the address of repo" in k for k in m["keys"])


def test_addresses_without_a_password_are_left_alone():
    for s in ("sftp:me@host:/r", "rest:https://host:8000/r", "ssh://me@host:22/./r", "gdrive:backups", "s3:s3.x.com/b"):
        assert wayback.redact(s) == s


def test_hostile_names_are_inert():
    _t("w9", EVIL, "zfs-repl", EVIL + "/a", EVIL + "/b", repl_lag_s=60)
    _t("w9", EVIL + "2", "restic", EVIL)
    _assert_inert(re.sub(r'<button onclick="print\(\)">', "<button>", wayback.page(_model("w9"))))


def test_only_an_admin_gets_it_and_the_dashboard_links_to_it():
    w = _web(); _t("w10", "x", "zfs-repl", "w10/x", "w10bk/x", repl_lag_s=60)
    r = w.get("/way-back", headers=ADMIN)
    assert r.status_code == 200 and "The way back" in r.text and "w10/x-restored" in r.text
    assert "href=/way-back" in w.get("/", headers=dict(ADMIN, accept="text/html")).text
    tok = w.post("/api/v1/backup/tokens", headers=ADMIN, json={"label": "w10-view", "role": "viewer"}).json()["token"]
    v = {"x-backup-token": tok}
    assert w.get("/way-back", headers=v).status_code == 403
    assert "href=/way-back" not in w.get("/", headers=dict(v, accept="text/html")).text
    assert w.get("/way-back").status_code == 401


def test_an_empty_cairn_says_so():
    page = wayback.page({"now": 1700000000, "machines": []})
    assert "nothing to print" in page


def test_a_printed_line_never_breaks_inside_an_option():
    out = wayback._codes(["sudo borg list --last 1 'a b-c<x>'", "x " + "long-" * 20])
    assert "<span>--last</span>" in out and "<span>b-c&lt;x&gt;&#x27;</span>" in out
    assert "<span>long-" not in out                      # too long for a line: it may break
    assert re.sub(r"</?span>", "", out).startswith("<code>sudo borg list --last 1 ")
