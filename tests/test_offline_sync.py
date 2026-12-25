"""What happens when the agent, the server or a drive goes away halfway: results that can't be delivered,
actions that die, backups that outlive their welcome, sources that aren't mounted, alerts that don't arrive."""
import asyncio
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error

import pytest

os.environ.setdefault("CAIRN_DB", os.path.join(tempfile.mkdtemp(), "cairn-test.db"))
os.environ.setdefault("CAIRN_ADMIN_TOKEN", "test-admin-token")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "phase1"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import agent  # noqa: E402
import api  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from test_notify_routing import _env as _notify_env, _run as _notify  # noqa: E402

ADMIN = {"X-Backup-Token": os.environ["CAIRN_ADMIN_TOKEN"]}
H12 = 43200
needs_rsync = pytest.mark.skipif(not shutil.which("rsync"), reason="needs rsync")


class Server:
    """Stands in for agent.api_call. `down`: raise for these path endings. Records what got through."""
    def __init__(self, intents=(), links=()):
        self.intents, self.links = list(intents), list(links)
        self.got, self.down, self.error = [], (), None

    def __call__(self, method, path, body=None):
        if self.down and path.endswith(tuple(self.down)):
            raise self.error or urllib.error.URLError("connection refused")
        if method == "GET":
            if "/intents" in path:
                out, self.intents = self.intents, []
                return {"intents": out}
            return {"links": self.links}
        self.got.append((path, body))
        return {}

    def results(self):
        return {int(p.split("/")[-2]): b for p, b in self.got if p.endswith("/result")}

    def stamps(self):
        return {b["dataset"]: b["ts"] for p, b in self.got if (b or {}).get("op") == "stamp"}


@pytest.fixture
def server(monkeypatch, tmp_path):
    s = Server()
    state = tmp_path / "state"; state.mkdir()
    monkeypatch.setattr(agent.C, "_cairn_state_dir", lambda: str(state))
    monkeypatch.setattr(agent, "api_call", s)
    monkeypatch.setattr(agent, "NAME", "local")
    s.state = state
    return s


def _job(server, iid, rc=None, started=None, datasets=(), removable="usb"):
    out, done = server.state / f"job-{iid}.out", server.state / f"job-{iid}.done"
    out.write_text("log\n")
    if rc is not None:
        done.write_text(rc)
    agent._jobs_add(iid, {"removable": removable, "out": str(out), "done": str(done), "datasets": list(datasets),
                          "started": int(time.time()) if started is None else started})
    return done


# ---- agent: one action must not take the others down ------------------------------------------------
def test_an_action_that_crashes_does_not_strand_the_rest(server, monkeypatch):
    server.intents = [{"id": 1, "target": "a", "action": "snapshot"}, {"id": 2, "target": "b", "action": "snapshot"}]
    monkeypatch.setattr(agent.C, "build_command", lambda action, t, opts: (["true"], None) if t["name"] == "b" else 1 / 0)
    agent.do_execute({"targets": [{"name": "a", "type": "zfs-local"}, {"name": "b", "type": "zfs-local"}]})
    assert server.results()[1]["ok"] is False and "ZeroDivisionError" in server.results()[1]["output"]
    assert server.results()[2]["ok"] is True


def test_a_result_the_server_could_not_take_is_sent_later(server):
    server.intents = [{"id": 1, "target": "nope", "action": "snapshot"}, {"id": 2, "target": "nope", "action": "snapshot"}]
    server.down = ["/result"]
    agent.do_execute({"targets": []})
    assert server.results() == {}
    server.down = ()
    agent._flush_results()
    assert set(server.results()) == {1, 2}
    server.got.clear()
    agent._flush_results()
    assert server.got == []         # once


def test_a_refused_result_is_not_sent_for_ever(server):
    server.down = ["/result"]
    server.error = urllib.error.HTTPError("u", 403, "no", {}, io.BytesIO())
    agent._post_result(5, {"ok": True})
    assert agent._unsent_load() == {}


# ---- agent: detached backups -------------------------------------------------------------------------
def test_a_long_backup_still_running_is_not_given_up_on(server):
    done = _job(server, 1, started=int(time.time()) - H12 - 60)
    p = subprocess.Popen(["sh", "-c", f"sleep 30; echo $? > {done}"])
    try:
        agent._reap_detached()
    finally:
        p.kill(); p.wait()
    assert server.results() == {} and "1" in agent._jobs_load()
    agent._reap_detached()                                      # now it really is gone
    assert server.results()[1]["ok"] is False and agent._jobs_load() == {}


def test_datasets_copied_before_another_one_failed_get_their_date(server, tmp_path):
    now = int(time.time())
    (tmp_path / "good").write_text(str(now - 50)); (tmp_path / "old").write_text(str(now - 9999))
    _job(server, 1, rc="1\n", started=now - 100, datasets=[
        {"name": "good", "stamp": str(tmp_path / "good")}, {"name": "old", "stamp": str(tmp_path / "old")},
        {"name": "never", "stamp": str(tmp_path / "missing")}])
    agent._reap_detached()
    assert server.stamps() == {"good": now - 50}                # not the one that failed this time
    assert server.results()[1]["ok"] is False


def test_an_unplugged_drive_is_dated_by_the_end_of_the_backup(server, tmp_path):
    ended = int(time.time()) - 3 * 86400                         # the agent was off for three days since
    done = _job(server, 1, rc="0\n", started=ended - 100, datasets=[{"name": "pics", "stamp": str(tmp_path / "gone")}])
    os.utime(done, (ended, ended))
    agent._reap_detached()
    assert server.stamps() == {"pics": ended}
    assert agent.C.removable_state({"name": "usb"})["last_backup_ts"] == ended


def test_one_job_the_server_wont_take_does_not_hold_up_the_next(server, tmp_path):
    (tmp_path / "s").write_text(str(int(time.time())))
    _job(server, 1, rc="0\n", datasets=[{"name": "pics", "stamp": str(tmp_path / "s")}])
    _job(server, 2, rc="0\n")
    server.down = ["/removable-links"]
    agent._reap_detached()
    assert list(server.results()) == [2] and list(agent._jobs_load()) == ["1"]
    server.down = ()
    agent._reap_detached()
    assert server.stamps() and 1 in server.results() and agent._jobs_load() == {}


def test_a_marker_without_its_exit_code_yet_is_not_a_failure(server):
    done = _job(server, 1, rc="")
    agent._reap_detached()
    assert server.results() == {}
    done.write_text("0\n")
    agent._reap_detached()
    assert server.results()[1]["ok"] is True


# ---- agent: backup-now on a real folder --------------------------------------------------------------
@pytest.fixture
def drive(server, monkeypatch, tmp_path):
    """A 'drive' at tmp/usb with one linked dataset; the detached script runs right here instead."""
    mount, src = tmp_path / "usb", tmp_path / "src"
    mount.mkdir(); src.mkdir(); (src / "a.txt").write_text("hello")
    server.links = [{"dataset": "pics", "dest_subpath": "cairn/box/pics", "mirror": 1}]
    server.cfg = {"targets": [{"name": "usb", "type": "removable", "mount": str(mount)},
                              {"name": "pics", "type": "zfs-local", "source": "tank/pics"}]}
    server.mount, server.src = mount, src
    server.props = {"encryption": "off", "mounted": "yes"}
    monkeypatch.setattr(agent.C, "removable_probe", lambda t: {"attached": True, "mounted": True, "ro": False,
                                                               "mount": str(mount), "dev": "x"})
    monkeypatch.setattr(agent.C, "_mountpoint", lambda ds: (str(src), None))
    monkeypatch.setattr(agent.C, "zfs_props", lambda ds, props: dict(server.props))

    def spawn(script, out, done):
        with open(out, "w") as f:
            rc = subprocess.run(["sh", "-c", script], stdout=f, stderr=f, timeout=30).returncode
        with open(done, "w") as f:
            f.write(f"{rc}\n")
        return 1
    monkeypatch.setattr(agent.C, "spawn_detached", spawn)
    return server


def _backup(s, iid, **opts):
    s.intents = [{"id": iid, "target": "usb", "action": "backup-now", "opts": opts}]
    agent.do_execute(s.cfg); agent._reap_detached()
    return s.results().get(iid)


@needs_rsync
def test_the_first_backup_into_a_new_folder_works(drive):
    r = _backup(drive, 1)
    assert r["ok"], r["output"]
    assert (drive.mount / "cairn/box/pics/a.txt").read_text() == "hello"


@needs_rsync
@pytest.mark.parametrize("mounted", ["no", "yes"])      # "yes": it went away after the backup was queued
def test_a_mirror_of_an_unmounted_source_leaves_the_copy_alone(drive, mounted):
    copy = drive.mount / "cairn/box/pics"; copy.mkdir(parents=True)
    (copy / "a.txt").write_text("hello"); (copy / ".cairn-lastbackup").write_text("1700000000")
    os.remove(drive.src / "a.txt")                      # an unmounted dataset leaves an empty folder behind
    drive.props["mounted"] = mounted
    r = _backup(drive, 1, mirror=True)
    assert (copy / "a.txt").exists()
    assert r["ok"] is False and "left alone" in r["output"]
    assert (copy / ".cairn-lastbackup").read_text() == "1700000000" and drive.stamps() == {}


def test_a_backup_that_could_not_start_says_so(drive, monkeypatch):
    monkeypatch.setattr(agent.C, "spawn_detached", lambda *a: None)
    assert _backup(drive, 1)["ok"] is False
    assert agent._jobs_load() == {}


@pytest.mark.parametrize("action", ["backup-now", "removable-relocate"])
def test_nothing_else_writes_to_a_drive_during_its_backup(drive, monkeypatch, action):
    _job(drive, 7)
    monkeypatch.setattr(agent.C, "spawn_detached", lambda *a: pytest.fail("started a second copy"))
    monkeypatch.setattr(agent.C, "removable_relocate", lambda *a: pytest.fail("moved the folder"))
    drive.intents = [{"id": 8, "target": "usb", "action": action, "opts": {"dataset": "pics"}}]
    agent.do_execute(drive.cfg)
    assert drive.results()[8]["ok"] is False and "still running" in drive.results()[8]["output"]


def test_a_move_whose_news_got_lost_can_be_recorded(tmp_path):
    (tmp_path / "Pics").mkdir()
    assert agent.C.removable_relocate(str(tmp_path), "Pics", "cairn/box/Pics")[0]
    assert agent.C.removable_relocate(str(tmp_path), "Pics", "cairn/box/Pics")[0]       # again, after a lost reply
    assert not agent.C.removable_relocate(str(tmp_path), "Other", "cairn/box/Other")[0]


def test_an_older_stamp_does_not_replace_a_newer_backup(server, tmp_path):
    d = tmp_path / "usb" / "cairn" / "box" / "docs"; d.mkdir(parents=True)
    (d / ".cairn-lastbackup").write_text("1700000000")
    t = {"name": "usb", "mount": str(tmp_path / "usb")}
    agent.C.removable_write_state(t, last_backup_ts=1700009999)     # a link outside cairn/, backed up later
    assert agent.C._removable_last_backup(t, {"mounted": True, "mount": t["mount"]}) == 1700009999


# ---- server ------------------------------------------------------------------------------------------
@pytest.fixture
def alerts(monkeypatch):
    sent = []
    monkeypatch.setattr(api, "dispatch_alert", lambda sev, title, body, key, **kw: sent.append((sev, title, body, key)))
    return sent


@pytest.fixture
def web(alerts):
    api._seed_tokens()
    return TestClient(api.app, base_url="https://cairn.test")


def _target(ag, name, typ="zfs-local"):
    with api.db() as conn:
        conn.execute("INSERT INTO targets(name,type,source,agent,enabled) VALUES(?,?,?,?,1)", (name, typ, f"{ag}/{name}", ag))
        conn.execute("INSERT INTO agents(name,can_execute,last_report_ts) VALUES(?,1,?) ON CONFLICT(name) DO NOTHING",
                     (ag, int(time.time())))
        conn.commit()


def _act(w, ag, target, action, **kw):
    r = w.post("/api/v1/backup/actions", headers=ADMIN, json=dict(agent=ag, target=target, action=action, **kw))
    assert r.status_code == 200, r.text
    return r.json()


def _poll(w, ag):
    return [i["id"] for i in w.get(f"/api/v1/backup/intents?agent={ag}", headers=ADMIN).json()["intents"]]


def _intent(iid):
    with api.db() as conn:
        return dict(conn.execute("SELECT * FROM intents WHERE id=?", (iid,)).fetchone())


def test_an_action_its_agent_lost_is_not_running_for_ever(web, alerts):
    _target("os1", "t"); _target("os1", "usb", "removable")
    a, b = _act(web, "os1", "t", "snapshot")["id"], _act(web, "os1", "usb", "backup-now")["id"]
    dry = _act(web, "os1", "usb", "backup-now", dryrun=True)["id"]
    assert set(_poll(web, "os1")) == {a, b, dry}
    alerts.clear()
    assert _poll(web, "os1") == []          # it asks for more without having reported those
    assert [_intent(i)["state"] for i in (a, b, dry)] == ["stalled", "claimed", "stalled"]    # b copies on its own
    assert "may or may not" in json.loads(_intent(a)["result"])["output"]
    assert [x[0] for x in alerts] == ["WARN", "WARN"]
    web.post(f"/api/v1/backup/intents/{a}/result", headers=ADMIN, json={"ok": True, "output": "late"})
    assert _intent(a)["state"] == "done"    # a late result still counts


def test_a_dead_action_does_not_answer_for_a_new_click(web):
    _target("os2", "t")
    a = _act(web, "os2", "t", "recover-walk")["id"]
    assert _poll(web, "os2") == [a]
    assert _act(web, "os2", "t", "recover-walk")["id"] == a
    with api.db() as conn:
        conn.execute("UPDATE intents SET claimed_ts=claimed_ts-90000 WHERE id=?", (a,)); conn.commit()
    assert _act(web, "os2", "t", "recover-walk")["id"] != a


def test_a_dry_run_never_stands_in_for_the_real_thing(web):
    _target("os3", "t"); _target("os3", "usb", "removable")
    a = _act(web, "os3", "t", "recover-deleted", dryrun=True)["id"]
    assert _act(web, "os3", "t", "recover-deleted")["id"] != a              # waiting
    _poll(web, "os3")
    web.post(f"/api/v1/backup/intents/{a}/result", headers=ADMIN, json={"ok": True, "output": "[DRY-RUN]", "dryrun": True})
    with api.db() as conn:
        conn.execute("DELETE FROM intents WHERE action='recover-deleted' AND id<>?", (a,)); conn.commit()
    assert not _act(web, "os3", "t", "recover-deleted").get("cached")       # finished
    d = _act(web, "os3", "usb", "restore-drill", dataset="one")["id"]
    assert _act(web, "os3", "usb", "restore-drill", dataset="two")["id"] != d


@pytest.mark.parametrize("out", ["é" * 1800, "\U0001f4be" * 1800, "x" * 9000])
def test_a_long_result_stays_readable(web, out):
    _target("os4" + str(len(out)) + out[0], "t")
    a = _act(web, "os4" + str(len(out)) + out[0], "t", "snapshot")["id"]
    web.post(f"/api/v1/backup/intents/{a}/result", headers=ADMIN, json={"ok": True, "output": out + "END", "cmd": "zfs x"})
    text = _intent(a)["result"]
    assert len(text) <= 4000
    r = json.loads(text)
    assert r["ok"] is True and r["output"].endswith("END") and len(r["output"]) > 300


def _suggest(w, ag, *pairs):
    w.post("/api/v1/backup/agent/removable-links", headers=ADMIN, json={
        "agent": ag, "removable": "usb", "suggestions": [{"dataset": d, "subpath": s, "score": 1} for d, s in pairs]})
    with api.db() as conn:
        return {L["dataset"]: L["id"] for L in api._links_for(conn, removable="usb", agent=ag)}


def test_nested_suggestions_cannot_both_be_confirmed(web):
    """A mirror of the outer folder would delete the other dataset's copy inside it."""
    ids = _suggest(web, "os5", ("all", "backup"), ("pics", "backup/pics"), ("docs", "docs"))
    ok = lambda i: web.post("/api/v1/backup/removable-links", headers=ADMIN, json={"id": i}).status_code
    assert ok(ids["pics"]) == 200                       # the rival suggestion is not in its way
    assert ok(ids["all"]) == 409
    assert ok(ids["docs"]) == 200
    assert ok(ids["pics"]) == 200                       # again: no conflict with itself
    assert ok(999999) == 404                            # gone since the page was drawn


def test_a_census_keeps_the_last_content_check(web):
    _suggest(web, "os6", ("pics", "pics"))
    push = lambda **b: web.post("/api/v1/backup/agent/removable-links", headers=ADMIN,
                                json=dict(b, agent="os6", removable="usb"))
    push(op="verify", dataset="pics", result={"pct": 0.5, "missing": 3}, method="hash", verified=False)
    meta = lambda: json.loads(api._links_for(api.db().__enter__(), removable="usb", agent="os6")[0]["meta_json"])
    push(op="census", dataset="pics", census={"pct": 1.0})
    assert meta() == {"verify": {"pct": 0.5, "missing": 3}, "census": {"pct": 1.0}}
    push(suggestions=[{"dataset": "pics", "subpath": "pics", "score": 1, "census": {"pct": 0.9}}])
    assert meta() == {"verify": {"pct": 0.5, "missing": 3}, "census": {"pct": 0.9}}


# ---- alerts ------------------------------------------------------------------------------------------
def test_silence_is_noticed_when_no_agent_reports_at_all(alerts, monkeypatch):
    with api.db() as conn:
        conn.execute("INSERT INTO agents(name,last_report_ts,report_interval) VALUES('os7',?,120)", (int(time.time()) - 86400,))
        conn.commit()
    monkeypatch.setattr(api, "AGENT_WATCH_SETTLE_S", 0)

    async def run():
        api._start_agent_watch_task()
        for _ in range(100):
            await asyncio.sleep(0.02)
            if any("os7" in a[1] for a in alerts):
                return
    asyncio.run(run())
    with api.db() as conn:
        conn.execute("DELETE FROM agents WHERE name='os7'"); conn.commit()
    assert any(a[0] == "CRIT" and "os7" in a[1] for a in alerts)


def _report(w, ag, name, sev):
    w.post("/api/v1/backup/report", headers=ADMIN, json={"agent": ag, "statuses": [
        {"name": name, "type": "zfs-local", "severity": sev, "last_error": "x"}]})


def test_both_halves_of_a_pair_can_alert(web, alerts):
    for ag in ("os8a", "os8b"):
        _report(web, ag, "PicsOS8", "OK")
    alerts.clear()
    for ag in ("os8a", "os8b"):
        _report(web, ag, "PicsOS8", "CRIT")
    keys = [a[3] for a in alerts if "PicsOS8" in a[1]]
    assert len(keys) == 2 and len(set(keys)) == 2
    alerts.clear(); _report(web, "os8a", "aloneOS8", "CRIT")
    assert "cairn-aloneOS8" in [a[3] for a in alerts]       # an unshared name keeps its key and its cooldown


def test_two_failed_copies_on_one_drive_both_alert(web, alerts):
    with api.db() as conn:
        for ds in ("one", "two"):
            api._link_confirm(conn, "os9", "usb", ds, ds, 1)
    for ds in ("one", "two"):
        web.post("/api/v1/backup/agent/drill", headers=ADMIN, json={
            "agent": "os9", "kind": "removable", "target": "usb", "dataset": ds,
            "result": {"status": "mismatch", "files": 0, "checked": 1, "bad": [{"path": "f", "why": "w"}]}})
    keys = [a[3] for a in alerts if "drill" in a[1]]
    assert len(keys) == 2 and len(set(keys)) == 2           # the second is never repeated, so it must go out


def test_an_alert_nobody_got_is_sent_again(tmp_path):
    env, captured, state = _notify_env(tmp_path)
    shim = tmp_path / "bin" / "msmtp"; works = shim.read_text()
    shim.write_text("#!/bin/sh\nexit 1\n")
    _notify(env, "CRIT", "pool lost", "b", "k")
    shim.write_text(works)
    _notify(env, "CRIT", "pool lost", "b", "k")
    _notify(env, "CRIT", "pool lost", "b", "k")
    assert captured.read_text().count("=== MSG ===") == 1      # after the outage, and only once
