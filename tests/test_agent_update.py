"""Pressing Update on an agent tile: the press reaches the agent even when an answer gets lost, and what the
updater said comes back to the tile. Also the size of a drive's rsync log."""
import json
import os
import subprocess
import time

import pytest

from test_offline_sync import ADMIN, _backup, _fake_rsync, agent, api, drive, server  # noqa: F401
from fastapi.testclient import TestClient

client = TestClient(api.app)


@pytest.fixture
def box(server, monkeypatch, tmp_path):
    """An agent whose install.sh is a stand-in. run(script, req) presses Update and waits for the updater."""
    here = tmp_path / "cairn"; here.mkdir()
    monkeypatch.setattr(agent, "HERE", here)
    monkeypatch.setattr(agent, "VERSION", "0.1.0")
    monkeypatch.setattr(agent, "_update_mem", {})
    monkeypatch.setattr(agent.C.shutil, "which", lambda n: None)     # no systemd-run: never a real unit

    def run(script, req=100, wait=True):
        (here / "install.sh").write_text(f"echo run >> {here}/runs\n{script}\n")
        started = agent.self_update(req)
        end = time.time() + 10
        while wait and started and agent._update_report().get("state") == "running" and time.time() < end:
            time.sleep(0.02)
        return started
    run.here = here
    run.runs = lambda: len((here / "runs").read_text().split()) if (here / "runs").exists() else 0
    run.restart = lambda: monkeypatch.setattr(agent, "_update_mem", {})
    return run


# ---- the agent's side ----------------------------------------------------------------------------------
def test_a_failed_update_is_reported_with_the_updaters_last_lines(box):
    box("printf '\\033[31mFATAL: the agent was not updated\\033[0m\\n' >&2; exit 1")
    u = agent._update_report()
    assert u["id"] == 100 and u["state"] == "failed" and u["output"] == "FATAL: the agent was not updated"


def test_the_report_carries_the_outcome_and_the_request_it_answers(box, server, monkeypatch):
    monkeypatch.setattr(agent.C, "collect_all", lambda cfg: [])
    agent.do_report({})
    assert server.got[-1][1]["update"] == {}        # nothing yet, but the server learns this agent can say
    box("exit 1")
    agent.do_report({})
    assert server.got[-1][1]["update"]["id"] == 100 and server.got[-1][1]["update"]["state"] == "failed"


def test_a_password_in_the_remote_address_is_not_sent(box):
    box("echo \"fatal: unable to access 'https://me:hunter2@example.com/x.git/'\"; exit 1")
    out = agent._update_report()["output"]
    assert "hunter2" not in out and "example.com/x.git" in out


def test_an_update_that_worked_and_one_that_found_nothing_new(box, monkeypatch):
    box("exit 0")
    box.restart()
    assert agent._update_report()["state"] == "unchanged"
    monkeypatch.setattr(agent, "VERSION", "0.2.0")
    assert agent._update_report()["state"] == "ok"


def test_the_same_request_runs_once_even_after_a_restart(box):
    assert box("exit 0") is True
    assert box("exit 0") is False
    box.restart()
    assert box("exit 0") is False and box.runs() == 1
    assert box("exit 0", req=101) is True and box.runs() == 2


def test_an_older_server_that_only_says_true_can_ask_twice(box, monkeypatch):
    now = time.time()
    monkeypatch.setattr(agent.time, "time", lambda: now)
    assert box("exit 0", req=True, wait=False) is True
    deadline = time.monotonic() + 10
    while not os.path.exists(agent._update_rec()["done"]) and time.monotonic() < deadline:
        time.sleep(0.02)
    now += 5
    assert box("exit 0", req=True, wait=False) is True


def test_a_second_press_waits_for_the_running_update(box):
    go = box.here / "go"
    assert box(f"while [ ! -e {go} ]; do sleep 0.05; done", wait=False) is True
    try:
        assert agent._update_report()["state"] == "running"
        assert agent.self_update(101) is False
        assert agent._update_report()["id"] == 100       # not acknowledged, so the server asks again
    finally:
        go.write_text("")


def test_an_updater_that_died_is_a_failure_not_running_for_ever(box):
    box("exit 0")
    rec = agent._update_rec()
    os.remove(rec["done"])
    open(agent._update_path(), "w").write(json.dumps(dict(rec, started=rec["started"] - 120)))
    u = agent._update_report()
    assert u["state"] == "failed" and "stopped" in u["output"]


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"id": 3}', '{"id": "x", "out": 1, "done": 2}'])
def test_a_damaged_note_does_not_stop_the_reports(box, text):
    open(agent._update_path(), "w").write(text)
    assert agent._update_report() == {}
    assert box("exit 0", req=3) is True


def test_an_update_whose_files_cannot_be_written_says_so_and_does_not_loop(box, server):
    server.state.rmdir()
    assert box("exit 0") is False and box.runs() == 0
    u = agent._update_report()
    assert u["id"] == 100 and u["state"] == "failed" and str(server.state) in u["output"]
    assert box("exit 0") is False


# ---- the server's side ---------------------------------------------------------------------------------
@pytest.fixture
def tile():
    name = f"upd-{time.time_ns()}"

    def report(version="0.0.1", **kw):
        r = client.post("/api/v1/backup/report", headers=ADMIN,
                        json={"agent": name, "version": version, "statuses": [], **kw})
        assert r.status_code == 200
        return r.json()["update"]
    report.name = name
    report.press = lambda: client.post(f"/api/v1/backup/agents/{name}/update", headers=ADMIN)

    def state():
        with api.db() as conn:
            return next(a for a in api.agent_states(conn) if a["name"] == name)
    report.state = state
    report.card = lambda viewer=False: api._agent_card(state(), viewer)
    report(update={})
    yield report
    with api.db() as conn:
        conn.execute("DELETE FROM agents WHERE name=?", (name,)); conn.commit()


def test_a_press_is_asked_again_until_the_agent_has_it(tile):
    tile.press()
    rid = tile(update={})
    assert rid and tile(update={}) == rid               # the first answer never arrived
    assert not tile(update={"id": rid, "state": "running"})
    assert not tile(update={"id": rid, "state": "failed", "output": "no"})


def test_a_new_press_is_not_cleared_by_the_answer_to_the_old_one(tile, monkeypatch):
    tile.press(); rid = tile(update={})
    real = time.time
    monkeypatch.setattr(api.time, "time", lambda: real() + 60)
    tile.press()
    again = tile(update={"id": rid, "state": "failed", "output": "no"})
    assert again and again != rid


def test_an_agent_that_cannot_answer_is_told_once(tile):
    tile.press()
    assert tile() and not tile()                        # it would run the update again at every report
    assert "Update sent" in tile.card()
    tile(version="0.0.2")
    assert "Update sent" not in tile.card()             # it came back on other code


def test_an_old_agent_that_never_comes_back_updated_is_noticed(tile, monkeypatch):
    tile.press(); tile()
    real = time.time
    monkeypatch.setattr(api.time, "time", lambda: real() + 7200)
    tile()
    assert "still on 0.0.1" in tile.card()


def test_a_failed_update_shows_on_the_tile(tile):
    tile.press()
    assert "next check-in" in tile.card()
    rid = tile(update={})
    tile(update={"id": rid, "state": "failed", "output": "FATAL: <b>disk full</b>"})
    card = tile.card()
    assert "Update failed" in card and "FATAL: &lt;b&gt;disk full&lt;/b&gt;" in card
    assert "updateAgent(" in card                       # and it can be pressed again


def test_a_viewer_sees_that_it_failed_but_not_the_output(tile):
    tile(update={"id": 5, "state": "failed", "output": "/home/someone/cairn"})
    assert "Update failed" in tile.card(viewer=True) and "/home/someone" not in tile.card(viewer=True)
    with api.db() as conn:
        assert "/home/someone" in json.dumps(api.agent_states(conn))
    import hashlib
    with api.db() as conn:
        conn.execute("INSERT OR REPLACE INTO auth_tokens(hash,role,kind,label,created_ts,active) "
                     "VALUES(?,'viewer','ui','upd-viewer',?,1)",
                     (hashlib.sha256(b"upd-viewer").hexdigest(), int(time.time()))); conn.commit()
    r = client.get("/api/v1/backup/agents", headers={"X-Backup-Token": "upd-viewer"})
    assert r.status_code == 200 and "Update failed" in r.text and "/home/someone" not in r.text
    assert "/home/someone" in client.get("/api/v1/backup/agents", headers=ADMIN).text


def test_the_failure_keeps_its_time_and_goes_away_once_updated(tile, monkeypatch):
    u = {"id": 5, "state": "failed", "output": "x"}
    tile(update=u)
    real = time.time
    monkeypatch.setattr(api.time, "time", lambda: real() + 7200)
    tile(update=u)
    assert "2h ago" in tile.card()
    tile(version=api.CAIRN_VERSION, update=u)
    assert "Update failed" not in tile.card()


@pytest.mark.parametrize("junk", [None, 7, [], "x", {"id": "x", "state": "failed", "output": 5},
                                  {"id": 1, "state": "<img>"}, {"id": {}, "state": []}])
def test_junk_in_the_report_does_not_stop_it(tile, junk):
    tile(update=junk)
    assert "<img>" not in tile.card()


# ---- the drive's rsync log -----------------------------------------------------------------------------
def test_a_big_rsync_log_is_set_aside_before_the_next_backup(drive, tmp_path, monkeypatch):
    _fake_rsync(tmp_path, monkeypatch, "exit 0\n")
    log = agent.C._removable_log_path({"name": "usb"})
    monkeypatch.setattr(agent.C, "RSYNC_LOG_MAX", 100, raising=False)
    open(log, "w").write("small")
    _backup(drive, 1)
    assert open(log).read() == "small"
    open(log, "w").write("x" * 200)
    open(log + ".1", "w").write("older")
    _backup(drive, 2)
    assert not os.path.exists(log) and open(log + ".1").read() == "x" * 200
