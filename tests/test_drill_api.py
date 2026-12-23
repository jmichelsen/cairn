"""Restore drill, server and agent glue: which copies are due, recording pass / mismatch / unreachable,
the alert on a mismatch, "restore last proven N days ago" on the scorecard and the cards, what a
read-only viewer sees, and the agent's scheduling. The DB is shared by every test module, so each test
uses its own agent name."""
import json
import os
import sys
import tempfile
import time

os.environ.setdefault("CAIRN_DB", os.path.join(tempfile.mkdtemp(), "cairn-test.db"))
os.environ.setdefault("CAIRN_ADMIN_TOKEN", "test-admin-token")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "phase1"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import api  # noqa: E402
import agent  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

ADMIN = {"x-backup-token": "test-admin-token"}
DAY = 86400


def _web():
    api._seed_tokens()
    return TestClient(api.app, base_url="https://cairn.test")


def _target(agent_name, name, typ, source=None, dest=None, tier=None, detail=None):
    with api.db() as conn:
        tid = conn.execute(
            "INSERT INTO targets(name,type,source,dest,tier,agent,enabled) VALUES(?,?,?,?,?,?,1) RETURNING id",
            (name, typ, source, dest, tier, agent_name)).fetchone()[0]
        conn.execute("INSERT INTO status(ts,target_id,severity,detail_json) VALUES(1,?,'OK',?)",
                     (tid, json.dumps(detail or {})))
        conn.execute("INSERT INTO agents(name,can_execute,last_report_ts) VALUES(?,1,?) "
                     "ON CONFLICT(name) DO UPDATE SET can_execute=1", (agent_name, int(time.time())))
        conn.commit()
    return tid


def _fleet(ag):
    """One Tier-A dataset with a local replica and a folder on a removable drive, plus a Tier-B one."""
    _target(ag, "photos", "zfs-repl", f"{ag}/photos", f"{ag}bk/photos", "A")
    _target(ag, "scratch", "zfs-repl", f"{ag}/scratch", f"{ag}bk/scratch", "B")
    _target(ag, "wd", "removable", detail={"attached": True, "mounted": True, "caps": {"backupable": True}})
    with api.db() as conn:
        api._link_confirm(conn, ag, "wd", "photos", "cairn/h/photos", int(time.time()))
        conn.commit()


def _push(w, ag, kind, target, result, **kw):
    return w.post("/api/v1/backup/agent/drill", headers=ADMIN,
                  json=dict(agent=ag, kind=kind, target=target, result=result, **kw))


def _age(ag, days, copy=None):
    """Move this agent's drill rows into the past."""
    with api.db() as conn:
        q = "UPDATE restore_drills SET ts=ts-?, seen_ts=seen_ts-? WHERE agent=?"
        conn.execute(q + (" AND copy=?" if copy else ""), (days * DAY, days * DAY, ag) + ((copy,) if copy else ()))
        conn.commit()


def _due(w, ag):
    return w.get(f"/api/v1/backup/agent/drill-due?agent={ag}", headers=ADMIN).json()["copies"]


def _restore(ag):
    with api.db() as conn:
        return api._drill_view([api._drill_summary(conn).get((ag, f"{ag}/photos"))])


PASS = {"status": "pass", "files": 5, "checked": 5, "bytes": 123456, "snapshot": "autosnap_2026-12-09"}
BAD = {"status": "mismatch", "files": 4, "checked": 5, "bytes": 1000,
       "bad": [{"path": "2019/Tahoe/IMG_0042.jpg", "why": "content differs from the source"}]}
GONE = {"status": "unreachable", "reason": "drive not attached"}


# ---- what is due ---------------------------------------------------------------------------------
def test_due_lists_tier_a_local_replica_and_removable_folder_only():
    w = _web(); _fleet("due1")
    due = _due(w, "due1")
    assert [(c["kind"], c["target"]) for c in due] == [("zfs", "photos"), ("removable", "wd")]
    assert due[1]["dataset"] == "photos" and due[1]["dest_subpath"] == "cairn/h/photos"
    assert all(c["last_ts"] is None and c["retry_ts"] == 0 for c in due)     # never tried: go now


def test_copy_held_by_another_agent_is_not_due_here():
    w = _web()
    _target("due2", "docs", "zfs-repl", "due2/docs", "due2vault/docs", "A")
    _target("due2-vault", "docs", "zfs-local", "due2vault/docs")              # the off-site half
    assert _due(w, "due2") == []


def test_passed_copy_is_due_again_after_the_interval():
    w = _web(); _fleet("due3")
    assert _push(w, "due3", "zfs", "photos", PASS).json() == {"ok": True, "recorded": True}
    assert [c["target"] for c in _due(w, "due3")] == ["wd"]                   # the replica just passed
    _age("due3", api.DRILL_INTERVAL_D + 1)
    c = next(c for c in _due(w, "due3") if c["target"] == "photos")
    assert c["last_status"] == "pass" and c["retry_ts"] == 0


def test_failed_copy_is_retried_after_a_day_not_a_month():
    w = _web(); _fleet("due4")
    _push(w, "due4", "zfs", "photos", BAD)
    c = next(c for c in _due(w, "due4") if c["target"] == "photos")
    assert c["last_status"] == "mismatch"
    assert c["retry_ts"] == c["last_ts"] + api.DRILL_RETRY_H * 3600


# ---- recording ------------------------------------------------------------------------------------
def test_pass_is_recorded_under_the_servers_names_for_dataset_and_copy():
    w = _web(); _fleet("rec1")
    _push(w, "rec1", "zfs", "photos", dict(PASS, dataset="evil/other", copy="evil/copy"))
    with api.db() as conn:
        r = dict(conn.execute("SELECT * FROM restore_drills WHERE agent='rec1'").fetchone())
    assert (r["dataset"], r["copy"], r["kind"], r["status"], r["files"], r["bytes"]) == \
        ("rec1/photos", "rec1bk/photos", "zfs", "pass", 5, 123456)
    assert json.loads(r["detail_json"])["snapshot"] == "autosnap_2026-12-09"


def test_removable_result_is_recorded_against_the_linked_dataset():
    w = _web(); _fleet("rec2")
    assert _push(w, "rec2", "removable", "wd", PASS, dataset="photos").status_code == 200
    with api.db() as conn:
        r = dict(conn.execute("SELECT * FROM restore_drills WHERE agent='rec2'").fetchone())
    assert (r["dataset"], r["copy"], r["kind"]) == ("rec2/photos", "removable:wd", "removable")


def test_unknown_target_link_or_status_is_refused():
    w = _web(); _fleet("rec3")
    assert _push(w, "rec3", "zfs", "nope", PASS).status_code == 404
    assert _push(w, "rec3", "zfs", "wd", PASS).status_code == 404             # not a replication target
    assert _push(w, "rec3", "removable", "wd", PASS, dataset="scratch").status_code == 404   # not linked
    assert _push(w, "rec3", "zfs", "photos", {"status": "great"}).status_code == 400
    assert _push(w, "rec3", "tape", "photos", PASS).status_code == 400


def test_repeated_unreachable_is_one_row(monkeypatch):
    w = _web(); _fleet("rec4")
    assert _push(w, "rec4", "removable", "wd", GONE, dataset="photos").json()["recorded"] is True
    _age("rec4", 1)
    assert _push(w, "rec4", "removable", "wd", GONE, dataset="photos").json()["recorded"] is False
    with api.db() as conn:
        rows = conn.execute("SELECT ts, seen_ts FROM restore_drills WHERE agent='rec4'").fetchall()
    assert len(rows) == 1 and rows[0]["seen_ts"] - rows[0]["ts"] >= DAY       # first seen kept, last seen moved
    _push(w, "rec4", "removable", "wd", dict(GONE, reason="drive attached but not mounted at /mnt/wd"),
          dataset="photos")
    with api.db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM restore_drills WHERE agent='rec4'").fetchone()[0] == 2


def test_agent_token_cannot_report_for_another_agent():
    w = _web(); _fleet("rec5")
    with api.db() as conn:
        conn.execute("INSERT OR REPLACE INTO auth_tokens(hash,role,kind,label,parent,created_ts,active) "
                     "VALUES(?,?,?,?,?,0,1)", (api._hash("tok-other"), "agent", "access", "other-access", "other"))
        conn.commit()
    h = {"x-backup-token": "tok-other"}
    r = w.post("/api/v1/backup/agent/drill", headers=h,
               json={"agent": "rec5", "kind": "zfs", "target": "photos", "result": PASS})
    assert r.status_code == 403
    assert w.get("/api/v1/backup/agent/drill-due?agent=rec5", headers=h).status_code == 403


def test_result_is_cut_down_before_it_is_stored():
    w = _web(); _fleet("rec6")
    huge = {"status": "mismatch", "files": "x", "checked": 30, "junk": "y" * 5000,
            "bad": [{"path": "p" * 2000 + "\nBcc: x", "why": "w" * 2000, "extra": 1}] * 50}
    _push(w, "rec6", "zfs", "photos", huge)
    with api.db() as conn:
        r = conn.execute("SELECT files, detail_json FROM restore_drills WHERE agent='rec6'").fetchone()
    d = json.loads(r["detail_json"])
    assert r["files"] == 0 and "junk" not in d and len(d["bad"]) == 20
    assert set(d["bad"][0]) == {"path", "why"} and len(d["bad"][0]["path"]) == 400 and "\n" not in d["bad"][0]["path"]


# ---- alerts ---------------------------------------------------------------------------------------
def test_mismatch_alerts_once_and_recovery_is_announced(monkeypatch):
    w = _web(); _fleet("al1")
    sent = []
    monkeypatch.setattr(api, "dispatch_alert", lambda sev, title, body, key, **kw: sent.append((sev, title, body)))
    _push(w, "al1", "zfs", "photos", PASS)
    _push(w, "al1", "removable", "wd", GONE, dataset="photos")
    assert sent == []                                                          # a pass and an unplugged drive are quiet
    _push(w, "al1", "zfs", "photos", BAD)
    _push(w, "al1", "zfs", "photos", BAD)                                      # the daily retry, same files
    assert [(s, t) for s, t, _ in sent] == [("CRIT", "photos: restore drill FAILED")]
    assert "1 of 5 files read back from al1bk/photos did not match al1/photos" in sent[0][2]
    _push(w, "al1", "zfs", "photos", PASS)
    assert sent[-1][:2] == ("INFO", "photos: restore drill passes again")


def test_drill_run_from_the_dashboard_leaves_the_alert_to_its_action(monkeypatch):
    w = _web(); _fleet("al2")
    sent = []
    monkeypatch.setattr(api, "dispatch_alert", lambda *a, **kw: sent.append(a))
    _push(w, "al2", "zfs", "photos", BAD, manual=True)
    assert sent == []


# ---- scorecard and cards ----------------------------------------------------------------------------
def test_restore_last_proven_n_days_ago():
    w = _web(); _fleet("sc1")
    assert _restore("sc1")["line"] == "restore never proven"
    _push(w, "sc1", "zfs", "photos", PASS)
    v = _restore("sc1")
    assert (v["state"], v["line"], v["copy"], v["files"]) == ("proven", "restore last proven today", "sc1bk/photos", 5)
    _age("sc1", 1)
    assert _restore("sc1")["line"] == "restore last proven 1 day ago"
    _age("sc1", 11)
    assert _restore("sc1")["line"] == "restore last proven 12 days ago"
    _age("sc1", api.DRILL_STALE_D)
    v = _restore("sc1")
    assert v["state"] == "stale" and v["line"] == f"restore last proven {12 + api.DRILL_STALE_D} days ago"


def test_any_copy_passing_proves_the_dataset_and_a_mismatch_overrides_it():
    w = _web(); _fleet("sc2")
    _push(w, "sc2", "removable", "wd", PASS, dataset="photos")
    v = _restore("sc2")
    assert v["state"] == "proven" and v["copy"] == "removable:wd"
    _push(w, "sc2", "zfs", "photos", BAD)
    v = _restore("sc2")
    assert v["state"] == "failed"
    assert v["line"] == "restore drill FAILED today: 1 of 5 files read back from sc2bk/photos did not match"
    assert v["failed"]["paths"][0]["path"] == "2019/Tahoe/IMG_0042.jpg"
    _push(w, "sc2", "zfs", "photos", PASS)
    assert _restore("sc2")["state"] == "proven"


def test_never_proven_says_why_when_the_copy_is_unreachable():
    w = _web(); _fleet("sc3")
    _push(w, "sc3", "zfs", "photos", {"status": "unreachable", "reason": "copy sc3bk/photos is not mounted"})
    v = _restore("sc3")
    assert v["state"] == "never"
    assert v["line"] == "restore never proven: sc3bk/photos: copy sc3bk/photos is not mounted"


def test_scorecard_carries_the_restore_line_without_touching_321():
    w = _web()
    _target("sc4", "sc4photos", "zfs-repl", "sc4/photos", "sc4bk/photos", "A")
    before = next(c for c in api.scorecard()["cards"] if c["name"] == "sc4photos")
    assert before["restore"]["state"] == "never" and before["restore"]["line"] == "restore never proven"
    _push(w, "sc4", "zfs", "sc4photos", BAD)
    _push(w, "sc4", "zfs", "sc4photos", PASS)
    _age("sc4", 12)
    sc = w.get("/api/v1/backup/scorecard", headers=ADMIN).json()
    card = next(c for c in sc["cards"] if c["name"] == "sc4photos")
    assert card["restore"]["line"] == "restore last proven 12 days ago" and card["restore"]["days"] == 12
    assert card["restore"]["copy"] == "sc4bk/photos" and card["restore"]["files"] == 5
    assert (card["copies"], card["pass_321"]) == (before["copies"], before["pass_321"])
    assert sc["restore"]["total"] == len(sc["cards"]) and sc["restore"]["proven"] >= 1
    assert "IMG_0042" not in json.dumps(sc)                                    # no file names in the scorecard


def _rows(ag, viewer=False):
    with api.db() as conn:
        rows = api.latest_status(conn)
        api._annotate_drills(conn, rows, viewer)
    return {r["name"]: r for r in rows if r.get("agent") == ag}


def test_card_shows_the_line_and_a_test_restore_button():
    w = _web(); _fleet("cd1")
    _push(w, "cd1", "zfs", "photos", PASS)
    _age("cd1", 3)
    rows = _rows("cd1")
    h = api._card(rows["photos"], can_act=True)
    assert "Restore last proven 3 days ago" in h and 'class="drill ok"' in h
    assert "5 files" in h and "read back from cd1bk/photos and matched" in h and "autosnap_2026-12-09" in h
    assert "drillNow(" in h and ">Test restore<" in h
    assert "drill" not in rows["scratch"]                                      # Tier B, never drilled: no line
    assert 'class="drill' not in api._card(rows["scratch"], can_act=True)


def test_card_before_any_drill_says_never_proven():
    _web(); _fleet("cd2")
    h = api._card(_rows("cd2")["photos"], can_act=True)
    assert "Restore never proven" in h and 'class="drill unk"' in h and "no copy has been read back yet" in h


def test_failed_card_names_the_files_for_an_admin_but_not_a_viewer():
    w = _web(); _fleet("cd3")
    _push(w, "cd3", "zfs", "photos", BAD)
    admin = api._card(_rows("cd3")["photos"], can_act=True)
    assert 'class="drill crit"' in admin and "Restore drill FAILED today: 1 of 5 files" in admin
    assert "IMG_0042.jpg" in admin
    viewer = api._card(_rows("cd3", viewer=True)["photos"], can_act=False, viewer=True)
    assert "Restore drill FAILED today: 1 of 5 files" in viewer
    assert "IMG_0042" not in viewer and "drillNow(" not in viewer
    lst = w.get("/api/v1/backup/drills", headers=ADMIN).json()["drills"]
    assert any(d["agent"] == "cd3" and d["detail"]["bad"][0]["path"].endswith("IMG_0042.jpg") for d in lst)


def test_removable_card_shows_each_dataset_on_the_drive():
    w = _web(); _fleet("cd4")
    _push(w, "cd4", "removable", "wd", PASS, dataset="photos")
    h = api._card(_rows("cd4")["wd"], can_act=True)
    assert "cd4/photos: restore last proven today" in h and "drillNow(" in h


def test_hostile_names_in_a_result_are_escaped_on_the_card():
    w = _web(); _fleet("cd5")
    _push(w, "cd5", "zfs", "photos", {"status": "mismatch", "checked": 1,
                                      "bad": [{"path": '"><img src=x onerror=alert(1)>', "why": "<b>x</b>"}]})
    h = api._card(_rows("cd5")["photos"], can_act=True)
    assert "<img" not in h and "<b>x</b>" not in h and "&lt;img" in h


def test_pair_card_says_the_off_site_copy_is_not_drilled():
    w = _web()
    _target("pc1", "pcdocs", "zfs-repl", "pc1/docs", "pc1vault/docs", "A")
    _target("pc1-vault", "pcdocs", "zfs-local", "pc1vault/docs")
    _target("pc1", "pcdocs-local", "zfs-repl", "pc1/docs", "pc1bk/docs", "A")
    _push(w, "pc1", "zfs", "pcdocs-local", PASS)
    with api.db() as conn:
        rows, views, capable, _ = api._live_model(conn, viewer=False)
    v = next(v for v in views if v["r"]["name"] == "pcdocs")
    h = api._pair_card(v, capable)
    assert "Restore last proven today" in h and "read back from pc1bk/docs" in h
    assert "The off-site copy on pc1-vault is not drilled" in h
    assert "drillNow(&quot;pcdocs-local&quot;,&quot;pc1&quot;)" in h


def test_header_tile_has_the_fourth_line():
    w = _web(); _fleet("hd1")
    h = w.get("/", headers=dict(ADMIN, accept="text/html")).text
    assert "restore proven" in h and "≥1 off-site" in h


# ---- the action -----------------------------------------------------------------------------------
def test_restore_drill_action_is_for_copies_only():
    w = _web(); _fleet("ac1")
    _target("ac1", "pool", "zfs-local", "ac1")
    ok = w.post("/api/v1/backup/actions", headers=ADMIN, json={"target": "photos", "agent": "ac1",
                                                               "action": "restore-drill"})
    assert ok.status_code == 200 and ok.json()["state"] == "pending"
    again = w.post("/api/v1/backup/actions", headers=ADMIN, json={"target": "photos", "agent": "ac1",
                                                                  "action": "restore-drill"})
    assert again.json()["id"] == ok.json()["id"] and again.json().get("deduped")     # a double click is one drill
    bad = w.post("/api/v1/backup/actions", headers=ADMIN, json={"target": "pool", "agent": "ac1",
                                                                "action": "restore-drill"})
    assert bad.status_code == 400


# ---- agent glue -------------------------------------------------------------------------------------
CFG = {"targets": [{"name": "photos", "type": "zfs-repl", "source": "tank/photos", "dest": "bk/photos", "tier": "A"},
                   {"name": "wd", "type": "removable", "mount": "/mnt/wd", "uuid": "u"}]}


def _agent(monkeypatch, due, here=True, window=True, result=None):
    calls = {"posts": [], "zfs": [], "rem": []}
    def api_call(method, path, body=None):
        if method == "GET" and "drill-due" in path:
            return {"copies": due}
        if method == "GET" and "removable-links" in path:
            return {"links": [{"dataset": "photos", "dest_subpath": "cairn/h/photos"}]}
        calls["posts"].append((path, body)); return {}
    monkeypatch.setattr(agent, "api_call", api_call)
    monkeypatch.setattr(agent, "NAME", "home")
    monkeypatch.setattr(agent, "DRILL", True)
    monkeypatch.setattr(agent, "_in_walk_window", lambda: window)
    monkeypatch.setattr(agent, "_dataset_paths", lambda cfg: [{"name": "photos", "path": "/tank/photos",
                                                               "source": "tank/photos"}])
    monkeypatch.setattr(agent.D, "config_avoid", lambda cfg: ["/tank/photos"])
    monkeypatch.setattr(agent.C, "removable_probe", lambda t: dict(attached=here, mounted=here, ro=False,
                                                                   mount="/mnt/wd", dev="/dev/sdz1"))
    res = result or dict(PASS)
    monkeypatch.setattr(agent.D, "drill_zfs", lambda t, avoid=None, **kw: calls["zfs"].append(t["name"]) or dict(res))
    monkeypatch.setattr(agent.D, "drill_removable",
                        lambda t, sub, src, avoid=None, **kw: calls["rem"].append((t["name"], sub, src))
                        or (dict(res) if here else dict(GONE)))
    return calls


ZDUE = {"kind": "zfs", "target": "photos", "last_ts": None, "last_status": None, "retry_ts": 0}
RDUE = {"kind": "removable", "target": "wd", "dataset": "photos", "dest_subpath": "cairn/h/photos",
        "last_ts": None, "last_status": None, "retry_ts": 0}


def test_agent_drills_due_copies_and_posts_each_result(monkeypatch):
    calls = _agent(monkeypatch, [ZDUE, RDUE])
    assert agent.do_restore_drills(CFG) == 2
    assert calls["zfs"] == ["photos"] and calls["rem"] == [("wd", "cairn/h/photos", "/tank/photos")]
    assert [(p, b["kind"], b["target"], b.get("dataset"), b["result"]["status"]) for p, b in calls["posts"]] == [
        ("/api/v1/backup/agent/drill", "zfs", "photos", None, "pass"),
        ("/api/v1/backup/agent/drill", "removable", "wd", "photos", "pass")]
    assert all(b["agent"] == "home" and "manual" not in b for _, b in calls["posts"])


def test_agent_keeps_zfs_drills_to_the_off_peak_window_but_not_a_plugged_in_drive(monkeypatch):
    calls = _agent(monkeypatch, [ZDUE, RDUE], window=False)
    assert agent.do_restore_drills(CFG) == 1
    assert calls["zfs"] == [] and len(calls["rem"]) == 1


def test_agent_waits_out_the_retry_for_a_failed_zfs_copy(monkeypatch):
    calls = _agent(monkeypatch, [dict(ZDUE, last_status="mismatch", retry_ts=time.time() + 3600)])
    assert agent.do_restore_drills(CFG) == 0 and calls["zfs"] == [] and calls["posts"] == []


def test_agent_reports_an_unplugged_drive_once_then_stays_quiet(monkeypatch):
    calls = _agent(monkeypatch, [RDUE], here=False)
    assert agent.do_restore_drills(CFG) == 0                                   # nothing was read
    assert calls["posts"][0][1]["result"]["status"] == "unreachable"
    calls = _agent(monkeypatch, [dict(RDUE, last_status="unreachable", retry_ts=time.time() + 3600)], here=False)
    agent.do_restore_drills(CFG)
    assert calls["rem"] == [] and calls["posts"] == []


def test_agent_drills_a_drive_as_soon_as_it_is_plugged_in(monkeypatch):
    calls = _agent(monkeypatch, [dict(RDUE, last_status="unreachable", retry_ts=time.time() + 3600)], here=True)
    assert agent.do_restore_drills(CFG) == 1 and len(calls["rem"]) == 1
    # ... but a drive that just FAILED is not hammered every cycle
    calls = _agent(monkeypatch, [dict(RDUE, last_status="mismatch", retry_ts=time.time() + 3600)], here=True)
    assert agent.do_restore_drills(CFG) == 0 and calls["rem"] == []


def test_agent_drill_can_be_switched_off_and_caps_copies_per_loop(monkeypatch):
    calls = _agent(monkeypatch, [ZDUE, RDUE])
    monkeypatch.setattr(agent, "DRILL", False)
    assert agent.do_restore_drills(CFG) == 0 and calls["posts"] == []
    monkeypatch.setattr(agent, "DRILL", True); monkeypatch.setattr(agent, "DRILL_MAX", 1)
    assert agent.do_restore_drills(CFG) == 1 and calls["rem"] == []


def test_agent_ignores_a_due_copy_it_has_no_config_for(monkeypatch):
    calls = _agent(monkeypatch, [dict(ZDUE, target="not-mine"), dict(RDUE, target="photos")])
    assert agent.do_restore_drills(CFG) == 0 and calls["posts"] == []         # names from the wire pick nothing


def test_agent_is_quiet_against_a_server_without_the_drill(monkeypatch):
    _agent(monkeypatch, [])
    def old_server(method, path, body=None):
        raise agent.urllib.error.HTTPError(path, 404, "Not Found", {}, None)
    monkeypatch.setattr(agent, "api_call", old_server)
    assert agent.do_restore_drills(CFG) == 0


def _intent(monkeypatch, calls, target, opts=None):
    inner = agent.api_call
    def api_call(method, path, body=None):
        if method == "GET" and path.startswith("/api/v1/backup/intents"):
            return {"intents": [{"id": 7, "target": target, "action": "restore-drill", "opts": opts or {}}]}
        return inner(method, path, body)
    monkeypatch.setattr(agent, "api_call", api_call)
    agent.do_execute(CFG)
    return {p: b for p, b in calls["posts"]}


def test_restore_drill_intent_runs_now_and_reports_through_the_action(monkeypatch):
    calls = _agent(monkeypatch, [], window=False)                              # a click ignores the window
    posts = _intent(monkeypatch, calls, "photos")
    assert calls["zfs"] == ["photos"]
    assert posts["/api/v1/backup/agent/drill"]["manual"] is True
    out = posts["/api/v1/backup/intents/7/result"]
    assert out["ok"] is True and out["output"].startswith("PASS: 5 file(s)")


def test_restore_drill_intent_fails_on_a_mismatch_and_on_an_unplugged_drive(monkeypatch):
    calls = _agent(monkeypatch, [], result=dict(BAD))
    out = _intent(monkeypatch, calls, "photos")["/api/v1/backup/intents/7/result"]
    assert out["ok"] is False and "FAILED: 1 of 5" in out["output"] and "IMG_0042.jpg" in out["output"]
    calls = _agent(monkeypatch, [], here=False)
    out = _intent(monkeypatch, calls, "wd")["/api/v1/backup/intents/7/result"]
    assert out["ok"] is False and out["output"] == "NOT RUN: photos on wd: drive not attached"


def test_restore_drill_dry_run_reads_nothing(monkeypatch):
    calls = _agent(monkeypatch, [])
    out = _intent(monkeypatch, calls, "photos", {"dryrun": True})["/api/v1/backup/intents/7/result"]
    assert out["dryrun"] is True and out["output"].startswith("[DRY-RUN]")
    assert calls["zfs"] == [] and "/api/v1/backup/agent/drill" not in dict(calls["posts"])


def test_no_test_restore_button_for_an_agent_older_than_0_55():
    _web(); _fleet("cd9")
    with api.db() as conn:
        conn.execute("INSERT INTO agents(name,can_execute,last_report_ts,report_interval,agent_version) "
                     "VALUES('cd9',1,?,120,'0.54.2') ON CONFLICT(name) DO UPDATE SET agent_version='0.54.2'",
                     (int(time.time()),))
        rows = api.latest_status(conn)
        api._annotate_no_drill(conn, rows)
        api._annotate_drills(conn, rows, False)
        conn.commit()
    r = {x["name"]: x for x in rows if x.get("agent") == "cd9"}
    assert "Test restore" not in api._card(r["photos"], can_act=True)
    assert "Test restore" not in api._card(r["wd"], can_act=True)
    with api.db() as conn:
        conn.execute("UPDATE agents SET agent_version='0.55.0' WHERE name='cd9'"); conn.commit()
        rows = api.latest_status(conn); api._annotate_no_drill(conn, rows); api._annotate_drills(conn, rows, False)
    r = {x["name"]: x for x in rows if x.get("agent") == "cd9"}
    assert ">Test restore<" in api._card(r["photos"], can_act=True)
