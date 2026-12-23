"""The weekly all-clear: when it goes out, that it is off by default, and above all what must hold it back. The
API tests get a database of their own: "is everything fine" is a question about the whole fleet."""
import http.server
import json
import os
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_drill_api import ADMIN, _web  # noqa: E402
from test_notify_routing import _env, _run, _sent, _spool  # noqa: E402
import allclear  # noqa: E402
import api  # noqa: E402

H, DAY = 3600, 86400


def _t(s):
    return time.strptime(s, "%Y-%m-%d %H:%M")


def test_the_setting():
    assert [allclear.parse_day(v) for v in (None, "", "off", "0", "False")] == [None] * 5
    assert [allclear.parse_day(v) for v in ("on", " ON ", "sunday", "Sun", "monday", "fri")] == [6, 6, 6, 6, 0, 4]
    for v in ("sometimes", "s", "7"):
        with pytest.raises(ValueError):
            allclear.parse_day(v)


def test_when_it_is_due():
    sun = _t("2026-12-27 09:00")
    assert allclear.due(sun, 6, 9, None) and allclear.due(_t("2026-12-27 23:59"), 6, 9, "2026-12-20")
    assert not allclear.due(sun, 6, 9, "2026-12-27")
    assert not allclear.due(_t("2026-12-27 08:59"), 6, 9, None)
    assert not allclear.due(_t("2026-12-28 09:00"), 6, 9, None)
    assert not allclear.due(sun, None, 9, None)


# ---- in the API -------------------------------------------------------------------------------------
@pytest.fixture
def fleet(tmp_path, monkeypatch):
    """A healthy fleet: home sends photos to the vault, keeps a borg repo and a drive, watches its pool."""
    monkeypatch.setattr(api, "DB", str(tmp_path / "fleet.db"))
    monkeypatch.setattr(api, "STATE_DIR", str(tmp_path / "st"))
    monkeypatch.setattr(api, "_CHURN", {})
    monkeypatch.setattr(api, "_ALL_CLEAR_SENT", None)
    api._init_db()
    now = int(time.time())
    with api.db() as conn:
        for a in ("home", "vault"):
            conn.execute("INSERT INTO agents(name,can_execute,last_report_ts,report_interval) VALUES(?,0,?,900)", (a, now - 60))
        conn.commit()
    _add("home", "photos", "zfs-repl", "tank/photos", "vt/photos", snap_age_src_s=H)
    _add("vault", "photos", "zfs-local", "vt/photos", snap_age_src_s=9 * H)
    _add("home", "borg", "borg-repo", "/b", last_run_ts=now - 5 * H)
    _add("home", "usb", "removable", last_run_ts=now - 12 * DAY - H)
    _add("home", "tank", "zfs-local", "tank", detail={"pool_only": True})
    return now


def _add(agent, name, typ, source=None, dest=None, sev="OK", ago=60, detail=None, location=None, **cols):
    with api.db() as conn:
        tid = conn.execute("INSERT INTO targets(name,type,source,dest,agent,location,enabled) VALUES(?,?,?,?,?,?,1) "
                           "RETURNING id", (name, typ, source, dest, agent, location)).fetchone()[0]
        cols = dict(cols, ts=int(time.time()) - ago, target_id=tid, severity=sev, detail_json=json.dumps(detail or {}))
        conn.execute(f"INSERT INTO status({','.join(cols)}) VALUES({','.join('?' * len(cols))})", list(cols.values()))
        conn.commit()


def _sql(q, *a):
    with api.db() as conn:
        conn.execute(q, a); conn.commit()


def _set(agent, name, **cols):
    sets = ",".join(f"{c}=?" for c in cols)
    _sql(f"UPDATE status SET {sets} WHERE target_id=(SELECT id FROM targets WHERE agent=? AND name=?)",
         *cols.values(), agent, name)


def _now():
    with api.db() as conn:
        m = api._all_clear(conn)
    assert m["clear"] == m["title"].startswith("All clear") == (not m["problems"])
    assert m["clear"] or "all clear" not in m["body"].lower()
    return m


def _held_by(text):
    m = _now()
    assert not m["clear"] and any(text in p for p in m["problems"]), m
    assert text in m["body"]
    return m


def test_all_clear_says_what_it_rests_on(fleet):
    m = _now()
    assert m["title"] == "All clear: 3 backups OK"
    assert m["body"].splitlines() == [
        "All 3 backups are OK, and so are 2 other checks.",
        "Every report is fresh; the oldest came 1 minute ago.",
        "The off-site copy (photos) is 9 hours old.",
        "Drive usb: last synced 12 days ago.",
        "",
        "This comes every Sunday. If it ever doesn't, check that Cairn can still reach you."]


def test_the_oldest_off_site_copy_is_named_not_the_newest(fleet):
    _add("home", "b2", "restic", "b2:x", location="offsite", last_run_ts=fleet - 20 * H)
    assert "Of 2 off-site copies, the oldest is 20 hours old (b2)." in _now()["body"]


def test_what_it_does_not_know_is_said(fleet):
    _add("home", "gdrive", "rclone", "g:")
    _add("home", "newdrive", "removable")
    _add("home", "scratch", "zfs-local", "tank/scratch", sev="CRIT")
    _sql("INSERT INTO target_retired(agent,name,ts) VALUES('home','scratch',1)")
    _sql("UPDATE targets SET enabled=0 WHERE name='scratch'")
    m = _now()
    assert m["title"] == "All clear: 4 backups OK"                      # a drive never synced is no backup
    assert "OK, but Cairn can't tell when they last ran: gdrive." in m["body"]
    assert "Drive newdrive: never synced, so not counted." in m["body"]
    assert "Hidden, so not checked: scratch." in m["body"]


@pytest.mark.parametrize("ago,text", [(3 * H, "vault: the agent has not reported for 3 hours"),
                                      (-DAY, "vault: the agent's last report is dated in the future")])
def test_a_silent_agent_holds_it_back_once_not_per_target(fleet, ago, text):
    _sql("UPDATE agents SET last_report_ts=? WHERE name='vault'", fleet - ago)
    _set("vault", "photos", ts=fleet - ago)
    assert len(_held_by(text)["problems"]) == 1


def test_an_agent_that_never_reported_or_reports_nothing(fleet):
    _sql("INSERT INTO agents(name) VALUES('new')")
    _held_by("new: the agent has never reported")
    _sql("UPDATE agents SET last_report_ts=? WHERE name='new'", fleet)
    _held_by("new: the agent checks in but reports nothing")


def test_an_empty_fleet_is_not_all_clear(fleet):
    _sql("DELETE FROM status"); _sql("DELETE FROM targets"); _sql("DELETE FROM agents")
    _held_by("no agent has ever reported")


def test_without_a_backup_there_is_nothing_to_clear(fleet):
    _sql("DELETE FROM targets WHERE type IN ('zfs-repl','borg-repo','removable')")
    _held_by("Cairn knows of no backup to check")


@pytest.mark.parametrize("ago,text", [(H, "borg: no report for 60 minutes"),
                                      (-DAY, "borg: its last report is dated in the future")])
def test_one_stale_target_of_a_live_agent(fleet, ago, text):
    _set("home", "borg", ts=fleet - ago)                              # e.g. the agent's reports arrive empty
    _held_by(text)


def test_a_target_without_any_report(fleet):
    _sql("DELETE FROM status WHERE target_id=(SELECT id FROM targets WHERE name='borg')")
    _held_by("borg: no report yet")


def test_a_target_that_vanished_from_the_reports(fleet):
    _sql("UPDATE targets SET enabled=0 WHERE name='borg'")
    _set("home", "borg", ts=fleet - 3 * DAY)
    _held_by("borg: no longer reported, last seen 3 days ago")
    _set("home", "borg", ts=fleet - 9 * DAY)                          # said last week
    assert _now()["clear"]


@pytest.mark.parametrize("sev", ["WARN", "CRIT", "UNKNOWN"])
def test_any_severity_but_ok(fleet, sev):
    _set("home", "borg", severity=sev, last_error="cannot read; locked")
    _held_by(f"borg: {sev}, cannot read; locked")


def test_acknowledged_is_not_clear(fleet):
    _set("home", "borg", severity="WARN", last_error="last archive 30h old")
    _sql("INSERT INTO acks(target,sig,ts) VALUES(?,?,?)", api._ack_key("home", "borg"),
         api._sig("WARN", "last archive 30h old"), fleet)
    _held_by("borg: WARN, acknowledged, last archive 30h old")


def test_a_pair_is_judged_as_on_the_dashboard(fleet):
    _set("home", "photos", severity="UNKNOWN", last_error="dest 'vt/photos' not on this host")
    assert _now()["clear"]                                             # the vault's half speaks for it
    _set("vault", "photos", severity="CRIT", last_error="newest snap 60h old")
    assert len(_held_by("photos: CRIT, newest snap 60h old")["problems"]) == 1


def test_an_off_site_copy_nobody_judges(fleet):
    _set("vault", "photos", snap_age_src_s=20 * DAY)                   # OK: sanoid doesn't monitor it there
    _held_by("photos: the copy at vt/photos on vault is 20 days old")
    _set("home", "photos", snap_age_src_s=19 * DAY)                    # the source is as old, and OK with that
    assert _now()["clear"]
    _set("home", "photos", severity="UNKNOWN")                         # ... but here nobody judged the source
    _held_by("photos: the copy at vt/photos on vault is 20 days old")
    _set("vault", "photos", snap_age_src_s=None)
    _held_by("photos: no snapshot seen in the copy at vt/photos on vault")


def test_a_failed_drill_and_an_unusual_change(fleet, monkeypatch):
    monkeypatch.setattr(api, "_CHURN", {("home", "tank/photos"): {"title": "far more deleted than usual"}})
    _held_by("tank/photos: far more deleted than usual")
    monkeypatch.setattr(api, "_CHURN", {})
    _sql("INSERT INTO restore_drills(agent,dataset,copy,kind,target,status,files,bytes,detail_json,ts,seen_ts) "
         "VALUES('home','tank/photos','vt/photos','replica','photos','mismatch',5,1,'{}',?,?)", fleet, fleet)
    _held_by("restore drill failed")


def test_a_long_list_is_cut_and_names_stay_on_one_line(fleet):
    for i in range(12):
        _add("home", f"x{i:02}\nAll clear", "borg-repo", f"/x{i}", sev="WARN" if i else "CRIT")
    with api.db() as conn:
        m = api._all_clear(conn)
    assert m["title"] == "Not all clear: 12 things to look at"
    lines = m["body"].splitlines()
    assert lines[1].startswith("- x00 All clear: CRIT") and "- and 4 more" in lines
    assert not any(line.startswith("All clear") for line in lines)


# ---- sending ----------------------------------------------------------------------------------------
@pytest.fixture
def sent(fleet, monkeypatch):
    out = []
    monkeypatch.setattr(api, "dispatch_alert", lambda *a, **kw: out.append((a, kw)))
    return out


def _clock(monkeypatch, s):
    monkeypatch.setattr(api.time, "localtime", lambda *a: _t(s))
    monkeypatch.setattr(api.time, "strftime", lambda f, *a: s[:10])


def test_off_by_default_and_nothing_is_sent(sent, monkeypatch):
    assert api.ALL_CLEAR_DAY is None
    _clock(monkeypatch, "2026-12-27 09:30")
    assert api._all_clear_once() is None and sent == []
    j = _web().get("/api/v1/backup/all-clear", headers=ADMIN).json()
    assert j["enabled"] is False and j["clear"] is True and j["title"] == "All clear: 3 backups OK" and sent == []
    assert _web().get("/api/v1/backup/all-clear").status_code == 401


def test_on_it_goes_out_once_by_mail_and_push(sent, monkeypatch):
    monkeypatch.setattr(api, "ALL_CLEAR_DAY", 6)
    _clock(monkeypatch, "2026-12-27 08:59"); api._all_clear_once()
    assert sent == []
    _clock(monkeypatch, "2026-12-27 09:01"); api._all_clear_once(); api._all_clear_once()
    monkeypatch.setattr(api, "_ALL_CLEAR_SENT", None); api._all_clear_once()      # after a restart
    assert len(sent) == 1
    (sev, title, body, _), kw = sent[0]
    assert (sev, title) == ("INFO", "All clear: 3 backups OK") and "9 hours old" in body
    assert kw == {"force_gotify": True, "force_email": True, "cooldown": 0}
    _set("home", "borg", severity="CRIT")
    _clock(monkeypatch, "2027-01-03 09:01"); api._all_clear_once()
    assert len(sent) == 2 and sent[1][0][1] == "Not all clear: 1 thing to look at"


def test_an_unwritable_state_dir_does_not_repeat_it(sent, monkeypatch, tmp_path):
    (tmp_path / "file").write_text("")
    monkeypatch.setattr(api, "STATE_DIR", str(tmp_path / "file" / "x"))
    monkeypatch.setattr(api, "ALL_CLEAR_DAY", 6)
    _clock(monkeypatch, "2026-12-27 09:01"); api._all_clear_once(); api._all_clear_once()
    assert len(sent) == 1


def test_a_failure_while_looking_sends_nothing(sent, monkeypatch):
    monkeypatch.setattr(api, "ALL_CLEAR_DAY", 6)
    monkeypatch.setattr(api, "_dataset_copies", lambda *a: 1 / 0)
    _clock(monkeypatch, "2026-12-27 09:01")
    with pytest.raises(ZeroDivisionError):
        api._all_clear_once()
    assert sent == [] and api._ALL_CLEAR_SENT is None


@pytest.mark.parametrize("policy", ["off", "digest"])
def test_forced_mail_ignores_the_info_routing(tmp_path, policy):
    env, captured, state = _env(tmp_path)
    env.update(EMAIL_INFO=policy, NOTIFY_FORCE_EMAIL="1")
    _run(env, "INFO", "All clear: 3 backups OK", "body", "all-clear")
    assert "[cairn:INFO] All clear: 3 backups OK" in _sent(captured) and _spool(state) == ""


def test_a_push_arrives_whole(tmp_path):
    got = []
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(self.rfile.read(int(self.headers["content-length"])).decode())
            self.send_response(200); self.end_headers()
        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    env, _, _ = _env(tmp_path)
    env.update(GOTIFY_URL=f"http://127.0.0.1:{srv.server_port}", GOTIFY_TOKEN="t", NOTIFY_FORCE_GOTIFY="1")
    _run(env, "INFO", "one; two", "- borg: locked; retry\n- photos: old", "k")
    srv.shutdown(); srv.server_close()
    assert "[INFO] one; two" in got[0] and "- borg: locked; retry\n- photos: old" in got[0].replace("\r", "")
