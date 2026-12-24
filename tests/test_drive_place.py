"""Where a removable drive is kept and when it was last seen: set by a person, shown on its card, in the
plug-me-in reminder and on the way-back sheet, and counted as the off-site copy only while that is known to
be true. The DB is shared by every test module, so each test uses its own agent name."""
import asyncio
import json
import os
import sqlite3
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from test_api import _req  # noqa: E402
from test_drill_api import ADMIN, _web  # noqa: E402
from test_escape import EVIL, _assert_inert  # noqa: E402
from test_loss import DAY, _link, _model, _t  # noqa: E402
import api  # noqa: E402

URL = "/api/v1/backup/removable-place"
OVERDUE = "over 45d since last sync - plug it in to refresh the 2nd copy"


def _report(ag, attached, sev="OK", name="wd", reasons=("detached",), **detail):
    d = dict(removable=True, reasons=list(reasons), attached=attached, mounted=attached, **detail)
    body = json.dumps({"agent": ag, "statuses": [
        {"name": name, "type": "removable", "severity": sev, "detail_json": json.dumps(d)}]}).encode()
    asyncio.run(api.report(_req("/api/v1/backup/report", "POST", {}, body)))
    with api.db() as conn:            # the report names only the drive, which retires the agent's other targets
        conn.execute("UPDATE targets SET enabled=1 WHERE agent=?", (ag,))
        conn.commit()


def _age(ag, secs, name="wd"):
    """Move everything known about the drive into the past, as if this had been that long ago."""
    with api.db() as conn:
        conn.execute("UPDATE drive_places SET place_ts=place_ts-?, seen_ts=seen_ts-?, plugged_ts=plugged_ts-? "
                     "WHERE agent=? AND name=?", (secs, secs, secs, ag, name))
        conn.commit()


def _put(w, ag, place, offsite=False, name="wd"):
    return w.post(URL, headers=ADMIN, json={"removable": name, "agent": ag, "place": place, "offsite": offsite})


def _card(ag, viewer=False, name="wd"):
    rows, _, _, _ = _model(viewer)
    return api._card(next(r for r in rows if r["agent"] == ag and r["name"] == name), True, viewer)


def _score(ag):
    return {c["name"]: c for c in api.scorecard()["cards"]}[ag + "-photos"]


def _gaps(ag):
    return [g["gap"] for g in api.coverage_gap()["gaps"] if g["name"] == ag + "-photos"]


def _fleet(ag, synced=1):
    """A Tier A dataset with a replica on a second local pool and a copy on the drive."""
    _t(ag, ag + "-photos", "zfs-repl", f"{ag}/photos", f"{ag}bk/photos", "A")
    _link(ag, "wd", ag + "-photos", ago=synced * DAY)


# ---- the place and the date --------------------------------------------------------------------------
def test_card_says_where_it_is_and_when_it_was_last_seen():
    w = _web(); _report("p1", True); _age("p1", 10 * DAY); _report("p1", False)
    seen = api._day(time.time() - 10 * DAY)
    h = _card("p1")
    assert "Nobody has noted where this drive is" in h and f"Last seen plugged in {seen}" in h
    assert _put(w, "p1", "  fire\nsafe ").status_code == 200
    h = _card("p1")
    assert "Where it is: fire safe" in h and f"Last seen plugged in {seen}" in h and "off-site" not in h


def test_place_set_before_unplugging_holds_afterwards():
    w = _web(); _report("p2", True)
    assert _put(w, "p2", "office drawer").status_code == 200
    h = _card("p2")
    assert "Plugged in now" in h and "Goes to: office drawer" in h
    _report("p2", True); _report("p2", False)
    assert "Where it is: office drawer" in _card("p2")


def test_plugging_it_in_again_puts_the_place_in_doubt():
    w = _web(); _report("p3", False); _put(w, "p3", "fire safe"); _age("p3", 30 * DAY)
    _report("p3", True)
    assert "Goes to" not in _card("p3") and "Was kept: fire safe" in _card("p3")
    _report("p3", False)
    h = _card("p3")
    assert "Where it is:" not in h and "Last known place: fire safe" in h
    _put(w, "p3", "fire safe")
    assert "Where it is: fire safe" in _card("p3")


def test_a_report_that_cannot_tell_changes_nothing():
    w = _web(); _report("p4", False); _put(w, "p4", "fire safe"); _age("p4", DAY)
    _report("p4", None, sev="UNKNOWN")
    assert "Where it is: fire safe" in _card("p4")
    _report("p4", False)
    assert "Where it is: fire safe" in _card("p4")


def test_last_seen_comes_from_history_for_a_drive_unplugged_before_the_upgrade():
    _web()
    _t("p5", "wd", "removable", detail={"attached": True}, ago=40 * DAY)
    _report("p5", False)
    assert f"Last seen plugged in {api._day(time.time() - 40 * DAY)}" in _card("p5")
    _t("p5b", "wd", "removable", detail={"attached": False}, ago=40 * DAY)     # no history: its last sync will do
    _report("p5b", False, last_backup_ts=int(time.time()) - 60 * DAY)
    assert f"Last seen plugged in {api._day(time.time() - 60 * DAY)}" in _card("p5b")


def test_place_set_before_the_first_report_after_the_upgrade_is_not_doubted():
    w = _web(); _t("p6", "wd", "removable", detail={"attached": True, "mounted": True})
    _put(w, "p6", "fire safe"); _age("p6", 60); _report("p6", True); _report("p6", False)
    assert "Where it is: fire safe" in _card("p6")


def test_same_drive_name_on_two_agents_keeps_two_places():
    w = _web()
    for ag, place in (("p7", "fire safe"), ("p7b", "attic")):
        _report(ag, False); _put(w, ag, place)
    assert "fire safe" in _card("p7") and "attic" not in _card("p7") and "attic" in _card("p7b")


# ---- the endpoint ------------------------------------------------------------------------------------
def test_endpoint_checks_what_it_is_given_and_clears():
    w = _web(); _report("p8", False)
    assert _put(w, "p8", "x" * 81).status_code == 400
    assert _put(w, "p8", "", True).status_code == 400          # off-site, but where?
    assert _put(w, "p8", "attic", name="nope").status_code == 404
    assert w.post(URL, headers=ADMIN, json={"removable": 5, "place": ["x"]}).status_code in (400, 404)
    assert w.post(URL, headers=ADMIN, json=["x"]).status_code == 400
    assert _put(w, "p8", "attic", True).json() == {"ok": True, "place": "attic", "offsite": True}
    assert _put(w, "p8", "").json() == {"ok": True, "place": "", "offsite": False}
    assert "Nobody has noted" in _card("p8")
    with api.db() as conn:
        n = conn.execute("SELECT COUNT(*) FROM intents i JOIN targets t ON t.id=i.target_id "
                         "WHERE t.agent='p8' AND i.action='place-set' AND i.state='done'").fetchone()[0]
    assert n == 2                                               # both are in the card's History


def test_only_an_admin_sets_or_reads_it():
    w = _web(); _report("p9", False); _put(w, "p9", "behind the piano", True)
    with api.db() as conn:
        for role in ("viewer", "agent"):
            conn.execute("INSERT OR REPLACE INTO auth_tokens(hash,role,label,created_ts,kind) VALUES(?,?,?,1,'access')",
                         (api._hash("place-" + role), role, "place-" + role))
        conn.commit()
    for role in ("viewer", "agent"):
        r = w.post(URL, headers={"x-backup-token": "place-" + role},
                   json={"removable": "wd", "agent": "p9", "place": "x"})
        assert r.status_code in (401, 403), role
    h = _card("p9", viewer=True)
    assert "piano" not in h and "placeDrive" not in h
    v = {"x-backup-token": "place-viewer"}
    for path in ("/", "/api/v1/backup/cards", "/api/v1/backup/actions?limit=200", "/api/v1/backup/scorecard",
                 "/api/v1/backup/removable-links", "/api/v1/backup/targets"):
        r = w.get(path, headers=v)
        assert "piano" not in r.text, path
    assert w.get("/way-back", headers=v).status_code == 403


def test_hostile_names_and_places_stay_text():
    w = _web()
    with api.db() as conn:            # stored before such names were refused, so it still reports
        conn.execute("INSERT INTO targets(name,type,agent,enabled) VALUES(?,'removable','p10',1)", (EVIL,)); conn.commit()
    _report("p10", False, name=EVIL)
    evil = EVIL[:80]
    assert _put(w, "p10", evil, name=EVIL).status_code == 200
    assert _assert_inert(_card("p10", name=EVIL)) > 0


# ---- the reminder ------------------------------------------------------------------------------------
def _alerts(monkeypatch):
    sent = []
    monkeypatch.setattr(api, "dispatch_alert", lambda sev, title, body, key, **kw: sent.append((title, body, kw)))
    return sent


def test_reminder_says_where_the_drive_is(monkeypatch):
    w = _web(); sent = _alerts(monkeypatch)
    _report("p11", True); _age("p11", 50 * DAY); _put(w, "p11", "fire safe")
    hint = {"notify_hint": {"force_gotify": True, "cooldown": 7 * DAY}}
    _report("p11", False, "WARN", reasons=[OVERDUE], **hint)
    title, body, kw = sent[-1]
    assert body.startswith(f"[p11] {OVERDUE}") and "Where it is: fire safe" in body
    assert f"Last seen plugged in {api._day(time.time() - 50 * DAY)}" in body
    assert title == "wd: WARN" and kw == {"force_gotify": True, "cooldown": 7 * DAY}
    with api.db() as conn:                                      # the stored reason, and so an ack, is unchanged
        d = conn.execute("SELECT s.detail_json FROM status s JOIN targets t ON t.id=s.target_id "
                         "WHERE t.agent='p11' ORDER BY s.rowid DESC LIMIT 1").fetchone()[0]
    assert json.loads(d)["reasons"] == [OVERDUE]


def test_reminder_is_honest_about_what_it_does_not_know(monkeypatch):
    w = _web(); sent = _alerts(monkeypatch)
    _report("p12", False, "WARN", reasons=[OVERDUE])
    assert "Nobody has noted where this drive is" in sent[-1][1] and "Last seen" not in sent[-1][1]
    _put(w, "p12", "fire safe"); _age("p12", DAY); _report("p12", True)
    _report("p12", False, "WARN", reasons=[OVERDUE])
    assert "Last known place: fire safe" in sent[-1][1]
    _report("p12", True, "WARN", reasons=["attached but not mounted at /mnt/wd"])   # it is in your hand
    assert sent[-1][1] == "[p12] attached but not mounted at /mnt/wd"


# ---- the off-site leg --------------------------------------------------------------------------------
def test_a_drive_kept_elsewhere_is_the_off_site_copy():
    w = _web(); _fleet("p13"); _report("p13", False)
    c = _score("p13")
    assert (c["copies"], c["offsite"], c["pass_321"]) == (3, 0, False) and "no off-site copy" in _gaps("p13")
    _put(w, "p13", "fire safe")                                 # at home: still not off-site
    assert _score("p13")["offsite"] == 0
    _put(w, "p13", "at Mum's", True)
    c = _score("p13")
    assert (c["copies"], c["onsite"], c["offsite"], c["pass_321"]) == (3, 2, 1, True)
    assert "off-site" in c["note"] and "Mum" not in json.dumps(c)
    assert "no off-site copy" not in _gaps("p13")
    assert "counts as the off-site copy" in _card("p13")


def test_it_stops_counting_when_it_is_plugged_in_moved_or_stale():
    w = _web(); _fleet("p14"); _report("p14", False); _put(w, "p14", "at Mum's", True); _age("p14", DAY)
    assert _score("p14")["offsite"] == 1
    _report("p14", True)
    assert _score("p14")["offsite"] == 0                        # it is here, in the machine
    _report("p14", False)
    assert _score("p14")["offsite"] == 0                        # it was here; is it back there?
    _put(w, "p14", "at Mum's", True)
    assert _score("p14")["offsite"] == 1
    _link("p14", "wd", "p14-photos", ago=(api.REMOVABLE_STALE_D + 5) * DAY)
    assert _score("p14")["offsite"] == 0 and "no off-site copy" in _gaps("p14")
    assert "too old to count" in _card("p14")


def test_another_agents_drive_or_dataset_gets_no_credit():
    w = _web(); _fleet("p15"); _report("p15", False)
    _report("p15b", False); _put(w, "p15b", "at Mum's", True)   # same drive name, other machine
    assert _score("p15")["offsite"] == 0 and "no off-site copy" in _gaps("p15")


def test_with_a_vault_too_the_counts_add_up():
    w = _web(); ag = "p16"
    _t(ag, ag + "-photos", "zfs-repl", f"{ag}/photos", f"{ag}v/photos", "A")
    _t(ag + "-v", ag + "-photos", "zfs-local", f"{ag}v/photos", snap_age_src_s=60)
    _link(ag, "wd", ag + "-photos", ago=DAY); _report(ag, False); _put(w, ag, "at Mum's", True)
    c = _score(ag)
    assert (c["copies"], c["onsite"], c["offsite"], c["pass_321"]) == (3, 1, 2, True)


# ---- the way-back sheet, and the database --------------------------------------------------------------
def test_way_back_sheet_says_where_to_fetch_the_drive():
    w = _web(); _fleet("p17"); _report("p17", False); _put(w, "p17", "at Mum's <b>", True)
    page = w.get("/way-back", headers=ADMIN).text
    assert "the drive wd (where it is: at Mum&#x27;s &lt;b&gt;)" in page
    _age("p17", DAY); _report("p17", True); _report("p17", False)
    assert "last known place: at Mum" in w.get("/way-back", headers=ADMIN).text


def test_an_older_database_only_gains_the_table(tmp_path, monkeypatch):
    p = str(tmp_path / "old.db"); monkeypatch.setattr(api, "DB", p); api._init_db()
    with sqlite3.connect(p) as c:
        c.execute("DROP TABLE drive_places")
        c.execute("INSERT INTO targets(name,type,agent,enabled) VALUES('wd','removable','x',1)")
        before = "\n".join(c.iterdump())
    api._init_db(); api._init_db()
    with sqlite3.connect(p) as c:
        assert c.execute("SELECT COUNT(*) FROM drive_places").fetchone()[0] == 0
        c.execute("DROP TABLE drive_places")
        assert "\n".join(c.iterdump()) == before
