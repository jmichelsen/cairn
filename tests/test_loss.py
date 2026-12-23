"""What each dataset would lose if its pool died now, and a failed restore drill counting in the header.
The DB is shared by every test module, so each test uses its own agent name."""
import json
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_drill_api import ADMIN, BAD, GONE, PASS, _fleet, _push, _web  # noqa: E402
from test_escape import EVIL, _assert_inert  # noqa: E402
import api  # noqa: E402

H, DAY = 3600, 86400


def _t(ag, name, typ, source=None, dest=None, tier=None, sev="OK", detail=None, ago=0, **cols):
    now = int(time.time())
    with api.db() as conn:
        tid = conn.execute(
            "INSERT INTO targets(name,type,source,dest,tier,agent,enabled) VALUES(?,?,?,?,?,?,1) RETURNING id",
            (name, typ, source, dest, tier, ag)).fetchone()[0]
        c = dict(cols, ts=now - ago, target_id=tid, severity=sev, detail_json=json.dumps(detail or {}))
        conn.execute(f"INSERT INTO status({','.join(c)}) VALUES({','.join('?' * len(c))})", list(c.values()))
        conn.execute("INSERT INTO agents(name,can_execute,last_report_ts) VALUES(?,1,?) "
                     "ON CONFLICT(name) DO UPDATE SET can_execute=1", (ag, now))
        conn.commit()


def _link(ag, drive, dataset, ago=None, excludes=None):
    now = int(time.time())
    with api.db() as conn:
        api._link_confirm(conn, ag, drive, dataset, "x", now)
        conn.execute("UPDATE removable_links SET last_backup_ts=?, excludes=? WHERE agent=? AND removable=? AND dataset=?",
                     (None if ago is None else now - ago, json.dumps(excludes or []), ag, drive, dataset))
        conn.commit()


def _model(viewer=False):
    with api.db() as conn:
        return api._live_model(conn, viewer)


def _loss(ag, name):
    rows, views, _, _ = _model()
    r = next(r for r in rows + [v["r"] for v in views] if r["agent"] == ag and r["name"] == name)
    return r.get("loss")


def _status_row(ag, name):
    with api.db() as conn:
        return next(r for r in api.latest_status(conn) if r["agent"] == ag and r["name"] == name)


# ---- what would I lose ----------------------------------------------------------------------------
def test_local_replica_loses_what_came_after_the_last_shared_snapshot():
    _web()
    # the replica's own newest snapshot is younger, but only the shared one carries the source's data
    _t("l1", "photos", "zfs-repl", "l1/photos", "l1bk/photos", repl_lag_s=14 * H, snap_age_dst_s=60)
    v = _loss("l1", "photos")
    assert v["line"] == "If l1 died now, you would lose the last 14 hours"
    assert "l1bk/photos" in v["sub"]


def test_newest_surviving_copy_wins():
    _web()
    _t("l2", "docs", "zfs-repl", "l2/docs", "l2vault/docs", "A")
    _t("l2-vault", "docs", "zfs-local", "l2vault/docs", snap_age_src_s=9 * H)
    assert _loss("l2", "docs")["line"].endswith("lose the last 9 hours")
    assert "l2-vault" in _loss("l2", "docs")["sub"]
    _t("l2", "docs-local", "zfs-repl", "l2/docs", "l2bk/docs", "A", repl_lag_s=15 * 60)
    assert _loss("l2", "docs")["line"].endswith("lose the last 15 minutes")


def test_age_keeps_growing_while_the_holder_is_silent():
    _web()
    _t("l3", "docs", "zfs-repl", "l3/docs", "l3vault/docs")
    _t("l3-vault", "docs", "zfs-local", "l3vault/docs", snap_age_src_s=1 * H, ago=5 * DAY)
    assert _loss("l3", "docs")["line"].endswith("lose the last 5 days")


def test_a_copy_on_the_same_pool_dies_with_it():
    _web()
    _t("l4", "docs", "zfs-repl", "l4/docs", "l4/backup/docs", repl_lag_s=60)
    v = _loss("l4", "docs")
    assert v["state"] == "all" and v["line"] == "If l4 died now, you would lose all of it"
    # the same pool name on another box is another pool
    _t("l4b", "docs", "zfs-repl", "tank/docs", "tank/recv/docs")
    _t("l4b-vault", "docs", "zfs-local", "tank/recv/docs", snap_age_src_s=2 * H)
    assert _loss("l4b", "docs")["line"].endswith("lose the last 2 hours")


def test_a_copy_of_unknown_age_is_not_called_a_total_loss():
    _web()
    _t("l5", "docs", "zfs-repl", "l5/docs", "gone/docs", sev="UNKNOWN")
    v = _loss("l5", "docs")
    assert v["state"] == "unknown" and "can't tell" in v["line"] and "gone/docs" in v["sub"]


def test_removable_drive_counts_from_its_last_sync_and_says_what_it_leaves_out():
    _web()
    _t("l6", "photos", "zfs-local", "l6/photos")
    _link("l6", "wd", "photos")                                     # linked, never synced: not a copy yet
    assert _loss("l6", "photos")["state"] == "all"
    _link("l6", "wd", "photos", ago=12 * DAY, excludes=["/raw"])
    v = _loss("l6", "photos")
    assert v["line"].endswith("lose the last 12 days") and "wd" in v["sub"] and "left out" in v["sub"]
    assert "raw" not in v["sub"]
    _t("l6", "photos-bk", "zfs-repl", "l6/photos", "l6bk/photos", repl_lag_s=20 * DAY)
    assert _loss("l6", "photos-bk")["line"].endswith("lose the last 20 days")    # a full copy beats a partial one


def test_pools_received_copies_and_covered_children_have_no_line():
    _web()
    _t("l7", "l7", "zfs-local", "l7")
    _t("l7", "home", "zfs-repl", "l7/home", "l7v/home")
    _t("l7", "kid", "zfs-local", "l7/home/kid")
    _t("l7-v", "home", "zfs-local", "l7v/home", snap_age_src_s=60)
    _t("l7-v", "other", "zfs-local", "l7v/other", detail={"source_agent": "l7"})
    for ag, n in (("l7", "l7"), ("l7", "kid"), ("l7-v", "other")):
        assert _loss(ag, n) is None, n


def test_a_copy_that_failed_its_drill_is_the_last_resort():
    w = _web(); _fleet("l8")
    with api.db() as conn:
        conn.execute("UPDATE status SET ts=?, repl_lag_s=? WHERE target_id=(SELECT id FROM targets WHERE agent='l8' "
                     "AND name='photos')", (int(time.time()), H * 2))
        conn.commit()
    _push(w, "l8", "zfs", "photos", BAD)
    v = _loss("l8", "photos")
    assert v["line"].endswith("lose the last 2 hours") and "failed its restore drill" in v["sub"]
    _link("l8", "wd", "photos", ago=3 * DAY)
    v = _loss("l8", "photos")
    assert v["line"].endswith("lose the last 3 days") and "failed" not in v["sub"]


def test_line_is_on_the_card_the_pair_card_and_the_summary():
    w = _web()
    _t("l9", "l9docs", "zfs-repl", "l9/docs", "l9vault/docs")
    _t("l9-vault", "l9docs", "zfs-local", "l9vault/docs", snap_age_src_s=9 * H)
    _t("l9", "l9scratch", "zfs-local", "l9/scratch")
    page = w.get("/", headers=dict(ADMIN, accept="text/html")).text
    assert page.count("If l9 died now, you would lose the last 9 hours") == 2       # one per agent tab
    assert "If l9 died now, you would lose all of it" in page
    strip = w.get("/api/v1/backup/cards", headers=ADMIN).json()["loss"]
    assert "l9docs</b>, 9 hours" in strip and "l9scratch" in strip and strip in page


def test_summary_folds_long_lists_and_keeps_hostile_names_as_data():
    rows = [{"name": f"d{i}", "agent": "a", "loss": {"pool": "tank", "dataset": f"tank/d{i}", "state": "all", "age_s": None}}
            for i in range(9)]
    h = api._loss_html(rows, [])
    assert "5 more" in h and "d8" not in h
    assert api._loss_html([], []) == ""
    evil = [{"name": EVIL, "agent": EVIL, "loss": {"pool": EVIL, "dataset": EVIL, "state": s, "age_s": 60}}
            for s in ("all", "age", "unknown")]
    _assert_inert(api._loss_html(evil, [], True))
    _assert_inert(api._loss_line({"line": EVIL, "sub": EVIL, "state": "age"}))


# ---- failed drill in the header ---------------------------------------------------------------------
def test_failed_drill_is_critical_until_the_copy_passes():
    w = _web(); _fleet("f1")
    before = api.health()
    _push(w, "f1", "zfs", "photos", BAD)
    h = api.health()
    assert h["severity"] == "CRIT" and h["counts"]["CRIT"] == before["counts"]["CRIT"] + 1
    assert h["failed_drills"] == before["failed_drills"] + 1
    r = _status_row("f1", "photos")
    assert r["severity"] == "CRIT" and r["reported_severity"] == "OK"
    assert _status_row("f1", "wd")["severity"] == "OK"                    # only the copy that failed
    attn = w.get("/api/v1/backup/cards", headers=ADMIN).json()["attention"]
    assert "restore drill failed: 1 of 5 files read back from f1bk/photos did not match" in attn
    t = next(t for t in w.get("/api/v1/backup/status", headers=ADMIN).json()["targets"]
             if t["agent"] == "f1" and t["name"] == "photos")
    assert any("restore drill failed" in x for x in t["detail"]["reasons"])
    assert "IMG_0042" not in json.dumps(t)
    _push(w, "f1", "zfs", "photos", PASS)
    assert _status_row("f1", "photos")["severity"] == "OK"


def test_unplugging_the_drive_does_not_clear_its_failure():
    w = _web(); _fleet("f2")
    _push(w, "f2", "removable", "wd", BAD, dataset="photos")
    _push(w, "f2", "removable", "wd", GONE, dataset="photos")
    r = _status_row("f2", "wd")
    assert r["severity"] == "CRIT" and "f2/photos" in r["drill_failed"]
    with api.db() as conn:
        assert api._drill_view([api._drill_summary(conn)[("f2", "f2/photos")]])["state"] == "failed"
        conn.execute("DELETE FROM removable_links WHERE agent='f2'"); conn.commit()
    assert _status_row("f2", "wd")["severity"] == "OK"                    # unlinked: nothing left to retry


def test_never_or_long_ago_proven_stays_out_of_the_header():
    w = _web(); _fleet("f3")
    assert _status_row("f3", "photos")["severity"] == "OK"
    _push(w, "f3", "zfs", "photos", {"status": "unreachable", "reason": "not mounted"})
    assert _status_row("f3", "photos")["severity"] == "OK"


def test_failed_leg_turns_the_pair_critical_but_not_its_other_halves():
    w = _web()
    _t("f4", "f4docs", "zfs-repl", "f4/docs", "f4vault/docs", "A")
    _t("f4-vault", "f4docs", "zfs-local", "f4vault/docs")
    _t("f4", "f4docs-local", "zfs-repl", "f4/docs", "f4bk/docs", "A")
    _push(w, "f4", "zfs", "f4docs-local", BAD)
    v = next(v for v in _model()[1] if v["r"]["name"] == "f4docs")
    assert (v["severity"], v["r"]["severity"], v["l"]["severity"]) == ("CRIT", "OK", "OK")


def test_failed_drill_is_not_reported_as_broken_replication():
    w = _web(); _fleet("f5")
    with api.db() as conn:
        conn.execute("UPDATE targets SET name='f5photos' WHERE agent='f5' AND name='photos'"); conn.commit()
    _push(w, "f5", "zfs", "f5photos", BAD)
    gaps = [g["gap"] for g in api.coverage_gap()["gaps"] if g["name"] == "f5photos"]
    assert "replication stale/broken" not in gaps


@pytest.mark.parametrize("worse", [False, True])
def test_acknowledging_a_failed_drill_covers_the_agents_own_warning_too(monkeypatch, worse):
    ag = f"f6{worse}".lower()
    w = _web(); _fleet(ag)
    sent = []
    monkeypatch.setattr(api, "dispatch_alert", lambda *a, **kw: sent.append(a))
    def report(sev, lag):
        w.post("/api/v1/backup/report", headers=ADMIN, json={"agent": ag, "statuses": [
            {"name": "photos", "type": "zfs-repl", "source": f"{ag}/photos", "dest": f"{ag}bk/photos", "tier": "A",
             "severity": sev, "detail_json": json.dumps({"reasons": [f"repl lag {lag}h"]})}]})
        return [a for a in sent if a[1].startswith("photos:")]
    def later():                      # status rows are per second: put this one in the past
        with api.db() as conn:
            conn.execute("UPDATE status SET ts=ts-10 WHERE target_id IN (SELECT id FROM targets WHERE agent=?)", (ag,))
            conn.commit()
    _push(w, ag, "zfs", "photos", BAD, manual=True)
    assert len(report("WARN", 30)) == 1
    assert w.post("/api/v1/backup/acks", headers=ADMIN, json={"target": "photos", "agent": ag}).status_code == 200
    assert _status_row(ag, "photos")["acked"]
    sent.clear(); later()
    if worse:                                                             # the lag itself turns critical
        assert len(report("CRIT", 51)) == 1 and not _status_row(ag, "photos")["acked"]
    else:
        assert report("WARN", 31) == [] and _status_row(ag, "photos")["acked"]
