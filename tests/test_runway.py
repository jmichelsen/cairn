"""Runway: the line through a pool's used percentage, when it refuses to give a date, and what the pool card
and the summary say. The DB is shared by every test module, so each test uses its own agent name."""
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_drill_api import ADMIN, _web  # noqa: E402
from test_escape import EVIL, _assert_inert  # noqa: E402
import api  # noqa: E402
import runway  # noqa: E402

DAY = 86400


def _line(start, per_day, n=91):
    """What ZFS reports: whole percents, rounded down."""
    return [(d, int(start + per_day * d)) for d in range(n)]


def test_a_steadily_filling_pool_gets_a_date():
    v = runway.check(_line(58, 0.15))                    # 71.5% now, 28.5 to go
    assert v["state"] == "growing" and v["days_left"] == pytest.approx(190, abs=8)
    assert (v["first"], v["last"], v["span"]) == (58, 71, 90)


def test_too_little_history_gives_no_date():
    assert runway.check([]) is None
    assert runway.check([(5, 80)])["state"] == "short"
    assert runway.check(_line(50, 1, n=14))["state"] == "short"                 # covers 13 days
    assert runway.check(_line(50, 1, n=15))["state"] == "growing"
    assert runway.check([(d, 50 + d) for d in range(0, 40, 5)])["state"] == "short"     # only 8 readings


def test_rounding_is_not_growth():
    assert runway.check(_line(70, 0))["state"] == "steady"
    assert runway.check([(d, 70 + (d >= 45)) for d in range(91)])["state"] == "steady"
    assert runway.check([(d, 70 + d % 2) for d in range(91)])["state"] == "steady"


def test_a_pool_being_emptied_slowly_is_shrinking():
    v = runway.check(_line(80, -0.2))
    assert v["state"] == "shrinking" and v["days_left"] is None and not v["restarted"]


def test_a_bulk_drop_starts_the_count_over():
    before = _line(60, 0.5, n=60)                        # 60 -> 89, then bigger disks
    after = [(60 + i, int(40 + 0.5 * i)) for i in range(31)]
    v = runway.check(before + after)
    assert v["restarted"] and v["span"] == 30 and v["days_left"] == pytest.approx(90, abs=6)
    v = runway.check(before + after[:5])
    assert v["state"] == "short" and v["restarted"] and v["span"] == 4


def test_a_drop_at_noon_is_seen_although_the_day_is_an_average():
    v = runway.check([(d, 80) for d in range(40)] + [(40, 74)] + [(41 + i, 68 + 0.5 * i) for i in range(30)])
    assert v["restarted"] and v["state"] == "growing" and v["first"] < 70


def test_monthly_pruning_does_not_start_it_over():
    saw = [(d, 50 + 0.2 * d + (d % 30) * 0.15) for d in range(91)]
    v = runway.check(saw)
    assert v["state"] == "growing" and not v["restarted"]


def test_a_full_pool_needs_no_history():
    assert runway.check([(1, 100)])["state"] == "full"


# ---- in the API -------------------------------------------------------------------------------------
def _pool(ag, pool, days, typ="zfs-local", ago=0, source=None):
    now = int(time.time()) - ago * DAY; last = days[-1][0]
    with api.db() as conn:
        tid = conn.execute("INSERT INTO targets(name,type,source,agent,enabled) VALUES(?,?,?,?,1) RETURNING id",
                           (pool, typ, source or pool, ag)).fetchone()[0]
        conn.executemany("INSERT INTO status(ts,target_id,severity,pool_cap_pct,detail_json) VALUES(?,?,'OK',?,'{}')",
                         [(now - (last - d) * DAY, tid, p) for d, p in days])
        conn.execute("INSERT INTO agents(name,can_execute,last_report_ts) VALUES(?,1,?) "
                     "ON CONFLICT(name) DO UPDATE SET can_execute=1", (ag, now))
        conn.commit()
    return tid


def _repl(ag, name, source, dest):
    with api.db() as conn:
        tid = conn.execute("INSERT INTO targets(name,type,source,dest,agent,enabled) VALUES(?,'zfs-repl',?,?,?,1) "
                           "RETURNING id", (name, source, dest, ag)).fetchone()[0]
        conn.execute("INSERT INTO status(ts,target_id,severity,detail_json) VALUES(?,?,'OK','{}')",
                     (int(time.time()), tid))
        conn.commit()


def _seen(*agents):
    with api.db() as conn:
        rows = api.latest_status(conn); api._annotate_runway(conn, rows)
    return {r["name"]: r["runway"] for r in rows if r.get("agent") in agents and r.get("runway")}


def test_page_card_and_refresh_say_when(monkeypatch):
    w = _web(); _pool("rw1", "rw1tank", _line(45, 0.35))             # 76%: about 69 days
    _pool("rw1", "rw1new", _line(50, 1, n=6))
    v = _seen("rw1")["rw1tank"]
    assert v["line"] == "rw1tank is full in about 70 days"
    assert v["sub"].endswith("if it keeps filling like this: 45% used 90 days ago, 76% now")
    page = w.get("/", headers=dict(ADMIN, accept="text/html")).text
    j = w.get("/api/v1/backup/cards", headers=ADMIN).json()
    assert "When each pool is full" in j["loss"]
    assert j["loss"] in page
    assert j["loss"].index(v["line"]) < j["loss"].index("Too early to say when rw1new is full")
    card = next(c["html"] for t in j["tabs"] for p in t["panes"] for c in p["cards"] if 'data-t="rw1tank"' in c["html"])
    assert v["line"] in card and 'class="card ok"' in card            # says so, stays green


def test_a_pool_that_receives_replicas_says_what_stops():
    _pool("rw2", "rw2bk", _line(45, 0.4)); _pool("rw2", "rw2tank", _line(45, 0.4))
    _repl("rw2", "local", "rw2tank/a", "rw2bk/a")
    _repl("rw2", "away", "rw2tank/b", "rw2vault/b")
    _pool("rw2v", "rw2vault", _line(45, 0.4)); _pool("rw2v", "b", [(1, 0)], source="rw2vault/b")
    s = _seen("rw2", "rw2v")
    assert "Replication into it stops then" in s["rw2bk"]["sub"]
    assert "Replication into it stops then" in s["rw2vault"]["sub"]
    assert "Replication" not in s["rw2tank"]["sub"]


def test_a_vault_pool_with_the_same_name_is_not_this_one():
    _pool("rw5", "rw5tank", _line(45, 0.4)); _repl("rw5", "x", "rw5tank/x", "rw5tank/copy/x")
    _pool("rw5v", "x", [(1, None)], source="rw5tank/copy/x")
    assert "Replication" not in _seen("rw5")["rw5tank"]["sub"]


def test_no_date_from_an_agent_gone_silent():
    _pool("rw3", "rw3old", _line(45, 0.4), ago=5); _pool("rw3", "rw3late", _line(45, 0.4), ago=2)
    s = _seen("rw3")
    assert s["rw3old"]["days"] is None and s["rw3old"]["sub"].startswith("no reading for 5 days")
    assert s["rw3late"]["days"] == pytest.approx(45, abs=3)           # two of its days are gone already


def test_removable_drives_datasets_and_bad_numbers():
    _pool("rw4", "rw4wd", _line(45, 0.4), typ="removable")
    _pool("rw4", "rw4set", [(d, None) for d in range(30)], source="rw4tank/set")
    _pool("rw4", "rw4bad", _line(45, 0.4)[:-1] + [(89.5, "x"), (89.6, -5), (89.7, 900), (90, 81)])
    s = _seen("rw4")
    assert list(s) == ["rw4bad"] and s["rw4bad"]["days"] == pytest.approx(47, abs=3)


def test_words():
    now = int(time.time())
    def say(state="growing", left=None, seen=now, restarted=False, **kw):
        v = {"state": state, "days_left": left, "first": 58, "last": 71, "span": 90, "restarted": restarted}
        return api._runway_words(dict(v, **kw), "tank", seen, now)
    assert say(left=71.6)["line"] == "tank is full in about 70 days"
    assert say(left=12.2)["line"] == "tank is full in about 12 days"
    assert say(left=1.2)["line"] == "tank is full in about 1 day"
    assert say(left=0.2)["line"] == "tank is full within a day"
    assert say(left=900)["line"] == "tank is full in more than a year"
    assert say("steady")["line"] == "tank is hardly filling up"
    assert say("shrinking")["sub"] == "58% used 90 days ago, 71% now"
    assert say("full")["days"] == 0
    assert say("short", span=1)["sub"].startswith("1 day of history so far; it needs 14 days")
    assert say("short", span=3, restarted=True)["sub"].startswith("space was freed or added 3 days ago")


def test_hostile_names_are_inert():
    v = {"state": "steady", "days": None, "line": EVIL, "sub": EVIL, "pool": EVIL}
    _assert_inert(api._runway_line(v))
    _assert_inert(api._runway_html([{"name": EVIL, "agent": EVIL, "runway": v}], [], True))
