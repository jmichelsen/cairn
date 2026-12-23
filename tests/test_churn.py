"""Quiet-change alarm: what counts as far more or less than usual, that it is off by default, and what it
sends and shows when it is on. The DB is shared by every test module, so each test uses its own agent name."""
import json
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_drill_api import ADMIN, _web  # noqa: E402
from test_escape import EVIL, _assert_inert  # noqa: E402
import api  # noqa: E402
import churn  # noqa: E402

H, DAY = 3600, 86400
MB, GB = 10**6, 10**9
END = 1_800_000_000


def _hist(days=20, daily=300 * MB, live=200 * GB, used=250 * GB, last=(), end=END, step=H, each=None):
    """Hourly samples: `daily` written per day, then the hours in `last` as (written, live change)."""
    n = days * 24
    out = []
    for i in range(n + 1):
        used += (each(i) if each else daily // 24)
        out.append([end - (n + len(last) - i) * step, used, live])
    for w, dl in last:
        used += w; live += dl
        out.append([out[-1][0] + step, used, live])
    return churn.clean(map(tuple, out))


QUIET_DAY = [(300 * MB // 24, 0)] * 24


def test_a_usual_day_is_not_a_finding():
    assert churn.check(_hist(last=QUIET_DAY)) is None


def test_rewriting_in_place_is_far_more_than_usual():
    f = churn.check(_hist(last=QUIET_DAY[:12] + [(15 * GB, 0)] * 12))
    assert f["kind"] == "written" and 175 * GB < f["amount"] < 185 * GB
    assert 290 * MB < f["usual"] < 310 * MB


def test_pruning_snapshots_hides_nothing_and_is_not_a_change():
    assert churn.check(_hist(last=QUIET_DAY[:20] + [(-40 * GB, 0)] + QUIET_DAY[:3])) is None
    f = churn.check(_hist(last=[(30 * GB, 0), (-40 * GB, 0)] * 12))
    assert f["kind"] == "written" and f["amount"] == 360 * GB


def test_mass_delete_shows_although_snapshots_keep_the_space():
    f = churn.check(_hist(last=QUIET_DAY[:20] + [(0, -80 * GB)] + QUIET_DAY[:3]))
    assert f["kind"] == "removed" and f["amount"] == 80 * GB and f["share"] == pytest.approx(0.4)


def test_importing_a_card_of_photos_is_not_a_finding():
    assert churn.check(_hist(last=[(9 * GB, 9 * GB)] + QUIET_DAY[:23])) is None         # under 10 GB, 4.5%


def test_a_small_dataset_rewritten_whole_counts_but_tiny_ones_never_do():
    small = dict(daily=2 * MB, live=800 * MB, used=900 * MB)
    assert churn.check(_hist(**small, last=[(80 * MB, 0)] * 10))["kind"] == "written"
    assert churn.check(_hist(daily=MB // 10, live=50 * MB, used=60 * MB, last=[(50 * MB, 0)])) is None


def test_a_weekly_job_is_usual():
    weekly = lambda i: 60 * GB if i % 168 == 5 else 10 * MB
    assert churn.check(_hist(days=28, each=weekly, last=[(60 * GB, 0)] + QUIET_DAY[:23])) is None


def test_one_earlier_incident_does_not_hide_the_next():
    once = lambda i: 100 * GB if i == 100 else 10 * MB
    assert churn.check(_hist(each=once, last=[(100 * GB, 0)]))["kind"] == "written"


def test_nothing_is_judged_without_a_week_of_history():
    assert churn.check(_hist(days=6, last=[(180 * GB, 0)])) is None
    assert churn.check(_hist(days=9, last=[(180 * GB, 0)]))["kind"] == "written"
    assert churn.check([]) is None and churn.measured_days([]) == 0


def test_an_outage_is_not_one_huge_day():
    s = _hist(daily=20 * GB)
    t, used, live = s[-1]
    s += [(t + 12 * DAY, used + 12 * 20 * GB, live)]              # back after 12 days, 12 days' worth written
    assert churn.check(s) is None
    s[-1] = (t + 12 * DAY, used + 12 * 300 * GB, live)            # and a change that is too much even so
    f = churn.check(s)
    assert f["kind"] == "written" and f["days"] == 12


def test_a_dataset_that_stops_being_written_goes_quiet_until_it_resumes():
    busy = dict(daily=5 * GB)
    f = churn.check(_hist(**busy, last=[(0, 0)] * 49))
    assert f["kind"] == "quiet" and f["amount"] == 0 and f["days"] == 2
    assert churn.check(_hist(**busy, last=[(0, 0)] * 49 + [(200 * MB, 0)])) is None
    for off in (1, 2):                                             # a day off or a weekend is usual, all through it
        idle = lambda i: 0 if (i // 24) % 7 >= 7 - off else 200 * MB
        for h in range(1, 24 * off + 1):
            assert churn.check(_hist(days=28 - off, each=idle, last=[(0, 0)] * h)) is None, (off, h)


def test_a_finding_stays_up_for_three_days_then_goes():
    ev = [(180 * GB, 0)]
    assert churn.check(_hist(last=ev + QUIET_DAY * 2))["kind"] == "written"
    assert churn.check(_hist(last=ev + QUIET_DAY * 5)) is None


def test_bad_numbers_from_an_agent_are_skipped():
    assert churn.clean([(1, None, 5), (2, "9", 5), (3, True, 5), (4, -1, 5), (5, 7, "x"), (6, 7, 8)]) == \
        [(5, 7, None), (6, 7, 8)]


# ---- in the API -------------------------------------------------------------------------------------
def _put(ag, name, samples, typ="zfs-local", source=None, dest=None, detail=None):
    shift = int(time.time()) - samples[-1][0]
    with api.db() as conn:
        tid = conn.execute(
            "INSERT INTO targets(name,type,source,dest,agent,enabled) VALUES(?,?,?,?,?,1) RETURNING id",
            (name, typ, source or f"{ag}/{name}", dest, ag)).fetchone()[0]
        conn.executemany("INSERT INTO status(ts,target_id,severity,physical_size,logical_size,detail_json) "
                         "VALUES(?,?,'OK',?,?,?)",
                         [(t + shift, tid, u, l, json.dumps(detail or {})) for t, u, l in samples])
        conn.execute("INSERT INTO agents(name,can_execute,last_report_ts) VALUES(?,1,?) "
                     "ON CONFLICT(name) DO UPDATE SET can_execute=1", (ag, int(time.time())))
        conn.commit()


BADDAY = [(15 * GB, 0)] * 12


def _seen(ag):
    with api.db() as conn:
        return {e["dataset"]: e["finding"] for e in api._churn_scan(conn) if e["agent"].startswith(ag)}


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(api, "dispatch_alert", lambda *a, **kw: out.append((a, kw)))
    yield out
    api._CHURN = {}


def test_off_by_default_nothing_is_sent_or_shown(sent, monkeypatch):
    w = _web(); _put("c1", "c1photos", _hist(last=BADDAY))
    assert api.CHURN_ON is False
    monkeypatch.setattr(api, "_churn_once", lambda: pytest.fail("ran while off"))
    with w:                                              # runs the startup tasks
        page = w.get("/", headers=dict(ADMIN, accept="text/html")).text
    assert "Unusual changes" not in page and sent == []
    j = w.get("/api/v1/backup/churn", headers=ADMIN).json()
    assert j["enabled"] is False and sent == []
    e = next(e for e in j["datasets"] if e["name"] == "c1photos")
    assert e["finding"]["line"] == "180 GB written within a day" and e["days"] == 19
    assert e["finding"]["sub"] == "on a usual day 300 MB"


def test_on_it_alerts_once_per_dataset_and_shows_on_card_and_summary(sent, monkeypatch):
    w = _web(); _put("c2", "c2photos", _hist(last=BADDAY)); _put("c2", "c2ok", _hist(last=QUIET_DAY))
    monkeypatch.setattr(api, "CHURN_ON", True)
    api._churn_once()
    mine = [(a, kw) for a, kw in sent if "c2" in a[3]]
    assert len(mine) == 1
    (sev, title, body, key), kw = mine[0]
    assert (sev, title, key) == ("WARN", "c2photos: far more changed than usual", "churn-c2-c2photos-written")
    assert "180 GB written within a day" in body and "stop replication" in body
    assert kw == {"force_gotify": True, "cooldown": 4 * DAY}
    page = w.get("/", headers=dict(ADMIN, accept="text/html")).text
    strip = w.get("/api/v1/backup/cards", headers=ADMIN).json()["loss"]
    assert "Unusual changes" in strip and "c2photos" in strip.split("What you would lose")[0] and strip in page
    assert "c2ok" not in strip.split("What you would lose")[0]
    with api.db() as conn:
        assert next(r for r in api.latest_status(conn) if r["name"] == "c2photos")["severity"] == "OK"


def test_received_copies_and_plain_pools_are_not_judged():
    bad = _hist(last=BADDAY)
    _put("c3", "docs", bad, "zfs-repl", "c3/docs", "c3v/docs")
    _put("c3", "docs-too", bad, "zfs-local", "c3/docs")
    _put("c3v", "docs", bad, source="c3v/docs")
    _put("c3v", "other", bad, source="c3v/other", detail={"source_agent": "c3"})
    _put("c3", "c3", bad, source="c3", detail={"pool_only": True})
    assert list(_seen("c3")) == ["c3/docs"]


def test_a_parent_leaves_the_finding_to_the_child_it_comes_from():
    _put("c4", "home", _hist(last=BADDAY), source="c4/home")
    _put("c4", "kid", _hist(last=BADDAY), source="c4/home/kid")
    s = _seen("c4")
    assert s["c4/home"] is None and s["c4/home/kid"]["kind"] == "written"


def test_a_disabled_target_is_not_judged():
    _put("c5", "docs", _hist(last=BADDAY))
    with api.db() as conn:
        conn.execute("UPDATE targets SET enabled=0 WHERE agent='c5'"); conn.commit()
    assert _seen("c5") == {}


def test_words_and_hostile_names():
    f = {"kind": "removed", "amount": 80 * GB, "usual": 0, "share": .4, "size": 200 * GB, "ts": END, "days": 1.0}
    assert api._churn_words(f)["line"] == "40% of the data was deleted within a day"
    q = api._churn_words(dict(f, kind="quiet", amount=0, usual=5 * GB, days=2.0))
    assert q["line"] == "Almost nothing written for 2 days" and q["sub"].startswith("on a usual day 5 GB")
    q = api._churn_words(dict(f, kind="quiet", amount=5e6, usual=5 * GB, days=2.0))
    assert q["line"].startswith("5 MB written")
    evil = {"kind": "quiet", "line": EVIL, "sub": EVIL, "ts": END}
    _assert_inert(api._churn_line(evil))
    _assert_inert(api._churn_html([{"name": EVIL, "agent": EVIL, "source": EVIL, "churn": evil}], [], True))


def test_the_summary_lists_deletions_first():
    rows = [{"name": k, "agent": "a", "source": k, "churn": {"kind": k, "line": k, "sub": ""}}
            for k in ("quiet", "written", "removed")]
    html = api._churn_html(rows, [])
    assert html.index("removed") < html.index("written") < html.index("quiet")
