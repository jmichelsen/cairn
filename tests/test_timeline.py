"""/timeline keys targets per agent: two agents' same-named targets must not merge."""
import os
import sqlite3
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
import api  # noqa: E402


def test_same_named_targets_of_two_agents_stay_apart(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "DB", str(tmp_path / "t.db"))
    monkeypatch.setattr(api, "STATE_DIR", str(tmp_path / "st"))
    api._init_db()
    now = int(time.time())
    c = sqlite3.connect(api.DB)
    for agent, sev in (("home", "CRIT"), ("vault", "OK")):
        c.execute("INSERT INTO targets(name,type,agent) VALUES('Pics','zfs-local',?)", (agent,))
        tid = c.execute("SELECT id FROM targets WHERE agent=?", (agent,)).fetchone()[0]
        c.execute("INSERT INTO status(ts,target_id,severity) VALUES(?,?,?)", (now, tid, sev))
    c.commit(); c.close()
    day = time.strftime("%Y-%m-%d", time.localtime(now))
    grid = api.timeline(14)["grid"]
    assert grid == {"home/Pics": {day: "CRIT"}, "vault/Pics": {day: "OK"}}
    # the dashboard heatmap still looks targets up by bare name
    assert set(api._timeline_grid(14, False)) == {"Pics"}
