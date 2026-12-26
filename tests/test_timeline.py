"""/timeline and the dashboard heatmap key targets per agent: two agents' same-named targets must not merge."""
import os
import sqlite3
import sys
import tempfile
import time
import types

os.environ.setdefault("CAIRN_DB", os.path.join(tempfile.mkdtemp(), "cairn-test.db"))
os.environ.setdefault("CAIRN_ADMIN_TOKEN", "test-admin-token")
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


def test_dashboard_heatmap_keeps_same_named_targets_apart(tmp_path, monkeypatch):
    """The vault's healthy Pics used to show the home host's CRIT days, and the other way round."""
    monkeypatch.setattr(api, "DB", str(tmp_path / "t.db"))
    monkeypatch.setattr(api, "STATE_DIR", str(tmp_path / "st"))
    api._init_db()
    now = int(time.time())
    c = sqlite3.connect(api.DB)
    for agent, name, sev in (("home", "Pics", "CRIT"), ("vault", "Pics", "OK"), ("home", "Docs", "WARN")):
        tid = c.execute("INSERT INTO targets(name,type,agent) VALUES(?,'zfs-local',?)", (name, agent)).lastrowid
        c.execute("INSERT INTO status(ts,target_id,severity) VALUES(?,?,?)", (now, tid, sev))
    c.commit(); c.close()
    html = api.index(types.SimpleNamespace(state=types.SimpleNamespace(role="admin")))
    table = html.split("<div class=heat>")[1].split("<table>")[1].split("</table>")[0]
    today = {}
    for tr in table.split("</tr>")[:-1]:
        label = tr.split("<td class=\"hname\">")[1].split("</td>")[0]
        today[label] = tr.rsplit('data-tip="', 1)[1].split('"')[0].split(": ")[1]
    # only a name two agents share gets its agent added
    assert today == {"Pics (home)": "CRIT", "Pics (vault)": "OK", "Docs": "WARN"}
