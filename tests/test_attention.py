"""The phone dashboard's "Needs attention" strip (worst first, one entry per problem, jump to the card),
the phone-width type floor, and card lookups by name when the name holds a quote or a backslash."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

import pytest

os.environ.setdefault("CAIRN_DB", os.path.join(tempfile.mkdtemp(), "cairn-test.db"))
os.environ.setdefault("CAIRN_ADMIN_TOKEN", "test-admin-token")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "phase1"))
import api  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from test_escape import EVIL, _assert_inert  # noqa: E402

ADMIN = {"x-backup-token": "test-admin-token"}


def _row(name, sev, agent="home", typ="zfs-local", reasons=("why",), **kw):
    d = dict(kw.pop("detail", {}), reasons=list(reasons))
    return dict({"name": name, "type": typ, "severity": sev, "agent": agent, "last_error": None,
                 "detail_json": json.dumps(d)}, **kw)


def _agent(name, sev="OK"):
    return {"name": name, "severity": sev, "last_report_ts": int(time.time()) - 7200}


def test_worst_first_and_only_what_needs_attention():
    rows = [_row("a", "WARN"), _row("b", "OK"), _row("c", "CRIT"), _row("d", "UNKNOWN"),
            _row("e", "CRIT", acked=True)]
    got = api._attention(rows, [], [_agent("home"), _agent("vault", "CRIT")])
    assert [(i["severity"], i["name"]) for i in got] == [("CRIT", "vault"), ("CRIT", "c"), ("WARN", "a")]
    assert got[0]["cid"] == "ag-vault" and got[1]["cid"] == "cc-home-c"


def test_pair_is_one_entry_that_points_at_its_worst_half():
    r = _row("photos", "UNKNOWN", reasons=["dest not on host"])
    l = _row("photos-in", "CRIT", agent="vault", reasons=["off-site copy 60h old"])
    got = api._attention([], [{"r": r, "l": l, "severity": "CRIT", "legs": []}], [])
    assert len(got) == 1
    assert (got[0]["name"], got[0]["agent"], got[0]["why"], got[0]["cid"]) == \
        ("photos", "vault", "off-site copy 60h old", "cc-vault-photos")


def test_titles_match_the_cards():
    rows = [_row("smart:x", "WARN", typ="smart", detail={"dev": "/dev/sdb"}),
            _row("job", "WARN", typ="schedule", detail={"label": "Nightly job"})]
    assert {i["name"] for i in api._attention(rows, [], [])} == {"sdb", "Nightly job"}


def test_long_list_folds_and_nothing_is_dropped():
    html = api._attention_html(api._attention([_row(f"t{i}", "WARN") for i in range(8)], [], []))
    assert html.count("class=\"atrow") == 8 and "3 more" in html
    assert html.index("t4<") < html.index("<details>") < html.index("t5<")
    assert api._attention_html([]) == ""


def test_strip_keeps_hostile_names_as_data():
    items = api._attention([_row(EVIL, "CRIT", agent=EVIL, reasons=[EVIL])], [], [_agent(EVIL, "WARN")])
    assert _assert_inert(api._attention_html(items, True)) == 2


def test_page_and_refresh_carry_the_same_strip_and_its_links_resolve():
    ag, now = "attn-host", int(time.time())
    with api.db() as conn:
        for name, sev in (("att-ok", "OK"), ("att \"bad\"", "CRIT")):
            tid = conn.execute("INSERT INTO targets(name,type,source,agent,enabled) VALUES(?,'zfs-local',?,?,1) "
                               "RETURNING id", (name, "attn/x", ag)).fetchone()[0]
            conn.execute("INSERT INTO status(ts,target_id,severity,detail_json) VALUES(?,?,?,?)",
                         (now, tid, sev, json.dumps({"reasons": ["disk is failing"]})))
        conn.execute("INSERT INTO agents(name,can_execute,last_report_ts) VALUES(?,1,?)", (ag, now))
        conn.commit()
    api._seed_tokens()
    w = TestClient(api.app, base_url="https://cairn.test")
    page = w.get("/", headers=dict(ADMIN, accept="text/html")).text
    strip = w.get("/api/v1/backup/cards", headers=ADMIN).json()["attention"]
    assert "disk is failing" in strip and "att-ok" not in strip
    assert "#cc-attn-host-att-bad" in strip
    assert page.index("id=sumverd") < page.index("<nav id=attn") < page.index("class=sumtiles")
    nav = page[page.index("<nav id=attn"):page.index("</nav>")]
    links = set(re.findall(r'href="#([^"]+)"', nav))
    assert "cc-attn-host-att-bad" in links
    for cid in links:
        assert f'id="{cid}"' in page, cid


def test_no_type_under_12px_at_phone_width():
    css = re.sub(r"/\*.*?\*/", "", api.PAGE_STYLE, flags=re.S)
    wide, phone = css.split("@media (max-width:760px)")
    floor = next(sel for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", phone) if body == "font-size:12px")
    covered = {" ".join(s.split()) for s in floor.split(",")}
    for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", wide):
        m = re.search(r"font(?:-size)?:[^;]*?(?<![\w.])(\d+(?:\.\d+)?)px", body)
        if m and float(m[1]) < 12:
            missing = {" ".join(s.split()) for s in sel.split(",")} - covered
            assert not missing, f"{missing} is {m[1]}px on a phone: add it to the 12px floor"


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
@pytest.mark.parametrize("name", ["plain", "Mum's disk", 'the "big" one', "back\\slash", "q\"]\\'x", EVIL])
def test_card_lookup_finds_the_exact_name(name):
    fn = re.search(r"^function cardBy\(.*?^}", api.PAGE_SCRIPT, re.M | re.S).group(0)
    # stand-ins for the browser: the spec's CSS.escape for these characters, and a selector reader that
    # un-escapes the quoted value the way a CSS parser does and refuses a malformed one
    js = r"""
var CSS={escape:function(s){return s.replace(/[^\w\u0080-\uffff-]/g,function(c){return '\\'+c;});}};
var document={querySelector:function(q){
  var m=/^\.card\[data-t="((?:\\[^]|[^"\\])*)"\]$/.exec(q); if(!m) throw new Error('bad selector '+q);
  return m[1].replace(/\\([^])/g,'$1');}};
""" + fn + "\nconsole.log(JSON.stringify(cardBy('data-t'," + json.dumps(name) + ")));"
    r = subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True)
    assert json.loads(r.stdout) == name


def test_no_lookup_strips_quotes_from_a_name():
    assert "replace(/\"/g,'')" not in api.PAGE_SCRIPT
