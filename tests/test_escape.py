"""S1 of the 2026-12-08 site review: names that arrive from an agent (target, agent, dataset, folder,
changed path) are data. In the dashboard they must never close an attribute or a JS string in an
inline handler. Each test renders a card with a hostile name and looks at what a browser would see:
the parsed attributes, and each handler's JavaScript with its string literals removed."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from html.parser import HTMLParser

import pytest

os.environ.setdefault("CAIRN_DB", os.path.join(tempfile.mkdtemp(), "cairn-test.db"))
os.environ.setdefault("CAIRN_ADMIN_TOKEN", "test-admin-token")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "phase1"))
import api  # noqa: E402

# closes a double-quoted attribute, a single-quoted JS string (plain and after a backslash), and a tag
EVIL = "e\" onmouseover=\"pwn(1)\" x='y');pwn(2);//\\');pwn(3);//<img src=x onerror=pwn(4)>"
_JS_STR = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
_KNOWN = {"onclick", "onkeydown", "onchange"}


class _Tags(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, attrs))


def _assert_inert(html):
    """No injected attribute, no injected tag, no injected code in a handler."""
    p = _Tags(); p.feed(html)
    assert p.tags, "nothing rendered"
    handlers = 0
    for tag, attrs in p.tags:
        assert tag != "img", f"injected tag in {html[:300]!r}"
        for k, v in attrs:
            if k.startswith("on"):
                assert k in _KNOWN, f"injected attribute {k}={v!r}"
                handlers += 1
                code = _JS_STR.sub("S", v or "")
                assert "pwn" not in code, f"data ran as code in {k}: {v!r}"
                assert "'" not in code and '"' not in code, f"unbalanced string in {k}: {v!r}"
    return handlers


def _row(typ, name=EVIL, detail=None, **kw):
    r = {"name": name, "type": typ, "source": "tank/x", "dest": None, "severity": "WARN", "agent": EVIL,
         "target_id": 7, "tier": "A", "location": "local", "last_error": None,
         "detail_json": json.dumps(detail or {"reasons": ["r"]})}
    r.update(kw)
    return r


def test_esc_escapes_both_quotes():
    out = api._esc("a\"b'c<d>&")
    assert '"' not in out and "'" not in out and "<" not in out and ">" not in out
    assert out.startswith("a&quot;b") and out.endswith("&lt;d&gt;&amp;")
    assert api._esc(None) == "" and api._esc("") == ""


def test_js_literal_survives_the_html_parser_and_the_js_parser():
    p = _Tags(); p.feed(f'<b onclick="f({api._js(EVIL)})">')
    code = dict(p.tags[0][1])["onclick"]
    assert json.loads(code[2:-1]) == EVIL        # one JSON string literal, nothing else


@pytest.mark.parametrize("typ,detail", [
    ("zfs-repl", {"caps": {"snapshot": True}}),
    ("zfs-repl", {"paired": EVIL}),
    ("zfs-local", {"caps": {"snapshot": True, "scrub": True, "recoverable": True, "accept_errors": True}}),
    ("zfs-local", {"source_agent": EVIL}),
    ("aide", {"aide_total": 2}),
    ("removable", {"caps": {"backupable": True}}),
])
def test_action_buttons_keep_a_hostile_name_as_data(typ, detail):
    src = "tank" if typ == "zfs-local" and "scrub" in (detail.get("caps") or {}) else "tank/x"
    assert _assert_inert(api._acts(_row(typ, detail=detail, source=src), True, False)) >= 1


def test_card_with_hostile_name_and_reasons():
    for sev in ("WARN", "OK"):
        h = api._card(_row("zfs-local", severity=sev, detail={"reasons": [EVIL], "summary": EVIL,
                                                               "label": EVIL}), can_act=True, viewer=False)
        assert _assert_inert(h) >= 2
        assert f'data-t="{EVIL}"' not in h


def test_aide_card_keeps_a_hostile_path_as_data():
    r = _row("aide", detail={"aide_pending": [{"first": EVIL, "kind": EVIL, "path": EVIL}], "aide_total": 1})
    assert _assert_inert(api._card(r, can_act=True, viewer=False)) >= 2


def test_agent_tile_keeps_a_hostile_name_as_data():
    a = {"name": EVIL, "severity": "OK", "can_execute": True, "last_report_ts": 1, "report_interval": 60,
         "version": EVIL, "outdated": True}
    assert _assert_inert(api._agent_card(a, viewer=False)) >= 1


def test_removable_links_keep_hostile_dataset_and_folder_names_as_data():
    with api.db() as conn:
        api._link_confirm(conn, "local", EVIL, EVIL, "bk/x", 5)
        api._link_suggest(conn, "local", EVIL, [{"dataset": "sug" + EVIL, "subpath": "s/" + EVIL, "score": .5}], 5)
        census = {"pct": .5, "reg_total": 10, "add": 1, "update": 0, "delete": 0, "bytes_add": 0,
                  "by_folder": [{"folder": EVIL, "add": 1, "update": 0, "delete": 0}], "src_folders": [EVIL + "2"]}
        conn.execute("UPDATE removable_links SET meta_json=?, last_backup_ts=5 WHERE removable=? AND confirmed=1",
                     (json.dumps({"census": census}), EVIL))
        conn.commit()
    h = api._removable_links_html(_row("removable", detail={"free_bytes": 10**9, "total_bytes": 2 * 10**9}))
    assert _assert_inert(h) >= 5


def _page_fn(name):
    m = re.search(r"^function %s\(.*$" % name, api.PAGE_SCRIPT, re.M)
    assert m, f"{name}() not found in PAGE_SCRIPT"
    return m.group(0)


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_client_esc_and_jsq_keep_a_hostile_value_as_data():
    # run the page's own helpers in node, then check their output the way the server ones are checked
    js = (_page_fn("esc") + "\n" + _page_fn("jsq") + "\nvar v=" + json.dumps(EVIL) + ";\n"
          "console.log(JSON.stringify({e:esc(v), h:'<b data-x=\"'+esc(v)+'\" onclick=\"f('+jsq(v)+')\">'}));")
    out = json.loads(subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout)
    assert '"' not in out["e"] and "'" not in out["e"]
    p = _Tags(); p.feed(out["h"])
    attrs = dict(p.tags[0][1])
    assert set(attrs) == {"data-x", "onclick"} and attrs["data-x"] == EVIL
    assert json.loads(attrs["onclick"][2:-1]) == EVIL


def test_no_handler_in_the_page_script_quotes_data_by_hand():
    # the old pattern: '...onclick="f(\''+esc(x)+'\')"...' - esc() cannot make a JS string safe
    assert not re.search(r"\\'+'\s*\+\s*esc\(", api.PAGE_SCRIPT)


def test_pair_card_keeps_hostile_names_as_data():
    half = dict(_row("zfs-repl", detail={"paired": EVIL, "keystatus": EVIL}), dest=EVIL, source=EVIL,
                snap_age_src_s=60, snap_age_dst_s=60, tier=EVIL, encrypted=1)
    v = {"r": half, "l": dict(half), "severity": "WARN", "dataset": EVIL, "legs": [dict(half)]}
    h = api._pair_card(v, capable=frozenset([EVIL]), viewer=False, cid="c1")
    assert _assert_inert(h) >= 2


def test_disk_card_keeps_hostile_names_as_data():
    d = {"reasons": [EVIL], "dev": "/dev/" + EVIL, "model": EVIL, "serial": EVIL, "kind": EVIL,
         "attrs": [{"id": EVIL, "name": EVIL, "value": EVIL, "worst": EVIL, "thresh": EVIL, "raw": EVIL}]}
    for acked_sev in ("WARN", "OK"):
        h = api._smart_card(_row("smart", detail=d, severity=acked_sev), cid="c2")
        assert _assert_inert(h) >= 2
