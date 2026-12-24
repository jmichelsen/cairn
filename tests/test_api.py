"""Unit tests for the dashboard's server-side rendering that has repeatedly regressed: capability-
aware action buttons, viewer read-only gating, and the scrub progress bar. Uses an isolated temp DB
so importing the app (which runs _init_db at import time) never touches a real database."""
import json
import os
import sys
import tempfile
import time

os.environ.setdefault("CAIRN_DB", os.path.join(tempfile.mkdtemp(), "cairn-test.db"))
os.environ.setdefault("CAIRN_ADMIN_TOKEN", "test-admin-token")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "phase1"))
import api  # noqa: E402


def _row(source, caps=None, scrub=None, typ="zfs-local", sev="OK"):
    detail = {"reasons": []}
    if caps is not None:
        detail["caps"] = caps
    if scrub is not None:
        detail["scrub"] = scrub
    return {"name": "t", "type": typ, "source": source, "severity": sev,
            "agent": "a", "detail_json": json.dumps(detail)}


# ---- capability-aware buttons ----------------------------------------------------------------
def test_no_snapshot_button_without_cap():
    h = api._acts(_row("rpool", caps={"snapshot": False, "scrub": True}), can_act=True, viewer=False)
    assert ">Snapshot<" not in h and ">Scrub<" in h


def test_child_dataset_has_no_scrub_button():
    h = api._acts(_row("mcz/mclife/wyze", caps={"snapshot": True, "scrub": False}), True, False)
    assert ">Snapshot<" in h and ">Scrub<" not in h


def test_pool_root_with_both_caps():
    h = api._acts(_row("mcz", caps={"snapshot": True, "scrub": True}), True, False)
    assert ">Snapshot<" in h and ">Scrub<" in h


def test_missing_caps_defaults_to_showing():
    # a pre-caps agent reports no caps map at all -> keep the old behaviour (buttons shown)
    h = api._acts(_row("mcz"), True, False)
    assert ">Snapshot<" in h and ">Scrub<" in h


# ---- recovery buttons gated on a usable mountpoint --------------------------------------------
def test_unmounted_dataset_hides_deleted_versions_keeps_snapshots():
    h = api._acts(_row("iwolf", caps={"snapshot": False, "scrub": True, "recoverable": False}), True, False)
    assert ">Snapshots<" in h                     # listing snapshots needs no mount
    assert ">Deleted<" not in h and ">Versions<" not in h


def test_recoverable_dataset_shows_all_recovery():
    h = api._acts(_row("mcz/x", caps={"snapshot": True, "scrub": False, "recoverable": True}), True, False)
    assert ">Snapshots<" in h and ">Deleted<" in h and ">Versions<" in h


# ---- pool root sanoid ignores: pool health only -------------------------------------------------
def test_pool_only_root_has_scrub_but_no_dataset_actions():
    row = _row("mcz", caps={"snapshot": False, "scrub": True, "recoverable": False})
    d = json.loads(row["detail_json"]); d["pool_only"] = True; row["detail_json"] = json.dumps(d)
    h = api._acts(row, True, False)
    assert ">Scrub<" in h and ">Snapshot<" not in h and ">Snapshots<" not in h and ">Deleted<" not in h
    assert "pool health only" in api._card(row, can_act=True, viewer=False)


# ---- read-only viewer gating -----------------------------------------------------------------
def test_viewer_gets_no_controls():
    assert api._acts(_row("mcz", caps={"snapshot": True, "scrub": True}), False, True) == ""


# ---- scrub progress bar ----------------------------------------------------------------------
def test_card_shows_scrub_bar_and_disables_button_while_running():
    row = _row("iwolf", caps={"snapshot": True, "scrub": True},
               scrub={"state": "in_progress", "pct": 42.5, "eta": "01:00:00"})
    h = api._card(row, can_act=True, viewer=False)
    assert "data-scrubprog" in h and "42.5%" in h
    assert "data-scrub disabled" in h  # the button can't be re-triggered mid-run


def test_card_scrub_button_active_when_idle():
    row = _row("iwolf", caps={"snapshot": True, "scrub": True}, scrub={"state": "finished"})
    h = api._card(row, can_act=True, viewer=False)
    assert "data-scrub disabled" not in h and ">Scrub<" in h


# ---- hide / unhide ---------------------------------------------------------------------------
def test_card_has_hide_button_for_admin_not_viewer():
    row = dict(_row("mcz", caps={"snapshot": True, "scrub": True}))
    row["target_id"] = 123
    assert ">Hide<" in api._card(dict(row), can_act=True, viewer=False)
    assert ">Hide<" not in api._card(dict(row), can_act=False, viewer=True)


def _seed_target(name="junkpool", agent="local"):
    with api.db() as conn:
        tid = conn.execute(
            "INSERT INTO targets(name,type,source,agent,enabled) VALUES(?,?,?,?,1) RETURNING id",
            (name, "zfs-local", name, agent)).fetchone()[0]
        conn.commit()
    return tid


def test_hide_then_unhide_roundtrip():
    tid = _seed_target("hidepool")
    api.hide_target(tid)
    with api.db() as conn:
        assert conn.execute("SELECT enabled FROM targets WHERE id=?", (tid,)).fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM target_retired WHERE name=?", ("hidepool",)).fetchone()[0] == 1
    api.unhide_target(tid)
    with api.db() as conn:
        assert conn.execute("SELECT enabled FROM targets WHERE id=?", (tid,)).fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM target_retired WHERE name=?", ("hidepool",)).fetchone()[0] == 0


# ---- versions manifest merge ------------------------------------------------------------------
def test_versions_manifest_merge_by_subtree():
    import gzip as _gz
    tid = _seed_target("vmerge")
    with api.db() as conn:
        api._merge_versions_manifest(conn, tid, "", {"a/x": [1], "a/y": [1], "b/z": [1]}, False, 1)
        api._merge_versions_manifest(conn, tid, "a", {"x": [1], "new": [1]}, False, 2)  # replace a/* only
        conn.commit()
        gz = conn.execute("SELECT gz FROM recovery_manifests WHERE target_id=? AND kind='versions'",
                          (tid,)).fetchone()[0]
    files = json.loads(_gz.decompress(gz).decode())["files"]
    assert set(files) == {"a/x", "a/new", "b/z"}   # a/y dropped, a/new added, b/z untouched


# ---- CI status broker + public badge ----------------------------------------------------------
def test_badge_color_mapping():
    assert api._badge_color("passed") == "#4c1"
    assert api._badge_color("SUCCESS") == "#4c1"      # case-insensitive
    assert api._badge_color("failed") == "#e05d44"
    assert api._badge_color("running") == "#007ec6"
    assert api._badge_color("whatever") == api._BADGE_DEFAULT_COLOR
    assert api._badge_color(None) == api._BADGE_DEFAULT_COLOR


def test_badge_svg_is_well_formed_and_reflects_status():
    import xml.dom.minidom as _x
    svg = api._badge_svg("tests", "passed", api._badge_color("passed"))
    _x.parseString(svg)                     # raises on malformed XML
    assert "tests" in svg and "passed" in svg and "#4c1" in svg


def test_public_badge_only_serves_allowlisted_names():
    # 'tests' is public (default allowlist); 'deploy' is internal-only and must 404 publicly.
    ok = api.ci_badge("tests")
    assert ok.status_code == 200 and ok.media_type == "image/svg+xml"
    assert api.ci_badge("deploy").status_code == 404
    assert api.ci_badge("nope").status_code == 404


def test_ci_status_roundtrip_and_badge_render():
    now = 12345
    with api.db() as conn:
        conn.execute("INSERT INTO ci_status(name,status,ref,url,updated_ts) VALUES(?,?,?,?,?) "
                     "ON CONFLICT(name) DO UPDATE SET status=excluded.status,updated_ts=excluded.updated_ts",
                     ("tests", "passed", "main", "https://gl/x/-/pipelines/1", now))
        conn.commit()
    body = api.ci_badge("tests").body.decode()
    assert "passed" in body and "#4c1" in body
    # the store round-trips through the list endpoint
    names = {r["name"]: r["status"] for r in api.ci_status_list()["status"]}
    assert names.get("tests") == "passed"


def test_deploy_status_stored_but_never_public():
    # cairn-deploy status is stored (available via the authed /api/v1/ci/status) but must never be
    # served over the public badge route, even after it has a value.
    with api.db() as conn:
        conn.execute("INSERT INTO ci_status(name,status,url,updated_ts) VALUES('deploy','failed','',7) "
                     "ON CONFLICT(name) DO UPDATE SET status='failed',updated_ts=7")
        conn.commit()
    assert api.ci_badge("deploy").status_code == 404
    names = {r["name"]: r["status"] for r in api.ci_status_list()["status"]}
    assert names.get("deploy") == "failed"


# ---- removable 2nd-leg action button ---------------------------------------------------------
def _removable_row(backupable):
    return {"name": "ext", "type": "removable", "source": "/tank/photos", "severity": "OK",
            "agent": "local", "detail_json": json.dumps({"caps": {"backupable": backupable},
                                                          "reasons": ["attached"]})}


def test_backup_now_is_an_allowed_action():
    assert "backup-now" in api.ALLOWED_ACTIONS


def test_backup_now_button_shows_only_when_backupable():
    on = api._acts(_removable_row(True), can_act=True, viewer=False)
    assert "backup-now" in on and "Back up now" in on
    assert "mirrorRemovable" in on and "Mirror" in on     # destructive variant is offered too
    off = api._acts(_removable_row(False), can_act=True, viewer=False)
    assert "backup-now" not in off and "Mirror" not in off  # detached / read-only -> no buttons
    assert api._acts(_removable_row(True), can_act=True, viewer=True) == ""  # viewer: no controls


# ---- removable links + scorecard credit ------------------------------------------------------
def _seed_repl(name, source, dest, tier="A", location="offsite", agent="local"):
    with api.db() as conn:
        tid = conn.execute(
            "INSERT INTO targets(name,type,source,dest,tier,location,agent,enabled) "
            "VALUES(?,?,?,?,?,?,?,1) RETURNING id",
            (name, "zfs-repl", source, dest, tier, location, agent)).fetchone()[0]
        conn.execute("INSERT INTO status(ts,target_id,severity) VALUES(1,?, 'OK')", (tid,))
        conn.commit()
    return tid


def test_link_suggest_then_confirm_roundtrip():
    with api.db() as conn:
        api._link_suggest(conn, "local", "extd", [{"dataset": "Pics", "subpath": "bk/Pics", "score": 0.8}], 1000)
        links = api._links_for(conn, removable="extd")
        assert len(links) == 1 and links[0]["confirmed"] == 0 and links[0]["dataset"] == "Pics"
        api._link_confirm(conn, "local", "extd", "Pics", "bk/Pics", 1001)
        c = api._links_for(conn, removable="extd", confirmed_only=True)
        assert len(c) == 1 and c[0]["confirmed"] == 1


def test_link_suggest_preserves_confirmed_and_drops_stale_suggestions():
    with api.db() as conn:
        api._link_confirm(conn, "local", "d2", "Pics", "bk/Pics", 2000)
        api._link_suggest(conn, "local", "d2", [{"dataset": "karly", "subpath": "k", "score": 0.9}], 2000)
        got = {L["dataset"]: L["confirmed"] for L in api._links_for(conn, removable="d2")}
        assert got == {"Pics": 1, "karly": 0}       # confirmed Pics survived a scan that didn't mention it
        api._link_suggest(conn, "local", "d2", [], 2000)   # a scan mentioning neither
        got = {L["dataset"] for L in api._links_for(conn, removable="d2")}
        assert got == {"Pics"}                        # unconfirmed karly dropped, confirmed Pics kept


def test_backup_now_preview_builds_real_rsync_with_mount_placeholder():
    with api.db() as conn:
        conn.execute("INSERT INTO targets(name,type,source,dest,agent,enabled) VALUES(?,?,?,?,?,1)",
                     ("extP", "removable", "", "", "local"))
        conn.execute("INSERT INTO targets(name,type,source,agent,enabled) VALUES(?,?,?,?,1)",
                     ("PicsP", "zfs-local", "/mcz/mclife/PicsP", "local"))   # source path for srcmap
        api._link_confirm(conn, "local", "extP", "PicsP", "bk/PicsP", 3000)
        conn.execute("UPDATE removable_links SET excludes=?, mirror=1 WHERE removable='extP'",
                     ('["/RAW"]',))
        conn.commit()
    res = api.preview_action("extP", "backup-now")
    cmd = res["cmd"]
    assert cmd and cmd.startswith("rsync ")
    assert "/mcz/mclife/PicsP/" in cmd                       # real source path (from srcmap)
    assert "<mount>/bk/PicsP/" in cmd                        # mount placeholder + dest subpath
    assert "--filter=protect .cairn-lastbackup" in cmd       # the internal-marker guard
    assert "--delete" in cmd                                 # mirror flag honored
    assert "--exclude /RAW" in cmd                           # stored exclusion applied


def test_backup_now_preview_uses_live_mount_when_reported():
    with api.db() as conn:
        tid = conn.execute("INSERT INTO targets(name,type,source,dest,agent,enabled) "
                           "VALUES(?,?,?,?,?,1) RETURNING id",
                           ("extM", "removable", "", "", "local")).fetchone()[0]
        conn.execute("INSERT INTO targets(name,type,source,agent,enabled) VALUES(?,?,?,?,1)",
                     ("PicsM", "zfs-local", "/mcz/mclife/PicsM", "local"))
        api._link_confirm(conn, "local", "extM", "PicsM", "bk/PicsM", 4000)
        conn.execute("INSERT INTO status(ts,target_id,severity,detail_json) VALUES(?,?,?,?)",
                     (4001, tid, "OK", '{"mount": "/media/seagate", "mounted": true}'))
        conn.commit()
    res = api.preview_action("extM", "backup-now")
    assert "/media/seagate/bk/PicsM/" in res["cmd"]   # real probed mount, not the placeholder
    assert "<mount>" not in res["cmd"]
    assert "note" not in res                           # no placeholder note when the mount is real


def test_backup_now_preview_falls_back_when_no_links():
    with api.db() as conn:
        conn.execute("INSERT INTO targets(name,type,source,dest,agent,enabled) VALUES(?,?,?,?,?,1)",
                     ("extQ", "removable", "/tank/q", "sub", "local"))
        conn.commit()
    res = api.preview_action("extQ", "backup-now")
    assert res["cmd"] and "/tank/q/" in res["cmd"] and "<mount>/sub/" in res["cmd"]


def test_scorecard_credits_fresh_removable_copy():
    now = int(time.time())
    _seed_repl("PicsA", "mcz/mclife/PicsA", "vault/PicsA")     # 2 copies (mcz+vault), off-site, fails 3-2-1
    base = {c["name"]: c for c in api.scorecard()["cards"]}["PicsA"]
    assert base["copies"] == 2 and base["pass_321"] is False
    with api.db() as conn:
        api._link_confirm(conn, "local", "extA", "PicsA", "PicsA", now)
        conn.execute("UPDATE removable_links SET last_backup_ts=? WHERE removable='extA'", (now,))
        conn.commit()
    card = {c["name"]: c for c in api.scorecard()["cards"]}["PicsA"]
    assert card["copies"] == 3 and card["media"] == 3 and card["removable"] is True
    assert card["pass_321"] is True


def test_scorecard_ignores_stale_removable_copy():
    now = int(time.time())
    _seed_repl("PicsB", "mcz/mclife/PicsB", "vault/PicsB")
    with api.db() as conn:
        api._link_confirm(conn, "local", "extB", "PicsB", "PicsB", now)
        conn.execute("UPDATE removable_links SET last_backup_ts=? WHERE removable='extB'",
                     (now - (api.REMOVABLE_STALE_D + 5) * api.DAY,))
        conn.commit()
    card = {c["name"]: c for c in api.scorecard()["cards"]}["PicsB"]
    assert card["copies"] == 2 and card["removable"] is False and "STALE" in card["note"]


# ---- removable phase (a): subpath policy + verify-freshness ----------------------------------
def test_subpath_conflict_rejects_root_and_nesting():
    with api.db() as conn:
        api._link_confirm(conn, "local", "drv", "A", "cairn/A", 1)
        assert api._subpath_conflict(conn, "local", "drv", "B", "") is not None          # root
        assert api._subpath_conflict(conn, "local", "drv", "B", "cairn/A") is not None    # exact overlap
        assert api._subpath_conflict(conn, "local", "drv", "B", "cairn/A/sub") is not None  # nested under
        assert api._subpath_conflict(conn, "local", "drv", "B", "cairn") is not None      # parent of A
        assert api._subpath_conflict(conn, "local", "drv", "B", "cairn/B") is None        # distinct - ok
        assert api._subpath_conflict(conn, "local", "drv", "A", "cairn/A") is None        # same dataset - ok


def test_scorecard_credits_verify_freshness_without_a_sync():
    now = int(time.time())
    _seed_repl("PicsV", "mcz/mclife/PicsV", "vault/PicsV")
    with api.db() as conn:
        api._link_confirm(conn, "local", "extV", "PicsV", "cairn/PicsV", now)
        conn.execute("UPDATE removable_links SET verify_ts=? WHERE removable='extV'", (now,))  # no sync, just a verify
        conn.commit()
    card = {c["name"]: c for c in api.scorecard()["cards"]}["PicsV"]
    assert card["removable"] is True and card["copies"] == 3


# ---- multi-destination datasets: local 2nd copy folds into the pair, not a duplicate ----------
def _seed_local(name, source, agent, sev="OK"):
    with api.db() as conn:
        tid = conn.execute(
            "INSERT INTO targets(name,type,source,agent,enabled) VALUES(?, 'zfs-local', ?, ?, 1) RETURNING id",
            (name, source, agent)).fetchone()[0]
        conn.execute("INSERT INTO status(ts,target_id,severity) VALUES(1,?,?)", (tid, sev))
        conn.commit()
    return tid


def test_scorecard_aggregates_local_2nd_copy_by_dataset():
    # michxpsX has an off-site copy (mcz->vault) AND a local 2nd copy (mcz->mediaz): ONE dataset, 3 copies.
    _seed_repl("michxpsX", "mcz/mclife/michxpsX", "vault/michxpsX", location="offsite")
    _seed_repl("michxpsX-local", "mcz/mclife/michxpsX", "mediaz/michxpsX", location=None)
    cards = {c["name"]: c for c in api.scorecard()["cards"]}
    assert "michxpsX-local" not in cards          # not a separate (failing) card
    c = cards["michxpsX"]
    assert c["copies"] == 3 and c["media"] == 3 and c["offsite"] == 1 and c["pass_321"] is True


def test_pairing_folds_local_2nd_copy_leg():
    # a guaranteed off-site pair (home mcz->iwolf + vault zfs-local iwolf) PLUS a local 2nd copy.
    _seed_repl("michZ", "mcz/mclife/michZ", "iwolf/michZ", location=None, agent="local")
    _seed_local("michZ", "iwolf/michZ", agent="vault")            # the off-site half (pairs with the above)
    _seed_repl("michZ-local", "mcz/mclife/michZ", "mediaz/michZ", location=None, agent="local")
    with api.db() as conn:
        rows = api.latest_status(conn)
        views, keys = api.pairing(conn, rows)
    v = next(v for v in views if v["r"]["name"] == "michZ")
    assert [lg["name"] for lg in v["legs"]] == ["michZ-local"]    # folded in as a leg
    assert ("local", "michZ-local") in keys                       # excluded from standalone rendering


def test_identify_is_public_shape(monkeypatch):
    monkeypatch.setenv("CAIRN_NAME", "testhost")
    d = api.identify()
    assert d["product"] == "cairn" and d["name"] == "testhost"
    assert d["api"] == "v1" and "version" in d and isinstance(d["auth"], list)


# ---- phone pairing (Android client: cairn://pair QR) -------------------------------------------
def test_pair_uri_carries_name_role_token_and_every_url():
    from urllib.parse import urlparse, parse_qs
    u = api.pair_uri("mclife", "abc", ["http://192.168.1.5:8929", "https://cairn.mclife.cc"], "viewer")
    p = urlparse(u)
    assert p.scheme == "cairn" and p.netloc == "pair"
    q = parse_qs(p.query)
    assert q["name"] == ["mclife"] and q["token"] == ["abc"] and q["role"] == ["viewer"]
    assert q["url"] == ["http://192.168.1.5:8929", "https://cairn.mclife.cc"]

def _req(path, method="GET", headers=None, body=b""):
    from starlette.requests import Request
    hdrs = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}
    return Request({"type": "http", "method": method, "path": path, "headers": hdrs, "query_string": b"",
                    "scheme": "https", "server": ("cairn.test", 443), "root_path": ""}, receive)


def _gate(path, token, method="GET"):
    """Run the auth middleware for a request; returns the status it would answer with (200 = passed)."""
    import asyncio
    from starlette.responses import Response
    async def call_next(_):
        return Response(status_code=200)
    return asyncio.run(api.auth_gate(_req(path, method, {"X-Backup-Token": token}), call_next)).status_code


def test_pairing_is_admin_only_and_mints_a_working_viewer_token():
    import asyncio
    from urllib.parse import urlparse, parse_qs
    j = asyncio.run(api.create_pairing(_req("/api/v1/backup/pair", "POST", {"host": "cairn.test"}, b"{}")))
    assert j["role"] == "viewer" and j["label"].startswith("phone-")
    q = parse_qs(urlparse(j["uri"]).query)
    assert "https://cairn.test" in q["url"]
    tok = q["token"][0]
    assert api._lookup_role(tok) == "viewer"                       # a working read-only token
    assert _gate("/api/v1/backup/health", tok) == 200
    assert _gate("/api/v1/backup/pair", tok, "POST") == 403        # can't mint more phones
    assert _gate("/pair", tok) == 403                              # nor see the pairing page
    assert _gate("/pair", "test-admin-token") == 200


def test_pairing_rejects_unknown_role():
    import asyncio
    import pytest
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as e:
        asyncio.run(api.create_pairing(_req("/api/v1/backup/pair", "POST", {}, b'{"role":"agent"}')))
    assert e.value.status_code == 400


# ---- reminder plumbing: dispatch_alert threads push + cooldown to notify.sh -------------------
def test_dispatch_alert_threads_force_gotify_and_cooldown(monkeypatch):
    calls = {}
    monkeypatch.setattr(api.os.path, "exists", lambda p: True)
    monkeypatch.setattr(api.subprocess, "run",
                        lambda cmd, env=None, timeout=None: calls.update(cmd=cmd, env=env))
    api.dispatch_alert("WARN", "seagate: WARN", "over 30d", "cairn-seagate",
                       force_gotify=True, cooldown=604800)
    assert calls["cmd"][2] == "WARN"
    assert calls["env"]["NOTIFY_FORCE_GOTIFY"] == "1"       # push a WARN even without the global flag
    assert calls["env"]["NOTIFY_COOLDOWN"] == "604800"      # weekly re-nudge, not the default daily


def test_dispatch_alert_info_confirmation_pushes_and_is_not_suppressed(monkeypatch):
    # the "2nd copy refreshed" confirmation is INFO but must still push+email (info_email + force_gotify).
    calls = {}
    monkeypatch.setattr(api.os.path, "exists", lambda p: True)
    monkeypatch.setattr(api.subprocess, "run",
                        lambda cmd, env=None, timeout=None: calls.update(cmd=cmd, env=env))
    api.dispatch_alert("INFO", "seagate: 2nd copy refreshed", "synced", "cairn-seagate-ok",
                       info_email=True, force_gotify=True, cooldown=0)
    assert calls.get("cmd") and calls["cmd"][2] == "INFO"   # NOT dropped by the INFO guard
    assert calls["env"]["NOTIFY_INFO_EMAIL"] == "1" and calls["env"]["NOTIFY_FORCE_GOTIFY"] == "1"


def test_dispatch_alert_plain_info_still_suppressed(monkeypatch):
    # a bare INFO with neither email nor push stays suppressed (unchanged behavior).
    calls = {}
    monkeypatch.setattr(api.os.path, "exists", lambda p: True)
    monkeypatch.setattr(api.subprocess, "run",
                        lambda cmd, env=None, timeout=None: calls.update(cmd=cmd))
    api.dispatch_alert("INFO", "fyi", "body", "k")
    assert "cmd" not in calls


# ---- removable diff: exclude any folder at will (not just ones that currently differ) ----------
def test_removable_diff_lists_source_folders_even_when_in_sync():
    now = int(time.time())
    with api.db() as conn:
        api._link_confirm(conn, "local", "extS", "karlyX", "karlyX", now)
        census = {"pct": 1.0, "reg_total": 10, "add": 0, "update": 0, "delete": 0, "bytes_add": 0,
                  "by_folder": [], "src_folders": ["2019", "2020", "RAW"]}
        conn.execute("UPDATE removable_links SET meta_json=?, last_backup_ts=? WHERE removable='extS'",
                     (json.dumps({"census": census}), now))
        conn.commit()
    r = {"name": "extS", "type": "removable",
         "detail_json": json.dumps({"free_bytes": 10**9, "total_bytes": 2 * 10**9})}
    html = api._removable_links_html(r)
    # every in-sync source folder is a tappable exclude row, and the free-text add box is present
    assert 'data-pat="/RAW"' in html and 'data-pat="/2019"' in html and 'data-pat="/2020"' in html
    assert "rl-exadd" in html


# ---- AIDE integrity card ---------------------------------------------------------------------
def _aide_row(pending):
    return {"name": "aide", "type": "aide", "source": None, "severity": "WARN" if pending else "OK",
            "agent": "a", "detail_json": json.dumps({"aide_pending": pending, "aide_total": len(pending)})}


def test_aide_card_lists_changes_with_accept_for_admin_only():
    r = _aide_row([{"first": "2026-10-09", "kind": "changed", "path": "/etc/hosts"}])
    admin = api._card(r, can_act=True, viewer=False)
    assert "/etc/hosts" in admin and ">Accept<" in admin and "Accept all (1)" in admin
    assert ">Acknowledge<" not in admin            # Accept is the acknowledgement on this card
    ro = api._card(r, can_act=False, viewer=True)
    assert "/etc/hosts" not in ro and ">Accept<" not in ro and "Accept all" not in ro   # S6: count only
    assert "1 unreviewed change" in ro


def test_aide_accept_is_allowed_action():
    assert "aide-accept" in api.ALLOWED_ACTIONS


def test_privacy_is_public_and_redirects_to_the_studio_policy():
    assert _gate("/privacy", "") == 200                      # no token needed (old links point here)
    r = api.privacy()
    assert r.status_code == 302 and r.headers["location"] == "https://lowandslowstudio.com/apps/cairn/privacy/"


# ---- vault-pulled pairs: no home-side syncoid -------------------------------------------------
def test_paired_repl_card_hides_home_replicate():
    r = _row("rpool/apps/wiki", typ="zfs-repl", caps={"snapshot": False, "sync": False})
    d = json.loads(r["detail_json"]); d["paired"] = "offsite-vault"; r["detail_json"] = json.dumps(d)
    h = api._acts(r, True, False)
    assert ">Replicate<" not in h and ">no-snap<" not in h and ">Snapshot<" not in h
    assert "replicated by offsite-vault" in h and "add it to offsite-vault" in h


def test_unpaired_repl_card_keeps_replicate():
    h = api._acts(_row("tank/photos", typ="zfs-repl"), True, False)
    assert ">Replicate<" in h and ">Snapshot<" in h and ">no-snap<" in h


def test_vault_replica_card_offers_pull_not_snapshot():
    r = _row("tank/apps/wiki", caps={"snapshot": True})
    d = json.loads(r["detail_json"]); d["source_agent"] = "home"; r["detail_json"] = json.dumps(d)
    r["agent"] = "offsite-vault"
    h = api._acts(r, True, False)
    assert 'replicateNow(&quot;t&quot;,&quot;offsite-vault&quot;)' in h and ">Snapshot<" not in h


def test_outdated_agent_update_is_a_button_for_admin_and_plain_text_for_viewer():
    a = {"name": "vault", "severity": "OK", "can_execute": True, "last_report_ts": int(time.time()),
         "report_interval": 120, "version": "0.0.1", "outdated": True}
    admin, viewer = api._agent_card(a, viewer=False), api._agent_card(a, viewer=True)
    assert 'updateAgent(&quot;vault&quot;)' in admin and "<button class=verbtn" in admin
    assert "<button" not in viewer.split("data-ver>")[1].split("</span></div>")[0]
    assert "admin only" in viewer and "read-only" in viewer


def test_share_links_put_the_token_in_the_fragment():
    # New links put the token in the fragment; the login page posts it (the server never sees the fragment).
    # That a legacy ?token= link never reaches the log is tests/test_activity.py's job.
    page = api._login_page(0).body.decode()
    assert "#token=" in page and "f.submit()" in page and "history.replaceState" in page


# ---- accepted pool-error baseline -----------------------------------------------------------------
def test_accept_errors_button_only_when_acceptable():
    h = api._acts(_row("mcz", caps={"scrub": True, "accept_errors": True}), True, False)
    assert ">Accept errors<" in h and 'poolAccept(&quot;t&quot;)' in h
    assert ">Accept errors<" not in api._acts(_row("mcz", caps={"scrub": True}), True, False)
    assert "pool-accept" in api.ALLOWED_ACTIONS


def test_card_notes_accepted_errors():
    row = _row("mcz", caps={"scrub": True},
               scrub={"state": "finished", "accepted": {"items": ["1 scrub error(s)"], "ts": 1792500000}})
    assert "accepted: 1 scrub error(s) (2026-" in api._card(row, can_act=True, viewer=False)


def test_card_lists_damaged_files_and_accept_note():
    ef = {"ts": 1792500000, "current": False, "files": 1, "entries": 3,
          "items": [{"dataset": "mcz/Pics", "path": "/a <b>.jpg", "live": True, "snaps": 1575}]}
    row = _row("mcz", caps={"scrub": True},
               scrub={"state": "finished", "error_files": ef, "accepted": {"items": [], "note": "known"}})
    h = api._card(row, can_act=True, viewer=False)
    assert "mcz/Pics: /a &lt;b&gt;.jpg" in h and "live file + 1,575 snapshots" in h
    assert "last listed 2026-" in h and "Accepted note: known" in h


# ---- pool error explanation ----------------------------------------------------------------
def test_pool_errors_explains_count_without_files():
    h = api._pool_errors_html(_row("mcz", scrub={"state": "finished", "scrub_errors": 1,
                                                  "errors": "No known data errors"}))
    assert "counted 1 error" in h and "No known data errors" in h and "new scrub" in h


def test_pool_errors_lists_files_without_explanation():
    ef = {"items": [{"dataset": "mcz/Pics", "path": "/a.jpg", "live": True, "snaps": 2}],
          "files": 1, "ts": 0, "current": True}
    h = api._pool_errors_html(_row("mcz", scrub={"scrub_errors": 1, "error_files": ef}))
    assert "/a.jpg" in h and "counted" not in h


def test_pool_errors_empty_when_clean():
    assert api._pool_errors_html(_row("mcz", scrub={"scrub_errors": 0})) == ""


# ---- acknowledged targets stay quiet ----------------------------------------------------------
def _report(statuses, ts):
    import asyncio
    body = json.dumps({"agent": "acktest", "ts": ts, "statuses": statuses}).encode()
    return asyncio.run(api.report(_req("/api/v1/backup/report", "POST", {}, body)))


def test_ack_silences_repeat_alerts_until_the_condition_changes(monkeypatch):
    import asyncio
    sent = []
    monkeypatch.setattr(api, "dispatch_alert", lambda sev, title, *a, **k: sent.append((sev, title)))
    crit = {"name": "acked-pool", "type": "pool", "severity": "CRIT",
            "detail_json": json.dumps({"reasons": ["last scrub found 1 error"]})}
    now = int(time.time())
    _report([crit], now)
    assert sent == [("CRIT", "acked-pool: CRIT")]
    asyncio.run(api.ack_target(_req("/api/v1/backup/acks", "POST", {},
                                     json.dumps({"target": "acked-pool"}).encode())))
    sent.clear()
    _report([crit], now + 60)
    assert sent == []                                   # same condition: no daily repeat
    worse = dict(crit, detail_json=json.dumps({"reasons": ["pool DEGRADED"]}))
    _report([worse], now + 120)
    assert sent == [("CRIT", "acked-pool: CRIT")]       # a different problem still alerts


def test_scorecard_counts_same_named_pools_on_two_hosts_as_two_copies():
    # home tank -> vault tank (a guaranteed pair): two machines, so 2 copies, not 1
    _seed_repl("tankT", "tank/tankT", "tank/tankT", location=None, agent="local")
    _seed_local("tankT", "tank/tankT", agent="vault")
    card = {c["name"]: c for c in api.scorecard()["cards"]}["tankT"]
    assert card["copies"] == 2 and card["offsite"] == 1 and card["onsite"] == 1


def test_link_confirm_stores_allow_plaintext_and_keeps_it():
    with api.db() as conn:
        api._link_confirm(conn, "local", "extP", "PicsP", "cairn/PicsP", 1, allow_plaintext=True)
        api._link_confirm(conn, "local", "extP", "PicsP", "cairn/PicsP", 2)   # re-confirm without it
        row = conn.execute("SELECT allow_plaintext FROM removable_links WHERE removable='extP'").fetchone()
    assert row["allow_plaintext"] == 1


def test_api_token_is_not_seeded_as_admin(monkeypatch):
    monkeypatch.delenv("CAIRN_ADMIN_TOKEN", raising=False)
    monkeypatch.setenv("CAIRN_API_TOKEN", "agent-secret-not-admin")
    api._seed_tokens()
    with api.db() as conn:
        row = conn.execute("SELECT role FROM auth_tokens WHERE hash=?",
                           (api._hash("agent-secret-not-admin"),)).fetchone()
    assert row is None


def test_bound_agent_token_cannot_act_as_another_agent():
    import asyncio
    from fastapi import HTTPException
    with api.db() as conn:
        conn.execute("INSERT INTO auth_tokens(hash,role,kind,label,parent,created_ts,active) "
                     "VALUES(?,'agent','access','vault-access-x','vault',1,1)", (api._hash("vault-tok"),))
        conn.commit()
    assert api._agent_binding("vault-tok") == "vault"
    assert api._agent_binding("test-admin-token") is None
    req = _req("/api/v1/backup/report", "POST", {},
               json.dumps({"agent": "mclife", "ts": int(time.time()), "statuses": []}).encode())
    req.state.agent_bound = "vault"
    try:
        asyncio.run(api.report(req))
        raise AssertionError("a vault token reported as mclife")
    except HTTPException as e:
        assert e.status_code == 403
    ok = _req("/api/v1/backup/report", "POST", {},
              json.dumps({"agent": "vault", "ts": int(time.time()), "statuses": []}).encode())
    ok.state.agent_bound = "vault"
    assert asyncio.run(api.report(ok))["ok"] is True


# ---- S2 (2026-12-08 review): a link's folder must stay on the drive --------------------------------
def _post_link(body):
    import asyncio
    return asyncio.run(api.removable_links_confirm(
        _req("/api/v1/backup/removable-links", "POST", {}, json.dumps(body).encode())))


def test_link_confirm_rejects_dotdot_and_absolute_folders():
    from fastapi import HTTPException
    with api.db() as conn:
        conn.execute("INSERT INTO targets(name,type,source,dest,agent,enabled) VALUES(?,?,?,?,?,1)",
                     ("usbT", "removable", "", "", "local"))
        conn.commit()
    for bad in ("../../home/someone/Documents", "cairn/../../etc", "..", "/home/someone/Documents"):
        try:
            _post_link({"removable": "usbT", "dataset": "photosT", "dest_subpath": bad})
            raise AssertionError(f"accepted {bad!r}")
        except HTTPException as e:
            assert e.status_code == 400, bad
    with api.db() as conn:
        assert api._links_for(conn, removable="usbT") == []
    assert _post_link({"removable": "usbT", "dataset": "photosT", "dest_subpath": "cairn/photosT"})["ok"]
    with api.db() as conn:
        assert [L["dest_subpath"] for L in api._links_for(conn, removable="usbT")] == ["cairn/photosT"]


def test_agent_relocate_push_cannot_store_a_folder_outside_the_drive():
    import asyncio
    with api.db() as conn:
        api._link_confirm(conn, "local", "usbR", "photosR", "cairn/photosR", 1)

    def push(sub):
        return asyncio.run(api.agent_removable_links_push(_req(
            "/api/v1/backup/agent/removable-links", "POST", {},
            json.dumps({"agent": "local", "removable": "usbR", "op": "relocate",
                        "dataset": "photosR", "dest_subpath": sub}).encode())))
    for bad in ("../../home/someone", "/home/someone"):
        res = push(bad)
        assert getattr(res, "status_code", 200) == 400, bad
        with api.db() as conn:
            assert api._links_for(conn, removable="usbR")[0]["dest_subpath"] == "cairn/photosR"
    assert push("cairn/host/photosR")["ok"]


def test_link_suggest_drops_folders_outside_the_drive():
    with api.db() as conn:
        api._link_suggest(conn, "local", "usbS", [{"dataset": "evil", "subpath": "../../etc", "score": 1},
                                                   {"dataset": "fine", "subpath": "bk/fine", "score": 1}], 5)
        assert [L["dataset"] for L in api._links_for(conn, removable="usbS")] == ["fine"]


def test_confirming_a_stored_link_with_a_bad_folder_is_refused():
    # a row written before the check existed must not be promotable by id
    from fastapi import HTTPException
    with api.db() as conn:
        lid = conn.execute("INSERT INTO removable_links(agent,removable,dataset,dest_subpath,confirmed,updated_ts) "
                           "VALUES('local','usbO','old','../../etc',0,1) RETURNING id").fetchone()[0]
        conn.commit()
    try:
        _post_link({"id": lid})
        raise AssertionError("confirmed a link whose folder leaves the drive")
    except HTTPException as e:
        assert e.status_code == 400
    with api.db() as conn:
        assert api._links_for(conn, removable="usbO")[0]["confirmed"] == 0


# ---- S7 (2026-12-08 review): an agent token writes only its own agent's manifests ----------------
def _push_manifest(body, bound=None):
    import asyncio
    req = _req("/api/v1/backup/agent/recovery-manifest", "POST", {}, json.dumps(body).encode())
    req.state.agent_bound = bound
    return asyncio.run(api.recovery_manifest_push(req))


def _manifest_walked(tid, kind="deleted"):
    with api.db() as conn:
        r = conn.execute("SELECT walked_ts FROM recovery_manifests WHERE target_id=? AND kind=?",
                         (tid, kind)).fetchone()
    return r["walked_ts"] if r else None


def test_bound_token_cannot_push_another_agents_manifest():
    from fastapi import HTTPException
    home = _seed_local("PicsS7", "tank/PicsS7", "homeS7")
    vault = _seed_local("PicsS7", "vault/PicsS7", "vaultS7")
    for body in ({"target": "PicsS7", "ok": False}, {"agent": "homeS7", "target": "PicsS7", "ok": False}):
        try:
            _push_manifest(body, bound="vaultS7")
            if body.get("agent"):
                raise AssertionError("a vault token pushed home's manifest")
        except HTTPException as e:
            assert e.status_code == 403
    assert _manifest_walked(home) is None
    assert _manifest_walked(vault) is not None          # the bare push landed on the vault's own target


def test_bound_token_gets_404_for_a_target_its_agent_does_not_have():
    from fastapi import HTTPException
    home = _seed_local("DocsS7", "tank/DocsS7", "homeS7b")
    try:
        _push_manifest({"target": "DocsS7", "ok": False}, bound="vaultS7b")
        raise AssertionError("stored a manifest on another agent's target")
    except HTTPException as e:
        assert e.status_code == 404
    assert _manifest_walked(home) is None


def test_unbound_push_with_agent_picks_that_half_of_a_pair():
    home = _seed_local("ProjS7", "tank/ProjS7", "homeS7c")
    vault = _seed_local("ProjS7", "vault/ProjS7", "vaultS7c")
    _push_manifest({"agent": "vaultS7c", "target": "ProjS7", "ok": False})
    assert _manifest_walked(vault) is not None and _manifest_walked(home) is None
    assert api.recovery_manifest_get("ProjS7", "deleted", agent="vaultS7c") == {"present": False}


def test_preview_is_scoped_to_the_named_agent():
    _seed_local("PrevS7", "tank/PrevS7", "homeS7d")
    _seed_local("PrevS7", "vault/PrevS7", "vaultS7d")
    assert "vault/PrevS7" in api.preview_action("PrevS7", "snapshot", agent="vaultS7d")["cmd"]
    assert "tank/PrevS7" in api.preview_action("PrevS7", "snapshot", agent="homeS7d")["cmd"]


# ---- S4 (2026-12-08 review): reports are stamped with the server's clock -------------------------
def _report_as(agent, statuses, ts):
    import asyncio
    body = json.dumps({"agent": agent, "ts": ts, "statuses": statuses}).encode()
    return asyncio.run(api.report(_req("/api/v1/backup/report", "POST", {}, body)))


def test_future_dated_report_neither_prunes_others_nor_postdates_itself():
    other = _seed_local("keepS4", "tank/keepS4", "otherS4")
    with api.db() as conn:   # a row 30 days old: well inside the 90-day window
        conn.execute("INSERT INTO status(ts,target_id,severity) VALUES(?,?, 'OK')",
                     (int(time.time()) - 30 * api.DAY, other))
        conn.commit()
    before = time.time()
    _report_as("skewS4", [{"name": "s4pool", "type": "pool", "severity": "OK"}],
               int(time.time()) + 4 * 365 * api.DAY)
    with api.db() as conn:
        n = conn.execute("SELECT COUNT(*) FROM status WHERE target_id=? AND ts > 1", (other,)).fetchone()[0]
        last = conn.execute("SELECT last_report_ts FROM agents WHERE name='skewS4'").fetchone()[0]
        row_ts = conn.execute("SELECT s.ts FROM status s JOIN targets t ON t.id=s.target_id "
                              "WHERE t.name='s4pool' AND t.agent='skewS4'").fetchone()[0]
    assert n == 1                                   # the other agent's history survived
    assert before - 1 <= last <= time.time() + 1    # seen now, not in four years
    assert before - 1 <= row_ts <= time.time() + 1


def test_report_prunes_only_its_own_agents_old_rows():
    mine = _seed_local("oldmineS4", "tank/oldmineS4", "pruneS4")
    theirs = _seed_local("oldtheirsS4", "tank/oldtheirsS4", "elseS4")
    old = int(time.time()) - 100 * api.DAY
    with api.db() as conn:
        for tid in (mine, theirs):
            conn.execute("INSERT INTO status(ts,target_id,severity) VALUES(?,?, 'OK')", (old, tid))
        conn.commit()
    _report_as("pruneS4", [{"name": "oldmineS4", "type": "zfs-local", "severity": "OK"}], 0)
    with api.db() as conn:
        def has_old(tid):
            return conn.execute("SELECT 1 FROM status WHERE target_id=? AND ts=?", (tid, old)).fetchone()
        assert has_old(mine) is None and has_old(theirs) is not None


# ---- S6 (2026-12-08 review): a read-only viewer sees no file names or action output --------------
def _viewer_tok(tag):
    with api.db() as conn:
        conn.execute("INSERT OR IGNORE INTO auth_tokens(hash,role,kind,label,created_ts,active) "
                     "VALUES(?,'viewer','access',?,1,1)", (api._hash(f"viewer-{tag}"), f"viewer-{tag}"))
        conn.commit()
    return f"viewer-{tag}"


def _as(role):
    r = _req("/x")
    r.state.role = role
    return r


def test_viewer_cannot_read_recovery_manifests():
    tok = _viewer_tok("s6m")
    assert _gate("/api/v1/backup/recovery-manifest", tok) == 403
    assert _gate("/api/v1/backup/recovery-manifest", "test-admin-token") == 200
    assert _gate("/api/v1/backup/health", tok) == 200          # the status view still works


def test_viewer_gets_action_state_and_times_but_no_output_or_paths():
    tid = _seed_local("PicsS6", "tank/PicsS6", "homeS6")
    with api.db() as conn:
        iid = conn.execute(
            "INSERT INTO intents(target_id,action,opts,state,requested_by,created_ts,result,result_ts) "
            "VALUES(?,'restore',?, 'done','ui:admin',5,?,9) RETURNING id",
            (tid, json.dumps({"path": "/tank/PicsS6/kids/secret.jpg", "mirror": True}),
             json.dumps({"ok": True, "output": "restored /tank/PicsS6/kids/secret.jpg"}))).fetchone()[0]
        conn.commit()
    for got in (api.get_action(iid, _as("viewer")),
                [a for a in api.list_actions(_as("viewer"), target="PicsS6")["actions"] if a["id"] == iid][0]):
        assert "secret.jpg" not in json.dumps(got)
        assert got["state"] == "done" and got["result_ts"] == 9 and got["action"] == "restore"
        assert got["result"] is None and "requested_by" not in got
        assert json.loads(got["opts"]) == {"mirror": True}
    assert "secret.jpg" in api.get_action(iid, _as("admin"))["result"]


def test_viewer_gets_links_without_folder_names():
    with api.db() as conn:
        api._link_confirm(conn, "homeS6", "usbS6", "PicsS6L", "cairn/home/Kids-Folder", 1)
    v = api.removable_links_list(_as("viewer"), removable="usbS6")["links"]
    assert v and "Kids-Folder" not in json.dumps(v)
    a = api.removable_links_list(_as("admin"), removable="usbS6")["links"]
    assert a[0]["dest_subpath"] == "cairn/home/Kids-Folder"


def test_viewer_status_and_cards_hide_aide_and_pool_error_paths():
    aide = {"name": "aideS6", "type": "aide", "severity": "WARN", "agent": "a",
            "detail_json": json.dumps({"aide_pending": [{"path": "/home/kid/diary.txt", "kind": "changed",
                                                         "first": "2026-12-01"}], "aide_total": 1})}
    h = api._aide_html(aide, can_act=True, viewer=True)
    assert "diary.txt" not in h and "1 unreviewed change" in h
    assert "diary.txt" in api._aide_html(aide, can_act=True, viewer=False)
    ef = {"items": [{"dataset": "tank/docs", "path": "taxes-2026.pdf", "live": True}]}
    pool = _row("mcz", scrub={"scrub_errors": 1, "error_files": ef})
    assert "taxes-2026.pdf" not in api._pool_errors_html(pool, viewer=True)
    assert "taxes-2026.pdf" in api._pool_errors_html(pool)
    d = api._detail_for_viewer({"aide_pending": [{"path": "/x/diary.txt"}],
                                "scrub": {"scrub_errors": 1, "error_files": ef}})
    assert "diary.txt" not in json.dumps(d) and "taxes" not in json.dumps(d)
    assert d["scrub"]["error_files"]["count"] == 1 and d["scrub"]["scrub_errors"] == 1


def test_viewer_removable_card_shows_no_folder_names():
    with api.db() as conn:
        conn.execute("INSERT INTO targets(name,type,source,dest,agent,enabled) VALUES('usbS6c','removable','','','homeS6c',1)")
        api._link_confirm(conn, "homeS6c", "usbS6c", "PicsS6c", "cairn/home/SubFolderX", 1)
        meta = {"census": {"pct": 0.5, "add": 1, "update": 0, "delete": 0, "bytes_add": 10,
                           "by_folder": [{"folder": "KidsPhotosY", "add": 1, "update": 0, "delete": 0}],
                           "src_folders": ["TaxesZ"]}}
        conn.execute("UPDATE removable_links SET meta_json=?, excludes=?, last_backup_ts=5 WHERE removable='usbS6c'",
                     (json.dumps(meta), json.dumps(["/PrivateW"])))
        conn.commit()
    row = {"name": "usbS6c", "type": "removable", "agent": "homeS6c", "detail_json": "{}"}
    admin = api._removable_links_html(row, viewer=False)
    assert all(x in admin for x in ("SubFolderX", "KidsPhotosY", "TaxesZ", "PrivateW"))
    ro = api._removable_links_html(row, viewer=True)
    assert not any(x in ro for x in ("SubFolderX", "KidsPhotosY", "TaxesZ", "PrivateW"))
    assert "PicsS6c" in ro and "50%" in ro       # what is linked and how well it matches still shows


# ---- S11 (2026-12-08 review): acks are per agent, and a count that grows re-alerts -------------
def _report_from(agent, statuses):
    import asyncio
    body = json.dumps({"agent": agent, "ts": 0, "statuses": statuses}).encode()
    return asyncio.run(api.report(_req("/api/v1/backup/report", "POST", {}, body)))


def _ack(target, agent=None):
    import asyncio
    body = {"target": target}
    if agent:
        body["agent"] = agent
    return asyncio.run(api.ack_target(_req("/api/v1/backup/acks", "POST", {}, json.dumps(body).encode())))


def _bad(name, why):
    return {"name": name, "type": "pool", "severity": "WARN", "detail_json": json.dumps({"reasons": [why]})}


def test_a_count_that_grows_by_an_order_of_magnitude_re_alerts(monkeypatch):
    sent = []
    monkeypatch.setattr(api, "dispatch_alert", lambda sev, title, *a, **k: sent.append(title))
    _report_from("homeS11", [_bad("poolS11", "2 checksum errors")])
    _ack("poolS11")
    sent.clear()
    _report_from("homeS11", [_bad("poolS11", "3 checksum errors")])
    assert sent == []                                       # same magnitude: still quiet
    _report_from("homeS11", [_bad("poolS11", "900 checksum errors")])
    assert sent == ["poolS11: WARN"]                        # far worse: alerts again


def test_ack_on_one_half_of_a_pair_leaves_the_other_half_alerting(monkeypatch):
    sent = []
    monkeypatch.setattr(api, "dispatch_alert", lambda sev, title, *a, **k: sent.append(title))
    _report_from("homeS11b", [_bad("pairS11", "lag 30h")])
    _report_from("vaultS11b", [_bad("pairS11", "lag 30h")])
    from fastapi import HTTPException
    try:
        _ack("pairS11")
        raise AssertionError("acked an ambiguous name")
    except HTTPException as e:
        assert e.status_code == 400
    _ack("pairS11", agent="homeS11b")
    sent.clear()
    _report_from("homeS11b", [_bad("pairS11", "lag 31h")])
    assert sent == []
    _report_from("vaultS11b", [_bad("pairS11", "lag 31h")])
    assert sent == ["pairS11: WARN"]
    with api.db() as conn:
        acked = {(r["agent"], r["name"]): r["acked"] for r in api.latest_status(conn) if r["name"] == "pairS11"}
    assert acked == {("homeS11b", "pairS11"): True, ("vaultS11b", "pairS11"): False}
    assert api.unack_target("pairS11", agent="homeS11b")["removed"] == 1


def test_an_ack_stored_before_the_upgrade_still_holds(monkeypatch):
    sent = []
    monkeypatch.setattr(api, "dispatch_alert", lambda sev, title, *a, **k: sent.append(title))
    _report_from("homeS11c", [_bad("oldackS11", "lag 25h")])
    with api.db() as conn:   # the pre-0.54 form: bare name, one '#' per number
        conn.execute("INSERT INTO acks(target,sig,ts) VALUES('oldackS11','WARN|lag #h',?)", (int(time.time()),))
        conn.commit()
    sent.clear()
    _report_from("homeS11c", [_bad("oldackS11", "lag 26h")])
    assert sent == []


# ---- detached removable: fall back to the server's confirmed link stamp -----------------------
def _rem(name="seagate-T"):
    return {"name": name, "type": "removable", "severity": "OK",
            "detail_json": json.dumps({"removable": True, "attached": False,
                                       "reasons": ["detached · never backed up by cairn"]})}


def _latest_detail(name):
    with api.db() as c:
        r = c.execute("SELECT s.severity sev, s.detail_json d FROM status s JOIN targets t ON t.id=s.target_id "
                      "WHERE t.name=? ORDER BY s.ts DESC, s.id DESC LIMIT 1", (name,)).fetchone()
    return r["sev"], json.loads(r["d"])


def test_detached_removable_uses_link_stamp_when_state_file_missing(monkeypatch):
    sent = []
    monkeypatch.setattr(api, "dispatch_alert", lambda *a, **k: sent.append((a, k)))
    now = int(time.time())
    with api.db() as c:
        c.execute("INSERT INTO removable_links(agent,removable,dataset,dest_subpath,confirmed,last_backup_ts,updated_ts) "
                  "VALUES('acktest','seagate-T','ds','ds',1,?,?)", (now - 55 * 86400, now))
    _report([_rem()], now)
    sev, d = _latest_detail("seagate-T")
    assert sev == "WARN"
    assert d["reasons"][0] == "detached · last backup 55d ago"
    assert "over 45d" in d["reasons"][1]
    assert d["notify_hint"] == {"force_gotify": True, "cooldown": 7 * 86400}
    assert sent and sent[0][1].get("force_gotify") is True


def test_detached_removable_without_link_stays_never_backed_up():
    now = int(time.time())
    _report([_rem("seagate-none")], now)
    sev, d = _latest_detail("seagate-none")
    assert sev == "OK" and d["reasons"] == ["detached · never backed up by cairn"]


# ---- names: new ones with quotes or control characters are refused, stored ones keep working --------
BAD_NAMES = ["Mum's disk", 'a"b', "a`b", "a\nb", "a\x00b", "a\x7fb", "a\x85b", "a\u2028b"]


def _report_names(agent, *names, **kw):
    import asyncio
    return asyncio.run(api.report(_req("/api/v1/backup/report", "POST", {}, json.dumps(
        {"agent": agent, "statuses": [{"name": n, "type": "zfs-local", "severity": "OK", **kw}
                                      for n in names]}).encode())))


def _enabled(agent):
    with api.db() as conn:
        return {r["name"] for r in conn.execute("SELECT name FROM targets WHERE agent=? AND enabled=1", (agent,))}


def test_a_new_target_name_with_a_quote_or_control_character_is_refused(monkeypatch):
    sent = []
    monkeypatch.setattr(api, "dispatch_alert", lambda *a, **k: sent.append(a))
    res = _report_names("nm1", "good", "Photos (old) & more", *BAD_NAMES)
    assert res["ok"] and res["ingested"] == 2 and [x["name"] for x in res["refused"]] == BAD_NAMES
    assert _enabled("nm1") == {"good", "Photos (old) & more"}
    # not silent: one alert, a finding on the dashboard, and no all-clear while it lasts
    assert len(sent) == 1 and sent[0][0] == "WARN" and "Mum's disk" in sent[0][2]
    with api.db() as conn:
        found = [f for f in api.fleet_doctor(conn) if f["agent"] == "nm1" and "not monitored" in f["problem"]]
        assert len(found) == len(BAD_NAMES)
        assert any("Mum's disk" in p for p in api._all_clear(conn)["problems"])
    # renamed in targets.yaml: all of it goes away with the next report
    assert _report_names("nm1", "good")["refused"] == []
    with api.db() as conn:
        assert not [f for f in api.fleet_doctor(conn) if f["agent"] == "nm1" and "not monitored" in f["problem"]]


def test_a_stored_name_with_a_quote_keeps_reporting():
    with api.db() as conn:
        for n, on in (("Mum's disk", 1), ("Dad's disk", 0)):       # off = not reported for a while
            conn.execute("INSERT INTO targets(name,type,agent,enabled) VALUES(?,'zfs-local','nm2',?)", (n, on))
        conn.commit()
    assert _report_names("nm2", "Mum's disk", "Dad's disk")["refused"] == []
    assert _enabled("nm2") == {"Mum's disk", "Dad's disk"}
    # the same target moved to another agent is still a stored name
    assert _report_names("nm3", "Mum's disk")["refused"] == []


def test_a_number_as_a_name_still_works():
    assert _report_names("nm4", 2024)["refused"] == [] and _enabled("nm4") == {"2024"}


def test_a_link_refuses_shell_characters_in_a_new_dataset_name():
    from fastapi import HTTPException
    with api.db() as conn:
        conn.execute("INSERT INTO targets(name,type,agent,enabled) VALUES('usbN','removable','nm5',1)")
        conn.execute("INSERT INTO targets(name,type,agent,enabled) VALUES('Kid''s $tuff','zfs-local','nm5',1)")
        api._link_confirm(conn, "nm5", "usbN", "old$link", "cairn/old", 1)
        lid = conn.execute("INSERT INTO removable_links(agent,removable,dataset,dest_subpath,confirmed,updated_ts) "
                           "VALUES('nm5','usbN','$(id)','cairn/id',0,1) RETURNING id").fetchone()[0]
        conn.commit()
    for body in [{"id": lid}] + [{"removable": "usbN", "dataset": d, "dest_subpath": "cairn/x"} for d in
                                 ("$(id)", "`id`", 'a"b', "a'b", "a;b", "a|b", "a&b", "a<b", "a>b", "a\\b", "a\nb")]:
        try:
            _post_link(body)
            raise AssertionError(f"accepted {body}")
        except HTTPException as e:
            assert e.status_code == 400, body
    # already stored, as a target or as a confirmed link: still fine
    assert _post_link({"removable": "usbN", "dataset": "Kid's $tuff", "dest_subpath": "cairn/kid"})["ok"]
    assert _post_link({"removable": "usbN", "dataset": "old$link", "dest_subpath": "cairn/old"})["ok"]
    with api.db() as conn:
        api._link_suggest(conn, "nm5", "usbN", [{"dataset": "$(id)", "subpath": "a"}, {"dataset": "fine", "subpath": "b"},
                                                {"dataset": "Kid's $tuff", "subpath": "c"}], 5)
        assert {L["dataset"] for L in api._links_for(conn, removable="usbN")} == {"fine", "Kid's $tuff", "old$link"}


def test_scorecard_counts_each_fresh_drive_in_rotation_as_a_copy():
    now = int(time.time())
    _seed_repl("PicsR", "mcz/mclife/PicsR", "vault/PicsR")
    with api.db() as conn:
        for d in ("rotA", "rotB"):
            api._link_confirm(conn, "local", d, "PicsR", "PicsR", now)
        conn.execute("UPDATE removable_links SET last_backup_ts=? WHERE dataset='PicsR'", (now,))
        conn.commit()
    card = {c["name"]: c for c in api.scorecard()["cards"]}["PicsR"]
    assert card["copies"] == 4 and card["media"] == 4 and card["removable_drives"] == 2
    with api.db() as conn:      # one goes stale: only the fresh drive counts
        conn.execute("UPDATE removable_links SET last_backup_ts=? WHERE removable='rotB'",
                     (now - (api.REMOVABLE_STALE_D + 5) * api.DAY,))
        conn.commit()
    card = {c["name"]: c for c in api.scorecard()["cards"]}["PicsR"]
    assert card["copies"] == 3 and card["removable_drives"] == 1
