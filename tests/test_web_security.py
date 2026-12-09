"""The 2026-12-08 site review's web findings: the cookie over https only, HSTS and the http redirect
(S3), security headers (S9), and the sign-in fixes that follow. Runs the real app through TestClient."""
import os
import sys
import tempfile

os.environ.setdefault("CAIRN_DB", os.path.join(tempfile.mkdtemp(), "cairn-test.db"))
os.environ.setdefault("CAIRN_ADMIN_TOKEN", "test-admin-token")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "phase1"))
import api  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

PW = "a long enough test password 7"


def _user(name, role="viewer"):
    api._seed_tokens()
    with api.db() as c:
        c.execute("INSERT OR REPLACE INTO users(username,pass_hash,role,created_ts,active) VALUES(?,?,?,0,1)",
                  (name, api._pw_hash(PW), role))
        c.commit()


def _web():
    # the app behind the proxy: the connection itself is plain http
    return TestClient(api.app, base_url="http://cairn.test", follow_redirects=False)


# ---- S3: Secure cookie, HSTS, http -> https ------------------------------------------------------
def test_cookie_is_secure_when_the_browser_used_https_through_the_proxy():
    _user("s3user")
    r = _web().post("/login", data={"username": "s3user", "password": PW},
                    headers={"cf-visitor": '{"scheme":"https"}', "x-forwarded-proto": "http"})
    assert r.status_code == 302 and r.headers["location"] == "/"
    cookie = r.headers["set-cookie"].lower()
    assert "secure" in cookie and "httponly" in cookie


def test_cookie_follows_x_forwarded_proto_without_cloudflare():
    _user("s3user2")
    r = _web().post("/login", data={"username": "s3user2", "password": PW},
                    headers={"x-forwarded-proto": "https"})
    assert "secure" in r.headers["set-cookie"].lower()


def test_plain_lan_http_still_signs_in_without_secure():
    _user("s3lan")
    r = _web().post("/login", data={"username": "s3lan", "password": PW})
    assert r.status_code == 302 and "secure" not in r.headers["set-cookie"].lower()


def test_browser_on_http_through_cloudflare_is_sent_to_https():
    r = _web().get("/login?bad=1", headers={"cf-visitor": '{"scheme":"http"}', "accept": "text/html",
                                            "host": "cairn.mclife.example"})
    assert r.status_code == 301
    assert r.headers["location"] == "https://cairn.mclife.example/login?bad=1"


def test_agent_call_on_http_is_not_redirected():
    r = _web().get("/api/v1/identify", headers={"cf-visitor": '{"scheme":"http"}'})
    assert r.status_code == 200


def test_hsts_only_over_https():
    w = _web()
    assert w.get("/login", headers={"cf-visitor": '{"scheme":"https"}'}).headers[
        "strict-transport-security"] == api.HSTS
    assert "strict-transport-security" not in w.get("/login").headers


# ---- S9: security headers ------------------------------------------------------------------------
def test_every_response_carries_the_security_headers():
    w = _web()
    for r in (w.get("/login"), w.get("/api/v1/identify"), w.get("/")):
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["x-frame-options"] == "DENY"
        assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
        assert r.headers["referrer-policy"] == "same-origin"


# ---- S5: password guessing is slowed, the hash runs off the event loop ---------------------------
def _try(w, user, pw, ip="198.51.100.7"):
    r = w.post("/login", data={"username": user, "password": pw}, headers={"cf-connecting-ip": ip})
    return r.headers["location"]


def test_repeated_wrong_passwords_lock_the_username_then_refuse_without_hashing(monkeypatch):
    _user("s5user")
    w = _web()
    for _ in range(api.LOGIN_FREE_USER):
        assert _try(w, "s5user", "wrong") == "/login?bad=1"
    calls = []
    real = api._pw_verify
    monkeypatch.setattr(api, "_pw_verify", lambda *a: calls.append(1) or real(*a))
    assert _try(w, "s5user", PW, ip="203.0.113.9") == "/login?bad=2"   # even the right password waits
    assert calls == []                                                   # and no hash was spent on it
    assert "too many sign-in attempts" in w.get("/login?bad=2").text


def test_lockout_lifts_after_the_wait(monkeypatch):
    _user("s5wait")
    w = _web()
    for _ in range(api.LOGIN_FREE_USER):
        _try(w, "s5wait", "wrong")
    later = api.time.time() + api.LOGIN_MAX_WAIT + 1
    monkeypatch.setattr(api.time, "time", lambda: later)
    assert _try(w, "s5wait", PW) == "/"


def test_one_address_spraying_usernames_is_throttled():
    w = _web()
    for i in range(api.LOGIN_FREE_IP):
        assert _try(w, f"nobody{i}", "x", ip="192.0.2.50") == "/login?bad=1"
    assert _try(w, "nobody-next", "x", ip="192.0.2.50") == "/login?bad=2"
    assert _try(w, "nobody-next", "x", ip="192.0.2.51") == "/login?bad=1"   # another address is not


def test_unknown_username_still_runs_a_hash(monkeypatch):
    calls = []
    real = api._pw_verify
    monkeypatch.setattr(api, "_pw_verify", lambda *a: calls.append(1) or real(*a))
    assert api._verify_user("no-such-user-s5", "guess") is None
    assert calls == [1]


def test_password_check_runs_in_a_worker_thread(monkeypatch):
    import asyncio
    _user("s5thread")
    seen = []
    real = api._verify_user

    def on_loop():
        try:
            asyncio.get_running_loop()
            return True
        except RuntimeError:
            return False
    monkeypatch.setattr(api, "_verify_user", lambda *a: seen.append(on_loop()) or real(*a))
    assert _try(_web(), "s5thread", PW) == "/"
    assert seen == [False]          # no event loop in this thread: the hash did not block the server


# ---- S8: sign out ends the session on the server -------------------------------------------------
def test_sign_out_deletes_the_session_row():
    _user("s8user")
    w = _web()
    r = w.post("/login", data={"username": "s8user", "password": PW})
    tok = r.cookies.get("bm_token") or r.headers["set-cookie"].split("bm_token=")[1].split(";")[0].strip('"')
    assert api._lookup_role(tok) == "viewer"
    w.cookies.set("bm_token", tok); w.post("/logout")
    assert api._lookup_role(tok) is None


def test_sign_out_after_a_token_sign_in_leaves_the_token_alone():
    api._seed_tokens()
    w = _web()
    w.cookies.set("bm_token", "test-admin-token"); w.post("/logout")
    assert api._lookup_role("test-admin-token") == "admin"


# ---- S12: the audit name comes from the token, not the request body ------------------------------
def test_requested_by_cannot_be_forged():
    import json
    api._seed_tokens()
    with api.db() as c:
        tid = c.execute("INSERT INTO targets(name,type,source,agent,enabled) "
                        "VALUES('s12pool','zfs-local','tank/s12',?,1) RETURNING id", ("s12agent",)).fetchone()[0]
        c.execute("INSERT OR REPLACE INTO agents(name,can_execute,last_report_ts) VALUES('s12agent',1,1)")
        c.commit()
    r = _web().post("/api/v1/backup/actions", headers={"x-backup-token": "test-admin-token"},
                    content=json.dumps({"target": "s12pool", "action": "snapshot",
                                        "requested_by": "ui:someone-else"}))
    assert r.status_code == 200, r.text
    with api.db() as c:
        who = c.execute("SELECT requested_by FROM intents WHERE target_id=? ORDER BY id DESC", (tid,)).fetchone()[0]
    assert who == "ui:bootstrap-admin"


# ---- S13: the legacy /login?token= form has an end date ------------------------------------------
def test_legacy_query_token_login_works_until_its_end_date(monkeypatch):
    api._seed_tokens()
    w = _web()
    monkeypatch.setattr(api, "LEGACY_TOKEN_LOGIN_UNTIL", api.time.time() + 3600)
    r = w.get("/login?token=test-admin-token")
    assert r.status_code == 302 and "bm_token=" in r.headers["set-cookie"]
    monkeypatch.setattr(api, "LEGACY_TOKEN_LOGIN_UNTIL", api.time.time() - 1)
    r = w.get("/login?token=test-admin-token")
    assert r.status_code == 200 and "set-cookie" not in r.headers
    assert "this link no longer works" in r.text
