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
