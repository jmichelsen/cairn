#!/usr/bin/env python3
"""cairn Phase 1 API (read-only status + derived views) with Phase-3 stubs.

Serves the aggregated status the collector writes, the Tier-1 derived views
(single health badge, 3-2-1 scorecard, coverage-gap, timeline), a minimal HTML
dashboard, and the token-authed vault endpoints (report + intent poll/result).

Run:  uvicorn api:app --host 127.0.0.1 --port 8929
Env:  CAIRN_DB, CAIRN_API_TOKEN (vault/agent bearer token; hash-at-rest is a deploy hardening)
"""
import gzip, hashlib, hmac, json, os, re, sqlite3, time
import html as _html
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

HERE = Path(__file__).resolve().parent
DB = os.environ.get("CAIRN_DB", "/var/lib/cairn/cairn.db")

def _read_version():
    """Release version, from the repo-root VERSION file (shared by API + agent) or CAIRN_VERSION."""
    try:
        return os.environ.get("CAIRN_VERSION") or (HERE.parent / "VERSION").read_text().strip() or "0.0.0"
    except Exception:
        return "0.0.0"
CAIRN_VERSION = _read_version()
import sys as _sys
_sys.path.insert(0, str(HERE))
import collector as _cmd   # PURE build_command, for action PREVIEWS only; the API never executes it
import notify_selftest      # dead-man's-switch: verify the alert DELIVERY path + push to uptime-kuma
import applog               # the debug log (vendored; activity.py holds cairn's rules)
import applog.asgi
import activity
import churn                # quiet-change alarm: is a dataset changing far more or less than usual
import allclear             # the weekly all-clear: is everything fine, and why not
import runway               # how many days until a pool is full
import upgrade              # a copy of the database before a new version touches it
import wayback              # the way-back sheet: a printable page that says how to restore
DAY = 86400
DB_BACKUP_DIR = os.environ.get("CAIRN_DB_BACKUP_DIR") or os.path.join(os.path.dirname(DB) or ".", "backups")
try:
    UPGRADE_SNAPSHOT_KEEP = max(0, int(os.environ.get("CAIRN_UPGRADE_SNAPSHOT_KEEP") or 2))   # 0 = off
except ValueError:
    UPGRADE_SNAPSHOT_KEEP = 2

from contextlib import asynccontextmanager

@asynccontextmanager
async def _lifespan(app):
    _start_heartbeat_task()   # defined below; the notify self-test loop (no-op unless configured)
    _start_digest_task()      # once-daily email-digest flush (no-op unless CAIRN_DIGEST_HOUR set)
    _start_db_backup_task()   # nightly consistent SQLite copy for file-level backups (borg etc.)
    _start_churn_task()       # quiet-change alarm (no-op unless CAIRN_CHURN_ALARM=on)
    _start_all_clear_task()   # weekly all-clear message (no-op unless CAIRN_ALL_CLEAR is set)
    _start_agent_watch_task() # silent agents, also when nothing at all reports
    yield

app = FastAPI(title="Cairn", version="1.0", lifespan=_lifespan)


SEV_ORDER = {"CRIT": 0, "WARN": 1, "UNKNOWN": 2, "OK": 3}
SEVCLS = {"CRIT": "crit", "WARN": "warn", "UNKNOWN": "unk", "OK": "ok"}  # severity -> css class

# ---------------- zero-trust auth: every request needs a token; HASH-AT-REST ----------------
# Only sha256(token) is ever stored (auth_tokens table). Two roles: admin (dashboard/views/
# actions) and agent (report/poll/result only). Per-agent tokens are individual rows, so one can
# be revoked without touching the others. Bootstrap: CAIRN_ADMIN_TOKEN (plaintext env) is hashed
# into the store at startup; mint per-agent tokens via POST /tokens or the cairn-token CLI.
import hashlib as _hashlib, secrets as _secrets
AGENT_PATHS = ("/api/v1/backup/report", "/api/v1/backup/intents",
               "/api/v1/backup/agent/")  # agent-only: report, intents/{id}/result, recovery walk push/due
ADMIN_ONLY_PATHS = ("/api/v1/backup/tokens", "/api/v1/backup/pair", "/pair",
                    "/api/v1/backup/log", "/log",   # the debug log shows every account's actions
                    "/way-back",   # hosts, drive folders and restore commands
                    "/api/v1/backup/recovery-manifest")   # deleted-file and version lists: file names
EVENT_PATHS = ("/api/v1/backup/events",)   # crash reports and failed requests: any signed-in client  # sensitive even on GET - never for a viewer
# A dedicated, single-purpose secret CI uses to push pipeline status to /api/v1/ci/status. Scoped to
# ONLY that route (compared in-handler), so it can set a badge but do nothing else - safe to hand to
# GitLab CI variables. Unset => the push route is closed (badges still render "unknown").
CI_TOKEN = os.environ.get("CAIRN_CI_TOKEN", "")
# Which badge names may be served over the PUBLIC (unauthenticated) /badge/*.svg route. Only the
# public GitHub repo's own CI ('tests') belongs here. cairn-deploy is an internal-only pipeline and
# must never be reachable publicly - its status is pushed to the store and shown on the AUTHED
# dashboard (inlined), but a public /badge/deploy.svg 404s so it can't leak even by a guessed URL.
CI_PUBLIC_BADGES = {x.strip() for x in os.environ.get("CAIRN_PUBLIC_BADGES", "tests").split(",") if x.strip()}
ACCESS_TTL = int(os.environ.get("CAIRN_ACCESS_TTL", str(24 * 3600)))  # access-token lifetime (s)
SESSION_TTL = int(os.environ.get("CAIRN_SESSION_TTL", str(7 * 24 * 3600)))  # password-login session (s)

def _hash(token):
    return _hashlib.sha256(token.encode()).hexdigest()

# Password hashing for named accounts (users table). Stdlib PBKDF2-SHA256, hash-at-rest like tokens.
def _pw_hash(pw, salt=None, iters=200_000):
    salt = salt or _secrets.token_bytes(16)
    dk = _hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, iters)
    return f"pbkdf2_sha256${iters}${salt.hex()}${dk.hex()}"

def _pw_verify(pw, stored):
    try:
        _algo, iters, salt_hex, hash_hex = stored.split("$")
        dk = _hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt_hex), int(iters))
        return _secrets.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False

_PW_DUMMY = _pw_hash("not a real password")   # hashed for an unknown user, so it costs the same time

def _verify_user(username, password):
    """Return the account's role if username+password check out (and the account is active), else None.
    An unknown username still runs one hash, so the time taken does not tell names apart."""
    if not username or not password:
        return None
    with db() as c:
        r = c.execute("SELECT pass_hash,role FROM users WHERE username=? AND active=1",
                      (username,)).fetchone()
    ok = _pw_verify(password, r["pass_hash"] if r else _PW_DUMMY)
    return r["role"] if (r and ok) else None

# Password guessing backoff (in memory: a restart forgets it, which only ever errs toward letting a
# real user in). Failures within LOGIN_WINDOW are counted per username and per client address; past
# the free tries each further failure doubles the wait, capped at LOGIN_MAX_WAIT.
LOGIN_WINDOW = 15 * 60
LOGIN_FREE_USER, LOGIN_FREE_IP = 5, 20
LOGIN_MAX_WAIT = 15 * 60
_login_fails = {}   # key -> [count, first_ts, last_ts]

def _client_ip(request):
    return (request.headers.get("cf-connecting-ip") or request.headers.get("x-real-ip")
            or (request.client.host if request.client else "") or "?").strip()

def _login_keys(request, username):
    keys = [("ip", _client_ip(request), LOGIN_FREE_IP)]
    if username:
        keys.append(("user", username.lower(), LOGIN_FREE_USER))
    return keys

def _login_wait(keys, now=None):
    """Seconds this sign-in must still wait (0 = go ahead)."""
    now = now or time.time()
    wait = 0
    for kind, val, free in keys:
        f = _login_fails.get((kind, val))
        if not f:
            continue
        if now - f[1] > LOGIN_WINDOW and now - f[2] > LOGIN_MAX_WAIT:
            _login_fails.pop((kind, val), None)
            continue
        if f[0] >= free:
            wait = max(wait, f[2] + min(LOGIN_MAX_WAIT, 2 ** (f[0] - free + 1)) - now)
    return max(0, wait)

def _login_failed(keys, now=None):
    now = now or time.time()
    if len(_login_fails) > 10000:   # bound the memory a spray of addresses can take
        _login_fails.clear()
    for kind, val, _free in keys:
        f = _login_fails.get((kind, val))
        if not f or (now - f[1] > LOGIN_WINDOW and now - f[2] > LOGIN_MAX_WAIT):
            _login_fails[(kind, val)] = [1, now, now]
        else:
            f[0] += 1; f[2] = now

def _login_ok(keys):
    for kind, val, _free in keys:
        if kind == "user":
            _login_fails.pop((kind, val), None)

def _mint_session(role, username):
    """Issue a short-lived session token for a password login (its role copied from the account),
    so the cookie carries a real token and nobody pastes a raw admin secret. Prunes expired sessions."""
    tok = _secrets.token_hex(32); now = int(time.time())
    applog.secret(tok)
    with db() as c:
        c.execute("DELETE FROM auth_tokens WHERE kind='session' AND expires_ts < ?", (now,))
        # parent = the owning username, so cairn-user can revoke this account's sessions on change.
        c.execute("INSERT INTO auth_tokens(hash,role,kind,label,parent,created_ts,expires_ts,active) "
                  "VALUES(?,?,?,?,?,?,?,1)",
                  (_hash(tok), role, "session", f"session:{username}:{tok[:8]}", username, now, now + SESSION_TTL))
        c.commit()
    return tok

def _seed_tokens():
    """Seed the store from env (hash-at-rest). Idempotent. Plaintext env is only a bootstrap
    secret - it is hashed, never stored raw.

    The env is the source of truth for these rows: when a value changes (a rotation), the row
    under that label is replaced, so the OLD secret stops working at the next start. (label is
    UNIQUE, so a plain INSERT OR IGNORE kept the old row and silently ignored the new value.)
    An env agent token removed from CAIRN_AGENT_TOKENS is deactivated the same way. A row an
    admin revoked keeps its revocation while the env value is unchanged."""
    now = int(time.time())
    seeds = []
    # Only CAIRN_ADMIN_TOKEN seeds an admin. CAIRN_API_TOKEN is the agent's token in cairn.env, so
    # falling back to it made that agent token an admin on an API started without the admin var.
    adm = os.environ.get("CAIRN_ADMIN_TOKEN")
    if not adm and os.environ.get("CAIRN_API_TOKEN"):
        print("[auth] CAIRN_API_TOKEN is no longer used as the admin token; set CAIRN_ADMIN_TOKEN",
              flush=True)
    if adm:
        seeds.append((_hash(adm), "admin", "bootstrap-admin", None))
    # CAIRN_AGENT_TOKENS entries are `agentname:token` (bound: that token can only act as that agent,
    # like an enrolled one) or a bare `token` (unbound: it can act as any agent; kept for old configs).
    unbound = 0
    for i, t in enumerate(x.strip() for x in os.environ.get("CAIRN_AGENT_TOKENS", "").split(",") if x.strip()):
        name, _sep, tok = t.rpartition(":")
        name = name.strip() or None
        unbound += name is None
        seeds.append((_hash(tok.strip()), "agent", f"env-agent-{i}", name))
    if unbound:
        print(f"[auth] {unbound} CAIRN_AGENT_TOKENS entr{'y is' if unbound == 1 else 'ies are'} not bound to an "
              "agent and can report as any agent; write them as agentname:token, or enroll the agents",
              flush=True)
    with db() as c:
        for h, role, label, parent in seeds:
            kind = "admin" if role == "admin" else "access"   # env agent tokens are static access
            old = c.execute("SELECT hash FROM auth_tokens WHERE label=?", (label,)).fetchone()
            if old and old[0] != h:
                c.execute("DELETE FROM auth_tokens WHERE label=?", (label,))
                print(f"[auth] env token {label} changed: the previous secret is revoked", flush=True)
            c.execute("INSERT OR IGNORE INTO auth_tokens(hash,role,kind,label,parent,created_ts,active) "
                      "VALUES(?,?,?,?,?,?,1)", (h, role, kind, label, parent, now))
            if role == "agent":   # the binding follows the env, like the secret does
                c.execute("UPDATE auth_tokens SET parent=? WHERE label=?", (parent, label))
        keep = [lbl for _, _, lbl, _ in seeds if lbl.startswith("env-agent-")]
        c.execute("UPDATE auth_tokens SET active=0 WHERE label LIKE 'env-agent-%' AND active=1"
                  + (f" AND label NOT IN ({','.join('?' * len(keep))})" if keep else ""), keep)
        c.commit()
        return c.execute("SELECT COUNT(*) FROM auth_tokens WHERE role='admin' AND active=1").fetchone()[0]

def _extract_token(request):
    t = request.headers.get("x-backup-token")
    if t:
        return t
    auth = request.headers.get("authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:]
    return request.cookies.get("bm_token", "")

def _lookup_role(token):
    """Return the role (admin|viewer|agent) for a presented token, or None. Every kind except
    'enroll' authenticates a request (enroll secrets are used only at /enroll); any token with an
    expires_ts (access/session) must be unexpired."""
    if not token:
        return None
    now = int(time.time())
    h = _hash(token)
    with db() as c:
        r = c.execute("SELECT role,kind,expires_ts FROM auth_tokens WHERE hash=? AND active=1",
                      (h,)).fetchone()
        if not r or r["kind"] == "enroll":
            return None
        if r["expires_ts"] and r["expires_ts"] < now:
            return None
    # Bookkeeping, not an action: on an untraced connection, so a dashboard poll stays a read in the debug log
    # (otherwise every authenticated request would be logged as a change).
    with sqlite3.connect(DB) as plain:
        plain.execute("UPDATE auth_tokens SET last_used_ts=? WHERE hash=?", (now, h))
    return r["role"]

def _agent_binding(token):
    """The agent name an enrolled agent token is bound to (its enroll label, kept in `parent`), or None
    for an unbound token: the static CAIRN_AGENT_TOKENS ones, admin, viewer."""
    if not token:
        return None
    with db() as c:
        r = c.execute("SELECT role,kind,parent FROM auth_tokens WHERE hash=? AND active=1",
                      (_hash(token),)).fetchone()
    return r["parent"] if r and r["role"] == "agent" and r["kind"] == "access" and r["parent"] else None

def _own(request, name):
    """403 unless the request's token may act as agent `name` (a bound token only as its own agent)."""
    bound = getattr(request.state, "agent_bound", None)
    if bound and name != bound:
        raise HTTPException(403, f"this token belongs to agent '{bound}'")

def _target_by_name(conn, name, agent=None, cols="id"):
    """The target row for `name`, scoped to `agent` when one is given (targets are unique per (agent,
    name); a replication pair shares its name). Without an agent, the old name-only pick."""
    if agent:
        return conn.execute(f"SELECT {cols} FROM targets WHERE name=? AND agent=?", (name, agent)).fetchone()
    return conn.execute(f"SELECT {cols} FROM targets WHERE name=? ORDER BY (agent IS NULL), id LIMIT 1",
                        (name,)).fetchone()

def _whoami(request):
    """The signed-in identity for audit trails: the username for a password session (stored in the
    session token's `parent`), else the token's label (e.g. 'bootstrap-admin'). None if unknown."""
    tok = _extract_token(request)
    if not tok:
        return None
    with db() as c:
        r = c.execute("SELECT kind,label,parent FROM auth_tokens WHERE hash=?", (_hash(tok),)).fetchone()
    if not r:
        return None
    return (r["parent"] if r["kind"] == "session" and r["parent"] else r["label"]) or None

@app.middleware("http")
async def auth_gate(request: Request, call_next):
    """Three-axis gate. Agent paths: admin or agent. Token-admin paths (sensitive even on GET):
    admin only. Any other GET: admin or viewer (read-only humans). Any other mutating method:
    admin only. The resolved role is stashed on request.state.role for the dashboard to render
    read-only. 401 = not signed in (HTML GET redirects to /login); 403 = signed in but read-only."""
    p = request.url.path
    if p in ("/login", "/logout", "/favicon.ico", "/favicon.svg", "/api/v1/identify", "/privacy",
             "/api/v1/backup/enroll", "/api/v1/ci/status") \
            or p.startswith("/badge/"):
        # /enroll and /ci/status self-authenticate on their own shared secret (enrollment secret /
        # CAIRN_CI_TOKEN). /badge/*.svg is intentionally PUBLIC and unauthenticated - it is the one
        # route GitHub's image proxy fetches anonymously so the private GitLab pipeline status can be
        # surfaced on the public README (it exposes only a name + pass/fail).
        return await call_next(request)
    if not HAS_ADMIN:
        return JSONResponse({"detail": "no admin token configured - set CAIRN_ADMIN_TOKEN and restart"},
                            status_code=503)
    role = _lookup_role(_extract_token(request))
    request.state.role = role
    if p.startswith(EVENT_PATHS):
        ok = role in ("admin", "viewer", "agent")
    elif p.startswith(AGENT_PATHS):
        ok = role in ("admin", "agent")
        bound = _agent_binding(_extract_token(request)) if role == "agent" else None
        request.state.agent_bound = bound
        claimed = request.query_params.get("agent") or request.query_params.get("name")
        if ok and bound and claimed and claimed != bound:
            return JSONResponse({"detail": f"this token belongs to agent '{bound}'"}, status_code=403)
    elif p.startswith(ADMIN_ONLY_PATHS):
        ok = role == "admin"
    elif request.method in ("GET", "HEAD"):
        ok = role in ("admin", "viewer")
    else:
        ok = role == "admin"
    if ok:
        return await call_next(request)
    wants_html = "text/html" in request.headers.get("accept", "")
    if role is None and request.method == "GET" and wants_html and not p.startswith(AGENT_PATHS):
        return RedirectResponse("/login", status_code=302)
    return JSONResponse({"detail": "unauthorized" if role is None else "forbidden (read-only account)"},
                        status_code=401 if role is None else 403)

def _edge_scheme(request):
    """The scheme the browser used, as Cloudflare saw it (CF-Visitor), else the proxy's
    X-Forwarded-Proto, else the connection's own. Behind the proxy the connection is always http, so
    the cookie's Secure flag and HSTS must come from the headers. A client can forge these, but only
    to make its own cookie stricter or to be redirected to https, so trusting them is safe."""
    v = request.headers.get("cf-visitor", "")
    if v:
        try:
            sch = (json.loads(v) or {}).get("scheme")
            if sch in ("http", "https"):
                return sch
        except (ValueError, TypeError, AttributeError):
            pass
    fp = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return fp if fp in ("http", "https") else request.url.scheme

HSTS = "max-age=15552000"   # 180 days, this host only (no includeSubDomains: other hosts aren't ours to pin)
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",                       # action buttons must not be framed (clickjacking)
    "Content-Security-Policy": "frame-ancestors 'none'",
    "Referrer-Policy": "same-origin",
}

@app.middleware("http")
async def https_and_headers(request: Request, call_next):
    """A browser that reached the site over plain http through Cloudflare is sent to https before
    anything is served, so a cookie is never set (or a password typed) over http. Only browser page
    loads are redirected: an agent or script on http keeps working. Every response gets the security
    headers, and HSTS when it went out over https."""
    edge_http = '"scheme":"http"' in request.headers.get("cf-visitor", "").replace(" ", "")
    if edge_http and request.method in ("GET", "HEAD") and "text/html" in request.headers.get("accept", ""):
        host = request.headers.get("host", "")
        if host and re.fullmatch(r"[A-Za-z0-9.-]+(:\d+)?", host):
            q = ("?" + request.url.query) if request.url.query else ""
            return RedirectResponse(f"https://{host}{request.url.path}{q}", status_code=301)
    resp = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        resp.headers.setdefault(k, v)
    if _edge_scheme(request) == "https":
        resp.headers.setdefault("Strict-Transport-Security", HSTS)
    return resp

LOGIN_HTML = """<!doctype html><meta charset=utf-8><title>Cairn login</title>
<link rel=icon href=/favicon.svg type=image/svg+xml><link rel=icon href=/favicon.ico sizes=any>
<style>:root{color-scheme:light dark}
body{font:15px system-ui,sans-serif;display:grid;place-items:center;height:90vh;margin:0}
form{display:grid;gap:.6rem;width:280px} input,button{padding:.5rem;font-size:1rem}
h2{margin:0 0 .2rem} details{font-size:.9rem;color:GrayText} details input{margin-top:.5rem;width:100%;box-sizing:border-box}
button{cursor:pointer}</style>
<form method=post action=/login><h2>Cairn</h2>
<input name=username placeholder=username autocomplete=username autofocus>
<input type=password name=password placeholder=password autocomplete=current-password>
<button>Sign in</button>{err}
<details><summary>Sign in with a token</summary>
<input type=password name=token placeholder="access / read-only share token"></details></form>
<script>
// Share links carry the token in the fragment (/login#token=...), which browsers never send to the server,
// so it stays out of every access log. Hand it to the normal POST sign-in and wipe it from the address bar.
(function () {
  var m = location.hash.match(/^#token=([^&]+)/);
  if (!m) return;
  history.replaceState(null, "", location.pathname);
  var f = document.querySelector("form");
  f.username.value = ""; f.password.value = ""; f.token.value = decodeURIComponent(m[1]);
  f.submit();
})();
</script>"""

def _login_page(bad):
    msg = ("too many sign-in attempts: wait a few minutes and try again" if bad == 2
           else "this link no longer works: ask for a new one" if bad == 3
           else "invalid credentials" if bad else "")
    return HTMLResponse(LOGIN_HTML.replace(
        "{err}", f"<p style='color:#c0392b;margin:.2rem 0'>{msg}</p>" if msg else ""))

def _sign_in_cookie(cookie_tok, max_age, scheme):
    r = RedirectResponse("/", status_code=302)
    r.set_cookie("bm_token", cookie_tok, httponly=True, samesite="strict",
                 secure=scheme == "https", max_age=max_age)
    return r

# The app icon: the same four-stone cairn as the Android launcher icon (same art, same colours, on
# the app's dark ground), drawn on a tile so it reads on light and dark browser tabs. Browsers that honour <link rel=icon> get the SVG; anything that blindly requests
# /favicon.ico (the login page, bookmarks, older clients) gets the same art rendered at 16/32/48px.
# Both are whitelisted in the auth middleware above so they serve pre-login too.
import base64 as _b64
_FAVICON_SVG = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="5" fill="#0d1320"/><ellipse cx="12" cy="19" rx="8" ry="2.6" fill="#3a4a68"/><ellipse cx="12" cy="14.6" rx="6.1" ry="2.2" fill="#5a708f"/><ellipse cx="12" cy="10.6" rx="4.3" ry="1.9" fill="#8fa6c4"/><ellipse cx="12" cy="7.1" rx="2.6" ry="1.5" fill="#cdd9ec"/></svg>')
_FAVICON = _b64.b64decode(
    "AAABAAMAEBAAAAAAIACMAgAANgAAACAgAAAAACAA0gUAAMICAAAwMAAAAAAgAGUHAACUCAAAiVBORw0KGgoAAAANSUhEUgAA"
    "ABAAAAAQCAYAAAAf8/9hAAACU0lEQVR4nHWSv2tTcRTFP/d+34t9TdLWptUionHSTUQRHARxcO3q5H+gOBSpuOgsgvgXuKgg"
    "Io5OLoogEi0ttYjUX2jBqNEmTfJe8t73OiRpa8Tv8uUO59xzzj0CkJ8sX1BhHpgBhP8/6/9V8DcaPz9fl/xk+bxTuWUGYLad"
    "QFUB8N4P8Qgi4M1flkKp/ENgss+um6vMiOMYzBiJIkT+EjZY1w4ESpu028CqytFjxxFVVpaXyLIMVcV6UgVAhFHd5gsA5xxx"
    "u835i3Pce/CIu/cfMjd/hSRJhlUAWDAcmpmRpl0WFl6ztLyCqPCqUiHtJFgUDROIFEtl25qEbrfLmdmzHDlxijDMISJ0OglL"
    "L5/x+OEdXBAMbAAQDFN6nzE6mmd6ehfeewxwOk6+UMT7DDcE2ZpEeuB8kdeVF6SEzOzdB0B17QtLledE+SKduI2obsF6FgTM"
    "48Icp2fPMTm9h+ZGnSxL+8EGjBaKrNe+8+TRbTpJ3CMxGygwEKGbxKy+qeAPeaLCGGGY6wfrqVXX+Ph2kSRuoer6netZMEDM"
    "jPx4iWajxZcP78kXJ1C31cRWY52NeoPC+BTNem1wUpOxqQOWpSmFiSkOHj6JiJJ2E7Is29yCCM45giCHifBu8Sn1WhUXBATe"
    "7Lc6N560Glb9uqpjO3cT5kYIczv+uU7c3mC99o12s27Sa2UixVJ5TkSve5/hfUZuR8RIVCDMRWjQi8hnKd0kJmlv0ElaiDpU"
    "Hd77qwJQKO2fF9FLAhPee8xnsr0sg5KJqqk6M6zhM7vZ/PXp2h8cBBQtQH+SEQAAAABJRU5ErkJggolQTkcNChoKAAAADUlI"
    "RFIAAAAgAAAAIAgGAAAAc3p69AAABZlJREFUeJy9l89vXFcVxz/n3vfmzcSemdjGdmnSxHbakqQVEQ2/2gbRpq1UlXYREAtW"
    "/AFEiA1IEUIViLJgDRIsWMICocKiolVbaNVASKERpUnbuCJpHUfND9vT2OPxzLz37j0s3pvx1D9ij5RyFjPz7tx3z/d87/ec"
    "c68AQmY6OLrnQZz5jsDDiI6BGG6JqQILIK95db9q1GZfyv8QyT90YHjyBKLfF5GhbP4nYCIoWhflF3dPfPD0mTMkAjA4vPeE"
    "GPMzFEA9cIsiX2fZ2saAup/X52dOSHl03wP49HmQcj7BfkLOO+YAAXWIft3g3XERUwH0/+Ccrg8xIV6+J+XhPVcQM86qGLc0"
    "EUHk49NVFe1PO4rSChAZ69e5c45Wq4V63x2LikWCIOgHhCCUgn5STUSI4zaVyk4eeuQxJqemEDFcnpnh9OlT1BbmiaKoLyaC"
    "fpwnScKevZP88OmfcN/hL2CsRRC8d7x97izP/PhHTJ9/ty8QfUXfbrW4/4EjPHz0KO12m8byMo3GMs1mkweP3M9DRx8lTZJ1"
    "+rglAACKpRL/OHWSl158ERGhUAgJwgBrDa+9epJX//oyhSjqZ0mkPDKxLa5UlTSJsUHIXfvv4fEnj7H/4L2IEf773jQvPPcn"
    "zp99kyRpEwQhYrYX27YAqCpiDPd9+at86SuPsvNTY4gYrM0k5H2Kes/SRzXeOPUK//rby9lWbAPEliLMxBdz9Ilv8LVvfhv1"
    "HuccsJr3IgVAGCxXObbvLio7h3j+2d9uq6ptCUBVQWF0fBeFKKK+eCPrXmt4EwHnICrtYOy2XduuLFunoQg2CPjLn/9AoRhx"
    "9z2HKBQiRAxk2HJAShLHvPnPk7zwx98hmrG3VTpuSwNpmuC9o1weYv+hL7L/0OcZu/0OwiDs/j9/7QrTZ8/wzr9Ps/jRAsYY"
    "gjDcOr6bAeigH981we59B6mOjBGEBYyxmdLzfFdVXJrincOlMYs35rh84TxXZy/gvcfcRIybAlDAIBw4fIQ77z2MNUG34WS6"
    "8PS+KGIQyb+N4L3n/em3OPf6KzifIpuIYmNoIqhzlAYrTB34HIIhbrdI0xjnUnSN84wFj3eONE2I2y28VyY/c4jyzhF86jat"
    "jhsDUMVYS3N5ifen/wNAoVjC2ODmZVYEYy2FqIS1lpn33qJ+YwFrN++Sm26BiOCdQ9UzvnuK3fsOMDy+i1JpEDFmw/MAqrRW"
    "GtTmPuTyxXe5cukCAhhrNwWwaRo6lyLGUipVaLfbXJ29RLPRYqAyRBCGWBtgTAbCe8W5FJemNOqLLC5co7nSZGCwSnOljktT"
    "jN24LG3IgPeeweoIo5+eZKAyQliIEMB7l7GyCWgBxNi8TUOSxKzUa8xd+YClG9cxGxw91gAQvE+pjtzO3js/SxAW8N53Tz6s"
    "3f/O81p6VaGbERbnEi5fPEft2iWMCaAnBJMfw3veVapDo4TRDtIkxntPnl/rQ873fX1YkgfjcUmbIIyoDo13XvrYVAMsdEcF"
    "jDHMX51heWkBG0YYG9At7D11oCM61j73RmctNoxYqS8y/+HFTLirgShoW8ojE88icgxdvZB47ygUSgyN7aY6fBtRaQBre3u8"
    "rg2ETgCooHhcmhK3GizWrlObmyVuNnqF6BExqP5dqtWpR7z1zyEUVlkRVB3qFRuGRMUBSgMVouIAYVQiCEKMCbqAOkXIpTFx"
    "3KLdatBq1GmtLOPSGDGSNa+O8xy+qv+WkAnxGRFzIiMhvz4h2f1FFfUuz2NFxCLGYHrpzLfAe58T2bk7mB7H2llbMEZw7tf1"
    "2sRxAeTgQcJL1/f+VFSOg5TW8ytZy82ddRbs/MxwSPdButPWrwMao/ymaHf8YG7unWXpjAKUR+54Csx3QY4AxXx8+0fcjS1b"
    "QzUGeV2M++XS/OzvO+P/AxepnBh9Hq8PAAAAAElFTkSuQmCCiVBORw0KGgoAAAANSUhEUgAAADAAAAAwCAYAAABXAvmHAAAH"
    "LElEQVR4nNWaS2xcVxnHf+fce+fhedke27GdONhO7DZOECUtUVsZaEQRAimkdAkLBAtAES1BLBBiwZY9sAEqWPCQkBBBhSJg"
    "U5EqEKghCthOmgS/Yqe2Zzz2jGfGc+fec1jcmbHdZOx5OQl/aTR37pzH953zff/vOw/BDkTig+XHQ8A54CXgKaAb8PFw4QBJ"
    "4D/A68AlYA4gk5ytFBLlh5LwFnAe+AZwmocvdDW4wCTwPeAXQK6shICK8CHgW8DF0vPjCBv4CfBtIJlJziJ2jPx3gG8C5iMT"
    "rzZo4DW8gc7K0suXgK/x+AsPntV8HvgigAR6ga8D4UcoVL2wgK8CJyQe2zz9aOVpCCPAZyXwaR4ftqkHAjgn8Xj+/xUnTKDn"
    "IFrWGjzCABAIsUfhxuEzabH5KKXQWmMYBqZpAQLHcXBdByEEQkpaqUvLaFNrjdaa3r5+zjz7HGMn30+8qwshBOupFDenp7j6"
    "tysszM+hAdGiKRGR+KDev9j+0Frz/PhH+PKFVxgcGsY0zR0GBK7rsrS0yE9f+yF/+sPvUUq1RAm5f5H9oZSit6+fC69c5PjI"
    "KBWzKX0cx0FrzZEjA3zlwqscGxlFKdWKrlujgNaaaDRKZ2cc11VsO+9uKKWIxmJ0dsbLXt40WqKAlJKF+TneuvwmAIZheOZR"
    "+gghkNJASsnbf7/KzekppGG0ouvW+YBSilgsxrnzL3P2xY/T338EfyAAgG0XWFle5q2/vMlvfv0rVldWkLIlY9c8C3nsozBM"
    "C2n6uPqPCRIbOZ4YO0VPbx9SCBKrK7xzY4pbNyZRWmJZFsWijRCyaUduaga01himyfDoSZ46M87A0AiRWDumafGeOFZiIods"
    "Js3i3H+5/vYV3pm8hm0XmlKiYQW01vgDQc5+6mU+NP4xAsE2tPJiQTUnLkdkISXFQoHrE1f446Vfks2kG1aiYUPUWnHq9LM8"
    "f/aT+P0BlOuidXUGKtVCa41yXQzL4vRzL3Bm/MVGRQCaYiFBR7zbM5dGKFFrpJB0dvUghNhT7b3QFBVMX59gdXkJWabNWiEE"
    "0jBIr6/x74m/elG5QRmaduKBoRE++onzDI2MEQgGK+93ObEnsxcTALtQYGH2Npf//Dq3p6+jtW7YB5pWQCkXvz/I0eFRRk99"
    "kKPDT9DR1YPP5ysJJdBa4RSLrKcSLMzc4tbkNWZuTZPPbtY/e61QoGzz/mAbsY5u2rt6Ccc6aQtHCUVitIUimJaFUQpWSikc"
    "xyGf2ySb2SCXSbOZXmM9uczG2gr5bBZQCFG/RdetgNaaUKSdgWMn6B04Rijq8T5CgNaVhcyDFzTb3wCuWyS3mWb57gwLd6ZI"
    "pxJe6TpmpC4FtNYcOjzE2DMfJtoer7xrBmUzy25ucONfV1icuVFX/ZrnTGtNWyjqCd/RVVnANItyKhIKxxh7erzUdu2pdu1G"
    "pzWWP0AgGEKr1qTCu5tX+PxB/MFQXZl27QoIwWY6xb3520DjtFetbSEEq0uzrCeW62q75mxUCIHrFJmauEw+m+Ho8ZMEQ9FS"
    "FNUNLFBESVDNVi7L4uxNbk9OYBfyB+fEsO204WgHPYcH6e4/SrSjG3+grZTjC6qG1QpDaeytPOn1JIl351m+O0NmPdlQQKt5"
    "BnY6rGn5UEqRSqxgF4pk1tOEoh34fH4M0/RWZHI71y87quu6uI5D0bbJZTbYSK2QTadwHAfD9OE6dqWfWhWpaQa01kjDoC3c"
    "TrSjh1CkE1+gDcMw8YZ7NyNV6/z+Ml5d5TrYhTy5zXXSqRWy6TVc16mkHk0p4AWuDrr7hgjH4kjT4r5EpyXwTE+5LrlMitV7"
    "M2xuJPY1qz0V0FoT7TzE4cExLH+wZTsJ+0II3KLNvfmbpFbv7lm0Ko16y0WLnv5hfA9TeK9zDMtHd/8wli+wZ8CUQLHan0II"
    "hJAtN5aaoEHWsOiXeEeZ90EIgVO0Sb47h+sUOajt5QdDoJRLcnluv7jgmHjnsL3VSqQSi7huke6+YYLhGELKgzMnIdBKs5VP"
    "k7g3y0ZyaT8nvmMCvwNe4AExQQiB1rCxtkw2kyIc6yLWcYhgOIbl8yOEsR206mam7YCnlcIpFshn06RTK2TWVynaWxUZ9sAb"
    "IhIffB/wW+ADe5WsBBgpsXwBAm0Rgm0R/MEwPn8Q0/QhDRMppbcwua9jjVYapRXKdXCKNkV7i0J+k61chnwuQ7GQRym3FsEB"
    "5oHPmHjH998HfsAehx07o6q9lcPeypJe8xIvaRgYhoU0TAzDRBrmrl23ciRWykW5Dq5TxHWd92zFiFoFp1Thx8A/y2bzc+AZ"
    "4EtUz2S8DrxedhUrb6Pvbr9q7e1fQuyIyHXhEt6A77pqEAe+i3eIbNXb4kOCwjP3i3gmdN9ljxDwBeBV4DgNDM0BYgH4Ed7I"
    "r4F3a2WXgDuu2zwJfA7vDPlJHt05sgPcAd4AfgZcA9TO6zb/A44HHMIkS/OSAAAAAElFTkSuQmCC")

@app.get("/favicon.ico")
def favicon():
    return Response(content=_FAVICON, media_type="image/x-icon",
                    headers={"Cache-Control": "public, max-age=604800"})

@app.get("/favicon.svg")
def favicon_svg():
    return Response(content=_FAVICON_SVG, media_type="image/svg+xml",
                    headers={"Cache-Control": "public, max-age=604800"})

# The policy lives with the studio that publishes the Android app; this route only redirects, so the
# two copies can never drift. Kept public (see auth_gate) because older links point here.
PRIVACY_URL = "https://lowandslowstudio.com/apps/cairn/privacy/"

@app.get("/privacy")
def privacy():
    """PUBLIC redirect to the privacy policy for Cairn and the Android client."""
    return RedirectResponse(PRIVACY_URL, status_code=302)

# Legacy share links (`/login?token=...`) put the token in proxy logs, and let any page sign a browser
# into an account of its choosing with a plain link. New links use `/login#token=...` (see LOGIN_HTML).
# The query form is honoured until this date (UTC, epoch seconds; 0 = never again), then refused.
LEGACY_TOKEN_LOGIN_UNTIL = int(os.environ.get("CAIRN_LEGACY_TOKEN_LOGIN_UNTIL", "1803859200"))  # 2027-03-01 00:00 UTC

@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request, bad: int = 0, token: str = ""):
    if token:
        if time.time() >= LEGACY_TOKEN_LOGIN_UNTIL:
            return _login_page(3)
        if _lookup_role(token):
            print("[auth] a legacy /login?token= link was used; it stops working "
                  + time.strftime("%Y-%m-%d", time.gmtime(LEGACY_TOKEN_LOGIN_UNTIL)), flush=True)
            return _sign_in_cookie(token, 30 * DAY, _edge_scheme(request))
        bad = 1
    return _login_page(bad)

@app.post("/login")
async def login_submit(request: Request):
    from urllib.parse import parse_qs
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    username = form.get("username", [""])[0].strip()
    password = form.get("password", [""])[0]
    token = form.get("token", [""])[0].strip()
    keys = _login_keys(request, username)
    if _login_wait(keys):
        return RedirectResponse("/login?bad=2", status_code=302)   # too many tries: no hash is run at all
    if username:  # named account -> mint a session token carrying the account's role
        import asyncio
        role = await asyncio.to_thread(_verify_user, username, password)   # 200k rounds: off the event loop
        if role:
            _login_ok(keys)
            applog.signed_in(username)
            return _sign_in_cookie(_mint_session(role, username), SESSION_TTL, _edge_scheme(request))
    elif token and _lookup_role(token):  # direct token (admin bootstrap, or a shared RO token)
        return _sign_in_cookie(token, 30 * DAY, _edge_scheme(request))
    _login_failed(keys)
    return RedirectResponse("/login?bad=1", status_code=302)

@app.post("/logout")
def logout(request: Request):
    """Sign out ends the session on the server too: a password sign-in's session row is deleted, so a
    copied cookie stops working. A token pasted at sign-in (an admin or share token) is not revoked:
    it is the credential itself, and other browsers may use it."""
    tok = request.cookies.get("bm_token", "")
    if tok:
        with db() as c:
            c.execute("DELETE FROM auth_tokens WHERE hash=? AND kind='session'", (_hash(tok),))
            c.commit()
    r = RedirectResponse("/login", status_code=302)
    r.delete_cookie("bm_token")
    return r

def db():
    c = applog.connect(DB)          # traced: a request's or job's writes land in its log row, masked
    c.row_factory = sqlite3.Row
    return c

def _migrate_targets_identity(c):
    """Re-key the targets table from a global UNIQUE(name) to UNIQUE(agent, name), so two agents (e.g.
    home + an off-site vault) may report a same-named target without clobbering each other's row.
    Idempotent and id-preserving (status.target_id / intents.target_id reference targets.id): runs once
    on a pre-existing DB, and is a no-op once migrated or on a fresh DB created from the new schema."""
    row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='targets'").fetchone()
    if not row or not row[0]:
        return
    if "unique(agent,name)" in re.sub(r"\s+", "", row[0]).lower():
        return  # already (agent,name)-keyed
    # Old rows had a globally-unique name, so no (agent,name) pair can collide - a straight copy is safe.
    c.execute("PRAGMA foreign_keys=OFF")
    c.execute("ALTER TABLE targets RENAME TO _targets_pre_agentkey")
    c.execute("""CREATE TABLE targets (
        id INTEGER PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL, source TEXT, dest TEXT,
        tier TEXT, transport TEXT, location TEXT, cadence TEXT, encrypted INTEGER DEFAULT 0,
        agent TEXT, meta_json TEXT, enabled INTEGER DEFAULT 1, UNIQUE(agent, name))""")
    c.execute("""INSERT INTO targets
        (id,name,type,source,dest,tier,transport,location,cadence,encrypted,agent,meta_json,enabled)
        SELECT id,name,type,source,dest,tier,transport,location,cadence,encrypted,agent,meta_json,enabled
        FROM _targets_pre_agentkey""")
    c.execute("DROP TABLE _targets_pre_agentkey")
    c.commit()

SMART_COUNTERS = ("realloc", "pending", "offline_unc", "crc", "rpt_unc", "cmd_timeout", "spin_retry",
                  "media_errors", "pct_used", "power_on_hours")

def _backfill_smart_daily(c):
    """First run with smart_daily: roll the retained raw status rows up into it (SQLite's JSON
    functions, so it's one pass in C). Does nothing once the table has rows."""
    if c.execute("SELECT 1 FROM smart_daily LIMIT 1").fetchone():
        return
    ex = lambda k: f"json_extract(s.detail_json,'$.{k}')"
    cols = ", ".join(f"MAX({ex(k)})" for k in SMART_COUNTERS)
    c.execute(f"""INSERT OR IGNORE INTO smart_daily(serial, day, model, temp_min, temp_max,
                    {', '.join(SMART_COUNTERS)}, available_spare)
        SELECT {ex('serial')}, date(s.ts,'unixepoch'), MAX({ex('model')}), MIN({ex('temp')}), MAX({ex('temp')}),
               {cols}, MIN({ex('available_spare')})
        FROM status s JOIN targets t ON t.id=s.target_id
        WHERE t.type='smart' AND json_valid(s.detail_json) AND {ex('serial')} IS NOT NULL
        GROUP BY {ex('serial')}, date(s.ts,'unixepoch')""")

def _record_smart_day(conn, ts, d):
    """Fold one SMART reading into its drive's row for that day (needs the drive's serial)."""
    serial = d.get("serial")
    if not serial:
        return
    num = lambda v: v if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    vals = [num(d.get(k)) for k in SMART_COUNTERS]
    temp, spare = num(d.get("temp")), num(d.get("available_spare"))
    upd = ", ".join(f"{k}=MAX(COALESCE({k},excluded.{k}),COALESCE(excluded.{k},{k}))" for k in SMART_COUNTERS)
    conn.execute(f"""INSERT INTO smart_daily(serial, day, model, temp_min, temp_max, {', '.join(SMART_COUNTERS)},
                       available_spare, source)
        VALUES(?, date(?,'unixepoch'), ?, ?, ?, {','.join('?' * len(SMART_COUNTERS))}, ?, 'cairn')
        ON CONFLICT(serial, day) DO UPDATE SET model=COALESCE(excluded.model, model),
          temp_min=MIN(COALESCE(temp_min,excluded.temp_min),COALESCE(excluded.temp_min,temp_min)),
          temp_max=MAX(COALESCE(temp_max,excluded.temp_max),COALESCE(excluded.temp_max,temp_max)),
          available_spare=MIN(COALESCE(available_spare,excluded.available_spare),
                              COALESCE(excluded.available_spare,available_spare)),
          {upd}, source='cairn'""", [serial, ts, d.get("model"), temp, temp, *vals, spare])

def _init_db():
    """Ensure the DB + schema exist so the API can start before the collector's first run
    (e.g. as a standalone container service)."""
    Path(DB).parent.mkdir(parents=True, exist_ok=True)
    schema = HERE / "schema.sql"
    if schema.is_file():
        with sqlite3.connect(DB) as c:
            c.executescript(schema.read_text())
            # idempotent migrations for DBs created before these columns existed
            for tbl, col, typ in [("targets", "agent", "TEXT"), ("intents", "opts", "TEXT"),
                                  ("intents", "progress", "TEXT"),
                                  ("intents", "progress_ts", "INTEGER"),
                                  ("auth_tokens", "kind", "TEXT DEFAULT 'access'"),
                                  ("auth_tokens", "parent", "TEXT"),
                                  ("auth_tokens", "expires_ts", "INTEGER"),
                                  ("agents", "report_interval", "INTEGER"),
                                  ("agents", "agent_version", "TEXT"),
                                  ("agents", "update_requested", "INTEGER DEFAULT 0"),
                                  ("agents", "update_json", "TEXT"),
                                  ("agents", "hostname", "TEXT"),
                                  ("agents", "host_conflict", "TEXT"),
                                  ("agents", "host_conflict_ts", "INTEGER"),
                                  ("removable_links", "meta_json", "TEXT"),
                                  ("removable_links", "allow_plaintext", "INTEGER DEFAULT 0"),
                                  ("removable_links", "verify_method", "TEXT"),
                                  ("removable_links", "verify_ts", "INTEGER"),
                                  ("removable_links", "excludes", "TEXT"),
                                  ("removable_links", "mirror", "INTEGER DEFAULT 0")]:
                try:
                    c.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {typ}")
                except sqlite3.OperationalError:
                    pass  # already exists
            _migrate_targets_identity(c)   # re-key targets: UNIQUE(name) -> UNIQUE(agent,name)
            # Nightly recovery manifests (agent-walked "deleted files" per dataset). gz is a gzipped
            # JSON blob and may be NULL (a failed walk records only walked_ts so it isn't retried until
            # the next interval, keeping any prior good manifest).
            c.execute("""CREATE TABLE IF NOT EXISTS recovery_manifests (
                target_id   INTEGER NOT NULL,
                kind        TEXT NOT NULL,
                gz          BLOB,
                entry_count INTEGER,
                raw_bytes   INTEGER,
                walked_ts   INTEGER NOT NULL,
                PRIMARY KEY (target_id, kind))""")
            # Removable-drive <-> dataset links: which monitored dataset(s) a removable drive carries,
            # and where on it. Rows start as discovery SUGGESTIONS (confirmed=0, from structural match /
            # zfs GUID / repo metadata) and become authoritative once a human confirms (confirmed=1).
            # last_backup_ts is per-dataset (a drive can hold several) so the scorecard can credit a
            # fresh copy even when the drive is unplugged. Keyed (agent, removable, dataset).
            c.execute("""CREATE TABLE IF NOT EXISTS removable_links (
                id            INTEGER PRIMARY KEY,
                agent         TEXT NOT NULL,
                removable     TEXT NOT NULL,
                dataset       TEXT NOT NULL,
                dest_subpath  TEXT NOT NULL,
                confirmed     INTEGER DEFAULT 0,
                score         REAL,
                last_backup_ts INTEGER,
                meta_json     TEXT,
                verify_method TEXT,
                verify_ts     INTEGER,
                excludes      TEXT,
                mirror        INTEGER DEFAULT 0,
                allow_plaintext INTEGER DEFAULT 0,
                updated_ts    INTEGER NOT NULL,
                UNIQUE(agent, removable, dataset))""")
            # SMART trends: one row per physical drive (by serial, so history survives the card being
            # renamed sdc -> scsi-SATA_... -> wwn-...) per day, kept forever (raw status rows only live 90
            # days). Counters keep the day's highest value, spare its lowest, temperature its range.
            # source is 'cairn', or 'scrutiny' for days imported from a retired Scrutiny install.
            c.execute("""CREATE TABLE IF NOT EXISTS smart_daily (
                serial TEXT NOT NULL, day TEXT NOT NULL, model TEXT,
                temp_min REAL, temp_max REAL, realloc INTEGER, pending INTEGER, offline_unc INTEGER,
                crc INTEGER, rpt_unc INTEGER, cmd_timeout INTEGER, spin_retry INTEGER,
                media_errors INTEGER, pct_used INTEGER, available_spare INTEGER, power_on_hours INTEGER,
                source TEXT DEFAULT 'cairn',
                PRIMARY KEY (serial, day))""")
            _backfill_smart_daily(c)
            # Restore drills: one row per drill of one copy of one dataset (agent-run, see drill.py).
            # dataset = the source dataset; copy = the destination dataset, or "removable:<drive>".
            # A repeat of the same non-pass outcome only moves seen_ts, so a drive that stays unplugged
            # is one row, not one a day. Passes and changes of outcome are kept as history.
            c.execute("""CREATE TABLE IF NOT EXISTS restore_drills (
                id          INTEGER PRIMARY KEY,
                agent       TEXT NOT NULL,
                dataset     TEXT NOT NULL,
                copy        TEXT NOT NULL,
                kind        TEXT NOT NULL,
                target      TEXT,
                status      TEXT NOT NULL,
                files       INTEGER,
                bytes       INTEGER,
                detail_json TEXT,
                ts          INTEGER NOT NULL,
                seen_ts     INTEGER NOT NULL)""")
            c.execute("CREATE INDEX IF NOT EXISTS idx_restore_drills ON restore_drills(agent, dataset, copy, ts)")
            # Where each removable drive is kept, noted by a person, and when an agent last saw it plugged
            # in. plugged_ts = the last time it went from unplugged to plugged in: a place noted before
            # that may no longer hold. attached is NULL until an agent has said. See _drive_places.
            c.execute("""CREATE TABLE IF NOT EXISTS drive_places (
                agent      TEXT NOT NULL,
                name       TEXT NOT NULL,
                place      TEXT NOT NULL DEFAULT '',
                offsite    INTEGER NOT NULL DEFAULT 0,
                place_ts   INTEGER,
                attached   INTEGER,
                seen_ts    INTEGER,
                plugged_ts INTEGER,
                PRIMARY KEY (agent, name))""")
            # CI pipeline status broker: one row per badge name (e.g. 'tests', 'deploy'), latest wins.
            # CI pushes here (POST /api/v1/ci/status); /badge/{name}.svg renders it. Lets the private
            # GitLab pipelines surface their status publicly without making the pipelines public.
            c.execute("""CREATE TABLE IF NOT EXISTS ci_status (
                name       TEXT PRIMARY KEY,
                status     TEXT NOT NULL,
                ref        TEXT,
                url        TEXT,
                updated_ts INTEGER NOT NULL)""")
upgrade.before(DB, DB_BACKUP_DIR, CAIRN_VERSION, UPGRADE_SNAPSHOT_KEEP)   # nothing may open the DB before this
_init_db()
upgrade.done(DB, CAIRN_VERSION)
activity.setup(lambda: DB)

def _applog_who(scope):
    """Who a logged request was: the username or token label, and where it came from (agent = device)."""
    from starlette.requests import Request as _Req
    req = _Req(scope)
    name = _whoami(req)
    if (scope.get("state") or {}).get("role") == "agent":
        return (name or "agent", "device")
    if not name:
        return None
    return (name, "app" if req.headers.get(applog.app_header().lower()) else "web")

app.add_middleware(applog.asgi.Middleware, who=_applog_who)
with applog.job("seed-tokens"):  # startup writes get their own row, not "unattributed"
    HAS_ADMIN = _seed_tokens() > 0   # false => middleware returns 503 until CAIRN_ADMIN_TOKEN is set

ACK_TTL = int(os.environ.get("CAIRN_ACK_TTL", str(14 * DAY)))  # an acknowledgement lapses after this

def _reason(r):
    """Human reason for a status row: detail reasons, else last_error."""
    d = json.loads(r.get("detail_json") or "{}")
    why = ", ".join(d.get("reasons", [])) or (r.get("last_error") or "")
    return ", ".join(x for x in (r.get("drill_failed"), why) if x)

def _ack_sev(r):
    """The severity an ack is fingerprinted with. A failed drill already makes the row CRIT, so what the
    agent itself reported is kept beside it: its own WARN turning CRIT must still break the ack."""
    return f'{r["reported_severity"]}+drill' if r.get("drill_failed") else r["severity"]

def _sig(sev, reason):
    """Ack fingerprint: severity + reason with each number reduced to its digit count, so tick-by-tick
    changes (25h -> 26h) still match but a different condition, a worse severity or a count that grows
    by an order of magnitude ("2 checksum errors" -> "900 checksum errors") does not."""
    return f"{sev}|" + re.sub(r"\d+", lambda m: "#" * len(m.group()), reason or "")

def _sig_legacy(sev, reason):
    """The fingerprint acks were stored with before 0.54 (every number one '#'). Still honoured so an
    existing ack does not re-alert on upgrade; it lapses within ACK_TTL like any other."""
    return f"{sev}|" + re.sub(r"\d+", "#", reason or "")

def _ack_key(agent, name):
    """acks.target for one agent's target. Targets are per (agent, name), so a pair's two halves are
    acknowledged separately. Older acks were stored under the bare name and still match (_ack_for)."""
    return f"{agent}\x1f{name}" if agent else name

def _ack_for(acks, agent, name, sev, reason, now):
    """True when an unlapsed ack covers this target's current condition."""
    a = acks.get(_ack_key(agent, name))
    sigs = {_sig(sev, reason)}
    if a is None:
        a = acks.get(name)                      # legacy bare-name ack
    if a is not None and "\x1f" not in (a["target"] or ""):
        sigs.add(_sig_legacy(sev, reason))      # stored before the fingerprint kept magnitudes
    return bool(a and (now - a["ts"]) < ACK_TTL and a["sig"] in sigs)

def latest_status(conn):
    """Latest status row per target, joined to target meta, annotated with an `acked` flag."""
    q = """
    SELECT t.name,t.type,t.tier,t.source,t.dest,t.location,t.encrypted,t.agent,s.*
    FROM targets t
    JOIN status s ON s.target_id=t.id
    JOIN (SELECT target_id, MAX(ts) mx FROM status GROUP BY target_id) l
      ON l.target_id=s.target_id AND l.mx=s.ts
    WHERE t.enabled=1
    ORDER BY t.name
    """   # severity is the agent's, except where a copy failed its restore drill (_apply_failed_drills)
    rows = [dict(r) for r in conn.execute(q).fetchall()]
    now = int(time.time())
    _apply_failed_drills(conn, rows, _drill_summary(conn))
    acks = {a["target"]: a for a in conn.execute("SELECT target,sig,ts FROM acks").fetchall()}
    for r in rows:
        r["acked"] = _ack_for(acks, r.get("agent"), r["name"], _ack_sev(r), _reason(r), now)
    return rows


# ---------------- read-only views ----------------
# ---------------- CI status broker + public badge ----------------
# Colors follow the shields.io convention so the badges read the way people expect on a README.
_BADGE_COLORS = {
    "success": "#4c1", "passed": "#4c1", "passing": "#4c1", "ok": "#4c1", "green": "#4c1",
    "failed": "#e05d44", "failing": "#e05d44", "error": "#e05d44", "red": "#e05d44",
    "running": "#007ec6", "pending": "#dfb317", "yellow": "#dfb317",
    "canceled": "#9f9f9f", "cancelled": "#9f9f9f", "skipped": "#9f9f9f",
}
_BADGE_DEFAULT_COLOR = "#9f9f9f"  # unknown / anything unrecognized -> grey

def _badge_color(status):
    return _BADGE_COLORS.get((status or "").strip().lower(), _BADGE_DEFAULT_COLOR)

def _badge_text_width(s):
    # Rough px width at 11px Verdana - wide-ish chars get 7, narrow ones less. Good enough to keep the
    # text inside the pill without pulling in a font-metrics table.
    narrow, wide = set("iljI.,:;'!|"), set("mwMW@")
    return sum(4 if c in narrow else 9 if c in wide else 7 for c in (s or ""))

def _badge_svg(label, message, color):
    """A self-contained flat (shields-style) SVG badge - no external fetch, embeds cleanly via <img>."""
    lp, mp = 12, 12  # horizontal padding per side, per segment
    lw = _badge_text_width(label) + lp
    mw = _badge_text_width(message) + mp
    total = lw + mw
    # text anchored at segment center; *10 because we scale text by 0.1 for crisp sub-pixel positioning
    lx, mx = lw * 5, (lw + mw / 2) * 10
    lt, mt = _esc(label), _esc(message)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" '
        f'role="img" aria-label="{lt}: {mt}">'
        f'<title>{lt}: {mt}</title>'
        f'<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
        f'<stop offset="1" stop-opacity=".1"/></linearGradient>'
        f'<clipPath id="r"><rect width="{total}" height="20" rx="3" fill="#fff"/></clipPath>'
        f'<g clip-path="url(#r)">'
        f'<rect width="{lw}" height="20" fill="#555"/>'
        f'<rect x="{lw}" width="{mw}" height="20" fill="{color}"/>'
        f'<rect width="{total}" height="20" fill="url(#s)"/></g>'
        f'<g fill="#fff" text-anchor="middle" '
        f'font-family="Verdana,DejaVu Sans,Geneva,sans-serif" font-size="11">'
        f'<text x="{lx}" y="15" fill="#010101" fill-opacity=".3">{lt}</text>'
        f'<text x="{lx}" y="14">{lt}</text>'
        f'<text x="{mx/10:.0f}" y="15" fill="#010101" fill-opacity=".3">{mt}</text>'
        f'<text x="{mx/10:.0f}" y="14">{mt}</text>'
        f'</g></svg>')

@app.get("/badge/{name}.svg")
def ci_badge(name: str):
    """PUBLIC (see auth_gate) - but ONLY for names in CI_PUBLIC_BADGES; any other name 404s so an
    internal-only pipeline (cairn-deploy) can't leak its status via a guessed URL. Renders the stored
    status as an SVG badge (unknown until CI has pushed once). no-cache so GitHub's image proxy
    re-fetches a fresh badge after each pipeline."""
    if name not in CI_PUBLIC_BADGES:
        return Response("not found", status_code=404, media_type="text/plain")
    with db() as conn:
        r = conn.execute("SELECT status FROM ci_status WHERE name=?", (name,)).fetchone()
    status = (r["status"] if r else "unknown")
    svg = _badge_svg(name, status, _badge_color(status))
    return Response(svg, media_type="image/svg+xml",
                    headers={"Cache-Control": "no-cache, max-age=0"})

@app.post("/api/v1/ci/status")
async def ci_status_push(request: Request):
    """CI pushes {name, status, ref?, url?}. Self-authed on CAIRN_CI_TOKEN (bypasses the role gate).
    Closed (401) when no CI token is configured on the server."""
    tok = _extract_token(request)
    if not CI_TOKEN or not tok or not hmac.compare_digest(tok, CI_TOKEN):
        return JSONResponse({"detail": "unauthorized"}, status_code=401)
    body = await _json(request)
    name = (body.get("name") or "").strip()
    if not re.match(r"^[a-z0-9_-]{1,32}$", name):
        return JSONResponse({"detail": "bad name (a-z0-9_- , <=32)"}, status_code=400)
    status = ((body.get("status") or "unknown").strip() or "unknown")[:32]
    ref = (body.get("ref") or "")[:120]
    url = (body.get("url") or "")[:300]
    now = int(time.time())
    with db() as conn:
        conn.execute(
            "INSERT INTO ci_status(name,status,ref,url,updated_ts) VALUES(?,?,?,?,?) "
            "ON CONFLICT(name) DO UPDATE SET status=excluded.status, ref=excluded.ref, "
            "url=excluded.url, updated_ts=excluded.updated_ts", (name, status, ref, url, now))
        conn.commit()
    return {"ok": True, "name": name, "status": status}

@app.get("/api/v1/identify")
def identify():
    """PUBLIC, unauthenticated instance identity - for LAN discovery (mDNS / subnet scan) to confirm
    'this is Cairn' and show the instance name + version BEFORE any token. Exposes only non-sensitive
    identity: no counts, no dataset names. Name = CAIRN_NAME, else the hostname.
    upgrade_snapshot says whether the database was copied before the last upgrade (null on a new install),
    so a release can be checked without a login; why one was skipped is only in the server's own output."""
    snap = upgrade.last(DB)
    return {"product": "cairn", "name": _instance_name(),
            "version": CAIRN_VERSION, "api": "v1", "auth": ["token", "password"],
            "upgrade_snapshot": snap and {k: snap.get(k) for k in ("from", "to", "status", "ts")}}

def _instance_name():
    import socket
    return os.environ.get("CAIRN_NAME") or socket.gethostname()

@app.get("/api/v1/ci/status")
def ci_status_list():
    with db() as conn:
        return {"status": [dict(r) for r in conn.execute(
            "SELECT name,status,ref,url,updated_ts FROM ci_status ORDER BY name").fetchall()]}

@app.get("/api/v1/backup/health")
def health():
    with db() as conn:
        rows = latest_status(conn)
        pair_views, paired_keys = pairing(conn, rows)
    counts = {"CRIT": 0, "WARN": 0, "UNKNOWN": 0, "OK": 0}
    worst = "OK"; acked = 0
    # an ack can't be set on half of a pair, so a failed copy inside one always counts
    failed_drills = sum(1 for r in rows if r.get("drill_failed")
                        and ((r["agent"], r["name"]) in paired_keys or not r.get("acked")))
    for r in rows:
        if (r["agent"], r["name"]) in paired_keys:   # a paired half is counted once, via its pair below
            continue
        if r.get("acked"):                 # acknowledged -> excluded from the alarm rollup
            acked += 1; counts["OK"] += 1; continue
        sev = r["severity"]
        counts[sev] = counts.get(sev, 0) + 1
        if SEV_ORDER.get(sev, 9) < SEV_ORDER.get(worst, 9):
            worst = sev
    for v in pair_views:                   # each guaranteed replication pair counts once, at its worst half
        sev = v["severity"]
        counts[sev] = counts.get(sev, 0) + 1
        if SEV_ORDER.get(sev, 9) < SEV_ORDER.get(worst, 9):
            worst = sev
    now = int(time.time())
    with db() as conn:
        astates = agent_states(conn, now)
    stale_agents = 0
    for a in astates:                      # a silent agent is a real alarm (e.g. vault went dark)
        if a["severity"] != "OK":
            counts[a["severity"]] = counts.get(a["severity"], 0) + 1
            stale_agents += 1
            if SEV_ORDER.get(a["severity"], 9) < SEV_ORDER.get(worst, 9):
                worst = a["severity"]
    return {"severity": worst, "counts": counts, "acked": acked,
            "targets": sum(1 for r in rows if (r["agent"], r["name"]) not in paired_keys) + len(pair_views),
            "agents": len(astates), "stale_agents": stale_agents, "failed_drills": failed_drills,
            "ts": now, "version": CAIRN_VERSION}

@app.get("/api/v1/backup/agents")
def agents_view(request: Request):
    """Liveness of every enrolled agent (for the dashboard's Agents card + monitoring). The updater's own
    output names folders and hosts, so only an admin gets it."""
    with db() as conn:
        agents = agent_states(conn)
    if getattr(request.state, "role", None) != "admin":
        for a in agents:
            a.pop("update_output")
    return {"agents": agents}

@app.get("/api/v1/backup/heartbeat")
def heartbeat_view():
    """Last notify self-test result (the dead-man's-switch on cairn's OWN alerting). `enabled` is
    False until CAIRN_KUMA_PUSH_URL is configured."""
    return {"enabled": bool(KUMA_PUSH_URL), "interval_s": KUMA_INTERVAL, "last": _LAST_HEARTBEAT}

@app.post("/api/v1/backup/heartbeat/selftest")
def heartbeat_run():
    """Run the notify self-test now + push to Kuma (admin only, enforced by the auth middleware).
    Returns the verdict - use it to prove the alert path end-to-end without waiting for a CRIT."""
    return _heartbeat_once()

@app.post("/api/v1/backup/agents/{name}/update")
def request_agent_update(name: str):
    """Queue a self-update for one agent (the dashboard's per-agent Update button). Delivered with the
    answer to the agent's next report, and again until a report says it arrived; the agent then runs
    `install.sh --update`, which refreshes its code and restarts it, keeping every existing setting.
    (auth: middleware/admin)"""
    with db() as conn:
        if not conn.execute("SELECT 1 FROM agents WHERE name=?", (name,)).fetchone():
            raise HTTPException(404, f"no agent '{name}'")
        conn.execute("UPDATE agents SET update_requested=? WHERE name=?", (int(time.time()), name))
        conn.commit()
    return {"ok": True, "agent": name, "queued": True}

@app.post("/api/v1/backup/acks")
async def ack_target(request: Request):
    """Acknowledge a target's current WARN/CRIT - silence it until the condition changes or ACK_TTL
    lapses. Records a fingerprint of the current severity+reason so a *different* problem re-alerts."""
    body = await _json(request)
    target = body.get("target"); agent = body.get("agent")
    with db() as conn:
        # `agent` picks one half of a same-named pair; without it, a name only one agent reports
        rows = [x for x in latest_status(conn) if x["name"] == target and (not agent or x.get("agent") == agent)]
        if not rows:
            raise HTTPException(404, f"unknown target '{target}'")
        if len(rows) > 1:
            raise HTTPException(400, f"'{target}' is reported by several agents; say which (agent)")
        r = rows[0]
        if r["severity"] not in ("WARN", "CRIT"):
            raise HTTPException(400, f"nothing to acknowledge - {target} is {r['severity']}")
        conn.execute("INSERT INTO acks(target,sig,ts,note) VALUES(?,?,?,?) "
                     "ON CONFLICT(target) DO UPDATE SET sig=excluded.sig,ts=excluded.ts,note=excluded.note",
                     (_ack_key(r.get("agent"), target), _sig(_ack_sev(r), _reason(r)), int(time.time()),
                      body.get("note")))
        conn.commit()
    return {"ok": True, "target": target, "agent": r.get("agent"), "acked": True}

@app.delete("/api/v1/backup/acks/{target}")
def unack_target(target: str, agent: str = None):
    """Clear an ack: this agent's (when given) and any older bare-name one for the target."""
    with db() as conn:
        n = conn.execute("DELETE FROM acks WHERE target=?", (target,)).rowcount
        if agent:
            n += conn.execute("DELETE FROM acks WHERE target=?", (_ack_key(agent, target),)).rowcount
        else:
            n += conn.execute("DELETE FROM acks WHERE instr(target, char(31)) > 0 "
                              "AND substr(target, instr(target, char(31)) + 1) = ?", (target,)).rowcount
        conn.commit()
    return {"ok": True, "target": target, "removed": n}

# ---------------- replication pairing + reconciliation of cross-agent overlaps ----------------
def _worst(*sevs):
    return min(sevs, key=lambda s: SEV_ORDER.get(s, 9))   # SEV_ORDER: lower = worse

def _pair_rows(conn):
    """GUARANTEED replication pairs: a zfs-repl whose dest is EXACTLY another agent's zfs-local source.
    Provably the two halves of one set (home sends source -> dest; the other agent monitors dest), so
    they auto-merge into a single card rather than needing the user to reconcile."""
    q = """
      SELECT r.id r_id, r.name r_name, IFNULL(r.agent,'') r_agent, r.source r_src, r.dest ds,
             l.id l_id, l.name l_name, IFNULL(l.agent,'') l_agent
      FROM targets r JOIN targets l ON r.dest = l.source
      WHERE r.type='zfs-repl' AND l.type='zfs-local' AND IFNULL(r.agent,'')<>IFNULL(l.agent,'')
        AND r.enabled=1 AND l.enabled=1 AND r.dest IS NOT NULL AND r.dest<>''
    """
    return [dict(x) for x in conn.execute(q).fetchall()]

def pairing(conn, rows):
    """Match guaranteed pairs to their two latest-status rows. Returns (views, paired_keys): a view is
    {'r':R_row,'l':L_row,'dataset':ds,'severity':worst}; paired_keys is the (agent,name) set in a pair."""
    by = {(r["agent"], r["name"]): r for r in rows}
    views = []; keys = set()
    for p in _pair_rows(conn):
        R = by.get((p["r_agent"], p["r_name"])); L = by.get((p["l_agent"], p["l_name"]))
        if R and L:
            # The repl half (home) can't compute repl-lag once the dest lives on the other agent, so it
            # reports UNKNOWN structurally - defer the pair's severity to the off-site copy (L), which is
            # the meaningful end-to-end 3-2-1 signal (it goes stale if the source stops snapshotting OR
            # the pull stalls). Only when the home half has a REAL severity do we take the worse of the two.
            sev = L["severity"] if R["severity"] == "UNKNOWN" else _worst(R["severity"], L["severity"])
            views.append({"r": R, "l": L, "dataset": p["ds"], "severity": sev, "legs": []})
            keys.add((p["r_agent"], p["r_name"])); keys.add((p["l_agent"], p["l_name"]))
    # LOCAL 2nd-copy legs: a dataset can have >1 replication dest (an off-site vault AND a local 2nd
    # copy). Any other zfs-repl of the SAME source on the SAME agent that isn't itself an off-site pair
    # folds into this one card as an extra leg - instead of spawning a duplicate card + "Replication
    # (ZFS)" section for the same dataset. Its key joins paired_keys so it never renders standalone.
    for v in views:
        R = v["r"]; src = R.get("source")
        for r in rows:
            k = (r["agent"], r["name"])
            if (r["type"] == "zfs-repl" and r.get("source") == src and r.get("dest")
                    and k not in keys and (r.get("agent") or "") == (R.get("agent") or "")):
                v["legs"].append(r); keys.add(k)
        for lg in v["legs"]:
            v["severity"] = _worst(v["severity"], lg["severity"])
    return views, keys

def find_overlaps(conn):
    """AMBIGUOUS overlaps for the reconcile modal: the same target NAME reported by two different agents
    that are NOT a guaranteed pair (guaranteed pairs auto-merge, so they are excluded here). Excludes
    pairs the user chose to keep."""
    paired = set()
    for p in _pair_rows(conn):
        paired.add((p["r_agent"], p["r_name"])); paired.add((p["l_agent"], p["l_name"]))
    dismissed = {r[0] for r in conn.execute("SELECT pair FROM reconcile_dismissed")}
    # ONLY dataset-replication targets can be two views of one replicated dataset. Per-host monitors
    # (smart, kernel-errors, zfs-events, borg, schedules, backupninja) legitimately share a NAME across
    # hosts - e.g. smart:sda on home and on the vault are two DIFFERENT physical disks - so they must
    # never be offered to reconcile (retiring one would drop a real, unrelated target).
    byname = {}
    for r in conn.execute("SELECT id,name,IFNULL(agent,'') agent,type,source,dest FROM targets "
                          "WHERE enabled=1 AND type IN ('zfs-repl','zfs-local')"):
        byname.setdefault(r["name"], []).append(dict(r))
    def _paths(t):   # the dataset path(s) a target references
        return {p for p in (t.get("source"), t.get("dest")) if p}
    out = []
    for name, ts in byname.items():
        if len({t["agent"] for t in ts}) < 2:
            continue
        if all((t["agent"], t["name"]) in paired for t in ts):   # fully handled by auto-pairing
            continue
        a = ts[0]; b = next((t for t in ts if t["agent"] != a["agent"]), None)
        if not b:
            continue
        # Require the two to actually reference the SAME dataset - otherwise two hosts that happen to
        # name a pool the same (e.g. both 'tank') would be matched as if one replicated the other.
        if not (_paths(a) & _paths(b)):
            continue
        pair = f"{a['agent']}:{a['name']}|{b['agent']}:{b['name']}"
        if pair in dismissed:
            continue
        out.append({"pair": pair, "dataset": a.get("source") or a.get("dest") or name,
                    "replication": {"id": a["id"], "name": a["name"], "agent": a["agent"]},
                    "monitor": {"id": b["id"], "name": b["name"], "agent": b["agent"]}})
    return out

@app.get("/api/v1/backup/reconcile")
def reconcile_list():
    with db() as conn:
        return {"overlaps": find_overlaps(conn)}

@app.post("/api/v1/backup/reconcile")
async def reconcile_act(request: Request):
    b = await request.json()
    action = b.get("action")
    with db() as conn:
        if action == "retire":                       # persistently drop one side (survives re-ingest)
            tid = int(b.get("target_id", 0))
            row = conn.execute("SELECT agent,name FROM targets WHERE id=?", (tid,)).fetchone()
            if not row:
                raise HTTPException(404, "unknown target")
            conn.execute("INSERT OR IGNORE INTO target_retired(agent,name,ts) VALUES(?,?,?)",
                         (row["agent"], row["name"], int(time.time())))
            conn.execute("UPDATE targets SET enabled=0 WHERE id=?", (tid,))
            conn.commit()
            return {"ok": True, "retired": {"agent": row["agent"], "name": row["name"]}}
        if action == "dismiss":                      # "keep both": stop warning about this pair
            pair = b.get("pair", "")
            if not pair:
                raise HTTPException(400, "dismiss needs a pair")
            conn.execute("INSERT OR IGNORE INTO reconcile_dismissed(pair,ts) VALUES(?,?)",
                         (pair, int(time.time())))
            conn.commit()
            return {"ok": True, "dismissed": pair}
    raise HTTPException(400, "action must be 'retire' or 'dismiss'")


def _retired_rows(conn):
    """Currently-hidden targets, joined back to their target row for id/type - for the Hidden pane."""
    return [dict(r) for r in conn.execute(
        "SELECT t.id, t.agent, t.name, t.type FROM target_retired r "
        "JOIN targets t ON t.agent=r.agent AND t.name=r.name ORDER BY t.agent, t.name").fetchall()]


@app.post("/api/v1/backup/targets/{tid}/retire")
def hide_target(tid: int):
    """Stop monitoring one target (the per-card Hide button). Persistent: a `target_retired` row keeps
    it disabled even while its agent keeps reporting it, so it stays hidden until explicitly unhidden."""
    with db() as conn:
        row = conn.execute("SELECT agent,name FROM targets WHERE id=?", (tid,)).fetchone()
        if not row:
            raise HTTPException(404, "unknown target")
        conn.execute("INSERT OR IGNORE INTO target_retired(agent,name,ts) VALUES(?,?,?)",
                     (row["agent"], row["name"], int(time.time())))
        conn.execute("UPDATE targets SET enabled=0 WHERE id=?", (tid,))
        conn.commit()
    return {"ok": True, "hidden": {"agent": row["agent"], "name": row["name"]}}


@app.post("/api/v1/backup/targets/{tid}/unretire")
def unhide_target(tid: int):
    """Restore a hidden target (the Hidden pane's Unhide button). Re-enables it; the agent's next
    report confirms it and it reappears on the board."""
    with db() as conn:
        row = conn.execute("SELECT agent,name FROM targets WHERE id=?", (tid,)).fetchone()
        if not row:
            raise HTTPException(404, "unknown target")
        conn.execute("DELETE FROM target_retired WHERE agent=? AND name=?", (row["agent"], row["name"]))
        conn.execute("UPDATE targets SET enabled=1 WHERE id=?", (tid,))
        conn.commit()
    return {"ok": True, "shown": {"agent": row["agent"], "name": row["name"]}}

def _detail_for_viewer(d):
    """A status detail without the file names in it (S6): AIDE's changed paths and the files a pool's
    errors are in become counts."""
    d = dict(d)
    if "aide_pending" in d:
        d["aide_pending"] = []
    sc = d.get("scrub")
    if isinstance(sc, dict) and isinstance(sc.get("error_files"), dict):
        ef = sc["error_files"]
        d["scrub"] = dict(sc, error_files={k: v for k, v in ef.items() if k != "items"}
                          | {"count": len(ef.get("items") or [])})
    return d

@app.get("/api/v1/backup/status")
def status(request: Request):
    viewer = _is_viewer(request)
    with db() as conn:
        rows = latest_status(conn)
    for r in rows:
        r["detail"] = json.loads(r.get("detail_json") or "{}")
        if viewer:
            r["detail"] = _detail_for_viewer(r["detail"])
        if r.get("drill_failed"):      # clients read the reason for a severity from here
            r["detail"]["reasons"] = [r["drill_failed"], *r["detail"].get("reasons", [])]
        if viewer or r.get("drill_failed"):
            r["detail_json"] = json.dumps(r["detail"])
    rows.sort(key=lambda r: SEV_ORDER.get(r["severity"], 9))
    return {"targets": rows}

@app.get("/api/v1/backup/scorecard")
def scorecard():
    """3-2-1 per Tier-A dataset: copies / distinct media (pools) / off-site copies."""
    with db() as conn:
        rows = latest_status(conn)
        # A dataset's replica is OFF-SITE when its dest lives on a DIFFERENT agent (a remote vault).
        # That's exactly a guaranteed pair (home zfs-repl -> vault zfs-local), so reuse that detection
        # instead of relying on a `location` flag nobody sets. Keyed by the home (sending) half.
        pairs = _pair_rows(conn)
        offsite_keys = {(p["r_agent"], p["r_name"]) for p in pairs}
        dest_agent = {(p["r_agent"], p["r_name"]): p["l_agent"] for p in pairs}   # who holds the replica
        # A CONFIRMED removable copy counts as an extra on-site copy + a distinct medium for its dataset -
        # but only while FRESH (a shelved backup is only as good as its last sync). Detached is fine;
        # stale is not. Keep the freshest link per dataset name.
        now = int(time.time())
        removable_fresh = {}   # dataset name -> {(agent, drive): (fresh, stamp)}: every drive is its own copy
        for L in conn.execute("SELECT agent,removable,dataset,last_backup_ts,verify_ts FROM removable_links "
                              "WHERE confirmed=1").fetchall():
            lb = max(L["last_backup_ts"] or 0, L["verify_ts"] or 0)   # a sync OR a content-verify = known-good
            fresh = bool(lb) and (now - lb) <= REMOVABLE_STALE_D * DAY
            removable_fresh.setdefault(L["dataset"], {})[(L["agent"], L["removable"])] = (fresh, lb)
        drives_away = _datasets_away(conn, now)      # on a drive that is kept somewhere else
        drills = _drill_summary(conn)
    tiera = [r for r in rows if r["type"] == "zfs-repl" and (r["tier"] == "A")]
    # Group by SOURCE dataset: one dataset may have several repl targets (off-site vault + a local 2nd
    # copy), and 3-2-1 is a property of the DATASET, not of one replication relationship. Union the
    # pools/off-site/removable across the group so michxps (mcz + iwolf off-site + mediaz local) counts
    # once as 3 copies, not twice as two failing 2-copy cards.
    bysrc = {}
    for r in tiera:
        bysrc.setdefault(r["source"], []).append(r)
    cards = []
    for src, group in bysrc.items():
        rep = next((r for r in group if (r.get("agent") or "", r["name"]) in offsite_keys), group[0])
        # A pool is a medium on ONE host: key it by (host agent, pool name), so a home `tank` and the
        # vault's `tank` count as two copies, not one.
        pools = set(); offsite = 0
        for r in group:
            key = (r.get("agent") or "", r["name"])
            far = r.get("location") == "offsite" or key in offsite_keys
            sp = (r["source"] or "").split("/")[0]; dp = (r["dest"] or "").split("/")[0]
            if sp:
                pools.add((key[0], sp))
            if dp:
                pools.add((dest_agent.get(key, "@offsite") if far else key[0], dp))
            if far:
                offsite = 1
        copies = media = len(pools)
        drives = {}                         # confirmed removable drives holding any name in the group
        for r in group:
            for k, v in removable_fresh.get(r["name"], {}).items():
                if k not in drives or v[1] > drives[k][1]:
                    drives[k] = v
        nfresh = sum(1 for v in drives.values() if v[0])   # two drives in rotation are two copies
        copies += nfresh; media += nfresh
        rem = (nfresh > 0, 0) if drives else None
        away = any((r.get("agent") or "", r["name"]) in drives_away for r in group)
        if away:                            # that copy is the off-site one, or a second one beside a vault's
            offsite += 1
        card = dict(name=rep["name"], copies=copies, media=media, onsite=copies - offsite,
                    offsite=offsite, removable=bool(rem and rem[0]), removable_drives=nfresh,
                    pass_321=(copies >= 3 and media >= 2 and offsite >= 1),
                    note="")
        if rem and rem[0]:
            card["note"] = ("includes a removable copy, kept off-site" if away
                            else "includes a removable 2nd-media copy") if nfresh == 1 else \
                f"includes {nfresh} removable copies, one per drive" + (" (one kept off-site)" if away else "")
        elif rem and not rem[0]:
            card["note"] = "removable copy is STALE - re-sync the external drive"
        elif offsite == 0:
            card["note"] = "NO off-site copy - no remote vault holds this dataset yet"
        elif copies < 3:
            card["note"] = "off-site copy present; needs a 3rd copy for full 3-2-1"
        # The fourth line: has a copy of this dataset been read back? Separate from pass_321, which
        # stays the plain 3-2-1 count (see _drill_view for the states). No file names in here.
        rv = _drill_view([drills.get((a, src)) for a in {r.get("agent") or "" for r in group}], now, viewer=True)
        card["restore"] = {k: rv[k] for k in ("state", "line", "proven_ts", "days", "copy", "files", "copies")}
        cards.append(card)
    overall = all(c["pass_321"] for c in cards) if cards else False
    proven = [c for c in cards if c["restore"]["state"] == "proven"]
    days = [c["restore"]["days"] for c in cards if c["restore"]["days"] is not None]
    return {"pass": overall, "cards": cards,
            "restore": {"proven": len(proven), "total": len(cards),
                        "failed": sum(1 for c in cards if c["restore"]["state"] == "failed"),
                        "oldest_days": max(days) if days and len(days) == len(cards) else None},
            "explain": "3-2-1 = >=3 copies, >=2 media, >=1 off-site. A dataset counts as off-site once "
                       "a remote vault holds its replica (a different agent reports the destination), or "
                       "while a fresh copy is on a removable drive that is kept somewhere else."}

@app.get("/api/v1/backup/coverage-gap")
def coverage_gap():
    """Things backed up by nothing / not snapshotted / no off-site."""
    with db() as conn:
        rows = latest_status(conn)
        offsite_keys = {(p["r_agent"], p["r_name"]) for p in _pair_rows(conn)}  # dest held by a vault
        drives_away = _datasets_away(conn, int(time.time()))
    # SOURCE datasets that have an off-site copy via ANY of their repl targets - so a local 2nd-copy leg
    # of an already-off-site dataset (e.g. michxps -> mediaz) isn't falsely flagged "no off-site copy".
    offsite_srcs = {r["source"] for r in rows
                    if r["type"] == "zfs-repl" and ((r.get("agent") or "", r["name"]) in offsite_keys)}
    on_drive_away = {(r.get("agent") or "", r.get("source")) for r in rows
                     if (r.get("agent") or "", r["name"]) in drives_away}
    gaps = []
    for r in rows:
        # a failed restore drill is not a coverage gap: judge what the agent reported
        r["severity"] = r.get("reported_severity") or r["severity"]
        d = json.loads(r.get("detail_json") or "{}")
        reasons = d.get("reasons", [])
        # "no snapshots" on a zfs-repl really means its REMOTE dest couldn't be read (e.g. iwolf moved
        # to the vault); the source snapshot age proves the data IS snapshotted. Only flag a genuine
        # absence of SOURCE snapshots, so a replicated dataset isn't mislabeled "not snapshotted".
        if "no snapshots" in reasons and r.get("snap_age_src_s") is None:
            gaps.append(dict(name=r["name"], gap="not snapshotted", severity=r["severity"]))
        has_offsite = (r.get("location") == "offsite"
                       or ((r.get("agent") or "", r["name"]) in offsite_keys)
                       or (r["type"] == "zfs-repl" and r.get("source") in offsite_srcs)
                       or (r.get("agent") or "", r.get("source")) in on_drive_away)
        if r["type"] == "zfs-repl" and not has_offsite:
            gaps.append(dict(name=r["name"], gap="no off-site copy", severity=r["severity"]))
        if r["severity"] == "CRIT" and r["type"] == "zfs-repl":
            gaps.append(dict(name=r["name"], gap="replication stale/broken", severity="CRIT"))
    return {"gaps": gaps}

def _timeline_key(r):
    """Names a target as agent/name, so two agents' same-named targets stay apart."""
    return f"{r['agent']}/{r['name']}" if r["agent"] else r["name"]

def _timeline_grid(days):
    """Worst severity per target (see _timeline_key) per day."""
    since = int(time.time()) - days * DAY
    with db() as conn:
        q = """SELECT t.name, t.agent, s.ts, s.severity FROM status s JOIN targets t ON t.id=s.target_id
               WHERE s.ts>=? ORDER BY t.agent, t.name, s.ts"""
        grid = {}
        for r in conn.execute(q, (since,)):
            key = _timeline_key(r)
            day = time.strftime("%Y-%m-%d", time.localtime(r["ts"]))
            cell = grid.setdefault(key, {}).setdefault(day, "OK")
            if SEV_ORDER.get(r["severity"], 9) < SEV_ORDER.get(cell, 9):
                grid[key][day] = r["severity"]  # worst wins per day
    return grid

@app.get("/api/v1/backup/timeline")
def timeline(days: int = 14):
    return {"days": days, "grid": _timeline_grid(days)}

# ---------------- control plane: agents report status + poll intents (token-authed) ----------------
# The API never touches ZFS/borg/disks. Agents (local + remote) do all host work and talk HTTP.
import subprocess
NOTIFY_SH = os.environ.get("NOTIFY_SH", str(HERE.parent / "phase0" / "notify.sh"))
ALLOWED_ACTIONS = {"snapshot", "sync", "scrub", "pull", "backup-now", "removable-scan",
                   "removable-verify", "removable-relocate",
                   "recover-points", "recover-search", "recover-deleted", "restore",
                   "recover-walk",       # on-demand deleted-files walk that FILLS the stored manifest
                   "recover-versions",   # folder-wide file version history (enumerate + batch httm)
                   "recover-dirtree",    # cheap folder tree (os.scandir dirs) that seeds the browser
                   "aide-accept",        # acknowledge AIDE pending integrity change(s)
                   "pool-accept",        # accept a pool's current error counts as its alert baseline
                   "restore-drill"}      # read a few files back from a copy and compare (read-only)
STATUS_INGEST_COLS = ["snap_age_src_s","snap_age_dst_s","repl_lag_s","pool_health","pool_cap_pct",
    "last_scrub_ts","usedbysnapshots","compressratio","key_status","archive_count","dedup_ratio",
    "logical_size","physical_size","last_check_ts","last_check_result","lock_state","handler_type",
    "handler_result","last_run_ts","detail_json","last_error"]

async def _json(request):
    try:
        return await request.json()
    except Exception:
        raise HTTPException(400, "invalid JSON body")

def _one_line(s):
    """Control characters (CR, LF, tabs, ...) become spaces: for anything that ends up in a header."""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(s or "")).strip()

def dispatch_alert(sev, title, body, key, info_email=False, force_gotify=False, cooldown=None,
                   force_email=False):
    """Central alerting - the API is the only place email/Gotify go out (agents carry no creds).
    force_gotify: push to Gotify even for a WARN/INFO (used by the removable 2nd-leg reminder + its
    'refreshed' confirmation, so they reach your phone, not just email). cooldown: per-key window in
    seconds overriding notify.sh's severity default (e.g. weekly re-nudge, or 0 for a one-shot notice).
    force_email: mail it now whatever EMAIL_<severity> says, for a message someone asked for by name."""
    if not os.path.exists(NOTIFY_SH):
        return
    if sev == "INFO" and not (info_email or force_gotify or force_email):
        return
    env = dict(os.environ)
    if info_email:
        env["NOTIFY_INFO_EMAIL"] = "1"
    if force_gotify:
        env["NOTIFY_FORCE_GOTIFY"] = "1"
    if force_email:
        env["NOTIFY_FORCE_EMAIL"] = "1"
    if cooldown is not None:
        env["NOTIFY_COOLDOWN"] = str(int(cooldown))
    # The title becomes a mail Subject: header and carries agent-supplied names, so no line breaks
    # (a newline there could add a Bcc:). notify.sh strips them too; this covers any other transport.
    title = _one_line(title); key = _one_line(key)
    try:
        subprocess.run(["bash", NOTIFY_SH, sev, title, body or sev, key], env=env, timeout=30)
    except Exception:
        pass

# ---- notify self-test heartbeat (dead-man's-switch on the ALERTER ITSELF) ----
# cairn's alerting once died silently on placeholder notify config. A liveness ping wouldn't have
# caught it (the API was up, only DELIVERY was broken), so this periodically verifies the real
# delivery path (notify_selftest) and pushes the verdict to an uptime-kuma Push monitor. Kuma is an
# independent watchdog with its own channels: if cairn can't reach you, Kuma can. Disabled unless
# CAIRN_KUMA_PUSH_URL is set (e.g. http://uptime-kuma:3001/api/push/<token>).
KUMA_PUSH_URL = os.environ.get("CAIRN_KUMA_PUSH_URL", "").strip()
KUMA_INTERVAL = max(30, int(os.environ.get("CAIRN_KUMA_INTERVAL", "60")))  # seconds between beats
_LAST_HEARTBEAT = None   # last run_once() result, for GET /heartbeat + dashboard visibility

def _heartbeat_once():
    """One heartbeat cycle (blocking I/O); stores + logs the result. Safe to call off the loop or
    on demand from the endpoint."""
    global _LAST_HEARTBEAT
    res = notify_selftest.run_once(os.environ, KUMA_PUSH_URL or None)
    _LAST_HEARTBEAT = res
    tag = "ok" if res["ok"] else "FAIL"
    kuma = (f"kuma={res['kuma_code']}" if res.get("kuma_code") else
            (f"kuma-err={res['kuma_err']}" if res.get("kuma_err") and KUMA_PUSH_URL else "kuma=off"))
    print(f"[heartbeat:{tag}] {res['msg']} ({res['ping_ms']}ms, {kuma})", flush=True)
    return res

def _start_heartbeat_task():
    """Launch the periodic notify self-test loop (called from the lifespan startup). No-op unless
    CAIRN_KUMA_PUSH_URL is configured."""
    if not KUMA_PUSH_URL:
        print("[heartbeat] CAIRN_KUMA_PUSH_URL unset - notify self-test heartbeat disabled", flush=True)
        return
    import asyncio
    async def _loop():
        loop = asyncio.get_event_loop()
        while True:
            try:
                await loop.run_in_executor(None, applog.in_job("heartbeat")(_heartbeat_once))   # blocking I/O off the event loop
            except Exception as e:
                print(f"[heartbeat] loop error: {e}", flush=True)
            await asyncio.sleep(KUMA_INTERVAL)
    asyncio.get_event_loop().create_task(_loop())
    print(f"[heartbeat] notify self-test heartbeat every {KUMA_INTERVAL}s -> uptime-kuma", flush=True)

# ---- quiet-change alarm ----
# Off unless CAIRN_CHURN_ALARM is on: nothing is computed, shown or sent. GET /api/v1/backup/churn works
# either way and says what it would report. Reads only status rows agents already send.
CHURN_ON = os.environ.get("CAIRN_CHURN_ALARM", "off").strip().lower() in ("1", "on", "true", "yes")
CHURN_EVERY_S = 3600
_CHURN = {}              # (agent, dataset) -> finding, from the last hourly look

def _churn_scan(conn, now=None):
    """One entry per ZFS dataset an agent sends or watches: {agent, name, dataset, days, finding}. Received
    copies are left out, since their source speaks for them. A parent whose finding is mostly a child's
    (`used` includes children) is left to the child."""
    now = now or int(time.time()); out = {}
    ts = [dict(r) for r in conn.execute(
        "SELECT t.id, t.name, t.type, t.source, t.dest, IFNULL(t.agent,'') agent, "
        "(SELECT detail_json FROM status WHERE target_id=t.id ORDER BY ts DESC LIMIT 1) detail_json "
        "FROM targets t WHERE t.enabled=1 AND t.type IN ('zfs-repl','zfs-local') AND t.source IS NOT NULL "
        "ORDER BY t.type='zfs-local', t.id").fetchall()]       # a replication target speaks first
    dests = {t["dest"] for t in ts if t["type"] == "zfs-repl" and t["dest"]}
    for t in ts:
        k = (t["agent"], t["source"]); d = _detail(t)
        if k in out or (t["type"] == "zfs-local" and (d.get("pool_only") or d.get("source_agent") or t["source"] in dests)):
            continue
        samples = churn.clean(tuple(r) for r in conn.execute(
            "SELECT ts, physical_size, logical_size FROM status WHERE target_id=? AND ts>=? ORDER BY ts",
            (t["id"], now - (churn.BASE_DAYS + churn.HOLD_DAYS + 2) * DAY)))
        out[k] = {"agent": t["agent"], "name": t["name"], "dataset": t["source"],
                  "days": churn.measured_days(samples), "finding": churn.check(samples)}
    for (ag, ds), e in out.items():
        f = e["finding"]
        if f and f["kind"] == "written" and any(
                a == ag and c.startswith(ds + "/") and x["finding"] and x["finding"]["kind"] == "written"
                and x["finding"]["amount"] >= f["amount"] / 2 for (a, c), x in out.items()):
            e["finding"] = None
    for e in out.values():
        if e["finding"]:
            e["finding"].update(_churn_words(e["finding"]))
    return list(out.values())

def _churn_words(f):
    """title, line and sub of a finding, in words."""
    size = lambda b: _cap(b) if b >= 1e6 else "almost nothing"
    over = "a day" if f["days"] < 1.5 else f"{f['days']:.0f} days"
    if f["kind"] == "removed":
        return {"title": "far more deleted than usual",
                "line": f"{f['share']:.0%} of the data was deleted within {over}",
                "sub": f"{size(f['amount'])} gone; on a usual day {size(f['usual'])}"}
    if f["kind"] == "written":
        return {"title": "far more changed than usual", "line": f"{size(f['amount'])} written within {over}",
                "sub": f"on a usual day {size(f['usual'])}"}
    amount = size(f["amount"])
    return {"title": "no changes, unlike usual", "line": f"{amount[0].upper()}{amount[1:]} written for {over}",
            "sub": f"on a usual day {size(f['usual'])}; check that what writes here is still running"}

def _churn_once():
    """Look at every dataset, remember the findings for the cards, and alert. One alert per dataset and
    kind for as long as the finding can stay up; more of the same after that alerts again."""
    global _CHURN
    with db() as conn:
        found = [e for e in _churn_scan(conn) if e["finding"]]
    _CHURN = {(e["agent"], e["dataset"]): e["finding"] for e in found}
    for e in found:
        f = e["finding"]; urgent = f["kind"] != "quiet"
        what = ("\nIf this wasn't you: stop replication and snapshot pruning before they carry it further, "
                "then look at the older snapshots." if urgent else "")
        dispatch_alert("WARN", f"{e['name']}: {f['title']}",
                       f"[{e['agent']}] {e['dataset']}: {f['line']} ({f['sub']}).{what}",
                       f"churn-{e['agent']}-{e['name']}-{f['kind']}", force_gotify=urgent,
                       cooldown=(churn.HOLD_DAYS + 1) * DAY)
    return found

def _start_churn_task():
    """Launch the hourly look (called from lifespan startup). No-op unless CAIRN_CHURN_ALARM is on."""
    if not CHURN_ON:
        print("[churn] CAIRN_CHURN_ALARM is off - quiet-change alarm disabled", flush=True)
        return
    import asyncio
    async def _loop():
        loop = asyncio.get_event_loop()
        while True:
            try:
                await loop.run_in_executor(None, applog.in_job("churn")(_churn_once))
            except Exception as e:
                print(f"[churn] loop error: {e}", flush=True)
            await asyncio.sleep(CHURN_EVERY_S)
    asyncio.get_event_loop().create_task(_loop())
    print("[churn] quiet-change alarm: checking every hour", flush=True)

@app.get("/api/v1/backup/churn")
def churn_view():
    """What the quiet-change alarm sees now, whether or not it is on: per dataset, the measured days behind
    "usual" (it needs `min_days`) and the finding, if any. Sends nothing. (auth: admin/viewer)"""
    with db() as conn:
        return {"enabled": CHURN_ON, "min_days": churn.MIN_DAYS, "datasets": _churn_scan(conn)}

# ---- daily email-digest flush ----
# Notices routed to 'digest' (EMAIL_WARN=digest etc. in notify.sh) accumulate in a spool file;
# this loop asks notify.sh to send ONE summary email per day, at/after CAIRN_DIGEST_HOUR local.
# The scheduler is on by default (hour 8) but is a pure no-op until something is routed to digest
# (empty spool -> notify.sh --flush-digest sends nothing). Set CAIRN_DIGEST_HOUR=off to disable.
STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/cairn")
_DIGEST_HOUR_RAW = os.environ.get("CAIRN_DIGEST_HOUR", os.environ.get("DIGEST_HOUR", "8")).strip().lower()
try:
    DIGEST_HOUR = int(_DIGEST_HOUR_RAW) if _DIGEST_HOUR_RAW not in ("", "off", "none") else None
    if DIGEST_HOUR is not None and not (0 <= DIGEST_HOUR <= 23):
        DIGEST_HOUR = None
except ValueError:
    DIGEST_HOUR = None

def _digest_flush_once():
    """Flush the digest spool at most once per calendar day, at/after DIGEST_HOUR local. The compose/
    send/atomic-spool-claim lives in notify.sh --flush-digest; this only decides WHEN, using a
    per-day stamp file so a mid-day restart never double-sends and a late start still sends once."""
    if DIGEST_HOUR is None or not os.path.exists(NOTIFY_SH):
        return
    nowt = time.localtime()
    if nowt.tm_hour < DIGEST_HOUR:
        return
    today = time.strftime("%Y-%m-%d", nowt)
    stamp = os.path.join(STATE_DIR, "digest-last-flush")
    try:
        with open(stamp) as f:
            if f.read().strip() == today:
                return
    except OSError:
        pass
    try:
        r = subprocess.run(["bash", NOTIFY_SH, "--flush-digest"], env=dict(os.environ), timeout=60)
        ok = r.returncode == 0   # notify.sh exits 0 on sent OR empty spool, non-zero when the send failed
    except Exception:
        ok = False
    if not ok:
        return   # no stamp: the next tick retries (notify.sh restored the spool), so it isn't a day late
    try:   # stamp once the flush succeeded, whether or not the spool had anything
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(stamp, "w") as f:
            f.write(today)
    except OSError:
        pass

def _start_digest_task():
    """Launch the once-daily digest flush loop (called from lifespan startup). No-op if disabled."""
    if DIGEST_HOUR is None:
        print("[digest] CAIRN_DIGEST_HOUR=off - daily email digest disabled", flush=True)
        return
    import asyncio
    async def _loop():
        loop = asyncio.get_event_loop()
        while True:
            try:
                await loop.run_in_executor(None, applog.in_job("digest")(_digest_flush_once))
            except Exception as e:
                print(f"[digest] loop error: {e}", flush=True)
            await asyncio.sleep(60)
    asyncio.get_event_loop().create_task(_loop())
    print(f"[digest] daily email-digest flush at {DIGEST_HOUR:02d}:00 local", flush=True)

# ---- weekly all-clear ----
# Off unless CAIRN_ALL_CLEAR is on (Sunday) or a weekday: nothing is sent. One message a week, at/after
# CAIRN_ALL_CLEAR_HOUR local, by mail and push. It says "all clear" only when nothing at all speaks against it
# (allclear.py), and otherwise says what does. GET /api/v1/backup/all-clear shows it at any time.
try:
    ALL_CLEAR_DAY = allclear.parse_day(os.environ.get("CAIRN_ALL_CLEAR", "off"))
except ValueError as e:
    ALL_CLEAR_DAY = None
    print(f"[all-clear] CAIRN_ALL_CLEAR={e} is not on, off or a weekday - treated as off", flush=True)
try:
    ALL_CLEAR_HOUR = int(os.environ.get("CAIRN_ALL_CLEAR_HOUR", "").strip() or 9)
    if not (0 <= ALL_CLEAR_HOUR <= 23):
        raise ValueError
except ValueError:
    ALL_CLEAR_HOUR = 9
    print("[all-clear] CAIRN_ALL_CLEAR_HOUR is not an hour from 0 to 23 - using 9", flush=True)
ALL_CLEAR_SETTLE_S = 1200   # after a start, agents get this long to check in before they are judged
_ALL_CLEAR_SENT = None      # the date it last went out, should the stamp file not be writable

def _all_clear(conn, now=None):
    """This week's message as it would read now: {clear, title, body, problems}. Sends nothing."""
    now = now or int(time.time())
    rows = latest_status(conn)
    for r in rows:
        r["why"] = _one_line(_reason(r))[:200]
    pair_views, paired = pairing(conn, rows)
    by = {(r["agent"], r["name"]): r for r in rows}
    # From `targets`, not from latest_status: a target with no report at all must not go unnoticed.
    targets = []
    for t in conn.execute("SELECT name, type, agent, location FROM targets WHERE enabled=1 ORDER BY name").fetchall():
        r = by.get((t["agent"], t["name"]))
        targets.append(r or dict(t, ts=None, severity=None))
    hidden = _retired_rows(conn)
    having = {t["agent"] for t in targets} | {t["agent"] for t in hidden}
    agents = [dict(a, has_targets=a["name"] in having) for a in agent_states(conn, now)]
    # Disabled but not hidden = its agent stopped reporting it. Said for a week (and a day, for late sends):
    # either it was taken out on purpose, or a backup has quietly gone.
    gone = [dict(r) for r in conn.execute(
        "SELECT t.name, t.agent, MAX(s.ts) ts FROM targets t JOIN status s ON s.target_id=t.id "
        "WHERE t.enabled=0 AND NOT EXISTS (SELECT 1 FROM target_retired x WHERE x.agent=t.agent AND x.name=t.name) "
        "GROUP BY t.id HAVING MAX(s.ts)>=? ORDER BY t.name", (now - 8 * DAY,)).fetchall()]
    copies = _dataset_copies(conn, rows, now)
    unusual = [f"{ds}: {f['title']}" for (_, ds), f in sorted(_CHURN.items())]
    probs = [_one_line(p) for p in
             allclear.problems(now, agents, targets, pair_views, paired, copies, gone, unusual, _in_words)]
    probs += [f"{_one_line(x['name'])}: not monitored, {x['why']}" for _, v in sorted(_REFUSED_NAMES.items()) for x in v]
    title, body = allclear.message(now, 6 if ALL_CLEAR_DAY is None else ALL_CLEAR_DAY, targets, probs, copies,
                                   [t["name"] for t in hidden], _in_words)
    return {"clear": not probs, "title": title, "body": body, "problems": probs}

def _all_clear_once():
    """Send this week's message if it is time and it has not gone out today. Stamped before sending: a crash in
    between costs one message, and a missing one is noticed, where a loop would send it over and over."""
    global _ALL_CLEAR_SENT
    t = time.localtime(); stamp = os.path.join(STATE_DIR, "all-clear-last-sent")
    last = _ALL_CLEAR_SENT
    if last is None:
        try:
            with open(stamp) as f:
                last = f.read().strip()
        except OSError:
            pass
    if not allclear.due(t, ALL_CLEAR_DAY, ALL_CLEAR_HOUR, last):
        return None
    with db() as conn:
        m = _all_clear(conn)
    _ALL_CLEAR_SENT = time.strftime("%Y-%m-%d", t)
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(stamp, "w") as f:
            f.write(_ALL_CLEAR_SENT)
    except OSError as e:
        print(f"[all-clear] could not write {stamp}: {e}", flush=True)
    dispatch_alert("INFO", m["title"], m["body"], "all-clear", force_gotify=True, force_email=True, cooldown=0)
    print(f"[all-clear] sent: {m['title']}", flush=True)
    return m

def _start_all_clear_task():
    """Launch the weekly message loop (called from lifespan startup). No-op unless CAIRN_ALL_CLEAR is set."""
    if ALL_CLEAR_DAY is None:
        print("[all-clear] CAIRN_ALL_CLEAR is off - weekly all-clear message disabled", flush=True)
        return
    import asyncio
    async def _loop():
        loop = asyncio.get_event_loop()
        await asyncio.sleep(ALL_CLEAR_SETTLE_S)
        while True:
            try:
                await loop.run_in_executor(None, applog.in_job("all-clear")(_all_clear_once))
            except Exception as e:
                print(f"[all-clear] loop error: {e}", flush=True)
            await asyncio.sleep(300)
    asyncio.get_event_loop().create_task(_loop())
    print(f"[all-clear] weekly message on {allclear.DAYS[ALL_CLEAR_DAY]} at {ALL_CLEAR_HOUR:02d}:00 local", flush=True)

@app.get("/api/v1/backup/all-clear")
def all_clear_view():
    """What the weekly message would say now, whether or not it is on. Sends nothing. (auth: admin/viewer)"""
    with db() as conn:
        m = _all_clear(conn)
    return dict(m, enabled=ALL_CLEAR_DAY is not None, hour=ALL_CLEAR_HOUR,
                day=None if ALL_CLEAR_DAY is None else allclear.DAYS[ALL_CLEAR_DAY])

# ---- nightly database backup ----
# A file-level backup (borg, restic, rsync) that reads cairn.db while it is being written can capture
# a torn copy. Once a night, at/after CAIRN_DB_BACKUP_HOUR local, write a consistent snapshot with
# VACUUM INTO next to the database (CAIRN_DB_BACKUP_DIR, default <db dir>/backups), check it, and
# keep the newest CAIRN_DB_BACKUP_KEEP. Restore = stop cairn, copy a snapshot over cairn.db (and
# delete any cairn.db-wal / -shm), start cairn. CAIRN_DB_BACKUP_HOUR=off disables it.
_DB_BACKUP_HOUR_RAW = os.environ.get("CAIRN_DB_BACKUP_HOUR", "2").strip().lower()
try:
    DB_BACKUP_HOUR = int(_DB_BACKUP_HOUR_RAW) if _DB_BACKUP_HOUR_RAW not in ("", "off", "none") else None
    if DB_BACKUP_HOUR is not None and not (0 <= DB_BACKUP_HOUR <= 23):
        DB_BACKUP_HOUR = None
except ValueError:
    DB_BACKUP_HOUR = None
DB_BACKUP_KEEP = max(1, int(os.environ.get("CAIRN_DB_BACKUP_KEEP", "3") or 3))

# The last nightly copy that was skipped or failed, shown by fleet_doctor until a later run succeeds
# (or finds today's copy already there). In memory only: the loop retries every 5 minutes, so a
# restart re-learns it. {"ts", "problem"} or None.
_DB_BACKUP_PROBLEM = None

def _db_backup_note(problem):
    global _DB_BACKUP_PROBLEM
    _DB_BACKUP_PROBLEM = {"ts": int(time.time()), "problem": problem} if problem else None

def _db_backup_once(force=False):
    """Write today's snapshot if it isn't there yet. Returns the path written, or None.
    Skips (and says why) when free space is under twice the database size, so a backup can
    never be what fills the disk."""
    nowt = time.localtime()
    if not force and (DB_BACKUP_HOUR is None or nowt.tm_hour < DB_BACKUP_HOUR):
        return None
    if not os.path.exists(DB):
        return None
    today = time.strftime("%Y-%m-%d", nowt)
    dest = os.path.join(DB_BACKUP_DIR, f"cairn-{today}.db")
    if os.path.exists(dest):
        _db_backup_note(None)
        return None
    os.makedirs(DB_BACKUP_DIR, exist_ok=True)
    for f in os.listdir(DB_BACKUP_DIR):     # what a copy cut short left behind, whatever day it was
        if re.fullmatch(r"cairn-\d{4}-\d\d-\d\d\.db\.tmp(-journal)?", f):
            os.remove(os.path.join(DB_BACKUP_DIR, f))
    need = 2 * os.path.getsize(DB)
    st = os.statvfs(DB_BACKUP_DIR)
    free = st.f_bavail * st.f_frsize
    if free < need:
        print(f"[db-backup] SKIPPED: {free >> 20} MiB free, need {need >> 20} MiB", flush=True)
        _db_backup_note(f"tonight's database copy was skipped: {free >> 20} MiB free, needs {need >> 20} MiB")
        return None
    tmp = dest + ".tmp"
    t0 = time.time()
    conn = sqlite3.connect(DB, timeout=60)
    try:
        conn.execute("VACUUM INTO ?", (tmp,))
    except sqlite3.Error:       # the disk filled up: don't let half a copy keep it full
        for f in (tmp, tmp + "-journal"):
            if os.path.exists(f):
                os.remove(f)
        raise
    finally:
        conn.close()
    chk = sqlite3.connect(tmp)
    try:
        ok = chk.execute("PRAGMA quick_check").fetchone()[0]
    finally:
        chk.close()
    if ok != "ok":
        os.remove(tmp)
        print(f"[db-backup] FAILED quick_check on the snapshot: {ok}", flush=True)
        _db_backup_note(f"tonight's database copy failed its integrity check: {ok}")
        return None
    os.replace(tmp, dest)
    _db_backup_note(None)
    snaps = sorted(f for f in os.listdir(DB_BACKUP_DIR) if f.startswith("cairn-") and f.endswith(".db"))
    for old in snaps[:-DB_BACKUP_KEEP]:
        os.remove(os.path.join(DB_BACKUP_DIR, old))
    print(f"[db-backup] wrote {dest} ({os.path.getsize(dest) >> 20} MiB, {time.time() - t0:.0f}s), "
          f"keeping {min(len(snaps), DB_BACKUP_KEEP)}", flush=True)
    return dest

def _start_db_backup_task():
    """Launch the nightly database snapshot loop (called from lifespan startup). No-op if disabled."""
    if DB_BACKUP_HOUR is None:
        print("[db-backup] CAIRN_DB_BACKUP_HOUR=off - nightly database snapshot disabled", flush=True)
        return
    import asyncio
    async def _loop():
        loop = asyncio.get_event_loop()
        while True:
            try:
                await loop.run_in_executor(None, applog.in_job("db-backup")(_db_backup_once))
            except Exception as e:
                print(f"[db-backup] loop error: {e}", flush=True)
                _db_backup_note(f"the nightly database copy errored: {_one_line(str(e))[:200]}")
            await asyncio.sleep(300)
    asyncio.get_event_loop().create_task(_loop())
    print(f"[db-backup] nightly snapshot at {DB_BACKUP_HOUR:02d}:00 local -> {DB_BACKUP_DIR} "
          f"(keep {DB_BACKUP_KEEP})", flush=True)

# ---- agent liveness (dead-man's-switch for remote agents e.g. the off-site vault) ----
AGENT_STALE_FACTOR = int(os.environ.get("CAIRN_AGENT_STALE_FACTOR", "3"))     # missed N cycles -> WARN
AGENT_MISS_FACTOR = int(os.environ.get("CAIRN_AGENT_MISS_FACTOR", "8"))       # missed N cycles -> CRIT
AGENT_STALE_FLOOR = int(os.environ.get("CAIRN_AGENT_STALE_FLOOR", "600"))     # min WARN threshold (s)

def _ago_s(s):
    s = int(s)
    if s < 90:     return f"{s}s"
    if s < 5400:   return f"{s//60}m"
    if s < 172800: return f"{s//3600}h"
    return f"{s//86400}d"

UPDATE_STATES = ("running", "failed", "unchanged")      # what a tile says something about; "ok" shows as the version

def _note_update(conn, agent, payload, was_version, now):
    """Keep how this agent's last self-update went, and return the id of the update to ask it for (False =
    none). An agent that sends `update` with its reports says which request it has, so a request stays until
    then: the answer that carried it may never have arrived. An agent before 0.65.5 can't say, so it is
    asked once, or it would update again at every report."""
    row = conn.execute("SELECT update_requested,update_json,agent_version FROM agents WHERE name=?", (agent,)).fetchone()
    asked, prev = int(row["update_requested"] or 0), _json_obj(row["update_json"])
    ask = asked
    if "update" in payload:
        u = payload["update"] if isinstance(payload["update"], dict) else {}
        rid, state = u.get("id"), u.get("state")
        rid = rid if isinstance(rid, int) else 0
        if asked and rid == asked:
            ask = asked = 0
        note = None
        if rid and isinstance(state, str) and state in UPDATE_STATES:
            same = prev.get("id") == rid and prev.get("state") == state
            note = {"id": rid, "state": state, "ts": prev.get("ts") if same else now,
                    "output": str(u.get("output") or "")[-1500:]}
    else:
        note = prev if row["agent_version"] == was_version else None
        if asked:
            note, asked = {"state": "sent", "ts": now}, 0
    conn.execute("UPDATE agents SET update_requested=?, update_json=? WHERE name=?",
                 (asked, json.dumps(note) if note else None, agent))
    return ask or False

def _json_obj(s):
    try:
        d = json.loads(s or "{}")
    except ValueError:
        return {}
    return d if isinstance(d, dict) else {}

def _update_note(asked, u, ver, due, now):
    """One line for an outdated agent's tile on the update somebody pressed, or None."""
    state, ago = u.get("state"), _ago(u.get("ts"))
    if asked:
        return "Update asked for. It starts at the agent's next check-in."
    if state == "running":
        return f"Updating (started {ago})."
    if state == "failed":
        return f"Update failed {ago}."
    if state == "unchanged":
        return f"The update {ago} found no newer code. Still on {ver}."
    if state == "sent":     # an agent before 0.65.5, which can't say how it went
        if now - (u.get("ts") or 0) < 2 * due + 300:
            return f"Update sent {ago}."
        return f"Update sent {ago}, but the agent is still on {ver}. Run ./install.sh --update on its host to see why."
    return None

def agent_states(conn, now=None):
    """Per-agent liveness: OK / WARN (missed a few report cycles) / CRIT (long silent).
    Threshold scales off each agent's own reported interval so a slow vault and a 120s
    local agent are both judged fairly."""
    now = now or int(time.time())
    out = []
    for a in conn.execute(
            "SELECT name,can_execute,last_report_ts,report_interval,agent_version,update_requested,update_json "
            "FROM agents ORDER BY name").fetchall():
        due = a["report_interval"] or 120
        stale_after = max(due * AGENT_STALE_FACTOR, AGENT_STALE_FLOOR)
        miss_after = max(due * AGENT_MISS_FACTOR, AGENT_STALE_FLOOR * 2)
        last = a["last_report_ts"] or 0
        age = now - last
        sev = "CRIT" if age >= miss_after else "WARN" if age >= stale_after else "OK"
        ver = a["agent_version"]
        outdated = bool(ver and ver != CAIRN_VERSION)
        upd = _json_obj(a["update_json"]) if outdated else {}      # up to date: nothing left to say
        out.append(dict(name=a["name"], can_execute=bool(a["can_execute"]), last_report_ts=last,
                        report_interval=due, age_s=age, severity=sev, stale_after=stale_after,
                        version=ver, outdated=outdated, server_version=CAIRN_VERSION,
                        update_note=_update_note(a["update_requested"], upd, ver, due, now) if outdated else None,
                        update_output=None if a["update_requested"] else upd.get("output") or None))
    return out

def _alert_key(conn, agent, name):
    """The cooldown key of a target's alerts. Two agents may share a target name (a replication pair): each
    half needs its own, or one half's alert keeps the other's quiet. A name of its own keeps the plain key."""
    shared = conn.execute("SELECT 1 FROM targets WHERE name=? AND agent<>? AND enabled=1 LIMIT 1",
                          (name, agent)).fetchone()
    return f"cairn-{name}@{agent}" if shared else f"cairn-{name}"

AGENT_WATCH_S = 300            # how often silence is looked for when nothing reports at all
AGENT_WATCH_SETTLE_S = 1200    # after a start, agents get this long to check in before they are judged

def _agent_watch_once():
    with db() as conn:
        _reap_agents(conn, int(time.time()))

def _start_agent_watch_task():
    """Look for silent agents on a timer too. Reports alone can't do it: with one agent, or with all of
    them silent, no report comes in to notice the silence."""
    import asyncio
    async def _loop():
        loop = asyncio.get_event_loop()
        await asyncio.sleep(AGENT_WATCH_SETTLE_S)
        while True:
            try:
                await loop.run_in_executor(None, applog.in_job("agent-watch")(_agent_watch_once))
            except Exception as e:
                print(f"[agent-watch] loop error: {e}", flush=True)
            await asyncio.sleep(AGENT_WATCH_S)
    asyncio.get_event_loop().create_task(_loop())

def _reap_agents(conn, now):
    """Alert on any agent that has gone silent past its threshold. Runs on every report and on a timer
    (_start_agent_watch_task); dispatch_alert's per-key cooldown prevents repeat spam."""
    for a in agent_states(conn, now):
        if a["severity"] in ("WARN", "CRIT"):
            dispatch_alert(a["severity"], f"agent '{a['name']}' not reporting",
                           f"last check-in {_ago_s(a['age_s'])} ago "
                           f"(expects every {_ago_s(a['report_interval'])})",
                           f"agent-stale-{a['name']}")

HOST_CONFLICT_TTL = 86400   # a duplicate-agent finding stays up this long after the last flip

def _note_host_conflict(conn, agent, hostname, now):
    """Two processes reporting under ONE agent name (typically a container agent next to the systemd
    one) alternate hostnames. A flip while the previous host is still reporting is recorded so the
    fleet check can name both hosts; a one-off move to a new box (old host long silent) isn't."""
    if not hostname:
        return
    prev = conn.execute("SELECT hostname,last_report_ts,report_interval FROM agents WHERE name=?",
                        (agent,)).fetchone()
    if not prev or not prev["hostname"] or prev["hostname"] == hostname:
        return
    if now - (prev["last_report_ts"] or 0) < max(2 * (prev["report_interval"] or 120), AGENT_STALE_FLOOR):
        conn.execute("UPDATE agents SET host_conflict=?, host_conflict_ts=? WHERE name=?",
                     (f"{prev['hostname']} and {hostname}", now, agent))

def _detail(r):
    try:
        d = json.loads(r.get("detail_json") or "{}")
        return d if isinstance(d, dict) else {}
    except (ValueError, TypeError):
        return {}

def fleet_doctor(conn, now=None):
    """Config problems only the control plane can see, because they span agents: a dest_agent naming
    no agent, a home->vault replication with no receiving half, a pair whose names disagree (the vault's
    Replicate now pulls by target name), a receiver nothing sends to, two agents sharing a name,
    agents behind the server version. Each finding: {severity, agent, target, problem, fix}."""
    now = now or int(time.time())
    out = []
    def add(sev, agent, target, problem, fix, kind="config"):
        out.append({"severity": sev, "agent": agent, "target": target, "problem": problem, "fix": fix,
                    "kind": kind})
    states = {a["name"]: a for a in agent_states(conn, now)}
    known = sorted(states)
    for a in conn.execute("SELECT name,host_conflict,host_conflict_ts FROM agents").fetchall():
        if a["host_conflict"] and now - (a["host_conflict_ts"] or 0) < HOST_CONFLICT_TTL:
            add("CRIT", a["name"], None,
                f"two agents report as '{a['name']}' (hosts {a['host_conflict']}), overwriting each other's cards",
                "stop the extra one (a container agent next to the systemd agent: `podman compose down`, then "
                "`podman compose up -d api`), or give each box its own CAIRN_AGENT_NAME")
    for st in states.values():
        if st["severity"] != "OK":
            add(st["severity"], st["name"], None, f"agent '{st['name']}' hasn't reported for {_ago_s(st['age_s'])}",
                "on that host: systemctl --user status cairn-agent, then phase1/doctor.py")
        v, sv = st.get("version"), CAIRN_VERSION
        if v and v != sv:
            vt = lambda x: tuple(int(p) for p in x.split(".") if p.isdigit())
            if vt(v) < vt(sv):
                add("WARN", st["name"], None, f"agent '{st['name']}' runs {v}, the server runs {sv}",
                    "press Update on its Agents row, or git pull + restart the agent on that host", "version")
            else:
                add("WARN", st["name"], None, f"agent '{st['name']}' runs {v}, newer than the server ({sv})",
                    "rebuild the API on its host: git pull, then `podman compose up -d --build api`", "version")
    for ag, names in sorted(_REFUSED_NAMES.items()):
        for x in names:
            add("WARN", ag, _one_line(x["name"]), f"this target is not monitored: {x['why']}",
                f"rename it in {ag}'s targets.yaml, without quotes or control characters")
    rows = latest_status(conn)
    repl = [r for r in rows if r["type"] == "zfs-repl"]
    local = [r for r in rows if r["type"] == "zfs-local"]
    for r in repl:
        d = _detail(r); ag = r.get("agent") or ""
        da = d.get("dest_agent") or d.get("paired")   # agents before 0.38 only send `paired`
        if not da:
            recv = [l for l in local if l.get("source") == r.get("dest") and (l.get("agent") or "") != ag]
            if recv:
                add("INFO", ag, r["name"],
                    f"'{r['name']}' is paired with '{recv[0]['agent']}' but has no dest_agent, so it reports UNKNOWN",
                    f"add `dest_agent: {recv[0]['agent']}` to '{r['name']}' in {ag}'s targets.yaml")
            continue
        if da not in states:
            add("CRIT", ag, r["name"], f"'{r['name']}' has dest_agent '{da}', which isn't an agent cairn knows "
                f"(agents: {', '.join(known)})", "set dest_agent to the vault's CAIRN_AGENT_NAME exactly")
            continue
        theirs = [l for l in local if (l.get("agent") or "") == da]
        recv = [l for l in theirs if l.get("source") == r.get("dest")]
        if not recv:
            leaf = (r.get("dest") or "").rsplit("/", 1)[-1]
            near = [l for l in theirs if (l.get("source") or "").rsplit("/", 1)[-1] == leaf or l["name"] == r["name"]]
            hint = (f" ('{near[0]['name']}' there watches {near[0]['source']}: one of the two dataset names is wrong)"
                    if near else "")
            add("WARN", ag, r["name"], f"'{r['name']}' sends to {r.get('dest')} on '{da}', but '{da}' has no zfs-local "
                f"watching {r.get('dest')}, so the pair doesn't join{hint}",
                f"on '{da}' add `- {{ name: {r['name']}, type: zfs-local, source: {r.get('dest')}, source_agent: {ag} }}` "
                f"and restart its agent")
            continue
        l = recv[0]; ld = _detail(l)
        if l["name"] != r["name"]:
            add("WARN", da, l["name"], f"'{da}' calls the copy of '{r['name']}' '{l['name']}': the pull SET is named "
                f"'{r['name']}', so Replicate now on '{da}' (which pulls by target name) finds nothing",
                f"rename '{l['name']}' to '{r['name']}' in {da}'s targets.yaml")
        if not ld.get("source_agent"):
            add("WARN", da, l["name"], f"'{l['name']}' on '{da}' has no source_agent, so cairn doesn't treat it as a pulled copy (its Snapshot isn't refused, and the doctor and sanoid-setup can't tell it's a copy)",
                f"add `source_agent: {ag}` to '{l['name']}' in {da}'s targets.yaml")
        elif ld["source_agent"] != ag:
            add("WARN", da, l["name"], f"'{l['name']}' says source_agent '{ld['source_agent']}' but '{ag}' sends it",
                f"set `source_agent: {ag}`")
    for l in local:
        sa = _detail(l).get("source_agent")
        if not sa:
            continue
        if sa not in states:
            add("WARN", l.get("agent"), l["name"], f"'{l['name']}' has source_agent '{sa}', which isn't an agent cairn "
                f"knows (agents: {', '.join(known)})", "set it to the sending box's CAIRN_AGENT_NAME")
        elif not any(r.get("dest") == l.get("source") and (r.get("agent") or "") == sa for r in repl):
            add("WARN", l.get("agent"), l["name"], f"'{l['name']}' says '{sa}' sends it, but '{sa}' has no zfs-repl "
                f"with dest {l.get('source')}, so its 3-2-1 copy isn't linked to a source",
                f"on '{sa}' add a zfs-repl: source <dataset>, dest: {l.get('source')}, dest_agent: {l.get('agent')}")
    dests = {}
    for r in repl:
        if r.get("dest"):
            dests.setdefault(r["dest"], []).append(r)
    for dst, rs in dests.items():
        if len({(x.get("agent"), x.get("source")) for x in rs}) > 1:
            add("WARN", rs[0].get("agent"), rs[0]["name"],
                f"{len(rs)} replications write into the same {dst}: " + ", ".join(f"{x.get('agent')}/{x['name']}" for x in rs),
                "give each its own dest dataset")
    for r in rows:
        err = r.get("last_error") or ""
        if err.startswith(("unknown type", "adapter error")):
            add("WARN", r.get("agent"), r["name"], f"'{r['name']}': {err}", "run phase1/doctor.py on that host")
        pm = _detail(r).get("perm_missing")
        if pm:
            add("WARN", r.get("agent"), r["name"], f"'{r['name']}': ZFS permission missing (" +
                ", ".join(f"{x['perms'] if isinstance(x['perms'], str) else ','.join(x['perms'])} on {x['dataset']}" for x in pm) + ")",
                f"on '{r.get('agent')}': phase1/zfs-perms.py --apply")
    if _DB_BACKUP_PROBLEM:
        add("WARN", None, None, _DB_BACKUP_PROBLEM["problem"],
            f"free space on the server's database backup folder ({DB_BACKUP_DIR}), or check the log's db-backup job",
            "db-backup")
    order = {"CRIT": 0, "WARN": 1, "INFO": 2}
    out.sort(key=lambda f: (order.get(f["severity"], 3), f["agent"] or "", f["target"] or ""))
    return out

@app.get("/api/v1/backup/smart/history")
def smart_history(serial: str):
    """One drive's daily SMART trend (temperature range + error counters), oldest first, by serial.
    (auth: admin/viewer)"""
    with db() as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM smart_daily WHERE serial=? ORDER BY day", (serial,)).fetchall()]
    if not rows:
        raise HTTPException(404, "no history for that drive yet")
    model = next((r["model"] for r in reversed(rows) if r.get("model")), None)
    return {"serial": serial, "model": model, "days": rows}

@app.get("/api/v1/backup/doctor")
def doctor_view():
    """Fleet config check (dashboard banner + `curl`): problems that span agents. (auth: admin/viewer)"""
    with db() as conn:
        return {"findings": fleet_doctor(conn), "ts": int(time.time())}

@app.get("/api/v1/backup/agent/doctor")
def agent_doctor(name: str):
    """The same check filtered to findings ABOUT one agent, for phase1/doctor.py run on that host
    with the agent's own credential. Read-only. (auth: agent)"""
    with db() as conn:
        known = bool(conn.execute("SELECT 1 FROM agents WHERE name=?", (name,)).fetchone())
        found = [f for f in fleet_doctor(conn) if f["agent"] == name]
    return {"agent": name, "known": known, "findings": found, "version": CAIRN_VERSION}

def _removable_link_fallback(conn, agent, s, now):
    """A detached removable whose host state file is missing reports "never backed up by cairn" even
    when cairn did sync it (drives synced before the agent wrote that file on reap). The agent can't
    see removable_links, so fill the date in here: newest confirmed link stamp for this agent+drive.
    Mirrors adapter_removable's detached branch (reasons line, WARN past the grace, weekly push)."""
    try:
        d = json.loads(s.get("detail_json") or "{}")
    except (ValueError, TypeError):
        return
    if d.get("last_backup_ts") or d.get("attached") or not d.get("removable"):
        return
    row = conn.execute("SELECT MAX(last_backup_ts) m FROM removable_links WHERE agent=? AND removable=? "
                       "AND confirmed=1 AND last_backup_ts IS NOT NULL", (agent, s.get("name"))).fetchone()
    last = row["m"] if row else None
    if not last or last > now:
        return
    dw = int(d.get("detach_warn_d") or 45)
    rd = int(d.get("remind_every_d") or 7)
    d["last_backup_ts"] = last
    d["reasons"] = [f"detached · last backup {(now - last) // 86400}d ago"]
    if now - last >= dw * 86400:
        s["severity"] = "WARN"
        d["reasons"].append(f"over {dw}d since last sync - plug it in to refresh the 2nd copy")
        d["notify_hint"] = {"force_gotify": True, "cooldown": rd * 86400}
    s["last_run_ts"] = last
    s["detail_json"] = json.dumps(d)


# Targets refused by name in each agent's latest report: {agent: [{name, why}]}. In memory, since every
# report states it afresh. A refused target is not watched, so the fleet check and the all-clear say so.
_REFUSED_NAMES = {}

def _refuse_names(conn, agent, statuses):
    """The statuses to store. A NEW name with a quote or control character is left out and noted; one
    that is already stored (under any agent, on or off) stays, or a drive would drop off the board."""
    keep, refused = [], []
    for s in statuses:
        name = s.get("name")
        why = _cmd.name_error(name) if name else None
        if why and not conn.execute("SELECT 1 FROM targets WHERE name=?", (name,)).fetchone():
            refused.append({"name": name, "why": why})
        else:
            keep.append(s)
    if refused:
        _REFUSED_NAMES[agent] = refused
    else:
        _REFUSED_NAMES.pop(agent, None)
    return keep, refused

def _link_name_error(conn, dataset):
    """Why a link can't be made for this dataset name, or None. A name Cairn already stores is fine."""
    why = _cmd.name_error(dataset, shell=True)
    if why and (conn.execute("SELECT 1 FROM targets WHERE name=?", (dataset,)).fetchone() or conn.execute(
            "SELECT 1 FROM removable_links WHERE dataset=? AND confirmed=1", (dataset,)).fetchone()):
        return None
    return why

@app.post("/api/v1/backup/report")
async def report(request: Request):
    """An agent reports its host's status. Upserts targets (ownership = reporting agent) +
    inserts status rows, then dispatches WARN/CRIT alerts centrally. (auth: middleware)"""
    applog.count_writes()   # one row per report with counts ("INSERT status x18"), not every status row
    payload = await _json(request)
    agent = payload.get("agent", "unknown")
    _own(request, agent)
    # The server's clock, never the report's: a future `ts` (a wrong clock on the vault, or a forged
    # report) used to prune every agent's history and leave the sender "seen" years ahead, never stale.
    now = int(time.time())
    try:
        skew = int(payload.get("ts") or now) - now
    except (TypeError, ValueError):
        skew = 0
    if abs(skew) > 300:
        print(f"[report] agent {agent!r} clock is {skew:+d}s off the server's; using the server's", flush=True)
    can_exec = 1 if payload.get("can_execute") else 0
    interval = int(payload.get("interval") or 0) or None   # agent's own poll cadence (for staleness)
    version = (payload.get("version") or "").strip() or None   # agent's running cairn version
    hostname = (payload.get("hostname") or "").strip() or None  # agent's host, for cairn/<host>/ namespacing
    statuses = payload.get("statuses", [])
    alerts = []
    with db() as conn:
        _note_host_conflict(conn, agent, hostname, now)
        statuses, refused = _refuse_names(conn, agent, statuses)
        if refused:
            alerts.append(("WARN", f"{agent}: {len(refused)} target(s) refused",
                           f"[{agent}] not monitored until renamed in targets.yaml: "
                           + "; ".join(f"{_one_line(x['name'])} ({x['why']})" for x in refused),
                           f"cairn-refused-names-{agent}", {}))
        acks = {a["target"]: a for a in conn.execute("SELECT target,sig,ts FROM acks").fetchall()}
        drills = _drill_summary(conn, agent)
        was = conn.execute("SELECT agent_version FROM agents WHERE name=?", (agent,)).fetchone()
        conn.execute("""INSERT INTO agents(name,can_execute,last_report_ts,report_interval,agent_version,hostname)
            VALUES(?,?,?,?,?,?)
            ON CONFLICT(name) DO UPDATE SET can_execute=excluded.can_execute,
            last_report_ts=excluded.last_report_ts,
            report_interval=COALESCE(excluded.report_interval, agents.report_interval),
            agent_version=COALESCE(excluded.agent_version, agents.agent_version),
            hostname=COALESCE(excluded.hostname, agents.hostname)""",
            (agent, can_exec, now, interval, version, hostname))
        for s in statuses:
            name = s.get("name")
            if not name:
                continue
            if s.get("type") == "removable":
                _removable_link_fallback(conn, agent, s, now)
            tid = conn.execute("""INSERT INTO targets(name,type,source,dest,tier,location,encrypted,agent,enabled)
                VALUES(?,?,?,?,?,?,?,?,1)
                ON CONFLICT(agent,name) DO UPDATE SET type=excluded.type,source=excluded.source,dest=excluded.dest,
                  tier=excluded.tier,location=excluded.location,encrypted=excluded.encrypted,agent=excluded.agent,
                  enabled=1
                RETURNING id""",
                (name, s.get("type"), s.get("source"), s.get("dest"), s.get("tier"),
                 s.get("location"), 1 if s.get("encrypted") else 0, agent)).fetchone()[0]
            # prior severity BEFORE we insert this cycle's row - lets a removable 2nd-leg emit a one-shot
            # "refreshed" confirmation when it flips WARN(stale/detached) -> OK(plugged in + freshly synced).
            prev_sev = None
            if s.get("type") == "removable":
                pr = conn.execute("SELECT severity FROM status WHERE target_id=? ORDER BY ts DESC LIMIT 1",
                                  (tid,)).fetchone()
                prev_sev = pr["severity"] if pr else None
            cols = ["ts", "target_id", "severity"] + STATUS_INGEST_COLS
            sev = s.get("severity", "UNKNOWN")
            vals = [now, tid, sev] + [s.get(c) for c in STATUS_INGEST_COLS]
            conn.execute(f"INSERT INTO status({','.join(cols)}) VALUES({','.join('?'*len(cols))})", vals)
            d = {}
            try:
                d = json.loads(s.get("detail_json") or "{}")
            except (ValueError, TypeError):
                pass
            if s.get("type") == "smart" and d:
                _record_smart_day(conn, now, d)
            if s.get("type") == "removable":
                _note_drive(conn, agent, name, tid, d, now)
            if sev in ("WARN", "CRIT"):
                why = ", ".join(d.get("reasons", [])) or (s.get("last_error") or "")
                if _ack_for(acks, agent, name, sev, why, now):
                    continue   # acknowledged: same condition stays quiet until it changes or the ack lapses
                # acknowledged on the dashboard while a failed drill was part of the condition
                row = dict(s, agent=agent, severity=sev)
                _apply_failed_drills(conn, [row], drills)
                if row.get("drill_failed") and _ack_for(acks, agent, name, _ack_sev(row), _reason(row), now):
                    continue
                hint = d.get("notify_hint") or {}
                kw = {}
                if hint.get("force_gotify"):
                    kw["force_gotify"] = True
                if "cooldown" in hint:
                    kw["cooldown"] = hint["cooldown"]
                text = f"[{agent}] {why}".strip()
                if s.get("type") == "removable" and d.get("attached") is False:   # "where did I put it?"
                    text += ". " + _drive_where(_drive_places(conn).get((agent, name)))
                alerts.append((sev, f"{name}: {sev}", text, _alert_key(conn, agent, name), kw))
            elif s.get("type") == "removable" and sev == "OK" and prev_sev == "WARN":
                # plugged back in and synced current again - one-shot push + email so you know it took.
                alerts.append(("INFO", f"{name}: 2nd copy refreshed",
                               f"[{agent}] removable 2nd-leg attached and synced current again",
                               _alert_key(conn, agent, name) + "-ok", {"info_email": True, "force_gotify": True, "cooldown": 0}))
        # Authoritative report: retire (disable) targets THIS agent used to own but no longer reports,
        # so removing a target from targets.yaml - or reassigning it to another agent - doesn't leave a
        # ghost row on the board. A re-reported target is re-enabled above. Guard: only when the agent
        # actually reported something; an empty report is a collection hiccup, not "all targets gone".
        reported = [s.get("name") for s in statuses if s.get("name")]
        if reported:
            ph = ",".join("?" * len(reported))
            conn.execute(f"UPDATE targets SET enabled=0 WHERE agent=? AND enabled=1 AND name NOT IN ({ph})",
                         [agent, *reported])
        # user-retired targets (reconciled away on the dashboard) stay disabled even though their agent
        # still reports them - otherwise the upsert above would re-enable them every cycle.
        conn.execute("UPDATE targets SET enabled=0 WHERE id IN "
                     "(SELECT t.id FROM targets t JOIN target_retired r ON t.agent=r.agent AND t.name=r.name)")
        conn.execute("DELETE FROM status WHERE ts < ? AND target_id IN (SELECT id FROM targets WHERE agent=?)",
                     (now - 90 * DAY, agent))   # this agent's history only
        do_update = _note_update(conn, agent, payload, was and was["agent_version"], now)
        conn.commit()
        _reap_agents(conn, now)   # dead-man's-switch: alert on any OTHER agent gone silent
    for sev, title, body, key, kw in alerts:
        dispatch_alert(sev, title, body, key, **kw)
    return {"ok": True, "ingested": len(statuses), "refused": refused, "update": do_update}

@app.get("/api/v1/backup/intents")
def poll_intents(agent: str, running: str = None):
    """An agent claims the pending intents for the targets IT owns (routed by targets.agent). `running` =
    the ids it still has to report, comma-separated; an agent from before 0.65.2 doesn't send it.
    (auth: middleware - agent role)"""
    now = int(time.time())
    held = None if running is None else {int(x) for x in running.split(",") if x.isdecimal()}
    rows = []
    with db() as conn:
        lost = _stall_lost_intents(conn, agent, now, held)
        expired = _expire_intents(conn, agent, now)
        waiting = [dict(r) for r in conn.execute("""
            SELECT i.id, i.action, i.opts, t.name AS target
            FROM intents i JOIN targets t ON t.id=i.target_id
            WHERE i.state='pending' AND t.agent=? ORDER BY i.created_ts""", (agent,)).fetchall()]
        for r in waiting:
            if not conn.execute("UPDATE intents SET state='claimed',claimed_ts=?,claimed_by=? "
                                "WHERE id=? AND state='pending'", (now, agent, r["id"])).rowcount:
                continue        # another poll under the same name got it first
            rows.append(r)
            try:
                opts = json.loads(r.pop("opts") or "{}")
            except (ValueError, TypeError):
                r.pop("opts", None); opts = {}
            r["opts"] = opts
            r["create_snapshot"] = opts.get("create_snapshot", True)  # convenience/back-compat
        conn.commit()
    for x in lost:
        dispatch_alert("WARN", f"action unfinished: {x['target']} {x['action']}", f"[{agent}] {LOST_MSG}",
                       f"act-{x['id']}")
    if expired:
        dispatch_alert("WARN", f"{agent}: {len(expired)} queued action(s) expired",
                       f"[{agent}] not run, because the agent was away for too long: "
                       + ", ".join(f"{x['target']} {x['action']}" for x in expired[:20])
                       + ". Start them again if they are still wanted.", f"expired-{expired[-1]['id']}")
    return {"intents": rows}

# An action still waiting after this many hours is dropped, not run: whoever clicked "Mirror" on Monday
# doesn't expect it on Friday. 0 = never.
INTENT_TTL_H = max(0.0, float(os.environ.get("CAIRN_INTENT_TTL_H", "24") or 24))

def _expire_intents(conn, agent, now):
    """Drop what waited too long for this agent. 'canceled' is the state for "never ran"."""
    if not INTENT_TTL_H:
        return []
    old = [dict(r) for r in conn.execute(
        "SELECT i.id, i.action, t.name AS target FROM intents i JOIN targets t ON t.id=i.target_id "
        "WHERE i.state='pending' AND t.agent=? AND i.created_ts<? ORDER BY i.id",
        (agent, now - INTENT_TTL_H * 3600)).fetchall()]
    msg = (f"Not run: it waited more than {INTENT_TTL_H:g} hours for the agent, so it was dropped. "
           "Start it again if it is still wanted.")
    return [x for x in old if conn.execute(
        "UPDATE intents SET state='canceled',result=?,result_ts=? WHERE id=? AND state='pending'",
        (json.dumps({"ok": False, "output": msg}), now, x["id"])).rowcount]

LOST_MSG = ("The agent stopped or lost contact before it reported how this ended. It may or may not have "
            "finished: check, then run it again if needed.")
INTENT_LOST_MAX_S = 7 * DAY     # older leftovers stay as they are
INTENT_DEDUPE_MAX_S = DAY       # a claimed action older than this never answers for a new click

def _stall_lost_intents(conn, agent, now, held=None):
    """An agent works through what it claimed, reports it, and only then asks for more. So whatever it still
    holds when it asks again is lost (it was restarted, or never got the answer to its poll). Say so, or it
    reads as running for ever. `held` = the ids it says it still has (a removable backup runs on by itself for
    hours; a result can be waiting to be sent). None = an older agent that doesn't say: then a real removable
    backup gets the benefit of the doubt."""
    lost = []
    for r in conn.execute("SELECT i.id, i.action, i.opts, t.name AS target FROM intents i "
                          "JOIN targets t ON t.id=i.target_id WHERE i.state='claimed' AND i.claimed_by=? "
                          "AND i.claimed_ts>=?", (agent, now - INTENT_LOST_MAX_S)).fetchall():
        try:
            dry = bool(json.loads(r["opts"] or "{}").get("dryrun"))
        except (ValueError, TypeError, AttributeError):
            dry = False
        if (r["action"] == "backup-now" and not dry) if held is None else r["id"] in held:
            continue
        conn.execute("UPDATE intents SET state='stalled',result=?,result_ts=?,progress=NULL,progress_ts=NULL "
                     "WHERE id=? AND state='claimed'",
                     (json.dumps({"ok": False, "output": LOST_MSG}), now, r["id"]))
        lost.append(dict(r))
    return lost

# Recovery actions (httm/zfs listing + copy-only restore). Defined here so intent_result can size the
# stored result: a listing must be kept whole to stay parseable, everything else stays compact.
RECOVER_ACTIONS = {"recover-points", "recover-search", "recover-deleted", "restore",
                   "recover-versions"}
# How long a recovery LISTING is reused before a click re-runs the scan. Snapshot history changes only
# when snapshots are created/pruned, so a few minutes is safe and spares the slow httm walk. Override
# with CAIRN_RECOVER_CACHE_TTL (seconds); 0 disables reuse.
RECOVER_CACHE_TTL = int(os.environ.get("CAIRN_RECOVER_CACHE_TTL", "600"))
# How stale a per-dataset "deleted files" manifest may get before the agent re-walks it. The agent polls
# for due datasets each loop but only walks those older than this, so a nightly cadence is the default.
RECOVER_WALK_INTERVAL = int(os.environ.get("CAIRN_RECOVER_WALK_INTERVAL", "86400"))

def _fit_result(body, cap):
    """The result as JSON of at most `cap` characters. The output is shortened, not the JSON: a cut-off
    document can't be parsed, and accents and emoji take 6 to 12 characters each once escaped."""
    text = json.dumps(body)
    if len(text) <= cap:
        return text
    body = {k: v if k == "output" or not isinstance(v, str) else v[:200] for k, v in body.items()}
    out = str(body.get("output") or "")
    lo, hi = 0, len(out)                # the longest tail that fits: the end says how it went
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(json.dumps(dict(body, output=out[-mid:]))) <= cap:
            lo = mid
        else:
            hi = mid - 1
    body["output"] = out[-lo:] if lo else ""
    text = json.dumps(body)
    return text if len(text) <= cap else json.dumps({"ok": bool(body.get("ok")), "output": ""})

def _own_intent(conn, request, iid):
    """A bound agent token may only finish or update intents its own agent claimed."""
    if getattr(request.state, "agent_bound", None):
        r = conn.execute("SELECT claimed_by FROM intents WHERE id=?", (iid,)).fetchone()
        _own(request, r["claimed_by"] if r else None)

@app.post("/api/v1/backup/intents/{iid}/result")
async def intent_result(iid: int, request: Request):
    """An agent reports an action's outcome. The API fires the action-outcome notification.
    (auth: middleware - agent role)"""
    body = await _json(request)
    ok = bool(body.get("ok"))
    state = "done" if ok else "failed"
    with db() as conn:
        _own_intent(conn, request, iid)
        r = conn.execute("SELECT i.action, t.name AS target FROM intents i "
                         "LEFT JOIN targets t ON t.id=i.target_id WHERE i.id=?", (iid,)).fetchone()
        # Recovery listings can be large (many snapshots / a deleted scan / folder-wide versions); store
        # them INTACT so the browser can parse them (a truncated JSON is unparseable). recover-versions
        # can carry many files x versions, so it gets a bigger ceiling. Other actions keep the small cap.
        act = r["action"] if r else None
        cap = 1048576 if act == "recover-versions" else (262144 if act in RECOVER_ACTIONS else 4000)
        conn.execute("UPDATE intents SET state=?,result=?,result_ts=?,progress=NULL,progress_ts=NULL WHERE id=?",
                     (state, _fit_result(body, cap), int(time.time()), iid))
        conn.commit()
    tgt = r["target"] if r else "?"; act = r["action"] if r else "?"
    out = (body.get("output") or "")[:1500]
    if body.get("dryrun"):
        dispatch_alert("INFO", f"dry-run: {tgt} {act}", out, f"act-{iid}")  # UI-only feedback, no email/push
    elif ok:
        dispatch_alert("INFO", f"action done: {tgt} {act}", out, f"act-{iid}", info_email=True)
    else:
        dispatch_alert("CRIT", f"action FAILED: {tgt} {act}", out, f"act-{iid}")
    return {"ok": True, "state": state}

@app.post("/api/v1/backup/intents/{iid}/progress")
async def intent_progress(iid: int, request: Request):
    """A long-running detached action (e.g. a removable backup-now rsync) reports live progress so the
    dashboard shows more than a static 'claimed'. Stored only while the intent is still claimed, so a
    late progress post can't resurrect a finished intent. (auth: middleware - agent role)"""
    body = await _json(request)
    with db() as conn:
        _own_intent(conn, request, iid)
        conn.execute("UPDATE intents SET progress=?,progress_ts=? WHERE id=? AND state='claimed'",
                     (json.dumps(body)[:1000], int(time.time()), iid))
        conn.commit()
    return {"ok": True}

# ---------------- actions: the dashboard queues an intent (routed to the owning agent) ----------------
# No files, no host executor. The intent waits in the DB until the target's agent polls for it.
# Keep this POST surface PRIVATE (reverse proxy / VPN) - never on the public token path.
# RECOVER_ACTIONS is defined above intent_result (it sizes the stored result).

@app.post("/api/v1/backup/actions")
async def create_action(request: Request):
    body = await _json(request)
    target = body.get("target"); action = body.get("action")
    # Audit trail: always the signed-in account (session user or token label), never the body's word.
    who = _whoami(request)
    requested_by = f"ui:{who}" if who else "ui"
    if action not in ALLOWED_ACTIONS:
        raise HTTPException(400, f"action must be one of {sorted(ALLOWED_ACTIONS)}")
    # options carried to the agent (it builds the command from its trusted config + these).
    opts = {"create_snapshot": bool(body.get("create_snapshot", True))}
    if body.get("dryrun"):
        opts["dryrun"] = True   # per-action dry-run: the agent runs a native -n / read-only probe
    if body.get("mirror"):
        opts["mirror"] = True   # removable backup-now: rsync --delete (mirror). Destructive; opt-in.
    if body.get("prune_excluded"):
        opts["prune_excluded"] = True   # also --delete-excluded: remove excluded folders from the drive
    for k in ("path", "dest", "version", "dataset", "dest_subpath", "tier", "note"):
        if body.get(k) is not None:
            opts[k] = str(body[k])
    agent_sel = body.get("agent")   # disambiguate a name shared by two agents (e.g. a replication pair)
    with db() as conn:
        # Targets are identified per (agent, name). A by-name lookup is enough for a unique name; pass
        # `agent` to scope it when two agents report the same name (a replication pair: home's zfs-repl
        # and the vault's zfs-local both named e.g. "Pics"). "pull" MUST be scoped to the vault half.
        if agent_sel:
            r = conn.execute("SELECT id,type,source,dest,enabled,agent FROM targets WHERE name=? AND agent=?",
                             (target, agent_sel)).fetchone()
        else:
            r = conn.execute("SELECT id,type,source,dest,enabled,agent FROM targets WHERE name=? "
                             "ORDER BY (agent IS NULL), id LIMIT 1", (target,)).fetchone()
        if not r or not r["enabled"]:
            raise HTTPException(404, f"unknown/disabled target '{target}'"
                                     + (f" for agent '{agent_sel}'" if agent_sel else ""))
        if action == "sync" and r["type"] != "zfs-repl":
            raise HTTPException(400, "sync only valid for zfs-repl targets")
        if action == "scrub" and r["type"] != "zfs-local":
            raise HTTPException(400, "scrub only valid for zfs-local targets")
        if action == "backup-now":
            if r["type"] != "removable":
                raise HTTPException(400, "backup-now only valid for removable targets")
        if action in ("removable-scan", "removable-verify", "removable-relocate") and r["type"] != "removable":
            raise HTTPException(400, f"{action} only valid for removable targets")
        if action == "aide-accept" and r["type"] != "aide":
            raise HTTPException(400, "aide-accept only valid for aide targets")
        if action == "pool-accept" and (r["type"] != "zfs-local" or "/" in (r["source"] or "/")):
            raise HTTPException(400, "pool-accept only valid for a pool-root zfs-local target")
        if action == "restore-drill" and r["type"] not in ("zfs-repl", "removable"):
            raise HTTPException(400, "restore-drill only valid for a zfs-repl or removable target")
        if action == "recover-walk" and r["type"] != "zfs-local":
            raise HTTPException(400, "recover-walk only valid for zfs-local targets")
        if action == "pull" and r["type"] != "zfs-local":
            raise HTTPException(400, "pull only valid for a zfs-local replica (the off-site copy)")
        if (action == "snapshot" or action in RECOVER_ACTIONS or action in ("recover-walk", "recover-dirtree")) and not r["source"]:
            raise HTTPException(400, "action requires a dataset-backed target")
        if action == "restore" and not opts.get("version"):
            raise HTTPException(400, "restore requires a 'version' (snapshot file path from a search)")
        if not r["agent"]:
            raise HTTPException(409, f"no agent has reported target '{target}' yet - can't route it")
        cap = conn.execute("SELECT can_execute FROM agents WHERE name=?", (r["agent"],)).fetchone()
        if not cap or not cap["can_execute"]:
            raise HTTPException(409, f"target '{target}' is owned by report-only agent "
                                     f"'{r['agent']}' (CAIRN_CAN_EXECUTE=0) - no executor to run this")
        # Recovery LISTINGS look back at slowly-changing snapshot history and the httm scan is the slow
        # part, so reuse a recent completed result for the same target+action+path instead of re-running
        # it (skips the agent round-trip entirely; shared across viewers). ?refresh forces a fresh scan.
        # Restore is never cached - it copies files - and dry-runs aren't reused.
        if (action in RECOVER_ACTIONS and action != "restore"
                and not opts.get("dryrun") and not body.get("refresh")):
            cutoff = int(time.time()) - RECOVER_CACHE_TTL
            want_path = opts.get("path") or ""
            for c in conn.execute(
                    "SELECT id, opts, result_ts FROM intents WHERE target_id=? AND action=? "
                    "AND state='done' AND result_ts>=? ORDER BY result_ts DESC LIMIT 25",
                    (r["id"], action, cutoff)).fetchall():
                try:
                    co = json.loads(c["opts"] or "{}")      # a dry-run's "would run: ..." is not a listing
                    same = (co.get("path") or "") == want_path and not co.get("dryrun")
                except (ValueError, TypeError):
                    same = False
                if same:
                    return {"id": c["id"], "state": "done", "target": target, "action": action,
                            "agent": r["agent"], "opts": opts, "cached": True,
                            "cached_ts": c["result_ts"]}
        # Collapse rapid duplicate clicks: recovery actions are slow and the Activity log updates on a
        # delay, so a user who sees nothing appear tends to re-click. If an identical intent (same target,
        # action and path) is already pending/claimed, reuse it instead of piling up a backlog. Restore is
        # excluded (each is a distinct copy).
        if action in ("recover-points", "recover-search", "recover-deleted", "recover-versions",
                      "recover-walk", "recover-dirtree", "restore-drill"):
            what = lambda o: (o.get("path") or "", bool(o.get("dryrun")), o.get("dataset") or "")
            for e in conn.execute(
                    "SELECT id, opts FROM intents WHERE target_id=? AND action=? "
                    "AND ((state='pending' AND created_ts>=?) OR (state='claimed' AND claimed_ts>=?)) "
                    "ORDER BY id DESC LIMIT 25",     # one about to expire must not answer for a new click
                    (r["id"], action, int(time.time() - INTENT_TTL_H * 1800) if INTENT_TTL_H else 0,
                     int(time.time()) - INTENT_DEDUPE_MAX_S)).fetchall():
                try:
                    same = what(json.loads(e["opts"] or "{}")) == what(opts)
                except (ValueError, TypeError):
                    same = False
                if same:
                    return {"id": e["id"], "state": "pending", "target": target, "action": action,
                            "agent": r["agent"], "opts": opts, "deduped": True}
        cur = conn.execute(
            "INSERT INTO intents(target_id,action,opts,state,requested_by,created_ts) "
            "VALUES(?,?,?,'pending',?,strftime('%s','now'))",
            (r["id"], action, json.dumps(opts), requested_by))
        iid = cur.lastrowid
        conn.commit()
    return {"id": iid, "state": "pending", "target": target, "action": action,
            "agent": r["agent"], "opts": opts}

# What a read-only viewer sees of an action: what ran, on which card, and when. Not its output, its
# paths, its options or who asked (command output and restore paths carry file and folder names).
_VIEWER_ACTION_COLS = ("id", "target", "action", "state", "created_ts", "claimed_ts", "result_ts")
_VIEWER_ACTION_FLAGS = ("mirror", "dryrun")

def _is_viewer(request):
    return getattr(request.state, "role", None) == "viewer"

def _action_for_viewer(r):
    try:
        o = json.loads(r.get("opts") or "{}")
    except (ValueError, TypeError):
        o = {}
    out = {k: r.get(k) for k in _VIEWER_ACTION_COLS}
    out["opts"] = json.dumps({k: True for k in _VIEWER_ACTION_FLAGS if o.get(k)})
    out["result"] = None
    return out

@app.get("/api/v1/backup/actions")
def list_actions(request: Request, limit: int = 20, target: str = None):
    """Recent intents, newest first. Pass ?target=<name> for one card's action history. A viewer gets
    state and times only (_action_for_viewer)."""
    with db() as conn:
        if target:
            rows = [dict(r) for r in conn.execute(
                "SELECT i.*, t.name AS target FROM intents i LEFT JOIN targets t ON t.id=i.target_id "
                "WHERE t.name=? ORDER BY i.created_ts DESC LIMIT ?", (target, limit)).fetchall()]
        else:
            rows = [dict(r) for r in conn.execute(
                "SELECT i.*, t.name AS target FROM intents i LEFT JOIN targets t ON t.id=i.target_id "
                "ORDER BY i.created_ts DESC LIMIT ?", (limit,)).fetchall()]
    if _is_viewer(request):
        rows = [_action_for_viewer(r) for r in rows]
    return {"actions": rows}

# ---------------- removable drive <-> dataset links (discovery + confirm) --------------
# A removable copy older than this stops counting toward a dataset's 3-2-1 (a shelved backup is only
# as good as its last sync). Detached is fine; STALE is not.
REMOVABLE_STALE_D = int(os.environ.get("CAIRN_REMOVABLE_STALE_D", "90"))

def _links_for(conn, removable=None, agent=None, confirmed_only=False):
    q = "SELECT * FROM removable_links WHERE 1=1"; a = []
    if removable is not None: q += " AND removable=?"; a.append(removable)
    if agent is not None: q += " AND agent=?"; a.append(agent)
    if confirmed_only: q += " AND confirmed=1"
    return [dict(r) for r in conn.execute(q + " ORDER BY confirmed DESC, score DESC, dataset", a).fetchall()]

def _removable_agent(conn, removable):
    """Which agent owns this removable target (so a UI-confirmed link is routed correctly)."""
    r = conn.execute("SELECT agent FROM targets WHERE name=? AND type='removable' AND enabled=1 "
                     "ORDER BY (agent IS NULL), id LIMIT 1", (removable,)).fetchone()
    return r["agent"] if r else None

def _removable_host(conn, removable):
    """Hostname of the box that owns this removable (for cairn/<host>/ namespacing); falls back to the
    agent name, then 'host' if the agent hasn't reported a hostname yet."""
    r = conn.execute(
        "SELECT a.hostname AS hn, t.agent AS ag FROM targets t LEFT JOIN agents a ON a.name=t.agent "
        "WHERE t.name=? AND t.type='removable' AND t.enabled=1 ORDER BY (t.agent IS NULL), t.id LIMIT 1",
        (removable,)).fetchone()
    return (r["hn"] or r["ag"] or "host") if r else "host"

def _link_meta(conn, agent, removable, dataset):
    """What a link's last census and content check found, as stored: {census, verify}."""
    r = conn.execute("SELECT meta_json FROM removable_links WHERE agent=? AND removable=? AND dataset=?",
                     (agent, removable, dataset)).fetchone()
    try:
        m = json.loads(r["meta_json"] or "{}") if r else {}
        return m if isinstance(m, dict) else {}
    except (ValueError, TypeError):
        return {}

def _link_suggest(conn, agent, removable, suggestions, now):
    """Upsert discovery suggestions. A CONFIRMED row is preserved (only its score refreshes); a new
    suggestion lands as confirmed=0. Unconfirmed suggestions no longer proposed are dropped so stale
    guesses don't linger."""
    keep = set()
    for s in suggestions:
        ds = (s.get("dataset") or "").strip()
        sub = (s.get("subpath") or s.get("dest_subpath") or "").strip("/")
        if not ds or not sub or _cmd.subpath_error(s.get("subpath") or s.get("dest_subpath")):
            continue          # a folder that would leave the drive is never stored, even as a suggestion
        if _link_name_error(conn, ds):
            continue
        keep.add(ds)
        meta = json.dumps(dict(_link_meta(conn, agent, removable, ds), census=s["census"])) if s.get("census") else None
        conn.execute(
            "INSERT INTO removable_links(agent,removable,dataset,dest_subpath,confirmed,score,meta_json,updated_ts) "
            "VALUES(?,?,?,?,0,?,?,?) ON CONFLICT(agent,removable,dataset) DO UPDATE SET "
            "score=excluded.score, updated_ts=excluded.updated_ts, "
            "meta_json=COALESCE(excluded.meta_json, removable_links.meta_json), "
            "dest_subpath=CASE WHEN removable_links.confirmed=1 THEN removable_links.dest_subpath "
            "ELSE excluded.dest_subpath END",
            (agent, removable, ds, sub, s.get("score"), meta, now))
    for r in conn.execute("SELECT dataset FROM removable_links WHERE agent=? AND removable=? AND confirmed=0",
                          (agent, removable)).fetchall():
        if r["dataset"] not in keep:
            conn.execute("DELETE FROM removable_links WHERE agent=? AND removable=? AND dataset=? AND confirmed=0",
                         (agent, removable, r["dataset"]))
    conn.commit()

def _subpath_conflict(conn, agent, removable, dataset, sub, confirmed_only=False):
    """A dataset's folder on a drive must be non-root and must not nest with another dataset's folder,
    so trees never mix. Returns an error message or None."""
    sub = (sub or "").strip("/")
    if not sub:
        return "destination can't be the drive root - give each dataset its own subfolder"
    for L in _links_for(conn, removable=removable, agent=agent, confirmed_only=confirmed_only):
        if L["dataset"] == dataset:
            continue
        other = (L["dest_subpath"] or "").strip("/")
        if other and (other == sub or sub.startswith(other + "/") or other.startswith(sub + "/")):
            return f"folder '{sub}' overlaps '{other}' (dataset {L['dataset']}) - datasets must not nest"
    return None

def _link_confirm(conn, agent, removable, dataset, dest_subpath, now, allow_plaintext=False):
    # allow_plaintext is stored because the agent re-checks it before copying an encrypted dataset;
    # once granted for a link, a later re-confirm without it doesn't take it away.
    conn.execute(
        "INSERT INTO removable_links(agent,removable,dataset,dest_subpath,confirmed,updated_ts,allow_plaintext) "
        "VALUES(?,?,?,?,1,?,?) ON CONFLICT(agent,removable,dataset) DO UPDATE SET confirmed=1, "
        "dest_subpath=excluded.dest_subpath, updated_ts=excluded.updated_ts, "
        "allow_plaintext=MAX(COALESCE(allow_plaintext,0),excluded.allow_plaintext)",
        (agent, removable, dataset, (dest_subpath or "").strip("/"), now, 1 if allow_plaintext else 0))
    conn.commit()

def _ds_source(conn, dataset):
    r = conn.execute("SELECT source FROM targets WHERE name=? AND source IS NOT NULL LIMIT 1",
                     (dataset,)).fetchone()
    return r["source"] if r else dataset

ENC_REMOVABLE_MSG = (
    "'{ds}' is a ZFS-encrypted (zero-knowledge) dataset; a file-level copy to a plain-filesystem "
    "removable drive would write it as PLAINTEXT, defeating its encryption. Refusing. Encrypted "
    "datasets should reach off-site only via a raw ZFS send (the vault). Pass allow_plaintext=true to "
    "override deliberately.")

def _dataset_encrypted(conn, dataset):
    """True if this dataset NAME is reported ZFS-encrypted by any agent (e.g. michxps). Errs safe: a
    name encrypted anywhere is treated as encrypted, so it can't be file-copied to a plain-filesystem
    removable as plaintext (which would defeat zero-knowledge). The removable itself is a plain fs."""
    return bool(conn.execute("SELECT 1 FROM targets WHERE name=? AND encrypted=1 LIMIT 1",
                             (dataset,)).fetchone())

def _log_link_event(conn, removable, action, message, agent=None):
    """Record a non-agent link action (confirm/add/unlink) as a COMPLETED intent, so it shows in the
    card's History with a timestamp alongside the agent-run actions (verify, relocate, backup)."""
    row = conn.execute("SELECT id FROM targets WHERE name=? AND type='removable' AND (? IS NULL OR agent=?) "
                       "ORDER BY (agent IS NULL), id LIMIT 1", (removable, agent, agent)).fetchone()
    if not row:
        return
    now = int(time.time())
    conn.execute("INSERT INTO intents(target_id,action,opts,state,requested_by,created_ts,result,result_ts,claimed_by) "
                 "VALUES(?,?,'{}','done','ui',?,?,?,'ui')",
                 (row["id"], action, now, json.dumps({"output": message}), now))

# ---------------- where each removable drive is kept --------------
PLACE_MAX = 80

def _day(ts):
    return time.strftime("%d %b %Y", time.localtime(ts)).lstrip("0")

def _note_drive(conn, agent, name, tid, d, now):
    """Keep a drive's last-seen date and the moment it was last plugged in, from one report's detail. A
    report that doesn't say whether the drive is there changes nothing."""
    on = d.get("attached")
    if on is not True and on is not False:
        return
    row = conn.execute("SELECT attached, seen_ts FROM drive_places WHERE agent=? AND name=?", (agent, name)).fetchone()
    seen = now if on else (row["seen_ts"] if row else None)
    if not seen:         # unplugged since before this was kept: the reports we still have, else its last sync
        seen = conn.execute("SELECT MAX(ts) FROM status WHERE target_id=? AND detail_json LIKE '%\"attached\": true%'",
                            (tid,)).fetchone()[0]
        last = d.get("last_backup_ts")
        if not seen and isinstance(last, (int, float)) and 0 < last <= now:
            seen = int(last)
    plugged = now if on and not (row and row["attached"]) else None
    conn.execute("INSERT INTO drive_places(agent,name,attached,seen_ts,plugged_ts) VALUES(?,?,?,?,?) "
                 "ON CONFLICT(agent,name) DO UPDATE SET attached=excluded.attached, seen_ts=excluded.seen_ts, "
                 "plugged_ts=COALESCE(excluded.plugged_ts, drive_places.plugged_ts)",
                 (agent, name, 1 if on else 0, seen, plugged))

def _drive_places(conn):
    """{(agent, drive): {place, offsite, attached, seen_ts, place_ts, sure}}. sure: nobody has plugged it in
    since the place was noted, so it should still be there (or go there next, while it is plugged in)."""
    out = {}
    for r in conn.execute("SELECT * FROM drive_places").fetchall():
        v = dict(r)
        v["sure"] = bool(v["place"]) and (v["place_ts"] or 0) >= (v["plugged_ts"] or 0)
        out[(v["agent"], v["name"])] = v
    return out

def _datasets_away(conn, now):
    """{(agent, dataset name)} with a fresh copy on a drive that is kept somewhere else. Only while that is
    known: a drive that is plugged in is here, and one that has been since may not have gone back."""
    away = {k for k, v in _drive_places(conn).items() if v["offsite"] and v["sure"] and v["attached"] == 0}
    return {(L["agent"], L["dataset"]) for L in _links_for(conn, confirmed_only=True)
            if (L["agent"], L["removable"]) in away
            and 0 <= now - max(L["last_backup_ts"] or 0, L["verify_ts"] or 0) <= REMOVABLE_STALE_D * DAY}

def _drive_where(v):
    """Where an unplugged drive is, for the reminder."""
    if not v or not v["place"]:
        out = "Nobody has noted where this drive is"
    elif v["sure"]:
        out = f"Where it is: {v['place']}"
    else:
        out = f"Last known place: {v['place']} (it has been plugged in since)"
    return out + (f". Last seen plugged in {_day(v['seen_ts'])}" if v and v["seen_ts"] else "")

@app.post("/api/v1/backup/removable-place")
async def removable_place(request: Request):
    """Note where a removable drive is kept: {removable, agent, place, offsite}. offsite = that is somewhere
    else, so a fresh copy on it counts as the off-site one. An empty place clears it. (auth: admin)"""
    body = await _json(request)
    if not isinstance(body, dict) or not all(isinstance(body.get(k) or "", str) for k in ("removable", "agent", "place")):
        raise HTTPException(400, "removable, agent and place must be text")
    name = (body.get("removable") or "").strip(); place = re.sub(r"\s+", " ", _one_line(body.get("place")))
    offsite = bool(body.get("offsite")); now = int(time.time())
    if len(place) > PLACE_MAX:
        raise HTTPException(400, f"keep the place under {PLACE_MAX} characters")
    if offsite and not place:
        raise HTTPException(400, "say where it is kept")
    with db() as conn:
        agent = (body.get("agent") or "").strip() or _removable_agent(conn, name)
        t = conn.execute("SELECT id FROM targets WHERE agent=? AND name=? AND type='removable' AND enabled=1",
                         (agent, name)).fetchone()
        if not t:
            raise HTTPException(404, f"no removable drive '{name}'")
        if not conn.execute("SELECT 1 FROM drive_places WHERE agent=? AND name=?", (agent, name)).fetchone():
            # no report since this was added: start from the last one, or the next would look like a plug-in
            last = conn.execute("SELECT detail_json FROM status WHERE target_id=? ORDER BY ts DESC LIMIT 1",
                                (t["id"],)).fetchone()
            _note_drive(conn, agent, name, t["id"], json.loads((last and last["detail_json"]) or "{}"), now)
        conn.execute("INSERT INTO drive_places(agent,name,place,offsite,place_ts) VALUES(?,?,?,?,?) "
                     "ON CONFLICT(agent,name) DO UPDATE SET place=excluded.place, offsite=excluded.offsite, "
                     "place_ts=excluded.place_ts", (agent, name, place, 1 if offsite else 0, now))
        _log_link_event(conn, name, "place-set",
                        (place + (" (somewhere else)" if offsite else "")) or "(cleared)", agent)
        conn.commit()
    return {"ok": True, "place": place, "offsite": offsite}

@app.get("/api/v1/backup/agent/removable-links")
def agent_removable_links(agent: str, removable: str = None):
    """Agent reads its CONFIRMED links so backup-now knows what to sync. (auth: agent)"""
    with db() as conn:
        return {"links": _links_for(conn, removable=removable, agent=agent, confirmed_only=True)}

@app.post("/api/v1/backup/agent/removable-links")
async def agent_removable_links_push(request: Request):
    """Agent pushes discovery suggestions (op=suggest) or a per-dataset backup stamp (op=stamp).
    (auth: agent)"""
    body = await _json(request)
    agent = (body.get("agent") or "").strip(); removable = (body.get("removable") or "").strip()
    _own(request, agent)
    if not agent or not removable:
        return JSONResponse({"detail": "agent + removable required"}, status_code=400)
    now = int(time.time()); op = body.get("op"); ds = (body.get("dataset") or "").strip()
    with db() as conn:
        if op == "stamp":                     # a real backup ran for this dataset
            conn.execute("UPDATE removable_links SET last_backup_ts=? WHERE agent=? AND removable=? AND dataset=?",
                         (int(body.get("ts") or now), agent, removable, ds)); conn.commit()
            return {"ok": True}
        if op == "census":                    # tier-1 diff/fit result (size+mtime; NOT freshness)
            meta = _link_meta(conn, agent, removable, ds)       # keep the last content check beside it
            meta["census"] = body.get("census") or {}; meta = json.dumps(meta)
            conn.execute("UPDATE removable_links SET meta_json=? WHERE agent=? AND removable=? AND dataset=?",
                         (meta, agent, removable, ds)); conn.commit()
            return {"ok": True}
        if op == "verify":                    # tier-2/3 CONTENT verify. Only a CLEAN verify sets
            # freshness (verify_ts) - a verify with mismatches/untagged files is stored but NOT counted fresh
            meta = _link_meta(conn, agent, removable, ds)
            meta["verify"] = body.get("result") or {}
            ts = int(body.get("ts") or now)
            if body.get("verified"):
                conn.execute("UPDATE removable_links SET meta_json=?, verify_method=?, verify_ts=?, "
                             "last_backup_ts=? WHERE agent=? AND removable=? AND dataset=?",
                             (json.dumps(meta), body.get("method"), ts, ts, agent, removable, ds))
            else:
                conn.execute("UPDATE removable_links SET meta_json=?, verify_method=? "
                             "WHERE agent=? AND removable=? AND dataset=?",
                             (json.dumps(meta), body.get("method"), agent, removable, ds))
            conn.commit()
            return {"ok": True}
        if op == "relocate":                  # agent moved the tree on-drive; record its new subpath
            bad = _cmd.subpath_error(body.get("dest_subpath"))
            if bad:
                return JSONResponse({"detail": bad}, status_code=400)
            conn.execute("UPDATE removable_links SET dest_subpath=? WHERE agent=? AND removable=? AND dataset=?",
                         ((body.get("dest_subpath") or "").strip("/"), agent, removable, ds)); conn.commit()
            return {"ok": True}
        _link_suggest(conn, agent, removable, body.get("suggestions") or [], now)
        return {"ok": True, "links": _links_for(conn, removable=removable, agent=agent)}

@app.get("/api/v1/backup/removable-links")
def removable_links_list(request: Request, removable: str = None):
    """All links (confirmed + suggested) for the dashboard. (auth: admin/viewer via middleware) A viewer
    does not get the drive's folder names, excludes or discovery details."""
    with db() as conn:
        links = _links_for(conn, removable=removable)
    if _is_viewer(request):
        for L in links:
            L.update(dest_subpath="", excludes="[]", meta_json=None)
    return {"links": links}

@app.post("/api/v1/backup/removable-links")
async def removable_links_confirm(request: Request):
    """Confirm/create a link from the UI. Two forms: {id} promotes an existing discovery suggestion to
    confirmed; {removable,dataset,dest_subpath} is a manual dataset pick. (auth: admin - mutating)"""
    body = await _json(request); now = int(time.time())
    with db() as conn:
        allow_plaintext = bool(body.get("allow_plaintext"))
        if body.get("id"):
            row = conn.execute("SELECT agent,removable,dataset,dest_subpath FROM removable_links WHERE id=?",
                               (int(body["id"]),)).fetchone()
            if row and _cmd.subpath_error(row["dest_subpath"]):
                raise HTTPException(400, _cmd.subpath_error(row["dest_subpath"]))
            if row and _link_name_error(conn, row["dataset"]):
                raise HTTPException(400, _link_name_error(conn, row["dataset"]))
            if row and _dataset_encrypted(conn, row["dataset"]) and not allow_plaintext:
                raise HTTPException(409, ENC_REMOVABLE_MSG.format(ds=row["dataset"]))
            if not row:         # a new scan replaced the suggestions since the page was drawn
                raise HTTPException(404, "that suggestion is gone - reload the page and pick again")
            conflict = _subpath_conflict(conn, row["agent"], row["removable"], row["dataset"], row["dest_subpath"],
                                         confirmed_only=True)   # a rival suggestion is not in the way yet
            if conflict:
                raise HTTPException(409, conflict)
            conn.execute("UPDATE removable_links SET confirmed=1, updated_ts=?, "
                         "allow_plaintext=MAX(COALESCE(allow_plaintext,0),?) WHERE id=?",
                         (now, 1 if allow_plaintext else 0, int(body["id"])))
            _log_link_event(conn, row["removable"], "link-confirmed",
                            f"{_ds_source(conn, row['dataset'])} → {row['dest_subpath']}")
            conn.commit()
            return {"ok": True}
        removable = (body.get("removable") or "").strip(); dataset = (body.get("dataset") or "").strip()
        dest = (body.get("dest_subpath") or "").strip()
        if not removable or not dataset:
            raise HTTPException(400, "removable and dataset (or id) required")
        if _cmd.subpath_error(dest):      # before any strip("/"): '/etc' is refused, not turned into 'etc'
            raise HTTPException(400, _cmd.subpath_error(dest))
        if _link_name_error(conn, dataset):
            raise HTTPException(400, _link_name_error(conn, dataset))
        if _dataset_encrypted(conn, dataset) and not allow_plaintext:
            raise HTTPException(409, ENC_REMOVABLE_MSG.format(ds=dataset))
        agent = (body.get("agent") or "").strip() or _removable_agent(conn, removable)
        if not agent:
            raise HTTPException(404, f"no agent owns removable '{removable}'")
        if not dest:   # auto-file under cairn/<host>/<dataset-slug> (the same path the relocate uses)
            dest = _cmd.cairn_subpath(_ds_source(conn, dataset), _removable_host(conn, removable))
        conflict = _subpath_conflict(conn, agent, removable, dataset, dest)
        if conflict:
            raise HTTPException(409, conflict)
        _link_confirm(conn, agent, removable, dataset, dest, now, allow_plaintext)
        _log_link_event(conn, removable, "link-added", f"{_ds_source(conn, dataset)} → {dest.strip('/')}")
        conn.commit()
        return {"ok": True}

@app.post("/api/v1/backup/removable-links/{lid}/excludes")
async def removable_links_excludes(lid: int, request: Request):
    """Set the rsync exclude patterns for a link (subset the backup). Patterns are anchored top-level
    folder names (e.g. /wyze_videos) or globs. File-tool only - links live on removable (rsync/borg/
    restic) targets, never zfs. (auth: admin via middleware)"""
    body = await _json(request)
    ex = [str(e).strip() for e in (body.get("excludes") or []) if str(e).strip()][:200]
    with db() as conn:
        row = conn.execute("SELECT removable,dataset FROM removable_links WHERE id=?", (lid,)).fetchone()
        conn.execute("UPDATE removable_links SET excludes=?, updated_ts=? WHERE id=?",
                     (json.dumps(ex), int(time.time()), lid))
        if row:
            _log_link_event(conn, row["removable"], "excludes-set",
                            f"{_ds_source(conn, row['dataset'])}: {', '.join(ex) if ex else '(none)'}")
        conn.commit()
    return {"ok": True, "excludes": ex}

@app.post("/api/v1/backup/removable-links/{lid}/mirror")
async def removable_links_mirror(lid: int, request: Request):
    """Set a link's per-dataset MIRROR flag. When on, a plain 'Back up now' mirrors this dataset
    (rsync --delete: removes drive files not in the source); off = additive. Lets you mirror some
    datasets and only add to others on the same drive. (auth: admin via middleware)"""
    body = await _json(request)
    mirror = 1 if body.get("mirror") else 0
    with db() as conn:
        row = conn.execute("SELECT removable,dataset FROM removable_links WHERE id=?", (lid,)).fetchone()
        conn.execute("UPDATE removable_links SET mirror=?, updated_ts=? WHERE id=?",
                     (mirror, int(time.time()), lid))
        if row:
            _log_link_event(conn, row["removable"], "mirror-set",
                            f"{_ds_source(conn, row['dataset'])}: mirror {'ON' if mirror else 'off'}")
        conn.commit()
    return {"ok": True, "mirror": bool(mirror)}

@app.delete("/api/v1/backup/removable-links/{lid}")
def removable_links_delete(lid: int):
    """Unlink (drop a suggestion or a confirmed link). (auth: admin via middleware)"""
    with db() as conn:
        row = conn.execute("SELECT removable,dataset,dest_subpath,confirmed FROM removable_links WHERE id=?",
                           (lid,)).fetchone()
        conn.execute("DELETE FROM removable_links WHERE id=?", (lid,))
        if row and row["confirmed"]:   # log real unlinks, not dismissals of an unconfirmed suggestion
            _log_link_event(conn, row["removable"], "unlinked",
                            f"{_ds_source(conn, row['dataset'])} ({row['dest_subpath']})")
        conn.commit()
    return {"ok": True}

# ---------------- recovery manifests: agent-walked "deleted files" cache per dataset --------------
# ---------------- restore drill: prove a copy can be read back ----------------
# The agent restores a few random files from each copy it can read (a local replica, a removable drive)
# into scratch space and compares them with the source (phase1/drill.py). Here: which copies are due,
# the results, and what the cards and the scorecard say about them. Read-only on the agent's side.
DRILL_INTERVAL_D = int(os.environ.get("CAIRN_DRILL_INTERVAL_D", "30"))   # a passed copy is drilled again after this
DRILL_RETRY_H = int(os.environ.get("CAIRN_DRILL_RETRY_H", "24"))         # a copy that didn't pass is retried after this
DRILL_STALE_D = int(os.environ.get("CAIRN_DRILL_STALE_D", str(DRILL_INTERVAL_D + 15)))  # "proven" turns amber after this
DRILL_STATUSES = ("pass", "mismatch", "unreachable", "error")

def _days_ago(days):
    return "today" if days <= 0 else "1 day ago" if days == 1 else f"{days} days ago"

def _drill_summary(conn, agent=None):
    """{(agent, dataset): {"copies": {copy: its newest row}, "passes": {copy: its newest pass},
    "failed": {copy: its newest mismatch, if it has not passed since}, "proven": the newest pass of any
    copy, or None}}. A failure stands until that copy passes: unplugging the drive doesn't clear it."""
    q = "SELECT * FROM restore_drills" + (" WHERE agent=?" if agent else "") + " ORDER BY ts, id"
    out = {}
    for r in conn.execute(q, (agent,) if agent else ()).fetchall():
        r = dict(r)
        try:
            r["detail"] = json.loads(r.pop("detail_json") or "{}")
        except (ValueError, TypeError):
            r["detail"] = {}
        s = out.setdefault((r["agent"], r["dataset"]), {"copies": {}, "passes": {}, "failed": {}, "proven": None})
        s["copies"][r["copy"]] = r
        if r["status"] == "pass":
            s["proven"] = s["passes"][r["copy"]] = r
            s["failed"].pop(r["copy"], None)
        elif r["status"] == "mismatch":
            s["failed"][r["copy"]] = r
    return out

def _apply_failed_drills(conn, rows, summ):
    """A copy that failed its restore drill makes the row for that copy CRIT, like the alert it sent:
    the replication target that writes it, or the removable drive that holds it. Adds `drill_failed`
    (the reason; no date or file names, so an ack on it holds) and `reported_severity`. A copy that is
    unproven, or was last proven long ago, changes nothing here."""
    if not any(s["failed"] for s in summ.values()):
        return
    links = {(L["agent"], L["removable"], L["dataset"]) for L in _links_for(conn, confirmed_only=True)}
    for r in rows:
        ag = r.get("agent") or ""; bad = []
        if r.get("type") == "zfs-repl":
            f = summ.get((ag, r.get("source")), {"failed": {}})["failed"].get(r.get("dest"))
            if f:
                bad.append((f, f"read back from {f['copy']} did not match"))
        elif r.get("type") == "removable":
            for (a, ds), s in sorted(summ.items()):
                f = s["failed"].get(f"removable:{r['name']}")
                if a == ag and f and (ag, r["name"], f["detail"].get("link")) in links:
                    bad.append((f, f"of {ds} read back from this drive did not match"))
        if bad:
            r["reported_severity"] = r["severity"]; r["severity"] = "CRIT"
            r["drill_failed"] = ", ".join(
                f"restore drill failed: {len(f['detail'].get('bad') or [])} of "
                f"{f['detail'].get('checked') or len(f['detail'].get('bad') or [])} files {what}" for f, what in bad)

def _drill_view(summaries, now=None, viewer=False):
    """What to say about one dataset's drills. state: failed (some copy did not match, and has not
    passed since), proven (a pass within DRILL_STALE_D), stale (a pass, but older), never. `line` is the
    sentence for the card and the scorecard. A viewer gets counts, never file names (S6)."""
    now = now or int(time.time())
    copies = {}; proven = None; failed = []
    for s in summaries:
        if not s:
            continue
        copies.update(s["copies"]); failed += s["failed"].values()
        if s["proven"] and (proven is None or s["proven"]["ts"] > proven["ts"]):
            proven = s["proven"]
    v = {"state": "never", "proven_ts": None, "days": None, "copy": None, "files": None, "bytes": None,
         "snapshot": None, "failed": None, "blocked": None, "copies": []}
    for c in sorted(copies.values(), key=lambda c: c["copy"]):
        v["copies"].append({"copy": c["copy"], "kind": c["kind"], "status": c["status"], "ts": c["ts"],
                            "seen_ts": c["seen_ts"], "files": c["files"], "bytes": c["bytes"],
                            "reason": c["detail"].get("reason")})
    if proven:
        v.update(proven_ts=proven["ts"], days=max(0, (now - proven["ts"]) // DAY), copy=proven["copy"],
                 files=proven["files"], bytes=proven["bytes"], snapshot=proven["detail"].get("snapshot"),
                 state="proven" if now - proven["ts"] <= DRILL_STALE_D * DAY else "stale")
    if failed:
        f = max(failed, key=lambda c: c["seen_ts"]); bad = f["detail"].get("bad") or []
        v["state"] = "failed"
        v["failed"] = {"copy": f["copy"], "ts": f["ts"], "seen_ts": f["seen_ts"], "bad": len(bad),
                       "checked": f["detail"].get("checked") or len(bad),
                       "paths": [] if viewer else [{"path": b.get("path"), "why": b.get("why")} for b in bad]}
    blocked = [c for c in copies.values() if c["status"] in ("unreachable", "error")]
    if blocked:
        b = max(blocked, key=lambda c: c["seen_ts"])
        v["blocked"] = {"copy": b["copy"], "ts": b["seen_ts"], "reason": b["detail"].get("reason") or b["status"]}
    if v["state"] == "failed":
        f = v["failed"]
        v["line"] = (f"restore drill FAILED {_days_ago(max(0, (now - f['seen_ts']) // DAY))}: {f['bad']} of "
                     f"{f['checked']} files read back from {f['copy']} did not match")
    elif proven:
        v["line"] = f"restore last proven {_days_ago(v['days'])}"
    elif v["blocked"]:
        v["line"] = f"restore never proven: {v['blocked']['copy']}: {v['blocked']['reason']}"
    else:
        v["line"] = "restore never proven"
    return v

def _tier_a_sources(conn, agent):
    return {r["source"] for r in conn.execute(
        "SELECT source FROM targets WHERE agent=? AND enabled=1 AND type='zfs-repl' AND tier='A' "
        "AND source IS NOT NULL", (agent,)).fetchall()}

@app.get("/api/v1/backup/agent/drill-due")
def drill_due(agent: str):
    """The copies this agent should drill now: each tier-A dataset's local replica, and its folder on a
    confirmed removable drive. A copy another agent holds is not listed (this agent can't read it).
    Due = no pass within DRILL_INTERVAL_D. `retry_ts` is when a copy that did not pass may be tried
    again; the agent tries a removable drive sooner if it has just been plugged in. (auth: agent)"""
    now = int(time.time()); out = []
    with db() as conn:
        summ = _drill_summary(conn, agent)
        far = {(p["r_agent"], p["r_name"]) for p in _pair_rows(conn)}
        def state(dataset, copy):
            s = summ.get((agent, dataset)) or {"copies": {}, "passes": {}}
            last = s["copies"].get(copy)
            lp = s["passes"][copy]["ts"] if copy in s["passes"] else None
            if lp is not None and now - lp < DRILL_INTERVAL_D * DAY:
                return None
            return {"last_ts": last["seen_ts"] if last else None, "last_status": last["status"] if last else None,
                    "last_pass_ts": lp,
                    "retry_ts": (last["seen_ts"] + DRILL_RETRY_H * 3600) if last and last["status"] != "pass" else 0}
        for t in conn.execute(
                "SELECT name, source, dest FROM targets WHERE agent=? AND enabled=1 AND type='zfs-repl' "
                "AND tier='A' AND source IS NOT NULL AND dest IS NOT NULL AND dest<>''", (agent,)).fetchall():
            if (agent, t["name"]) in far:
                continue
            st = state(t["source"], t["dest"])
            if st:
                out.append(dict(st, kind="zfs", target=t["name"]))
        tier_a = _tier_a_sources(conn, agent)
        for L in _links_for(conn, agent=agent, confirmed_only=True):
            row = _target_by_name(conn, L["dataset"], agent, "source")
            src = row["source"] if row else None
            if not src or src not in tier_a:
                continue
            st = state(src, f"removable:{L['removable']}")
            if st:
                out.append(dict(st, kind="removable", target=L["removable"], dataset=L["dataset"],
                                dest_subpath=L["dest_subpath"]))
    out.sort(key=lambda c: (c["last_ts"] is not None, c["last_ts"] or 0))   # never tried first, then oldest
    return {"copies": out, "interval_d": DRILL_INTERVAL_D}

def _clean_drill_result(res):
    """An agent's drill result, cut down to known fields and sizes before it is stored."""
    def num(k):
        try:
            return max(0, int(res.get(k) or 0))
        except (TypeError, ValueError):
            return 0
    d = {"checked": num("checked"), "skipped": num("skipped"), "partial": num("partial")}
    bad = res.get("bad") if isinstance(res.get("bad"), list) else []
    d["bad"] = [{"path": _one_line(b.get("path"))[:400], "why": _one_line(b.get("why"))[:200]}
                for b in bad[:20] if isinstance(b, dict)]
    for k, cap in (("reason", 300), ("snapshot", 200)):
        if res.get(k):
            d[k] = _one_line(res[k])[:cap]
    for k in ("snap_ts", "secs"):
        if isinstance(res.get(k), (int, float)) and not isinstance(res.get(k), bool):
            d[k] = res[k]
    return num("files"), num("bytes"), d

@app.post("/api/v1/backup/agent/drill")
async def drill_push(request: Request):
    """An agent reports one drill of one copy. The dataset and the copy's name come from this server's
    own rows for (agent, target), never from the body. A mismatch alerts once. (auth: agent)"""
    body = await _json(request)
    agent = (body.get("agent") or "").strip(); target = (body.get("target") or "").strip()
    kind = body.get("kind"); res = body.get("result") if isinstance(body.get("result"), dict) else {}
    _own(request, agent)
    status = res.get("status")
    if not agent or not target or kind not in ("zfs", "removable") or status not in DRILL_STATUSES:
        return JSONResponse({"detail": "agent, target, kind (zfs|removable) and result.status required"},
                            status_code=400)
    now = int(time.time())
    files, nbytes, detail = _clean_drill_result(res)
    with db() as conn:
        if kind == "zfs":
            t = conn.execute("SELECT source, dest FROM targets WHERE agent=? AND name=? AND type='zfs-repl' "
                             "AND enabled=1", (agent, target)).fetchone()
            if not t or not t["source"] or not t["dest"]:
                return JSONResponse({"detail": f"'{target}' is not a replication target of '{agent}'"}, status_code=404)
            dataset, copy = t["source"], t["dest"]
        else:
            link_ds = (body.get("dataset") or "").strip()
            L = conn.execute("SELECT 1 FROM removable_links WHERE agent=? AND removable=? AND dataset=? "
                             "AND confirmed=1", (agent, target, link_ds)).fetchone()
            if not L:
                return JSONResponse({"detail": f"no confirmed link for '{link_ds}' on '{target}'"}, status_code=404)
            row = _target_by_name(conn, link_ds, agent, "source")
            dataset = (row["source"] if row and row["source"] else link_ds); copy = f"removable:{target}"
            detail["link"] = link_ds
        prev = conn.execute("SELECT id, status, detail_json FROM restore_drills WHERE agent=? AND dataset=? "
                            "AND copy=? ORDER BY ts DESC, id DESC LIMIT 1", (agent, dataset, copy)).fetchone()
        try:
            pd = json.loads(prev["detail_json"] or "{}") if prev else {}
        except (ValueError, TypeError):
            pd = {}
        same = bool(prev and status != "pass" and prev["status"] == status
                    and pd.get("reason") == detail.get("reason")
                    and [b.get("path") for b in pd.get("bad") or []] == [b["path"] for b in detail["bad"]])
        if same:
            conn.execute("UPDATE restore_drills SET seen_ts=? WHERE id=?", (now, prev["id"]))
        else:
            conn.execute("INSERT INTO restore_drills(agent,dataset,copy,kind,target,status,files,bytes,"
                         "detail_json,ts,seen_ts) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                         (agent, dataset, copy, kind, target, status, files, nbytes, json.dumps(detail), now, now))
        conn.commit()
    # A drill run from the dashboard reports through its action (intent_result alerts on that); a
    # scheduled one has nobody watching, so a copy that fails to read back alerts here, once.
    if not same and not body.get("manual"):
        # one key per copy: a drive holds several datasets, and this alert is not repeated, so one that a
        # shared key kept quiet would never be heard of
        key = f"cairn-drill-{agent}-{target}-{dataset}"
        if status == "mismatch":
            dispatch_alert("CRIT", f"{target}: restore drill FAILED",
                           f"[{agent}] {len(detail['bad'])} of {detail['checked']} files read back from {copy} "
                           f"did not match {dataset}. A copy that cannot be read back is not a backup: "
                           "check that drive or pool.", key)
        elif status == "pass" and prev and prev["status"] == "mismatch":
            dispatch_alert("INFO", f"{target}: restore drill passes again",
                           f"[{agent}] {files} files read back from {copy} and matched {dataset}",
                           key + "-ok", info_email=True, cooldown=0)
    return {"ok": True, "recorded": not same}

@app.get("/api/v1/backup/drills")
def drills_list(request: Request, limit: int = 100):
    """Restore drill history, newest first. A viewer gets counts, not the names of files that failed."""
    viewer = _is_viewer(request)
    with db() as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM restore_drills ORDER BY ts DESC, id DESC LIMIT ?", (max(1, min(int(limit), 1000)),)).fetchall()]
    for r in rows:
        try:
            d = json.loads(r.pop("detail_json") or "{}")
        except (ValueError, TypeError):
            d = {}
        if viewer:
            d["bad"] = [{} for _ in d.get("bad") or []]
        r["detail"] = d
    return {"drills": rows, "interval_d": DRILL_INTERVAL_D}

@app.get("/api/v1/backup/agent/recovery-due")
def recovery_due(agent: str):
    """Datasets this agent should (re)walk: enabled zfs-local targets whose deleted-files OR dir-tree
    manifest is missing or older than RECOVER_WALK_INTERVAL (both are refreshed together, both cheap-ish).
    The versions manifest is NOT nightly - it fills on demand as folders are scanned. Missing first."""
    cutoff = int(time.time()) - RECOVER_WALK_INTERVAL
    with db() as conn:
        rows = conn.execute(
            "SELECT t.name, t.source FROM targets t "
            "LEFT JOIN recovery_manifests md ON md.target_id=t.id AND md.kind='deleted' "
            "LEFT JOIN recovery_manifests mt ON mt.target_id=t.id AND mt.kind='dirtree' "
            "WHERE t.agent=? AND t.enabled=1 AND t.type='zfs-local' AND t.source IS NOT NULL "
            "AND (md.walked_ts IS NULL OR md.walked_ts < ? OR mt.walked_ts IS NULL OR mt.walked_ts < ?) "
            "ORDER BY (md.walked_ts IS NULL OR mt.walked_ts IS NULL) DESC, "
            "min(COALESCE(md.walked_ts,0), COALESCE(mt.walked_ts,0)) ASC",
            (agent, cutoff, cutoff)).fetchall()
    return {"targets": [dict(r) for r in rows]}

def _merge_versions_manifest(conn, tid, path, files, truncated, now):
    """Merge a versions scan into the stored WHOLE-dataset versions manifest (files keyed relative to the
    dataset root). path='' replaces everything; a subpath replaces only that subtree - so a manual
    'Scan here' persists into the tree rather than being thrown away."""
    row = conn.execute("SELECT gz FROM recovery_manifests WHERE target_id=? AND kind='versions'",
                       (tid,)).fetchone()
    stored, was_trunc = {}, False
    if row and row["gz"] is not None:
        try:
            prev = json.loads(gzip.decompress(row["gz"]).decode() or "{}")
            stored = prev.get("files") or {}
            was_trunc = bool(prev.get("truncated"))
        except Exception:
            stored, was_trunc = {}, False
    p = (path or "").strip("/")
    if p:
        pfx = p + "/"
        stored = {k: v for k, v in stored.items() if not (k == p or k.startswith(pfx))}
        trunc = was_trunc or bool(truncated)     # a subtree refill doesn't change whole-dataset coverage
    else:
        stored, pfx, trunc = {}, "", bool(truncated)
    for k, v in (files or {}).items():
        stored[pfx + k] = v
    total = len(stored)
    payload = json.dumps({"path": "", "files": stored, "total": total, "shown": total, "truncated": trunc})
    conn.execute(
        "INSERT INTO recovery_manifests(target_id,kind,gz,entry_count,raw_bytes,walked_ts) "
        "VALUES(?, 'versions', ?, ?, ?, ?) ON CONFLICT(target_id,kind) DO UPDATE SET "
        "gz=excluded.gz, entry_count=excluded.entry_count, raw_bytes=excluded.raw_bytes, walked_ts=excluded.walked_ts",
        (tid, gzip.compress(payload.encode()), total, len(payload), now))

@app.post("/api/v1/backup/agent/recovery-manifest")
async def recovery_manifest_push(request: Request):
    """An agent pushes a freshly-walked manifest. deleted = gzipped JSON (base64); versions = a files dict
    the API merges by path (whole-dataset replace, or subtree replace). A failed walk (ok=false) records
    only walked_ts so it isn't retried until the next interval, preserving any prior good manifest."""
    body = await _json(request)
    target = body.get("target"); kind = body.get("kind") or "deleted"
    # A token bound to an agent writes only that agent's manifests; an unbound one names its agent
    # (agents since 0.53.4 send it) or falls back to the name-only pick older agents relied on.
    bound = getattr(request.state, "agent_bound", None)
    agent = body.get("agent") or bound
    _own(request, agent)
    now = int(time.time())
    with db() as conn:
        r = _target_by_name(conn, target, agent)
        if not r:
            raise HTTPException(404, f"unknown target '{target}'" + (f" for agent '{agent}'" if agent else ""))
        if not body.get("ok"):
            conn.execute(
                "INSERT INTO recovery_manifests(target_id,kind,gz,entry_count,raw_bytes,walked_ts) "
                "VALUES(?,?,NULL,NULL,NULL,?) ON CONFLICT(target_id,kind) DO UPDATE SET walked_ts=excluded.walked_ts",
                (r["id"], kind, now))
            conn.commit()
            return {"ok": True, "stored": False}
        if kind == "versions":
            _merge_versions_manifest(conn, r["id"], body.get("path") or "", body.get("files") or {},
                                     body.get("truncated"), int(body.get("walked_ts") or now))
            conn.commit()
            return {"ok": True, "stored": True}
        gz = _b64.b64decode(body.get("gz_b64") or "")
        conn.execute(
            "INSERT INTO recovery_manifests(target_id,kind,gz,entry_count,raw_bytes,walked_ts) "
            "VALUES(?,?,?,?,?,?) ON CONFLICT(target_id,kind) DO UPDATE SET "
            "gz=excluded.gz, entry_count=excluded.entry_count, raw_bytes=excluded.raw_bytes, "
            "walked_ts=excluded.walked_ts",
            (r["id"], kind, gz, int(body.get("entry_count") or 0), int(body.get("raw_bytes") or 0),
             int(body.get("walked_ts") or now)))
        conn.commit()
    return {"ok": True, "stored": True}

@app.get("/api/v1/backup/recovery-manifest")
def recovery_manifest_get(target: str, kind: str = "deleted", agent: str = None):
    """The dashboard reads a stored manifest (decompressed) to render the recovery browser instantly.
    `agent` picks one half of a same-named pair."""
    with db() as conn:
        r = _target_by_name(conn, target, agent)
        if not r:
            raise HTTPException(404, f"unknown target '{target}'")
        m = conn.execute("SELECT gz, entry_count, raw_bytes, walked_ts FROM recovery_manifests "
                         "WHERE target_id=? AND kind=?", (r["id"], kind)).fetchone()
    if not m or m["gz"] is None:
        return {"present": False}
    try:
        manifest = json.loads(gzip.decompress(m["gz"]).decode() or "{}")
    except Exception:
        manifest = {}
    return {"present": True, "walked_ts": m["walked_ts"], "entry_count": m["entry_count"],
            "raw_bytes": m["raw_bytes"], "manifest": manifest}

PREVIEWABLE = {"snapshot", "sync", "scrub", "recover-points"}  # build_command touches no ZFS for these

def _preview_backup_now(target, r):
    """Preview the rsync(s) a removable 'Back up now' will run, using the SAME build_command the agent
    runs so it matches what executes. The agent probes the drive every cycle and reports its live
    mountpoint in detail_json, so we use that real mount; the `<mount>` placeholder is only a fallback
    for a currently-detached drive. Everything else (source, dest subpath, excludes, mirror, the
    protect filter) comes from the stored per-dataset links. One line per confirmed link."""
    with db() as conn:
        links = _links_for(conn, removable=target, confirmed_only=True)
        srcmap = {x["name"]: x["source"] for x in conn.execute(
            "SELECT DISTINCT name, source FROM targets WHERE type IN ('zfs-local','zfs-repl') "
            "AND source IS NOT NULL AND enabled=1").fetchall()}
        drow = conn.execute("SELECT s.detail_json FROM status s JOIN targets t ON t.id=s.target_id "
                            "WHERE t.name=? ORDER BY s.ts DESC LIMIT 1", (target,)).fetchone()
    mount = None
    if drow and drow["detail_json"]:
        try:
            mount = (json.loads(drow["detail_json"]) or {}).get("mount")
        except (ValueError, TypeError):
            mount = None
    MOUNT = mount or "<mount>"   # real probed mountpoint when the drive is attached; placeholder if not
    jobs = []   # (source_path, dest_subpath, excludes, mirror)
    if links:
        for L in links:
            try:
                exc = json.loads(L.get("excludes") or "[]")
            except (ValueError, TypeError):
                exc = []
            jobs.append((srcmap.get(L["dataset"]) or L["dataset"], L.get("dest_subpath") or "",
                         exc, bool(L.get("mirror"))))
    elif r["source"]:
        jobs.append((r["source"], r["dest"] or "", [], False))   # single-source fallback (no links yet)
    cmds = []
    for src, sub, exc, mirror in jobs:
        t = {"type": "removable", "tool": "rsync", "source": src, "mount": MOUNT,
             "dest_subpath": sub, "exclude": exc, "mirror": mirror,
             "encrypted": bool(r["encrypted"]), "name": target}
        cmd, err = _cmd.build_command("backup-now", t, {})   # {} = a plain click (no mirror/prune/dry override)
        if not err and cmd:
            cmds.append(" ".join(cmd))
    if not cmds:
        return {"cmd": None, "note": "built on the agent at run time"}
    out = {"cmd": "\n".join(cmds)}
    if not mount:
        out["note"] = "<mount> = the drive's live mountpoint (drive currently detached)"
    return out

@app.get("/api/v1/backup/actions/preview")
def preview_action(target: str, action: str, create_snapshot: bool = True, path: str = None,
                   agent: str = None):
    """Return the exact argv a click WILL run, rebuilt from the stored target row - so the confirm
    dialog can show it. Read-only: only actions whose build_command has no side effects are previewed;
    the removable 'backup-now' is rebuilt from its stored links with a <mount> placeholder (see
    _preview_backup_now); any remaining action resolves on the agent at run time."""
    with db() as conn:
        r = _target_by_name(conn, target, agent, "name,type,source,dest,encrypted")
    if not r:
        raise HTTPException(404, f"unknown target '{target}'")
    if action == "backup-now" and r["type"] == "removable":
        return _preview_backup_now(target, r)
    if action not in PREVIEWABLE:
        return {"cmd": None, "note": "built on the agent at run time"}
    t = {"name": r["name"], "type": r["type"], "source": r["source"], "dest": r["dest"],
         "encrypted": bool(r["encrypted"])}   # so encrypted targets preview as raw (-w) sends
    opts = {"create_snapshot": create_snapshot}
    if path is not None:
        opts["path"] = path
    cmd, err = _cmd.build_command(action, t, opts)
    return {"cmd": " ".join(cmd)} if not err else {"cmd": None, "error": err}

@app.get("/api/v1/backup/actions/{iid}")
def get_action(iid: int, request: Request):
    with db() as conn:
        r = conn.execute("SELECT i.*, t.name AS target FROM intents i "
                         "LEFT JOIN targets t ON t.id=i.target_id WHERE i.id=?", (iid,)).fetchone()
    if not r:
        raise HTTPException(404, "no such action")
    return _action_for_viewer(dict(r)) if _is_viewer(request) else dict(r)

# ---------------- enrollment (two-tier): agent trades its enroll secret for an access token ----
# Authenticated by the enrollment SECRET itself (not admin/agent role) - see middleware bypass.
@app.post("/api/v1/backup/enroll")
async def enroll(request: Request):
    secret = _extract_token(request) or request.headers.get("x-backup-enroll", "")
    now = int(time.time())
    with db() as c:
        r = c.execute("SELECT role,label FROM auth_tokens WHERE hash=? AND kind='enroll' AND active=1",
                      (_hash(secret),)).fetchone()
        if not r:
            raise HTTPException(401, "invalid or revoked enrollment secret")
        access = _secrets.token_hex(32)
        applog.secret(access)
        # one active access token per agent: drop any prior (also kills a leaked one on refresh).
        # DELETE (not deactivate) so the timestamped label is free to reuse immediately.
        c.execute("DELETE FROM auth_tokens WHERE parent=? AND kind='access'", (r["label"],))
        alabel = f"{r['label']}-access-{now}-{_secrets.token_hex(3)}"
        c.execute("INSERT INTO auth_tokens(hash,role,kind,label,parent,expires_ts,created_ts,active) "
                  "VALUES(?,?, 'access', ?, ?, ?, ?, 1)",
                  (_hash(access), r["role"], alabel, r["label"], now + ACCESS_TTL, now))
        c.commit()
    return {"access_token": access, "expires_in": ACCESS_TTL, "agent": r["label"]}

# ---------------- token management (admin role; hash-at-rest) ----------------
@app.post("/api/v1/backup/tokens")
async def mint_token(request: Request):
    body = await _json(request)
    role = body.get("role"); label = body.get("label")
    # agents get enroll secrets; a viewer gets a shareable read-only 'ui' token (no expiry).
    kind = body.get("kind") or {"admin": "admin", "viewer": "ui"}.get(role, "enroll")
    if role not in ("admin", "agent", "viewer"):
        raise HTTPException(400, "role must be 'admin', 'viewer', or 'agent'")
    if kind not in ("admin", "enroll", "access", "ui"):
        raise HTTPException(400, "kind must be admin | enroll | access | ui")
    if not label:
        raise HTTPException(400, "label required (e.g. the agent/host name)")
    token = _secrets.token_hex(32)
    applog.secret(token)
    try:
        with db() as c:
            c.execute("INSERT INTO auth_tokens(hash,role,kind,label,created_ts,active) VALUES(?,?,?,?,?,1)",
                      (_hash(token), role, kind, label, int(time.time())))
            c.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(409, f"label '{label}' already exists")
    global HAS_ADMIN
    if role == "admin":
        HAS_ADMIN = True
    hint = ("enrollment secret - put on the agent as CAIRN_ENROLL_SECRET; it mints short-lived "
            "access tokens") if kind == "enroll" else (
            "read-only share token - hand it out, or send a link to /login#token=<this>"
            if kind == "ui" else "SAVE NOW - only its hash is stored")
    return {"token": token, "label": label, "role": role, "kind": kind, "note": hint}

@app.get("/api/v1/backup/tokens")
def list_tokens():
    with db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT label,role,kind,parent,expires_ts,created_ts,last_used_ts,active "
            "FROM auth_tokens ORDER BY role,kind,label")]
    return {"tokens": rows}   # never returns the token or its hash

@app.post("/api/v1/backup/tokens/{label}/rotate")
def force_rotate(label: str):
    """Forced rotation for a LEAKED token on a TRUSTED box: kill the agent's current access
    token(s) now; the box re-enrolls with its (non-leaked) enrollment secret and gets a fresh one.
    An attacker holding the leaked access token is locked out (they lack the enrollment secret)."""
    with db() as c:
        r = c.execute("SELECT role FROM auth_tokens WHERE label=? AND kind='enroll' AND active=1",
                      (label,)).fetchone()
        if not r:
            raise HTTPException(404, f"no active enrollment secret labelled '{label}' to rotate")
        n = c.execute("UPDATE auth_tokens SET active=0 WHERE parent=? AND kind='access' AND active=1",
                      (label,)).rowcount
        c.commit()
    return {"ok": True, "rotated": label, "access_tokens_invalidated": n,
            "note": "agent re-enrolls on its next call and resumes; leaked access token is dead"}

@app.delete("/api/v1/backup/tokens/{label}")
def revoke_token(label: str):
    """Terminal revoke (compromised box): kill the enrollment secret AND its access tokens.
    The box cannot self-heal - provision a new credential out-of-band."""
    with db() as c:
        row = c.execute("SELECT role,active FROM auth_tokens WHERE label=?", (label,)).fetchone()
        if not row:
            raise HTTPException(404, f"no token labelled '{label}'")
        if row["role"] == "admin" and row["active"]:
            n = c.execute("SELECT COUNT(*) FROM auth_tokens WHERE role='admin' AND active=1").fetchone()[0]
            if n <= 1:
                raise HTTPException(409, "refusing to revoke the last active admin token (lockout guard)")
        # kill the credential itself + any access tokens it issued
        c.execute("UPDATE auth_tokens SET active=0 WHERE label=? OR parent=?", (label, label))
        c.commit()
    return {"ok": True, "revoked": label}

# ---------------- phone pairing: mint a per-phone token and hand it over as a QR code ----------------
# The Android client scans cairn://pair?... (or opens it as a link) to save this instance with every
# address it can reach, instead of the user typing a 64-char token. Admin-only (ADMIN_ONLY_PATHS): the
# QR carries a live token, shown once, labelled per phone and revocable like any other.

def _pair_urls(request: Request):
    """Addresses the phone should try, most-local first: CAIRN_LAN_URL, the address this page was
    opened on (honouring X-Forwarded-Proto/Host from the reverse proxy), then CAIRN_PUBLIC_URL."""
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    seen = []
    for u in (os.environ.get("CAIRN_LAN_URL"), f"{proto}://{host}", os.environ.get("CAIRN_PUBLIC_URL")):
        u = (u or "").strip().rstrip("/")
        if u and u not in seen:
            seen.append(u)
    return seen

def pair_uri(name, token, urls, role):
    from urllib.parse import urlencode
    q = [("v", "1"), ("name", name), ("role", role), ("token", token)] + [("url", u) for u in urls]
    return "cairn://pair?" + urlencode(q)

@app.post("/api/v1/backup/pair")
async def create_pairing(request: Request):
    body = await _json(request)
    role = body.get("role") or "viewer"
    if role not in ("viewer", "admin"):
        raise HTTPException(400, "role must be 'viewer' or 'admin'")
    label = "phone-" + time.strftime("%Y%m%d-%H%M%S")
    token = _secrets.token_hex(32)
    applog.secret(token)
    with db() as c:
        c.execute("INSERT INTO auth_tokens(hash,role,kind,label,created_ts,active) VALUES(?,?,?,?,?,1)",
                  (_hash(token), role, "admin" if role == "admin" else "ui", label, int(time.time())))
        c.commit()
    uri = pair_uri(_instance_name(), token, _pair_urls(request), role)
    svg = None
    try:
        import segno
        svg = segno.make(uri, error="m").svg_inline(scale=6, dark="#0d1320", light="#ffffff", border=3)
    except ImportError:   # QR rendering is optional; the link still pairs when opened on the phone
        pass
    return {"uri": uri, "label": label, "role": role, "svg": svg}

PAIR_PAGE = """
  <div class=topbar2><h2 class=applogo>Cairn</h2><a class=signout href=/>&larr; dashboard</a></div>
  <div class=pairwrap>
    <h3>Pair a phone</h3>
    <p class=pairnote>Creates a new access token just for one phone and shows it as a QR code. Scan it with
    the Cairn Android app (<b>Scan pairing code</b>). It is shown once; revoke it any time by its label.</p>
    <div class=pairctl>
      <label><input type=radio name=prole value=viewer checked> Read-only (recommended)</label>
      <label><input type=radio name=prole value=admin> Admin (can run actions)</label>
      <button id=pairbtn onclick="makePair()">Create pairing code</button>
    </div>
    <div id=pairout></div>
  </div>
<style>
.pairwrap{max-width:520px;padding:10px 26px 30px}
.pairnote{color:var(--mut);font-size:14px;line-height:1.5}
.pairctl{display:flex;flex-direction:column;gap:10px;margin:16px 0}
.pairctl button{align-self:flex-start;background:var(--acc);color:#fff;border:0;border-radius:10px;padding:10px 16px;font:600 14px "Red Hat Text",sans-serif;cursor:pointer}
#pairout svg{border-radius:12px;display:block;margin:10px 0}
.pairlbl{font:12.5px "Roboto Mono",monospace;color:var(--mut)}
.pairlink{word-break:break-all;font:11px "Roboto Mono",monospace;color:var(--mut)}
</style>
<script>
async function makePair(){
  var role=document.querySelector('input[name=prole]:checked').value;
  var out=document.getElementById('pairout'); out.textContent='creating\u2026';
  var r=await fetch('/api/v1/backup/pair',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({role:role})});
  var j=await r.json();
  if(!r.ok){ out.textContent='failed: '+(j.detail||r.status); return; }
  out.innerHTML=(j.svg||'<p>(QR rendering unavailable - open the link below on the phone)</p>')
    +'<div class=pairlbl>'+j.role+' token \u00b7 label '+j.label+'</div>'
    +'<details><summary>link</summary><div class=pairlink></div></details>';
  out.querySelector('.pairlink').textContent=j.uri;
  document.getElementById('pairbtn').textContent='Create another';
}
</script>"""

@app.get("/pair", response_class=HTMLResponse)
def pair_page():
    return _shell(PAIR_PAGE)

# ---------------- the debug log (applog; rules in activity.py) ----------------
@app.post("/api/v1/backup/events")
async def client_events(request: Request):
    """What only a client knows: crash reports (sent only after the person agreed), failed requests with the
    server's request id, script errors. Capped per batch and per client per day by applog. (auth: any role)"""
    body = await _json(request)
    version = request.headers.get(applog.app_header().lower())
    rec = applog.current()
    n = applog.client_events(body.get("events") if isinstance(body, dict) else None,
                             source="app" if version else "web", who=_whoami(request),
                             client=f"app {version}" if version else request.headers.get("user-agent", ""),
                             request_id=rec["rid"] if rec else None)
    return {"logged": n}

@app.get("/api/v1/backup/log")
def activity_log(days: str = "7", q: str = "", kind: str = "", problems: str = "", before: int = None):
    """The log as JSON: counts, failures, p95 by action and day, and the matching entries. (auth: admin)"""
    return applog.report(days, q.strip(), kind, problems == "1", before)

_APPLOG_JS = (HERE / "static" / "applog.js").read_text()
_APPLOG_CSS = (HERE / "static" / "applog.css").read_text()
LOG_PAGE = """
  <div class=topbar2><h2 class=applogo>Cairn</h2><a class=signout href=/>&larr; dashboard</a></div>
  <div class=logwrap>
    <h3>Log</h3>
    <p class=lognote>Every change, background job and failure on this Cairn, and problems the app reported.
      Reads are listed only when slow or failed. Kept on this server only.</p>
    <div id=log>Loading&hellip;</div>
  </div>
  <style>.logwrap{max-width:1100px;margin:0 auto;padding:8px 18px 40px;
    --card:var(--surf);--muted:var(--mut);--bad:var(--crit);
    --bad-bg:color-mix(in srgb,var(--crit) 16%,var(--surf));--warn-bg:color-mix(in srgb,var(--warn) 16%,var(--surf));
    --radius:10px;color:var(--ink)}
  .logwrap input,.logwrap select,.logwrap button{background:var(--surf);color:var(--ink);border:1px solid var(--line);
    border-radius:6px;padding:5px 8px;font:inherit}
  .logwrap a{color:var(--acc)}.lognote{color:var(--mut,#888)}
  __CSS__</style>
  <script>__JS__</script>
  <script>
  (async function () {
    const P = new URLSearchParams(location.search);
    const days = applog.RANGES[P.get("days")] ? P.get("days") : "7";
    const q = P.get("q") || "", kind = P.get("kind") || "", problems = P.get("problems") === "1";
    const query = new URLSearchParams({ days, q, kind, problems: problems ? "1" : "" });
    if (P.get("before")) query.set("before", P.get("before"));
    const link = over => "/log?" + new URLSearchParams({ days, q, kind, problems: problems ? "1" : "", ...over });
    const el = document.getElementById("log");
    const res = await fetch("/api/v1/backup/log?" + query, { credentials: "same-origin" });
    if (!res.ok) { el.textContent = "Couldn't load the log (" + res.status + ")."; return; }
    applog.renderLog(el, await res.json(), { days, q, kind, problems, link, onFilter: f => { location.href = link(f); } });
  })();
  </script>"""

@app.get("/log", response_class=HTMLResponse)
def log_page():
    return _shell(LOG_PAGE.replace("__CSS__", _APPLOG_CSS).replace("__JS__", _APPLOG_JS))

# ---------------- HTML dashboard + on-demand action buttons ----------------
# The dashboard is the "Panel" design direction: a 14-day fleet heatmap, a capacity gauge +
# coverage gaps in the rail, targets as grouped cards, and a metric legend. Theme-aware (the
# viewer's light/dark preference drives the token set); server-rendered from live status.
GROUPS = {"zfs-local": (0, "Pools"),
          "snapper": (0, "Snapshots (snapper)"),
          "rclone": (1, "Off-site (rclone)"),
          "removable": (1, "Removable drives"),
          "zfs-repl": (2, "Replication (ZFS)"),
          "borg-repo": (3, "Archive repos (borg)"),
          "restic": (3, "Archive repos (restic)"),
          "backupninja-handler": (4, "Scheduled jobs"),
          "schedules": (4, "Scheduled jobs"),
          "smart": (5, "Disk health (SMART)"),
          "kernel-errors": (6, "Hardware watch"),
          "zfs-events": (6, "Hardware watch"),
          "aide": (7, "Integrity (AIDE)")}

def _group(r):
    if r["type"] == "zfs-repl" and r.get("location") == "offsite":
        return (1, "Off-site replication")
    return GROUPS.get(r["type"], (9, r["type"] or "other"))

def _esc(s):
    """Text for HTML, inside a tag or inside a quoted attribute: & < > " ' all escaped. NOT enough
    for a value inside an inline handler's JS (the browser un-escapes the attribute before it runs
    the script): use _js there."""
    return _html.escape(str(s), quote=True) if s else ""

def _js(s):
    """A complete JS string literal for an inline handler, e.g. onclick="act({_js(name)},'sync')".
    JSON makes it a JS string (quotes, backslashes, newlines and non-ASCII escaped), then _esc makes
    that safe inside the attribute. Data never becomes code, whatever the name contains."""
    return _html.escape(json.dumps("" if s is None else str(s)), quote=True)

# The metric legend the dashboard footer renders - plain-language key for every column/badge.
LEGEND = [
    ("OK / WARN / CRIT", "Worst-of rollup for a target. Green = healthy, amber = needs attention, "
                         "red = act now. UNKNOWN = the agent couldn't read it (permissions/offline)."),
    ("lag", "Replication lag - hours between the newest source snapshot and the one the destination "
            "has actually received. WARN ~28h (a nightly run missed), CRIT ~50h (two missed)."),
    ("capacity", "Pool capacity used. WARN at ≥ 85%, CRIT at ≥ 92% - ZFS slows sharply when nearly full."),
    ("archives", "borg archive count - how many restore points the repository currently holds."),
    ("dedup", "borg deduplication + compression ratio (original size ÷ stored size)."),
    ("resilver", "ZFS is rebuilding a replaced or errored disk back onto its mirror/raidz. Recent "
                 "resilver = a disk dropped or went flaky, even once the pool reports healthy."),
    ("CRC / CKSUM", "Checksum or link errors from the kernel - usually a bad cable, HBA lane, or a "
                    "failing disk. Caught even when ZFS silently self-heals them."),
    ("off-site", "The target has ≥ 1 copy on the remote vault, or on a removable drive kept somewhere else - "
                 "the '1' in the 3-2-1 rule."),
    ("enc", "Dataset is encrypted; an off-site copy is held raw and cannot be read there."),
    ("ACK’D", "A known warning you've acknowledged - silenced (counts as healthy in the rollup) until "
              "the condition changes or the acknowledgement lapses. Distinct from UNKNOWN. Click to clear."),
]

FONTS = ('<link rel="preconnect" href="https://fonts.googleapis.com">'
         '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>'
         '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?'
         'family=Red+Hat+Display:wght@500;700;900&family=Red+Hat+Text:wght@400;500;600&'
         'family=Roboto+Mono:wght@400;500&display=swap">')

PAGE_STYLE = """<style>
:root{
  --bg:#eef2f6; --surf:#ffffff; --ink:#1a2733; --mut:#5f7085; --line:#e0e6ec;
  --acc:#1c5fa8; --acc2:#0f3f74; --accsoft:#e7f0f9; --rail:#f5f8fb; --heatbg:#e4e9ee;
  --ok:#1c8a63; --warn:#c07d21; --crit:#c1443a; --unk:#8090a0; --ack:#5b7fa6;
}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){
  --bg:#0d1621; --surf:#111e2c; --ink:#dbe6f2; --mut:#8496a8; --line:#213347;
  --acc:#4d9fff; --acc2:#9cc6f5; --accsoft:#16304b; --rail:#0e1a27; --heatbg:#1a2b3c;
  --ok:#34c98a; --warn:#e0a53a; --crit:#ff5b51; --unk:#7d90a4; --ack:#6d97c4;
}}
:root[data-theme=dark]{
  --bg:#0d1621; --surf:#111e2c; --ink:#dbe6f2; --mut:#8496a8; --line:#213347;
  --acc:#4d9fff; --acc2:#9cc6f5; --accsoft:#16304b; --rail:#0e1a27; --heatbg:#1a2b3c;
  --ok:#34c98a; --warn:#e0a53a; --crit:#ff5b51; --unk:#7d90a4; --ack:#6d97c4;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
  font:15px/1.5 "Red Hat Text",system-ui,sans-serif;-webkit-font-smoothing:antialiased}
.panel{max-width:1200px;margin:0 auto}
.panel h2,.panel h3{font-family:"Red Hat Display",sans-serif;margin:0}
.mono{font-family:"Roboto Mono",monospace;font-variant-numeric:tabular-nums}
button:focus-visible,a:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
/* hero + heatmap */
.hero{padding:22px 26px 18px;background:linear-gradient(180deg,var(--rail),var(--surf));border-bottom:1px solid var(--line)}
.warmbanner{margin:12px 16px 0;padding:9px 13px;border-radius:9px;font-size:12.5px;line-height:1.45;color:var(--ink);background:color-mix(in srgb,var(--warn) 14%,var(--surf));border:1px solid color-mix(in srgb,var(--warn) 45%,var(--line))}
.agenthdr{margin:18px 2px 7px;font-size:12px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--mut);display:flex;align-items:center;gap:8px}
.agenthdr:first-child{margin-top:4px}
.agdot{width:7px;height:7px;border-radius:50%;background:var(--ack);flex:none}
.agenttabs{display:flex;gap:12px;flex-wrap:wrap;margin:0 0 18px}
.agenttab{cursor:pointer;flex:1 1 230px;min-width:190px;transition:opacity .15s,box-shadow .15s;user-select:none}
.agenttab:not(.active){opacity:.58}
.agenttab:hover{opacity:1}
.agenttab.active{box-shadow:inset 0 0 0 2px var(--acc)}
.agenttab .verbtn{cursor:pointer}
.agentpane{display:block}
.cfgbanner{margin:12px 16px 0;padding:9px 13px;border-radius:9px;font-size:12.5px;line-height:1.45;color:var(--ink);background:color-mix(in srgb,var(--warn) 12%,var(--surf));border:1px solid color-mix(in srgb,var(--warn) 45%,var(--line))}
.cfgbanner summary{cursor:pointer}.cfgbanner ul{margin:8px 0 2px;padding-left:18px}.cfgbanner li{margin:6px 0;overflow-wrap:anywhere}.cfgbanner .cfgfix{color:var(--mut,inherit);opacity:.85;font-family:ui-monospace,monospace;font-size:11.5px}
.reconbanner{margin:12px 16px 0;padding:9px 13px;border-radius:9px;font-size:12.5px;line-height:1.45;color:var(--ink);background:color-mix(in srgb,var(--warn) 16%,var(--surf));border:1px solid color-mix(in srgb,var(--warn) 50%,var(--line));display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.reconbtn{margin-left:auto;border:1px solid var(--line);background:var(--surf);color:var(--ink);border-radius:7px;padding:5px 12px;font-size:12px;cursor:pointer}
.reconbtn:hover{border-color:var(--warn)}
[hidden]{display:none!important}
.modalwrap{position:fixed;inset:0;background:rgba(0,0,0,.5);display:flex;align-items:center;justify-content:center;z-index:50;padding:20px}
.modalbox{background:var(--surf);border:1px solid var(--line);border-radius:12px;max-width:640px;width:100%;max-height:80vh;overflow:auto;box-shadow:0 12px 40px rgba(0,0,0,.4)}
.modalhd{display:flex;align-items:center;justify-content:space-between;padding:14px 18px;border-bottom:1px solid var(--line);font-weight:600}
.modalx{border:0;background:none;color:var(--mut);font-size:22px;line-height:1;cursor:pointer}
.modalbody{padding:14px 18px}
.reconrow{padding:11px 0;border-bottom:1px solid var(--line)}
.reconrow:last-child{border-bottom:0}
.recondesc small{display:block;color:var(--mut);margin-top:4px;font-size:11.5px}
.reconacts{margin-top:9px;display:flex;gap:8px;flex-wrap:wrap}
.reconacts button{border:1px solid var(--line);background:var(--surf);color:var(--ink);border-radius:7px;padding:5px 11px;font-size:12px;cursor:pointer}
.reconacts button:hover{border-color:var(--ack)}
.reconacts button:disabled{opacity:.5;cursor:default}
/* recovery browser (Points / Versions / Deleted + Restore) */
.modalhd .rechdbtns{display:flex;align-items:center;gap:10px}
.recrefresh{border:1px solid var(--line);background:var(--surf);color:var(--acc);border-radius:7px;padding:4px 11px;font-size:11px;font-weight:600;cursor:pointer}
.recrefresh:hover{border-color:var(--acc)}
.recrefresh:disabled,.recscanbtn:disabled{opacity:.5;cursor:progress}
.recnote{margin:0 0 12px;font-size:12px;color:var(--mut);line-height:1.5}
.recnote code{font-family:"Roboto Mono",monospace;font-size:11px;background:var(--heatbg);padding:1px 5px;border-radius:4px}
.reccached{font-size:11px;color:var(--mut);margin:0 0 12px}
.rectblwrap{overflow-x:auto}
.rectbl{width:100%;border-collapse:collapse;font-size:12px}
.rectbl th{text-align:left;font-size:10px;text-transform:uppercase;letter-spacing:.05em;color:var(--mut);font-weight:700;padding:0 8px 6px;border-bottom:1px solid var(--line);white-space:nowrap}
.rectbl td{padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:middle}
.rectbl tbody tr:last-child td,.rectbl tr:last-child td{border-bottom:0}
.recsnap{font-family:"Roboto Mono",monospace}
.recsize,.recage{color:var(--mut);font-variant-numeric:tabular-nums;white-space:nowrap}
.recact{text-align:right;white-space:nowrap}
.recfile{margin-bottom:18px}
.recfp{font-family:"Roboto Mono",monospace;font-size:11px;color:var(--mut);word-break:break-all;margin-bottom:6px}
.recrestore{border:1px solid var(--line);background:var(--surf);color:var(--acc);border-radius:7px;padding:4px 11px;font-size:11px;font-weight:600;cursor:pointer}
.recrestore:hover{border-color:var(--acc)}
.recrestore:disabled{opacity:.5;cursor:default}
.reclive{font-size:10px;color:var(--mut);text-transform:uppercase;letter-spacing:.04em}
.recok{color:var(--ok);font-size:11px;word-break:break-all}
.recfail{color:var(--crit);font-size:11px;word-break:break-all}
.recwait{color:var(--mut);font-size:11px}
.recpre{white-space:pre-wrap;word-break:break-word;font-size:11px;max-height:40vh;overflow:auto;background:var(--heatbg);padding:10px;border-radius:8px}
.recform{margin:2px 0 4px}
.recflabel{display:block;font-size:12.5px;font-weight:600;color:var(--ink);margin-bottom:8px}
.recflabel span{font-weight:400;color:var(--mut)}
.recfrow{display:flex;gap:8px}
.recinput{flex:1;min-width:0;font:13px "Roboto Mono",monospace;padding:9px 11px;border:1px solid var(--line);border-radius:8px;background:var(--surf);color:var(--ink)}
.recinput:focus{outline:2px solid var(--acc);outline-offset:0;border-color:var(--acc)}
.recscan{flex:none;font-size:12px;font-weight:600;cursor:pointer;color:#fff;background:var(--acc);border:1px solid var(--acc);border-radius:8px;padding:0 16px}
.recscan:hover{filter:brightness(1.08)}
.recfhint{margin:10px 0 0;font-size:11.5px;color:var(--mut);line-height:1.5}
.recnewscan{display:inline-block;margin:0 0 12px;font-size:11.5px;font-weight:600;cursor:pointer;color:var(--acc);background:none;border:0;padding:0}
.recnewscan:hover{text-decoration:underline}
.reccrumb{margin:12px 0 4px;font-size:12px;color:var(--mut);display:flex;flex-wrap:wrap;align-items:center;gap:2px}
.reccrumb0,.reccrumbi{cursor:pointer;color:var(--acc);font-family:"Roboto Mono",monospace}
.reccrumb0:hover,.reccrumbi:hover{text-decoration:underline}
.reccrumb .recsep{color:var(--mut);margin:0 2px}
.rectree{margin-top:10px;display:flex;flex-direction:column;gap:8px}
.recdir{display:flex;align-items:center;gap:9px;padding:9px 11px;border:1px solid var(--line);border-radius:9px;background:var(--surf);cursor:pointer;font-size:13px}
.recdir:hover{border-color:var(--acc)}
.recdir .recdi{font-size:14px;line-height:1}
.recdir .recdn{font-family:"Roboto Mono",monospace;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.recdir .recdc{flex:none;font:600 10px/1 "Roboto Mono",monospace;color:var(--acc2);background:var(--heatbg);border-radius:20px;padding:3px 8px}
.recfp .recfi{margin-right:7px}
.recscanbar{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin:12px 0 6px;padding:11px 0;border-top:1px solid var(--line);border-bottom:1px solid var(--line)}
.recscanbtn{font-size:12px;font-weight:600;cursor:pointer;color:#fff;background:var(--acc);border:1px solid var(--acc);border-radius:8px;padding:7px 14px}
.recscanbtn:hover{filter:brightness(1.08)}
.recscanhint{font-size:11.5px;color:var(--mut)}
.card.pair .pbadge{font-size:9.5px;text-transform:uppercase;letter-spacing:.04em;color:var(--mut);border:1px solid var(--line);border-radius:5px;padding:1px 6px;margin-right:8px}
.picn{width:15px;height:15px;vertical-align:-2px;margin-right:7px;color:var(--mut)}
.phalves{display:flex;flex-direction:column;gap:10px;margin-top:11px}
.phalf{display:flex;gap:9px;align-items:flex-start}
.phalf .pd{width:8px;height:8px;border-radius:50%;margin-top:4px;flex:none}
.phinfo{font-size:12px}
.phinfo .psev,.phinfo .prole{font-size:10.5px;color:var(--mut)}
.phinfo small{display:block;color:var(--mut);margin-top:2px;font-size:11px;line-height:1.35}
.hero-top{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.hero-top h2{font-weight:900;font-size:20px;letter-spacing:-.01em}
.verd{font-weight:700;font-size:12.5px;padding:4px 12px;border-radius:20px;border:1px solid currentColor;letter-spacing:.02em}
.verd.ok{color:var(--ok)} .verd.warn{color:var(--warn)} .verd.crit{color:var(--crit)} .verd.unk{color:var(--unk)}
.tag{font-size:12.5px;color:var(--mut);margin-left:auto;text-align:right}
.tag a{color:var(--acc);text-decoration:none}
.heat{margin-top:14px;overflow-x:auto}
.heatspan{font-size:11.5px;color:var(--mut);font-family:"Roboto Mono";margin-bottom:8px}
.heat table{border-collapse:collapse;min-width:520px}
.heat td{padding:2px}
.heat .hname{font-size:11.5px;color:var(--mut);text-align:right;padding-right:10px;white-space:nowrap;font-family:"Roboto Mono"}
.heat .c{width:16px;height:16px;border-radius:3px;background:var(--heatbg)}
.heat .c.ok{background:var(--ok)} .heat .c.warn{background:var(--warn)}
.heat .c.crit{background:var(--crit)} .heat .c.unk{background:var(--unk);opacity:.55}
/* split */
.split{display:grid;grid-template-columns:270px 1fr;gap:0}
.rail{padding:22px;border-right:1px solid var(--line);background:var(--rail);display:flex;flex-direction:column;gap:22px}
.gauge-wrap{text-align:center}
.gauge-wrap canvas{width:150px;height:150px}
.gauge-cap{font-family:"Red Hat Display";font-weight:700;font-size:13px;margin-top:2px}
.gauge-cap span{display:block;color:var(--mut);font-weight:400;font-size:11.5px;margin-top:2px}
.railsec h3{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--mut);font-weight:700;margin:0 0 11px}
.gap{display:flex;gap:10px;align-items:flex-start;margin-bottom:12px}
.gap .d{width:8px;height:8px;border-radius:50%;margin-top:5px;flex:none}
.gap b{font-size:13px;font-weight:600}
.gap small{display:block;color:var(--mut);font-size:11.5px;line-height:1.4}
/* cards */
.main{padding:20px 24px 26px}
.gtitle{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--mut);font-weight:700;margin:6px 0 12px}
.gtitle:not(:first-child){margin-top:22px}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(236px,1fr));gap:14px}
.card{background:var(--surf);border:1px solid var(--line);border-radius:13px;padding:15px 16px;
  border-top:3px solid var(--unk);box-shadow:0 1px 2px rgba(20,40,60,.05)}
.card.ok{border-top-color:var(--ok)} .card.warn{border-top-color:var(--warn)} .card.crit{border-top-color:var(--crit)}
.card.ack{border-top-color:var(--ack);opacity:.86}
.card.ack .cs{color:var(--ack)}
.ackbtn{appearance:none;margin-top:11px;font:600 11.5px/1 "Red Hat Text",sans-serif;
  border:1px solid var(--line);background:var(--surf);color:var(--mut);border-radius:7px;padding:7px 10px;cursor:pointer}
.ackbtn:hover{color:var(--ink)}
.ackbtn.on{color:var(--ack);border-color:var(--ack)}
.card .ch{display:flex;align-items:center;justify-content:space-between;gap:8px}
.card .cn{font-family:"Red Hat Display";font-weight:700;font-size:15px;word-break:break-word}
.card .chr{display:inline-flex;align-items:center;gap:8px;flex:none}
.card .cbusy{display:none;width:8px;height:8px;border-radius:50%;background:var(--warn);
  animation:apulse 1.1s ease-in-out infinite}
.card.busy .cbusy{display:inline-block}
.card .scrubprog{margin-top:12px}
.card .scrubbar{height:6px;border-radius:4px;background:var(--line,rgba(128,128,128,.22));overflow:hidden}
.card .scrubbar>span{display:block;height:100%;background:var(--acc);border-radius:4px;transition:width .6s ease}
.card .scrublbl{font-family:"Roboto Mono";font-size:11px;color:var(--mut);margin-top:5px}
button.scrubbtn[disabled]{opacity:.6;cursor:progress}
.card .hidebtn{display:block;margin-top:9px;font-size:10.5px;color:var(--mut);background:none;border:0;padding:2px 0;
  cursor:pointer;text-decoration:underline;text-underline-offset:2px;opacity:.7}
.card .hidebtn:hover{opacity:1;color:var(--ink)}
.hidpane{margin-top:22px}
.hidpane .hidrow{display:flex;align-items:center;justify-content:space-between;gap:12px;
  padding:9px 4px;border-bottom:1px solid var(--line)}
.hidpane .hidrow:last-child{border-bottom:0}
.hidpane .hidn{font:12.5px/1.4 "Roboto Mono",monospace;color:var(--ink)}
.hidpane .hida{color:var(--mut);margin-left:10px;font-size:10.5px}
.hidpane .unhidebtn{flex:none;font-size:11px;font-weight:600;cursor:pointer;color:var(--acc);
  background:none;border:1px solid var(--line);border-radius:7px;padding:4px 11px;transition:border-color .15s}
.hidpane .unhidebtn:hover{border-color:var(--acc)}
.card .cs{font-size:10.5px;font-weight:700;letter-spacing:.05em;flex:none}
.card.ok .cs{color:var(--ok)} .card.warn .cs{color:var(--warn)} .card.crit .cs{color:var(--crit)} .card.unk .cs{color:var(--unk)}
.card.ack .cs{color:var(--ack)}
/* Subtitle = a breakable source->dest path + nowrap meta chips (size, enc, ...), each chip carrying
   its own separator so a value like "2.2 TB" never splits and a wrap never orphans a leading "·".
   Shared by every card type via _subtitle() for consistent wrap/overflow. */
.card .src{font-family:"Roboto Mono";font-size:11.5px;color:var(--mut);margin-top:3px;line-height:1.5}
.card .src .spath{overflow-wrap:break-word;word-break:break-word}
.card .src .smetarow{margin-top:1px}
.card .src .smeta{display:inline-block;max-width:100%;overflow-wrap:anywhere}  /* short metas stay whole; a long one (an accepted vdev list) wraps inside the card */
.card .src .psz{color:var(--ink);font-weight:700;white-space:nowrap}
.card .row{display:flex;gap:16px;margin-top:12px;flex-wrap:wrap}
.card .mv{font-family:"Roboto Mono";font-weight:500;font-size:16px}
.card .ml{font-size:10px;letter-spacing:.06em;text-transform:uppercase;color:var(--mut)}
.card .why{color:var(--mut);font-size:12px;margin-top:11px;line-height:1.4;overflow-wrap:anywhere}
.card .drill{margin-top:11px;font-size:12px;line-height:1.4;overflow-wrap:anywhere}
.card .drill .drl{display:flex;align-items:baseline;gap:7px;color:var(--ink);font-weight:600}
.card .drill .drl i{flex:none;width:8px;height:8px;border-radius:50%;background:var(--unk)}
.card .drill.ok .drl i{background:var(--ok)} .card .drill.warn .drl i{background:var(--warn)}
.card .drill.crit .drl i{background:var(--crit)} .card .drill.crit .drl{color:var(--crit)}
.card .drill small{display:block;margin:3px 0 0 15px;color:var(--mut);font-size:11px}
.card .loss{margin-top:11px;font-size:12px;line-height:1.4;overflow-wrap:anywhere}
.card .loss b{color:var(--ink);font-weight:600}
.card .loss small{display:block;margin-top:3px;color:var(--mut);font-size:12px}
#loss{padding:16px 26px} #loss:empty{display:none} #loss .stile+.stile{margin-top:16px}
.lossrow{display:grid;grid-template-columns:minmax(90px,auto) 1fr;gap:4px 16px;margin-top:10px;font-size:13px;line-height:1.5;overflow-wrap:anywhere}
.lossrow .lossp{color:var(--mut)}
.card .drillnote{margin:4px 0 0 15px;color:var(--mut);font-size:11px;line-height:1.4}
.cact{display:flex;gap:6px;margin-top:13px;flex-wrap:wrap}
.cact button{appearance:none;font:600 11.5px/1 "Red Hat Text";border:1px solid var(--line);
  background:var(--surf);color:var(--acc2);border-radius:7px;padding:7px 10px;cursor:pointer}
.cact button.pri{background:var(--acc);color:#fff;border-color:var(--acc)}
.cact button.danger{color:var(--crit);border-color:var(--crit)}
.rlinks{margin-top:10px;padding-top:10px;border-top:1px dashed var(--line)}
.rl-hd{font-size:10.5px;letter-spacing:.06em;text-transform:uppercase;color:var(--mut);margin-bottom:4px;
  display:flex;justify-content:space-between;flex-wrap:wrap;gap:6px}
.rl-free{font-weight:400;text-transform:none;letter-spacing:0;color:var(--mut)}
.tierbadge{display:inline-flex;align-items:center;justify-content:center;min-width:17px;height:17px;
  padding:0 4px;margin-left:8px;border-radius:5px;font:700 10.5px/1 "Roboto Mono",monospace;
  background:var(--rail);border:1px solid var(--line);color:var(--mut);vertical-align:middle;cursor:default}
#tiptip{position:fixed;z-index:9999;max-width:270px;background:var(--ink);color:var(--bg);
  font:500 11.5px/1.45 -apple-system,system-ui,sans-serif;padding:6px 9px;border-radius:7px;
  box-shadow:0 6px 20px rgba(0,0,0,.4);pointer-events:none;opacity:0;transform:translateY(3px);
  transition:opacity .12s ease,transform .12s ease}
#tiptip.show{opacity:1;transform:none}
.rl{padding:9px 0;border-top:1px solid var(--line)} .rl:first-of-type{border-top:0}
.rl-name{display:flex;align-items:center;gap:8px;font-size:13px}
.rl-name b{font-weight:700;word-break:break-all}
.rl-loc{display:flex;align-items:baseline;gap:10px;margin:3px 0;font:11.5px ui-monospace,monospace;
  color:var(--mut);word-break:break-all}
.rl-w{margin-left:auto;white-space:nowrap;font-family:"Red Hat Text",sans-serif}
.rl-none{color:var(--mut);font-size:12px;font-style:italic}
.rl-i{font-size:10px;font-weight:700;padding:1px 6px;border-radius:10px;border:1px solid currentColor;white-space:nowrap}
.rl-i.ok{color:var(--ok)} .rl-i.q{color:var(--warn)}
.rl-sz{margin-left:8px;font:600 10px/1 "Roboto Mono",monospace;color:var(--mut);background:var(--rail);
  border:1px solid var(--line);border-radius:4px;padding:2px 5px;vertical-align:middle}
.rl-mirb{margin-left:6px;font:700 9px/1;text-transform:uppercase;letter-spacing:.04em;color:var(--warn);
  border:1px solid var(--warn);border-radius:4px;padding:2px 5px;vertical-align:middle}
.rl-btns .rl-mir.on{border-color:var(--warn);color:var(--warn);font-weight:700}
.rl-btns .rl-gate{opacity:.4;cursor:not-allowed}
.rl-cen{font-size:11.5px;color:var(--mut);margin:3px 0} .rl-cen b{color:var(--ink);font-weight:700}
.rl-nofit,.rl-nofit b{color:var(--crit)}
.rl-lad{display:flex;flex-wrap:wrap;gap:5px;align-items:center;margin:4px 0}
.rl-ladl{font-size:10px;letter-spacing:.05em;text-transform:uppercase;color:var(--mut);margin-right:2px}
.rl-t{font-size:10.5px;font-weight:600;padding:2px 8px;border-radius:10px;border:1px solid var(--line);
  color:var(--mut);background:var(--surf)}
.rl-t.done{color:var(--ok);border-color:var(--ok)} .rl-t.done::before{content:"\\2713 "}
.rl-t.warn{color:var(--warn);border-color:var(--warn)}
.rl-t.pending{color:var(--mut);opacity:.6;border-style:dashed}
.rl-btns,.rl-ctl{display:flex;flex-wrap:wrap;gap:6px;margin-top:7px;align-items:center}
.rl-hint{font-size:11px;color:var(--mut)} .rl-hint b{color:var(--ink);font-weight:600}
.rl-pick{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px;align-items:center}
.rl-addl{font-size:11px;color:var(--mut);width:100%} .rl-addl code{color:var(--ink);font-size:11px}
.rl-btns button,.rl-ctl button,.rl-pick button{appearance:none;font:600 11px/1 "Red Hat Text";border:1px solid var(--line);
  background:var(--surf);color:var(--ink);border-radius:7px;padding:5px 9px;cursor:pointer}
.rl-btns button.pri,.rl-ctl button.pri,.rl-pick button{background:var(--acc);color:#fff;border-color:var(--acc)}
.rl-btns button:hover,.rl-ctl button:hover,.rl-pick button:hover{filter:brightness(1.08)}
.rl-sel,.rl-sub{font:12px "Red Hat Text";padding:5px 7px;border:1px solid var(--line);border-radius:7px;
  background:var(--surf);color:var(--ink);max-width:100%}
.rl-diff{margin:6px 0;max-height:300px;overflow:auto;border:1px solid var(--line);border-radius:7px}
.rl-dt{width:100%;border-collapse:collapse;font-size:11.5px}
.rl-dt th{text-align:right;font-weight:700;color:var(--mut);padding:5px 8px;position:sticky;top:0;
  background:var(--rail);border-bottom:1px solid var(--line);white-space:nowrap}
.rl-dt th:first-child{text-align:left}
.rl-dt th:not(:first-child),.rl-dt td:not(:first-child){width:1%;white-space:nowrap}
.rl-dt td{padding:3px 8px;text-align:right;font-variant-numeric:tabular-nums;border-bottom:1px solid var(--line)}
.rl-dt td:first-child{text-align:left;font-weight:600;word-break:break-word;width:auto}
.rl-dt tr:last-child td{border-bottom:0}
.rl-add{color:var(--ok)} .rl-upd{color:var(--warn)} .rl-del{color:var(--crit)}
.rl-more{color:var(--mut);font-style:italic;text-align:center!important}
.rl-th2{font-weight:400;text-transform:none}
.rl-frow{cursor:pointer;-webkit-tap-highlight-color:transparent}
.rl-frow:hover td{background:var(--rail)}
.rl-frow.excluded td{color:var(--mut);text-decoration:line-through}
.rl-frow.excluded td:first-child{box-shadow:inset 3px 0 0 var(--crit)}
.rl-exbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:8px 10px;font-size:11px;color:var(--mut)}
.rl-exbar button{appearance:none;font:600 11px/1 "Red Hat Text";border:1px solid var(--acc);background:var(--acc);
  color:#fff;border-radius:7px;padding:5px 9px;cursor:pointer}
.rl-exadd{flex:1 1 160px;min-width:120px;font:400 11px/1.2 "Red Hat Text";color:var(--ink);
  background:var(--bg);border:1px solid var(--line);border-radius:7px;padding:5px 8px}
.rl-exnote{padding:0 10px 8px;font-size:10.5px;color:var(--mut);line-height:1.4}
.cact button:hover{filter:brightness(1.05)}
/* custom modal + toast (replaces native confirm/alert/prompt) */
.uim-ov{position:fixed;inset:0;background:rgba(0,0,0,.55);display:flex;align-items:center;justify-content:center;
  z-index:1000;padding:18px;animation:uimfade .12s ease}
@keyframes uimfade{from{opacity:0}to{opacity:1}}
.uim-box{background:var(--surf);border:1px solid var(--line);border-radius:14px;max-width:440px;width:100%;
  padding:18px 18px 14px;box-shadow:0 18px 50px rgba(0,0,0,.5)}
.uim-t{font-weight:800;font-size:16px;margin-bottom:8px}
.uim-b{font-size:13.5px;color:var(--ink);line-height:1.5} .uim-b p{margin:0 0 8px}
.uim-b b{font-weight:700} .uim-danger{color:var(--crit)} .uim-note{color:var(--mut);font-weight:400}
.uim-cmd{margin:8px 0 0;padding:8px;background:var(--bg);border:1px solid var(--line);border-radius:8px;
  font:11px/1.4 ui-monospace,monospace;max-height:160px;overflow:auto;white-space:pre-wrap;word-break:break-all}
.uim-chk{display:flex;gap:8px;align-items:flex-start;margin-top:12px;font-size:12.5px;cursor:pointer;
  padding:9px;border:1px solid var(--line);border-radius:9px}
.uim-chk input{margin-top:2px;flex:none}
.uim-in{width:100%;box-sizing:border-box;margin-top:10px;padding:9px;border:1px solid var(--line);border-radius:9px;
  background:var(--bg);color:var(--ink);font:13px "Red Hat Text"}
.uim-actions{display:flex;justify-content:flex-end;gap:9px;margin-top:16px;flex-wrap:wrap}
.uim-btn{appearance:none;font:700 13px/1 "Red Hat Text";border:1px solid var(--line);background:var(--surf);
  color:var(--ink);border-radius:9px;padding:9px 16px;cursor:pointer}
.uim-btn.pri{background:var(--acc);border-color:var(--acc);color:#fff}
.uim-btn.danger{background:var(--crit);border-color:var(--crit);color:#fff}
.uim-btn:focus-visible,.uim-btn.uim-focus{outline:2px solid var(--acc);outline-offset:2px}
#uim-toasts{position:fixed;left:0;right:0;bottom:20px;display:flex;flex-direction:column;align-items:center;
  gap:8px;z-index:1100;pointer-events:none;padding:0 16px}
.uim-toast{background:var(--surf);color:var(--ink);border:1px solid var(--line);font:600 13px/1.4 "Red Hat Text";
  padding:10px 16px;border-radius:10px;box-shadow:0 8px 24px rgba(0,0,0,.4);opacity:0;transform:translateY(10px);
  transition:opacity .25s,transform .25s;max-width:480px}
.uim-toast.show{opacity:1;transform:none} .uim-toast.err{background:var(--crit);color:#fff;border-color:var(--crit)}
.cact .ro{color:var(--unk);font-size:11.5px;font-style:italic;align-self:center}
.crec{display:flex;gap:10px;margin-top:9px}
.crec button{appearance:none;font:500 11px/1 "Red Hat Text";border:0;background:transparent;
  color:var(--acc);cursor:pointer;padding:2px 0;border-bottom:1px dotted var(--acc)}
/* per-card action history */
.chistrow{margin-top:11px;border-top:1px dashed var(--line);padding-top:9px}
.histbtn{appearance:none;font:600 11px/1 "Red Hat Text",sans-serif;border:0;background:transparent;
  color:var(--mut);cursor:pointer;padding:2px 0;display:inline-flex;gap:6px;align-items:center}
.histbtn:hover{color:var(--ink)}
.histbtn::before{content:"▸";font-size:10px;display:inline-block;transition:transform .15s}
.histbtn.open::before{transform:rotate(90deg)}
.chist{margin-top:9px;display:flex;flex-direction:column;gap:8px}
.chist[hidden]{display:none}   /* a class selector's display: beats the UA [hidden] rule; force it */
.chist .hrow{display:grid;grid-template-columns:auto 1fr auto;gap:8px;align-items:center}
.chist .hd{width:7px;height:7px;border-radius:50%;flex:none}
.chist .hd.ok{background:var(--ok)} .chist .hd.warn{background:var(--warn)}
.chist .hd.crit{background:var(--crit)} .chist .hd.unk{background:var(--unk)}
.chist .ha{font-size:11.5px;font-weight:600}
.chist .hdry{font-size:9px;letter-spacing:.05em;text-transform:uppercase;color:var(--mut);
  border:1px solid var(--line);border-radius:4px;padding:1px 4px;margin-left:5px;font-weight:700}
.chist .ht{color:var(--mut);font-family:"Roboto Mono";font-size:10.5px;white-space:nowrap}
.chist .hcmd{grid-column:1/-1;color:var(--mut);font-family:"Roboto Mono";font-size:10.5px;
  background:var(--rail);border:1px solid var(--line);border-radius:6px;padding:5px 7px;
  white-space:pre-wrap;word-break:break-all}
.chist .hempty{color:var(--mut);font-size:11.5px;font-style:italic}
/* live progress for a running detached backup */
.chist .hprog{grid-column:1/-1;display:flex;flex-direction:column;gap:3px}
.chist .hprogbar{height:5px;border-radius:3px;background:var(--rail);border:1px solid var(--line);overflow:hidden}
.chist .hprogbar>span{display:block;height:100%;background:var(--warn);border-radius:3px;transition:width .4s ease}
.chist .hprogtxt{color:var(--mut);font-family:"Roboto Mono";font-size:10px;font-variant-numeric:tabular-nums}
/* scheduled-job card: backs-up + schedule + next/last run */
.jsched{margin-top:11px;display:flex;flex-direction:column;gap:5px}
.jrow{display:grid;grid-template-columns:62px 1fr;gap:9px;align-items:baseline}
.jrow .jk{font-size:9px;letter-spacing:.06em;text-transform:uppercase;color:var(--mut);font-weight:700}
.jrow .jv{color:var(--ink);font-family:"Roboto Mono",monospace;font-size:11.5px;word-break:break-word;line-height:1.4}
.jrun{color:var(--mut);font-family:"Roboto Mono",monospace;font-size:11px;margin-top:2px}
/* AIDE integrity card: one row per unacknowledged change, each with its own Accept */
.card.flash{outline:2px solid var(--warn);outline-offset:2px;transition:outline-color .4s}
.aidelist{margin-top:11px;display:flex;flex-direction:column;gap:6px;max-height:320px;overflow:auto}
.aiderow{display:grid;grid-template-columns:1fr auto;gap:4px 9px;align-items:center;
  padding-bottom:6px;border-bottom:1px solid var(--line)}
.aiderow .ap{color:var(--ink);font-family:"Roboto Mono",monospace;font-size:11.5px;word-break:break-all;line-height:1.4}
.aiderow .am{grid-column:1;color:var(--mut);font-size:10.5px}
.aiderow .ackbtn{margin-top:0;grid-column:2;grid-row:1/span 2;padding:5px 9px}
.logct{font-size:9px;font-weight:700;color:var(--mut);background:var(--rail);border:1px solid var(--line);
  border-radius:20px;padding:1px 6px;margin-left:4px}
.jlogpre{margin:0;padding:8px 10px;font:10.5px/1.5 "Roboto Mono",monospace;color:var(--ink);
  white-space:pre-wrap;word-break:break-word}
/* SMART per-drive card + detail table */
.smartcard .skpirow{display:grid;grid-template-columns:repeat(auto-fit,minmax(72px,1fr));gap:8px;margin-top:12px}
.smartcard .skpi{background:var(--rail);border:1px solid var(--line);border-radius:8px;padding:8px 9px}
.smartcard .skpi b{display:block;font-family:"Roboto Mono",monospace;font-size:14px;color:var(--ink);font-weight:600}
.smartcard .skpi span{font-size:9px;letter-spacing:.05em;text-transform:uppercase;color:var(--mut);font-weight:700}
.smartcard .skpi.ok b{color:var(--ok)} .smartcard .skpi.warn b{color:var(--warn)} .smartcard .skpi.crit b{color:var(--crit)}
.smprobe{font-size:10px;color:var(--mut);margin-left:10px;font-family:"Roboto Mono",monospace}
.smdet{margin-top:9px;max-height:360px;overflow:auto;border:1px solid var(--line);border-radius:7px}
.smdet[hidden]{display:none}
.strend{padding:8px 10px;max-height:none}
.strhead{font-size:11px;color:var(--mut);margin-bottom:6px}
.strlbl{font-size:11px;color:var(--ink);margin-top:8px} .strlbl.bad{color:var(--warn)}
.strok{font-size:11px;color:var(--mut);margin-top:8px}
.spark{display:block;width:100%;height:46px;margin-top:3px}
.spark .sline{fill:none;stroke:var(--acc);stroke-width:1.5;vector-effect:non-scaling-stroke}
.spark .sband{fill:var(--acc);opacity:.18}
.spark .sref{stroke:var(--warn);stroke-width:1;stroke-dasharray:4 3;vector-effect:non-scaling-stroke}
.smt{border-collapse:collapse;width:100%;font-family:"Roboto Mono",monospace;font-size:10.5px}
.smt th{text-align:left;color:var(--mut);font-weight:700;font-size:9px;letter-spacing:.05em;text-transform:uppercase;
  padding:5px 7px;border-bottom:1px solid var(--line);position:sticky;top:0;background:var(--surf)}
.smt td{padding:3px 7px;border-bottom:1px solid var(--heatbg);color:var(--ink);white-space:nowrap}
.smt td.aid{color:var(--mut)} .smt td.anm{white-space:normal;color:var(--acc2)} .smt td.araw{color:var(--mut);text-align:right}
.smt tr.bad td,.smt tr.bad td.anm{color:var(--crit)}
#actlog{padding:.6rem;background:var(--rail);border:1px solid var(--line);
  border-radius:9px;display:flex;flex-direction:column;gap:7px;min-height:1.4em}
#actlog .amsg{color:var(--mut);font:12px/1.5 "Roboto Mono",monospace;padding:2px 4px}
.actrow{display:flex;flex-direction:column;font:12px/1.4 "Roboto Mono",monospace;padding:7px 9px;
  background:var(--surf);border:1px solid var(--line);border-radius:8px}
.actrow .ahead{display:grid;grid-template-columns:auto 1fr auto auto;gap:10px;align-items:center}
.actrow.hasout .ahead{cursor:pointer}
.actrow .ad{width:8px;height:8px;border-radius:50%;flex:none}
.actrow .ad.ok{background:var(--ok)} .actrow .ad.crit{background:var(--crit)}
.actrow .ad.warn{background:var(--warn)} .actrow .ad.unk{background:var(--unk)}
.actrow.spin .ad{animation:apulse 1.1s ease-in-out infinite}
@keyframes apulse{0%,100%{opacity:.3}50%{opacity:1}}
.actrow .at{color:var(--ink);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.actrow .as{color:var(--mut);white-space:nowrap;font-size:10.5px;text-transform:uppercase;letter-spacing:.05em}
.actrow .acar{width:10px;color:var(--mut);font-size:10px;text-align:center}
.actrow.hasout .acar::before{content:"\\25B8";display:inline-block;transition:transform .15s}
.actrow.open .acar::before{transform:rotate(90deg)}
.actrow .aout{display:none;margin-top:7px;color:var(--mut);font-size:10.5px;white-space:pre-wrap;
  word-break:break-all;background:var(--rail);border:1px solid var(--line);border-radius:6px;padding:5px 7px;
  max-height:340px;overflow:auto}
.actrow.open .aout{display:block}
/* legend */
.legend{grid-column:1/-1;background:var(--rail);border-top:1px solid var(--line);padding:20px 24px 26px}
.legend h3{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--mut);font-weight:700;margin:0 0 14px}
.lg{display:grid;grid-template-columns:repeat(3,1fr);gap:13px 28px}
.lg dt{font-family:"Roboto Mono";font-weight:500;font-size:13px;color:var(--acc2);display:flex;gap:8px;align-items:center}
.lg dd{margin:3px 0 0;color:var(--mut);font-size:12px;line-height:1.45}
.lg .sw{width:11px;height:11px;border-radius:3px;flex:none}
/* collapsible panes - Coverage gaps · Activity · Metric key */
.paneh{display:flex;align-items:center;gap:9px;width:100%;appearance:none;border:0;background:transparent;
  text-align:left;cursor:pointer;padding:0;margin:0;color:inherit;font:inherit}
.paneh .pt{font-family:"Red Hat Display",sans-serif;font-size:11px;letter-spacing:.08em;
  text-transform:uppercase;color:var(--mut);font-weight:700}
.paneh:hover .pt{color:var(--ink)}
.paneh:focus-visible{outline:2px solid var(--acc);outline-offset:3px;border-radius:4px}
.paneh .pchev{margin-left:auto;color:var(--mut);font-size:9px;line-height:1;transition:transform .15s;flex:none}
.pane.collapsed .paneh .pchev{transform:rotate(-90deg)}
.paneh .pcount{font:600 10px/1 "Roboto Mono",monospace;color:var(--acc2);background:var(--surf);
  border:1px solid var(--line);border-radius:20px;padding:3px 8px}
.paneh .pcount:empty{display:none}
.paneh .pdot{width:9px;height:9px;border-radius:50%;background:var(--acc);flex:none;display:none;
  box-shadow:0 0 0 3px color-mix(in srgb,var(--acc) 22%,transparent);animation:apulse 1.4s ease-in-out infinite}
.pane.collapsed.alerted .paneh .pdot{display:inline-block}
.pane .pbody{margin-top:12px}
.pane.collapsed .pbody{display:none}
.pane.grp:not(:first-child){margin-top:22px}
.actpane{margin-top:22px}
/* top bar + hero toggle */
.topbar2{display:flex;align-items:center;gap:16px;flex-wrap:wrap;padding:14px 26px 2px}
.applogo{font-family:"Red Hat Display";font-weight:900;font-size:19px;letter-spacing:-.01em}
.seg{display:inline-flex;background:var(--surf);border:1px solid var(--line);border-radius:10px;padding:3px;gap:2px}
.topbar2 .seg{margin-left:auto}
.seg button{appearance:none;border:0;background:transparent;color:var(--mut);
  font:600 12.5px/1 "Red Hat Text",sans-serif;padding:8px 14px;border-radius:7px;cursor:pointer}
.seg button:hover{color:var(--ink)}
.signout{color:var(--acc);text-decoration:none;font-size:12.5px;white-space:nowrap}
.robadge{font-size:11px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--mut);
  border:1px solid var(--line);border-radius:999px;padding:2px 9px;white-space:nowrap}
.verold{display:inline-block;margin-left:6px;font-size:11px;font-weight:600;color:var(--warn);
  white-space:nowrap;cursor:help}
.verbtn{margin-left:6px;font-size:11px;font-weight:600;color:#fff;background:var(--warn);
  border:1px solid var(--warn);border-radius:999px;padding:1px 9px;white-space:nowrap;cursor:pointer}
.verbtn:hover{filter:brightness(1.06)}
.updnote{margin-top:9px;font-size:12.5px;line-height:1.45;color:var(--ink)}
.updnote pre{margin:5px 0 0;padding:7px 9px;max-height:150px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;
  font:12px/1.45 "Roboto Mono",monospace;background:var(--rail);border:1px solid var(--line);border-radius:7px;
  user-select:text;cursor:text}
.drysw{display:inline-flex;align-items:center;gap:8px;cursor:pointer;font-size:12.5px;color:var(--mut);
  border:1px solid var(--line);background:var(--surf);border-radius:9px;padding:6px 11px;user-select:none}
.drysw input{appearance:none;-webkit-appearance:none;width:30px;height:17px;border-radius:10px;
  background:var(--line);position:relative;cursor:pointer;transition:background .15s;flex:none;margin:0}
.drysw input::after{content:"";position:absolute;top:2px;left:2px;width:13px;height:13px;border-radius:50%;
  background:#fff;transition:transform .15s;box-shadow:0 1px 2px rgba(0,0,0,.3)}
.drysw input:checked{background:var(--acc)}
.drysw input:checked::after{transform:translateX(13px)}
.drysw input:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
.panel.drymode .drysw{color:var(--acc);border-color:var(--acc);font-weight:600}
.actrow.dryrow{border-style:dashed}
.panel[data-hero=steel] .seg [data-h=steel],
.panel[data-hero=heat] .seg [data-h=heat],
.panel:not([data-hero]) .seg [data-h=steel]{background:var(--acc);color:#fff}
.herox{display:none}
.panel[data-hero=steel] #hero-steel,
.panel:not([data-hero]) #hero-steel,
.panel[data-hero=steel] #hero-tiles,
.panel:not([data-hero]) #hero-tiles,
.panel[data-hero=heat] #hero-heat{display:block}
/* steel-style summary hero */
.sumband{display:flex;flex-wrap:wrap;align-items:center;gap:18px 30px;padding:20px 26px;
  background:linear-gradient(180deg,var(--rail),var(--surf));border-bottom:1px solid var(--line)}
.sumverd{display:flex;align-items:center;gap:15px}
.sumverd svg{width:44px;height:50px;flex:none}
.sumverd .vt{font-family:"Red Hat Display";font-weight:900;font-size:25px;letter-spacing:-.02em;line-height:1;color:currentColor}
.sumverd .vs{color:var(--mut);font-size:12.5px;margin-top:6px}
.sumverd.ok{color:var(--ok)} .sumverd.warn{color:var(--warn)} .sumverd.crit{color:var(--crit)} .sumverd.unk{color:var(--unk)}
.sumchips{display:flex;gap:9px;flex-wrap:wrap}
.cfoot{text-align:center;color:var(--mut);font-size:11.5px;padding:16px 24px 22px}
.cfoot a{color:var(--mut)} .cfoot a:hover{color:var(--acc)}
.sumchip{display:inline-flex;align-items:center;gap:7px;background:var(--surf);border:1px solid var(--line);
  border-radius:9px;padding:7px 12px;font:12px "Red Hat Text",sans-serif;color:var(--mut);cursor:pointer;
  appearance:none;-webkit-appearance:none}
.sumchip:hover{border-color:var(--acc2)}
.sumchip.active{border-color:var(--acc);box-shadow:0 0 0 2px color-mix(in srgb,var(--acc) 28%,transparent);color:var(--ink)}
.sumchip:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
.filtering .pt{opacity:.6}   /* subtle cue that a severity filter is active */
.sumchip b{font-family:"Roboto Mono";font-size:15px;color:var(--ink)}
.sumchip i{width:9px;height:9px;border-radius:2px;flex:none}
.sumasof{margin-left:auto;color:var(--mut);font-size:12px;text-align:right;line-height:1.7}
.sumasof b{color:var(--ink);font-family:"Roboto Mono";font-weight:500}
/* "Needs attention": phone width only (shown in the media block below) */
#attn{display:none;padding:14px 16px 4px}
#attn h3{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--mut);margin:0 0 8px}
.atrow{display:flex;align-items:flex-start;gap:10px;min-height:44px;margin-bottom:8px;padding:10px 12px;color:var(--ink);
  text-decoration:none;background:var(--surf);border:1px solid var(--line);border-left:3px solid var(--warn);border-radius:9px}
.atrow.crit{border-left-color:var(--crit)}
.atrow .ats{flex:none;width:44px;font-size:12px;line-height:21px;font-weight:700;color:var(--warn)}
.atrow.crit .ats{color:var(--crit)}
.atrow .atb{min-width:0;font-size:14px;line-height:1.5;overflow-wrap:anywhere}
.atrow small{font-size:12px;color:var(--mut)}
.atrow .atw{display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden;color:var(--mut)}
#attn summary{min-height:44px;line-height:44px;font-size:14px;color:var(--acc);cursor:pointer}
.sumtiles{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;padding:20px 26px 4px}
.stile{background:var(--surf);border:1px solid var(--line);border-radius:12px;padding:16px 18px}
.stile .lbl{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--mut);font-weight:700}
.stile .big{font-family:"Red Hat Display";font-weight:900;font-size:26px;margin-top:8px;letter-spacing:-.02em}
.stile .sub{color:var(--mut);font-size:12.5px;margin-top:4px}
.smeter{height:8px;border-radius:5px;background:var(--heatbg);margin-top:12px;overflow:hidden}
.smeter i{display:block;height:100%;border-radius:5px}
.legs{display:flex;flex-direction:column;gap:7px;margin-top:12px}
.leg{display:grid;grid-template-columns:auto 1fr auto;gap:9px;align-items:center;font-size:12.5px}
.leg .legmark{width:17px;height:17px;border-radius:5px;display:grid;place-items:center;
  font-size:11px;font-weight:800;color:#fff;flex:none;line-height:1}
.leg.met .legmark{background:var(--ok)} .leg.unmet .legmark{background:var(--crit)}
.leg .legname{color:var(--ink);font-weight:600}
.leg .legval{color:var(--mut);font-family:"Roboto Mono";font-size:11px}
@media (max-width:760px){
  /* Hide the left rail on narrow screens - it would otherwise stack between the hero and the cards,
     eating vertical space; its gauge duplicates the hero's capacity tile. */
  .split{grid-template-columns:1fr} .rail{display:none}
  .lg{grid-template-columns:1fr} .tag{margin-left:0;text-align:left}
  .sumtiles{grid-template-columns:1fr} .sumasof{margin-left:0;text-align:left}
  #attn:not(:empty){display:block}
  /* tap targets: 44px. The text-style ones keep their look and grow by padding. */
  .panel button,.uim-box button,.panel select,.rl-exadd,.recinput,.uim-in,.drysw,.uim-chk,.recdir,
  .cfgbanner summary,.actrow.hasout .ahead{min-height:44px}
  .panel button,.uim-box button{min-width:44px}
  .signout,.cfoot a,.reccrumb0,.reccrumbi{display:inline-flex;align-items:center;justify-content:center;min-width:44px;min-height:44px}
  .cfgbanner summary{padding:11px 0}
  .rl-frow td{height:44px}
  .crec{flex-wrap:wrap;gap:4px 18px} .crec button{border-bottom:0;text-decoration:underline dotted;text-underline-offset:3px}
  .cact,.rl-btns,.rl-ctl,.rl-pick{gap:8px}
  .card .hidebtn{padding:0 8px 0 0;text-align:left}
  .pane .pbody{margin-top:4px} .chistrow{padding-top:2px}
  /* type floor: 12px for every label, 14px for the reasons, which are read first */
  .cfgbanner .cfgfix,.recondesc small,.recrefresh,.recnote code,.reccached,.rectbl th,.recfp,.recrestore,
  .reclive,.recok,.recfail,.recwait,.recpre,.recfhint,.recnewscan,.recdir .recdc,.recscanhint,
  .card.pair .pbadge,.phinfo .psev,.phinfo .prole,.phinfo small,.heatspan,.heat .hname,.gauge-cap span,
  .railsec h3,.gap small,.gtitle,.ackbtn,.card .scrublbl,.card .hidebtn,.hidpane .hida,.hidpane .unhidebtn,
  .card .cs,.card .src,.card .ml,.card .drill small,.card .drillnote,.cact button,.rl-hd,.tierbadge,#tiptip,
  .rl-loc,.rl-i,.rl-sz,.rl-mirb,.rl-cen,.rl-ladl,.rl-t,.rl-hint,.rl-addl,.rl-addl code,
  .rl-btns button,.rl-ctl button,.rl-pick button,.rl-dt,.rl-exbar,.rl-exbar button,.rl-exadd,.rl-exnote,
  .uim-cmd,.cact .ro,.crec button,.histbtn,.histbtn::before,.chist .ha,.chist .hdry,.chist .ht,.chist .hcmd,
  .chist .hempty,.chist .hprogtxt,.jrow .jk,.jrow .jv,.jrun,.aiderow .ap,.aiderow .am,.logct,.jlogpre,
  .smartcard .skpi span,.smprobe,.strhead,.strlbl,.strok,.smt,.smt th,.actrow .as,.actrow .acar,
  .actrow .aout,.legend h3,.paneh .pt,.paneh .pchev,.paneh .pcount,.robadge,.verold,.verbtn,.cfoot,
  .stile .lbl,.leg .legmark,.leg .legval{font-size:12px}
  .card .why,.card .drill,.card .loss{font-size:14px} .lossrow{grid-template-columns:1fr;font-size:14px}
  .jrow{grid-template-columns:84px 1fr}
}
@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
</style>"""

# plain string (NOT an f-string) so JS ${...} and \n survive untouched
PAGE_SCRIPT = """<script>
var _seq=0, _busy={};
function cardBy(attr, val){   // first card whose data attribute is exactly val, whatever characters a name holds
  return document.querySelector('.card['+attr+'="'+CSS.escape(String(val))+'"]');
}
function cardBusy(target, delta){   // ref-counted; marks the card while it has actions in flight
  if(!target) return;
  _busy[target]=Math.max(0,(_busy[target]||0)+delta);
  var c=cardBy('data-t', target);
  if(c) c.classList.toggle('busy', _busy[target]>0);
}
function setRow(key, o){
  var el=document.getElementById('actlog'); var idle=el.querySelector('.amsg'); if(idle) idle.remove();
  var row=document.getElementById('actrow-'+key);
  if(!row){
    row=document.createElement('div'); row.className='actrow'; row.id='actrow-'+key;
    row.innerHTML='<div class="ahead"><span class="ad"></span><span class="at"></span>'+
      '<span class="as"></span><span class="acar"></span></div><div class="aout"></div>';
    row.querySelector('.ahead').addEventListener('click', function(){
      if(row.classList.contains('hasout')) row.classList.toggle('open'); });
    el.insertBefore(row, el.firstChild);            // newest on top
    while(el.children.length>15) el.removeChild(el.lastChild);   // cap the queue
  }
  if(o.dry===true) row.classList.add('dryrow');
  if(o.title!=null) row.querySelector('.at').textContent=o.title;
  if(o.state!=null) row.querySelector('.as').textContent=o.state;
  if(o.cls!=null) row.querySelector('.ad').className='ad '+o.cls;
  if(o.spin===true) row.classList.add('spin'); else if(o.spin===false) row.classList.remove('spin');
  if(o.out!==undefined){                            // only touch output when told to
    var out=row.querySelector('.aout'); var txt=(o.out||'').trim();
    if(txt){ out.textContent=txt; row.classList.add('hasout'); if(o.expand) row.classList.add('open'); }
    else { out.textContent=''; row.classList.remove('hasout','open'); }   // never show an empty box
  }
  updateActCount();
}
async function post(body){
  var key='q'+(++_seq); var dry=!!body.dryrun; var tag=dry?'[dry] ':'';
  cardBusy(body.target, +1); panePing('acts');
  setRow(key,{title:tag+actLabel(body.action,body)+' '+body.target, state:'submitting', cls:'warn', spin:true, dry:dry});
  var r,j;
  try{ r=await fetch('/api/v1/backup/actions',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify(body)}); j=await r.json(); }
  catch(e){ setRow(key,{state:'network error', cls:'crit', spin:false, out:String(e)}); cardBusy(body.target,-1); return; }
  if(!r.ok){ setRow(key,{state:'rejected', cls:'crit', spin:false, out:(j.detail||('HTTP '+r.status))}); cardBusy(body.target,-1); return; }
  setRow(key,{title:tag+'#'+j.id+' '+actLabel(body.action,body)+' '+body.target, state:'pending', cls:'warn', spin:true});
  poll(j.id, key, dry, body.target);
}
async function previewCmd(b){
  var q='/api/v1/backup/actions/preview?target='+encodeURIComponent(b.target)+'&action='+encodeURIComponent(b.action);
  if(b.create_snapshot!=null) q+='&create_snapshot='+b.create_snapshot;
  if(b.path!=null) q+='&path='+encodeURIComponent(b.path);
  if(b.agent) q+='&agent='+encodeURIComponent(b.agent);
  try{ var j=await (await fetch(q)).json(); return j.cmd||j.note||j.error||''; }catch(e){ return ''; }
}
// ---- custom modal + toast (replaces native confirm/alert/prompt) ----
function uiModal(opts){
  return new Promise(function(resolve){
    var ov=document.createElement('div'); ov.className='uim-ov';
    var box=document.createElement('div'); box.className='uim-box'; box.setAttribute('role','dialog');
    var html='';
    if(opts.title) html+='<div class=uim-t>'+esc(opts.title)+'</div>';
    if(opts.body) html+='<div class=uim-b>'+opts.body+'</div>';   // body is trusted HTML from our code
    if(opts.input) html+='<input id=uim-input class=uim-in '+(opts.input.placeholder?('placeholder="'+esc(opts.input.placeholder)+'" '):'')+(opts.input.max?('maxlength='+opts.input.max+' '):'')+'value="'+esc(opts.input.value||'')+'">';
    if(opts.after) html+=opts.after;   // trusted HTML too, e.g. a checkbox under the input
    var btns=opts.buttons||[{label:'OK',value:true,cls:'pri uim-focus'}];
    html+='<div class=uim-actions>'+btns.map(function(b,i){ return '<button type=button class="uim-btn '+(b.cls||'')+'" data-i="'+i+'">'+esc(b.label)+'</button>'; }).join('')+'</div>';
    box.innerHTML=html; ov.appendChild(box); document.body.appendChild(ov);
    function collect(){ var d={}; box.querySelectorAll('input,select,textarea').forEach(function(f){ var k=f.id||f.name; if(k) d[k]=(f.type==='checkbox')?f.checked:f.value; }); return d; }
    function close(val){ document.removeEventListener('keydown',onkey); var d=collect(); ov.remove(); resolve({value:val, data:d}); }
    box.querySelectorAll('.uim-btn').forEach(function(el){ el.onclick=function(){ close(btns[+el.getAttribute('data-i')].value); }; });
    ov.onclick=function(e){ if(e.target===ov) close(false); };
    function onkey(e){ if(e.key==='Escape') close(false); }
    document.addEventListener('keydown',onkey);
    if(opts.input){ box.querySelector('.uim-in').addEventListener('keydown',function(e){ if(e.key==='Enter') close(true); }); }
    var f=opts.input?box.querySelector('.uim-in'):(box.querySelector('.uim-btn.uim-focus')||box.querySelector('.uim-btn'));
    if(f) setTimeout(function(){ f.focus(); },30);
  });
}
async function uiConfirm(title, body, o){ o=o||{};
  var r=await uiModal({title:title, body:body||'', buttons:[
    {label:o.cancelText||'Cancel', value:false, cls:'uim-safe'+(o.danger?' uim-focus':'')},
    {label:o.okText||'OK', value:true, cls:(o.danger?'danger':'pri uim-focus')}]});
  return r.value===true;
}
async function uiPrompt(title, body, o){ o=o||{};
  var r=await uiModal({title:title, body:body||'', input:{placeholder:(o.placeholder||''), value:(o.value||'')},
    buttons:[{label:'Cancel',value:false,cls:'uim-safe'},{label:o.okText||'OK',value:true,cls:'pri'}]});
  return r.value===true ? (r.data['uim-input']||'') : null;
}
function toast(msg, kind){
  var c=document.getElementById('uim-toasts');
  if(!c){ c=document.createElement('div'); c.id='uim-toasts'; document.body.appendChild(c); }
  var t=document.createElement('div'); t.className='uim-toast'+(kind?(' '+kind):''); t.textContent=msg; c.appendChild(t);
  requestAnimationFrame(function(){ t.classList.add('show'); });
  setTimeout(function(){ t.classList.remove('show'); setTimeout(function(){ t.remove(); },250); }, kind==='err'?5000:2800);
}
async function confirmRun(b, label){
  var cmd=await previewCmd(b);
  var head = b.dryrun ? ('Preview <b>'+esc(label)+'</b>? <span class=uim-note>(dry-run: a safe probe / native -n, changes nothing)</span>')
                      : ('Run <b>'+esc(label)+'</b>?');
  return uiConfirm(b.dryrun?'Dry-run':'Confirm', head+(cmd?('<pre class=uim-cmd>'+esc(cmd)+'</pre>'):''), {okText:(b.dryrun?'Preview':'Run')});
}
async function act(target, action, createSnap){
  var label=action+' '+target+(action==='sync'?(' (new snap: '+createSnap+')'):'');
  var b={target:target, action:action, requested_by:'ui', dryrun:!!window.CAIRN_DRY};
  if(action==='sync') b.create_snapshot=createSnap;
  if(!(await confirmRun(b,label))) return;
  post(b);
}
async function aideAccept(target, path){   // acknowledge AIDE change(s): one path, or all
  var b={target:target, action:'aide-accept', requested_by:'ui', dryrun:!!window.CAIRN_DRY};
  if(path) b.path=path;
  var what = path ? ('<code>'+esc(path)+'</code>') : '<b>all</b> pending changes';
  var ok = await uiConfirm('Accept integrity change', 'Mark '+what+' on <b>'+esc(target)+'</b> as reviewed '
    +'and expected? It stops being reported until it changes again.', {okText:'Accept'});
  if(ok) post(b);
}
async function poolAccept(target){   // accept the pool's current error counts as its new baseline
  var b={target:target, action:'pool-accept', requested_by:'ui', dryrun:!!window.CAIRN_DRY};
  var r = await uiModal({title:'Accept pool errors', body:'Accept the current scrub, data and disk error counts on '
    +'<b>'+esc(target)+'</b> as known? They stop alerting; any count above them still alerts. Use this only '
    +'for errors you have investigated and cannot fix.',
    input:{placeholder:'Note (optional): what it is and why it is accepted'},
    buttons:[{label:'Cancel',value:false,cls:'uim-safe'},{label:'Accept',value:true,cls:'pri'}]});
  if(r.value!==true) return;
  var note=((r.data||{})['uim-input']||'').trim();
  if(note) b.note=note;
  post(b);
}
async function mirrorRemovable(name){
  // Destructive: rsync --delete makes the drive an EXACT mirror, removing anything not in the source.
  var b={target:name, action:'backup-now', mirror:true, requested_by:'ui', dryrun:!!window.CAIRN_DRY};
  var body='<p>Mirror <b>'+esc(name)+'</b>: makes the drive match the source, <b class=uim-danger>deleting</b> '
    +'files on the drive that are not in the source.</p>'
    +'<label class=uim-chk><input type=checkbox id=uim-prune> Also delete <b>excluded</b> folders from the '
    +'drive (reclaim their space - drive becomes exactly the included subset)</label>';
  var r=await uiModal({title:(b.dryrun?'Preview mirror':'Mirror'), body:body, buttons:[
    {label:'Cancel', value:false, cls:'uim-safe uim-focus'},
    {label:(b.dryrun?'Preview':'Mirror'), value:true, cls:'danger'}]});
  if(r.value!==true) return;
  b.prune_excluded=!!r.data['uim-prune'];
  post(b);
}
async function scanRemovable(name){   // read-only discovery scan; results appear after the agent runs
  post({target:name, action:'removable-scan', requested_by:'ui'});
}
async function confirmLink(id){
  var r=await fetch('/api/v1/backup/removable-links',{method:'POST',
    headers:{'Content-Type':'application/json'}, body:JSON.stringify({id:id})});
  if(r.ok) liveRefresh(); else { var j={}; try{j=await r.json()}catch(e){} toast('Confirm failed: '+(j.detail||r.status),'err'); }
}
async function placeDrive(btn, removable, agent){   // where the drive is kept; the current values sit on the button
  var r=await uiModal({title:'Where is '+removable+'?', body:'Note where you keep it. The reminder to plug it in '
    +'will say so.', input:{placeholder:'e.g. fire safe, office drawer', value:btn.getAttribute('data-place'), max:80},
    after:'<label class=uim-chk><input type=checkbox id=uim-away'+(btn.getAttribute('data-off')?' checked':'')+'> '
      +'<span>That is <b>somewhere else</b>, not where the originals are. Its copies then count as off-site.</span></label>',
    buttons:[{label:'Cancel',value:false,cls:'uim-safe'},{label:'Save',value:true,cls:'pri'}]});
  if(r.value!==true) return;
  try{
    var q=await fetch('/api/v1/backup/removable-place',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({removable:removable, agent:agent, place:r.data['uim-input'], offsite:r.data['uim-away']})});
    var j=await q.json();
    if(!q.ok){ toast('Not saved: '+(j.detail||q.status),'err'); return; }
    toast(j.place?'Place saved':'Place cleared'); liveRefresh();
  }catch(e){ toast('network error','err'); }
}
async function unlink(id){
  if(!(await uiConfirm('Unlink dataset','Remove this dataset link? It stops being backed up to this drive; nothing on the drive is deleted.',{danger:true, okText:'Unlink'}))) return;
  var r=await fetch('/api/v1/backup/removable-links/'+id,{method:'DELETE'});
  if(r.ok) liveRefresh(); else toast('Unlink failed','err');
}
async function addLink(btn, removable){   // subpath is auto-computed server-side: cairn/<host>/<dataset>
  var ds=btn.parentNode.querySelector('.rl-sel').value;
  if(!ds){ toast('Pick a dataset','err'); return; }
  var r=await fetch('/api/v1/backup/removable-links',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({removable:removable, dataset:ds})});
  if(r.ok) liveRefresh(); else { var j={}; try{j=await r.json()}catch(e){} toast('Add failed: '+(j.detail||r.status),'err'); }
}
function verifyLink(removable, dataset, tier){   // tier: 'census' (size+mtime) | 'content' (auto) | 'xattr' | 'hash'
  post({target:removable, action:'removable-verify', dataset:dataset, tier:(tier||'census'), requested_by:'ui'});
}
async function toggleMirror(btn, lid, cur){   // per-dataset mirror flag: honored by a plain Back up now
  var turnOn = !cur;
  if(turnOn){
    var ok = await uiConfirm('Mirror this dataset?',
      'On <b>Back up now</b> this dataset will be <b>mirrored</b>: rsync <code>--delete</code> removes files on the '
      +'drive that are not in the source. Your other datasets stay additive.', {okText:'Enable mirror', danger:true});
    if(!ok) return;
  }
  try{
    var r=await fetch('/api/v1/backup/removable-links/'+lid+'/mirror',{method:'POST',
      headers:{'Content-Type':'application/json'}, body:JSON.stringify({mirror:turnOn})});
    var j=await r.json();
    if(!r.ok){ toast(j.detail||'failed','err'); return; }
    btn.classList.toggle('on', j.mirror); btn.textContent = j.mirror ? 'Mirror ✓' : 'Mirror';
    toast('Mirror '+(j.mirror?'enabled':'disabled')+' for this dataset');
  }catch(e){ toast('network error','err'); }
}
async function verifyContent(btn, removable, dataset){   // fast if tagged, else warn with a hash ETA
  var tagged=parseFloat(btn.getAttribute('data-tagged'));   // NaN until the agent reports it
  var used=parseFloat(btn.getAttribute('data-used'))||0, gb=used/1e9, body, danger=false;
  if(tagged>=0.8){
    body='Verify <b>'+esc(dataset)+'</b> content using the drive’s cached hashes - fast, no re-read.';
  } else {
    var mins=used/1e6/60/60;   // ~60 MB/s rough
    var eta = mins<1 ? '<1 min' : (mins<90 ? Math.round(mins)+' min' : (mins/60).toFixed(1)+' h');
    var untag = (tagged>=0) ? 'only '+Math.round(tagged*100)+'% of the drive is hash-tagged' : 'the drive isn’t hash-tagged';
    body='<b>'+esc(dataset)+'</b>: '+untag+', so verification must <b class=uim-danger>read every byte</b> (~'
      +gb.toFixed(0)+' GB, roughly '+eta+' at ~60 MB/s).';
    danger=true;
  }
  if(!(await uiConfirm('Verify content', body, {okText:'Verify', danger:danger}))) return;
  verifyLink(removable, dataset, 'content');
}
async function relocateLink(removable, dataset){
  if(!(await uiConfirm('Move under cairn/','Move <b>'+esc(dataset)+'</b>’s tree under cairn/ on the drive? An instant on-drive rename (no copy).',{okText:'Move'}))) return;
  post({target:removable, action:'removable-relocate', dataset:dataset, requested_by:'ui'});
}
function toggleEx(tr){ tr.classList.toggle('excluded'); }   // tap a folder row to (un)exclude it
function normPat(s){   // normalize a typed exclude: anchor a bare name to top-level, leave globs/paths alone
  s=(s||'').trim(); if(!s) return '';
  return (s[0]==='/'||s[0]==='*'||s.indexOf('/')>=0) ? s : '/'+s;
}
function addExPattern(btn){   // add an arbitrary path/glob (even one not in the listed folders)
  var inp=btn.parentNode.querySelector('.rl-exadd'), v=normPat(inp.value); if(!v){ return; }
  var tb=btn.closest('.rl-diff').querySelector('tbody');
  var tr=document.createElement('tr'); tr.className='rl-frow excluded';
  tr.setAttribute('data-folder', v[0]==='/'?v.slice(1):v); tr.setAttribute('data-pat', v);
  tr.setAttribute('onclick','toggleEx(this)');
  tr.innerHTML='<td>'+esc(v)+'</td><td></td><td></td><td class=rl-del>excl</td>';
  tb.appendChild(tr); inp.value=''; inp.focus();
}
async function applyExcludes(btn, lid){   // save excluded folders, recompute census, then reload
  var box=btn.closest('.rl-diff'), ex=[];
  box.querySelectorAll('tr.rl-frow.excluded').forEach(function(tr){
    ex.push(tr.getAttribute('data-pat')||('/'+tr.getAttribute('data-folder'))); });
  ex=Array.from(new Set(ex));   // dedupe (a typed pattern may match a listed folder)
  var r=await fetch('/api/v1/backup/removable-links/'+lid+'/excludes',{method:'POST',
    headers:{'Content-Type':'application/json'}, body:JSON.stringify({excludes:ex})});
  if(!r.ok){ toast('Saving exclusions failed','err'); return; }
  btn.textContent='re-checking fit…'; btn.disabled=true;
  var rem=btn.getAttribute('data-rem'), ds=btn.getAttribute('data-ds'), j;
  // census is read-only (ignores the dry toggle); WAIT for it to actually finish, then reload so the
  // new fit shows and the button resets - the agent runs it on its poll loop, so this can take a bit.
  try{ j=await (await fetch('/api/v1/backup/actions',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({target:rem, action:'removable-verify', dataset:ds, tier:'census', requested_by:'ui'})})).json(); }
  catch(e){ liveRefresh(); return; }
  if(!j||!j.id){ liveRefresh(); return; }
  for(var i=0;i<150;i++){
    await new Promise(function(s){ setTimeout(s,2000); });
    var st; try{ st=(await (await fetch('/api/v1/backup/actions/'+j.id)).json()).state; }catch(e){ break; }
    if(actIsDone(st)) break;
  }
  liveRefresh();
}
function toggleDiff(btn, removable, dataset){   // show/hide the folder diff; if none computed yet, run a check
  var box=btn.closest('.rl').querySelector('.rl-diff');
  if(box){ box.hidden=!box.hidden; return; }
  verifyLink(removable, dataset, 'census');     // no diff yet -> compute it (appears on next refresh)
  btn.textContent='computing…'; btn.disabled=true;
}
async function actPrompt(target, action, field, msg){
  var v=await uiPrompt(action+' '+target, esc(msg)); if(v===null) return;
  var b={target:target, action:action, requested_by:'ui', dryrun:!!window.CAIRN_DRY}; b[field]=v;
  if(!(await confirmRun(b, action+' '+target+' ['+(v||'(all)')+']'))) return;
  post(b);
}
async function replicateNow(name, agent, dry){
  // Queue an on-demand pull of this set on the off-site agent (reuses the intent flow + activity log).
  var b={target:name, action:'pull', agent:agent, requested_by:'ui', dryrun:!!dry||!!window.CAIRN_DRY};
  if(!(await confirmRun(b, 'pull "'+name+'" from home now'))) return;
  post(b);
}
async function drillNow(name, agent){
  // Restore drill on demand: the agent reads a few random files back from this copy and compares them.
  var b={target:name, action:'restore-drill', requested_by:'ui', dryrun:!!window.CAIRN_DRY};
  if(agent) b.agent=agent;
  var ok=await uiConfirm('Test restore','Read a few random files back from the copy of <b>'+esc(name)
    +'</b> into scratch space and compare them with the source? It only reads the dataset and the copy.',
    {okText:(b.dryrun?'Preview':'Test restore')});
  if(ok) post(b);
}
async function updateAgent(name){
  if(!(await uiConfirm('Update agent','Update agent <b>'+esc(name)+'</b> to the latest version? It fetches new code and restarts, keeping every setting.',{okText:'Update'}))) return;
  try{
    var r=await fetch('/api/v1/backup/agents/'+encodeURIComponent(name)+'/update',{method:'POST'});
    if(!r.ok){ toast('Update not queued: HTTP '+r.status,'err'); return; }
  }catch(e){ toast('Failed to queue update: '+e,'err'); return; }
  toast('Update queued for "'+name+'" - runs on its next check-in');
  refreshAgents();
}
async function ackTarget(t, agent){
  if(!(await uiConfirm('Acknowledge','Acknowledge <b>'+esc(t)+'</b>? Silences this warning until the condition changes or 14 days pass.',{okText:'Acknowledge'}))) return;
  try{ await fetch('/api/v1/backup/acks',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({target:t, agent:agent||null})}); }catch(e){ toast('Ack failed: '+e,'err'); return; }
  ackRefresh();   // in-place: re-render the card (now ACK'D) + the header rollup, no full reload
}
async function unackTarget(t, agent){
  try{ await fetch('/api/v1/backup/acks/'+encodeURIComponent(t)+(agent?'?agent='+encodeURIComponent(agent):''),{method:'DELETE'}); }
  catch(e){ toast('Clear failed: '+e,'err'); return; }
  ackRefresh();
}
async function refreshHidden(){   // swap the Hidden pane in place after a hide/unhide (no reload)
  var j; try{ j=await (await fetch('/api/v1/backup/hidden')).json(); }catch(e){ return; }
  var pane=document.querySelector('.hidpane'); if(!pane || !j || j.html==null) return;
  pane.outerHTML=j.html;
  var slug=null; try{ slug=localStorage.getItem('bm_agtab'); }catch(e){}
  var at=document.querySelector('[data-agtab].active'); if(at) slug=at.getAttribute('data-agtab');
  if(slug && typeof filterHidden==='function') filterHidden(slug);   // re-apply the active-tab filter
}
// The in-place replacement for location.reload() after a mutating click: re-render cards (add/remove/
// update all handled by the server), the header rollup, the coverage-gap rail, and - when asked - the
// Hidden pane. Everything a full reload used to refresh, without the flash or losing scroll/panels.
function liveRefresh(o){
  if(typeof refreshCards==='function') refreshCards();
  if(typeof refreshHeader==='function') refreshHeader();
  if(typeof refreshGaps==='function') refreshGaps();
  if(o && o.hidden) refreshHidden();
}
function ackRefresh(){ liveRefresh(); }   // ack/unack: card state + rollup change
async function hideTarget(tid){
  if(!(await uiConfirm('Hide target','Hide this target? It stops being monitored until you restore it from the Hidden section.',{okText:'Hide'}))) return;
  try{ await fetch('/api/v1/backup/targets/'+tid+'/retire',{method:'POST'}); }
  catch(e){ toast('Hide failed: '+e,'err'); return; }
  liveRefresh({hidden:true});
}
async function unhideTarget(tid){
  try{ await fetch('/api/v1/backup/targets/'+tid+'/unretire',{method:'POST'}); }
  catch(e){ toast('Unhide failed: '+e,'err'); return; }
  liveRefresh({hidden:true});
}
// Terminal action states: nothing more will happen, so never spin/poll/mark-busy for these. canceled
// and skipped are terminal too - omitting them left a canceled intent seeded as "running" forever.
function actIsDone(st){ return ['done','failed','stalled','canceled','cancelled','skipped'].indexOf(st)>=0; }
function actCls(st){ return st==='done'?'ok' : (st==='failed'||st==='stalled')?'crit'
                          : (st==='canceled'||st==='cancelled'||st==='skipped')?'unk' : 'warn'; }
async function poll(id, key, dry, target){
  var tag=dry?'[dry] ':'';
  for(var i=0;i<180;i++){
    var j; try{ j=await (await fetch('/api/v1/backup/actions/'+id)).json(); }catch(e){ break; }
    var st=j.state||'?';
    var done=actIsDone(st);
    var cls = actCls(st);
    var res={}; try{res=JSON.parse(j.result||'{}')}catch(e){}
    if(!target) target=j.target;
    setRow(key,{title:tag+'#'+id+' '+(j.target||'')+' '+actLabel(j.action||'',j.opts), state:actState(j.action,st)+(dry?' · dry':''),
                cls:cls, spin:!done, out: done?(res.output||''):undefined, expand: done&&cls==='crit'});
    if(done){ panePing('acts'); break; }             // completion is worth surfacing when collapsed
    await new Promise(s=>setTimeout(s,2000));
  }
  cardBusy(target, -1);   // clear the card indicator whether it finished, gave up, or errored
  refreshCards();         // pull the target's new status/history as soon as it settles
}
function drawGauge(){
  var c=document.getElementById('gauge'); if(!c||!window.GP) return;
  var cs=getComputedStyle(document.querySelector('.panel'));
  function v(k,f){var x=cs.getPropertyValue(k).trim();return x||f;}
  var track=v('--heatbg','#e4e9ee'), acc=v('--acc','#1c5fa8'),
      warn=v('--warn','#c07d21'), ink=v('--ink','#1a2733'), mut=v('--mut','#5f7085');
  var x=c.getContext('2d'), cx=150, cy=150, r=112, lw=26,
      start=Math.PI*0.75, end=Math.PI*2.25, pct=Math.max(0,Math.min(100,GP.pct))/100;
  x.clearRect(0,0,300,300); x.lineCap='round';
  x.beginPath(); x.arc(cx,cy,r,start,end); x.strokeStyle=track; x.lineWidth=lw; x.stroke();
  var g=x.createLinearGradient(0,0,300,300); g.addColorStop(0,acc); g.addColorStop(1, GP.pct>=85?warn:acc);
  x.beginPath(); x.arc(cx,cy,r,start,start+(end-start)*pct); x.strokeStyle=g; x.lineWidth=lw; x.stroke();
  x.fillStyle=ink; x.textAlign='center'; x.textBaseline='middle';
  x.font='700 46px "Red Hat Display",sans-serif'; x.fillText(GP.pct+'%',cx,cy-6);
  x.fillStyle=mut; x.font='500 13px "Roboto Mono",monospace'; x.fillText('used',cx,cy+26);
}
window.addEventListener('load',drawGauge);
if(document.fonts&&document.fonts.ready) document.fonts.ready.then(drawGauge);
if(window.matchMedia) matchMedia('(prefers-color-scheme:dark)').addEventListener('change',drawGauge);
// Agent tabs: clicking an agent card switches to its pane; remember the choice per browser.
function showAgent(slug){
  document.querySelectorAll('[data-agpane]').forEach(function(p){ p.hidden = (p.getAttribute('data-agpane')!==slug); });
  document.querySelectorAll('[data-agtab]').forEach(function(t){ t.classList.toggle('active', t.getAttribute('data-agtab')===slug); });
  filterHidden(slug);
  try{ localStorage.setItem('bm_agtab', slug); }catch(e){}
}
function jumpToCard(){   // deep link (#cc-<agent>-<target>, e.g. from an alert email): open its tab + pane
  jumpTo((location.hash||'').slice(1));
}
function jumpTo(id){     // show, scroll to and flash one card (cc-...) or agent tile (ag-...)
  if(!/^(cc|ag)-/.test(id)) return;
  var c=document.getElementById(id); if(!c) return;
  if(_filter) toggleFilter(_filter);                 // a severity filter may be hiding it
  var ap=c.closest('[data-agpane]'), slug=ap?ap.getAttribute('data-agpane'):c.getAttribute('data-agtab');
  if(slug) showAgent(slug);
  var pn=c.closest('.pane'); if(pn && pn.classList.contains('collapsed')) togglePane(pn.getAttribute('data-pane'));
  c.scrollIntoView({block:'center'}); c.classList.add('flash');
  setTimeout(function(){ c.classList.remove('flash'); }, 2500);
}
window.addEventListener('load', jumpToCard);
window.addEventListener('hashchange', jumpToCard);
function filterHidden(slug){   // the Hidden pane lives below Activity but follows the active agent tab
  var pane=document.querySelector('.hidpane'); if(!pane) return;
  var shown=0;
  pane.querySelectorAll('.hidrow').forEach(function(r){
    var mine=(r.getAttribute('data-hagent')===slug); r.hidden=!mine; if(mine) shown++;
  });
  pane.hidden=(shown===0);     // no lonely "Hidden" header when this agent has nothing hidden
}
(function(){ var s=null;
  try{ s=localStorage.getItem('bm_agtab'); }catch(e){}
  if(s && document.querySelector('[data-agpane="'+s+'"]')){ showAgent(s); return; }
  var t=document.querySelector('[data-agtab].active');   // no stored choice: use the server-active tab
  if(t) filterHidden(t.getAttribute('data-agtab'));
})();
function esc(s){return (s==null?'':String(s)).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}
function jsq(s){return esc(JSON.stringify(s==null?'':String(s)));}   // a JS string literal for an inline handler; esc() alone cannot make one
function relTime(ts){ if(!ts) return ''; var s=Math.max(0, Date.now()/1000 - ts);
  if(s<90) return Math.round(s)+'s ago'; if(s<5400) return Math.round(s/60)+'m ago';
  if(s<172800) return Math.round(s/3600)+'h ago'; return Math.round(s/86400)+'d ago';}
// `zpool scrub` returns as soon as it STARTS the async scrub, so a scrub intent completes ("done")
// while the scrub itself runs for hours. Label it "started" so it doesn't read as "finished" - the
// real progress lives on the pool card's scrub bar.
function actState(action, st){ return (action==='scrub' && st==='done') ? 'started' : st; }
// A mirror is a backup-now with opts.mirror - surface it so the activity/history reads "backup-now (mirror)".
function actLabel(action, opts){
  var o=opts; if(typeof o==='string'){ try{o=JSON.parse(o)}catch(e){o={}} }
  return (action||'') + (o && o.mirror ? ' (mirror)' : '');
}
function renderHist(x){
  var st=x.state||'?';
  var cls = st==='done'?'ok' : st==='failed'?'crit' : (st==='pending'||st==='claimed')?'warn':'unk';
  var res={}; try{res=JSON.parse(x.result||'{}')}catch(e){}
  var out=(res.output||res.cmd||'').toString();
  var dry = out.indexOf('[DRYRUN]')===0 ? '<span class=hdry>dry</span>' : '';
  var when = relTime(x.result_ts||x.claimed_ts||x.created_ts);
  // live progress for a still-running (claimed) detached backup: "dataset · 45% · 12MB/s · ETA 0:12:34"
  var prog='';
  if(st==='claimed' && x.progress){
    var p={}; try{p=JSON.parse(x.progress)}catch(e){}
    var bits=[];
    if(p.label) bits.push(esc(p.label));
    if(p.pct!=null) bits.push(p.pct+'%');
    if(p.rate) bits.push(esc(p.rate));
    if(p.eta) bits.push('ETA '+esc(p.eta));
    if(bits.length){
      var pc = (p.pct!=null)?p.pct:0;
      prog='<div class=hprog><div class=hprogbar><span style="width:'+pc+'%"></span></div>'+
           '<div class=hprogtxt>'+bits.join(' · ')+'</div></div>';
    }
  }
  return '<div class=hrow><span class="hd '+cls+'"></span>'+
    '<span class=ha>'+esc(actLabel(x.action,x.opts))+' · '+esc(actState(x.action,st))+dry+'</span>'+
    '<span class=ht>'+when+'</span>'+
    prog+
    (out?'<div class=hcmd>'+esc(out)+'</div>':'')+'</div>';
}
async function loadHist(target, box){
  try{
    var j=await (await fetch('/api/v1/backup/actions?limit=8&target='+encodeURIComponent(target))).json();
    var a=(j.actions||[]);
    box.innerHTML = a.length ? a.map(renderHist).join('') : '<div class=hempty>no actions yet</div>';
  }catch(e){ box.innerHTML='<div class=hempty>error loading history</div>'; }
}
function toggleSmart(btn){   // SMART detail table is server-rendered; just show/hide it
  var box=btn.parentNode.querySelector('.smdet'); if(!box) return;
  var open=btn.classList.toggle('open'); box.hidden=!open;
}
async function toggleHist(btn, target){
  var box=btn.nextElementSibling; var open=btn.classList.toggle('open');
  if(!open){ box.hidden=true; return; }
  box.hidden=false; box.innerHTML='<div class=hempty>loading…</div>';
  loadHist(target, box);
}
// ---- live refresh: cards + open History poll status in the background ----
// ONE generic refresh: fetch the server-rendered cards (same renderers as the page, via /cards) and
// swap each whole card in place by its stable id. There is deliberately NO per-field or per-card-type
// patching here anymore - a new card type or a new field is live the moment the server renders it. The
// only thing the swap must carry across is CLIENT-only state the server can't know: which collapsible
// panels the viewer has expanded, and the in-flight 'busy' marker (kept in the _busy ledger).
var _SEVC={CRIT:'crit',WARN:'warn',UNKNOWN:'unk',OK:'ok'};
var _sevRank={ok:0,ack:0,unk:1,warn:2,crit:3};
function _cardSevClass(c){ var m=(c.className||'').match(/\\b(crit|warn|unk|ack|ok)\\b/); return m?m[1]:'unk'; }
function _snapCard(c){   // capture expanded panels before a swap: History (reloads) + toggles (Job log/SMART) + open folder-diffs
  var togs=c.querySelectorAll('.histbtn:not([data-t])'), open=[];
  togs.forEach(function(b,i){ if(b.classList.contains('open')) open.push(i); });
  var diffs=[];   // datasets whose folder-diff panel is open, so an explicit swap can re-open them
  c.querySelectorAll('.rl-diff:not([hidden])').forEach(function(box){
    var ab=box.querySelector('button[data-ds]'); if(ab) diffs.push(ab.getAttribute('data-ds')); });
  return { hist: !!c.querySelector('.histbtn.open[data-t]'), tog: open, diffs: diffs };
}
function _restoreCard(c, snap, target){   // re-open the same panels on the freshly-swapped card
  if(snap.hist){ var hb=c.querySelector('.histbtn[data-t]');
    if(hb){ hb.classList.add('open'); var box=hb.nextElementSibling; if(box) box.hidden=false; } }
  var togs=c.querySelectorAll('.histbtn:not([data-t])');
  snap.tog.forEach(function(i){ var b=togs[i]; if(!b) return; b.classList.add('open');
    var sd=b.parentNode.querySelector('.smdet'); if(sd) sd.hidden=false; });
  if(snap.diffs && snap.diffs.length){ c.querySelectorAll('.rl-diff').forEach(function(box){
    var ab=box.querySelector('button[data-ds]');
    if(ab && snap.diffs.indexOf(ab.getAttribute('data-ds'))>=0) box.hidden=false; }); }
  if(_busy[target]>0) c.classList.add('busy');   // busy state lives in the _busy ledger, not the swapped DOM
}
function _paneEscalate(c, oldCls){   // a card worsening while its pane is collapsed flags the pane's dot
  var cls=_cardSevClass(c);
  if((_sevRank[cls]||0)>(_sevRank[oldCls]||0) && (cls==='warn'||cls==='crit')){
    var sec=c.closest('.pane.grp'); if(sec && sec.classList.contains('collapsed')) sec.classList.add('alerted');
  }
}
var _attnHtml=null;
function setAttention(html){   // the "Needs attention" strip; left alone while unchanged so a tap never misses
  var box=document.getElementById('attn'); if(!box || html===_attnHtml) return;
  _attnHtml=html;
  var d=box.querySelector('details'), open=!!(d && d.open);
  box.innerHTML=html;
  d=box.querySelector('details'); if(d) d.open=open;
}
async function refreshCards(auto){
  // `auto` = the 20s background tick. Never disturb a card while its folder-diff panel is open: the
  // whole-card swap would collapse the panel and wipe any in-progress exclude edits (checkboxes /
  // typed patterns not yet applied). Explicit refreshes (liveRefresh after Apply/ack) still swap and
  // re-open the panel via _snap/_restoreCard so the updated fit shows.
  var j; try{ j=await (await fetch('/api/v1/backup/cards')).json(); }catch(e){ return; }
  setAttention(j.attention||'');
  var lo=document.getElementById('loss'); if(lo) lo.innerHTML=j.loss||'';
  var seen={};
  (j.tabs||[]).forEach(function(tab){ (tab.panes||[]).forEach(function(p){
    var cont=document.getElementById(p.container);
    (p.cards||[]).forEach(function(cd){
      seen[cd.cid]=1;
      var el=document.getElementById(cd.cid);
      if(el){
        if(auto && el.querySelector('.rl-diff:not([hidden])')) return;   // leave an open diff untouched
        var oldCls=_cardSevClass(el), snap=_snapCard(el), target=el.getAttribute('data-t');
        el.outerHTML=cd.html;                            // full swap: the whole card from the server renderer
        var neu=document.getElementById(cd.cid);
        if(neu){ _restoreCard(neu, snap, target); _paneEscalate(neu, oldCls); }
      } else if(cont){
        cont.insertAdjacentHTML('beforeend', cd.html);   // a card that just appeared (new target/agent)
      }
    });
  }); });
  // a card that vanished from the model (target retired/hidden/removed) is dropped from the DOM
  document.querySelectorAll('.card[id^="cc-"]').forEach(function(c){ if(!seen[c.id]) c.remove(); });
  // open History panels hold action rows loaded separately (not part of the swapped card) - keep current
  document.querySelectorAll('.histbtn.open[data-t]').forEach(function(btn){
    var box=btn.nextElementSibling, target=btn.getAttribute('data-t');
    if(box && !box.hidden && target) loadHist(target, box);
  });
  if(typeof applyFilter==='function') applyFilter();   // re-honor an active severity filter after the swap
}
window.addEventListener('load', function(){ refreshCards(); });
setInterval(function(){ refreshCards(true); }, 20000);
// ---- custom tooltips: styled, viewport-clamped, hover + keyboard focus (replaces native title=) ----
(function(){
  var el=null, ht=null;
  function box(){ if(!el){ el=document.createElement('div'); el.id='tiptip'; el.setAttribute('role','tooltip'); document.body.appendChild(el); } return el; }
  function show(t){ var tip=t.getAttribute('data-tip'); if(!tip) return; clearTimeout(ht);
    var b=box(); b.textContent=tip; b.style.display='block';
    var r=t.getBoundingClientRect(), bw=b.offsetWidth, bh=b.offsetHeight;
    var left=Math.min(Math.max(6, r.left+r.width/2-bw/2), window.innerWidth-bw-6);
    var top=r.top-bh-8; if(top<6) top=r.bottom+8;
    b.style.left=left+'px'; b.style.top=top+'px'; b.classList.add('show'); }
  function hide(){ if(!el) return; el.classList.remove('show'); ht=setTimeout(function(){ if(el) el.style.display='none'; }, 140); }
  document.addEventListener('mouseover', function(e){ var t=e.target.closest&&e.target.closest('[data-tip]'); if(t) show(t); });
  document.addEventListener('mouseout',  function(e){ var t=e.target.closest&&e.target.closest('[data-tip]'); if(t) hide(); });
  document.addEventListener('focusin',   function(e){ var t=e.target.closest&&e.target.closest('[data-tip]'); if(t) show(t); });
  document.addEventListener('focusout',  hide);
  document.addEventListener('keydown',   function(e){ if(e.key==='Escape') hide(); });
  window.addEventListener('scroll', hide, true);
})();
function setHero(h){var p=document.querySelector('.panel'); if(!p) return;
  p.dataset.hero=h; try{localStorage.setItem('bm_hero',h)}catch(e){}}
(function(){try{var s=localStorage.getItem('bm_hero');
  if(s) document.querySelector('.panel').dataset.hero=s;}catch(e){}})();
function setDry(v){window.CAIRN_DRY=!!v; var p=document.querySelector('.panel');
  if(p) p.classList.toggle('drymode',!!v); try{localStorage.setItem('bm_dry', v?'1':'')}catch(e){}}
(function(){try{ if(localStorage.getItem('bm_dry')){ window.CAIRN_DRY=true;
  var c=document.getElementById('drychk'); if(c) c.checked=true;
  var p=document.querySelector('.panel'); if(p) p.classList.add('drymode'); } }catch(e){}})();
async function loadStream(){
  var el=document.getElementById('actlog'); if(!el) return;
  window._bmSeeding=true;
  try{
    var j=await (await fetch('/api/v1/backup/actions?limit=10')).json();
    var a=(j.actions||[]).slice().sort(function(x,y){return (x.created_ts||0)-(y.created_ts||0);});
    for(var i=0;i<a.length;i++){
      var x=a[i], st=x.state||'?', done=actIsDone(st);
      var cls = actCls(st);
      var res={}; try{res=JSON.parse(x.result||'{}')}catch(e){}
      var dry=false; try{dry=!!JSON.parse(x.opts||'{}').dryrun}catch(e){}
      var key='srv'+x.id, tag=dry?'[dry] ':'';
      setRow(key,{title:tag+'#'+x.id+' '+(x.target||'')+' '+(x.action||''), state:actState(x.action,st)+(dry?' · dry':''),
                  cls:cls, spin:!done, dry:dry, out: done?(res.output||''):undefined, expand:false});
      if(!done){ cardBusy(x.target, +1); poll(x.id, key, dry, x.target); }   // resume + mark card busy
    }
  }catch(e){}
  window._bmSeeding=false; updateActCount();
}
// ---- collapsible panes + "something changed while collapsed" indicator ----
function paneKey(id){return 'bm_pane_'+id;}
function togglePane(id){
  var p=document.querySelector('.pane[data-pane="'+id+'"]'); if(!p) return;
  var col=p.classList.toggle('collapsed');
  if(!col) p.classList.remove('alerted');            // opening it clears the "look here" dot
  try{localStorage.setItem(paneKey(id), col?'1':'')}catch(e){}
}
function panePing(id){                                // flag a collapsed pane; no-op while it's open
  if(window._bmSeeding) return;                      // don't flash on the initial page seed
  var p=document.querySelector('.pane[data-pane="'+id+'"]');
  if(p && p.classList.contains('collapsed')) p.classList.add('alerted');
}
(function(){                                          // restore each pane's collapsed state
  document.querySelectorAll('.pane[data-pane]').forEach(function(p){
    try{ if(localStorage.getItem(paneKey(p.getAttribute('data-pane')))) p.classList.add('collapsed'); }catch(e){}
  });
})();
function updateActCount(){                            // show in-flight count on the Activity header
  var el=document.getElementById('actlog'), c=document.getElementById('actcount'); if(!el||!c) return;
  var n=el.querySelectorAll('.actrow.spin').length; c.textContent = n?(n+' running'):'';
}
var _gapsig=null;
function gapHtml(g){var sev=(_SEVC[(g.severity||'').toUpperCase()]||'unk');
  return '<div class=gap><span class=d style="background:var(--'+sev+')"></span>'+
    '<div><b>'+esc(g.name)+'</b><small>'+esc(g.gap)+'</small></div></div>';}
async function refreshGaps(){
  var box=document.getElementById('gapsbody'); if(!box) return;
  var j; try{ j=await (await fetch('/api/v1/backup/coverage-gap')).json(); }catch(e){ return; }
  var gaps=(j.gaps||[]).slice(0,6);
  var sig=gaps.map(function(g){return g.name+'|'+g.gap+'|'+g.severity;}).join('~');
  if(sig===_gapsig) return;                           // unchanged → don't touch DOM or ping
  var first=(_gapsig===null); _gapsig=sig;
  box.innerHTML = gaps.length ? gaps.map(gapHtml).join('')
    : '<div class=gap><span class=d style="background:var(--ok)"></span><div><b>No gaps</b>'+
      '<small>everything snapshotted &amp; replicating</small></div></div>';
}
window.addEventListener('load', refreshGaps);
setInterval(refreshGaps, 20000);
var _AGSTATE={OK:'ONLINE',WARN:'STALE',CRIT:'MISSING'};
async function refreshAgents(){                          // agent liveness (dead-man's-switch surface)
  var j; try{ j=await (await fetch('/api/v1/backup/agents')).json(); }catch(e){ return; }
  var stale=0;
  (j.agents||[]).forEach(function(a){
    var c=cardBy('data-a', a.name); if(!c) return;
    var cls=_SEVC[(a.severity||'').toUpperCase()]||'unk';
    // preserve the tab role/active state (this card doubles as a tab); only swap the severity class
    c.className='card '+cls+(c.classList.contains('agenttab')?' agenttab':'')+(c.classList.contains('active')?' active':'');
    var cs=c.querySelector('.cs'); if(cs) cs.textContent=_AGSTATE[a.severity]||a.severity;
    var ls=c.querySelector('[acls=ls]'); if(ls) ls.textContent=a.last_report_ts?relTime(a.last_report_ts):'never';
    // when an agent reports the current version, drop any lingering "update to X" button/badge
    // (the reported bug). Rebuilding the button in JS is avoided on purpose - a newly-outdated
    // agent (server bump while the page is open) gets its button on the next full reload.
    var vspan=c.querySelector('[data-ver]');
    if(vspan && a.version && !a.outdated){ vspan.textContent=a.version; }
    var un=c.querySelector('.updnote');                 // how the last Update went
    if(un){
      un.hidden=!a.update_note; un.firstElementChild.textContent=a.update_note||'';
      un.lastElementChild.hidden=!a.update_output; un.lastElementChild.textContent=a.update_output||'';
    }
    if(a.severity!=='OK') stale++;
  });
  var cnt=document.getElementById('agentcount'); if(cnt) cnt.textContent=stale?(stale+' stale'):'';
  var sec=document.querySelector('.pane[data-pane="grp:agents"]');
  if(sec && stale>0 && sec.classList.contains('collapsed')) sec.classList.add('alerted');
  if(typeof applyFilter==='function') applyFilter();
}
window.addEventListener('load', refreshAgents);
setInterval(refreshAgents, 20000);
// ---- live header (Attention verdict + severity counts) ----
var _CK={ok:'OK',warn:'WARN',crit:'CRIT',unk:'UNKNOWN'};
var _VMAP={OK:'All healthy',WARN:'Attention',CRIT:'Critical',UNKNOWN:'Unknown'};
async function refreshHeader(){
  var j; try{ j=await (await fetch('/api/v1/backup/health')).json(); }catch(e){ return; }
  var c=j.counts||{};
  document.querySelectorAll('.sumchip[data-sev]').forEach(function(ch){
    var b=ch.querySelector('b'); if(b) b.textContent=c[_CK[ch.getAttribute('data-sev')]]||0;
  });
  var vt=_VMAP[j.severity]||j.severity, vcls=_SEVC[j.severity]||'unk';
  var sv=document.getElementById('sumverd');
  if(sv){ sv.className='sumverd '+vcls;
    var e1=sv.querySelector('.vt'); if(e1) e1.textContent=vt;
    var e2=sv.querySelector('.vs'); if(e2) e2.textContent=(c.WARN||0)+' warning(s) · '+(c.CRIT||0)+' critical · '+(j.targets||0)+' targets'
      +(j.failed_drills?' · '+j.failed_drills+' failed restore drill'+(j.failed_drills===1?'':'s'):'');
  }
  var hv=document.getElementById('heatverd'); if(hv){ hv.className='verd '+vcls; hv.textContent=vt; }
  var ht=document.getElementById('heattag'); if(ht) ht.textContent=(j.targets||0)+' targets · '+(c.OK||0)+' ok · '+(c.WARN||0)+' warn · '+(c.CRIT||0)+' crit';
}
window.addEventListener('load', refreshHeader);
setInterval(refreshHeader, 20000);
// ---- click a header count to filter the fleet to that severity (toggle) ----
var _filter=null;
function restoreAgentTab(){   // re-apply the active agent tab (used when a severity filter clears)
  var s; try{ s=localStorage.getItem('bm_agtab'); }catch(e){}
  var t=(s && document.querySelector('[data-agpane="'+s+'"]'))?s:null;
  if(!t){ var a=document.querySelector('[data-agtab].active'); t=a&&a.getAttribute('data-agtab'); }
  if(t) showAgent(t);
}
function applyFilter(){
  var f=_filter;
  // the hero counts are GLOBAL (all agents), so a severity filter must span every agent tab, not just
  // the active one - reveal all agent panes while filtering, restore the active tab when it clears.
  if(f) document.querySelectorAll('[data-agpane]').forEach(function(p){ p.hidden=false; });
  document.querySelectorAll('.card').forEach(function(c){
    c.style.display = (!f || c.classList.contains(f)) ? '' : 'none';
  });
  document.querySelectorAll('.pane.grp').forEach(function(sec){          // hide sections with nothing shown
    if(!f){ sec.style.display=''; return; }
    var vis=false, cs=sec.querySelectorAll('.card');
    for(var i=0;i<cs.length;i++){ if(cs[i].style.display!=='none'){ vis=true; break; } }
    sec.style.display = vis ? '' : 'none';
  });
  if(f){ document.querySelectorAll('[data-agpane]').forEach(function(p){   // hide an agent pane with no matches
      var vis=false, cs=p.querySelectorAll('.card');
      for(var i=0;i<cs.length;i++){ if(cs[i].style.display!=='none'){ vis=true; break; } }
      p.hidden=!vis;
    });
  } else { restoreAgentTab(); }
  document.querySelectorAll('.sumchip[data-sev]').forEach(function(ch){
    ch.classList.toggle('active', f===ch.getAttribute('data-sev'));
  });
  var p=document.querySelector('.panel'); if(p) p.classList.toggle('filtering', !!f);
}
function toggleFilter(sev){ _filter=(_filter===sev)?null:sev; applyFilter(); }
window.addEventListener('load', loadStream);
// ---- reconciliation modal: cross-agent target overlaps ----
async function openReconcile(){
  var m=document.getElementById('reconmodal'), b=document.getElementById('reconbody');
  b.innerHTML='<div class=hempty>loading…</div>'; m.hidden=false;
  try{ var j=await (await fetch('/api/v1/backup/reconcile')).json(); renderReconcile(j.overlaps||[]); }
  catch(e){ b.innerHTML='<div class=hempty>error loading overlaps</div>'; }
}
function closeReconcile(){ document.getElementById('reconmodal').hidden=true; }
function renderReconcile(ov){
  var b=document.getElementById('reconbody');
  if(!ov.length){ b.innerHTML='<div class=hempty>Nothing to reconcile.</div>'; return; }
  b.innerHTML='<p class=why style="margin:0 0 12px">Each row is one dataset tracked from two sides. '
    +'Retire the view you no longer want, or keep both.</p>'+ov.map(function(o){
    return '<div class=reconrow><div class=recondesc><b>'+esc(o.dataset)+'</b><small>'
      +'replication view: <b>'+esc(o.replication.agent)+'</b> / '+esc(o.replication.name)
      +' &nbsp;&harr;&nbsp; monitored by: <b>'+esc(o.monitor.agent)+'</b> / '+esc(o.monitor.name)
      +'</small></div><div class=reconacts>'
      +'<button onclick="reconAct(this,\\'retire\\','+(+o.replication.id)+')">Retire '+esc(o.replication.agent)+' view</button>'
      +'<button onclick="reconAct(this,\\'retire\\','+(+o.monitor.id)+')">Retire '+esc(o.monitor.agent)+' view</button>'
      +'<button onclick="reconAct(this,\\'dismiss\\',0,'+jsq(o.pair)+')">Keep both</button>'
      +'</div></div>';
  }).join('');
}
async function reconAct(btn, action, tid, pair){
  var body = action==='retire' ? {action:'retire',target_id:tid} : {action:'dismiss',pair:pair};
  var btns=btn.parentNode.querySelectorAll('button'); btns.forEach(function(x){x.disabled=true;});
  try{
    await fetch('/api/v1/backup/reconcile',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    var j=await (await fetch('/api/v1/backup/reconcile')).json(); var left=j.overlaps||[]; renderReconcile(left);
    if(!left.length){ closeReconcile(); var rb=document.querySelector('.reconbanner'); if(rb) rb.remove(); liveRefresh(); }
  }catch(e){ btns.forEach(function(x){x.disabled=false;}); }
}
// ---- recovery browser: Points / Versions / Deleted, and copy-only Restore ----
// Snapshots (kind 'points') = the dataset's snapshots.   Versions = browse folders + a file's history.
// Deleted = files gone from live but still in snapshots. Restore = copy a chosen version to staging.
var _recTarget=null, _recVers=[], _recLast=null, _recCachedTs=0;
// Versions browser: navigate the cheap nightly DIR tree client-side; scan a folder for file history on
// demand (_recVersFiles = files-with-history from scans, keyed by path relative to the dataset root).
var _recDirTree=null, _recVersFiles={}, _recScanned={}, _recCwd=[], _recScanMeta=null, _recDirs=[];
function openRec(){ document.getElementById('recmodal').hidden=false; }
function closeRec(){ document.getElementById('recmodal').hidden=true; recBusy(false); }
var _recBusy=false;
function recBusy(on){ _recBusy=on; var b=document.getElementById('recrefresh'); if(b) b.disabled=on; }
function recRefresh(){
  if(!_recLast || _recBusy) return;                                     // ignore repeat clicks while busy
  if(_recLast.kind==='versions'){ scanFolder(_recCurPath()); return; }   // re-scan the current folder
  openRecover(_recLast.target, _recLast.kind, true);
}
function recBanner(){   // "cached Nm ago" line when the listing was reused, else nothing
  return _recCachedTs ? '<p class=reccached>cached '+relTime(_recCachedTs)+' \\u00b7 Refresh to re-scan</p>' : '';
}
async function pollAction(id, maxTries){                // resolve to {state,output,cmd,action}
  var lim=maxTries||180;                                // default ~6 min; walks pass a larger value
  for(var i=0;i<lim;i++){
    var j=await (await fetch('/api/v1/backup/actions/'+id)).json();
    var st=j.state||'?';
    if(actIsDone(st)){
      var res={}; try{res=JSON.parse(j.result||'{}')}catch(e){}
      return {state:st, output:res.output||'', cmd:res.cmd||'', action:j.action};
    }
    await new Promise(s=>setTimeout(s,2000));
  }
  throw new Error('timed out');
}
async function openRecover(target, kind, refresh){
  if(_recBusy) return;                                    // a scan is already in flight
  _recTarget=target; _recCachedTs=0;
  var titles={points:'Snapshots', versions:'File versions', deleted:'Deleted files'};
  document.getElementById('rectitle').textContent=titles[kind]+' \\u00b7 '+target;
  var rb=document.getElementById('recrefresh');
  openRec(); recBusy(true);
  try{
    if(kind==='deleted'){ _recLast={target:target, kind:'deleted', path:null}; if(rb) rb.hidden=false; await openDeleted(target, refresh); return; }
    if(kind==='points'){ _recLast={target:target, kind:'points', path:null}; if(rb) rb.hidden=false; await pointsScan(target); return; }
    // versions: browse the dataset's real folders (cheap nightly dir tree); scan a folder on demand
    _recLast={target:target, kind:'versions', path:''};
    if(rb) rb.hidden=false;
    await openVersions(target, refresh);
  } finally { recBusy(false); }
}
async function loadRecManifest(target, kind){
  try{ return await (await fetch('/api/v1/backup/recovery-manifest?target='+encodeURIComponent(target)+'&kind='+kind)).json(); }
  catch(e){ return null; }
}
async function openVersions(target, refresh){
  var body=document.getElementById('recbody');
  if(!refresh){
    var dt=await loadRecManifest(target,'dirtree');
    if(dt && dt.present && dt.manifest && dt.manifest.tree){ showVersions(dt, await loadRecManifest(target,'versions')); return; }
  }
  // no folder list yet (or refresh) - build it now (cheap: just directories) then browse
  body.innerHTML='<div class=hempty>building the folder list for '+esc(target)+'\\u2026</div>';
  var r,j;
  try{ r=await fetch('/api/v1/backup/actions',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:target, action:'recover-dirtree', requested_by:'ui'})}); j=await r.json(); }
  catch(e){ body.innerHTML='<div class=hempty>request failed: '+esc(String(e))+'</div>'; return; }
  if(!r.ok){ body.innerHTML='<div class=hempty>rejected: '+esc(j.detail||('HTTP '+r.status))+'</div>'; return; }
  var out; try{ out=await pollAction(j.id, 300); }
  catch(e){ body.innerHTML='<div class=hempty>Still building the folder list - reopen Versions shortly.</div>'; return; }
  var dt2=await loadRecManifest(target,'dirtree');
  if(dt2 && dt2.present && dt2.manifest && dt2.manifest.tree){ showVersions(dt2, await loadRecManifest(target,'versions')); }
  else { body.innerHTML='<div class=hempty>Could not build the folder list.</div>'; }
}
function showVersions(dt, vm){
  _recDirTree = dt.manifest.tree || {};
  _recScanMeta = {truncated:!!(dt.manifest && dt.manifest.truncated), count:(dt.manifest && dt.manifest.count)||0};
  _recVersFiles = (vm && vm.present && vm.manifest && vm.manifest.files) ? vm.manifest.files : {};
  _recCwd = []; _recCachedTs = dt.walked_ts || 0;
  renderVersionsView();
}
async function pointsScan(target){
  var body=document.getElementById('recbody');
  body.innerHTML='<div class=hempty>scanning '+esc(target)+'\\u2026</div>';
  var r,j;
  try{ r=await fetch('/api/v1/backup/actions',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:target, action:'recover-points', requested_by:'ui'})}); j=await r.json(); }
  catch(e){ body.innerHTML='<div class=hempty>request failed: '+esc(String(e))+'</div>'; return; }
  if(!r.ok){ body.innerHTML='<div class=hempty>rejected: '+esc(j.detail||('HTTP '+r.status))+'</div>'; return; }
  if(j.cached){ _recCachedTs=j.cached_ts||0; }
  var out; try{ out=await pollAction(j.id); }
  catch(e){ body.innerHTML='<div class=hempty>scan did not finish: '+esc(String(e))+'</div>'; return; }
  if(out.state!=='done'){ body.innerHTML='<div class=hempty>scan '+esc(out.state)+':</div><pre class=recpre>'+esc(out.output||'(no output)')+'</pre>'; return; }
  renderPoints(out.output);
}
async function scanFolder(path){
  // scan ONE folder's files for older versions (httm, on demand); the result merges into the versions
  // manifest, and we reload it so the browsed tree shows this folder's files. Stays where you are.
  if(_recBusy) return;                                    // one scan at a time (avoids duplicate intents)
  recBusy(true);
  var target=_recTarget;
  var body=document.getElementById('recbody');
  body.innerHTML='<div class=hempty>scanning '+esc(path?(target+' / '+path):(target+' (dataset root)'))+' for older versions\\u2026<br>queued for the agent - this can take a minute.</div>';
  try{
    var b={target:target, action:'recover-versions', requested_by:'ui', refresh:true}; if(path) b.path=path;
    var r,j;
    try{ r=await fetch('/api/v1/backup/actions',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)}); j=await r.json(); }
    catch(e){ body.innerHTML='<div class=hempty>request failed: '+esc(String(e))+'</div>'; return; }
    if(!r.ok){ body.innerHTML='<div class=hempty>rejected: '+esc(j.detail||('HTTP '+r.status))+'</div>'; return; }
    var out; try{ out=await pollAction(j.id, 300); }
    catch(e){ body.innerHTML='<div class=hempty>Scan still running - reopen this folder shortly.</div>'; return; }
    if(out.state!=='done'){ body.innerHTML='<div class=hempty>scan '+esc(out.state)+':</div><pre class=recpre>'+esc(out.output||'(no output)')+'</pre>'; return; }
    var vm=await loadRecManifest(target,'versions');
    if(vm && vm.present && vm.manifest && vm.manifest.files){ _recVersFiles=vm.manifest.files; }
    _recScanned[path||'']=1;                               // mark this folder scanned (even if 0 changes)
    _recCwd = path ? path.split('/').filter(Boolean) : []; // stay where you scanned
    renderVersionsView();
  } finally { recBusy(false); }
}
async function openDeleted(target, refresh){
  // Deleted is manifest-backed. Normal open serves the stored manifest instantly; a Refresh (or the very
  // first open before any nightly walk) runs a walk NOW that FILLS the manifest - the scan is kept, not
  // thrown away - then renders the fresh manifest. An explicit walk bypasses the agent's off-peak window.
  var body=document.getElementById('recbody');
  async function loadManifest(){
    try{ return await (await fetch('/api/v1/backup/recovery-manifest?target='+encodeURIComponent(target)+'&kind=deleted')).json(); }
    catch(e){ return null; }
  }
  if(!refresh){
    var mj=await loadManifest();
    if(mj && mj.present){ renderDeletedManifest(mj.manifest||{}, mj.walked_ts, mj.entry_count||0); return; }
  }
  body.innerHTML='<div class=hempty>walking '+esc(target)+' for deleted files (recursive; can take a few minutes)\\u2026<br>this also refreshes the saved list.</div>';
  var b={target:target, action:'recover-walk', requested_by:'ui'};
  var r,j;
  try{ r=await fetch('/api/v1/backup/actions',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)}); j=await r.json(); }
  catch(e){ body.innerHTML='<div class=hempty>request failed: '+esc(String(e))+'</div>'; return; }
  if(!r.ok){ body.innerHTML='<div class=hempty>rejected: '+esc(j.detail||('HTTP '+r.status))+'</div>'; return; }
  var out; try{ out=await pollAction(j.id, 300); }        // walks are slower: allow ~10 min
  catch(e){ body.innerHTML='<div class=hempty>Walk still running - it will finish in the background and fill the list. Reopen Deleted in a bit.</div>'; return; }
  if(out.state!=='done'){ body.innerHTML='<div class=hempty>walk '+esc(out.state)+':</div><pre class=recpre>'+esc(out.output||'(no output)')+'</pre>'; return; }
  var mj2=await loadManifest();
  if(mj2 && mj2.present){ renderDeletedManifest(mj2.manifest||{}, mj2.walked_ts, mj2.entry_count||0); }
  else { body.innerHTML='<div class=hempty>Walk finished - no deleted files found in snapshots.</div>'; }
}
function renderPoints(txt){
  var body=document.getElementById('recbody');
  var lines=(txt||'').split('\\n').filter(function(l){return l.indexOf('\\t')>0;});
  if(!lines.length){ body.innerHTML='<div class=hempty>No snapshots for this dataset.</div>'; return; }
  var rows=lines.map(function(l){
    var p=l.split('\\t'); var full=p[0]; var epoch=parseInt(p[1],10)||0;
    var snap=full.indexOf('@')>=0?full.slice(full.indexOf('@')+1):full;
    var d=epoch?new Date(epoch*1000):null;
    return '<tr><td class=recsnap>'+esc(snap)+'</td><td>'+(d?d.toLocaleString():'')+'</td><td class=recage>'+(epoch?relTime(epoch):'')+'</td></tr>';
  }).reverse().join('');
  body.innerHTML=recBanner()+'<p class=recnote>'+lines.length+' snapshot'+(lines.length==1?'':'s')+'. To recover files, use <b>Versions</b> (older versions of a file) or <b>Deleted</b> (files no longer live).</p>'
    +'<div class=rectblwrap><table class=rectbl><thead><tr><th>Snapshot</th><th>Created</th><th>Age</th></tr></thead><tbody>'+rows+'</tbody></table></div>';
}
function _recDirNodeAt(cwd){ var n=_recDirTree||{}; for(var i=0;i<cwd.length;i++){ n=(n[cwd[i]]||{}); } return n; }
function _recCurPath(){ return _recCwd.join('/'); }
function _recFilesUnder(cp){   // count of known files-with-history at or below a folder (from scans)
  var pfx=cp?cp+'/':''; var c=0;
  for(var k in _recVersFiles){ if(k===cp || k.indexOf(pfx)===0) c++; }
  return c;
}
function recCd(btn){ var name=_recDirs[parseInt(btn.getAttribute('data-di'),10)]; if(name==null) return; _recCwd.push(name); renderVersionsView(); }
function recCdTo(i){ _recCwd = (i<0) ? [] : _recCwd.slice(0, i+1); renderVersionsView(); }
function renderVersionsView(){
  var body=document.getElementById('recbody'); _recVers=[]; _recDirs=[];
  var node=_recDirNodeAt(_recCwd);
  var cp=_recCurPath();
  // breadcrumb (client-side folder nav over the cheap dir tree)
  var crumbs='<span class=reccrumb0 onclick="recCdTo(-1)">dataset root</span>';
  _recCwd.forEach(function(seg,i){ crumbs+='<span class=recsep>/</span><span class=reccrumbi data-ci="'+i+'" onclick="recCdTo('+i+')">'+esc(seg)+'</span>'; });
  var html='<div class=reccrumb>'+crumbs+'</div>'+recBanner();
  if(_recScanMeta && _recScanMeta.truncated){
    html+='<p class=recnote>The folder list was capped at '+_recScanMeta.count+' folders. Deep/large trees may be incomplete.</p>';
  }
  // scan this folder for older versions (the httm part, on demand)
  var scanned=!!_recScanned[cp];
  html+='<div class=recscanbar><button class=recscanbtn onclick="scanFolder(_recCurPath())">'
    +(scanned?'Re-scan this folder for versions':'Scan this folder for older versions')+'</button>'
    +'<span class=recscanhint>looks for files here that changed since a snapshot</span></div>';
  // files-with-history directly in this folder (from prior scans)
  var levelFiles={};
  for(var k in _recVersFiles){ var slash=k.lastIndexOf('/'); var dir=slash>=0?k.slice(0,slash):''; if(dir===cp) levelFiles[k.slice(slash+1)]=_recVersFiles[k]; }
  var dirs=Object.keys(node).sort(function(a,b){return a.toLowerCase()<b.toLowerCase()?-1:1;});
  var fnames=Object.keys(levelFiles).sort(function(a,b){return a.toLowerCase()<b.toLowerCase()?-1:1;});
  if(!dirs.length && !fnames.length){
    html+='<div class=hempty>'+(scanned?'No files with older versions in this folder.':'Empty folder, or not scanned yet.')+'</div>';
    body.innerHTML=html; return;
  }
  html+='<div class=rectree>';
  dirs.forEach(function(name){
    _recDirs.push(name);
    var sub=cp?cp+'/'+name:name; var cnt=_recFilesUnder(sub);
    html+='<div class=recdir data-di="'+(_recDirs.length-1)+'" onclick="recCd(this)"><span class=recdi>\\ud83d\\udcc1</span><span class=recdn>'+esc(name)+'</span>'
      +(cnt?'<span class=recdc>'+cnt+'</span>':'')+'</div>';
  });
  fnames.forEach(function(name){
    var vers=levelFiles[name]||[];
    var rows=vers.map(function(v){
      var act;
      if(v.live){ act='<span class=reclive>live</span>'; }
      else { _recVers.push(v.path); act='<button class=recrestore data-vi="'+(_recVers.length-1)+'" onclick="doRestore(this)">Restore</button>'; }
      return '<tr><td>'+esc(v.modify_time||'')+'</td><td class=recsize>'+esc(v.size||'')+'</td><td class=recact>'+act+'</td></tr>';
    }).join('');
    html+='<div class=recfile><div class=recfp><span class=recfi>\\ud83d\\udcc4</span>'+esc(name)+'</div><div class=rectblwrap><table class=rectbl>'
      +'<thead><tr><th>Version (modified)</th><th>Size</th><th></th></tr></thead><tbody>'+rows+'</tbody></table></div></div>';
  });
  html+='</div>';
  body.innerHTML=html;
}
function renderDeletedManifest(m, walkedTs, total){
  // manifest = { "<deleted path>": {path,size,modify_time,versions} } - newest version per file, already
  // newest-first from the server and capped there. Each row restores that last snapshot version. Refresh
  // re-runs a live whole-dataset walk. `total` is the full count before the cap (may exceed shown rows).
  var body=document.getElementById('recbody'); _recVers=[];
  var keys=Object.keys(m||{});   // server order = newest-modified first; don't re-sort
  var when='walked '+relTime(walkedTs)+' \\u00b7 Refresh to re-scan';
  if(!keys.length){ body.innerHTML='<p class=reccached>'+when+'</p><div class=hempty>No deleted files found in snapshots.</div>'; return; }
  var rows=keys.map(function(k){
    var e=m[k]||{}; _recVers.push(e.path||'');
    return '<tr><td class=recfp>'+esc(k)+'</td><td class=recsize>'+esc(e.size||'')+'</td><td>'+esc(e.modify_time||'')
      +'</td><td class=recact><button class=recrestore data-vi="'+(_recVers.length-1)+'" onclick="doRestore(this)">Restore</button></td></tr>';
  }).join('');
  var shown=keys.length, capped=(total && total>shown);
  body.innerHTML='<p class=reccached>'+when+' \\u00b7 '+(capped?('showing newest '+shown+' of '+total+' deleted files'):(shown+' deleted file'+(shown==1?'':'s')))+'</p>'
    +'<p class=recnote>Restore copies the file\\u2019s last snapshot version into <code>.cairn-restores/</code> - live files untouched.'
    +(capped?' Use <b>Versions</b> for a specific file not listed here.':'')+'</p>'
    +'<div class=rectblwrap><table class=rectbl><thead><tr><th>Deleted file</th><th>Size</th><th>Last modified</th><th></th></tr></thead><tbody>'+rows+'</tbody></table></div>';
}
async function doRestore(btn){
  var vp=_recVers[parseInt(btn.getAttribute('data-vi'),10)]; if(vp==null) return;
  if(!(await uiConfirm('Restore version','Restore this version? It is copied into the dataset’s <code>.cairn-restores/</code> staging dir. Live files are not touched.',{okText:'Restore'}))) return;
  btn.disabled=true; var td=btn.parentNode; td.innerHTML='<span class=recwait>restoring\\u2026</span>';
  var b={target:_recTarget, action:'restore', version:vp, requested_by:'ui'};
  var r,j;
  try{ r=await fetch('/api/v1/backup/actions',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)}); j=await r.json(); }
  catch(e){ td.innerHTML='<span class=recfail>failed</span>'; return; }
  if(!r.ok){ td.innerHTML='<span class=recfail>'+esc(j.detail||('HTTP '+r.status))+'</span>'; return; }
  var out; try{ out=await pollAction(j.id); }catch(e){ td.innerHTML='<span class=recfail>timed out</span>'; return; }
  if(out.state==='done'){
    var dest=''; var mm=(out.output||'').match(/-> '([^']*)'/); if(mm) dest=mm[1];
    td.innerHTML='<span class=recok>restored'+(dest?(' \\u2192 '+esc(dest)):'')+'</span>';
  } else { td.innerHTML='<span class=recfail>'+esc(out.output||out.state)+'</span>'; }
}
</script>"""

def _drill_btn(r, label="Test restore"):
    """Queue a restore drill of this target's copy now (the monthly one runs by itself). Empty for an
    agent older than 0.55, which would answer "unknown action"."""
    if r.get("agent_no_drill"):
        return ""
    return (f'<button onclick="drillNow({_js(r["name"])},{_js(r.get("agent") or "")})" '
            f'title="read a few random files back from the copy into scratch space and compare them with '
            f'the source (read-only)">{_esc(label)}</button>')

def _acts(r, can_act, viewer=False):
    """Card action buttons - only when an EXECUTE-capable agent owns the target (else the intent
    would hang pending). Recovery (Snapshots/Deleted/Versions) sits on a compact sub-row. A read-only
    viewer gets no controls at all (not even the report-only note)."""
    nj = _js(r["name"]); t = r["type"]
    if viewer:
        return ""
    if not can_act:
        return ('<div class="cact"><span class="ro">report-only</span></div>'
                if t in ("zfs-repl", "zfs-local") else "")
    _d = json.loads(r.get("detail_json") or "{}")
    caps = _d.get("caps") or {}                            # absent (pre-caps agent) => show, as before
    rec = ""
    if t in ("zfs-repl", "zfs-local") and r.get("source") and not _d.get("pool_only"):
        # Snapshots (list restore points) works on any dataset-backed target; Deleted/Versions browse the
        # live mount, so hide them when the dataset has no usable mountpoint (e.g. an unmounted pool).
        rec = ('<div class="crec">'
               f"<button onclick=\"openRecover({nj},'points')\" title=\"list this dataset's snapshots\">Snapshots</button>")
        if caps.get("recoverable", True):
            rec += (f"<button onclick=\"openRecover({nj},'deleted')\" title=\"files deleted from live but still in snapshots\">Deleted</button>"
                    f"<button onclick=\"openRecover({nj},'versions')\" title=\"browse folders and restore an older version of a file\">Versions</button>")
        rec += "</div>"
    if t == "zfs-repl":
        snap = (f"<button onclick=\"act({nj},'snapshot',true)\">Snapshot</button>"
                if caps.get("snapshot", True) else "")
        if _d.get("paired"):
            # the other agent pulls this one; home's syncoid has no local dest. Replicate lives on the
            # merged pair card - and this card only renders on its own when there IS no pair yet, i.e.
            # the other agent hasn't reported a zfs-local whose source is exactly our dest. Say so.
            main = snap + (f'<span class=ro>replicated by {_esc(_d["paired"])}, which isn\'t reporting '
                           f'{_esc(r.get("dest") or "the copy")} yet: add it to {_esc(_d["paired"])}\'s '
                           f'targets.yaml as a zfs-local with source_agent</span>')
        else:
            main = (f"<button class=pri onclick=\"act({nj},'sync',true)\">Replicate</button>" + snap +
                    f"<button onclick=\"act({nj},'sync',false)\">no-snap</button>" + _drill_btn(r))
    elif t == "zfs-local":
        main = ""
        if _d.get("source_agent"):
            # a replica this agent pulls (normally shown inside its pair card; on its own until the home
            # half reports). On-demand pull here, and no Snapshot: a local snapshot on a replica breaks
            # the next incremental pull.
            main += (f"<button class=pri onclick=\"replicateNow({nj},{_js(r.get('agent'))})\">"
                     "Replicate now</button>")
        # snapshot needs zfs delegation; hide the button on datasets this agent can't snapshot (e.g.
        # an OS root pool with no `zfs allow`), so it never queues an intent that only fails.
        elif r.get("source") and caps.get("snapshot", True):
            main += f"<button class=pri onclick=\"act({nj},'snapshot',true)\">Snapshot</button>"
        # Scrub is a whole-POOL operation (only on a pool root) AND needs the provisioned sudo wrapper.
        if r.get("source") and "/" not in r["source"] and caps.get("scrub", True):
            sc = _d.get("scrub") or {}
            if sc.get("state") == "in_progress":
                pct = sc.get("pct")
                lbl = f"Scrubbing… {pct:.0f}%" if isinstance(pct, (int, float)) else "Scrubbing…"
                main += f'<button class=scrubbtn data-scrub disabled>{lbl}</button>'
            else:
                main += f'<button class=scrubbtn data-scrub onclick="act({nj},\'scrub\',true)">Scrub</button>'
        if caps.get("accept_errors"):
            main += (f"<button onclick=\"poolAccept({nj})\" title=\"accept the current error counts as "
                     f"known; only counts above them alert\">Accept errors</button>")
    elif t == "aide":
        tot = _d.get("aide_total") or 0
        main = (f"<button class=pri onclick=\"aideAccept({nj})\" "
                f"title=\"mark every pending change as reviewed and expected\">Accept all ({tot})</button>"
                if tot else "")
    elif t == "removable":
        # Back up now only when the drive is present AND writable (caps.backupable); a detached or
        # read-only drive shows no button - the card's reasons say why ("detached" / "read-only").
        # Mirror is the destructive variant (rsync --delete) - separate, danger-styled, extra confirm.
        main = ((f"<button class=pri onclick=\"act({nj},'backup-now')\" "
                 f"title=\"incremental rsync to the attached 2nd-leg drive (additive - never deletes)\">Back up now</button>"
                 f"<button class=danger onclick=\"mirrorRemovable({nj})\" "
                 f"title=\"rsync --delete: make the drive an EXACT mirror, removing files not in the source\">Mirror</button>")
                if caps.get("backupable") else "")
        if _d.get("attached") and _d.get("mounted"):     # reading back works on a read-only mount too
            main += _drill_btn(r)
    else:
        return ""
    return f'<div class="cact">{main}</div>{rec}'

def _kf(n):
    """Compact file count for the narrow diff table: 24025 -> 24k, 8761 -> 8.8k, 545 -> 545."""
    n = int(n)
    if n >= 10000: return f"{n/1000:.0f}k"
    if n >= 1000: return f"{n/1000:.1f}k"
    return str(n)

def _tier_badge(tier):
    """Small tier chip for the card header (next to the name), with a custom tooltip. Keeps 'tier X' out
    of the subtitle, where a long source->dest path split it across the line break at random spots."""
    if not tier:
        return ""
    t = _esc(str(tier))
    return f'<span class="tierbadge" data-tip="Tier {t} dataset">{t}</span>'

def _cap(b):
    if not b:
        return "-"
    b = float(b)
    if b >= 1e12: return f"{b/1e12:.1f} TB"
    if b >= 1e9:  return f"{b/1e9:.0f} GB"
    return f"{b/1e6:.0f} MB"

def _ago(ts):
    if not ts:
        return ""
    s = max(0, int(time.time()) - int(ts))
    if s < 90:     return f"{s}s ago"
    if s < 5400:   return f"{s//60}m ago"
    if s < 172800: return f"{s//3600}h ago"
    return f"{s//86400}d ago"

def _when(ts):
    """Relative time that also handles the future (next scheduled run)."""
    if not ts:
        return ""
    s = int(ts) - int(time.time()); fut = s >= 0; s = abs(s)
    v = f"{max(1, s//60)}m" if s < 5400 else (f"{s//3600}h" if s < 172800 else f"{s//86400}d")
    return f"in {v}" if fut else f"{v} ago"

def _card_title(r, d):
    """The name a target's card shows: a drive's device name, a schedule's friendly label, else the name."""
    if r["type"] == "smart":
        return (d.get("dev") or "").split("/")[-1] or r["name"].split(":")[-1]
    return d.get("label") or r["name"]

def _agent_card(a, viewer=False, tab=None, active=False):
    """Liveness card for one reporting agent - the dead-man's-switch surface (e.g. the vault). When
    `tab` (a slug) is given the card doubles as a TAB: clicking it switches to that agent's pane."""
    sev = SEVCLS.get(a["severity"], "unk")
    n = _esc(a["name"]); nj = _js(a["name"])
    cs = {"OK": "ONLINE", "WARN": "STALE", "CRIT": "MISSING"}.get(a["severity"], a["severity"])
    role = "execute-capable" if a.get("can_execute") else "report-only"
    last = (_ago(a["last_report_ts"]) if a.get("last_report_ts") else "never")
    ivl = _ago_s(a["report_interval"]) if a.get("report_interval") else "?"
    ver = a.get("version")
    if ver and a.get("outdated"):
        # A read-only viewer sees the badge; an admin gets a button that queues the agent's self-update.
        # stopPropagation so pressing Update on a tab doesn't also switch tabs.
        upd = (f'<span class=verold data-tip="this account is read-only: sign in as an admin to update agents">'
               f'{_esc(CAIRN_VERSION)} available (admin only)</span>' if viewer else
               f'<button class=verbtn onclick="event.stopPropagation();updateAgent({nj})" '
               f'data-tip="fetch the latest code on this agent and restart it, keeping every setting">'
               f'update to {_esc(CAIRN_VERSION)}</button>')
        ver_html = (f'<div class=jrow><span class=jk>version</span>'
                    f'<span class=jv data-ver>{_esc(ver)} {upd}</span></div>')
    elif ver:
        ver_html = f'<div class=jrow><span class=jk>version</span><span class=jv data-ver>{_esc(ver)}</span></div>'
    else:
        ver_html = ""
    note, log = a.get("update_note"), None if viewer else a.get("update_output")
    upd_html = (f'<div class=updnote{"" if note else " hidden"}><span>{_esc(note or "")}</span>'
                f'<pre onclick="event.stopPropagation()"{"" if log else " hidden"}>{_esc(log or "")}</pre></div>')
    cls = f"card {sev}" + (f" agenttab{' active' if active else ''}" if tab else "")
    tabattrs = f' onclick="showAgent({_js(tab)})" data-agtab="{tab}" id="ag-{tab}" role=tab' if tab else ""
    return (f'<div class="{cls}" data-a="{n}"{tabattrs}><div class="ch"><span class="cn">{n}</span>'
            f'<span class="chr"><span class="cs">{cs}</span></span></div>'
            f'<div class="src">{_esc(role)}</div>'
            f'<div class=jsched><div class=jrow><span class=jk>last seen</span>'
            f'<span class=jv acls="ls">{last}</span></div>'
            f'<div class=jrow><span class=jk>reports</span><span class=jv>every {ivl}</span></div>'
            f'{ver_html}</div>{upd_html}</div>')

SMART_TREND_COUNTERS = (("realloc", "reallocated (5)"), ("pending", "pending (197)"),
                        ("offline_unc", "offline uncorrectable (198)"), ("crc", "CRC/link (199)"),
                        ("rpt_unc", "reported uncorrectable (187)"), ("cmd_timeout", "command timeouts (188)"),
                        ("spin_retry", "spin retries (10)"), ("media_errors", "NVMe media errors"))

def _spark(vals, w=300, h=46, band=None, ref=None):
    """Inline SVG line chart for one series (None = no reading that day). band: (lows, highs) drawn as
    a filled range; ref: a dashed horizontal line (a limit). Scales to the data plus the limit."""
    pts = [v for v in vals if v is not None] + ([x for x in band[0] if x is not None] if band else [])
    if not pts:
        return ""
    lo, hi = min(pts), max(pts + ([ref] if ref is not None else []))
    if hi == lo:
        hi = lo + 1
    n = max(len(vals) - 1, 1)
    X = lambda i: round(i * w / n, 1)
    Y = lambda v: round(h - 3 - (v - lo) * (h - 6) / (hi - lo), 1)
    out = ""
    if band:
        top = [(X(i), Y(v)) for i, v in enumerate(band[1]) if v is not None]
        bot = [(X(i), Y(v)) for i, v in enumerate(band[0]) if v is not None]
        if top and bot:
            poly = " ".join(f"{x},{y}" for x, y in top + bot[::-1])
            out += f'<polygon points="{poly}" class=sband />'
    if ref is not None:
        out += f'<line x1="0" x2="{w}" y1="{Y(ref)}" y2="{Y(ref)}" class=sref />'
    line = " ".join(f"{X(i)},{Y(v)}" for i, v in enumerate(vals) if v is not None)
    out += f'<polyline points="{line}" class=sline />'
    return f'<svg class=spark viewBox="0 0 {w} {h}" preserveAspectRatio="none">{out}</svg>'

def _smart_trends(serial, warn=None):
    """The SMART card's Trends panel: daily temperature range and every error counter that was ever
    non-zero, from smart_daily (kept forever, keyed by serial). Server-rendered SVG, no JS."""
    if not serial:
        return ""
    with db() as conn:
        rows = [dict(x) for x in conn.execute("SELECT * FROM smart_daily WHERE serial=? ORDER BY day",
                                              (serial,)).fetchall()]
    if not rows:
        return '<div class=hempty>no history yet: it builds up one point per day</div>'
    imported = sum(1 for x in rows if x.get("source") == "scrutiny")
    head = (f'{len(rows)} day(s) since {_esc(rows[0]["day"])}'
            + (f', {imported} imported from Scrutiny' if imported else ""))
    parts = [f'<div class=strhead>{head}</div>']
    tmax = [x["temp_max"] for x in rows]
    if any(v is not None for v in tmax):
        cur = next((v for v in reversed(tmax) if v is not None), None)
        hi = max(v for v in tmax if v is not None)
        parts.append(f'<div class=strlbl>temperature: now {cur:g}°C, highest {hi:g}°C'
                     + (f', warns at {warn}°C' if warn is not None else "") + '</div>'
                     + _spark(tmax, band=([x["temp_min"] for x in rows], tmax), ref=warn))
    flat = []
    for key, label in SMART_TREND_COUNTERS:
        vals = [x.get(key) for x in rows]
        if any(v for v in vals):
            first = next((x["day"] for x in rows if x.get(key)), "")
            parts.append(f'<div class="strlbl bad">{_esc(label)}: now {vals[-1] if vals[-1] is not None else "?"}, '
                         f'first non-zero {_esc(first)}</div>' + _spark(vals))
        elif any(v is not None for v in vals):
            flat.append(label.split(" (")[0])
    pu = [x.get("pct_used") for x in rows]
    if any(v is not None for v in pu):
        parts.append(f'<div class=strlbl>SSD life used: {next((v for v in reversed(pu) if v is not None), 0)}%</div>'
                     + _spark(pu))
    if flat:
        parts.append(f'<div class=strok>zero on every day: {_esc(", ".join(flat))}</div>')
    return "".join(parts)

def _smart_card(r, cid=""):
    """A per-drive pill: identity + the stats that matter at a glance, expandable to the full
    SMART attribute table (Scrutiny-style). Data is served from the collector's TTL cache."""
    d = json.loads(r.get("detail_json") or "{}")
    nm = r["name"]; n = _esc(nm); nj = _js(nm)
    sev = SEVCLS.get(r["severity"], "unk")
    acked = r.get("acked")
    card_cls, cs_text = ("ack", "ACK’D") if acked else (sev, r["severity"])
    devname = _esc(_card_title(r, d))
    proto = (d.get("proto") or "").upper()
    kind = ("NVMe SSD" if proto == "NVME"
            else "SSD" if d.get("is_ssd")
            else f'{d.get("rotation")} rpm HDD' if d.get("rotation") else "HDD")
    ident = " · ".join(x for x in [_esc(d.get("model") or "unknown model"),
                                    (f'SN {_esc(d.get("serial"))}' if d.get("serial") else ""),
                                    _esc(kind)] if x)
    tiles = []
    hs = "PASSED" if d.get("passed") is True else ("FAILED" if d.get("passed") is False else "-")
    tiles.append(("health", hs, "ok" if d.get("passed") is True else ("crit" if d.get("passed") is False else "")))
    if d.get("capacity"):            tiles.append(("capacity", _cap(d["capacity"]), ""))
    if d.get("temp") is not None:
        tw, tc = d.get("temp_warn") or 50, d.get("temp_crit") or 60
        tiles.append(("temp", f'{d["temp"]}°C', "crit" if d["temp"] >= tc else "warn" if d["temp"] >= tw else ""))
    if d.get("power_on_hours") is not None:
        poh = d["power_on_hours"];   tiles.append(("power-on", f"{poh/8760:.1f} y", ""))
    if d.get("power_cycles") is not None:
        tiles.append(("cycles", f'{d["power_cycles"]:,}', ""))
    if d.get("pct_used") is not None:
        pu = d["pct_used"];          tiles.append(("life used", f"{pu}%", "warn" if pu >= 80 else ""))
    for lbl, key in (("reallocated", "realloc"), ("pending", "pending"),
                     ("offline unc", "offline_unc"), ("CRC/link", "crc"), ("uncorrect", "rpt_unc"),
                     ("timeouts", "cmd_timeout"), ("spin retry", "spin_retry"), ("media err", "media_errors")):
        v = d.get(key)
        if v:                        tiles.append((lbl, str(v), "warn"))
    kpi = "".join(f'<div class="skpi {c}"><b>{_esc(v)}</b><span>{_esc(l)}</span></div>' for l, v, c in tiles)
    rows = ""
    for a in d.get("attrs", []):
        aid = "" if a.get("id") is None else a["id"]
        raw = a.get("raw")
        crit = (a.get("id") in (5, 10, 187, 188, 197, 198, 199) and raw not in (None, 0, "0", "0 0 0")) \
            or (a.get("when_failed") not in (None, "", "-"))
        def _c(x): return "-" if x is None else _esc(x)
        rows += (f'<tr class="{"bad" if crit else ""}"><td class=aid>{_c(aid)}</td>'
                 f'<td class=anm>{_esc(a.get("name") or "")}</td><td>{_c(a.get("value"))}</td>'
                 f'<td>{_c(a.get("worst"))}</td><td>{_c(a.get("thresh"))}</td>'
                 f'<td class=araw>{_c(raw)}</td></tr>')
    optin_note = ('SMART detail is opt-in - health &amp; alerts here come from smartd. To add the '
                  'attribute table: <code>grant-access.sh --smart-detail</code> + set '
                  '<code>CAIRN_SMART_DETAIL=1</code> on the agent') if d.get("detail_optin") else \
                 ('no attribute table - re-run grant-access.sh --smart-detail and restart the agent')
    tbl = (f'<table class=smt><thead><tr><th>#</th><th>Attribute</th><th>Val</th><th>Wst</th>'
           f'<th>Thr</th><th>Raw</th></tr></thead><tbody>{rows}</tbody></table>' if rows
           else f'<div class=hempty>{optin_note}</div>')
    why = _esc(", ".join(d.get("reasons", [])) or (r.get("last_error") or ""))
    why_html = f'<div class="why">{why}</div>' if why else ""
    _ackagj = _js(r.get("agent") or "")   # which agent's half of a same-named pair
    if acked:
        ack_html = (f'<button class="ackbtn on" onclick="unackTarget({nj},{_ackagj})" '
                    f'data-tip="acknowledged - click to clear">✓ acknowledged</button>')
    elif r["severity"] in ("WARN", "CRIT"):
        ack_html = f'<button class=ackbtn onclick="ackTarget({nj},{_ackagj})">Acknowledge</button>'
    else:
        ack_html = ""
    probed = f'<span class=smprobe data-tip="SMART is cached and refreshed periodically, not on every poll">read {_ago(d.get("probed_ts"))}</span>' if d.get("probed_ts") else ""
    idattr = f' id="{cid}"' if cid else ""
    return (f'<div class="card smartcard {card_cls}"{idattr} data-t="{n}"><div class="ch">'
            f'<span class="cn">{devname}</span><span class="chr">'
            f'<span class="cbusy" data-tip="action running"></span><span class="cs">{cs_text}</span></span></div>'
            f'<div class="src">{ident}</div><div class="skpirow">{kpi}</div>{why_html}{ack_html}'
            f'<div class=chistrow><button class="histbtn" onclick="toggleSmart(this)">SMART details</button>'
            f'{probed}<div class="smdet" hidden>{tbl}</div></div>'
            f'<div class=chistrow><button class="histbtn" onclick="toggleSmart(this)">Trends</button>'
            f'<div class="smdet strend" hidden>{_smart_trends(d.get("serial"), d.get("temp_warn"))}</div></div></div>')

PAIR_ICON = (  # two linked nodes with an arrow: source -> off-site copy (data replication)
    '<svg class=picn viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
    'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<circle cx="5" cy="12" r="2.6"/><circle cx="19" cy="12" r="2.6"/>'
    '<path d="M7.6 12h8.8"/><path d="M14 9.2l2.6 2.8-2.6 2.8"/></svg>')

def _pair_card(v, capable=frozenset(), viewer=False, cid=""):
    """One merged card for a guaranteed replication pair: the source->dest relationship up top, then
    each half (the sending agent + the off-site copy) with its own severity and snapshot freshness.
    If the off-site agent is execute-capable, an admin gets a 'Replicate now' button that queues an
    on-demand pull on that agent."""
    R = v["r"]; L = v["l"]; sev = SEVCLS.get(v["severity"], "unk")
    name = _esc(R["name"])
    metas = []
    dsz = R.get("logical_size") or L.get("logical_size")   # source dataset size (plan what fits an external)
    if dsz:
        metas.append(f'<b class=psz data-tip="dataset size (uncompressed)">{_cap(dsz)}</b>')
    if R.get("encrypted") or L.get("encrypted"): metas.append("enc")   # tier is a header badge, not here
    subtitle_html = _subtitle(f'{_esc(R.get("source") or "")} &rarr; {_esc(v["dataset"])}', metas)
    def half(row, role, age_s=None, src_text=None):
        sevw = row["severity"]
        if age_s is None:
            age_s = row.get("snap_age_src_s")
        # A DECLARED pair (dest_agent) makes the sending half report a real severity from its own
        # source-snapshot freshness + a `paired` flag; show its role as "paired -> <agent>".
        paired = None
        try:
            paired = json.loads(row.get("detail_json") or "{}").get("paired")
        except (ValueError, TypeError):
            paired = None
        # Legacy fallback: an OLD agent (pre-declared-pair) still marks the source half UNKNOWN "dest not
        # on host". Recompute from source-snapshot freshness so it doesn't sit contradictorily next to a
        # fresh snapshot. (28h/50h = the default repl ladder.) Declared pairs no longer need this.
        if role == "source" and sevw == "UNKNOWN" and age_s is not None:
            sevw = "CRIT" if age_s >= 50 * 3600 else "WARN" if age_s >= 28 * 3600 else "OK"
        hs = SEVCLS.get(sevw, "unk")
        role_label = f"paired &rarr; {_esc(paired)}" if (role == "source" and paired) else _esc(role)
        age = (_ago_s(age_s) + " old") if age_s is not None else "no snapshot"
        # Only show the key status for ENCRYPTED datasets; zfs reports '-' for an unencrypted one,
        # which rendered as a meaningless "key -".
        _ks = (row.get("key_status") or "").strip()
        ks = f' &middot; key {_esc(_ks)}' if _ks and _ks not in ("-", "none", "n/a") else ""
        # data-half/data-role + the .page span let the live refresh keep this half's dot, severity word,
        # and snapshot age current (refreshCards only patched the card-level chip, so a half's stale
        # dot/age used to linger - e.g. a WARN off-site dot next to an OK header - until a full reload).
        _src = src_text if src_text is not None else (row.get("source") or "")
        return (f'<div class=phalf data-half="{_esc(row.get("agent") or "")}" data-role="{_esc(role)}">'
                f'<span class=pd style="background:var(--{hs})"></span>'
                f'<div class=phinfo><b>{_esc(row.get("agent") or "?")}</b> '
                f'<span class=psev>{_esc(sevw)}</span> <span class=prole>{role_label}</span>'
                f'<small>{_esc(_src)}<br>newest snapshot <span class=page>{age}</span>{ks}</small></div></div>')
    # LOCAL 2nd-copy legs (same-dataset, on-host repls folded in by pairing()): each shows the copy's
    # own freshness (dest snapshot age). They make the merged card the ONE place a dataset's copies live.
    legs = v.get("legs", [])
    legs_html = "".join(half(lg, "local 2nd copy", age_s=lg.get("snap_age_dst_s"),
                             src_text=lg.get("dest")) for lg in legs)
    # 3-2-1 is shown once, authoritatively, in the fleet scorecard at the top of the page - not repeated
    # per card.
    # On-demand pull: only when the off-site (L) agent can execute, and never for a read-only viewer.
    act_html = ""
    if not viewer:
        btns = ""
        if L.get("agent") in capable:
            btns += ('<button class=pri onclick="replicateNow('
                     f"{_js(L['name'])},{_js(L['agent'])})\">Replicate now</button>"
                     '<button onclick="replicateNow('
                     f"{_js(L['name'])},{_js(L['agent'])},true)\">dry-run</button>")
        # the drill reads a copy on the SENDING host: each local 2nd-copy leg gets its own button
        for lg in legs:
            if lg.get("agent") in capable:
                btns += _drill_btn(lg, "Test restore" if len(legs) == 1 else f"Test restore ({lg.get('dest')})")
        if btns:
            act_html = f'<div class="cact">{btns}</div>'
    # One restore line for the dataset. The off-site half is on another host, which this drill can't
    # read from, so say so instead of letting a local pass read as proof of the off-site copy.
    drill_html = _drill_html(R.get("drill"), viewer)
    if drill_html:
        drill_html += (f'<div class=drillnote>The off-site copy on {_esc(L.get("agent") or "?")} is not '
                       'drilled: only copies this host can read are.</div>')
    idattr = f' id="{cid}"' if cid else ""
    return (f'<div class="card pair {sev}"{idattr} data-t="{name}" data-off="{_esc(L.get("agent") or "")}"><div class=ch>'
            f'<span class=cn>{PAIR_ICON}{name}{_tier_badge(R.get("tier"))}</span><span class=chr>'
            f'<span class="cbusy" data-tip="pull running"></span>'
            f'<span class=pbadge>{"replication set" if legs else "replication pair"}</span>'
            f'<span class=cs>{_esc(v["severity"])}</span></span></div>'
            f'{subtitle_html}'
            f'<div class=phalves>{half(R, "source")}{half(L, "off-site copy")}{legs_html}</div>'
            f'{_churn_line(R.get("churn"))}{_loss_line(R.get("loss"))}{drill_html}{act_html}</div>')

def _removable_links_html(r, viewer=False):
    """Dataset<->drive links on a removable card: confirmed links (dataset -> subpath + last backup)
    and discovery SUGGESTIONS (Confirm / Dismiss), plus a Detect button and a manual dataset picker.
    Read-only for viewers."""
    if r.get("type") != "removable":
        return ""
    name = _esc(r["name"]); namej = _js(r["name"])
    det = json.loads(r.get("detail_json") or "{}")
    free = det.get("free_bytes"); total = det.get("total_bytes")
    used = (total - free) if (free is not None and total is not None) else 0
    tagged = det.get("tagged")   # fraction of drive files carrying a b3sig (None until the agent reports)
    fit_note = f'<span class=rl-free>drive: {_cap(free)} free of {_cap(total)}</span>' if free else ""
    with db() as conn:
        links = _links_for(conn, removable=r["name"])
        host = _removable_host(conn, r["name"])
        cands = [(x["name"], x["source"]) for x in conn.execute(
            "SELECT DISTINCT name, source FROM targets WHERE type IN ('zfs-local','zfs-repl') "
            "AND source IS NOT NULL AND enabled=1 ORDER BY source").fetchall()]
    srcmap = dict(cands)
    linked = {L["dataset"] for L in links}
    out = []
    for L in links:
        full = _esc(srcmap.get(L["dataset"]) or L["dataset"]); lid = int(L["id"])
        sub = "the drive" if viewer else _esc(L["dest_subpath"])   # a viewer sees no folder names (S6)
        ds_js = _esc(L["dataset"]); dsj = _js(L["dataset"]); confirmed = bool(L["confirmed"])
        try:
            meta = json.loads(L.get("meta_json") or "{}")
        except (ValueError, TypeError):
            meta = {}
        try:
            excl = json.loads(L.get("excludes") or "[]")
        except (ValueError, TypeError):
            excl = []
        exnames = [e.lstrip("/") for e in excl]; exset = set(exnames)
        cen = meta.get("census") or {}
        if viewer:   # the census counts stay; its folder names, the excludes and the folder table do not
            exnames, exset = [], set()
            cen = {k: v for k, v in cen.items() if k not in ("by_folder", "src_folders")}
        # per-link state: size/mount of the SOURCE (from zfs, in the census), whether this is a fresh
        # link (never synced), and its per-dataset mirror flag.
        src_bytes = cen.get("src_bytes"); src_mounted = cen.get("src_mounted", True); src_locked = cen.get("src_locked", False)
        fresh = confirmed and not (L.get("last_backup_ts"))
        mirror_on = bool(L.get("mirror"))
        sz_chip = f'<span class=rl-sz data-tip="dataset size (uncompressed)">{_cap(src_bytes)}</span>' if src_bytes else ""
        # census line + folder-aggregated diff table (with per-folder exclude checkboxes)
        cen_html = diff_html = ""
        if cen:
            wontfit = (free is not None and cen.get("bytes_add", 0) > free)
            cen_html = (f'<div class="rl-cen{" rl-nofit" if wontfit else ""}">match '
                        f'<b>{cen.get("pct",0):.0%}</b> · +{cen.get("add",0)} new / {cen.get("update",0)} '
                        f'changed / {cen.get("delete",0)} extra · would add <b>{_cap(cen.get("bytes_add",0))}</b>'
                        f'{" - WON’T FIT" if wontfit else ""}</div>')
            if exnames:
                cen_html += f'<div class=rl-cen>excluding: <b>{_esc(", ".join(exnames))}</b></div>'
            bf = cen.get("by_folder") or []
            srcf = cen.get("src_folders") or []
            if bf or exnames or srcf:
                # Build the excludable folder list from THREE sources so a folder is offered even when it
                # is fully in sync (rsync -ni itemizes only differences, so by_folder is empty then):
                #   - by_folder: folders that currently churn (new/changed/extra counts)
                #   - src_folders: ALL top-level source entries (the "exclude at will" pick-list)
                #   - exnames: already-excluded folders (dropped from a re-run census; keep them visible)
                fmap = {b["folder"]: b for b in bf}
                for fn in srcf:
                    fmap.setdefault(fn, {"folder": fn, "add": 0, "update": 0, "delete": 0})
                for en in exnames:
                    fmap.setdefault(en, {"folder": en, "add": 0, "update": 0, "delete": 0, "gone": True})
                # churn first, then in-sync folders alphabetically
                rowscol = sorted(fmap.values(),
                                 key=lambda b: (-(b["add"] + b["update"] + b["delete"]), b["folder"].lower()))
                trows = "".join(
                    f'<tr class="rl-frow{" excluded" if b["folder"] in exset else ""}" '
                    f'data-folder="{_esc(b["folder"])}" data-pat="/{_esc(b["folder"])}" onclick="toggleEx(this)">'
                    f'<td>{_esc(b["folder"])}</td>'
                    f'<td class=rl-add>{("+" + _kf(b["add"])) if b["add"] else ""}</td>'
                    f'<td class=rl-upd>{("~" + _kf(b["update"])) if b["update"] else ""}</td>'
                    f'<td class=rl-del>{("-" + _kf(b["delete"])) if b["delete"] else ("excl" if b.get("gone") else ("in sync" if (not b["add"] and not b["update"] and b["folder"] not in exset) else ""))}</td>'
                    f'</tr>' for b in rowscol)
                diff_html = (f'<div class=rl-diff hidden><table class=rl-dt><thead><tr>'
                             f'<th>folder</th><th>new</th><th>chg</th><th>extra</th></tr></thead>'
                             f'<tbody>{trows}</tbody></table>'
                             f'<div class=rl-exbar><span>tap a folder to exclude</span>'
                             f'<input class=rl-exadd placeholder="+ pattern, e.g. /RAW or *.tmp" '
                             f'onkeydown="if(event.key===\'Enter\'){{addExPattern(this.nextElementSibling);event.preventDefault();}}">'
                             f'<button onclick="addExPattern(this)" data-tip="add any path/glob, even one not listed">Add</button>'
                             f'<button data-rem="{name}" data-ds="{ds_js}" onclick="applyExcludes(this,{lid})">'
                             f'Apply exclusions &amp; re-check fit</button></div>'
                             f'<div class=rl-exnote>Excluding stops future syncing. To also delete it from the '
                             f'drive, run <b>Back up now</b> and tick “prune excluded”.</div></div>')
        ver = meta.get("verify") or {}
        # verification ladder: which levels have been run + their result. structure/census are ANALYSIS
        # (a match %); content (xattr/hash) is a PASS (clean = every source file's content is on the drive).
        def _chip(state, label):
            return f'<span class="rl-t {state}">{_esc(label)}</span>'
        lad = [_chip("done", f"structure {L['score']:.0%}") if L.get("score") is not None else _chip("pending", "structure"),
               _chip("done", f"size+mtime {cen.get('pct',0):.0%}") if cen else _chip("pending", "size+mtime")]
        if ver:
            lad.append(_chip("done" if ver.get("clean") else "warn",
                             f"content {ver.get('pct',0):.0%} ({ver.get('method','?')})"))
        else:
            lad.append(_chip("pending", "content"))
        ver_html = f'<div class=rl-lad><span class=rl-ladl>verified</span>{"".join(lad)}</div>'
        if ver and not ver.get("clean") and ver.get("missing"):
            ver_html += (f'<div class=rl-cen><b>{ver["missing"]:,}</b> files / '
                         f'<b>{_cap(ver.get("missing_bytes",0))}</b> of source content is NOT on the drive</div>')
        # FRESH link (never synced): the census/verify are all-zeros and meaningless, and diff/verify have
        # nothing to compare. Show size + fit + a first-sync prompt instead, and flag a locked/unmounted source.
        fresh_html = ""
        if fresh:
            cen_html = diff_html = ver_html = ""
            if src_locked:
                fresh_html = ('<div class="rl-cen rl-nofit">source is encrypted and its key isn’t loaded - '
                              'load its key / mount it before backing up (files aren’t readable)</div>')
            elif not src_mounted:
                fresh_html = '<div class="rl-cen rl-nofit">source dataset isn’t mounted - mount it before backing up</div>'
            elif src_bytes and free is not None:
                fits = src_bytes <= free
                fresh_html = (f'<div class="rl-cen{"" if fits else " rl-nofit"}">Not on this drive yet - first sync '
                              f'copies <b>{_cap(src_bytes)}</b> · {"fits" if fits else "WON’T FIT"} in {_cap(free)} free. '
                              f'Use <b>Back up now</b> above to seed it.</div>')
            else:
                fresh_html = ('<div class=rl-cen>Not on this drive yet - run <b>Check</b> to size it, then '
                              '<b>Back up now</b> above to seed it.</div>')
        # status word for the meta line
        if confirmed:
            vts = max(L.get("last_backup_ts") or 0, L.get("verify_ts") or 0)
            status = _esc(_ago(vts) if vts else "not backed up yet")
        else:
            status = f"structure {L['score']:.0%}" if L.get("score") is not None else "detected"
        diffbtn = f'<button onclick="toggleDiff(this,{namej},{dsj})" data-tip="folder-level diff (runs a check if none yet)">Diff</button>'
        mbtn = (f'<button class="rl-mir{" on" if mirror_on else ""}" onclick="toggleMirror(this,{lid},{1 if mirror_on else 0})" '
                f'data-tip="mirror this dataset on Back up now (rsync --delete: removes drive files not in the source). '
                f'Off = additive.">Mirror{" ✓" if mirror_on else ""}</button>')
        if viewer:
            btns = ""
        elif confirmed and fresh:
            # nothing on the drive yet: Diff/Verify have nothing to compare, so gate them; keep Check (size/fit)
            gated = ('<button class=rl-gate data-tip="available after the first sync">Diff</button>'
                     '<button class=rl-gate data-tip="available after the first sync">Verify content</button>')
            btns = (f'<button onclick="verifyLink({namej},{dsj},\'census\')" data-tip="calculate size + fit">Check size &amp; fit</button>'
                    f'{gated}{mbtn}<button onclick="unlink({lid})" data-tip="remove this link">Unlink</button>')
        elif confirmed:
            reloc = ('<button onclick="relocateLink({n},{d})" data-tip="move this tree under cairn/ (instant, on-drive)">Move under cairn/</button>'.format(n=namej, d=dsj)
                     if not L["dest_subpath"].startswith("cairn/") else "")
            btns = (f'<button onclick="verifyLink({namej},{dsj},\'census\')" data-tip="re-check size+mtime match + fit">Check</button>'
                    f'<button data-tagged="{tagged if tagged is not None else ""}" data-used="{used}" '
                    f'onclick="verifyContent(this,{namej},{dsj})" '
                    f'data-tip="content-verify: cached b3sig xattrs if the drive is tagged, else a full BLAKE3 hash (slow)">Verify content</button>'
                    f'{diffbtn}{mbtn}{reloc}<button onclick="unlink({lid})" data-tip="remove this link">Unlink</button>')
        else:
            btns = f'<button class=pri onclick="confirmLink({lid})">Confirm</button>{diffbtn}<button onclick="unlink({lid})">Dismiss</button>'
        icls, ilabel = ("ok", "linked") if confirmed else ("q", "detected")
        mir_badge = '<span class=rl-mirb data-tip="mirrors on Back up now (deletes drive files not in the source)">mirror</span>' if mirror_on else ""
        out.append(
            f'<div class=rl><div class=rl-name><span class="rl-i {icls}">{ilabel}</span><b>{full}</b>{sz_chip}{mir_badge}</div>'
            f'<div class=rl-loc>&rarr; {sub}<span class=rl-w>{status}</span></div>'
            f'{fresh_html}{cen_html}{ver_html}{diff_html}'
            f'{("<div class=rl-btns>" + btns + "</div>") if btns else ""}</div>')
    body = "".join(out) or '<div class=rl-none>no datasets linked yet - Detect or add one below</div>'
    controls = ""
    if not viewer:
        avail = [(nm, src) for nm, src in cands if nm not in linked]
        # Detection is a one-time thing per drive: once a dataset is confirmed the drive's been scanned,
        # so hide Detect. It returns once every dataset is unlinked. (Manual Add covers undetected ones.)
        has_confirmed = any(L["confirmed"] for L in links)
        detect = "" if has_confirmed else (
            f'<div class=rl-ctl><button onclick="scanRemovable({namej})">Detect matching datasets</button>'
            f'<span class=rl-hint>scan <b>this drive</b> and match its folders to your datasets</span></div>')
        picker = ""
        if avail:
            lead = "or link a dataset manually" if detect else "link another dataset"
            opts = "".join(f'<option value="{_esc(nm)}">{_esc(src or nm)}</option>' for nm, src in avail)
            picker = (f'<div class=rl-pick><span class=rl-addl>{lead} '
                      f'(auto-filed under <code>cairn/{_esc(host)}/</code>):</span>'
                      f'<select class=rl-sel>{opts}</select>'
                      f'<button onclick="addLink(this,{namej})">Add</button></div>')
        controls = detect + picker
    return (f'<div class=rlinks><div class=rl-hd>Datasets on this drive{fit_note}</div>'
            f'{body}{controls}</div>')

def _subtitle(path_html, metas=()):
    """The card subtitle, uniform across every card type: the source->dest path on its OWN line, then an
    optional meta line (size, enc, ...) below it. Separators sit BETWEEN meta items only (never leading),
    and each value is nowrap so it can't split mid-token. `path_html` + metas are pre-escaped by caller."""
    items = [m for m in metas if m]
    path_row = f'<div class=spath>{path_html}</div>' if path_html else ""
    meta_row = ('<div class=smetarow>' + " &middot; ".join(f'<span class=smeta>{m}</span>' for m in items)
                + '</div>') if items else ""
    return f'<div class=src>{path_row}{meta_row}</div>' if (path_row or meta_row) else ""

def _pool_errors_html(r, viewer=False):
    """Pool card body: which files the pool's errors are in (from `zpool status -v`, grouped per file),
    and the note left when the errors were accepted. Empty when the pool has no errors on record. A
    viewer gets the number of files, not their names."""
    sc = (json.loads(r.get("detail_json") or "{}").get("scrub") or {})
    ef, acc = sc.get("error_files") or {}, sc.get("accepted") or {}
    out = ""
    if viewer and ef.get("items"):
        k = len(ef["items"])
        out = f'<div class=am>Errors are in {k} file{"s" if k != 1 else ""}; sign in as an admin to see which.</div>'
        ef = {}
    for x in ef.get("items") or []:
        where = []
        if x.get("live"): where.append("live file")
        if x.get("snaps"): where.append(f'{x["snaps"]:,} snapshot{"s" if x["snaps"] != 1 else ""}')
        p = (f'{x["dataset"]}: ' if x.get("dataset") else "") + (x.get("path") or "")
        out += (f'<div class=aiderow><span class=ap>{_esc(p)}</span>'
                f'<span class=am>{_esc(" + ".join(where) or "pool metadata")}</span></div>')
    if out:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(ef["ts"])) if ef.get("ts") else "?"
        more = (ef.get("files") or 0) - len(ef.get("items") or [])
        head = (f'Damaged file(s), from zpool status -v ({when})' if ef.get("current") else
                f'Damaged file(s), last listed {when} (zpool clear or a reboot empties the list; the next scrub refills it)')
        out = f'<div class=am>{_esc(head)}</div>' + out + (f'<div class=am>+{more} more</div>' if more > 0 else "")
    n = sc.get("scrub_errors") or 0
    if not out and n:
        # The scrub's error COUNT outlives the file list: once the damaged block is freed or rewritten
        # (or the list is cleared), zpool status -v has nothing to name, so say that instead of a bare count.
        zl = sc.get("errors") or "no file list"
        out = (f'<div class=am>The last scrub counted {n} error{"s" if n != 1 else ""}, but ZFS names no '
               f'damaged file now (zpool status: {_esc(zl)}). The damaged data was freed, rewritten or '
               f'cleared since. A new scrub resets the count: clean means the alert clears by itself; '
               f'if it finds the error again, the file is listed here.</div>')
    if acc.get("note"):
        out += f'<div class=aiderow><span class=am>Accepted note: {_esc(acc["note"])}</span></div>'
    return f'<div class=aidelist>{out}</div>' if out else ""

def _aide_html(r, can_act, viewer):
    """AIDE card body: every unacknowledged change, newest first-seen first. Admins (on an execute-
    capable agent) get a per-row Accept; viewers see the list only."""
    if r["type"] != "aide":
        return ""
    d = json.loads(r.get("detail_json") or "{}")
    rows = sorted(d.get("aide_pending") or [], key=lambda x: x.get("first", ""), reverse=True)
    if not rows:
        return ""
    n = _esc(r["name"]); nj = _js(r["name"]); out = ""
    if viewer:   # paths are file names: a viewer gets the count only (S6)
        k = d.get("aide_total", len(rows))
        return (f'<div class=aidelist><div class=am>{k} unreviewed change{"s" if k != 1 else ""}; '
                f'sign in as an admin to see the paths.</div></div>')
    for x in rows:
        p = x.get("path") or ""
        btn = "" if (viewer or not can_act) else (
            f'<button class=ackbtn data-p="{_esc(p)}" onclick="aideAccept({nj},this.dataset.p)" '
            f'data-tip="mark this change as reviewed and expected">Accept</button>')
        out += (f'<div class=aiderow><span class=ap>{_esc(p)}</span>{btn}'
                f'<span class=am>{_esc(x.get("kind"))} · first seen {_esc(x.get("first"))}</span></div>')
    more = d.get("aide_total", len(rows)) - len(rows)
    if more > 0:
        out += f'<div class=am>+{more} more (accept these to see the rest)</div>'
    return f'<div class=aidelist>{out}</div>'

def _annotate_drills(conn, rows, viewer=False):
    """Put each card's restore-drill view on its row: r["drill"] for a Tier-A (or ever-drilled)
    replication target, r["drill_copies"] (one view per dataset) for a removable drive."""
    summ = _drill_summary(conn)
    now = int(time.time())
    for r in rows:
        ag = r.get("agent") or ""
        if r["type"] == "zfs-repl" and r.get("source"):
            s = summ.get((ag, r["source"]))
            if s or r.get("tier") == "A":
                r["drill"] = _drill_view([s], now, viewer)
        elif r["type"] == "removable":
            mine = f"removable:{r['name']}"
            views = []
            for (a, ds), s in sorted(summ.items()):
                if a == ag and mine in s["copies"]:
                    one = {"copies": {mine: s["copies"][mine]}, "proven": s["passes"].get(mine),
                           "failed": {k: f for k, f in s["failed"].items() if k == mine}}
                    views.append(dict(_drill_view([one], now, viewer), dataset=ds))
            if views:
                r["drill_copies"] = views

def _in_words(s):
    n, unit = ((max(1, s // 60), "minute") if s < 5400 else (s // 3600, "hour") if s < 172800
               else (s // DAY, "day"))
    return f"{n} {unit}" + ("s" if n != 1 else "")

def _dataset_copies(conn, rows, now):
    """{(agent, source): {"rows": its rows, "copies": [...]}} for each dataset agents report, for "what would
    I lose" and the way-back sheet. A copy: kind (replica: this agent can reach it; held: another agent has
    it; drive: a confirmed removable link that was synced), `where` in words, `age` in seconds now (None: not
    known), `key` (its name in the drills), failed / proven_ts (its drill), partial (folders left out),
    same_pool (dies with the source), and the rows behind it. Pools and received copies are left out."""
    summ = _drill_summary(conn)
    by = {(r.get("agent") or "", r["name"]): r for r in rows}
    held = {(p["r_agent"], p["r_name"]): by.get((p["l_agent"], p["l_name"])) for p in _pair_rows(conn)}
    dests = {r["dest"] for r in rows if r["type"] == "zfs-repl" and r.get("dest")}
    links = {}
    for L in _links_for(conn, confirmed_only=True):
        ts = max(L["last_backup_ts"] or 0, L["verify_ts"] or 0)
        if ts:                                               # linked but never synced: not a copy yet
            links.setdefault((L["agent"] or "", L["dataset"]), []).append((L, ts))
    out = {}
    for r in rows:
        src = r.get("source") or ""
        if r["type"] == "zfs-repl" and src:
            pass
        elif r["type"] == "zfs-local" and "/" in src:
            d = json.loads(r.get("detail_json") or "{}")
            if d.get("pool_only") or d.get("source_agent") or src in dests:
                continue
        else:
            continue
        out.setdefault((r.get("agent") or "", src), {"rows": [], "copies": []})["rows"].append(r)
    for (ag, src), g in out.items():
        drills = summ.get((ag, src), {"failed": {}, "passes": {}})
        def add(key, **c):
            g["copies"].append(dict(c, key=key, failed=key in drills["failed"],
                                    proven_ts=(drills["passes"].get(key) or {}).get("ts")))
        for r in g["rows"]:
            dest = r.get("dest") or ""
            if r["type"] == "zfs-repl" and dest:
                far = held.get((ag, r["name"]))
                age, seen = ((far.get("snap_age_src_s"), far["ts"]) if far else (r.get("repl_lag_s"), r["ts"]))
                add(dest, kind="held" if far else "replica", row=r, far=far, partial=[],
                    where=f'{dest} on {far["agent"]}' if far else dest,
                    age=None if age is None else max(0, age + now - seen),
                    same_pool=not far and dest.split("/")[0] == src.split("/")[0] and r.get("location") != "offsite")
            for L, ts in links.get((ag, r["name"]), []):
                try:
                    partial = json.loads(L.get("excludes") or "[]")
                except (ValueError, TypeError):
                    partial = []
                add(f"removable:{L['removable']}", kind="drive", row=r, link=L, drive=by.get((ag, L["removable"])),
                    partial=partial, where=f"the drive {L['removable']}", age=max(0, now - ts), same_pool=False)
    return out

def _annotate_loss(conn, rows):
    """r["loss"]: what this dataset would lose if the pool it lives on died now, i.e. the age of the
    newest copy that is somewhere else (_dataset_copies). Read from what agents already report, plus the
    time since they did. A copy on the same pool dies with it. state: age (`age_s`), all (no such copy),
    unknown (there is one, of unknown age). Pools, received copies and children covered by a parent's copy
    get no line."""
    groups = _dataset_copies(conn, rows, int(time.time())); found = {}
    for (ag, src), g in groups.items():
        away = [c for c in g["copies"] if not c["same_pool"]]
        found[(ag, src)] = (src.split("/")[0],
                            [(c["failed"], bool(c["partial"]), c["age"], c["where"]) for c in away if c["age"] is not None],
                            [c["where"] for c in away if c["age"] is None])
    def related(ag, src):
        return any(a == ag and (c or v) and (src.startswith(o + "/") or o.startswith(src + "/"))
                   for (a, o), (_, c, v) in found.items())
    for (ag, src), g in groups.items():
        group = g["rows"]; pool, copies, vague = found[(ag, src)]
        v = {"pool": pool, "dataset": src, "state": "all", "age_s": None}
        if copies:                       # a copy that failed its drill, or leaves folders out, only when no better one exists
            bad, partial, age, where = min(copies)
            v.update(state="age", age_s=age, line=f"If {pool} died now, you would lose the last {_in_words(age)}",
                     sub=f"newest copy elsewhere: {where}"
                         + (", without the folders left out of that drive" if partial else "")
                         + (". That copy failed its restore drill" if bad else ""))
        elif vague:
            v.update(state="unknown", line=f"If {pool} died now, Cairn can't tell what you would lose",
                     sub=f"no known age for the copy at {', '.join(vague)}")
        elif all(r["type"] == "zfs-local" for r in group) and related(ag, src):
            continue
        else:
            v.update(line=f"If {pool} died now, you would lose all of it",
                     sub="Cairn knows of no replica on another pool and no drive copy (borg and other jobs are not counted)")
        for r in group:
            r["loss"] = v

def _loss_line(v):
    """The card's "what would I lose" line."""
    if not v:
        return ""
    return f'<div class="loss {v["state"]}"><b>{_esc(v["line"])}</b><small>{_esc(v["sub"])}</small></div>'

def _way_back_model(conn, now=None):
    """What the way-back sheet (wayback.page) prints, from the latest reports. No secrets are stored here to
    begin with; an address that carries one is blanked when it is printed."""
    now = now or int(time.time())
    rows = latest_status(conn)
    host = {a["name"]: a["hostname"] for a in conn.execute("SELECT name, hostname FROM agents").fetchall()}
    detail = lambda r: json.loads((r or {}).get("detail_json") or "{}")
    groups = _dataset_copies(conn, rows, now)
    datasets, repos, bare, keys, send = [], [], [], [], {}
    places = _drive_places(conn)
    def drive_at(ag, name):
        v = places.get((ag, name))
        if not v or not v["place"] or (v["attached"] and not v["sure"]):
            return f"the drive {name}"
        return (f"the drive {name} (" + ("last known place" if not v["sure"] else "goes to" if v["attached"]
                                         else "where it is") + f": {v['place']})")
    def folder(link, drive):
        return os.path.join(detail(drive).get("mount") or "/path/to/the/drive", (link["dest_subpath"] or "").strip("/"))
    def drive_how(link, drive):
        mount = detail(drive).get("mount")
        return (f"Plain files, in the folder {link['dest_subpath']}: any computer that can read the drive opens them. "
                + (f"On this machine it belongs at {mount} (if it's empty there: sudo mount {mount})."
                   if mount else "Put the place where it is mounted in the command."))
    best = lambda c: (c["failed"], c["age"] is None, bool(c["partial"]), c["same_pool"], c["age"] or 0, c["where"])
    for (ag, src), g in groups.items():
        r0 = min(g["rows"], key=lambda r: (r["type"] != "zfs-repl", r.get("tier") != "A", r["name"]))
        locked = lambda r: bool(r and (r.get("encrypted") or r.get("key_status") in ("available", "unavailable")))
        copies = []
        for c in sorted(g["copies"], key=best):
            c = dict(c)
            if c["kind"] == "drive":
                c.update(where=drive_at(ag, c["link"]["removable"]), how=drive_how(c["link"], c["drive"]),
                         commands=wayback.drive_commands(src, folder(c["link"], c["drive"])))
            else:
                r, far = c["row"], c["far"]; d = detail(r)
                # its age is known only when this agent can read it; otherwise it may be on another machine
                there = far["agent"] if far else d.get("dst_on_agent")
                away = there or (c["age"] is None and "not on this host" in (r.get("last_error") or ""))
                name = (host.get(there) or there) if there else "THAT-MACHINE" if away else None
                c["enc"] = locked(r) or locked(far) or any(locked(x) for x in g["rows"])
                if away:
                    pool = r["dest"].split("/")[0]
                    if there and not far:
                        c["where"] += f" on {there}"
                    if there in host:
                        send.setdefault(there, set()).add(pool)
                        c["how"] = f"First do what it says at {there} under The machines."
                    else:
                        c["how"] = ("It is on a machine that Cairn doesn't hear from. " + (
                            "" if there else "Put that machine's name in the command. ")
                            + f"First log in there once and run: {wayback.allow_command(pool)}")
                c["commands"] = wayback.replica_commands(src, r["dest"], c["enc"], name)
            copies.append(c)
        if not copies:
            rel = [s for (a, s), o in groups.items() if a == ag and o["copies"]
                   and (src.startswith(s + "/") or s.startswith(src + "/"))]
            bare.append({"agent": ag, "source": src, "see": ", ".join(sorted(rel))})
            continue
        enc = any(c.get("enc") for c in copies)
        if enc:
            keys.append(f"The key or passphrase of {src}" + (f" on {ag}" if ag and len(host) > 1 else ""))
        datasets.append({"name": r0["name"], "source": src, "agent": ag, "tier": r0.get("tier"), "enc": enc,
                         "size": max((r.get("logical_size") or 0 for r in g["rows"]), default=0), "copies": copies})
    zfs_keys = len(keys)
    paired = {(p["l_agent"], p["l_name"]) for p in _pair_rows(conn)}
    dests = {r["dest"] for r in rows if r["type"] == "zfs-repl" and r.get("dest")}
    links = _links_for(conn, confirmed_only=True)
    by = {(r.get("agent") or "", r["name"]): r for r in rows}
    for r in rows:
        ag = r.get("agent") or ""; d = detail(r); ts = r.get("last_run_ts")
        src = wayback.redact(r.get("source") or "")
        if src != (r.get("source") or "") and r["type"] in ("borg-repo", "restic", "rclone"):
            keys.append(f"The password in the address of {r['name']} (the command says PASSWORD in its place)")
        c = {"where": src, "age": max(0, now - ts) if ts else None}
        if r["type"] == "zfs-local" and d.get("source_agent") and (ag, r["name"]) not in paired and src not in dests:
            # a pulled copy whose sending half isn't reported: name it, it may be all there is
            c.update(age=None if r.get("snap_age_src_s") is None else max(0, r["snap_age_src_s"] + now - r["ts"]),
                     how=f"A copy of a dataset from {d['source_agent']}, which doesn't report the original.",
                     commands=wayback.replica_commands(src, src, r.get("key_status") in ("available", "unavailable")))
            if r.get("key_status") in ("available", "unavailable"):
                keys.append(f"The key or passphrase of {src}" + (f" on {ag}" if ag else "")); zfs_keys += 1
            repos.append({"name": r["name"], "agent": ag, "copies": [c]})
        elif r["type"] in ("borg-repo", "restic", "rclone") and src:
            c["commands"] = wayback.repo_commands(r["type"], r["name"], src)
            mode = d.get("encryption")
            if r["type"] == "borg-repo" and mode != "none":
                keys.append(f"The borg passphrase of {r['name']}" + ("" if mode else ", if it has one")
                            + (", and its key file" if "keyfile" in (mode or "") else ""))
            elif r["type"] != "borg-repo":
                keys.append(f"The restic password of {r['name']}" if r["type"] == "restic"
                            else f"rclone's settings file, rclone.conf (for {r['name']})")
            copies = [c]
            for L in links:
                lts = max(L["last_backup_ts"] or 0, L["verify_ts"] or 0)
                if (L["agent"] or "", L["dataset"]) == (ag, r["name"]) and lts and r["type"] != "rclone":
                    drive = by.get((ag, L["removable"]))
                    copies.append({"where": drive_at(ag, L["removable"]), "age": max(0, now - lts),
                                   "how": f"The same, from the folder {L['dest_subpath']} on the drive.",
                                   "commands": wayback.repo_commands(r["type"], r["name"], folder(L, drive))})
            repos.append({"name": r["name"], "agent": ag, "copies": copies})
        elif r["type"] == "removable" and ts and not any(
                (L["agent"] or "", L["removable"]) == (ag, r["name"]) for L in links):
            mount = d.get("mount") or "/path/to/the/drive"      # one folder, set in the agent's targets.yaml
            c.update(where=drive_at(ag, r["name"]), commands=[f"ls -la {wayback.q(mount)}"],
                     how=f"Plain files{f', copied from {src}' if src else ''}: any computer that can read the drive "
                         "opens them. Copy out what you need.")
            repos.append({"name": r["name"], "agent": ag, "copies": [c]})
    datasets.sort(key=lambda s: (s["tier"] != "A", s["name"], s["agent"]))
    return {"now": now, "datasets": datasets, "repos": repos, "keys": keys, "zfs_keys": zfs_keys,
            "bare": sorted(bare, key=lambda b: (b["agent"], b["source"])),
            "jobs": sorted({r["name"] for r in rows if r["type"] == "backupninja-handler"}),
            "hidden": sorted({r["name"] for r in _retired_rows(conn)}),
            "machines": [{"name": a["name"], "host": a["hostname"], "seen": a["last_report_ts"],
                          "send_pools": sorted(send.get(a["name"], ()))} for a in conn.execute(
                              "SELECT name, hostname, last_report_ts FROM agents ORDER BY name").fetchall()]}

@app.get("/way-back", response_class=HTMLResponse)
def way_back():
    """The way-back sheet: how to restore everything, on paper. (auth: admin)"""
    with db() as conn:
        return wayback.page(_way_back_model(conn))

def _annotate_churn(rows):
    """r["churn"]: the quiet-change finding for this row's dataset. Nothing while the alarm is off."""
    for r in rows:
        f = _CHURN.get((r.get("agent") or "", r.get("source"))) if CHURN_ON and r["type"].startswith("zfs-") else None
        if f:
            r["churn"] = f

def _churn_line(f):
    """The card's line for it, with the restore line's look."""
    if not f:
        return ""
    return (f'<div class="drill warn"><span class=drl><i></i>{_esc(f["line"])}</span>'
            f'<small>{_esc(f["sub"])}. Seen {_esc(_ago(f["ts"]))}</small></div>')

def _churn_html(rows, pair_views, multi_agent=False):
    """The same for the whole fleet, above "what would I lose". Deletions first, then
    writes, then quiet ones. Empty when nothing is unusual."""
    found, seen = [], set()
    for r in [v["r"] for v in pair_views] + rows:
        f = r.get("churn"); k = (r.get("agent") or "", r.get("source"))
        if f and k not in seen:
            seen.add(k)
            at = f" on {_esc(k[0])}" if multi_agent and k[0] else ""
            found.append((("removed", "written", "quiet").index(f["kind"]), r["name"],
                          f'<div class=lossrow><span class=lossp>{_esc(r["name"])}{at}</span>'
                          f'<span><b>{_esc(f["line"])}</b><br>{_esc(f["sub"])}</span></div>'))
    out = "".join(html for _, _, html in sorted(found))
    return f'<div class=stile><div class=lbl>Unusual changes</div>{out}</div>' if out else ""

LOSS_SHOWN = 4   # names per group in the summary before "N more"

def _loss_html(rows, pair_views, multi_agent=False):
    """The same for the whole fleet, one line per pool, under the summary tiles."""
    pools, seen = {}, set()
    for r in [v["r"] for v in pair_views] + rows:
        v = r.get("loss"); ag = r.get("agent") or ""
        if v and (ag, v["dataset"]) not in seen:
            seen.add((ag, v["dataset"]))
            pools.setdefault((ag, v["pool"]), []).append((r["name"], v))
    def names(items):
        out = [f"<b>{_esc(n)}</b>" + (f", {_in_words(v['age_s'])}" if v["state"] == "age" else "")
               for n, v in items[:LOSS_SHOWN]]
        return "; ".join(out + ([f"{len(items) - LOSS_SHOWN} more"] if len(items) > LOSS_SHOWN else []))
    out = ""
    for (ag, pool), items in sorted(pools.items()):
        of = lambda st: sorted((i for i in items if i[1]["state"] == st), key=lambda i: (-(i[1]["age_s"] or 0), i[0]))
        parts = [f"{label}{':' if st == 'age' else ''} {names(of(st))}" for st, label in
                 (("all", "everything in"), ("age", "changes since the last copy"), ("unknown", "can't tell for")) if of(st)]
        at = f" on {_esc(ag)}" if multi_agent and ag else ""
        out += f'<div class=lossrow><span class=lossp>{_esc(pool)}{at}</span><span>{"<br>".join(parts)}</span></div>'
    return f'<div class=stile><div class=lbl>What you would lose if a pool died now</div>{out}</div>' if out else ""

RUNWAY_STALE_S = 3 * DAY   # no reading for this long and no date is given

def _annotate_runway(conn, rows):
    """r["runway"] on each pool's own card: when it is full at the rate of the last 90 days. Removable drives
    get none, since a full one is expected."""
    now = int(time.time()); pool_of = lambda ds: (ds or "").split("/")[0]
    # pools something replicates into: a local replica's, and the one another agent holds
    pairs = _pair_rows(conn); away = {(p["r_agent"], p["r_name"]) for p in pairs}
    fed = {(r.get("agent") or "", pool_of(r["dest"])) for r in rows if r["type"] == "zfs-repl" and r.get("dest")
           and (r.get("agent") or "", r["name"]) not in away}
    fed |= {(p["l_agent"], pool_of(p["ds"])) for p in pairs}
    for r in rows:
        if r["type"] != "zfs-local" or r.get("pool_cap_pct") is None:
            continue
        days = [(d, p) for d, p in conn.execute(
            "SELECT ts/86400 d, AVG(pool_cap_pct) FROM status WHERE target_id=? AND ts BETWEEN ? AND ? "
            "AND typeof(pool_cap_pct) IN ('integer','real') AND pool_cap_pct BETWEEN 0 AND 100 "
            "GROUP BY d ORDER BY d", (r["target_id"], (now // DAY - runway.KEEP_DAYS) * DAY, now)).fetchall()]
        v = runway.check(days)
        if not v:
            continue
        pool = pool_of(r.get("source")) or r["name"]
        r["runway"] = dict(_runway_words(v, pool, r["ts"], now, (r.get("agent") or "", pool) in fed), pool=pool)

def _runway_words(v, pool, seen, now, fed=False):
    """state, days (left from now, or None), line and sub of a pool's runway."""
    days_ = lambda n: f"{n} day" + ("s" if n != 1 else "")
    moved = f"{v['first']:.0f}% used {days_(v['span'])} ago, {v['last']:.0f}% now"
    out = {"state": v["state"], "days": None}
    if now - seen > RUNWAY_STALE_S:
        return dict(out, state="stale", line=f"Can't say when {pool} is full",
                    sub=f"no reading for {days_((now - seen) // DAY)}; it was {v['last']:.0f}% used then")
    if v["state"] == "full":
        return dict(out, days=0, line=f"{pool} is full", sub="replication into it stops" if fed else "")
    if v["state"] == "short":
        why = (f"space was freed or added {days_(v['span'])} ago, so the count starts over" if v["restarted"]
               else f"{days_(v['span'])} of history so far")
        return dict(out, line=f"Too early to say when {pool} is full",
                    sub=f"{why}; it needs {runway.MIN_SPAN} days with readings on at least {runway.MIN_DAYS}")
    if v["state"] == "steady":
        return dict(out, line=f"{pool} is hardly filling up", sub=moved)
    if v["state"] == "shrinking":
        return dict(out, line=f"{pool} is getting emptier", sub=moved)
    left = max(0, v["days_left"] - (now - seen) / DAY)
    if left > 365:
        return dict(out, days=round(left), line=f"{pool} is full in more than a year", sub=moved)
    n = round(left) if left < 30 else 5 * round(left / 5)       # a guess: no false precision far out
    when = time.strftime("%d %b %Y", time.localtime(now + left * DAY)).lstrip("0")
    return dict(out, days=round(left),
                line=f"{pool} is full in about {days_(n)}" if n else f"{pool} is full within a day",
                sub=f"around {when}, if it keeps filling like this: {moved}"
                    + (". Replication into it stops then" if fed else ""))

def _annotate_places(conn, rows):
    """r["drive_place"] on each removable drive's card, with whether its copies count as off-site now."""
    places = _drive_places(conn); fresh = _datasets_away(conn, int(time.time()))
    links = _links_for(conn, confirmed_only=True)
    for r in rows:
        if r["type"] == "removable":
            k = (r.get("agent") or "", r["name"])
            r["drive_place"] = dict(places.get(k) or {"place": "", "offsite": 0, "attached": None, "seen_ts": None,
                                                      "place_ts": None, "sure": False},
                                    counts=any((L["agent"], L["removable"]) == k and (L["agent"], L["dataset"]) in fresh
                                               for L in links))

def _place_html(r, viewer=False):
    """The card's line on where the drive is. A viewer gets the date, not the place."""
    v = r.get("drive_place")
    if not v:
        return ""
    seen = f"Last seen plugged in {_day(v['seen_ts'])}" if v["seen_ts"] and not v["attached"] else ""
    if viewer:
        return f'<div class="loss place"><small>{_esc(seen)}</small></div>' if seen else ""
    place, sub = v["place"], [seen] if seen else []
    if v["attached"]:
        line = f"Goes to: {place}" if v["sure"] else "Plugged in now"
        sub.append("Plugged in now" if v["sure"] else f"Was kept: {place}" if place else "Note where you will keep it")
    elif not place:
        line = "Nobody has noted where this drive is"
    elif v["sure"]:
        line = f"Where it is: {place}"; sub.append(f"noted {_day(v['place_ts'])}")
        if v["offsite"]:
            sub.append("counts as the off-site copy" if v["counts"] else
                       f"somewhere else, but nothing synced to it in the last {REMOVABLE_STALE_D} days, "
                       "so it is too old to count as the off-site copy")
    else:
        line = f"Last known place: {place}"
        sub.append("It has been plugged in since that was noted, so say where it is now"
                   + (". Until then it doesn't count as the off-site copy" if v["offsite"] else ""))
    label = "Change place" if v["sure"] else "Note its place"
    return (f'<div class="loss place"><b>{_esc(line)}</b><small>{_esc(" · ".join(sub))}</small>'
            f'<div class=rl-btns><button data-place="{_esc(place)}" data-off="{1 if v["offsite"] else ""}" '
            f'onclick="placeDrive(this,{_js(r["name"])},{_js(r.get("agent") or "")})">{label}</button></div></div>')

def _runway_line(v):
    """The pool card's line, with the look of the "what would I lose" one."""
    if not v:
        return ""
    return f'<div class="loss runway"><b>{_esc(v["line"])}</b><small>{_esc(v["sub"])}</small></div>'

def _runway_html(rows, pair_views, multi_agent=False):
    """Every pool under the summary tiles, the first to fill up on top, those without a date last."""
    found = {}
    for r in [h for v in pair_views for h in (v["r"], v["l"])] + rows:
        if r.get("runway"):
            found.setdefault((r.get("agent") or "", r["runway"]["pool"]), r["runway"])
    out = ""
    for (ag, pool), v in sorted(found.items(), key=lambda i: (i[1]["days"] is None, i[1]["days"] or 0, i[0])):
        at = f" on {_esc(ag)}" if multi_agent and ag else ""
        out += (f'<div class=lossrow><span class=lossp>{_esc(pool)}{at}</span>'
                f'<span><b>{_esc(v["line"])}</b><br>{_esc(v["sub"])}</span></div>')
    return f'<div class=stile><div class=lbl>When each pool is full</div>{out}</div>' if out else ""

def _summary_html(rows, pair_views, multi_agent=False):
    """The panels under the summary tiles, for the page and its live refresh."""
    return "".join(f(rows, pair_views, multi_agent) for f in (_churn_html, _runway_html, _loss_html))

DRILL_CLS = {"proven": "ok", "stale": "warn", "failed": "crit", "never": "unk"}

def _drill_html(v, viewer=False, label=None):
    """The card's restore line: "Restore last proven 12 days ago", and what stands behind it."""
    if not v:
        return ""
    line = v["line"][0].upper() + v["line"][1:]
    if label:
        line = f"{label}: {v['line']}"
    sub = ""
    if v["state"] == "failed":
        f = v["failed"]
        if f["paths"]:
            sub = "<br>".join(f'{_esc(b.get("path"))}: {_esc(b.get("why"))}' for b in f["paths"][:5])
            if len(f["paths"]) > 5:
                sub += f'<br>and {len(f["paths"]) - 5} more'
        if v["proven_ts"]:
            sub += ("<br>" if sub else "") + f'last passed {_days_ago(v["days"])}'
    elif v["proven_ts"]:
        sub = f'{int(v["files"] or 0)} files ({_cap(v["bytes"])}) read back from {_esc(v["copy"])} and matched'
        if v.get("snapshot"):
            sub += f', snapshot {_esc(v["snapshot"])}'
        if v["blocked"] and v["blocked"]["ts"] > v["proven_ts"]:
            sub += f'<br>since then: {_esc(v["blocked"]["copy"])}: {_esc(v["blocked"]["reason"])}'
    elif not v["blocked"]:
        sub = "no copy has been read back yet; the agent drills it overnight (agent 0.55 or newer)"
    tip = ("a few random files are restored from a copy into scratch space and compared with the "
           "source, about once a month; it only reads the dataset and the copy")
    return (f'<div class="drill {DRILL_CLS.get(v["state"], "unk")}" data-tip="{tip}">'
            f'<span class=drl><i></i>{_esc(line)}</span>'
            + (f'<small>{sub}</small>' if sub else "") + '</div>')

def _card(r, can_act, viewer=False, cid=""):
    nm = r["name"]; n = _esc(nm); nj = _js(nm); sev = SEVCLS.get(r["severity"], "unk")
    src = r.get("source") or ""
    path = f'{_esc(src)} &rarr; {_esc(r["dest"])}' if r.get("dest") else _esc(src)
    metas = []   # tier now lives as a header badge (see the return), not in the subtitle
    if r.get("encrypted"): metas.append("enc")
    if r.get("location") == "offsite": metas.append("off-site")
    d = json.loads(r.get("detail_json") or "{}")
    if d.get("pool_only"): metas.append("pool health only")
    acc = (d.get("scrub") or {}).get("accepted")
    if acc: metas.append("accepted: " + _esc(", ".join(acc.get("items") or []))
                         + (f" ({time.strftime('%Y-%m-%d', time.localtime(acc['ts']))})" if acc.get("ts") else ""))
    mr = ""
    if r.get("pool_cap_pct") is not None:
        mr += f'<div><div class="mv">{r["pool_cap_pct"]}%</div><div class="ml">capacity</div></div>'
    if r.get("repl_lag_s") is not None:
        mr += f'<div><div class="mv">{r["repl_lag_s"]//3600}h</div><div class="ml">repl lag</div></div>'
    if r.get("archive_count") is not None:
        mr += f'<div><div class="mv">{r["archive_count"]}</div><div class="ml">archives</div></div>'
    if r.get("dedup_ratio") is not None:
        mr += f'<div><div class="mv">{r["dedup_ratio"]}×</div><div class="ml">dedup</div></div>'
    why = _esc(", ".join(d.get("reasons", [])) or (r.get("last_error") or ""))
    # event/health cards have no source path - fall back to their summary as the subtitle text.
    src_html = _subtitle(path, metas) if (src or r.get("dest")) else _subtitle(_esc(d.get("summary") or ""))
    mr_html = f'<div class="row">{mr}</div>' if mr else ""
    why_html = f'<div class="why">{why}</div>' if why else ""
    # live scrub progress bar (pool roots only): visible while a scrub runs, hidden otherwise so the
    # 20s refresh can surgically show/update/hide it without rebuilding the card.
    sc = d.get("scrub") or {}
    scrub_html = ""
    if r["type"] == "zfs-local" and r.get("source") and "/" not in r["source"]:
        inprog = sc.get("state") == "in_progress"
        pctnum = sc.get("pct") if isinstance(sc.get("pct"), (int, float)) else None
        pctw = pctnum if pctnum is not None else 0
        pctxt = f"{pctnum:.1f}%" if pctnum is not None else ""
        etatxt = f" · {_esc(sc.get('eta'))} to go" if sc.get("eta") else ""
        scrub_html = (f'<div class=scrubprog data-scrubprog{"" if inprog else " hidden"}>'
                      f'<div class=scrubbar><span data-scrubfill style="width:{pctw}%"></span></div>'
                      f'<div class=scrublbl data-scrublbl>scrubbing {pctxt}{etatxt}</div></div>')
    # backs-up + schedule + next/last run - for scheduled jobs (backupninja, syncoid/sanoid timers)
    bu, sc = d.get("backs_up"), d.get("schedule")
    lt, nt = (d.get("last_ts") or r.get("last_run_ts")), d.get("next_ts")
    sched_html = ""
    if bu or sc or lt or nt:
        js = ""
        if bu: js += f'<div class=jrow><span class=jk>backs up</span><span class=jv>{_esc(bu)}</span></div>'
        if sc: js += f'<div class=jrow><span class=jk>schedule</span><span class=jv>{_esc(sc)}</span></div>'
        runbits = []
        if lt: runbits.append(f"last {_when(lt)}")
        if nt: runbits.append(f"next {_when(nt)}")
        if runbits: js += f'<div class=jrun>{" · ".join(runbits)}</div>'
        sched_html = f'<div class=jsched>{js}</div>'
    drill_html = _drill_html(r.get("drill"), viewer) + "".join(
        _drill_html(v, viewer, label=v["dataset"]) for v in r.get("drill_copies") or [])
    hist_html = ""
    if r["type"] in ("zfs-repl", "zfs-local", "removable"):   # target types that receive action intents
        hist_html = (f'<div class=chistrow><button class=histbtn data-t="{n}" onclick="toggleHist(this,{nj})">'
                     f'History</button><div class=chist hidden></div></div>')
    # collapsible job log - the real failure/warning lines captured from the journal (or backupninja log)
    log_html = ""
    jr = d.get("journal")
    if jr:
        n_lines = len(jr); log_label = _esc(d.get("log_label") or "Job log")
        log_html = (f'<div class=chistrow><button class="histbtn" onclick="toggleSmart(this)">'
                    f'{log_label} <span class=logct>{n_lines}</span></button>'
                    f'<div class="smdet" hidden><pre class=jlogpre>{_esc(chr(10).join(jr))}</pre></div></div>')
    acked = r.get("acked")
    card_cls, cs_text = ("ack", "ACK’D") if acked else (sev, r["severity"])
    _ackagj = _js(r.get("agent") or "")   # which agent's half of a same-named pair
    if viewer:      # read-only: show the ACK'D state as a static badge, but no acknowledge control
        ack_html = ('<span class="ackbtn on" data-tip="acknowledged">✓ acknowledged</span>' if acked else "")
    elif acked:
        ack_html = (f'<button class="ackbtn on" onclick="unackTarget({nj},{_ackagj})" '
                    f'data-tip="acknowledged - click to clear">✓ acknowledged</button>')
    elif r["severity"] in ("WARN", "CRIT") and r["type"] != "aide":
        ack_html = f'<button class=ackbtn onclick="ackTarget({nj},{_ackagj})">Acknowledge</button>'
    else:
        ack_html = ""
    title = _esc(_card_title(r, d))
    # Hide: stop monitoring a target you don't care about (e.g. an OS pool or a pool you don't back
    # up). Admin-only; restorable from the Hidden pane. target_id comes from the joined status row.
    hide_html = "" if (viewer or not r.get("target_id")) else (
        f'<button class=hidebtn onclick="hideTarget({int(r["target_id"])})" '
        f'data-tip="stop monitoring this target (restore it from the Hidden section)">Hide</button>')
    idattr = f' id="{cid}"' if cid else ""
    return (f'<div class="card {card_cls}"{idattr} data-t="{n}"><div class="ch"><span class="cn">{title}{_tier_badge(r.get("tier"))}</span>'
            f'<span class="chr"><span class="cbusy" data-tip="action running"></span>'
            f'<span class="cs">{cs_text}</span></span></div>{src_html}{sched_html}{mr_html}{scrub_html}{why_html}{_place_html(r, viewer)}{_churn_line(r.get("churn"))}{_runway_line(r.get("runway"))}{_loss_line(r.get("loss"))}{drill_html}'
            f'{_aide_html(r, can_act, viewer)}{_pool_errors_html(r, viewer)}{ack_html}{_acts(r, can_act, viewer)}{_removable_links_html(r, viewer)}'
            f'{hist_html}{log_html}{hide_html}</div>')

def _heatmap(rows):
    """14-day worst-severity-per-day grid, aligned to the card order. A name that two agents share
    gets its agent added, so its rows can be told apart."""
    grid = _timeline_grid(14)
    names = [r["name"] for r in rows]
    days = [time.strftime("%Y-%m-%d", time.localtime(time.time() - i * DAY)) for i in range(13, -1, -1)]
    out = ""
    for r in rows:
        g = grid.get(_timeline_key(r), {})
        label = f"{r['name']} ({r['agent']})" if r["agent"] and names.count(r["name"]) > 1 else r["name"]
        cells = ""
        for dstr in days:
            sev = g.get(dstr)
            cls = SEVCLS.get(sev, "") if sev else ""
            cells += f'<td><div class="c {cls}" data-tip="{dstr}: {sev or "no data"}"></div></td>'
        out += f'<tr><td class="hname">{_esc(label)}</td>{cells}</tr>'
    return out, f"{days[0]} → {days[-1]}"

def _hero_steel(rows, h, gpct, glabel):
    """Steel-style summary header as (verdict band, 3-2-1 badge / capacity / restore-points tiles);
    the "Needs attention" strip sits between them.
    An alternative to the 14-day heatmap hero (toggled client-side)."""
    sc = scorecard(); cards = sc["cards"]
    npass = sum(1 for c in cards if c["pass_321"]); ntot = len(cards)
    if ntot:
        # Show the THREE legs of 3-2-1, not one pill per dataset. A leg is met only if EVERY
        # Tier-A dataset satisfies it (the fleet is as compliant as its weakest dataset).
        mc = min(c["copies"] for c in cards); mm = min(c["media"] for c in cards)
        mo = min(c["offsite"] for c in cards)
        legs_data = [("≥3 copies",   mc >= 3, f"{mc} of 3"),
                     ("≥2 media",    mm >= 2, f"{mm} of 2"),
                     ("≥1 off-site", mo >= 1, "yes" if mo >= 1 else "on-site only")]
        # Fourth line, beside the three legs but not one of them: has every Tier-A dataset had files
        # read back from a copy lately? Says the oldest proof when all have one, else how many do.
        rs = sc["restore"]
        r_ok = rs["proven"] == rs["total"]
        r_val = ("failed" if rs["failed"] else _days_ago(rs["oldest_days"]) if rs["oldest_days"] is not None
                 else f"{rs['proven']} of {rs['total']}" if rs["proven"] else "never")
        legs_data.append(("restore proven", r_ok, r_val))
        pills = "".join(
            f'<div class="leg {"met" if ok else "unmet"}"><span class=legmark>{"✓" if ok else "✗"}</span>'
            f'<span class=legname>{nm}</span><span class=legval>{vl}</span></div>'
            for nm, ok, vl in legs_data)
        s_big, s_cls = f"{npass} / {ntot}", ("ok" if npass == ntot else "crit" if npass == 0 else "warn")
        s_sub = "Tier-A datasets meeting all three legs"
    else:
        pills, s_big, s_cls, s_sub = "", "-", "unk", "no Tier-A datasets defined"
    arch = [r for r in rows if r["type"] == "borg-repo" and r.get("archive_count") is not None]
    tot_arch = sum(r["archive_count"] for r in arch)
    rp_sub = f"{tot_arch} borg archives across {len(arch)} repos" if arch else "no borg repos"
    cap_cls = "crit" if gpct >= 92 else "warn" if gpct >= 85 else "ok"
    c = h["counts"]
    chips = "".join(f'<button class=sumchip data-sev={SEVCLS[k]} onclick="toggleFilter(\'{SEVCLS[k]}\')" '
                    f'data-tip="show only {k} - click again to clear"><i style="background:var(--{SEVCLS[k]})"></i>'
                    f'<b>{c.get(k,0)}</b> {k}</button>' for k in ("OK", "WARN", "CRIT", "UNKNOWN"))
    vcls = SEVCLS.get(h["severity"], "unk")
    verdict = {"OK": "All healthy", "WARN": "Attention", "CRIT": "Critical",
               "UNKNOWN": "Unknown"}.get(h["severity"], h["severity"])
    vsub = f'{c.get("WARN",0)} warning(s) · {c.get("CRIT",0)} critical · {h["targets"]} targets'
    if h["failed_drills"]:
        vsub += f' · {h["failed_drills"]} failed restore drill{"s" if h["failed_drills"] != 1 else ""}'
    ts = time.strftime("%Y-%m-%d %H:%M", time.localtime(h["ts"]))
    glyph = ('<path d="M18 29l6 6 12-13" stroke="currentColor" stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round"/>'
             if h["severity"] == "OK" else
             '<path d="M26 16v18" stroke="currentColor" stroke-width="3.6" stroke-linecap="round"/>'
             '<circle cx="26" cy="43" r="2.3" fill="currentColor"/>')
    shield = ('<svg viewBox="0 0 52 58" fill="none"><path d="M26 2 48 10v20c0 15-10 24-22 26'
              'C14 54 4 45 4 30V10L26 2Z" fill="none" stroke="currentColor" stroke-width="2" '
              'opacity=".85"/>' + glyph + '</svg>')
    meter = (f'<div class=smeter><i style="width:{min(gpct,100)}%;'
             f'background:linear-gradient(90deg,var(--acc),var(--warn))"></i></div>')
    return f"""
    <div class=sumband>
      <div class="sumverd {vcls}" id=sumverd>{shield}<div><div class=vt>{verdict}</div><div class=vs>{vsub}</div></div></div>
      <div class=sumchips>{chips}</div>
      <div class=sumasof>as of<br><b>{ts}</b></div>
    </div>""", f"""
    <div class=sumtiles>
      <div class=stile><div class=lbl>3-2-1 coverage</div>
        <div class=big style="color:var(--{s_cls})">{s_big}</div><div class=sub>{s_sub}</div>
        <div class=legs>{pills}</div></div>
      <div class=stile><div class=lbl>Capacity · busiest pool</div>
        <div class=big style="color:var(--{cap_cls})">{gpct}%</div><div class=sub>{_esc(glabel)}</div>{meter}</div>
      <div class=stile><div class=lbl>Restore points</div>
        <div class=big>{tot_arch}</div><div class=sub>{rp_sub}</div></div>
    </div>"""

def _shell(inner):
    return (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<meta name=viewport content=\"width=device-width,initial-scale=1\">"
            f"<link rel=icon href=/favicon.svg type=image/svg+xml><link rel=icon href=/favicon.ico sizes=any>"
            f"<title>Cairn</title>{FONTS}{PAGE_STYLE}</head><body>"
            f"<div class=panel>{inner}"
            f"<form id=lo method=post action=/logout hidden></form>"
            f'<footer class=cfoot>Cairn v{_esc(CAIRN_VERSION)} &middot; '
            f'<a href="https://github.com/jmichelsen/cairn" target=_blank rel=noopener>source on GitHub</a>'
            f"</footer></div>{PAGE_SCRIPT}</body></html>")

def _slug(s):
    return re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")

DRILL_MIN_AGENT = (0, 55)

def _ver_tuple(v):
    m = re.match(r"\s*v?(\d+)\.(\d+)", v or "")
    return (int(m.group(1)), int(m.group(2))) if m else None

def _annotate_no_drill(conn, rows):
    """Flag rows owned by an agent that reports a version older than 0.55 (no restore drill there).
    An agent with no reported version is left alone: the button shows, as before."""
    old = {a["name"] for a in conn.execute("SELECT name, agent_version FROM agents").fetchall()
           if _ver_tuple(a["agent_version"]) and _ver_tuple(a["agent_version"]) < DRILL_MIN_AGENT}
    for r in rows:
        r["agent_no_drill"] = r.get("agent") in old

def _live_model(conn, viewer):
    """The ordered dashboard model, shared by the full page (index) AND the /cards live-refresh
    endpoint so the two can never drift. Returns (rows, pair_views, capable, agent_order) with pair
    halves already removed from rows and rows sorted into card order."""
    rows = latest_status(conn)
    capable = {x["name"] for x in conn.execute(
        "SELECT name FROM agents WHERE can_execute=1").fetchall()}
    _annotate_no_drill(conn, rows)
    _annotate_drills(conn, rows, viewer)   # before pairing: a pair card shares these row dicts
    _annotate_loss(conn, rows)
    _annotate_churn(rows)
    _annotate_runway(conn, rows)
    _annotate_places(conn, rows)
    pair_views, paired_keys = pairing(conn, rows)
    rows = [r for r in rows if (r["agent"], r["name"]) not in paired_keys]  # halves render as one pair card
    multi_agent = len({r.get("agent") for r in rows}) > 1
    rows.sort(key=lambda r: ((r.get("agent") or "~") if multi_agent else "", _group(r)[0], r["name"]))
    agents = agent_states(conn)
    tcount = {}
    for r in rows:
        k = r.get("agent") or "?"; tcount[k] = tcount.get(k, 0) + 1
    agent_order = sorted(agents, key=lambda a: (-tcount.get(a["name"], 0), a["name"]))
    return rows, pair_views, capable, agent_order

def _pane_container_id(pid):
    return "cards-" + _slug(pid)

def _card_id(agslug, name):
    """A card's stable element id: one per agent tab and target. Alert emails deep-link to it."""
    return f"cc-{agslug}-{_slug(name)}"

ATTN_SHOWN = 5   # rows in the "Needs attention" strip before the rest fold under "N more"

def _attention(rows, pair_views, agents):
    """Everything that is CRIT or WARN and not acknowledged, worst first: silent agents, then targets.
    Same rules as health(), so the strip and the header's counts agree: a replication pair is one entry,
    at its worst half. `cid` is the element to jump to."""
    out = []
    for a in agents:
        last = _ago(a["last_report_ts"]) if a.get("last_report_ts") else "never"
        out.append({"severity": a["severity"], "name": a["name"], "agent": "", "kind": 0,
                    "why": f"agent not reporting, last seen {last}", "cid": "ag-" + (_slug(a["name"]) or "agent")})
    def target(r, sev, title, name):
        ag = r.get("agent") or "?"
        out.append({"severity": sev, "name": title, "agent": ag, "kind": 1, "why": _reason(r),
                    "cid": _card_id(_slug(ag) or "agent", name)})
    for r in rows:
        if not r.get("acked"):
            target(r, r["severity"], _card_title(r, json.loads(r.get("detail_json") or "{}")), r["name"])
    for v in pair_views:
        halves = [v["r"], v["l"], *v.get("legs", [])]
        bad = next((h for h in halves if h["severity"] == v["severity"]), v["r"])
        target(bad, v["severity"], v["r"]["name"], v["r"]["name"])
    return sorted((i for i in out if i["severity"] in ("CRIT", "WARN")),
                  key=lambda i: (SEV_ORDER[i["severity"]], i["kind"], i["name"], i["agent"]))

def _attention_html(items, multi_agent=False):
    """Inside of the phone-width "Needs attention" strip; empty when nothing does."""
    if not items:
        return ""
    def row(i):
        ag = f' <small>{_esc(i["agent"])}</small>' if multi_agent and i["agent"] else ""
        why = f'<span class=atw>{_esc(i["why"])}</span>' if i["why"] else ""
        return (f'<a class="atrow {SEVCLS[i["severity"]]}" href="#{i["cid"]}" '
                f'onclick="jumpTo({_js(i["cid"])});return false"><span class=ats>{i["severity"]}</span>'
                f'<span class=atb><b>{_esc(i["name"])}</b>{ag}{why}</span></a>')
    more = items[ATTN_SHOWN:]
    rest = f'<details><summary>{len(more)} more</summary>{"".join(map(row, more))}</details>' if more else ""
    return f'<h3>Needs attention</h3>{"".join(map(row, items[:ATTN_SHOWN]))}{rest}'

def _tab_panes(subset, my_pairs, agslug, capable, viewer):
    """The ORDERED panes for one agent tab: a Replication pane (if any pairs) then type-grouped panes.
    Each pane = {pid, label, cards:[{cid, html}]}; every card carries a stable per-tab id so the live
    refresh can swap the whole server-rendered card (single source of truth) instead of hand-patching
    individual fields. A new card TYPE wired into _card / a new renderer is live automatically."""
    def _cid(name): return _card_id(agslug, name)
    panes = []
    if my_pairs:
        pv = sorted(my_pairs, key=lambda v: (SEV_ORDER.get(v["severity"], 9), v["r"]["name"]))
        cards = [{"cid": _cid(v["r"]["name"]),
                  "html": _pair_card(v, capable, viewer, cid=_cid(v["r"]["name"]))} for v in pv]
        panes.append({"pid": f"grp:{agslug}:replication", "label": "Replication", "cards": cards})
    cur, pane = None, None
    for r in sorted(subset, key=lambda r: (_group(r)[0], r["name"])):
        g = _group(r)[1]
        if g != cur:
            pane = {"pid": f"grp:{agslug}:{_slug(g)}", "label": g, "cards": []}
            panes.append(pane); cur = g
        cid = _cid(r["name"])
        html = _smart_card(r, cid=cid) if r["type"] == "smart" \
            else _card(r, (r.get("agent") in capable) and not viewer, viewer, cid=cid)
        pane["cards"].append({"cid": cid, "html": html})
    return panes

def _wrap_pane(p):
    """Render one pane dict (from _tab_panes) as the collapsible section HTML for the full page. The
    .cards container gets a stable id so the live refresh can insert a newly-appeared card into it."""
    inner = "".join(c["html"] for c in p["cards"])
    return (f'<section class="pane grp" data-pane="{_esc(p["pid"])}">'
            f'<button class="paneh" onclick="togglePane({_js(p["pid"])})">'
            f'<span class=pt>{_esc(p["label"])}</span><span class=pdot></span>'
            f'<span class=pchev>&#9662;</span></button>'
            f'<div class=pbody><div class="cards" id="{_pane_container_id(p["pid"])}">{inner}</div></div></section>')

@app.get("/api/v1/backup/cards")
def cards_fragment(request: Request):
    """Live-refresh source of truth: the SAME cards the page renders, as fully-populated HTML keyed by
    a stable per-tab id, grouped by tab -> pane. The client swaps each card's outerHTML in place (and
    inserts/removes on appearance/disappearance), so every field on every card type stays current with
    zero per-card JS. `attention` is the "Needs attention" strip, `loss` the
    panels under the summary tiles. Shape: {attention, loss, tabs:[{tab, panes:[{pid, container, cards:[{cid, html}]}]}]}."""
    viewer = getattr(request.state, "role", "admin") == "viewer"
    with db() as conn:
        rows, pair_views, capable, agent_order = _live_model(conn, viewer)
    out = []
    for a in agent_order:
        ag = a["name"]; agslug = _slug(ag) or "agent"
        subset = [r for r in rows if (r.get("agent") or "?") == ag]
        my_pairs = [v for v in pair_views
                    if v["r"].get("agent") == ag or v["l"].get("agent") == ag]
        panes = _tab_panes(subset, my_pairs, agslug, capable, viewer)
        out.append({"tab": agslug, "panes": [
            {"pid": p["pid"], "container": _pane_container_id(p["pid"]), "cards": p["cards"]}
            for p in panes]})
    return {"tabs": out, "attention": _attention_html(_attention(rows, pair_views, agent_order),
                                                      len(agent_order) > 1),
            "loss": _summary_html(rows, pair_views, len(agent_order) > 1)}

def _hidden_pane_html(retired):
    """The Hidden pane (retired targets, each restorable). ALWAYS returns the wrapper (starts `hidden`,
    filterHidden() reveals it per active tab), so the live refresh can swap it in place after a
    hide/unhide with no page reload."""
    items = "".join(
        f'<div class=hidrow data-hagent="{_esc(_slug(x["agent"]))}">'
        f'<span class=hidn>{_esc(x["name"])}'
        f'<span class=hida>{_esc(x["agent"])} &middot; {_esc(x["type"])}</span></span>'
        f'<button class=unhidebtn onclick="unhideTarget({int(x["id"])})">Unhide</button></div>'
        for x in retired)
    return ('<div class="pane hidpane" data-pane=hidden hidden>'
            '<button class=paneh onclick="togglePane(\'hidden\')"><span class=pt>Hidden</span>'
            '<span class=pchev>&#9662;</span></button>'
            f'<div class=pbody>{items}</div></div>')

@app.get("/api/v1/backup/hidden")
def hidden_pane(request: Request):
    """The Hidden pane HTML, for the live refresh to swap after a hide/unhide (no reload)."""
    viewer = getattr(request.state, "role", "admin") == "viewer"
    with db() as conn:
        retired = [] if viewer else _retired_rows(conn)
    return {"html": _hidden_pane_html(retired)}

@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    viewer = getattr(request.state, "role", "admin") == "viewer"
    with db() as conn:
        rows, pair_views, capable, agent_order = _live_model(conn, viewer)
        agents = agent_order
        overlaps = find_overlaps(conn)
        retired = [] if viewer else _retired_rows(conn)   # for the Hidden pane (admins can restore)
    h = health()
    if not rows:
        return _shell(
            '<div class=hero><div class=hero-top><h2>Cairn</h2>'
            '<span class="verd unk">&#9203; Waiting for first check-in</span></div>'
            '<p class=why style="margin-top:14px;max-width:60ch">No agent has reported yet. Once an '
            'agent enrolls (see AGENT.md) it reads this host\'s ZFS / borg / backupninja and fills in '
            'the dashboard within one poll interval - nothing is wrong, it is just starting up.</p></div>')

    pools = [r for r in rows if r["type"] == "zfs-local" and r.get("pool_cap_pct") is not None]
    if pools:
        bp = max(pools, key=lambda r: r["pool_cap_pct"])
        gpct, glabel = int(bp["pool_cap_pct"]), _esc(bp["name"])
    else:
        gpct, glabel = 0, "-"

    gaps = coverage_gap()["gaps"][:6]
    if gaps:
        gaps_html = "".join(
            f'<div class=gap><span class=d style="background:var(--{SEVCLS.get(x["severity"],"unk")})"></span>'
            f'<div><b>{_esc(x["name"])}</b><small>{_esc(x["gap"])}</small></div></div>' for x in gaps)
    else:
        gaps_html = ('<div class=gap><span class=d style="background:var(--ok)"></span>'
                     '<div><b>No gaps</b><small>everything snapshotted &amp; replicating</small></div></div>')

    heat_rows, heat_span = _heatmap(rows)   # rows already sorted into card order by _live_model

    # Per-agent TABS: each agent's liveness card doubles as a tab; its pane holds that agent's own
    # targets (grouped by type into collapsible sections) PLUS the replication pairs it participates in.
    # A two-sided pair (home source -> vault copy) shows in BOTH halves' tabs, so the vault tab is a
    # complete off-site view. The busiest agent (home) is the default tab.
    tabs_html, panes_html = "", ""
    for i, a in enumerate(agent_order):
        ag = a["name"]; agslug = _slug(ag) or "agent"; is_active = (i == 0)
        subset = [r for r in rows if (r.get("agent") or "?") == ag]
        my_pairs = [v for v in pair_views
                    if v["r"].get("agent") == ag or v["l"].get("agent") == ag]
        # SAME enumeration the /cards refresh endpoint uses (_tab_panes) - the single source of truth
        # for card HTML, so a live-swapped card is byte-identical to a freshly-loaded page's card.
        panes = _tab_panes(subset, my_pairs, agslug, capable, viewer)
        content = "".join(_wrap_pane(p) for p in panes) \
            or '<div class=why style="padding:12px 2px">No targets reported by this agent yet.</div>'
        tabs_html += _agent_card(a, viewer, tab=agslug, active=is_active)
        panes_html += f'<div class=agentpane data-agpane="{agslug}"{"" if is_active else " hidden"}>{content}</div>'
    agents_tabs_html = (f'<div class=agenttabs role=tablist>{tabs_html}</div>{panes_html}'
                        if tabs_html else
                        '<div class=why style="padding:12px 2px">No agents enrolled yet.</div>')

    # Hidden pane: targets an admin chose to stop monitoring, each restorable. Rendered once below
    # Activity (it is the lowest-priority thing on the board), but each row is tagged with its agent
    # so filterHidden() shows only the active tab's hidden targets - the pane follows the selected tab
    # and stays hidden entirely when that agent has nothing hidden. Flat rows, no count badge: it
    # should recede, not advertise itself. Starts with `hidden` so JS filters before it ever paints.
    hidden_html = _hidden_pane_html(retired)

    leg = ""
    for term, desc in LEGEND:
        sw = ('<span class=sw style="background:linear-gradient(90deg,var(--ok),var(--warn),var(--crit))"></span>'
              if term.startswith("OK") else "")
        leg += f"<div><dt>{sw}{term}</dt><dd>{desc}</dd></div>"

    # "Warming up" banner: if even the NEWEST status across the board is well past the slowest agent's
    # interval, the data is not current (Cairn just (re)started, or agents are behind) - say so instead
    # of letting a stale/report-only-looking board read as truth.
    now_ts = int(time.time())
    newest = max((r.get("ts") or 0) for r in rows)
    intervals = [a.get("report_interval") or 0 for a in agents if a.get("report_interval")]
    slowest = max(intervals) if intervals else 300
    warm_banner = ""
    if newest and (now_ts - newest) > max(slowest * 2, 180):
        mins = (now_ts - newest) // 60
        warm_banner = (
            '<div class=warmbanner>&#9203; <b>Warming up.</b> The newest agent check-in is '
            f'{mins} min old, so the board below may be incomplete and action buttons stay disabled '
            'until an execute-capable agent reports. If Cairn just started or restarted this clears '
            'within a poll interval; if it persists, check the Agents section for a stale agent.</div>')

    with db() as conn:
        # version drift has its own update pill on the Agents row; the banner is for configuration
        cfg_problems = [f for f in fleet_doctor(conn) if f["severity"] != "INFO" and f["kind"] != "version"]
    cfg_banner = ""
    if cfg_problems:
        n = len(cfg_problems)
        items = "".join(
            f'<li><b>{_esc(f["agent"] or "")}</b>{" / " + _esc(f["target"]) if f["target"] else ""}: '
            f'{_esc(f["problem"])}<div class=cfgfix>fix: {_esc(f["fix"])}</div></li>' for f in cfg_problems)
        cfg_banner = (
            f'<details class=cfgbanner><summary>&#9881; {n} configuration problem{"s" if n != 1 else ""} '
            'found across agents (click for each fix; run <code>phase1/doctor.py</code> on a host for its own checks)'
            f'</summary><ul>{items}</ul></details>')

    recon_banner = ""
    if overlaps and not viewer:   # reconciling is a mutating action; a viewer can't act on it
        n = len(overlaps)
        recon_banner = (
            '<div class=reconbanner>&#9878; '
            f'{n} target overlap{"s" if n != 1 else ""} to reconcile - a replication and a direct '
            'monitor point at the same dataset (e.g. an off-site copy that moved to a vault). '
            '<button class=reconbtn onclick="openReconcile()">Reconcile</button></div>')

    c = h["counts"]; ts = time.strftime("%Y-%m-%d %H:%M", time.localtime(h["ts"]))
    verdict = {"OK": "All healthy", "WARN": "Attention", "CRIT": "Critical",
               "UNKNOWN": "Unknown"}.get(h["severity"], h["severity"])
    vcls = SEVCLS.get(h["severity"], "unk")
    steel_hero, steel_tiles = _hero_steel(rows, h, gpct, glabel)
    attn_html = _attention_html(_attention(rows, pair_views, agent_order), len(agent_order) > 1)
    dry_html = "" if viewer else (
        '<label class=drysw data-tip="When on, every action runs a safe dry-run probe (native -n / read-only) instead of executing">'
        '<input type=checkbox id=drychk onchange="setDry(this.checked)"><span>Dry-run</span></label>')
    ro_badge = '<span class=robadge data-tip="read-only account - viewing only">read-only</span>' if viewer else ""
    return _shell(f"""
  <div class=topbar2><h2 class=applogo>Cairn</h2>
    <div class=seg role=tablist>
      <button data-h=steel onclick="setHero('steel')">Summary</button>
      <button data-h=heat onclick="setHero('heat')">14-day fleet</button></div>
    {ro_badge}{dry_html}
    {'' if viewer else '<a class=signout href=/way-back data-tip="a page to print: how to restore everything">way-back sheet</a> <a class=signout href=/log>log</a> <a class=signout href=/pair>pair phone</a>'}
    <a class=signout href=# onclick="lo.submit();return false">sign out</a></div>
  {warm_banner}{cfg_banner}{recon_banner}
  <div id=hero-steel class=herox>{steel_hero}</div>
  <nav id=attn aria-label="Needs attention">{attn_html}</nav>
  <div id=hero-heat class=herox><div class=hero>
    <div class=hero-top><span class="verd {vcls}" id=heatverd>{verdict}</span>
      <span class=tag id=heattag>{h['targets']} targets · {c.get('OK',0)} ok · {c.get('WARN',0)} warn · {c.get('CRIT',0)} crit · as of {ts}</span></div>
    <div class=heat><div class=heatspan>Last 14 days &nbsp;·&nbsp; {heat_span}</div>
      <table>{heat_rows}</table></div></div></div>
  <div id=hero-tiles class=herox>{steel_tiles}<div id=loss>{_summary_html(rows, pair_views, len(agent_order) > 1)}</div></div>
  <div class=split>
    <div class=rail>
      <div class=gauge-wrap><canvas id=gauge width=300 height=300></canvas>
        <div class=gauge-cap>Busiest pool<span>{glabel} · {gpct}% used</span></div></div>
      <div class=railsec><h3>Coverage gaps</h3><div id=gapsbody>{gaps_html}</div></div>
    </div>
    <div class=main>{agents_tabs_html}
      <div class="pane actpane" data-pane=acts>
        <button class=paneh onclick="togglePane('acts')"><span class=pt>Activity</span><span class=pcount id=actcount></span><span class=pdot></span><span class=pchev>&#9662;</span></button>
        <div class=pbody><div id=actlog><span class=amsg>idle - actions stream here.</span></div></div></div>
      {hidden_html}</div>
    <div class=legend><h3>Metric key</h3><dl class=lg>{leg}</dl></div>
  </div>
  <div id=reconmodal class=modalwrap hidden onclick="if(event.target===this)closeReconcile()">
    <div class=modalbox>
      <div class=modalhd>Reconcile target overlaps<button class=modalx onclick="closeReconcile()">&times;</button></div>
      <div id=reconbody class=modalbody></div>
    </div></div>
  <div id=recmodal class=modalwrap hidden onclick="if(event.target===this)closeRec()">
    <div class=modalbox>
      <div class=modalhd><span id=rectitle>Recovery</span>
        <span class=rechdbtns><button class=recrefresh id=recrefresh onclick="recRefresh()" data-tip="re-run the scan (bypass cache)" hidden>Refresh</button>
        <button class=modalx onclick="closeRec()">&times;</button></span></div>
      <div id=recbody class=modalbody></div>
    </div></div>
  <script>var GP={{pct:{gpct}}};</script>""")
