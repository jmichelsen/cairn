"""The way-back sheet: one printable page that says how to get the data back.

It is for the day the person who runs this cannot: every dataset, where each copy lives, how old it is and the
commands that bring it back. Pure functions over what api.py reads from the database; nothing here touches ZFS.

Two rules. A command never writes over anything: each one restores to a new place next to the original. And no
key or password is printed: `_t` is the only way text gets onto the page, and it blanks them. What Cairn can't
know (who to call, where a key is kept) is a line to fill in with a pen, so it can't leak from here either.
"""
import html
import re
import shlex
import time

DAY = 86400
q = shlex.quote


def redact(s):
    """Blank a password inside an address (rest:https://me:pw@host/) or an rclone option (pass=...). Rather
    one character too many than one too few."""
    s = re.sub(r"://([^/@\s:]*):\S*@", r"://\1:PASSWORD@", str(s))
    return re.sub(r"(?i)\b(\w*(?:pass|secret|token|key)\w*)=((?:\"[^\"]*\")+|(?:'[^']*')+|[^,:\s]+)", r"\1=PASSWORD", s)


def _t(s):
    """Text for the page: passwords blanked, HTML escaped."""
    return html.escape(redact("" if s is None else s), quote=True)


# ---------- commands ----------
def restored(source):
    """The new dataset a copy is restored to, on the source's pool. A pool's own root gets a child."""
    return f"{source}-restored" if "/" in source else f"{source}/restored"


def _send(copy, enc):
    newest = f'"$(zfs list -H -d 1 -t snapshot -o name -s creation {q(copy)} | tail -1)"'
    return f"zfs send {'-w ' if enc else ''}-v {newest}"


def replica_commands(source, copy, enc, host=None):
    """Bring a ZFS copy back from its newest snapshot, from this machine or from `host` over ssh. An encrypted
    one travels as it is (-w) and is opened after it has arrived."""
    new = q(restored(source))
    send = f"ssh {q(host)} {q(_send(copy, enc))}" if host else f"sudo {_send(copy, enc)}"
    out = [f"{send} | sudo zfs receive {'-u ' if enc else ''}{new}"]
    if enc:
        out.append(f"sudo zfs load-key -L prompt {new} && sudo zfs mount {new}")
    return out


def allow_command(pool):
    """Lets whoever is logged in read copies out of a pool without root, which ssh in a pipe needs."""
    return f'sudo zfs allow -u "$USER" send {q(pool)}'


def drive_commands(source, folder):
    new = q(restored(source))
    return [f'sudo zfs create -p {new} && sudo rsync -aHX --info=progress2 {q(folder.rstrip("/") + "/")} '
            f'"$(zfs get -H -o value mountpoint {new})/"']


def repo_commands(kind, name, repo):
    """The newest archive of a borg, restic or rclone backup, into a new folder in the home directory."""
    into = "~/restored/" + (re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-.") or "backup")
    if kind == "borg-repo":
        return [f"mkdir -p {into} && cd {into} && sudo borg extract --list "
                f'{q(repo)}::"$(sudo borg list --last 1 --short {q(repo)})"']
    if kind == "restic":
        return [f"restic -r {q(repo)} restore latest --target {into}"]
    return [f"rclone copy -P {q(repo)} {into}"]


# ---------- words ----------
def when(ts):
    return time.strftime("%d %b %Y, %H:%M", time.localtime(ts)).lstrip("0") if ts else "date not known"


def ago(s):
    n, unit = ((max(1, s // 60), "minute") if s < 5400 else (s // 3600, "hour") if s < 2 * DAY else (s // DAY, "day"))
    return f"{n} {unit}{'s' if n != 1 else ''}"


def size(n):
    if not isinstance(n, (int, float)) or n <= 0:
        return ""
    for unit, by in (("TB", 1e12), ("GB", 1e9), ("MB", 1e6)):
        if n >= by:
            return f"{n / by:.1f} {unit}" if n < 10 * by else f"{n / by:.0f} {unit}"
    return "under 1 MB"


# ---------- the page ----------
CSS = """
*{box-sizing:border-box}
body{margin:0 auto;max-width:900px;padding:20px;background:#fff;color:#111;font:14px/1.45 system-ui,sans-serif;
  overflow-wrap:anywhere}
h1{font-size:24px;margin:0} h2{font-size:16px;margin:20px 0 6px;border-bottom:2px solid #111;padding-bottom:2px}
h3{font-size:15px;margin:0} p{margin:6px 0} ol{margin:6px 0;padding-left:22px}
.bar{display:flex;gap:12px;align-items:center;margin-bottom:16px}
.bar a,.bar button{font:inherit;min-height:44px;padding:0 16px;border:1px solid #111;border-radius:6px;background:#fff;
  color:#111;text-decoration:none;display:inline-flex;align-items:center;cursor:pointer}
.bar button{background:#111;color:#fff}
.sub{color:#444} .bad{font-weight:700}
.set{border-top:1px solid #999;padding:8px 0;break-inside:avoid} h2+.set{border-top:0}
.copy{margin:6px 0 0 14px;break-inside:avoid}
code{display:block;font:12.5px/1.4 ui-monospace,"DejaVu Sans Mono",monospace;background:#f2f2f2;border-left:3px solid #111;
  padding:3px 8px 3px 20px;text-indent:-12px;margin:3px 0;white-space:pre-wrap;overflow-wrap:anywhere}
code span{white-space:nowrap}
p code,li code,.in{display:inline;background:none;border:0;padding:0;text-indent:0;margin:0}
.row{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:0 14px;break-inside:avoid;padding-top:8px}
.pen{border-bottom:1px solid #111;min-height:22px;color:#555;font-size:12px}
@media (max-width:600px){.row{grid-template-columns:1fr} .copy{margin-left:0}}
@media print{
  @page{margin:11mm}
  body{max-width:none;padding:0;font-size:9pt;line-height:1.3} .bar{display:none}
  h1{font-size:15pt} h2{font-size:11pt;margin:9px 0 3px;break-after:avoid} h3{font-size:10pt} p,ol{margin:3px 0}
  .set{padding:4px 0} .copy{margin-top:3px} .row{padding-top:3px} .pen{font-size:7.5pt;min-height:17px}
  code{font-size:7.5pt;line-height:1.25;padding:1px 6px 1px 16px;margin:2px 0;background:none;border-left-width:2px}
  p code,li code,.in{font-size:8pt}
}
"""


def _pen(what, ask):
    return f'<div class=row><div>{what}</div><div class=pen>{_t(ask)}</div></div>'


def _whole(cmd):
    """The command as HTML, with lines that break at spaces only: a browser also breaks after a hyphen, and
    "--last" typed from two lines is wrong. A word too long for a phone's line may still break."""
    return " ".join(f"<span>{w}</span>" if "-" in w and len(html.unescape(w)) <= 38 else w for w in _t(cmd).split(" "))


def _codes(cmds):
    return "".join(f"<code>{_whole(c)}</code>" for c in cmds)


def _copy(c, now):
    """One copy: where it is, how old, whether it was ever read back, and the commands."""
    age = c.get("age")
    old = f"last updated {when(now - age)} ({ago(age)} before this was printed)" if age is not None \
        else "<b>age not known</b>: look at it before you count on it"
    notes = []
    if c.get("failed"):
        notes.append("<span class=bad>It FAILED its restore test: use it only if nothing else is left.</span>")
    elif c.get("proven_ts"):
        notes.append(f"Restore tested {when(c['proven_ts'])}.")
    if c.get("same_pool"):
        notes.append("On the same disks as the original: gone if those are gone.")
    if c.get("partial"):
        notes.append("Not complete, left out: " + ", ".join(_t(p) for p in c["partial"]) + ".")
    if c.get("how"):
        notes.append(_t(c["how"]))
    return (f'<div class=copy><b>{_t(c["where"])}</b>, {old}.{" ".join([""] + notes)}{_codes(c["commands"])}</div>')


def page(m):
    """The sheet as a whole HTML document. m: see api._way_back_model."""
    now = m["now"]; many = len(m["machines"]) > 1
    bar = '<div class=bar><button onclick="print()">Print</button><a href="/">Back to Cairn</a></div>'
    head = (f"<h1>The way back</h1><p class=sub>How to restore the data that Cairn watches. Printed {when(now)}. "
            "The dates below are from that day, so print a new one now and then, and after every change.</p>")
    if not m["machines"]:
        body = "<p>No machine has reported to Cairn yet, so there is nothing to print.</p>"
        return _doc(bar + head + body, now)
    steps = """<h2>Read this first</h2><ol>
<li>Nothing is urgent. Don't erase, format or &quot;repair&quot; any disk. If you are unsure, call someone from the list.</li>
<li>For a deleted file, look in the snapshots on the machine itself first: the hidden folder
 <code>.zfs/snapshot</code> at the top of the dataset's folder has one folder per date.</li>
<li>Otherwise pick a copy below; the best one is listed first. The commands go in a terminal on the machine named
 with the dataset. Run <code>sudo -v</code> before each one. A command that runs over two lines is still one command.</li>
<li>Nothing gets overwritten. Everything lands in a new place, with a name ending in <i>restored</i>. If a command
 says it already exists, somebody ran it before.</li>
<li>If the disks are gone, set up a pool on new ones and put its name in place of the old one (the part before the
 first / in the name ending in <i>restored</i>).</li></ol>"""
    call = "<h2>Who to call</h2>" + "".join(_pen("Name and phone", "") for _ in range(2))
    mach = ""
    for a in m["machines"]:
        host = f" (its name on the network: {_t(a['host'])})" if a.get("host") and a["host"] != a["name"] else ""
        seen = f"last heard from {when(a['seen'])}" if a.get("seen") else "never heard from"
        mach += _pen(f"<b>{_t(a['name'])}</b>{host}, {seen}", "address, where it stands, who can log in:")
        if a.get("send_pools"):
            mach += ("<div class=copy>Before copying from it, log in there once and run:"
                     + _codes(allow_command(p) for p in a["send_pools"]) + "</div>")
    keys = ""
    if m["keys"]:
        keys = ("<h2>Keys and passwords</h2><p>None are on this sheet, on purpose. Write down where each is kept, not "
                "what it is.</p>" + "".join(_pen(_t(k), "kept at:") for k in m["keys"]))
        if m["zfs_keys"]:
            keys += ("<p>If a dataset's key is a file, put <code>-L file:///path/to/the/file</code> in place of "
                     "<code>-L prompt</code>.</p>")
    sets = ""
    for s in m["datasets"]:
        about = ", ".join(x for x in (f"on {_t(s['agent'])}" if many and s["agent"] else "", size(s.get("size")),
                                      "irreplaceable" if s.get("tier") == "A" else "",
                                      "encrypted" if s.get("enc") else "") if x)
        title = _t(s["name"]) + (f' <span class=sub>({_t(s["source"])})</span>' if s["source"] != s["name"] else "")
        sets += (f"<div class=set><h3>{title}</h3>" + (f"<div class=sub>{about}</div>" if about else "")
                 + "".join(_copy(c, now) for c in s["copies"]) + "</div>")
    if sets:
        sets = "<h2>The datasets</h2>" + sets
    repos = "".join(f"<div class=set><h3>{_t(r['name'])}</h3>"
                    + (f"<div class=sub>on {_t(r['agent'])}</div>" if many and r["agent"] else "")
                    + "".join(_copy(c, now) for c in r["copies"]) + "</div>" for r in m["repos"])
    if repos:
        repos = "<h2>Other backups</h2>" + repos
    rest = ""
    if m["bare"]:
        rest += ("<p><b>No copy anywhere else that Cairn knows of.</b> Only the snapshots on the same disks: "
                 + "; ".join(_t(b["source"]) + (f" on {_t(b['agent'])}" if many and b["agent"] else "")
                             + (f" (see {_t(b['see'])}, which may hold it)" if b.get("see") else "")
                             for b in m["bare"]) + ".</p>")
    if m["jobs"]:
        rest += ("<p><b>Backup jobs that also run.</b> Cairn sees that they run, not how to restore from them: "
                 + ", ".join(_t(j) for j in m["jobs"]) + ".</p>")
    if m["hidden"]:
        rest += ("<p><b>Hidden in Cairn, so not on this sheet:</b> " + ", ".join(_t(h) for h in m["hidden"]) + ".</p>")
    if rest:
        rest = "<h2>What this sheet can't bring back</h2>" + rest
    return _doc(bar + head + steps + call + "<h2>The machines</h2>" + mach + keys + sets + repos + rest, now)


def _doc(body, now):
    return ("<!doctype html><html lang=en><head><meta charset=utf-8>"
            '<meta name=viewport content="width=device-width,initial-scale=1">'
            "<link rel=icon href=/favicon.svg type=image/svg+xml>"
            f"<title>Cairn way-back sheet {time.strftime('%Y-%m-%d', time.localtime(now))}</title>"
            f"<style>{CSS}</style></head><body>{body}</body></html>")
