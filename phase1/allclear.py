"""The weekly all-clear: one short message that says every backup is fine, or says why it can't say so.

Cairn is silent when all is well, and silence looks the same as an alerter that died. This comes once a week
either way, so a week without it means something. "All clear" is a strong claim, so everything has to back it:
every agent checked in on time, every target it watches has a fresh report, and none of them is WARN, CRIT or
UNKNOWN (acknowledged or not). Anything missing, stale or dated in the future holds it back.

Pure functions over what api.py reads from the database; api.py decides when, and sends.
"""
DAY = 86400
DAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
BACKUPS = ("zfs-repl", "borg-repo", "restic", "rclone", "backupninja-handler", "removable")
BEHIND_S = 7 * DAY        # an off-site copy this far behind its source missed the whole week
CLOCK_S = 300             # a time further ahead than this is not believed
SHOWN = 8                 # reasons listed before "and N more"


def parse_day(raw):
    """CAIRN_ALL_CLEAR: off (None), on (Sunday) or a weekday, as tm_wday. ValueError for anything else, so a
    typo can be told apart from off."""
    v = str(raw or "").strip().lower()
    if v in ("", "off", "0", "no", "none", "false"):
        return None
    if v in ("on", "1", "yes", "true"):
        return 6
    for i, d in enumerate(DAYS):
        if v in (d, d[:3]):
            return i
    raise ValueError(raw)


def due(t, day, hour, last_sent):
    """Is it time? `t` is a local struct_time, `last_sent` the YYYY-MM-DD it last went out."""
    return day is not None and t.tm_wday == day and t.tm_hour >= hour \
        and last_sent != "%04d-%02d-%02d" % t[:3]


def _count(n, noun):
    return f"{n} {noun}" + ("" if n == 1 else "s")


def _names(v):
    v = sorted(v)
    return ", ".join(v[:4]) + (f" and {len(v) - 4} more" if len(v) > 4 else "")


def problems(now, agents, targets, pair_views, paired, copies, gone, unusual, words):
    """Every reason not to say all clear, as short lines, most serious first.

    agents: agent_states(). targets: every enabled target with its latest report merged in (`ts` and
    `severity` None when there is none) and `why`. pair_views / paired: pairing(). copies: _dataset_copies().
    gone: targets an agent stopped reporting this week. unusual: lines from the quiet-change alarm.
    words: seconds -> "9 hours"."""
    out = []                                  # (rank, line)
    known = {a["name"]: a for a in agents}
    silent = set()
    if not agents:
        out.append((0, "no agent has ever reported"))
    for a in agents:
        last, name = a["last_report_ts"], a["name"]
        if not last:
            out.append((0, f"{name}: the agent has never reported"))
        elif last > now + CLOCK_S:
            out.append((0, f"{name}: the agent's last report is dated in the future"))
        elif a["severity"] != "OK":
            out.append((0, f"{name}: the agent has not reported for {words(now - last)}"))
        else:
            continue
        silent.add(name)                      # said once, not once per target
    for a in agents:
        if a["name"] not in silent and not a.get("has_targets", True):
            out.append((0, f"{a['name']}: the agent checks in but reports nothing"))
    if not any(_is_backup(t) for t in targets):
        out.append((0, "Cairn knows of no backup to check"))

    stale = set()
    for t in targets:
        k = (t["agent"], t["name"])
        if t["agent"] in silent:
            continue
        # the agent is alive, yet this target may be missing from what it sends
        limit = known[t["agent"]]["stale_after"] if t["agent"] in known else 600
        if not t["ts"]:
            line = "no report yet"
        elif t["ts"] > now + CLOCK_S:
            line = "its last report is dated in the future"
        elif now - t["ts"] >= limit:
            line = f"no report for {words(now - t['ts'])}"
        else:
            continue
        stale.add(k); out.append((1, f"{t['name']}: {line}"))
    for t in gone:
        if t["agent"] not in silent:
            out.append((1, f"{t['name']}: no longer reported, last seen {words(max(0, now - t['ts']))} ago"))

    rank = {"CRIT": 2, "WARN": 3}
    told = set()
    def bad(t, sev, name):
        if (t["agent"], t["name"]) in stale or not t["ts"]:
            return
        note = ", acknowledged" if t.get("acked") else ""
        out.append((rank.get(sev, 4), f"{name}: {sev}{note}" + (f", {t['why']}" if t.get("why") else "")))
    for t in targets:
        if (t["agent"], t["name"]) not in paired and t["severity"] != "OK":
            bad(t, t["severity"], t["name"])
    for v in pair_views:                      # one line per pair, at its worst part, as on the dashboard
        if v["severity"] != "OK":
            told.add((v["r"]["agent"], v["r"]["name"]))
            half = next((h for h in (v["r"], v["l"], *v.get("legs", [])) if h["severity"] == v["severity"]), v["r"])
            bad(half, v["severity"], v["r"]["name"])

    # The receiving side can be OK without judging age (sanoid told not to monitor it), so look here.
    for g in copies.values():
        for c in g["copies"]:
            r = c["row"]
            if c["kind"] != "held" or (r["agent"], r["name"]) in told or r["agent"] in silent \
                    or c["far"]["agent"] in silent:
                continue
            # A source that rarely changes has an equally old copy, but only an agent that judged the source
            # itself (a declared pair, OK) can say so. Otherwise the copy's own age has to do.
            src = r.get("snap_age_src_s")
            src = 0 if src is None or r["severity"] != "OK" else src + max(0, now - r["ts"])
            if c["age"] is None:
                out.append((2, f"{r['name']}: no snapshot seen in the copy at {c['where']}"))
            elif c["age"] - src > BEHIND_S:
                out.append((2, f"{r['name']}: the copy at {c['where']} is {words(c['age'])} old"))
    out += [(3, u) for u in unusual]
    return [line for _, line in sorted(out, key=lambda x: x[0])]


def _is_backup(t):
    """Counts as a backup: a job or copy, but not a drive that was never synced."""
    return t["type"] in BACKUPS and not (t["type"] == "removable" and not t.get("last_run_ts"))


def facts(now, targets, copies, hidden, words):
    """What an all-clear says beyond "OK": the ages behind it, and what it does not cover."""
    oldest = max(0, now - min(t["ts"] for t in targets))
    out = [f"Every report is fresh; the oldest came {words(oldest)} ago."]
    off = {}                                  # dataset or job -> age of its newest off-site copy
    def seen(key, name, age):
        if key not in off or age < off[key][0]:
            off[key] = (age, name)
    for (ag, src), g in copies.items():
        for c in g["copies"]:
            if c["age"] is not None and (c["kind"] == "held" or
                                         (c["kind"] == "replica" and c["row"].get("location") == "offsite")):
                seen((ag, src), c["row"]["name"], c["age"])
    undated = []
    for t in targets:
        if t["type"] in ("zfs-repl", "removable") or not _is_backup(t):
            continue
        if not t.get("last_run_ts"):
            undated.append(t["name"])
        elif t.get("location") == "offsite":
            seen((t["agent"], t["name"], "job"), t["name"], max(0, now - t["last_run_ts"]))
    # The oldest, not the newest: one fresh copy must not speak for the others.
    if len(off) == 1:
        age, name = next(iter(off.values()))
        out.append(f"The off-site copy ({name}) is {words(age)} old.")
    elif off:
        age, name = max(off.values())
        out.append(f"Of {len(off)} off-site copies, the oldest is {words(age)} old ({name}).")
    else:
        out.append("Cairn knows of no off-site copy with a date.")
    for t in sorted((t for t in targets if t["type"] == "removable"), key=lambda t: t["name"]):
        last = t.get("last_run_ts")
        out.append(f"Drive {t['name']}: " + (f"last synced {words(max(0, now - last))} ago." if last
                                            else "never synced, so not counted."))
    if undated:
        out.append(f"OK, but Cairn can't tell when they last ran: {_names(undated)}.")
    if hidden:
        out.append(f"Hidden, so not checked: {_names(hidden)}.")
    return out


def message(now, day, targets, probs, copies, hidden, words):
    """(title, body) of this week's message."""
    foot = f"\n\nThis comes every {DAYS[day].capitalize()}. If it ever doesn't, check that Cairn can still reach you."
    if probs:
        more = f"\n- and {len(probs) - SHOWN} more" if len(probs) > SHOWN else ""
        return (f"Not all clear: {_count(len(probs), 'thing')} to look at",
                "Cairn can't say that every backup is fine this week:\n"
                + "\n".join(f"- {p}" for p in probs[:SHOWN]) + more + foot)
    n = sum(1 for t in targets if _is_backup(t)); rest = len(targets) - n
    head = (f"All {n} backups are OK" if n > 1 else "The one backup is OK") \
        + (f", and so {'are' if rest > 1 else 'is'} {_count(rest, 'other check')}." if rest else ".")
    return f"All clear: {_count(n, 'backup')} OK", "\n".join([head, *facts(now, targets, copies, hidden, words)]) + foot
