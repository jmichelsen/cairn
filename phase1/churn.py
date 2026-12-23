"""Quiet-change alarm: is a dataset changing far more, or far less, than it usually does?

Ransomware, a bad script or a mass delete looks healthy to every other check: snapshots are fresh and
replication carries the damage off-site on schedule. What gives it away is the amount of change. This judges
that from two numbers agents already report for each ZFS dataset, `used` (what it takes on disk, snapshots
included) and `logicalreferenced` (the live data):

  written   every rise in `used` over a day, added up. Data that a snapshot still holds is not freed when it
            is rewritten, so rewriting files in place raises it too. Pruning snapshots only lowers it.
  removed   how much less live data there is than a day earlier.

A day is compared with the same dataset's own previous 28 days. Pure functions over (ts, used, live) samples,
oldest first; api.py reads the samples and sends the alert.
"""
from bisect import bisect_right

HOUR, DAY = 3600, 86400
BASE_DAYS = 28            # the days "usual" is taken from
MIN_DAYS = 7              # fewer measured days than this and nothing is judged
HOLD_DAYS = 3             # a finding stays up this long, so a one-day event isn't gone by the next look
EDGE_S = 3 * HOUR         # a day counts only if there is a sample this close to both of its ends
FLOOR = 100_000_000       # changes smaller than this are never unusual
SHARE = 0.20              # a finding involves at least this share of the dataset ...
BIG, BIG_SHARE = 10_000_000_000, 0.05   # ... or, when it is this big, this share
MEDIAN_X, BUSY_X = 10, 3  # and is this many times the median day, and this many times a busy day


def clean(rows):
    """Samples with a usable `used`; `live` may be None. Agents send these, so the types are checked."""
    num = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0
    return [(ts, used, live if num(live) else None) for ts, used, live in rows if num(used)]


class History:
    def __init__(self, samples):
        self.s = samples
        self.ts = [x[0] for x in samples]
        self.rise = [0]                      # running total of every rise in `used`
        for a, b in zip(samples, samples[1:]):
            self.rise.append(self.rise[-1] + max(0, b[1] - a[1]))

    def day(self, end, strict=True):
        """The day up to `end`: {written, removed, size, span}, or None when the samples don't cover it.
        Not strict: the day may start with an outage. `span` is then the days its change is spread over."""
        i, j = bisect_right(self.ts, end - DAY) - 1, bisect_right(self.ts, end) - 1
        if i < 0 or j <= i or end - self.ts[j] > EDGE_S or (strict and end - DAY - self.ts[i] > EDGE_S):
            return None
        a, b = self.s[i], self.s[j]
        both = a[2] is not None and b[2] is not None
        return {"written": self.rise[j] - self.rise[i], "removed": max(0, a[2] - b[2]) if both else 0,
                "size": min(a[1], a[2]) if a[2] else a[1], "live": a[2] or 0,
                "span": max(1.0, (b[0] - a[0]) / DAY)}

    def usual(self, end):
        """The measured days before the one up to `end`."""
        return [d for d in (self.day(end - k * DAY) for k in range(1, BASE_DAYS + 1)) if d]


def _median(v):
    v = sorted(v)
    return (v[(len(v) - 1) // 2] + v[len(v) // 2]) / 2


def _limit(v, span):
    """Above this is far more than usual. A busy day is the second-highest one, so a weekly job counts as
    usual while one earlier incident does not."""
    return span * max(MEDIAN_X * _median(v), BUSY_X * sorted(v)[-2])


def judge(h, end, latest=False):
    """What is unusual about the day up to `end`: a finding, or None. `latest` also looks for a dataset
    that has gone quiet, which is only news while it lasts."""
    d = h.day(end, strict=False)
    base = h.usual(end) if d else []
    if len(base) < MIN_DAYS:
        return None
    written, removed = [b["written"] for b in base], [b["removed"] for b in base]
    def found(kind, amount, usual):
        return {"kind": kind, "amount": amount, "usual": int(usual), "size": d["size"], "ts": end,
                "share": amount / d["live"] if kind == "removed" else None, "days": round(d["span"], 1)}
    if d["removed"] >= max(FLOOR, SHARE * d["live"]) and d["removed"] > _limit(removed, d["span"]):
        return found("removed", d["removed"], _median(removed))
    big = min(SHARE * d["size"], max(BIG, BIG_SHARE * d["size"]))
    if d["written"] >= max(FLOOR, big) and d["written"] > _limit(written, d["span"]):
        return found("written", d["written"], _median(written))
    # Two silent days, after a stretch without one: a weekly day off, or a weekend, is usual.
    before = h.day(end - DAY, strict=False) if latest else None
    busy = [b["written"] for b in h.usual(end - DAY)] if before else []
    if len(busy) >= MIN_DAYS and min(busy) >= FLOOR:
        both = d["written"] + before["written"]
        if both < 0.01 * _median(busy):
            return dict(found("quiet", both, _median(busy)), days=round(before["span"] + d["span"], 1))
    return None


def check(samples):
    """The finding to show for a dataset now, or None: the largest of the last HOLD_DAYS, looked at every
    six hours. Deletions come before writes. "Quiet" is judged on the latest day only."""
    if not samples:
        return None
    h = History(samples)
    end = samples[-1][0]
    step = 6 * HOUR
    ends = [e for e in range(end - end % step, end - HOLD_DAYS * DAY, -step) if e < end]
    out = [f for f in [judge(h, end, latest=True)] + [judge(h, e) for e in ends] if f]
    return max(out, key=lambda f: (("quiet", "written", "removed").index(f["kind"]), f["amount"]), default=None)


def measured_days(samples):
    """How many of the last 28 days there is enough history for (MIN_DAYS are needed)."""
    return len(History(samples).usual(samples[-1][0])) if samples else 0
