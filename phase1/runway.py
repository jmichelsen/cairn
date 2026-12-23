"""Runway: how many days until a pool is full, if it keeps filling the way it has.

A straight line through the pool's used percentage, which agents already report and the server keeps for 90
days. Pure functions over (day number, average percent that day), oldest first; api.py reads the days and puts
the answer in words. A guess, so it never changes a severity: the capacity thresholds do that.
"""
KEEP_DAYS = 90            # how far back the line looks (the server keeps no more)
MIN_SPAN = 14             # days the history must cover before a date is given ...
MIN_DAYS = 10             # ... and days in it with a reading
DROP = 10                 # used % falling this much between readings: a clean-up or bigger disks, start over
MIN_RISE = 2              # percent; ZFS reports whole percents, so a smaller move is mostly rounding


def since_last_drop(days):
    """The readings since space was last freed or added in bulk. The old ones say nothing about now."""
    start = 0
    for i in range(1, len(days)):
        # two readings back: a day is an average, so a drop at noon is spread over two of them
        if days[i][1] < days[i - 1][1] and max(p for _, p in days[max(0, i - 2):i]) - days[i][1] >= DROP:
            start = i
    return days[start:]


def slope(days):
    """Percent per day: the least-squares line."""
    n = len(days)
    mx, my = sum(d for d, _ in days) / n, sum(p for _, p in days) / n
    return sum((d - mx) * (p - my) for d, p in days) / sum((d - mx) ** 2 for d, _ in days)


def check(days):
    """{state, days_left, first, last, span, restarted}, or None without a reading. state: full, short (too
    little history to say), shrinking, steady, or growing, the only one with `days_left` (from the last day)."""
    if not days:
        return None
    use = since_last_drop(days)
    span = use[-1][0] - use[0][0]
    out = {"state": "short", "days_left": None, "first": use[0][1], "last": use[-1][1], "span": span,
           "restarted": len(use) < len(days)}
    if out["last"] >= 99.5:
        return dict(out, state="full")
    if span < MIN_SPAN or len(use) < MIN_DAYS:
        return out
    per_day = slope(use)
    if abs(per_day * span) < MIN_RISE:
        return dict(out, state="steady")
    if per_day < 0:
        return dict(out, state="shrinking")
    return dict(out, state="growing", days_left=(100 - out["last"]) / per_day)
