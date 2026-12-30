"""LogLens engine - the whole "brain" in one file. Read it top to bottom:

   1. parse_line  : one text line  -> a dict            (Step 1: Parser)
   2. Detector    : one dict       -> attack labels      (Step 2: Detection)
   3. analyze     : a whole file   -> a report           (Step 3: Summary)

The file is read ONE LINE AT A TIME, so a 1 GB log needs no more memory than a tiny one.
"""
import json
import re
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from urllib.parse import unquote

MAX_LINE = 8192  # longer lines are set aside ("quarantined") instead of processed

# ---------------------------------------------------------------- 1. PARSER
# Matches Common AND Combined log format (the part after the size is optional).
# Groups: ip, time, method, target, status, bytes, user_agent
LINE = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]+) (\S+)(?: [^"\s]+)?" (\d{3}) (\d+|-)'
    r'(?: "[^"]*" "([^"]*)")?\s*$'
)


def parse_line(line):
    """Return a dict {ip,time,method,target,status,bytes,user_agent}, or None if malformed."""
    m = LINE.match(line)
    if not m:
        return None
    ip, when, method, target, status, size, agent = m.groups()
    try:
        ip_address(ip)  # must be a real IP
        when = datetime.strptime(when, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
    except ValueError:
        return None
    return {"ip": ip, "time": when, "method": method, "target": target,
            "status": int(status), "bytes": 0 if size == "-" else int(size),
            "user_agent": agent}  # agent is None for Common format (it has none)


def read_lines(f):
    """Yield (line_number, text). An over-long line yields (number, None)."""
    n = 0
    while True:
        text = f.readline(MAX_LINE + 1)  # never reads more than MAX_LINE chars
        if not text:
            return
        n += 1
        if len(text) > MAX_LINE and not text.endswith("\n"):
            while True:  # throw away the rest of the giant line
                rest = f.readline(MAX_LINE)
                if not rest or rest.endswith("\n"):
                    break
            yield n, None
        else:
            yield n, text.rstrip("\r\n")


# -------------------------------------------------------------- 2. DETECTION
def load_signatures(path):
    """signatures.json -> list of (name, compiled regex, severity)."""
    out = []
    for s in json.load(open(path, encoding="utf-8")):
        if s["severity"] not in ("low", "medium", "high"):
            raise ValueError("bad severity in " + s["id"])
        out.append((s["id"], re.compile(s["pattern"]), s["severity"]))
    return out


class Detector:
    def __init__(self, signatures, threshold=3, window=60):
        self.signatures = signatures
        self.threshold, self.window = threshold, window  # 3 failed logins in 60 s
        self.recent_401 = defaultdict(deque)             # ip -> times of recent 401s

    def check(self, rec):
        """Return a list like [{"type": "sqli", "severity": "high"}] (empty = clean)."""
        found = []
        text = unquote(rec["target"])  # URL-decode ONCE: %27 -> '
        for name, regex, severity in self.signatures:
            if regex.search(text):
                found.append({"type": name, "severity": severity})
        if rec["status"] == 401:  # brute force: too many 401s from one IP, too fast
            now = rec["time"].timestamp()
            times = self.recent_401[rec["ip"]]
            times.append(now)
            while now - times[0] > self.window:  # forget 401s older than the window
                times.popleft()
            if len(times) >= self.threshold:
                found.append({"type": "brute_force", "severity": "medium"})
        return found


# ---------------------------------------------------------------- 3. SUMMARY
def analyze(path, signatures, geo, threshold=3, window=60, progress=None, max_seconds=600):
    """Stream the file once and return the report dict. geo = {ip: country}."""
    detector = Detector(signatures, threshold, window)
    deadline = time.monotonic() + max_seconds
    lines = bad = 0
    by_type, per_hour = Counter(), Counter()
    per_ip = defaultdict(Counter)       # ip -> Counter of attack types
    examples, quarantine = [], []       # small samples only (keeps memory low)
    first = last = None

    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        for n, text in read_lines(f):
            if text is not None and not text.strip():
                continue                # skip blank lines
            lines += 1
            rec = parse_line(text) if text is not None else None
            if rec is None:             # malformed: count it, keep a sample, move on
                bad += 1
                if len(quarantine) < 20:
                    quarantine.append({"line": n, "text": (text or "<line too long>")[:200]})
            else:
                t = rec["time"]
                first, last = min(first or t, t), max(last or t, t)
                for d in detector.check(rec):
                    by_type[d["type"]] += 1
                    per_ip[rec["ip"]][d["type"]] += 1
                    per_hour[t.replace(minute=0, second=0, microsecond=0)] += 1
                    if len(examples) < 1000:
                        examples.append({"line": n, "time": t.isoformat(), "ip": rec["ip"],
                                         "type": d["type"], "severity": d["severity"],
                                         "target": rec["target"][:200]})
            if lines % 1000 == 0:
                if time.monotonic() > deadline:
                    raise TimeoutError("too slow")
                if progress:
                    progress(lines, bad)

    timeline = []                       # attacks per hour, with empty hours filled in
    if per_hour:
        h = min(per_hour)
        while h <= max(per_hour):
            timeline.append({"hour": h.isoformat(), "count": per_hour.get(h, 0)})
            h += timedelta(hours=1)
    countries = Counter()
    for ip, c in per_ip.items():
        countries[geo.get(ip, "Unknown")] += sum(c.values())
    top = sorted(per_ip.items(), key=lambda kv: -sum(kv[1].values()))[:10]

    return {
        "summary": {"lines_total": lines, "malformed": bad,
                    "detections": sum(by_type.values()), "unique_attackers": len(per_ip),
                    "log_time_first": first and first.isoformat(),   # when it HAPPENED
                    "log_time_last": last and last.isoformat(),
                    "processed_at": datetime.now(timezone.utc).isoformat()},  # when we CHECKED
        "by_type": dict(by_type),
        "timeline": timeline,
        "top_attackers": [{"ip": ip, "country": geo.get(ip, "Unknown"),
                           "detections": sum(c.values()), "types": dict(c)} for ip, c in top],
        "countries": [{"country": c, "detections": n} for c, n in countries.most_common()],
        "detections": examples, "quarantine": quarantine,
        "note": "Pattern matches are indicators, not proof of compromise.",
    }
