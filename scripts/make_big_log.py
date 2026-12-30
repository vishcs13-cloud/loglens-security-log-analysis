"""Generate a large synthetic log to prove streaming works.
Usage: python3 scripts/make_big_log.py out.log 500000"""
import random
import sys
from datetime import datetime, timedelta, timezone

out, n = sys.argv[1], int(sys.argv[2])
rnd = random.Random(1)
attacks = ["/search?q=%27%20OR%201%3D1", "/search?q=%3Cscript%3E", "/../../etc/passwd", "/x?id=1%20UNION%20SELECT%201"]
t = datetime(2026, 3, 1, tzinfo=timezone.utc)
with open(out, "w") as f:
    for i in range(n):
        t += timedelta(seconds=rnd.choice([0, 0, 1]))
        ip = f"198.51.100.{rnd.randint(1, 250)}"
        r = rnd.random()
        target, status = ("/catalog", 200)
        if r < 0.02: target, status = rnd.choice(attacks), 200
        elif r < 0.05: target, status = "/login", 401
        f.write(f'{ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {target} HTTP/1.1" {status} 123 "-" "Bot/1.0"\n')
        if i % 5000 == 0: f.write("garbage line\n")
