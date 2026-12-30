"""Run:  python -m unittest discover -s tests -v   (needs only Flask for the API tests)"""
import io
import time
import unittest
from pathlib import Path

from loglens import Detector, analyze, load_signatures, parse_line

ROOT = Path(__file__).resolve().parents[1]
SIGS = load_signatures(ROOT / "signatures.json")
GEO = {"192.0.2.1": "Training North"}
DEMO = ROOT / "fixtures" / "access_combined.log"


def line(ip="192.0.2.9", sec=0, target="/catalog", status=200):
    return f'{ip} - - [01/Mar/2026:10:00:{sec:02d} +0000] "GET {target} HTTP/1.1" {status} 10 "-" "UA"'


def types(target, status=200):
    return {d["type"] for d in Detector(SIGS).check(parse_line(line(target=target, status=status)))}


class Acceptance(unittest.TestCase):
    """The 5 scenarios from ACCEPTANCE.md"""

    def test_1_combined_and_common_parse(self):
        self.assertEqual(parse_line(line())["user_agent"], "UA")
        common = parse_line((ROOT / "fixtures/access_common.log").read_text().strip())
        self.assertIsNone(common["user_agent"])
        self.assertEqual(common["target"], "/")

    def test_2_malformed_row_counted_not_crash(self):
        r = analyze(DEMO, SIGS, GEO)
        self.assertEqual((r["summary"]["lines_total"], r["summary"]["malformed"]), (37, 1))
        self.assertEqual(r["quarantine"][0]["line"], 37)

    def test_3_encoded_signatures_detected(self):
        self.assertIn("sqli", types("/search?q=%27%20OR%201%3D1"))
        self.assertIn("xss", types("/search?q=%3Cscript%3E"))
        self.assertIn("traversal", types("/../../etc/passwd"))
        self.assertEqual(analyze(DEMO, SIGS, GEO)["by_type"],
                         {"sqli": 3, "xss": 3, "traversal": 3, "brute_force": 1})

    def test_4_three_401s_in_60s_trigger(self):
        d = Detector(SIGS)
        out = [d.check(parse_line(line(sec=s, target="/login", status=401))) for s in (0, 20, 40)]
        self.assertEqual([bool(o) for o in out], [False, False, True])
        self.assertEqual(out[2][0]["type"], "brute_force")

    def test_5_normal_catalog_unflagged(self):
        self.assertEqual(types("/catalog"), set())
        self.assertFalse([d for d in analyze(DEMO, SIGS, GEO)["detections"] if "/catalog" in d["target"]])


class EdgeCases(unittest.TestCase):
    def test_utc_conversion(self):
        r = parse_line('192.0.2.1 - - [01/Mar/2026:10:00:00 +0530] "GET / HTTP/1.1" 200 1')
        self.assertEqual(r["time"].hour, 4)

    def test_bad_lines_return_none(self):
        for bad in ["junk", "", '999.1.1.1 - - [01/Mar/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1']:
            self.assertIsNone(parse_line(bad))

    def test_decode_only_once(self):
        self.assertEqual(types("/s?q=%253Cscript%253E"), set())

    def test_slow_401s_do_not_trigger(self):
        d = Detector(SIGS, window=10)
        self.assertFalse(any(d.check(parse_line(line(sec=s, target="/login", status=401))) for s in (0, 20, 40)))

    def test_brute_force_is_per_ip(self):
        d = Detector(SIGS)
        out = [d.check(parse_line(line(ip=f"192.0.2.{i}", sec=i, target="/login", status=401))) for i in (1, 2, 3)]
        self.assertFalse(any(out))

    def test_empty_file_and_giant_line(self):
        p = ROOT / "tests" / "_tmp.log"
        try:
            p.write_text("")
            self.assertEqual(analyze(p, SIGS, GEO)["summary"]["lines_total"], 0)
            p.write_text("A" * 20000 + "\n" + line() + "\n")
            s = analyze(p, SIGS, GEO)["summary"]
            self.assertEqual((s["lines_total"], s["malformed"]), (2, 1))
        finally:
            p.unlink()

    def test_geo_known_and_unknown(self):
        c = {a["ip"]: a["country"] for a in analyze(DEMO, SIGS, GEO)["top_attackers"]}
        self.assertEqual((c["192.0.2.1"], c["192.0.2.2"]), ("Training North", "Unknown"))


class Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import app
        cls.app = app

    def wait(self, c, jid):
        for _ in range(60):
            j = c.get(f"/api/jobs/{jid}").get_json()
            if j["status"] in ("done", "failed"):
                return j
            time.sleep(0.1)
        self.fail("job never finished")

    def test_demo_flow_and_exports(self):
        c = self.app.app.test_client()
        jid = c.post("/api/jobs/demo").get_json()["job_id"]
        self.assertEqual(self.wait(c, jid)["status"], "done")
        self.assertEqual(c.get(f"/api/jobs/{jid}/report").get_json()["summary"]["detections"], 10)
        csv = c.get(f"/api/jobs/{jid}/export?format=csv").get_data(as_text=True).splitlines()
        self.assertEqual((csv[0], len(csv)), ("line,time,ip,type,severity,target", 11))
        self.assertIn("application/json", c.get(f"/api/jobs/{jid}/export").content_type)

    def test_upload_counts_and_file_deleted(self):
        c = self.app.app.test_client()
        body = (line() + "\nbad\n").encode()
        r = c.post("/api/jobs", data={"file": (io.BytesIO(body), "x.log")}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 202)
        j = self.wait(c, r.get_json()["job_id"])
        self.assertEqual((j["lines_processed"], j["malformed_count"]), (2, 1))
        self.assertEqual(list(self.app.UPLOADS.glob("*.log")), [])

    def test_bad_uploads_rejected(self):
        c = self.app.app.test_client()
        for name, data in [("x.exe", b"abc"), ("x.log", b"")]:
            r = c.post("/api/jobs", data={"file": (io.BytesIO(data), name)}, content_type="multipart/form-data")
            self.assertEqual(r.status_code, 400)
        self.assertEqual(c.post("/api/jobs").status_code, 400)

    def test_other_visitor_gets_404(self):
        a, b = self.app.app.test_client(), self.app.app.test_client()
        jid = a.post("/api/jobs/demo").get_json()["job_id"]
        self.wait(a, jid)
        for url in (f"/api/jobs/{jid}", f"/api/jobs/{jid}/report", f"/api/jobs/{jid}/export"):
            self.assertEqual(b.get(url).status_code, 404)
        self.assertEqual(a.get("/api/jobs/unknown").status_code, 404)

    def test_security_headers(self):
        h = self.app.app.test_client().get("/").headers
        self.assertIn("default-src 'self'", h["Content-Security-Policy"])


if __name__ == "__main__":
    unittest.main()
