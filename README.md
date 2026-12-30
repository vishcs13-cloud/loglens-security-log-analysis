# 🔍 LogLens - Simplified Security Log Analysis

LogLens reads a web-server log (Apache/Nginx), finds attack attempts - SQL injection, XSS,
directory traversal, brute force - and shows **who attacked, how, and when**.

## Run it
```
pip install -r requirements.txt
python app.py            # (use python3 on Mac/Linux)  ->  open http://127.0.0.1:5000
```
Click **Load Demo Log**, or upload your own `.log` file.
Tests: `python -m unittest discover -s tests -v` (17 tests).

## The whole project in 5 files

| File | Job |
|---|---|
| `loglens.py` | **The brain.** Parse a line → detect attacks → build the report. Read it top to bottom. |
| `signatures.json` | The attack patterns. Add a rule here and it works - no code change. |
| `app.py` | **The web server.** Upload, job status, report, export. |
| `static/index.html` + `static/app.js` | **The dashboard.** |

Plus: `fixtures/` (sample logs), `tests/`, `scripts/make_big_log.py` (makes huge test logs), `REPORT.md` (full explanation).

## How the data flows
```
 upload .log ──▶ app.py saves it to disk, returns a job_id
                   │ background thread
                   ▼
   loglens.py reads ONE LINE AT A TIME:
     parse_line ──▶ Detector.check ──▶ counters
     (text→dict)    (attack labels)    (by type, hour, IP, country)
                   │
 browser polls  ◀──┘  GET /api/jobs/<id>  → "running… 40000 lines"
 status "done"   ──▶  GET /api/jobs/<id>/report → dashboard
                      GET /api/jobs/<id>/export?format=json|csv → download
```

## What counts as an attack?
| Label | Rule | Severity |
|---|---|---|
| `sqli` | URL contains `UNION SELECT` or `OR 1=1` | high |
| `xss` | URL contains `<script` | high |
| `traversal` | URL contains `../../` | high |
| `brute_force` | 3 responses of `401` from one IP within 60 s | medium |

The URL is decoded once first, so `%27%20OR%201%3D1` is caught as `' OR 1=1`.
A match means "looks like an attack", **not** "the attack worked".

## Settings (optional)
`PORT` (5000) · `MAX_UPLOAD_MB` (512).
Deploy: `gunicorn -w 1 --threads 4 app:app` (keep **one** worker - jobs are kept in memory).
