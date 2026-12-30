"""LogLens web server (Flask).  Run:  python app.py   ->  http://127.0.0.1:5000

Flow:  upload -> get job_id -> poll status -> get report -> export
"""
import csv
import io
import json
import os
import secrets
import tempfile
import threading
import time
from pathlib import Path

from flask import Flask, Response, jsonify, request, send_from_directory

from loglens import analyze, load_signatures

ROOT = Path(__file__).resolve().parent
UPLOADS = Path(tempfile.gettempdir()) / "loglens_uploads"
UPLOADS.mkdir(exist_ok=True)
MAX_MB = int(os.environ.get("MAX_UPLOAD_MB", "512"))

SIGNATURES = load_signatures(ROOT / "signatures.json")
GEO = {ip: v["country"] for ip, v in json.loads((ROOT / "fixtures/geo_mock.json").read_text()).items()}

JOBS = {}                         # job_id -> job dict (kept in memory, 1 hour)
SLOTS = threading.Semaphore(2)    # at most 2 files analysed at the same time

app = Flask(__name__, static_folder=str(ROOT / "static"), static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = MAX_MB * 1024 * 1024


# ------------------------------------------------------------ who is asking?
@app.before_request
def who():
    """Each browser gets a random cookie; you can only see jobs you created."""
    request.owner = request.cookies.get("owner") or secrets.token_urlsafe(16)
    request.is_new = "owner" not in request.cookies


@app.after_request
def safety_headers(resp):
    if request.is_new:
        resp.set_cookie("owner", request.owner, httponly=True, samesite="Strict")
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ------------------------------------------------------------- background job
def run_job(job, path, keep_file):
    with SLOTS:
        job["status"] = "running"

        def progress(lines, bad):
            job["lines_processed"], job["malformed_count"] = lines, bad
        try:
            job["report"] = analyze(path, SIGNATURES, GEO, progress=progress)
            s = job["report"]["summary"]
            progress(s["lines_total"], s["malformed"])
            job["status"] = "done"
        except TimeoutError:
            job["status"], job["error"] = "failed", "Processing timed out"
        except Exception:  # never show internal details to the visitor
            job["status"], job["error"] = "failed", "Could not process file"
        finally:
            if not keep_file and os.path.exists(path):
                os.remove(path)  # uploads are deleted right after analysis


def new_job(path, keep_file=False):
    for k in [k for k, j in JOBS.items() if j["created"] < time.time() - 3600]:
        JOBS.pop(k, None)  # forget old jobs after 1 hour
    job = {"id": secrets.token_urlsafe(16), "owner": request.owner, "status": "queued",
           "lines_processed": 0, "malformed_count": 0, "error": None,
           "report": None, "created": time.time()}
    JOBS[job["id"]] = job
    threading.Thread(target=run_job, args=(job, path, keep_file), daemon=True).start()
    return jsonify(job_id=job["id"]), 202


def mine(job_id):
    """Return the job only if it belongs to this visitor."""
    job = JOBS.get(job_id)
    return job if job and job["owner"] == request.owner else None


# --------------------------------------------------------------------- routes
@app.get("/")
def home():
    return send_from_directory(app.static_folder, "index.html")


@app.post("/api/jobs")
def upload():
    f = request.files.get("file")
    if not f or not f.filename.lower().endswith((".log", ".txt")):
        return jsonify(error="Please upload a .log or .txt file"), 400
    fd, path = tempfile.mkstemp(dir=UPLOADS, suffix=".log")  # our own filename, never theirs
    with os.fdopen(fd, "wb") as out:
        f.save(out)                                           # written to disk in chunks
    if os.path.getsize(path) == 0:
        os.remove(path)
        return jsonify(error="File is empty"), 400
    return new_job(path)


@app.post("/api/jobs/demo")
def demo():
    return new_job(str(ROOT / "fixtures" / "access_combined.log"), keep_file=True)


@app.get("/api/jobs/<job_id>")
def status(job_id):
    j = mine(job_id)
    if not j:
        return jsonify(error="Not found"), 404
    return jsonify({k: j[k] for k in ("id", "status", "lines_processed", "malformed_count", "error")})


@app.get("/api/jobs/<job_id>/report")
def report(job_id):
    j = mine(job_id)
    if not j:
        return jsonify(error="Not found"), 404
    if j["status"] != "done":
        return jsonify(error="Not ready", status=j["status"]), 409
    return jsonify(j["report"])


@app.get("/api/jobs/<job_id>/export")
def export(job_id):
    j = mine(job_id)
    if not j:
        return jsonify(error="Not found"), 404
    if j["status"] != "done":
        return jsonify(error="Not ready"), 409
    if request.args.get("format") == "csv":
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["line", "time", "ip", "type", "severity", "target"])
        for d in j["report"]["detections"]:
            # A leading = + - @ can run as a formula in Excel, so we defuse it with '
            w.writerow([("'" + str(v)) if str(v)[:1] in "=+-@" and str(v) else v
                        for v in (d["line"], d["time"], d["ip"], d["type"], d["severity"], d["target"])])
        body, kind, name = out.getvalue(), "text/csv", "loglens.csv"
    else:
        body, kind, name = json.dumps(j["report"], indent=2), "application/json", "loglens.json"
    return Response(body, mimetype=kind, headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.errorhandler(413)
def too_big(_):
    return jsonify(error=f"File too large (limit {MAX_MB} MB)"), 413


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")))
