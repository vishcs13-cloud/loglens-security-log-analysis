# LogLens - Project Report

## 1. Goal
Server logs record every request, including attacks, but are far too long to read by hand.
LogLens parses a log, labels suspicious lines, and shows a dashboard. It is a small "SIEM-lite".

## 2. How it is built (4 steps = the 4 phases of the brief)
| Step | Brief phase | Where | What happens |
|---|---|---|---|
| 1 Parse | Parser Engine | `parse_line`, `read_lines` in `loglens.py` | One regex handles Common and Combined formats → `{ip,time,method,target,status,bytes,user_agent}`. Time is converted to UTC. Bad lines are set aside ("quarantined"), never crash the run. |
| 2 Detect | Threat Detection | `Detector`, `signatures.json` | URL-decode once, test each regex; brute force = ≥3 `401` from one IP within 60 s (sliding window). Each hit gets `type` + `severity`. |
| 3 Show | Dashboard | `analyze` + `static/` | Counts by type, hour, IP, country → line chart, bars, top-attackers table, country list. |
| 4 Scale | Optimization & Async | `app.py` | Upload → `job_id` → poll status → report → export. Work runs in a background thread. |

Job object (as required by the contract): `{id, status, lines_processed, malformed_count}`;
status goes `queued → running → done | failed`.

### API
| Call | Purpose |
|---|---|
| `POST /api/jobs` (file) | upload → `202 {job_id}` |
| `POST /api/jobs/demo` | analyse the built-in demo log |
| `GET /api/jobs/<id>` | status + progress |
| `GET /api/jobs/<id>/report` | full report (409 if not ready) |
| `GET /api/jobs/<id>/export?format=json\|csv` | download |

## 3. Tools used
| Tool | Why |
|---|---|
| Python standard library (`re`, `urllib.parse`, `collections`, `threading`) | all the detection logic, no extra installs |
| Flask | web API (named in the brief) |
| Plain HTML/JS + SVG | dashboard with no build step. *Simplification:* the brief suggests React + Recharts; the API is unchanged so a React front-end can be added later |
| gunicorn | production server |
| `unittest` | tests |

## 4. Performance note - streaming vs loading
Loading a whole file (`f.read()`) needs RAM equal to the file size. LogLens never does that:
1. Flask writes the upload to disk in chunks.
2. `read_lines` reads one line at a time (cut off at 8 KB) and each line is forgotten after counting.
3. Only small counters plus 1,000 example detections and 20 bad-line samples are kept.

Measured (synthetic logs from `scripts/make_big_log.py`):

| Lines | File size | Time | Peak memory |
|---|---|---|---|
| 100,020 | 9.4 MB | 1.0 s | 12 MB |
| 1,000,200 | 93.8 MB | 12.2 s | 13 MB |

10× more data, almost the same memory.

## 5. Security (short threat model)
| Risk | Protection |
|---|---|
| Log text contains `<script>` and attacks the dashboard | page uses `textContent` only + Content-Security-Policy |
| Excel runs `=formula` from exported CSV | cells starting `= + - @` get a `'` prefix |
| Huge or odd uploads | extension check, size limit, empty file rejected, our own file name, file deleted after analysis |
| Reading someone else's job | random 128-bit job ids + per-browser cookie; others get 404 |
| Endless processing | 10-minute timeout, 2 jobs at once, 8 KB line cap |
| Error messages leak internals | generic messages only |
| Old data lingering | reports dropped after 1 hour; uploads deleted at once |

## 6. Tests - 17, all pass
| Course scenario | Result |
|---|---|
| Combined and Common parse | ✅ `test_1` |
| Malformed row counted without crash | ✅ 37 lines, 1 malformed (line 37) |
| Encoded signatures detected | ✅ sqli 3, xss 3, traversal 3 |
| Three 401s in 60 s trigger | ✅ 1 `brute_force` |
| Normal `/catalog` rows unflagged | ✅ 0 hits |

Extra: UTC conversion, bad IP, double-encoded payload, slow 401s, per-IP brute force, empty file,
giant line, geo lookup, upload/delete, rejected uploads, other-visitor 404, security headers, CSV export.

## 7. Limits (be upfront about these)
1. Regex matches are indicators, not proof; false positives and misses happen.
2. Brute-force detection assumes lines are roughly in time order.
3. Jobs are in memory: a restart loses them; run one process. Use Redis/Celery for real scale.
4. The cookie separates visitors but is not a login. No rate limiting or HTTPS (add via proxy).
5. Demo IPs `192.0.2.x` have no real location; only a fictional map is used. Real GeoIP (MaxMind) is not wired in.
6. Per-IP counters grow with the number of distinct IPs.
7. Only Common/Combined formats. Plain JS dashboard rather than React.
8. Not deployed live - you publish it (gunicorn command in README).

## 8. Brief → where it is
Parser: `loglens.py` · Signatures JSON: `signatures.json` · Load Demo Log button: dashboard ·
Async job flow: `app.py` · Export: `/export` · Performance note: §4 · Tests/threat model: §5-6.
