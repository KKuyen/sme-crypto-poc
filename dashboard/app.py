"""Dashboard demo. Có docker.sock nên chỉ nghe ở 127.0.0.1 của host, kiểm Host và đòi header riêng (chống CSRF)."""
import csv
import glob
import json
import os
import re
import subprocess
import sys
import threading
import time

import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
kong = httpx.AsyncClient(base_url="http://kong:8000", timeout=15)
lock = threading.Lock()
job = {"name": None, "log": [], "ok": None, "started": 0}


@app.middleware("http")
async def guard(req: Request, nxt):
    if req.headers.get("host") not in ("localhost:8088", "127.0.0.1:8088"):
        return JSONResponse({"error": "host lạ"}, 403)
    if req.method != "GET" and req.headers.get("x-poc") != "1":
        return JSONResponse({"error": "thiếu X-Poc"}, 403)
    r = await nxt(req)
    r.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                                            "connect-src 'self' http://localhost:8080; frame-ancestors 'none'")
    r.headers["Cache-Control"] = "no-store"
    return r


def mode():
    return re.search(r"^MODE=(\w+)", open(f"{ROOT}/.env").read(), re.M)[1]


def rows(path):
    p = f"{ROOT}/results/{path}"
    return list(csv.DictReader(open(p))) if os.path.exists(p) else []


def js(path):
    p = f"{ROOT}/results/{path}"
    try:
        return json.load(open(p))
    except (OSError, ValueError):
        return None


def start(name, *cmds):
    if not lock.acquire(blocking=False):
        return JSONResponse({"error": f"Đang chạy: {job['name']}"}, 409)
    job.update(name=name, log=[], ok=None, started=time.time())

    def run():
        ok = True
        try:
            for c in cmds:
                p = subprocess.Popen([sys.executable, *c], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                for line in p.stdout:
                    job["log"] = (job["log"] + [line.rstrip()])[-60:]
                ok = p.wait() == 0
                if not ok:
                    break
        except Exception as e:
            ok = False
            job["log"].append(repr(e))
        finally:
            job.update(ok=ok, name=None)
            lock.release()
    threading.Thread(target=run, daemon=True).start()
    return {"started": name}


@app.get("/")
@app.get("/callback")
def index():
    return FileResponse(f"{ROOT}/dashboard/index.html")


@app.get("/api/state")
def state():
    ov = f"{ROOT}/config/override.env"
    return {"mode": mode(), "overrides": open(ov).read().split() if os.path.exists(ov) else [],
            "job": {**job, "seconds": round(time.time() - job["started"]) if job["name"] else 0},
            "attacks": {m: rows(f"attacks_{m}.csv") for m in ("baseline", "mitigated")},
            "risks": {m: js(f"risk_register_{m}.json") for m in ("baseline", "mitigated")},
            "rq1": js("rq1_summary.json"), "bench": rows("bench_baseline.csv") + rows("bench_mitigated.csv"),
            "ablation": rows("ablation.csv"), "cost": js("cost_complexity.json"),
            "throughput": rows("throughput_baseline.csv") + rows("throughput_mitigated.csv")}


@app.post("/api/mode/{m}")
def set_mode(m: str):
    if m not in ("baseline", "mitigated"):
        return JSONResponse({"error": "mode lạ"}, 400)
    return start(f"chuyển sang {m}", ["scripts/mode.py", m], ["ontology/extract_abox.py"])


@app.post("/api/run/{t}")
def run(t: str):
    if t == "all":
        return start("A1–A13", ["-m", "pytest"], ["scripts/match.py"])
    f = glob.glob(f"{ROOT}/tests/attacks/{t.lower()}_*.py") if re.fullmatch(r"A\d{1,2}", t) else []
    return start(t, ["-m", "pytest", f[0]]) if f else JSONResponse({"error": "test lạ"}, 400)


@app.get("/api/audit")
def audit(cid: str = ""):
    if cid and not re.fullmatch(r"[\w-]{8,64}", cid):
        return []
    out = []
    for p in glob.glob("/logs/*.jsonl"):
        name = os.path.basename(p)[:-6]
        if name in ("kong", "vault-audit"):
            continue
        with open(p, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - (4_000_000 if cid else 60_000)))
            for line in f.read().splitlines():
                if cid.encode() in line:
                    try:
                        out.append({"service": name, **json.loads(line)})
                    except ValueError:
                        pass
    return sorted(out, key=lambda e: e["ts"])[-40:]


@app.api_route("/kong/{path:path}", methods=["GET", "POST", "PUT"])
async def proxy(path: str, req: Request):
    h = {k: v for k, v in req.headers.items() if k in ("authorization", "content-type")}
    r = await kong.request(req.method, "/" + path, params=req.query_params, headers=h, content=await req.body())
    return Response(r.content, r.status_code, {k: r.headers[k] for k in ("content-type", "x-correlation-id", "www-authenticate") if k in r.headers})


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8088, log_level="warning")
