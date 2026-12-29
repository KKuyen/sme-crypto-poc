"""Hạ tầng test: gọi Kong, chạy probe trong container, ghi results/attacks_<mode>.csv."""
import csv
import functools
import json
import os
import subprocess
import time
import uuid

import httpx

import kc

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KONG = "http://kong:8000"
PROJECT = os.environ.get("COMPOSE_PROJECT_NAME") or "sme-poc"
TAG = os.environ.get("RUN_TAG") or next(
    line.split("=")[1].strip() for line in open(f"{ROOT}/.env") if line.startswith("MODE="))
OUT = os.environ.get("RESULTS_DIR", f"{ROOT}/results")
CSV = f"{OUT}/attacks_{TAG}.csv"
FIELDS = ["test", "case", "rule", "kind", "request", "expected", "actual", "status_code", "secure", "as_designed",
          "evidence", "correlation_id", "mttd_s", "mttr_s"]
http = httpx.Client(base_url=KONG, timeout=30)


def docker(*a, stdin=None, check=True):
    p = subprocess.run(["docker", *a], input=stdin, capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"docker {a[:3]}: {p.stderr[-800:]}")
    return p.stdout


def ctr(service):
    return f"{PROJECT}-{service}-1"


@functools.cache
def flags(service="document-api"):
    env = json.loads(docker("inspect", ctr(service), "--format", "{{json .Config.Env}}"))
    return {k: v == "true" for k, v in (e.split("=", 1) for e in env) if v in ("true", "false")}


def probe(service, **a):
    out = docker("exec", "-i", ctr(service), "python", "-m", "common.probe", stdin=json.dumps(a))
    return json.loads(out.splitlines()[-1])


@functools.cache
def _login(user, scope, acr):
    return kc.login(user, scope, acr)["access_token"], time.time()


def token(user, scope="docs", acr=None):
    t, at = _login(user, scope, acr)
    if time.time() - at > 200:
        _login.cache_clear()
        t, _ = _login(user, scope, acr)
    return t


def fresh_logins():
    _login.cache_clear()


def call(method, path, tok=None, patient=True, **kw):
    """Gọi qua Kong. patient: gặp 429 thì chờ cửa sổ kế tiếp (chỉ A13 mới muốn nhìn thấy 429)."""
    cid = str(uuid.uuid4())
    h = {"X-Correlation-ID": cid, **kw.pop("headers", {})}
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    for _ in range(3):
        r = http.request(method, path, headers=h, **kw)
        if r.status_code != 429 or not patient:
            break
        time.sleep(int(r.headers.get("ratelimit-reset", 1)) + 0.5)
    r.cid = cid
    return r


def doc_scheme():
    return "https" if flags()["MTLS_INTERNAL"] else "http"


def audit(cid, service="document-api"):
    out = []
    for line in open(f"/logs/{service}.jsonl"):
        if cid in line:
            out.append(json.loads(line))
    return out


def brief(ev):
    return "; ".join(f"{e['service']}: {e['decision']} {e.get('status', '')} {e.get('reason', '')}"
                     f" policy={e.get('policy_version', '-')}" for e in ev)


def reset_docs():
    from common_admin import db
    from configure import plan
    with db() as c, c.cursor() as cur:
        cur.executemany("UPDATE documents SET state=%s, updated_at=NULL WHERE id=%s", [(s, i) for i, _, _, s in plan()[:12]])
        clear_sample_history(cur, 12)


def clear_sample_history(cur, last=1000):
    """Chỉ đụng tới dữ liệu mẫu (id 1..1000), không bao giờ đụng tài liệu người dùng tự tạo (id > 1000)."""
    cur.execute("DELETE FROM document_events WHERE doc_id <= %s", (min(last, 1000),))


_seen = set()


def record(test, rule, case, request, expected, secure, actual, status="", evidence="", cid="",
           baseline_secure=False, mttd="", mttr="", kind="attack"):
    """secure: hệ thống hành xử an toàn/đúng. baseline_secure: ca đối chứng, baseline cũng phải đạt.
    kind: attack (tính vào precision/recall) | control (đối chứng) | property (tính chất, không phải tấn công)."""
    kind = "control" if baseline_secure else kind
    want = {"mitigated": True, "baseline": baseline_secure}.get(TAG)
    row = dict(zip(FIELDS, [test, case, rule, kind, request, expected, actual, status, secure,
                            "" if want is None else secure == want, evidence, cid, mttd, mttr]))
    new = not os.path.exists(CSV)
    with open(CSV, "a", newline="") as f:
        w = csv.DictWriter(f, FIELDS)
        if new:
            w.writeheader()
        w.writerow(row)
    if want is not None:
        assert secure == want, f"{test}/{case}: {actual} ({status}) {evidence}"


def reset_rows(tests):
    """Bỏ kết quả cũ của những test sắp chạy lại."""
    if not os.path.exists(CSV):
        return
    rows = [r for r in csv.DictReader(open(CSV)) if r["test"] not in tests]
    with open(CSV, "w", newline="") as f:
        w = csv.DictWriter(f, FIELDS)
        w.writeheader()
        w.writerows(rows)


def wait_alert(rule, since, timeout=8):
    """MTTD: từ lúc bắt đầu tấn công đến dòng cảnh báo đầu tiên."""
    from datetime import datetime
    end = time.time() + timeout
    while time.time() < end:
        for line in open("/logs/alerts.jsonl") if os.path.exists("/logs/alerts.jsonl") else ():
            e = json.loads(line)
            ts = datetime.fromisoformat(e["ts"]).timestamp()
            if e["rule"].startswith(rule) and ts >= since:
                return round(ts - since, 2)
        time.sleep(0.2)
    return ""
