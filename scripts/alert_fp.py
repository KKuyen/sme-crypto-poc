"""T7: báo động giả của các luật cảnh báo -> results/alert_fp.csv. Cần mode mitigated.

Phần 1, lưu lượng lành tính: đọc, xem PII, gửi duyệt, duyệt, mở lại có MFA, webhook hợp lệ. Mọi cảnh báo ở đây là báo động giả.
Phần 2, ba tình huống lành tính sát ngưỡng mà luật hiện tại không phân biệt được với tấn công."""
import collections
import csv
import json
import os
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "attacks"))
import kc  # noqa: E402
import lib  # noqa: E402
from a5_webhook import PATH, signed  # noqa: E402
from lib import ROOT, token, wait_alert  # noqa: E402

ROUNDS = int(sys.argv[1]) if len(sys.argv) > 1 else 40
sent, bad = 0, []


def call(method, path, tok=None, want=(200,), **kw):
    global sent
    r = lib.call(method, path, tok, **kw)
    sent += 1
    if want and r.status_code not in want:
        bad.append(f"{method} {path} -> {r.status_code}")
    return r


def alerts(since):
    out = collections.Counter()
    for line in open("/logs/alerts.jsonl") if os.path.exists("/logs/alerts.jsonl") else ():
        e = json.loads(line)
        if datetime.fromisoformat(e["ts"]).timestamp() >= since:
            out[e["rule"].split("-")[0]] += 1
    return out


def hook():
    _, raw, h = signed()
    return raw, h


lib.reset_docs()
time.sleep(21)  # qua thời gian im lặng 20 s của cảnh báo từ lần chạy trước
t0 = time.time()
for i in range(ROUNDS):
    a, b, c = token("alice"), token("bob"), token("carol")
    for m, p, t in (("GET", "/docs?limit=20", a), ("GET", "/docs/1", a), ("GET", "/docs/1/pii", a), ("GET", "/docs/2", a),
                    ("GET", "/docs/5", b), ("GET", "/docs/5/pii", b), ("GET", "/docs/9", c)):
        call(m, p, t)
    raw, h = hook()
    call("POST", PATH, content=raw, headers=h)
    if i % 5 == 0:  # trọn quy trình: alice gửi, quản lý duyệt, quản trị đã MFA mở lại
        call("POST", "/approvals/1/submit", token("alice", "approvals"))
        call("POST", "/approvals/1/approve", token("mai-manager", "approvals"))
        call("POST", "/approvals/1/reopen", token("an-admin", "approvals", "mfa"))
    time.sleep(0.25)
secs = round(time.time() - t0, 1)
time.sleep(3)  # alerter đọc log mỗi 0,5 s
got = alerts(t0)
rows = [{"kind": "lành tính", "case": f"{ROUNDS} vòng đọc/PII/webhook, {ROUNDS // 5 + (ROUNDS % 5 > 0)} quy trình duyệt, {secs} s",
         "requests": sent, "alerts": sum(got.values()), "rules": " ".join(f"{k}x{v}" for k, v in sorted(got.items())),
         "note": "; ".join(bad[:3]) or "mọi yêu cầu đều thành công"}]
print(rows[0], flush=True)


def expired():
    t = kc.short_lived("alice")
    time.sleep(3)
    lib.call("GET", "/docs/1", t)


def old_links():
    for i in range(5, 10):
        lib.call("GET", f"/docs/{i}", token("alice"))


def partner_retry():
    raw, h = hook()
    for _ in range(2):
        lib.call("POST", PATH, content=raw, headers=h)


EDGE = [("R4", "token hết hạn tự nhiên giữa phiên", 1, expired),
        ("R1", "người dùng bấm 5 liên kết cũ không còn quyền trong 1 phút", 5, old_links),
        ("R2", "đối tác gửi lại đúng webhook cũ vì timeout phía họ", 2, partner_retry)]
time.sleep(21)
for rule, case, n, fire in EDGE:
    t = time.time()
    fire()
    hit = wait_alert(rule, t) != ""
    rows.append({"kind": "sát ngưỡng", "case": case, "requests": n, "alerts": int(hit), "rules": rule if hit else "",
                 "note": "báo động giả theo thiết kế" if hit else "không báo"})
    print(rows[-1], flush=True)
lib.reset_docs()
with open(f"{ROOT}/results/alert_fp.csv", "w", newline="") as f:
    w = csv.DictWriter(f, list(rows[0]))
    w.writeheader()
    w.writerows(rows)
sys.exit(bool(bad))
