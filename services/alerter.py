"""T7: 5 luật cảnh báo (+1 cho giới hạn tần suất), đọc log liên tục, ghi logs/alerts.jsonl để tính MTTD."""
import collections
import glob
import json
import os
import time
from datetime import datetime, timezone

LOGS = os.environ.get("LOG_DIR", "/logs")
OUT = f"{LOGS}/alerts.jsonl"
denies = collections.defaultdict(collections.deque)
limited = collections.deque()
muted = {}


def alert(rule, key, src, cooldown=20):
    now = time.time()
    if now - muted.get((rule, key), 0) < cooldown:
        return
    muted[rule, key] = now
    with open(OUT, "a") as f:
        f.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(), "rule": rule, "key": key,
                            "correlation_id": src}, ensure_ascii=False) + "\n")


def burst(q, n=5, window=60):
    now = time.time()
    q.append(now)
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= n:
        q.clear()
        return True


def on_event(name, e):
    if name == "vault-audit":
        req, auth = e.get("request", {}), e.get("auth", {})
        if e.get("type") == "response" and req.get("path", "").startswith("transit/decrypt/"):
            who = auth.get("policies") or auth.get("token_policies") or []
            if "document-api" not in who:
                alert("R3-vault-decrypt-la", ",".join(who) or "?", req.get("id"))
    elif name == "kong":
        st, route = e.get("response", {}).get("status"), (e.get("route") or {}).get("name", "")
        cid = e.get("request", {}).get("headers", {}).get("x-correlation-id")
        if st == 401 and route.startswith(("docs", "approvals")) and not e.get("upstream_status"):
            alert("R4-token-khong-hop-le", route, cid)
        if st == 429 and burst(limited):
            alert("R6-vuot-tan-suat", route, cid)
    else:
        reason, cid = str(e.get("reason") or ""), e.get("correlation_id")
        if e.get("status") == 403 and e.get("sub") and burst(denies[e["sub"]]):
            alert("R1-do-BOLA", e["sub"], cid)
        if "replay" in reason or "cửa sổ" in reason:
            alert("R2-webhook-replay", e["service"], cid)
        if reason.startswith("Token bị từ chối"):
            alert("R4-token-khong-hop-le", e["service"], cid)
        if "step-up" in reason:
            alert("R5-thieu-step-up", str(e.get("sub")), cid)


def main():
    pos = {p: os.path.getsize(p) for p in glob.glob(f"{LOGS}/*.jsonl")}
    while True:
        for p in glob.glob(f"{LOGS}/*.jsonl"):
            if p == OUT:
                continue
            size = os.path.getsize(p)
            at = pos.get(p, 0)
            if size < at:
                at = 0
            if size == at:
                continue
            with open(p, "rb") as f:
                f.seek(at)
                data = f.read()
            end = data.rfind(b"\n") + 1
            pos[p] = at + end
            for line in data[:end].splitlines():
                try:
                    on_event(os.path.basename(p)[:-6], json.loads(line))
                except (ValueError, KeyError, TypeError, AttributeError):
                    continue
        time.sleep(0.5)


if __name__ == "__main__":
    main()
