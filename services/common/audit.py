"""Audit log JSON lines, có chuỗi băm h_i = SHA-256(h_{i-1} || e_i) và lọc bí mật."""
import hashlib
import json
import os
import re
import threading
from datetime import datetime, timezone

from .flags import on

ALLOWED = {"correlation_id", "service", "sub", "actor", "tenant", "action", "resource", "decision",
           "reason", "policy_version", "key_version", "status", "acr", "peer", "aud", "scope"}
SECRET = re.compile(r"eyJ[\w-]+\.[\w-]+\.?[\w-]*|hv[sb]\.[\w-]+|vault:v\d+:[\w+/=]+")
_lock = threading.Lock()
_prev = None


def _path(service):
    return os.path.join(os.environ.get("LOG_DIR", "/logs"), f"{service}.jsonl")


def _last_hash(path):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 65536))
            return json.loads(f.read().splitlines()[-1])["h"]
    except (OSError, IndexError, ValueError, KeyError):
        return "0" * 64


def chain(prev: str, event: dict) -> str:
    body = json.dumps(event, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256((prev + body).encode()).hexdigest()


def log(service: str, **ev):
    """LOG_REDACT bật: chỉ giữ trường trong allow-list và che chuỗi giống token/khóa.
    Tắt: ghi nguyên mọi thứ được truyền vào (kiểu log debug cả header và body)."""
    global _prev
    if on("LOG_REDACT"):
        ev = {k: SECRET.sub("[REDACTED]", v) if isinstance(v, str) else v
              for k, v in ev.items() if k in ALLOWED}
    ev = {"ts": datetime.now(timezone.utc).isoformat(), "service": service, **ev}
    path = _path(service)
    with _lock:
        if _prev is None:
            _prev = _last_hash(path)
        h = chain(_prev, ev)
        with open(path, "a") as f:
            f.write(json.dumps({**ev, "h": h}, ensure_ascii=False) + "\n")
        _prev = h
