"""Kiểm chuỗi băm h_i = SHA-256(h_{i-1} || e_i) của từng audit log. Sửa hoặc xóa dòng giữa sẽ bị phát hiện.
Giới hạn: cắt bớt phần đuôi không phát hiện được nếu không neo giá trị băm cuối ở nơi khác."""
import json
import os
import sys

from common.audit import chain

bad = 0
for s in ("document-api", "approval-api", "webhook-receiver"):
    p, prev, n = f"/logs/{s}.jsonl", "0" * 64, 0
    if not os.path.exists(p):
        continue
    for n, line in enumerate(open(p), 1):
        e = json.loads(line)
        h = e.pop("h")
        if chain(prev, e) != h:
            print(f"{s}: đứt chuỗi ở dòng {n}")
            bad += 1
            break
        prev = h
    else:
        print(f"{s}: {n} dòng, chuỗi nguyên vẹn, băm cuối {prev[:16]}…")
sys.exit(bool(bad))
