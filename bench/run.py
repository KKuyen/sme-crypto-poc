"""python bench/run.py mix          p50/p95/p99 ở chế độ đang chạy (~3,5 phút) -> results/bench_<mode>.csv
python bench/run.py throughput   thông lượng vòng kín 16 và 64 VU (~1,5 phút) -> results/throughput_<mode>.csv
python bench/run.py ablation     bearer vs gắn cert, DEK không cache vs cache 60 s -> results/ablation.csv
mix và throughput còn ghi CPU, bộ nhớ từng container trong lúc đo -> results/resources_<mode>.csv"""
import csv
import json
import os
import statistics as st
import subprocess
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [f"{ROOT}/tests", f"{ROOT}/scripts"]
from common_admin import db  # noqa: E402
from configure import plan  # noqa: E402
from gen_realm import uid  # noqa: E402
from lib import PROJECT, TAG, clear_sample_history, flags, probe, token  # noqa: E402
from mode import switch  # noqa: E402

RATE, DUR = os.environ.get("RATE", "60"), os.environ.get("DUR", "60")
UNIT = {"B": 1 / 2**20, "KiB": 1 / 1024, "MiB": 1, "GiB": 1024}


def save(name, rows, keep=None):
    """keep: giữ lại các dòng cũ thỏa điều kiện (file dùng chung cho nhiều lần đo)."""
    p = f"{ROOT}/results/{name}"
    old = [r for r in csv.DictReader(open(p)) if keep(r)] if keep and os.path.exists(p) else []
    with open(p, "w", newline="") as f:
        w = csv.DictWriter(f, list(rows[0]))
        w.writeheader()
        w.writerows(old + rows)


class Sampler(threading.Thread):
    """CPU và bộ nhớ từng container của stack trong lúc đo (docker stats, khoảng 2 giây một mẫu)."""

    def __init__(self, load):
        super().__init__(daemon=True)
        self.load, self.done, self.data = load, threading.Event(), {}

    def run(self):
        while not self.done.is_set():
            p = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}"],
                               capture_output=True, text=True)
            for line in p.stdout.splitlines():
                name, cpu, mem = line.split("\t")
                if name.startswith(PROJECT + "-") and "-run-" not in name:
                    used = mem.split("/")[0].strip()
                    u = next(k for k in ("KiB", "MiB", "GiB", "B") if used.endswith(k))
                    self.data.setdefault(name[len(PROJECT) + 1:-2], []).append((float(cpu.rstrip("%")), float(used[:-len(u)]) * UNIT[u]))

    def finish(self):
        self.done.set()
        self.join()
        rows = [{"mode": TAG, "load": self.load, "container": n, "samples": len(v), "cpu_mean_pct": round(st.mean(c for c, _ in v), 1),
                 "cpu_max_pct": round(max(c for c, _ in v), 1), "mem_max_mib": round(max(m for _, m in v))}
                for n, v in sorted(self.data.items())]
        rows.append({"mode": TAG, "load": self.load, "container": "TỔNG", "samples": min(r["samples"] for r in rows),
                     "cpu_mean_pct": round(sum(r["cpu_mean_pct"] for r in rows), 1), "cpu_max_pct": "",
                     "mem_max_mib": sum(r["mem_max_mib"] for r in rows)})
        save(f"resources_{TAG}.csv", rows, keep=lambda r: r["load"] != self.load)
        print(rows[-1], flush=True)


def k6(script, load, **env):
    users = [{"token": token(u), "docs": [i for i, _, o, s in plan() if o == uid(u) and s in ("Draft", "Rejected")]} for u in ("alice", "bob", "carol")]
    env = {"TOKENS": json.dumps(users), **env}
    s = Sampler(load)
    s.start()
    try:
        p = subprocess.run(["docker", "compose", "run", "--rm", "-T", *(x for k in env for x in ("-e", k)), "k6", "run", "--quiet",
                            "--no-usage-report", script], cwd=ROOT, env={**os.environ, **env}, capture_output=True, text=True)
    finally:
        s.finish()
    line = next((x for x in p.stdout.splitlines() if x.startswith("RESULT ")), None)
    if not line:
        raise SystemExit(p.stderr[-1500:])
    return json.loads(line[7:])


def mix():
    d = k6("k6-mix.js", f"{RATE} req/s", RATE=RATE, DUR=DUR)
    rows = [{"mode": TAG, "run": k, "requests": v["n"], "rps": round(v["n"] / int(DUR), 1), "failed_rate": v["failed"],
             **{q: round(v[q], 2) for q in ("p50", "p95", "p99")}} for k, v in d.items()]
    save(f"bench_{TAG}.csv", rows)
    for r in rows:
        print(r)


def throughput():
    """Vòng kín: 16 rồi 64 VU gọi liên tục. Ở mitigated tạm tắt RATE_LIMIT, các kiểm soát khác giữ nguyên."""
    ov = ["RATE_LIMIT=false"] if TAG == "mitigated" else []
    if ov:
        switch(TAG, ov)
        flags.cache_clear()
    try:
        d = k6("k6-throughput.js", "vòng kín 16-64 VU", DUR="20", VUS="16,64")
    finally:
        if ov:
            switch(TAG)
    rows = [{"mode": TAG, "vus": int(k[2:]), "requests": v["n"], "rps": round(v["n"] / v["dur"], 1), "failed_rate": round(v["failed"], 4),
             **{q: round(v[q], 2) for q in ("p50", "p95", "p99")}} for k, v in d.items()]
    save(f"throughput_{TAG}.csv", rows)
    for r in rows:
        print(r)


def q(ms, p):
    return round(st.quantiles(ms, n=100)[p - 1], 2)


def ablation():
    if TAG != "mitigated":
        raise SystemExit("ablation cần chế độ mitigated")
    rows = []
    base = "https://document-api:8001"
    try:
        for rnd in (1, 2, 3):  # xen kẽ để trôi tải của máy ảnh hưởng đều hai phía
            for case, ov in (("A", ["CERT_BOUND_TOKEN=false", "DEK_CACHE_TTL=60"]), ("B", [])):
                switch("mitigated", ov)
                flags.cache_clear()
                m, a = token("mai-manager", "approvals"), token("alice")
                replay = probe("webhook-receiver", op="http", method="GET", url=f"{base}/internal/docs/2/meta", headers={
                    "Authorization": "Bearer " + probe("approval-api", op="exchange", token=m)["token"]})["status"]
                x = probe("approval-api", op="bench", n=300, url=f"{base}/internal/docs/2/meta", exchange=m)
                y = probe("approval-api", op="bench", n=300, url=f"{base}/docs/1/pii", headers={"Authorization": f"Bearer {a}"})
                for name, var, r in (("token", "bearer" if case == "A" else "gắn chứng thư", x),
                                     ("dek", "cache 60 s" if case == "A" else "hỏi Vault mỗi lần", y)):
                    if "ms" not in r:
                        raise SystemExit(f"{name}: {r}")
                    rows.append({"ablation": name, "variant": var, "round": rnd, "n": len(r["ms"]), "p50": q(r["ms"], 50),
                                 "p95": q(r["ms"], 95), "p99": q(r["ms"], 99),
                                 "replay_status": replay if name == "token" else ""})
                    print(rows[-1], flush=True)
    finally:
        switch("mitigated")
    save("ablation.csv", rows)


try:
    {"mix": mix, "throughput": throughput, "ablation": ablation}[sys.argv[1]]()
finally:
    with db() as c, c.cursor() as cur:  # tải đo ghi vào tài liệu mẫu: trả lịch sử và ngày cập nhật về như cũ
        clear_sample_history(cur)
        cur.execute("UPDATE documents SET updated_at=NULL WHERE id <= 1000")
