"""RQ1: so rủi ro ontology dự đoán (L1–L11) với tấn công thật, trên baseline, mitigated và từng cấu hình
tắt một nhóm kiểm soát (results/matrix). Một điểm dữ liệu = (cấu hình, luật)."""
import csv
import glob
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = [f"L{i}" for i in range(1, 12)]


def load():
    for p in [f"{ROOT}/results/attacks_{m}.csv" for m in ("baseline", "mitigated")] + sorted(
            glob.glob(f"{ROOT}/results/matrix/attacks_*.csv"), key=lambda p: [int(x) for x in re.findall(r"L(\d+)", p)]):
        tag = os.path.basename(p)[8:-4]
        reg = os.path.join(os.path.dirname(p), f"risk_register_{tag}.json")
        if os.path.exists(p) and os.path.exists(reg):
            yield tag, list(csv.DictReader(open(p))), {r["rule"] for r in json.load(open(reg))["risks"]}


def score(points):
    c = {k: sum(p["cell"] == k for p in points) for k in ("TP", "FP", "FN", "TN")}
    pr = c["TP"] / (c["TP"] + c["FP"]) if c["TP"] + c["FP"] else None
    rc = c["TP"] / (c["TP"] + c["FN"]) if c["TP"] + c["FN"] else None
    return {**c, "precision": pr and round(pr, 3), "recall": rc and round(rc, 3)}


def main():
    pts, broken = [], {}
    for tag, rows, fired in load():
        for rule in RULES:
            mine = [r for r in rows if r["rule"] == rule and r["kind"] == "attack"]
            if not mine:
                continue
            hit = [r["test"] + ": " + r["case"] for r in mine if r["secure"] == "False"]
            pred = rule in fired
            pts.append({"config": tag, "rule": rule, "predicted": pred, "attack_succeeded": bool(hit),
                        "cell": ("T" if pred == bool(hit) else "F") + ("P" if pred else "N"), "cases": " | ".join(hit)})
        broken[tag] = [r["test"] + ": " + r["case"] for r in rows if r["kind"] != "attack" and r["secure"] == "False"]
    with open(f"{ROOT}/results/rq1_match.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["config", "rule", "predicted", "attack_succeeded", "cell", "cases"])
        w.writeheader()
        w.writerows(pts)
    two = [p for p in pts if p["config"] in ("baseline", "mitigated")]
    loo = [p for p in pts if p not in two]
    out = {"baseline+mitigated": score(two), "leave-one-out": score(loo), "all": score(pts),
           "mismatches": [p for p in pts if p["cell"] in ("FP", "FN")],
           "broken_functions": {k: v for k, v in broken.items() if v and k != "baseline"}}
    json.dump(out, open(f"{ROOT}/results/rq1_summary.json", "w"), ensure_ascii=False, indent=1)
    for k in ("baseline+mitigated", "leave-one-out", "all"):
        print(f"{k:20}", out[k])
    for p in out["mismatches"]:
        print(f"  {p['cell']} {p['config']} {p['rule']} {p['cases']}")
    for k, v in out["broken_functions"].items():
        print("  chức năng hỏng khi tắt", k, "→", "; ".join(v))


if __name__ == "__main__":
    main()
