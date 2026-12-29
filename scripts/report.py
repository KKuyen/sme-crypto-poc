"""In bảng kết quả A1–A13 của một chế độ."""
import csv
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
mode = sys.argv[1]
rows = list(csv.DictReader(open(f"{ROOT}/results/attacks_{mode}.csv")))
print(f"\n{'':2}{'Test':5}{'Mã':9}{'Kết quả':34}Ca  [{mode}]")
for r in rows:
    print(f"{'✓' if r['secure'] == 'True' else '✕'} {r['test']:5}{r['status_code']:9}{r['actual'][:32]:34}{r['case']}")
bad = [r for r in rows if r["as_designed"] != "True"]
reg = json.load(open(f"{ROOT}/results/risk_register_{mode}.json"))
print(f"\nĐúng thiết kế {len(rows) - len(bad)}/{len(rows)} ca. Ontology: {' '.join(r['rule'] for r in reg['risks']) or 'không luật nào khớp'}")
