"""Merge blind labels into a labelling sheet. Usage: merge_labels.py SHEET LABELS...

label            <- blind label
correct_category <- blank if the blind category is one the rules predicted, else the blind
                    category (`none` for fp)
notes            <- blind notes
"""
import csv, sys

sheet, *label_files = sys.argv[1:]
blind = {}
for lf in label_files:
    for r in csv.DictReader(open(lf, newline="")):
        blind[r["op"]] = r
rows = list(csv.DictReader(open(sheet, newline="")))
missing = [r["op"] for r in rows if r["op"] not in blind]
assert not missing, f"no blind label for: {missing[:5]}"
for r in rows:
    b = blind[r["op"]]
    lab = b["label"].strip().lower()
    cat = b["category"].strip()
    r["label"] = lab
    if lab == "fp":
        r["correct_category"] = "none"
    elif lab == "tp" and cat in r["predicted"].split(","):
        r["correct_category"] = ""
    else:
        r["correct_category"] = cat
    r["notes"] = b["notes"].strip()
with open(sheet, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=rows[0].keys())
    w.writeheader()
    w.writerows(rows)
print(f"merged {len(rows)} rows into {sheet}")
