"""Old vs new precision on the out-of-sample window. Usage: score_oos.py KEY.csv LABELS.csv"""
import csv, sys
key = {r["op"]: r for r in csv.DictReader(open(sys.argv[1]))}
lab = {r["op"]: r for r in csv.DictReader(open(sys.argv[2]))}
assert set(key) == set(lab), "label/key mismatch"
for ver in ("old", "new"):
    flagged = [k for k, r in key.items() if r[f"{ver}_predicted"]]
    judged = [k for k in flagged if lab[k]["label"] in ("tp", "fp")]
    tp = sum(lab[k]["label"] == "tp" for k in judged)
    print(f"{ver}: flagged {len(flagged)}, tp {tp}/{len(judged)} = {tp/len(judged):.0%} (unsure {len(flagged)-len(judged)})")
dropped = [k for k, r in key.items() if r["old_predicted"] and not r["new_predicted"]]
print(f"dropped by fixes: {len(dropped)}, of which tp: {sum(lab[k]['label']=='tp' for k in dropped)}")
for k in dropped:
    if lab[k]["label"] == "tp":
        print(f"  lost tp: {k} | {lab[k]['notes']}")
