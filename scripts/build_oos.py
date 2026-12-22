"""Build blind + key sheets for the out-of-sample window: union of ops flagged by old and new rules.
Usage: build_oos.py PROVIDER REPO NEW_REF OLD_JSON NEW_JSON OUT_PREFIX  (run with PYTHONPATH=src)"""
import csv, json, random, sys
from radar.sources import get_source

provider, repo, new_ref, old_json, new_json, out = sys.argv[1:]
old = {r["op"]: r["categories"] for r in json.load(open(old_json))}
new = {r["op"]: r["categories"] for r in json.load(open(new_json))}
ops = get_source(provider, repo).operations(new_ref)
keys = sorted(set(old) | set(new))
with open(out + ".key.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["op", "old_predicted", "new_predicted"])
    for k in keys:
        w.writerow([k, ",".join(old.get(k, [])), ",".join(new.get(k, []))])
random.Random(11).shuffle(keys)
with open(out + ".blind.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["op", "input_members", "output_members", "documentation"])
    for k in keys:
        o = ops[k]
        w.writerow([k, ", ".join(o.input_members[:25]), ", ".join(o.output_members[:25]), " ".join(o.documentation.split())])
print(f"{provider}: old {len(old)}, new {len(new)}, union {len(keys)}, both {len(set(old)&set(new))}")
