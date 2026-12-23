"""Blind labelling sheet for a window: every flagged op plus a random sample of unflagged ones,
shuffled together so labellers can't tell which is which. The sample lets us estimate what the
rules miss (recall over the window), not just precision.

Usage (PYTHONPATH=src): build_blind.py PROVIDER REPO OLD_REF NEW_REF OUT_PREFIX [--sample N] [--seed S]
                                       [--also OLD_RULES.json] [--only-unflagged]
--also adds ops flagged by an older rule version (a `radar diff --json` dump) to the flagged
stratum, for old-vs-new comparisons. --only-unflagged writes just the sample (for windows whose
flagged ops are already labelled).
Writes OUT_PREFIX.blind.csv (op, members, docs) and OUT_PREFIX.key.csv (op, stratum, predicted...).
"""
import argparse, csv, json, random
from radar.model import new_operations
from radar.rules import score
from radar.sources import get_source

p = argparse.ArgumentParser()
p.add_argument("provider"); p.add_argument("repo"); p.add_argument("old"); p.add_argument("new"); p.add_argument("out")
p.add_argument("--sample", type=int, default=250); p.add_argument("--seed", type=int, default=22)
p.add_argument("--also"); p.add_argument("--only-unflagged", action="store_true")
a = p.parse_args()

src = get_source(a.provider, a.repo)
new = new_operations(src.operations(a.old), src.operations(a.new))
scores = [score(op) for op in new]
old = {r["op"]: r["categories"] for r in json.load(open(a.also))} if a.also else {}
flagged = [s for s in scores if s.flagged or s.op.key in old]
rest = [s for s in scores if not (s.flagged or s.op.key in old)]
rng = random.Random(a.seed)
sample = rng.sample(rest, min(a.sample, len(rest)))
rows = ([] if a.only_unflagged else [("flagged", s) for s in flagged]) + [("unflagged_sample", s) for s in sample]
with open(a.out + ".key.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["op", "stratum", "predicted", "old_predicted", "stratum_size"])
    for st, s in rows:
        w.writerow([s.op.key, st, ",".join(s.top()), ",".join(old.get(s.op.key, [])),
                    len(flagged) if st == "flagged" else len(rest)])
rng.shuffle(rows)
with open(a.out + ".blind.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["op", "input_members", "output_members", "documentation"])
    for _, s in rows:
        o = s.op
        w.writerow([o.key, ", ".join(o.input_members[:30]), ", ".join(o.output_members[:30]), " ".join(o.documentation.split())])
print(f"new {len(scores)}, flagged {len(flagged)}, unflagged {len(rest)}, sampled {len(sample)}, sheet {len(rows)}")
