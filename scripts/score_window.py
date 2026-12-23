"""Precision (old vs new rules) and estimated recall from a blind-labelled window sheet built by
build_blind.py. Usage: score_window.py KEY.csv LABELS.csv [LABELS.csv ...]

Recall is estimated as tp_flagged / (tp_flagged + miss_rate * unflagged), where miss_rate is
the tp share of the random unflagged sample, with a Wilson 95% interval on that share.
"""
import csv, math, sys
from collections import Counter

def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0, c - h), c + h

key = {r["op"]: r for r in csv.DictReader(open(sys.argv[1]))}
lab = {}
for f in sys.argv[2:]:
    lab.update({r["op"]: r for r in csv.DictReader(open(f))})
assert set(key) == set(lab), f"label/key mismatch: {len(set(key) ^ set(lab))}"
L = lambda k: lab[k]["label"].strip().lower()

flagged = [k for k, r in key.items() if r["stratum"] == "flagged"]
sample = [k for k, r in key.items() if r["stratum"] == "unflagged_sample"]
for ver, col in (("old", "old_predicted"), ("new", "predicted")):
    fl = [k for k in flagged if key[k][col]]
    if not fl:
        continue
    judged = [k for k in fl if L(k) in ("tp", "fp")]
    tp = sum(L(k) == "tp" for k in judged)
    print(f"{ver} rules: flagged {len(fl)}, precision {tp}/{len(judged)} = {tp/len(judged):.0%} (unsure {len(fl)-len(judged)})")
if any(key[k]["old_predicted"] for k in flagged):
    lost = [k for k in flagged if key[k]["old_predicted"] and not key[k]["predicted"] and L(k) == "tp"]
    gained = [k for k in flagged if key[k]["predicted"] and not key[k]["old_predicted"]]
    print(f"new rules dropped {sum(1 for k in flagged if key[k]['old_predicted'] and not key[k]['predicted'])} old flags ({len(lost)} tp); added {len(gained)} ({sum(L(k)=='tp' for k in gained)} tp)")
    for k in lost:
        print(f"  lost tp: {k} | {lab[k]['notes']}")
if sample:
    n_unf = int(key[sample[0]]["stratum_size"])
    judged = [k for k in sample if L(k) in ("tp", "fp")]
    miss = sum(L(k) == "tp" for k in judged)
    lo, hi = wilson(miss, len(judged))
    print(f"unflagged sample: tp {miss}/{len(judged)} = {miss/len(judged):.1%} (95% CI {lo:.1%}-{hi:.1%}) of {n_unf} unflagged")
    print(f"  => est. missed primitives {miss/len(judged)*n_unf:.0f} ({lo*n_unf:.0f}-{hi*n_unf:.0f})")
    tpf = sum(1 for k in flagged if key[k]["predicted"] and L(k) == "tp")
    if tpf:
        est = lambda r: tpf / (tpf + r * n_unf)
        print(f"  => est. window recall {est(miss/len(judged)):.0%} (range {est(hi):.0%}-{est(lo):.0%}); "
              f"{tpf} tp flagged")
    print("  missed, by category:", dict(Counter(lab[k]["category"] for k in judged if L(k) == "tp").most_common()))
