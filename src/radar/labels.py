"""Labelling sheet for flagged ops, and precision from the filled-in sheet.

The sheet is a CSV. Fill in three columns by hand:
  label             tp | fp | unsure
                      tp = a real attack-path primitive (would belong in a threat model /
                           pathfinding graph), whatever category the rules gave it
  correct_category  the right category if the predicted one is wrong (blank = predicted is right),
                    or "none" for fp
  notes             why, in a few words (these feed the "noise patterns" section of the post)

Regenerating the sheet keeps labels already filled in, matched on `op`.
"""
from __future__ import annotations

import csv
from collections import Counter, defaultdict
from pathlib import Path

from .rules import Score

LABEL_COLS = ["label", "correct_category", "notes"]
COLS = ["op", "service", "operation", "predicted", "score", "reasons",
        "input_members", "output_members", "documentation", *LABEL_COLS]
VALID = {"tp", "fp", "unsure", ""}


def read_sheet(path: str | Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def write_sheet(path: str | Path, scores: list[Score]) -> tuple[int, int]:
    """Write the sheet, keeping existing labels. Returns (rows, rows_with_kept_labels)."""
    path = Path(path)
    old = {r["op"]: r for r in read_sheet(path)} if path.exists() else {}
    rows, kept = [], 0
    for s in sorted(scores, key=lambda s: (s.top()[0] if s.top() else "", s.op.key)):
        prev = old.get(s.op.key, {})
        if any(prev.get(c) for c in LABEL_COLS):
            kept += 1
        rows.append({
            "op": s.op.key,
            "service": s.op.service,
            "operation": s.op.name,
            "predicted": ",".join(s.top()),
            "score": s.total,
            "reasons": "; ".join(s.reasons),
            "input_members": ", ".join(s.op.input_members[:25]),
            "output_members": ", ".join(s.op.output_members[:25]),
            "documentation": " ".join(s.op.documentation.split()),
            **{c: prev.get(c, "") for c in LABEL_COLS},
        })
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLS)
        w.writeheader()
        w.writerows(rows)
    return len(rows), kept


def precision_report(rows: list[dict]) -> str:
    bad = [r["op"] for r in rows if r.get("label", "").strip().lower() not in VALID]
    if bad:
        return f"invalid label values (use tp/fp/unsure) on: {', '.join(bad[:10])}"
    labelled = [r for r in rows if r["label"].strip().lower() in ("tp", "fp")]
    unsure = sum(r["label"].strip().lower() == "unsure" for r in rows)
    todo = sum(not r["label"].strip() for r in rows)
    tp = sum(r["label"].strip().lower() == "tp" for r in labelled)
    out = [f"labelled {len(labelled)}/{len(rows)} (unsure {unsure}, unlabelled {todo})"]
    if labelled:
        out.append(f"precision (tp / (tp+fp)): {tp}/{len(labelled)} = {tp/len(labelled):.0%}")
        right_cat = sum(r["label"].strip().lower() == "tp" and not r["correct_category"].strip() for r in labelled)
        out.append(f"tp with the predicted category right: {right_cat}/{tp}" if tp else "")
    per = defaultdict(Counter)
    for r in labelled:
        for c in r["predicted"].split(","):
            per[c][r["label"].strip().lower()] += 1
    out.append("\nper predicted category (an op with two categories counts in both):")
    for c, n in sorted(per.items()):
        total = n["tp"] + n["fp"]
        out.append(f"  {c:22s} {n['tp']}/{total} = {n['tp']/total:.0%}")
    notes = Counter(r["notes"].strip().lower() for r in labelled if r["label"].strip().lower() == "fp" and r["notes"].strip())
    if notes:
        out.append("\nmost common fp notes:")
        out += [f"  {n:3d}  {note}" for note, n in notes.most_common(10)]
    return "\n".join(x for x in out if x is not None)
