"""primitive-radar CLI.

  radar [--provider aws|gcp|azure|graph] diff --repo ../botocore OLD_REF NEW_REF [--all]
  radar backtest --repo ../botocore [--truth data/ground_truth_aws.toml] [--split 2022-01-01]
  radar window   --repo ../botocore OLD_REF NEW_REF [--sheet labels/x.csv]  # alert rate; optional labelling sheet
  radar precision labels/x.csv                           # precision from a labelled sheet
"""
from __future__ import annotations

import argparse
import json

from .backtest import alert_rate, load_ground_truth, recall, summarize
from .model import new_operations
from .sources import SOURCES, get_source
from .labels import precision_report, read_sheet, write_sheet
from .rules import score


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="radar")
    p.add_argument("--provider", choices=sorted(SOURCES), default="aws",
                   help="aws: botocore; gcp: google-api-go-client; azure: azure-rest-api-specs (full clone); graph: msgraph-metadata")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("diff", help="new ops between two botocore refs, scored")
    d.add_argument("old"), d.add_argument("new")
    d.add_argument("--repo", required=True)
    d.add_argument("--all", action="store_true", help="show unflagged ops too")
    d.add_argument("--json", action="store_true")

    b = sub.add_parser("backtest", help="recall against ground truth")
    b.add_argument("--repo", required=True)
    b.add_argument("--truth", help="default: data/ground_truth_<provider>.toml")
    b.add_argument("--split", help="YYYY-MM-DD: report tune vs holdout recall")

    w = sub.add_parser("window", help="alert rate over a ref range")
    w.add_argument("old"), w.add_argument("new")
    w.add_argument("--repo", required=True)
    w.add_argument("--sheet", help="write flagged ops to this labelling CSV (keeps existing labels)")

    pr = sub.add_parser("precision", help="precision from a labelled sheet")
    pr.add_argument("sheet")

    a = p.parse_args(argv)
    if a.cmd == "precision":
        print(precision_report(read_sheet(a.sheet)))
        return
    src = get_source(a.provider, a.repo)
    if a.cmd == "backtest" and not a.truth:
        a.truth = f"data/ground_truth_{a.provider}.toml"

    if a.cmd == "diff":
        scores = [score(op) for op in new_operations(src.operations(a.old), src.operations(a.new))]
        shown = scores if a.all else [s for s in scores if s.flagged]
        if a.json:
            print(json.dumps([{"op": s.op.key, "categories": s.top(), "reasons": s.reasons,
                               "input": s.op.input_members, "doc": s.op.documentation} for s in shown], indent=2))
        else:
            for s in sorted(shown, key=lambda s: -s.total):
                print(f"{'FLAG' if s.flagged else '    '} {s.op.key:60s} {','.join(s.top())}")
            print(f"\n{sum(s.flagged for s in scores)}/{len(scores)} new ops flagged")
    elif a.cmd == "backtest":
        print(summarize(recall(src, load_ground_truth(a.truth)), a.split))
    elif a.cmd == "window":
        total, flagged = alert_rate(src, a.old, a.new)
        rate = len(flagged) / total if total else 0
        print(f"{len(flagged)}/{total} new ops flagged ({rate:.1%})")
        for s in flagged:
            print(f"  {s.op.key:60s} {','.join(s.top())}")
        if a.sheet:
            n, kept = write_sheet(a.sheet, flagged)
            print(f"\nwrote {n} rows to {a.sheet} ({kept} kept existing labels)")


if __name__ == "__main__":
    main()
