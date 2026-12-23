"""Backtest the rules against history.

recall:     for each ground-truth primitive, find the botocore commit that introduced it,
            score the op as modelled at that commit, and check the expected category fired.
alert rate: over a window of commits (old_ref..new_ref), the share of all new ops flagged.
Works for any source (AWS botocore, GCP Discovery) via source.op_at / source.operations.
"""
from __future__ import annotations

import tomllib
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from .model import new_operations
from .rules import score


@dataclass
class Result:
    service: str
    operation: str
    expected: str
    commit: str | None = None
    date: str | None = None
    born_with_service: bool = False
    flagged: bool = False
    got: list[str] | None = None
    reasons: list[str] | None = None
    error: str | None = None
    set: str = "tune"

    @property
    def hit(self) -> bool:
        return bool(self.got) and self.expected in self.got


def load_ground_truth(path: str | Path) -> list[dict]:
    with open(path, "rb") as f:
        return tomllib.load(f)["primitive"]


def _service_commits(source, service: str) -> list[list[str]]:
    paths = source.service_dir(service)
    paths = [paths] if isinstance(paths, str) else paths  # azure: several historical locations
    return [l.split() for l in source.repo.git(
        "log", "--reverse", "--first-parent", "--no-renames", "--format=%H %cs", "--", *paths
    ).splitlines()]


def introducing_commit(source, service: str, operation: str):
    """(sha, date, op) at the first commit where the op exists in the service's model.

    Bisects over commits touching the service directory. `git log -S` can't be used because
    it doesn't look inside .json.gz blobs. Assumes ops aren't removed and re-added (rare).
    """
    commits = _service_commits(source, service)
    if not commits or not source.op_at(commits[-1][0], service, operation):
        return None
    lo, hi = 0, len(commits) - 1  # invariant: op present at hi
    while lo < hi:
        mid = (lo + hi) // 2
        if source.op_at(commits[mid][0], service, operation):
            hi = mid
        else:
            lo = mid + 1
    sha, date = commits[hi]
    return sha, date, source.op_at(sha, service, operation)


def recall(source, truth: list[dict]) -> list[Result]:
    results = []
    for t in truth:
        r = Result(t["service"], t["operation"], t["category"], set=t.get("set", "tune"))
        try:
            found = introducing_commit(source, r.service, r.operation)
            if found:
                r.born_with_service = _service_commits(source, r.service)[0][0] == found[0]
        except Exception as e:  # noqa: BLE001 - report, don't crash the run
            r.error = str(e)[:300]
            results.append(r)
            continue
        if not found:
            r.error = "not found in history"
            results.append(r)
            continue
        r.commit, r.date, op = found
        s = score(op)
        r.flagged, r.got, r.reasons = s.flagged, s.top(), s.reasons
        results.append(r)
    return results


def alert_rate(source, old_ref: str, new_ref: str) -> tuple[int, list]:
    new = new_operations(source.operations(old_ref), source.operations(new_ref))
    flagged = [s for s in map(score, new) if s.flagged]
    return len(new), flagged


def summarize(results: list[Result], split: str | None = None) -> str:
    lines = []
    buckets = {"all": results}
    if any(r.set != "tune" for r in results):  # ground truth with an explicit holdout list
        for name in sorted({r.set for r in results}, reverse=True):
            buckets[f"set={name}"] = [r for r in results if r.set == name]
    if split:
        buckets["tune (< %s)" % split] = [r for r in results if r.date and r.date < split]
        buckets["holdout (>= %s)" % split] = [r for r in results if r.date and r.date >= split]
    for name, rs in buckets.items():
        scored = [r for r in rs if not r.error]
        hits = sum(r.hit for r in scored)
        lines.append(f"{name}: recall {hits}/{len(scored)}" + (f" ({hits/len(scored):.0%})" if scored else ""))
    per_cat = defaultdict(lambda: [0, 0])
    for r in results:
        if not r.error:
            per_cat[r.expected][0] += r.hit
            per_cat[r.expected][1] += 1
    lines.append("")
    lines += [f"  {c:22s} {h}/{n}" for c, (h, n) in sorted(per_cat.items())]
    lines.append("")
    for r in results:
        mark = "ERR " if r.error else ("HIT " if r.hit else "MISS")
        born = " (born with service)" if r.born_with_service else ""
        detail = r.error or f"got={r.got} {r.date} {r.commit[:10]}{born}"
        tag = f"[{r.set}] " if r.set != "tune" else ""
        lines.append(f"{mark} {tag}{r.service}:{r.operation} expected={r.expected} {detail}")
    return "\n".join(lines)
