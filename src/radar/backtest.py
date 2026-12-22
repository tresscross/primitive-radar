"""Backtest the rules against history.

recall:     for each ground-truth primitive, find the botocore commit that introduced it,
            score the op as modelled at that commit, and check the expected category fired.
alert rate: over a window of commits (old_ref..new_ref), the share of all new ops flagged.
"""
from __future__ import annotations

import tomllib
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from .botocore_models import MODEL_RE, Repo, new_operations, operations_from_model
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

    @property
    def hit(self) -> bool:
        return bool(self.got) and self.expected in self.got


def load_ground_truth(path: str | Path) -> list[dict]:
    with open(path, "rb") as f:
        return tomllib.load(f)["primitive"]


def _model_with_op(repo: Repo, sha: str, service: str, operation: str) -> str | None:
    for path in repo.git("ls-tree", "-r", "--name-only", sha, f"botocore/data/{service}/").splitlines():
        if MODEL_RE.match(path) and operation in repo.load_model(sha, path).get("operations", {}):
            return path
    return None


def introducing_commit(repo: Repo, service: str, operation: str) -> tuple[str, str, str] | None:
    """(sha, date, path) of the first commit where the op exists in the service's model.

    Bisects over commits touching the service directory. `git log -S` can't be used because
    it doesn't look inside .json.gz blobs. Assumes ops aren't removed and re-added (rare).
    """
    commits = [l.split() for l in repo.git(
        "log", "--reverse", "--first-parent", "--format=%H %cs", "--", f"botocore/data/{service}/"
    ).splitlines()]
    if not commits or not _model_with_op(repo, commits[-1][0], service, operation):
        return None
    lo, hi = 0, len(commits) - 1  # invariant: op present at hi
    while lo < hi:
        mid = (lo + hi) // 2
        if _model_with_op(repo, commits[mid][0], service, operation):
            hi = mid
        else:
            lo = mid + 1
    sha, date = commits[hi]
    return sha, date, _model_with_op(repo, sha, service, operation)


def recall(repo: Repo, truth: list[dict]) -> list[Result]:
    results = []
    for t in truth:
        r = Result(t["service"], t["operation"], t["category"])
        try:
            found = introducing_commit(repo, r.service, r.operation)
        except Exception as e:  # noqa: BLE001 - report, don't crash the run
            r.error = str(e)
            results.append(r)
            continue
        if not found:
            r.error = "not found in history"
            results.append(r)
            continue
        r.commit, r.date, path = found
        version = MODEL_RE.match(path).group(2)
        model = repo.load_model(r.commit, path)
        op = operations_from_model(r.service, version, model)[f"{r.service}:{r.operation}"]
        # Born with the service: the op is in the service's very first commit.
        first = repo.git("log", "--reverse", "--first-parent", "--format=%H", "--", f"botocore/data/{r.service}/").split()[0]
        r.born_with_service = first == r.commit
        s = score(op)
        r.flagged, r.got, r.reasons = s.flagged, s.top(), s.reasons
        results.append(r)
    return results


def alert_rate(repo: Repo, old_ref: str, new_ref: str) -> tuple[int, list]:
    new = new_operations(repo.operations(old_ref), repo.operations(new_ref))
    flagged = [s for s in map(score, new) if s.flagged]
    return len(new), flagged


def summarize(results: list[Result], split: str | None = None) -> str:
    lines = []
    buckets = {"all": results}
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
        lines.append(f"{mark} {r.service}:{r.operation} expected={r.expected} {detail}")
    return "\n".join(lines)
