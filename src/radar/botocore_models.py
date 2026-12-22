"""Read botocore service models straight out of a botocore git checkout.

Models live at botocore/data/<service>/<api-version>/service-2.json (older history) or
service-2.json.gz. We read them with `git show <ref>:<path>` so any commit or tag can be
inspected without checking it out.
"""
from __future__ import annotations

import gzip
import json
import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

MODEL_RE = re.compile(r"^botocore/data/([^/]+)/([^/]+)/service-2\.json(\.gz)?$")


@dataclass
class Operation:
    service: str
    name: str
    api_version: str
    input_members: list[str] = field(default_factory=list)
    output_members: list[str] = field(default_factory=list)
    documentation: str = ""

    @property
    def key(self) -> str:
        return f"{self.service}:{self.name}"


class Repo:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def git(self, *args: str, binary: bool = False):
        # Blobless clones fetch objects lazily; flaky networks/proxies drop some fetches.
        for attempt in range(4):
            proc = subprocess.run(["git", "-C", str(self.path), *args], capture_output=True)
            if proc.returncode == 0 or b"promisor remote" not in proc.stderr:
                break
            time.sleep(2 * (attempt + 1))
        if proc.returncode != 0:
            raise RuntimeError(f"git {' '.join(args)}: {proc.stderr.decode().strip()}")
        return proc.stdout if binary else proc.stdout.decode()

    def model_paths(self, ref: str) -> dict[str, tuple[str, str]]:
        """service -> (path, api_version) of the newest api version at ref."""
        listing = self.git("ls-tree", "-r", "--name-only", ref, "botocore/data")
        best: dict[str, tuple[str, str]] = {}
        for line in listing.splitlines():
            m = MODEL_RE.match(line)
            if not m:
                continue
            service, version = m.group(1), m.group(2)
            if service not in best or version > best[service][1]:
                best[service] = (line, version)
        return best

    def load_model(self, ref: str, path: str) -> dict:
        raw = self.git("show", f"{ref}:{path}", binary=True)
        if path.endswith(".gz"):
            raw = gzip.decompress(raw)
        return json.loads(raw)

    def operations(self, ref: str, services: set[str] | None = None) -> dict[str, Operation]:
        ops: dict[str, Operation] = {}
        for service, (path, version) in self.model_paths(ref).items():
            if services and service not in services:
                continue
            ops.update(operations_from_model(service, version, self.load_model(ref, path)))
        return ops


def _members(model: dict, shape_name: str | None, depth: int = 1) -> list[str]:
    """Member names of a shape, plus one level of nested structure members as Parent.Child."""
    if not shape_name:
        return []
    shape = model.get("shapes", {}).get(shape_name, {})
    names = []
    for member, spec in shape.get("members", {}).items():
        names.append(member)
        child = model.get("shapes", {}).get(spec.get("shape", ""), {})
        if depth > 0 and child.get("type") == "structure":
            names += [f"{member}.{n}" for n in _members(model, spec["shape"], depth - 1)]
    return names


def operations_from_model(service: str, version: str, model: dict) -> dict[str, Operation]:
    ops = {}
    for name, spec in model.get("operations", {}).items():
        op = Operation(
            service=service,
            name=name,
            api_version=version,
            input_members=_members(model, spec.get("input", {}).get("shape")),
            output_members=_members(model, spec.get("output", {}).get("shape")),
            documentation=re.sub(r"<[^>]+>", "", spec.get("documentation", ""))[:500],
        )
        ops[op.key] = op
    return ops


def new_operations(old: dict[str, Operation], new: dict[str, Operation]) -> list[Operation]:
    return [op for key, op in sorted(new.items()) if key not in old]
