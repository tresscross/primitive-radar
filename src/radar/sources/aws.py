"""AWS: botocore service models, botocore/data/<service>/<api-version>/service-2.json[.gz]."""
from __future__ import annotations

import re

from ..model import GitRepo, Operation

MODEL_RE = re.compile(r"^botocore/data/([^/]+)/([^/]+)/service-2\.json(\.gz)?$")


class AwsSource:
    provider = "aws"

    def __init__(self, path):
        self.repo = GitRepo(path)

    def service_dir(self, service: str) -> str:
        return f"botocore/data/{service}/"

    def _newest(self, paths) -> dict[str, tuple[str, str]]:
        best: dict[str, tuple[str, str]] = {}
        for line in paths:
            m = MODEL_RE.match(line)
            if m and (m.group(1) not in best or m.group(2) > best[m.group(1)][1]):
                best[m.group(1)] = (line, m.group(2))
        return best

    def operations(self, ref: str, services: set[str] | None = None) -> dict[str, Operation]:
        ops: dict[str, Operation] = {}
        for service, (path, version) in self._newest(self.repo.ls(ref, "botocore/data")).items():
            if services and service not in services:
                continue
            ops.update(operations_from_model(service, version, self.repo.load_json(ref, path)))
        return ops

    def op_at(self, ref: str, service: str, operation: str) -> Operation | None:
        """The op as modelled at ref, from whichever api version of the service has it."""
        for path in self.repo.ls(ref, self.service_dir(service)):
            m = MODEL_RE.match(path)
            if m:
                model = self.repo.load_json(ref, path)
                if operation in model.get("operations", {}):
                    return operations_from_model(service, m.group(2), model)[f"{service}:{operation}"]
        return None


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
