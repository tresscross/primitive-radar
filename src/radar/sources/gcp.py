"""GCP: Discovery documents as vendored in googleapis/google-api-go-client.

Layout: <api>/<version>/<api>-api.json, history back to 2013. A method's native id is
e.g. `iamcredentials.projects.serviceAccounts.generateAccessToken`; ids carry no version,
so an op is "new" when its id appears in no version of the API before.

The rules match AWS-style PascalCase verb-first names, so each method also gets a
normalised name: standard methods become Verb + resource (serviceAccounts.keys.create ->
CreateServiceAccountKey), custom methods keep their own name (generateAccessToken ->
GenerateAccessToken; single-word ones get the resource: jobs.run -> RunJob). Member names
are capitalised the same way (serviceAccount -> ServiceAccount).
"""
from __future__ import annotations

import re

from ..model import GitRepo, Operation

DOC_RE = re.compile(r"^([^/]+)/([^/]+)/([^/]+)-api\.json$")
# Alpha surfaces are mostly allowlist-only; leave them out by default.
SKIP_VERSION = re.compile(r"alpha", re.I)
CONTAINERS = {"projects", "locations", "organizations", "folders", "global", "zones",
              "regions", "namespaces", "billingAccounts"}
STANDARD = {"create": "Create", "insert": "Create", "get": "Get", "list": "List",
            "aggregatedList": "List", "delete": "Delete", "patch": "Update",
            "update": "Update", "watch": "Get"}


def _cap(s: str) -> str:
    return s[:1].upper() + s[1:]


def _singular(s: str) -> str:
    if s.endswith("ies"):
        return s[:-3] + "y"
    if s.endswith(("sses", "xes", "ches", "shes")):
        return s[:-2]
    if s.endswith("s") and not s.endswith("ss"):
        return s[:-1]
    return s


def normalise_name(method_id: str) -> str:
    parts = method_id.split(".")[1:]  # drop api name
    method, resources = parts[-1], [r for r in parts[:-1] if r not in CONTAINERS]
    noun = "".join(_cap(_singular(r)) for r in resources[-2:])
    if method in STANDARD:
        return STANDARD[method] + noun
    if method.islower():  # single-word custom verb: run, start, submit, access...
        return _cap(method) + (_cap(_singular(resources[-1])) if resources else "")
    return _cap(method)


def _schema_members(doc: dict, ref: str | None, depth: int = 1) -> list[str]:
    if not ref:
        return []
    schema = doc.get("schemas", {}).get(ref, {})
    names = []
    for prop, spec in schema.get("properties", {}).items():
        names.append(_cap(prop))
        child = spec.get("$ref") or spec.get("items", {}).get("$ref")
        if depth > 0 and child:
            names += [f"{_cap(prop)}.{n}" for n in _schema_members(doc, child, depth - 1)]
    return names


def _walk(resources: dict):
    for res in resources.values():
        yield from res.get("methods", {}).values()
        yield from _walk(res.get("resources", {}))


def operations_from_doc(api: str, doc: dict) -> dict[str, Operation]:
    methods = list(doc.get("methods", {}).values()) + list(_walk(doc.get("resources", {})))
    ops = {}
    for m in methods:
        params = [_cap(p) for p, spec in m.get("parameters", {}).items() if spec.get("location") != "path"]
        op = Operation(
            service=api,
            name=normalise_name(m["id"]),
            api_version=doc.get("version", ""),
            input_members=_schema_members(doc, m.get("request", {}).get("$ref")) + params,
            output_members=_schema_members(doc, m.get("response", {}).get("$ref")),
            documentation=m.get("description", "")[:500],
            provider="gcp",
            op_id=m["id"],
        )
        ops[op.key] = op
    return ops


def _rank(version: str) -> tuple:
    """Prefer GA over beta when the same method is in several versions."""
    return ("beta" in version, "preview" in version, version)


class GcpSource:
    provider = "gcp"

    def __init__(self, path, include_alpha: bool = False):
        self.repo = GitRepo(path)
        self.include_alpha = include_alpha

    def service_dir(self, service: str) -> str:
        return f"{service}/"

    def _docs(self, paths):
        for p in paths:
            m = DOC_RE.match(p)
            if m and m.group(1) == m.group(3) and (self.include_alpha or not SKIP_VERSION.search(m.group(2))):
                yield m.group(1), m.group(2), p

    def operations(self, ref: str, services: set[str] | None = None) -> dict[str, Operation]:
        ops: dict[str, Operation] = {}
        listing = self.repo.git("ls-tree", "-r", "--name-only", ref).splitlines()
        docs = sorted(self._docs(listing), key=lambda d: _rank(d[1]), reverse=True)
        for api, version, path in docs:  # worst rank first, so GA overwrites beta
            if services and api not in services:
                continue
            try:
                ops.update(operations_from_doc(api, self.repo.load_json(ref, path)))
            except ValueError:
                continue  # an occasional malformed doc in old history
        return ops

    def op_at(self, ref: str, service: str, operation: str) -> Operation | None:
        found = []
        for api, version, path in self._docs(self.repo.ls(ref, self.service_dir(service))):
            try:
                op = operations_from_doc(api, self.repo.load_json(ref, path)).get(operation)
            except ValueError:
                continue
            if op:
                found.append((_rank(version), op))
        return min(found, key=lambda f: f[0])[1] if found else None
