"""Azure Resource Manager: OpenAPI (Swagger) specs in Azure/azure-rest-api-specs. EXPERIMENTAL.

The repo has moved its specs at least three times (top-level `Microsoft.X/` in 2015,
`arm-<svc>/<ver>/swagger/` later in 2015, `specification/<svc>/resource-manager/` from
2017), and a provider's files can sit under several service folders at once
(Microsoft.ContainerService under compute/, containerservices/ and containerservice/).
So operations are identified by content, not location:

  key = "<provider> <METHOD> <normalised path>"   e.g.
        "microsoft.compute POST /subscriptions/{}/resourcegroups/{}/providers/microsoft.compute/virtualmachines/{}/runcommand"

The provider is the last `/providers/Microsoft.X/` in the request path. Each op also
gets its RBAC action (what Activity Log `operationName` and deny policies use), derived
from the path: POST .../virtualMachines/{}/runCommand -> Microsoft.Compute/virtualMachines/runCommand/action.
"""
from __future__ import annotations

import json
import os
import pickle
import re
import subprocess

from ..model import GitRepo, Operation

PROVIDER_RE = re.compile(r"/providers/(Microsoft\.[A-Za-z]+)/", re.I)
STANDARD = {"CreateOrUpdate": "Create", "Create": "Create", "Get": "Get", "Delete": "Delete",
            "Update": "Update", "List": "List", "ListAll": "List", "ListByResourceGroup": "List",
            "ListBySubscription": "List"}


def _cap(s: str) -> str:
    return s[:1].upper() + s[1:]


def _singular(s: str) -> str:
    if s.endswith("ies"):
        return s[:-3] + "y"
    if s.endswith(("sses", "xes")):
        return s[:-2]
    return s[:-1] if s.endswith("s") and not s.endswith("ss") else s


def norm_path(path: str) -> str:
    return re.sub(r"\{[^}]*\}", "{}", path.split("?")[0]).lower().rstrip("/")


def provider_of(path: str) -> str | None:
    found = PROVIDER_RE.findall(path)
    return found[-1] if found else None


def rbac_action(path: str, method: str) -> str | None:
    """Microsoft.X/type/subtype/{verb}. Best effort; the Activity Log is the ground truth."""
    found = list(PROVIDER_RE.finditer(path))
    if not found:
        return None
    m = found[-1]
    segs = [s for s in path[m.end():].split("/") if s]
    types, action = [], None
    i = 0
    while i < len(segs):
        if segs[i].startswith("{"):
            i += 1
            continue
        # a literal followed by a {name} (or nothing) is a resource type; a trailing literal
        # after a {name} on a POST is an action
        if i + 1 < len(segs) and segs[i + 1].startswith("{"):
            types.append(segs[i]); i += 2
        elif i == len(segs) - 1 and method == "post" and types:
            action = segs[i]; i += 1
        else:
            types.append(segs[i]); i += 1
    verb = {"get": "read", "put": "write", "patch": "write", "delete": "delete"}.get(method)
    tail = f"{action}/action" if action else (verb or "action")
    return "/".join([m.group(1), *types, tail])


def op_name(operation_id: str) -> str:
    """VirtualMachines_RunCommand -> RunCommand; RoleAssignments_Create -> CreateRoleAssignment."""
    if "_" not in operation_id:
        return _cap(operation_id)
    res, act = operation_id.split("_", 1)
    act = act[5:] if act.startswith("Begin") and len(act) > 5 else act
    if act in STANDARD:
        return STANDARD[act] + _cap(_singular(res))
    return _cap(act)


def _resolve(spec: dict, schema: dict | None) -> dict:
    ref = (schema or {}).get("$ref", "")
    if ref.startswith("#/definitions/"):
        return spec.get("definitions", {}).get(ref.split("/")[-1], {})
    return schema or {}


def _members(spec: dict, schema: dict | None, depth: int = 2) -> list[str]:
    """Member names to `depth` levels (ARM puts almost everything under Properties.*).
    Follows local $refs and allOf (ARM's inheritance), not cross-file refs."""
    s = _resolve(spec, schema)
    props = dict(s.get("properties", {}) or {})
    for parent in s.get("allOf", []) or []:
        if isinstance(parent, dict):
            for k, v in (_resolve(spec, parent).get("properties", {}) or {}).items():
                props.setdefault(k, v)
    names = []
    for prop, sub in props.items():
        if not isinstance(sub, dict):
            continue
        names.append(_cap(prop))
        if depth > 0:
            names += [f"{_cap(prop)}.{n}" for n in _members(spec, sub, depth - 1)]
    return names


def operations_from_spec(spec: dict) -> dict[str, Operation]:
    ops = {}
    paths = {**spec.get("paths", {}), **spec.get("x-ms-paths", {})}
    for path, item in paths.items():
        provider = provider_of(path)
        if not provider or not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method not in ("get", "put", "post", "patch", "delete") or not isinstance(op, dict):
                continue
            params = op.get("parameters", []) + item.get("parameters", [])
            body = next((p for p in params if isinstance(p, dict) and p.get("in") == "body"), None)
            resp = op.get("responses") or {}
            ok = resp.get("200") or resp.get("201") or {}
            action = rbac_action(path, method) or ""
            key = f"{provider.lower()} {method.upper()} {norm_path(path)}"
            ops[key] = Operation(
                service=provider,
                name=op_name(op.get("operationId", "")),
                api_version=spec.get("info", {}).get("version", ""),
                input_members=_members(spec, body.get("schema") if body else None),
                output_members=_members(spec, ok.get("schema")),
                documentation=f"[{action}] " + (op.get("description") or op.get("summary") or "")[:450],
                provider="azure",
                op_id=key,
                action=action,
            )
    return ops


# Every layout ARM specs have used. Data-plane specs are out of scope.
ARM_FILE = re.compile(r"^(specification/[^/]+/resource-manager/|arm-[^/]+/|Microsoft\.[^/]+/).*\.json$", re.I)


def _newer(a: Operation, b: Operation) -> bool:
    return (a.api_version or "") > (b.api_version or "")


class AzureSource:
    provider = "azure"

    def __init__(self, path, cache: str | None = None):
        self.repo = GitRepo(path)
        # blob sha -> {key: Operation}. Most blobs are shared between two refs, so a window
        # diff parses each spec once. Set RADAR_CACHE to a file to keep it across runs.
        self.cache_path = cache or os.environ.get("RADAR_CACHE")
        self._blob_ops: dict[str, dict[str, Operation]] = {}
        if self.cache_path and os.path.exists(self.cache_path):
            with open(self.cache_path, "rb") as f:
                self._blob_ops = pickle.load(f)

    def _tree(self, ref: str) -> list[tuple[str, str]]:
        out = []
        for line in self.repo.git("ls-tree", "-r", ref).splitlines():
            meta, path = line.split("\t", 1)
            if ARM_FILE.match(path) and "/examples/" not in path:
                out.append((meta.split()[2], path))
        return out

    def _parse_blobs(self, shas: list[str]) -> None:
        """Stream blobs through one `git cat-file --batch` and cache their operations."""
        if not shas:
            return
        proc = subprocess.Popen(["git", "-C", str(self.repo.path), "cat-file", "--batch"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        import threading
        threading.Thread(target=lambda: (proc.stdin.write("".join(s + "\n" for s in shas).encode()),
                                         proc.stdin.close()), daemon=True).start()
        for _ in shas:
            header = proc.stdout.readline().split()
            sha, size = header[0].decode(), int(header[2])
            raw = proc.stdout.read(size)
            proc.stdout.read(1)
            try:
                self._blob_ops[sha] = operations_from_spec(json.loads(raw))
            except (ValueError, UnicodeDecodeError, AttributeError, TypeError):
                self._blob_ops[sha] = {}
        proc.wait()
        if self.cache_path:
            with open(self.cache_path, "wb") as f:
                pickle.dump(self._blob_ops, f)

    def all_operations(self, ref: str) -> dict[str, Operation]:
        """Every ARM operation at ref, by content key. When several API versions define
        the same key, the newest version's model is kept."""
        tree = self._tree(ref)
        self._parse_blobs(sorted({sha for sha, _ in tree} - self._blob_ops.keys()))
        ops: dict[str, Operation] = {}
        for sha, _ in tree:
            for k, op in self._blob_ops.get(sha, {}).items():
                if k not in ops or _newer(op, ops[k]):
                    ops[k] = op
        return ops

    def service_dir(self, service: str) -> list[str]:
        """Every place this provider's ARM specs have lived (git pathspecs)."""
        short = service.split(".")[-1].lower()
        return [
            f":(glob,icase)specification/*/resource-manager/{service}/**/*.json",
            f":(glob)arm-{short}/**/*.json",
            f":(glob){service}/**/*.json",
            ":(exclude,glob)**/examples/**",
        ]

    def _files(self, ref: str, service: str, needle: str | None = None) -> list[str]:
        spec = self.service_dir(service)
        if needle:  # cheap pre-filter: only files mentioning the path's last segment
            out = self.repo.git("grep", "-l", "-i", "-F", needle, ref, "--", *spec)
            return [l.split(":", 1)[1] for l in out.splitlines() if ":" in l]
        # ls-tree doesn't take glob pathspecs, so filter the full listing here
        short = service.split(".")[-1].lower()
        rx = re.compile(
            rf"^(specification/[^/]+/resource-manager/{re.escape(service)}/|arm-{short}/|{re.escape(service)}/).*\.json$",
            re.I)
        return [p for p in self.repo.git("ls-tree", "-r", "--name-only", ref).splitlines()
                if rx.match(p) and "/examples/" not in p]

    def _load(self, ref: str, path: str) -> dict:
        try:
            return json.loads(self.repo.git("show", f"{ref}:{path}"))
        except (ValueError, RuntimeError):
            return {}

    def operations(self, ref: str, services: set[str] | None = None) -> dict[str, Operation]:
        if not services:
            return self.all_operations(ref)
        ops: dict[str, Operation] = {}
        for service in services:
            for path in self._files(ref, service):
                for k, op in operations_from_spec(self._load(ref, path)).items():
                    if op.service.lower() == service.lower():
                        ops[k] = op
        return ops

    def op_at(self, ref: str, service: str, operation: str) -> Operation | None:
        """operation is "METHOD <path suffix>", e.g. "POST /virtualmachines/{}/runcommand";
        matches any op of this provider whose normalised path ends with the suffix."""
        method, suffix = operation.split(" ", 1)
        suffix = norm_path(suffix)
        needle = suffix.rsplit("/", 1)[-1]
        if needle == "{}":
            needle = suffix.rstrip("/{}").rsplit("/", 1)[-1]
        try:
            files = self._files(ref, service, needle)
        except RuntimeError:
            return None  # git grep exits 1 when nothing matches
        for path in files:
            for key, op in operations_from_spec(self._load(ref, path)).items():
                prov, meth, p = key.split(" ", 2)
                if prov == service.lower() and meth == method.upper() and p.endswith(suffix):
                    return op
        return None
