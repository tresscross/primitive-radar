"""Microsoft Graph (Entra ID, Intune, M365): OData CSDL in microsoftgraph/msgraph-metadata. EXPERIMENTAL.

Entra ID primitives (app secrets, consent grants, role assignments, federation) aren't in
the ARM specs; they're Graph. The repo publishes the CSDL for v1.0 and beta at
`schemas/<version>-Prod.csdl`, with history from December 2018. Beta matters: new
identity capabilities usually appear there months before v1.0.

Graph has no operation list. Operations are derived from the entity model:

  action    a bound <Action>   POST /<type>/{id}/<name>    key "action application.addPassword"
  function  a bound <Function> GET  /<type>/{id}/<name>    key "function user.reminderView"
  create    an EntitySet, or a contained collection navigation property:
            POST /<owner>/{id}/<nav>                       key "create application.federatedIdentityCredentials"
  addref    a non-contained collection navigation property (POST .../<nav>/$ref):
            adds an existing object to a relationship      key "addref application.owners"

Files: `schemas/<version>-Prod.csdl` (the raw production schema, from 2022-06) is used where it
exists, because it shows new operations earlier than the processed copy; before that,
`clean_<v10|beta>_metadata/cleanMetadataWithDescriptions<version>.xml` (from 2019-01).

Unbound actions/functions get the owner "root". New properties on existing types (PATCH)
are not operations here, the same limitation as new members on existing AWS ops.
`service` is "graph-v1.0" or "graph-beta"; the key is "<service> <kind> <owner>.<name>".
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from ..model import GitRepo, Operation

NS = {"e": "http://docs.oasis-open.org/odata/ns/edm"}
VERSIONS = ("v1.0", "beta")


def _cap(s: str) -> str:
    return s[:1].upper() + s[1:]


def _short(t: str) -> str:
    """graph.application -> application; Collection(graph.user) -> user."""
    m = re.match(r"Collection\((.*)\)", t or "")
    t = m.group(1) if m else (t or "")
    return t.rsplit(".", 1)[-1]


def _singular(s: str) -> str:
    if s.endswith("ies"):
        return s[:-3] + "y"
    if s.endswith(("sses", "xes", "shes")):
        return s[:-2]
    return s[:-1] if s.endswith("s") and not s.endswith("ss") else s


class Model:
    """Types and properties from one CSDL document, with base-type inheritance."""

    def __init__(self, xml: bytes):
        root = ET.fromstring(xml)
        self.types: dict[str, ET.Element] = {}
        self.schemas = root.findall(".//e:Schema", NS)
        for schema in self.schemas:
            for el in schema.findall("e:EntityType", NS) + schema.findall("e:ComplexType", NS):
                self.types.setdefault(el.get("Name"), el)

    def props(self, type_name: str, depth: int = 1, _seen: frozenset = frozenset()) -> list[str]:
        if type_name in _seen or type_name not in self.types:
            return []
        out, t, chain = [], self.types[type_name], []
        while t is not None and len(chain) < 10:  # walk BaseType chain
            chain.append(t)
            t = self.types.get(_short(t.get("BaseType", "")))
        for el in chain:
            for p in el.findall("e:Property", NS):
                name = _cap(p.get("Name"))
                out.append(name)
                if depth > 0:
                    out += [f"{name}.{n}" for n in self.props(_short(p.get("Type")), depth - 1, _seen | {type_name})]
        return out

    def navs(self, type_name: str) -> list[ET.Element]:
        out, t, n = [], self.types.get(type_name), 0
        while t is not None and n < 10:
            out += t.findall("e:NavigationProperty", NS)
            t, n = self.types.get(_short(t.get("BaseType", ""))), n + 1
        return out


def _doc(el: ET.Element) -> str:
    for ann in el.findall("e:Annotation", NS):
        if ann.get("Term", "").endswith("Description") and ann.get("String"):
            return ann.get("String")
    return ""


def operations_from_csdl(xml: bytes, service: str) -> dict[str, Operation]:
    m = Model(xml)
    ops: dict[str, Operation] = {}

    def add(kind: str, owner: str, name: str, op_name: str, http: str, inp: list[str], out: list[str], doc: str):
        key = f"{service} {kind} {owner}.{name}"
        ops[key] = Operation(service=service, name=op_name, api_version=service.split("-", 1)[1],
                             input_members=inp, output_members=out,
                             documentation=f"[{http}] {doc}"[:500], provider="graph", op_id=key,
                             action=f"{kind}:{owner}.{name}")

    for schema in m.schemas:
        for el in schema.findall("e:Action", NS) + schema.findall("e:Function", NS):
            is_action = el.tag.endswith("Action")
            params = el.findall("e:Parameter", NS)
            bound = el.get("IsBound") == "true" and params
            owner = _short(params[0].get("Type")) if bound else "root"
            if bound and params[0].get("Type", "").startswith("Collection("):
                owner += "[]"
            args = params[1:] if bound else params
            inp = []
            for p in args:
                inp.append(_cap(p.get("Name")))
                inp += [f"{_cap(p.get('Name'))}.{n}" for n in m.props(_short(p.get("Type")), 0)]
            rt = el.find("e:ReturnType", NS)
            out = m.props(_short(rt.get("Type")), 1) if rt is not None else []
            if rt is not None and not out:
                out = ["Value"]
            name = el.get("Name")
            kind = "action" if is_action else "function"
            path = f"/{owner.rstrip('[]')}{'/{id}' if bound and not owner.endswith('[]') else ''}/{name}"
            add(kind, owner, name, _cap(name), f"{'POST' if is_action else 'GET'} {path}", inp, out, _doc(el))

        for container in schema.findall("e:EntityContainer", NS):
            for es in container.findall("e:EntitySet", NS):
                t = _short(es.get("EntityType"))
                props = m.props(t)
                add("create", "root", es.get("Name"), "Create" + _cap(t), f"POST /{es.get('Name')}",
                    props, props, _doc(m.types.get(t, es)))

    for tname, t in m.types.items():
        if not t.tag.endswith("EntityType"):
            continue
        for nav in t.findall("e:NavigationProperty", NS):  # own navs only; inherited ones key on the base
            if not nav.get("Type", "").startswith("Collection("):
                continue
            target = _short(nav.get("Type"))
            nname = nav.get("Name")
            if nav.get("ContainsTarget") == "true":
                props = m.props(target)
                add("create", tname, nname, "Create" + _cap(_singular(nname)), f"POST /{tname}/{{id}}/{nname}",
                    props, props, _doc(m.types.get(target, nav)))
            else:
                add("addref", tname, nname, "Add" + _cap(_singular(nname)), f"POST /{tname}/{{id}}/{nname}/$ref",
                    ["@odata.id"], [], f"Add an existing {target} to {tname}.{nname}")
    return ops


class GraphSource:
    provider = "graph"

    def __init__(self, path):
        self.repo = GitRepo(path)
        self._cache: dict[tuple[str, str], dict[str, Operation]] = {}

    def service_dir(self, service: str) -> list[str]:
        v = service.split("-", 1)[1]
        return [f"schemas/{v}-Prod.csdl",
                f"clean_{v.replace('.', '')}_metadata/cleanMetadataWithDescriptions{v}.xml"]

    def _ops(self, ref: str, service: str) -> dict[str, Operation]:
        sha = None
        for path in self.service_dir(service):
            try:
                sha = self.repo.git("rev-parse", "--verify", "-q", f"{ref}:{path}").strip()
                break
            except RuntimeError:
                continue
        if not sha:
            raise RuntimeError(f"no Graph metadata for {service} at {ref}")
        if (sha, service) not in self._cache:
            self._cache[(sha, service)] = operations_from_csdl(self.repo.git("cat-file", "blob", sha, binary=True), service)
        return self._cache[(sha, service)]

    def operations(self, ref: str, services: set[str] | None = None) -> dict[str, Operation]:
        ops: dict[str, Operation] = {}
        for service in services or {f"graph-{v}" for v in VERSIONS}:
            try:
                ops.update(self._ops(ref, service))
            except RuntimeError:
                continue  # file absent at this ref
        return ops

    def op_at(self, ref: str, service: str, operation: str) -> Operation | None:
        """operation is "<kind> <owner>.<name>", e.g. "action application.addPassword"."""
        try:
            return self._ops(ref, service).get(f"{service} {operation}")
        except RuntimeError:
            return None
