"""Do file moves/renames create fake "new" Azure ops? Usage: azure_moves.py REPO OLD_REF NEW_REF PROVIDER... (PYTHONPATH=src)"""
import json, sys
from radar.sources.azure import AzureSource, operations_from_spec

repo, old_ref, new_ref, *providers = sys.argv[1:]
src = AzureSource(repo)

def load(ref, prov):
    by_key, naive, opids = {}, set(), set()
    for path in src._files(ref, prov):
        try:
            spec = json.loads(src.repo.git("show", f"{ref}:{path}"))
        except Exception:
            continue
        for path_item in {**spec.get("paths", {}), **spec.get("x-ms-paths", {})}.values():
            if isinstance(path_item, dict):
                for m, op in path_item.items():
                    if isinstance(op, dict) and op.get("operationId"):
                        naive.add((path, op["operationId"]))
        for k, op in operations_from_spec(spec).items():
            if op.service.lower() == prov.lower():
                by_key[k] = op
                opids.add(op.name)
    return by_key, naive, opids

for prov in providers:
    ok, on, oi = load(old_ref, prov)
    nk, nn, ni = load(new_ref, prov)
    new_keys = [k for k in nk if k not in ok]
    renamed = [k for k in new_keys if nk[k].name in oi]
    naive_new = len(nn - on)
    print(f"{prov}: ops {len(ok)} -> {len(nk)} | new by content key {len(new_keys)} | "
          f"of those, name already existed {len(renamed)} | naive (file,operationId) new {naive_new}")
    for k in renamed[:4]:
        print("   name-existed:", nk[k].name, "|", k[:110])
