"""Provider-neutral operation model and git access shared by all sources."""
from __future__ import annotations

import gzip
import json
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Operation:
    service: str
    name: str            # normalised PascalCase verb-first name the rules match on
    api_version: str
    input_members: list[str] = field(default_factory=list)
    output_members: list[str] = field(default_factory=list)
    documentation: str = ""
    provider: str = "aws"
    op_id: str = ""      # provider-native id (GCP method id); AWS uses service:name
    action: str = ""     # azure: RBAC action, e.g. Microsoft.Compute/virtualMachines/runCommand/action

    @property
    def key(self) -> str:
        return self.op_id or f"{self.service}:{self.name}"


class GitRepo:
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

    def ls(self, ref: str, path: str) -> list[str]:
        return self.git("ls-tree", "-r", "--name-only", ref, path).splitlines()

    def load_json(self, ref: str, path: str) -> dict:
        raw = self.git("show", f"{ref}:{path}", binary=True)
        if path.endswith(".gz"):
            raw = gzip.decompress(raw)
        return json.loads(raw)


def new_operations(old: dict[str, Operation], new: dict[str, Operation]) -> list[Operation]:
    return [op for key, op in sorted(new.items()) if key not in old]
