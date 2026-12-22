"""Deterministic risk rules for new cloud API operations.

Every rule is a regex over the operation name or its input/output member names, and every
hit records why it fired, so each flag (and each miss) can be explained in the write-up.
Change these only with a dated entry in CHANGELOG.md (see docs/PLAN.md, hindsight bias).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .botocore_models import Operation

READ_ONLY = re.compile(r"^(Describe|List|Get|Search|Lookup|Batch(Get|Describe)|Head|Check|Validate|Preview|Estimate)")
MUTATING = re.compile(r"^(Create|Put|Update|Modify|Attach|Associate|Add|Set|Start|Run|Send|Execute|Invoke|Enable|Grant|Register|Import|Replace|Authorize|Share|Copy|Restore|Accept)")

# (category, where, pattern, weight). where: name | input | output
RULES: list[tuple[str, str, str, int]] = [
    # Identity delegation: the caller hands a role to a service (iam:PassRole surface).
    ("pass_role", "input", r"(^|\.)(\w*RoleArn|\w*RoleARN|ExecutionRole\w*|ServiceRole\w*|IamRole\w*|InstanceProfile\w*|\w*ResourceRoleArn)$", 3),
    # Credential / token minting or handing out access material.
    ("credential_mint", "name", r"(Token|Credential|AccessKey|Password|LoginProfile|PresignedUrl|PresignedDomainUrl|SignedUrl|SessionToken|AuthorizationToken|SSHPublicKey|ApiKey)s?\w*$", 3),
    ("credential_mint", "output", r"(^|\.)(SecretAccessKey|SessionToken|AccessToken|Password|PasswordData|AuthorizedUrl|PresignedUrl|AuthorizationToken|\w*Credentials)$", 3),
    ("credential_mint", "input", r"(^|\.)(SSHPublicKey|PublicKey|SshPublicKey|PublicKeys)$", 2),
    # Arbitrary code / command execution on compute the attacker doesn't otherwise reach.
    ("code_exec", "name", r"^(SendCommand|ExecuteCommand|StartSession|StartBuild|StartAutomationExecution|RunTask|Invoke\w*|Execute\w*|StartJobRun|RunJob\w*|StartNotebook\w*)$", 3),
    ("code_exec", "input", r"(^|\.)(Command|Commands|Script|ScriptLocation|Code|ZipFile|UserData|EntryPoint|Buildspec\w*|OnCreate|OnStart|LifecycleConfig\w*|Handler)$", 2),
    # Resource / trust policy mutation.
    ("policy_mutation", "name", r"^(Put\w*Policy|Attach\w*Policy|Update\w*Policy|Set\w*Policy|AddPermission|Grant\w*|Create\w*Grant|Associate\w*Policy|Create(Access|Policy)Entry|CreateAccessEntry|UpdateAssumeRolePolicy)$", 3),
    ("policy_mutation", "input", r"(^|\.)(Policy|PolicyDocument|ResourcePolicy|AssumeRolePolicyDocument|PolicyText|Principal|PrincipalArn)$", 2),
    # Cross-account sharing.
    ("cross_account_share", "name", r"(Share|ResourceShare|Modify\w*Attribute|Invitation)\w*$", 2),
    ("cross_account_share", "input", r"(^|\.)(AccountIds?|Principals|UserIds|TargetAccount\w*|ExternalAccount\w*|SharedAccounts|CreateVolumePermission|LaunchPermission)$", 2),
    # Public exposure of something previously private.
    ("public_exposure", "name", r"(Url(Config)?|PublicAccess\w*|Endpoint\w*Public|PublicEndpoint)\w*$", 2),
    ("public_exposure", "input", r"(^|\.)(AuthType|PublicAccess\w*|Public|IsPublic|PubliclyAccessible|Cors)$", 2),
    # Logging / detection control-plane mutators.
    ("defense_evasion", "name", r"^(Delete|Stop|Disable|Update|Put|Remove|Deregister)\w*(Trail|Logging|LogGroup|Logs?|Detector|Monitor\w*|FlowLogs|Findings?Filter|Recorder|EventSelectors|InsightSelectors|Alarm|Rule|Hub|Standards|SecurityConfiguration)\w*$", 3),
]

COMPILED = [(c, w, re.compile(p), wt) for c, w, p, wt in RULES]

# A category needs this much evidence to count. Name-level rules carry their own weight;
# member-only hits need to be on a mutating op to matter.
FLAG_THRESHOLD = 3


@dataclass
class Score:
    op: Operation
    categories: dict[str, int] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)

    @property
    def flagged(self) -> bool:
        return any(v >= FLAG_THRESHOLD for v in self.categories.values())

    @property
    def total(self) -> int:
        return sum(self.categories.values())

    def top(self) -> list[str]:
        return [c for c, v in sorted(self.categories.items(), key=lambda kv: -kv[1]) if v >= FLAG_THRESHOLD]


def score(op: Operation) -> Score:
    s = Score(op)
    read_only = bool(READ_ONLY.match(op.name))
    mutating = bool(MUTATING.match(op.name))
    fields = {"name": [op.name], "input": op.input_members, "output": op.output_members}

    for category, where, rx, weight in COMPILED:
        # Input-member evidence on a read-only call is noise (e.g. DescribeX(RoleArn=...)).
        if where == "input" and read_only:
            continue
        # Output credential evidence is the one thing read-only calls *can* leak (GetPasswordData).
        for value in fields[where]:
            if rx.search(value):
                w = weight if (where != "input" or mutating) else max(weight - 1, 1)
                s.categories[category] = s.categories.get(category, 0) + w
                s.reasons.append(f"{category}: {where} '{value}' (+{w})")
                break  # one hit per rule
    # Read-only name hits only count for credential minting (Get*Token etc).
    if read_only:
        for c in list(s.categories):
            if c not in ("credential_mint",):
                s.categories[c] = min(s.categories[c], FLAG_THRESHOLD - 1)
    return s
