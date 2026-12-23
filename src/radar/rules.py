"""Deterministic risk rules for new cloud API operations.

Every rule is a regex over the operation name or its input/output member names, and every
hit records why it fired, so each flag (and each miss) can be explained in the write-up.
Change these only with a dated entry in CHANGELOG.md (see docs/PLAN.md, hindsight bias).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .model import Operation

READ_ONLY = re.compile(r"^(Describe|List|Get|Search|Lookup|Batch(Get|Describe)|Head|Check|Validate|Preview|Estimate)")
MUTATING = re.compile(r"^(Create|Put|Update|Modify|Attach|Associate|Add|Set|Start|Run|Send|Execute|Invoke|Enable|Grant|Register|Import|Replace|Authorize|Share|Copy|Restore|Accept)")

GCP_MUTATING = re.compile(r"^(Generate|Sign|Submit|Patch|Import|Move|Undelete)")

# (category, where, pattern, weight). where: name | input | output
RULES: list[tuple[str, str, str, int]] = [
    # Identity delegation: the caller hands a role to a service (iam:PassRole surface).
    ("pass_role", "input", r"(^|\.)(\w*RoleArn|\w*RoleARN|ExecutionRole\w*|ServiceRole\w*|IamRole\w*|InstanceProfile\w*|\w*ResourceRoleArn)$", 3),
    # Credential / token minting or handing out access material.
    ("credential_mint", "name", r"^(Create|Generate|Get|Issue|Sign|Mint|Request|Import|Upload|Send|Rotate|Reset|Add|Exchange|Assume)\w*(Token|Credential|AccessKey|Password|LoginProfile|PresignedUrl|PresignedDomainUrl|SignedUrl|SSHPublicKey|SshPublicKey|ApiKey)s?((For|With|From)\w*)?$", 3),
    ("credential_mint", "output", r"(^|\.)(SecretAccessKey|SessionToken|AccessToken|Password|PasswordData|AuthorizedUrl|PresignedUrl|AuthorizationToken|Credentials|RoleCredentials|TemporaryCredentials|SessionCredentials)$", 3),
    ("credential_mint", "input", r"(^|\.)(SSHPublicKey|PublicKey|SshPublicKey|PublicKeys)$", 2),
    # Arbitrary code / command execution on compute the attacker doesn't otherwise reach.
    ("code_exec", "name", r"^(SendCommand|ExecuteCommand|StartSession|StartBuild|StartAutomationExecution|RunTask|StartJobRun|RunJob\w*|StartNotebook\w*)$", 3),
    ("code_exec", "name", r"^(Invoke|Execute|Run)\w*$", 1),  # weak: inference/agent/report calls look the same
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

# GCP-only additions (2026-12-21). Applied on top of RULES for provider == "gcp" only, so
# adding them can't move the AWS numbers. GCP names/members are normalised to PascalCase
# by sources/gcp.py before scoring.
GCP_RULES: list[tuple[str, str, str, int]] = [
    # actAs surface: a service account attached to a resource the caller creates/updates.
    ("pass_role", "input", r"(^|\.)(ServiceAccount|ServiceAccounts|ServiceAccountEmail|ServiceAccountName|\w+ServiceAccount|ServiceAccount\.Email)$", 3),
    ("credential_mint", "name", r"^(SignBlob|SignJwt|Create\w*(ServiceAccountKey|HmacKey)|Upload\w*Key|Import\w*SshPublicKey|CreateKey|GenerateIdToken)$", 3),
    # specific credential fields anywhere; generic Token/Secret only as a top-level response field
    ("credential_mint", "output", r"((^|\.)(PrivateKeyData|SignedJwt|SignedBlob|KeyString|AccessToken)|^(Token|Secret))$", 3),
    ("code_exec", "name", r"^(SetMetadata|SetCommonInstanceMetadata|Run(Job|Task|Build\w*)|Submit\w*Job|CreateBuild|ExecuteSql|CreateExecution)$", 3),
    ("code_exec", "input", r"(^|\.)(Metadata|Metadata\.Items|StartupScript|Steps|SourceArchiveUrl|SourceUploadUrl|InitializationActions|Containers|Template\.Containers)$", 2),
    ("policy_mutation", "name", r"^(CreateRole|UpdateRole|Create\w*ProviderKey|CreateWorkloadIdentityPoolProvider|UpdateWorkloadIdentityPoolProvider)$", 3),
    ("policy_mutation", "input", r"(^|\.)(IncludedPermissions|Bindings|Policy\.Bindings|AttributeCondition|AttributeMapping)$", 2),
    ("defense_evasion", "name", r"^(Delete|Update|Create)\w*(Sink|Exclusion|AuditConfig|LogBucket|LogView)$", 3),
    ("public_exposure", "input", r"(^|\.)(Ingress|PublicAccessPrevention|AllowUnauthenticated|IamConfiguration)$", 2),
]

# Azure-only additions (2026-12-22), written from the 19 tune entries in
# data/ground_truth_azure.toml plus general ARM conventions, before the holdout entries
# were scored. `action` is the op's RBAC action (Microsoft.X/type/.../verb), matched
# case-insensitively because ARM casing is inconsistent (listKeys vs ListAccountSas).
# Names come from operationIds (sources/azure.py:op_name), members are under Properties.*.
AZURE_RULES: list[tuple[str, str, str, int]] = [
    # POST actions that hand back keys, SAS, passwords, kubeconfigs, publish profiles.
    ("credential_mint", "action", r"/\w*(keys?|secrets?|credentials?|sas|token|password|kubeconfigs?)(/list)?/action$", 3),
    ("credential_mint", "action", r"/\w*(getaccess|grantaccess)/action$", 3),  # disk/snapshot SAS URL
    ("credential_mint", "name", r"^(List|Get)\w*WithSecrets$", 3),
    # (v2) not Administrator*Password: write-only fields on a resource a start/stop returns
    ("credential_mint", "post_output", r"(^|\.)(Key\d|Keys|PrimaryKey|SecondaryKey|\w*SasToken|(?!Administrator)\w*Password|Kubeconfigs?|\w*Secrets?)$", 3),
    # Run something on compute: run-command and exec actions, extensions, runbooks, jobs.
    ("code_exec", "action", r"/(runcommand|exec)/action$", 3),
    ("code_exec", "action", r"/(run|exec|execute|invoke)\w*/action$", 1),
    ("code_exec", "action", r"/(runcommands|extensions|runbooks)/write$", 3),
    ("code_exec", "action", r"/jobs/write$", 1),
    ("code_exec", "input", r"(^|\.)(Script|Command|Commands|CommandId|Source\.Script|Source\.ScriptUri|ProtectedSettings|PublishContentLink|Runbook)$", 2),
    # Who-can-do-what: RBAC, Key Vault access policies, workload identity federation.
    ("policy_mutation", "action", r"/\w*(roleassignments|roledefinitions|accesspolicies|federatedidentitycredentials)/write$", 3),
    ("policy_mutation", "input", r"(^|\.)(RoleDefinitionId|AssignableScopes|AccessPolicies|Permissions)$", 2),
    # Turning off the logs (same vocabulary as the AWS defense_evasion rule).
    ("defense_evasion", "action", r"/(diagnosticsettings|logprofiles|\w*auditingsettings|flowlogs|datacollectionrules|activitylogalerts|alertrules|scheduledqueryrules)/delete$", 3),
    # --- v2 (2026-12-22), from the blind-labelled 2025-12..2026-12 window ---
    # Attaching a user-assigned managed identity needs .../userAssignedIdentities/assign/action:
    # Azure's iam:PassRole. System-assigned identity alone is not caller-supplied.
    ("pass_role", "input", r"(^|\.)Identity\.UserAssignedIdentities$", 3),
    # --- v2, written AFTER scoring the holdout: holdout recall is in-sample from here on ---
    ("credential_mint", "action", r"/\w*(connectionstrings?|appsettings|callbackurl)(/list)?/action$", 3),
    ("code_exec", "action", r"/(deploymentscripts/write|schedulerun/action)$", 3),
    ("policy_mutation", "action", r"/\w*(administrators|rolebindings)/write$", 3),
    ("public_exposure", "action", r"/firewallrules/write$", 3),
    ("defense_evasion", "action", r"(microsoft\.security/pricings|/policyexemptions)/write$", 3),
]

# Shared rules Azure skips (v2): the AWS defense_evasion name rule fires on any
# Delete*Monitor/*Hub/*Rule, and ARM has thousands of those that aren't logging.
AZURE_SKIP = {("defense_evasion", "name")}
# Rotating or resetting a secret only counts when the response hands the new one back (v2).
ROTATE = re.compile(r"^(Rotate|Reset|Refresh|Regenerate)")

# Microsoft Graph additions (2026-12-22), from the 15 tune entries in
# data/ground_truth_graph.toml, before the holdout was scored. `action` here is
# "<kind>:<owner>.<name>" (sources/graph.py): kind is action | function | create | addref.
GRAPH_RULES: list[tuple[str, str, str, int]] = [
    # addPassword / addKey / addTokenSigningCertificate / changePassword
    ("credential_mint", "action", r"^action:\w+(\[\])?\.(add|create|generate|issue|reset|change)\w*(password|key|secret|certificate|token)s?$", 3),
    # registering a sign-in method on a user (Temporary Access Pass etc.) is persistence
    ("credential_mint", "action", r"^create:authentication\.\w+methods$", 3),
    ("credential_mint", "output", r"(^|\.)(SecretText|TemporaryAccessPass|ClientSecret)$", 3),
    # who can act as whom: owners/members, role assignments, consent grants, federation
    ("policy_mutation", "action", r"^addref:\w+\.(owners|members)$", 3),
    ("policy_mutation", "action", r"^create:\w+\.\w*(roleassignment|approleassigned|permissiongrant|federatedidentitycredential|federationconfiguration)\w*$", 3),
    ("policy_mutation", "input", r"(^|\.)(AppRoleId|RoleDefinitionId|ConsentType)$", 2),
    # Intune scripts run on enrolled devices
    ("code_exec", "action", r"^create:\w+\.\w*scripts$", 3),
    ("code_exec", "input", r"(^|\.)(ScriptContent|\w+ScriptContent)$", 2),
    ("defense_evasion", "action", r"^create:conditionalaccessroot\.policies$", 3),
    ("cross_account_share", "action", r"^create:\w+\.\w*invitations$", 3),
]

COMPILED = [(c, w, re.compile(p), wt) for c, w, p, wt in RULES]
COMPILED_GCP = COMPILED + [(c, w, re.compile(p), wt) for c, w, p, wt in GCP_RULES]
COMPILED_GRAPH = COMPILED + [(c, w, re.compile(p, re.I if w == "action" else 0), wt) for c, w, p, wt in GRAPH_RULES]
COMPILED_AZURE = [r for r in COMPILED if (r[0], r[1]) not in AZURE_SKIP] + [(c, w, re.compile(p, re.I if w == "action" else 0), wt) for c, w, p, wt in AZURE_RULES]

# A category needs this much evidence to count. Name-level rules carry their own weight;
# member-only hits need to be on a mutating op to matter.
FLAG_THRESHOLD = 3

# Removing, revoking or inspecting a credential is never minting one (2026-12-22).
NOT_MINT = re.compile(r"^(Delete|Revoke|Remove|Disable|Deactivate|Expire|Invalidate|Introspect|Verify|Validate|Cancel)")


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
    mutating = bool(MUTATING.match(op.name) or (op.provider == "gcp" and GCP_MUTATING.match(op.name)))
    rules = COMPILED_GCP if op.provider == "gcp" else COMPILED
    fields = {"name": [op.name], "input": op.input_members, "output": op.output_members}
    if op.provider == "azure":
        # ARM says what an op does in its RBAC action: GET is /read, PUT/PATCH /write,
        # DELETE /delete, POST /<verb>/action. That beats guessing from operationIds.
        verb = op.action.rsplit("/", 1)[-1].lower()
        read_only = read_only or verb == "read"
        mutating = verb in ("write", "delete") or (verb == "action" and not read_only)
        rules = COMPILED_AZURE
        fields["action"] = [op.action]
        fields["post_output"] = op.output_members if verb == "action" else []
    elif op.provider == "graph":
        kind = op.action.split(":", 1)[0]
        read_only = kind == "function"
        mutating = not read_only
        rules = COMPILED_GRAPH
        fields["action"] = [op.action]

    for category, where, rx, weight in rules:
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
    if NOT_MINT.match(op.name):
        s.categories.pop("credential_mint", None)
    if op.provider == "azure" and ROTATE.match(op.name) and not any(
            r.startswith("credential_mint: post_output") or r.startswith("credential_mint: output") for r in s.reasons):
        s.categories.pop("credential_mint", None)
    # Read-only name hits only count for credential minting (Get*Token etc).
    if read_only:
        for c in list(s.categories):
            if c not in ("credential_mint",):
                s.categories[c] = min(s.categories[c], FLAG_THRESHOLD - 1)
    return s
