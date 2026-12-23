# Rule changelog

Every change to `src/radar/rules.py` gets a dated entry: what changed, and whether it was
prompted by a ground-truth miss (if so, that primitive moves out of the holdout set).

## 2026-12-21
- Initial rule set: pass_role, credential_mint, code_exec, policy_mutation,
  cross_account_share, public_exposure, defense_evasion. Written before any backtest run.

## 2026-12-21 (later): GCP
- Added `GCP_RULES` in rules.py, applied only when `provider == "gcp"`, plus GCP-only
  mutating verbs (Generate, Sign, Submit, ...). The shared `RULES` and AWS scoring are
  unchanged; the AWS backtest was re-run after the refactor and gives the same per-primitive results.
- Written in the same sitting as data/ground_truth_gcp.toml, so the same hindsight caveat
  as the AWS set applies.

## 2026-12-22: noise fixes 1-3 (shared and GCP rules)
Prompted by the blind precision labels of both 12-month windows (not by ground-truth
misses). Precision on those two windows is therefore in-sample after this change; see
docs/PLAN.md for the out-of-sample window.
1. code_exec: bare `Invoke*` / `Execute*` / `Run*` names drop from +3 to +1, so they flag only
   with code-shaped input (+2). The named command/session ops keep +3. GCP keeps `RunJob/RunTask/RunBuild*`.
2. credential_mint names need a mint verb (Create/Generate/Get/Issue/Sign/...) and the
   credential noun at the end (optionally `For…/With…/From…`). New: any op starting with
   Delete/Revoke/Remove/Disable/Introspect/Verify/... never counts as minting. The GCP key rules are
   anchored the same way.
3. credential_mint outputs: `\w*Credentials` becomes exact names (`Credentials`,
   `RoleCredentials`, ...). For GCP, generic `Token`/`Secret` count only as top-level response fields.

## 2026-12-22 (later): Azure v1
- Added `AZURE_RULES`, applied only when `provider == "azure"`. They match the op's RBAC
  action (`Microsoft.X/type/.../verb`, case-insensitive) as well as names and members, and
  Azure read-only/mutating comes from the action verb (read / write / delete / action).
- Written from the 19 tune entries in data/ground_truth_azure.toml. A 30-entry holdout was
  written and committed to the file *before* the rules, then scored once: 18/30 (60%).
  That frozen number is the one to quote.

## 2026-12-22 (later): Azure v2
Prompted by the blind labels of the 2025-12-22 → 2026-12-22 Azure window (precision and the
unflagged sample are in-sample after this), and partly by the holdout misses (marked).
1. Shared `defense_evasion` name rule skipped for Azure (fired on Delete*Monitor/*Hub/*Rule).
2. Rotate/Reset/Refresh/Regenerate only mint when the response carries a credential.
3. POST output credentials exclude `Administrator*Password` (write-only field on resources
   that start/stop/restart return).
4. pass_role: `Identity.UserAssignedIdentities` on a write (the `.../assign/action` surface).
5. **After the holdout was scored** (holdout recall is in-sample from here): connection
   strings / app settings / callback URL list actions, deploymentScripts and scheduleRun,
   `*administrators` and `*roleBindings` writes, firewallRules writes, Defender pricings and
   policy exemptions writes.
Out-of-sample check on 2025-06-20 → 2025-12-22: precision 46% → 73%, one real primitive lost.

## 2026-12-22 (later): Microsoft Graph v1
- Added `GRAPH_RULES`, applied only when `provider == "graph"`. They match
  "<kind>:<owner>.<name>" (kind = action / function / create / addref) from sources/graph.py.
- Written from the 15 tune entries in data/ground_truth_graph.toml; the 17-entry holdout was
  written first and scored once: 11/17 (65%).
