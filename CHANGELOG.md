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
