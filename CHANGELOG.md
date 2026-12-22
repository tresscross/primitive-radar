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
