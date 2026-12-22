# Rule changelog

Every change to `src/radar/rules.py` gets a dated entry: what changed, and whether it was
prompted by a ground-truth miss (if so, that primitive moves out of the holdout set).

## 2026-12-21
- Initial rule set: pass_role, credential_mint, code_exec, policy_mutation,
  cross_account_share, public_exposure, defense_evasion. Written before any backtest run.
