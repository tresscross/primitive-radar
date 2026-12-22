# primitive-radar — plan

Turn upstream cloud API changes into attack-path threat-model candidates, and prove it
works by backtesting against history instead of anecdotes.

## Thesis (what the blog post argues)

New cloud APIs ship weekly. Static attack-path tools (graphs of *known* privesc edges)
learn about a new primitive only after someone writes it up. The SDK model diff is the
earliest public signal, and most of the triage can be done deterministically. An LLM
is only needed for the last step (where in the kill chain, what telemetry, how abusable).

## Pipeline

| Stage | What | Status |
|---|---|---|
| 1. Watch | Diff `boto/botocore` service models between two git refs. List new operations with their input/output members. | MVP done |
| 2. Filter | Deterministic rules score each new op into chokepoint categories (pass-role, credential mint, code exec, policy mutation, cross-account share, public exposure, defense evasion). | MVP done |
| 3. Map | LLM step: for flagged ops only, propose attack-path placement (ATT&CK Cloud, `aws/aws-threat-models`), expected CloudTrail event, abusability. Structured JSON output. | Not started |
| 4. Backtest | Ground-truth list of well-known primitives. Find the commit that introduced each one, score it as of that commit, report recall per category and alert rate over a time window. | MVP done |
| 5. Azure / GCP | `Azure/azure-rest-api-specs` + RBAC role diffs; GCP Discovery docs + IAM permission changes. | Later |
| 6. Run on a schedule | GitHub Action that diffs each new botocore release and opens an issue / writes a feed. | Later |

## Metrics for the post

- **Recall** on ground truth, per category, with a per-miss explanation (why the rule missed it).
- **Alert rate**: share of all new ops in a window (say 12 months) that get flagged. The number
  a human has to read per week is what matters.
- **Rules-only vs rules + LLM**: does the LLM step lower the alert rate without losing recall?
  Keep the LLM out of the recall path, so a model having memorised the answer can't
  inflate the score. Report it as a re-ranker only.

## Honesty traps to avoid

- **Hindsight bias in the rules.** If I write a rule after looking at a ground-truth miss,
  that is fitting the test set. Split ground truth: tune on primitives before 2022, report on
  2022 and later. Log every rule change in the changelog with a date.
- **LLM contamination.** The model has read the writeups. Only use it after the deterministic
  filter, and don't count its output toward recall.
- **"Introduced" ≠ "first in botocore".** Ops present in a service's first model commit were
  introduced with the service. Report those separately.

## Blog outline (draft)

1. The gap: attack-path graphs know yesterday's edges.
2. The signal: SDK models as a changelog of capabilities, with examples.
3. Rules, not vibes: the categories and why each one is a chokepoint.
4. Backtest: method, recall table, alert rate, the misses and what they teach.
5. Where the LLM helps (and where it lies).
6. Running it weekly + what it found that's new (the payoff section).
7. Repo link, limitations, Azure/GCP next.

## Before publishing on personal GitHub

- Check employer outside-work / IP policy, since this overlaps with day-job security work.
- Only public upstream data in the repo: no employer telemetry, account IDs or internal detections.
- License (MIT or Apache-2.0) and a short responsible-use note in the README.

## First real run (2026-12-21, botocore HEAD a0995f4)

Raw output: [results/backtest-2026-12-21.txt](../results/backtest-2026-12-21.txt) (apprunner was an
ERR from a dropped fetch there; a rerun scored it as a hit),
[results/window-1.42.15-1.45.6.txt](../results/window-1.42.15-1.45.6.txt).

**Recall: 30/32**, but read it with these caveats before quoting it:
- 19 of the 32 are "born with service", and 2015-04-27 is the start of botocore's data
  history, not when AWS shipped those APIs. Of the 13 introduced later, the rules caught 12.
- The rules and the ground truth were written in the same sitting by someone who knew these
  primitives. Only 3 primitives fall after the 2022 split. **This is not yet a real holdout.**
  Fix: freeze the rules, then build a holdout list from an outside source (pathfinding tools,
  published privesc lists) for primitives from 2023 onward.
- Introduction dates check out where public: ecs:ExecuteCommand 2021-03-15 (ECS Exec launch),
  eks:CreateAccessEntry 2023-12-18, lambda:CreateFunctionUrlConfig 2021-11-19.

**Misses (not fixed, on purpose):**
- `ram:CreateResourceShare`: members are lower camelCase (`principals`) and the member
  regexes are case-sensitive PascalCase. Probably a real bug across many services.
- `sagemaker:CreateNotebookInstanceLifecycleConfig`: only member evidence (`OnCreate`, +2)
  and that's below the threshold of 3. The code lives in a nested `Content` field.

**Noise: 184 of 3,386 new ops flagged over 12 months (1.42.15 → 1.45.6), 5.4%, ~3.5/week.**
Not hand-labelled yet. Patterns seen while skimming:
- Read-only names that still trip credential_mint: `List*CredentialProviders`, `List*Pools`.
- `Revoke*Token` scored as minting.
- defense_evasion `Delete*Rule` / `Update*Rule` in services unrelated to logging (cleanrooms, rtbfabric).
- `Invoke*` inference endpoints scored as code_exec.
- `Cors.AllowCredentials` output member tripping credential_mint (seen on lambda:CreateFunctionUrlConfig).

Flags worth a look for the "what's new" section: `lambda-microvms:CreateMicrovmShellAuthToken`,
`signin:CreateOAuth2TokenWithIAM`, `credentialbroker:GetOAuthToken`,
`account-access-runtime:GetRoleCredentials`, `lakeformation:GetTemporaryDataLocationCredentials`,
`emr:StartSession`.

**Next:** hand-label the 184 in [labels/window-1.42.15-1.45.6.csv](../labels/window-1.42.15-1.45.6.csv) for precision, then fix the case bug and the noise patterns as
dated changelog entries, then rerun on a fresh holdout.
