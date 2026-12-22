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
| 5a. GCP | Discovery docs from `googleapis/google-api-go-client` (history to 2013), same diff/score/backtest. GCP IAM permission diffs not yet. | MVP done |
| 5b. Azure | `Azure/azure-rest-api-specs` + RBAC role-definition diffs. | Later |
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

AWS backtest re-run after the GCP refactor: same per-primitive results, and apprunner now scores without the fetch error.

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

## GCP first run (2026-12-21, google-api-go-client HEAD 9fc99c2)

Raw output: [results/backtest-gcp-2026-12-21.txt](../results/backtest-gcp-2026-12-21.txt),
[results/gcp-window-v0.258.0-v0.319.0.txt](../results/gcp-window-v0.258.0-v0.319.0.txt),
labelling sheet [labels/gcp-window-v0.258.0-v0.319.0.csv](../labels/gcp-window-v0.258.0-v0.319.0.csv).

**Recall: 26/36 (72%).** Every method id in the ground truth was checked to exist first.
Same hindsight caveat as AWS: the GCP rules and ground truth were written together. Only 1
primitive falls after the 2022 split, so there is no holdout to speak of yet.

| Category | Caught | Note |
|---|---|---|
| credential_mint | 9/9 | |
| policy_mutation | 7/7 | |
| defense_evasion | 3/3 | |
| code_exec | 5/6 | notebooks instances.create flagged, but as pass_role |
| pass_role | 2/8 | see below |
| cross_account_share | 0/2 | expected: setIamPolicy looks the same whoever it grants to |
| public_exposure | 0/1 | same |

**The pass_role misses are one structural cause, not six rule gaps.** The service-account
field sits deeper than the one level of nesting the GCP parser reads:
`Template.Template.ServiceAccount` (Cloud Run), `Config.NodeConfig.ServiceAccount`
(Composer), `Config.GceClusterConfig.ServiceAccount` (Dataproc),
`HttpTarget.OidcToken.ServiceAccountEmail` (Cloud Scheduler). `compute.instances.setServiceAccount`
takes a bare `Email`. Deployment Manager passes the account inside a config file that no
model field shows, which is a real limit of model-only analysis. Not fixed yet: doing it
now would tune on the test set. Planned fix: walk schemas deeper for GCP and match
`ServiceAccount` anywhere in the path. Log it in the changelog, and treat those primitives as tuning data afterwards.

**The setIamPolicy limit is a good point for the post:** the model can say *a policy
changed* but not *it was granted to allUsers or another org*. That needs telemetry (Audit
Logs `SetIamPolicy` with `bindingDeltas`), not the API model, which is where stage 3 comes in.

**Noise: 107 of 1,862 new methods flagged over 12 months (v0.258.0 → v0.319.0), 5.7%, ~2/week.**
Close to AWS (5.4%). Not hand-labelled yet. From a skim, the clear noise is:
- `Run\w*` catching anything named run (`runEvaluationResultMetrics`, `reports.run`).
- `List*Token` reads (`enrollmentTokens.list`) scored as minting. The same read-only
  credential carve-out problem as AWS.
- `setIamPolicy` on low-value resources (`sslPolicies`), and `*Policies.patch` where
  "policy" means config, not IAM.

Worth a look: `redis.projects.locations.clusters.tokenAuthUsers.addAuthToken`,
`webcontentpublisher.users.generatePlatformSiteTokens`,
`iam.projects.locations.workloadIdentityPools.removeAttestationRule`.

## Both providers side by side

| | AWS | GCP |
|---|---|---|
| Ground truth caught | 30/32 (94%) | 26/36 (72%) |
| Flagged in 12 months | 184/3,386 (5.4%) | 107/1,862 (5.7%) |
| Main miss cause | case-sensitive member names | nesting depth of service-account fields |

## Precision (2026-12-21): blind labels

**Method.** Both sheets were labelled by three independent Claude subagents working *blind*:
each saw only the op id, its input/output members and the docs, shuffled, never the
predicted category or the rule reasons. They followed one written rubric (tp = belongs in a cloud attack-path
threat model, in one of the seven categories). I spot-checked a random 24 and agreed with all of
them on tp/fp. **These are model labels, not human ones.** Report them as such in the post,
and ideally have a human re-label a random 50 to measure agreement before quoting numbers.

| | AWS | GCP |
|---|---|---|
| Precision (tp / (tp+fp)) | **119/181 = 66%** | **51/102 = 50%** |
| Unsure (excluded) | 3 | 5 |
| tp with the predicted category right | 109/119 | 46/51 |
| Real primitives per week (approx.) | ~2.3 | ~1 |

Per predicted category:

| Category | AWS | GCP |
|---|---|---|
| pass_role | 60/60 (100%)* | 7/9 (78%) |
| policy_mutation | 24/35 (69%) | 23/32 (72%) |
| credential_mint | 23/45 (51%) | 14/32 (44%) |
| defense_evasion | 11/25 (44%) | 1/6 (17%) |
| code_exec | 5/20 (25%) | 8/25 (32%) |

\* **pass_role at 100% is partly definitional.** The rubric counts any caller-supplied
execution role as tp, and the labellers flagged that many are low-impact (a role that only
delivers a cost report or writes to a Kinesis stream). They estimated a stricter definition
(a passed role only counts when the caller also controls code or targets) would flip roughly 30% of them. 56 AWS
tps rest on pass_role alone, so under the strict reading AWS precision drops to roughly 55–58%. Pick one
definition for the post and state it.

**Where the noise comes from** (fp notes, both sheets), in fix order:
1. **code_exec `Invoke*` / `Run*` / `Execute*`** catches ML inference, agent invocations and
   report/export jobs (AWS 15/20 fp, GCP 17/25 fp). The single biggest precision win.
2. **credential_mint name rule isn't verb-aware.** "Token" anywhere in the name fires, so
   `DeleteTokenAuthUser`, `RevokeEnrollmentToken`, `GetVerificationToken` count. Restrict to
   mint verbs (Create/Generate/Get*Credentials/Sign/Issue) and drop Delete/Revoke/List.
3. **`\w*Credentials` output rule** fires on config objects (`InstagramCredentials`,
   `UserCredentials` in a list response, `Volumes.Secret`).
4. **"Policy" meaning configuration** (supply-chain policy, snapshot policy, rate-limit
   policy): AWS's top fp note (10). Hard to fix from the name alone. Possibly require a
   `Policy`/`PolicyDocument` member that holds JSON, or `Principal`-like fields.
5. **defense_evasion `Delete*Rule`** on business rules (auto-labelling, analysis rules).

Labellers also surfaced primitives the categories don't cover well: confused-deputy calls
that use stored credentials on your behalf (`connectors...executeHttpRequest`,
`credentialbroker:GetApiKey`), and credential *planting* (`workstations...pushCredentials`).
That may be worth an eighth category.

**Next:** apply fixes 1–3 as one dated rule change. Re-run both windows (labels carry
over; only newly flagged rows need labelling). Re-run both backtests to confirm recall doesn't drop.
That's the before/after table for the post.

## Rule change 2026-12-22: before / after

Fixes 1–3 from the precision section (CHANGELOG 2026-12-22): weak `Invoke/Execute/Run`
names, mint-verb-aware credential names (and never for Delete/Revoke/...), exact
credential output fields.

**Recall (ground truth): unchanged.** AWS 30/32, GCP 26/36. The only difference is
that `lambda:CreateFunctionUrlConfig` lost its spurious credential_mint tag.

**Precision, in-sample** (the 12-month windows whose labels motivated the fixes; optimistic):

| | Flagged | Precision | Real ones lost |
|---|---|---|---|
| AWS before → after | 184 → 147 | 66% → 80% | 4 of 119 |
| GCP before → after | 107 → 66 | 50% → 68% | 9 of 51 |

**Precision, out-of-sample**: the 6 months *before* those windows (AWS 1.38.42 → 1.42.15,
GCP v0.238.0 → v0.258.0). Never looked at while writing the fixes. The union of old- and new-rule
flags was labelled blind by fresh labellers using the same rubric. These are the numbers to quote.

| | Flagged | Precision | Real ones lost |
|---|---|---|---|
| AWS before → after | 93 → 71 | **65% → 83%** | 1 of 60 (`bedrock-agentcore:InvokeCodeInterpreter`) |
| GCP before → after | 50 → 38 | **43% → 51%** | 2 of 21 (SCIM tenant `tokens.list`, `tokens.undelete`) |

The AWS gain held out of sample, and old-rule precision is almost identical in both
windows (66% vs 65%), so the labelling looks consistent. The GCP gain is smaller out of
sample. GCP noise there is mostly `setIamPolicy` on resource types that don't matter for
access (backend buckets, reservation blocks, schema bundles), which fixes 1–3 don't touch.

**What the fixes cost, and the pattern behind it.** Every lost primitive fits one of two shapes:
- **A weak verb with a strong noun.** `InvokeCodeInterpreter` and `InvokeAgentRuntimeCommand` run
  caller code, but share the `Invoke*` verb with inference calls. A candidate fix is to restore +3
  when the name also contains `Code|Command|Shell|Script|Interpreter`.
- **Reads that return secrets.** `scimTenants.tokens.list`, `enrollmentTokens.list` and
  `authTokens.list` return token values. The read-only carve-out can't see that from the name.
  It needs the response schema, for example a list whose items carry a `Token`/`SecurityToken` field.

Both are candidates for the next dated change. Evaluate it on yet another fresh window,
because this 6-month window has now been seen.

Reproduce: `scripts/build_oos.py` (union blind sheet), `scripts/merge_labels.py`,
`scripts/score_oos.py`. Labelled fresh-window sheets are in [labels/oos/](../labels/oos/).
