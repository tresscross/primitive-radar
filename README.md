<p align="center">
  <img src="docs/banner.png" alt="primitive-radar: spot new cloud attack primitives the day the SDK ships them" width="100%">
</p>

**primitive-radar** watches cloud SDK model changes, flags new operations that look like
attack-path primitives, and **backtests its own rules against history** so you know how
much to trust it. Supports **AWS** (botocore) and **GCP** (Discovery documents).

## Explain it like I'm five

Imagine your cloud account is a big house. Every week the builders (AWS, Google) add new
doors to it. Most are boring closet doors: a new report setting, a new dashboard. But
now and then they add a door that leads straight into the vault. It might mint a key, run
any code you hand it, or quietly switch off the security cameras.

The builders *do* publish blueprints for every door: the SDK model files. They just
don't circle the dangerous ones. primitive-radar reads each new blueprint, circles
the doors that look like vault doors, and says why.

### What problem does this solve?

- **Attack-path tools know yesterday's doors.** Graph tools that map "how could someone
  escalate in this account" only learn a new trick after someone writes it up. The SDK
  change is public on day one; the writeup can take months.
- **Nobody reads 3,000 new APIs a year.** AWS added ~3,400 operations in the last 12
  months, GCP ~1,900. primitive-radar cuts that to a handful a week worth a human look.
- **Wildcards grow on their own.** A role with `sagemaker:*` or `roles/editor` gets
  every new action the day it ships. Today's harmless wildcard can hand out a credential-minting
  call tomorrow, and nothing tells you.

### How well does it work?

Measured, not vibes (details in [docs/PLAN.md](docs/PLAN.md)):

| | AWS | GCP |
|---|---|---|
| Known abuse primitives caught (backtest) | 30 / 32 | 26 / 36 |
| Flagged that are real primitives (fresh window, blind labels) | 83% | 51% |
| Real primitives surfaced per week | ~2 | ~1 |

The labels are model-made and the rules were written by people who knew the answers, so
treat these as a strong first signal, not gospel. The limits are written up honestly in the plan.

### Ways to use it in your environment

- **Detection engineering.** Each flagged op is a candidate detection before anyone abuses
  it. The AWS op name is the CloudTrail `eventName`. For GCP, the Audit Log `methodName` is
  usually the gRPC form of the same call (`iam.projects.serviceAccounts.keys.create` logs as
  `google.iam.admin.v1.CreateServiceAccountKey`). Run the weekly diff, then write or tune the
  rule for the new event in your SIEM.
- **Guardrails for brand-new actions.** Feed flagged actions into an AWS SCP or GCP IAM deny
  policy review queue. Deny by default in sensitive OUs/folders until someone has looked.
  Try it in a sandbox first: deny policies break things.
- **Wildcard audits.** Cross-reference flagged ops with roles that grant `service:*`, `*` or
  broad predefined roles, to see exactly which wildcards just became more dangerous this week.
- **Threat modelling new services.** When a team asks to enable a new service, the flagged
  ops are the shortlist for the review: what can pass a role, mint a credential, or run code.
- **Authorized red team / pentest prep.** Fresh primitives that defenders and tooling may
  not cover yet. Use them only in engagements you're scoped and authorized for.
- **Feeding attack-path tools.** Flagged ops with their category are candidate new edges for
  pathfinding graphs and privilege-escalation catalogues.
- **A weekly "what changed" digest.** Run `radar window` on the latest release as a scheduled
  job, and post the flagged list to your team channel.

## Quick start

```bash
git clone --filter=blob:none https://github.com/boto/botocore ../botocore
pip install -e .

radar diff     --repo ../botocore 1.35.0 1.36.0           # new ops between two releases
radar window   --repo ../botocore 1.34.0 1.36.0           # alert rate over a range
radar backtest --repo ../botocore --split 2022-01-01      # recall vs ground truth
```

GCP works the same way against `googleapis/google-api-go-client`, which vendors every
Discovery document with history back to 2013:

```bash
git clone --filter=blob:none https://github.com/googleapis/google-api-go-client ../gcp-go
radar --provider gcp window   --repo ../gcp-go v0.258.0 v0.319.0
radar --provider gcp backtest --repo ../gcp-go --split 2022-01-01
```

Blobless clones fetch files on demand, so a first run is slow and a flaky proxy can drop
fetches (git calls retry). Alpha API versions are skipped for GCP.

### Labelling flagged ops (precision)

```bash
radar window --repo ../botocore 1.42.15 1.45.6 --sheet labels/window-1.42.15-1.45.6.csv
# fill in label (tp | fp | unsure), correct_category, notes, in any spreadsheet app, save as CSV
radar precision labels/window-1.42.15-1.45.6.csv
```

`tp` means a real attack-path primitive, whatever category the rules gave it. Regenerating
the sheet after a rule change keeps labels already filled in. Rules for labelling are in
[src/radar/labels.py](src/radar/labels.py).

Python 3.11+, no runtime dependencies. Tests: `PYTHONPATH=src python3 -m unittest discover -s tests`.

## How it works

1. **Diff**: read each provider's API models at two git refs with `git show`, then list
   operations that are new. AWS: `botocore/data/<service>/<version>/service-2.json[.gz]`.
   GCP: `<api>/<version>/<api>-api.json`; method names are normalised to verb-first
   PascalCase (`serviceAccounts.keys.create` → `CreateServiceAccountKey`) so one rule
   set reads both.
2. **Score**: regex rules over the op name and its input/output member names
   ([rules.py](src/radar/rules.py)). Every hit records why it fired. Read-only verbs are
   suppressed, except where they return credentials.
3. **Backtest**: for each primitive in [data/ground_truth_aws.toml](data/ground_truth_aws.toml)
   or [data/ground_truth_gcp.toml](data/ground_truth_gcp.toml),
   bisect the upstream history to find the commit that introduced it, score it as modelled
   there, and report recall per category, split into a tuning set and a holdout set by date.

## Responsible use

This reads public SDK models and produces defensive triage. It does not touch any cloud account.

## License

MIT, see [LICENSE](LICENSE).
