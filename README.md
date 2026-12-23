<p align="center">
  <img src="docs/banner.png" alt="primitive-radar: spot new cloud attack primitives the day the SDK ships them" width="100%">
</p>

Cloud providers ship new APIs every week. Most are boring. Every so often one is a new way
to mint a credential, run code, or hand a service a role, and the SDK model files show it
the day it ships. Nobody reads those files. primitive-radar does.

## Why this exists

I build cloud detections off [control-plane chokepoints](https://tresscross.blog/building-cloud-control-plane-detections-with-chokepoints):
the finite set of API calls an attacker has to make to reach an outcome. The
[catalog](https://github.com/tresscross/cloud-detection-chokepoints) only knows the
chokepoints someone has already found. This is the piece that watches for new ones.

It diffs the AWS (botocore), GCP (Discovery), Azure (ARM) and Microsoft Graph (Entra ID) API
models between releases. It scores every
new operation against seven categories: pass-role, credential minting, code execution,
policy changes, cross-account sharing, public exposure and logging tampering. Every flag
says why it fired. Then it backtests itself against history, so you know how much to trust it.

## The problem

- **Attack-path tools know last year's edges.** A pathfinding graph learns a new privesc
  trick after someone writes it up. The SDK change was public months earlier.
- **Nobody reads 3,000 new APIs a year.** AWS shipped ~3,400 new operations in the last 12
  months, GCP ~1,900. This gets it down to a couple a week worth a human look.
- **Wildcards grow on their own.** A role with `sagemaker:*` picks up every new SageMaker
  action the day it ships, including the ones that run code. Nothing tells you the wildcard
  just got worse.

## Does it work

| | AWS | GCP | Azure | Entra ID (Graph) |
|---|---|---|---|---|
| Famous primitives caught (backtest) | 30 / 32 | 26 / 36 | 18 / 30 holdout\* | 11 / 17 holdout |
| Flags that are real (fresh window, blind labels) | 83% | 51% | 73% | 56–86% (few flags) |
| Share of *all* new primitives caught (estimated) | ~45% | ~35% | ~35% | ~12–15% |
| Real primitives surfaced per week | ~2 | ~1 | ~0.6 | ~0.1 |

\* Scored once, before any fixes. After the fixes it's 46/49 overall, but that's in-sample.

That third row is the honest one. The famous primitives have obvious names, so the rules catch
them. The long tail doesn't: a role passed on an update, role assignments buried in a resource body,
a product-specific way to switch off a security control. Rules catch roughly a third to a half of those.
Microsoft Graph is newer here, and the rules barely know its vocabulary yet.

The labels are model-made, and I wrote the rules knowing the answers, so treat this as a strong
first signal and not gospel. How each number was measured, and what it misses, is in
[docs/PLAN.md](docs/PLAN.md).

## Steal this

- **Write the detection before anyone needs it.** The AWS op name is the CloudTrail `eventName`.
  For GCP, the Audit Log `methodName` is usually the gRPC form of the call
  (`iam.projects.serviceAccounts.keys.create` logs as
  `google.iam.admin.v1.CreateServiceAccountKey`).
- **Check the flag against the chokepoint test.** If the attacker switches tools tomorrow, does a rule on this
  call still fire? If yes, it's a candidate for the catalog.
- **Deny new actions until someone's looked.** Feed flagged actions into an SCP or GCP IAM
  deny-policy review queue for sensitive OUs and folders. Test it in a sandbox first: deny
  policies break things.
- **Find out which wildcards just got worse.** Cross-reference this week's flags with roles that
  grant `service:*` or broad predefined roles.
- **Review new services before you turn them on.** The flagged ops are the shortlist: what can
  pass a role, mint a credential or run code.
- **Run it weekly.** `radar window` on the latest release as a scheduled job, posted to your
  team channel. Most weeks it's boring. That's the point.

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

Azure needs a full clone (lazy fetching is too slow for ~15,000 spec files). Entra ID reads
Microsoft Graph's OData schema:

```bash
git clone https://github.com/Azure/azure-rest-api-specs ../azure-specs
radar --provider azure window   --repo ../azure-specs <old-sha> <new-sha>
radar --provider azure backtest --repo ../azure-specs

git clone --filter=blob:none https://github.com/microsoftgraph/msgraph-metadata ../graph
radar --provider graph window   --repo ../graph <old-sha> <new-sha>
```

Set `RADAR_CACHE=/tmp/azure.pkl` to keep parsed Azure specs between runs.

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
   set reads both. Azure: every ARM spec, keyed by provider + method + path so the repo's
   reorganisations don't look like new APIs, plus each op's RBAC action. Graph: operations
   derived from the OData model (bound actions, new collections, `$ref` relationships like app owners).
2. **Score**: regex rules over the op name and its input/output member names
   ([rules.py](src/radar/rules.py)). Every hit records why it fired. Read-only verbs are
   suppressed, except where they return credentials.
3. **Backtest**: for each primitive in `data/ground_truth_<provider>.toml`,
   bisect the upstream history to find the commit that introduced it, score it as modelled
   there, and report recall per category, split into a tuning set and a holdout set.
4. **Measure**: blind-label every flag in a window plus a random sample of what wasn't flagged
   ([scripts/build_blind.py](scripts/build_blind.py), [scripts/score_window.py](scripts/score_window.py)).
   That gives precision and an estimate of what the rules miss.

## Responsible use

This reads public SDK models and produces defensive triage. It does not touch any cloud account.

## License

MIT, see [LICENSE](LICENSE).
