# primitive-radar

Watch cloud SDK model changes, flag new operations that look like attack-path primitives
(pass-role, credential minting, code execution, policy mutation, cross-account sharing,
public exposure, logging tampering), and **backtest the rules against history** to measure
recall and noise.

AWS (botocore) first. Azure and GCP are on the roadmap in [docs/PLAN.md](docs/PLAN.md).

## Quick start

```bash
git clone --filter=blob:none https://github.com/boto/botocore ../botocore
pip install -e .

radar diff     --repo ../botocore 1.35.0 1.36.0           # new ops between two releases
radar window   --repo ../botocore 1.34.0 1.36.0           # alert rate over a range
radar backtest --repo ../botocore --split 2022-01-01      # recall vs ground truth
```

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

1. **Diff**: read `botocore/data/<service>/<version>/service-2.json[.gz]` at two git refs
   with `git show`, then list operations that are new.
2. **Score**: regex rules over the op name and its input/output member names
   ([rules.py](src/radar/rules.py)). Every hit records why it fired. Read-only verbs are
   suppressed, except where they return credentials.
3. **Backtest**: for each primitive in [data/ground_truth_aws.toml](data/ground_truth_aws.toml),
   bisect botocore history to find the commit that introduced it, score it as modelled
   there, and report recall per category, split into a tuning set and a holdout set by date.

## Responsible use

This reads public SDK models and produces defensive triage. It does not touch any cloud account.

## License

MIT, see [LICENSE](LICENSE).
