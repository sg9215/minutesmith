# Contributing to minutesmith

Thanks for considering a contribution. This project has a strict
philosophy: it is a deterministic compiler with security-first
engineering - changes must preserve both properties.

## Ground rules

1. **Determinism is a contract.** Same transcript + same `--date` must
   produce byte-identical output. No wall-clock reads, no randomized
   iteration order (sets/dicts in loops), no run timestamps in outputs.
   Every change to output bytes must update `examples/` via
   `bash examples/make-examples.sh` and bump the minor version.
2. **No new dependencies.** Stdlib only, Python >= 3.10. If a feature
   needs a dependency, the feature is out of scope.
3. **Untrusted data stays data.** New detection patterns quote and flag;
   they never branch into execution, network, or file mutation based on
   transcript content. Keep the data/instruction separation absolute.
4. **Every heuristic needs a test.** New owner rules, date expressions,
   completion patterns or flag codes come with tests covering the hit
   and at least one near-miss. New finding codes get a section in
   `references/finding-codes.md`.
5. **Exit codes are API.** 0 clean / 2 findings / 3 refusal / 4 usage.
   CI and scripts depend on them.

## Development loop

```
git clone https://github.com/sg9215/minutesmith
cd minutesmith
python3 minutesmith.py parse examples/transcripts/standup-2026-12-10.json

cd tests
python3 -m unittest discover -v        # 153 tests must pass

cd ..
bash examples/make-examples.sh        # regenerate committed examples
git diff --exit-code examples/output   # must be empty unless intended
```

## Sending changes

1. Fork / branch from `main`.
2. Make the change with tests and reference-doc updates together.
3. Run the full loop above; also try the engine on a transcript of your
   own.
4. Open a pull request describing: what rule changed, why, the test
   evidence, and any byte-format impact on `examples/output/`.

## Reporting security issues

See [SECURITY.md](SECURITY.md) - do not put real credentials in issues.

## Code style

Single-file engine (`minutesmith.py`), clear names, comment the *why* on
non-obvious regexes, keep functions small, and prefer boring code. The
engine should stay readable by someone who has never seen it before.
