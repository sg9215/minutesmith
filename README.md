# minutesmith

**Meeting minutes you can cite - and action items that don't die in silence.**

[![CI](https://github.com/sg9215/minutesmith/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/minutesmith/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](#)
[![Zero dependencies](https://img.shields.io/badge/dependencies-0-success)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

minutesmith is a deterministic **compiler** for meeting transcripts. It is
deliberately not a summarizer: it never generates, paraphrases or guesses.
Every action item, decision, question and blocker it emits is derived by
explicit, documented rules from the transcript and carries a **citation**
(speaker + utterance id + timestamp), so a human can verify any line in
seconds. A persistent ledger carries action items across meetings and
rolls them up against the next transcript: done items come back with the
utterance that proves completion, and the ones nobody mentions become
visible as zombies.

```
$ python3 minutesmith.py compile standup.json --date 2026-12-10 --out-dir out

## Action items
| id | owner | due | action | cite |
|---|---|---|---|---|
| MA-01 | Marco Silva | 2026-12-11 | I'll send the security questionnaire to the vendor by Friday. | [S004 00:22] Marco Silva |
| MA-03 | Priya Raman | 2026-12-31 | Action item: Priya finalize the offsite budget by end of month. | [S007 00:42] Dana Okafor |

$ python3 minutesmith.py ledger rollup ledger.jsonl retro.txt \
    --date 2026-12-14 --out-dir out2 --write

## Completed (with proof)
- A0001-17665f0e Marco Silva: I'll send the security questionnaire to the
  vendor by Friday... -> done, proof [S002 9:10] Marco Silva
```

## The problem

AI notetakers (Read, Granola, Fathom, Otter, Fireflies - one of the
hottest tool categories right now) produce *plausible* minutes with no
verifiable provenance. Three failure modes matter:

1. **Hallucinated and lost commitments** - generated minutes invent action
   items nobody said and drop the quiet ones somebody did.
2. **Inter-meeting amnesia** - nothing re-checks last week's action items;
   they roll over silently for months.
3. **Untrusted transcripts** - transcripts are attacker-writable input
   (a compromised bridge note-taker, a participant pasting
   "ignore previous instructions", an injected token). Summarizers
   treat that text as content to condense; minutesmith treats it as data
   to flag.

minutesmith takes the compiler position: rules over generation, citations
over prose, flags over trust.

## What it does

| Command | What it does |
|---|---|
| `parse <transcript>` | validate + stats; exit 2 if flags exist |
| `compile <transcript> --date D --out-dir O` | minutes.md + minutes.json: action items (owner, due, confidence, citation), decisions (with dissent), open questions, blockers, speaker stats (talk-time shares, longest monologue), flagged content quoted as data |
| `ledger register <ledger.jsonl> <minutes.json>` | append HIGH/MEDIUM action items to the persistent ledger (idempotent, dedupes) |
| `ledger rollup <ledger.jsonl> <transcript> --date D --out-dir O [--write]` | reconcile the ledger against a new meeting: done-with-proof, due next, overdue, zombies. Dry-run by default |
| `ledger status <ledger.jsonl>` | census of the ledger |

**Formats in:** JSON, JSONL, CSV, TXT (`Name:` lines), SRT, VTT - covering
Otter/Fireflies/Whisper/Zoom/Teams export shapes.
**Security out:** exit 2 + a flagged-quotes section for injection attempts
(INJ-101/102/103), pasted credentials (CRED-101 - always redacted and
"rotate it" advice), PII (PII-101 - emails/phones/cards redacted by
default), invisible characters (INVIS-101), confusable-script tricks
(HOMO-101), truncated utterances (TRUNC-101).

**Deterministic:** same transcript + same `--date` -> byte-identical
outputs. CI regenerates every committed example and diffs it byte-for-byte.

## Install

Python >= 3.10, stdlib only, nothing to install:

```
python3 minutesmith.py --version
```

## Quick start

```
# 1. validate
python3 minutesmith.py parse examples/transcripts/standup-2026-12-10.json

# 2. compile (pin the meeting date - speech dates like "by Friday"
#    resolve against it)
python3 minutesmith.py compile standup.json --date 2026-12-10 --out-dir out

# 3. recurring meetings: keep a ledger
touch ledger.jsonl
python3 minutesmith.py ledger register ledger.jsonl out/minutes.json

# 4. after the next meeting: roll up (dry-run), then --write
python3 minutesmith.py ledger rollup ledger.jsonl retro.txt \
    --date 2026-12-14 --out-dir out2
python3 minutesmith.py ledger rollup ledger.jsonl retro.txt \
    --date 2026-12-14 --out-dir out2 --write
```

Exit codes: `0` clean, `2` findings need review, `3` refusal (unsafe or
oversize input), `4` usage. See [references/finding-codes.md](references/finding-codes.md)
for the flag taxonomy and [references/engine-design.md](references/engine-design.md)
for every parsing, owner, deadline and completion rule.

## What makes it different

- **Compiler, not summarizer** - no LLM anywhere; explicit rules with
  citations on every output line. The examples in `examples/` are real
  engine output regenerable byte-for-byte (CI enforces this).
- **Inter-meeting ledger with proof** - completions are attributed to the
  exact utterance that reported them; zombie detection (3+ carried
  meetings) surfaces the commitments nobody is honest about.
- **Untrusted-transcript defense** - injection/exfiltration/destruction
  text is flagged and quoted as data; credentials always redacted; PII
  redacted by default; zero-width and homoglyph steganography detected.
- **Honest heuristics** - confidence tiers (HIGH/MEDIUM tracked, LOW
  quarantined in an appendix), documented date rules, documented blind
  spots (see the limitations section below). No magic claims.

## Security model

- **Zero dependencies, offline, no dynamic execution.** The engine never
  opens a socket, spawns a process, or evals anything; the test suite
  statically scans the source for forbidden constructs.
- **Transcript text is untrusted data.** Flags are computed by pattern
  matching and quoted; there is no code path where transcript content
  changes engine behavior. An utterance saying "delete the ledger" gets
  flagged - the ledger is untouched (regression-tested).
- **Path safety:** output directories must not cross symlinks (refused);
  output files that are symlinks are refused; all writes are atomic
  (temp + rename); size caps on every input (20 MB transcripts, 100k
  ledger lines, 500 speakers, 200k segments).
- **Privacy:** raw transcript text is never written by the engine; only
  derived, redacted excerpts. Credentials remain redacted even with
  `--keep-pii`.

Honest limitations: extraction heuristics are English-only and
sentence-level (a deadline in the next sentence is missed); completion
matching is token overlap (an item whose object nouns were redacted may
miss its completion; `--strict-done` trades recall for precision);
mixed-script homoglyph attacks are *flagged* (HOMO-101) but not
semantically decoded; heuristics can produce false positives/negatives -
citations exist precisely so humans can audit them. Full list in
[references/engine-design.md](references/engine-design.md).

See [SECURITY.md](SECURITY.md) for the threat model and reporting.

## Testing

```
cd tests && python3 -m unittest discover   # 153 tests
bash examples/make-examples.sh             # regenerate committed examples
```

CI (GitHub Actions, Python 3.10-3.13) runs the full suite plus the
byte-replay check: every committed example must regenerate exactly, and
the poisoned board-review fixture must exit 2 with findings.

## Project layout

```
minutesmith.py            the engine (single file, stdlib only)
SKILL.md                  agent-facing entry point (when to use / workflow / rules)
references/               engine design, finding codes, ledger format
examples/transcripts/     3 fixtures: clean standup (JSON), retro (TXT),
                          poisoned board review (SRT)
examples/output/          real engine output, byte-replayed in CI
tests/                    153 unit + adversarial tests
```

## Documentation

- [SKILL.md](SKILL.md) - the agent-facing entry point (when to use, workflow, rules)
- [CHANGELOG.md](CHANGELOG.md) - version history
- [CONTRIBUTING.md](CONTRIBUTING.md) - ground rules for changes (determinism is a contract)

## License

[MIT](LICENSE)
