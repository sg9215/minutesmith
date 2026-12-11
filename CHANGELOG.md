# Changelog

All notable changes to minutesmith are documented here. The engine's
determinism contract: same transcript + same `--date` produces
byte-identical outputs; any change to output bytes is a breaking-format
change and bumps the minor version.

## [1.0.0] - 2026-12-11

First public release.

### Added

- Deterministic transcript compiler for JSON, JSONL, CSV, TXT, SRT and
  VTT meeting transcripts with utterance ids, speaker attribution,
  MM:SS/HH:MM:SS timestamp normalization, and SRT/VTT same-speaker cue
  merging (30 s window).
- Cited minutes: action items (owner, due date, confidence tier,
  citation), decisions with dissent notes, open questions, blockers &
  dependencies, duplicate collapsing, weak-signal appendix, speaker
  stats (utterance and talk-time shares, longest consecutive monologue).
- Deadline parser: ISO, MM/DD, month/day forms, today/tomorrow/EOD/EOW/
  EOM/EOQ, weekdays, "in/within N days/weeks", "next week/month",
  "the Nth", with past, inferred-year and out-of-range guards.
- Persistent JSONL action-item ledger: idempotent register with digest
  dedupe, rollup with completion detection (owner-attributed past-tense
  reports + distinctive-token overlap, `--strict-done` precision mode),
  due-next/overdue/zombie (3+ carried) classification, dry-run by
  default with `--write` consent gate, ledger schema validation.
- Untrusted-content flag taxonomy: INJ-101/102/103 (instruction
  override, exfiltration bait, destructive content), CRED-101
  (credentials: always redacted + rotate advice), PII-101 (emails,
  phones, cards: redacted by default), INVIS-101 (zero-width
  steganography), HOMO-101 (confusable-script chars with ASCII-share
  guard), TRUNC-101 (overlong utterances), each with window-centered
  excerpts quoted as data.
- Exit-code contract: 0 clean / 2 findings / 3 refusal / 4 usage.
- Safety: output symlink refusal, atomic writes, 20 MB / 200k segment /
  500 speaker / 100k ledger line caps, static source scan in tests.
- 153 unit and adversarial tests; CI (Python 3.10-3.13) with byte-replay
  of all committed examples and an exit-2 assertion on the poisoned
  board-review fixture.
- Examples: a clean standup (JSON), a retro with completions (TXT), and
  a deliberately poisoned board review (SRT) exercising every finding
  code.
