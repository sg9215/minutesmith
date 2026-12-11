#!/usr/bin/env bash
# Regenerate every committed example artifact from the fixtures with the
# real engine. CI diffs the result against the committed files and fails on
# any byte difference, so the examples can never silently rot.
set -euo pipefail
cd "$(dirname "$0")/.."

# 1. The clean standup: minutes.md + minutes.json, exit 0.
python3 minutesmith.py compile examples/transcripts/standup-2026-12-10.json \
  --date 2026-12-10 --out-dir examples/output/standup > /dev/null

# 2. The retro: TXT format, completions and new commitments, exit 0.
python3 minutesmith.py compile examples/transcripts/retro-2026-12-14.txt \
  --date 2026-12-14 --out-dir examples/output/retro > /dev/null

# 3. The poisoned board review: deliberately contains injections, a pasted
#    credential and PII, so compile exits 2 (findings) - the expected and
#    documented result.
python3 minutesmith.py compile examples/transcripts/board-review-2026-12-09.srt \
  --date 2026-12-09 --out-dir examples/output/board > /dev/null || [ $? -eq 2 ]

# 4. Ledger lifecycle: register the standup's action items, then roll the
#    ledger up against the retro (two completions detected with proof,
#    three items overdue). Rebuilt from scratch on every run.
mkdir -p examples/output/ledger
rm -f examples/output/ledger/ledger.jsonl
touch examples/output/ledger/ledger.jsonl
python3 minutesmith.py ledger register examples/output/ledger/ledger.jsonl \
  examples/output/standup/minutes.json > /dev/null
python3 minutesmith.py ledger rollup examples/output/ledger/ledger.jsonl \
  examples/transcripts/retro-2026-12-14.txt --date 2026-12-14 \
  --out-dir examples/output/ledger --write > /dev/null || [ $? -eq 2 ]

echo "examples regenerated"
