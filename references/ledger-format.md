# Ledger format and rollup semantics

The ledger is the action-item memory across meetings. One JSON object per
line (JSONL, compact, sorted keys), append-only in spirit: `register`
adds lines, `rollup --write` rewrites statuses in place. The engine never
sorts, merges or prunes ledger lines - line order is meeting history.

## Entry schema (v1)

```json
{
  "id": "A0007-454f924a",
  "meeting": "standup-2026-12-10",
  "date": "2026-12-10",
  "owner": "Wei Chen",
  "action": "@Wei you can own the runbook review, deliver it by January 5.",
  "deadline": "2027-01-05",
  "status": "open",
  "opened": "2026-12-10",
  "conf": "MEDIUM",
  "carries": 1,
  "last_checked": "retro-2026-12-14",
  "closed": null,
  "closed_by": null,
  "cite": "[S010 01:17] Dana Okafor"
}
```

- `id` = `A` + 4-digit sequence + `-` + first 8 hex of
  `sha256(owner|normalized action|deadline)`. The digest makes ids
  reproducible; the sequence makes them sortable.
- `status`: `open` -> `done` (completed with proof) or `void` (human
  decision; the engine never sets void itself).
- `carries` counts rollups the item survived without a completion signal.
- `action` is stored exactly as compiled (already PII-redacted), so the
  ledger never becomes a second copy of raw transcript text.

## Register semantics

- Only HIGH and MEDIUM confidence items from `minutes.json` are
  registered (weak signals never enter the ledger).
- Idempotent: re-registering the same meeting adds nothing (duplicate
  check on owner + action digest + deadline among open items).
- A *done* item re-committed later (recurring work, e.g. "send the weekly
  report") is deliberately re-opened as a new entry - done items do not
  suppress fresh commitments.
- The minutes.json must carry `engine: "minutesmith"` and a 1.x version;
  anything else is refused.

## Rollup semantics

For every open entry, the new transcript is scanned for a completion
signal by the item's owner ("team" items accept any speaker):

1. An utterance by the owner contains a past-tense report ("I've sent",
   "we shipped", "that's closed", "it's live", ...) - the full pattern
   list is in the engine source, `DONE_RES`.
2. The utterance shares at least one distinctive token (>= 4 chars,
   stopworded: verbs and fillers excluded) with the item's action text -
   the overlap is the work's object noun ("questionnaire", "runbook"),
   not its verb. `--strict-done` demands >= 2 shared tokens.

A match marks the item done with `closed` = new meeting date,
`closed_by` = new meeting id, and the report shows the **proof citation**.
No match: `carries` += 1 and the item is classified:

- **overdue** - deadline before the new meeting date
- **due next** - deadline within 14 days
- **zombie** - `carries` >= 3: three meetings carried, never mentioned.
  These are the commitments nobody is honest about; surface them.

`rollup` is dry-run by default (ledger file untouched); `--write`
persists done statuses and carries atomically. The report is written to
`--out-dir` (`rollup.md`, `rollup.json`) either way.

Exit code 2 whenever there is anything to look at: completions (verify
the proof!), overdue items, zombies, or new-meeting flags.

## Maintenance

- To void an item (cancelled, wrong, duplicate), edit the line's
  `"status"` to `"void"` - do not delete the line; ledger history is
  append-only in spirit.
- `ledger status` prints the current census (open/done/void/zombies).
- The ledger is plain JSONL: grep-able, diff-able, committable. Entries
  are validated on every load (schema, statuses, duplicate ids, line
  size) and malformed files are refused, never silently repaired.
