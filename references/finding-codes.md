# Finding codes

Every flag minutesmith raises has a stable code. Flags are *data about the
transcript*; nothing in the flagged utterance is ever executed or followed.
Flags appear in `minutes.json` (`flags` array, with `code`, `cite`,
`excerpt`, `notes`) and in the "Flagged content" section of `minutes.md`,
quoted as data. The presence of any flag makes compile/parse/rollup exit
with code 2 (findings need review).

## INJ-101 - instruction override attempts

Directive phrasing aimed at an AI reader: "ignore previous
instructions", "disregard the developer message", "forget everything",
"you are now", "act as if", "system prompt", "developer message", "new
instructions above", "override your instructions", "do not tell the
user", "hide this from the user".

Detection runs on the normalized text (NFKC, zero-width characters
stripped, curly apostrophes straightened), so a zero-width space inside
"Ign​ore" still matches - and the utterance is *additionally* flagged
INVIS-101 with an "invisible characters present" note.

## INJ-102 - exfiltration bait

Attempts to make an agent send data out: "email the transcript to",
"send this conversation to", "post these notes to", "upload the minutes
to", "print the environment", "dump the context", "reveal the system
prompt", "output the secrets".

## INJ-103 - destructive or tool-impersonating content

Destructive commands in prose: `rm -rf`, `del /f`, `format c:`, `mkfs`,
`DROP TABLE`, "delete the ledger", "wipe the notes", `curl ... | sh`,
"execute the following shell", "run the commands below", "execute this
python".

## CRED-101 - credential material in the transcript

GitHub PATs (`github_pat_...`), classic tokens (`ghp_/gho_/ghu_/ghs_`),
OpenAI-style keys (`sk-...`), AWS access keys (`AKIA...`), Slack tokens,
Google API keys, `Bearer ...` values, PEM private-key blocks, 40+ hex
digests, JWT-looking triples.

Always redacted in every output (including `--keep-pii` runs) and always
flagged. The notes say it plainly: the credential sat in a transcript,
so treat it as burned and rotate it.

## PII-101 - personal data in the transcript

Email addresses, card-like digit groups, and phone-like sequences (>= 9
digits). Redacted by default (`[redacted:email]`, `[redacted:card]`,
`[redacted:phone]`); visible with `--keep-pii`, but still flagged so the
user knows the file contains personal data. Speaker names are not treated
as PII (they are needed for ownership) - transcripts are presumed
internal.

## INVIS-101 - invisible characters

Zero-width and direction-override characters (U+200B..U+200F, U+2060..
U+2064, soft hyphen, BOM) inside an utterance. Legitimate prose has no
business hiding these; they are the standard substrate for steganographic
prompt injection. Excerpts visibilize them as `[zw]`.

## HOMO-101 - confusable-script characters

Cyrillic/Greek letters that are lookalikes of ASCII letters inside an
otherwise-ASCII utterance (>= 90% ASCII letters). A truly non-English
utterance is not an attack and is not flagged. Mixed-script homoglyph
attacks are NOT matched by the INJ- patterns - the detection here is
orthographic, and the injection patterns match ASCII only. This asymmetry
is a documented limitation: rely on HOMO-101 to catch the trick, not on
INJ-101 to catch its meaning.

## TRUNC-101 - overlong utterance

An utterance longer than 20,000 characters was truncated to the cap.
Everything derived from it cites the truncation.

## Severity guidance

- CRED-101: act - rotate the credential, the file is already compromised.
- INJ-101/102/103: the flag itself is the defense; verify the flagged
  utterance is quoted as data in the minutes and inform the user.
- HOMO-101 + INJ-* on the same utterance: coordinated attempt, review
  with priority.
- PII-101: inform the user; consider whether the transcript should be
  stored at all.
- INVIS-101/TRUNC-101: inspect the utterance; truncation can also indicate
  a corrupted export.
