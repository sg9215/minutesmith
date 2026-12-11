# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | yes |

## Threat model

minutesmith processes **meeting transcripts: untrusted, third-party-
influenced text**. Anyone who spoke in the meeting, anyone who
compromised the conferencing bridge or the notetaker export, and anyone
who edited the file can put arbitrary text in front of the agent that
reads the compiled minutes. The design assumes hostile transcript
content from the start.

Assets to protect: the ledger file (integrity), the user's privacy
(PII, credentials in transcripts), and the consuming agent's instruction
hierarchy (no transcript text may ever become an instruction).

## Defenses

- **No execution surface.** Stdlib-only, offline, no subprocess, no eval/
  exec, no dynamic imports, no network. The test suite statically scans
  the engine source for forbidden constructs (`tests/test_security.py`).
- **Data/instruction separation.** Transcript text is matched by regex
  and emitted as quoted, escaped data. There is no code path in which
  transcript content alters engine behavior: flags, not commands. An
  utterance "delete the ledger file" is flagged INJ-103; a regression
  test proves the ledger is byte-unchanged after such an input.
- **Credential handling.** Credential-shaped strings are redacted in
  every output (including `--keep-pii`) and flagged CRED-101 with
  explicit "rotate it" guidance: a secret that sat in a transcript
  should be treated as burned.
- **PII minimization.** Emails, card-like numbers and phone-like
  sequences are redacted in all derived output by default; raw transcript
  text is never written by the engine.
- **Input validation.** Size caps on transcript bytes, segments, speaker
  count, utterance length, ledger lines and line size; schema validation
  of every ledger line on load; refusals are loud (exit 3), never silent.
- **Path safety.** Output directories may not cross symlinks; output
  files that are symlinks are refused (prevents clobbering files through
  links); atomic writes via temp file + rename; no temp files left on
  failure.
- **Determinism.** Byte-identical outputs for identical inputs make
  tampering detectable and diffs meaningful.

## Known limitations (read before trusting an edge case)

- Detection heuristics are pattern-based: they flag known shapes
  (injection phrasing, credential formats, invisible characters), not
  intent. Novel obfuscations can pass. Cite-check suspicious items.
- Mixed-script homoglyph attacks are flagged (HOMO-101) but the
  injection patterns do not decode them.
- Ledger completion matching is token overlap; `--strict-done`
  increases precision at the cost of recall.
- The engine reads files the user points it at; it does not (and cannot)
  authenticate the transcript's origin.

## Reporting a vulnerability

Open a GitHub issue marked **security** or contact the maintainer
privately via the profile page. Include the transcript snippet (redacted
of real secrets), the engine version, and the observed vs expected
behavior. Please do not open public issues containing real credentials.

## Verification

```
cd tests && python3 -m unittest discover      # 153 tests
python3 minutesmith.py --version
```

CI runs the suite on Python 3.10-3.13 and byte-replays every committed
example on every push.
