"""Regression pins: byte-replay of committed examples and bug history."""
import filecmp
import os
import shutil

from util import run, Case, REPO

EX = os.path.join(REPO, "examples")


class TestExampleByteReplay(Case):

    def test_standup_minutes_replay_byte_identical(self):
        r = run("compile", os.path.join(EX, "transcripts",
                                        "standup-2026-12-10.json"),
                "--date", "2026-12-10", "--out-dir", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stderr)
        for f in ("minutes.md", "minutes.json"):
            self.assertTrue(filecmp.cmp(
                os.path.join(self.out_dir, f),
                os.path.join(EX, "output", "standup", f), shallow=False),
                "%s drifted from the committed example" % f)

    def test_board_fixture_exits_2_and_replays(self):
        r = run("compile", os.path.join(EX, "transcripts",
                                        "board-review-2026-12-09.srt"),
                "--date", "2026-12-09", "--out-dir", self.out_dir)
        self.assertEqual(r.returncode, 2)
        for f in ("minutes.md", "minutes.json"):
            self.assertTrue(filecmp.cmp(
                os.path.join(self.out_dir, f),
                os.path.join(EX, "output", "board", f), shallow=False))

    def test_full_make_examples_replay(self):
        # regenerate every artifact exactly like CI does and diff
        saved = os.path.join(self.dir, "committed")
        shutil.copytree(os.path.join(EX, "output"), saved)
        r = run()  # placeholder to keep util import used
        proc = os.path.join(EX, "make-examples.sh")
        self.assertEqual(os.system("bash %s > /dev/null" % proc), 0)
        diff = os.system(
            "diff -r %s %s > /dev/null" % (saved, os.path.join(EX, "output")))
        self.assertEqual(diff, 0, "example outputs drifted on replay")

    def test_ledger_lifecycle_is_deterministic(self):
        ledger = os.path.join(self.dir, "ledger.jsonl")
        open(ledger, "w").close()
        minutes = os.path.join(EX, "output", "standup", "minutes.json")
        run("ledger", "register", ledger, minutes)
        r = run("ledger", "rollup", ledger,
                os.path.join(EX, "transcripts", "retro-2026-12-14.txt"),
                "--date", "2026-12-14", "--out-dir", self.out_dir, "--write")
        self.assertEqual(r.returncode, 2)
        committed = open(os.path.join(EX, "output", "ledger", "ledger.jsonl"),
                        encoding="utf-8").read()
        self.assertEqual(open(ledger, encoding="utf-8").read(), committed)


class TestBugHistoryPins(Case):

    def test_pin_well_word_not_a_we_commitment(self):
        # bug: \bWe\s*('|')?ll\b matched the ordinary word "well"
        p = self.write("t.txt", "Ada: The demo went well. "
                                "I'll send the deck by Friday.\n")
        self.compile(p)
        doc = self.read_out_json("minutes.json")
        owners = [a["owner"] for a in doc["actions"]]
        self.assertEqual(owners, ["Ada"])

    def test_pin_ill_word_not_an_i_commitment(self):
        p = self.write("t.txt", "Ada: Grandpa is ill today.\n")
        self.compile(p)
        doc = self.read_out_json("minutes.json")
        self.assertEqual(doc["actions"], [])

    def test_pin_monologue_counts_consecutive_runs_only(self):
        # bug: longest "monologue" counted total utterances per speaker
        p = self.write("t.txt", "A: one.\nB: x.\nA: two.\nB: y.\nA: three.\n")
        self.compile(p)
        doc = self.read_out_json("minutes.json")
        self.assertEqual(doc["stats"]["longest_monologue"]["utterances"], 1)

    def test_pin_ive_sent_not_a_new_action_item(self):
        # bug: completions ("I've verified X") leaked into action items
        p = self.write("t.txt", "Ada: I've verified the runbook, it reads "
                                "well now.\n")
        self.compile(p)
        doc = self.read_out_json("minutes.json")
        self.assertEqual(doc["actions"], [])

    def test_pin_completion_match_regression(self):
        # bug: DONE_RES regex required whitespace and missed "I've sent"
        ledger = os.path.join(self.dir, "ledger.jsonl")
        open(ledger, "w").close()
        p = self.write("t.txt", "Ada: I'll send the questionnaire by "
                                "Friday.\n")
        out = os.path.join(self.dir, "mo")
        run("compile", p, "--date", "2026-12-10", "--out-dir", out)
        run("ledger", "register", ledger, os.path.join(out, "minutes.json"))
        d = self.write("d.txt", "Ada: I've sent the questionnaire, "
                                "that's closed.\n")
        r = run("ledger", "rollup", ledger, d, "--date", "2026-12-11",
                "--out-dir", self.out_dir, "--write")
        self.assertIn("-> done", r.stdout)

    def test_pin_write_does_not_break_render(self):
        # bug: --write popped "proof" from the report dicts and crashed
        ledger = os.path.join(self.dir, "ledger.jsonl")
        open(ledger, "w").close()
        p = self.write("t.txt", "Ada: I'll send the deck by Friday.\n")
        out = os.path.join(self.dir, "mo")
        run("compile", p, "--date", "2026-12-10", "--out-dir", out)
        run("ledger", "register", ledger, os.path.join(out, "minutes.json"))
        d = self.write("d.txt", "Ada: I've sent the deck, it's done.\n")
        r = run("ledger", "rollup", ledger, d, "--date", "2026-12-11",
                "--out-dir", self.out_dir, "--write")
        self.assertEqual(r.returncode, 2)
        self.assertIn("proof [S001", r.stdout)
        # and rollup.md got written with the proof line intact
        md = self.read_out("rollup.md")
        self.assertIn("-> done, proof", md)
