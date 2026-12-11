"""Ledger lifecycle: register, dedupe, rollup, dry-run gate, zombies, status."""
import json
import os

from util import run, Case


class LedgerCase(Case):

    def setUp(self):
        super().setUp()
        self.ledger = self.write("ledger.jsonl", "")

    def minutes(self, transcript, date="2026-12-10"):
        out = os.path.join(self.dir, "m-" + str(abs(hash(transcript)) % 1000))
        run("compile", transcript, "--date", date, "--out-dir", out)
        return os.path.join(out, "minutes.json")

    def transcript(self, text, name="t.txt"):
        return self.write(name, text)

    def seed(self, text, date="2026-12-10"):
        p = self.transcript(text, "seed.txt")
        minutes = self.minutes(p, date)
        run("ledger", "register", self.ledger, minutes)


class TestRegister(LedgerCase):

    def test_register_adds_high_and_medium_only(self):
        p = self.transcript(
            "Ada: I'll send the deck by Friday.\n"
            "Bob: He should review the audit docs.\n")
        minutes = self.minutes(p)
        r = run("ledger", "register", self.ledger, minutes)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(self.ledger, encoding="utf-8") as fh:
            entries = [json.loads(line) for line in fh]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["owner"], "Ada")
        self.assertEqual(entries[0]["deadline"], "2026-12-11")

    def test_reregister_is_idempotent(self):
        p = self.transcript("Ada: I'll send the deck by Friday.\n")
        minutes = self.minutes(p)
        run("ledger", "register", self.ledger, minutes)
        r = run("ledger", "register", self.ledger, minutes)
        self.assertEqual(r.returncode, 0)
        self.assertIn("0 added, 1 skipped", r.stdout)
        with open(self.ledger, encoding="utf-8") as fh:
            self.assertEqual(len(fh.read().splitlines()), 1)

    def test_repeated_commitment_after_done_is_reopened(self):
        p = self.transcript("Ada: I'll send the weekly report by Friday.\n")
        minutes = self.minutes(p)
        run("ledger", "register", self.ledger, minutes)
        # mark done by rolling against a completion transcript
        done_t = self.transcript(
            "Ada: I've sent the weekly report, all set.\n", "d.txt")
        run("ledger", "rollup", self.ledger, done_t, "--date", "2026-12-11",
            "--out-dir", os.path.join(self.dir, "ro"), "--write")
        # same commitment again a week later -> new open item
        again = self.minutes(self.transcript(
            "Ada: I'll send the weekly report by Friday.\n", "w.txt"),
            date="2026-12-17")
        r = run("ledger", "register", self.ledger, again)
        self.assertIn("1 added", r.stdout)

    def test_register_rejects_foreign_json(self):
        p = self.write("fake.json", json.dumps({"engine": "other"}))
        r = run("ledger", "register", self.ledger, p)
        self.assertEqual(r.returncode, 3)

    def test_register_rejects_bad_date(self):
        minutes = self.minutes(
            self.transcript("Ada: I'll send the deck by Friday.\n"))
        doc = json.loads(open(minutes, encoding="utf-8").read())
        doc["date"] = "not-a-date"
        p = self.write("bad-minutes.json", json.dumps(doc))
        r = run("ledger", "register", self.ledger, p)
        self.assertEqual(r.returncode, 3)

    def test_register_missing_ledger_exit4(self):
        minutes = self.minutes(self.transcript("Ada: I'll send it by "
                                               "Friday.\n"))
        r = run("ledger", "register",
                os.path.join(self.dir, "nope.jsonl"), minutes)
        self.assertEqual(r.returncode, 4)
        self.assertIn("touch", r.stderr)


class TestRollup(LedgerCase):

    def test_completion_detected_with_proof(self):
        self.seed("Ada: I'll send the deck by Friday.\n")
        done_t = self.transcript(
            "Ada: I've sent the deck to the client, it's done.\n", "d.txt")
        r = run("ledger", "rollup", self.ledger, done_t,
                "--date", "2026-12-11", "--out-dir", self.out_dir, "--write")
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("-> done, proof [S001", r.stdout)
        with open(self.ledger, encoding="utf-8") as fh:
            entries = [json.loads(line) for line in fh]
        self.assertEqual(entries[0]["status"], "done")
        self.assertEqual(entries[0]["closed"], "2026-12-11")

    def test_dry_run_leaves_ledger_unchanged(self):
        self.seed("Ada: I'll send the deck by Friday.\n")
        before = open(self.ledger, encoding="utf-8").read()
        done_t = self.transcript(
            "Ada: I've sent the deck, it's done.\n", "d.txt")
        r = run("ledger", "rollup", self.ledger, done_t,
                "--date", "2026-12-11", "--out-dir", self.out_dir)
        self.assertEqual(r.returncode, 2)
        after = open(self.ledger, encoding="utf-8").read()
        self.assertEqual(before, after)
        self.assertIn("not updated (dry run)", r.stdout)

    def test_overdue_and_due_next(self):
        self.seed("Ada: I'll send the deck by Friday.\n"      # due 12-11
                  "Bob: I'll write the plan by December 30.\n")
        next_t = self.transcript("Chair: Status round.\n", "n.txt")
        r = run("ledger", "rollup", self.ledger, next_t,
                "--date", "2026-12-20", "--out-dir", self.out_dir, "--write")
        self.assertIn("Overdue", r.stdout)
        self.assertIn("Due within 14 days", r.stdout)

    def test_zombie_after_three_carries(self):
        self.seed("Ada: I'll send the deck by Friday.\n")
        for i, d in enumerate(("2026-12-11", "2026-12-18", "2026-12-25")):
            t = self.transcript("Chair: Where were we?\n", "z%d.txt" % i)
            r = run("ledger", "rollup", self.ledger, t, "--date", d,
                    "--out-dir", self.out_dir, "--write")
        self.assertIn("Zombies", r.stdout)
        with open(self.ledger, encoding="utf-8") as fh:
            entries = [json.loads(line) for line in fh]
        self.assertEqual(entries[0]["carries"], 3)

    def test_strict_done_requires_two_tokens(self):
        self.seed("Ada: I'll review the payment gateway fees by Friday.\n")
        done_t = self.transcript(
            "Ada: I've reviewed the payment reconciliation.\n", "d.txt")
        r = run("ledger", "rollup", self.ledger, done_t,
                "--date", "2026-12-11", "--out-dir", self.out_dir,
                "--write", "--strict-done")
        self.assertNotIn("-> done", r.stdout)
        with open(self.ledger, encoding="utf-8") as fh:
            entries = [json.loads(line) for line in fh]
        self.assertEqual(entries[0]["status"], "open")

    def test_team_item_completed_by_any_speaker(self):
        self.seed("Ada: We will write the postmortem by Friday.\n")
        done_t = self.transcript(
            "Bob: The postmortem is written, we've finished it.\n", "d.txt")
        r = run("ledger", "rollup", self.ledger, done_t,
                "--date", "2026-12-11", "--out-dir", self.out_dir, "--write")
        self.assertIn("-> done", r.stdout)

    def test_wrong_owner_cannot_complete_item(self):
        self.seed("Ada: I'll send the deck by Friday.\n")
        done_t = self.transcript(
            "Bob: I've sent the deck, it's done.\n", "d.txt")
        r = run("ledger", "rollup", self.ledger, done_t,
                "--date", "2026-12-11", "--out-dir", self.out_dir, "--write")
        self.assertNotIn("-> done", r.stdout)


class TestLedgerValidation(LedgerCase):

    def test_malformed_line_refused(self):
        p = self.write("bad.jsonl", "not json\n")
        r = run("ledger", "status", p)
        self.assertEqual(r.returncode, 3)
        self.assertIn("line 1", r.stderr)

    def test_blank_interior_line_refused(self):
        p = self.write("bad.jsonl",
                       '{"id":"A0001-x","meeting":"m","date":"2026-12-10",'
                       '"owner":"Ada","action":"x","deadline":null,'
                       '"status":"open"}\n\n')
        r = run("ledger", "status", p)
        self.assertEqual(r.returncode, 3)

    def test_bad_status_refused(self):
        p = self.write("bad.jsonl",
                       '{"id":"A0001-x","meeting":"m","date":"2026-12-10",'
                       '"owner":"Ada","action":"x","deadline":null,'
                       '"status":"maybe"}\n')
        r = run("ledger", "status", p)
        self.assertEqual(r.returncode, 3)

    def test_duplicate_ids_refused(self):
        line = ('{"id":"A0001-x","meeting":"m","date":"2026-12-10",'
                '"owner":"Ada","action":"x","deadline":null,'
                '"status":"open"}')
        p = self.write("dup.jsonl", line + "\n" + line + "\n")
        r = run("ledger", "status", p)
        self.assertEqual(r.returncode, 3)
        self.assertIn("duplicate ids", r.stderr)

    def test_status_on_empty_ledger(self):
        r = run("ledger", "status", self.ledger)
        self.assertEqual(r.returncode, 0)
        self.assertIn("ledger is empty", r.stdout)

    def test_status_counts(self):
        self.seed("Ada: I'll send the deck by Friday.\n")
        r = run("ledger", "status", self.ledger)
        self.assertIn("1 entries (1 open", r.stdout)
