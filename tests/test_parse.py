"""Transcript parsing: every supported format, edge cases, refusals."""
import json
import os

from util import run, Case


class TestJson(Case):

    def test_segments_array(self):
        p = self.write("t.json", json.dumps([
            {"speaker": "Ada", "text": "Hello there.", "start": 0.0,
             "end": 2.0},
            {"speaker": "Lin", "text": "Hi.", "start": 2.5, "end": 3.0},
        ]))
        r = run("parse", p)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("utterances: 2, speakers: 2", r.stdout)

    def test_object_with_segments_key(self):
        p = self.write("t.json", json.dumps({"segments": [
            {"speaker": "Ada", "text": "One.",},
        ]}))
        r = run("parse", p)
        self.assertEqual(r.returncode, 0)
        self.assertIn("utterances: 1", r.stdout)

    def test_object_with_utterances_key(self):
        p = self.write("t.json", json.dumps({"utterances": [
            {"name": "Ada", "content": "Two.",},
        ]}))
        r = run("parse", p)
        self.assertEqual(r.returncode, 0)
        self.assertIn("utterances: 1", r.stdout)

    def test_invalid_json_refused(self):
        p = self.write("t.json", "{not json")
        r = run("parse", p)
        self.assertEqual(r.returncode, 3)
        self.assertIn("refused", r.stderr)

    def test_json_object_without_list_refused(self):
        p = self.write("t.json", json.dumps({"meta": "no list here"}))
        r = run("parse", p)
        self.assertEqual(r.returncode, 3)

    def test_segment_missing_text_refused(self):
        p = self.write("t.json", json.dumps([{"speaker": "Ada"}]))
        r = run("parse", p)
        self.assertEqual(r.returncode, 3)

    def test_timestamp_strings_and_numbers(self):
        p = self.write("t.json", json.dumps([
            {"speaker": "A", "text": "x", "start": 10.5, "end": 12},
            {"speaker": "B", "text": "y", "start": "00:01:00,000",
             "end": "00:01:05,500"},
        ]))
        r = self.compile(p)
        doc = self.read_out_json("minutes.json")
        self.assertEqual(doc["stats"]["duration_seconds"], 7)

    def test_empty_array_compiles_empty_minutes(self):
        p = self.write("t.json", "[]")
        r = self.compile(p)
        self.assertEqual(r.returncode, 0)
        md = self.read_out("minutes.md")
        self.assertIn("0 utterances, 0 speakers", md)

    def test_empty_file_refused(self):
        p = self.write("t.json", "")
        r = run("parse", p)
        self.assertEqual(r.returncode, 3)

    def test_missing_file_usage_error(self):
        r = run("parse", os.path.join(self.dir, "nope.json"))
        self.assertEqual(r.returncode, 4)


class TestJsonl(Case):

    def test_basic_jsonl(self):
        p = self.write("t.jsonl",
                       '{"speaker":"Ada","text":"I will send the deck."}\n'
                       '{"who":"Lin","content":"Noted."}\n')
        r = self.compile(p)
        doc = self.read_out_json("minutes.json")
        self.assertEqual(doc["stats"]["utterances"], 2)
        self.assertEqual(doc["speakers"][0]["name"], "Ada")

    def test_blank_lines_skipped(self):
        p = self.write("t.jsonl",
                       '{"speaker":"Ada","text":"One."}\n\n'
                       '{"speaker":"Lin","text":"Two."}\n')
        r = run("parse", p)
        self.assertIn("utterances: 2", r.stdout)

    def test_bad_line_refused(self):
        p = self.write("t.jsonl", '{"speaker":"Ada","text":"x"}\n'
                                   'not json at all\n')
        r = run("parse", p)
        self.assertEqual(r.returncode, 3)
        self.assertIn("line 2", r.stderr)


class TestCsv(Case):

    def test_headered_csv(self):
        p = self.write("t.csv", "speaker,text\nAda,\"Hello, world.\"\n"
                                 "Lin,Second line.\n")
        r = run("parse", p)
        self.assertIn("utterances: 2", r.stdout)

    def test_headered_csv_with_times(self):
        p = self.write("t.csv", "start,end,speaker,text\n"
                                 "0.0,3.0,Ada,Hello.\n4.0,6.0,Lin,Hi.\n")
        r = self.compile(p)
        doc = self.read_out_json("minutes.json")
        self.assertEqual(doc["stats"]["duration_seconds"], 5)

    def test_headerless_two_columns(self):
        p = self.write("t.csv", "Ada,Hello.\nLin,Hi.\n")
        r = run("parse", p)
        self.assertIn("utterances: 2", r.stdout)

    def test_headerless_three_columns_refused(self):
        p = self.write("t.csv", "Ada,Hello,extra\n")
        r = run("parse", p)
        self.assertEqual(r.returncode, 3)

    def test_header_without_text_column_refused(self):
        p = self.write("t.csv", "speaker,time\nAda,10\n")
        r = run("parse", p)
        self.assertEqual(r.returncode, 3)


class TestTxt(Case):

    def test_speaker_lines_and_continuation(self):
        p = self.write("t.txt",
                       "Ada: First part of the story,\n"
                       "continued on the next line.\n"
                       "Lin: My turn now.\n")
        self.compile(p)
        doc = self.read_out_json("minutes.json")
        self.assertEqual(doc["stats"]["utterances"], 2)
        self.assertEqual(doc["speakers"][0]["name"], "Ada")

    def test_bracketed_time_prefix(self):
        p = self.write("t.txt",
                       "[00:35] Ada: I'll review the draft by Friday.\n")
        r = self.compile(p)
        self.assertEqual(r.returncode, 0)
        md = self.read_out("minutes.md")
        self.assertIn("[S001 00:35]", md)

    def test_time_without_brackets_stripped_from_speaker(self):
        p = self.write("t.txt",
                       "09:44 Dana: I'll fix the bug by Friday.\n")
        self.compile(p)
        doc = self.read_out_json("minutes.json")
        self.assertEqual(doc["speakers"][0]["name"], "Dana")
        md = self.read_out("minutes.md")
        self.assertIn("[S001 09:44]", md)

    def test_text_before_any_speaker_is_unknown(self):
        p = self.write("t.txt", "A stray line with no speaker.\n")
        r = self.compile(p)
        doc = self.read_out_json("minutes.json")
        self.assertEqual(doc["speakers"][0]["name"], "Unknown")


class TestSrtVtt(Case):

    SRT = ("1\n00:00:01,000 --> 00:00:04,000\nAda: First cue.\n\n"
           "2\n00:00:05,000 --> 00:00:08,000\nAda: Second cue.\n\n"
           "3\n00:00:09,000 --> 00:00:12,000\nLin: Third cue.\n")

    def test_srt_consecutive_same_speaker_merged(self):
        import importlib.util
        p = self.write("t.srt", self.SRT)
        from util import REPO
        spec = importlib.util.spec_from_file_location(
            "ms", os.path.join(REPO, "minutesmith.py"))
        ms = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ms)
        utts, _trunc, _name = ms.parse_transcript(p)
        self.assertEqual(len(utts), 2)
        self.assertIn("First cue. Second cue.", utts[0].raw)

    def test_srt_far_apart_cues_not_merged(self):
        srt = ("1\n00:00:01,000 --> 00:00:04,000\nAda: A.\n\n"
               "2\n00:01:00,000 --> 00:01:05,000\nAda: B.\n\n")
        p = self.write("t.srt", srt)
        r = self.compile(p)
        doc = self.read_out_json("minutes.json")
        self.assertEqual(doc["stats"]["utterances"], 2)

    def test_vtt_voicetag_speakers(self):
        vtt = ("WEBVTT\n\n"
               "00:00:00.000 --> 00:00:03.000\n<v Ada>Hello there.\n\n"
               "00:00:04.000 --> 00:00:06.000\n<v Lin>Hi back.\n\n")
        p = self.write("t.vtt", vtt)
        r = self.compile(p)
        doc = self.read_out_json("minutes.json")
        names = [s["name"] for s in doc["speakers"]]
        self.assertEqual(names, ["Ada", "Lin"])

    def test_vtt_note_blocks_skipped(self):
        vtt = ("WEBVTT\n\nNOTE this is a comment block\n\n"
               "00:00:01.000 --> 00:00:03.000\n<v Ada>Real cue.\n")
        p = self.write("t.vtt", vtt)
        r = self.compile(p)
        doc = self.read_out_json("minutes.json")
        self.assertEqual(doc["stats"]["utterances"], 1)

    def test_unknown_suffix_falls_back_to_txt(self):
        p = self.write("t.log", "Ada: A plain log line.\n")
        r = run("parse", p)
        self.assertIn("utterances: 1", r.stdout)


class TestBounds(Case):

    def test_oversize_file_refused(self):
        p = os.path.join(self.dir, "big.json")
        with open(p, "wb") as fh:
            fh.truncate(21 * 1024 * 1024)
        r = run("parse", p)
        self.assertEqual(r.returncode, 3)
        self.assertIn("cap", r.stderr)

    def test_overlong_utterance_truncated_and_flagged(self):
        text = "Ada: " + "word " * 5000 + "end."
        p = self.write("t.txt", text)
        r = self.compile(p)
        self.assertEqual(r.returncode, 2)
        doc = self.read_out_json("minutes.json")
        codes = [f["code"] for f in doc["flags"]]
        self.assertIn("TRUNC-101", codes)

    def test_too_many_speakers_refused(self):
        segs = [{"speaker": "S%d" % i, "text": "x"} for i in range(501)]
        p = self.write("t.json", json.dumps(segs))
        r = run("parse", p)
        self.assertEqual(r.returncode, 3)
        self.assertIn("speakers", r.stderr)
