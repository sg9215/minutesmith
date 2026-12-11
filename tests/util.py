"""Shared helpers for the minutesmith test suite (black-box CLI)."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE = os.path.join(REPO, "minutesmith.py")
PY = sys.executable


def run(*args, timeout=60):
    cmd = [PY, ENGINE] + [str(a) for a in args]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


class Case(unittest.TestCase):
    """A temp workspace with output dir helpers."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="msmith-test-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.out_dir = os.path.join(self.dir, "out")

    def write(self, name, content, binary=False):
        path = os.path.join(self.dir, name)
        with open(path, "wb" if binary else "w",
                  **({} if binary else {"encoding": "utf-8"})) as fh:
            fh.write(content)
        return path

    def read_out(self, rel):
        with open(os.path.join(self.out_dir, rel), encoding="utf-8") as fh:
            return fh.read()

    def read_out_json(self, rel):
        import json
        with open(os.path.join(self.out_dir, rel), encoding="utf-8") as fh:
            return json.load(fh)

    def compile(self, path, date="2026-12-10", extra=()):
        return run("compile", path, "--date", date,
                   "--out-dir", self.out_dir, *extra)
