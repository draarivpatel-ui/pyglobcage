"""Shared deterministic test helpers."""
from __future__ import annotations

import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class PyGlobCageTestCase(unittest.TestCase):
    def assertCode(self, error, code):
        self.assertEqual(error.code, code)

    def assertFindingCodes(self, report, *codes):
        self.assertEqual([finding.code for finding in report.findings], list(codes))


def cli_command(*args):
    env = os.environ.copy()
    env["PYTHONPATH"] = os.path.join(ROOT, "src")
    return [sys.executable, "-m", "pyglobcage"] + list(args), env


def run_cli(*args, input_data=b""):
    command, env = cli_command(*args)
    return subprocess.run(
        command,
        input=input_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=ROOT,
        timeout=15,
    )
