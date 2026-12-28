"""The optional ``cryptography`` package, installed but not working (seen on Ubuntu 22.04: its python3.11 imports the system's
package for Python 3.10, which fails at the first use). A library that raises, or that gets the known signature wrong, gives no
answer about a signature: the built-in verifier decides. Each row runs a Python process of its own with a stand-in package in front of the real one."""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from conftest import CONFORMANCE, PYTHON_ROOT, SRC

ROTATION = CONFORMANCE / "v1" / "histories" / "rotation-v1.jsonl"
NOTE = "irontrellis: the installed cryptography package does not work here"

KEY_CLASS = """
from cryptography.exceptions import InvalidSignature
TEST_1 = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"

class Ed25519PublicKey:
    @classmethod
    def from_public_bytes(cls, data):
        return cls()

    def verify(self, signature, data):
        %s
"""
MISSING_BACKEND = "raise ModuleNotFoundError(\"No module named '_cffi_backend'\")"
PANIC = "class PanicException(BaseException): pass\nraise PanicException('Python API call failed')\n"
# The first four never pass the check with a known signature; the last one passes it and fails afterwards.
STAND_INS = {
    "raises-at-the-first-use": KEY_CLASS % MISSING_BACKEND,
    "accepts-everything": KEY_CLASS % "return None",
    "refuses-everything": KEY_CLASS % "raise InvalidSignature()",
    "panics-at-the-import": PANIC,
    "fails-after-the-check": KEY_CLASS % f"""if data == b"" and signature.hex() == TEST_1: return None
        if data == b"": raise InvalidSignature()
        {MISSING_BACKEND}""",
}

ANSWERS = """
import hashlib, json
from irontrellis.crypto import ed25519
from irontrellis.crypto.suites import suite_for
seed = bytes([7]) * 32
key, digest = ed25519.public_key_from_seed(seed), hashlib.sha256(b"head").digest()
genuine = ed25519.sign(seed, digest)
changed = genuine[:32] + bytes([genuine[32] ^ 1]) + genuine[33:]
suite = lambda signature: suite_for("ed25519").verify("0x" + digest.hex(), "0x" + signature.hex(), "0x" + key.hex())
print(json.dumps({name: [ed25519.verify(key, digest, s), ed25519.verify_strict(key, digest, s), suite(s)] for name, s in (("genuine", genuine), ("changed", changed))}))
"""


def _run(folder, *args):
    return subprocess.run([sys.executable, *args], capture_output=True, text=True, encoding="utf-8", timeout=120,
                          env={**os.environ, "PYTHONPATH": os.pathsep.join([str(folder), str(SRC)])}, cwd=PYTHON_ROOT)


@pytest.fixture(params=STAND_INS)
def stand_in(request, tmp_path):
    asymmetric = tmp_path / "cryptography" / "hazmat" / "primitives" / "asymmetric"
    asymmetric.mkdir(parents=True)
    for folder in (asymmetric, *list(asymmetric.parents)[:3]):
        (folder / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "cryptography" / "exceptions.py").write_text("class InvalidSignature(Exception): pass\n", encoding="utf-8")
    (asymmetric / "ed25519.py").write_text(STAND_INS[request.param], encoding="utf-8")
    return request.param, tmp_path


def test_these_broken_libraries_do_not_change_the_answers(stand_in):
    name, folder = stand_in
    run = _run(folder, "-c", ANSWERS)
    assert run.returncode == 0, run.stderr
    assert json.loads(run.stdout) == {"genuine": [True] * 3, "changed": [False] * 3}
    assert run.stderr.count(NOTE) == (0 if name == "fails-after-the-check" else 1) and run.stderr.count("\n") <= 1, run.stderr


def test_a_true_history_is_accepted_with_a_broken_library(stand_in):
    run = _run(stand_in[1], "-m", "irontrellis", "verify", str(ROTATION))
    assert run.returncode == 0, run.stdout + run.stderr
    assert json.loads(run.stdout)["status"] == "ACCEPTED"


def test_no_note_without_the_library(tmp_path):
    """Not installed is the usual case (-S: without the site packages), and says nothing."""
    run = _run(tmp_path, "-S", "-c", ANSWERS)
    assert run.returncode == 0 and run.stderr == ""
    assert json.loads(run.stdout) == {"genuine": [True] * 3, "changed": [False] * 3}
