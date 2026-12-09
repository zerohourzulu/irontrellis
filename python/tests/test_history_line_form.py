"""F1C: legacy (continuity-0.2) and format-1 history lines must be canonical I-JSON, read the same way as the TypeScript store.

A line that names a member twice, at any depth, is refused ("duplicate key"); a line that is not byte for byte the line
its format's writer writes for the value it holds is refused ("not in canonical form"). The shared fixtures live with the
TypeScript tests (packages/core/test/fixtures/f1c): the line cases with their verdicts, and every genuine writer line the
repository and the released sources hold. With node and packages/core/dist present, the cross-implementation test reads
the cases, plus respellings of every genuine line, with both readers and requires the same verdicts.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from conftest import NODE, REPO_ROOT, requires_node

from irontrellis import StoreError, replay_history_bytes
from irontrellis.canonical import json_loads, json_loads_with_bigints
from irontrellis.store import decode_tagged, format1_line_v1, legacy_line_v1, parse_line

FIXTURES = REPO_ROOT / "packages" / "core" / "test" / "fixtures" / "f1c"
HELPER = Path(__file__).with_name("history_line_form_node.mjs")
F1, LEGACY = "irontrellis-event/1", "continuity-event/0.2"
REASONS = ("duplicate key", "not in canonical form")


def _cases():
    with open(FIXTURES / "line-cases-v1.json", encoding="utf-8") as handle:
        return json.load(handle)["cases"]


def _genuine():
    with open(FIXTURES / "genuine-lines-v1.jsonl", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _files():
    with open(FIXTURES / "line-cases-v1.json", encoding="utf-8") as handle:
        return json.load(handle)["files"]


CASES = _cases() if FIXTURES.exists() else []
FILES = _files() if FIXTURES.exists() else []


def _reason(message: str) -> str | None:
    """The short reason a refusal starts with (the plain words follow it; store.py DUPLICATE_KEY, NOT_CANONICAL)."""
    return next((reason for reason in REASONS if message.startswith(reason + ". ")), None)


def _verdict(line: str, history_format: str, previous_hash) -> str:
    try:
        parse_line(line, history_format, previous_hash)
    except StoreError as error:
        return _reason(str(error)) or "refuse"
    return "accept"


@pytest.mark.skipif(not CASES, reason="packages/core/test/fixtures/f1c is not present")
@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_shared_line_case(case):
    got = _verdict(case["line"], case["format"], case["previousHash"])
    if case["expect"] == "refuse":
        assert got != "accept", case["id"]
    else:
        assert got == case["expect"], case["id"]


@pytest.mark.skipif(not FILES, reason="packages/core/test/fixtures/f1c is not present")
@pytest.mark.parametrize("row", FILES, ids=[row["id"] for row in FILES])
def test_shared_file_row_line_endings(row):
    """A legacy or format-1 history is all LF or all CRLF, as its record 0 is; the first other line is refused."""
    expect = row["expect"]
    try:
        replay_history_bytes(row["text"].encode("utf-8"))
        got = {"ok": True}
    except StoreError as error:
        got = {"error": str(error)}
    if expect.get("ok"):
        assert got == {"ok": True}, row["id"]
    else:
        assert "error" in got and got["error"].startswith(f"line {expect['position'] + 1}: {expect['reason']}. "), (row["id"], got)


@pytest.mark.skipif(not CASES, reason="packages/core/test/fixtures/f1c is not present")
def test_golden_lines_rebuild_byte_for_byte():
    counts = {F1: 0, LEGACY: 0}
    for row in _genuine():
        record = json_loads(row["line"])
        if row["format"] == F1:
            rebuilt = format1_line_v1(record["version"], record["previousHash"], json_loads_with_bigints(row["line"])["event"], record["recordHash"])
        else:
            rebuilt = legacy_line_v1(record["version"], record["previousHash"], decode_tagged(record["event"]), record["recordHash"])
        assert rebuilt == row["line"], row["seenIn"][0]
        counts[row["format"]] += 1
    assert counts == {F1: 269, LEGACY: 236}


def _replace_line(source: Path, index: int, line: str) -> bytes:
    lines = [text for text in source.read_text("utf-8").split("\n") if text]
    lines[index] = line
    return ("\n".join(lines) + "\n").encode("utf-8")


@pytest.mark.skipif(not CASES, reason="packages/core/test/fixtures/f1c is not present")
@pytest.mark.parametrize("case_id,reason", [("format1/duplicate-event-type", "duplicate key"), ("format1/duplicate-data-controllerId", "duplicate key"),
                                            ("format1/number-1e0", "not in canonical form"), ("format1/key-order-data", "not in canonical form")])
def test_the_store_reader_refuses_the_line_in_a_whole_file(case_id, reason):
    line = next(case["line"] for case in CASES if case["id"] == case_id)
    data = _replace_line(REPO_ROOT / "packages" / "mcp-gateway" / "test" / "fixtures" / "d26-snapshot-copy" / "ordinary" / "history.jsonl", 2, line)
    with pytest.raises(StoreError) as caught:
        replay_history_bytes(data)
    assert str(caught.value).startswith(f"line 3: {reason}. ")
    assert "IronTrellis has not changed the file." in str(caught.value)


@pytest.mark.skipif(not CASES, reason="packages/core/test/fixtures/f1c is not present")
def test_cross_implementation_verdicts_match_the_typescript_reader():
    requires_node()
    corpus = [{"id": case["id"], "line": case["line"], "format": case["format"], "previousHash": case["previousHash"], "position": case["position"], "expect": case["expect"]} for case in CASES]
    for row in _genuine():
        record = json_loads(row["line"])
        line, history_format, previous = row["line"], row["format"], record["previousHash"]
        first = line.index(",")
        for name, variant in (("genuine", line), ("trailing-space", line + " "), ("space-after-colons", line.replace('":', '": ')),
                              ("cr", line + "\r"), ("duplicate-version", '{"version":"x",' + line[1:]), ("duplicate-first-member", line[:first] + "," + line[1:first] + line[first:])):
            corpus.append({"id": row["sha256"][:12] + "/" + name, "line": variant, "format": history_format, "previousHash": previous, "position": 0, "expect": None})
    run = subprocess.run([NODE, str(HELPER)], input=json.dumps(corpus), capture_output=True, text=True, encoding="utf-8", timeout=600)
    assert run.returncode == 0, run.stderr
    typescript = json.loads(run.stdout)
    assert len(typescript) == len(corpus)
    differ = []
    for case, ts in zip(corpus, typescript):
        py = _verdict(case["line"], case["format"], case["previousHash"])
        same = py == ts or (case["expect"] == "refuse" and "accept" not in (py, ts))
        if not same:
            differ.append(f"{case['id']}: typescript {ts}, python {py}")
    assert differ == []
