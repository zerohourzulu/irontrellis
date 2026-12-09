"""AT-M20: select the format from line 0, then enforce its byte cap before checking any record."""
from __future__ import annotations

import math
import re

import pytest
from conftest import CONFORMANCE, LEGACY_FIXTURES, REPO_ROOT

from irontrellis import store

LEGACY = "continuity-event/0.2"
FORMAT1 = "irontrellis-event/1"
FORMAT2 = "irontrellis-event/2"
SIZE_REASON = "history file exceeds the format's size limit"
FORMAT2_REASON = "unknown store format 'irontrellis-portable-file-store/2'"

SOURCES = {
    LEGACY: LEGACY_FIXTURES / "handover-history.jsonl",
    FORMAT1: CONFORMANCE / "v1" / "histories" / "handover-v1.jsonl",
    FORMAT2: CONFORMANCE / "v2" / "histories" / "budget-v2.jsonl",
}


@pytest.fixture(params=["read_history", "replay_history", "replay_history_bytes", "read_history_text"])
def read(request, tmp_path):
    def invoke(data):
        if request.param == "read_history_text":
            return store.read_history_text(data.decode("utf-8"))
        if request.param == "replay_history_bytes":
            stored, result = store.replay_history_bytes(data)
        else:
            path = tmp_path / "history.jsonl"
            path.write_bytes(data)
            if request.param == "read_history":
                return store.read_history(path)
            stored, result = store.replay_history(path)
        assert result.status == "ACCEPTED"
        return stored
    return invoke


@pytest.mark.parametrize("history_format", [LEGACY, FORMAT1, FORMAT2])
def test_exact_cap_and_one_byte_over(history_format, read, monkeypatch):
    # LF and CRLF are both valid on this one-record history. Only the byte count changes.
    with SOURCES[history_format].open("rb") as history:
        genesis = history.readline()
    monkeypatch.setattr(store, "FILE_CAPS", {history_format: len(genesis)}, raising=False)
    if history_format == FORMAT2:
        with pytest.raises(store.StoreError) as caught:
            read(genesis)
        assert (caught.value.code, str(caught.value)) == ("UNSUPPORTED_VERSION", FORMAT2_REASON)
    else:
        stored = read(genesis)
        assert stored.format == history_format and len(stored.events) == 1

    with pytest.raises(store.StoreError) as caught:
        read(genesis[:-1] + b"\r\n")
    assert (caught.value.code, str(caught.value)) == ("INVALID_HISTORY", SIZE_REASON)


def test_size_check_order(read, monkeypatch):
    # All inputs exceed the reduced cap. The line limit includes CR but excludes LF.
    header = b'{"version":"irontrellis-portable-file-store/2"}'
    monkeypatch.setattr(store, "FILE_CAPS", {FORMAT2: 1}, raising=False)
    monkeypatch.setattr(store, "MAX_FIRST_LINE_BYTES", len(header) + 16)
    cases = [
        (header + b" " * 20, None, "history file does not end with a newline"),
        (header + b" " * 17 + b"\n", "LINE_TOO_LONG", "line 1: LINE_TOO_LONG"),
        (b"\xef\xbb\xbf" + header + b"\n", None, "first record is unparsable: the file starts with a UTF-8 byte order mark"),
        (b'{"a":0,"a":1,"version":"irontrellis-portable-file-store/2"}\n', None, "line 1: duplicate key"),
        (b'{"version":"other"}\n', "UNSUPPORTED_VERSION", "unknown store format 'other'"),
        (header + b"\nmalformed body\n", "INVALID_HISTORY", SIZE_REASON),
    ]
    for data, code, reason in cases:
        with pytest.raises(store.StoreError) as caught:
            read(data)
        assert caught.value.code == code
        assert str(caught.value).startswith(reason)


# r23 A1 (MR-54b): for the formats Python reads, the size refusal is decided from line 0 alone, before any record is checked.
# Each case is one byte over a reduced cap and carries a defect either in line 1's record (the keys) or in a later line; the
# size refusal must win. At the cap the same bytes give that defect, so the cap check alone decides the outcome. A reader
# that checks the size only after reading the records reports the record defect here instead.
LINE_VERSION = {LEGACY: "continuity-portable-file-store/0.2", FORMAT1: "irontrellis-portable-file-store/1"}
RECORD_KEYS_REASON = "line 1: record must carry exactly version, previousHash, event and recordHash"


@pytest.mark.parametrize("defect", ["first record", "later line"])
@pytest.mark.parametrize("history_format", [LEGACY, FORMAT1])
def test_size_refusal_wins_over_record_defects(history_format, defect, read, monkeypatch):
    if defect == "first record":
        data = b'{"version":"' + LINE_VERSION[history_format].encode("ascii") + b'"}\n'
        at_cap = RECORD_KEYS_REASON
    else:
        with SOURCES[history_format].open("rb") as history:
            data = history.readline() + b"malformed body\n"
        at_cap = "line 2: "
    monkeypatch.setattr(store, "FILE_CAPS", {history_format: len(data) - 1}, raising=False)
    with pytest.raises(store.StoreError) as caught:
        read(data)
    assert (caught.value.code, str(caught.value)) == ("INVALID_HISTORY", SIZE_REASON)

    monkeypatch.setattr(store, "FILE_CAPS", {history_format: len(data)}, raising=False)
    with pytest.raises(store.StoreError) as caught:
        read(data)
    assert caught.value.code is None
    assert str(caught.value).startswith(at_cap), str(caught.value)


# r23 N1: the tests above patch FILE_CAPS, so the real values are pinned here to TypeScript's two declarations of them:
# CAPS in packages/core/src/s1/foundation.ts (the scanner) and FILE_CAPS in packages/core/src/store.ts (HISTORY_FILE_LIMITS).
def _typescript_caps(path, name):
    text = path.read_text(encoding="utf-8")
    format2 = re.search(r'export const FORMAT2 = "([^"]+)";', text)
    block = re.search(r"const " + name + r"\b[^=]*= Object\.freeze\(\{(.*?)\}\);", text, re.S)
    assert block is not None, f"{name} in {path}"
    caps = {}
    for key, expression in re.findall(r'("[^"]+"|\[FORMAT2\])\s*:\s*([0-9][0-9_ *]*)', block.group(1)):
        if key == "[FORMAT2]":
            assert format2 is not None, f"FORMAT2 in {path}"
            key = format2.group(1)
        caps[key.strip('"')] = math.prod(int(factor) for factor in expression.split("*"))
    return caps


def test_caps_equal_typescript():
    typescript = REPO_ROOT / "packages" / "core" / "src"
    expected = {LEGACY: 67_108_864, FORMAT1: 1_073_741_824, FORMAT2: 1_073_741_824}
    assert _typescript_caps(typescript / "s1" / "foundation.ts", "CAPS") == expected
    assert _typescript_caps(typescript / "store.ts", "FILE_CAPS") == expected
    assert dict(store.FILE_CAPS) == expected
