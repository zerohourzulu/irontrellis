"""AT-M15 row 6 (Reading B, 20 Nov 2026): ``read_history`` reports the first defect in file order, as
``replay_history_bytes`` and the TypeScript store do. A format-2 file with a byte that is not UTF-8 on a later line is
refused for its format at line 1 (``UNSUPPORTED_VERSION``), not for its encoding; in a format this package reads, a bad
byte is reported at its own line, after the lines before it are checked."""
from __future__ import annotations

import pytest
from conftest import CONFORMANCE, LEGACY_FIXTURES

from irontrellis import StoreError
from irontrellis.store import read_history, read_history_text, replay_history_bytes

CORPUS = CONFORMANCE / "history-corpus" / "corpus" / "irontrellis-1.0.0-rc.2"
FORMAT2 = CONFORMANCE / "v2" / "histories" / "budget-v2.jsonl"  # format 2, written natively
MIGRATED_FROM_FORMAT1 = CORPUS / "mig-v1" / "target.jsonl"  # format 2, migrated from format 1
MIGRATED_FROM_LEGACY = CORPUS / "mig-legacy" / "target.jsonl"  # format 2, migrated from the legacy format
FORMAT1 = CONFORMANCE / "v1" / "histories" / "handover-v1.jsonl"
LEGACY = LEGACY_FIXTURES / "handover-history.jsonl"
TOO_LONG = 8 * 1024 * 1024 + 1  # one byte over the 8 MiB line limit


def _lines(path):
    return path.read_bytes()[:-1].split(b"\n")


def _join(lines):
    return b"\n".join(lines) + b"\n"


def _ff(line):
    """The line with one byte that is never UTF-8 (0xff) put inside it."""
    return line[:20] + b"\xff" + line[20:]


def _padded(line):
    """The line padded with spaces inside its last brace to one byte over the line limit."""
    return line[:-1] + b" " * (TOO_LONG - len(line)) + line[-1:]


# The five AT-M15 cells read_history answered "history file is not UTF-8" on at H9b (gate1, 24 Nov 2026).
ROW6 = {
    "pc-r6-long3A-ff": (FORMAT2, lambda line: _ff(b"A" * TOO_LONG)),
    "pc-r6-long3pad-ff": (FORMAT2, lambda line: _ff(_padded(line))),
    "pc-b-ff3": (FORMAT2, _ff),
    "mg-format1-r6-long3pad-ff": (MIGRATED_FROM_FORMAT1, lambda line: _ff(_padded(line))),
    "mg-legacy-r6-long3pad-ff": (MIGRATED_FROM_LEGACY, lambda line: _ff(_padded(line))),
}


@pytest.mark.parametrize("cell", sorted(ROW6))
def test_a_format2_file_with_a_later_bad_byte_is_refused_for_its_format_first(cell, tmp_path):
    source, change = ROW6[cell]
    lines = _lines(source)
    lines[3] = change(lines[3])
    path = tmp_path / "history.jsonl"
    path.write_bytes(_join(lines))
    with pytest.raises(StoreError) as by_path:
        read_history(str(path))
    with pytest.raises(StoreError) as by_line:
        replay_history_bytes(path.read_bytes())
    assert by_path.value.code == "UNSUPPORTED_VERSION"
    assert str(by_path.value) == str(by_line.value)


@pytest.mark.parametrize("source", [FORMAT1, LEGACY], ids=["format1", "legacy"])
def test_control_in_a_readable_format_the_bad_byte_is_reported_at_its_own_line(source, tmp_path):
    lines = _lines(source)
    lines[3] = _ff(lines[3])
    path = tmp_path / "history.jsonl"
    path.write_bytes(_join(lines))
    with pytest.raises(StoreError) as caught:
        read_history(str(path))
    with pytest.raises(StoreError) as by_line:
        replay_history_bytes(path.read_bytes())
    assert caught.value.code is None
    assert str(caught.value).startswith("line 4: not valid UTF-8: ")
    assert str(caught.value) == str(by_line.value)


@pytest.mark.parametrize("source", [FORMAT1, LEGACY], ids=["format1", "legacy"])
def test_control_an_earlier_record_defect_is_reported_before_a_later_bad_byte(source, tmp_path):
    lines = _lines(source)
    plain = _join(lines[:2] + [lines[1]] + lines[3:])  # line 3 repeats line 2: a broken chain, every byte UTF-8
    with pytest.raises(StoreError) as expected:
        read_history_text(plain.decode("utf-8"))
    assert str(expected.value).startswith("line 3: ")
    lines = _lines(source)
    lines[2] = lines[1]
    lines[3] = _ff(lines[3])
    path = tmp_path / "history.jsonl"
    path.write_bytes(_join(lines))
    with pytest.raises(StoreError) as caught:
        read_history(str(path))
    with pytest.raises(StoreError) as by_line:
        replay_history_bytes(path.read_bytes())
    assert str(caught.value) == str(expected.value) == str(by_line.value)


@pytest.mark.parametrize("source", [FORMAT1, LEGACY], ids=["format1", "legacy"])
def test_control_an_intact_file_reads_as_its_text_does(source):
    stored, _ = replay_history_bytes(source.read_bytes())
    assert read_history(str(source)) == read_history_text(source.read_text(encoding="utf-8")) == stored


def test_control_a_missing_final_newline_is_reported_before_a_bad_byte(tmp_path):
    """Reading B: the final line feed first. The TypeScript readers give "history file has an incomplete record" on this file
    (loadBytes and openHistoryStore at H9b, checked on the Mac on 24 Nov 2026), and "record 2: not valid UTF-8" once the
    newline is back."""
    lines = _lines(FORMAT1)
    lines[2] = _ff(lines[2])
    path = tmp_path / "history.jsonl"
    path.write_bytes(_join(lines)[:-1])
    with pytest.raises(StoreError) as caught:
        read_history(str(path))
    with pytest.raises(StoreError) as by_line:
        replay_history_bytes(path.read_bytes())
    assert str(caught.value) == str(by_line.value) == "history file does not end with a newline"


def test_control_an_empty_file(tmp_path):
    path = tmp_path / "history.jsonl"
    path.write_bytes(b"")
    with pytest.raises(StoreError) as caught:
        read_history(str(path))
    with pytest.raises(StoreError) as by_line:
        replay_history_bytes(b"")
    assert str(caught.value) == str(by_line.value) == "empty history file"
