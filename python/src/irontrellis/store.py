"""Readers for the two JSONL history store formats (spec 01 §E), with chain verification.

* ``continuity-portable-file-store/0.2``: legacy lines whose ``event`` uses the
  reference SDK's tagged-tuple encoding and whose ``recordHash`` is keccak-256.
* ``irontrellis-portable-file-store/1``: the event as plain JSON (bigints as
  markers) and a sha256 ``recordHash``.

Both share ``{version, previousHash, event, recordHash}`` per line with
``recordHash = hash(canonical({version, previousHash, event}))`` chained through
``previousHash``. This module never writes: IronTrellis histories are appended
by the TypeScript engine; the Python package verifies and evaluates them.
"""
from __future__ import annotations

import json
import math
from collections.abc import Iterator
from dataclasses import dataclass
from io import SEEK_END, BytesIO
from typing import Any, BinaryIO

from .canonical import TOOL_FAILURES, BigInt, CanonicalError, _parse_int, from_plain, json_loads, json_loads_with_bigints
from .events import hash_algorithm_of
from .hashing import LEGACY_FORMAT, TRELLIS2_FORMAT, TRELLIS_FORMAT, hash_canonical

LINE_VERSIONS = {
    LEGACY_FORMAT: "continuity-portable-file-store/0.2",
    TRELLIS_FORMAT: "irontrellis-portable-file-store/1",
    TRELLIS2_FORMAT: "irontrellis-portable-file-store/2",
}
FILE_CAPS = {LEGACY_FORMAT: 64 * 1024**2, TRELLIS_FORMAT: 1024**3, TRELLIS2_FORMAT: 1024**3}
MAX_FIRST_LINE_BYTES = 8_388_608
_RECORD_KEYS = {"event", "previousHash", "recordHash", "version"}


class StoreError(ValueError):
    """The file is not a well-formed history store (chain, encoding or integrity failure).

    Size, first-line length and unsupported-version refusals carry a code. Other record defects have no code.
    ``HistoryRejected`` carries the replay code."""

    def __init__(self, message: str, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code


class HistoryRejected(StoreError):
    """The records are intact, but the history they carry is refused by the replay rules of the file's line format, and
    the reader cannot hand its events out safely: today, a genesis whose event format disagrees with the line format
    (for example an unsigned ``continuity-event/0.2`` history in ``irontrellis-portable-file-store/1`` lines, which
    :func:`~irontrellis.replay.replay` would otherwise replay under the legacy rules). ``code``, ``position`` and
    ``reason`` are the replay rejection the TypeScript store and :func:`replay_history` report for the same file."""

    def __init__(self, code: str, position: int, reason: str) -> None:
        super().__init__(f"line {position + 1}: history rejected at position {position}: {code}: {reason}")
        self.code = code
        self.position = position
        self.reason = reason


@dataclass(frozen=True)
class StoredHistory:
    format: str
    events: list[Any]
    record_hashes: list[str]


# ---------------------------------------------------------------- legacy tagged-tuple encoding (spec 01 §E.2)


def decode_tagged(value: Any, depth: int = 0) -> Any:
    if depth > 128 or not isinstance(value, list):
        raise StoreError("invalid stored encoding")
    if len(value) == 1 and value[0] == "null":
        return None
    if len(value) != 2:
        raise StoreError("invalid stored encoding")
    tag, body = value
    if tag == "bigint" and isinstance(body, str) and len(body) <= 78 and body.isdigit() and body.isascii() and (body == "0" or body[0] != "0"):
        return BigInt(int(body))
    if tag == "string" and isinstance(body, str):
        return body
    if tag == "number" and type(body) is int and 0 <= body <= 2**53 - 1:
        return body
    # An integral JSON number spelled 24.0 / 24E+0 is the JavaScript number 24, which the reference reader (JSON.parse)
    # accepts; -0 (a float here, see canonical.json_loads) stays rejected, as its record can never hash canonically.
    if tag == "number" and type(body) is float and body.is_integer() and 0 <= body <= 2**53 - 1 and math.copysign(1.0, body) > 0:
        return int(body)
    if tag == "boolean" and isinstance(body, bool):
        return body
    if tag == "array" and isinstance(body, list):
        return [decode_tagged(member, depth + 1) for member in body]
    if tag == "object" and isinstance(body, list):
        result: dict[str, Any] = {}
        for entry in body:
            if not isinstance(entry, list) or len(entry) != 2 or not isinstance(entry[0], str) or entry[0] in result:
                raise StoreError("invalid stored object")
            result[entry[0]] = decode_tagged(entry[1], depth + 1)
        return result
    raise StoreError("invalid stored encoding")


def encode_tagged(value: Any) -> Any:
    """Writer-side encoding without key sorting: the reader's round-trip check."""
    if value is None:
        return ["null"]
    if isinstance(value, BigInt):
        return ["bigint", str(value.value)]
    if isinstance(value, bool):
        return ["boolean", value]
    if isinstance(value, list):
        return ["array", [encode_tagged(member) for member in value]]
    if isinstance(value, dict):
        return ["object", [[key, encode_tagged(member)] for key, member in value.items()]]
    if isinstance(value, str):
        return ["string", value]
    if isinstance(value, int):
        return ["number", value]
    raise StoreError("unsupported stored value")


# ---------------------------------------------------------------- the writers' line forms (F1C)
# A legacy or format-1 line must name no member twice, at any depth, and must be byte for byte the line its format's
# writer writes for the value it holds; anything else is refused ("duplicate key", "not in canonical form"), as the
# TypeScript store refuses it (store.ts format1LineV1, legacyLineV1). The writers are ECMAScript programs, so these
# functions spell strings and numbers as ECMAScript's JSON.stringify does.


# F1C: the plain-language refusals (store.ts LINE_REFUSALS, the same words, and where the line report lives): what is wrong, that nothing was changed, what it
# means for the events, what to do. Each starts with the short reason scripts match.
DUPLICATE_KEY = "duplicate key. A field appears twice in this line, so other JSON readers may see a different value from the one IronTrellis checks. IronTrellis has not changed the file. Run `irontrellis verify --report-lines` (part of the Node.js irontrellis package) to list every affected line, then restore the original file from a backup or snapshot."
NOT_CANONICAL = "not in canonical form. The record hash still matches, so the content is what was recorded, but the line was rewritten (for example by an editor or another tool), and IronTrellis reads a history only as it was written. IronTrellis has not changed the file. Run `irontrellis verify --report-lines` (part of the Node.js irontrellis package) to list every affected line, then restore the original file from a backup or snapshot."
LINE_ENDING_DIFFERS = "line ending differs from record 0. Part of this file has CRLF line endings and part LF, as after a partial conversion by an editor or a tool; a history uses one line ending throughout. IronTrellis has not changed the file. Run `irontrellis verify --report-lines` (part of the Node.js irontrellis package) to list every affected line, then convert the whole file back to one line ending or restore it from a backup or snapshot."


class _DuplicateName(ValueError):
    pass


def _refuse_duplicate_names(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateName(key)
        result[key] = value
    return result


def has_duplicate_name(text: str) -> bool:
    """Whether a well-formed JSON text names a member twice in one object, at any depth."""
    try:
        json.loads(text, object_pairs_hook=_refuse_duplicate_names)
    except _DuplicateName:
        return True
    except (ValueError, RecursionError):
        return False
    return False


_SHORT_ESCAPES = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


def js_json_string(value: str) -> str:
    """A string as ECMAScript JSON.stringify writes it: the short escapes for quote, backslash, backspace, form feed, line
    feed, carriage return and tab; other C0 controls and lone surrogates as lowercase u-escapes; every other character
    as itself."""
    out = ['"']
    for char in value:
        code = ord(char)
        short = _SHORT_ESCAPES.get(code)
        if short is not None:
            out.append(short)
        elif code < 0x20 or 0xD800 <= code <= 0xDFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _js_number(value: int | float) -> str:
    if isinstance(value, float):
        if value.is_integer():
            return str(int(value))  # JSON.stringify(1.0) is "1"; -0 is "0"
        return repr(value)
    return str(value)


def _js_json(value: Any) -> str:
    """JSON.stringify of a JSON value read back (records keep their order; no whitespace)."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return js_json_string(value)
    if isinstance(value, (int, float)):
        return _js_number(value)
    if isinstance(value, list):
        return "[" + ",".join(_js_json(member) for member in value) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(js_json_string(key) + ":" + _js_json(member) for key, member in value.items()) + "}"
    raise StoreError("unsupported stored value")


def _stringify_sorted(value: Any) -> str:
    """The format-1 event text (store.ts stringifySorted): keys in code-point order at every level, bigints as markers."""
    if isinstance(value, BigInt):
        return '{"$continuity.bigint":"' + str(value.value) + '"}'
    if isinstance(value, list):
        return "[" + ",".join(_stringify_sorted(member) for member in value) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(js_json_string(key) + ":" + _stringify_sorted(value[key]) for key in sorted(value)) + "}"
    return _js_json(value)


def format1_line_v1(version: Any, previous_hash: Any, event: Any, record_hash: Any) -> str:
    """The format-1 line form, version 1 (frozen; store.ts format1LineV1), without the newline."""
    return ('{"version":' + _js_json(version) + ',"previousHash":' + _js_json(previous_hash) + ',"event":' + _stringify_sorted(event)
            + ',"recordHash":' + _js_json(record_hash) + "}")


def _is_array_index(key: str) -> bool:
    return key.isascii() and key.isdigit() and (key == "0" or key[0] != "0") and int(key) <= 2**32 - 2


def _js_enumeration_order(keys: list[str]) -> list[str]:
    """Keys inserted in code-point order and then enumerated as ECMAScript does: array-index keys first, ascending."""
    ordered = sorted(keys)
    return sorted((k for k in ordered if _is_array_index(k)), key=int) + [k for k in ordered if not _is_array_index(k)]


def _encode_tagged_sorted(value: Any) -> Any:
    if isinstance(value, dict):
        return ["object", [[key, _encode_tagged_sorted(value[key])] for key in _js_enumeration_order(list(value))]]
    if isinstance(value, list):
        return ["array", [_encode_tagged_sorted(member) for member in value]]
    return encode_tagged(value)


def legacy_line_v1(version: Any, previous_hash: Any, event: Any, record_hash: Any) -> str:
    """The legacy line form, version 1 (frozen; store.ts legacyLineV1), without the newline; the event decoded."""
    return ('{"version":' + _js_json(version) + ',"previousHash":' + _js_json(previous_hash) + ',"event":' + _js_json(_encode_tagged_sorted(event))
            + ',"recordHash":' + _js_json(record_hash) + "}")


# ---------------------------------------------------------------- lines


def read_first_line(first_line: str, *, file_size: int | None = None) -> tuple[str, Any]:
    """F1C: a history's first line, read once: a duplicate name is refused before anything is read from it (every format:
    "line 1: duplicate key"), the line is parsed once, its ``version`` selects the format, and the same parsed value is the
    record :func:`parse_line` checks for line 1 (``first_raw``), so no second parse of it can disagree. Returns
    ``(format, raw)``."""
    if first_line.startswith("\ufeff"):  # what some Windows editors add when they save UTF-8: refused, but named (as in TS)
        raise StoreError("first record is unparsable: the file starts with a UTF-8 byte order mark (added by an editor?); a history is UTF-8 without one")
    try:
        raw = json.loads(first_line, parse_int=_parse_int, object_pairs_hook=_refuse_duplicate_names)
    except _DuplicateName as error:
        raise StoreError(f"line 1: {DUPLICATE_KEY}") from error
    except TOOL_FAILURES:
        raise
    except Exception as error:
        raise StoreError(f"first record is unparsable: {error}") from error
    if not isinstance(raw, dict):
        raise StoreError("first record is unparsable: line 1 is not a history record. A store keeps parts of a history in files of its own (segments): give the history file itself")
    version = raw.get("version")
    for history_format, line_version in LINE_VERSIONS.items():
        if line_version == version:
            if file_size is not None and file_size > FILE_CAPS[history_format]:
                raise StoreError("history file exceeds the format's size limit", "INVALID_HISTORY")
            if history_format == TRELLIS2_FORMAT:
                break
            return history_format, raw
    raise StoreError(f"unknown store format {version!r}", "UNSUPPORTED_VERSION")


def line_format_of(first_line: str) -> str:
    """The line format of a history, from its first line (:func:`read_first_line`'s selection)."""
    return read_first_line(first_line)[0]


def line_ending_of(first_line: str) -> str:
    """F1C: a history's line ending, as its record 0 has it ("CRLF" when the line read before its LF ends in a CR)."""
    return "CRLF" if first_line.endswith("\r") else "LF"


_UNREAD = object()


def parse_line(text: str, history_format: str, previous_hash: str | None, line_ending: str | None = None, first_raw: Any = _UNREAD) -> tuple[Any, str]:
    """Every check the reference reader makes (spec 01 §E.4 step 4), for either format: returns (event, recordHash).

    F1C: ``line_ending`` is the file's (record 0's); a line with another ending is refused. One CR before the LF is the
    line ending, not part of the line; without ``line_ending`` (a line read alone) one trailing CR is dropped. ``first_raw``: this is
    line 1, already read once by :func:`read_first_line`; that value is used, never a second parse of the line."""
    legacy = history_format == LEGACY_FORMAT
    carriage_return = text.endswith("\r")
    if line_ending is not None and carriage_return != (line_ending == "CRLF"):
        raise StoreError(LINE_ENDING_DIFFERS)
    line = text[:-1] if carriage_return else text
    try:
        # F1C: one parse per line, refusing a duplicate name as it is met (a last-wins parse would hide the first one); line 1
        # was parsed by read_first_line, and that value is used.
        if first_raw is _UNREAD:
            try:
                raw = json.loads(line, parse_int=_parse_int, object_pairs_hook=_refuse_duplicate_names)
            except RecursionError as error:
                raise CanonicalError("JSON text nests deeper than this reader supports.", "$", True) from error
        else:
            raw = first_raw
        try:
            record = raw if legacy else from_plain(raw)
        except RecursionError as error:
            raise CanonicalError("JSON value nests deeper than this reader supports.", "$", True) from error
    except _DuplicateName as error:
        raise StoreError(DUPLICATE_KEY) from error
    except (ValueError, CanonicalError) as error:  # CanonicalError covers nesting past the recursion limit
        raise StoreError(f"unparsable record: {error}") from error
    if not isinstance(record, dict) or set(record) != _RECORD_KEYS:
        raise StoreError("record must carry exactly version, previousHash, event and recordHash")
    if record["version"] != LINE_VERSIONS[history_format]:
        raise StoreError(f"unexpected record version {record['version']!r}")
    if record["previousHash"] != previous_hash:
        raise StoreError("record hash chain mismatch")
    event = record["event"]
    if legacy:
        event = decode_tagged(record["event"])
        if encode_tagged(event) != record["event"]:
            raise StoreError("noncanonical store encoding")
    try:
        record_hash = hash_canonical({"version": record["version"], "previousHash": previous_hash, "event": event}, hash_algorithm_of(history_format))
    except CanonicalError as error:
        raise StoreError(f"record is not canonical: {error.reason}") from error
    if record["recordHash"] != record_hash:
        raise StoreError("record integrity check failed")
    try:
        canonical = (legacy_line_v1 if legacy else format1_line_v1)(record["version"], previous_hash, event, record_hash)
    except (StoreError, CanonicalError):
        canonical = None
    if line != canonical:  # F1C: exactly the writer's line for this record
        raise StoreError(NOT_CANONICAL)
    return event, record_hash


def _check_genesis_format(history_format: str, genesis: Any) -> None:
    """Raises :class:`HistoryRejected` when the genesis claims another event format than the file's line format.

    The event list a reader returns is replayed by :func:`~irontrellis.replay.replay`, which picks its rules from the
    genesis. A genesis of the other format would therefore be replayed under rules the file does not declare (a legacy,
    owner-unsigned history accepted from a format-1 file). The TypeScript store replays with the rules of the line
    format and rejects such a file at position 0; the reader refuses it with that same rejection, found by applying the
    genesis to an empty state of the line format. A file whose genesis agrees is untouched."""
    from .replay import apply_event, detect_format
    from .state import ReplayState

    if detect_format([genesis]) == history_format:
        return
    result = apply_event(ReplayState(history_format), genesis)
    if result.ok:  # unreachable: a genesis is validated against the format it declares
        raise HistoryRejected("EVENT_DATA_INVALID", 0, f"the genesis does not declare the line format {history_format}")
    raise HistoryRejected(result.code or "INVALID_INPUT", 0, result.reason or "")


def _line_text(line: bytes, number: int) -> str:
    try:
        return line.removesuffix(b"\n").decode("utf-8")
    except UnicodeDecodeError as error:
        raise StoreError(f"line {number}: not valid UTF-8: {error}") from error


def _history_records(handle: BinaryIO) -> tuple[str, Iterator[tuple[Any, str]]]:
    # foundation.ts:79-90,104,116-130: final LF, first-line length, decode and select the format,
    # then its file cap, before validating the first record or reading subsequent records.
    size = handle.seek(0, SEEK_END)
    if size == 0:
        raise StoreError("empty history file")
    handle.seek(size - 1)
    if handle.read(1) != b"\n":
        raise StoreError("history file does not end with a newline")
    handle.seek(0)
    first = handle.readline(min(size, MAX_FIRST_LINE_BYTES + 1))
    if not first.endswith(b"\n"):
        if len(first) > MAX_FIRST_LINE_BYTES:
            raise StoreError("line 1: LINE_TOO_LONG", "LINE_TOO_LONG")
        raise StoreError("history file does not end with a newline")
    first_line = _line_text(first, 1)
    history_format, first_raw = read_first_line(first_line, file_size=size)
    return history_format, _parse_records(handle, size - len(first), history_format, first_line, first_raw)


def _parse_records(handle: BinaryIO, remaining: int, history_format: str, line: str, raw: Any) -> Iterator[tuple[Any, str]]:
    ending = line_ending_of(line)
    number = 1
    previous: str | None = None
    while True:
        if line == "":
            raise StoreError(f"line {number} is empty")
        try:
            event, previous = parse_line(line, history_format, previous, ending, raw)
        except StoreError as error:
            raise StoreError(f"line {number}: {error}") from error
        yield event, previous
        if remaining == 0:
            return
        record = handle.readline(remaining)
        if not record.endswith(b"\n"):
            raise StoreError("history file does not end with a newline")
        remaining -= len(record)
        number += 1
        line, raw = _line_text(record, number), _UNREAD


def _read_history(handle: BinaryIO) -> StoredHistory:
    history_format, records = _history_records(handle)
    events: list[Any] = []
    record_hashes: list[str] = []
    for event, record_hash in records:
        if not events:
            _check_genesis_format(history_format, event)
        events.append(event)
        record_hashes.append(record_hash)
    return StoredHistory(history_format, events, record_hashes)


def read_history_text(text: str) -> StoredHistory:
    """Checks the records and genesis format of a UTF-8 history supplied as text.

    Raises :class:`StoreError` on a record defect and :class:`HistoryRejected` when the genesis declares another event
    format than the lines (see :func:`_check_genesis_format`). A genesis rejection precedes any later record defect."""
    if text and not text.endswith("\n"):
        raise StoreError("history file does not end with a newline")
    return _read_history(BytesIO(text.encode("utf-8")))


def read_history(path: str) -> StoredHistory:
    """Checks a history file's record chain and genesis format, reporting the first defect in file order."""
    with open(path, "rb") as handle:
        return _read_history(handle)


def replay_history_bytes(data: bytes) -> tuple[StoredHistory, Any]:
    """Reads and replays a store file exactly as the TypeScript store does (docs/HISTORY-FORMAT.md §3: "a reader verifies,
    line by line: the key set, the version literal, the previousHash chain, the encoding, the recordHash, and then applies
    the event to the replay state"). Each line is decoded (strict UTF-8), checked and its event applied before the next
    line is read, with the replay rules of the file's line format, so the defect reported is the first one in file order:
    a record defect raises :class:`StoreError` (``line N: …``), a replay rejection is returned as the REJECTED
    :class:`~irontrellis.replay.ReplayResult` (with the records checked before it). Returns ``(stored, result)``."""
    return _replay_history(BytesIO(data))


def _replay_history(handle: BinaryIO) -> tuple[StoredHistory, Any]:
    from .replay import ReplayResult, apply_event, incomplete_migration
    from .state import ReplayState

    history_format, records = _history_records(handle)
    state = ReplayState(history_format)
    events: list[Any] = []
    record_hashes: list[str] = []
    for event, record_hash in records:
        result = apply_event(state, event)
        if not result.ok:
            return StoredHistory(history_format, events, record_hashes), ReplayResult("REJECTED", code=result.code, position=len(state.events), reason=result.reason)
        events.append(event)
        record_hashes.append(record_hash)
    incomplete = incomplete_migration(state)
    if incomplete is not None:
        return StoredHistory(history_format, events, record_hashes), ReplayResult("REJECTED", code=incomplete[0], position=len(state.events), reason=incomplete[1])
    return StoredHistory(history_format, events, record_hashes), ReplayResult("ACCEPTED", state, state.head, len(state.events))


def replay_history(path: str) -> tuple[StoredHistory, Any]:
    """:func:`replay_history_bytes` over a file."""
    with open(path, "rb") as handle:
        return _replay_history(handle)


def load_events(path: str) -> list[Any]:
    """Events of a ``.jsonl`` store (chain verified, genesis format checked against the line format, see
    :func:`read_history_text`) or a plain ``.json`` event array (markers decoded; an array carries no line format, so
    :func:`~irontrellis.replay.replay` reads its format from the genesis, as the TypeScript ``replay`` does)."""
    if path.endswith(".json"):
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        try:
            return json_loads_with_bigints(text)
        except (ValueError, CanonicalError) as error:  # malformed JSON, a malformed marker, nesting too deep
            raise StoreError(f"{path} is not a JSON event array: {error}") from error
    return read_history(path).events
