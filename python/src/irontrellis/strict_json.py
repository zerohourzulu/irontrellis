"""Strict parsing of format-2 JSON texts (SPEC-IRONTRELLIS-CORE-v2 §3.1, A-34 as modified by G2; A-49), ported from the
TypeScript ``packages/core/src/strict-json.ts``.

A format-2 JSON text has no BOM and no lone surrogate (a ``\\uD800``–``\\uDFFF`` escape outside a valid pair); objects
have no duplicate key; numbers match ``0|-?[1-9][0-9]*`` (no fraction, no exponent, no ``-0``) within ±(2^53−1). Key
order and whitespace between tokens stay tolerated. SPEC §3.1 point 5: the Python port implements these rules exactly
as the TypeScript reader does (format-2 adapter inputs: ``INVALID_INPUT``). Legacy and format-1 inputs keep the
format-1 tolerance.
"""
from __future__ import annotations

import json

MAX_SAFE = 2**53 - 1
STRICT_JSON_MAX_DEPTH = 40


class StrictJsonError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def strict_json_problem(text: str, max_depth: int = STRICT_JSON_MAX_DEPTH) -> StrictJsonError | None:
    """The first violation of the A-34 grammar in ``text``, or None."""
    try:
        _validate(text, max_depth)
    except StrictJsonError as error:
        return error
    return None


def _validate(source: str, max_depth: int) -> None:
    if source.startswith("﻿"):
        raise StrictJsonError("BOM", "a byte order mark is not allowed")
    n = len(source)
    at = 0
    stack: list[dict] = []

    def bad(what: str) -> None:
        raise StrictJsonError("INVALID_JSON", f"{what} at offset {at}")

    def space() -> None:
        nonlocal at
        while at < n and source[at] in " \t\n\r":
            at += 1

    def string() -> str:
        nonlocal at
        start = at
        at += 1
        plain = True
        while at < n:
            c = source[at]
            at += 1
            if c == '"':
                if plain:
                    return source[start + 1:at - 1]
                try:
                    decoded = json.loads(source[start:at])
                except ValueError:
                    bad("invalid string")
                if any(0xD800 <= ord(ch) <= 0xDFFF for ch in decoded):
                    raise StrictJsonError("LONE_SURROGATE", f"a lone surrogate in a string at offset {start}")
                return decoded
            if ord(c) < 0x20:
                bad("an unescaped control character in a string")
            if 0xD800 <= ord(c) <= 0xDFFF or ord(c) > 0xFFFF:
                plain = False
            if c == "\\":
                plain = False
                escape = source[at] if at < n else None
                at += 1
                if escape == "u":
                    digits = source[at:at + 4]
                    if len(digits) != 4 or any(d not in "0123456789abcdefABCDEF" for d in digits):
                        bad("invalid \\u escape")
                    at += 4
                elif escape is None or escape not in '"\\/bfnrt':
                    bad("invalid escape")
        bad("unterminated string")
        return ""

    def scalar() -> None:
        nonlocal at
        if source.startswith("true", at) or source.startswith("null", at):
            at += 4
            return
        if source.startswith("false", at):
            at += 5
            return
        limit = min(n, at + 40)
        end = at
        if end < limit and source[end] == "-":
            end += 1
        digits = end
        first = source[end] if end < limit else ""
        if first == "0":
            end += 1
        elif first in ("1", "2", "3", "4", "5", "6", "7", "8", "9") and first != "":
            end += 1
            while end < limit and "0" <= source[end] <= "9":
                end += 1
        else:
            bad("unexpected token")
        nxt = source[end] if end < n else None
        if nxt is not None and (nxt in ".eE" or "0" <= nxt <= "9"):
            raise StrictJsonError("INVALID_NUMBER", f"a number with a fraction, an exponent or a leading zero at offset {at}")
        if end - at == 2 and first == "0" and digits == at + 1:
            raise StrictJsonError("INVALID_NUMBER", f"-0 at offset {at}")
        if end - digits > 16 or abs(int(source[at:end])) > MAX_SAFE:
            raise StrictJsonError("INVALID_NUMBER", f"a number outside ±(2^53−1) at offset {at}")
        at = end

    def value() -> None:
        nonlocal at
        space()
        c = source[at] if at < n else ""
        if c == "{":
            at += 1
            stack.append({"kind": "object", "state": "keyOrEnd", "keys": set()})
        elif c == "[":
            at += 1
            stack.append({"kind": "array", "state": "valueOrEnd"})
        elif c == '"':
            string()
        else:
            scalar()
        if len(stack) > max_depth:
            raise StrictJsonError("DEPTH_EXCEEDED", f"nesting deeper than {max_depth}")

    value()
    while stack:
        space()
        frame = stack[-1]
        c = source[at] if at < n else ""
        if frame["kind"] == "object":
            state = frame["state"]
            if state == "keyOrEnd" and c == "}":
                at += 1
                stack.pop()
            elif state in ("key", "keyOrEnd"):
                if c != '"':
                    bad("expected a key")
                key = string()
                if key in frame["keys"]:
                    raise StrictJsonError("DUPLICATE_KEY", f"duplicate key {json.dumps(key)}")
                frame["keys"].add(key)
                frame["state"] = "colon"
            elif state == "colon":
                if c != ":":
                    bad("expected ':'")
                at += 1
                frame["state"] = "value"
            elif state == "value":
                frame["state"] = "commaOrEnd"
                value()
            elif c == "}":
                at += 1
                stack.pop()
            elif c == ",":
                at += 1
                frame["state"] = "key"
            else:
                bad("expected ',' or '}'")
        else:
            state = frame["state"]
            if state == "valueOrEnd" and c == "]":
                at += 1
                stack.pop()
            elif state in ("value", "valueOrEnd"):
                frame["state"] = "commaOrEnd"
                value()
            elif c == "]":
                at += 1
                stack.pop()
            elif c == ",":
                at += 1
                frame["state"] = "value"
            else:
                bad("expected ',' or ']'")
    space()
    if at != n:
        bad("trailing text")
