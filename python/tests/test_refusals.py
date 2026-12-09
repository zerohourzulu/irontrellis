"""f22 step 5 / MR-190: the Python verifier's refusal report (error_report) and its table (refusals.ROWS).

Every report keeps status and error and adds code, nextStep and outcome; a system error names its closed errno and keeps the
file in its own field; an unexpected error's own message is not shown.
"""
from __future__ import annotations

import errno

from irontrellis.__main__ import error_report
from irontrellis.events import Format2Unsupported
from irontrellis.refusals import FILE_ERRNO, OUTCOME, ROWS
from irontrellis.store import HistoryRejected, StoreError


def test_every_row_has_a_sentence_a_next_step_and_no_write():
    for code, row in ROWS.items():
        assert code.isupper()
        assert row["sentence"].strip() and row["nextStep"].strip()
        assert row["effect"] == "none"


def test_store_error_keeps_its_text_and_gains_the_keys():
    report = error_report(StoreError("line 1: LINE_TOO_LONG", "LINE_TOO_LONG"))
    assert report["status"] == "ERROR" and report["code"] == "LINE_TOO_LONG"
    assert report["error"] == "line 1: LINE_TOO_LONG"
    assert report["nextStep"] == ROWS["LINE_TOO_LONG"]["nextStep"] and report["outcome"] == OUTCOME


def test_a_record_defect_without_a_code_is_invalid_history():
    assert error_report(StoreError("record hash chain mismatch"))["code"] == "INVALID_HISTORY"


def test_a_replay_rejection_keeps_its_code_and_takes_the_rejected_row():
    report = error_report(HistoryRejected("EVENT_DATA_INVALID", 0, "x"))
    assert report["code"] == "EVENT_DATA_INVALID" and report["nextStep"] == ROWS["HISTORY_REJECTED"]["nextStep"]


def test_unimplemented_keeps_its_feature():
    report = error_report(Format2Unsupported("survives", 3))
    assert report["code"] == "UNIMPLEMENTED" and report["feature"] == "survives" and report["position"] == 3


def test_a_system_error_names_its_errno_and_keeps_the_file_out_of_the_sentence():
    report = error_report(OSError(errno.ENOENT, "No such file or directory", "/cases/x/history.jsonl"))
    assert report["code"] == "FILE_UNAVAILABLE" and report["errorReason"] == "ENOENT"
    assert report["file"] == "/cases/x/history.jsonl"
    assert "/cases/" not in report["error"] and "No such file" not in report["error"]
    assert error_report(OSError(errno.EXDEV, "x", "/y"))["errorReason"] == "OTHER"
    assert "ENOENT" in FILE_ERRNO


def test_an_unexpected_error_is_internal_and_its_message_does_not_leave():
    report = error_report(RuntimeError("internal-canary at /cases/x"))
    assert report["code"] == "INTERNAL_ERROR"
    assert "internal-canary" not in str(report) and "/cases/" not in str(report)
