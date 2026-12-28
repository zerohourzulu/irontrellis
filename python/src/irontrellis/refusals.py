"""f22 step 5 (LAYER-DESIGN-02 §2 route D, §4; INVENTORY G11; MR-173, MR-175): the Python verifier's refusal table.

Each code the commands of ``python -m irontrellis`` can print has a sentence, a next step and an effect. The report keeps
``status`` and ``error`` and adds ``code``, ``nextStep`` and ``outcome`` (keys added only). Every command here only
reads, so every effect is "none" ("Nothing was changed."). For a code the irontrellis command also prints, the sentence and
the effect equal its row (CORE_MESSAGES / CLI_MESSAGES in packages/cli/src/messages.ts): scripts/refusal-python-parity.test.mjs
checks that.
"""
from __future__ import annotations

#: What comes before any restore: a refusal here is no proof of damage, and an older copy can lose records.
RECOVERY_STEP = "Stop writers. Keep the original and its side files. Verify a private copy on another trusted computer with the same release. If results differ, check the software and signature support. Compare the history ID and latest head with independent records before restoring or restarting. If uncertain, stay stopped and ask the maintainers."

ROWS: dict[str, dict[str, str]] = {
    "INVALID_HISTORY": {
        "sentence": "The history file is damaged, out of order or fails a signature or hash check.",
        "nextStep": "Check first that this is the history file you meant, not another file or one segment of it. If it is: " + RECOVERY_STEP,
        "effect": "none",
    },
    "UNSUPPORTED_VERSION": {
        "sentence": "The history or witness uses a version this command does not support.",
        "nextStep": "Use a release of the irontrellis Python package that supports this version, or the irontrellis command.",
        "effect": "none",
    },
    "INVALID_INPUT": {
        "sentence": "An argument is missing, malformed or refers to something the history does not know.",
        "nextStep": "Correct the argument the error names, then run the command again.",
        "effect": "none",
    },
    "LINE_TOO_LONG": {
        "sentence": "The history file's first line is longer than the format allows, so it is not read.",
        "nextStep": "Check first that this is the history file you meant. If it is: " + RECOVERY_STEP,
        "effect": "none",
    },
    "HISTORY_REJECTED": {
        "sentence": "The history's records are intact, but its replay rules refuse it, so its events are not handed out.",
        "nextStep": RECOVERY_STEP,
        "effect": "none",
    },
    "UNIMPLEMENTED": {
        "sentence": "This format-2 feature is not implemented in the Python package yet; no verdict is given.",
        "nextStep": "Use the irontrellis command (irontrellis verify, or status) for this history; for a receipt, verifyWitnessReceipt of the TypeScript package.",
        "effect": "none",
    },
    "FILE_UNAVAILABLE": {
        "sentence": "A file this command needs cannot be used.",
        "nextStep": "Check that the file named in \"file\" is present and readable by this user, then run the command again.",
        "effect": "none",
    },
    "INTERNAL_ERROR": {
        "sentence": "The command stopped on an internal error; its details are not shown.",
        "nextStep": "Report this to the maintainers with the command you ran; the irontrellis command can verify the history meanwhile.",
        "effect": "none",
    },
}

#: §7: the closed errno list; every other system error is OTHER.
FILE_ERRNO = ("ENOENT", "EACCES", "EPERM", "EISDIR", "ENOTDIR", "ELOOP", "EMFILE", "ENFILE", "ENOSPC", "EIO", "EROFS", "EBUSY")

OUTCOME = "Nothing was changed."


def row(code: str) -> dict[str, str]:
    """The row for a code; a replay code (HistoryRejected) without a row of its own takes HISTORY_REJECTED's."""
    return ROWS.get(code) or ROWS["HISTORY_REJECTED"]


def added_keys(code: str) -> dict[str, str]:
    """The keys a refusal report gains: its next step and its effect sentence."""
    return {"nextStep": row(code)["nextStep"], "outcome": OUTCOME}
