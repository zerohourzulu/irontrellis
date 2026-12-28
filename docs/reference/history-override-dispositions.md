# Override dispositions (format-2 version set 2.3)

When an operator selects a listed CLI override (for example `verify --accept-rollback` or `witness add --allow-offline`), IronTrellis shows its [notice](override-notices.md), asks for a comment, and records the operator's choice and comment as a signed **disposition**. (Version set 2.3 is the edition of format 2 that added this record; see the link below.) This page holds the details behind the `OVERRIDE_DISPOSITION_RECORDED` row
of [HISTORY-FORMAT §1](../HISTORY-FORMAT.md#version-sets-signed-refusal-counts-and-override-dispositions).

A history-writing override records the operation and its signed disposition in the same append. If the owner policy requires more signatures, repeat the command with the same history, options and reason, adding `--cosign-dir <private-directory>`. For example:

```text
irontrellis witness remove <url> --accept-loss --reason <text> --cosign-dir <private-directory>
irontrellis anchor --kind rekor --url <url> --log-key <file> --allow-remote --reason <text> --cosign-dir <private-directory>
```

Each additional owner runs the printed `irontrellis cosign` command with their key and independently obtained history. A refusal before the override takes effect closes any intent the command opened as `not-applied`.

For an override that has no history file, run `irontrellis dispositions show --log-only --disposition-log <file>`. It reads the log, verifies its chain and lists open intents. Use its result to check the recorded outcome before repeating a command.

## Outcomes

The last column says how a disposition reaches the signed history: SAME_APPEND, in the same append as the override itself, or LOG_IMPORT, imported later from the disposition log (see below).

| Outcome | Meaning | Written by | Allowed in the event |
|---|---|---|---|
| `done` | The override took effect, and the command saw it succeed. | the command itself | SAME_APPEND (the only one there), or LOG_IMPORT with an outcome line |
| `failed` | The override was attempted and failed. | the command itself | LOG_IMPORT with an outcome line |
| `not-applied` | The command stopped before the override took effect. | the command itself | LOG_IMPORT with an outcome line |
| `reconciled-done` | The intent was abandoned, and later evidence attributes the effect to this very intent. | the Core `reconcileDispositions` API | LOG_IMPORT with an outcome line |
| `reconciled-not-applied` | The intent was abandoned, and later evidence establishes that nothing was applied. | the Core `reconcileDispositions` API | LOG_IMPORT with an outcome line |
| `reconciled-unknown` | The intent was abandoned, and the evidence does not settle it. | the Core `reconcileDispositions` API, or `irontrellis dispositions record` when it imports an abandoned intent | LOG_IMPORT, with or without an outcome line |
| `unknown-read-only` | A read-only path (a verify relaxation) whose run did not record its own outcome (a crash or kill). It changed nothing lasting. | the Core `reconcileDispositions` API (as the outcome line), or `irontrellis dispositions record` when it imports a still-open read-only intent | LOG_IMPORT, with or without an outcome line |

**Review an open intent.** Run `irontrellis dispositions record --dry-run --history <history> --disposition-log <log>`.
Review the listed intents and use the command it prints to import that selection. If the override partly took effect,
inspect the lasting effects. If the dry run lists nothing, use `irontrellis dispositions show` to check whether the intent is already in the signed history or is still pending. An already recorded disposition needs no further import.

For a read-only intent without an outcome, the import records `unknown-read-only`. For other intents without an
outcome, the CLI records `reconciled-unknown` only when the writer ran on this host and its process is provably gone.
A writer on another host or a PID still in use leaves that intent pending. Integrations using the Core
`reconcileDispositions` API can supply attributable evidence and explicitly identify abandoned intents with a reason.

## The path table (`irontrellis-override-disposition/1`)

The history format permits the following path and event combinations. A path outside this table covers no events.

| Path ids | May cover |
|---|---|
| `init --reuse-existing-key`, `init --no-next-key`, `init --no-require-on-open`, `migrate --reuse-existing-key`, `migrate --no-next-key`, `migrate --accept-unpinned-source` | `DEPLOYMENT_INITIALIZED` |
| `init --allow-insecure-http` | `DEPLOYMENT_INITIALIZED`, `WITNESSES_BOUND` |
| `witness add --allow-insecure-http`, `witness add --allow-offline` | `WITNESSES_BOUND` |
| `witness remove --accept-loss` | `WITNESSES_UNBOUND` |
| `owner rotate-key --emergency`, `owner rotate-key --reset-policy`, `owner commit-next-key --emergency`, `owner commit-next-key --reset-policy`, `owner recover`, `owner recover --emergency`, `owner recover --reset-policy` | `OWNER_KEYS_ROTATED` |
| `counterparty register --allow-key-rebind` | `COUNTERPARTY_REGISTERED` |
| `counterparty rotate --allow-key-rebind` | `COUNTERPARTY_RETIRED`, `COUNTERPARTY_REGISTERED` |
| `anchor --allow-remote`, `anchor --allow-public-log` | `ANCHOR_RECORDED` |
| `hook init --allow run-shell` (reserved in the format) | `AUTHORITY_GRANTED` |

For a directory-backed `witness add --allow-insecure-http` (see [Changing the only freshness witness](../WITNESS.md#changing-the-only-freshness-witness)), each additional owner runs the printed `irontrellis cosign` command with their key and independently obtained history. Review the destination, verifier key, credential-presence indicator, proposed policy, notices, comments and deadline. The signer stays attached while registration takes place and signs the binding and disposition rounds that require their key. With `--allow-offline`, both dispositions cover the same binding.

Updating an active endpoint checks the existing witness policy and verifier identity before sending the selected registration credential. When the target is the sole bound freshness witness, the CLI performs its ordinary opening lookup and collects approvals against the confirmed head. If registration succeeds and a later signer stops, retain the receipt and open intent IDs for reconciliation.

Bare `owner recover` is a path because it replaces the owner keys outside the normal rotation. A SAME_APPEND disposition covers 1 to 64 events. It covers only the events of the append it is written in: the owner API refuses a covered event that would be appended on its own before the record (`SEPARATE_APPEND`), so a path with several events (`counterparty rotate --allow-key-rebind`) writes them and the record in one append. Replay cannot see where one append ends, so this is the writer's guarantee, not a replay check. `owner rotate-key --emergency` and `owner commit-next-key --emergency` have one exception: when they only record a key change that an earlier run prepared, that change is written first, in its own append. The command line then records the override from the disposition log (LOG_IMPORT, `done`, no covered events).

When one command uses several overrides, every notice is shown, one comment is asked for (the prompt names the notice
ids), and one disposition is recorded per path id. On a history before set 2.3, a history-writing override offers the
owner-signed upgrade to 2.4; if the owner declines, the override is refused and nothing is written.

## The disposition log (`irontrellis-disposition-log/1`)

- **Where:** `<history>.dispositions.jsonl` beside the history; when that folder is not writable, the per-user log
  `~/.irontrellis/dispositions/<history id>.jsonl`. The history-free `export verify --allow-unauthenticated-start` uses `~/.irontrellis/dispositions.jsonl`. `IRONTRELLIS_HOME` moves `~/.irontrellis`, and
  `--disposition-log PATH` overrides all of these.
- **The log is chosen once:** at its first use, the log a history writes to is recorded in
  `<history>.dispositions-binding.json`, or per user when that folder is not writable. Later writes use that log, even
  if the folders' permissions change. If the log can't be written, the override is refused; it never switches logs on
  its own. `--disposition-log PATH` moves it on purpose, and the record keeps the earlier logs. If two logs already hold
  lines and none is recorded, a write is refused until you choose one with `--disposition-log`.
  - A command that creates its history (`init`, `migrate`) has no history id yet when it writes its intents. So before
    its first intent it records, durably, a PENDING record naming the log (beside the history), and finalizes it with
    the id once the history exists.
    - If the PENDING record can't be written, the override is refused and nothing is done.
    - If the history was written but the record can't be finalized, the command ends with a nonzero result
      (`DISPOSITION_LOG_BINDING_INCOMPLETE`), never a warning and success. The PENDING record stays and names the log;
      status, verify and doctor report it, and the next override on the history finalizes it.
    - A crash at any point leaves either no history, or a history with a PENDING or final record.
  - Every record is written like the log: a new file, fsync'd, renamed into place, and the folder fsync'd. A failure at
    any step is an error. The record moves to the per-user place only when the history's folder refuses the new file
    and there is no record yet; it never falls back silently after a failed write.
  - If the record can't be read, writes are refused. `--disposition-log PATH` then names the log: the CLI says so,
    copies the unreadable record aside (`.unreadable-<time>`) first, and then replaces it in one rename. So there is
    never a moment with no active record.
- **A moved or copied history:** the record names the log by its full path. After copying or moving a history, check its
  log path before an override. Set `--disposition-log <history>.dispositions.jsonl` explicitly for the new location. Some
  old default paths trigger `DISPOSITION_LOG_UNAVAILABLE`. A copy under another name, or one whose log was chosen by hand,
  is not noticed: without the option, its overrides go into the original's log.
- **Every log is reported:** `irontrellis status`, `verify` and `doctor` list every log that holds the history's
  dispositions: the recorded one, the one beside the history, the per-user one and any earlier one. Each gets its own
  count of dispositions not yet in the signed history. A record that can't be read is reported too: the log it names is
  unknown and not counted.
- **Lines:** one hash chain. The intent is written and fsync'd before the override takes effect; the outcome follows.
  Each line names the key that signed it or says `key: null` and why.
- **The notice:** each intent line carries the full text of the notice that was shown. Before the line is written, and
  again before it is imported, the text's sha256 must equal the line's `noticeSha256`. `irontrellis dispositions show`
  and `verify` resolve each recorded notice against this release's catalog. They print its text when it is FOUND; when
  it is UNKNOWN or HASH_MISMATCH, they say so prominently, and print the text the line carried. Any note about the
  local log lines (a conflict, a missing or unreadable log) is printed in text mode too, FOUND or not.
  - For a disposition in the signed history, the text comes from the local logs. It is matched by intent id, and shown
    only when the line is the one the record names (a LOG_IMPORT: the same line sha256; a SAME_APPEND: the same path,
    notice, comment and time) and the text's sha256 is the recorded one.
  - Anything else is said in plain words: no log holds the line, or a line with that id is not the one the record names.
- **The comment:** one line of 1 to 200 characters. Control characters and the Unicode Bidi_Control characters
  (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069) are refused, and the error names the character. Joiners
  are allowed. A comment that holds any other format character is displayed with it escaped (`\u{…}`); the recorded
  bytes never change.
- **Writing safely:** each append is announced by a durable `<log>.write-pending` marker, removed only after the line is
  fsync'd; while it is there, appends are refused until `irontrellis dispositions repair` has checked the log. Repair
  keeps a full backup until its record is durable and can be rerun after any interruption.
- **The limit:** a disposition only in the local log is only as safe as that file; someone who can write it can replace
  or cut it back unnoticed until its head is compared with one kept elsewhere. `irontrellis dispositions record` imports
  the open dispositions into the signed history, with the log's head. After an override recorded only in the log, and in
  `status`, `verify` and `doctor`, the CLI says "N dispositions are not yet in the signed history: irontrellis
  dispositions record".
- **LOG_IMPORT** is the owner's signed statement about the imported bytes (their hashes, positions and signature
  status), not proof of who did the earlier action or that it happened.
- **Each import names its history** (`originHistoryId`), and replay refuses one that names another
  history.
  - The importer refuses a line written for another history, so an intent can't be replayed into a second history.
  - A line that names no history id (written before its history existed: `init`, `migrate`) is imported only with
    `--include-unbound`. The owner confirms it belongs to this history, and the record says `historyBinding:
    "OWNER_CONFIRMED_UNBOUND"`; otherwise `"MATCHES"`.
- **A line's signature** is VERIFIED, UNSIGNED or UNKNOWN_KEY (a well-formed signature by a key the history doesn't
  know). A line that names a key but carries a malformed key or signature, or a signature without a key, is refused:
  removing a signature never downgrades a line silently. The key's role, its scheme and the signature's encoding for
  that scheme are checked before the key is looked up, so a malformed line is never UNKNOWN_KEY.
- **`dispositions record --dry-run`** shows each line's signature status, its history binding and the change of the log
  head. It prints a review token (`rt1-…`) and the exact command that records that list, naming the effective
  `--history` and `--disposition-log`.
  - The token is the sha256 of the history's id, the log's verified head and the computed list to import.
  - `record --reviewed-head <token>` refuses (`DISPOSITION_LOG_CHANGED`) if any of the three differ (another history,
    a changed log, a different list), both before the write and under the writer: run the dry run again.
  - Importing UNSIGNED or UNKNOWN_KEY lines needs `--accept-unsigned`, and intents that name no history need
    `--include-unbound`. Both need `--reviewed-head`, because they confirm lines you reviewed.
  - A single `record` also refuses if the log changes while it is being prepared.
- **The outcome:** `done` is only for success. A command that returns a nonzero exit (a relaxed verify that still
  fails) closes its intent as `failed`.
- **A migration's dispositions:** the plan keeps only each intent's id and the sha256 of its intent line, plus the log
  that holds it. A re-run rebuilds each disposition from the log, and refuses with `PLAN_MISMATCH` if a line's hash
  differs or the line is missing.
  - **One per override:** whether dispositions are needed is decided only by the overrides the run uses and the
    version set the migration **writes**: at a 2.3 or 2.4 target, every override needs exactly one, through the core API
    (`migrateHistory`) as through the CLI. A source on adapter edition E4–E6 (the adapter policy profiles of [history events](history-events.md) §6.1) migrates to 2.0 unless a set is named, so
    its overrides record none; dispositions given for a target below 2.3 are refused (`VERSION_SET`).
    - An intent line that names a history must name this migration's target.
    - "No dispositions" is said only by absence: an explicit empty list is refused, in the options and in a plan.
    - A plan that carries dispositions is always rebuilt from its log, checked for exact membership and verified
      against the owner's commitment.
    - A plan whose list was removed, emptied or changed is refused.
  - **The owner key's commitment:** the plan and the log are both unsigned files. So at plan time, the owner key signs
    a commitment (`irontrellis-migration-dispositions-commitment/1`, sign purpose `plan-commitment`) to the migration
    id, target, source head, owner key, overrides, each intent's id and line sha256, the log's path and the sha256 of
    its first line. A re-run verifies that signature against the key it runs with before it uses anything else. A plan
    and log replaced together, or a plan with dispositions and no valid commitment, are refused.
  - **What remains before the key exists:** the intents are written before the owner key signs. For that moment, the
    dispositions come from the running command's memory, and each must equal its line in the log; nothing is read
    back that this process did not just write. A line changed in that instant fails the check, except in fields the
    record does not carry (the notice text and the recorded arguments). The signed record holds only what the command
    had in memory: its own path, notice, comment, operator and time.

If a signer holds the owner key, the line that `irontrellis dispositions repair` writes is not signed and says so.

## Older readers

The public 1.0.0-rc.2.3 core refuses a 2.3 history at its genesis: `EVENT_DATA_INVALID ($.data.writtenBy: is not a
declared field)` for a genesis as this release writes it, and `UNSUPPORTED_VERSION
($.data.versions.queryEnvelopeVersion: irontrellis-query-envelope/2)` for one without `writtenBy`.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
