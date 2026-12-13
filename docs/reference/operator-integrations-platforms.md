# Gateway, hook, witness and Windows command contracts

This page is the exact reference for four parts of operating a history: the gateway's operator command (`irontrellis-mcp-ops`), the coding-agent hook's files and session commands, the witness commands and their outcomes, and the rules that differ on Windows. It is for an operator who knows the procedure from the [operator guide](../OPERATOR.md), which also explains the trust boundaries, and needs a flag, a file name or a code. Values in angle brackets are placeholders for your own deployment. The commands and services were not run again for this page.

**Formats.** This release writes control events only to format-2 histories. It reads legacy and format-1 histories but refuses to write to them (`FORMAT_READ_ONLY`). Where a page shows how histories were once created or migrated from legacy to format 1, that is the earlier way, not how to set up a history today: use `irontrellis init` and `irontrellis migrate` ([MIGRATION](../MIGRATION.md)).

## Gateway operations

| `irontrellis-mcp-ops` subcommand | Contract |
|---|---|
| `inspect --config <gateway.json>` | Counts, capacity, head, pin status, lease and warnings; no identities or arguments |
| `revoke --config <gateway.json> --authority <id>` | Idempotent signed `AUTHORITY_REVOKED`; pending work returns `DENIED` on the next call, already-run work returns `RECONCILIATION_ONLY` with its retained reply |
| `snapshot --config <gateway.json> --directory <dir>` | Writers must be stopped; new directory under a 0700 parent; history, `.head`, available `.anchors`/`.witness.json`, records and `gateway.json`; excludes owner/session key files |
| `verify --directory <dir>` | Checks snapshot checksums and replays history against its copied pin |
| `recover-dead-host --config <gateway.json>` | Removes the host lease of a provably dead local process; with `--confirm-all-stopped`, also an empty lease file, once everything that uses the storage directory has stopped |

A snapshot's copy of `<history>.witness.json` has every registration `token` removed; `gateway.json` is copied as it is, and key files are never copied. Retained job results after crashes are `RECONCILIATION_ONLY` or `OUTCOME_UNKNOWN`; they do not authorize resending work under a new business key. The gateway package's own [OPERATIONS](../../packages/mcp-gateway/docs/OPERATIONS.md) and [RECOVERY](../../packages/mcp-gateway/docs/RECOVERY.md) pages give its full operations and recovery contracts.

## Hook files and session commands

`irontrellis-hook init` creates `~/.irontrellis/projects/<first 16 hex of sha256(project path)>/` with mode 0700 and prints that path. `IRONTRELLIS_HOME` moves the home root. `--history <path>` moves the history-prefixed files.

| File | Fields / role |
|---|---|
| `history.jsonl`, `.head`, `.writer-lock`, `.anchors` | History and side files |
| `history.jsonl.owner-key.json` | Owner key, mode 0600 |
| `history.jsonl.sessions/<sha256(host session id)>.json` | Session key, 0600; private key removed at end/release |
| `history.jsonl.handovers/<sha256(host session id)>.json` | Handover record, 0600 |
| Project `irontrellis-hook.json` | Absolute history path |
| In-project state `.gitignore` | `*`, generated when init places state in the project |

Handover output is rewritten after each turn (`final: false`) and at session end (`final: true`). It contains open duties/assignees/deadlines, live grants, sessions, tenures and SURVIVES; grants do not follow a successor and the file grants no authority.

Sessions of one agent are serialized while an earlier key is held. `irontrellis-hook session list` reports live/stale/released keys. `irontrellis-hook session release <host-session-id>` or `--all` removes private keys; the next admission advances the epoch and fences the prior session.

## Witness commands and policy

```sh
irontrellis witness add https://witness.example.com --verifier-key '<selected verifier key>' --token <token> [--mode sync] [--quorum <n>] [--require-on-open] [--max-unwitnessed <n>]
irontrellis witness status
irontrellis witness sync
```

`add` checks the selected verifier key, registration, prefix and availability of signatures for needed key events before writing. Refusals are `WITNESS_REJECTED`, `KEY_UNAVAILABLE`, `ROLLBACK_DETECTED` or `WITNESS_UNAVAILABLE`; `--allow-offline` binds an unreachable witness and registers later. `init --witness <url> --verifier-key <key> [--token <token>]` binds at creation. HTTPS is required, except for a loopback address or with an explicit `--allow-insecure-http`. Whether an answer is the witness's latest is checked with signatures bound to a fresh nonce.

`IRONTRELLIS_WITNESS_POLICY=<absolute path>` selects a minimum policy, e.g. `{ "witnesses": [{ "url": "…", "verifierKey": "…" }], "requireOnOpen": true }`. Each witness may also carry a token. Every open merges the minimum by adding witnesses/raising requirements; an unusable file is `WITNESS_UNREADABLE`, reason `WITNESS_POLICY_UNREADABLE`.

POSIX requires an operator/root-owned 0600 or 0644 file in a directory the agent cannot write; Windows uses administrator-controlled ACLs.

`async` is the default mode. `sync` submits before returning, after the local append; an unreachable witness does not fail the write and its statement stays queued, while rollback or split-view evidence throws. Inspect the returned state rather than infer every event is witnessed on return. See [WITNESS §5](../WITNESS.md#5-connect-a-history-and-choose-policy). `maxUnwitnessedEvents` defaults to 1000.

`verify --no-remote` skips consultation; `--allow-unreachable-witness` accepts an outage as a note. `witness sync` needs an owner key. Side-file writes use `<history>.witness.json.lock`; malformed side state is `WITNESS_STATE_UNREADABLE`. `<history>.rotation.pending.json` stores a sealed prepared rotation and blocks writes with `ROTATION_PENDING`. `<history>.key-event-<position>.bundle.json` holds signed data, never a private key. Retired key archives can be needed even for a witness added later.

## Rotation outcomes and offline delivery

| Outcome / command | Meaning |
|---|---|
| `ROTATION_NEEDS_WITNESSES` | Preflight failed before preparation |
| `ROTATION_ABORTED` | No witness accepted, every refusal definite; no local event appended |
| `ROTATION_OUTCOME_UNKNOWN` / `ROTATION_PENDING` | Prepared record retained; an owner command asks witnesses before deciding whether to append/discard it |
| `ROTATION INCOMPLETE` / `REMOTE_WITNESS_ROTATION_INCOMPLETE` | Local rotation recorded, some bound witness still lacks it |
| `owner rotate-key --emergency --next-key <file> --reason "key compromise"` | Local-first rotation; queues missing delivery. A committed-key rotation can supersede the retired key's later witness heads; without that commitment conflict may require a successor |
| `irontrellis owner export-key-events [--since <position>]` | One bundle per rotation, including commitment-only rotations; each rotation already writes its own bundle |
| `irontrellis-witness import-key-events --data <dir> <bundle>… [--json]` | Offline import, oldest first, server stopped; takes server lock |
| `POST /v1/admin/key-events` with admin bearer token and JSON bundle | Running-server import; same checks as network delivery |
| `irontrellis witness remove <old-url>` | Owner-signed unbinding; older copies still name that witness |

`MAX_UNWITNESSED` pauses writes, not reads. `REGISTRATION_REFUSED` is sticky until corrected policy; `REGISTRATION_DENIED` means a witness denied a registration it signed. `WITNESS_SPLIT_VIEW` reports inconsistent logs. `WITNESS_AHEAD`/`WITNESS_FORK` and equivocation warnings require investigation. `REMOTE_WITNESS_SUPERSEDED` warns that a pre-rotated rotation overrode old-key heads; `NO_NEXT_KEY_COMMITMENT` identifies an uncommitted epoch. Offline import reports `IMPORTED`, `ALREADY RECORDED` or `REFUSED` with the per-file code; forged or altered signatures are refused. A bundle includes the rotation-head statement and, when supersede may be needed, a `chain` from the last head known at that witness. Exact bundle validation is in [WITNESS](../WITNESS.md).

```sh
curl -X POST -H "Authorization: Bearer <admin token>" -H "content-type: application/json" --data-binary @<bundle> https://witness.example.com/v1/admin/key-events
```

## Windows-specific contracts

- POSIX key/config/policy mode checks do not apply. Set inherited ACLs before key creation, e.g. `icacls … /inheritance:r /grant:r "<account>:(OI)(CI)F"`; policy writes are administrator-only and reads available to the agent.
- `IRONTRELLIS_WITNESS_POLICY` must be drive-qualified or UNC. Gateway upstreams name an executable such as `node.exe`, not `.cmd`/`.bat`.
- Witness shutdown handles Ctrl+C, Ctrl+Break and console close. Forced termination relies on fsync before acknowledgement plus torn-tail/stale-lock recovery. There is no SIGHUP; admin-token reload defaults to 5 seconds (`serve --reload-interval`).
- Replacement retries Windows sharing violations for up to 3 seconds; a failed pin replacement is `WRITE_UNCONFIRMED`.
- **Key rotations.** Windows does not let a program replace a file another program has open, so a key rotation with signed dispositions is published by `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` (`-NoProfile -NonInteractive -NoLogo -Command` and one constant text), started without a shell from `System32` with only `SystemRoot`, `PSModulePath`, a private `TEMP`/`TMP` and the files' identities. It runs with the user's own rights and makes Windows' one-step replace; a check that it can work (PowerShell in full language mode, a local NTFS disk, the right to replace, no access list of the file's own) runs before any witness is asked. A file in use is retried for up to 10 seconds. Every refusal is `READ_UNAVAILABLE` `[ROTATION_PUBLICATION_BLOCKED]` with a token and a stage ([REFUSALS](REFUSALS.md)). An antivirus exclusion should cover the history's folder. A reader that does not share deletion, such as the Python reader's `open()`, blocks a rotation while it has the file open. Windows writes a Warning-level script-block event (4104) for each helper run, and security software may flag it ([known issue 119](../records/KNOWN-ISSUES-r3.md)).
- **The approval.** Before the first such rotation an administrator runs, in a terminal opened as administrator, `irontrellis windows approve-helper --history <file>` (`--once` for one rotation; `--account <name>` or `--any-account` for a service account). That step writes only the approval under `HKLM\SOFTWARE\IronTrellis\WindowsHelper\Approvals` and, when neither exists, creates `%ProgramData%\IronTrellis\operator-records`; it runs with the approving account's environment. The approval is tied to the helper text: a release that changes the helper asks again. `irontrellis windows revoke-helper` writes a dated tombstone, which takes effect at the next rotation and never stops one already under way; `irontrellis windows helper-status` and `irontrellis doctor` show the state, and doctor names the audit setting that makes Windows log an administrator's approval (Advanced Audit Policy > Detailed Tracking > Audit Process Creation (Success)). The approval is a record that an administrator knew about and allowed the helper, not a security control: the helper runs with the user's own rights and does only what that user could do. Without an approval a rotation is refused, naming the command, before any witness is asked. IronTrellis's own approval prompt is off in this release.
- **Operator records.** Approvals, refusals and their use are also recorded, one file per Windows account, in `%ProgramData%\IronTrellis\operator-records`: every account can read every file and no account can change another's. The records are advisory and not tamper-evident, are kept per machine, and are not part of a history or its backups.
- A CRLF-converted history still verifies; a byte-order mark is refused. A witness `log.jsonl` with CRLF is refused until restored to LF.

Count these Windows rules as CI-tested only after the Windows CI job's first passing run ([PLATFORMS](../PLATFORMS.md)). They have not been tried in production.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
