# Custody diagnostics and failure reference

This page is the exact reference for `irontrellis doctor`, the read-only check of where your owner keys live and what the agent's OS user can reach, and for the errors a signer can return when IronTrellis asks it to sign. Read it when doctor reports a finding or a signer fails. The custody choices themselves are explained in [CUSTODY.md](../CUSTODY.md).

> **Where this page comes from.** The exact details below (fields, bytes, codes, limits and the order of checks) were moved here from an earlier edition of [CUSTODY.md](../CUSTODY.md) (that file's SHA-256: `cd491c6547c2a2de0a0153060cc77539eb80aedd95d028b5d9f287f1632e66ab`). Moving them was not a new audit of the engine or a deployment test, and it does not extend them to other editions.

Section numbers (§) follow [CUSTODY.md](../CUSTODY.md), which keeps the how-to guidance. Format-2 owner-policy rules are in the [owner-policy reference](owner-policy.md).

## 11. `irontrellis doctor`

```sh
irontrellis doctor h.jsonl
sudo -u agent -H irontrellis doctor h.jsonl --as-agent
irontrellis doctor h.jsonl --json
```

The first runs as the owner: where each key lives, whether its signer is reachable, what is weak. The second runs as the agent's OS user: what it can read or use becomes a FAIL. The third prints `{ history, user, asAgent, platform, findings: [{ level, area, code, message, fix }], summary, ok }`.

The doctor checks the history without signing or writing to it. It leaves the witness cache unchanged and does not ask a person to approve a signature. On Windows, the rotation check can create a temporary directory. It tries to remove that directory when the check finishes.

- It reads key files and references **only through the loaders' checks** (no symbolic link, 0600, a reference owned by the user running doctor). A signer named by a file the loaders would refuse is never contacted, and no token or CA file it names is read (`REFERENCE_REFUSED`, FAIL).
- For an ssh-agent it only **lists** identities; for Vault it only **reads** the key (`GET <mount>/keys/<key>`); a command signer is never started (`SIGNER_NOT_CHECKED`: `signer test` runs it once, deliberately).
- A bound witness gets two read-only requests, one after the other: who it is, and the newest head it holds. Each may take 5 seconds, so one slow witness can take 10.

Use `--offline` to avoid contacting signer sockets, Vault or witnesses. Select the project configuration with `--hook-config <file>`. Otherwise the doctor uses `IRONTRELLIS_HOOK_CONFIG` or looks for `irontrellis-hook.json` up the directory tree. On macOS and Linux, the account checks also consider the nearest project file, even if you selected another file.

### Doctor exit status

Text and `--json` use the same exit status. For a completed audit, check `ok` in the JSON report. A count of zero in `summary.fail` alone can miss a fail-open warning.

| Exit | Meaning |
| --- | --- |
| 0 | The audit ran with a history and found no FAIL and no `HOOKS_FAIL_OPEN` warning. |
| 1 | A check failed, or an audit with a history found `HOOKS_FAIL_OPEN`. Other warnings alone leave the exit status at 0. |
| 2 | The command has a usage error, such as naming the history twice. |
| 3 | The doctor checked the local installation and reported `HISTORY_REQUIRED` as its only FAIL. Warnings, including `HOOKS_FAIL_OPEN`, leave this status at 3. |

Supply the history as an argument, with `--history` or through `IRONTRELLIS_HISTORY`. If you omit it, the doctor takes the history that the project's `irontrellis-hook.json` names, but only if this account's init receipt matches that file; the report then has the file in `historyFrom`. Otherwise it reports `history: null` and marks the audit `SKIPPED`. A second FAIL in the local checks gives exit 1. Run `irontrellis doctor <history>` for the full audit.

### Findings

The level `NOT_CHECKED` (`NOT CHECKED` in the text report) marks something doctor never looks at on this system. `summary` counts it neither as OK nor as WARN, and it does not change the exit status.

| area | findings (level) | what it checks |
|---|---|---|
| platform | `PLATFORM_POSIX` (OK), `PLATFORM_WIN32_MODES_OFF` (WARN), `RUNNING_AS_ROOT` (WARN) | mode checks on or off; root sees everything |
| history | `HISTORY_NOT_FOUND`, `HISTORY_UNREADABLE`, `HISTORY_VERIFY_FAILED`, `HISTORY_TIME_AHEAD`, `HISTORY_NEAR_FILE_LIMIT`, `HISTORY_NEAR_RECORD_LIMIT` (FAIL); `HISTORY_SUCCESSOR_ADVISED` (WARN); `HISTORY_SIZE`, `HISTORY_VERIFIES` (OK) | opens and verifies locally; size against the successor guideline (about 500,000 events, 500 MiB or half of the state records; 32 MiB for a legacy history) and 90% of each hard limit; a lower state-record limit that the owner declared counts instead of the fixed one |
| custody | per key, as `owner status`: `OWNER_KEY_REFERENCE`, `NEXT_KEY_REFERENCE`, `NEXT_KEY_OFF_HOST`, `RETIRED_KEY_REFERENCE`, `OWNER_KEY_ELSEWHERE` (OK); `OWNER_KEY_FILE_ON_HOST`, `NO_NEXT_KEY_COMMITMENT`, `NEXT_KEY_ON_HOST`, `NEXT_KEY_SAME_SIGNER`, `RETIRED_KEY_FILE`, `KEY_FILE_UNREADABLE`, `NEXT_KEY_STALE` / `_RETIRED` / `_UNCOMMITTED` / `_UNREADABLE`, `RETIRED_KEY_UNREADABLE`, `KEY_FILE_PENDING`, `NEXT_KEY_SECOND_VOTE` (WARN) | who holds the current, next and retired keys; pre-rotation. `NEXT_KEY_OFF_HOST` means that the program found only the commitment to the public half beside the history; it can't know where the private half is |
| access | `KEY_MATERIAL_READABLE` (WARN; FAIL with `--as-agent`), `KEY_FILE_MODE`, `REFERENCE_REFUSED` (FAIL); `KEY_FILES_NOT_READABLE` (OK with `--as-agent`, FAIL for the owner), `NO_KEY_MATERIAL_ON_HOST` (OK); `SECRET_FILE_MODE` (WARN); `HISTORY_DIR_LOOSE` (WARN, owner run); `HISTORY_DIR_WRITABLE`, `SIDE_FILE_WRITABLE` (FAIL) / `HISTORY_NOT_WRITABLE` (OK) with `--as-agent` | can **this OS user** read owner key material or change the history's files? (every key file, pending file and retired archive, through the loaders). `NO_KEY_MATERIAL_ON_HOST` speaks only of the files beside the history; other places aren't searched |
| signer | `SIGNER_REACHABLE`, `SIGNER_NOT_REACHABLE` (OK); `SIGNER_NOT_CHECKED` (`NOT_CHECKED` for a command signer, WARN with `--offline`); `SIGNER_UNREACHABLE`, `SIGNER_KEY_NOT_LISTED`, `VAULT_TOKEN_FILE_LOOSE`, `VAULT_CA_FILE_MISSING` (WARN); with `--as-agent`: `SIGNER_USABLE_BY_THIS_USER` (FAIL for an ssh-agent or Vault, WARN for a command, which may still need a credential or a person), `VAULT_TOKEN_READABLE`, `VAULT_CA_FILE_WRITABLE` (FAIL), `SIGNER_NOT_PROVEN_UNUSABLE` (WARN: Vault refused the key read, the token may still sign), `SIGNER_NOT_EVALUATED` (WARN: the reference is unreadable as this user); `SIGNER_KEY_UNAVAILABLE` (FAIL: Vault answers that the key, version or public key is not there) | can this OS user **reach the signer** of the current and the next key, and does it hold the key? |
| command signer | `SIGNER_PROGRAM_MISSING` (WARN for the owner, OK with `--as-agent`) | The program was missing for the user running the check. An OK result here says nothing about whether the owner can run it. |
| witness | `WITNESS_POLICY_NOT_SET`, `WITNESS_POLICY`, `WITNESS_REACHABLE`, `WITNESS_BOUND` (OK; `WITNESS_POLICY` is WARN when no witness can meet what the file asks for); `WITNESS_NOT_CHECKED` (`--offline`; NOT_CHECKED when no witness is bound and other settings supply some), `NO_WITNESS`, `WITNESS_POLICY_RELATIVE`, `WITNESS_POLICY_NOT_CHECKED` (Windows), `WITNESS_UNREACHABLE`, `WITNESS_INSECURE_HTTP`, `WITNESS_UNREGISTERED`, `UNWITNESSED_EVENTS`, `WITNESS_HEAD_NOT_COMPARED`, `WITNESS_HOLDS_LOWER_HEAD`, `ROTATION_PENDING`, `ROTATION_INCOMPLETE` (WARN); `WITNESS_POLICY_MISSING`, `WITNESS_KEY_MISMATCH`, `WITNESS_HOLDS_ANOTHER_HEAD`, `WITNESS_LOST_HISTORY`, `WITNESS_ALARM`, `WITNESS_REJECTED` (FAIL); `WITNESS_POLICY_WRITABLE` (WARN, or FAIL when the agent's user can write it) | bound witnesses readable (`WITNESS_REACHABLE`: the doctor sends no statement, so it cannot say whether new ones are taken), https, registered, rotations recorded; the head each reachable witness holds is in the file (a restored older copy fails; on a difference the file is read once more, so a write in progress is no alarm; the head of a prepared key rotation that the file does not hold yet is no failure, `ROTATION_PENDING` speaks for it); the out-of-band policy file (`IRONTRELLIS_WITNESS_POLICY`): present, absolute, not writable by others (on Windows the last is not checked, and doctor says so) |
| environment (`--as-agent`) | `VAULT_TOKEN_IN_ENVIRONMENT`, `VAULT_TOKEN_FILE_READABLE`, `SSH_AGENT_HOLDS_OWNER_KEY` (FAIL); `SSH_AUTH_SOCK_NOT_CHECKED` (WARN: `--offline`, or its keys could not be listed), `VAULT_TOKEN_FILE_NOT_CHECKED` (WARN); `SSH_AGENT_NO_OWNER_KEY`, `NO_SIGNER_CREDENTIALS` (OK) | signer credentials the agent's user's environment offers, whatever the references say |
| hook startup | `HOOKS_SHELL_PRINTF_UNAVAILABLE` (FAIL), `HOOKS_DEVELOPMENT_TREE`, `HOOKS_LAYOUT_UNVERIFIED`, `HOOKS_WINDOWS_PATH_UNVERIFIED` (WARN) | system shell support, local test files and Windows entries that use PATH |
| hook loading | `HOOKS_LOAD_OK` (OK), `HOOKS_LOAD_UNVERIFIED` (WARN), `HOOKS_LOAD_FAILED` (FAIL) | Whether the CLI could load the adjacent Hooks package. A different configured path remains unverified. |
| hook launchers | `HOOKS_REINSTALL_NEEDED`, `HOOKS_LAUNCHER_UNSUPPORTED` (FAIL), `HOOKS_ENTRY_UNRECOGNIZED`, `HOOKS_ENTRY_TIMEOUT` (WARN) | Older wrappers, unsupported launchers or events, unrecognized entries and timeout differences. `HOOKS_ENTRY_TIMEOUT` checks project entries for Codex and Cursor, including user entries on macOS and Linux. |
| account approvals | `HOOKS_ACCOUNT_SUMMARY` (OK), `HOOKS_ACCOUNT_MISSING` (WARN), `HOOKS_ACCOUNT_UNVERIFIED` (WARN or FAIL), `HOOKS_ENTRY_OVERLAP` (FAIL) | On macOS and Linux, a missing record gives a warning even if the doctor finds no adjacent Hooks package. An empty record gives this warning only when the doctor finds the package. If the record exists but fails verification, the doctor reports a failure. A separate warning can mean the launcher or recorded host settings could not be verified. Check host activation separately. |
| error policy | `HOOKS_FAIL_OPEN`, `HOOKS_PROJECT_FAIL_OPEN_DIFFERS` (WARN) | Each recorded fail-open entry gets its own warning. Only `HOOKS_FAIL_OPEN` affects [exit status](#doctor-exit-status) by itself. |
| project boundaries | `HOOKS_SIBLING_UNAPPROVED`, `HOOKS_BOUNDARY_UNVERIFIED` (FAIL), `HOOKS_POLICY_RECORDED` (OK) | Review the named file and its origin. A project policy from a checkout needs approval on this account. A matching policy alone cannot confirm host activation. |
| host coverage | `HOOKS_HOST_NO_ENTRY`, `HOOKS_USER_POLICY_UNVERIFIED` (WARN) | A detected host has no applicable installation record, or a selected user policy could not be verified. Detection uses settings and executable paths. It cannot confirm activation. |
| blocked calls | `HOOKS_PROJECT_BLOCKS_HOST`, `HOOKS_PROJECT_POLICY_MISSING`, `HOOKS_USER_POLICY_INSIDE` (FAIL) | For the named host, a nearer project file lacks approval, a recorded project policy is missing, or a user policy is inside the working directory. IronTrellis refuses tool calls routed to it there. |
| project approval | `HOOKS_INIT_RECEIPT_MATCH` (OK), `HOOKS_PROJECT_ORIGIN_UNVERIFIED`, `HOOKS_ACCOUNT_COMPARISON_UNVERIFIED`, `HOOKS_CONFIG_UNBOUND` (WARN), `HOOKS_CONFIG_STALE`, `HOOKS_CONNECTOR_KEY_MISSING` (WARN or FAIL) | Whether the doctor can verify the preparation receipt, compare policies and match the selected configuration to a project approval. A recorded approval that no longer matches is a failure, because the hook refuses the calls that depend on it. A receipt alone grants no approval. If the connector key beside a verified history is missing, the hook can still refuse a call, but it can't sign that connector refusal. |
| plugin | `HOOKS_PLUGIN_UNVERIFIED`, `HOOKS_PLUGIN_PIN_UNVERIFIED`, `HOOKS_PLUGIN_MARKETPLACE`, `HOOKS_PLUGIN_DISABLED`, `HOOKS_PLUGIN_NOT_ENABLED`, `HOOKS_PLUGIN_CACHED_DISABLE` (WARN) | The recorded pin, local settings and cached policy. These checks cannot confirm the host’s effective settings. |
| installation in progress | `HOOKS_INSTALL_BUSY`, `HOOKS_INSTALL_LOCK_STALE`, `HOOKS_INSTALL_LOCK_UNKNOWN` (WARN) | Whether the doctor can identify a running or interrupted installer. |
| project settings | `HOOKS_PROJECT_ENV`, `HOOKS_PROJECT_ENV_UNVERIFIED` (WARN) | With a history, or in a local check on macOS and Linux, the doctor uses the selected hook configuration’s directory (or the working directory if none is selected) to check `.claude/settings.json`, `.claude/settings.local.json`, `.cursor/hooks.json` and `.codex/hooks.json`. A file cannot establish which settings reach the hook. |
| host settings | `HOOKS_SETTINGS_PRESENT`, `HOOKS_INSTALLED` (OK), `HOOKS_NOT_INSTALLED`, `HOOKS_INSTALLED_TWICE`, `HOOKS_DISABLED`, `HOOKS_SWITCH_UNKNOWN` (WARN) | Host entries, overlapping Claude Code installation methods and the Codex hooks switch for project installations and direct user installations on macOS and Linux. On Windows, the Claude Code plugin is unsupported. If enabled without a complete direct hook, it gives `HOOKS_NOT_INSTALLED`. With all four direct entries, it gives `HOOKS_INSTALLED_TWICE`. Disable the plugin and verify the direct hook in Claude Code. Settings alone cannot confirm activation. On macOS and Linux, `HOOKS_NOT_INSTALLED` also warns when the recorded settings lack a matching direct hook or client. |
| Codex requirements | `CODEX_HOOKS_PINNED` (OK), `CODEX_HOOKS_PINNED_OFF`, `CODEX_HOOKS_NOT_PINNED` (WARN) | Whether the requirements file pins the hooks switch on or off. |
| earlier clients | `HOOK_GUARD_ABSENT`, `HOOK_GUARD_VERSION_UNVERIFIED` (WARN) | Presence of the socket and limits on checking the resident guard version. |
| hook policy | `HOOKS_NOT_FOUND`, `HOOKS_CONFIG_INVALID`, `HOOKS_OTHER_HISTORY`, `HOOKS_POLICY_SHELL_UNMAPPED`, `HOOKS_ASK_FALLBACK_ALLOW`, `HOOKS_LIMIT_NOT_COUNTED`, `VAULT_TOKEN_IN_ENVIRONMENT` (WARN) | Configuration lookup, history selection, shell coverage, prompt fallback, limits and budgets that count no hook call, and credentials in the environment. |
| protected paths | `HOOKS_PROTECT_COVERS` (OK), `HOOKS_PROTECT_GAP`, `HOOKS_PROTECT_INCOMPLETE` (WARN) | Whether the protect list covers the key files and signer paths the doctor could identify. |

**Direct user installations on macOS and Linux.** Run doctor from the project. When you select an external user policy with `--hook-config`, doctor checks the working project's settings and environment files. A recorded user policy does not need project hooks beside it. Doctor checks the Codex hooks switch even without a project policy. A switch pinned by an administrator takes precedence over the project and user settings. If the recorded settings path differs, run doctor again with the installed `CODEX_HOME`. Confirm activation in Codex’s `/hooks`.

**What the doctor cannot see of an installed hook.** The ssh-agent findings name the socket that was looked at: the one in the key reference, or `SSH_AUTH_SOCK` where the doctor runs. An installed hook can use another one, recorded at its installation. After a restart that gives the disk with your home folder another device number, the hook can still accept its installation. The doctor compares the recorded number exactly and can report that the project or its approval could not be verified. The hook’s own answer to a tool call decides.

The history and the selected project configuration have separate checks. `LEGACY_HOOK_IDS` counts distinct names in the history that use a reserved prefix. Core can read those records. If a configuration uses `grant-sha256:` or `tenure-sha256:` in an identity, `HOOKS_CONFIG_INVALID` explains why Hooks refuses it. Check the owner, controller, agent, role and connector agent. The prefix warnings show counts without listing the names.

A warning about recorded host settings identifies the entry by its position in the current account record, starting at 1. The doctor checks direct entries across projects. Match the host, route and scope before you act. The last step tells you where to look.

| Verification stopped while | What to check |
| --- | --- |
| Checking the recorded settings path | Compare the recorded location with the directory selected at installation. |
| Checking the project directory | Check that the original project still exists at the recorded path. |
| Locating the settings file | Check access to the settings directory. |
| Reading the settings file | Check the file’s location, permissions, size and UTF-8 encoding. |
| Comparing the handlers | Check the JSON structure and the handlers for that host and scope against the installation preview. |

Check the `fix` field for suggested action. It can be `null`. Why to run doctor twice, as the owner and as the agent's user, is explained in [CUSTODY.md §8](../CUSTODY.md#8-separate-os-users). What doctor cannot see: whether an ssh-agent or a command asks a person for each use, what a Vault token's policy allows beyond reading the key, the IAM behind a KMS command, and anything about another host. Run it as the agent's user to see the agent's side.

### History format and custody paths

| Area | Code | Level | How to read it |
| --- | --- | --- | --- |
| `custody` | `FORMAT_1_READ_ONLY` | WARN | This release can read a format-1 history. New writes require migration. |
| `custody` | `LEGACY_FORMAT` | WARN | This is a read-only legacy history without an owner key. |
| `history` | `RECOVERY_UPGRADE_NEEDED` | WARN | This format-2 history needs an upgrade before it can support key recovery. Review the upgrade while the owner keys are still available. |
| `hooks` | `CUSTODY_PATH_WRITABLE` | WARN | On macOS or Linux, the doctor found a custody path that another account could change or create. Read the reason for the named path. |
| `hooks` | `CUSTODY_PATH_UNCERTAIN` | WARN | The doctor could not determine whether another account could change the named path. |

### Disposition logs

For a format-2 history, look in `history` for these findings. Match each result to its log path. An import result applies only to the named log.

| Code | Level | How to read it |
| --- | --- | --- |
| `DISPOSITION_LOGS_SEVERAL` | WARN | More than one log holds dispositions for this history. Check each log. |
| `DISPOSITION_LOG_BINDING_PENDING` | WARN | The record names a log but the association with the history ID is incomplete. |
| `DISPOSITION_LOG_BINDING_UNREADABLE` | WARN | The doctor could not read the record that names the log. The count excludes the log named by that record. |
| `DISPOSITION_LOG_UNREADABLE` | WARN | The doctor found the log but could not read it. |
| `DISPOSITION_LOG_DAMAGED` | WARN | The last line in the log is damaged. |
| `DISPOSITIONS_NOT_IMPORTED` | WARN | Some dispositions in this log are still missing from the signed history. |
| `DISPOSITIONS_IMPORTED` | OK | The signed history includes every disposition in this log. |
| `DISPOSITION_LOCK_UNREADABLE` | WARN | The doctor could not read the lock or identify its holder. |
| `DISPOSITION_LOCK_HELD` | WARN | The record names a running local process or a process on another host. Check the host named in the message. |
| `DISPOSITION_LOCK_LEFT` | WARN | The recorded local process has ended. Read the guidance for the named file. |

### Windows key rotation

With a history on Windows, the doctor reports the following findings in `windows key rotation`. Check approval and the result of the helper check separately. The four operator record messages below also appear in this area.

| Code | Level | How to read it |
| --- | --- | --- |
| `WINDOWS_ROTATION_UNSUPPORTED` | FAIL | The platform does not meet the requirements for rotation. |
| `WINDOWS_HELPER_PROMPT_PATH` | OK | Says whether IronTrellis can show its own approval prompt. |
| `WINDOWS_HELPER_PROMPT_DECLINED` | WARN | The record shows a declined approval prompt. |
| `WINDOWS_HELPER_REFUSED` | WARN | The record shows a refusal of the helper. |
| `WINDOWS_AUDIT` | OK | Reports the audit setting. |
| `WINDOWS_HELPER_APPROVAL_UNREADABLE` | FAIL | The doctor could not verify the stored administrator approval. |
| `WINDOWS_HELPER_NOT_APPROVED` | WARN | There is no applicable administrator approval for this account and history. |
| `WINDOWS_HELPER_APPROVED` | OK | The doctor found an applicable approval. Check `WINDOWS_ROTATION_CHECK` for the outcome of the check itself. |
| `WINDOWS_ROTATION_CHECK` | OK or FAIL | OK means the helper check passed for this history. For FAIL, read the reason and next step. |
| `OPERATOR_RECORD_FILE_BLOCKED` | WARN | This account cannot write its operator records. |
| `OPERATOR_RECORDS_FOLDER` | WARN | The message names the account that created the folder and can change the records. |
| `OPERATOR_RECORDS_FOLDER_MISSING` | WARN | The operator records folder does not exist yet. |
| `OPERATOR_RECORDS_UNLISTED` | WARN | This account cannot list the folder to show refusals recorded there. |

### Operator records and pending refusals

Run `irontrellis doctor <history>` for these findings. The local Hooks check without a history skips them. The doctor checks operator records once it finds the history file. It needs to open the history and read its state to compare a briefing position or report pending refusals.

A missing line in a briefing and a missing record in the signed history are separate questions. In the JSON report, check the finding’s `area` first.

#### Operator briefings

Findings in `operator briefings` describe this account’s local records and what it can see in a briefing.

| Code | Level | How to read it |
| --- | --- | --- |
| `OPERATOR_RECORDS` | OK | Shows the per-account folder and its size, or where the first record will go. |
| `OPERATOR_RECORDS_NOT_YOURS` | FAIL | Another account owns the folder. Check which account is running the command. |
| `OPERATOR_RECORDS_NOT_PRIVATE` | WARN | Other accounts can read or change the folder. The command skips recording there. |
| `OPERATOR_RECORDS_LARGE` | WARN | The per-account and shared records together exceed 64 MiB. This release keeps old records. |
| `OPERATOR_CACHE_NOT_WRITABLE` | WARN | The briefing uses the record file because it cannot keep the cache in this folder. |
| `OPERATOR_CACHE_UNREADABLE` | WARN | IronTrellis cannot load `operator-state.json`. Operator records cannot save refusals or count missed entries. The hook can still record refusals in the signed history. Check access, size, JSON and format version. |
| `OPERATOR_CACHE_NOT_PRIVATE` | WARN | Refusals are neither recorded nor counted while this lasts. If the file is a symbolic link, skip `chmod 600`: move the link away and leave its target alone. |
| `OPERATOR_SHARED_STORE` | OK or WARN | Read the message. OK can mean there is no shared store or that the store passed its checks. WARN means a check found a problem. |
| `REFUSALS_NOT_RECORDED` | WARN | The count includes refusals or briefing lines that the operator store could not record. Check the cause and start time in the message. |
| `REFUSALS_OTHER_ACCOUNT` | WARN | Another account owns the hook configuration and there is no usable shared store. Your briefings can miss that account’s refusals. |
| `SIGN_IN_SESSION` | OK | Shows how this command distinguishes sign-in sessions. |
| `BRIEFING_UNDER_SUDO` | WARN | A command running under sudo skips the automatic briefing. |
| `BRIEFING_REPORT` | OK | Gives the path and time of the latest report for this history from a command run without a terminal. |
| `BRIEFING_CURSOR` | OK | Shows when this account last marked a briefing as seen for this path, or says it has never done so. |
| `BRIEFING_CURSOR_MATCHES` | OK | The history still agrees through the position marked as seen. |
| `BRIEFING_CURSOR_MISMATCH` | WARN | The history is shorter or differs at the saved position. Verify the history and review the briefing before acknowledging it again. |

#### Refusal recording

These warnings appear in `history`. Check whether the message describes individual refusals, pending counts or lost counts.

| Code | Level | How to read it |
| --- | --- | --- |
| `REFUSALS_SPOOLED` | WARN | Individual refusals are waiting outside the history. Keep the spool. The same agent’s next recorded refusal triggers another check of those decisions. |
| `RATE_COUNTS_PENDING` | WARN | Unsigned local counts are waiting. Keep the pending file and its `.claimed.*` companions. Histories using version sets 2.0 or 2.1 cannot include signed counts. |
| `RATE_COUNTS_OVERFLOW` | WARN | The pending file filled up. The number shown is a lower bound on refusals missing from the counts. |
| `REFUSAL_BUCKET_REFUSED` | WARN | The hook cannot use the shared rate limit file. While this persists, it rate-limits every refusal. Check the reason and path in the message. |

## Signer failures and recorded writes

| Condition | Contract / code |
|---|---|
| Signer does not hold the selected key | `KEY_UNAVAILABLE`; no control event appended |
| Other signing failure before control signature | `SIGNER_FAILED`; no control event appended |
| Pin attestation fails after append | CLI `WRITTEN_UNATTESTED`, exit 4; `context.written: true`, event ID, head and `context.cause`; library `flush()` throws the signer error with the durable-write qualification |
| Earlier attestation retained after that failure | `PIN_ATTESTED_EARLIER`; `repin` requests an attestation of the recorded head |
| Vault version trimmed or below `min_encryption_version` | `KEY_UNAVAILABLE`, `VERSION_UNAVAILABLE`; a reference remains pinned across a Vault-side rotation |
| Reference lost | It contains no secret; replacement must identify the existing public key and pinned backend version |

Whether a lost key can be replaced is decided by the owner key epoch and the owner policy, not by overriding a signer error. A committed next key signs a rotation alone only where the rules let it: in format 2, under `recovery: "COMMITTED_NEXT_KEYS"`, a revealed committed key counts toward the rotation quorum and must prove possession ([owner-policy](owner-policy.md) §4). Without that, current-owner approval is still required. If every committed successor is lost and the current keys cannot approve, no rotation is possible for that epoch.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
