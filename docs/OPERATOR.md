# Operating IronTrellis for a team

As history owner, choose custody and retention, verify evidence, monitor capacity and sessions, and recover without hiding unknown outcomes. A valid history establishes only what it records. Local signatures alone cannot detect restoration of an older signed copy.

See [SECURITY](SECURITY.md), [CUSTODY](CUSTODY.md), [WITNESS](WITNESS.md), [API](API.md), [BENCHMARKS](BENCHMARKS.md) and the [refusal reference](reference/REFUSALS.md) for details.

## Before you trust a project

**Keep unknown folders untrusted.** A trusted project can run hooks as your user before IronTrellis starts. IronTrellis cannot protect you from a malicious project you have told the host to trust. [Review the limits](SECURITY.md#project-trust-comes-before-the-guard). Check project and parent settings, hooks and configuration before granting trust.

### Reinstall coding-agent hooks

**Upgrading means reinstalling.** Keep the history and skip `init`. Use your own terminal outside the host. Confirmation prompts cannot isolate same-user processes.

For project scope on macOS or Linux, preview one route. Replace `/work/app` with your project path.

| Host and route | Project preview |
|---|---|
| Claude Code, [direct hook](../packages/hooks/README.md#upgrade) | `irontrellis-hook install claude-code --scope project --dir /work/app` |
| Claude Code, [enabled plugin](../plugins/irontrellis/README.md#upgrade) | `irontrellis-hook install claude-code --plugin --scope project --dir /work/app` |
| Codex | `irontrellis-hook install codex --scope project --dir /work/app` |
| Cursor | `irontrellis-hook install cursor --scope project --dir /work/app` |

Review the [preview](reference/operator-integrations-platforms.md#review-an-installation-on-macos-or-linux) privately. To proceed, repeat with `--write` and type the confirmation. Check settings in a new session.

| Installation | Approval to review |
|---|---|
| macOS or Linux project | Check the physical project path, policy, history, runtime, launcher and settings. Reinstall if the approved configuration or runtime changes; a Node overwritten in place isn't noticed. |
| macOS or Linux user | [Prepare a user policy](reference/operator-integrations-platforms.md#prepare-a-user-policy-on-macos-or-linux) outside all projects. A direct user installation covers every project for that host and precludes separate project policies. |
| A project settings file you have not approved, on macOS or Linux | The hook refuses every call in that project. Read the file before you delete it. A receipt from `init` shows only that `init` ran; it approves nothing. |
| Two hosts in one project | Install IronTrellis for each. A host without its own entry is not checked. On macOS and Linux, the doctor can warn when it detects a host without an applicable entry (`HOOKS_HOST_NO_ENTRY`). Check activation in each host even if no warning appears. On macOS and Linux, each needs a user installation with its own policy file. See [issue 152](records/KNOWN-ISSUES-r4.md). |
| Claude Code on macOS or Linux | [Compare the record with the files](reference/operator-integrations-platforms.md#check-the-claude-code-installation-on-macos-or-linux). Verify activation in Claude Code separately. |
| Windows | Follow the [Windows preview and write steps](../packages/hooks/README.md#upgrade) for the direct hook. Review host and project settings before trusting them. The earlier configuration lookup still applies. On upgrade, `failOpen` no longer covers a read-only history. Check the [recovery steps](reference/operator-integrations-platforms.md#read-only-histories-on-windows). See [issue 77](records/KNOWN-ISSUES-r4.md). |

On macOS and Linux, use one handler per host and physical project. Only the same Claude Code plugin with one runtime pin and identical launch command can use both scopes. Its project policy takes precedence. Check for overlap with `irontrellis doctor`.

Compare history, history ID and policy fields against the host’s user policy when available. If the doctor reports “origin unverified,” inspect the file before approval.

After an interrupted installation, inspect the account record and host settings. On macOS or Linux, confirm the installer has ended before using `irontrellis-hook install --break-stale-lock`.

## 1. Choosing the format and the keys

### The format

Use format 2 for writes; [HISTORY-FORMAT §1](HISTORY-FORMAT.md#releasing-format-2) says what releasing it promises.

| Format | In this release | Notes |
|---|---|---|
| Legacy | Read only | Its control events are unsigned |
| Format 1 (historical) | Read only | Added signed control events, pins, anchors and event budgets |
| Format 2 | Read and written | Supplies the current state-record, snapshot and owner-policy rules |

Current writers refuse legacy and format-1 histories, and fenced migration sources, with `FORMAT_READ_ONLY`. The format is recorded in the genesis; upgrading a package is not permission to rewrite that genesis.

### Owner approval policies

Owner approval policies, including `ATTESTED`, ship in 1.0.0-rc.2. They provide thresholds, per-type thresholds, power reduction by effect (`PR_eff`), credential separation, committed-key recovery, lapse, restoration and the T1/T2 time rules. Read the [owner-policy reference](reference/owner-policy.md) before designing a ceremony or recovery procedure. A one-key local writer does not acquire the authority of a multi-key quorum merely because it is the owner handle.

### Signing with several owners

Under a policy that needs more than one owner signature for an event, an owner command run alone is refused (`CONTROL_AUTHORIZATION_INVALID`, with `required` and `present`). Add `--cosign-dir <dir>` to the command, and the other owners sign through that directory. When your key alone meets the policy for an event, the directory is not used.

**The directory** must exist, be yours, not be a symbolic link, and not be writable by your group or by everyone (`mkdir -m 700`). Otherwise the command refuses with `COSIGN_DIR_UNSAFE`. Never share this folder between accounts: exchange [private copies](reference/owner-policy.md#41-signing-through-a-shared-directory) of request and answer. Keep `cosign` open through all rounds.

**One history, one place to write.** Every owner command runs on the same file; an owner elsewhere only co-signs. If two copies have drifted apart, stop every writer and [follow these steps](reference/owner-policy.md#several-owners-one-history).

**What the command does,** for each event that needs more than your key:

- It writes `<event>.<12 hex>.prepared.json` (mode 0600, never over an existing file). The file holds the event, the history, the previous head, what to sign, how many signatures are needed and who may sign. It holds no key material.
- It prints the line each other owner runs: `irontrellis cosign <file> --key <their owner key file>`.
- It waits, without locking the history, polling once a second, until enough owners have signed. Then it writes the event.

The wait has one deadline for the whole command, `--cosign-timeout` (1 h by default, at most 24 h); a command with several steps, such as a handover, shares it. When the deadline passes, nothing more is written, and the command gives `COSIGN_TIMEOUT`. For a published request it tries to leave `<event>.<12 hex>.expired` beside the prepared file, which stays. If another owner writes while you wait, the event can't be written on top (`HISTORY_CONFLICT`): run the command again, and it prepares a new event and asks again. With `--cosign-dir` the command never retries by itself, because a retry would ask the co-signers again.

Write an end time with `Z`, for example `--expires 2027-01-31T17:00:00Z`. A date and time without `Z` or an offset is read as local time on each computer, so two owners could mean different moments.

**The other owner runs `irontrellis cosign <prepared.json> --key <file> [--yes]`.** It recomputes what is to be signed from the event, the domain and the previous head, and refuses if that doesn't match the file (`COSIGN_PREPARED_INVALID`, `CHALLENGE_MISMATCH`). It then shows the whole event and says what that check shows: the hash you sign is exactly this event after this head. It also says what the check does not show: that this history, head, owner policy or request is current, genuine or authorized. The file's history id, `required`, `signers`, `commandId` and `expiresAt` are shown under one line saying they are NOT verified (JSON `contextVerified: false`). So check your own copy (`irontrellis status`) and who asked before you sign. Off a terminal, `--yes` is required (`COSIGN_CONFIRMATION_REQUIRED`). A key the event doesn't list as able to sign is refused (`COSIGN_NOT_ELIGIBLE`). The signature goes to `<event>.<12 hex>.<key id>.entry.json` beside the prepared file (mode 0600; never over an existing file, `COSIGN_FILE_EXISTS`).

**Automatic checkpoints never wait.** A checkpoint that the checkpoint policy asks for is written automatically only when your key alone can sign it. Otherwise the write that reached it returns at once without it, and `status` and `verify` say "checkpoint due: needs co-signers" (JSON `checkpointDue`). Run `irontrellis checkpoint create --cosign-dir <dir>`.

**Replies and special cases.** The waiting command names a bad reply, never skips it silently, and then writes nothing of the event. [Signing through a shared directory](reference/owner-policy.md#41-signing-through-a-shared-directory) lists what it refuses, and shows how to co-sign a counterparty key rebind.

**A handover, step by step.** `succeed --cosign-dir` asks for each step in turn: the retirement, the transfer, the seal. If the transfer times out or is refused after the retirement is written, the error says which of those two steps are committed. Nothing is undone, and `status` shows the succession in progress: run `succeed` again to finish it, or close it through the programming interface's `abandonSuccession`. While it is in progress, events that grant or move authority are refused; revocations and other reducing events always go through ([details](reference/api-owner.md#a-handover-in-progress)). If only the seal fails, the handover is already recorded: run `succeed` again to write the seal.

**Limits.** The command that asks must keep running until the signatures arrive: preparing in one process and submitting from another later is not supported yet. The coding-agent hook still signs alone (below), and it refuses `irontrellis cosign` from an agent, as it refuses the other owner commands.

### The keys

Decide where the current and next keys live before the first write. A local key file is appropriate for an explicitly chosen single-user setup; protect its directory and keep it out of version control. Shared deployments can use signer references or a KMS- or HSM-backed `Signer`. The signer must also be out of the agent's reach: moving key bytes off the host does not help if the agent can freely use the signer.

**If you will run the coding-agent hook:** it signs each new session start with the single owner key at `<history>.owner-key.json`, so today it cannot be used with a multi-signature owner policy or with offline owner keys ([CUSTODY](CUSTODY.md) §9).

A next-key commitment protects rotation only while its key is kept separately. `irontrellis init` creates a format-2 history and commits to a next key like this:

| `irontrellis init` option | The committed next key |
|---|---|
| None (the default) | Generated and written to `<history>.owner-next-key.json` |
| `--next-public-key <key>` | A public key whose private half is held elsewhere |
| `--next-key-ref <file>` | The key held by the signer that the reference names |
| `--no-next-key` | None: the history has no commitment |

Keep any generated next key offline, with two protected copies. Do not silently adopt a pre-existing key file with `--reuse-existing-key`.

### Witness, budgets and identifiers

Select a witness in another trust domain, and bind it at creation when possible. First decide [what a silent witness may stop](reference/witness-policy.md#decide-what-a-silent-witness-may-stop). To cover copies from before a binding, configure the out-of-band minimum policy where the agent cannot change it. Choose event budgets for histories with a known lifecycle, and distinguish them from format-2 state-record limits. Use permanent, meaningful ids without secrets. Every option and format detail is in the [start and backup reference](reference/operator-start-backups.md).

**The hook doesn't count calls, and tool calls carry no amount.** So `--max-transactions` and budgets [limit no hook call](reference/operator-integrations-platforms.md#budgets-dont-count-hook-calls).

If a history has no agents, choose a controller name that starts with neither `grant-sha256:` nor `tenure-sha256:` before creating the first agent (known issue 144).

**Upgrading:** stop every writer of a history before switching versions; never run 1.0.0-rc.3.1 or earlier beside a later release ([witness operations, section 6.3](reference/witness-operations.md#63-the-witness-state-files-lock)).

## 2. Backups

Back up from a quiescent state, with writers stopped. Keep old verified copies: a shorter, internally valid chain can still have lost revocations.

| Material | Backup rule |
|---|---|
| History, `.head`, applicable `.anchors` and `.witness.json` | Keep the matching set together; the witness state can contain registration tokens |
| `.refusals.spool`, `.refusals.ratelimited*` | Copy them with the set: they hold refusals that are not in the history yet |
| Owner key or signer reference | Protect it separately; a history snapshot is not a key backup |
| Committed next key | Keep offline copies, outside the agent host and its ordinary backups |
| Retired owner keys | Keep them protected and offline; a witness missing a rotation, including one added later, may still need an old-key statement. A copy from before a key change needs them too: until the key of that time is the owner key again, every owner command is refused (`CONTROL_AUTHORIZATION_INVALID`). Then make the key change again, with the next-key file of that time |
| Session keys and gateway storage | Preserve them separately when a restore must resume those sessions or answer retained job outcomes |
| Pending rotation files | Do not back them up or restore them independently of the recorded rotation state |

A gateway snapshot excludes owner and session keys, so by itself it cannot restore the ability to write control events. The [complete backup inventory](reference/operator-start-backups.md) explains side files, consistent snapshots, incomplete lines and separate key custody. Treat snapshots as sensitive until their contents have been checked before distribution.

**Before a restore, set the present history, `.anchors` and `.head` aside.** Don't copy over them: a copy that stops part way, on a full disk for example, would leave neither. Verify every restore before starting a writer, with `--anchors-file <kept log>`: otherwise an older copy with its own older `.anchors` verifies as good. Withdrawals made since the copy are gone: make them again. With witnesses, the restored copy must contain the witnessed head; the witness cannot supply the missing events.

## 3. Verification and anchoring cadence

For a chosen history, the CLI's global `--history` option makes the target explicit:

```sh
irontrellis --history ./history.jsonl verify --json
irontrellis --history ./history.jsonl status
irontrellis --history ./history.jsonl witness status
```

Decide on `ok` (for `verify` and `witness status`, the exit status says the same, and both fail when too few witnesses answer; `status` exits 0 unless it refuses to open the history, as on `ROLLBACK_DETECTED`), then inspect the failures and notes.

### Check the identity, not only the chain

An auditor, or anyone checking a history they did not write, should always pass the history id and the first owner keys that the history's owner published, taken from a source outside the file ([what an auditor can check](reference/auditor.md)):

```sh
irontrellis --history ./history.jsonl verify --expect-history-id 0x… --expect-owner-key 0x…
```

| Without the published values | With them |
|---|---|
| Verification reads the history id and owner keys from the file itself. A substitute history (the same events re-signed under keys of its author's own) verifies cleanly, and the report says that the identity was not confirmed. | A different history is refused with `HISTORY_ID_MISMATCH` or `OWNER_KEYS_MISMATCH` before anything else is checked. |

As the owner, publish what `irontrellis init` (or `irontrellis-hook init`) prints at the end under "Publish these": the history id and the first owner keys, with the command a reader runs. `verify` shows the same values. Publish them somewhere readers can check independently of the file.

Verify a copy that nothing else writes to. With the published values, `verify` also reads the file again after the verification: if it is now another history, or no longer has the verified head on its chain, `verify` refuses with `HISTORY_CHANGED`. Events appended to the same history in between are not refused.

### Is this copy complete?

A shortened copy can be genuine in every line. To find out whether the history went on, you need its newest fingerprint from someone who does not control the file.

- **With a witness:** run `irontrellis --history <file> verify`. The line `remote witnesses` must say `OK`, and the witness must hold the last position of your copy, or you must know why not. If the copy names no witness and you know one, name it in [`IRONTRELLIS_WITNESS_POLICY`](reference/witness-policy.md#54-an-out-of-band-minimum-policy-irontrellis_witness_policy) first.
- **Without a witness:** put the newest `.head` file that you received earlier beside the copy, named `<file>.head`, and run `verify`. A copy that ends before it is refused with `PIN_ROLLBACK`.
- **An anchor inside the copy is not enough.** Later anchors were cut off with the later entries. An anchor log that you kept elsewhere helps: pass it with `--anchors-file`.

No way shows entries that the owner never reported.

### Let somebody else check it

Choose one of two ways. Never send a key file. Give the history id and the first owner key by another way than the file.

| | The history | An export view |
|---|---|---|
| Send | `history.jsonl` and `history.jsonl.head` | `view.json`, one file |
| Make it | Copy both files while nothing writes to the history | `irontrellis --history ./history.jsonl export --view > view.json` |
| They run | `irontrellis --history ./history.jsonl verify --expect-history-id 0x… --expect-owner-key 0x…` | `irontrellis export verify view.json --expect-history-id 0x… --expect-owner-key 0x…` |
| A part of it | Not possible: send the whole file | `export --view --from <n> --to <n> --records --attestations`. Start directly before a checkpoint (`irontrellis checkpoint list`) |
| If it fails | `PIN_MISSING`: the `.head` file wasn't sent. `REMOTE_WITNESS_UNREACHABLE`: see below | `HISTORY_ID_MISMATCH`: perhaps a plain `export` without `--view`. `START_NOT_AUTHENTICATED`: choose another start |
| Doesn't show | Whether a later copy exists, without a witness or a newer `.head` | Whether the history went on after the view |

If the history is bound to a witness at `127.0.0.1`, nobody else can reach it. Run the witness where they can. With `--allow-unreachable-witness --reason "<why>"` the check goes on, but nothing tells them whether a later copy exists.

### Cadence

Run verification after a restore, and on a schedule that alerts on failure. A busy gateway may need hourly checks; a slower ledger may use daily checks. These are operating choices, not performance guarantees.

The hook's refusals and the gateway's records are signed by session keys only, so they have no owner attestation or witness statement until the next owner write; sooner, `irontrellis repin` attests the current head and `irontrellis witness sync` brings the witnesses up to it ([SECURITY](SECURITY.md) §3). Read `verify`'s notes for a carried earlier attestation or an unwitnessed tail.

### Anchors and other verifiers

Supply independent anchor-log copies with `--anchors-file` where appropriate: an anchor kept only beside the history can be restored with it. A remote witness is consulted by witness-aware verification; an ordinary reader is not necessarily a live network check.

The frozen Python verifier is an additional implementation check for legacy and format 1; it reads no format-2 file. It checks the chain and signatures but does not read the local `.head` or `.anchors`, so a truncated valid prefix can pass it. Keep the pin, anchor and witness checks of `irontrellis verify` too.

`anchor` attests a head and records an anchor receipt. `anchor --kind rekor` needs `--url` and a pinned `--log-key`, or `--log sigstore`; `anchor verify` checks its receipts offline ([the Rekor anchoring reference](reference/anchoring-rekor.md)). `repin` advances an owner attestation when a valid pin carries an earlier prefix; it refuses evidence of rollback rather than blessing a possibly shortened history. `--accept-rollback` records the acceptance of a loss, and is reserved for an understood incident.

Flush asynchronous signer and witness work before a short-lived process exits: a signature or network error after an append can leave the event durable. See [verification, pins and cadence](reference/operator-start-backups.md) and [API error handling](API.md#11-errors).

## 4. Owner keys: what is and is not supported

A rotation changes the owner-key set for subsequent positions. It does not invalidate earlier control events, or protect a copy cut back to before the rotation: only a witness that recorded the rotation, or a newer `.head` or anchor log kept elsewhere, shows that such a copy is old. Retired key ids and credentials cannot simply be reused. Policy-enabled histories must also satisfy their current quorum, counting, floor, time and commitment rules.

Lost or stolen owner keys are replaced with a recovery rotation, written by `irontrellis owner recover` when the owner policy allows it ([4.3](#43-recovering-lost-or-stolen-owner-keys)). Recovery only replaces keys. Look at an [interrupted key change](reference/witness-operations.md#71-the-two-phase-rotation-the-default-with-bound-witnesses) first; `repair rotation-batch` mends only its private preparation copy. [Restoring a backup](reference/operator-restore.md) is a third thing.

Legacy and format-1 histories remain read-only after key recovery. [Migrate to format 2](MIGRATION.md) with `irontrellis migrate <source> <target>`. Migration uses a plan, fences the source and can resume. A format-1 source already migrated from legacy returns `MIGRATION_UNSUPPORTED` (`SOURCE_ALREADY_MIGRATED`). The legacy-to-format-1 command is historical.

Source names starting with `grant-sha256:` or `tenure-sha256:` carry over as legacy names.

### 4.1 Pre-rotation: committing, storing and using the next key

These commands write to a format-2 history and must satisfy its owner policy.

1. Inspect `irontrellis owner status`. Record the committed next-key digest with the offline copy.
2. If the current epoch has no commitment, `irontrellis owner commit-next-key` can add one. It refuses an epoch that already has a commitment.
   If a commitment with `--emergency` or `--reset-policy` needs several signatures, [collect them with `--cosign-dir`](reference/operator-keys.md#several-signatures-for-a-commitment).
3. Keep the next key offline, or commit to a public key whose private half is held elsewhere. Keep two protected copies where applicable.
4. Rotate with the committed key and a reason, `irontrellis owner rotate-key [--next-key <file>] --reason "<why>"`. For example:

   ```sh
   irontrellis owner rotate-key --next-key /media/offline/history.jsonl.owner-next-key.json --reason "scheduled rotation"
   ```

   For a full owner replacement with `--emergency` or `--reset-policy` under a multisignature policy, pass `--cosign-dir <private-directory>`. Each additional outgoing owner approves the rotation using an independent history. If the old epoch committed to a next key, the requester proves possession of that key. The incoming owner signs each override disposition against the preceding record.

5. Inspect the result. The revealed key is now a current owner key; label or dispose of its old offline copy accordingly. Move the freshly committed next key offline, into a folder of its own: it has the same file name as the one before, and would overwrite it.
6. Check the `checkpoint` line. For each key named on a `ROTATION_CHECKPOINT_MISSING` line, run `irontrellis checkpoint create` with that key signing. Until then nothing is invalid; an open holding that key is only slower ([details](reference/operator-keys.md#the-checkpoint-after-a-key-change)).
7. Verify the witness delivery, and keep the retired key under the custody rules.

A missing committed next key is not replaced by inventing another key or editing its commitment. A crash may leave staged files or a prepared two-phase record; the next owner operation settles them according to the recorded history and the witness evidence. Do not delete unread pending files merely to clear an error. The [full key procedures](reference/operator-keys.md) and the [API crash table](reference/api-owner.md) cover the branches.

**`COMMITTED_WITH_FINDING`.** If a command reports this error (the CLI exits 4), the event it names IS in the history; do not run the command again. Then run `irontrellis verify` and `irontrellis witness status`, and treat the finding (for example rollback evidence from a witness) as a security event.

### 4.2 Keeping the owner key in a signer

Built-in references support SSH agents, command signers and Vault Transit. Configure the selected key and backend, then check it:

```sh
irontrellis --history <history> signer test --key current
irontrellis doctor <history>
```

The signer test makes a signature; `doctor` is a read-only audit. Run the audit as the agent's actual OS user as well, with `irontrellis doctor <history> --as-agent`.

Keep signer sockets, tokens and usable credentials out of the agent's environment, or enforce an independent approval boundary. A hook's string-matching protection is a tripwire, not OS isolation: on a default same-user layout, a run-shell grant can expose owner authority.

If a signer refuses before the control signature, nothing is appended. If the pin attestation fails after the write, the event is recorded: restore the signer and repin, rather than issuing the operation again. Backend commands, key-version pinning and recovery cases are in the [key and signer procedures](reference/operator-keys.md).

### Ask for help after a refusal

Keep the original output and screenshots private. From the affected project, use the history you already have. For example, if a tool call returned `SESSION_NOT_FOUND`, run the following with your own history path.

```sh
irontrellis doctor ./history.jsonl --offline --support --phase tool --refusal SESSION_NOT_FOUND
```

Choose `start`, `tool`, `end` or `unknown` for the phase. Use the short code from the original refusal if it appears in `irontrellis doctor --help`. Otherwise use `UNKNOWN`. You supply these two facts. You do not need to repeat the action.

Review the single JSON note before sharing it. It contains the platform, versions, health counts, selected finding codes and the two facts you supplied. The command sends nothing. The Hooks version describes the verified package beside the CLI and can be `null`. Your host may run another version. Offline checks skip signer and witness contact. Even an OK count can include skipped checks.

Read the findings even when `ok` is true. For example, `HOOKS_NOT_INSTALLED` can be a warning. Check the installation locally before relying on it. `HOOKS_CONFIG_STALE` means doctor could not verify the selected project or its approved configuration. Compare the project and policy with the recorded approval before using hooks. `HISTORY_UNREADABLE` means doctor could not open the history. Use ordinary offline doctor locally to investigate why. The note groups selected findings by code and level. For all remaining findings, `otherByLevel` gives the counts for `ok`, `warn` and `fail`.

A completed note can accompany exit 1 when doctor found a problem or a fail-open policy. If no note appears, keep any error text private. Check the history path and options locally.

### 4.3 Recovering lost or stolen owner keys

With `recovery: "COMMITTED_NEXT_KEYS"` in the owner policy, the committed next keys (kept offline) can replace the owner keys. A new history doesn't have it by default. While you still hold the owner key, `irontrellis owner rotate-key --owner-policy <file>` adds it; for one owner key the file holds `{"threshold":1,"recovery":"COMMITTED_NEXT_KEYS"}`. That is a key change: the next key becomes the owner key, and a new next key is written. The 1.0.0-rc.3 CLI records a signed disposition in the same append as every recovery. If either policy requires multiple disposition signatures, use the directory workflow described below. Name each remotely held committed key with `--reveal-elsewhere <keyId>=<public key>`. The first round stays open until each of those keys proves possession and the outgoing rotation quorum is satisfied. Afterwards run the commands that `owner recover` prints: they put a new key at the owner key's place.

When both policies allow a single disposition signature, you can keep an eligible local owner with `--keep-owner-key` and collect a revealed key’s proof with `--reveal-elsewhere` and `--cosign-dir`. With a bound witness, the surviving current owner can sign the witness statement while the remote key proves possession. If all revealed keys are held elsewhere and this process holds no current owner key, the preview and the write both report `RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES` before publishing a signing request.

When co-signing a prepared control event, verify its base with your own independently obtained copy using `irontrellis cosign <prepared> --key <your-key> --trusted-history <your-history>`. The CLI checks the terminal history ID, domain, position and hash, derives the eligible owners and threshold, and shows the file used. A copy that ends before or after the requested position cannot establish the requested base. Refresh your evidence through your established source if the heads differ.

If the requester supplies the bytes to replay, use evidence of your own. A signature by the requester alone doesn't show that the base is right. [Co-signing a recovery](reference/owner-policy.md#42-co-signing-a-recovery) says what counts as evidence, who signs each round and how several owners recover together.

Key recovery is impossible at version set 2.0, 2.1 or 2.2 (the history's format-2 rule version; [section 9](#upgrading-a-format-2-history)): none can record the signed recovery disposition. Upgrade while you still hold your owner keys. Check that every reader supports 2.4, then run `irontrellis upgrade --to 2.4` with the current policy’s required signatures. The upgrade is one-way. Until then, status, doctor and verify warn. Owner-keyed commands also [offer the upgrade](reference/operator-keys.md#the-upgrade-offer). Enabling `COMMITTED_NEXT_KEYS` or running `owner commit-next-key` requires version set 2.3 or later.

If the disposition rule prevents recovery and enough current owner keys remain to approve an ordinary rotation, use `irontrellis owner rotate-key` with the committed next key, a fresh next commitment and `--cosign-dir` for co-signers. This replaces the owner set with one key. For a non-default policy, supply an explicit `--owner-policy` valid for that resulting set. Only `--emergency` and `--reset-policy` make this rotation an override. Without the required current quorum and rotation material, the 1.0.0-rc.3 CLI cannot recover this history under those conditions. Keep the committed next keys safe.

Count beforehand [how many lost keys your set survives](reference/operator-keys.md#how-many-lost-owner-keys-a-set-survives). With three owner keys, one next key and `threshold` 2, it is two.

For an eligible policy, check the plan first:

```sh
irontrellis owner recover --next-key <file> … --new-next-public-key <key> … --dry-run
irontrellis owner recover --next-key <file> … --new-next-public-key <key> … --yes
```

- The new owner keys are exactly the revealed next keys plus the current keys named with `--keep-owner-key`. Nothing else carries over.
- The new commitment is exactly the next keys given. A committed key that is not revealed is dropped unless it is listed again.
- A next key on another machine is named with `--reveal-elsewhere <keyId>=<public key>` and signs with `irontrellis cosign <prepared file> --key <its next-key file>`, through `--cosign-dir`.
- `--yes` is required off a terminal. `irontrellis owner status` shows the last recovery and what it dropped.

**The dry run is offline by design.** It checks the local inputs (the history, its pin, every witness policy) and the verified witness evidence already on file, and refuses what it finds wrong there. It makes no witness requests, does no reconciliation, never signs and never writes. It gives a plan, not an assurance that the real command will be accepted. Two examples of a difference:

- Under a witness policy with `requireOnOpen`, the dry run refuses (`WITNESS_UNAVAILABLE`, reason `NOT_CHECKED`) unless a recent owner-sealed witness check covers the history's head. That refusal says nothing about the recovery itself. The real command may proceed after a successful witness check, and can still refuse or fail.
- With every current key lost under remote witnesses (below), the dry run cannot ask the witnesses whether they accept the statement, so it may show a plan that the real command then refuses, for example because a witness is older.

**What recovery assumes:**

- The thief does not hold the committed next keys, and holds fewer current keys than the rotation threshold. A thief with a full rotation quorum can drop `recovery` first, and then whichever rotation is appended first wins.
- A thief with fewer current keys can still append other events its keys may sign. That makes a prepared recovery stale (prepare it again), but it cannot forge or pass one.

**With remote witnesses and a surviving current key**, within those CLI limits, that key signs with the next keys, and it signs the witnesses' statement, so they take the recovery as any key rotation. The rotation must still meet its quorum. A current key counts as surviving only when it signs on this machine (its key file beside the history, or a key reference); a current key that only co-signs from elsewhere makes it a pure recovery. Keeping one current owner key apart from the others (another person or device) makes this the simple case.

- When a bound witness is down, `--emergency` records the recovery locally first. Once the witness is reached, the recovery supersedes heads a leaked key pushed there in the meantime. That needs an owner key that was in force before the recovery to still be available here at that moment: keep the surviving current key in the new set (`--keep-owner-key`), or its key file beside the history. Otherwise the client stops and says why.
- A failed or partial delivery can leave a witness holding the recovery while the local file does not. The pending-rotation record settles that on the next owner command; nothing at a witness is rolled back.

**With remote witnesses and every current key lost or stolen** (a pure recovery), a witness takes the new keys through a statement signed by the next key the recovery reveals. It accepts it only directly after your history's current head, which it must already hold, and only if it supports such statements (a witness of this release or later). Before anything is signed or sent, `owner recover` checks every witness the history is subject to, from every source: the history's bindings, a `witness` option given to the programming interface, the operator's minimum policy and the history's side-file policy. For each one it needs verified evidence that the witness holds the current head: a receipt from that witness, checked with its key. It then asks each witness whether it accepts such a statement, so every witness must be reachable, even with `--emergency`. Otherwise it refuses with `TRANSITION_REJECTED`, `detail.reason` saying why:

- `RECOVERY_SUPERSEDE_GAP`: a witness was last seen at an earlier head (your copy has events it never received);
- `RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES`: no verified evidence for some witness, the witnesses are off for the command, no revealed key signs on this machine, or a witness is away or does not accept such a statement;
- `WITNESS_UNREADABLE`: the operator's minimum policy or the side file can't be read.

What to do then:

1. An owner who still holds a current key starts the recovery on an own copy, with `--reveal-elsewhere` (and `--emergency` while a witness is away). You sign with your next key.
2. If signed statements wait in `<history>.witness.json`, run `irontrellis witness sync` first. Otherwise, recover from a copy of the history taken at the last head every witness held.
3. A witness you no longer need is removed where it is configured. One that is only in the history's side-file policy (not bound) can be removed with `irontrellis witness remove`, which can still be refused. A `witness` option passed to the programming interface, or the operator's minimum policy, must be changed at its source by whoever controls it; `witness remove` cannot override the minimum.
4. Under bound witnesses that are older, ask their operators to upgrade them. Failing all of these, start a new history and keep this one as evidence.

Two more rules apply to a pure recovery:

- **Format 2 only.** The command refuses any other format before anything is signed, and the witnesses accept a statement by a revealed key only for a format-2 history (`RECOVERY_SIGNER_FORMAT`).
- **A human signer.** The revealed key that signs the witness statement must count as a human signer at that time under the owner policy in force before the recovery: under `humanFloor: ATTESTED` it needs a current attestation (`WITNESS_SIGNER_UNQUALIFIED` otherwise). Sign with a revealed key that has one.

If a leaked key pushed heads to a witness after your current head, the recovery supersedes them, only from the head your copy ends at, and only if the witness already held that head. With every witness reachable, first move the owner key file or reference beside the history (`<history>.owner-key.json`) aside and keep it, then run `owner recover` with `--emergency`. Otherwise it refuses with `ROLLBACK_DETECTED`, even after a good dry run. Here the revealed next key signs for the witness. **Do this only if your copy holds everything every owner did, on every machine.** From an older copy it supersedes your own later events, revocations included, and the command does not warn you. Without `COMMITTED_NEXT_KEYS`, see [when recovery is off](reference/operator-keys.md#a-thief-reached-the-witness-first-and-recovery-is-off). The witness keeps the superseded heads as evidence (`irontrellis verify` notes `REMOTE_WITNESS_SUPERSEDED`).

## 5. Monitoring

Watch:

- verification failures;
- pin, anchor and witness status, including witness queues and `UNWITNESSED_TAIL`;
- capacity and file size;
- session expiry and open duties;
- writer-lock age and conflict rates;
- recorded equivocations and incomplete rotations, which should raise an alert.

A handover with open duties for a terminated agent requires an operational response; the report itself assigns no new authority.

Event-budget `CONTROL_ONLY` is different from an invalid history: it refuses new work. In format 2 it still admits every control event (new agents and grants included) and the lifecycle records of jobs already declared; in format 1, only the documented withdrawal and lifecycle operations. Its genesis budget is not changed in place. File limits and replay costs can require a successor before a numerical cap is reached. Consult the [full monitoring table](reference/operator-monitoring-incidents.md) for the fields, and the [benchmark report](BENCHMARKS.md) for measured costs.

**Plan a successor before a limit forces one.** `irontrellis doctor` advises a successor history at about 500,000 events or 500 MiB, and fails a history within 10% of a hard limit. There are two: the size of the file, where writes stop with `HISTORY_FILE_LIMIT`, and in format 2 also 1,048,576 state records, where every write stops with `CAPACITY_EXCEEDED`, a revocation too. One event can add several state records, so doctor also advises a successor at half of that limit. New jobs, refusal records and the outcomes of jobs under way stop a little before either limit, with `CAPACITY_RESERVED`; `irontrellis capacity` shows the numbers. To move on, stop every gateway, hook and agent of the old history. Create the new one, [carry over every limit](reference/operator-monitoring-incidents.md#moving-to-a-new-history), and compare the two before anything may act on the new one. Keep the old one as an archive.

### 5.1 Format-2 cost and caches

The snapshot and its journal are caches. Corruption can require a full replay and a rebuild; oversized snapshots are discarded under the documented limits.

`<history>.reader-pins` is a cache too: what it holds and when it is safe to delete are in [reader pins](reference/operator-monitoring-incidents.md#reader-pins).

Run `irontrellis checkpoint ensure` regularly so that a usable signed root is never far behind the head: it records a checkpoint only when the newest root this owner key can resume from is more than 128 records behind (`--max-distance`, 1 to 255), or when there is none. It doesn't shorten the start of a gateway, which reads the whole history.

A genesis `maxStateRecords` cannot be raised within the same history. Non-control events are refused when their resulting record count would exceed it. Controls that remove records can restore room, but the absolute cap refuses every event: do not rely on record removal as the recovery plan.

Hooks and gateways can spool refusals that could not be recorded in time. Preserve the distinction between the canonical history, the refusal spool and disposable local rendering logs. Exact bounds and paths are in [format-2 monitoring](reference/operator-monitoring-incidents.md).

**Rate-limit count files.** Don't delete them by hand: what they hold and their limits are in [the count files](reference/operator-monitoring-incidents.md#the-count-files).

### 5.2 Enforcing from an older file

`enforceFromReadOnlyHistory`, a field you set by hand in the hook's or the gateway's configuration, lets them keep enforcing from a never-migrated legacy or format-1 history, read only. Decisions read the file, and every open warns. Anything that must be recorded fails closed:

| Opted in | What happens |
|---|---|
| The hook | The hook admits no session. It refuses calls at the session check (`FORMAT_READ_ONLY`). On macOS and Linux, install again after you migrate. |
| The gateway | It serves only calls that need no record. A call that must be recorded is refused with `FORMAT_READ_ONLY` and the same remedy, before anything is dispatched: in exactly-once mode every job, in per-call mode a call it records. A per-call DENY is still answered DENY, and no refusal is recorded. |

To write, run `irontrellis migrate` and point the hook or gateway at the new file.

### 5.3 Session time horizon

A history created with `init --session-time-horizon <ms>` (or `migrate --session-time-horizon <ms>`) bounds every session-signed and administrative event to at most H past the latest owner event that advanced time (`ownerTime`). A session whose clock has passed `ownerTime + H` stops recording until an owner writes a control event that advances time.

When that happens, the writer does not sign. The API refuses with `TRANSITION_REJECTED` and `detail.reason: "SESSION_TIME_HORIZON"`, recording reports that reason, and a spooled refusal stays spooled (`spooledRefusalCount` counts the spool).

Choosing H, and living with it:

- Keep H below the shortest `FIXED_WINDOW` `lengthMs`, and below the `notBefore` lead of the grants that matter.
- An unattended deployment needs a scheduled owner process that writes a `STATE_CHECKPOINT` at intervals below H minus the reader's clock skew. `checkpointPolicy` counts events and does not suffice, and this keeps an owner key online.
- A checkpoint is refused with `CLOCK_INVALID` while the head is ahead of the owner's clock.
- After `migrate` with the field set, sessions that survive the prefix cannot write until the first time-advancing owner event; `migrate` prints this.

### 5.4 Heap for large histories

History writes load the whole file into memory. See [known issue 111](records/KNOWN-ISSUES-r4.md) for measurements and sizing. On Linux, `irontrellis` write commands, `irontrellis-hook init` and the `irontrellis-mcp-ops` commands `revoke`, `recover-storage` and `reconcile-fenced` can raise Node's heap limit when memory permits. Setting `--max-old-space-size` yourself disables this adjustment. If the heap is too small and the command cannot raise the limit, it stops before writing with `OWNER_WRITE_HEAP_TOO_SMALL`.

The gateway server, hook events, resident guard and managed-agents library have no automatic increase or refusal for a small heap. They can run out of memory. The gateway warns at startup if the heap looks too small. For a gateway service under systemd, set `Environment=NODE_OPTIONS=--max-old-space-size=<MiB>` using the sizing rule. On macOS and Linux, installed hooks do not inherit the host's `NODE_OPTIONS`. Check that the history fits the available heap before using it with a hook.

After a process was ended for lack of memory, see [what it leaves in the history](reference/operator-monitoring-incidents.md#a-process-that-was-ended-for-lack-of-memory).

A hook session start can also stop part way. No state that it leaves turns a key that was not admitted into authority. The next start admits once, unless the history is too large for the hook's heap ([the five states](reference/operator-monitoring-incidents.md#when-a-session-start-runs-out-of-memory)).

## 6. Incident playbook

**A stolen key or a runaway agent?** Start with [the first hour](reference/operator-first-hour.md).

Preserve evidence, and find out whether a write may already be durable before retrying. Before you remove or replace anything, stop all affected writers and keep a verified, protected copy of the data and its side files. If you aren't sure, leave everything in place and ask the owner. The [complete incident reference](reference/operator-monitoring-incidents.md) contains every verification code and the recovery commands.

| Incident | First response |
|---|---|
| Pin missing, malformed, invalid or ahead of the file; anchor shows a later head | Stop writers; compare matched backups and independent anchor and witness evidence |
| Witness ahead, or on another fork | Find a copy containing its latest head; a local `--accept-rollback` does not override it |
| Witness split view or invalid response | Investigate its key, endpoint, consistency evidence and storage; do not classify invalid evidence as ordinary unreachability |
| Invalid history or control signature | For `INVALID_HISTORY [HISTORY_REJECTED]`, first verify a private copy on another trusted computer with the same release. If it is damaged: keep the damaged copy and its side files. Verify the other copy apart from it; compare identity and head. Put it in place only when no later event is missing, or when the loss is explained. Any valid-prefix salvage is an explicit loss procedure |
| Compromised owner key | Rotate under the applicable policy and commitment, or recover with the committed next keys (4.3); deliver the rotation, review suspect changes and revoke them |
| `ATTESTED_STATE_ROOT_MISMATCH` or `ATTESTED_HEAD_COMMITMENT_MISMATCH` | The owner key signed a state or head this history does not have. Keep the file named in `detail.reason` (pin, anchor log or `.reader-pins`) as evidence, then handle it as a compromised owner key. For `READER_PIN`, every command that opens the history stops with this error until `<history>.reader-pins` is moved aside; it is disposable, so the next open replays in full |
| Compromised session key, or an admitted agent that misbehaves | Stop the agent’s programs. [Advance the epoch, admit a fresh session and review grants](#when-an-admitted-session-or-agent-misbehaves). After `init --witness`, if too few witnesses answer and the cache expires, follow [the way out](reference/witness-operations.md#64-a-witness-that-is-gone-for-good) |
| Stale writer lock | Confirm the writer is dead before removing the lock by hand; never remove a possibly live writer's lock |
| Capacity refusal | Follow the relevant event, state or file limit; arrange a successor when required |
| `WRITE_UNCONFIRMED` or unknown job outcome | Verify and reconcile the existing identity; do not invent a new business key to force a retry |

### When an admitted session or agent misbehaves

**Stop the process first if writes are flooding in.** IronTrellis has no command that stops one. A gateway closes cleanly and releases its lease on SIGTERM. IronTrellis sends no automatic alert or report. Schedule [monitoring and incident checks](reference/operator-monitoring-incidents.md#when-an-admitted-session-or-agent-misbehaves). Gateway rate limits apply per host. A request already sent cannot be recalled.

Run `irontrellis handover <agent>`: it shows the epoch at a session marked current. If none is current, don't take the epoch from an old session. `irontrellis export` prints the events, and the epoch is `toEpoch` in this agent's last `CONTROL_EPOCH_ADVANCED`, or 1 if there is none. As owner, advance it to the next number to fence the agent’s existing sessions. For an agent at epoch 4:

```sh
irontrellis epoch advance <agent> --from 4 --to 5
```

Stop hosts that could admit the agent again, including its coding-agent hook host. Withdraw unwanted grants with `irontrellis revoke <id>`. **Revocation alone leaves current sessions active.** Follow the [full procedure](reference/operator-monitoring-incidents.md#when-an-admitted-session-or-agent-misbehaves) to verify the fence (`handover` then marks the old session `not current`), investigate the cause and resume safely. Reconcile only jobs admitted but never started.

### When a local copy may have been rolled back

```mermaid
flowchart TD
    A["verify reports a rollback"] --> B["Stop writers.<br/>Preserve the damaged copy."]
    B --> C{"Is there a longer copy<br/>that verifies?"}
    C -->|Yes| D["Restore it, and verify it<br/>before starting a writer"]
    C -->|No| E["Explain the loss first"]
    E --> F["verify --accept-rollback<br/>or repin --accept-rollback"]
    F --> G["Record the lost positions.<br/>Restore withdrawals before grants.<br/>Keep obsolete anchor logs."]
    classDef preferred stroke:#E8692A,stroke-width:2px
    class C,D preferred
```

Accepting a rollback does not waive an unreadable anchor log. Pass a kept anchor log with `--anchors-file` whenever you verify ([details](reference/anchoring-rekor.md)).

### When a remote witness holds what no copy has

For a remote-witness loss with no surviving complete copy, the documented owner-signed `witness remove … --accept-loss --reason …` is a separate, explicit decision; other witnesses still apply. It is not ordinary rollback acceptance, and it does not restore the missing events. At least one selected witness must be bound by the signed history. If every selected witness exists only in local configuration, the command reports `NO_BOUND_WITNESS_SELECTED` before opening a disposition intent or changing the witness configuration.

When another owner co-signs a loss removal, the requester asks every selected witness to confirm its reviewed head again before writing. An unavailable witness, a changed head, or a new minimum policy requiring that witness ends the attempt. A signer whose verified history extends the proposed base receives the two head positions and guidance to restore the longer copy.

### Torn lines and proof-size answers

A reader that meets a line a live writer on this host is still appending by default waits up to 2 seconds for it, then reads normally or reports `STORE_BUSY` naming the writer. A torn final line with no live writer has no automatic repair command. Stop writers, copy the history to another disk and compare the copy. Then follow [the reference's steps](reference/operator-monitoring-incidents.md#a-torn-last-line), first on a second copy. If the pin does not match, investigate broader loss.

This is not for a new history whose creation was cut off, by a full disk for example: [what to do then](reference/operator-monitoring-incidents.md#a-creation-that-was-cut-off).

An `OUTPUT_LIMIT_EXCEEDED` answer is not an ALLOW: refine the question, or use the documented prefix or migration route.

### A legacy or format-1 line that is not as it was written

From 1.0.0-rc.3, a legacy or format-1 history is read only if every line is exactly as it was written. Otherwise you see `INVALID_HISTORY`, and IronTrellis does not change the file. `irontrellis verify --report-lines` [shows every affected line](reference/operator-monitoring-incidents.md#a-legacy-or-format-1-line-that-is-not-as-it-was-written). Restore the original from a backup or snapshot.

## 7. The gateway operator command

`irontrellis-mcp-ops` provides `inspect`, `revoke`, `snapshot`, snapshot `verify`, `recover-dead-host`, `recover-storage`, `pack`, `reconcile-fenced` and five `relay-*` commands. On macOS, `snapshot` and `verify` need every directory above the case and the snapshot to be writable only by you or root ([more](../packages/mcp-gateway/docs/OPERATIONS.md#offline-snapshot)). Take backups with writers stopped, and preserve the gateway storage that records attempts and replies.

After a crash, start one program first, then the others ([known issue 175](records/KNOWN-ISSUES-r4.md#start-one-after-crash)). Reconcile the original job identity. Previously run work can return `RECONCILIATION_ONLY` or `OUTCOME_UNKNOWN`; it must not be sent again under a new business key. The [gateway reference](reference/operator-integrations-platforms.md) keeps the command flags, the snapshot inventory and the lease behavior. The MCP SDK packages (`@modelcontextprotocol/client` and `@modelcontextprotocol/server`) are pinned at exactly **2.3.0** for this release.

## 8. The hook's state and handover files

The hook normally stores project state under `~/.irontrellis/projects/<hash>/`, outside the project: the history, its side files, the owner key beside it, session keys and handover records. [Back them up](#2-backups), the keys apart. The project's configuration points to the history, and hashed session ids form the file names.

What the hook writes to the history:

| Hook event | Recorded in the history |
|---|---|
| Session start | For a new session, owner-signed events: the agent, role and appointment if missing, the session admission, and an epoch advance when it fences an earlier session. A resumed session writes nothing |
| Allowed tool call | Nothing, so [`--max-transactions` and budgets](#witness-budgets-and-identifiers) count no hook call |
| Tool call refused by the grants, or by an agent without a current session | A refusal (format 2), signed by the agent's session or, while that session is current, by the hook's own connector session |
| Tool call refused by a protective rule | Nothing |
| Stop or session end | Nothing. The hook can save a separate handover file under `<history>.handovers/`. Even `final: true` does not confirm key release. |

A handover record lists duties, grants, sessions, tenures and the SURVIVES answer. It grants nothing. After an abrupt stop, run [`irontrellis-hook session list`](reference/operator-integrations-platforms.md#inspect-and-release-session-keys). A `live` row can outlast the host session. Confirm the session has ended. With the same configuration, run `irontrellis-hook session release <target>`. For `<target>`, copy the first field after the status, including `--host-id-hex=` when shown. Skip `?` and `released` entries. Keep expired keys private until removed under the retention policy.

The [hook layout and session procedures](reference/operator-integrations-platforms.md) keep the exact file names and commands. A signer that asks a person to approve each signature ([signers, §4](reference/custody-signers.md#4-the-ssh-agent-signer): `ssh-add -c`, or a hardware key with a touch policy) is required when the agent must not grant itself authority; on a host with no person to approve, such a signer refuses every request.

**How long a hook call takes.** A hook that needs the history starts a new process and reads it. Larger histories take longer: see [our measurements](reference/operator-integrations-platforms.md#hook-refusal-records-and-timing).

On [listed installations](../CHANGELOG.md#when-a-tool-check-takes-too-long), the hook aims to refuse after 24 seconds for Claude Code and 96 seconds for Codex. Slow login profiles, stopped processes or full error streams can delay replies. Cursor and the Claude Code plugin lack live verification. Unlisted installations, including Windows, use host timeouts. Codex can allow calls on timeout. Keep its permissions restrictive.

[`HOOK_STILL_WORKING`](reference/operator-integrations-platforms.md#when-a-tool-call-reports-hook_still_working) means the hook could not reserve a place for this tool call. Wait for any earlier work to finish before retrying.

If timeouts recur, check the installation, system load and history. If the verified history has a long tail since the last owner signature, consider signing the current head with `irontrellis repin` in your own terminal.

**The client route is unavailable in this release.** If an older experimental client reports `HOOK_NO_ANSWER`, a decision may have been recorded: check the history before retrying, then follow [the steps](reference/hooks-resident-guard.md#an-older-client-that-reports-hook_no_answer).

### What a program of your account can do

A program that the agent leaves running has your account, like the hook. It can:

- stop the hook's process. Codex lets the call pass when the hook's time is over ([known issue 61](records/KNOWN-ISSUES-r4.md)).
- copy a session key file, so that a second window uses the same session.
- rewrite the approval record, `~/.irontrellis/guard/account.json`.

The protective rules don't stop a program that already runs. See [one OS user is not a boundary](SECURITY.md#one-os-user-is-not-a-boundary).

## 9. Upgrades

Upgrade readers before writers. From 1.0.0-rc.4, follow [the order for each history](reference/upgrade-rc4.md). Verify a copy with the new version before using it on the live history, and require the conformance vectors for the format in use.

New format-2 histories use version set 2.4. Upgrade every reader before upgrading an existing history. Releases 1.0.0-rc.2.3 and earlier cannot open a history upgraded to 2.2 or later.

### Upgrading a format-2 history

Choose a later target. Version set 2.2 adds signed counts of rate-limited refusals. Version set 2.3 also records override dispositions. Version set 2.4 adds storage recovery generations and defines the retention policy record. Retention activation remains unavailable in this release.

```sh
irontrellis upgrade --to 2.4 --dry-run
irontrellis upgrade --to 2.4 --yes
```

- The upgrade is one owner-signed event appended to the same file. Nothing earlier is rewritten. `--yes` is required off a terminal.
- **It is one-way.** Releases 1.0.0-rc.2.3 and earlier then refuse a history upgraded from 2.0, at the upgrade's position (they could never read a 2.1 history). Keep a copy taken before the upgrade if anything still needs an older release.
- It is refused while a succession is in progress: finish the succession or abandon it first.
- Running it again does nothing.
- **If the upgrade is interrupted** (`WRITE_UNCONFIRMED`, or `INVALID_HISTORY: history file has an incomplete record` afterwards), it is an append like any other: run `irontrellis status` first. If the history reads, run the upgrade again; it completes it, or does nothing if the upgrade is already there. If the last line is incomplete, follow [Torn lines and proof-size answers](#torn-lines-and-proof-size-answers) and the last-newline operation in the reference, then upgrade again. There is no automatic repair.

Keep the earlier programs and evidence needed to explain the history. Python and TypeScript verification, and witness and client upgrades, have their own documented compatibility boundaries.

## 10. Remote witnesses

Get the verifier key out of band. Bind the witness at creation, or add it to an existing history and use an independently protected minimum policy to cover older copies. Require HTTPS outside the documented loopback and insecure exceptions; signed-answer freshness and transport confidentiality are separate concerns.

Routine commands are `irontrellis witness status`, `irontrellis witness sync` and witness-aware `verify`. Watch required-answer counts, queued statements, recorded equivocations, `ROTATION_PENDING` and `ROTATION INCOMPLETE`.

For a rotation, inspect the reported outcome. These are distinct states:

- a definite abort;
- an unknown delivery outcome;
- a durable rotation with incomplete delivery;
- an emergency, local-first rotation.

Do not clear pending records by hand, or destroy retired keys while they are still needed for witness delivery. Offline key-event bundles can deliver a recorded rotation to an unreachable witness; they contain signed data, not private keys.

To replace a witness:

1. Add the new witness.
2. Wait until it holds the current head.
3. Unbind the old one.

Copies from before the unbinding still name the old witness. The full commands, side files, alarms, emergency supersede and offline imports are in the [witness operating procedures](reference/operator-integrations-platforms.md) and [WITNESS](WITNESS.md).

## 11. Windows hosts

Restrict directories with ACLs before key creation; use full paths and real executables. The [Windows operating reference](reference/operator-integrations-platforms.md) and [PLATFORMS](PLATFORMS.md) give the ACL, process, retry and encoding rules, and the key-rotation helper's approval. The approval is a record that an administrator knew about and allowed the helper, not a security control: the helper runs with the user's own rights and does only what that user could do.

**Work files on Windows.** `snapshot`, `verify` and `inspect` keep part of their working data in a temporary file under `TEMP` (or `TMP`, if `TEMP` is not set; `TMPDIR` is not read on Windows). The command makes a new folder there, named like `W2f4-winAb12Cd`, and before putting anything in it restricts it to you, administrators and the system. It uses Windows' `icacls.exe` and checks the result; if that fails, the command stops. It then creates the file and removes its name and the folder before writing any data. So the file is private in two ways: no other account can reach it while it has a name, and it has no name while it holds data. A command that is stopped or killed leaves no data behind. At most it leaves an empty folder of that shape, or one holding a small file named `acl` or an empty file named `body`; the next of these commands removes them if they are among the first 4,096 names it reads in `TEMP`; otherwise it says what to do. You may delete such a folder yourself while none is running. That cleanup removes only folders and files of this exact shape whose process has ended and that hold no data; it cannot tell which account made them, and it trusts other programs running under your own account. `TEMP` must be on an NTFS disk on the same computer, on Windows 10 version 1709 or later or Windows Server 2019 or later; otherwise the command stops with `WORK_SPACE_UNAVAILABLE` and says what to change. If Windows still reports the new file busy after the retries, the command stops; run it again. Do not point `TEMP` at a folder where other accounts can delete or rename things, such as one shared with full control for everyone. Administrators and the system can always read your files.

**Cleanup of old work folders on Windows stops at a second limit.** One command handles at most 64 names: old work folders and what is in them. It doesn't report this stop. If many old folders are left, run the command again, or delete them yourself while none of these commands is running.

On Windows `snapshot` flushes each file it writes but not the folders, which Windows cannot flush; NTFS journals folder changes. If Windows itself crashes as a snapshot finishes, run `verify` on it before relying on it; `verify` refuses a snapshot with a missing file.

## 12. Briefings at sign-in

**At handoff, run `irontrellis brief`.** In tmux or screen, your predecessor may have received the automatic briefing. Operators sharing an account share its last-seen position per history on this computer.

At a terminal, the first eligible command in a logon session can report urgent and open items, decisions, rotations and refusals on standard error.

| Command | What it does |
|---|---|
| `irontrellis brief` | Prints the full briefing, or one sentence when nothing happened |
| `irontrellis brief --ack` | Also marks it as seen, so the next briefing starts there |
| `irontrellis brief --exit-status` | For monitoring: exits 0 when nothing needs anyone, 10 with open items, 20 when something needs attention |

Without a terminal, a command can save a report when new items are due. `irontrellis doctor` lists it and `irontrellis brief` mentions it.

A briefing is advisory and not signed. Commands need no acknowledgment. An account can change the records it wrote. If a briefing reports a history mismatch, either the history changed, or the record of what you saw did. Check the history with `irontrellis verify`. See [Sign-in briefings](reference/operator-briefings.md).

*Last reviewed: 09 December 2026. This page is revisited at each release.*
