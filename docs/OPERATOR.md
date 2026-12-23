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
| macOS or Linux project | Check the physical project path, policy, history, runtime, launcher and settings. Reinstall if the approved configuration or runtime changes. |
| macOS or Linux user | [Prepare a user policy](reference/operator-integrations-platforms.md#prepare-a-user-policy-on-macos-or-linux) outside all projects. A direct user installation covers every project for that host and precludes separate project policies. |
| Two hosts in one project | Install IronTrellis for each. A host without its own entry is not checked, and the doctor does not tell you. On macOS and Linux, each needs a user installation with its own policy file. See [issue 152](records/KNOWN-ISSUES-r4.md). |
| Claude Code on macOS or Linux | [Compare the record with the files](reference/operator-integrations-platforms.md#check-the-claude-code-installation-on-macos-or-linux). Verify activation in Claude Code separately. |
| Windows | Follow the [Windows preview and write steps](../packages/hooks/README.md#upgrade) for the direct hook. Review host and project settings before trusting them. The earlier configuration lookup still applies. See [issue 77](records/KNOWN-ISSUES-r4.md). |

On macOS and Linux, use one handler per host and physical project. Only the same Claude Code plugin with one runtime pin and identical launch command can use both scopes. Its project policy takes precedence. Check for overlap with `irontrellis doctor`.

Compare history, history ID and policy fields against the host’s user policy when available. Unapproved project configurations block use. Review before removal. An `init` receipt records preparation only. If the doctor reports “origin unverified,” inspect the file before approval.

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

**The directory** must exist, be yours, not be a symbolic link, and not be writable by your group or by everyone (`mkdir -m 700`). Otherwise the command refuses with `COSIGN_DIR_UNSAFE` (`MISSING`, `SYMLINK`, `NOT_A_DIRECTORY`, `NOT_OWNER`, `WRITABLE_BY_OTHERS`, or `TOO_MANY_FILES` above 4,096 names). Share it with the other owners by your own means, for example a shared host where each owner has access, or a synced folder.

**What the command does,** for each event that needs more than your key:

- It writes `<event>.<12 hex>.prepared.json` (mode 0600, never over an existing file). The file holds the event, the history, the previous head, what to sign, how many signatures are needed and who may sign. It holds no key material.
- It prints the line each other owner runs: `irontrellis cosign <file> --key <their owner key file>`.
- It waits, without locking the history, polling once a second, until enough owners have signed. Then it writes the event.

The wait has one deadline for the whole command, `--cosign-timeout` (1 h by default, at most 24 h); a command with several steps, such as a handover, shares it. When the deadline passes, nothing more is written: the command gives `COSIGN_TIMEOUT` and writes `<event>.<12 hex>.expired` beside the prepared file, which stays. The collector checks expiry before accepting a complete set of replies. A backward clock adjustment cannot extend the original wait. If another owner writes while you wait, the event can't be written on top (`HISTORY_CONFLICT`): run the command again, and it prepares a new event and asks again. With `--cosign-dir` the command never retries by itself, because a retry would ask the co-signers again.

**The other owner runs `irontrellis cosign <prepared.json> --key <file> [--yes]`.** It recomputes what is to be signed from the event, the domain and the previous head, and refuses if that doesn't match the file (`COSIGN_PREPARED_INVALID`, `CHALLENGE_MISMATCH`). It then shows the whole event and says what that check shows: the hash you sign is exactly this event after this head. It also says what the check does not show: that this history, head, owner policy or request is current, genuine or authorized. The file's history id, `required`, `signers`, `commandId` and `expiresAt` are shown under one line saying they are NOT verified (JSON `contextVerified: false`). So check your own copy (`irontrellis status`) and who asked before you sign. Off a terminal, `--yes` is required (`COSIGN_CONFIRMATION_REQUIRED`). A key the event doesn't list as able to sign is refused (`COSIGN_NOT_ELIGIBLE`). The signature goes to `<event>.<12 hex>.<key id>.entry.json` beside the prepared file (mode 0600; never over an existing file, `COSIGN_FILE_EXISTS`).

**What the waiting command refuses.** A bad entry is named, never skipped silently, and nothing of the event is written: `COSIGN_ENTRY_INVALID` with `NOT_A_REGULAR_FILE` (a symbolic link, a special file, or over 4,096 bytes), `MALFORMED` (text that doesn't parse is refused once it is unchanged for three reads, so a file still being written is read again; JSON that parses but is not an entry is refused at once), `WRONG_EVENT`, `NOT_ELIGIBLE`, `DUPLICATE_SIGNER` (the command's own key, or one key twice), `BAD_SIGNATURE` or `TOO_MANY_ENTRIES` (more than 64 for one event).

**Automatic checkpoints never wait.** A checkpoint that the checkpoint policy asks for is written automatically only when your key alone can sign it. Otherwise the write that reached it returns at once without it, and `status` and `verify` say "checkpoint due: needs co-signers" (JSON `checkpointDue`). Run `irontrellis checkpoint create --cosign-dir <dir>`.

**Co-signing a counterparty key rebind.** For `counterparty register --allow-key-rebind` and `counterparty rotate --allow-key-rebind`, use a private co-signing directory (mode 0700). The requester shows the operation ID and the number of rounds. Open the first requested round with `irontrellis cosign <prepared-file> --key <your-owner-key> --trusted-history <your-independent-history>`. The independent copy must end at the original head. The existing `--trusted-evidence` and `--replay-history` options also support this check.

Review the proposed keys, ordered events, disposition notice, reason and deadline together. Keep the signer running after confirmation. It checks the complete signed prefix and the unchanged plan before each remaining reply. Local-only rounds need no directory reply. The requester appends the covered events and disposition together after collecting the required signatures.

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

Select a witness in another trust domain, and bind it at creation when possible. To cover copies from before a binding, configure the out-of-band minimum policy where the agent cannot change it. Choose event budgets for histories with a known lifecycle, and distinguish them from format-2 state-record limits. Use permanent, meaningful ids without secrets. Every option and format detail is in the [start and backup reference](reference/operator-start-backups.md).

If a history has no agents, choose a controller name that starts with neither `grant-sha256:` nor `tenure-sha256:` before creating the first agent (known issue 144).

**Upgrading:** stop every writer of a history before switching versions; never run 1.0.0-rc.3.1 or earlier beside a later release ([witness operations, section 6.3](reference/witness-operations.md#63-the-witness-state-files-lock)).

## 2. Backups

Back up from a quiescent state, with writers stopped. Keep old verified copies: a shorter, internally valid chain can still have lost revocations.

| Material | Backup rule |
|---|---|
| History, `.head`, applicable `.anchors` and `.witness.json` | Keep the matching set together; the witness state can contain registration tokens |
| Owner key or signer reference | Protect it separately; a history snapshot is not a key backup |
| Committed next key | Keep offline copies, outside the agent host and its ordinary backups |
| Retired owner keys | Keep them protected and offline; a witness missing a rotation, including one added later, may still need an old-key statement |
| Session keys and gateway storage | Preserve them separately when a restore must resume those sessions or answer retained job outcomes |
| Pending rotation files | Do not back them up or restore them independently of the recorded rotation state |

A gateway snapshot excludes owner and session keys, so by itself it cannot restore the ability to write control events. The [complete backup inventory](reference/operator-start-backups.md) explains side files, consistent snapshots, incomplete lines and separate key custody. Treat snapshots as sensitive until their contents have been checked before distribution.

Verify every restore before starting a writer. With witnesses, the restored copy must contain the witnessed head; the witness cannot supply the missing events. A backup that fails verification is not a usable recovery copy.

## 3. Verification and anchoring cadence

For a chosen history, the CLI's global `--history` option makes the target explicit:

```sh
irontrellis --history ./history.jsonl verify --json
irontrellis --history ./history.jsonl status
irontrellis --history ./history.jsonl witness status
```

Decide on `ok` (for `verify` and `witness status`, the exit status says the same; `status` exits 0 unless it refuses to open the history, as on `ROLLBACK_DETECTED`), then inspect the failures and notes.

### Check the identity, not only the chain

An auditor, or anyone checking a history they did not write, should always pass the history id and the first owner keys that the history's owner published, taken from a source outside the file:

```sh
irontrellis --history ./history.jsonl verify --expect-history-id 0x… --expect-owner-key 0x…
```

| Without the published values | With them |
|---|---|
| Verification reads the history id and owner keys from the file itself. A substitute history (the same events re-signed under keys of its author's own) verifies cleanly, and the report says that the identity was not confirmed. | A different history is refused with `HISTORY_ID_MISMATCH` or `OWNER_KEYS_MISMATCH` before anything else is checked. |

As the owner, publish what `irontrellis init` (or `irontrellis-hook init`) prints at the end under "Publish these": the history id and the first owner keys, with the command a reader runs. `verify` shows the same values. Publish them somewhere readers can check independently of the file.

Verify a copy that nothing else writes to. With the published values, `verify` also reads the file again after the verification: if it is now another history, or no longer has the verified head on its chain, `verify` refuses with `HISTORY_CHANGED`. Events appended to the same history in between are not refused.

### Cadence

Run verification after a restore, and on a schedule that alerts on failure. A busy gateway may need hourly checks; a slower ledger may use daily checks. These are operating choices, not performance guarantees.

The hook's refusals and the gateway's records are signed by session keys only, so they have no owner attestation or witness statement until the next owner write; sooner, `irontrellis repin` attests the current head and `irontrellis witness sync` brings the witnesses up to it ([SECURITY](SECURITY.md) §3). Read `verify`'s notes for a carried earlier attestation or an unwitnessed tail.

### Anchors and other verifiers

Supply independent anchor-log copies with `--anchors-file` where appropriate: an anchor kept only beside the history can be restored with it. A remote witness is consulted by witness-aware verification; an ordinary reader is not necessarily a live network check.

The frozen Python verifier is an additional implementation check for legacy and format 1; it reads no format-2 file. It checks the chain and signatures but does not read the local `.head` or `.anchors`, so a truncated valid prefix can pass it. Keep the local pin, anchor and witness checks too.

`anchor` attests a head and records an anchor receipt. `anchor --kind rekor` needs `--url` and a pinned `--log-key`; `anchor verify` checks its receipts offline ([the Rekor anchoring reference](reference/anchoring-rekor.md)). `repin` advances an owner attestation when a valid pin carries an earlier prefix; it refuses evidence of rollback rather than blessing a possibly shortened history. `--accept-rollback` records the acceptance of a loss, and is reserved for an understood incident.

Flush asynchronous signer and witness work before a short-lived process exits: a signature or network error after an append can leave the event durable. See [verification, pins and cadence](reference/operator-start-backups.md) and [API error handling](API.md#11-errors).

## 4. Owner keys: what is and is not supported

A rotation changes the owner-key set for subsequent positions. It does not invalidate earlier control events, or protect a copy cut back to before the rotation. Retired key ids and credentials cannot simply be reused. Policy-enabled histories must also satisfy their current quorum, counting, floor, time and commitment rules.

Lost or stolen owner keys are replaced with a recovery rotation, written by `irontrellis owner recover` when the owner policy allows it ([4.3](#43-recovering-lost-or-stolen-owner-keys)).

Legacy and format-1 histories remain read-only after key recovery. [Migrate to format 2](MIGRATION.md) with `irontrellis migrate <source> <target>`. Migration uses a plan, fences the source and can resume. A format-1 source already migrated from legacy returns `MIGRATION_UNSUPPORTED` (`SOURCE_ALREADY_MIGRATED`). The legacy-to-format-1 command is historical.

Source names starting with `grant-sha256:` or `tenure-sha256:` carry over as legacy names.

### 4.1 Pre-rotation: committing, storing and using the next key

These commands write to a format-2 history and must satisfy its owner policy.

1. Inspect `irontrellis owner status`. Record the committed next-key digest with the offline copy.
2. If the current epoch has no commitment, `irontrellis owner commit-next-key` can add one. It refuses an epoch that already has a commitment.
   For a commitment with `--emergency` or `--reset-policy` that needs multiple signatures, pass `--cosign-dir <private-directory>`. Each co-signer opens the first required request with `irontrellis cosign <request> --key <owner-key> --trusted-history <independent-history>`. The outgoing policy governs the commitment. The incoming policy governs each disposition. The writer stages the next key after signature collection and appends the complete batch together. A timeout or a change to the original head ends the attempt. If a witness may already have accepted the sealed batch, reconciliation uses the original signatures.
3. Keep the next key offline, or commit to a public key whose private half is held elsewhere. Keep two protected copies where applicable.
4. Rotate with the committed key and a reason, `irontrellis owner rotate-key [--next-key <file>] --reason "<why>"`. For example:

   ```sh
   irontrellis owner rotate-key --next-key /media/offline/history.jsonl.owner-next-key.json --reason "scheduled rotation"
   ```

   For a full owner replacement with `--emergency` or `--reset-policy` under a multisignature policy, pass `--cosign-dir <private-directory>`. Each additional outgoing owner approves the rotation using an independent history. If the old epoch committed to a next key, the requester proves possession of that key. The incoming owner signs each override disposition against the preceding record.

5. Inspect the result. The revealed key is now a current owner key; label or dispose of its old offline copy accordingly. Move the freshly committed next key offline.
6. Check the `checkpoint` line. A key change writes one checkpoint signed by this host's owner key, and an open holding a key that signed a checkpoint resumes from it instead of replaying the whole history. Each owner key still without such a root (for example a recovered key on another machine, or every key when the policy needs co-signers for a checkpoint) is named on a `ROTATION_CHECKPOINT_MISSING` line: run `irontrellis checkpoint create` with that key signing, as the owner key or as a co-signer (`--cosign-dir <dir>`). `status`, `verify` and the coding-agent hook's session-start message show the same notice until each named key has a root. Nothing is invalid meanwhile; an open holding such a key is only slower.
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

### 4.3 Recovering lost or stolen owner keys

With `recovery: "COMMITTED_NEXT_KEYS"` in the owner policy, the committed next keys (kept offline) can replace the owner keys. The 1.0.0-rc.3 CLI records a signed disposition in the same append as every recovery. If either policy requires multiple disposition signatures, use the directory workflow described below. Name each remotely held committed key with `--reveal-elsewhere <keyId>=<public key>`. The first round stays open until each of those keys proves possession and the outgoing rotation quorum is satisfied.

The preview and confirmation list each disposition in append order and identify its signer. The CLI prefers a kept local owner key if it qualifies as HUMAN under the recovered policy at the event timestamp. Otherwise it uses the first locally revealed key that qualifies. Every revealed key must still prove possession for the rotation.

When both policies allow a single disposition signature, you can keep an eligible local owner with `--keep-owner-key` and collect a revealed key’s proof with `--reveal-elsewhere` and `--cosign-dir`. With a bound witness, the surviving current owner can sign the witness statement while the remote key proves possession. If all revealed keys are held elsewhere and this process holds no current owner key, the preview and the write both report `RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES` before publishing a signing request.

When co-signing a prepared control event, verify its base with your own independently obtained copy using `irontrellis cosign <prepared> --key <your-key> --trusted-history <your-history>`. The CLI checks the terminal history ID, domain, position and hash, derives the eligible owners and threshold, and shows the file used. A copy that ends before or after the requested position cannot establish the requested base. Refresh your evidence through your established source if the heads differ.

If the requester supplies replay bytes, select independent evidence with `--trusted-evidence <file> --replay-history <history>`. You can use an owner-attested pin, a signed owner head statement, a signed state checkpoint, or a witness HEAD inclusion receipt. For a receipt supply `--witness-verifier <key>` from your own witness configuration. The approval screen lists the signing keys and marks the requester. A requester-only signature cannot establish an independent base. Use your own signed pin or replica, a separately pinned witness, or a checkpoint with another signature. To use a statement from a third owner when the request carries no authenticated requester identity, confirm the requester's key ID through your own channel and pass it with `--requester-key-id <keyId>`. Keep the source files stable through signing.

Key recovery is impossible at version set 2.0, 2.1 or 2.2 (the history's format-2 rule version; [section 9](#upgrading-a-format-2-history)): none can record the signed recovery disposition. Upgrade while you still hold your owner keys. Check that every reader supports 2.4, then run `irontrellis upgrade --to 2.4` with the current policy’s required signatures. The upgrade is one-way. Until then, status, doctor and verify warn. Owner-keyed commands offer the upgrade on a terminal and print the warning in scripts. You can decline and continue an ordinary write. For a script that runs in a pseudo-terminal, pass `--no-upgrade-offer` or set `IRONTRELLIS_NO_UPGRADE_OFFER=1`. The warning still goes to stderr. An explicit `--upgrade-offer` restores the prompt for that invocation. Enabling `COMMITTED_NEXT_KEYS` or running `owner commit-next-key` requires version set 2.3 or later.

For a multisignature recovery, pass `--cosign-dir <private-directory>` to collect additional approvals for the recovery rotation or its dispositions. A current owner can approve the rotation from another process. A retained owner or a revealed key can stay attached for the disposition rounds. If all keys are held elsewhere and there are no witnesses, the requester can collect replies without signing. Each holder must check its own history and approve the rounds that require its key. The dry run shows which keys sign each disposition locally and how many additional approvals it needs. Each additional signer opens the first request that needs their key with `irontrellis cosign <request> --key <key-file> --trusted-history <independent-history>`. The co-signer verifies the signed recovery from that history before approving the disposition. A scope with multiple override flags records each disposition in the same append.

If the disposition rule prevents recovery and enough current owner keys remain to approve an ordinary rotation, use `irontrellis owner rotate-key` with the committed next key, a fresh next commitment and `--cosign-dir` for co-signers. This replaces the owner set with one key. For a non-default policy, supply an explicit `--owner-policy` valid for that resulting set. Only `--emergency` and `--reset-policy` make this rotation an override. Without the required current quorum and rotation material, the 1.0.0-rc.3 CLI cannot recover this history under those conditions. Keep the committed next keys safe.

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
- `RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES`: no verified evidence for some witness, the witnesses are off for the command, no revealed key signs on this machine, or a witness does not accept such a statement (the command names it);
- `WITNESS_UNREADABLE`: the operator's minimum policy or the side file can't be read.

What to do then:

1. If the statements for the missing heads were signed before the keys were lost (they wait in `<history>.witness.json`), run `irontrellis witness sync`, then recover.
2. Otherwise, recover from a copy of the history taken at the last head every witness held, or with a surviving current owner key.
3. A witness you no longer need is removed where it is configured. One that is only in the history's side-file policy (not bound) can be removed with `irontrellis witness remove`, which can still be refused. A `witness` option passed to the programming interface, or the operator's minimum policy, must be changed at its source by whoever controls it; `witness remove` cannot override the minimum.
4. Under bound witnesses that are older, ask their operators to upgrade them. Failing all of these, start a new history and keep this one as evidence.

Two more rules apply to a pure recovery:

- **Format 2 only.** The command refuses any other format before anything is signed, and the witnesses accept a statement by a revealed key only for a format-2 history (`RECOVERY_SIGNER_FORMAT`).
- **A human signer.** The revealed key that signs the witness statement must count as a human signer at that time under the owner policy in force before the recovery: under `humanFloor: ATTESTED` it needs a current attestation (`WITNESS_SIGNER_UNQUALIFIED` otherwise). Sign with a revealed key that has one.

If a leaked key pushed heads to a witness after your current head, the recovery supersedes them, only from that head and only if your copy has nothing after it. The witness keeps the superseded heads as evidence (`irontrellis verify` notes `REMOTE_WITNESS_SUPERSEDED`).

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

**Plan a successor before a limit forces one.** `irontrellis doctor` advises a successor history at about 500,000 events or 500 MiB, and fails a history within 10% of its hard file limit, where writes stop with `HISTORY_FILE_LIMIT`. To move on, create a new history with `irontrellis init`, re-create what is still live, and keep the old one as a read-only archive.

### 5.1 Format-2 cost and caches

The snapshot and its journal are caches. Corruption can require a full replay and a rebuild; oversized snapshots are discarded under the documented limits.

`<history>.reader-pins` is a cache too: what it holds and when it is safe to delete are in [reader pins](reference/operator-monitoring-incidents.md#reader-pins).

Run `irontrellis checkpoint ensure` regularly so that a usable signed root is never far behind the head: it records a checkpoint only when the newest root this owner key can resume from is more than 128 records behind (`--max-distance`, 1 to 255), or when there is none.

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

A process ended for lack of memory leaves the history as any crash does: every complete record stays valid; an append that had not started leaves no event; one that finished may have recorded its event without printing a result; one cut short may leave an incomplete last record, which every reader refuses until it is repaired by hand ([Torn lines and proof-size answers](#torn-lines-and-proof-size-answers)).

A hook session start that runs out of memory part way leaves one of five states: no change to the history; a completed fence with no new session; a key file with no admitted session; a completed admission with its key; or an incomplete last record. None of them turns a key that was not admitted into authority: the history, not the key file, decides whether a session exists. The next session start reclaims the lock the ended process left and admits once. What it can cost is availability: the incomplete record needs the repair above, and on a history too large for the hook's heap every session start may run out of memory again.

## 6. Incident playbook

Preserve evidence, and find out whether a write may already be durable before retrying. The [complete incident reference](reference/operator-monitoring-incidents.md) contains every verification code and the recovery commands.

| Incident | First response |
|---|---|
| Pin missing, malformed, invalid or ahead of the file; anchor shows a later head | Stop writers; compare matched backups and independent anchor and witness evidence |
| Witness ahead, or on another fork | Find a copy containing its latest head; a local `--accept-rollback` does not override it |
| Witness split view or invalid response | Investigate its key, endpoint, consistency evidence and storage; do not classify invalid evidence as ordinary unreachability |
| Invalid history or control signature | Preserve the damaged copy and restore a verified one; any valid-prefix salvage is an explicit loss procedure |
| Compromised owner key | Rotate under the applicable policy and commitment, or recover with the committed next keys (4.3); deliver the rotation, review suspect changes and revoke them |
| `ATTESTED_STATE_ROOT_MISMATCH` or `ATTESTED_HEAD_COMMITMENT_MISMATCH` | The owner key signed a state or head this history does not have. Keep the file named in `detail.reason` (pin, anchor log or `.reader-pins`) as evidence, then handle it as a compromised owner key. For `READER_PIN`, every command that opens the history stops with this error until `<history>.reader-pins` is moved aside; it is disposable, so the next open replays in full |
| Compromised session key, or an admitted agent that misbehaves | Advance the agent's epoch, admit a fresh session and review the affected grants: [the steps](#when-an-admitted-session-or-agent-misbehaves) |
| Stale writer lock | Confirm the writer is dead before removing the lock by hand; never remove a possibly live writer's lock |
| Capacity refusal | Follow the relevant event, state or file limit; arrange a successor when required |
| `WRITE_UNCONFIRMED` or unknown job outcome | Verify and reconcile the existing identity; do not invent a new business key to force a retry |

### When an admitted session or agent misbehaves

An agent you admitted can go wrong. It may flood the history with records, write things you did not expect, or sit behind a gateway that will not stop. Every record it signs is valid, so nothing rejects its writes for you. **This release sends no automatic alert and writes no automatic report.** You learn of trouble only when a person, or a job you schedule, runs the commands below. The gateway's per-minute limits guard one host; they do not limit what a session may write to the history (known issue 100 in the [known issues](records/KNOWN-ISSUES-r4.md)).

**1. Notice it.** Run these on a schedule and compare each result with the last:

```sh
irontrellis status
irontrellis capacity
irontrellis doctor <history>
irontrellis-mcp-ops inspect --config <gateway.json>
```

| Where | Sign of trouble |
|---|---|
| `status` | `events`, `sessions` or `intents declared` climbing faster than the work explains; a line `rate-limited refusals of <agent>` |
| `capacity` | `remaining` falling; `can declare a job` reads `no`; a mode other than `OPEN` |
| `doctor` | `RATE_COUNTS_PENDING`: counts of refusals past the rate limit are waiting to be signed into the history |
| `inspect` (a gateway case: its history file plus its private record directory) | `eventCount`, `declaredJobs` or `recordFiles` climbing; the warning `CAPACITY_CONTROL_ONLY` |
| The gateway's own error output | `INPUT_REFUSED` or `FRAME_TIMEOUT`, after which it exits: its client sent more than 1,024 messages in 60 seconds, or an oversized, invalid or unfinished message |
| The answer to a gateway call | `UPSTREAM_RATE_LIMIT`: an upstream server passed one of its two rate bounds |

Then `irontrellis handover <agent>` lists one agent's sessions, grants and open duties.

**2. Stop it at once.** If writes are flooding in right now, stop the process first: IronTrellis has no command that stops one. A gateway closes cleanly and releases its lease on SIGTERM, or when its input ends. A request it has already sent to an upstream server cannot be recalled. Then one owner write stops every session the agent holds, wherever it runs:

```sh
irontrellis epoch advance <agent> --from <n> --to <n>
```

`--from` is the agent's current epoch, which `handover` shows beside each session. `--to` is the next number. From that event on, the earlier sessions' keys cannot write again: any record such a session signs is refused (`SESSION_FENCED`), and a gateway answers `RUNTIME_NOT_CURRENT` on its next call. The command still works while capacity reads `CONTROL_ONLY` or `RESERVED`.

Refusal records of the fenced agent's calls can still be written, by the hook's or the gateway's own session, up to the refusal rate limit. Past it they are counted, not recorded one by one (section 5.1).

**3. Fence it.** The epoch advance shuts out the old session keys for good: a session keeps the epoch it was admitted in, and epochs only go up. Now close the other ways back in.

- **Grants.** `handover` lists the agent's grants. Withdraw each one it should not keep, with either command:

  ```sh
  irontrellis revoke <id>
  irontrellis-mcp-ops revoke --authority <id> --config <gateway.json>
  ```

  A revocation alone does not stop a session that is still current from writing: a refused call can still be recorded.
- **An agent under the coding-agent hook.** The epoch advance does not keep it out. When a new session starts, the hook admits a fresh session for its agent with the owner key (section 8), and the hook has no setting that refuses one agent. To keep the agent out, stop or disable the hook host or route for that agent, and revoke its grants. Revoking the grants alone makes its calls be denied; it does not stop a fresh session from being admitted (known issue 106).
- **Any other host that holds the owner key** can admit a fresh session too. Stop it before you rely on the fence.

**4. Check that the fence holds.**

```sh
irontrellis handover <agent>
irontrellis authorize --actor <agent> --action <name> --resource <id>
irontrellis verify
```

- `handover` marks the old session `not current`.
- `authorize` exits 2 (DENY) for an action whose grant you revoked.
- `verify` still exits 0: the history is sound.
- Two runs of `status`, a few minutes apart, differ only by your own writes and by refusals a host recorded.
- One call through the gateway answers `RUNTIME_NOT_CURRENT`.

**5. Resume.** Find the cause first. Then:

1. Admit a fresh session in the agent's new epoch, with a new session id, key id and key:

   ```sh
   irontrellis session admit <id> --agent <a> --epoch <n> --key <keyId> --expires <t> --new-key <file>
   ```

2. Replace each revoked grant with `irontrellis grant` under a new id. A revoked grant stays revoked.
3. For a gateway, close each job that was admitted but never started with `irontrellis-mcp-ops reconcile-fenced --operation <id> --config <gateway.json>` (see [Reconcile a lapsed admission](../packages/mcp-gateway/docs/OPERATIONS.md#reconcile-a-lapsed-admission)). Point `session` and `keyFile` in `gateway.json` at the new session, then start the gateway again. If the start is refused with `HOST_ALREADY_OWNED`, confirm that the old process is gone and run `irontrellis-mcp-ops recover-dead-host --config <gateway.json>`.
4. If `capacity` does not read `OPEN`, the flood used up the history's room and new work stays refused. Plan a successor history (section 5).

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

A reader that meets a line a live writer on this host is still appending waits up to 2 seconds for it, then reads normally or reports `STORE_BUSY` naming the writer. A torn final line with no live writer has no automatic repair command. Stop writers and preserve the damaged bytes before following the reference's last-newline procedure, then verify. If the pin does not match, investigate broader loss.

An `OUTPUT_LIMIT_EXCEEDED` answer is not an ALLOW: refine the question, or use the documented prefix or migration route.

### A legacy or format-1 line that is not as it was written

From 1.0.0-rc.3, a legacy or format-1 history is read only if every line is exactly as it was written. A refused line gives `INVALID_HISTORY` with "record N: duplicate key", "record N: not in canonical form" or "record N: line ending differs from record 0", followed by a plain explanation. IronTrellis does not change the file. To see every affected line at once:

```
irontrellis --history ./history.jsonl verify --report-lines
```

It reads the whole file and writes nothing. For each affected line it gives the line number and the record number a refusal names, and says whether the record hash still matches. IronTrellis has not changed the file, and this release will not read it until these lines are as they were written. Where the record hash matches, the recorded events are intact and only how the line is written differs. Where it does not match, the content was changed. Restore the original from a backup or snapshot.

## 7. The gateway operator command

`irontrellis-mcp-ops` provides `inspect`, `revoke`, `snapshot`, snapshot `verify` and `recover-dead-host`. A consistent snapshot and separate key backups serve different purposes. On macOS, `snapshot` and `verify` need every directory above the case and the snapshot to be writable only by you or root; a process running as the same user could still swap a directory and restore it between two checks, so stop such processes while a snapshot runs (Linux has no such gap). Take backups with writers stopped, and preserve the gateway storage that records attempts and replies.

After a crash, reconcile the original job identity. Previously run work can return `RECONCILIATION_ONLY` or `OUTCOME_UNKNOWN`; it must not be sent again under a new business key. The [gateway reference](reference/operator-integrations-platforms.md) keeps the command flags, the snapshot inventory and the lease behavior. The MCP SDK packages (`@modelcontextprotocol/client` and `@modelcontextprotocol/server`) are pinned at exactly **2.3.0** for this release.

## 8. The hook's state and handover files

The hook normally stores project state under `~/.irontrellis/projects/<hash>/`, outside the project: the history, its side files, the owner key beside it, session keys and handover records. They need their own backup policy. The project's configuration points to the history, and hashed session ids form the file names.

What the hook writes to the history:

| Hook event | Recorded in the history |
|---|---|
| Session start | For a new session, owner-signed events: the agent, role and appointment if missing, the session admission, and an epoch advance when it fences an earlier session. A resumed session writes nothing |
| Allowed tool call | Nothing |
| Tool call refused by the grants, or by an agent without a current session | A refusal (format 2), signed by the agent's session or by the hook's own connector session |
| Tool call refused by a protective rule | Nothing |
| Stop or session end | Nothing. The hook can save a separate handover file under `<history>.handovers/`. Even `final: true` does not confirm key release. |

A handover record lists duties, grants, sessions, tenures and the SURVIVES answer. It grants nothing. After an abrupt stop, run [`irontrellis-hook session list`](reference/operator-integrations-platforms.md#inspect-and-release-session-keys). A `live` row can outlast the host session. Confirm the session has ended. With the same configuration, run `irontrellis-hook session release <target>`. For `<target>`, copy the first field after the status, including `--host-id-hex=` when shown. Skip `?` and `released` entries. Keep expired keys private until removed under the retention policy.

The [hook layout and session procedures](reference/operator-integrations-platforms.md) keep the exact file names and commands. A signer that asks a person to approve each signature ([signers, §4](reference/custody-signers.md#4-the-ssh-agent-signer): `ssh-add -c`, or a hardware key with a touch policy) is required when the agent must not grant itself authority; on a host with no person to approve, such a signer refuses every request.

**How long a hook call takes.** A hook that needs the history starts a new process and reads it. Larger histories take longer. On 12 December 2026 we measured allowed Claude Code adapter calls outside the host on one Linux VM (Intel Xeon Platinum 8272CL, Node 24.22.3, 1.0.0-rc.3, about 1 KB per record). Excluding each group’s first call, medians were 1.4 seconds at 10,000 records and 9.0 seconds at 100,000 if written before session start, or 6.1 and 54 seconds respectively if written during the session.

On [listed installations](../CHANGELOG.md#when-a-tool-check-takes-too-long), the hook aims to refuse after 24 seconds for Claude Code and 96 seconds for Codex. Slow login profiles, stopped processes or full error streams can delay replies. Cursor and the Claude Code plugin lack live verification. Unlisted installations, including Windows, use host timeouts. Codex can allow calls on timeout. Keep its permissions restrictive.

[`HOOK_STILL_WORKING`](reference/operator-integrations-platforms.md#when-a-tool-call-reports-hook_still_working) means the hook could not reserve a place for this tool call. Wait for any earlier work to finish before retrying.

If timeouts recur, check the installation, system load and history. If the verified history has a long tail since the last owner signature, consider signing the current head with `irontrellis repin` in your own terminal.

**The client route is unavailable in 1.0.0-rc.4.** If an older experimental client reports `HOOK_NO_ANSWER` after sending a request, it cannot establish whether a decision was recorded. “Some files may have been written; check the history with irontrellis status.” Check before retrying, even if no operator line appears. Stop the old daemon, reinstall the ordinary hook and run `irontrellis doctor` from the same installation. The [resident guard guide](reference/hooks-resident-guard.md) explains the version checks and shutdown counts.

## 9. Upgrades

Upgrade readers before writers. Verify a copy with the new version before using it on the live history, and require the conformance vectors for the format in use.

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

**Work files on Windows.** `snapshot`, `verify` and `inspect` keep part of their working data in a temporary file under `TEMP` (or `TMP`, if `TEMP` is not set; `TMPDIR` is not read on Windows). The command makes a new folder there, named like `W2f4-winAb12Cd`, and before putting anything in it restricts it to you, administrators and the system. It uses Windows' `icacls.exe` and checks the result; if that fails, the command stops. It then creates the file and removes its name and the folder before writing any data. So the file is private in two ways: no other account can reach it while it has a name, and it has no name while it holds data. A command that is stopped or killed leaves no data behind. At most it leaves an empty folder of that shape, or one holding a small file named `acl` or an empty file named `body`; the next of these commands removes them if they are among the first 4,096 names it reads in `TEMP`; otherwise it says what to do. You may delete such a folder yourself while none is running. That cleanup removes only folders and files of this exact shape whose process has ended and that hold no data; it cannot tell which account made them, and it trusts other programs running under your own account. `TEMP` must be on an NTFS disk on the same computer, on Windows 10 version 1709 or later or Windows Server 2019 or later; otherwise the command stops with `WORK_SPACE_UNAVAILABLE` and says what to change. If antivirus or indexing holds the new file over 3 seconds, the command stops; run it again. Do not point `TEMP` at a folder where other accounts can delete or rename things, such as one shared with full control for everyone. Administrators and the system can always read your files.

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
