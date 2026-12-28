# Witness client policy and binding contracts

This page is the exact reference for connecting a history to remote witnesses: the `witness add`, `remove`, `sync` and `status` commands, the policy options, the signed bindings and the side file, and an out-of-band minimum policy that the agent cannot change. It is for the owner or operator of a history. Why and when to use a witness is explained in [The remote witness](../WITNESS.md); the format-2 owner-policy rules are in the [owner-policy reference](owner-policy.md). This page states exact fields, codes, limits and the order of checks; it is not a new audit of the engine or a deployment test.

The four witness reference pages share one section numbering: §4 is the [service reference](witness-service.md), §5 the [client policy](witness-policy.md), §6 and §7 the [findings and rotation reference](witness-operations.md), and §9 and §10 the [protocol reference](witness-protocol.md). §3 and §8 are sections of [The remote witness](../WITNESS.md).

Two distinctions apply throughout. Witnessing a new head needs `quorum` witnesses to hold it; checking a head needs `n − quorum + 1` answers. In sync mode an unreachable witness leaves its statement queued rather than failing the write.

## 5. Connecting a history

### 5.1 The command

```sh
irontrellis witness add https://witness.example.com --verifier-key 'witness.example.com+1a2b3c4d+AX…' --token itw_…
irontrellis witness status
```

A token typed here stays in the shell's history and is visible to other programs while the command runs: [how to give it](../WITNESS.md#5-connect-a-history-and-choose-policy).

**At creation (recommended).** `irontrellis init --witness <url> --verifier-key <key> [--token <token>] [--mode sync|async] [--require-on-open] [--allow-insecure-http]` registers the genesis with the witness **before the history file exists**, then writes the genesis, the principal and the binding (position 2) together, so the first pinned head already covers the binding and no copy of the history exists without it. A witness that refuses the registration (a missing or wrong token: 401 `UNAUTHORIZED`; 400 `INVALID_GENESIS` / `UNSUPPORTED_FORMAT`), serves another key or answers something that does not verify fails the command with `WITNESS_REJECTED`, and nothing is created (not even the key file). A witness that cannot be reached is bound anyway and registered by the first submission. API: `createLocalOwner({ …, witness: { witnesses: [{ url, verifierKey, token? }], mode: "sync" } })`, same behavior.

**Later.** `witness add <url> --verifier-key <key>` (a format-2 history; needs the owner key or its signer) checks everything the witness will have to accept **before anything is written**:

* that it serves that verifier key (`GET /v1/witness`);
* that it registers the genesis;
* that the head it may already hold for the history is a prefix of this copy (`ROLLBACK_DETECTED` otherwise);
* that every head statement it still needs can be signed (the statement for each owner key rotation it has not recorded needs the key that rotation retired, §7: `KEY_UNAVAILABLE` names the positions when a retired key file is missing).

Then it writes the policy to `<history>.witness.json`, brings the witnesses up to the head, records an owner-signed binding carrying the witness's signed REGISTERED receipt (§5.3) and submits the head.

Failures write nothing: `WITNESS_REJECTED` (a refusal, another key, an invalid answer), `KEY_UNAVAILABLE`, `ROLLBACK_DETECTED`, `WITNESS_UNAVAILABLE` (the witness cannot be reached). Only for the last, `--allow-offline` binds it anyway, without a registration receipt: the queue registers it when it answers. Until `witness add` is run again to record the receipt, the binding is flagged (`REMOTE_WITNESS_BINDING_WITHOUT_RECEIPT`), and readers treat its "not registered" answers as unreachable (§3).

Options: `--name <name>`, `--token <token>` (the registration token; kept in the side file, mode 0600), `--timeout-ms <ms>` (per request, default 10000), `--allow-insecure-http` (see [The remote witness §4](../WITNESS.md#4-run-and-maintain-the-service)), and the policy options below. Adding a second witness later extends the policy; running `witness add` again for a witness with a new token is how a refused registration is fixed.

**Moving a bound witness** to a new URL is `witness add <new-url> --verifier-key <same key>`: a new owner-signed `WITNESSES_BOUND` for that key re-binds it in place (editing the URL in the side file does nothing: the binding pins it, §5.3). The policy options given to `witness add` (`--quorum`, `--require-on-open`, `--max-unwitnessed`) are also signed into the binding as its **policy minimum** (§5.3); running `witness add` again with other values writes a new binding that changes it.

`witness remove <url|verifier-key>...` records an owner-signed unbinding (for the witnesses the history binds) and removes them from the policy; copies of the history from before the unbinding still name them, and the witnesses keep what they received. It is an owner write, refused while any witness shows a rollback; `--accept-loss --reason <text>` is the owner's way out of a real loss (§6.2). A witness named by the out-of-band minimum policy (§5.4) cannot be removed here. `witness sync` submits queued statements and rotations now (needs the owner key; exit 1 while they stay queued). `witness status [--no-remote]` shows the policy, the queue, the number of owner key rotations and, per witness, the latest witnessed head, whether its receipt verifies, whether its checkpoint is consistent with the one remembered, how many events it does not hold yet, **whether it has recorded every owner key rotation** (`pendingRotations`: `0` recorded, `n` still pending, `null` not asked), a refused registration (`WITNESS_REJECTED`) and a denied one; it exits 1 on a rollback, a split view, an invalid answer or a refused registration.

From the API: `owner.addWitness(config, update?, { allowOffline? })` and `owner.removeWitness(urlOrKey | urlsOrKeys, { acceptRemoteLoss?, reason? })` do what the commands do ([API §7a](../API.md#7a-remote-witnesses)). The hooks and the gateway need no configuration: they open the history through the core, which reads the side file, the history's bindings and the out-of-band minimum policy.

### Decide what a silent witness may stop

Decide this before `init --witness`. By default, IronTrellis asks the witness before it opens the history, and an answer counts for at most one minute (`cacheMs`).

| Your choice | What a silent witness stops |
|---|---|
| One witness | Everything: reading, granting, withdrawing, and `owner rotate-key --emergency` too |
| Two witnesses with `--quorum 2` | One silent: only an ordinary key change waits; `--emergency` works. Both silent: everything |
| Two witnesses without `--quorum 2` | **One silent: everything.** A second witness alone makes it worse |
| `--no-require-on-open` at creation | Reading, granting, withdrawing and `--emergency` go on, without checking for a newer copy. `verify` fails, and an ordinary key change waits |

**`--quorum 2` isn't the stricter setting here.** Before opening, enough witnesses must answer that none that recorded the latest head could be missed: with two witnesses, `--quorum 1` needs both answers, `--quorum 2` needs one. In general that is the number of witnesses minus the quorum plus 1.

**The price of `--quorum 2`:** while one witness is silent, changes stay "not yet witnessed" until `irontrellis witness sync` reaches it, and an ordinary key change still needs both.

We tried each row on Linux on 26 December 2026. While everything is stopped, only ending the agent's programs on every machine ends its access. Plan that step too.

### 5.2 The policy

The options marked *signed* are also recorded, owner-signed, in the binding as the history's policy minimum (§5.3): the effective policy is the strictest of that minimum, the out-of-band minimum (§5.4), the side file and the caller's options, so nothing on the host can lower them.

| option (CLI / API) | default | meaning |
|---|---|---|
| `--mode sync\|async` / `mode` | `async` | when an owner write submits its head statement: `sync` before the write returns, `async` from a background worker that coalesces to the newest head and retries with exponential backoff and jitter (capped at 30 s, up to 20 retries, then again on the next write or `flush()`). The CLI and the hooks submit before they exit in either mode |
| `--quorum <n>` / `quorum` (*signed*) | 1 | a head counts as witnessed once `n` witnesses hold it. Every check (the first write of a process, `requireOnOpen`, `verify`, each submission round) needs answers from `witnesses − quorum + 1` of them, so it meets at least one of any `quorum` witnesses that accepted the latest head. With three witnesses, quorums 1, 2 and 3 need 3, 2 and 1 answers respectively to check a head, and 1, 2 and 3 to witness it. Rollback or split-view evidence from **any** witness is fatal whatever the quorum |
| `--max-unwitnessed <n>` / `maxUnwitnessedEvents` (*signed*) | 1000 | owner-keyed writers refuse (`WITNESS_UNAVAILABLE`, reason `MAX_UNWITNESSED`) while this many events are not held by a quorum; reads continue. Withdrawing a permission (not lifting a prohibition, nor withdrawing a permission that one is delegated under), epoch advances, terminations, unappointments, budget updates and closures, counterparty retirements, witness removals and checkpoints are exempt from this limit. Writers without the owner key sign no statements and are not limited; the next owner-keyed write covers their events |
| `--require-on-open` / `requireOnOpen` (*signed*) | false | readers confirm with the witnesses before they read (`WITNESS_UNAVAILABLE`, reason `NOT_CHECKED`, until a check succeeds; the CLI, hooks and gateway run the check). Owner writes are refused the same way, revocations and `witness remove` included ([what to do](witness-operations.md#64-a-witness-that-is-gone-for-good)). `init --witness` turns it on. Owner-keyed writers always check before their first write in a process, whatever this says |
| `--cache-ms <ms>` / `cacheMs` | 60000 | how long a `requireOnOpen` reader may rely on an earlier answer (this process's, or an owner-sealed one in the side file, §3) instead of asking again |

**Reader freshness.** The signed binding covers `quorum`, `requireOnOpen` and `maxUnwitnessedEvents`. It leaves `cacheMs` out. To cap the configured window, set `cacheMs` in the out-of-band policy (§5.4). For example, if the local setting is 60,000 ms and the external policy specifies 10,000 ms, the reader uses 10,000 ms. The separate one-second minimum for answers verified in the same process still applies to the open check, so a host's own check followed at once by an open asks once. The owner-sealed cache also feeds the unwitnessed-events count for `maxUnwitnessedEvents`; a stale cache can only raise that count.

For settings that exist only in the gateway's local configuration, such as `cacheMs`, a token or a timeout, restart to apply. An owner-signed binding or unbinding is part of the history and its signed policy applies to the next consequential call on an already open gateway.

### 5.3 Bindings and the side file

A **binding** is an owner-signed `WITNESSES_BOUND` event `{ witnesses: [{ url, verifierKey, name?, allowInsecureHttp?, registration? }], policy }`, and an unbinding a `WITNESSES_UNBOUND` event `{ verifierKeys, policy, acceptedLoss? }` ([HISTORY-FORMAT §10.1](../HISTORY-FORMAT.md#101-binding-remote-witnesses)). The witnesses the history binds are in force whatever the side file says, and every copy of the history from the binding on carries them.

**A bound witness is pinned.** Its URL, verifier key and `allowInsecureHttp` come from the binding **only**. The side file may add a registration token (and a display name) for it; a caller's explicit options may add a timeout and a transport; the out-of-band minimum (§5.4) a token and a timeout. None of them can point the verifier key at another URL (a relay that could answer for it), give it a timeout it cannot meet, or leave it out: a side-file entry with the bound key and another URL is simply ignored. Moving it takes an owner-signed re-binding (`witness add` with the new URL, §5.1).

**The policy minimum.** Every binding and unbinding event carries `policy: { quorum, requireOnOpen, maxUnwitnessedEvents }`, signed with it; the newest one is in force (`boundPolicyOf`). `quorum` is counted over the bound witnesses only (at most their number). The effective policy is the strictest of that minimum, `IRONTRELLIS_WITNESS_POLICY`, the side file and the caller's options: the higher quorum, `requireOnOpen` if any says so, the lower `maxUnwitnessedEvents`. Lowering it takes the owner key (a new binding: `witness add` with the new values; `witness remove` signs the remaining witnesses' minimum). `witness status` shows it (`boundPolicy`, "signed minimum").

**Every bound witness is consulted.** A check (the first owner write of a process, the `requireOnOpen` gate, `verify`, each submission round) needs its answers from each trusted set on its own: from the bound witnesses `bound − boundQuorum + 1` answers (so with the default bound quorum 1, every bound witness must answer), from the out-of-band minimum's witnesses the same with its quorum, and from the whole policy `n − quorum + 1`. Each reachable witness's verified answer must show no rollback (any single one is fatal). Unreachable bound witnesses are handled by the availability policy (§3) within the bound set; a witness added only by the side file can add failures but never substitutes for a bound witness's answer. Raising the side file's `quorum` or adding witnesses to it therefore only makes checks stricter. A `WITNESSES_BOUND` normally carries, per witness, `registration`: the witness's own signed receipt (§9.5) of the `REGISTERED` leaf of this history. A witness that later answers "not registered" contradicts that signature (§6.1). A `WITNESSES_UNBOUND` that accepts a loss carries `acceptedLoss: { reason, heads: [{ verifierKey, head }] }` (§6.2). Replay validates both events in both engines, registration receipts included ([HISTORY-FORMAT §10.1](../HISTORY-FORMAT.md#101-binding-remote-witnesses)); the Python verifier, which does not contact witnesses, reports the bound witnesses and, via `bound_policy_of`, the policy minimum.

The **side file** `<history>.witness.json` (0600, written atomically while its writer holds `<history>.witness.json.lock` for the whole read, change and replace, one writer at a time; the lock is never removed for its age, see the [side-file reference](history-storage.md#13-side-files-and-limits)) holds the policy (including tokens), the last checkpoint accepted from each witness origin, the last witness answers (optionally sealed with the owner key), a recorded split view, and the queue of pending statements and rotations. It is writable by whoever can write the history, so it may only make things stricter (its policy is merged under the binding's pinning and minimum, above): a deleted or rolled-back side file loses queued items (re-derivable from the history and the witnesses, except as §7 says) and split-view detection strength, never a rollback check; a malformed one fails the open with `WITNESS_UNREADABLE` (reason `WITNESS_STATE_UNREADABLE`) rather than being ignored. It also records a refused registration for `witness status` in processes that never register (display only, and only for the exact witness config that was refused). Back it up with the history; it holds no private keys, but it does hold registration tokens (the gateway's `snapshot` strips them from its copy).

### 5.4 An out-of-band minimum policy (`IRONTRELLIS_WITNESS_POLICY`)

Store the policy where the agent’s OS account can read it but cannot change it or its directory. On macOS and Linux, use a regular file owned by root or a separate operator, with no links in its path. For example, use `/etc/irontrellis/irontrellis-witness-policy.json` with mode `0600` or `0644` as appropriate for the reader. Keep both the file and its directory unwritable by group and others. On Windows, use administrator-controlled permissions.

**CLI and gateway.** Set `IRONTRELLIS_WITNESS_POLICY` to the absolute file path in the environment of each CLI or gateway process. Windows hooks still use the host process environment. Use a drive-qualified or UNC path on Windows.

**Hooks on macOS and Linux.** In your own terminal outside the host, set `IRONTRELLIS_WITNESS_POLICY` to the absolute physical path before you preview and confirm each [installation](../../packages/hooks/README.md#upgrade). Keep the same setting for both steps. In the preview, check the path and SHA-256 digest under `proposed.selectors.witnessPolicy`. A value of `null` means no out-of-band minimum was selected. Keep the preview private.

Leave the generated commands intact. Changing the host environment cannot update the approved choice. Review and reinstall each affected entry after changing the path or file contents, adding a minimum or removing one. To remove this selection, unset the variable before both steps. The history’s signed requirements still apply. If the file differs from the approved version, the hook can refuse the call before opening the history.

The file contains a JSON `WitnessPolicy` object.

```json
{ "witnesses": [{ "url": "https://witness.example.com", "verifierKey": "witness.example.com+1a2b3c4d+AX…", "token": "itw_…" }],
  "requireOnOpen": true, "maxUnwitnessedEvents": 100 }
```

When a format-1 or format-2 history opens with witness checks enabled, the store merges the file into its policy as a **minimum**. It adds the listed witnesses, using the minimum’s settings for a witness listed in both places, subject to the [signed binding](#53-bindings-and-the-side-file). It takes the higher `quorum`, uses `sync` if either policy requires it, and enables `requireOnOpen` if either requires it. It takes the lower `maxUnwitnessedEvents` and `cacheMs`. Omitted fields impose no extra restriction.

The side file cannot remove these witnesses. `witness remove` refuses to remove them. `createLocalOwner` and `init` register and bind them too. A restored copy from before a binding is still checked against them, as described in [The remote witness §3](../WITNESS.md#3-limits-that-affect-deployment).

If the selected file is unusable, the store reports `WITNESS_UNREADABLE` with reason `WITNESS_POLICY_UNREADABLE`. Check for a relative path, an unreadable file, invalid JSON or policy fields, or write access by group or others. An explicit `witness: false` skips this check. Some inspections and the hook’s separate refusal recorder use this option. The hook applies the minimum when opening the history for the decision.

The hook’s protective rules check for `IRONTRELLIS_WITNESS_POLICY`, `irontrellis-witness-policy` and the selected file path in tool calls. These rules match text. Keep the file and its directory outside the agent’s control.

### Limits of the client policy

* **The `requireOnOpen` cache window.** A `requireOnOpen` reader may skip the network when it holds a fresh enough answer: one this process verified within `cacheMs` (at least one second), or one an owner-keyed process sealed with the owner key in the side file, no older than `cacheMs` (default 60 000 ms). A copy restored together with a side file holding such a sealed answer is read for at most that long. Unsealed or forged cached answers never skip the check. A round that finds a rollback or a split view seals no answer, so the next opening asks again (a denied registration: [known issue 157](../records/KNOWN-ISSUES-r4.md)). A seal (`irontrellis-witness-cache/1`) signs the witness it was made for: the history, the witness's checkpoint origin, its verifier key and the URL it was asked at, plus the head and the time. So a seal copied, relabeled or moved onto another witness's entry is not accepted, and the reader asks the network. Seals are written and accepted only for witnesses the history binds and those of the out-of-band minimum (§5.4), never for a witness only the side file names. For a bound witness, the origin comes from the verified registration receipt in its binding, never from the side file. A witness bound without a receipt (`--allow-offline`) gets no sealed-cache shortcut at all.
* **A new signed binding on an open handle.** When a handle observes a changed signed witness binding, it requires a fresh network check before its next consequential use, even when `requireOnOpen` is false or an earlier answer remains within `cacheMs`. Once that check succeeds for the current binding, the normal cache window applies again. Earlier verified answers and alarm evidence remain available for rollback and split-view checks.
* **Asynchronous signers seal after the fact, and only when writing.** A signer without `signHashSync` (a KMS or HSM `Signer`, an ssh-agent or command key reference, [CUSTODY](../CUSTODY.md)) seals a cached answer after the side-file update, in a submission round (an owner write, `flush()`, `witness sync`) or a rotation's delivery: the seal is written, under the side-file lock, only while the entry still holds exactly that answer unsealed, and owner writes wait for it. A process that only reads (a hook deciding a tool call, `verify`) never asks such a signer for a seal, since each request could be a person's approval or a hardware touch; it keeps a seal already there for the same answer, and a fresh answer it records is unsealed until the next owner write. A seal the signer fails to give leaves the answer unsealed. Unsealed answers make `requireOnOpen` readers ask the network: this costs latency, not safety.
* **Sync mode reports a rollback after the local append.** In `mode: "sync"` the head statement is submitted after the event is appended locally; if the witness then shows a rollback, the write call throws `ROLLBACK_DETECTED` but the event is already in the file (on the rolled-back copy, and never witnessed). An unreachable witness in sync mode does not fail the write: the statement stays queued.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
