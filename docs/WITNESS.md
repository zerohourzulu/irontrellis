# The remote witness

An IronTrellis (formerly Continuity) history is a hash-chained, signed file. Hashes and signatures catch edits, but not a rollback: anyone who can write the file can put back an older, genuine copy. A remote witness is a small service, run somewhere else, that remembers the latest owner-signed head of each history it serves. An honest owner process consults it before signing an extension, and a network-aware verifier compares the local file with the witness's latest head.

## 1. Move rollback evidence elsewhere

Suppose an agent's grant to pay invoices is revoked on Monday. On Tuesday, someone who controls the agent's host copies back Friday's backup: every line genuine, every signature valid, and a pin the owner really attested on Friday. Replay accepts it, and the revocation is gone. Nothing inside the file shows the loss, because nothing in it is false; it is only old. To check a copy that you received, see [Is this copy complete?](OPERATOR.md#is-this-copy-complete).

The pin and the local anchor log protect only evidence the attacker cannot replace. A witness keeps the remembered latest head in another trust domain. If the history above was bound to one, the witness still holds Monday's head. The next owner write, a `verify`, or a reader whose policy requires an open check asks the witness, finds that it holds a head past the end of the file (`WITNESS_AHEAD`), and stops.

Run the witness where the agent's host cannot rewrite its log or use its checkpoint key. The server is `@ramex-labs/irontrellis-witness`; the Core client serves the CLI, hooks and gateway.

## 2. Why chaining works

The witness accepts an owner-signed statement only when its `previous` matches the latest head it holds. Honest owner code signs that statement only after obtaining the witness's head in this process and checking that it is a prefix of the history being extended.

```mermaid
sequenceDiagram
    participant O as Owner process
    participant W as Remote witness
    O->>W: Before signing: your latest head? (fresh nonce)
    W-->>O: Signed latest note: the head it holds, bound to the nonce
    Note over O: Check the note with the pinned verifier key.<br/>Is that head a prefix of this file?
    O->>O: Append the event under the writer lock
    O->>W: Owner-signed head statement, previous = the witness's head
    Note over W: Accept only if previous is its latest head
    W-->>O: Receipt: the statement is in its log
```

The prefix check, the stated head and the signature all use one replayed state under the writer lock. If that state no longer contains the head this handle previously appended or checked, `FILE_CHANGED_UNDER_WRITER` is a sticky rollback alarm: a file swap must not be laundered into a new signed branch.

A receipt proves inclusion, not freshness. So history responses bind a fresh client nonce in a witness-signed latest note, and the client checks the configured verifier key, history, origin, nonce and returned head. A replayed genuine old answer fails that check. See the [latest-note format](reference/witness-protocol.md#98-latest-notes-freshness).

## 3. Limits that affect deployment

**Established:** the witness and client rules of this release (including the recovery signer and the supersede-pending rule), operational recovery and protocol checks. **Not established:** that recorded events are true, safe owner custody, recovery of unwitnessed events, or one globally consistent view from a malicious witness. The limits below make those trust assumptions explicit. Read the older format-1 procedures and the documented format-2 policy extensions with the [owner-policy reference](reference/owner-policy.md). This page is not an audit of the engine.

- **Stolen keys:** a witness does not stop someone using an authorized owner key. Rotation, protected next keys and delivery of the rotation matter.
- **Unwitnessed tail:** events after the latest witnessed head may exist only locally. Back up the history; witnessing is not replication.
- **Writes without the owner key:** what the coding-agent hook and the gateway write with a runtime session's key, such as recorded refusals, stays unattested and unwitnessed until the next owner write. `irontrellis witness sync` submits the head sooner, and `irontrellis repin` attests it.
- **Outages:** without `requireOnOpen`, owner writes queue until `maxUnwitnessedEvents` and readers continue. With it (the `init --witness` default), both stop once the last answer is older than `cacheMs`, revocations included ([what to do](reference/witness-operations.md#64-a-witness-that-is-gone-for-good)). They also stop when a witness that the check needs refuses a head statement, even if it answers ([known issue 171](records/KNOWN-ISSUES-r4.md)).
- **Caches:** `requireOnOpen` readers may use a recent verified or owner-sealed answer within `cacheMs`. Owner writes always ask the witnesses (ignoring `cacheMs`) before a process's first owner write; if none can be reached, the write is refused under `requireOnOpen` once the last answer is older than `cacheMs`; otherwise it goes ahead with its statement queued, up to `maxUnwitnessedEvents`. Runtime writes (agent sessions, hooks, the gateway) rely on the open check, which a fresh owner-sealed answer can satisfy, and on that bound. A cached answer can only add a refusal (a cached head that is not a prefix of this history is reported as rollback evidence); beyond the `requireOnOpen` shortcut, it never stands in for a witness's live answer.
- **Split views:** remembered checkpoints and consistency proofs detect contradictions a client sees, not a hidden view it never receives. Use independent operators when that concentration of trust is unacceptable.
- **Older unbound copies:** adding a binding later cannot make a pre-binding copy name it. Bind at creation, or supply an out-of-band minimum: once a reader names the witness in `IRONTRELLIS_WITNESS_POLICY`, `verify` refuses such a copy too.

Less common cases:

- An aborted prepared rotation can still be replayed to a witness at its old head; recovery refuses without the staged keys and raises an alarm.
- Receipt-less bindings do not get a sealed-cache shortcut.
- A side-file rollback can weaken remembered split-view evidence, and a party that controls both hosts defeats their separation.
- Python history verification (legacy and format 1 only) does not contact witnesses; it reports that limitation. Use the network-aware `irontrellis verify` for freshness.

## 4. Run and maintain the service

```sh
npm install -g @ramex-labs/irontrellis-witness@next
irontrellis-witness init --data ./witness-data --name witness.example.com
irontrellis-witness token create --data ./witness-data
irontrellis-witness serve --data ./witness-data
```

For Docker, see [Run the IronTrellis witness with Docker](reference/WITNESS-IMAGE.md).

- **Pin the printed verifier key** in clients. They pin the signing key independently of TLS; TLS still protects tokens and traffic.
- **Protect the registration token.** It is displayed once.
- **Serve behind TLS,** normally with the service on loopback, and configure proxy trust so that rate limits use the intended client address.

The [service reference](reference/witness-service.md) has the config fields, log formats, CLI reload behavior, health and metrics fields, and limits. Systemd and Docker deployment templates are under `packages/witness/deploy/`; they are not protocol requirements. On 15 December 2026, the release workflow published and signed the `1.0.0-rc.3.1` image for Linux amd64 and arm64. It smoke-tested the published image on amd64 only.

**Backups.** Back up the entire data directory. Copy `checkpoints.jsonl` before `log.jsonl`, then run `irontrellis-witness check-log --data <copy>` on the copy. Restoring an older witness backup is itself a rollback: clients may hold later checkpoints. Never edit malformed log entries to make startup pass. For one broken line in `checkpoints.jsonl`, follow the [service reference](reference/witness-service.md#46-the-data-directory-backups-and-key-custody). Keep the checkpoint key out of images and repositories. A storage failure stops writes until it is repaired and the service restarted. The log is the source of truth; the in-memory tree is rebuilt from it at every start.

## 5. Connect a history and choose policy

Prefer binding at creation:

```sh
irontrellis init --history h.jsonl --witness https://witness.example.com \
  --verifier-key 'witness.example.com+<hash>+<key>' --token <token>
irontrellis --history h.jsonl witness status
```

The full form is `irontrellis init --witness <url> --verifier-key <key> [--token <token>] [--mode sync|async]`, plus `--no-require-on-open` and `--allow-insecure-http`. For an existing history:

```sh
irontrellis witness add https://witness.example.com --verifier-key 'witness.example.com+1a2b3c4d+AX…' --token itw_…
```

**The token.** A token typed into a command stays in the shell's history, and other programs on the computer can see it while the command runs. Use a private terminal on a computer you trust. In bash and zsh, `read -rs TOKEN` takes it without showing or storing it; then write `--token "$TOKEN"`. This keeps it out of the shell's history, not out of the list of running programs.

`witness add` checks the witness, the registration, the prefix and the required historical signing keys before binding it. `--allow-offline` permits a binding without a registration receipt; it does not turn an unsigned "not registered" response into evidence. Add it again while reachable to record the receipt.

A binding pins the URL, verifier key and transport choice, plus a signed policy minimum. The writable side file cannot remove or redirect bound witnesses. It stores tokens, checkpoints, caches and queued work, and can add findings. A malformed side file fails rather than disappearing silently. The policy options given to `witness add` (`--quorum`, `--require-on-open`, `--max-unwitnessed`) are also signed into the binding as its policy minimum; running `witness add` again with other values writes a new binding that changes it. See the [connection and policy reference](reference/witness-policy.md).

### Changing the only freshness witness

When the sole bound witness requires a fresh answer on open, a directory-backed `witness add` for that endpoint performs the ordinary freshness lookup using its existing address and verifier. With `--cache-ms 0`, the command obtains the answer in its own process. The owners approve the change against the confirmed head before the CLI sends the replacement credential or registers the new configuration.

If the witness confirms the current history, the change can proceed directly. Ordinary approved removal followed by an approved add is also available. If the witness is unreachable, restore connectivity and retry, or follow [these steps](reference/witness-operations.md#64-a-witness-that-is-gone-for-good). Use `witness remove --accept-loss` only when the witness supplies verified evidence of a missing or conflicting head and the owners decide to continue with the surviving copy.

### Policy decisions

| Setting | What it decides |
|---|---|
| `quorum` | How many witnesses must hold a head for it to count as witnessed. Rollback checks need `n − quorum + 1` answers, independently for the bound set, the out-of-band minimum and the whole policy. With three witnesses and a quorum of two, two must answer. Any verified rollback or split-view finding is fatal regardless of quorum, and a side-file-only witness cannot answer in place of a bound one. |
| `requireOnOpen` | Refuses reads and owner writes, revocations included, without an answer younger than `cacheMs`. |
| `maxUnwitnessedEvents` | Limits queued exposure. |
| `cacheMs` | The reader freshness window. The signed binding leaves this setting out. To limit it independently of local settings, set `cacheMs` in the policy file named by `IRONTRELLIS_WITNESS_POLICY`. |
| `mode`: `sync` or `async` | `sync` attempts submission before returning, after the local append; `async` uses a background worker. |

Effective requirements combine the signed minimum, the external minimum and other policy sources as specified; host files cannot weaken the signed minimum.

Don't infer that a failed witness round unwrites an event. In sync mode an unreachable witness does not fail the write: its statement stays queued. Rollback or split-view evidence does throw, after the local append. Check the reported head, queue and verification result before deciding whether to retry.

For histories bound later, set `IRONTRELLIS_WITNESS_POLICY` to an absolute path of a policy file the agent cannot edit. For macOS and Linux hooks, set it before preview and confirmation. Reinstall after changing the path or contents. The hook applies the minimum when it opens the history for a decision. Explicit witness-disabled inspections and separate refusal recording skip this check. An unusable policy file fails closed. The exact fields, defaults and exceptions are in the [policy reference](reference/witness-policy.md#54-an-out-of-band-minimum-policy-irontrellis_witness_policy).

## 6. Respond to findings

Start with `witness status` and `verify --json`, and preserve their evidence. The [finding table and recovery runbook](reference/witness-operations.md#6-operations-and-incident-response) keep every code and distinction.

| Finding | First response |
|---|---|
| Ahead, fork or file changed under writer | Stop writers; find a copy containing the witness head |
| Unreachable / maximum unwitnessed tail | Restore connectivity and `witness sync`; if it is gone for good, [these steps](reference/witness-operations.md#64-a-witness-that-is-gone-for-good) |
| Invalid answer or denied signed registration | Investigate key, URL, proxy and witness storage; do not treat it as an outage |
| Split view | Preserve checkpoints and investigate the witness; the alarm is sticky |
| A witness refused the head (`HEAD_REFUSED`) | Run `witness sync`, then fix or remove the refusing witness. Writes that grant or start something wait unless the other witnesses carry the history, and so does lifting a prohibition; other revocations and checkpoints still go through. With `requireOnOpen`, if the check needs that witness, nothing goes through, neither `witness sync` nor a revocation: follow [known issue 171](records/KNOWN-ISSUES-r4.md) |
| Pending or incomplete rotation | Follow rotation recovery; keep staged and retired keys |

Set the present history, anchor log and pin aside, and don't copy over them. Restore a valid history together with its pin, anchors and side file, then run `verify --anchors-file <kept log>` while the witness answers. Make later withdrawals again. If no surviving copy contains the witness's head, the missing events are lost, and a local `--accept-rollback` does not override that. An explicit owner-signed `witness remove … --accept-loss --reason …` requires verified network evidence of the loss, and records the abandoned heads. Other witnesses still apply; several showing the same loss may need removing together. The removed witness cannot simply accept the new branch later: add a new witness, or use a successor history.

An equivocation entry is evidence of conflicting owner-signed statements. It warns without freezing the history: prefix checks still decide the file. Concurrently written copies or a restore may explain it; otherwise, investigate key compromise. Supersede warnings likewise keep evidence of heads overridden by a later protected rotation. Neither warning proves which external events really happened.

## 7. Owner-key rotation

A witness learns of a rotation only when it receives it; until then, a retired key may still count there. Next-key commitments constrain who can rotate, and custody keeps the committed successor beyond an attacker's reach.

With bound witnesses, the normal two-phase flow first flushes them to the current head (every bound witness must be confirmed there, or the rotation refuses with `WITNESS_UNAVAILABLE`, reason `ROTATION_NEEDS_WITNESSES`, and writes nothing), then prepares fixed signed data and staged keys under the lock, then delivers the rotation:

```mermaid
flowchart TD
    A["Flush the bound witnesses to the current head; any not confirmed there: refuse, nothing written"] --> B["Under the lock: prepare the signed rotation and stage the new keys"]
    B --> C["Deliver the rotation to every bound witness"]
    C --> D{"Did at least one witness accept?"}
    D -->|yes| E["Append locally, and keep delivering to any witness that has not accepted"]
    D -->|no| F{"Was every refusal definite?"}
    F -->|yes| G["Abort: nothing is appended"]
    F -->|no, an outcome is unknown| H["Keep the prepared record and keys until it is resolved"]
```

So "two-phase" does not mean every witness always acknowledges before the local append.

Emergency rotation records locally first and delivers afterward. A valid pre-rotated rotation may supersede conflicting heads after a verified last-good head, subject to the complete checks in the [rotation reference](reference/witness-operations.md#7-owner-key-rotation-with-a-witness). This is not arbitrary deletion: superseded entries remain evidence. Without the required commitment, proof, known last-good head or signing key, the client fails closed.

**Recovery after every current owner key is lost.** Witnesses of this release accept an owner's recovery after every current owner key was lost: the statement for the recovery's head is signed by the next key it reveals, and the witness records it as one version-2 HEAD entry. They accept it only directly after the owner's current head, which every witness must already hold, so no witness may be behind the owner's copy. Heads a leaked key pushed to a witness after that head are superseded and kept as evidence ([OPERATOR §4.3](OPERATOR.md#43-recovering-lost-or-stolen-owner-keys); [protocol §9.2](reference/witness-protocol.md#92-acceptance-rules)). `irontrellis-witness check-log` checks those entries like any other.

**A supersede pending.** If a witness stops in the middle of recording a supersede, it accepts nothing else for that history until the owner's client re-sends the rotation: head statements get 409 `SUPERSEDE_PENDING` (retry later). The client completes it even without the old key, and only the stored evidence is written. Meanwhile `check-log`, the start-up log, the metric `irontrellis_witness_supersedes_pending` and `GET /v1/histories/:id` (`supersedePending`) report it ([protocol §9.2](reference/witness-protocol.md#92-acceptance-rules)).

**Upgrade note for witness operators.** Older witnesses refuse such a recovery, and their `check-log` refuses a log that contains one. The owner's command names older witnesses before anything is signed, so upgrade a witness before the histories it serves may need it.

Keep retired key files offline until every required witness has received the rotation; witnesses added later may need them too. Key-event bundles provide out-of-band delivery. The token or server lock gates that channel; signatures still decide acceptance. [CUSTODY](CUSTODY.md) covers signer loss and policy-dependent recovery.

## 8. Rotate the witness key separately

There is no in-place checkpoint-key rotation. Instead:

1. Create a new witness, with a new directory, key and origin.
2. Bind it to each history.
3. Verify that it holds the current heads.
4. Unbind the old witness.

Keep the old evidence available for older copies. After a compromise, don't trust a dual-run period with the old key. An older copy that names only the retired witness fails verification while that witness is unavailable, but plain readers without `requireOnOpen` are not stopped, and owner writes keep their unwitnessed-event allowance. To stop those readers too, name the new witness in their `IRONTRELLIS_WITNESS_POLICY`, with `requireOnOpen`.

## 9. Implement the protocol from the reference

The [protocol reference](reference/witness-protocol.md) has the exact statements, ordered acceptance rules, key-event and supersede checks, log entries, Merkle hashing, signed notes, receipts, HTTP routes, error codes, latest notes and bundles. It keeps optional-field presence, ordered checks and idempotency distinctions.

Format-2 owner-policy extensions qualify head signers, and verify rotation counting and the T2 time rule from the available epochs and heads. They do not supply missing full-history state checks; see the [owner-policy reference](reference/owner-policy.md). A witness does not replace the Core replay engine.

## 10. Verify evidence independently

You can check a receipt offline, with an independently trusted verifier key, using TypeScript `verifyWitnessReceipt` or Python `verify-receipt` (receipts of format-1 histories only). Never trust a key merely because the receipt names it.

A valid receipt establishes inclusion at an index in a signed checkpoint. It establishes neither freshness, nor a single view shown to every client. Compare its head with your history, and use fresh latest notes for rollback decisions. The [independent verification examples](reference/witness-protocol.md#10-verifying-receipts-independently) give the exact API and CLI forms.

*Last reviewed: 24 October 2026. This page is revisited at each release.*
