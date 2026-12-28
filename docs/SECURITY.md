# Security and trust assumptions

IronTrellis (formerly Continuity) keeps a signed, append-only history of what AI agents may do: who granted what to whom, which session speaks for which agent, and what was refused. From that history it answers whether an action is allowed (ALLOW), refused (DENY) or cannot be decided (INDETERMINATE). This page says what a verified history proves, what each proof rests on, and where the protection stops.

One sentence carries most of it: **IronTrellis decides and explains; your hook, gateway or runtime enforces the decision.** A decision reads a captured history. It does not execute an operation, and it does not stop a host that bypasses it.

Read this page with [Custody](CUSTODY.md), [Witness](WITNESS.md), [Operator](OPERATOR.md) and the [owner-policy reference](reference/owner-policy.md).

## A short example

Ada runs a coding agent under the IronTrellis hook (`irontrellis-hook`), on her laptop, as her own OS user. She grants it `write-file` on the project for a week: a grant on the project's label (`repo:<project>`), which lets a file tool write to any path her OS user can write, because this release has no folder-scoped grant. During that week:

1. The agent edits files. IronTrellis finds each edit allowed, and the hook records nothing for them.
2. The agent runs `npm test`. It holds no `run-shell` grant, so the hook answers DENY and records the refusal, signed with the agent's session key.
3. The agent tries to edit `irontrellis-hook.json`, the hook's own configuration. A protective rule refuses the call before the history is even opened, so this refusal leaves no record.

A month later an auditor ([the commands](reference/auditor.md)) verifies the history against the history id and owner key that Ada published:

| The auditor can establish | The auditor cannot establish |
|---|---|
| That every change of power was signed as the owner policy in force required: Ada's owner key granted `write-file`, until a set date | Who held the keys, or what they intended: on one OS user the agent could have read Ada's key and signed a grant to itself, and that grant would verify clean |
| That each recorded admission, and each authority or budget refusal, reproduces on replay: the `npm test` refusal does | Every call the agent made, or what each call did: the file edits and the attempt on the hook's configuration left no record |
| That the copy contains the heads its pin, anchors and consulted witnesses vouch for | That it is the latest copy: until the next owner write (here, the next session the hook admits), the refusal record can be cut off and the copy still verifies |

## 1. What a verified history establishes

### Records and decisions

Replay checks the selected format's schemas, record chain, signatures and transitions. An edited, inserted or reordered event changes every later commitment.

Runtime authorization binds the request, the evaluation time, the pre-event head, the session, the epoch, the tenure, the intent and the nonce. Admission replay re-derives the recorded proof.

These checks establish a claim relative to the recorded prefix, its declared policies and the trusted cryptographic implementation.

### Owner control

Control events need the owner authorization that applies at their position. Format-2 owner policies can require several distinct credentials, per-type thresholds and a human-class floor. Every supplied signature must verify, including surplus signatures. A lower threshold for taking power away counts only when the change really takes power away. That is judged from the history just before the change, not from the name of the change alone.

Credential separation, committed-key recovery and the lapse and restoration rules of attested policies are implemented. They do not remove the need to protect signers.

### Partial checks

A key-event verifier that does not replay the history checks only its stated subset. `stateChecked: false` means state-dependent credential separation was not judged there. Snapshot resume and export authentication have additional signer, epoch and threshold requirements; a valid isolated signature cannot replace them. Full replay remains the authority for state-dependent checks.

**An export view that starts after the genesis proves a transition, not its starting state.** `verifyExportView` reports `ok` when every hash, both roots and every event between them check out. The state the view carries at `from` is the owner's only when `from.authenticated` names an owner signature over it: a checkpoint at `from + 1`, or a head attestation of `from`. When it is `null`, that state is consistent only with itself, and a view with an invented record can still report `ok`. A gateway, prover or other program that consumes views through the library must check `from.authenticated`, or anchor `from.stateRoot` itself, before it relies on what the view states. `irontrellis export verify` refuses such a view (`START_NOT_AUTHENTICATED`, exit 1) unless you pass `--allow-unauthenticated-start`.

### Pins and witnesses

A pin (the latest head, recorded in a file beside the history) and its owner attestation provide evidence against truncation. Readers compare the file with the pinned prefix, and `verify` also reports the anchor and witness evidence it examined. A signature on an older head remains valid after a key rotation. So a valid chain and a valid old pin do not establish that the file is the latest copy.

A bound remote witness supplies evidence from another trust domain. Before signing a new statement, owner code checks that the witness's latest head is a prefix of the local history it is extending; a witness head ahead of that history, or conflicting with it, causes refusal. Clients verify checkpoints, inclusion proofs, consistency proofs and nonce-bound latest answers. The signed binding fixes the witness identities and the minimum policy, so a writable side file cannot lower those requirements.

### Same answers, now and later

Deterministic results require the same verified history, request, evaluation time and supported profile.

History format 2 was released with 1.0.0-rc.2. A history it writes keeps its verdicts: later versions must read it exactly as 1.0.0-rc.2 does, or refuse it, and rule fixes after 1.0.0-rc.2 come as a new format. Format 2 as released means challenge profile `g3`; the `frozen-r2.3` profile only verifies the frozen conformance vectors.

Conformance and differential tests provide evidence for their listed cases. Neither those tests nor the scoped Lean models establish that the production implementation is formally verified.

## 2. The host, the hook and the owner key

### The host is trusted

The host process, its operating system, filesystem, clock and crypto runtime are trusted. A hostile host can skip checks, alter JavaScript intrinsics, patch I/O or use any signer it can reach. Input capture accepts bounded data and refuses unsupported structures; it is not a sandbox against a process that controls the runtime.

### Project trust comes before the guard

A malicious project you have told the host to trust can run hooks as your user before IronTrellis starts. IronTrellis cannot prevent this. Installation prompts reduce mistakes but cannot isolate same-user processes. [Keep unfamiliar folders untrusted](OPERATOR.md#before-you-trust-a-project).

Check the [installation limits](records/KNOWN-ISSUES-r4.md) in entry 77. The host shell or Linux loader can act before startup. Windows still permits project settings to influence the guard's Node process.

### Only routed calls are checked

Hooks see only the calls routed through them. Subagents without hooks, unmediated scripts and credentials already available to an agent remain outside the check. The gateway sees only its routed calls, and its upstream programs run with the gateway's OS privileges. Exactly-once coordination is local to its supported execution path; it is not a universal claim about a remote business operation.

On Windows a key rotation also starts Windows PowerShell ([what it runs](reference/operator-integrations-platforms.md#windows-specific-contracts)).

### One OS user is not a boundary

**A shell grant under the default shared-user layout can expose owner authority.** Keeping state outside the project, and matching protected paths or command strings, are useful tripwires, not isolation. Quoting normalization cannot cover arbitrary scripts, aliases, variable expansion or every host setting.

Use a different OS identity for the agent, or a signer the agent cannot read or drive. Keep the history, the owner configuration and the signer credentials outside the agent's writable area.

With a key reference, a signer signs without handing the private key to IronTrellis. A key file or export that remains can still be copied. A reference prevents unauthorized use only if the signer has its own access gate. Do not pass the owner's `SSH_AUTH_SOCK`, Vault token or KMS credentials into the agent's environment. `irontrellis doctor --as-agent` tests access from the agent's OS identity; it supplements an operational review rather than proving isolation.

### Operator records are advisory

IronTrellis keeps records about operators on each computer: sign-in briefings and their acknowledgements, its commands' refusals and, on Windows, the publication helper's approvals. They are advisory and not signed, and they are not a security control: an account can change the records it wrote, and root or an administrator can change any ([limits](reference/operator-briefings.md#what-a-briefing-cannot-show)).

| Records | Kept | Who can read them |
|---|---|---|
| One account's own (Linux and macOS) | `~/.irontrellis/operator-records/`, private to the account | That account, and root |
| A shared store an administrator made (`irontrellis operator-store init --shared --group <group>`) | `/var/lib/irontrellis` or `/Library/Application Support/IronTrellis` | The group's members, who see each other's account names, the histories they worked on (by path), how they signed in and the codes they were refused with |
| Windows | `%ProgramData%\IronTrellis\operator-records\` | Every account on the computer |
| What is never in them | A password, a token, a key, a URL, a path that does not exist, any part of a command line; an override's comment appears only in the full text briefing | |

The records name the account the operating system reports and how it signed in, never a name taken from variables such as `USER` or `SUDO_USER`; where the system names no account, they say so. Nothing of them goes into a history. The history keeps its own record of who used an override, for accountability: from version set 2.3, the account name, uid and host, marked unverified.

### The coding-agent hook needs the owner key beside the history

When it admits a new session, the hook signs its events with the one owner key beside the history (`<history>.owner-key.json`, a key file or a reference to its signer), and it cannot collect co-signatures. So in this release it cannot be used with a multi-signature owner policy or offline owner keys, and the same-user warning above applies in full. It runs only in the agent's own account, so what is left is a signer that asks a person for each signature ([Custody](CUSTODY.md) §§1, 8 and 9).

### Keys and what they sign

| Key | What it signs |
|---|---|
| Owner keys | Control events (every change of power) and head attestations |
| Session keys | Runtime events, within the session's admitted scope and expiry |

Keep keys dedicated to this protocol: format-2 Ed25519 signatures sign raw 32-byte hashes. Verify external signer responses against the selected public key. A read-only verifier does not need private keys.

### When a key leaks

For the steps, see [the first hour](reference/operator-first-hour.md).

A leaked current owner credential can authorize whatever the current policy permits until it is removed. With a threshold policy, compromise analysis must count independent credentials and the per-event threshold. A valid signature proves that a key was used, not that the intended person approved. After a suspected compromise, review the events and revoke unauthorized power.

A leaked session credential remains dangerous until it expires or is fenced. Advancing the agent's control epoch is the intended containment, subject to the applicable control authorization and storage conditions.

### 2.1 Pre-rotation and recovery

Pre-rotation commits to replacement keys before they are used. A rotation that reveals committed keys needs at least one valid proof of possession; if it carries an owner policy, or replaces keys under one, it needs exactly one for each revealed key. Only committed keys can be revealed, so a leaked current key alone cannot substitute an arbitrary successor. This protects recovery only while the next key is outside the current key's compromise boundary. Move a generated next-key file off the agent host promptly; each rotation creates a new custody obligation.

| Situation | What pre-rotation does |
|---|---|
| Current key leaked, committed next key safe | The thief cannot substitute a successor of their choosing |
| No commitment | An attacker holding enough current authority can rotate first |
| Current and next keys both compromised | The commitment alone gives no recovery advantage |
| Every case | Earlier signatures stay valid, and the current key can be misused until recovery |

Policy recovery and restoration have specific quorum, class and commitment rules. Use the [owner-policy reference](reference/owner-policy.md) rather than assuming that any lapsed key can rotate alone.

A witness protects a rotation only after it has received the required key-event evidence. A normal two-phase rotation coordinates the bound witnesses before it completes locally; an emergency rotation leaves a delivery obligation. Keep retired keys secure while a witness may still need a rotation-head statement signed by them.

Key-event bundles and qualified supersede handling are recovery mechanisms, not permission to erase lost history. A pending-rotation file must still pass replay and signature checks: planting one can obstruct progress, but must not grant signing authority.

## 3. Freshness and rollback

The strongest freshness claim is limited to the evidence actually consulted. A copy that verifies is consistent with itself; whether it is the latest copy depends on evidence held where an attacker cannot rewrite it. To check, see [Is this copy complete?](OPERATOR.md#is-this-copy-complete).

### Hook and gateway records wait for the owner key

The hook's refusal records and the gateway's records are signed with session keys, not the owner key. A writer without the owner key cannot attest the new head: the pin carries the last owner attestation forward, and nothing is queued for the witnesses. The witness policy's limit on unwitnessed events (`maxUnwitnessedEvents`) refuses only owner writes, so it does not stop these records either.

So those records stay unattested and unwitnessed until the next owner write (for example, the next session the hook admits), which attests and witnesses a head that includes them. Sooner, `irontrellis repin` attests the current head and `irontrellis witness sync` brings the witnesses up to it; each does one of the two. Until then, a copy cut back to the last owner-attested head still verifies. So run both before you hand over a copy; `UNWITNESSED_TAIL` in `verify`'s notes means that the witnesses don't hold the newest records yet.

### Where freshness evidence falls short

| Gap | What it means, and what to do |
|---|---|
| Local copies | An attacker who restores a history, its old valid pin and every local anchor log can hide later events. Keep later evidence outside that attacker's control. An absent anchor log is not evidence that no later head existed. |
| Unattested tail | A runtime writer, or an asynchronous signer that has not answered yet, carries an earlier owner attestation forward. Events after that attested head are not protected by it. Await the documented flush or settlement path, inspect failures, and re-pin deliberately. |
| Witness tail | Events after the latest witnessed head are outside the witness's protection. Unreachable witnesses can allow bounded unwitnessed writing under policy, and verification can fail closed. A cached answer is only as fresh as its permitted cache interval. |
| Late binding | A copy that ends before the first witness binding contains no binding. Bind at creation where supported. For a history bound later, use an out-of-band minimum policy kept outside the agent's writable area. |
| Split views | A malicious witness may equivocate. Clients detect inconsistency against remembered checkpoints; independent witnesses and a quorum reduce dependence on one operator. Protect the distribution of verifier keys and the witness checkpoint keys. |
| Mixed releases | IronTrellis 1.0.0-rc.3.1 and earlier can mistake a witness state lock more than ten seconds old for an abandoned one, so beside a later release they can still lose witness-state updates. Stop every writer of a history before you switch versions ([known issue 134](records/KNOWN-ISSUES-r4.md)). |
| Loss | A witness may hold a head that no surviving copy contains. Accepting a local rollback does not erase a remote finding. A supported owner-authorized loss acceptance records the loss; it does not reconstruct the missing events. |

### Transport and anchors

Witness transport should protect traffic and registration tokens. A signed, nonce-bound answer prevents an older answer from being replayed as fresh, but cannot prevent network denial of service. A refused registration, inconsistent registration evidence and an unreachable service are distinct failures.

An anchor receipt does not itself register a remote witness. A verified Rekor anchor shows only that the log accepted the hash under its key: no time, nothing about the history's content, no protection against split views ([the Rekor anchoring reference](reference/anchoring-rekor.md)).

This release doesn't verify chain anchors itself: `irontrellis verify` checks Rekor receipts offline and local anchor-log entries, and the anchor outbox's check produces no report and lists chain inclusion and finality as missing evidence. The MCP gateway's pre-dispatch barrier opens only on a report from an outside producer, and takes the mode that report declares, `CONSENSUS_VERIFIED` included, on its producer's word. The separate tools used for the demonstration anchoring records report `TRUSTED_NODE` only, never consensus-verified ([known issues 54 and 71](records/KNOWN-ISSUES-r4.md)).

### Reading `verify`

`verify` reports integrity, replay, pin, anchor and consulted-witness findings. Read its notes as well as its success flag: a carried earlier attestation or an unwitnessed tail limits the result.

The Python verifier does not consult pins, anchor logs or remote witnesses, and covers part of format 2. It cannot replace the store's operational freshness checks.

## 4. Availability

Availability is not guaranteed. Capacity reservations preserve specified control and lifecycle operations, but physical file caps, unavailable signers, storage errors, locks and memory exhaustion can still prevent progress. A bound input is not a host resource sandbox.

A stale lock left by a writer on another host is not automatically safe to reclaim; follow the [Operator](OPERATOR.md) procedures.

## 5. Time and budgets

Event timestamps and default evaluation times are host claims. A monotone replay rule detects regression behind the recorded head; it does not establish accurate real-world time. Protect the clock, and select evaluation times deliberately.

**Budgets follow event time (`EVENT_TIMESTAMP`).** Budget periods use the decision's `evaluationTime`, which for admissions and refusals equals the event timestamp, not the reader's wall clock. Fixed windows are half-open. A writer can advance event time into a later budget window; this is inherent in the time source.

If a request omitted the amount, replay adds zero to the amount used. What is left of a budget therefore can't tell you what the provider billed. Calls checked by the coding-agent hook aren't counted at all.

Budget headroom is a view over current records, not an authorization or a historical replay. Restoring an older attested copy can restore prior usage and erase later refusals or receipts, unless independent freshness evidence detects the rollback. Run `irontrellis verify` before you rely on what is left of a budget.

Three replay rules bound the recorded timeline. They restrict it; they do not authenticate wall-clock time.

| Rule | When it applies | What it bounds |
|---|---|---|
| T1 | Attested owner policies | Runtime events that would cross a future statement expiry |
| T2 | Attested owner policies | Control-event time when too few human-class counting signers take part |
| T3 | The genesis sets `sessionTimeHorizonMs` | Session-signed time, to a horizon past the latest owner event that advanced time |

Replay bounds a session key's timestamp from above only by its session's `expiresAt`, by T1 under `ATTESTED` (statement expiries still ahead of the head), and by T3 when the genesis sets `sessionTimeHorizonMs`. A session-carried advance is permanent: `CONTROL_EPOCH_ADVANCED` does not reverse it. Without a horizon, a session key alone can move history time into later budget windows.

## 6. Recorded effects and refusals

An ALLOW proves neither dispatch nor completion. Receipt and outcome records establish what the recorded signer or adapter claimed. `externalOutcome: NOT_PROVEN` or `SIMULATED`, and `LOCAL_ONLY` finality, must remain visible. A connector classification identifies the source of an observation; replay does not independently discover which real-world actors are trustworthy connectors.

**A proof-size refusal (`OUTPUT_LIMIT_EXCEEDED`) is not a denial of authority.** A lowered-threshold or lapsed-key revocation or termination can remove an oversized winning path and let a smaller granted path produce a proof; that authority was granted, and left unrevoked, at the ordinary quorum. To stop an actor, use a prohibition, a zero-cap budget, a fence or a termination, never a proof-size limit.

**On a large history, a refusal can also come back as `OUTPUT_LIMIT_EXCEEDED`.** When an actor holds many grants, the evidence for a DENY can pass the engine's output bound, and the answer is then INDETERMINATE with that code. A revoked or ungranted action can look like this. The coding-agent hook refuses such a call and records the refusal; it never refers it to the user. It refers only the two INDETERMINATE answers about the request itself (`INVALID_INPUT`, `UNSUPPORTED_VERSION`). An application that calls the engine directly should do the same: treat `OUTPUT_LIMIT_EXCEEDED` as a refusal, not as a question for a person.

Refusing these answers has two costs. First, an action that is granted, but whose proof is too large to emit, is refused and recorded too, instead of being referred to the user; on a very large grant set, narrow or consolidate the grants. Second, while the history's newest event is dated after the host's clock, the hook refuses side-effecting calls until the clock passes it (`CAUSAL_TIME_INVALID`; more than 300 seconds ahead, `CLOCK_AHEAD_OF_READER`, as before). Keep the clocks of the owner's machine and the agent's host in step.

**The gateway can refuse a permission check even when Core reached a decision.** The combined permission evidence and the copy with storage information each have a 1 MiB limit. Many revoked grants for one request can make a copy too large. A direct permission reply then says `REFUSED` with `OUTPUT_LIMIT_EXCEEDED`. An anchor check can instead report `ACCESS_NOT_CURRENT`. If the job was already admitted, have the operator check its earlier outcome before trying again. A smaller caller argument does not remove past grants from the evidence. Keep the call stopped. A different action with a narrower grant may still work for this agent. For separate work, the owner can give a new agent its own credentials and only the permissions that work requires. The old agent's history stays intact. A new identity does not authorize the refused action. In tests with 33, 34, 43, 44 and 100 revoked grants, a fresh matching grant for the same agent allowed the call once in each per-call mode, with and without recording.

### Refusals are scoped evidence

**The agent shims record no authority refusal.** Through the OpenAI Agents SDK or LangGraph shim, a call the authority check refuses does not run, but the history does not show the attempt ([agent shims](../packages/agent-shims/README.md#what-the-history-shows-of-a-refused-call)).

**The hook does not record its protective-rule refusals (`PROTECTED_PATH`, `UNCHECKABLE_INPUT`, `PROTECTED_COMMAND` or `PROTECTION_FAILED`).** The protective rules guard IronTrellis's own files and control commands, and the hook checks them before it opens the history. So in this release such a refusal leaves no record, and is not counted either: the call is still refused, but the history does not show the attempt. The hook records a refusal only when the grants decide DENY, when it refuses an INDETERMINATE answer (above), or when an agent without a current session tries a side-effecting call (through the hook's own connector session, when it has one), and only in format 2.

A hook's recorded refusal describes its mapping of a routed call, not necessarily an agent-signed request. A hook or gateway that cannot record in time still denies; bounded best-effort recording is not a complete census of all denied calls. Shared identifier namespaces can be occupied first by another session: use unpredictable or properly scoped identifiers, and keep replay's refusal handling.

### PHL, Proof of Human Lineage

PHL statements bind credentials, audiences, profiles, evidence digests and validity intervals. Their signatures establish that selected attesters made those statements. They do not establish a named person's identity, the quality of an attester's ceremony, or external execution.

Declared classes and attested classes provide different assurance. Review attester independence, credential separation, expiry and setting-time validity, rather than reading a class label alone.

## 7. Storage, privacy and older formats

Histories are plaintext. Grants, resources, identifiers and descriptions may expose sensitive information. Minimal query disclosure filters answers, not the stored file. Keep secrets and arbitrary tool input out of permanent resource names and descriptions. Commit to terms by digest where appropriate, and protect the external terms separately. A digest is not access control, nor a guarantee against guessing low-entropy content.

`irontrellis-hook init` shows the names it writes into the history before it writes them. No single record can be removed. These names stay:

| Name | Where it comes from |
|---|---|
| Owner, controller, agent, role and connector | `irontrellis-hook init` |
| The computer's name | The connector's name contains it by default. If it must stay out, use `--connector-name` at the first setup, and give the same name if you run `init` again on that history. An override still records it, with the account |
| The project path, which often contains a user name | `init` with `--allow`. Later grants and refused calls can add it too |

IronTrellis's packages pass data only to these, and answer programs that call them:

| To | What, and when |
|---|---|
| RAmEx Labs | Nothing. No IronTrellis program sends data there or looks for updates |
| Remote witnesses you configure | At owner writes: the first record, the key changes, and the fingerprints, positions and times of later heads. `verify`, `witness status` and `doctor` ask them too, and so does every read when the history requires checks before reads (the default after `init --witness`) and the last answer is older than a minute ([what the witness learns](COMMISSIONING-DISCLOSURE.md#8-independent-witnesses-and-auditors)) |
| A Rekor log and its timestamp authority | Only with `irontrellis anchor --kind rekor`: fingerprints, a signature and a public key. In a public log they stay for good |
| A signer you configured | The hash to sign, and for Vault its token |
| Tool servers behind the gateway | The calls it forwards. Such a server can pass them on |
| A remote destination ([remote SDK](../packages/remote/README.md)) | The whole history, when your program uses it |
| A public chain ([anchor outbox](../packages/anchor-outbox/README.md)) | Signed transactions with fingerprints, when your program uses it |
| Your agent's host | Decisions, reasons and session briefings. The host can pass them to its model provider |

The documented local store uses private file and directory modes; platform support and parent-directory permissions still matter. Never commit real histories, owner keys, session keys or signer credentials to source control. Back up the history, pin, anchors and relevant witness state together, with a protected, independent copy of freshness evidence, and the key files apart from these copies. Do not restore past a witness's known head without following the explicit recovery procedure.

A failed append may report `WRITE_UNCONFIRMED` with `mayHaveCommitted: true`, and a signer or flush failure can occur after events became durable. Re-read and verify rather than retrying blindly. Torn lines require the documented recovery process; ordinary replay must not silently repair them.

Legacy histories have weaker guarantees, including unsigned control events and unattested pins. Migrating a source signs its recorded contents; it does not establish that an unpinned or tampered source was authentic. Preserve the source archive, and inspect any explicit acceptance of an unpinned source. Older runtime signing support includes a development-oriented secp256k1 signer that is not claimed to be constant-time. Prefer supported production custody arrangements and the current default suite.

## 8. What is not covered

- Enforcement against a hostile host.
- Universal freshness. The frozen Python verifier does not read pins, anchor logs or witnesses, so a truncated but valid prefix can pass it (§3 above, and [Operator](OPERATOR.md)).
- External spending or effects.
- Confidentiality of stored histories.
- Liveness during an outage.
- Equivalence between the formal models and the TypeScript implementation.
- Constant-time signing with the older development secp256k1 signer (§7 above).

Scoped formal models and test results keep their own assumptions, source pins and exclusions; no theorem count substitutes for that boundary. No external cryptographic audit or user study has been reported. Historical internal reviews belong under [`docs/history/`](history/README.md) and do not automatically certify later changes.

## 9. Before you deploy

Check each of these, and check them again when hosts or policies change:

| Check | Where to start |
|---|---|
| Signer isolation | [Custody](CUSTODY.md) §8, and `irontrellis doctor --as-agent` |
| Session expiry and incident fencing | [Operator](OPERATOR.md) §6 |
| Independent freshness evidence | §3 above, and [Witness](WITNESS.md) |
| Restore procedures | [Operator](OPERATOR.md) §2 |
| Routed-call coverage | §2 above |
| Handling of uncertain writes | §7 above, and [Operator](OPERATOR.md) §6 |
| Published packages in production | Install from npm or from the release's package files, not from a source checkout: only the published packages ship with their test hooks inert ([changelog](../CHANGELOG.md), 1.0.0-rc.3, "Breaking: test hooks are no longer in the published packages") |

## 10. Reporting a vulnerability

Report vulnerabilities privately through the repository's Security tab, following the root [security policy](../SECURITY.md). Do not include real keys or private histories in a report.

*Last reviewed: 24 October 2026. This page is revisited at each release.*
