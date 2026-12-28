# IronTrellis managed-agents adapter

IronTrellis (formerly Continuity) keeps a checkable record of who may act for whom, and which duties survive when an AI agent is replaced. This package, `@ramex-labs/irontrellis-managed-agents` 1.0.0-rc.5, runs in your backend, where an agent's tool calls arrive: from a hosted ("managed") agent platform, or from the OpenAI Agents SDK or LangGraph through the [agent shims](../agent-shims/README.md). It checks each call against the agent's authority in a format-2 history, admits it in that history before its handler runs, never re-enters the handler for it automatically, and later records what the provider reports happened.

It is a trusted backend adapter over the format-2 engine, `@ramex-labs/irontrellis` (called Core below). Your authenticated host fixes:

- the tenant, host, **full workflow**, session and actor;
- the Core history, domain, controller, session and signer;
- the mappings and the downstream handlers.

Never derive these from model tool arguments.

```sh
npm install @ramex-labs/irontrellis-managed-agents@next
```

For guide links, find `version` in this npm package’s `package.json`, select [tag `v<version>`](https://github.com/zerohourzulu/irontrellis/tags) and open `packages/managed-agents/README.md`.

## Why it exists

| Situation | Risk | What the adapter does |
| --- | --- | --- |
| The grant is revoked while the call waits for finality | The handler runs on authority that has ended | Checks authority at admission, and again under the writer lock just before the handler |
| The process crashes after the handler ran | A retry repeats the effect | Never re-enters the handler for an admitted call; a retry only looks up status |
| The provider reports a call your backend never saw | The gap stays invisible | Records the provider's events as signed observations |

## Your own tool, from start to restart

A complete program for one tool of your own on one computer. Agent `bea` may add notes to the notebook `work`, and to no other. In an empty folder:

```sh
npm init -y
npm pkg set type=module
npm install @ramex-labs/irontrellis@next @ramex-labs/irontrellis-managed-agents@next
npm install --save-dev typescript @types/node
```

Save this as `agent.ts`:

```ts
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { generateKeyPair, signHashWith } from "@ramex-labs/irontrellis";
import { createLocalAttemptOwner, createLocalDomain, verifyHistory } from "@ramex-labs/irontrellis/local";
import { governed, type GovernedCall, type Route } from "@ramex-labs/irontrellis-managed-agents";

// Your own tool: an ordinary function with a real effect.
const addNote = (notebook: string, text: string): void => appendFileSync(`./${notebook}.txt`, `${text}\n`);

const historyFile = "./history.jsonl", owner = "operations", controller = "operator", now = Date.now;
const session = "session:bea:1", saved = "./agent.json"; // saved: the domain and the session's private key
const firstStart = !existsSync(saved);

if (firstStart) { // the owner's part, once: agent bea may write in the notebook "work" for 30 days
  const domain = createLocalDomain(), key = generateKeyPair("ed25519", "key:bea:1"), expiresAt = now() + 30 * 86_400_000;
  const ops = await createLocalAttemptOwner({ historyFile, domain, owner, controller, now });
  await ops.createAgent({ id: "bea" });
  await ops.createRole({ id: "role:writer" });
  await ops.appoint({ agent: "bea", role: "role:writer", tenure: "tenure:bea:1", number: 1 });
  await ops.grant({ id: "write-work", to: "bea", actions: ["write"], resources: ["notebook:work"], expiresAt });
  await ops.admitRuntime({ session, agent: "bea", epoch: 1, key: key.keyId, credential: key.credential, expiresAt });
  ops.close();
  mkdirSync("./journal", { mode: 0o700 });
  writeFileSync(saved, JSON.stringify({ domain, key }), { mode: 0o600 });
}

const { domain, key } = JSON.parse(readFileSync(saved, "utf8"));
const route: Route = { tenantId: "my-company", host: "my-backend", workflowId: "notes", sessionId: session, actorId: "bea" };
const agent = governed({
  local: { historyFile, domain, owner, controller, now, session, signHash: signHashWith(key) },
  route,
  mappings: {
    add_note: {
      version: "1", action: "write", role: "role:writer", tenure: "tenure:bea:1", destination: "local-files",
      map: (args) => ({ resource: `notebook:${String(args.notebook)}` }), // what the call touches; the grant names it
      execute: (args) => { addNote(String(args.notebook), String(args.text)); return { added: true }; },
    },
  },
  journalPath: `${process.cwd()}/journal/calls.json`, initializeJournal: firstStart,
  // One program on one computer: nothing else can take over its work, so it answers for itself.
  // With several hosts, check your real lease and fencing token in these three functions.
  assertCurrent: () => undefined,
  awaitFinality: async ({ idempotencyKey, admissionHead }) =>
    ({ status: "FINALIZED", idempotencyKey, admissionHeadHash: admissionHead.hash, fencingToken: "only-host" }),
  assertFence: ({ fencingToken }) => { if (fencingToken !== "only-host") throw new Error("another host is in charge"); },
});

// The agent's calls. The call id comes from your agent framework: the same id is the same call, also after a restart.
const call = (callId: string, notebook: string, text: string): GovernedCall =>
  ({ ...route, callId, tool: "add_note", arguments: { notebook, text } });
for (const next of [call("call-1", "work", "Order paper"), call("call-2", "private", "Hello")]) {
  const asked = await agent.decide(next); // ask: an answer, not a permit; writes nothing
  const done = await agent.record(next);  // act: checks again, runs the tool, records the call and its receipt
  console.log(next.callId, asked.verdict, done.status, done.receipt?.status ?? "NO_RECEIPT", done.externalOutcome);
}
agent.close();
console.log("notes:", readFileSync("./work.txt", "utf8").trim().split("\n").length, "history ok:", verifyHistory(historyFile).ok);
```

Check its types, run it, and start it again:

```sh
npx tsc --noEmit --strict --module nodenext --target es2023 --types node agent.ts
node agent.ts
node agent.ts
```

The two runs print:

```text
call-1 ALLOW CORE_RESULT RECEIPT_RESULT NOT_PROVEN
call-2 DENY DENIED NO_RECEIPT NOT_PROVEN
notes: 1 history ok: true
call-1 ALLOW CORE_RESULT ALREADY_RECORDED NOT_PROVEN
call-2 DENY DENIED NO_RECEIPT NOT_PROVEN
notes: 1 history ok: true
```

| Printed | What it shows |
| --- | --- |
| `call-1 ALLOW CORE_RESULT` | The grant allows it. The first run ran the tool; the second found the call in the history and did not run it again, so there is still one note |
| `call-2 DENY DENIED` | No grant covers the notebook `private`: the tool did not run, and the refusal is in the history |
| `NOT_PROVEN` | The tool is real and wrote the note, but the history holds only your program's own report of that |

- **Keep `agent.json` private and keep it with the history.** The old history does not accept a new domain or a new session key.
- **If the program stops inside the tool,** the next start answers `UNCERTAIN` for that call and does not run the tool again. Look yourself whether the note is there.
- **If the first start is interrupted** before `agent.json` is written, no tool has run: empty the folder and start again.
- **The history must come from `createLocalAttemptOwner`.** `governed` refuses one from `createLocalOwner`.

## One call, start to finish

Agent `bea` asks to call the tool `write` on `notes`:

1. `decide(call)` returns Core's answer from the captured history (`observeState`): ALLOW, DENY or INDETERMINATE. A runtime session or role tenure that is no longer current gives DENY; an unmapped tool or invalid mapping evidence gives the package's own INDETERMINATE. It writes nothing, and its answer is advisory: no execution permit.
2. `record(call)` repeats the native authorization and durably admits the exact, explicit intent id before reaching any handler. **It can run the tool:** it checks again, and a call that `decide` or a person declined runs if the authority allows it now. Never call `record` to log a declined preview; write that down in your host.
3. The adapter yields at once, so Core's writer lock is free while your `awaitFinality` waits for your finality evidence.
4. Under the writer lock again, it freshly checks host, session, control, authority, the original admission and your fence, persists a `DISPATCHED` marker in its recovery journal, checks again, and synchronously enters the fixed `write` handler under that same lock. The handler's promise is awaited outside the lock.
5. It records the receipt and returns `CORE_RESULT`. Like every result, it carries `externalOutcome: "NOT_PROVEN"`: the history shows what was admitted and acknowledged, not what happened in the world.
6. Later, `reconcile(page)` records what the provider's event stream reports, as `RECONCILIATION_OBSERVED` observations (event type 42).

`governed(options)` returns `decide`, `record`, `reconcile` and `close`. `reconcile` needs an explicit reconciler session and cursor journal (the `reconciliation` option); without them it fails with `RECONCILIATION_NOT_CONFIGURED`. `createManagedReconciler` exposes the same native observation path on its own.

Wait for outstanding calls to finish before calling `close()`. It closes the stores synchronously.

## Configure `governed(options)`

| Option | What you supply |
| --- | --- |
| `local` | Core’s execution options include the history file, domain, owner, controller, clock `now` (milliseconds since the Unix epoch), runtime `session` and `signHash`. |
| `route` | `{ tenantId, host, workflowId, sessionId, actorId }`, from your authenticated host |
| `mappings` | Per tool: `version`, `action`, `role`, `tenure`, `destination`; a synchronous `map(args)` giving `{ resource, amount?, counterparty? }`; `execute(args, context)`; optional `status(idempotencyKey)`, which only looks up the original result, returns [`undefined` while it is not known](#the-effect-boundary), and never sends |
| `journalPath`, `initializeJournal` | The recovery journal. Set `initializeJournal: true` only for deliberate new state |
| `assertCurrent()` | Your live host guard |
| `awaitFinality({ idempotencyKey, admissionHead })` | Resolves `FINALIZED` (repeating the key and the admitted head's hash, with the downstream `fencingToken`) or `PENDING` |
| `assertFence(context)` | Checks the fencing token before the handler is entered |
| `reconciliation` | Optional: the reconciler's own `local`, `journalPath`, `initializeJournal`, `match`, `repeatedCursorPolicy`, `afterObservation` |

For a paying tool, have trusted code check the price and return it as `amount` from `map(args)`. Refuse the call if the price is missing or uncertain: an omitted amount adds zero to budget usage, and only a grant with `maxAmount` refuses such a call (`AMOUNT_REQUIRED`).

The history must be format 2, created by Core's `createLocalAttemptOwner` (its attempt-record adapter policy), or `governed` refuses (`FORMAT_2_REQUIRED`, `REMOTE_REPORT_PROFILE_REQUIRED`). Every call is captured before its first await with Core's bounded data capture, which refuses proxies, accessors, symbols, cycles, sparse arrays and executable shapes. `assertCurrent` and `assertFence` must synchronously return `undefined`: a native Promise's rejection is observed, but async or thenable guards are refused.

If the history's witness policy has `requireOnOpen`, ask the witnesses in the same process before `governed` or `createManagedReconciler` (Core's `openHistoryStore(historyFile)`, then `await store.checkWitnesses()` and `store.close()`): both read the history at once and cannot wait. After that each call asks by itself when the answer has run out.

Calls that a framework starts together are taken one after the other, in the order they came; a call that waits for your finality answer, handler or status holds up no other. This holds within one `governed(options)`: a second program on the same history waits for the history's writer lock instead.

A call is identified by tenant, host, workflow, session and call id, and bound to its arguments, mapping version, destination and mapped operation: `record` with a reused id and changed content throws `CALL_CONFLICT` (`decide` answers INDETERMINATE).

## Results of `record`

| `status` | Meaning | Handler entered? |
| --- | --- | --- |
| `CORE_RESULT` | Admitted, acknowledged, receipt recorded | Once; a repeat of the call returns `CORE_RESULT` again without entering it |
| `DENIED` | Core refused (`NOT_AUTHORIZED`, `POLICY_REFUSED`); Core's refusal-record metadata is kept when present | No |
| `INDETERMINATE` | Nothing admitted, for example an unmapped tool | No |
| `INDETERMINATE`, `error.code` `HISTORY_CONFLICT`, `mayHaveCommitted` `false` | Another program was writing to the history at that moment. Nothing was admitted: make the same call again (`error.detail.message` says the same) | No |
| `UNCERTAIN` | An admission may exist and the outcome is open | Perhaps |
| `UNCERTAIN` with `receiptError` | The call is admitted and acknowledged, but its receipt is not confirmed in the history (disk full, or another program kept writing for longer than the wait). Make the same call again: it records only the receipt | Once; the repeat does not enter it again |

`core` and `receipt` use Core’s result types. When present, inspect `error.code`, `error.detail`, `error.mayHaveCommitted` and `receiptError`. A result can lack `core` if preparation or execution failed. Catch rejected promises too. Invalid calls, route mismatches and journal conflicts can reject before the adapter returns a status.

**The handler's return value is in no result.** The adapter keeps only its digest, so a model that is given the result of `record` doesn't see what a read or search tool found. If it needs the answer, keep the value in your handler (for example under `context.idempotencyKey`) and pass it on yourself.

## The effect boundary

`awaitFinality` and `assertFence` are **trusted integration contracts**, not a built-in chain or committee consensus. Your host must validate its finality evidence, its current leader lease, and the actual fencing and idempotency of the cooperating downstream service.

| What happens | Handler | Result |
| --- | --- | --- |
| Finality `PENDING`, an outage, or a fence failure | Not entered | `UNCERTAIN`; a retry stays uncertain (no resume permit for an admitted attempt) |
| Another program holds the history's writer lock when the handler is due | Not entered while the call waits, up to 5 seconds; then every check is made again | Goes on once the lock is free; past the bound `UNCERTAIN` with `STORE_BUSY` and `error.detail.handlerEntered: false`, and a retry stays uncertain |
| Revocation while the effect is pending | Already entered | Success withheld; the effect is not undone |
| Retry, restart or journal rollback after admission | Never re-entered | Status lookup only |

Your `status` must look up the original idempotency key and must never dispatch. It returns `undefined` as long as the result is not known: not found, still running, lookup failed. **Any other value is recorded as the result of a finished call.** Only `null`, `false` and an object whose `status` is `UNKNOWN` or `OUTCOME_UNKNOWN` are taken as "not known" too: the call stays `UNCERTAIN`, with `error.code` `STATUS_RESULT_INVALID`.

## The recovery journal

| | |
| --- | --- |
| What it is | Unsigned operational metadata (call phases, stream cursors), not a canonical findings ledger |
| Where | A private directory that must already exist, reached by its real path, owner-only and owned by the process's user |
| Capacity | 256 call slots, 256 stream cursor slots, 4 MiB; a full journal is refused before the prior file is replaced |
| Writes | Bounded strict JSON, exclusive local locks, atomic rename and file fsync. Windows skips directory fsync. |
| Refused | Symbolic links, non-regular files, duplicate keys, malformed state, excess bytes, unsafe POSIX permissions |
| Lock | A write takes `<journal>.lock` for a moment and waits up to 2 seconds for another program's. After that `record` throws `JOURNAL_LOCKED` when this try started nothing: make the same call again. Later in a call the result is `UNCERTAIN` with that code |
| Stale lock | A `<journal>.lock` or `<journal>.page` left after a process died needs operator inspection and removal; it is never taken over automatically. When no program uses the journal, remove that folder and make the call again |
| Two programs | They may use one journal at the same time, as the old and the new edition do during an update: on one computer, in one local folder, with the same route, session and controller |
| A new runtime session | `governed` refuses the old session's file (`JOURNAL_INVALID`). Keep that file; start with a new `journalPath` and `initializeJournal: true`. A call of the old session is then not entered again: it answers `UNCERTAIN` with `OPERATION_CONFLICT`, also when it had finished. To look it up, find the entry in the old file whose `digest` is the result's `callHash`: `managed:` and that entry's name are its intent id, and Core's `receiptCountOf(state, intentId)` is above 0 when its receipt is recorded |

Do not erase or reinitialize a cursor journal to resume an existing stream. The journal does not authenticate a rollback of the whole trusted directory, nor protect against its owner or the OS administrator.

## Reconciling what the provider reports

Your host supplies an already authenticated, ordered provider page: `{ tenantId, host, workflowId, sessionId, after, nextCursor, providerDeclaredComplete, events }`. The fixed route determines the stream; the events cannot select a reconciler, tenant, workflow or session. Each event keeps its `sourceEventIndex` and gets one result:

| Result | When |
| --- | --- |
| `ACCEPTED` | Recorded as a new observation |
| `DUPLICATE` | Its digest is already accepted for the same stream and event reference, by any reconciler |
| `BLOCKED` | Recording failed or Core refused it |
| `UNREPRESENTABLE` | No observed actor (`data.actorId`); the raw evidence is still retained. The page is asked for again until your host leaves this event out of it |

- `data.actorId` is the **observed actor**, not the signing reconciler. `action`, `resource`, `observedAt` and `amount` are included only when supplied. Core decides missing-field lists, match status, duplicates, equivocation and signatures.
- A changed digest is accepted as an equivocation that refers to the earliest observation; a repeat of either version is `DUPLICATE`.
- An optional, trusted `match(event)` maps an event to an earlier admission (`{ intentId }`) or refusal (`{ refusalId }`); the payload cannot choose its match.
- The digest is the SHA-256 of Core's UTF-8 canonical encoding of `{ version: "managed-host-event/1", event }`. Those exact bytes are retained durably before recording, opaque and missing-actor events included, at `<journal>.sources/<hex digest>.canonical.json`: canonical captured envelopes, not byte-for-byte HTTP originals; 128 KiB per file, 4,096 distinct digests, reused only if byte-identical, no silent garbage collection.
- A malformed page, including a missing or invalid event id or type, is refused whole, before any append.

Only a page whose events are all `ACCEPTED` or `DUPLICATE` advances the cursor, after the durable checkpoint; a blocked page keeps its prior token. An event that names no actor blocks its page each time it is supplied: supply the page again without such events, with the same `after` and `nextCursor`; their evidence is already retained. A crash between the append and the cursor update retries through `DUPLICATE`. The guard runs again after the cursor fsync: if it fails, the acknowledgment is withheld although the durable cursor may have changed. That is write and output uncertainty, not a rollback: inspect the retained state before choosing the next token. Empty advancing pages are accepted; a repeated token is refused unless `repeatedCursorPolicy: "ALLOW_EMPTY_STABLE"` and the page is empty. `providerDeclaredComplete` stays the provider's claim, and `coverage` is always `SUPPLIED_HOST_EVENTS_ONLY`.

Process one page at a time per journal. Overlapping calls can fail, for example with `RECONCILIATION_BUSY`. The standalone reconciler’s `cursor()` reads the saved token or returns `null`. With `ALLOW_EMPTY_STABLE`, an empty page can return `checkpointAdvanced: true` with the same token.

| Bound | Limit |
| --- | --- |
| A captured call or page | 64 KiB, 4,096 nodes, depth 16 |
| A page | 1,000 events |
| What a handler or `status` returns | The same bounds, whole numbers only, strings up to 4,096 bytes. A value outside them still finishes the call; the recorded digest then says only that it could not be represented |

## Always ask

`resolveAlwaysAsk(options, event)` is an advisory, provider-mediated veto for a route whose host is `claude-managed-agents`. Bind the authenticated provider session through the fixed route and your live host guard. It accepts only an actual `agent.tool_use` or `agent.mcp_tool_use` event with `evaluated_permission: "ask"`, for a selected tool; route fields the event carries must match.

Configure a pinned effective-configuration digest, the selected tools, and `assertAlwaysAsk(config, selectedTools)`: a synchronous validator, written against the provider's actual effective-policy schema, that verifies every selected tool is `always_ask`. A matching configuration hash alone does not establish that. Configuration, native authority and host binding are rechecked across awaits. It returns its answer, with `allow: true` only for ALLOW. The answer's `event` is the `user.tool_confirmation` in the provider's own fields (`tool_use_id`, the asking event's id; `result`; on a denial `deny_message`): send that one. The function does not send it or bypass the provider. The answer is good for this one asking event and the moment it is given: send it at once. A confirmation that is sent later needs a new call, which checks the live request, the host's configuration and the agent's authority again.

Nothing in this package checks after the answer. Once the provider has an `allow`, it runs the tool, also when the grant is withdrawn in between. If the tool runs in a program of yours, check directly before it runs:

1. the provider session is still the one of your route, and still open;
2. the effective configuration still has the pinned digest;
3. `decide` still answers ALLOW for this exact call.

A tool that consumes a limit, or must never run without a current grant, belongs behind `record`, which decides again itself.

## Heap and memory

The adapter never changes or checks Node's heap limit and prints nothing about it. `governed` and `createManagedReconciler` open the configured history whole, so on a large history the host program needs a large enough heap: size it by the rule in [known issue 111](../../docs/records/KNOWN-ISSUES-r4.md) and set it for the host program, for example `NODE_OPTIONS=--max-old-space-size=<MiB>` in its environment. A process that runs out of memory part way leaves the history as any crash does: complete records stay valid, and an incomplete last record makes every reader refuse the history until it is repaired by hand.

## What the tests show, and what they do not

| The local synthetic tests show | They do not show |
| --- | --- |
| Exclusion ordering and fail-closed behavior | A public chain, a distributed lease or an external business outcome |
| No effect is redispatched after the tested journal rollback | Full anti-rollback storage |
| Observations hold what the supplied pages said | That the provider supplied every event |

**Not owner-attested.** Writing native observations needs no owner privilege or owner head attestation. With `local` as listed above (a runtime session and its `signHash`, no owner signer), everything the adapter writes stays unattested by the owner, and unseen by any witness, until the owner's next write.

## Removed and changed

- Removed on purpose: the old `run` alias, `SignedLedger`, the ledger verification and entry exports, and the ledger-backed helper signatures. Legacy signed ledgers are archive-only. There is no automatic importer: a migration needs reviewed source actors, the source serialization and keys, the retained original signed bytes and manifest, then new native observations at the current head.
- New `/2` identities bind the workflow explicitly (`irontrellis-managed-call/2`, `irontrellis-adapter-route/2`, `irontrellis-managed-stream/2`, `irontrellis-reconciliation-cursor/2`). The frozen `managed-terms/1` stays Keccak-256; `managed-host-event/1` stays SHA-256.
- Core ships the attestation policy for PHL, Proof of Human Lineage (`humanFloor: "ATTESTED"`). This adapter's retained checks establish no additional PHL policy coverage.

## Check it yourself

From a checkout of the repository:

```sh
pnpm install
pnpm -r build
pnpm --filter @ramex-labs/irontrellis-managed-agents test
```

`test/verify-install.py` packs this package, the agent shims and unchanged Core, installs a clean offline consumer, runs the real-engine and framework tests and a strict check of the declarations, and checks every test history with Claude’s separate history checker (built using cited engine code and kept outside this repository). Its paths select the local, pinned toolchain and the checker:

```sh
python3 packages/managed-agents/test/verify-install.py --node <node> --pnpm <pnpm> --output <dir> --store-dir <pnpm store> --tsc <typescript/bin/tsc> --type-roots <dir> --checker <checker>
```

These commands check this package as it ships. They do not test your deployment, and the limits stated above still apply.

Apache-2.0. The package carries the repository NOTICE, with any required attribution appended.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
