# IronTrellis remote tools

IronTrellis (formerly Continuity) keeps a checkable record of who may act for whom, and which duties survive when an AI agent is replaced. `@ramex-labs/irontrellis-remote-tools` 1.0.0-rc.5 supplies the implementation behind the five-subpath `@ramex-labs/irontrellis-remote` SDK: the cooperative destination, the client that talks to it, the executor that runs admitted work, and recovery.

This port uses the format-2 engine (`@ramex-labs/irontrellis`, called Core below) and Core's adapter storage interface, and needs Node.js 22.18 or later. It performs synthetic local effects; service reports never prove an outside outcome.

## What a trusted application builds

| Part | Factory | What it fixes |
| --- | --- | --- |
| Tool registry | `createToolRegistry` | The service, the account and the tool contracts (`REFERENCE_TOOLS` is a sample set) |
| Destination | `createCooperativeDestination` | A loopback service bound to an independently configured format-2 `domain` and `historyId` (the genesis record hash) |
| Client | `createCooperativeClient` | The destination's loopback address and pinned Ed25519 keys: the coordinator's private key and the destination's public key |
| Executor | `createCooperativeExecutor` | A fixed runtime session, role and tenure |
| Recovery | `createCooperativeRecovery` | Status lookup and cancellation (expose cancellation only to the application's operator) |

The package also exports `inspectDestinationLock` and `recoverDestinationLock` for operators, and `createProtectedEvidenceDestination` with `readProtectedEvidence`: a destination whose tools close and restore a reviewer's access to a fixed evidence bundle, and the reviewer's reader. A setting outside these rules is refused with `INVALID_EVIDENCE_CONFIGURATION`, which does not name the setting. The object has exactly `bundleDirectory`, `files`, `resource`, `reviewerTokenHash` and `socketPath`:

- both paths are absolute, without a symbolic link; the bundle folder and the socket's folder are yours, and only you (or, for the socket, also your group: mode 0710) can use them; `socketPath` has at most 100 bytes;
- `resource` is `evidence:` and 1 to 64 letters, digits, `.`, `_` or `-`; `reviewerTokenHash` is a SHA-256 in 64 small hexadecimal digits;
- `files` lists 1 to 16 files, each with exactly `name`, `sha256` and `bytes`, no name twice, together at most 65,536 bytes.

The other subpaths in `package.json` (`./client`, `./destination`, `./durable-store`, `./executor`, `./recovery`, `./validation`, `./wire` and `./protected-evidence`) are internal modules without type declarations.

Keep all configuration, signer callbacks, operator recovery, checkpoint publication, and history paths outside model control. Agent tools receive only the application-selected business fields.

**An amount counts only when you name it in `projection`.** The type `amount` alone checks only the form of the field. IronTrellis then sees no amount, so a money budget deducts nothing. Check this before you use a tool that costs money. The same holds for an identifier and `projection.counterparty`.

```js
const registry = createToolRegistry({
  serviceId: "billing", account: "acct-1",
  tools: [{
    id: "pay_invoice", action: "pay", resource: "invoices",
    fields: { invoice: "identifier", price: "amount" },
    projection: { amount: "price", unit: "cents" },
  }],
});
```

The unit names what the numbers mean. It converts nothing, and all projected tools of a registry must use the same one.

- **The unit isn't the budget's metric.** A remote call always has the metric `amount`. Declare its budget without `--metric`, or with `--metric amount`. A budget with another metric, such as `EUR`, never counts these calls.
- **A grant with `maxAmount` refuses a call without an amount** (`AMOUNT_REQUIRED`).
- **Adding a projection later changes the tool contract's ID.** Finish open operations first. Then change the destination and its callers together: an operation under the old ID is refused (`CONTRACT_MISMATCH`).

## A call, end to end

| Step | Where | What happens |
| --- | --- | --- |
| 1 | Agent | Calls a tool with business fields only, such as a ticket's title. |
| 2 | Executor | Records the admission in the local history, then `checkpointHistory(store)` transfers the history's format-2 export view. |
| 3 | Destination | Accepts the transfer only if it verifies in full and extends the history it accepted before. |
| 4 | Destination | Checks the operation against that history, prepares it, then commits it once: the synthetic effect and its deduplication record share one durable write. Every result it returns is signed. |
| 5 | Executor | Returns the execution result, `externalOutcome: "NOT_PROVEN"` and the revocation boundary `DESTINATION_ACKNOWLEDGED_CHECKPOINT`. `serviceReport` is the last report this executor retained for the operation ID. It can be from an earlier call or `null` if none was retained. |

## Which heads the destination accepts

Every `checkpointHistory(store)` transfers a format-2 export view, and the destination accepts only verified full history transfers. Its `headAuthenticationPolicy` decides how the head of the history must be authenticated:

| | `REQUIRE_OWNER` (the default) | `COORDINATOR_AUTHENTICATED` (explicit) |
| --- | --- | --- |
| Accepts | A head Core authenticates as `HEAD_ATTESTATION`, `STATE_CHECKPOINT` or `GENESIS` | A fully verified runtime tail received in a request signed by the pinned coordinator |
| Claims | An owner-authenticated head | No owner-attested head |

Runtime writes normally leave the new head unattested and unwitnessed until the next owner write; the earlier attestation still covers only the earlier head. Under `REQUIRE_OWNER` the application must obtain a new owner checkpoint or attestation before publishing such a tail; until then the destination refuses it (`CHECKPOINT_CONFLICT`). The executor transfers the history right after recording its own admission, so under `REQUIRE_OWNER` the destination accepts that transfer only when the admission's head is owner-attested; otherwise nothing is prepared, the run ends `OUTCOME_UNKNOWN`, and its result's `diagnostic` says that the destination refused the checkpoint before anything was dispatched. Two setups work: give the executor the owner key as its `signer` (which puts that key in the executor's process), or set the destination to `COORDINATOR_AUTHENTICATED`, as this package's tests do.

If the history's witness policy has `requireOnOpen`, ask the witnesses in the same process before you create an executor or a recovery (Core's `openHistoryStore(historyFile)`, then `await store.checkWitnesses()` and `store.close()`): the factories read the history at once and cannot wait. After that each call asks by itself when the answer has run out.

Both policies enforce the independent history identity and domain, native event signatures and replay, clock monotonicity, and the prior head's record hash. The chosen policy is persisted in the destination identity and cannot change on restart.

## What the destination keeps

The destination persists a reference to the verified transfer and one durable snapshot holding effects, deduplication records and cancellation tombstones. Only `irontrellis-cooperative-destination/1` state with a pinned format-2 history is accepted.

| Rule | What it means |
| --- | --- |
| A checkpoint acknowledged by the destination fences queued work prepared against an older head. | Committing work prepared before it is refused (`CHECKPOINT_CHANGED`). |
| Local revocation only becomes that destination fence after the destination acknowledges the new checkpoint. | Until then, the destination cannot know of the revocation. |
| Trusted local clocks are also checked before committing. | A time earlier than one already accepted is refused (`CLOCK_INVALID`). |

## When the outcome is uncertain

On transport loss during submission or reconciliation, the executor reports `OUTCOME_UNKNOWN` through its adapter. Direct client requests, `executor.checkpoint()`, `recovery.lookup()` and `recovery.cancel()` can reject. A lost reply leaves the outcome uncertain. Keep the original operation ID and business key. Do not resend automatically.

| Function | What it does | What it never does |
| --- | --- | --- |
| `createCooperativeRecovery`, `lookup` | Asks the destination for the operation's status | Prepare or dispatch |
| `createCooperativeRecovery`, `cancel` | Check `serviceReport.result.state`. `CANCELLED` confirms cancellation, `TOO_LATE` means already applied and `UNKNOWN` means no matching record was found. `UNKNOWN` leaves the key available for a later prepare. | Prepare or dispatch |
| `inspectDestinationLock`, `recoverDestinationLock` | Let an operator inspect and recover the exact stale destination lock, on the same host, only after the OS confirms its owning process is absent | Take over a lock because of its age |

The result's `diagnostic` says why there is no answer: the destination did not answer a request in time (with the request, the time and the setting, `timeoutMs` of the client), it could not be reached, or the executor is closed. The run was admitted, so its operation ID is used up: running it again only asks for the status. Look the operation up as soon as the destination answers again. What the application (not the agent) may do then:

| `lookup` answers | What it means | How to go on |
| --- | --- | --- |
| `UNKNOWN` | The destination has not taken the operation in. Nothing was applied, and `cancel` also answers `UNKNOWN`. | Start the work under a new operation ID with the **same** business key. It is applied once; a further operation with that key is refused (`BUSINESS_KEY_CONFLICT`). |
| `PENDING` | It arrived and was not applied. | Cancel it. Its business key is then refused for good, so the work needs a new operation ID **and** a new business key. |
| `APPLIED` | It was applied. | Nothing is left to do. |

A late answer does not stop the destination: the same host goes on with its next call. If the host program itself ended in the middle of a transfer, the next one is refused (`TRANSFER_CONFLICT`, named in the `diagnostic`) until the destination is restarted.

**Closing an access to protected evidence.** Only `SUBMITTED` for `evidence.restrict` says that the access is closed. After any other outcome take it as open. To close it without the destination's answer, stop the destination program: its reader ends with it. A new start brings back the access as it was last recorded.

Wait for outstanding calls to finish before calling `executor.close()`, `recovery.close()` and `await destination.close()`. Closing the executor does not wait for its queue to drain.

## Not in this port

Inline `checkpoint(events)`, segmented bindings, old history profiles, and destination migration are absent.

## LangChain

`./langchain` exports `createIronTrellisTool` and `createIronTrellisTools`, and requires the optional peers `@langchain/core` (1.3.2 or a later 1.x, tested with 1.3.2) and `zod` (4.6.6 or a later 4.x, tested with 4.6.6). Each tool's schema holds only the business fields the application selected; the application fixes the operation ID and business key.

If Core could not say that the operation was admitted, the tool's answer also holds `admissionMayHavePersisted` and one sentence (`notice`). `true` means that the call may be recorded: look it up under the same operation ID before anything else. `false` means that this call was not admitted and nothing was sent. If the destination refused the checkpoint, `diagnostic` says so. The tool never repeats a call by itself.

## Frozen protocol strings

Some strings inside signed or hashed bytes keep the old name's spelling. They are hash and signature domain separators, not accepted aliases:

| Strings | Used in |
| --- | --- |
| `continuity-cooperative-request/1`, `continuity-cooperative-response/1`, `continuity-cooperative-request-signature/1`, `continuity-cooperative-response-signature/1` | The signed request and response envelopes and their signatures |
| `continuity-protected-evidence/1` | The protected-evidence identity |
| `continuity-destination-identity/1`, `continuity-destination-snapshot/1`, `continuity-destination-lock/1` | The durable checksum and lock envelopes |
| `continuity-tool-contract/1`, `continuity-tool-terms/1` | The tool contract and terms identifiers |

The tool contract and terms identifiers use explicit SHA-256. This intentionally differs from the original Keccak-256 digest and does not claim old digest compatibility. The canonical encoding is unchanged: `test/hash-quantity.test.mjs` checks it against vectors from the original code and computes both digests over the same bytes.

## Limits

| Topic | Limit |
| --- | --- |
| Rollback | The store has no authenticated rollback witness: hashes detect corruption, but restoring an entire old destination directory is outside its guarantee. |
| Effects | The destination performs synthetic local effects. A service report never proves an outside outcome. |
| Concurrency | An executor runs one operation at a time; calls made meanwhile wait for their turn. If the destination does not answer, a call can take about 20 seconds (the request and the withdrawal of its transfer). The history is not locked while it waits: the owner can end a permission, and other programs can write. |
| Capacity | A destination accepts at most 256 operations in its lifetime (`CAPACITY_EXHAUSTED`), `evidence.restrict` and `evidence.restore` included; **replace the destination before it is full**, with a new one in an empty directory (a new protected-evidence destination starts with the access open). Afterwards nothing can be withdrawn there any more, except by stopping the destination program. A registry holds 1 to 32 tools of at most 16 fields each. |
| Time per request | Each request checks everything the destination has saved, so it takes longer with every operation and with a longer history. The client waits 10,000 ms per request (`timeoutMs`, 20 to 10,000; the default is the largest value). Two runs of calls one after the other on a busy 28-processor Mac, with 2,000 ms instead: one held for all 256 (load 13 to 20, slowest request 1.2 seconds), the other, with more work beside it, until the 243rd. On a loaded Linux machine one request took longer than 2,000 ms already at the 26th call. So don't set less than the default for a destination that is used for long. |
| PHL, Proof of Human Lineage | This package's tests use the default owner policy, under which owner keys are classed as declared (`DECLARED`). Core ships the PHL `ATTESTED` policy, but no additional adapter-level PHL coverage is established here. |

## Check it yourself

In the repository, run `pnpm install` and `pnpm -r build`, then `npm test` in `packages/remote-tools`. Test fixtures use real Core owner/runtime histories and synthetic keys. The test history export directory can be selected with `IRONTRELLIS_TEST_HISTORY_DIR`, so that an independent history checker can re-check those histories; `test/verify-install.py` runs such a checker over them when given its path with `--checker`.

The test commands above check this package as it ships. They do not test your deployment, and the limits stated above still apply.

## License

Apache-2.0. The package carries the repository NOTICE, with required third-party attribution retained below it; see [LICENSING.md](LICENSING.md) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). The optional peers keep their own licenses.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
