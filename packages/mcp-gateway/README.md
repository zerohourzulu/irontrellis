# IronTrellis MCP Gateway

`@ramex-labs/irontrellis-mcp-gateway` **1.0.0-rc.5** puts the MCP tools you approve behind IronTrellis (formerly Continuity), which keeps a signed, replayable history of what each AI agent may do. Before a call reaches an upstream tool, the gateway checks the agent's current authority in that history (format 2); for exactly-once jobs and recorded calls, it also keeps the state of the attempt on disk. MCP client and server dependencies are pinned to **2.3.0**.

Some links in the bundled guides point outside the npm package. To follow them, find `version` in `package.json`, select [tag `v<version>`](https://github.com/zerohourzulu/irontrellis/tags) and open the same guide under `packages/mcp-gateway/docs/`.

## What it is for

An agent that calls its tools directly can act on authority that was taken away a minute ago, or send the same request twice after a lost reply. The gateway sits between your MCP client and the upstream MCP servers you approve, and handles these cases:

| What goes wrong | What the gateway does |
| --- | --- |
| A grant is revoked while the agent runs | It reads the history afresh on every call, so new work under that grant answers `DENIED` |
| A reply is lost and the agent asks again | An exactly-once job answers from its original attempt while its records are intact. It isn't forwarded again unless the owner permits one more send. After you restore a backup, check with the provider before any retry. See [known limitations](docs/KNOWN-ISSUES.md) |
| An upstream tool's definition changes | It compares the tool with the approved definition before each new admission or per-call forward, and refuses a mismatch (`TOOL_CHANGED`) |

## Try it on a synthetic case

A case consists of a history file and a private record directory. Before running `setup`, choose a location for the disposable case using the [private path requirements](docs/OPERATIONS.md#private-paths-for-inspection-and-snapshots). On macOS, avoid `/tmp` and `/private/tmp` so you can run `inspect` afterward.

Install from npm's `next` tag, or use a verified packed installation.

The package brings `irontrellis-mcp-gateway` and `irontrellis-mcp-ops`. To grant, to ask why or to upgrade you need the CLI too: `npm install -g irontrellis@next`. `setup` makes a private synthetic case; add `--mode per-call` for the other mode.

```sh
npm install -g @ramex-labs/irontrellis-mcp-gateway@next
irontrellis-mcp-gateway setup /absolute/new-case
```

Put this command in your MCP client's settings. It serves stdio:

```sh
irontrellis-mcp-gateway --config /absolute/new-case/gateway.json
```

[Raise the client's time limit for starting a server](docs/OPERATIONS.md#give-the-client-time-to-start-the-gateway) now, on the first day.

Look at the case, and later withdraw the right to write:

```sh
irontrellis-mcp-ops inspect --config /absolute/new-case/gateway.json
irontrellis-mcp-ops revoke  --config /absolute/new-case/gateway.json --authority write
```

`setup` creates a format-2 history with one worker agent, two local upstream servers (documents and tickets) and two jobs, `read_incident` and `create_incident_ticket` (two tools of the same names in per-call mode). The worker's grants and session expire after an hour. From your MCP client:

| You call | The gateway answers |
| --- | --- |
| `create_incident_ticket` | `RESPONSE_RETAINED`: forwarded once, and the reply kept on disk |
| `create_incident_ticket` again, with the same title | `RECONCILIATION_ONLY`: the retained reply; nothing is forwarded. A different title is refused (`OPERATION_CONFLICT`) |
| `create_incident_ticket` after the `revoke` | `RECONCILIATION_ONLY` with its retained reply, because it already ran. Had it never run, it would answer `DENIED`: the `write` grant covers this job |

The server speaks stdio and waits for an MCP client. The setup is a disposable case with local credentials and synthetic tools. Protect its private directory and never reuse its credentials in production. An unknown outcome needs investigation of the original business key, not a new key to force a retry.

To put a gateway before a server of your own, use `irontrellis-mcp-gateway create`: [make a case for your own server](docs/OPERATIONS.md#make-a-case-for-your-own-server).

## Choose an execution mode

| | Exactly-once jobs, `mode: "exactly-once"` (the default) | Per-call tools, `mode: "per-call"` |
| --- | --- | --- |
| One operation is | A fixed tool and business key | One call |
| A repeat | Reconciles the original attempt; it isn't forwarded again unless the owner [permits one more send](docs/OPERATIONS.md#reconcile-a-lapsed-admission); changed arguments conflict | Is a new call, checked again. Each per-call repeat starts new work even when recorded. Check the original outcome with the provider first |
| Every call checks | The job's fixed schema and current authority; a new admission also checks the approved tool definition | Current authority and the configured tool definition |
| Admitted as an intent in the history | Every job, once | Each call, only with `recordCalls: true`: set it when each call must be admitted through the recorded path |

A job or recorded call can count against a matching call limit. Neither mode passes an amount. Even with `recordCalls` enabled, a gateway that runs from `gateway.json` cannot enforce a spending budget. A price in tool arguments does not change that. The start names on stderr each budget whose amount cap covers this gateway's agent. What limits a paying tool here is a count cap (`--count-cap`, for jobs and recorded calls) and the provider's own spending limit. A grant with `--max-amount` does not limit it but blocks it: every such call is refused, because none carries an amount (`AMOUNT_REQUIRED`). Only the separate `/cooperative` API can pass an amount: its tool definition must name the field in `projection.amount`; an `amount` field alone passes none.

The profile name is not a guarantee of exactly-once effects inside an arbitrary upstream service. A query-only ALLOW is not a dispatch permit.

`createGateway` defaults to `timeoutMs: 5000` (100–30000 milliseconds). Connection, tool discovery and the tool call each have their own timeout. A recorded call occupies the whole gateway until it finishes. Another `run` on that gateway returns `BUSY`, even for a different server. Unrecorded per-call requests can overlap.

`enforceFromReadOnlyHistory` (set by hand) keeps enforcing from a never-migrated legacy or format-1 history read-only: every open warns, and it serves only calls that need no record: a call that must be recorded is refused (`FORMAT_READ_ONLY` with a `remedy`) before anything is dispatched. Migrate to write.

Keep the authenticated history ID and domain, the agent, runtime session, signers, role and tenure, trusted clock, upstream executable, business mapping and storage outside agent control. A model supplies only the bounded business arguments permitted by the fixed schema. Retiring or revoking authority cannot undo an effect already sent.

## Public imports

| Subpath | Purpose |
| --- | --- |
| root | `createGateway`, gateway/server integration and public types |
| `/operations` | Operator inspection, lease recovery, snapshots and revocation helpers |
| `/access-policy` | Trusted access-policy configuration |
| `/server` | MCP server integration |
| `/data` | The bounded private-file and canonical-data helpers the anchor outbox shares (`durableCreate`, `readPrivate`, `privateDirectory`, …) |
| **`/http`** | `serveGatewayHttp` for loopback evaluation; `serveGatewayRouter` and `serveGatewayBackend` for the explicit router/backend profile |
| **`/cooperative`** | `createCooperativeGateway`, with run, status, recover, cancel and observe over a pinned cooperative destination |
| **`/tasks`** | `createTaskManager` and `routeTaskRequest` for `io.modelcontextprotocol/tasks`, bound to the configured cooperative gateway and caller identity |
| **`/access-http`** | `createAccessVerifier`, binding issuer, resource, keys and the fixed caller/tenant/revision mapping |

The four subpaths in bold are separate capabilities; importing one does not enable another or establish a secure public deployment. Public HTTPS deployment is not part of this release. Each subpath has its compiled runtime and declaration exports and a `default` export key.

For `/access-http`, pass a clock in milliseconds (`Date.now` by default). The verifier returns `expiresAt` in Unix seconds. `isActive` must return `true` synchronously to allow access.

For `/tasks`, `cancel` can return `resultType: "complete"` while cancellation is still pending. Check the task with `get` before assuming it stopped.

The loopback HTTP helper is an evaluation profile. The router/backend profile requires its explicit TLS/mTLS configuration, pinned private peer, channel-bound assertions, nonce storage and independent bearer/Core checks. Trusted `isActive` and current-access guards must remain effective across asynchronous work. A token or authenticated transport is not native authority to perform an operation. HTTP and Tasks do not turn an uncertain effect into a new attempt. If a request was sent on and the backend's answer is late (504), cut off or unusable (502), the router answers `outcome_unknown`: the call may have been carried out, so look it up before you send it again. The backend and the loopback server answer the same (502) when the agent's standing ends after the call was made; the result stays withheld. In per-call mode they and the router answer the same when the access token or the access ends after the call was sent on; in exactly-once mode that is a 401. Update the router first, or the router and its backends together: an older router in front of a new backend still answers 401 after a per-call call was sent on, and a client that then signs in sends the call again. From an older backend, a new router answers `outcome_unknown` instead of passing on a 401. Nothing detects such a mix. A busy backend also reads as `outcome_unknown`, although it did nothing.

## Records and results

A refusal decided by the history is returned with its recording status; a recording failure cannot turn a refusal into ALLOW. Core and budget refusals are distinguished from connector reports; a budget refusal need not concern money. Upstream effect or receipt fields are assertions under the connector/counterparty profile; replay does not prove an external business outcome. Replies retain `externalOutcome: NOT_PROVEN` where applicable.

`isError: false` in an MCP answer does not mean that the operation ran: `DELAYED`, `STOPPED` and `NOT_DISPATCHED` come without the error flag. Read `status` first, then the upstream's own answer (`upstreamResult`).

Read `structuredContent.status` even when MCP returns `isError: false`. A stopped, delayed or undispatched call can have that flag. Check any upstream reply for its own error. An error flag can also accompany `COMMITTED_WITH_FINDING`. Check what was recorded and whether dispatch began before considering a retry.

| Result | Operator interpretation |
| --- | --- |
| `RESPONSE_RETAINED` | An upstream reply was retained; inspect its error status and scope |
| `RECONCILIATION_ONLY` | No new call was sent. The original reply may be unavailable. |
| `OUTCOME_UNKNOWN` | The call was sent, or may have been, and its outcome is not established |
| `DELAYED` / `NOT_DISPATCHED` | The gateway has no sign that the call was sent; inspect the reason and, with anchoring, the resume horizon |
| `STOPPED` | A stop prevents a send now. The call may have been sent earlier |
| `FORWARDED` | Per-call forwarding occurred; inspect whether it was recorded |
| `DENIED` / `REFUSED` | Read the decision and the bounded refusal reason; do not bypass it. If a key was stolen or an agent runs away, follow [the first hour](../../docs/reference/operator-first-hour.md) |
| `BUSY` | Exclusion or a resource boundary prevents concurrent work |

Every message from the agent is checked before the MCP layer sees it: at most 16 KiB, strict JSON, and no more than 1,024 messages within any 60 seconds. A flood ends the gateway (`INPUT_REFUSED`); a long session of ordinary calls does not. Upstream frames may be up to 64 KiB. The default arrival limit is also 1,024 per minute. An upstream server that stops or floods is disconnected and started again, with its tool definition checked, on the next governed call to it.

Access is checked again after the attempt is durably retained and immediately before the call enters the upstream tool. A revocation at that point prevents the new effect, while an attempt already admitted keeps its uncertain state. No callback, old approval or retained result can replace that check.

Use [operations](docs/OPERATIONS.md), [recovery](docs/RECOVERY.md) and [access-policy](docs/ACCESS-POLICY.md) for operator procedures. Snapshot contents are sensitive; protect them as credentials/evidence until the chosen profile's exclusions are verified. Never clear a live lock or recovery journal to make a stuck operation run again.

## Optional anchoring barrier

Privileged hosts can configure the [live anchoring barrier](docs/LIVE-ANCHORING.md) through the programmatic API. It retains an admitted request while waiting for eligible protected reports, checks a stop latch, and resumes only while no dispatch start exists. The CLI setup does not enable anchoring.

Know its limits in this release. This build includes no qualified report producer, and nothing in it verifies a chain anchor: `verifyAnchor` returns no report, `irontrellis verify` takes none, and the diagnostic connector reports cannot release this barrier. A production-profile barrier therefore never opens unless an external producer supplies reports, and it takes the mode a report declares, `CONSENSUS_VERIFIED` included, on that producer's word. No consensus-verified anchoring is claimed; the separate tools used for the demonstration anchoring records report `TRUSTED_NODE` only, never consensus-verified.

## Established and not established

The package's tests cover the real engine, crash and retry, transport, strict declarations and a packed install. The source tests are `src/http-test.test.mjs`, `src/cooperative-test.test.mjs` and `src/http-twohop-test.test.mjs`; the packed verifier is `src/http-verify-install.py` with the selected offline dependencies. These are the package's own tests; no separate review of the transport subpaths is claimed here.

This is not a hostile-code sandbox, distributed transaction manager, proof of downstream success or production chain/finality implementation. Upstreams share the configured host trust boundary. Cooperating destinations need their own checkpoint, fencing and deduplication contract. Whole-directory rollback, compromised administrators, a destination's unseen revocation and irreversible effects after dispatch remain distinct risks.

What the gateway records (admissions, refusals, effects, receipts) is signed with runtime session keys, not the owner key, so it stays unattested and unwitnessed until the next owner write; see [operations](docs/OPERATIONS.md#revoke). The attestation policy for PHL, Proof of Human Lineage (`ATTESTED`), ships in the core; transport test success does not establish every such policy combination.

Dependencies: `@ramex-labs/irontrellis`, `@ramex-labs/irontrellis-remote`, `jose`, `@modelcontextprotocol/server` and `@modelcontextprotocol/client` (jose 6.2.12 and the MCP SDK 2.3.0, pinned exactly). Apache-2.0.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
