# irontrellis

**Agents change. The structure holds.**

The `irontrellis` command creates, reads, verifies and changes an IronTrellis (formerly Continuity) history: a signed record of authority, duties and succession for AI agents. It answers three questions from that record:

| Question | Command |
| --- | --- |
| **Why** was an action allowed? | `irontrellis why` |
| **Who** is responsible for it now? | `irontrellis responsible` |
| **What** survives an agent that leaves? | `irontrellis survives` |

For guide links, find `version` in this npm package’s `package.json`, select [tag `v<version>`](https://github.com/zerohourzulu/irontrellis/tags) and open `packages/cli/README.md`.

## Upgrade

**Upgrading means reinstalling.** If you use coding-agent hooks on macOS or Linux, reinstall each entry after updating the package. Follow the [hook guide](../../packages/hooks/README.md#upgrade) or [Claude Code plugin guide](../../plugins/irontrellis/README.md#upgrade). A history format upgrade is a separate operation. Windows keeps the earlier hook configuration lookup.

## 60 seconds

```sh
npx irontrellis@next demo
```

The demo plays a short scenario in a temporary history (a grant, a session, a duty, a handover from Bea to Alex), prints the three answers and the commands to ask the history yourself.

Your own history:

```sh
export IRONTRELLIS_HISTORY=./history.jsonl
irontrellis init --owner operations
```

`init` wrote the next owner key, `history.jsonl.owner-next-key.json`, beside the owner key. It belongs off this host. Use an offline folder of its own for each history: every history of this name has a next key of this name, and a lost next key can't be made again. Put your folder in place of `/media/offline/`. Look in it first; it must hold no key:

```sh
ls /media/offline/
mv -n history.jsonl.owner-next-key.json /media/offline/
ls history.jsonl.owner-next-key.json
```

The last command must say that the file isn't there. `mv -n` never replaces a file, but it doesn't say so: if the key is still listed, it wasn't moved. Then take another folder; don't delete anything.

Then:

```sh
irontrellis agent create bea
irontrellis grant collect --to bea --actions read --resources incident:42 --expires +12h
irontrellis authorize --actor bea --action read --resource incident:42
irontrellis verify
```

`authorize` answers ALLOW (exit 0).

Install: `npm install -g irontrellis@next` (Node 22.18 or later; one runtime dependency, `@ramex-labs/irontrellis`).

## The history format

`init` writes format 2 (`irontrellis-event/2`), and every write command writes format 2. Each line carries a record hash that chains to the line before it. A **state root** commits to everything the history establishes at a position; signed **checkpoints** and the owner's attestation in the pin file (`<history>.head`) name that root. `status` shows the root, its record count, the [projection](../../docs/GLOSSARY.md) head and the latest checkpoint; `verify` recomputes the root with a full replay and checks the pin against it.

`irontrellis status --cache-coverage` separately observes whether the shared local snapshot can resume each current owner key. It can be slow: it performs a full replay and one additional open per key. Results describe observed opens, not future performance or remote witness availability; a key can have a root in history while the shared cache still requires that key to replay.

Format 2 was released with 1.0.0-rc.2. A history 1.0.0-rc.2 writes keeps its verdicts: later versions must read it exactly as 1.0.0-rc.2 does, or refuse it; rule fixes after 1.0.0-rc.2 come as a new format. Format 2 as released means challenge profile `g3` (the structure of what a session key signs); the `frozen-r2.3` profile only verifies the frozen conformance vectors.

Older files are read only. A legacy (`continuity-event/0.2`) or format-1 (`irontrellis-event/1`) history answers `authorize`, `why`, `responsible`, `survives` and `handover` and passes `verify`; every write is refused with `FORMAT_READ_ONLY` and a reason (`LEGACY`, `FORMAT_1`, or `MIGRATED`). Move it to format 2 with `migrate`. If such a file is refused because a line is not as it was written, `irontrellis verify --report-lines` lists every affected line and whether its record hash still matches. It reads the file only and writes nothing.

## What a command establishes

| Commands | What they establish | What they do not establish |
| --- | --- | --- |
| Questions: `authorize`, `why`, `responsible`, `survives`, `handover`, `budget show`, `budget headroom`, `duty inspect` | An answer read from the history; nothing is executed | A permission: `ALLOW` is an answer about the record |
| Owner writes: the other commands that write | Events signed by the owner key, which sits next to the history (`<history>.owner-key.json`, mode 0600) or in a signer that file names | — |
| Session writes: `authorize --record-refusal`, and `duty activate`, `dispose` and `contest` | An event signed by a runtime session's key, not the owner key | An owner attestation or a witness statement: those come with the next owner write, and until then `verify` notes `PIN_ATTESTED_EARLIER`. The coding-agent hook's refusals and the MCP gateway's records are session writes too |
| `verify` | The file is intact: the chain, every signature, the pin and its attestation, anchors (anchored heads and anchor logs) and remote witnesses | That the file is the latest copy anywhere, unless a remote witness or an anchor log saw the later heads ([how to check](../../docs/OPERATOR.md#is-this-copy-complete)); that it is the history you mean (below); anything about anchors on a public chain |

### Is it the history you mean?

`verify` also does not establish, on its own, that the file is *the* history you mean. It reads the history id and the first owner keys from the file itself, so a substitute history signed with other keys verifies just as cleanly; the report says so. To rule that out, give the values the history's owner published, which are checked before anything else:

```sh
irontrellis --history ./history.jsonl verify --expect-history-id 0x… --expect-owner-key 0x…
irontrellis --history ./history.jsonl verify --expect-history-id 0x… --expect-owner-keys published-keys.txt
```

`init` (and `irontrellis-hook init`) ends with these values under "Publish these", with the command a reader runs; `verify` shows them too. The owner keys are compared as a set: order and key ids do not matter, a missing or an extra key is refused. A key is an Ed25519 public key as `0x` + 64 hex (or, in the file, an OpenSSH `ssh-ed25519` line) or an account address as `0x` + 40 hex. `export verify` takes the same options.

| Refused with | When |
| --- | --- |
| `HISTORY_ID_MISMATCH` | the history id is not the one you gave |
| `OWNER_KEYS_MISMATCH` | the first owner keys are not exactly the set you gave |
| `HISTORY_CHANGED` | read again after the verification, the file is another history, or the head the verification judged is not on its chain |

On `HISTORY_ID_MISMATCH` or `OWNER_KEYS_MISMATCH`, the expected and found values are in `identity` (`--json`), and nothing else is checked or written.

### A file that lost events

A file whose pin or anchor log shows removed events is refused by every command except `verify`, with `ROLLBACK_DETECTED` and the reason (`BEHIND_PIN`, `PIN_MISSING`, `PIN_UNATTESTED`, …). `verify --accept-rollback` re-pins it as it is and records that.

## Commands

Every command takes `--history <file>` (or `IRONTRELLIS_HISTORY`), `--json`, `--at <time>`, `--owner <id>`, `--controller <id>` and `--help`. Times are milliseconds, an ISO-8601 date, or a duration from now (`+30m`, `+12h`, `+7d`). Write dates as `YYYY-MM-DD`, with two digits for the month and day. For an exact time, include the offset or use UTC, as in `2028-02-29T17:00:00Z`. The CLI no longer guesses the order of dates such as `01/02/2028`. `irontrellis <command> --help` lists every option.

Under an owner policy that needs more than one owner signature, an owner write takes `--cosign-dir <dir>` (a private directory the other owners can reach) and `--cosign-timeout <30m|2h|…>` (default 1 h, at most 24 h). The command prints the line each other owner runs, `irontrellis cosign <prepared.json> --key <their owner key file> [--yes]`, and waits for their signatures without locking the history ([docs/OPERATOR.md](../../docs/OPERATOR.md#signing-with-several-owners)).

Every owner write, and every session write above, opens the whole history. When it needs more JavaScript heap than Node allows, the command restarts itself once, in place, with a larger `--max-old-space-size` when it runs on Linux and the machine has the memory, and prints nothing about it; otherwise it is refused with `OWNER_WRITE_HEAP_TOO_SMALL` before anything is written, with the setting to run again with. Your own `--max-old-space-size` (on the command line or in `NODE_OPTIONS`) is kept and turns this off. Sizes and memory: [known issue 111](../../docs/records/KNOWN-ISSUES-r4.md).

| group | commands |
|---|---|
| history | `init`, `status`, `verify`, `repin`, `export`, `export verify`, `migrate`, `capacity`, `anchor`, `anchor verify`, `quarantine rotation-batch`, `inspect rotation-batch`, `repair rotation-batch` |
| checkpoints | `checkpoint create`, `checkpoint ensure`, `checkpoint list`, `checkpoint verify`, `checkpoint cosign`, `checkpoint coverage` |
| owner keys | `owner status`, `owner commit-next-key`, `owner rotate-key`, `owner recover`, `owner export-key-events`, `cosign`, `upgrade` |
| key custody | `signer test`, `signer ref`, `signer list`, `signer to-ssh`, `doctor` |
| remote witnesses | `witness add`, `witness status`, `witness sync`, `witness remove`, `witness recover-lock` |
| overrides | `dispositions show`, `dispositions record`, `dispositions repair` |
| structure | `agent create`, `agent terminate`, `role create`, `appoint`, `unappoint`, `succession declare`, `succeed`, `session admit`, `epoch advance` |
| authority | `grant`, `delegate`, `prohibit`, `revoke` |
| budgets | `budget declare`, `budget update`, `budget close`, `budget show`, `budget headroom` |
| counterparties | `counterparty register`, `counterparty rotate`, `counterparty retire`, `counterparty receipts` |
| investigation duties | `duty describe`, `duty activate`, `duty dispose`, `duty contest`, `duty inspect` |
| questions | `authorize`, `why`, `responsible`, `survives`, `handover` |
| briefings | `brief`; on Linux and macOS, `operator-store init` and `operator-store status` |
| start here | `demo` |
| on Windows | `windows approve-helper`, `windows helper-status`, `windows revoke-helper` |

`irontrellis upgrade --to 2.2|2.3|2.4 [--dry-run] [--yes] [--reason <text>]` upgrades an existing format-2 history to a later version set (the version of the format-2 rules the history follows). New histories default to 2.4. The owner signs the upgrade. It is one-way and is refused during succession. Use `--dry-run` to review the target, then `--yes` to confirm off a terminal. Earlier readers must be upgraded first. [Operator guide](../../docs/OPERATOR.md#upgrading-a-format-2-history)

`irontrellis owner recover --next-key <file> … --new-next-public-key <key> … [--keep-owner-key <keyId>] --dry-run`, then `--yes`, replaces lost or stolen owner keys with the committed next keys, under an owner policy with `recovery`. The dry run is offline: it never contacts a witness, signs or writes, so the real command can still refuse. With remote witnesses and no current owner key, see [docs/OPERATOR.md](../../docs/OPERATOR.md#43-recovering-lost-or-stolen-owner-keys).

### init

`init` creates the history, its owner key and a committed next owner key (only the next key can rotate the owner key). Its options include:

- `--for gateway` makes a history that an MCP gateway can serve too; it can't be changed later;
- `--max-events` and `--max-state-records` set capacity limits;
- `--checkpoint-every <n>` writes a signed checkpoint every n events;
- `--witness <url> --verifier-key <key>` binds a remote witness from the first write;
- `--signer …` or `--owner-key-ref <file>` keeps the owner key in an ssh-agent, Vault Transit or a command signer.

The printed `historyId` goes into the hook's config, so it refuses any other file. No option creates an older format.

### Briefings

When operators take turns on a history, `irontrellis` tells each one what happened since they last looked ([docs/reference/operator-briefings.md](../../docs/reference/operator-briefings.md)).

- **The first command of a session may print more.** The first `irontrellis` command you run on a history in a new logon session, at a terminal, ends with a short briefing (at most 12 lines) on standard error, after the command's own output. Its standard output and exit code do not change. Without a terminal nothing extra is printed; the briefing is written to `~/.irontrellis/briefings/<history id>.json` instead, at most once every 8 hours for each history, and only when it changed.
- **`irontrellis brief`** shows what needs attention, open items, decisions, key rotations, refusals and known issue counts. `--ack` marks the briefing as seen. Use `--json` for scripts and `--no-names` to replace account names with “an operator.” `--exit-status` exits 0, 10 (open items) or 20 (something needs attention).
- **`irontrellis brief --known-issues`** lists open and partly resolved issues from this package’s `known-issues.json`. For changes since acknowledgment, use `irontrellis brief --json` and read `knownIssues.new`. It compares issue numbers and statuses. For hook reinstall instructions, see [the upgrade guide](../../packages/hooks/README.md#upgrade).
- **Refusals are recorded.** Every refusal except a usage error, `--help` and a confirmation you declined is also written as one line to `~/.irontrellis/operator-records/uid-<n>.jsonl` (0600, in a 0700 folder), so the next briefing shows it. At a terminal, a refusal that could not be written there adds one `note:` line after it; nothing else changes. `~/.irontrellis/operator-state.json` is a small cache; if you delete it, the count of refusals that could not be recorded is lost.
- **`irontrellis operator-store init --shared --group <group>`** (Linux and macOS, as root) makes a store that a group of accounts share; `irontrellis operator-store status` shows what exists.

`IRONTRELLIS_HOME` moves `~/.irontrellis`. Briefings are advisory and not signed: an account can change the records it wrote.

### Budgets

A matching admission adds one to the count. Amount and per-operation caps check the amount your application supplies. An omitted amount counts as zero, even if the tool charges money. An MCP gateway that runs from `gateway.json` supplies no amount. Hook checks consume neither count nor amount. For paid work, require a checked amount in the agreed units before admission and enforce a spending limit with the provider. A grant with `--max-amount` refuses every request without an amount (`AMOUNT_REQUIRED`), so it blocks a paying tool behind the hook or such a gateway instead of limiting it. Behind the gateway, `--count-cap` (jobs and recorded calls only) and the provider's own spending limit still limit. No budget counts a hook call, not even a count cap, because an allowed call is not recorded. A count cap that other calls have used up can still refuse one.

```sh
irontrellis budget declare spend --actors bea --amount-cap 100 --per-operation-cap 60
irontrellis budget declare team --roles buyer --amount-cap 1000 --period-ms 86400000 --carry-unused --carry-cap 500
irontrellis budget update spend --amount-cap 80
irontrellis budget headroom spend
```

A budget limits a group of requests (actors, roles, actions, resources, metric) with an amount, count or per-request cap, for one period or fixed windows; unused allowance can roll over up to a cap. `update` applies from now on and keeps the usage; `close` is final. `declare` warns when no witness is bound (an older copy would restore spent budget), when a request could match more than 16 budgets (refused), and what an amount cap counts.

Headroom shows recorded usage only. `budget show` says how many calls carried no amount. `--metric EUR` matches only `run()` calls made with `metric: "EUR"`; every other call has the metric `amount`, so leave `--metric` out for those. `budget show` also says when no call has used the budget's metric.

### Recording a refusal

```sh
irontrellis authorize --actor bea --action pay --resource vendor:1 --amount 80 \
  --record-refusal --session s:bea --session-key bea.key
```

A `DENY` or `INDETERMINATE` answer is then recorded as a refusal signed by the actor's own session (the key file `session admit --new-key` wrote). The engine decides the request again before it signs; one that would now be allowed is not recorded.

### Checkpoints

`checkpoint create` records a signed checkpoint (head, state root, record count, projection head); `list` shows them; `verify` replays from the genesis and checks each one against the recomputed roots.

`checkpoint ensure [--max-distance <n>]` records a signed checkpoint only when one is needed: when the newest signed root that this owner key can resume from is more than `<n>` positions behind the head (default 128; 1 to 255), or when there is no such root. Otherwise it writes nothing and prints `UNCHANGED` with the distance and the root it found. Run it regularly so that a usable root is never far behind the head. A gateway still reads the whole history when it starts.

`checkpoint cosign [--position <n>]` lets an open that holds the owner key resume from the snapshot instead of replaying the whole history (format 2). It replays the history in full, computes the head, state root and projection head at the snapshot base (or at `--position`), and has the history's owner key file sign them. The result goes only to the pin cache, `<history>.reader-pins`, which holds at most 128 pins and reports any it drops; the history, `.head` and the anchor log are never written. A key that cannot hold a resume root there is refused before anything is signed. When the history requires a witness check, the command renews it before signing and again after the signer answers, so a slow signer can't outlast it; if the renewal fails, nothing is published (`WITNESS_UNAVAILABLE`). If the history or its snapshot changed while the signer worked, the signature is dropped and nothing is published (`READER_PIN_STATE_CHANGED`); run it again. An open with the owner key uses only that key's qualified pins. An open with no owner key may use a qualified pin from any owner key; the pin is still checked against the keys and policy the history establishes, its signature and the recomputed commitments.

`checkpoint coverage` writes nothing. For each owner key in force, it says whether an open holding that key resumes from the snapshot now, and from which signed root. For that key's cached pins, it lists the positions present in the cache and, of those, the ones usable: checked against a full replay (signature, key, head, time, state root and projection head).

### Counterparties

`counterparty register acme --key acme:1=0x…` registers a counterparty whose signed receipts may be recorded; `rotate` replaces its keys (the receipt chain continues); `receipts` lists what was recorded. A receipt's amount and outcome are the counterparty's claim, bound to the intent but not proven.

### Investigation duties

The duty commands continue an existing attempt duty under the investigation policy. They sign with the session of the duty's assignee (`--session`, `--session-key`).

```sh
irontrellis duty describe duty:incident-42 --incident incident.txt --attester-role analyst --session worker:1 --session-key worker.key
irontrellis duty activate investigation --duty duty:incident-42 --incident incident.txt --attester-role analyst --authority duty:activate --session worker:1 --session-key worker.key
irontrellis duty dispose first --duty duty:incident-42 --disposition COMPLETED_UNDER_POLICY --report report.json --all-satisfied "Reviewed." --attestation-authority duty:attest --disposition-authority duty:dispose --session worker:1 --session-key worker.key
irontrellis duty inspect duty:incident-42
```

`describe` writes and grants nothing; it prints the three grants the owner must make. Only the sha256 of the incident and report files enters the history. A repeat with the same id signs nothing; the same id with other content is `OPERATION_CONFLICT`. `irontrellis-mcp-gateway setup <dir> --investigation` creates a case to try this on.

### Export

`export` prints the events as a JSON array. Use `export --view` for a view of the whole history or `export --from <n> --to <n>` for a range. Save the view to a file and run `export verify <file>` to check the hashes, both state roots and the events between them.

For a range that starts after position 0, include **both** `--records` and `--attestations`. The first includes the records at both ends so the verifier can rebuild the starting state. The second includes available owner signatures. Choose a starting position covered by a head attestation or by a checkpoint at the next position. If the view otherwise verifies but lacks that signature, verification fails with `START_NOT_AUTHENTICATED`.

`--allow-unauthenticated-start` checks the transition alone and never confirms the history's identity when the start is unsigned. It still requires the starting records.

With `--expect-history-id` it first checks the history id of the genesis the view states; with `--expect-owner-key(s)` it compares the first owner keys once the view has verified (a view that carries no genesis has none).

### migrate

```sh
irontrellis migrate old.jsonl new.jsonl --accept-unpinned-source --reason "<why>"
irontrellis migrate --status new.jsonl.migration-plan.json
```

`migrate` re-records a legacy or format-1 history as format 2 under a new owner key, in steps a re-run resumes after a crash: plan, target, pin, snapshot, then a `.migrated` fence beside the source. The source is never changed; once fenced, writers and enforcing readers refuse it. Continuity files have no pin and need `--accept-unpinned-source` (check the source against a copy you trust first). `--status <plan>` reports the phase, whether the outputs verify, the target's root and the next step; without a plan it says whether the `--history` file is native format 2, a target, a fenced source or still needs migrating.

### Exit codes and errors

| exit | meaning |
|---|---|
| 0 | Success, including ALLOW from `authorize` and a clean `verify` report. |
| 1 | General failure, including a problem found by `verify`, `checkpoint verify` or `export verify`. A full `doctor` audit also returns 1 for any FAIL or a `HOOKS_FAIL_OPEN` warning. |
| 2 | `authorize` returned DENY or `doctor` reported a usage error. |
| 3 | `authorize` returned INDETERMINATE or `doctor` reported `HISTORY_REQUIRED` as its only FAIL. |
| 4 | The event was recorded. Do not repeat the write. Follow the instructions for the reported code below. |

**Doctor reports.** Give the history once, as an argument or with `--history`. If you supply neither, `doctor` uses `IRONTRELLIS_HISTORY` when nonempty. Without either, it takes the history that the project's `irontrellis-hook.json` names, if this account's `irontrellis-hook init` wrote that file, and says so. With no history, it checks the local installation and marks the history audit `SKIPPED`. Warnings, including `HOOKS_FAIL_OPEN`, leave exit 3 unchanged in this case. Another FAIL gives exit 1. For a completed `--json` report, check `ok` and `findings`. A full audit can return 1 even when `summary.fail` is zero. See [doctor exit status](../../docs/reference/custody-diagnostics.md#doctor-exit-status).

**Recorded writes.** For `WRITTEN_UNATTESTED`, the signer did not attest the new head. Run `irontrellis repin` once the signer responds. For `COMMITTED_WITH_FINDING`, a later step reported a serious problem. Run `irontrellis verify` and `irontrellis witness status` on the affected history. Treat the finding as a security event and resolve it before proceeding.

A command error prints `error: <CODE> — <sentence>` on stderr (`error: <CODE> [<REASON>] — …` when there is a closer reason), then the engine's own message when the sentence does not already carry it, then the values it names and a `Next:` line; with `--json`, `{ "error": { "code", "message", "detail"?, "errorReason"?, "context"?, "fields"?, "nextStep", "outcome" } }` on stdout, where `detail` is that engine message, `context` its machine-readable details (a lock path, for example) and `outcome` what the refusal changed. `--json` prints one document in the core's result shapes, bigints as decimal strings. Color appears only on a terminal; `--no-color` or `NO_COLOR` (any value) turns it off, and `FORCE_COLOR` turns it on without a terminal (`FORCE_COLOR=0` turns it off).

Write commands read the owner and domain from the file and retry while another writer holds the lock. The controller comes from `--controller`, `IRONTRELLIS_CONTROLLER`, the first `AGENT_CREATED` event, or the owner.

## Limits

- `--intent` re-checks the recorded runtime signature, which binds the domain at admission. Intents admitted before a migration are answered by the source archive; the migrated copy says so (`MIGRATED_INTENT`).
- `anchor --kind rekor` writes to a Sigstore Rekor v2 (rekor-tiles) log and `anchor verify` checks the receipts against a pinned log key. It was tested against local rekor-tiles servers, and once against Sigstore's staging and production logs (04 November 2026); the tests check those runs' receipts offline. A Rekor anchor shows that the log accepted the head's signed attestation; it shows no time and nothing about the history's content ([docs/reference/anchoring-rekor.md](../../docs/reference/anchoring-rekor.md)).
- `verify` checks that the heads this command anchors (`anchor --kind local|rekor`) stay a prefix of the history, and checks the local anchor logs. It also checks Rekor receipts offline against the Sigstore trust this release pins (receipts from other logs are reported as not checked; `--log-key` adds a log, and `anchor verify` takes the full set of options). It does not verify anchors on a public chain ([known issues 54, 56 and 71](../../docs/records/KNOWN-ISSUES-r4.md)); the separate anchoring tools used for the public-chain demonstration records report `TRUSTED_NODE` only, never consensus-verified.
- Remote witnesses hold heads, not state roots. A rollback is detected against the head.
- Without `--expect-history-id` and `--expect-owner-key`, `verify` confirms the file against itself only: the history id and the first owner keys come from the file. The Python verifier has no such option yet; the programming interface takes `expectHistoryId` and `expectOwnerKeys`.

## Reference

[docs/HISTORY-FORMAT.md](../../docs/HISTORY-FORMAT.md) (format 2, with formats 1 and 0.2 in a read-only appendix), [docs/MIGRATION.md](../../docs/MIGRATION.md), [docs/OPERATOR.md](../../docs/OPERATOR.md), [docs/CUSTODY.md](../../docs/CUSTODY.md), [docs/WITNESS.md](../../docs/WITNESS.md), and the engine: [`@ramex-labs/irontrellis`](../core/README.md).

Apache-2.0.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
