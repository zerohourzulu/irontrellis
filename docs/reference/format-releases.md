# Format and version labels: which release reads them

The format and version labels IronTrellis readers check, and the first IronTrellis release that reads each. When a
reader refuses a label, its message names the label and this release ("this history needs IronTrellis `<release>` or
later"), or, for a label not in this table, says that the label is not known to this release and may come from a
newer IronTrellis. The error code and the verdict do not change; where the error carries a detail record, the
refused label is also in `detail.formatLabel` (`label`, `expected`, `known`, and for a known label `firstRelease`,
`predatesPublicHistory` and `readAs`). A refused label is repeated only when it is a lowercase `name/version` of
printable ASCII, at most 96 bytes; anything else gets the generic refusal, without `detail.formatLabel`.

The public history starts at 1.0.0-rc.2. A label marked "(first public release)" was already read
by the first public commit: it may be older than that release, but no earlier release is public.

The table is `FORMAT_RELEASES` in `packages/core/src/format-releases.ts`, exported by `@ramex-labs/irontrellis`.
This page is generated from it by `node scripts/generate-format-releases.mjs`; the Core test
`format-releases.test.mjs` fails when the page and the table differ, or when one of three forms in the reader
packages (Core, the CLI, the witness, the hooks, managed agents, remote and remote tools; `.ts` and `.mjs`) has no
entry:

- a quoted `name/version` literal;
- a label built from parts, in one of two forms on a single line: a template literal that starts with `irontrellis-`
  or `continuity-` and holds a `${…}` and a `/`; or a quoted fragment that starts with `irontrellis-` or
  `continuity-` followed by `+`, or a `+` followed by a quoted `/` and a digit. Each must be the direct argument of
  `knownFormatLabel(…)` (which throws for a label without an entry) or start with a template listed in
  `FORMAT_LABELS_CONSTRUCTED`. Comment lines are skipped;
- an expected label a refusal names (`formatLabelNote` throws for one without an entry).

The scan does not see a template over several lines, a label whose `irontrellis-` or `continuity-` prefix is itself
a variable or a `${…}`, a label joined with `concat()` or `join()`, or a label read from a value set elsewhere.
Such a label is outside the check.

## History formats (genesis `versions.eventSchemaVersion`)

| Label | Read as | First release that reads it |
|---|---|---|
| `continuity-event/0.2` | the legacy history format (genesis versions.eventSchemaVersion) | 1.0.0-rc.2 (first public release) |
| `irontrellis-event/1` | history format 1 (genesis versions.eventSchemaVersion) | 1.0.0-rc.2 (first public release) |
| `irontrellis-event/2` | history format 2 (genesis versions.eventSchemaVersion) | 1.0.0-rc.2 (first public release) |

## Other genesis literals

| Label | Read as | First release that reads it |
|---|---|---|
| `sha256` | versions.historyHashAlgorithm of a format-1 or format-2 genesis | 1.0.0-rc.2 (first public release) |
| `continuity-receipt/0.2` | versions.receiptSchemaVersion of a legacy genesis; a legacy receipt's schemaVersion | 1.0.0-rc.2 (first public release) |
| `irontrellis-receipt/1` | versions.receiptSchemaVersion of a format-1 genesis; a format-1 receipt's schemaVersion | 1.0.0-rc.2 (first public release) |
| `irontrellis-receipt/2` | versions.receiptSchemaVersion of a format-2 genesis; a format-2 receipt's schemaVersion | 1.0.0-rc.2 (first public release) |
| `continuity-query-envelope/0.2` | versions.queryEnvelopeVersion of a legacy, format-1 or format-2 genesis; the query operation version | 1.0.0-rc.2 (first public release) |
| `irontrellis-query-envelope/2` | versions.queryEnvelopeVersion of a format-2 genesis in version set 2.1 (SPEC §5.1.1); the query operation version | 1.0.0-rc.3 |
| `irontrellis-refusal-accounting/1` | versions.refusalAccountingVersion of a format-2 genesis in version set 2.2 (2.1 plus REFUSALS_RATE_LIMITED, the signed count of rate-limited refusals) | 1.0.0-rc.3 |
| `irontrellis-override-disposition/1` | versions.overrideDispositionVersion of a format-2 genesis in version set 2.3 (2.2 plus OVERRIDE_DISPOSITION_RECORDED, an operator's owner-signed disposition of an override, accept or force path) | 1.0.0-rc.3 |
| `irontrellis-storage-generation-event/1` | versions.storageGenerationVersion of a format-2 genesis in version set 2.4 (2.3 plus STORAGE_GENERATION_ADVANCED, an owner-recorded recovery generation of a gateway's attempt storage) | 1.0.0-rc.3 |
| `irontrellis-record-retention/1` | versions.recordRetentionVersion of a format-2 genesis in version set 2.4 (RECORD_RETENTION_POLICY_SET, the owner's signed retention policy for recorded calls; not yet activatable) | 1.0.0-rc.3 |
| `continuity-authorization-proof/0.2` | versions.authorizationProofVersion of a legacy or format-1 genesis | 1.0.0-rc.2 (first public release) |
| `irontrellis-authorization-proof/2` | versions.authorizationProofVersion of a format-2 genesis | 1.0.0-rc.2 (first public release) |
| `continuity-runtime-authorization/0.2` | versions.runtimeAuthorizationVersion of a legacy or format-1 genesis | 1.0.0-rc.2 (first public release) |
| `irontrellis-runtime-authorization/2` | versions.runtimeAuthorizationVersion of a format-2 genesis | 1.0.0-rc.2 (first public release) |
| `continuity-administrative-authorization/0.2` | versions.administrativeAuthorizationVersion of a legacy or format-1 genesis; the administrative authorization of an event | 1.0.0-rc.2 (first public release) |
| `irontrellis-administrative-authorization/2` | versions.administrativeAuthorizationVersion of a format-2 genesis; the administrative authorization of an event | 1.0.0-rc.2 (first public release) |
| `irontrellis-control-authorization/1` | versions.controlAuthorizationVersion of a format-1 genesis | 1.0.0-rc.2 (first public release) |
| `irontrellis-control-authorization/2` | versions.controlAuthorizationVersion of a format-2 genesis | 1.0.0-rc.2 (first public release) |
| `irontrellis-record/2` | versions.recordChainVersion of a format-2 genesis | 1.0.0-rc.2 (first public release) |
| `irontrellis-state/2` | versions.stateDerivationVersion of a format-2 genesis; a checkpoint's derivationVersion | 1.0.0-rc.2 (first public release) |
| `irontrellis-projection/2` | versions.projectionVersion of a format-2 genesis; a checkpoint's projection | 1.0.0-rc.2 (first public release) |
| `declared-principal-root/0.2` | the genesis rootRecognitionPolicy | 1.0.0-rc.2 (first public release) |

## Signature schemes (genesis `versions.signatureScheme`)

| Label | Read as | First release that reads it |
|---|---|---|
| `eip191-personal-sign-keccak256` | versions.signatureScheme of a genesis | 1.0.0-rc.2 (first public release) |
| `ed25519` | versions.signatureScheme of a format-1 or format-2 genesis | 1.0.0-rc.2 (first public release) |

## Store line formats (each line's `version`)

| Label | Read as | First release that reads it |
|---|---|---|
| `continuity-portable-file-store/0.2` | the record version of a legacy history file's lines | 1.0.0-rc.2 (first public release) |
| `irontrellis-portable-file-store/1` | the record version of a format-1 history file's lines | 1.0.0-rc.2 (first public release) |
| `irontrellis-portable-file-store/2` | the record version of a format-2 history file's lines | 1.0.0-rc.2 (first public release) |
| `continuity-directory-history/1` | the manifest format of a Continuity 0.3 directory store, read only at its manifest head | 1.0.0-rc.3 |

## Side files

| Label | Read as | First release that reads it |
|---|---|---|
| `irontrellis-disposition-log/1` | a line of the disposition log, `<history>.dispositions.jsonl` or the per-user log: the intent written before an override takes effect, and its outcome | 1.0.0-rc.3 |
| `irontrellis-disposition-binding/1` | the record of which disposition log a history writes to, chosen at its first use: `<history>.dispositions-binding.json`, or per user when the history's folder is not writable | 1.0.0-rc.3 |
| `irontrellis-pinned-head/1` | the pin (`<history>.head`) | 1.0.0-rc.2 (first public release) |
| `irontrellis-head-attestation/1` | a format-1 head attestation (the pin's attestation, an anchor log entry, a witness binding) | 1.0.0-rc.2 (first public release) |
| `irontrellis-head-attestation/2` | a format-2 head attestation (the pin's attestation, an anchor log entry, an export view) | 1.0.0-rc.2 (first public release) |
| `irontrellis-snapshot/2` | the format-2 state snapshot (`<history>.state`) | 1.0.0-rc.2 (first public release) |
| `irontrellis-reader-pins/1` | the per-reader checkpoint pin cache (`<history>.reader-pins`): owner-key /2 attestations, each a resume root for its own reader only | 1.0.0-rc.3 |
| `irontrellis-witness-state/1` | the witness state file (`<history>.witness.json`) | 1.0.0-rc.2 (first public release) |
| `irontrellis-witness-lock/2` | the witness state file's lock record (`<history>.witness.json.lock`): generation, holder, place and proof | 1.0.0-rc.3.2 |
| `irontrellis-witness-recovery-claim/1` | a claim of irontrellis witness recover-lock on one inode (`<history>.witness.json.lock.recover-<dev>-<ino>`) | 1.0.0-rc.3.2 |
| `irontrellis-migrated/1` | the migration fence marker of a migrated source | 1.0.0-rc.2 (first public release) |
| `irontrellis-migration-plan/1` | the migration plan | 1.0.0-rc.2 (first public release) |
| `irontrellis-export/2` | an export view (and the view header of a history transfer) | 1.0.0-rc.2 (first public release) |
| `irontrellis-history-transfer/1` | a history transfer manifest | 1.0.0-rc.2 (first public release) |
| `irontrellis-key-event-bundle/1` | a key-event bundle | 1.0.0-rc.2 (first public release) |
| `irontrellis-pending-rotation/1` | the pending owner-key rotation record | 1.0.0-rc.2 (first public release) |
| `irontrellis-pending-rotation/2` | the complete sealed rotation and disposition batch | 1.0.0-rc.3 |
| `irontrellis-pending-rotation/3` | the sealed rotation batch with its original file identity, byte digest and disposition heads | 1.0.0-rc.3 |
| `irontrellis-operator-record/1` | a line of the machine-local operator-record store (Windows: the approvals, refusals and uses of the key-rotation helper; every platform: refusals, briefings shown and acknowledged, cursor findings) | 1.0.0-rc.3 |
| `irontrellis-operator-state/1` | ~/.irontrellis/operator-state.json: an account's briefing cache (sessions briefed, the last digest and report, counts); deletable without loss | 1.0.0-rc.3 |
| `irontrellis-known-issues/1` | known-issues.json, shipped in the irontrellis package: the release's known issues with their status, read by irontrellis brief | 1.0.0-rc.3 |
| `irontrellis-refusal-spool/1` | a refusal spool line | 1.0.0-rc.2 (first public release) |
| `irontrellis-rate-count-pending/1` | a line of `<history>.refusals.ratelimited` or of one of its claim files: one batch of rate-limited refusals not yet signed into a REFUSALS_RATE_LIMITED | 1.0.0-rc.3 |
| `irontrellis-refusal-bucket/1` | `<history>.refusals.bucket`: the hooks' shared refusal rate limit, each agent's tokens | 1.0.0-rc.3 |
| `irontrellis-owner-key/1` | an owner key file | 1.0.0-rc.2 (first public release) |
| `irontrellis-owner-next-key/1` | a next-key file | 1.0.0-rc.2 (first public release) |
| `irontrellis-owner-key-ref/1` | an owner key reference | 1.0.0-rc.2 (first public release) |
| `irontrellis-owner-next-key-ref/1` | a next-key reference | 1.0.0-rc.2 (first public release) |
| `irontrellis-session-key/1` | an irontrellis-hook session key file | 1.0.0-rc.2 (first public release) |
| `irontrellis-guard-account/1` | the Hooks account record (account.json), read by Hooks and the CLI | 1.0.0-rc.4 |
| `irontrellis-guard-account/2` | the multi-host Hooks account record (account.json), read by Hooks and the CLI | 1.0.0-rc.5 |
| `irontrellis-hook-config/1` | the irontrellis-hook config (irontrellis-hook.json) | 1.0.0-rc.2 (first public release) |
| `irontrellis-hook-connector-key/1` | the irontrellis-hook connector key file | 1.0.0-rc.2 (first public release) |
| `irontrellis-route-choice/1` | the irontrellis-hook route-choice file | 1.0.0-rc.2 (first public release) |
| `irontrellis-route-session/1` | an irontrellis-hook route session file | 1.0.0-rc.2 (first public release) |
| `irontrellis-witness-key/1` | the witness server's key file (witness-key.json) | 1.0.0-rc.2 (first public release) |
| `irontrellis-adapter-recovery/2` | the managed-agents adapter recovery journal | 1.0.0-rc.2 (first public release) |
| `irontrellis-cooperative-destination/1` | a remote-tools destination's state file | 1.0.0-rc.2 (first public release) |
| `continuity-destination-snapshot/1` | a remote-tools destination snapshot | 1.0.0-rc.2 (first public release) |
| `continuity-destination-identity/1` | a remote-tools destination identity file | 1.0.0-rc.2 (first public release) |
| `continuity-destination-lock/1` | a remote-tools destination lock file | 1.0.0-rc.2 (first public release) |
| `continuity-local-packet-attempt/0.2` | a local evidence-packet attempt record | 1.0.0-rc.2 (first public release) |
| `continuity-local-packet-manifest/0.2` | a local evidence-packet manifest | 1.0.0-rc.2 (first public release) |
| `continuity-local-packet-ack/0.2` | a local evidence-packet acknowledgment | 1.0.0-rc.2 (first public release) |
| `continuity-migrated-file/1` | the marker a Continuity 0.3 migration left in place of the old file, naming its directory store | 1.0.0-rc.3 |
| `irontrellis-anchor-disclosure-superseded/1` | the mark that an anchor-disclosure ceremony's prepared request is superseded; a later collection or approval refuses that request | 1.0.0-rc.3 |

## Witness protocol artifacts

| Label | Read as | First release that reads it |
|---|---|---|
| `irontrellis-memory/1` | an experimental memory report of a command, ORDINARY or BOUNDED (a held format-2 run, with its bound fields): its event, admission and byte counts and the peak memory; the label is checked when the report is assembled | 1.0.0-rc.3 |
| `continuity-cooperative-request/1` | a remote-tools cooperative request body | 1.0.0-rc.2 (first public release) |
| `continuity-cooperative-response/1` | a remote-tools cooperative response body | 1.0.0-rc.2 (first public release) |
| `irontrellis-head-statement/1` | a signed head statement | 1.0.0-rc.2 (first public release) |
| `irontrellis-witness-entry/1` | a witness log entry | 1.0.0-rc.2 (first public release) |
| `irontrellis-witness-entry/2` | a witness log HEAD entry that carries an owner key recovery (the witness recovery signer) | 1.0.0-rc.3 |
| `irontrellis-witness-receipt/1` | a witness receipt | 1.0.0-rc.2 (first public release) |
| `irontrellis-witness-latest/1` | a witness latest note | 1.0.0-rc.2 (first public release) |
| `irontrellis-cosign-prepared/1` | a prepared control event awaiting co-signatures (irontrellis cosign reads it) | 1.0.0-rc.3 |
| `irontrellis-cosign-entry/1` | one owner's co-signature entry for a prepared control event | 1.0.0-rc.3 |
| `irontrellis-anchor-disclosure/1` | owner consent to disclose an exact anchor submission | 1.0.0-rc.3 |
| `irontrellis-anchor-disclosure-entry/1` | an owner approval of an anchor disclosure request | 1.0.0-rc.3 |
| `irontrellis-anchor-receipt/1` | a locally retained or independently recovered receipt bound to the original anchor attempt | 1.0.0-rc.3 |
| `irontrellis-witness-disclosure/1` | owner consent to disclose a witness registration | 1.0.0-rc.3 |
| `irontrellis-witness-disclosure-entry/1` | an owner approval of a witness disclosure request | 1.0.0-rc.3 |
| `irontrellis-cosign-prepared/2` | a co-signing round with the fixed operation plan and its signed prefix | 1.0.0-rc.3 |
| `irontrellis-cosign-entry/2` | one owner's reply naming the operation, round and digest of the exact request | 1.0.0-rc.3 |

## Literals inside event data

| Label | Read as | First release that reads it |
|---|---|---|
| `irontrellis-relay-authorization/1` | relayAuthorization of a session-signed relay row | 1.0.0-rc.3 |
| `irontrellis-counterparty-receipt/2` | a counterparty receipt envelope in a format-2 event | 1.0.0-rc.2 (first public release) |
| `irontrellis-rekor-v2-receipt/1` | the version of a Rekor v2 anchor receipt in an ANCHOR_RECORDED event | 1.0.0-rc.3 |
| `continuity-attempt-disposition/1` | the duty-policy descriptor and disposition of a duty-policy event | 1.0.0-rc.2 (first public release) |
| `continuity-duty-finding/1` | the finding challenge of a duty-policy event | 1.0.0-rc.2 (first public release) |
| `local-investigation/1` | the criteriaProfile of a duty-policy descriptor | 1.0.0-rc.2 (first public release) |
| `irontrellis-human-attestation/1` | a human attestation in a format-2 control event | 1.0.0-rc.2 (first public release) |
| `irontrellis-local-owner/2` | the policyVersion of a migrated format-2 genesis | 1.0.0-rc.2 (first public release) |
| `continuity-remote-service-report-ack/1` | the acknowledgment schemaVersion of a remote-service report | 1.0.0-rc.2 (first public release) |
| `irontrellis-remote-service-report-ack/1` | the acknowledgment schemaVersion of a remote-service report under adapter editions E7–E9 (version set 2.1, SPEC §5.1.1) | 1.0.0-rc.3 |
| `continuity-adapter-acknowledgment/0.2` | the evidence type of an adapter acknowledgment | 1.0.0-rc.2 (first public release) |
| `continuity-local-endpoint-state-ack/1` | the evidence type of a local endpoint-state acknowledgment | 1.0.0-rc.2 (first public release) |
| `continuity-local-document-release-ack/1` | the evidence type of a local document-release acknowledgment | 1.0.0-rc.2 (first public release) |
| `continuity-adapter-no-effect/0.2` | the evidence type of a simulated adapter's no-effect evidence | 1.0.0-rc.2 (first public release) |

## Operation versions a call names

| Label | Read as | First release that reads it |
|---|---|---|
| `irontrellis-relay-command/1` | intent-scoped identity of a signed relay operator command | 1.0.0-rc.3 |
| `continuity-authorization/0.2` | the operationVersion of an authorization call | 1.0.0-rc.2 (first public release) |
| `continuity-authority-evaluation/0.2` | the operationVersion of an authority-path evaluation | 1.0.0-rc.2 (first public release) |
| `continuity-intent-admission/0.2` | the operationVersion of an intent admission | 1.0.0-rc.2 (first public release) |
| `continuity-receipt-verification/0.2` | the operationVersion of a receipt verification | 1.0.0-rc.2 (first public release) |
| `continuity-receipt-record-admission/0.2` | the operationVersion of a receipt record admission | 1.0.0-rc.2 (first public release) |
| `continuity-adapter-submission/0.2` | the operationVersion of an adapter submission | 1.0.0-rc.2 (first public release) |

## Labels no reader compares on their own

These literals appear in the code but are hashed, derived or written, never checked on their own, so no refusal names them.

| Label | Why |
|---|---|
| `irontrellis-witness-registration-journal/1` | domain separator for hashing the selected history and journal paths |
| `irontrellis-briefing/1` | output: the operator briefing's JSON (irontrellis brief --json and the report file); not compared on input |
| `irontrellis-witness-disclosure-requester/1` | domain separator for the requesting owner's signature over a witness registration |
| `experimental-readonly-facts/1` | output: identifies experimental ordinary replay identity and batch results; not compared on input |
| `irontrellis-private-core-workfiles/1` | output: schema of private work-file accounting observations; not compared on input |
| `mem01-private-owner-ledger/1` | output: version of private owner-ledger snapshots; not compared on input |
| `irontrellis-private-format2-memory-inputs/1` | output: schema of private partial format-2 memory inputs; not compared on input |
| `irontrellis-replay-progress/1` | opt-in stderr progress line (`IRONTRELLIS_REPLAY_PROGRESS=1`): the replay phases, then one `seal` line per snapshot, verify or inspect owner with its seal sweeps (by phase), files swept, bytes the sweeps read (`sweepReadBytes`, never counted as reads) and bytes hashed as written (`writeHashedBytes`), then one `resident` line with the stage-3A owners whose resident arenas were live at the peak (`owners`), the peak arena pages in use summed over them (`peakPages`, 4 KiB each), the spill runs, spilled-page reads and spill compactions since the previous such line, and the owner's arena size (`arenaBytes`); never read back |
| `private-validated-witness-source/1` | private object marker: witness sources are authenticated by WeakMap object identity, not by this label |
| `irontrellis-intent-declaration/2` | challenge: hashed into a signed challenge, which a reader recomputes |
| `irontrellis-lifecycle-authorization/2` | challenge: hashed into a signed challenge, which a reader recomputes |
| `irontrellis-refusal-authorization/2` | challenge: hashed into a signed challenge, which a reader recomputes |
| `irontrellis-rate-count-authorization/1` | challenge: hashed into a signed challenge, which a reader recomputes |
| `irontrellis-effect-authorization/2` | challenge: hashed into a signed challenge, which a reader recomputes |
| `irontrellis-counterparty-record-authorization/2` | challenge: hashed into a signed challenge, which a reader recomputes |
| `irontrellis-reconciliation-authorization/2` | challenge: hashed into a signed challenge, which a reader recomputes |
| `irontrellis-pending-rotation-seal/1` | challenge: hashed into the pending rotation's seal |
| `irontrellis-migration-dispositions-commitment/1` | challenge: hashed into a migration plan's dispositions commitment, which a resume recomputes |
| `irontrellis-disposition-review/1` | challenge: hashed into a dispositions review token, which a later record recomputes |
| `irontrellis-witness-cache/1` | challenge: hashed into a cached witness answer's seal |
| `irontrellis-anchor-abandon/1` | challenge: hashed into the owner-signed abandonment of a pending anchor attempt, which a reader recomputes |
| `irontrellis-anchor-lost-journal/1` | challenge: hashed into the binding of a recorded lost anchor journal, which a reader recomputes |
| `continuity-receipt-artifact-commitment/0.2` | challenge: hashed into a receipt commitment |
| `irontrellis-receipt-artifact-commitment/2` | challenge: hashed into a receipt commitment |
| `irontrellis-owner-key-digest/1` | challenge: hashed into a next-key digest |
| `continuity-adapter-idempotency/0.2` | challenge: hashed into an adapter idempotency key |
| `continuity-simulation-operation/1` | challenge: hashed into a simulated operation |
| `irontrellis-effect-id/2` | derived identifier: hashed into an id |
| `irontrellis-intent-id/2` | derived identifier: hashed into an id |
| `irontrellis-refusal-id/2` | derived identifier: hashed into an id |
| `irontrellis-observation-id/2` | derived identifier: hashed into an id |
| `continuity-event-history/0.2` | hash wrapper of the legacy history hash |
| `irontrellis-event-history/1` | hash wrapper of the format-1 history hash |
| `continuity-canonical/0.2` | the name of the canonical encoding (documentation only) |
| `continuity-attempt-duty-view/1` | output: the version of a duty view the engine answers |
| `continuity-duty-evidence-index/1` | output: the version of a duty evidence index the engine answers |
| `irontrellis-capacity/1` | output: the capacity profile the engine reports |
| `continuity-managed-capacity/1` | output: the legacy capacity profile the engine reports |
| `continuity-segmented-local/1` | fixed text inside the duty-policy rules, hashed into the rules hash |
| `continuity-adapter-policy/0.2` | hashed into the adapter policy hash |
| `continuity-attempt-observation-duty/1` | hashed into the adapter policy hash |
| `continuity-attempt-duty-review/1` | hashed into the adapter policy hash |
| `continuity-replay/0.2` | output: names the replay operation; not compared on input |
| `irontrellis-witness/1` | the witness protocol name a client sends; a witness's answer is not compared with it |
| `irontrellis-sign-request/1` | written to a signer program; never read back |
| `irontrellis-local-owner/1` | written as a format-1 genesis policyVersion; a reader accepts any policyVersion identifier |
| `continuity-local-owner/0.3-preview.1` | written as a legacy genesis policyVersion; a reader accepts any policyVersion identifier |
| `irontrellis-hook-init/1` | part of the project preparation receipt. Hooks and the CLI compare the complete receipt with the expected bytes |
| `hook-refusal/1` | part of the operation used to derive a refusal ID for a tool call |
| `remove/1` | included in the review digest for removing a hook installation |
| `revoke-fail-open/1` | included in the review digest for turning off fail-open for a hook installation |
| `irontrellis-hook-handover/1` | written into the hook's handover file for the next session; no reader compares it |
| `irontrellis-managed-call/2` | hashed into a managed call's key |
| `irontrellis-adapter-route/2` | hashed into a managed adapter route's binding |
| `managed-terms/1` | hashed into a managed call's terms commitment |
| `managed-host-event/1` | hashed into a managed host event's commitment |
| `irontrellis-managed-stream/2` | hashed into a managed stream id |
| `irontrellis-reconciliation-cursor/2` | hashed into a reconciliation cursor |
| `continuity-protected-evidence/1` | hashed into a protected evidence bundle's identity |
| `continuity-tool-contract/1` | hashed into a remote tool contract id |
| `continuity-tool-terms/1` | hashed into a remote tool's terms commitment |
