/**
 * Which IronTrellis release first reads each format and version label (docs/reference/format-releases.md).
 *
 * A reader that meets a label it does not accept says which release reads that label ("this history needs IronTrellis
 * <release> or later"), or, for a label missing from this table, that the label is not known to this release and may
 * come from a newer IronTrellis. Only the human message changes: every error code and every verdict stays as it was.
 *
 * Labels already read in 1.0.0-rc.2 may predate that first public release. For labels introduced later,
 * the table names the first public release that reads each one.
 *
 * The literals are spelled out here rather than imported, so this module has no imports and every reader can use it
 * without an import cycle. test/format-releases.test.mjs checks the table against the code and the reference page:
 *  - every quoted `name/version` literal in the reader packages (core, cli, witness, hooks, managed-agents, remote,
 *    remote-tools; .ts and .mjs) is in FORMAT_RELEASES or FORMAT_LABELS_NOT_READ;
 *  - a label built from parts there, in one of two single-line forms: a template literal that starts with
 *    `irontrellis-` or `continuity-` and holds a `${…}` and a `/`, or a quoted fragment that starts with `irontrellis-`
 *    or `continuity-` followed by `+` (or a `+` followed by a quoted `/` and a digit), is the direct argument of
 *    knownFormatLabel, which throws for a label without an entry, or starts with a template in
 *    FORMAT_LABELS_CONSTRUCTED (comment lines are skipped);
 *  - every expected label a refusal names is in the table (formatLabelNote throws otherwise).
 * The scan does not see a template over several lines, a label whose prefix is itself a variable or a `${…}`, a label
 * joined with concat() or join(), or a label read from a value set elsewhere: such a label is outside the check.
 */

/** This release (kept equal to packages/core/package.json "version" by test/format-releases.test.mjs). */
export const IRONTRELLIS_RELEASE = "1.0.0-rc.5";
/** The first release in the public history. */
export const FIRST_PUBLIC_RELEASE = "1.0.0-rc.2";

export type FormatLabelKind =
  | "history-format" | "genesis-version" | "signature-scheme" | "store-line" | "side-file" | "artifact" | "event-data" | "operation";

export type FormatRelease = Readonly<{
  label: string;
  kind: FormatLabelKind;
  /** Where a reader meets the label. */
  readAs: string;
  /** The first release that reads the label. */
  firstRelease: string;
  /** The label is older than the public history: `firstRelease` is the first public release, not necessarily the first that read it. */
  predatesPublicHistory: boolean;
}>;

// An entry first read by the release being prepared names IRONTRELLIS_RELEASE; the version bump after that release
// replaces it with that release's version string, so the entry keeps naming the release that introduced the label.
const entry = (label: string, kind: FormatLabelKind, readAs: string, firstRelease = FIRST_PUBLIC_RELEASE): FormatRelease =>
  Object.freeze({ label, kind, readAs, firstRelease, predatesPublicHistory: firstRelease === FIRST_PUBLIC_RELEASE });

/** Every format and version label a reader in this release checks, with the first release that reads it. */
export const FORMAT_RELEASES: readonly FormatRelease[] = Object.freeze([
  entry("irontrellis-memory/1", "artifact", "an experimental memory report of a command, ORDINARY or BOUNDED (a held format-2 run, with its bound fields): its event, admission and byte counts and the peak memory; the label is checked when the report is assembled", "1.0.0-rc.3"),
  // History formats: the genesis `versions.eventSchemaVersion`.
  entry("continuity-event/0.2", "history-format", "the legacy history format (genesis versions.eventSchemaVersion)"),
  entry("irontrellis-event/1", "history-format", "history format 1 (genesis versions.eventSchemaVersion)"),
  entry("irontrellis-event/2", "history-format", "history format 2 (genesis versions.eventSchemaVersion)"),
  // The other genesis `versions` literals (events.ts LEGACY_VERSIONS, TRELLIS_VERSIONS, FORMAT2_VERSIONS) and the genesis policy literal.
  entry("sha256", "genesis-version", "versions.historyHashAlgorithm of a format-1 or format-2 genesis"),
  entry("continuity-receipt/0.2", "genesis-version", "versions.receiptSchemaVersion of a legacy genesis; a legacy receipt's schemaVersion"),
  entry("irontrellis-receipt/1", "genesis-version", "versions.receiptSchemaVersion of a format-1 genesis; a format-1 receipt's schemaVersion"),
  entry("irontrellis-receipt/2", "genesis-version", "versions.receiptSchemaVersion of a format-2 genesis; a format-2 receipt's schemaVersion"),
  entry("continuity-query-envelope/0.2", "genesis-version", "versions.queryEnvelopeVersion of a legacy, format-1 or format-2 genesis; the query operation version"),
  entry("irontrellis-query-envelope/2", "genesis-version", "versions.queryEnvelopeVersion of a format-2 genesis in version set 2.1 (SPEC §5.1.1); the query operation version", "1.0.0-rc.3"),
  entry("irontrellis-refusal-accounting/1", "genesis-version", "versions.refusalAccountingVersion of a format-2 genesis in version set 2.2 (2.1 plus REFUSALS_RATE_LIMITED, the signed count of rate-limited refusals)", "1.0.0-rc.3"),
  entry("irontrellis-override-disposition/1", "genesis-version", "versions.overrideDispositionVersion of a format-2 genesis in version set 2.3 (2.2 plus OVERRIDE_DISPOSITION_RECORDED, an operator's owner-signed disposition of an override, accept or force path)", "1.0.0-rc.3"),
  entry("irontrellis-relay-authorization/1", "event-data", "relayAuthorization of a session-signed relay row", "1.0.0-rc.3"),
  entry("irontrellis-relay-command/1", "operation", "intent-scoped identity of a signed relay operator command", "1.0.0-rc.3"),
  entry("irontrellis-storage-generation-event/1", "genesis-version", "versions.storageGenerationVersion of a format-2 genesis in version set 2.4 (2.3 plus STORAGE_GENERATION_ADVANCED, an owner-recorded recovery generation of a gateway's attempt storage)", "1.0.0-rc.3"),
  entry("irontrellis-record-retention/1", "genesis-version", "versions.recordRetentionVersion of a format-2 genesis in version set 2.4 (RECORD_RETENTION_POLICY_SET, the owner's signed retention policy for recorded calls; not yet activatable)", "1.0.0-rc.3"),
  entry("irontrellis-disposition-log/1", "side-file", "a line of the disposition log, <history>.dispositions.jsonl or the per-user log: the intent written before an override takes effect, and its outcome", "1.0.0-rc.3"),
  entry("irontrellis-disposition-binding/1", "side-file", "the record of which disposition log a history writes to, chosen at its first use: <history>.dispositions-binding.json, or per user when the history's folder is not writable", "1.0.0-rc.3"),
  entry("continuity-authorization-proof/0.2", "genesis-version", "versions.authorizationProofVersion of a legacy or format-1 genesis"),
  entry("irontrellis-authorization-proof/2", "genesis-version", "versions.authorizationProofVersion of a format-2 genesis"),
  entry("continuity-runtime-authorization/0.2", "genesis-version", "versions.runtimeAuthorizationVersion of a legacy or format-1 genesis"),
  entry("irontrellis-runtime-authorization/2", "genesis-version", "versions.runtimeAuthorizationVersion of a format-2 genesis"),
  entry("continuity-administrative-authorization/0.2", "genesis-version", "versions.administrativeAuthorizationVersion of a legacy or format-1 genesis; the administrative authorization of an event"),
  entry("irontrellis-administrative-authorization/2", "genesis-version", "versions.administrativeAuthorizationVersion of a format-2 genesis; the administrative authorization of an event"),
  entry("irontrellis-control-authorization/1", "genesis-version", "versions.controlAuthorizationVersion of a format-1 genesis"),
  entry("irontrellis-control-authorization/2", "genesis-version", "versions.controlAuthorizationVersion of a format-2 genesis"),
  entry("irontrellis-record/2", "genesis-version", "versions.recordChainVersion of a format-2 genesis"),
  entry("irontrellis-state/2", "genesis-version", "versions.stateDerivationVersion of a format-2 genesis; a checkpoint's derivationVersion"),
  entry("irontrellis-projection/2", "genesis-version", "versions.projectionVersion of a format-2 genesis; a checkpoint's projection"),
  entry("declared-principal-root/0.2", "genesis-version", "the genesis rootRecognitionPolicy"),
  // versions.signatureScheme (events.ts SIGNATURE_SCHEMES).
  entry("eip191-personal-sign-keccak256", "signature-scheme", "versions.signatureScheme of a genesis"),
  entry("ed25519", "signature-scheme", "versions.signatureScheme of a format-1 or format-2 genesis"),
  // Store lines: each record's `version` (store.ts STORE_LINE_VERSIONS).
  entry("continuity-portable-file-store/0.2", "store-line", "the record version of a legacy history file's lines"),
  entry("irontrellis-portable-file-store/1", "store-line", "the record version of a format-1 history file's lines"),
  entry("irontrellis-portable-file-store/2", "store-line", "the record version of a format-2 history file's lines"),
  entry("continuity-directory-history/1", "store-line", "the manifest format of a Continuity 0.3 directory store, read only at its manifest head", "1.0.0-rc.3"),
  // Side files beside a history.
  entry("irontrellis-pinned-head/1", "side-file", "the pin (<history>.head)"),
  entry("irontrellis-head-attestation/1", "side-file", "a format-1 head attestation (the pin's attestation, an anchor log entry, a witness binding)"),
  entry("irontrellis-head-attestation/2", "side-file", "a format-2 head attestation (the pin's attestation, an anchor log entry, an export view)"),
  entry("irontrellis-snapshot/2", "side-file", "the format-2 state snapshot (<history>.state)"),
  entry("irontrellis-reader-pins/1", "side-file", "the per-reader checkpoint pin cache (<history>.reader-pins): owner-key /2 attestations, each a resume root for its own reader only", "1.0.0-rc.3"),
  entry("irontrellis-witness-state/1", "side-file", "the witness state file (<history>.witness.json)"),
  entry("irontrellis-witness-lock/2", "side-file", "the witness state file's lock record (<history>.witness.json.lock): generation, holder, place and proof", "1.0.0-rc.3.2"),
  entry("irontrellis-witness-recovery-claim/1", "side-file", "a claim of irontrellis witness recover-lock on one inode (<history>.witness.json.lock.recover-<dev>-<ino>)", "1.0.0-rc.3.2"),
  entry("irontrellis-migrated/1", "side-file", "the migration fence marker of a migrated source"),
  entry("irontrellis-migration-plan/1", "side-file", "the migration plan"),
  entry("irontrellis-export/2", "side-file", "an export view (and the view header of a history transfer)"),
  entry("irontrellis-history-transfer/1", "side-file", "a history transfer manifest"),
  entry("irontrellis-key-event-bundle/1", "side-file", "a key-event bundle"),
  entry("irontrellis-pending-rotation/1", "side-file", "the pending owner-key rotation record"),
  entry("irontrellis-pending-rotation/2", "side-file", "the complete sealed rotation and disposition batch", "1.0.0-rc.3"),
  entry("irontrellis-pending-rotation/3", "side-file", "the sealed rotation batch with its original file identity, byte digest and disposition heads", "1.0.0-rc.3"),
  entry("irontrellis-operator-record/1", "side-file", "a line of the machine-local operator-record store (Windows: the approvals, refusals and uses of the key-rotation helper; every platform: refusals, briefings shown and acknowledged, cursor findings)", "1.0.0-rc.3"),
  entry("irontrellis-operator-state/1", "side-file", "~/.irontrellis/operator-state.json: an account's briefing cache (sessions briefed, the last digest and report, counts); deletable without loss", "1.0.0-rc.3"),
  entry("irontrellis-known-issues/1", "side-file", "known-issues.json, shipped in the irontrellis package: the release's known issues with their status, read by irontrellis brief", "1.0.0-rc.3"),
  entry("irontrellis-refusal-spool/1", "side-file", "a refusal spool line"),
  entry("irontrellis-rate-count-pending/1", "side-file", "a line of <history>.refusals.ratelimited or of one of its claim files: one batch of rate-limited refusals not yet signed into a REFUSALS_RATE_LIMITED", "1.0.0-rc.3"),
  entry("irontrellis-refusal-bucket/1", "side-file", "<history>.refusals.bucket: the hooks' shared refusal rate limit, each agent's tokens", "1.0.0-rc.3"),
  entry("irontrellis-owner-key/1", "side-file", "an owner key file"),
  entry("irontrellis-owner-next-key/1", "side-file", "a next-key file"),
  entry("irontrellis-owner-key-ref/1", "side-file", "an owner key reference"),
  entry("irontrellis-owner-next-key-ref/1", "side-file", "a next-key reference"),
  // Side files of the hook, the witness server, managed agents and remote tools (scanned since edition 02).
  entry("irontrellis-session-key/1", "side-file", "an irontrellis-hook session key file"),
  entry("irontrellis-guard-account/1", "side-file", "the Hooks account record (account.json), read by Hooks and the CLI", "1.0.0-rc.4"),
  entry("irontrellis-guard-account/2", "side-file", "the multi-host Hooks account record (account.json), read by Hooks and the CLI", "1.0.0-rc.5"),
  entry("irontrellis-hook-config/1", "side-file", "the irontrellis-hook config (irontrellis-hook.json)"),
  entry("irontrellis-hook-connector-key/1", "side-file", "the irontrellis-hook connector key file"),
  entry("irontrellis-route-choice/1", "side-file", "the irontrellis-hook route-choice file"),
  entry("irontrellis-route-session/1", "side-file", "an irontrellis-hook route session file"),
  entry("irontrellis-witness-key/1", "side-file", "the witness server's key file (witness-key.json)"),
  entry("irontrellis-adapter-recovery/2", "side-file", "the managed-agents adapter recovery journal"),
  entry("irontrellis-cooperative-destination/1", "side-file", "a remote-tools destination's state file"),
  entry("continuity-destination-snapshot/1", "side-file", "a remote-tools destination snapshot"),
  entry("continuity-destination-identity/1", "side-file", "a remote-tools destination identity file"),
  entry("continuity-destination-lock/1", "side-file", "a remote-tools destination lock file"),
  entry("continuity-local-packet-attempt/0.2", "side-file", "a local evidence-packet attempt record"),
  entry("continuity-local-packet-manifest/0.2", "side-file", "a local evidence-packet manifest"),
  entry("continuity-local-packet-ack/0.2", "side-file", "a local evidence-packet acknowledgment"),
  entry("continuity-migrated-file/1", "side-file", "the marker a Continuity 0.3 migration left in place of the old file, naming its directory store", "1.0.0-rc.3"),
  // Remote-tools wire bodies.
  entry("continuity-cooperative-request/1", "artifact", "a remote-tools cooperative request body"),
  entry("continuity-cooperative-response/1", "artifact", "a remote-tools cooperative response body"),
  // Witness protocol artifacts.
  entry("irontrellis-head-statement/1", "artifact", "a signed head statement"),
  entry("irontrellis-witness-entry/1", "artifact", "a witness log entry"),
  entry("irontrellis-witness-entry/2", "artifact", "a witness log HEAD entry that carries an owner key recovery (the witness recovery signer)", "1.0.0-rc.3"),
  entry("irontrellis-witness-receipt/1", "artifact", "a witness receipt"),
  entry("irontrellis-witness-latest/1", "artifact", "a witness latest note"),
  // Co-signing from the command line (ROADMAP-RC3 1.1(b)): the files `--cosign-dir` exchanges between owners.
  entry("irontrellis-cosign-prepared/1", "artifact", "a prepared control event awaiting co-signatures (irontrellis cosign reads it)", "1.0.0-rc.3"),
  entry("irontrellis-cosign-entry/1", "artifact", "one owner's co-signature entry for a prepared control event", "1.0.0-rc.3"),
  entry("irontrellis-anchor-disclosure/1", "artifact", "owner consent to disclose an exact anchor submission", "1.0.0-rc.3"),
  entry("irontrellis-anchor-disclosure-entry/1", "artifact", "an owner approval of an anchor disclosure request", "1.0.0-rc.3"),
  entry("irontrellis-anchor-receipt/1", "artifact", "a locally retained or independently recovered receipt bound to the original anchor attempt", "1.0.0-rc.3"),
  entry("irontrellis-anchor-disclosure-superseded/1", "side-file", "the mark that an anchor-disclosure ceremony's prepared request is superseded; a later collection or approval refuses that request", "1.0.0-rc.3"),
  entry("irontrellis-witness-disclosure/1", "artifact", "owner consent to disclose a witness registration", "1.0.0-rc.3"),
  entry("irontrellis-witness-disclosure-entry/1", "artifact", "an owner approval of a witness disclosure request", "1.0.0-rc.3"),
  entry("irontrellis-cosign-prepared/2", "artifact", "a co-signing round with the fixed operation plan and its signed prefix", "1.0.0-rc.3"),
  entry("irontrellis-cosign-entry/2", "artifact", "one owner's reply naming the operation, round and digest of the exact request", "1.0.0-rc.3"),
  // Literals inside event data that the schema checks.
  entry("irontrellis-counterparty-receipt/2", "event-data", "a counterparty receipt envelope in a format-2 event"),
  entry("irontrellis-rekor-v2-receipt/1", "event-data", "the version of a Rekor v2 anchor receipt in an ANCHOR_RECORDED event", "1.0.0-rc.3"),
  entry("continuity-attempt-disposition/1", "event-data", "the duty-policy descriptor and disposition of a duty-policy event"),
  entry("continuity-duty-finding/1", "event-data", "the finding challenge of a duty-policy event"),
  entry("local-investigation/1", "event-data", "the criteriaProfile of a duty-policy descriptor"),
  entry("irontrellis-human-attestation/1", "event-data", "a human attestation in a format-2 control event"),
  entry("irontrellis-local-owner/2", "event-data", "the policyVersion of a migrated format-2 genesis"),
  entry("continuity-remote-service-report-ack/1", "event-data", "the acknowledgment schemaVersion of a remote-service report"),
  entry("irontrellis-remote-service-report-ack/1", "event-data", "the acknowledgment schemaVersion of a remote-service report under adapter editions E7–E9 (version set 2.1, SPEC §5.1.1)", "1.0.0-rc.3"),
  entry("continuity-adapter-acknowledgment/0.2", "event-data", "the evidence type of an adapter acknowledgment"),
  entry("continuity-local-endpoint-state-ack/1", "event-data", "the evidence type of a local endpoint-state acknowledgment"),
  entry("continuity-local-document-release-ack/1", "event-data", "the evidence type of a local document-release acknowledgment"),
  entry("continuity-adapter-no-effect/0.2", "event-data", "the evidence type of a simulated adapter's no-effect evidence"),
  // Operation versions a call names (answered with a code; no history is read differently).
  entry("continuity-authorization/0.2", "operation", "the operationVersion of an authorization call"),
  entry("continuity-authority-evaluation/0.2", "operation", "the operationVersion of an authority-path evaluation"),
  entry("continuity-intent-admission/0.2", "operation", "the operationVersion of an intent admission"),
  entry("continuity-receipt-verification/0.2", "operation", "the operationVersion of a receipt verification"),
  entry("continuity-receipt-record-admission/0.2", "operation", "the operationVersion of a receipt record admission"),
  entry("continuity-adapter-submission/0.2", "operation", "the operationVersion of an adapter submission"),
]);

/**
 * Label literals in the code that no reader compares on their own, with the reason. The table test requires every
 * label literal in Core and the CLI to be in `FORMAT_RELEASES` or here.
 */
export const FORMAT_LABELS_NOT_READ: Readonly<Record<string, string>> = Object.freeze({
  "irontrellis-witness-registration-journal/1": "domain separator for hashing the selected history and journal paths",
  "irontrellis-briefing/1": "output: the operator briefing's JSON (irontrellis brief --json and the report file); not compared on input",
  "irontrellis-witness-disclosure-requester/1": "domain separator for the requesting owner's signature over a witness registration",
  "experimental-readonly-facts/1": "output: identifies experimental ordinary replay identity and batch results; not compared on input",
  "irontrellis-private-core-workfiles/1": "output: schema of private work-file accounting observations; not compared on input",
  "mem01-private-owner-ledger/1": "output: version of private owner-ledger snapshots; not compared on input",
  "irontrellis-private-format2-memory-inputs/1": "output: schema of private partial format-2 memory inputs; not compared on input",
  "irontrellis-replay-progress/1": "opt-in stderr progress line (`IRONTRELLIS_REPLAY_PROGRESS=1`): the replay phases, then one `seal` line per snapshot, verify or inspect owner with its seal sweeps (by phase), files swept, bytes the sweeps read (`sweepReadBytes`, never counted as reads) and bytes hashed as written (`writeHashedBytes`), then one `resident` line with the stage-3A owners whose resident arenas were live at the peak (`owners`), the peak arena pages in use summed over them (`peakPages`, 4 KiB each), the spill runs, spilled-page reads and spill compactions since the previous such line, and the owner's arena size (`arenaBytes`); never read back",
  "private-validated-witness-source/1": "private object marker: witness sources are authenticated by WeakMap object identity, not by this label",
  "irontrellis-intent-declaration/2": "challenge: hashed into a signed challenge, which a reader recomputes",
  "irontrellis-lifecycle-authorization/2": "challenge: hashed into a signed challenge, which a reader recomputes",
  "irontrellis-refusal-authorization/2": "challenge: hashed into a signed challenge, which a reader recomputes",
  "irontrellis-rate-count-authorization/1": "challenge: hashed into a signed challenge, which a reader recomputes",
  "irontrellis-effect-authorization/2": "challenge: hashed into a signed challenge, which a reader recomputes",
  "irontrellis-counterparty-record-authorization/2": "challenge: hashed into a signed challenge, which a reader recomputes",
  "irontrellis-reconciliation-authorization/2": "challenge: hashed into a signed challenge, which a reader recomputes",
  "irontrellis-pending-rotation-seal/1": "challenge: hashed into the pending rotation's seal",
  "irontrellis-migration-dispositions-commitment/1": "challenge: hashed into a migration plan's dispositions commitment, which a resume recomputes",
  "irontrellis-disposition-review/1": "challenge: hashed into a dispositions review token, which a later record recomputes",
  "irontrellis-witness-cache/1": "challenge: hashed into a cached witness answer's seal",
  "irontrellis-anchor-abandon/1": "challenge: hashed into the owner-signed abandonment of a pending anchor attempt, which a reader recomputes",
  "irontrellis-anchor-lost-journal/1": "challenge: hashed into the binding of a recorded lost anchor journal, which a reader recomputes",
  "continuity-receipt-artifact-commitment/0.2": "challenge: hashed into a receipt commitment",
  "irontrellis-receipt-artifact-commitment/2": "challenge: hashed into a receipt commitment",
  "irontrellis-owner-key-digest/1": "challenge: hashed into a next-key digest",
  "continuity-adapter-idempotency/0.2": "challenge: hashed into an adapter idempotency key",
  "continuity-simulation-operation/1": "challenge: hashed into a simulated operation",
  "irontrellis-effect-id/2": "derived identifier: hashed into an id",
  "irontrellis-intent-id/2": "derived identifier: hashed into an id",
  "irontrellis-refusal-id/2": "derived identifier: hashed into an id",
  "irontrellis-observation-id/2": "derived identifier: hashed into an id",
  "continuity-event-history/0.2": "hash wrapper of the legacy history hash",
  "irontrellis-event-history/1": "hash wrapper of the format-1 history hash",
  "continuity-canonical/0.2": "the name of the canonical encoding (documentation only)",
  "continuity-attempt-duty-view/1": "output: the version of a duty view the engine answers",
  "continuity-duty-evidence-index/1": "output: the version of a duty evidence index the engine answers",
  "irontrellis-capacity/1": "output: the capacity profile the engine reports",
  "continuity-managed-capacity/1": "output: the legacy capacity profile the engine reports",
  "continuity-segmented-local/1": "fixed text inside the duty-policy rules, hashed into the rules hash",
  "continuity-adapter-policy/0.2": "hashed into the adapter policy hash",
  "continuity-attempt-observation-duty/1": "hashed into the adapter policy hash",
  "continuity-attempt-duty-review/1": "hashed into the adapter policy hash",
  "continuity-replay/0.2": "output: names the replay operation; not compared on input",
  "irontrellis-witness/1": "the witness protocol name a client sends; a witness's answer is not compared with it",
  "irontrellis-sign-request/1": "written to a signer program; never read back",
  "irontrellis-local-owner/1": "written as a format-1 genesis policyVersion; a reader accepts any policyVersion identifier",
  "continuity-local-owner/0.3-preview.1": "written as a legacy genesis policyVersion; a reader accepts any policyVersion identifier",
  // The receipt digest includes the label. The same digest appears in the receipt and its file name.
  "irontrellis-hook-init/1": "part of the project preparation receipt. Hooks and the CLI compare the complete receipt with the expected bytes",
  "hook-refusal/1": "part of the operation used to derive a refusal ID for a tool call",
  "remove/1": "included in the review digest for removing a hook installation",
  "revoke-fail-open/1": "included in the review digest for turning off fail-open for a hook installation",
  "irontrellis-hook-handover/1": "written into the hook's handover file for the next session; no reader compares it",
  "irontrellis-managed-call/2": "hashed into a managed call's key",
  "irontrellis-adapter-route/2": "hashed into a managed adapter route's binding",
  "managed-terms/1": "hashed into a managed call's terms commitment",
  "managed-host-event/1": "hashed into a managed host event's commitment",
  "irontrellis-managed-stream/2": "hashed into a managed stream id",
  "irontrellis-reconciliation-cursor/2": "hashed into a reconciliation cursor",
  "continuity-protected-evidence/1": "hashed into a protected evidence bundle's identity",
  "continuity-tool-contract/1": "hashed into a remote tool contract id",
  "continuity-tool-terms/1": "hashed into a remote tool's terms commitment",
});

/**
 * Labels built from parts in the code that are not format labels a reader compares, with the reason (the forms the
 * test's scan looks for are in the comment at the top of this module; a built label a reader compares goes through
 * knownFormatLabel instead).
 */
export const FORMAT_LABELS_CONSTRUCTED: Readonly<Record<string, string>> = Object.freeze({
  "continuity-adapter-replay/${rule}/1": "packages/core/src/adapter-editions.ts: an adapter descriptor's replay rule id, carried with the descriptor; no reader compares it",
  "irontrellis-witness/${name}": "packages/witness/src/config.ts: a witness's default checkpoint origin (a name), compared with the configured origin, not a format label",
  "continuity-cooperative-${kind}-signature/1": "packages/remote-tools/wire.mjs: the prefix of a signed message, recomputed by the verifier, not a label read from input",
});

const BY_LABEL: ReadonlyMap<string, FormatRelease> = new Map(FORMAT_RELEASES.map((e) => [e.label, e]));

/**
 * `label`, after checking that the table has it: a reader that builds a label it compares (from a version and a name)
 * defines it through this, so a built label without an entry throws when its module loads.
 */
export function knownFormatLabel<T extends string>(label: T): T {
  if (!BY_LABEL.has(label)) throw new Error(`format-releases: ${JSON.stringify(label)} is compared by a reader but has no entry in FORMAT_RELEASES`);
  return label;
}

/** The table entry for `label`, or `undefined` when this release does not know it. */
export function formatReleaseOf(label: string): FormatRelease | undefined {
  return BY_LABEL.get(label);
}

/**
 * MR-491 (Astra at 9bb195ee): a label read from a PRIVATE file (a key file, a key reference) is echoed only when it is one the code
 * itself lists (FORMAT_RELEASES); any other value is never shown, whatever its length or characters.
 */
export const isKnownFormatLabel = (value: unknown): value is string => typeof value === "string" && BY_LABEL.has(value);

/** "1.0.0-rc.2 (first public release)" for a label older than the public history, the release otherwise. */
export function releaseText(release: FormatRelease): string {
  return release.predatesPublicHistory ? `${release.firstRelease} (first public release)` : release.firstRelease;
}

/** The structured form of a refused label, for an error's `detail.formatLabel`. */
export type FormatLabelNote = Readonly<{
  label: string;
  /** What the reader accepts at that place. */
  expected: readonly string[];
  /** The label is in `FORMAT_RELEASES`. */
  known: boolean;
  /** The first release that reads the label (present iff `known`). */
  firstRelease?: string;
  predatesPublicHistory?: boolean;
  readAs?: string;
}>;

/**
 * What a label read from a file must look like to be echoed in a message or `detail.formatLabel`: a lowercase name, then
 * optionally `/` and a version, printable ASCII only, at most 96 bytes. Anything else is not repeated: the reader's
 * refusal keeps its old generic message (a file cannot put control characters, a megabyte of text or a lookalike into
 * the message this way).
 */
export const FORMAT_LABEL_GRAMMAR = /^[a-z0-9][a-z0-9._-]*(\/[0-9a-z][0-9a-z._-]*)?$/;
export const FORMAT_LABEL_MAX_BYTES = 96;
/** True when `value` is a string the grammar admits (so it may be echoed). */
export const isEchoableFormatLabel = (value: unknown): value is string =>
  typeof value === "string" && value.length <= FORMAT_LABEL_MAX_BYTES && FORMAT_LABEL_GRAMMAR.test(value);

/**
 * The note for a label a reader refused: `undefined` when `found` is not a string the grammar admits, or is one of
 * `expected` (then the label is not why the input was refused, or cannot be repeated, and the message stays as it was).
 * Every expected label must be in the table: a reader that passes one that is not (a label built from parts, a new label
 * without an entry) throws here, so the tests that reach the refusal fail.
 */
export function formatLabelNote(found: unknown, expected: string | readonly string[]): FormatLabelNote | undefined {
  const accepted = typeof expected === "string" ? [expected] : [...expected];
  for (const label of accepted) if (!BY_LABEL.has(label)) throw new Error(`format-releases: the expected label ${JSON.stringify(label)} has no entry in FORMAT_RELEASES`);
  if (!isEchoableFormatLabel(found) || accepted.includes(found)) return undefined;
  const release = formatReleaseOf(found);
  return Object.freeze({
    label: found, expected: Object.freeze(accepted), known: release !== undefined,
    ...(release === undefined ? {} : { firstRelease: release.firstRelease, predatesPublicHistory: release.predatesPublicHistory, readAs: release.readAs }),
  });
}

/**
 * The sentence a refusal adds for a label it does not accept. `subject` names what carries it ("history", "file",
 * "view", ...): a known label reads "this history needs IronTrellis 1.0.0-rc.2 (first public release) or later, which
 * reads it as ...; it is not accepted here (expected ...)", an unknown one "not known to this release (IronTrellis
 * <release>); it may come from a newer IronTrellis (expected ...)".
 */
export function formatLabelSentence(note: FormatLabelNote, subject = "history"): string {
  const expected = note.expected.length === 0 ? "" : ` (expected ${note.expected.map((e) => JSON.stringify(e)).join(" or ")})`;
  const release = note.known ? formatReleaseOf(note.label) : undefined;
  if (release === undefined) {
    return `format label ${JSON.stringify(note.label)} is not known to this release (IronTrellis ${IRONTRELLIS_RELEASE}); it may come from a newer IronTrellis${expected}`;
  }
  return `format label ${JSON.stringify(note.label)}: this ${subject} needs IronTrellis ${releaseText(release)} or later, which reads it as ${release.readAs}; it is not accepted here${expected}`;
}

/** `formatLabelNote` and `formatLabelSentence` together: the sentence, or `undefined` when the label is not the problem. */
export function formatLabelMessage(found: unknown, expected: string | readonly string[], subject = "history"): string | undefined {
  const note = formatLabelNote(found, expected);
  return note === undefined ? undefined : formatLabelSentence(note, subject);
}

/**
 * MR-491: the version sentence for a label read from a PRIVATE file (a key file, a key reference). A label the code knows is named
 * with the release that reads it. A well-formed label this release does not know is NOT shown (the file's value) but keeps the
 * guidance: "an unknown version, not known to this release (...); it may come from a newer IronTrellis (expected ...)"; the release
 * and the expected labels come from the code. `undefined` for any other value (not a string, not a label, or an expected label),
 * which the caller reports as "an unknown version" (or its own reason), never showing it.
 */
export function privateFormatLabelMessage(found: unknown, expected: string | readonly string[], subject: string): string | undefined {
  const note = formatLabelNote(found, expected);
  if (note === undefined) return undefined;
  if (note.known) return formatLabelSentence(note, subject);
  const wanted = note.expected.length === 0 ? "" : ` (expected ${note.expected.map((e) => JSON.stringify(e)).join(" or ")})`;
  return `an unknown version, not known to this release (IronTrellis ${IRONTRELLIS_RELEASE}); it may come from a newer IronTrellis${wanted}`;
}
