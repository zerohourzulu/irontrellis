/**
 * The command set. Each command declares its usage and options, runs against
 * the history named by `--history` / IRONTRELLIS_HISTORY, and returns one
 * outcome: a JSON document plus a human rendering (and an exit code when the
 * answer itself is the exit status, as with `verify` and `authorize`).
 */
import { randomUUID, X509Certificate } from "node:crypto";
import { OVERRIDE_PLAN } from "#test-seams";
import { ownSeam } from "./seam-read.ts";
import { causeToken, withFields } from "./refusal-text.ts";
import { refusalShape } from "./refusal-shape.ts";
import { historyReaderText, LINE_REFUSAL_TEMPLATES, recoverWitnessLock } from "@ramex-labs/irontrellis/internal-operator";
import { INPUT_ROWS, inputError } from "./input-rows.ts";
import { readTrustedFile } from "./trusted-file.ts";
import { closeSync, existsSync, openSync } from "node:fs";
import { inputPathExists, readInputFileSync, readRegularFileSync, resolveInputPath, writeAllSync } from "@ramex-labs/irontrellis/platform";
import { basename, resolve } from "node:path";
import {
  type AnchorRecord, abandonLostAnchorJournal, abandonAnchorAttempt, pendingAnchorAttempt, anchorReceiptPath, intentSameAppend, publicAnchorEndpoint, anchorApprovalQuorum, signAnchorRecord, prepareAnchorDisclosure, anchorJournalId, anchorTransport, freshRekorPublisherKey, sha256Hex, controlEffect, guardRekorUrl, prepareAnchorReceipt, readAnchorReceipt, appendAgainstAnchorIntents, appendOutcome, approveWitnessDisclosure, type AddWitnessOptions, witnessRegistrationJournalId, readDispositionLog, checkDisclosureIntents, prepareWitnessDisclosure, noticeForPath, inspectRotationBatch, quarantineRotationBatch, repairRotationBatch, EngineError, IronTrellisError, LEGACY_FORMAT, TRELLIS_FORMAT, TRELLIS2_FORMAT, effectiveThreshold, ownerPolicyAt, controlRuleAt, eligibleSigners, anchorRecordedEvent, attestHead, createLocalDomain, createLocalOwner, generateKeyPair,
  loadNextOwnerKeyFile, loadOwnerKeyFile, localAnchorLog, migrateHistory, migrationStatus, migrationPlanPathFor, canonicalPath, nextOwnerKeyPathFor, readMigratedMarker, markerTargetPath, isContinuityDirectoryHistory, openHistoryStore, openLocalOwner, ownerKeyPathFor, ownerKeyStatusOf, ownerKeysAt, rekorAnchor,
  rekorLogKey, loadRekorPublisherKey, rekorPublisherKeyFromPem, createRekorPublisherKey, publisherSpkiOf, verifyRekorAnchors, type RekorLogKey,
  sigstoreRekorLogs, sigstoreRekorWriteLog, sigstoreTrustSource, SIGSTORE_ENVIRONMENTS, type SigstoreEnvironment, type RekorAnchorCheck, type ReplayState, witnessStatePathFor,
  checkLocalAnchorReceipts, anchorsPathFor, type LocalAnchorReceiptCheck,
  rekorWitnessKey, sigstoreStagingWitnessKeys, type RekorWitnessKey,
  sigstoreTimestampAuthorities, sigstoreTimestampAuthority, checkPinnedChain, type PinnedTsa,
  parsePublicKey, referenceSigner, type OwnerRecoveryPlan,
  signControlEvent, verifyHistoryAsync, NEXT_KEY_ON_HOST_WARNING, checkpointPolicyListings, sameHead, successionsInProgress, checkpointDue, rotationCheckpointMissing, snapshotReaderCoverage, canonicalEncode,
  verifyHistoryWithWitnesses, normalizeWitnessConfig, anchorContextOf, type WitnessChange, type WitnessPolicyUpdate,
  rateCountsOf, pendingRateCounts, rateCountPendingPathFor, rateCountOverflow, acceptsRateCounts, acceptsOverrideDispositions, historyVersionSetOf, historyUpgradePlan, type RateCountSummary,
  type Action, type AuthorizationDomain, type HistoryFormat, type HistoryHead, type HistoryStore, type OwnerPolicy, type OwnerVerification, type SignatureScheme, type Signer, type WriteResult, type AnchorTarget,
  type SameAppendDisposition, signedWithSameAppendDisposition, reportHistoryLines, type HistoryLineReport,
} from "@ramex-labs/irontrellis";
import { refusalBucketStatus } from "@ramex-labs/irontrellis/runtime";
import { UsageError, flag, list, need, num, positionals, str, type OptionSpec, type Parsed } from "./args.ts";
import {
  CliError, LOCK_WAIT_MS, writeStderr, READ_RELAXATION_OPTIONS, capacity, writableFormat, codeOf, evaluationTime, historyPath, observe, openReader, readNotes, withContinuityDirectoryCopy, openWriter, optionalTime, parseAmount, parseTime, profileOf, queryAt, readRelaxationOf, submitQueued, write, cosignOf, writerAuthorizer, writerProfile, writtenUnattested,
  type Global,
} from "./history.ts";
import { describe } from "./messages.ts";
import { describeBase } from "./cosign-base.ts";
import { collectAnchorDisclosure, markAnchorDisclosureSuperseded, signAnchorDisclosure, collectWitnessDisclosure, signWitnessDisclosure, cosignFlow, cosignFolderNotice, deadlineFirst, type CheckedPrepared } from "./cosign.ts";
import { askOnTerminal, recoveryWarning } from "./upgrade-notice.ts";
import { assertPlannedHead, offerRecoveryUpgrade, openNewFileAtName, strayNote, strayOf, openOwnerReader, overridePlanned, refuseOwnerWriteHeap, refuseOwnerWriteHeapFor, openedHistory, seams, trace, loadBriefingCommands, type Seams } from "./history.ts";
import * as f25fs from "node:fs";
import * as f25os from "node:os";
import { join as f25join } from "node:path";
import { candidateLogs, irontrellisHome, completePendingBinding, examine, presentOrRefuse, dispositionsLine, dispositionsSummary, historyOverrideContext, newHistoryOverrideContext, overrideContextState, overrideLogPath, recoveryVersionRefusal, upgradeLines, usesOf, withLogOverrides, withOverrides } from "./overrides.ts";
import { formatTime, plural, shellWord, type Lines, type Style } from "./output.ts";
import { handoverReport } from "./report.ts";
import { SIGNER_COMMANDS, SIGNER_OPTIONS, custodyLine, successCustodyLine, inlineReference, publicKeyFlag, readReferenceFile } from "./custody.ts";
import { DOCTOR_OPTIONS, runDoctor } from "./doctor.ts";
import { IDENTITY_OPTIONS, afterIdentityForVerify, changedSince, expectedIdentity, identityOfFile, identityView, mismatchesOf, type Identity } from "./identity.ts";
import { FORMAT2_COMMANDS, REFUSAL_OPTIONS, format2Status, recordRefusal } from "./format2.ts";
import { DISPOSITIONS_COMMANDS, noticeLines, noticeOf, signedNoticeLookup } from "./dispositions-commands.ts";
import { WINDOWS_COMMANDS } from "./windows-commands.ts";
import {
  headLine, pinLine, renderAuthorize, renderCapacity, renderHandover, renderOwnerKeyWarnings, renderOwnerStatus, renderResponsible, renderStatus, renderSurvives, renderVerify, renderWhy,
  renderWitnessStatus, witnessWarnings,
  type Status, type VerifyView,
} from "./render.ts";
import { computedCliCode } from "./cli-codes.ts";

export type Outcome = Readonly<{ json: unknown; render: (s: Style, out: Lines) => void; exit?: number; raw?: string }>;
export type Command = Readonly<{
  name: string;
  usage: string;
  summary: string;
  positionals: readonly string[];
  options: readonly OptionSpec[];
  run(p: Parsed, g: Global): Promise<Outcome>;
}>;

/** `CODE` of a `CODE: explanation` failure or note. */
const failureCode = (line: string): string => line.split(":")[0]!;

// ---------------------------------------------------------------- shared option groups

const o = (name: string, kind: OptionSpec["kind"], help: string, extra: Partial<OptionSpec> = {}): OptionSpec => ({ name, kind, help, ...extra });
/** An option whose value(s) the owner API checks as identifiers (≤ 128 characters; lists ≤ 32 distinct values). */
const id = (name: string, kind: "string" | "list", help: string, extra: Partial<OptionSpec> = {}): OptionSpec => o(name, kind, help, { ...extra, identifier: true });
const TIME = "<ms|ISO|+30m>";
const ACTION_OPTIONS: readonly OptionSpec[] = [
  o("actor", "string", "the agent asking", { value: "<agent>" }),
  o("action", "string", "the action name", { value: "<name>" }),
  o("resource", "string", "the resource identifier", { value: "<id>" }),
  o("amount", "string", "amount in the smallest unit (quantitative grants)", { value: "<integer>" }),
  o("counterparty", "string", "counterparty identifier", { value: "<id>" }),
  o("terms", "string", "terms commitment hash (0x + 64 hex)", { value: "<hash>" }),
];
const GRANT_OPTIONS: readonly OptionSpec[] = [
  id("to", "string", "the grantee agent", { value: "<agent>", required: true }),
  id("actions", "list", "allowed actions (at most 32)", { value: "<a,b>", required: true }),
  id("resources", "list", "allowed resources (at most 32)", { value: "<r1,r2>", required: true }),
  o("expires", "string", "expiry time", { value: TIME, required: true }),
  o("not-before", "string", "validity start", { value: TIME }),
  o("max-amount", "string", "per-action amount ceiling", { value: "<integer>" }),
  o("max-cumulative", "string", "cumulative amount ceiling", { value: "<integer>" }),
  o("max-transactions", "number", "transaction count ceiling", { value: "<n>" }),
  o("delegable", "number", "how many levels the grantee may delegate (default 0)", { value: "<depth>" }),
  id("requires", "list", "intersection partners that must also allow", { value: "<id,id>" }),
  o("independent", "boolean", "--no-independent makes the grant an intersection partner only"),
];

const POSITION = o("position", "number", "evaluate at this history position (the prefix) while observing the whole history", { value: "<n>" });
const INTENT = o("intent", "string", "evaluate the recorded admission of this intent (its prefix, time, request and session binding)", { value: "<id>" });
const requestOf = (p: Parsed, q: { request?: Action }): Action => {
  if (q.request !== undefined) {
    if (["actor", "action", "resource", "amount", "counterparty", "terms"].some((name) => str(p, name) !== undefined)) throw new UsageError("--intent supplies the request; do not pass --actor/--action/--resource");
    return q.request;
  }
  return action(p);
};
const action = (p: Parsed): Action => ({
  actor: need(p, "actor"), action: need(p, "action"), resource: need(p, "resource"),
  ...(str(p, "amount") === undefined ? {} : { amount: parseAmount(str(p, "amount")!, "amount") }),
  ...(str(p, "counterparty") === undefined ? {} : { counterparty: str(p, "counterparty")! }),
  ...(str(p, "terms") === undefined ? {} : { termsCommitment: str(p, "terms") as `0x${string}` }),
});
const grantInput = (p: Parsed, id: string) => ({
  id, to: need(p, "to"), actions: list(p, "actions")!, resources: list(p, "resources")!, expiresAt: parseTime(need(p, "expires"), "expires"),
  ...optionalTime(str(p, "not-before"), "notBefore"),
  ...(str(p, "max-amount") === undefined ? {} : { maxAmount: parseAmount(str(p, "max-amount")!, "max-amount") }),
  ...(str(p, "max-cumulative") === undefined ? {} : { maxCumulativeAmount: parseAmount(str(p, "max-cumulative")!, "max-cumulative") }),
  ...(num(p, "max-transactions") === undefined ? {} : { maxTransactions: num(p, "max-transactions")! }),
  ...(num(p, "delegable") === undefined ? {} : { delegable: num(p, "delegable")! }),
  ...(list(p, "requires") === undefined ? {} : { requires: list(p, "requires")! }),
  ...(p.options.get("independent") === false ? { independent: false } : {}),
  ...(str(p, "parent") === undefined ? {} : { parent: str(p, "parent")! }),
  ...(str(p, "from") === undefined ? {} : { from: str(p, "from")! }),
});

const written = (what: string, result: WriteResult): Outcome => ({
  json: { recorded: what, eventId: result.eventId, head: result.head },
  render: (s, out) => { out.add(`RECORDED  ${what}`); out.add(`  ${s.paint("event", "secondary")}  ${result.eventId}`); out.add(`  ${s.paint("head ", "secondary")}  ${headLine(result.head)}`); },
});

const command = (name: string, usage: string, summary: string, pos: readonly string[], options: readonly OptionSpec[], run: Command["run"]): Command =>
  Object.freeze({ name, usage, summary, positionals: pos, options, run });

// Reserve generated hook names on creation. Existing records must remain addressable, including for revocation.
function checkNewId(value: string): void {
  if (value.startsWith("grant-sha256:") || value.startsWith("tenure-sha256:")) {
    throw new UsageError("reserved identifier prefix for a generated hook grant or tenure");
  }
}

// ---------------------------------------------------------------- history lifecycle

const init = command("init", "init --history <file> [--owner <id>] [--controller <id>] [--max-events <n>] [--max-state-records <n>] [--checkpoint-every <n>] [--session-time-horizon <ms>] [--owner-key-ref <file> | --signer ssh-agent|command --public-key <key> [signer options] | --signer vault-transit --vault-addr <url> --vault-key <name> [--vault-mount <path>] [--vault-key-version <n>] [--vault-namespace <ns>] [--vault-ca-file <file>] [--vault-token-file <file>]] [--no-next-key | --next-public-key <key> | --next-key-ref <file>] [--reuse-existing-key] [--witness <url> --verifier-key <key> [--token <token>] [--mode sync|async] [--no-require-on-open]]", "create a history, its owner key (a key file, or a key held by an ssh-agent, a Vault Transit key or a command signer) and its committed next key, bound to a remote witness from its first write", [], [
  id("deployment", "string", "deployment id for the domain (default local:<uuid>)", { value: "<id>" }),
  o("next-key", "boolean", "commit the history to a next owner key in its genesis (default): the key is written to <history>.owner-next-key.json, to be moved off this host; --no-next-key creates the history without a commitment (add one later with owner commit-next-key)"),
  o("max-events", "number", "event limit stored in the genesis (default unlimited)", { value: "<n>" }),
  o("max-state-records", "number", "state record limit stored in the genesis (default unlimited)", { value: "<n>" }),
  o("checkpoint-every", "number", "write a signed state checkpoint after every <n> events (default: only when you run irontrellis checkpoint create)", { value: "<n>" }),
  o("session-time-horizon", "number", "the session time horizon in ms (A-179): a session may carry history time at most this far past the latest time-advancing owner event (default: no horizon)", { value: "<ms>" }),
  o("scheme", "string", "runtime signature scheme declared by the genesis: ed25519 (default) or eip191-personal-sign-keccak256", { value: "<scheme>" }),
  o("reuse-existing-key", "boolean", "adopt an owner key file already at <history>.owner-key.json as the owner key, and a next-key file already at <history>.owner-next-key.json as the committed next key (refused with KEY_EXISTS by default)"),
  o("witness", "string", "bind this remote witness at creation: the genesis is registered before the file exists and the binding is written with the first events, so no copy of the history exists without it", { value: "<url>" }),
  o("verifier-key", "string", "the witness's note verifier key (with --witness)", { value: "<key>" }),
  o("token", "string", "the witness's registration token (with --witness; kept in <history>.witness.json, mode 0600)", { value: "<token>" }),
  o("mode", "string", "with --witness: sync (submit before each write returns) or async (default)", { value: "<mode>" }),
  o("require-on-open", "boolean", "with --witness: readers ask the witness before reading (the default; --no-require-on-open turns it off)"),
  o("allow-insecure-http", "boolean", "with --witness: accept a plain http:// URL to a host that is not loopback (replayed witness answers cannot be ruled out)"),
  o("owner-key-ref", "string", "the owner key is held by the signer this key reference names (irontrellis signer ref writes one); it is copied to <history>.owner-key.json (no secret) and no key material is generated", { value: "<file>" }),
  ...SIGNER_OPTIONS,
  id("key-id", "string", "with --signer: the owner key's id (default owner:1)", { value: "<id>" }),
  o("next-public-key", "string", "commit to this next key (ssh-ed25519 AAAA… or 0x + 64 hex) whose private half never touches this host; nothing is written for it", { value: "<key>" }),
  o("next-key-ref", "string", "commit to the next key this key reference names; the reference is copied to <history>.owner-next-key.json (no secret)", { value: "<file>" }),
  o("reason", "string", "with --reuse-existing-key, --no-next-key, --no-require-on-open or --allow-insecure-http: your override comment, one line, up to 200 characters (required when not on a terminal)", { value: "<text>" }),
  o("disposition-log", "string", "with an override: the disposition log to write (default <history>.dispositions.jsonl)", { value: "<file>" }),
], async (p, g) => {
  positionals(p, []);
  const path = g.history ?? process.env.IRONTRELLIS_HISTORY;
  if (path === undefined || path === "") throw new CliError("HISTORY_REQUIRED");
  const historyFile = resolve(path);
  // init writes format 2 only (SPEC §16.1, A-9): no option creates a legacy or format-1 history.
  const format: HistoryFormat = TRELLIS2_FORMAT;
  const ownerId = g.owner ?? "owner", controllerId = g.controller ?? ownerId;
  checkNewId(ownerId);
  checkNewId(controllerId);
  const base = createLocalDomain();
  const deployment = str(p, "deployment");
  const domain = (deployment === undefined ? base : { ...base, deploymentId: deployment }) as AuthorizationDomain;
  const scheme = str(p, "scheme");
  if (scheme !== undefined && scheme !== "ed25519" && scheme !== "eip191-personal-sign-keccak256") throw new UsageError(`--scheme: unknown scheme "${scheme}"`);
  const witnessUrl = str(p, "witness");
  const witnessOnly = ["verifier-key", "token", "mode", "require-on-open", "allow-insecure-http"].filter((name) => p.options.has(name));
  if (witnessUrl === undefined && witnessOnly.length > 0) throw new UsageError(`--${witnessOnly[0]} needs --witness <url>`);
  const mode = str(p, "mode");
  if (mode !== undefined && mode !== "sync" && mode !== "async") throw new UsageError(`--mode: "${mode}" is not sync or async`);
  const witness = witnessUrl === undefined ? undefined : {
    witnesses: [{
      url: witnessUrl, verifierKey: need(p, "verifier-key"), ...(str(p, "token") === undefined ? {} : { token: str(p, "token")! }),
      ...(flag(p, "allow-insecure-http") ? { allowInsecureHttp: true } : {}),
    }],
    ...(mode === undefined ? {} : { mode: mode as "sync" | "async" }), ...(p.options.get("require-on-open") === false ? {} : { requireOnOpen: true }), // A-39.3: on by default with --witness
  };
  // Custody (docs/CUSTODY.md): the owner key held by a signer, the next key held elsewhere.
  if (p.options.has("owner-key-ref") && p.options.has("signer")) throw new UsageError("give the owner key once: --owner-key-ref <file> or --signer <kind> --public-key <key>");
  if (p.options.has("key-id") && !p.options.has("signer")) throw new UsageError("--key-id goes with --signer (a reference file carries its own key id)");
  const ownerKeyReference = str(p, "owner-key-ref") !== undefined ? readReferenceFile(str(p, "owner-key-ref")!, "owner-key-ref") : await inlineReference(p, str(p, "key-id") ?? "owner:1");
  const nextPublicKey = publicKeyFlag(p, "next-public-key");
  const nextKeyReference = str(p, "next-key-ref") === undefined ? undefined : readReferenceFile(str(p, "next-key-ref")!, "next-key-ref");
  if (nextPublicKey !== undefined && nextKeyReference !== undefined) throw new UsageError("give the next key once: --next-public-key or --next-key-ref");
  if ((nextPublicKey !== undefined || nextKeyReference !== undefined) && p.options.get("next-key") === false) throw new UsageError("--no-next-key excludes --next-public-key and --next-key-ref");
  // 4ge: the creation's overrides. Their notices are shown and one comment taken before anything is created; their
  // dispositions are in the first append, after the genesis (and the witness binding they cover).
  const uses = [
    ...(flag(p, "reuse-existing-key") ? [{ path: "init --reuse-existing-key", readOnly: false }] : []),
    ...(p.options.get("next-key") === false ? [{ path: "init --no-next-key", readOnly: false }] : []),
    ...(witness !== undefined && p.options.get("require-on-open") === false ? [{ path: "init --no-require-on-open", readOnly: false }] : []),
    ...(flag(p, "allow-insecure-http") ? [{ path: "init --allow-insecure-http", readOnly: false }] : []),
  ];
  if (uses.length === 0 && str(p, "reason") !== undefined) throw new UsageError("--reason goes with an override (--reuse-existing-key, --no-next-key, --no-require-on-open, --allow-insecure-http)");
  const create = (genesisDispositions: readonly SameAppendDisposition[]) => createLocalOwner({
    historyFile, domain, owner: ownerId, controller: controllerId, now: () => Date.now(),
    ...(genesisDispositions.length === 0 ? {} : { genesisDispositions }),
    ...(num(p, "max-events") === undefined ? {} : { maxEvents: num(p, "max-events")! }),
    ...(num(p, "max-state-records") === undefined ? {} : { maxStateRecords: num(p, "max-state-records")! }),
    ...(num(p, "checkpoint-every") === undefined ? {} : { checkpointPolicy: { everyEvents: num(p, "checkpoint-every")! } }),
    ...(num(p, "session-time-horizon") === undefined ? {} : { sessionTimeHorizonMs: num(p, "session-time-horizon")! }),
    ...(scheme === undefined ? {} : { signatureScheme: scheme as SignatureScheme }),
    ...(flag(p, "reuse-existing-key") ? { reuseExistingKey: true } : {}),
    ...(witness === undefined ? {} : { witness }),
    ...(p.options.get("next-key") === false ? { nextKey: false } : {}),
    ...(ownerKeyReference === undefined ? {} : { ownerKeyReference }), ...(nextPublicKey === undefined ? {} : { nextPublicKey }),
    ...(nextKeyReference === undefined ? {} : { nextKeyReference }),
  }).catch((error: unknown) => {
    // An asynchronous signer can fail on the pin's attestation after the genesis is written; the history then
    // exists, so the answer is WRITTEN_UNATTESTED (exit 4), never "nothing written" (a retried init would only meet
    // "the history exists").
    // Astra 20261213T053524Z: from Core's committed finding (its pin-attestation phase), never from the file's existence.
    throw writtenUnattested(error, undefined, { committedOnly: true }) ?? error;
  });
  let owner: Awaited<ReturnType<typeof create>>;
  if (uses.length === 0) owner = await create([]);
  else {
    const over = await withOverrides(newHistoryOverrideContext(p, historyFile, uses, new Set(["deployment", "max-events", "max-state-records", "checkpoint-every", "session-time-horizon", "scheme", "mode", "key-id"])),
      (run) => create(run.sameAppendAll()),
      // Read through an inspect-only handle: the new owner handle's reads stay closed under requireOnOpen until its first witness
      // check (submitQueued, below), and these ids are only reported (verify-install, 9 Nov 2026: init --witness --no-next-key).
      () => ({ eventIds: openHistoryStore(historyFile, { inspect: true, witness: false }).state().events.filter((e) => e.type === "OVERRIDE_DISPOSITION_RECORDED").map((e) => e.id) }));
    for (const warning of over.warnings) writeStderr(`${warning}\n`);
    owner = over.result;
  }
  // Best effort: the binding's head goes to the witness before the command exits (an unreachable witness keeps it queued).
  // A signer failure here comes after the history was written: WRITTEN_UNATTESTED (exit 4), not "nothing written".
  try { await submitQueued(owner); } catch (error) { throw writtenUnattested(error, undefined) ?? error; }
  const witnessState = owner.witnessStatus();
  const events = owner.exportHistory();
  const genesis = events[0]!.data as { ownerKeys?: readonly { keyId: string }[] };
  const head = owner.verify().head!;
  const keyStatus = owner.ownerKeyStatus();
  // A-41.3 / A-19.4: the identity readers pin (`historyId` in hook and gateway configs): the genesis record-chain hash.
  const historyId = openHistoryStore(historyFile, { inspect: true, witness: false }).state().eventHistoryHashes[0]!;
  // Founder decision 4cb: what the owner publishes, in the form verify --expect-history-id / --expect-owner-key takes.
  const publish = identityOfFile(historyFile);
  const result = {
    created: historyFile, format, owner: ownerId, controller: controllerId, domain, head, historyId, publish,
    ownerKeyFile: ownerKeyPathFor(historyFile), ownerKeys: (genesis.ownerKeys ?? []).map((k) => k.keyId),
    ownerKeyHolder: ownerKeyReference === undefined ? "file" : "reference",
    ownerKeySigner: ownerKeyReference === undefined ? null : successCustodyLine(ownerKeyReference, loadOwnerKeyFile(ownerKeyPathFor(historyFile))),
    nextPublicKey: nextPublicKey ?? null,
    custody: keyStatus.custody,
    doctor: `irontrellis doctor ${historyFile}`,
    maxEvents: num(p, "max-events") ?? null,
    sessionTimeHorizonMs: num(p, "session-time-horizon") ?? null,
    witnesses: witnessState === undefined ? [] : witnessState.bound.map((b) => ({ url: b.url, verifierKey: b.verifierKey })),
    unwitnessedEvents: witnessState === undefined ? null : witnessState.unwitnessedEvents,
    ...nextKeyView(keyStatus),
  };
  owner.close();
  return {
    json: result,
    render: (s, out) => {
      out.add(`CREATED  ${historyFile}`);
      out.add(`  ${s.paint("format    ", "secondary")}  ${format}`);
      out.add(`  ${s.paint("owner     ", "secondary")}  ${ownerId} · controller ${controllerId}`);
      out.add(`  ${s.paint("domain    ", "secondary")}  ${domain.deploymentId}`);
      out.add(`  ${s.paint("historyId ", "secondary")}  ${historyId} (set it as "historyId" in hook and gateway configs)`);
      out.add(`  ${s.paint("head      ", "secondary")}  ${headLine(head)}`);
      if (result.ownerKeyFile !== null && result.ownerKeyHolder === "reference") out.add(`  ${s.paint("owner key ", "secondary")}  ${result.ownerKeys.join(", ")} held by ${result.ownerKeySigner} · ${result.ownerKeyFile} is a reference (no secret; mode 0600)`);
      else if (result.ownerKeyFile !== null) out.add(`  ${s.paint("owner key ", "secondary")}  ${result.ownerKeyFile} (${result.ownerKeys.join(", ")}; mode 0600 — keep it private)`);
      if (result.maxEvents !== null) out.add(`  ${s.paint("capacity  ", "secondary")}  ${result.maxEvents} events`);
      if (result.sessionTimeHorizonMs !== null) out.add(`  ${s.paint("horizon   ", "secondary")}  sessions may run ${result.sessionTimeHorizonMs} ms past the latest owner event (A-179); a FIXED_WINDOW budget whose window is that long or shorter can be outrun by a session alone (A-179.4)`);
      for (const w of result.witnesses) out.add(`  ${s.paint("witness   ", "secondary")}  ${w.url} · bound in the history from position 2${result.unwitnessedEvents === 0 ? " · holds the head" : " · head queued (irontrellis witness sync)"}`);
      if (result.nextKeyFile !== null && nextKeyReference !== undefined) out.add(`  ${s.paint("next key  ", "secondary")}  committed · held by ${custodyLine(loadNextOwnerKeyFile(result.nextKeyFile))} · ${result.nextKeyFile} is a reference`);
      else if (result.nextKeyFile !== null) out.add(`  ${s.paint("next key  ", "secondary")}  ${result.nextKeyFile} (mode 0600 — the only key that can rotate the owner key)`);
      else if (result.nextKeyCommitted) out.add(`  ${s.paint("next key  ", "secondary")}  committed${nextPublicKey === undefined ? "" : " · public key only (its private half is not on this host)"}`);
      else out.add(`  ${s.paint("next key  ", "secondary")}  none (irontrellis owner commit-next-key adds one)`);
      renderOwnerKeyWarnings(s, out, result.warnings);
      out.add(s.paint(`Check the custody and the deployment: irontrellis doctor ${historyFile} (and, as the agent's OS user, with --as-agent).`, "secondary"));
      renderPublish(s, out, publish, historyFile);
    },
  };
});

const status = command("status", "status [--cache-coverage]", "head, event count, format, state root and latest checkpoint, capacity, pinned head and its attestation, witnesses and anchors; says when the file is read only", [], [...READ_RELAXATION_OPTIONS, o("cache-coverage", "boolean", "inspect whether the current shared snapshot can resume each in-force owner key (read-only, may be slow)")], async (p, g) => {
  positionals(p, []);
  let r;
  try { r = await openReader(g, readRelaxationOf(p)); } catch (error) {
    const failure = codeOf(error);
    if ((failure.context as { reason?: string } | undefined)?.reason !== "ROTATION_BATCH_INCOMPLETE") throw error;
    const finding = `ROTATION_BATCH_INCOMPLETE: ${failure.detail}`;
    return { json: { ok: false, failures: [finding], path: historyPath(g) }, render: (_style, out) => out.add(finding) };
  }
  const state = r.state, head = state.head;
  const warning = recoveryWarning(state);
  // The judgement verify makes (pin, its attestation, witnesses), read-only; the open above already refused a rolled-back file.
  const v = r.store.verify();
  const pin = v.pinnedHead;
  const authorities = [...state.authorities.values()];
  const counts = {
    "agents": [...state.agents.values()].filter((a) => !a.terminated).length,
    "agents terminated": [...state.agents.values()].filter((a) => a.terminated).length,
    "roles": state.roles.size,
    "grants live": authorities.filter((a) => a.grant.kind === "PERMISSION" && a.revocationEventId === undefined).length,
    "grants revoked": authorities.filter((a) => a.revocationEventId !== undefined).length,
    "prohibitions": authorities.filter((a) => a.grant.kind === "PROHIBITION").length,
    "sessions": state.runtimeSessions.size,
    "duties open": [...state.obligations.values()].filter((x) => x.status === "OPEN").length + [...state.attemptDuties.values()].filter((x) => String(x.record.status) === "OPEN").length,
    "intents declared": state.intentDeclarations.size,
  };
  const st: Status = {
    path: r.path, format: state.format, head, eventCount: state.events.length, capacity: capacity(r), verification: v,
    anchors: state.anchors.map((a) => ({ position: a.head.position, anchor: a.anchor })), owner: profileOf(state).owner,
    ownerKeys: ownerKeysAt(state, state.head.position + 1).map((k) => k.keyId), migratedFrom: state.genesis.migratedFrom === undefined ? undefined : { position: state.genesis.migratedFrom.position }, counts,
    format2: format2Status(state), readOnly: r.store.readOnlyReason(),
  };
  // Refusals A-23's rate limit counted instead of recording one by one (signed), and those still waiting (local).
  const rateLimited = state.format === TRELLIS2_FORMAT ? rateLimitedView(state, r.path) : undefined;
  // The version set, and where an upgraded history was upgraded (the genesis set stays as written).
  const versionLine = state.format !== TRELLIS2_FORMAT ? undefined : (() => {
    const genesisSet = state.historyVersion?.from ?? historyVersionSetOf(state), up = state.historyVersion;
    return { json: { genesis: genesisSet, current: historyVersionSetOf(state), upgradedAt: up?.position ?? null },
      text: up === undefined ? `  version set ${genesisSet}` : `  version set ${up.from} (upgraded to ${up.to} at position ${up.position})` };
  })();
  // Known issue 22: a succession whose retire step is written and whose transfer is not.
  const successions = successionsInProgress(state);
  // ROADMAP-RC3 1.1(b): an automatic checkpoint never waits for co-signers; when one is due and needs them, say so.
  const due = cosignedCheckpointDue(state);
  // ROTATED-RESUME-01: a key change with nothing signed under the new key since (every keyed open replays in full).
  const rotationMissing = rotationCheckpointMissing(state, pin ?? undefined);
  const cacheCoverage = !flag(p, "cache-coverage") ? undefined : (() => { try { return { status: "OBSERVED" as const, ...snapshotReaderCoverage(r.path) }; } catch { return { status: "UNAVAILABLE" as const }; } })();
  // 4ge (D5, E3): the disposition log, its head, and how many dispositions are not yet in the signed history.
  const dispositions = state.format === TRELLIS2_FORMAT ? dispositionsSummary(r.path, state) : undefined;
  return {
    json: {
      path: st.path, format: st.format, head, eventCount: st.eventCount, capacity: st.capacity,
      pinnedHead: pin === undefined ? null : { ...pin, status: v.pinnedHeadStatus }, pinnedHeadStatus: v.pinnedHeadStatus, pinnedAttestation: v.pinnedAttestation ?? null,
      ...(v.attestedHead === undefined ? {} : { attestedHead: v.attestedHead }), ...(v.rollbackAcceptedAt === undefined ? {} : { rollbackAcceptedAt: v.rollbackAcceptedAt, previousPin: v.previousPin ?? null }),
      anchorLogStatus: v.anchorLogStatus, anchorLogHeads: v.anchorLogHeads, anchors: st.anchors, owner: st.owner, ownerKeys: st.ownerKeys,
      migratedFrom: state.genesis.migratedFrom ?? null, counts, ...(st.format2 ?? {}), readOnly: st.readOnly ?? null, ok: v.ok, failures: v.failures, notes: v.notes,
      ...(successions.length === 0 ? {} : { successionsInProgress: successions }),
      ...(due === undefined ? {} : { checkpointDue: due }),
      ...(rotationMissing === undefined ? {} : { rotationCheckpointMissing: rotationMissing }),
      ...(cacheCoverage === undefined ? {} : { snapshotReaderCoverage: cacheCoverage }),
      ...(rateLimited === undefined ? {} : { rateLimitedRefusals: rateLimited }),
      ...(warning === undefined ? {} : { recoveryWarning: warning }),
      ...(versionLine === undefined ? {} : { versionSet: versionLine.json }),
      ...(dispositions === undefined ? {} : { dispositions }),
    },
    render: (s, out) => {
      renderStatus(s, out, st);
      if (warning !== undefined) out.add(warning);
      if (versionLine !== undefined) out.add(versionLine.text);
      { const line = dispositions === undefined ? undefined : dispositionsLine(dispositions); if (line !== undefined) out.add(line); }
      if (rateLimited !== undefined) for (const line of rateLimitedLines(rateLimited)) out.add(line);
      if (due !== undefined) out.add(s.strong(checkpointDueLine(due)));
      if (rotationMissing !== undefined) out.add(s.strong(`  ROTATION_CHECKPOINT_MISSING: ${rotationMissing.message}`));
      if (cacheCoverage?.status === "UNAVAILABLE") out.add("  snapshot reader coverage: unavailable");
      if (cacheCoverage?.status === "OBSERVED") { out.add(`  snapshot reader coverage at head ${cacheCoverage.head.position} (point-in-time):`); for (const reader of cacheCoverage.readers) out.add(`    ${reader.keyId}: ${reader.result}`); }
      for (const succession of successions) out.add(s.strong(`  succession in progress: step ${succession.step} of ${succession.steps} (handover ${succession.handoverId}); other authority-granting owner events wait until it completes or is abandoned`));
    },
  };
});

/**
 * The signed counts per actor (windows listed separately, never merged into one span) and the unsigned local counts
 * waiting in `<history>.refusals.ratelimited`. A count says N refusals were turned away by the rate limit in those
 * windows; it does not record each one, and it is a lower bound when a batch saturated or a count was lost (docs/API.md).
 */
const rateLimitedView = (state: ReplayState, path: string) => ({
  signed: rateCountsOf(state),
  pendingLocal: [...pendingRateCounts(path)].map(([actorId, c]) => ({ actorId, count: c.count, batches: c.batches, atLeast: c.saturated })),
  pendingFile: rateCountPendingPathFor(path), signable: acceptsRateCounts(state),
  // The cap ruling: refusals not counted because the pending file was full (local, unsigned).
  overflow: rateCountOverflow(path),
  // G2 (iii): the hooks' shared rate limit, only when it fails custody (the fail-closed state: hook refusals rate-limited, not recorded).
  ...(refusalBucketStatus(path).state === "CUSTODY_REFUSED" ? { refusalBucket: refusalBucketStatus(path) } : {}),
});
const RATE_WINDOWS_LISTED = 5;
const rateLimitedLines = (v: ReturnType<typeof rateLimitedView>): string[] => {
  const iso = (ms: number): string => new Date(ms).toISOString();
  const lines: string[] = [];
  for (const a of v.signed as readonly RateCountSummary[]) {
    lines.push(`  rate-limited refusals of ${a.actorId}: ${a.atLeast ? "at least " : ""}${a.total}, counted, not recorded one by one (signed counts, ${a.batches} batch${a.batches === 1 ? "" : "es"})`);
    for (const w of a.windows.slice(0, RATE_WINDOWS_LISTED)) lines.push(`    ${w.count} between ${iso(w.firstAttemptAt)} and ${iso(w.lastAttemptAt)}${w.merged ? " (several batches merged: their windows joined)" : ""}`);
    if (a.windows.length > RATE_WINDOWS_LISTED) lines.push(`    and ${a.windows.length - RATE_WINDOWS_LISTED} more window${a.windows.length - RATE_WINDOWS_LISTED === 1 ? "" : "s"} (--json lists them)`);
  }
  if (v.refusalBucket !== undefined) lines.push(`  hooks' refusal rate limit REFUSED: ${v.refusalBucket.path} (${v.refusalBucket.why ?? "not a private regular file"}); every refusal a hook decides is rate-limited, counted, not recorded, until it is removed (irontrellis doctor <history> --offline)`);
  if (v.overflow.overflowDroppedCount > 0) {
    lines.push(`  rate-limited refusals NOT counted: at least ${v.overflow.overflowDroppedCount} (${v.overflow.overflowDroppedBatches} batch${v.overflow.overflowDroppedBatches === 1 ? "" : "es"}; the pending file ${v.pendingFile} was full)`);
  }
  for (const a of v.pendingLocal) {
    lines.push(`  rate-limited refusals of ${a.actorId} not yet signed: ${a.atLeast ? "at least " : ""}${a.count} (unsigned local counts in ${v.pendingFile}; ${v.signable
      ? "signed when the same agent is refused again"
      : "this history's version set (2.0 or 2.1) cannot carry signed counts; they stay local until it is upgraded (irontrellis upgrade --to 2.2)"})`);
  }
  return lines;
};

/** ROADMAP-RC3 1.1(b): a due checkpoint that needs more than one owner signature (one signature is written automatically). */
const cosignedCheckpointDue = (state: ReplayState): ReturnType<typeof checkpointDue> => {
  const due = checkpointDue(state);
  return due !== undefined && due.requiredSignatures > 1 ? due : undefined;
};
const checkpointDueLine = (due: NonNullable<ReturnType<typeof checkpointDue>>): string =>
  `  checkpoint due: needs co-signers (${due.eventsSinceCheckpoint} events since the last checkpoint; every ${due.everyEvents}; ${due.requiredSignatures} owner signatures). Run: irontrellis checkpoint create --cosign-dir <dir>`;

// verify opens the file for inspection: a missing or malformed pin is part of its report instead of failing the open.
// Rekor help shared by verify, anchor and anchor verify (defined before the first command that reads them).
const LOG_KEY_HELP = "the Rekor log's public key, pinned: a PEM file, or the key as base64 or a note verifier key (<origin>+<hash>+<key>)";
const LOG_ORIGIN_HELP = "the log's checkpoint origin (rekor-tiles --hostname); a note verifier key names it already";
const WITNESS_HELP = "a witness to look for, by its C2SP verifier key (<name>+<keyID>+<key>); repeatable. With --log sigstore or sigstore-staging the default is the four staging witnesses this release names (Sigstore publishes no witness set yet)";
const TSA_HELP = "an RFC 3161 timestamp authority's chain, a PEM file with its leaf certificate first and its root last";

/** `verify --report-lines` (F1C, founder decision 3): the read-only line report of a legacy or format-1 history. */
const LINE_KIND: Readonly<Record<string, string>> = { DUPLICATE_FIELD: "a field appears twice", NOT_AS_WRITTEN: "not as it was written", CONTENT_CHANGED: "content changed", LINE_ENDING: "line ending differs", UNREADABLE: "unreadable", INCOMPLETE: "incomplete" };
const reportLinesResult = (report: HistoryLineReport, warning?: string) => {
  const formatTwo = report.format === TRELLIS2_FORMAT;
  return {
    json: { ok: report.findings.length === 0, path: report.path, reportLines: report, ...(warning === undefined ? {} : { recoveryWarning: warning }) },
    render: (s: Style, out: Lines) => {
      if (warning !== undefined) out.add(warning);
      if (formatTwo) { out.add(`  ${report.path} is a format-2 history: --report-lines lists the lines of ${report.reportedFormats} histories. Run irontrellis verify to check this one.`); return; }
      out.add(`Line report for ${report.path} (${report.format ?? "format not recognized"}, ${plural(report.lines, "line")}; read only, nothing was written):`);
      if (report.findings.length === 0) { out.add("  every line is as it was written"); return; }
      for (const f of report.findings) {
        const hash = f.recordHashMatches === null ? "record hash not checked" : f.recordHashMatches ? "record hash matches" : "record hash does not match";
        out.add(s.strong(`  line ${f.line} (record ${f.recordIndex}): ${LINE_KIND[f.kind] ?? f.kind}; ${hash}. ${f.sentence}`));
      }
      out.add(`  ${plural(report.findings.length, "line")} listed. IronTrellis has not changed the file, and this release will not read it until these lines are as they were written. Where the record hash matches, the recorded events are intact and only how the line is written differs. Where it does not match, the content was changed. Restore the original from a backup or snapshot.`);
    },
    exit: report.findings.length === 0 ? 0 : 1,
  };
};

const verify = command("verify", "verify [--report-lines] [--expect-history-id <0x…>] [--expect-owner-key <0x…> | --expect-owner-keys <file>] [--allow-unpinned] [--accept-rollback] [--anchors-file <file>] [--no-remote] [--allow-unreachable-witness] [--log-key <file|key> [--log-origin <origin>] …] [--tsa-chain <file> …] [--witness <key> …]", "check the history's identity against the values you give, then the chain, pinned head and its attestation, anchors, local anchor logs, Rekor receipts (offline, against the Sigstore trust this release pins), remote witnesses and control signatures (exit 1 on any failure)", [], [
  o("log-key", "list", `also trust this Rekor log for the history's Rekor receipts (${LOG_KEY_HELP}); repeatable. The Sigstore logs this release pins are always trusted; a receipt from any other log is reported as not checked`, { value: "<file|key>" }),
  o("log-origin", "list", `${LOG_ORIGIN_HELP}; one per --log-key, in order`, { value: "<origin>" }),
  o("tsa-chain", "list", `also trust this timestamp authority for the receipts' RFC 3161 timestamps (${TSA_HELP}); repeatable, beside the pinned Sigstore authorities`, { value: "<file>" }),
  o("witness", "list", `look for this witness's cosignatures on the receipts' checkpoints instead of the default set (${WITNESS_HELP})`, { value: "<key>" }),
  o("require-anchor", "boolean", "fail (ANCHOR_REQUIRED) unless the history records at least one anchor and every anchor is verified, each from its own receipt: none failed and none left not checked"),
  o("accept-missing-anchor-entries", "boolean", "on this run only, count a local anchor whose entry is missing from its readable anchor log as not checked instead of failing verify (LOCAL_ANCHOR_ENTRY_MISSING); nothing is stored. Prefer passing the archived log with --anchors-file. --require-anchor still fails it"),
  o("require-timestamp", "boolean", "fail (REKOR_TIMESTAMP_REQUIRED) unless every Rekor anchor has both RFC 3161 timestamps verified: over the attestation (it existed by T1) and over the inclusion checkpoint (the log contained the entry by T2)"),
  o("allow-unpinned", "boolean", "accept a history whose pin is missing or carries no owner attestation (reported as a note, not a failure)"),
  o("accept-rollback", "boolean", "re-pin a history whose pin is behind, missing, malformed or without a valid owner attestation, or whose anchor log holds a later head, as the file is now, attested with the owner key (a write; the pin records the accepted rollback)"),
  o("anchors-file", "string", "also consult this local anchor log (<history>.anchors is always consulted when present)", { value: "<file>" }),
  o("remote", "boolean", "ask the remote witnesses configured for the history or bound in it (default); --no-remote checks the file alone"),
  o("allow-unreachable-witness", "boolean", "a remote witness that cannot be reached is a note instead of a failure (a restored older copy is then not ruled out)"),
  o("report-lines", "boolean", "for a legacy or format-1 history, read every line to the end and list each one that is not as it was written (a field named twice; other spacing, escapes, number spelling or field order; a mixed line ending), with whether its record hash still matches. Read only: nothing is written, nothing else is checked, exit 1 if any line is listed"),
  ...IDENTITY_OPTIONS(o),
], async (p, g) => {
  positionals(p, []);
  const path = historyPath(g);
  if (!existsSync(path)) throw withFields(new CliError("HISTORY_NOT_FOUND", "no history at the path given"), { history: path });
  if (flag(p, "accept-rollback")) refuseOwnerWriteHeap(path, g.command); // the re-pin is an owner write; a plain verify reads only
  if (isContinuityDirectoryHistory(path)) {
    if (flag(p, "report-lines") || flag(p, "accept-rollback")) throw new CliError("CONTINUITY_DIRECTORY_OPTION",
      "A Continuity 0.3 directory uses a segment manifest. Run verify without --report-lines or --accept-rollback to check the store read-only.");
    return withContinuityDirectoryCopy(path, (copy, notes) => {
      readNotes.push(...notes, "This legacy format has no IronTrellis owner-attested pin, format-2 state root or bound remote witness. The manifest head identifies the snapshot that was verified. The store contains no signatures to authenticate its origin.");
      return verifyPortable(p, g, copy, path);
    });
  }
  return verifyPortable(p, g, path, path);
});

async function verifyPortable(p: Parsed, g: Global, path: string, displayPath: string): Promise<Outcome> {
  if (flag(p, "report-lines")) {
    const lines = reportHistoryLines(path);
    if (lines.format !== TRELLIS2_FORMAT) return reportLinesResult(lines);
    let inspected: HistoryStore | undefined;
    try {
      inspected = openHistoryStore(path, { inspect: true, witness: false });
      return reportLinesResult(lines, recoveryWarning(inspected.state()));
    }
    catch { return reportLinesResult(lines); }
    finally { inspected?.close(); }
  }
  // Founder decision 4cb: the identity the verifier was given is checked before anything else; a mismatch (or a file whose
  // identity cannot be read) stops here: nothing is re-pinned and no witness is asked.
  // The identity has its own read-only open, apart from the verification's: one more linear read, kept so the identity check
  // does not depend on the verification path (the coordinator's review of post5-08). The re-check after the verification
  // closes the window between the two reads.
  const expected = expectedIdentity(p);
  let found: Identity | undefined, unreadable: { code: string; message: string; detail: string } | undefined;
  try { found = identityOfFile(path); } catch (error) {
    if (!(error instanceof IronTrellisError)) throw error;
    unreadable = { code: error.code, message: describe(error.code, error.message, error.detail), detail: error.message };
  }
  afterIdentityForVerify();
  const mismatches = expected === undefined || found === undefined ? [] : mismatchesOf(expected, found);
  const stopped = mismatches.length > 0 || (expected !== undefined && unreadable !== undefined);
  const acceptRollback = flag(p, "accept-rollback"), allowUnpinned = flag(p, "allow-unpinned");
  // --accept-rollback re-pins (a write) through repin's locked path in the store (under the writer lock: resync, the
  // expected identity again, the witness guard, the pin and anchor log read afresh, the signer, the write), without asking
  // the witnesses for their findings; otherwise the remote witnesses are asked unless --no-remote.
  const remote = p.options.get("remote") !== false && !acceptRollback;
  const anchorsFile = str(p, "anchors-file") === undefined ? undefined : resolve(str(p, "anchors-file")!);
  if (anchorsFile !== undefined && !existsSync(anchorsFile)) throw withFields(new CliError("ANCHORS_NOT_FOUND", "no anchor log at the path given"), { anchorsFile });
  // The re-pin of --accept-rollback is attested with the owner key when the key file is there.
  const keyPath = ownerKeyPathFor(path);
  // 4ge defect 2: the re-pin is a write from a read command. Without the owner key it would leave an unattested pin, so
  // it is refused.
  if (acceptRollback && !stopped && !existsSync(keyPath)) {
    throw new CliError("OWNER_KEY_REQUIRED", "verify --accept-rollback re-pins the history with the owner key, and there is no owner key beside the history; nothing was written", { keyPath });
  }
  const signer: Signer | undefined = acceptRollback && !stopped && existsSync(keyPath) ? loadOwnerKeyFile(keyPath) : undefined;
  let report: OwnerVerification | undefined, thrown: { code: string; message: string; detail: string } | undefined = stopped ? unreadable : undefined;
  // KNOWN-ISSUES 98: the values given are judged again inside the verification, on the exact file it re-pins or asks the
  // witnesses about, before that write or request (a file replaced after the identity read above is refused there).
  const expect = expected === undefined ? {} : { ...(expected.historyId === undefined ? {} : { expectHistoryId: expected.historyId }), ...(expected.ownerKeys === undefined ? {} : { expectOwnerKeys: expected.ownerKeys }) };
  if (!stopped) try {
    report = remote
      ? await verifyHistoryWithWitnesses(path, {
        allowUnpinned, ...expect, ...(anchorsFile === undefined ? {} : { anchorLogs: [localAnchorLog(anchorsFile)] }), ...(flag(p, "allow-unreachable-witness") ? { allowUnreachableWitness: true } : {}),
      })
      // Async: a signer without signHashSync (ssh-agent, command) attests the re-pin after the open; the report waits for it.
      : await verifyHistoryAsync(path, {
        acceptRollback, allowUnpinned, ...expect, ...(signer === undefined ? {} : { signer }), ...(anchorsFile === undefined ? {} : { anchorLogs: [localAnchorLog(anchorsFile)] }),
      });
  } catch (error) {
    // A damaged file is the verdict, not a command failure: report it with exit 1.
    if (!(error instanceof IronTrellisError)) throw error;
    // The 31 Oct 2026 security review: under --accept-rollback the re-pin goes through repin's locked path, so a witness
    // refusal there is the re-pin's refusal, reported as repin --accept-rollback reports it (REPIN_REFUSED, with the cause).
    if (acceptRollback && error.code === "ROLLBACK_DETECTED") {
      const detail = (error.detail ?? {}) as Record<string, unknown>, message = `repin refused: ${error.message}`;
      thrown = { code: "REPIN_REFUSED", message: describe("REPIN_REFUSED", message, { ...detail, reason: detail.reason ?? error.code, cause: error.code }), detail: message };
    } else thrown = { code: error.code, message: describe(error.code, error.message, error.detail), detail: error.message };
  }
  if (report !== undefined && displayPath !== path) report = { ...report, path: displayPath };
  // With values given: the file the verification judged must still be the one whose identity was checked (HISTORY_CHANGED).
  const changed = expected !== undefined && !stopped && found !== undefined && (report !== undefined || thrown !== undefined) ? changedSince(path, found, report?.head) : undefined;
  const identity = identityView(expected, found, mismatches, changed);
  // Every anchor the history records is judged receipt by receipt: Rekor receipts offline with anchor verify's code
  // against the pinned Sigstore trust; local receipts against their entry in the anchor log they name. Only a history
  // that records an anchor is read again (bound to the verified head); any other is verified exactly as before.
  let rekor: ReturnType<typeof everydayRekorCheck>;
  let localChecks: readonly LocalAnchorReceiptCheck[] | undefined;
  const acceptedMissing = (): number => (localChecks ?? []).filter((c) => c.reason?.startsWith("LOCAL_ANCHOR_ENTRY_NOT_CHECKED:") === true).length;
  const rekorTrust = extraRekorTrustOf(p);
  const rekorNotes: string[] = [], anchorFailures: string[] = [];
  if (report?.head !== undefined && report.anchors.length > 0) {
    let inspected: HistoryStore | undefined;
    try {
      inspected = openHistoryStore(path, { inspect: true, allowUnpinned: true, witness: false });
      const state = inspected.state();
      if (!sameHead(state.head, report.head)) rekorNotes.push("ANCHORS_NOT_CHECKED: the history changed while it was verified, so its anchor receipts were not checked");
      else {
        if (report.anchors.some((a) => a.anchor === "rekor-v2")) rekor = everydayRekorCheck(state, rekorTrust);
        if (report.anchors.some((a) => a.anchor === "local-head-file")) localChecks = checkLocalAnchorReceipts(state, { history: resolve(anchorsPathFor(path)), given: anchorsFile === undefined ? [] : [anchorsFile] });
      }
    } catch (error) {
      rekorNotes.push(`ANCHORS_NOT_CHECKED: the history could not be read again to check its anchor receipts (${error instanceof Error ? error.message : String(error)})`);
    } finally { try { inspected?.close(); } catch { /* the check's own read; cleanup cannot change the verdict */ } }
    for (const a of rekor?.anchors ?? []) if (!a.checked) rekorNotes.push(`REKOR_NOT_CHECKED: the Rekor anchor at position ${a.position}: ${a.reason!.slice("not checked: ".length)}`);
    // A local receipt whose readable log lacks its entry fails verify (LOCAL_ANCHOR_ENTRY_MISSING), unless the operator
    // chose --accept-missing-anchor-entries on this run (then not checked, and said); a different entry or a malformed
    // receipt always fails; an absent or unreadable log is not checked (said).
    if (localChecks !== undefined && flag(p, "accept-missing-anchor-entries")) {
      localChecks = localChecks.map((c) => (c.status === "FAILED" && c.reason!.startsWith("LOCAL_ANCHOR_ENTRY_MISSING:")
        ? Object.freeze({ ...c, status: "NOT_CHECKED" as const, reason: `LOCAL_ANCHOR_ENTRY_NOT_CHECKED: --accept-missing-anchor-entries was given on this run, so the missing entry is not checked (the operator's choice; nothing is stored): ${c.reason!.slice("LOCAL_ANCHOR_ENTRY_MISSING: ".length)}` })
        : c));
    }
    for (const c of localChecks ?? []) {
      if (c.status === "VERIFIED") continue;
      const code = c.reason!.split(":")[0]!, text = `${code}: the local anchor at position ${c.position}: ${c.reason!.slice(code.length + 2)}`;
      if (c.status === "NOT_CHECKED") rekorNotes.push(text);
      else anchorFailures.push(code === "LOCAL_ANCHOR_ENTRY_MISSING" ? `${text}; if that log was archived (after an accepted rollback), pass the archived copy with --anchors-file` : text);
    }
    // --require-timestamp: every Rekor anchor has both timestamps verified (T1 over the attestation, T2 over the checkpoint).
    if (flag(p, "require-timestamp")) {
      for (const a of report.anchors.filter((x) => x.anchor === "rekor-v2")) {
        const row = rekor?.anchors.find((x) => x.eventId === a.eventId);
        const missing = row === undefined || !row.checked ? ["the receipt was not checked"]
          : [["attestation", row.attestationTimestamp] as const, ["checkpoint", row.checkpointTimestamp] as const].filter(([, t]) => t.status !== "VERIFIED").map(([k, t]) => `no verified timestamp over the ${k} (${t.status})`);
        if (missing.length > 0) anchorFailures.push(`REKOR_TIMESTAMP_REQUIRED: --require-timestamp: the Rekor anchor at position ${a.head.position}: ${missing.join("; ")}`);
      }
    }
  }
  // Every anchor counted from its own receipt: verified, not checked, failed. A head that is not a prefix fails any kind;
  // a local anchor counts as its receipt's entry check says, a Rekor anchor as its receipt check says, and a custom
  // anchor's receipt is not read by verify (not checked).
  const anchorTally = report === undefined ? undefined : (() => {
    const counts = { verified: 0, notChecked: 0, failed: 0 };
    for (const a of report.anchors) {
      if (a.status !== "PREFIX_OK") { counts.failed += 1; continue; }
      const row = a.anchor === "rekor-v2" ? rekor?.anchors.find((x) => x.eventId === a.eventId) : undefined;
      const local = a.anchor === "local-head-file" ? localChecks?.find((x) => x.eventId === a.eventId) : undefined;
      const verdict = a.anchor === "rekor-v2" ? (row === undefined || !row.checked ? "NOT_CHECKED" : row.status === "VERIFIED" ? "VERIFIED" : "FAILED")
        : a.anchor === "local-head-file" ? (local?.status ?? "NOT_CHECKED") : "NOT_CHECKED";
      if (verdict === "VERIFIED") counts.verified += 1; else if (verdict === "FAILED") counts.failed += 1; else counts.notChecked += 1;
    }
    return Object.freeze({ ...counts, total: report.anchors.length });
  })();
  const anchorRequired = !flag(p, "require-anchor") || anchorTally === undefined ? undefined
    : anchorTally.total === 0 ? "ANCHOR_REQUIRED: --require-anchor: the history records no anchor"
      : anchorTally.verified < anchorTally.total ? `ANCHOR_REQUIRED: --require-anchor: ${anchorTally.total - anchorTally.verified} of ${anchorTally.total} anchors are not verified (${anchorTally.notChecked} not checked, ${anchorTally.failed} failed)` : undefined;
  const rekorFailures = [...(rekor?.failures ?? []), ...anchorFailures, ...(anchorRequired === undefined ? [] : [anchorRequired])];
  const ok = !stopped && changed === undefined && thrown === undefined && report !== undefined && report.ok && rekorFailures.length === 0;
  const failures = mismatches.length > 0 ? mismatches.map((m) => m.line) : [...(changed === undefined ? [] : [changed]), ...(report?.failures ?? []), ...rekorFailures], notes = [...(report?.notes ?? []), ...rekorNotes];
  const error = ok ? undefined : (changed === undefined ? undefined : { code: "HISTORY_CHANGED", message: changed.slice("HISTORY_CHANGED: ".length) }) ?? thrown ?? (mismatches.length > 0 ? { code: mismatches[0]!.code, message: mismatches.map((m) => m.line.slice(m.code.length + 2)).join("; ") } : undefined) ?? {
    code: report?.rollback === true ? "ROLLBACK_DETECTED" : "VERIFICATION_FAILED",
    message: `${failures.length === 1 ? "1 check failed" : `${failures.length} checks failed`}: ${failures.map(failureCode).join(", ")}`,
  };
  const view: VerifyView = {
    ok, path: report?.path ?? displayPath, failures, notes, ...(report === undefined ? {} : { report }), ...(error === undefined ? {} : { error }),
    ...(acceptRollback && !stopped ? { acceptRollback: { signed: signer !== undefined } } : {}), identity,
  };
  const warnings = witnessWarnings(report?.remoteWitnesses);
  // A-151.2 is an advisory listing, independent of the verification verdict. Bind the second read
  // to the exact verified head; a concurrent append must not silently mix two report snapshots.
  let warning: string | undefined;
  let repinnedState: ReplayState | undefined;
  let checkpointPolicies: Readonly<Record<string, unknown>> | undefined;
  let checkpointFindings: ReturnType<typeof checkpointPolicyListings> = [];
  // Known issue 22: a succession whose retire step is written and whose transfer is not (other authority-granting
  // control events are refused until it completes or is abandoned). Read with the same snapshot, at the verified head.
  let successions: ReturnType<typeof successionsInProgress> | undefined;
  let due: ReturnType<typeof checkpointDue> | undefined;
  let rotationMissing: ReturnType<typeof rotationCheckpointMissing> | undefined;
  let dispositions: ReturnType<typeof dispositionsSummary> | undefined;
  // 4ge R7 (Astra-Sec MEDIUM, D1): every disposition in the signed history, with its notice resolved.
  let recordedDispositions: { position: unknown; path: unknown; outcome: unknown; recordedFrom: unknown; noticeId: string; notice: ReturnType<typeof noticeOf> }[] = [];
  if (report?.format === TRELLIS2_FORMAT) {
    let inspected: HistoryStore | undefined;
    try {
      inspected = openHistoryStore(path, { inspect: true, allowUnpinned });
      const state = inspected.state();
      if (report.head === undefined || !sameHead(state.head, report.head)) {
        checkpointPolicies = { status: "UNAVAILABLE", reason: "HISTORY_CHANGED" };
      } else {
        warning = recoveryWarning(state);
        if (acceptRollback && ok) repinnedState = state;
        checkpointFindings = checkpointPolicyListings(state.ownerKeyEpochs);
        checkpointPolicies = { status: "LISTED", head: state.head, policies: checkpointFindings };
        successions = successionsInProgress(state);
        due = cosignedCheckpointDue(state);
        rotationMissing = rotationCheckpointMissing(state, inspected.pinnedHead() ?? undefined);
      }
      dispositions = dispositionsSummary(path, state);
      // 4ge R8 (Astra-Sec's R7 delta, finding 3): the notice text from the local logs, matched to each signed record.
      const carried = signedNoticeLookup(path, state.eventHistoryHashes[0]);
      recordedDispositions = [...state.overrideDispositions.values()].map((r) => {
        const d = r as Readonly<Record<string, unknown>>;
        const c = carried(d);
        return { position: d.position, path: d.path, outcome: d.outcome, recordedFrom: d.recordedFrom, noticeId: String(d.noticeId), notice: noticeOf(String(d.noticeId), String(d.noticeSha256), c.text, c.note) };
      });
    } catch {
      checkpointPolicies = { status: "UNAVAILABLE", reason: "READ_UNAVAILABLE" };
    } finally { try { inspected?.close(); } catch { /* Advisory cleanup cannot change verification. */ } }
  }
  // The relaxed re-pin must pass its own identity and witness checks before a separate upgrade.
  const upgradedAfterPin = repinnedState !== undefined && await offerRecoveryUpgrade(g, repinnedState);
  return {
    json: { ...(upgradedAfterPin ? { upgradedAfterVerification: true } : {}), ok, path: view.path, failures, notes, warnings, identity, ...(warning === undefined ? {} : { recoveryWarning: warning }), ...(report === undefined ? {} : { report }), ...(error === undefined ? {} : { error }), ...(checkpointPolicies === undefined ? {} : { checkpointPolicies }),
      ...(successions === undefined || successions.length === 0 ? {} : { successionsInProgress: successions }),
      ...(due === undefined ? {} : { checkpointDue: due }),
      ...(rotationMissing === undefined ? {} : { rotationCheckpointMissing: rotationMissing }),
      ...(dispositions === undefined ? {} : { dispositions }),
      ...(recordedDispositions.length === 0 ? {} : { recordedDispositions }),
      ...(rekor === undefined ? {} : { rekor: { trust: "the Sigstore production and staging logs, timestamp authorities and default witnesses this release pins", anchors: rekor.anchors } }),
      ...(anchorTally === undefined || anchorTally.total === 0 ? {} : { anchorSummary: { verified: anchorTally.verified, notChecked: anchorTally.notChecked, failed: anchorTally.failed } }),
      ...(flag(p, "accept-missing-anchor-entries") ? { acceptMissingAnchorEntries: { given: true, accepted: acceptedMissing() } } : {}) },
    render: (s, out) => {
      renderVerify(s, out, view);
      if (upgradedAfterPin) out.add("The signed upgrade to 2.4 follows this verified head.");
      else if (warning !== undefined) out.add(warning);
      if (acceptRollback) out.add(s.strong("  --accept-rollback: the file was re-pinned as it is, with the owner key; the remote witnesses were NOT asked (irontrellis repin --accept-rollback asks them)"));
      { const line = dispositions === undefined ? undefined : dispositionsLine(dispositions); if (line !== undefined) out.add(line); }
      for (const r of recordedDispositions) {
        out.add(`  disposition at ${String(r.position)}: ${String(r.path)} (${String(r.outcome)}, ${String(r.recordedFrom)})`);
        for (const line of noticeLines(r.notice, r.noticeId, "    ")) out.add(r.notice.status === "FOUND" ? line : s.strong(line));
      }
      if (anchorTally !== undefined && anchorTally.total > 0) out.add(`  anchors: ${anchorTally.verified} verified, ${anchorTally.notChecked} not checked, ${anchorTally.failed} failed`);
      if (flag(p, "accept-missing-anchor-entries")) out.add(s.strong(`  --accept-missing-anchor-entries: you chose, on this run, to count ${acceptedMissing()} local anchor${acceptedMissing() === 1 ? "" : "s"} whose log entry is missing as not checked (nothing is stored)`));
      if (rekor !== undefined) {
        out.add(`  Rekor anchors, checked offline against the Sigstore trust this release pins${list(p, "log-key") === undefined && list(p, "tsa-chain") === undefined ? "" : " and the logs and authorities given"}:`);
        for (const a of rekor.anchors) {
          out.add(`    ${(a.checked ? a.status : "NOT CHECKED").padEnd(12)}  position ${a.position} · ${a.format}${a.logIndex === null ? "" : ` · entry ${a.logIndex}`}${a.log === null ? "" : ` in ${a.log.origin}`}${a.checkpoint === null ? "" : ` · checkpoint size ${a.checkpoint.size}`}`);
          if (!a.checked) out.add(`      ${a.reason}`);
          else for (const line of rekorRowLines(a, list(p, "witness") === undefined, "      ")) out.add(line);
        }
        out.add(s.paint(`  ${REKOR_MEANING}`, "secondary"));
      }
      for (const finding of checkpointFindings) out.add(`  Checkpoint policy at position ${finding.fromPosition}: requires ${finding.checkpointThreshold} signatures; ${finding.nonAgentCredentials} non-AGENT credentials. Committee loss may block checkpoints (A-151; advisory only).`);
      if (checkpointPolicies?.status === "UNAVAILABLE") out.add(`  Checkpoint policy listing unavailable: ${String(checkpointPolicies.reason)} (advisory only).`);
      for (const succession of successions ?? []) out.add(s.strong(`  succession in progress: step ${succession.step} of ${succession.steps} (handover ${succession.handoverId}); other authority-granting owner events wait until it completes or is abandoned`));
      if (due !== undefined) out.add(s.strong(checkpointDueLine(due)));
      if (rotationMissing !== undefined) out.add(s.strong(`  ROTATION_CHECKPOINT_MISSING: ${rotationMissing.message}`));
    },
    exit: ok ? 0 : 1,
  };
}

/** The end of init (here and in irontrellis-hook): the history id and first owner keys to publish (founder decision 4cb). */
function renderPublish(s: Style, out: Lines, publish: Identity, history: string): void {
  out.blank();
  out.add("Publish these where readers can check them independently of this file:");
  out.add(`  history id  ${publish.historyId}`);
  for (const key of publish.ownerKeys) out.add(`  owner key   ${key}`);
  out.add(s.paint(`A reader checks them with: irontrellis --history ${shellWord(history)} verify --expect-history-id ${publish.historyId}${publish.ownerKeys.map((k) => ` --expect-owner-key ${k}`).join("")}`, "secondary"));
}

/** The pin file as it is on disk, for the report (`undefined` when absent or unparsable). */
const pinOnDisk = (path: string): Readonly<Record<string, unknown>> | undefined => {
  try {
    const value: unknown = JSON.parse(readRegularFileSync(`${path}.head`, "utf8"));
    if (value === null || typeof value !== "object" || Array.isArray(value)) return undefined;
    const { version: _version, ...pin } = value as Record<string, unknown>;
    return pin;
  } catch {
    return undefined;
  }
};

const inspectRotation = command("inspect rotation-batch", "inspect rotation-batch --history <file>", "verify the bytes of a quarantined history against its original sealed rotation", [], [], async (p, g) => {
  positionals(p, []);
  const finding = inspectRotationBatch(historyPath(g));
  return { json: finding, render: (_s, out) => out.add(`${finding.status}. ${finding.matchingBatchBytes} batch bytes match, ${finding.missingBatchBytes} remain. The history stays quarantined.`) };
});

const repairRotation = command("repair rotation-batch", "repair rotation-batch --history <file>", "restore and replay the withheld private rotation copy under quarantine", [], [], async (p, g) => {
  positionals(p, []);
  refuseOwnerWriteHeapFor(g); // a whole-history open and replay, then the withheld copy is restored
  const result = repairRotationBatch(historyPath(g));
  return { json: result, render: (_s, out) => out.add(`Private rotation copy verified. Appended ${result.appendedBytes} bytes. The history stays quarantined. Restore a complete backup to a separate location and verify it against your trusted head before returning it to service.`) };
});

const quarantineRotation = command("quarantine rotation-batch", "quarantine rotation-batch --history <file>", "mark a suspected incomplete rotation for forensic inspection and fence ordinary reads and writes", [], [], async (p, g) => {
  positionals(p, []);
  refuseOwnerWriteHeapFor(g); // a whole-history open, then the quarantine marker is written
  const marker = quarantineRotationBatch(historyPath(g));
  return { json: { status: "QUARANTINED", marker }, render: (_s, out) => out.add(`History quarantined. Preserve the marker at ${marker} with the original rotation evidence.`) };
});

// repin opens the history leniently (allowUnpinned) so that a pin or witness finding is reported as REPIN_REFUSED with its reason,
// not as the bare open failure; the store's repin() judges the pin and the witnesses again under the writer lock.
const repin = command("repin", "repin [--accept-rollback] [--anchors-file <file>]", "attest the current head with the owner key again; refused when the pin or an anchor log shows a rollback, unless --accept-rollback", [], [
  o("accept-rollback", "boolean", "re-pin although the pin has no valid owner attestation of this file, the file is behind its pin, or the local anchor log holds a later head (a remote witness that holds one still refuses): accept the file as it is (the pin records the accepted rollback and the pin it replaced)"),
  o("anchors-file", "string", "also consult this local anchor log (<history>.anchors is always consulted when present)", { value: "<file>" }),
], async (p, g) => {
  positionals(p, []);
  const path = historyPath(g);
  if (!existsSync(path)) throw withFields(new CliError("HISTORY_NOT_FOUND", "no history at the path given"), { history: path });
  const acceptRollback = flag(p, "accept-rollback");
  const anchorsFile = str(p, "anchors-file") === undefined ? undefined : resolve(str(p, "anchors-file")!);
  if (anchorsFile !== undefined && !existsSync(anchorsFile)) throw withFields(new CliError("ANCHORS_NOT_FOUND", "no anchor log at the path given"), { anchorsFile });
  const anchorLogs: AnchorTarget[] = anchorsFile === undefined ? [] : [localAnchorLog(anchorsFile)];
  const keyPath = ownerKeyPathFor(path);
  const signer = existsSync(keyPath) ? loadOwnerKeyFile(keyPath) : undefined;
  refuseOwnerWriteHeap(path, g.command); // before the first whole-history open (the probe)
  // Format and key first, before an --accept-rollback open could re-pin anything.
  const probe = openHistoryStore(path, { inspect: true });
  if (probe.head() === undefined) throw withFields(new CliError("HISTORY_EMPTY", "the history has no events"), { history: path });
  try { writableFormat(probe, "repin"); } finally { probe.close(); }
  if (signer === undefined) throw withFields(new CliError("KEY_UNAVAILABLE", "no owner key file beside the history"), { keyPath });
  const previous = pinOnDisk(path);
  let store: HistoryStore;
  try {
    store = openHistoryStore(path, { signer, lockTimeoutMs: LOCK_WAIT_MS, ...(acceptRollback ? { acceptRollback: true } : { allowUnpinned: true }) });
  } catch (error) {
    if (error instanceof EngineError && (error.code === "ROLLBACK_DETECTED" || error.code === "ANCHOR_LOG_UNREADABLE")) {
      const detail = (error.detail ?? {}) as Record<string, unknown>;
      // MR-190: the refusal is explained from its detail (describe), not from Core's message.
      throw new CliError("REPIN_REFUSED", "repin refused", { ...detail, reason: detail.reason ?? error.code, cause: error.code });
    }
    throw error;
  }
  const pin = store.repin({ acceptRollback, anchorLogs });
  try {
    await store.flush();
  } catch (error) {
    // flush() also submits to remote witnesses; an unreachable one leaves the head statement queued (the attestation is written).
    if (!(error instanceof EngineError && ["WITNESS_UNAVAILABLE", "WITNESS_REJECTED", "WITNESS_INVALID_RESPONSE"].includes(error.code))) throw error;
  }
  const v = store.verify({ allowUnpinned: false, anchorLogs });
  const accepted = pin.rollbackAcceptedAt !== undefined;
  const upgradedAfterPin = v.ok && await offerRecoveryUpgrade(g, store.state());
  return {
    json: {
      ...(upgradedAfterPin ? { upgradedAfterPin: true } : {}), repinned: store.path, pin, previousPin: previous ?? null, acceptedRollback: accepted, pinnedHeadStatus: v.pinnedHeadStatus, pinnedAttestation: v.pinnedAttestation ?? null,
      anchorLogStatus: v.anchorLogStatus, ok: v.ok, failures: v.failures, notes: v.notes,
    },
    render: (s, out) => {
      out.add(`REPINNED  ${store.path}`);
      out.add(`  ${s.paint("pinned head", "secondary")}  ${pinLine(v)}`);
      out.add(`  ${s.paint("previous   ", "secondary")}  ${previous === undefined ? "none" : `position ${String(previous.position)} · ${previous.attestation === undefined ? "no owner attestation" : "attested"}`}`);
      if (accepted) out.add(s.paint(`The rollback was accepted: the pin records it (rollbackAcceptedAt) and the pin it replaced.`, "secondary"));
      out.add(s.paint(v.ok ? "The pin now carries the owner's attestation of the current head; verify passes."
        : `verify still reports: ${v.failures.map(failureCode).join(", ")}.${v.anchorLogStatus === "ROLLBACK" ? " A anchor log still holds heads this file lacks: archive it deliberately once the rollback is understood." : ""}`, "secondary"));
    },
    exit: v.ok ? 0 : 1,
  };
});


const migrate = command("migrate", "migrate <source> <target> [--plan <file>] [--accept-unpinned-source] [--reuse-existing-key] [--owner-key-ref <file> | --signer ssh-agent|command --public-key <key> [signer options] | --signer vault-transit --vault-addr <url> --vault-key <name> [vault options]] [--no-next-key | --next-public-key <key> | --next-key-ref <file>] | migrate --status [<plan>]", "transcribe a Continuity 0.2 or format-1 history into a signed format-2 history (SPEC §16.2: plan, target, pin, snapshot, then the .migrated fence beside the source), under a new owner key file or a key a signer holds; a re-run resumes the same plan; --status reports the phase from the files", ["source", "target"], [
  o("status", "boolean", "report where a migration stands: with <plan>, its phase (PLANNED, WRITTEN, PINNED, FENCED), whether its outputs verify and the next step; without one, whether the --history file is native format 2, a migration target, a fenced source or an older file that still needs migrating"),
  o("plan", "string", "the plan file (default <target>.migration-plan.json)", { value: "<file>" }),
  o("accept-unpinned-source", "boolean", "migrate a source without a matching pinned head; required for Continuity-written histories, which have no pin (check the source first: migration signs it under the new owner key)"),
  o("reuse-existing-key", "boolean", "adopt an owner key file already at <target>.owner-key.json (refused with KEY_EXISTS by default; with a key reference, only a file naming the same key), and a next-key file already at <target>.owner-next-key.json as the committed next key"),
  o("next-key", "boolean", "commit the target's genesis to a next owner key (default): the key is written to <target>.owner-next-key.json, to be moved off this host; --no-next-key migrates without a commitment (add one later with owner commit-next-key)"),
  o("next-public-key", "string", "commit to this next key (ssh-ed25519 AAAA… or 0x + 64 hex) whose private half never touches this host; nothing is written for it", { value: "<key>" }),
  o("next-key-ref", "string", "commit to the next key this key reference names (its signer must prove possession first); the reference is copied to <target>.owner-next-key.json (no secret)", { value: "<file>" }),
  o("session-time-horizon", "number", "set the target genesis's session time horizon in ms (A-179); sessions that survive the prefix cannot write until the first time-advancing owner event after it", { value: "<ms>" }),
  o("owner-key-ref", "string", "the target's owner key is held by the signer this key reference names (irontrellis signer ref writes one); it is copied to <target>.owner-key.json (no secret) and no key material is generated", { value: "<file>" }),
  ...SIGNER_OPTIONS,
  id("key-id", "string", "with --signer: the owner key's id (default owner:1)", { value: "<id>" }),
  o("reason", "string", "with --accept-unpinned-source, --reuse-existing-key or --no-next-key: your override comment, one line, up to 200 characters (required when not on a terminal; a re-run of a planned migration uses the plan's)", { value: "<text>" }),
  o("disposition-log", "string", "with an override: the disposition log to write (default <target>.dispositions.jsonl)", { value: "<file>" }),
], async (p, g) => {
  if (flag(p, "status")) return migrateStatus(p, g);
  const [source, target] = positionals(p, ["source", "target"], false);
  refuseOwnerWriteHeap(resolve(source!), g.command); // the source is read whole before the target is written
  if (p.options.has("owner-key-ref") && p.options.has("signer")) throw new UsageError("give the owner key once: --owner-key-ref <file> or --signer <kind> --public-key <key>");
  if (p.options.has("key-id") && !p.options.has("signer")) throw new UsageError("--key-id goes with --signer (a reference file carries its own key id)");
  const ownerKeyReference = str(p, "owner-key-ref") !== undefined ? readReferenceFile(str(p, "owner-key-ref")!, "owner-key-ref") : await inlineReference(p, str(p, "key-id") ?? "owner:1");
  const nextPublicKey = publicKeyFlag(p, "next-public-key");
  const nextKeyReference = str(p, "next-key-ref") === undefined ? undefined : readReferenceFile(str(p, "next-key-ref")!, "next-key-ref");
  if (nextPublicKey !== undefined && nextKeyReference !== undefined) throw new UsageError("give the next key once: --next-public-key or --next-key-ref");
  if ((nextPublicKey !== undefined || nextKeyReference !== undefined) && p.options.get("next-key") === false) throw new UsageError("--no-next-key excludes --next-public-key and --next-key-ref");
  // 4ge: the migration's overrides. A first run shows their notices, takes one comment and writes the intents beside the
  // target; their dispositions go into the migration plan (drawn once) and the target, after the transcribed events. A
  // re-run of a planned migration takes them from the plan: no new notice, comment or intent; and an override the plan
  // was not made with is refused (PLAN_MISMATCH), never applied unannounced.
  const uses = [
    ...(flag(p, "accept-unpinned-source") ? [{ path: "migrate --accept-unpinned-source", readOnly: false }] : []),
    ...(flag(p, "reuse-existing-key") ? [{ path: "migrate --reuse-existing-key", readOnly: false }] : []),
    ...(p.options.get("next-key") === false ? [{ path: "migrate --no-next-key", readOnly: false }] : []),
  ];
  const planFile = str(p, "plan") === undefined ? migrationPlanPathFor(canonicalPath(resolve(target!))) : resolve(str(p, "plan")!);
  // MR-481 item 6: a plan that cannot be examined is not "no plan" (a first run, whose notices, comment and intents would be
  // written beside the target before core refuses the same plan): it refuses, named, before anything is written.
  const rerun = presentOrRefuse(planFile);
  const run = (dispositions: readonly SameAppendDisposition[] | undefined, dispositionLog?: string) => migrateHistory({
    ...(dispositions === undefined ? {} : { dispositions }), ...(dispositionLog === undefined ? {} : { dispositionLog }),
    source: resolve(source!), target: resolve(target!), now: () => Date.now(), ...(str(p, "plan") === undefined ? {} : { plan: resolve(str(p, "plan")!) }),
    ...(flag(p, "accept-unpinned-source") ? { acceptUnpinnedSource: true } : {}), ...(flag(p, "reuse-existing-key") ? { reuseExistingKey: true } : {}),
    ...(ownerKeyReference === undefined ? {} : { ownerKeyReference }),
    ...(p.options.get("next-key") === false ? { nextKey: false } : {}), ...(nextPublicKey === undefined ? {} : { nextPublicKey }),
    ...(nextKeyReference === undefined ? {} : { nextKeyReference }),
    ...(num(p, "session-time-horizon") === undefined ? {} : { sessionTimeHorizonMs: num(p, "session-time-horizon")! }),
  });
  let result: Awaited<ReturnType<typeof run>>;
  if (uses.length === 0 || rerun) {
    // 4ge (Astra's G3 R2): the plan binds its overrides; core refuses a re-run whose overrides differ (PLAN_MISMATCH).
    if (rerun && uses.length > 0) writeStderr(`Re-run of the planned migration ${planFile}: its overrides must be the plan's, and their dispositions are the plan's (no new comment is taken).\n`);
    // 4ge R8 (Astra's G3 R7 point 1): the log this run would use, so core checks the plan's dispositions against it (the
    // newest intent per override naming this target), never trusting the plan's own list.
    const resumeLog = rerun && uses.length > 0 ? overrideLogPath({ historyPath: resolve(target!), history: { path: resolve(target!) }, ...(str(p, "disposition-log") === undefined ? {} : { explicitLog: str(p, "disposition-log")! }) }, "read") : undefined;
    result = await run(undefined, resumeLog);
    // 4ge R11: the re-run completes the target's PENDING record (if its first attempt left one).
    if (resumeLog !== undefined) {
      const problem = completePendingBinding(resolve(target!), resumeLog);
      if (problem !== undefined) throw new CliError(problem.code, problem.message, { log: resumeLog });
    }
  } else {
    // MR-481 item 6: a target that cannot be examined refuses, named, before any intent is written (never read as absent).
    const targetExisted = presentOrRefuse(resolve(target!));
    const over = await withOverrides(newHistoryOverrideContext(p, resolve(target!), uses, new Set(["plan", "session-time-horizon", "key-id"])),
      (o) => run(o.sameAppendAll(), o.logPath).catch((error: unknown) => {
        // 4ge (Astra's G3 R2): the target can be written before a later step fails (its pin's attestation): not "not-applied".
        // MR-481 item 6: after the failure, a target that cannot be examined may have been written: its effect is marked
        // (the intent stays open for reconcile), never read as absent (which would record the override as not applied).
        const after = targetExisted ? "absent" : examine(resolve(target!));
        if (after === "present") o.markEffect(`the target history ${resolve(target!)} was written`);
        else if (after !== "absent") o.markEffect(`the target history ${resolve(target!)} may have been written (it cannot be examined: ${after.unexaminable})`);
        throw error;
      }), (r) => ({ head: r.targetHead, historyId: r.historyId }));
    for (const warning of over.warnings) writeStderr(`${warning}\n`);
    result = over.result;
  }
  const keyFile = ownerKeyPathFor(resolve(target!));
  // What holds the key is read from the file on disk, never inferred from the flags.
  const onDisk = loadOwnerKeyFile(keyFile);
  const holder = onDisk.custody?.holder === "reference" ? "reference" : "file";
  const signerLine = holder === "reference" ? successCustodyLine(ownerKeyReference, onDisk) : null;
  return {
    json: {
      migrated: resolve(source!), ...result, ownerKeyFile: keyFile, ownerKeyHolder: holder, ownerKeySigner: signerLine,
      nextKeyCommitted: result.nextKeyDigests !== undefined, nextKeyDigests: result.nextKeyDigests ?? null, nextKeyFile: result.nextKeyFile ?? null,
    },
    render: (s, out) => {
      out.add(`MIGRATED  ${resolve(source!)} → ${resolve(target!)}`);
      out.add(`  ${s.paint("events    ", "secondary")}  ${result.eventCount} (source head position ${result.sourceHead.position})`);
      out.add(`  ${s.paint("target    ", "secondary")}  ${headLine(result.targetHead)} · state root ${result.stateRoot} · ${result.phase} (source fenced: ${resolve(source!)}.migrated; plan ${result.plan})`);
      out.add(`  ${s.paint("historyId ", "secondary")}  ${result.historyId} (set it as "historyId" in hook and gateway configs; point them at the target: the fenced source is refused, A-41)`);
      out.add(holder === "reference"
        ? `  ${s.paint("owner key ", "secondary")}  ${result.ownerKeyId} held by ${signerLine!} · ${keyFile} is a reference (no secret; mode 0600)`
        : `  ${s.paint("owner key ", "secondary")}  ${keyFile} (${result.ownerKeyId})`);
      if (result.nextKeyFile !== undefined && nextKeyReference !== undefined) out.add(`  ${s.paint("next key  ", "secondary")}  committed · held by ${custodyLine(loadNextOwnerKeyFile(result.nextKeyFile))} · ${result.nextKeyFile} is a reference`);
      else if (result.nextKeyFile !== undefined) out.add(`  ${s.paint("next key  ", "secondary")}  ${result.nextKeyFile} (mode 0600 — the only key that can rotate the owner key; move it off this host)`);
      else if (result.nextKeyDigests !== undefined) out.add(`  ${s.paint("next key  ", "secondary")}  committed${nextPublicKey === undefined ? "" : " · public key only (its private half is not on this host)"}`);
      else out.add(`  ${s.paint("next key  ", "secondary")}  none (irontrellis owner commit-next-key adds one)`);
      // A-179.4: with a horizon, sessions surviving the prefix wait for the first post-migration time-advancing owner event.
      if (num(p, "session-time-horizon") !== undefined) out.add(`  ${s.paint("horizon   ", "secondary")}  ${num(p, "session-time-horizon")} ms: sessions that survive the prefix cannot write until the first time-advancing owner event after the migration`);
      out.add(s.paint("The source file is untouched and remains the archive; the target genesis names its final head.", "secondary"));
    },
  };
});

/** What to do next in each phase (SPEC §16.2): a re-run of the same plan resumes it. */
const NEXT_STEP: Readonly<Record<string, string>> = {
  PLANNED: "run the same irontrellis migrate command again: it writes the target from the plan",
  WRITTEN: "run the same irontrellis migrate command again: it pins and fences",
  PINNED: "run the same irontrellis migrate command again: it writes the fence beside the source",
  FENCED: "done: point hooks, gateways and the CLI at the target; the source stays a read-only archive",
};
/** `migrate --status [<plan>]`: the plan's phase from the actual files, or, without a plan, what the --history file is. */
async function migrateStatus(p: Parsed, g: Global): Promise<Outcome> {
  if (p.positionals.length > 1) throw new UsageError(`unexpected argument "${p.positionals[1]}"`);
  const plan = p.positionals[0];
  if (plan === undefined) {
    const path = historyPath(g);
    if (!existsSync(path)) throw withFields(new CliError("HISTORY_NOT_FOUND", "no history at the path given"), { history: path });
    const store = openHistoryStore(path, { inspect: true, witness: false });
    let view: Record<string, unknown>;
    try {
      const state = store.state(), marker = readMigratedMarker(path), from = state.genesis.migratedFrom;
      const kind = marker !== undefined ? "FENCED_SOURCE" : from !== undefined ? "MIGRATION_TARGET" : state.format === TRELLIS2_FORMAT ? "NATIVE_FORMAT_2" : "NEEDS_MIGRATION";
      view = {
        history: path, format: state.format, kind, head: state.head,
        ...(marker === undefined ? {} : { target: markerTargetPath(path, marker.target), targetHead: marker.targetHead, migratedAt: marker.migratedAt }),
        ...(from === undefined ? {} : { migratedFrom: { format: from.format, position: from.position, historyHash: from.historyHash } }),
        next: kind === "NEEDS_MIGRATION" ? `irontrellis migrate ${path} <target.jsonl>${state.format === LEGACY_FORMAT ? " --accept-unpinned-source" : ""}` : kind === "FENCED_SOURCE" ? `use the target ${markerTargetPath(path, marker!.target)}` : "nothing to migrate",
      };
    } finally { store.close(); }
    return {
      json: view,
      render: (s, out) => {
        const targetFormat = view.format === TRELLIS_FORMAT ? "format-1" : view.format === TRELLIS2_FORMAT ? "format-2" : String(view.format);
        const words: Readonly<Record<string, string>> = {
          NATIVE_FORMAT_2: "a format-2 history created in format 2: there is nothing to migrate",
          MIGRATION_TARGET: `a ${targetFormat} history migrated from ${String((view.migratedFrom as Record<string, unknown> | undefined)?.format)} (the source's head was position ${String((view.migratedFrom as Record<string, unknown> | undefined)?.position)})`,
          FENCED_SOURCE: `a migrated source, kept read only; its target is ${String(view.target)}`,
          NEEDS_MIGRATION: `a ${String(view.format)} history this release reads but does not write`,
        };
        out.add(`${String(view.kind)}  ${path}`);
        out.add(`  ${s.paint("is        ", "secondary")}  ${words[view.kind as string]}`);
        out.add(`  ${s.paint("next      ", "secondary")}  ${String(view.next)}`);
      },
    };
  }
  const status = migrationStatus(resolve(plan));
  let target: Record<string, unknown> | undefined;
  if (status.outputs.target) {
    try {
      const store = openHistoryStore(status.target, { inspect: true, witness: false });
      try { const st = store.state(), root = st.stateRoots.at(-1); target = { head: st.head, historyId: st.eventHistoryHashes[0], ...(root === undefined ? {} : { stateRoot: root, recordCount: st.stateRecords.size }) }; } finally { store.close(); }
    } catch (error) { target = { error: codeOf(error).code }; }
  }
  const next = status.verified ? NEXT_STEP[status.phase] : "fix the problems below (or remove the outputs it names), then run the same irontrellis migrate command again";
  return {
    json: { ...status, ...(target === undefined ? {} : { targetState: target }), next },
    render: (s, out) => {
      out.add(`${status.phase.padEnd(9)} ${status.source} → ${status.target}`);
      out.add(`  ${s.paint("verified  ", "secondary")}  ${status.verified ? "yes" : "no"}`);
      out.add(`  ${s.paint("source    ", "secondary")}  ${headLine(status.sourceHead)}`);
      out.add(`  ${s.paint("outputs   ", "secondary")}  target ${status.outputs.target ? "yes" : "no"} · pin ${status.outputs.pin ? "yes" : "no"} · snapshot ${status.outputs.snapshot ? "yes" : "no"} · fence ${status.outputs.fence ? "yes" : "no"}`);
      if (target?.head !== undefined) out.add(`  ${s.paint("target    ", "secondary")}  ${headLine(target.head as HistoryHead)}${target.stateRoot === undefined ? "" : ` · state root ${String(target.stateRoot)}`}`);
      if (target?.historyId !== undefined) out.add(`  ${s.paint("historyId ", "secondary")}  ${String(target.historyId)}`);
      for (const problem of status.problems) out.add(`  ${s.paint("problem   ", "secondary")}  ${problem}`);
      out.add(`  ${s.paint("next      ", "secondary")}  ${next}`);
    },
  };
}

// ---------------------------------------------------------------- agents, roles, sessions, succession

const agentCreate = command("agent create", "agent create <id>", "register an agent under the owner and controller", ["id"], [], async (p, g) => {
  const [id] = positionals(p, ["id"]);
  checkNewId(id!);
  return written(`agent ${id}`, await write(g, (w) => w.owner.createAgent({ id: id! })));
});
const agentTerminate = command("agent terminate", "agent terminate <id> --succession <rule> --role <role> --tenure <tenure>", "terminate an agent under a succession rule", ["id"], [
  id("succession", "string", "the succession rule", { value: "<rule>", required: true }),
  id("role", "string", "the role the rule covers", { value: "<role>", required: true }),
  id("tenure", "string", "the agent's current tenure of that role", { value: "<tenure>", required: true }),
], async (p, g) => {
  const [id] = positionals(p, ["id"]);
  return written(`termination of ${id}`, await write(g, (w) => w.owner.terminate({ agent: id!, succession: need(p, "succession"), role: need(p, "role"), tenure: need(p, "tenure") })));
});
// Roles are exclusive (one current tenure): both history formats require it, so there is no shared-role option.
const roleCreate = command("role create", "role create <id>", "create an exclusive role (one current tenure at a time)", ["id"], [], async (p, g) => {
  const [id] = positionals(p, ["id"]);
  checkNewId(id!);
  return written(`role ${id}`, await write(g, (w) => w.owner.createRole({ id: id! })));
});
const appoint = command("appoint", "appoint <agent> --role <role> --tenure <id> --number <n> [--succession <rule>]", "open a role tenure for an agent", ["agent"], [
  id("role", "string", "the role", { value: "<role>", required: true }),
  id("tenure", "string", "identifier of the new tenure", { value: "<id>", required: true }),
  o("number", "number", "tenure number (1 for the first holder)", { value: "<n>", required: true }),
  id("succession", "string", "succession rule that governs this tenure", { value: "<rule>" }),
], async (p, g) => {
  const [agent] = positionals(p, ["agent"]);
  checkNewId(need(p, "tenure"));
  return written(`appointment of ${agent}`, await write(g, (w) => w.owner.appoint({
    agent: agent!, role: need(p, "role"), tenure: need(p, "tenure"), number: num(p, "number")!, ...(str(p, "succession") === undefined ? {} : { succession: str(p, "succession")! }),
  })));
});
const unappoint = command("unappoint", "unappoint <agent> --role <role> --tenure <id>", "close an agent's role tenure", ["agent"], [
  id("role", "string", "the role", { value: "<role>", required: true }),
  id("tenure", "string", "the tenure to close", { value: "<id>", required: true }),
], async (p, g) => {
  const [agent] = positionals(p, ["agent"]);
  return written(`unappointment of ${agent}`, await write(g, (w) => w.owner.unappoint({ agent: agent!, role: need(p, "role"), tenure: need(p, "tenure") })));
});
const successionDeclare = command("succession declare", "succession declare <id> --from <agent> --to <agent> --role <role>", "declare who succeeds whom in a role", ["id"], [
  id("from", "string", "the predecessor", { value: "<agent>", required: true }),
  id("to", "string", "the successor", { value: "<agent>", required: true }),
  id("role", "string", "the role", { value: "<role>", required: true }),
], async (p, g) => {
  const [id] = positionals(p, ["id"]);
  return written(`succession rule ${id}`, await write(g, (w) => w.owner.declareSuccession({ id: id!, from: need(p, "from"), to: need(p, "to"), role: need(p, "role") })));
});
const succeed = command("succeed", "succeed <id> --rule <rule> --from <agent> --from-tenure <t> --to <agent> --to-tenure <t> --role <role> --number <n>", "hand a role over: terminate the predecessor and transfer the tenure", ["id"], [
  id("rule", "string", "the declared succession rule", { value: "<rule>", required: true }),
  id("from", "string", "the predecessor", { value: "<agent>", required: true }),
  id("from-tenure", "string", "the predecessor's tenure", { value: "<tenure>", required: true }),
  id("to", "string", "the successor", { value: "<agent>", required: true }),
  id("to-tenure", "string", "the successor's new tenure", { value: "<tenure>", required: true }),
  id("role", "string", "the role", { value: "<role>", required: true }),
  o("number", "number", "the new tenure number", { value: "<n>", required: true }),
], async (p, g) => {
  const [id] = positionals(p, ["id"]);
  checkNewId(need(p, "to-tenure"));
  const result = await write(g, (w) => w.owner.succeed({
    id: id!, rule: need(p, "rule"), fromAgent: need(p, "from"), fromTenure: need(p, "from-tenure"), toAgent: need(p, "to"), toTenure: need(p, "to-tenure"), role: need(p, "role"), number: num(p, "number")!,
  }));
  return {
    json: { recorded: `handover ${id}`, ...result },
    render: (s, out) => {
      out.add(`${result.status}  handover ${id}: ${need(p, "from")} → ${need(p, "to")} as ${need(p, "role")}`);
      out.add(`  ${s.paint("events", "secondary")}  ${result.eventIds.join(", ")}`);
      out.add(`  ${s.paint("head  ", "secondary")}  ${headLine(result.head)}`);
      // A-174.2: the seal needs M_eff(STATE_CHECKPOINT) signers; this handle alone could not sign it.
      if (result.checkpoint !== undefined) out.add(`  ${s.paint("seal  ", "secondary")}  not written (${result.checkpoint.code} ${result.checkpoint.reason}): the policy needs more owner signatures for a checkpoint; write it with the two-phase API (prepareControlEvent, submitControlEvent)`);
      out.add(s.paint("The successor holds the role, not the predecessor's grants; duties follow when the successor's session assigns them.", "secondary"));
    },
  };
});
const sessionAdmit = command("session admit", "session admit <id> --agent <a> --epoch <n> --key <keyId> --expires <t> (--credential <0x…> | --address <0x…> | --new-key <file>)", "admit a runtime session for an agent", ["id"], [
  id("agent", "string", "the agent the session acts for", { value: "<agent>", required: true }),
  o("epoch", "number", "the agent's current control epoch", { value: "<n>", required: true }),
  id("key", "string", "credential key id (unique per history)", { value: "<keyId>", required: true }),
  o("expires", "string", "session expiry", { value: TIME, required: true }),
  o("credential", "string", "ed25519 public key (0x + 64 hex) or eip191 address", { value: "<0x…>" }),
  o("address", "string", "legacy credential: an Ethereum address", { value: "<0x…>" }),
  o("new-key", "string", "generate a key pair, write it here (mode 0600) and admit its public key", { value: "<file>" }),
  o("scheme", "string", "credential scheme for --new-key: ed25519 (default in format 1) or eip191-personal-sign-keccak256", { value: "<scheme>" }),
], async (p, g) => {
  const [id] = positionals(p, ["id"]);
  refuseOwnerWriteHeapFor(g); // this read comes before the writer's open
  const reader = await openReader(g);
  const given = ["credential", "address", "new-key"].filter((name) => str(p, name) !== undefined);
  if (given.length !== 1) throw new UsageError("give exactly one of --credential, --address or --new-key");
  let credential: { credential: string } | { address: string };
  let keyFile: string | undefined;
  if (str(p, "new-key") !== undefined) {
    const scheme = str(p, "scheme") ?? (reader.state.format === LEGACY_FORMAT ? "eip191-personal-sign-keccak256" : "ed25519");
    if (scheme !== "ed25519" && scheme !== "eip191-personal-sign-keccak256") throw new UsageError(`--scheme: unknown scheme "${scheme}"`);
    const pair = generateKeyPair(scheme, need(p, "key"));
    keyFile = resolve(str(p, "new-key")!);
    let fd: number;
    try {
      // MR-483 item 4: the session's private key goes into the file at --new-key, never through a link there (Windows
      // CREATE_NEW follows one to a missing target).
      fd = openNewFileAtName(keyFile);
    } catch (error) {
      if ((error as { code?: unknown }).code === "EEXIST") throw withFields(new CliError("FILE_EXISTS", "--new-key: the file already exists; a session key file is never overwritten"), { keyFile });
      // A missing directory, no permission, a name too long…: nothing was written or admitted.
      const stray = strayOf(error); // MR-483: the empty file Windows may have made at a link's target is named, never removed
      throw withFields(new CliError("FILE_UNWRITABLE", `--new-key: the file cannot be created (${String((error as { code?: unknown }).code ?? "error")}); nothing was admitted${strayNote(stray)}`), { keyFile, ...(stray === undefined ? {} : { strayTarget: stray }) });
    }
    try { writeAllSync(fd, `${JSON.stringify({ version: "irontrellis-session-key/1", keyId: pair.keyId, scheme: pair.scheme, credential: pair.credential, privateKey: pair.privateKey }, null, 2)}\n`); } finally { closeSync(fd); }
    credential = { credential: pair.credential };
  } else if (str(p, "credential") !== undefined) credential = { credential: str(p, "credential")! };
  else credential = { address: str(p, "address")! };
  const result = await write(g, (w) => w.owner.admitRuntime({ session: id!, agent: need(p, "agent"), epoch: num(p, "epoch")!, key: need(p, "key"), expiresAt: parseTime(need(p, "expires"), "expires"), ...credential }));
  const base = written(`session ${id}`, result);
  return { ...base, json: { ...(base.json as object), ...(keyFile === undefined ? {} : { keyFile }) }, render: (s, out) => { base.render(s, out); if (keyFile !== undefined) out.add(`  ${s.paint("key file", "secondary")}  ${keyFile} (private; the history holds only the public credential)`); } };
});
const epochAdvance = command("epoch advance", "epoch advance <agent> --from <n> --to <n>", "advance an agent's control epoch (fences its current sessions)", ["agent"], [
  o("from", "number", "the current epoch", { value: "<n>", required: true }),
  o("to", "number", "the next epoch (from + 1)", { value: "<n>", required: true }),
], async (p, g) => {
  const [agent] = positionals(p, ["agent"]);
  return written(`epoch ${num(p, "to")} for ${agent}`, await write(g, (w) => w.owner.advanceEpoch({ agent: agent!, from: num(p, "from")!, to: num(p, "to")! })));
});

// ---------------------------------------------------------------- authority

const grant = command("grant", "grant <id> --to <agent> --actions <a,b> --resources <r1,r2> --expires <t> [constraints]", "grant a permission from the owner (or --from a grantor with --parent)", ["id"], [
  ...GRANT_OPTIONS,
  id("parent", "string", "parent authority of a delegation", { value: "<id>" }),
  id("from", "string", "grantor (default the owner)", { value: "<agent>" }),
], async (p, g) => {
  const [id] = positionals(p, ["id"]);
  checkNewId(id!);
  return written(`grant ${id}`, await write(g, (w) => w.owner.grant(grantInput(p, id!))));
});
const delegate = command("delegate", "delegate <id> --parent <grant> --from <agent> --to <agent> --actions <a,b> --resources <r1,r2> --expires <t> [constraints]", "delegate under an existing grant (attenuation is enforced on replay)", ["id"], [
  ...GRANT_OPTIONS,
  id("parent", "string", "the grant being delegated", { value: "<id>", required: true }),
  id("from", "string", "the delegating agent (holder of --parent)", { value: "<agent>", required: true }),
], async (p, g) => {
  const [id] = positionals(p, ["id"]);
  checkNewId(id!);
  const input = grantInput(p, id!);
  return written(`delegation ${id}`, await write(g, (w) => w.owner.delegate({ ...input, parent: need(p, "parent"), from: need(p, "from") })));
});
const prohibit = command("prohibit", "prohibit <id> --actions <a,b> --resources <r1,r2> (--root <grant> | --global) [--subject <agent>] [--expires <t>]", "record a prohibition on a root grant or globally", ["id"], [
  id("actions", "list", "prohibited actions", { value: "<a,b>", required: true }),
  id("resources", "list", "prohibited resources", { value: "<r1,r2>", required: true }),
  id("subject", "string", "limit the prohibition to one agent", { value: "<agent>" }),
  id("root", "string", "the root grant the prohibition applies under", { value: "<id>" }),
  id("anchor", "string", "the issuing agent's own permission on that root (with --from)", { value: "<id>" }),
  id("from", "string", "issuing agent (default the owner)", { value: "<agent>" }),
  o("global", "boolean", "issue from the genesis policy source instead of a root"),
  o("expires", "string", "expiry time", { value: TIME }),
  o("not-before", "string", "validity start", { value: TIME }),
  o("max-amount", "string", "amount threshold", { value: "<integer>" }),
], async (p, g) => {
  const [id] = positionals(p, ["id"]);
  checkNewId(id!);
  return written(`prohibition ${id}`, await write(g, (w) => w.owner.prohibit({
    id: id!, actions: list(p, "actions")!, resources: list(p, "resources")!,
    ...(str(p, "subject") === undefined ? {} : { subject: str(p, "subject")! }),
    ...(str(p, "root") === undefined ? {} : { root: str(p, "root")! }),
    ...(str(p, "anchor") === undefined ? {} : { anchor: str(p, "anchor")! }),
    ...(str(p, "from") === undefined ? {} : { from: str(p, "from")! }),
    ...(flag(p, "global") ? { global: true } : {}),
    ...optionalTime(str(p, "expires"), "expiresAt"), ...optionalTime(str(p, "not-before"), "notBefore"),
    ...(str(p, "max-amount") === undefined ? {} : { maxAmount: parseAmount(str(p, "max-amount")!, "max-amount") }),
  })));
});
const revoke = command("revoke", "revoke <id>", "revoke a grant, delegation or prohibition (always admitted)", ["id"], [], async (p, g) => {
  const [id] = positionals(p, ["id"]);
  return written(`revocation of ${id}`, await write(g, (w) => w.owner.revoke(id!)));
});

// ---------------------------------------------------------------- questions

/**
 * 4ge (Coordinator rulings, 5 Nov; refined after Astra's G3 R2): like any history, a migrated one answers from its last
 * event's time onward. When the migration recorded a disposition (an override), that record's time is the migration
 * time. A question about a time before the RECORDED migration time is INDETERMINATE (CAUSAL_TIME_INVALID), and this
 * says why in plain words and names the source history, which still answers about earlier times. A question between
 * the migration and later writes is INDETERMINATE for the ordinary reason and gets no note (the source would be wrong).
 * A migration without overrides records nothing and keeps the source's head time, so it needs no note.
 */
const migrationNote = (state: ReplayState, result: { decision?: unknown; code?: unknown }, at: number): string | undefined => {
  const from = state.genesis.migratedFrom as { position?: number; historyHash?: string } | undefined;
  if (from === undefined || result.decision !== "INDETERMINATE" || result.code !== "CAUSAL_TIME_INVALID") return undefined;
  const record = state.events.find((e) => e.type === "OVERRIDE_DISPOSITION_RECORDED" && (e.data as { recordedFrom?: unknown }).recordedFrom === "SAME_APPEND" &&
    typeof (e.data as { path?: unknown }).path === "string" && ((e.data as { path: string }).path).startsWith("migrate "));
  if (record === undefined || at >= record.timestamp) return undefined;
  return `this history was migrated at ${new Date(record.timestamp).toISOString()}; it answers from then on. Ask the source history (its head ${from.historyHash} at position ${from.position}) about earlier times`;
};

const authorize = command("authorize", "authorize --actor <agent> --action <name> --resource <id> [--amount <n>] [--counterparty <id>] [--metric <name>] [--record-refusal --session <id> --session-key <file>]", "decide an action (exit 0 ALLOW, 2 DENY, 3 INDETERMINATE); with --record-refusal a DENY or INDETERMINATE answer is recorded in the history", [], [
  ...ACTION_OPTIONS, o("metric", "string", "the request metric budgets are matched against (default amount; format 2)", { value: "<name>" }), ...REFUSAL_OPTIONS, ...READ_RELAXATION_OPTIONS,
], async (p, g) => {
  // The read-only options never write: not with --record-refusal, which records the answer in the history.
  if (flag(p, "record-refusal") && (flag(p, "allow-unpinned") || flag(p, "no-witness"))) throw new UsageError("--allow-unpinned and --no-witness only read: they cannot be used with --record-refusal");
  positionals(p, []);
  const record = flag(p, "record-refusal");
  if (!record && (p.options.has("session") || p.options.has("session-key"))) throw new UsageError("--session and --session-key go with --record-refusal");
  if (record && g.at !== undefined) throw new UsageError("--record-refusal decides at the writer's own time; do not pass --at");
  if (record) refuseOwnerWriteHeapFor(g); // --record-refusal appends a session-signed refusal; a plain decision reads only
  const a = action(p), r = await openReader(g, readRelaxationOf(p)), at = evaluationTime(g), metric = str(p, "metric");
  if (metric !== undefined && r.state.format !== TRELLIS2_FORMAT) throw new UsageError("--metric needs a format-2 history");
  const decision = observe(r, g).authorize(metric === undefined ? a : { ...a, metric } as Action);
  // SPEC §10.1.1: the writer re-derives the decision at its own time and head before it signs; an ALLOW there is REFUSAL_NOT_REPRODUCED.
  const refusal = record && decision.decision !== "ALLOW"
    ? await recordRefusal(g, p, { actorId: a.actor, action: a.action, resource: a.resource, claimedAt: Date.now(), ...(a.amount === undefined ? {} : { amount: a.amount.toString() }),
      ...(a.counterparty === undefined ? {} : { counterpartyId: a.counterparty }), ...(a.termsCommitment === undefined ? {} : { termsCommitment: a.termsCommitment }), ...(metric === undefined ? {} : { metric }) })
    : undefined;
  const note = migrationNote(r.state, { decision: decision.decision, code: (decision.evidence as { code?: unknown }).code }, at);
  return {
    json: { request: a, ...decision, ...(refusal === undefined ? {} : { refusal }), ...(note === undefined ? {} : { migrationNote: note }) },
    render: (s, out) => { renderAuthorize(s, out, a, decision.evidence, decision.head, at, refusal); if (note !== undefined) out.add(s.strong(`  ${note}`)); },
    exit: decision.decision === "ALLOW" ? 0 : decision.decision === "DENY" ? 2 : 3,
  };
});
const why = command("why", "why (--actor <agent> --action <name> --resource <id> [--position <n>] | --intent <id>)", "WHY: the recorded grants behind a decision", [], [...ACTION_OPTIONS, POSITION, INTENT, ...READ_RELAXATION_OPTIONS], async (p, g) => {
  positionals(p, []);
  const r = await openReader(g, readRelaxationOf(p));
  const q = queryAt(r, g, num(p, "position"), str(p, "intent"));
  const a = requestOf(p, q);
  const result = q.why(a);
  // An early causal-time failure has no nested authorization: the envelope itself is INDETERMINATE with its code.
  const envelope = result as { answer?: { authorization?: { decision?: unknown; code?: unknown } }; epistemicStatus?: unknown; code?: unknown };
  const asked = envelope.answer?.authorization ?? (envelope.epistemicStatus === "INDETERMINATE" ? { decision: "INDETERMINATE", code: envelope.code } : {});
  const note = migrationNote(r.state, asked, q.at);
  return { json: { request: a, ...result, ...(note === undefined ? {} : { migrationNote: note }) },
    render: (s, out) => { renderWhy(s, out, a, result, q.at); if (note !== undefined) out.add(s.strong(`  ${note}`)); } };
});
const responsible = command("responsible", "responsible (--actor <agent> --action <name> --resource <id> [--position <n>] | --intent <id>)", "RESPONSIBLE: who is attributed for an action, then and now", [], [...ACTION_OPTIONS, POSITION, INTENT], async (p, g) => {
  positionals(p, []);
  const r = await openReader(g);
  const q = queryAt(r, g, num(p, "position"), str(p, "intent"));
  const a = requestOf(p, q);
  const result = q.responsible(a);
  return { json: { request: a, ...result }, render: (s, out) => renderResponsible(s, out, a, result, q.at) };
});
const survives = command("survives", "survives <agent>", "SURVIVES: what outlives an agent (tenures, duties, intents)", ["agent"], [...READ_RELAXATION_OPTIONS], async (p, g) => {
  const [agent] = positionals(p, ["agent"]);
  const r = await openReader(g, readRelaxationOf(p)), at = evaluationTime(g);
  const result = observe(r, g).survives(agent!);
  return { json: { agent, ...result }, render: (s, out) => renderSurvives(s, out, agent!, result, at) };
});
const handover = command("handover", "handover <agent>", "the offboarding report: open duties, grants that do not follow, sessions", ["agent"], [...READ_RELAXATION_OPTIONS], async (p, g) => {
  const [agent] = positionals(p, ["agent"]);
  const r = await openReader(g, readRelaxationOf(p));
  const report = handoverReport(r.state, agent!, evaluationTime(g));
  return { json: report, render: (s, out) => renderHandover(s, out, report) };
});
const capacityCommand = command("capacity", "capacity", "the point-in-time capacity report", [], [], async (p, g) => {
  positionals(p, []);
  const report = capacity(await openReader(g));
  return { json: report, render: (s, out) => renderCapacity(s, out, report) };
});

// ---------------------------------------------------------------- owner keys

/** Format 2 (A-91, A-96.4): the owner approval policy a rotation sets. Without either flag a key rotation keeps only the default. */
const policyOptions = [
  o("owner-policy", "string", "format 2: the owner approval policy the new owner keys get, as a JSON file ({\"threshold\": 2, …}, docs/HISTORY-FORMAT.md §15); restate the policy in force to keep it", { value: "<file>" }),
  o("reset-policy", "boolean", "format 2: return the owner approval policy to the default (any one owner key signs); a rotation under a policy is refused without --owner-policy or this flag"),
];
function policyFlags(p: Parsed): { ownerPolicy?: OwnerPolicy; resetPolicy?: true } {
  const file = str(p, "owner-policy");
  if (file !== undefined && flag(p, "reset-policy")) throw new UsageError("give the owner approval policy once: --owner-policy <file> or --reset-policy");
  if (flag(p, "reset-policy")) return { resetPolicy: true };
  if (file === undefined) return {};
  let value: unknown;
  try { value = JSON.parse(readInputFileSync(resolveInputPath(file)).toString("utf8")); /* named by the operator: may be a pipe */ } catch (error) { if ((error as { code?: unknown } | null)?.code === "INPUT_TOO_LARGE") throw error; throw withFields(new UsageError(`--owner-policy: cannot read a JSON policy from the file (${String((error as { code?: unknown } | null)?.code ?? "not JSON")})`), { file }); }
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw withFields(new UsageError('--owner-policy: the file must hold a JSON object such as {"threshold": 2}'), { file });
  return { ownerPolicy: value as OwnerPolicy };
}

/** A-151: the current policy's checkpoint dependency, listed after owner writes without changing their validity. */
const currentCheckpointPolicies = (st: ReturnType<typeof ownerKeyStatusOf>) => checkpointPolicyListings([
  { fromPosition: st.fromPosition, keys: st.ownerKeys, ...(st.ownerPolicy === null ? {} : { policy: st.ownerPolicy }) },
]);
const checkpointPolicyMessages = (st: ReturnType<typeof ownerKeyStatusOf>): readonly string[] => currentCheckpointPolicies(st).map(
  (p) => `Checkpoint policy at position ${p.fromPosition}: requires ${p.checkpointThreshold} signatures; ${p.nonAgentCredentials} non-AGENT credentials. Committee loss may block checkpoints (A-151; advisory only).`,
);
/**
 * ROTATED-RESUME-01: what a key change (owner rotate-key, owner recover) reports about its checkpoint signed by the new
 * keys: its event id, or why it was held back (a policy that needs co-signers, a witness check due) and the command that writes it.
 */
/** What follows a key change in the history: its disposition records (same append), then its checkpoint (ROTATED-RESUME-01). */
const followers = (records: number, checkpointEventId: string | undefined): string => {
  const parts = [records === 0 ? undefined : records === 1 ? "its disposition record" : `its ${records} disposition records`, checkpointEventId === undefined ? undefined : "its checkpoint"].filter((w) => w !== undefined);
  // Neither (the head moved past the key change for another reason, e.g. another writer): never an empty "follow".
  if (parts.length === 0) return "later events follow";
  return `${parts.join(", then ")} follow${parts.length === 1 && records <= 1 ? "s" : ""}`;
};
const keyChangeCheckpointJson = (result: { checkpointEventId?: string; checkpoint?: unknown }, status: { rotationCheckpointMissing?: unknown }) => ({
  checkpointEventId: result.checkpointEventId ?? null, checkpoint: result.checkpoint ?? null, rotationCheckpointMissing: status.rotationCheckpointMissing ?? null,
});
const renderKeyChangeCheckpoint = (s: Style, out: Lines, result: { checkpointEventId?: string; checkpoint?: { reason?: string } }, status: { rotationCheckpointMissing?: { message: string } }): void => {
  // A checkpoint is a resume root only for the keys that signed it (A-19.3): each key still without one is named below.
  if (result.checkpointEventId !== undefined) out.add(`  ${s.paint("checkpoint ", "secondary")}  ${result.checkpointEventId} (an open holding a key that signed it resumes from it)`);
  if (status.rotationCheckpointMissing !== undefined) out.add(s.strong(`ROTATION_CHECKPOINT_MISSING${result.checkpoint?.reason === undefined ? "" : ` (${result.checkpoint.reason})`}: ${status.rotationCheckpointMissing.message}`));
};
/** What `init`, `owner rotate-key` and `owner commit-next-key` report about the next key (pre-rotation). */
const nextKeyView = (st: ReturnType<typeof ownerKeyStatusOf>) => ({
  nextKeyCommitted: st.commitment !== null, nextKeyDigests: st.commitment?.nextKeyDigests ?? null,
  nextKeyFile: st.nextKeyFile?.state === "COMMITTED" ? st.nextKeyFile.path : null, warnings: st.warnings, checkpointPolicies: currentCheckpointPolicies(st),
});

const ownerRotateKey = command("owner rotate-key", "owner rotate-key [--next-key <file> | --next-key-ref <file>] [--new-next-public-key <key> | --new-next-key-ref <file>] [--reason <text>] [--key-id <id>] [--emergency] [--owner-policy <file> | --reset-policy]", "replace the owner key: record OWNER_KEYS_ROTATED signed by the current key; with a committed next key, that key becomes the owner key and a fresh next key is committed. With bound witnesses, every bound witness first records the prepared rotation (two phases)", [], [
  o("next-key", "string", "the next-key file holding the key the owner keys in force committed to (default <history>.owner-next-key.json when it is there): bring it back from offline storage for the rotation", { value: "<file>" }),
  o("next-key-ref", "string", "the committed next key is held by a signer: this next-key reference names it (irontrellis signer ref --next); the signer signs the revealed key's proof and the key becomes the owner key, still held by that signer", { value: "<file>" }),
  o("new-next-public-key", "string", "commit the new owner key set to this next key (ssh-ed25519 AAAA… or 0x + 64 hex), held off this host; nothing is written for it (default: a fresh next-key file)", { value: "<key>" }),
  o("new-next-key-ref", "string", "commit the new owner key set to the key this reference names; the reference becomes <history>.owner-next-key.json", { value: "<file>" }),
  o("emergency", "boolean", "rotate locally first and deliver to the witnesses afterwards (queue, key-event bundle): for a leaked key while a bound witness is down; a pre-rotated rotation later supersedes whatever the old key signed at that witness meanwhile"),
  o("reason", "string", "why the key is replaced, recorded in the event (version set 2.3: one line, up to 200 characters; before 2.3: 1..256 bytes). With --emergency or --reset-policy it is also your override comment, and required when not on a terminal", { value: "<text>" }),
  o("disposition-log", "string", "with an override: the disposition log to write (default <history>.dispositions.jsonl)", { value: "<file>" }),
  id("key-id", "string", "id of the new owner key (default the id the next-key file proposes, or the next free owner:N)", { value: "<id>" }),
  ...policyOptions,
], async (p, g) => {
  positionals(p, []);
  const reason = str(p, "reason"), keyId = str(p, "key-id"), policy = policyFlags(p);
  if (p.options.has("next-key") && p.options.has("next-key-ref")) throw new UsageError("give the committed next key once: --next-key <file> or --next-key-ref <file>");
  const nextKeyFlag = p.options.has("next-key-ref") ? "next-key-ref" : "next-key";
  const nextKeyFile = str(p, nextKeyFlag) === undefined ? undefined : resolve(str(p, nextKeyFlag)!);
  if (nextKeyFile !== undefined && !existsSync(nextKeyFile)) throw withFields(new CliError("NEXT_KEY_NOT_FOUND", `no next-key ${nextKeyFlag === "next-key-ref" ? "reference" : "file"} at the path given`), { nextKeyFile });
  // A next-key reference is a next-key file too (the owner API reads both): --next-key-ref only checks that it is one.
  if (nextKeyFile !== undefined && nextKeyFlag === "next-key-ref") readReferenceFile(nextKeyFile, "next-key-ref");
  if (p.options.has("new-next-public-key") && p.options.has("new-next-key-ref")) throw new UsageError("give the new next key once: --new-next-public-key or --new-next-key-ref");
  const newNextPublicKey = publicKeyFlag(p, "new-next-public-key");
  const newNextKeyReference = str(p, "new-next-key-ref") === undefined ? undefined : readReferenceFile(str(p, "new-next-key-ref")!, "new-next-key-ref");
  const rotate = async (w: Parameters<Parameters<typeof write>[1]>[0], why: string | undefined) => {
    writableFormat(w.reader.store, "owner rotate-key");
    const result = await w.owner.rotateOwnerKey({
      ...(why === undefined ? {} : { reason: why }), ...(keyId === undefined ? {} : { keyId }), ...(nextKeyFile === undefined ? {} : { nextKeyFile }), ...(flag(p, "emergency") ? { emergency: true } : {}),
      ...(newNextPublicKey === undefined ? {} : { newNextPublicKey }), ...(newNextKeyReference === undefined ? {} : { newNextKeyReference }), ...policy,
    });
    const event = w.owner.exportHistory().find((e) => e.id === result.eventId);
    const signedBy = (event?.data.controlAuthorization as { keyId?: string } | undefined)?.keyId ?? null;
    // `result.head` is the rotation's own head; a disposition record in the same append puts the history's head after it.
    // 69c0edd: the canonical history the writer opened (not the path as typed) names the key files.
    return { result, signedBy, status: w.owner.ownerKeyStatus(), historyHead: w.owner.observe().head, history: w.reader.path };
  };
  // 4ge: --emergency and --reset-policy are overrides. Their notices are shown, one comment is taken (it is also the
  // event's reason, ruling 1), and one disposition per flag goes in the rotation's own append.
  const uses = usesOf(p, [["owner rotate-key --emergency", "emergency"], ["owner rotate-key --reset-policy", "reset-policy"]]);
  let dispositionIds: readonly string[] = [], usedReason = reason;
  let done: Awaited<ReturnType<typeof rotate>>;
  if (uses.length === 0) done = await write(g, (w) => rotate(w, reason));
  else {
    const over = await withOverrides(await historyOverrideContext(p, g, uses), (run) =>
      write(g, (w) => w.owner.withDisposition(run.sameAppendAll(), () => rotate(w, run.reason))),
    (r) => ({ eventIds: [r.result.result.eventId, ...r.recordedIds], head: r.result.historyHead }));
    for (const warning of over.warnings) writeStderr(`${warning}\n`);
    done = over.result.result; dispositionIds = over.result.recordedIds; usedReason = over.run.reason;
  }
  const { result, signedBy, status, historyHead, history } = done;
  // The file the committed key came from: the default next-key path was replaced by the fresh next key; any other copy now holds the owner key in force.
  const source = nextKeyFile ?? (result.preRotated ? nextOwnerKeyPathFor(history) : undefined);
  const sourceNowOwnerKey = source !== undefined && source !== nextOwnerKeyPathFor(history);
  return {
    json: {
      rotated: true, eventId: result.eventId, head: result.head, historyHead, signedBy, keyId: result.keyId, ownerKeys: result.ownerKeys.map((k) => k.keyId), retired: result.retired,
      fromPosition: result.fromPosition, keyFile: result.keyFile ?? null, retiredKeyFile: result.retiredKeyFile ?? null, reason: usedReason ?? null,
      custody: status.custody,
      // The retired key file signs the rotation-head statement for any witness that has not recorded the rotation yet.
      retiredKeyNeeded: result.retiredKeyFile === undefined ? null : "until every witness bound to the history has recorded the rotation (witness status: pendingRotations 0)",
      preRotated: result.preRotated, nextKeySource: result.preRotated ? source ?? null : null,
      emergency: result.emergency === true, witnesses: result.witnesses ?? null, rotationIncomplete: result.rotationIncomplete ?? null, bundle: result.bundle ?? null, keyEventBundle: result.keyEventBundle ?? null,
      dispositionEventIds: dispositionIds,
      ...keyChangeCheckpointJson(result, status),
      ...nextKeyView(status),
    },
    render: (s, out) => {
      out.add(`ROTATED  owner key ${result.retired.length === 0 ? "added" : result.retired.join(", ")} → ${result.keyId}${result.preRotated ? " (pre-rotated: the committed next key)" : ""}`);
      out.add(`  ${s.paint("event      ", "secondary")}  ${result.eventId} · signed by ${signedBy ?? "—"}`);
      out.add(`  ${s.paint("head       ", "secondary")}  ${headLine(historyHead)}${historyHead.position === result.head.position ? "" : ` (the rotation is at position ${result.head.position}; ${followers(dispositionIds.length, result.checkpointEventId)})`}`);
      out.add(`  ${s.paint("owner keys ", "secondary")}  ${result.ownerKeys.map((k) => k.keyId).join(", ")} from position ${result.fromPosition}`);
      const newKey = status.custody.find((c) => c.role === "current" && c.keyId === result.keyId);
      if (result.keyFile !== undefined && newKey?.holder === "reference") out.add(`  ${s.paint("key file   ", "secondary")}  ${result.keyFile} → a reference: the new owner key is held by ${newKey.description} (no secret on this host)`);
      else if (result.keyFile !== undefined) out.add(`  ${s.paint("key file   ", "secondary")}  ${result.keyFile} (mode 0600 — keep it private)`);
      if (result.retiredKeyFile !== undefined) out.add(`  ${s.paint("retired    ", "secondary")}  ${result.retiredKeyFile} (mode 0600)`);
      const nextCustody = status.custody.find((c) => c.role === "next");
      if (result.nextKeyFile !== undefined && nextCustody?.holder === "reference") out.add(`  ${s.paint("next key   ", "secondary")}  committed · held by ${nextCustody.description} · ${result.nextKeyFile} is a reference`);
      else if (result.nextKeyFile !== undefined) out.add(`  ${s.paint("next key   ", "secondary")}  ${result.nextKeyFile} (mode 0600 — the only key that can rotate the new owner key)`);
      else if (result.nextKeyDigests !== undefined) out.add(`  ${s.paint("next key   ", "secondary")}  committed${newNextPublicKey === undefined ? "" : " · public key only (its private half is not on this host)"}`);
      if (result.witnesses !== undefined) {
        const w = result.witnesses;
        out.add(`  ${s.paint("witnesses  ", "secondary")}  two-phase: recorded by ${w.accepted.length === 0 ? "none" : w.accepted.join(", ")} before the local append${w.refused.length === 0 ? "" : ` · refused by ${w.refused.map((r) => `${r.url} (${r.code})`).join(", ")}`}${w.unknown.length === 0 ? "" : ` · no answer from ${w.unknown.map((u) => u.url).join(", ")}`}`);
      } else if (result.emergency === true) {
        out.add(`  ${s.paint("witnesses  ", "secondary")}  ${result.rotationIncomplete === true ? s.strong("delivered afterwards (emergency): queued for the witnesses that do not have it yet") : "delivered afterwards"}`);
      }
      if (result.bundle !== undefined) out.add(`  ${s.paint("bundle     ", "secondary")}  ${result.bundle} (hand it to a witness operator: irontrellis-witness import-key-events)`);
      else if (result.keyEventBundle !== undefined) out.add(`  ${s.paint("bundle     ", "secondary")}  ${bundleNotWritten(result.keyEventBundle)}`);
      if (result.rotationIncomplete === true) {
        out.add(s.strong("ROTATION INCOMPLETE: a bound witness has not recorded this rotation yet, and until it does it still accepts heads signed by the retired key. irontrellis witness sync delivers it when the witness answers; the bundle above hands it over offline."));
      }
      out.add(s.paint(`Control events and pinned heads from position ${result.fromPosition} on must be signed by ${result.ownerKeys.map((k) => k.keyId).join(" or ")}; heads up to position ${result.head.position} stay attested by the keys they were signed with.`, "secondary"));
      if (sourceNowOwnerKey && newKey?.holder === "reference") out.add(s.paint(`${source} names the owner key in force now (${result.keyId}), not a next key: remove it or keep it with your other references.`, "secondary"));
      else if (sourceNowOwnerKey) out.add(s.paint(`${source} now holds the owner key in force (${result.keyId}), not a next key: destroy that copy, or keep it as a protected backup of the current owner key.`, "secondary"));
      const retiredHeld = status.custody.find((c) => c.role === "retired" && c.path === result.retiredKeyFile);
      if (result.retiredKeyFile !== undefined && retiredHeld?.holder === "reference") {
        out.add(s.paint(`The retired key stays in ${retiredHeld.description} (${result.retiredKeyFile} is a reference to it). It can no longer sign this history's new heads, but it can still sign a copy cut back before the rotation: take it out of that signer once every witness bound to the history has recorded the rotation (irontrellis witness status); until then a witness that has not recorded it needs the statement for the rotation head signed with it.`, "secondary"));
      } else if (result.retiredKeyFile !== undefined) {
        out.add(s.paint("The retired key can no longer sign this history's new heads, but it can still sign a copy cut back before the rotation, so keep it away from the agent host. Do not destroy it yet: a remote witness that has not recorded this rotation (one that was unreachable now, or one added later) needs the statement for the rotation head signed with the retired key. Keep the archived file offline and backed up until every witness bound to the history has recorded the rotation (irontrellis witness status shows it per witness), and bring it back beside the history for a witness add or witness sync that needs it.", "secondary"));
      }
      renderKeyChangeCheckpoint(s, out, result, status);
      renderOwnerKeyWarnings(s, out, status.warnings);
      for (const message of checkpointPolicyMessages(status)) out.add(message);
    },
  };
});

const ownerCommitNextKey = command("owner commit-next-key", "owner commit-next-key [--public-key <key> | --next-key-ref <file>] [--reason <text>] [--emergency] [--owner-policy <file> | --reset-policy]", "commit the owner keys in force to a next key (pre-rotation), for a history without a commitment: record an OWNER_KEYS_ROTATED that keeps every owner key and adds the commitment, and write the next key to <history>.owner-next-key.json, to be moved off this host; or commit to a key held elsewhere (--public-key, --next-key-ref). With bound witnesses, every bound witness first records it (two phases, as owner rotate-key)", [], [
  o("public-key", "string", "commit to this next key (ssh-ed25519 AAAA… or 0x + 64 hex): its private half never touches this host and nothing is written for it", { value: "<key>" }),
  o("next-key-ref", "string", "commit to the key this next-key reference names (a key an ssh-agent or a command signer holds); the reference is written to <history>.owner-next-key.json (no secret)", { value: "<file>" }),
  o("reason", "string", "recorded in the event (default \"next-key commitment\"); with --emergency or --reset-policy it is also your override comment, required when not on a terminal", { value: "<text>" }),
  o("disposition-log", "string", "with an override: the disposition log to write (default <history>.dispositions.jsonl)", { value: "<file>" }),
  o("emergency", "boolean", "record it locally first and deliver it to the bound witnesses afterwards (as owner rotate-key --emergency)"),
  ...policyOptions,
], async (p, g) => {
  positionals(p, []);
  const policy = policyFlags(p);
  if (p.options.has("public-key") && p.options.has("next-key-ref")) throw new UsageError("give the next key once: --public-key or --next-key-ref");
  const nextPublicKey = publicKeyFlag(p, "public-key");
  const nextKeyReference = str(p, "next-key-ref") === undefined ? undefined : readReferenceFile(str(p, "next-key-ref")!, "next-key-ref");
  const commit = async (w: Parameters<Parameters<typeof write>[1]>[0], why: string | undefined) => {
    writableFormat(w.reader.store, "owner commit-next-key");
    const result = await w.owner.commitNextKey({
      ...(nextPublicKey === undefined ? {} : { nextPublicKey }), ...(nextKeyReference === undefined ? {} : { nextKeyReference }),
      ...(why === undefined ? {} : { reason: why }), ...(flag(p, "emergency") ? { emergency: true } : {}), ...policy,
    });
    // `result.head` is the rotation's own head; a disposition record in the same append puts the history's head after it.
    return { result, status: w.owner.ownerKeyStatus(), historyHead: w.owner.observe().head };
  };
  // 4ge: --emergency and --reset-policy are overrides (notice, one comment that is also the event's reason, one
  // disposition per flag in the rotation's own append).
  const uses = usesOf(p, [["owner commit-next-key --emergency", "emergency"], ["owner commit-next-key --reset-policy", "reset-policy"]]);
  let dispositionIds: readonly string[] = [];
  let done: Awaited<ReturnType<typeof commit>>;
  if (uses.length === 0) done = await write(g, (w) => commit(w, str(p, "reason")));
  else {
    const over = await withOverrides(await historyOverrideContext(p, g, uses), (run) =>
      write(g, (w) => w.owner.withDisposition(run.sameAppendAll(), () => commit(w, run.reason))),
    (r) => ({ eventIds: [r.result.result.eventId, ...r.recordedIds], head: r.result.historyHead }));
    for (const warning of over.warnings) writeStderr(`${warning}\n`);
    done = over.result.result; dispositionIds = over.result.recordedIds;
  }
  const { result, status, historyHead } = done;
  return {
    json: {
      committed: true, eventId: result.eventId, head: result.head, historyHead, keyId: result.keyId, ...nextKeyView(status), nextKeyDigests: result.nextKeyDigests, nextKeyFile: result.nextKeyFile ?? null,
      nextPublicKey: nextPublicKey ?? null, nextKeyHolder: nextPublicKey !== undefined ? "public-key-only" : nextKeyReference !== undefined ? "reference" : "file", custody: status.custody,
      ownerKeysUnchanged: true, emergency: result.emergency ?? false, bundle: result.bundle ?? null, keyEventBundle: result.keyEventBundle ?? null, rotationIncomplete: result.rotationIncomplete ?? false, dispositionEventIds: dispositionIds,
      ...(result.witnesses === undefined ? {} : { witnesses: result.witnesses }),
    },
    render: (s, out) => {
      out.add(`COMMITTED  next owner key ${result.keyId}`);
      out.add(`  ${s.paint("event   ", "secondary")}  ${result.eventId} (OWNER_KEYS_ROTATED keeping every owner key: only the commitment is new)`);
      out.add(`  ${s.paint("head    ", "secondary")}  ${headLine(historyHead)}${historyHead.position === result.head.position ? "" : ` (the rotation is at position ${result.head.position}; its disposition record follows)`}`);
      out.add(`  ${s.paint("digest  ", "secondary")}  ${result.nextKeyDigests.join(", ")}`);
      if (result.keyEventBundle !== undefined) out.add(`  ${s.paint("bundle  ", "secondary")}  ${bundleNotWritten(result.keyEventBundle)}`);
      if (result.nextKeyFile !== undefined && nextKeyReference !== undefined) out.add(`  ${s.paint("next key", "secondary")}  ${result.nextKeyFile} → a reference: the key is held by ${custodyLine(loadNextOwnerKeyFile(result.nextKeyFile))}`);
      else if (result.nextKeyFile !== undefined) out.add(`  ${s.paint("next key", "secondary")}  ${result.nextKeyFile} (mode 0600)`);
      else if (nextPublicKey !== undefined) out.add(`  ${s.paint("next key", "secondary")}  public key only: ${nextPublicKey} (nothing written; its private half is not on this host)`);
      out.add(s.paint(nextPublicKey !== undefined
        ? "Only this key can rotate the owner keys in force now; the current owner key alone cannot. When the time comes, write a reference to it (irontrellis signer ref --next) or bring its next-key file, and rotate with irontrellis owner rotate-key --next-key-ref <file> (or --next-key <file>)."
        : nextKeyReference !== undefined ? "Only this key can rotate the owner keys in force now; the current owner key alone cannot. Rotate with irontrellis owner rotate-key (the reference beside the history names it)."
        : "Only this key can rotate the owner keys in force now; the current owner key alone cannot. Rotate with irontrellis owner rotate-key --next-key <file>.", "secondary"));
      renderOwnerKeyWarnings(s, out, status.warnings);
      for (const message of checkpointPolicyMessages(status)) out.add(message);
    },
  };
});

/** The plan of `owner recover`, shown before anything is signed (`--dry-run`, and the confirmation). */
const recoveryLines = (plan: OwnerRecoveryPlan, dispositionPaths: readonly string[]): string[] => [
  `  after head        position ${plan.previousHead.position}  ${plan.previousHead.hash}`,
  `  new owner keys    ${plan.ownerKeys.map((k) => `${k.keyId}${plan.revealed.includes(k.keyId) ? " (revealed committed next key)" : " (kept)"}`).join(", ")}`,
  `  retired           ${plan.retired.length === 0 ? "none" : plan.retired.join(", ")} (nothing else carries over)`,
  `  new commitment    ${plan.nextKeyDigests.length} next key${plan.nextKeyDigests.length === 1 ? "" : "s"}: ${plan.nextKeyDigests.join(", ")}`,
  `  dropped           ${plan.droppedCommitments.length === 0 ? "none" : `${plan.droppedCommitments.join(", ")} (committed, not revealed, not committed again)`}`,
  `  owner policy      ${plan.ownerPolicy === undefined ? "the default {threshold: 1} (no recovery)" : canonicalEncode(plan.ownerPolicy as never)}`,
  `  signatures        ${plan.required} counting, under the policy in force; signing here: ${plan.signHere.length === 0 ? "none" : plan.signHere.join(", ")}${plan.pendingProofs.length === 0 ? "" : `; must sign elsewhere (--cosign-dir): ${plan.pendingProofs.join(", ")}`}`,
  ...(plan.additionalRotationApprovals ? [`  round 1 of ${dispositionPaths.length + 1}     Recovery rotation requires ${plan.additionalRotationApprovals} additional counting approval(s) from the outgoing policy.`] : []),
  ...dispositionPaths.map((path, i) => plan.dispositionApprovals
    ? `  round ${i + 2} of ${dispositionPaths.length + 1}     ${path} requires ${plan.dispositionApprovals.required} under the recovered policy. Signing here: ${plan.dispositionApprovals.local.join(", ") || "none"}. Additional approvals: ${plan.dispositionApprovals.additional}.${plan.dispositionApprovals.needsHuman ? " A HUMAN approval is required." : ""}`
    : `  disposition       ${path} will be signed by ${plan.dispositionSigner} under the recovered policy`),
];
const ownerRecover = command("owner recover",
  "owner recover --next-key <file>[,…] | --reveal-elsewhere <keyId=key>[,…] (--new-next-public-key <key>[,…] | --new-next-key-ref <file>[,…]) [--keep-owner-key <keyId>[,…]] [--owner-policy <file> | --reset-policy] [--reason <text>] [--emergency] [--dry-run] [--yes]",
  "recover from lost or stolen owner keys with committed next keys (owner policy recovery: COMMITTED_NEXT_KEYS): the revealed next keys sign, and so may a surviving current key (the owner key file beside the history, when it is in force). The new owner keys are exactly the revealed keys and the current keys you keep; the new commitment is exactly the next keys you give. Shown before anything is signed. With remote witnesses and no surviving current key here, every witness must accept a recovery signer and be verified at this history's head, and a revealed key must sign here (refused otherwise, before anything is signed or sent)",
  [], [
    o("next-key", "list", "a committed next key that signs here: its next-key file or reference (repeat or comma-separate)", { value: "<file>" }),
    o("reveal-elsewhere", "list", "a committed next key revealed by this recovery that signs on another machine (irontrellis cosign … --key <its next-key file>, with --cosign-dir): its key id and public key, keyId=0x… or keyId=ssh-ed25519 AAAA…", { value: "<keyId=key>" }),
    o("new-next-public-key", "list", "a next key of the new commitment (ssh-ed25519 AAAA… or 0x + 64 hex), held off this host (repeat for several; a committed next key not revealed now is kept only if listed again)", { value: "<key>" }),
    o("new-next-key-ref", "list", "a next key of the new commitment, named by a key reference file (irontrellis signer ref --next)", { value: "<file>" }),
    id("keep-owner-key", "list", "a current owner key that stays in the new set (default none: nothing carries over)", { value: "<keyId>" }),
    o("emergency", "boolean", "record it locally first and deliver to the witnesses afterwards (a bound witness is down): a recovery is pre-rotated, so it later supersedes heads a leaked key signed there, provided a key in force at the recovery's position is still held when the witness is reached"),
    o("reason", "string", "why, recorded in the event; a recovery is an override, so this is also your comment (required when not on a terminal; otherwise asked for)", { value: "<text>" }),
    o("disposition-log", "string", "the disposition log to write (default <history>.dispositions.jsonl)", { value: "<file>" }),
    o("dry-run", "boolean", "check everything and show the plan; nothing is signed or written"),
    o("yes", "boolean", "recover without asking; required when not on a terminal. Read the dry run first"),
    ...policyOptions,
  ], async (p, g) => {
    positionals(p, []);
    const revealed = (list(p, "next-key") ?? []).map((file) => {
      const path = resolve(file);
      if (!existsSync(path)) throw withFields(new CliError("NEXT_KEY_NOT_FOUND", "no next-key file or reference at the path given"), { nextKeyFile: path });
      try { return loadNextOwnerKeyFile(path); } catch (error) { throw withFields(new UsageError(`--next-key: the file is not a next-key file (${String((error as { code?: unknown } | null)?.code ?? "unreadable")})`), { file }); }
    });
    const revealedElsewhere = (list(p, "reveal-elsewhere") ?? []).map((item) => {
      const at = item.indexOf("=");
      if (at <= 0) throw new UsageError(`--reveal-elsewhere ${item}: give keyId=<public key>`);
      let credential: string;
      try { credential = parsePublicKey(item.slice(at + 1)); } catch (error) { throw inputError(`--reveal-elsewhere ${item}`, "PUBLIC_KEY_INVALID", error); }
      return { keyId: item.slice(0, at), scheme: "ed25519" as SignatureScheme, credential };
    });
    if (revealed.length + revealedElsewhere.length === 0) throw new UsageError("owner recover needs the committed next keys it reveals: --next-key <file> (signs here) or --reveal-elsewhere <keyId=key>");
    const nextPublicKeys = (list(p, "new-next-public-key") ?? []).map((key) => { try { return parsePublicKey(key); } catch (error) { throw inputError("--new-next-public-key", "PUBLIC_KEY_INVALID", error); } });
    const nextSigners = (list(p, "new-next-key-ref") ?? []).map((file) => referenceSigner(readReferenceFile(file, "new-next-key-ref"), resolve(file)));
    if (nextPublicKeys.length + nextSigners.length === 0) throw new UsageError("owner recover commits the new owner keys to new next keys: --new-next-public-key <key> or --new-next-key-ref <file> (repeatable)");
    const reason = str(p, "reason");
    const input = {
      ...(revealed.length === 0 ? {} : { revealed }), ...(revealedElsewhere.length === 0 ? {} : { revealedElsewhere }), keepOwnerKeys: list(p, "keep-owner-key") ?? [],
      ...(nextPublicKeys.length === 0 ? {} : { nextPublicKeys }), ...(nextSigners.length === 0 ? {} : { nextSigners }), ...policyFlags(p),
      ...(reason === undefined ? {} : { reason }), ...(flag(p, "emergency") ? { emergency: true } : {}),
    };
    const uses = [{ path: "owner recover", readOnly: false }, ...usesOf(p, [["owner recover --emergency", "emergency"], ["owner recover --reset-policy", "reset-policy"]])];
    const dispositionPaths = uses.map(use => use.path);
    if (!flag(p, "dry-run")) refuseOwnerWriteHeapFor(g); // before the first whole-history open; the dry run reads only
    if (flag(p, "dry-run")) {
      // Read only (Astra's review of the open path): no writer open, so no key file is settled and no witness contacted. Every
      // open is validated exactly as the real command's (the Coordinator's ruling, third parity round): the probe and the
      // handle use the store's validateLikeWriter, so the pin, the witness policy from every source and the witness evidence
      // refuse here what they refuse there. The one difference: under requireOnOpen the real command asks the witnesses
      // first; the dry run never does, so it refuses NOT_CHECKED unless a fresh owner-sealed cache covers the head.
      const path = historyPath(g);
      if (!existsSync(path)) throw withFields(new CliError("HISTORY_NOT_FOUND", "no history at the path given"), { history: path });
      const probe = openHistoryStore(path, { inspect: true, validateLikeWriter: true });
      let state: ReturnType<typeof probe.state>;
      try {
        writableFormat(probe, "owner recover");
        if (probe.head() === undefined) throw withFields(new CliError("HISTORY_EMPTY", "the history has no events"), { history: path });
        state = probe.state();
      } finally { probe.close(); }
      if (!acceptsOverrideDispositions(state)) throw recoveryVersionRefusal();
      const { ownerId, controllerId } = writerProfile(g, state);
      const inspector = openLocalOwner({ historyFile: path, domain: state.genesis.domain, owner: ownerId, controller: controllerId, now: () => Date.now(), inspect: true });
      let plan: OwnerRecoveryPlan;
      try { plan = await inspector.previewOwnerRecovery(input, { withDisposition: true, directoryApprovals: g.cosignDir !== undefined }); } finally { inspector.close(); }
      return { json: { dryRun: true, plan, dispositionPaths }, render: (s, out) => { out.add("DRY RUN  nothing was signed or written"); for (const line of recoveryLines(plan, dispositionPaths)) out.add(line); } };
    }
    if (!flag(p, "yes") && process.stdin.isTTY !== true) throw new CliError("RECOVERY_CONFIRMATION_REQUIRED", "not on a terminal: read irontrellis owner recover … --dry-run, then pass --yes; nothing was signed or written");
    let shown: string[] = [];
    const recover = async (w: Parameters<Parameters<typeof write>[1]>[0], why: string | undefined) => {
      writableFormat(w.reader.store, "owner recover");
      const result = await w.owner.recoverOwnerKeys({
        ...input, ...(why === undefined ? {} : { reason: why }),
        confirm: async (plan) => {
          shown = recoveryLines(plan, dispositionPaths);
          // Always shown before the first signature (the Coordinator's ruling on Astra's review): --yes skips only the prompt.
          writeStderr(`RECOVERY PLAN  nothing is signed before this\n${shown.join("\n")}\n`);
          if (flag(p, "yes")) return;
          if (!/^y(es)?$/i.test((await readAnswer("Record this recovery? The retired keys stop counting at once. [y/N] ")).trim())) throw new CliError("RECOVERY_DECLINED", "not recovered; nothing was signed or written");
        },
      });
      // `result.head` is the recovery's own head; its disposition records follow it in the same append, then its checkpoint.
      return { result, status: w.owner.ownerKeyStatus(), historyHead: w.owner.observe().head };
    };
    // 4ge: a recovery is itself an override path ("owner recover"), and --emergency and --reset-policy are two more. The
    // notices are shown, one comment taken (also the event's reason), one disposition per path in the recovery's append.
    const over = await withOverrides(await historyOverrideContext(p, g, uses), (run) =>
      write(g, (w) => w.owner.withDisposition(run.sameAppendAll(), () => recover(w, run.reason),
        { recovery: input, ...(input.ownerPolicy ? { recoveredOwnerPolicy: input.ownerPolicy } : {}) })),
    (r) => ({ eventIds: [r.result.result.eventId, ...r.recordedIds], head: r.result.historyHead }));
    for (const warning of over.warnings) writeStderr(`${warning}\n`);
    const { result, status, historyHead } = over.result.result;
    const dispositionIds = over.result.recordedIds;
    return {
      json: {
        recovered: true, eventId: result.eventId, head: result.head, historyHead, ownerKeys: result.ownerKeys.map((k) => k.keyId), revealed: result.recovery.revealed, kept: result.recovery.kept, retired: result.retired,
        fromPosition: result.fromPosition, nextKeyDigests: result.nextKeyDigests ?? null, droppedCommitments: result.recovery.droppedCommitments, retiredKeyFile: result.retiredKeyFile ?? null,
        emergency: result.emergency === true, witnesses: result.witnesses ?? null, rotationIncomplete: result.rotationIncomplete ?? null, bundle: result.bundle ?? null, keyEventBundle: result.keyEventBundle ?? null, lastRecovery: status.lastRecovery,
        dispositionEventIds: dispositionIds,
        ...keyChangeCheckpointJson(result, status),
      },
      render: (s, out) => {
        out.add(`RECOVERED  owner keys ${result.retired.length === 0 ? "kept" : result.retired.join(", ")} → ${result.ownerKeys.map((k) => k.keyId).join(", ")}`);
        out.add(`  ${s.paint("event      ", "secondary")}  ${result.eventId}`);
        out.add(`  ${s.paint("head       ", "secondary")}  ${headLine(historyHead)}${historyHead.position === result.head.position ? "" : ` (the recovery is at position ${result.head.position}; ${followers(dispositionIds.length, result.checkpointEventId)})`}`);
        for (const line of shown.slice(1)) out.add(line);
        if (result.retiredKeyFile !== undefined) out.add(`  ${s.paint("retired    ", "secondary")}  ${result.retiredKeyFile} (mode 0600)`);
        if (result.witnesses !== undefined) out.add(`  ${s.paint("witnesses  ", "secondary")}  accepted ${result.witnesses.accepted.length}, refused ${result.witnesses.refused.length}, unknown ${result.witnesses.unknown.length}${result.rotationIncomplete === true ? " · rotation incomplete: the queue delivers it (irontrellis witness sync)" : ""}`);
        if (result.keyEventBundle !== undefined) out.add(`  ${s.paint("bundle     ", "secondary")}  ${bundleNotWritten(result.keyEventBundle)}`);
        renderKeyChangeCheckpoint(s, out, result, status);
        if (status.ownerKeyFile === null) out.add(`  ${s.paint("next       ", "secondary")}  no owner key file beside the history now: further owner writes here need a key of the new set as ${ownerKeyPathFor(historyPath(g))} (a key reference: irontrellis signer ref --out <that path> …)`);
      },
    };
  });

/** CHECKPOINT-OUTCOME-01: a key-event bundle the rotation could not write (the rotation itself is recorded). */
const bundleNotWritten = (b: Readonly<{ code: string; message: string; remedy: string }>): string =>
  `not written (${b.code}: ${b.message}); the rotation is recorded. Write it again: ${b.remedy}`;
const ownerExportKeyEvents = command("owner export-key-events", "owner export-key-events [--since <position>]",
  "write a self-authenticating key-event bundle (<history>.key-event-<position>.bundle.json) for every owner key rotation (commitment-only ones included), for a witness that cannot be reached over the network (irontrellis-witness import-key-events)", [], [
    o("since", "number", "only key events at or after this position (default all)", { value: "<position>" }),
  ], async (p, g) => {
    positionals(p, []);
    const since = num(p, "since");
    const exported = await write(g, (w) => {
      writableFormat(w.reader.store, "owner export-key-events");
      return w.owner.exportKeyEvents(since === undefined ? {} : { since });
    });
    const failed = exported.filter((e) => e.error !== undefined);
    return {
      json: { exported: exported.filter((e) => e.path !== undefined).length, bundles: exported },
      render: (s, out) => {
        out.add(`EXPORTED  ${plural(exported.length - failed.length, "key-event bundle")}`);
        for (const e of exported) {
          out.add(`  ${s.paint(`${e.kind === "ROTATED" ? "rotation  " : "commitment"} ${String(e.position).padStart(5)}`, "secondary")}  ${e.path ?? s.strong(`not written: ${e.error}`)}${e.chain === undefined ? "" : ` · chain from position ${e.chain.position} (supersede)`}`);
        }
        out.add(s.paint("A bundle carries only owner-signed data; the witness checks it exactly like a network delivery. Give it to the witness operator: irontrellis-witness import-key-events --data <dir> <bundle>… (server stopped) or POST /v1/admin/key-events with an admin token.", "secondary"));
      },
      exit: failed.length === 0 ? 0 : 1,
    };
  });

const ownerStatus = command("owner status", "owner status", "the owner keys in force, their next-key commitment, and each key's custody: a key file on this host, a key held by a signer (ssh-agent, command), or only a public key here (warns while a private key is on this host)", [], [], async (p, g) => {
  positionals(p, []);
  const r = await openReader(g);
  const st = ownerKeyStatusOf(r.path, r.state);
  return {
    json: {
      path: r.path, format: st.format, head: r.state.head, ownerKeys: st.ownerKeys, fromPosition: st.fromPosition, keyRotations: st.keyRotations, commitmentRotations: st.commitmentRotations,
      policyRotations: st.policyRotations, ownerPolicy: st.ownerPolicy, commitment: st.commitment, ownerKeyFile: st.ownerKeyFile, nextKeyFile: st.nextKeyFile, nextKeyOnHost: st.nextKeyOnHost, pending: st.pending, warnings: st.warnings, custody: st.custody, lastRecovery: st.lastRecovery,
    },
    render: (s, out) => renderOwnerStatus(s, out, r.path, st),
  };
});

// ---------------------------------------------------------------- remote witnesses

const policyUpdate = (p: Parsed): WitnessPolicyUpdate => {
  const mode = str(p, "mode");
  if (mode !== undefined && mode !== "sync" && mode !== "async") throw new UsageError(`--mode: "${mode}" is not sync or async`);
  const requireOnOpen = p.options.get("require-on-open") as boolean | undefined;
  return {
    ...(num(p, "quorum") === undefined ? {} : { quorum: num(p, "quorum")! }), ...(mode === undefined ? {} : { mode }),
    ...(requireOnOpen === undefined ? {} : { requireOnOpen }), ...(num(p, "max-unwitnessed") === undefined ? {} : { maxUnwitnessedEvents: num(p, "max-unwitnessed")! }),
    ...(num(p, "cache-ms") === undefined ? {} : { cacheMs: num(p, "cache-ms")! }),
  };
};
const publicWitness = ({ token: _token, ...fields }: WitnessChange["witness"]) => fields;
const publicWitnessStatus = (status: NonNullable<WitnessChange["status"]>) => ({
  ...status, bound: status.bound.map(publicWitness), policy: { ...status.policy, witnesses: status.policy.witnesses.map(publicWitness) },
});
const publicWitnessChange = (change: WitnessChange) => ({
  ...change, witness: publicWitness(change.witness), ...(change.removed ? { removed: change.removed.map(publicWitness) } : {}),
  status: change.status && publicWitnessStatus(change.status),
});

const changeLines = (s: Style, out: Lines, change: WitnessChange): void => {
  out.add(`  ${s.paint("witness  ", "secondary")}  ${change.witness.url}`);
  out.add(`  ${s.paint("key      ", "secondary")}  ${change.witness.verifierKey}`);
  if (change.eventId !== undefined) out.add(`  ${s.paint("event    ", "secondary")}  ${change.eventId} (owner-signed ${change.bound ? "binding" : "unbinding"})`);
  const st = change.status;
  if (st !== undefined) {
    out.add(`  ${s.paint("policy   ", "secondary")}  quorum ${st.policy.quorum} of ${st.witnesses.length} · ${st.policy.mode}${st.policy.requireOnOpen ? " · checked before reads" : ""} · at most ${st.policy.maxUnwitnessedEvents} unwitnessed events`);
  }
};

const witnessAdd = command("witness add", "witness add <url> --verifier-key <key> [--name <name>] [--quorum <n>] [--mode sync|async] [--require-on-open] [--max-unwitnessed <n>] [--token <token>] [--allow-offline] [--allow-insecure-http]",
  "add a remote witness: check it, register the history with it, bind it in the history and submit the head", ["url"], [
    o("verifier-key", "string", "the witness's note verifier key (irontrellis-witness verifier-key prints it); the only thing the client trusts", { value: "<key>", required: true }),
    o("name", "string", "a display name for the witness", { value: "<name>" }),
    o("token", "string", "registration token, when the witness requires one (kept in <history>.witness.json, mode 0600)", { value: "<token>" }),
    o("timeout-ms", "number", "per-request timeout (default 10000)", { value: "<ms>" }),
    o("quorum", "number", "how many witnesses must hold a head before it counts as witnessed (default 1)", { value: "<n>" }),
    o("mode", "string", "sync: submit before each write returns; async (default): submit in the background", { value: "<mode>" }),
    o("require-on-open", "boolean", "readers ask the witnesses before reading (writers always ask before their first write)"),
    o("max-unwitnessed", "number", "refuse owner writes while this many events are not yet witnessed (default 1000)", { value: "<n>" }),
    o("cache-ms", "number", "how long a reader may rely on an earlier, owner-sealed witness answer (default 60000)", { value: "<ms>" }),
    o("allow-offline", "boolean", "when the witness cannot be reached, bind it anyway and register it later (default: fail and write nothing)"),
    o("allow-insecure-http", "boolean", "accept a plain http:// URL to a host that is not loopback (replayed witness answers cannot be ruled out)"),
    o("reason", "string", "with --allow-offline or --allow-insecure-http: your override comment, one line, up to 200 characters (required when not on a terminal)", { value: "<text>" }),
    o("disposition-log", "string", "with an override: the disposition log to write (default <history>.dispositions.jsonl)", { value: "<file>" }),
  ], async (p, g) => {
    const [url] = positionals(p, ["url"], false);
    const update = policyUpdate(p);
    const config = {
      url: url!, verifierKey: need(p, "verifier-key"), ...(str(p, "name") === undefined ? {} : { name: str(p, "name")! }),
      ...(str(p, "token") === undefined ? {} : { token: str(p, "token")! }), ...(num(p, "timeout-ms") === undefined ? {} : { timeoutMs: num(p, "timeout-ms")! }),
      ...(flag(p, "allow-insecure-http") ? { allowInsecureHttp: true } : {}),
    };
    const add = (w: Parameters<Parameters<typeof write>[1]>[0], registrationLog?: string, disclosure?: AddWitnessOptions["disclosure"]) => w.owner.addWitness(config, update, {
      ...(disclosure === undefined ? {} : { disclosure }),
      ...(flag(p, "allow-offline") ? { allowOffline: true } : {}), ...(registrationLog === undefined ? {} : { registrationLog }),
    });
    // 4ge: --allow-offline and --allow-insecure-http are overrides: their dispositions go with the WITNESSES_BOUND event.
    const uses = usesOf(p, [["witness add --allow-insecure-http", "allow-insecure-http"], ["witness add --allow-offline", "allow-offline"]]);
    let change: Awaited<ReturnType<typeof add>>, dispositionIds: readonly string[] = [];
    if (uses.length === 0) change = await write(g, add);
    else {
      const durableRegistration = g.cosignDir !== undefined && !config.allowInsecureHttp;
      const publicOptions = new Set(["name", "timeout-ms", "quorum", "mode", "max-unwitnessed", "cache-ms"]);
      if (durableRegistration || config.allowInsecureHttp) {
        normalizeWitnessConfig(config);
        publicOptions.add("verifier-key");
      }
      const over = await withOverrides(await historyOverrideContext(p, g, uses, publicOptions), async (run) => {
        if (config.allowInsecureHttp && g.cosignDir !== undefined) {
          const ceremony = cosignOf(g)!;
          const { token, ...publicWitness } = normalizeWitnessConfig(config);
          // The deadline comes first (cosign.ts deadlineFirst): a core refusal once the ceremony's deadline has passed is COSIGN_TIMEOUT.
          return write(g, async w => deadlineFirst(ceremony, async () => {
            const path = w.reader.path;
            const state = w.reader.state, signer = loadOwnerKeyFile(ownerKeyPathFor(path));
            const intended = { attemptId: randomUUID(), journalId: witnessRegistrationJournalId(path, run.logPath), requesterKeyId: signer.keyId,
              requestedAt: Date.now(), deadline: ceremony.deadline, witness: publicWitness, registrationCredentialPresent: token !== undefined, changes: update,
              allowOffline: flag(p, "allow-offline"), dispositions: run.sameAppendAll() };
            const request = prepareWitnessDisclosure(state, intended);
            checkDisclosureIntents(readDispositionLog(run.logPath), request);
            const approvals = await collectWitnessDisclosure(ceremony, state, intended, request, signer, line => writeStderr(line + "\n"));
            return w.owner.withDisposition(run.sameAppendAll(), () => add(w, run.logPath, { request, approvals }));
          }), ceremony, { url: publicWitness.url, verifierKey: publicWitness.verifierKey });
        }
        return write(g, (w) => w.owner.withDisposition(run.sameAppendAll(), () => add(w, durableRegistration ? run.logPath : undefined)));
      }, (r) => ({ eventIds: [...r.coveredEventIds, ...r.recordedIds] }));
      for (const warning of over.warnings) writeStderr(`${warning}\n`);
      change = over.result.result; dispositionIds = over.result.recordedIds;
    }
    return {
      json: { ...publicWitnessChange(change), ...(dispositionIds.length === 0 ? {} : { dispositionEventIds: dispositionIds }) },
      render: (s, out) => {
        out.add(`ADDED  remote witness ${change.witness.url}`);
        changeLines(s, out, change);
        out.add(`  ${s.paint("registered", "secondary")}  ${change.registered === false ? "not yet (the witness could not be reached; the queue registers the history, run irontrellis witness sync)" : "yes (the binding carries its signed registration receipt)"}`);
        out.add(`  ${s.paint("head     ", "secondary")}  ${change.submitted ? "held by the witnesses" : `queued (${change.error?.code ?? "not submitted"}: ${change.error?.message ?? ""})`}`);
        out.add(s.paint("The binding is part of the history: every copy from here on names this witness, whatever happens to <history>.witness.json. verify asks it whether the file is the latest copy the owner vouched for.", "secondary"));
      },
    };
  });

const witnessRemove = command("witness remove", "witness remove <url|verifier-key>... [--accept-loss --reason <text>]",
  "remove remote witnesses (an owner-signed unbinding when the history binds them); --accept-loss continues without witnesses that hold a head no surviving copy contains", ["witness"], [
    o("accept-loss", "boolean", "the witness(es) hold a head that no surviving copy of the history contains (they show a rollback of this copy): record, with the owner key, that the history continues on this copy without them"),
    o("reason", "string", "why the loss is accepted, recorded in the unbinding event; --accept-loss is an override, so this is also your comment (one line, up to 200 characters; asked for on a terminal, required otherwise)", { value: "<text>" }),
    o("disposition-log", "string", "with --accept-loss: the disposition log to write (default <history>.dispositions.jsonl)", { value: "<file>" }),
  ], async (p, g) => {
    const which = p.positionals;
    if (which.length === 0) throw new UsageError("missing <witness>");
    const acceptLoss = flag(p, "accept-loss");
    if (!acceptLoss && str(p, "reason") !== undefined) throw new UsageError("--reason goes with --accept-loss");
    refuseOwnerWriteHeapFor(g); // both removals write: before the loss removal's own open and the writer's
    let dispositionIds: readonly string[] = [];
    // 4ge: --accept-loss is an override: its notice, one comment (also the unbinding's reason), the intent in the
    // disposition log, then the WITNESSES_UNBOUND event and its disposition in one append.
    const cosign = acceptLoss ? cosignOf(g) : undefined;
    const lossRemoval = async (reason: string, d: readonly SameAppendDisposition[]) => {
      // The copy is refused by the witness(es) whose loss is accepted, so it is opened for recovery: every read and write still
      // refuses until the owner-signed unbinding is written, and any other witness still applies to that write.
      const path = historyPath(g);
      if (!existsSync(path)) throw withFields(new CliError("HISTORY_NOT_FOUND", "no history at the path given"), { history: path });
      const inspect = openHistoryStore(path, { inspect: true, witness: false });
      let state;
      try { state = inspect.state(); } finally { inspect.close(); }
      assertPlannedHead(path, state.head, state.eventHistoryHashes[0]); // the writer's own open is the authority (overrides.ts overrideContextState)
      const { ownerId, controllerId } = writerProfile(g, state);
      const historyId = state.eventHistoryHashes[0]!;
      const authorize = writerAuthorizer(g, path, historyId, cosign);
      await ownSeam(OVERRIDE_PLAN, "beforeRecoveryOpen")?.();
      const owner = openLocalOwner({ historyFile: path, historyId, domain: state.genesis.domain, owner: ownerId, controller: controllerId,
        now: () => Date.now(), witnessRecovery: true, ...(authorize ? { authorize } : {}) });
      // Q2 (the Coordinator's ruling 20261123T072701Z): the recovery handle is bound to the plan before the removal. The
      // handle is opened despite the witness finding, so its own reads stay gated until the removal's witness check; the file
      // it is bound to (by the inspection's history id, compared above) is read without that gate, after the handle opened,
      // and its identity and head compared with the plan.
      try { const bound = overrideContextState(path); assertPlannedHead(path, bound.head, bound.eventHistoryHashes[0]); }
      catch (error) { owner.close(); throw error; }
      try {
        const scoped = await owner.withDisposition(d, () => owner.removeWitness(which, { acceptRemoteLoss: true, reason }));
        const removed = scoped.result;
        try { await submitQueued(owner); } catch (error) { throw writtenUnattested(error, removed) ?? error; }
        dispositionIds = scoped.recordedIds;
        return removed;
      } finally {
        owner.close();
      }
    };
    let change: Awaited<ReturnType<typeof lossRemoval>>;
    if (acceptLoss) {
      const over = await withOverrides(await historyOverrideContext(p, g, [{ path: "witness remove --accept-loss", readOnly: false }]),
        (run) => lossRemoval(run.reason, run.sameAppendAll()), () => ({ dispositionEventIds: dispositionIds }));
      for (const warning of over.warnings) writeStderr(`${warning}\n`);
      change = over.result;
    } else change = await write(g, (w) => w.owner.removeWitness(which));
    const removed = change.removed ?? [change.witness];
    return {
      json: { ...publicWitnessChange(change), ...(dispositionIds.length === 0 ? {} : { dispositionEventIds: dispositionIds }) },
      render: (s, out) => {
        for (const w of removed) out.add(`${change.acceptedLoss === undefined ? "REMOVED" : s.strong("REMOVED, LOSS ACCEPTED")}  remote witness ${w.url}`);
        changeLines(s, out, change);
        if (change.acceptedLoss !== undefined) {
          for (const lost of change.acceptedLoss.heads) out.add(`  ${s.paint("lost head", "secondary")}  position ${lost.head.position} (${lost.head.hash}) held by ${removed.find((w) => w.verifierKey === lost.verifierKey)?.url ?? lost.verifierKey}`);
          out.add(`  ${s.paint("reason   ", "secondary")}  ${change.acceptedLoss.reason}`);
          out.add(s.paint("The owner key recorded that this history continues on this copy, a branch the removed witness(es) never saw: the events they hold past it are gone from the history, and the removed witnesses will never accept a head of this branch. Copies from before the unbinding still name them and fail against them. Every other witness bound to the history still applies. Add a new witness (irontrellis witness add) to protect the history from here on.", "secondary"));
        } else {
          out.add(s.paint("Copies of the history from before the unbinding still name this witness; the witness keeps what it received.", "secondary"));
        }
      },
    };
  });

const witnessStatus = command("witness status", "witness status [--no-remote]", "the witness policy, the queue and, per witness, the latest witnessed head, receipt and consistency checks and whether it recorded every owner key rotation", [], [
  o("remote", "boolean", "ask the witnesses now (default); --no-remote shows what is known locally"),
], async (p, g) => {
  positionals(p, []);
  const path = historyPath(g);
  if (!existsSync(path)) throw withFields(new CliError("HISTORY_NOT_FOUND", "no history at the path given"), { history: path });
  const store = openHistoryStore(path, { inspect: true });
  try {
    if (store.witnessStatus() === undefined) throw new CliError("NO_WITNESS");
    const asked = p.options.get("remote") === false ? undefined : await store.verifyWithWitnesses({ allowUnreachableWitness: true, allowUnpinned: true });
    const st = store.witnessStatus()!;
    const bad = st.alarm !== undefined || st.rejected !== undefined || ["ROLLBACK", "SPLIT_VIEW", "INVALID"].includes(asked?.remoteWitnessStatus ?? "OK");
    return {
      json: { ...publicWitnessStatus(st), remoteStatus: asked?.remoteWitnessStatus ?? null, remote: asked?.remoteWitnesses ?? null, warnings: witnessWarnings(asked?.remoteWitnesses), ok: !bad },
      render: (s, out) => renderWitnessStatus(s, out, st, asked?.remoteWitnesses, asked?.remoteWitnessStatus, asked?.notes ?? []),
      exit: bad ? 1 : 0,
    };
  } finally {
    store.close();
  }
});

/**
 * The checked recovery of the witness side file's lock (WITNESS-STATE-FIX-DESIGN-02 section 4.3; Astra 20261213T001608Z): report-
 * only by default; with --confirm-all-stopped it removes, by a checked method, only what is provably no one's. Never a live,
 * unproven or foreign holder's file, a link, or a name this release does not write; never for its age. Windows: report only.
 */
const witnessRecoverLock = command("witness recover-lock", "witness recover-lock [--confirm-all-stopped]", "show the witness side file's lock and its leftovers with what each one is; with --confirm-all-stopped, remove by a checked method those that are provably no one's (never a live or unproven holder's, never for its age)", [], [
  o("confirm-all-stopped", "boolean", "every IronTrellis process and background worker that writes this history (hooks, the gateway, owner commands, a scheduled witness sync), on every host, has stopped; without it nothing is changed"),
], async (p, g) => {
  positionals(p, []);
  const path = historyPath(g);
  if (!existsSync(path)) throw withFields(new CliError("HISTORY_NOT_FOUND", "no history at the path given"), { history: path });
  const report = recoverWitnessLock(witnessStatePathFor(path), { confirmAllStopped: p.options.get("confirm-all-stopped") === true });
  const kept = report.items.filter((item) => item.decision === "KEPT").length;
  const would = report.items.filter((item) => item.decision === "WOULD_REMOVE").length;
  return {
    json: report,
    render: (s, out) => {
      out.add(`${report.confirmed ? "WITNESS LOCK RECOVERY" : "WITNESS LOCK REPORT"}  ${report.lockPath}`);
      if (report.items.length === 0) out.add(`  ${s.paint("nothing found: no lock and no leftovers", "secondary")}`);
      for (const item of report.items) {
        const when = item.holder === undefined ? "" : Number.isNaN(new Date(item.holder.since).getTime()) ? `${item.holder.since} (not a valid time)` : new Date(item.holder.since).toISOString();
        const holder = item.holder === undefined ? "" : ` · pid ${item.holder.pid} on ${item.holder.host} since ${when}`;
        out.add(`  ${item.decision === "KEPT" ? s.strong(item.decision) : item.decision}  ${item.name} · ${item.kind}${holder}`);
        out.add(`    ${s.paint(item.reason, "secondary")}`);
        if (item.syncFailed) out.add(`    ${s.strong("the folder could not be synced after the removal: it may not survive a crash")}`);
        if (item.cleanupFailed !== undefined) out.add(`    ${s.strong(`this recovery's own claim ${item.cleanupFailed} could not be removed: remove it by hand once no recovery runs`)}`);
      }
      if (report.truncated) out.add(s.strong("The recovery is incomplete: more than 1000 related names are in this folder, so nothing was removed. Remove unrelated names, then run it again."));
      if (!report.confirmed && would > 0) out.add(s.paint("Nothing was changed. Stop every IronTrellis process and background worker that writes this history (hooks, the gateway, owner commands, a scheduled witness sync) on every host, verify that none runs, then run this again with --confirm-all-stopped.", "secondary"));
      if (!report.removalSupported) out.add(s.paint("Windows: this release has no checked removal, so nothing is removed here. Keep every writer of this history stopped.", "secondary"));
    },
    // Not a success: an incomplete set (nothing was removed), or a confirmed run that kept something or could not finish cleanly.
    exit: report.truncated || (report.confirmed && (kept > 0 || report.items.some((item) => item.syncFailed === true || item.cleanupFailed !== undefined))) ? 1 : 0,
  };
});

const witnessSync = command("witness sync", "witness sync", "submit queued head statements and owner key rotations to the remote witnesses now", [], [], async (p, g) => {
  positionals(p, []);
  const w = await openWriter(g);
  if (w.owner.witnessStatus() === undefined) throw new CliError("NO_WITNESS");
  let failed: { code: string; message: string } | undefined;
  try {
    await w.owner.flush();
  } catch (error) {
    if (error instanceof IronTrellisError && (error.code === "ROLLBACK_DETECTED" || error.code === "WITNESS_SPLIT_VIEW")) throw error;
    const { code, detail } = codeOf(error);
    failed = { code, message: detail };
  }
  const st = w.owner.witnessStatus()!;
  return {
    json: { synced: failed === undefined, ...(failed === undefined ? {} : { error: failed }), status: publicWitnessStatus(st) },
    render: (s, out) => {
      out.add(failed === undefined ? `SYNCED  ${w.reader.path}` : `${s.strong("QUEUED")}  ${w.reader.path}`);
      out.add(`  ${s.paint("witnessed", "secondary")}  ${st.witnessedPosition === null ? "unknown" : `up to position ${st.witnessedPosition} by a quorum`} · ${st.unwitnessedEvents} not yet witnessed`);
      if (!st.ownerKeyed) out.add(s.paint("No owner key is held here, so no head statement can be signed; run this where the owner key is.", "secondary"));
      if (failed !== undefined) out.add(`  ${s.strong(failed.code)}  ${failed.message}`);
    },
    exit: failed === undefined ? 0 : 1,
  };
});

// ---------------------------------------------------------------- anchoring

/** The index and checkpoint size of a Rekor v2 receipt (the anchor's output; verified before it was recorded). */
const rekorSummary = (receipt: Readonly<Record<string, unknown>>): { logIndex: number | undefined; checkpointSize: number | undefined } => {
  const entry = receipt.entry as { logIndex?: unknown; inclusionProof?: { treeSize?: unknown } } | undefined;
  const n = (v: unknown): number | undefined => (typeof v === "string" && /^[0-9]+$/.test(v) ? Number(v) : typeof v === "number" ? v : undefined);
  return { logIndex: n(entry?.logIndex), checkpointSize: n(entry?.inclusionProof?.treeSize) };
};

/** A `--log-key` value: a file (PEM SPKI, or a note verifier key or base64 key as text) or the key itself. */
const readLogKey = (given: string, origin: string | undefined): RekorLogKey => {
  let text = given;
  if (inputPathExists(given)) {
    // MR-467: a trust anchor: read under the trusted-input rule (trusted-file.ts); /dev/stdin, the operator's own pipe, as before.
    text = readTrustedFile("--log-key", given, (errno) => withFields(new UsageError(`--log-key: ${INPUT_ROWS.LOG_KEY_UNREADABLE} (${errno ?? "error"})`, Object.freeze({ reason: "LOG_KEY_UNREADABLE", cause: errno ?? "error" })), { file: given }), { stdin: true }).toString("utf8");
  }
  try {
    return rekorLogKey(origin, text);
  } catch (error) {
    throw inputError("--log-key", "LOG_KEY_INVALID", error);
  }
};
/** Part (e): the witnesses to look for: --witness keys, else the staging set for a named Sigstore log, else none. */
const witnessesOf = (p: Parsed, sigstore: boolean): readonly RekorWitnessKey[] => {
  const given = list(p, "witness") ?? [];
  try {
    return given.length > 0 ? given.map((k) => rekorWitnessKey(k)) : sigstore ? sigstoreStagingWitnessKeys() : [];
  } catch (error) {
    throw inputError("--witness", "WITNESS_KEY_INVALID", error);
  }
};
/** MR-467: verify's --publisher-key, read under the trusted-input rule; a file that cannot be opened is Core's own refusal. */
const trustedPublisherKey = (path: string) => rekorPublisherKeyFromPem(readTrustedFile("--publisher-key", path, () => { loadRekorPublisherKey(path); return new UsageError("--publisher-key: the file cannot be read"); }).toString("utf8"), path);
/** Part (f): a TSA chain from a PEM file, leaf first, checked as a chain (issued by the root, time-stamping only). */
const tsaChainOf = (file: string): PinnedTsa => {
  let pem: string;
  // MR-467: a trust anchor: read under the trusted-input rule (trusted-file.ts); /dev/stdin, the operator's own pipe, as before.
  pem = readTrustedFile("--tsa-chain", file, (errno) => withFields(new UsageError(`--tsa-chain: the file cannot be read (${errno ?? "error"})`), { file }), { stdin: true }).toString("utf8");
  const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
  if (blocks.length < 2) throw withFields(new UsageError("--tsa-chain: the file needs the TSA's leaf certificate and its root, leaf first (PEM)"), { file });
  const chain = blocks.map((b) => new X509Certificate(b).raw);
  const pinned = { chain, validFrom: null, validUntil: null };
  try { checkPinnedChain(pinned); } catch (error) { throw withFields(inputError("--tsa-chain", "TSA_CHAIN_INVALID", error), { file }); }
  return pinned;
};
/** What anchor sends a timestamp authority (pinned by a test): two requests, each a SHA-256 digest and a nonce. */
export const TSA_DISCLOSURE = "anchor sends the timestamp authority two requests, each only a SHA-256 digest and a random nonce: one over the head attestation (it existed by that time) and one, once the log has included the entry, over the log's signed checkpoint (the log contained the entry by that time)";
const SIGSTORE_TSA_HOSTS = "timestamp.sigstore.dev, or timestamp.sigstage.dev for sigstore-staging";
/** Part (d): what a fresh receipt says about consistency with the previous anchor in its log. */
const consistencyLine = (receipt: unknown): Readonly<{ status: "VERIFIED" | "UNAVAILABLE" | "NONE"; fromLogIndex?: number; fromSize?: number; reason?: string }> => {
  const c = (receipt as { consistency?: { fromLogIndex?: number; fromSize?: number; proof?: unknown; unavailable?: string } } | null)?.consistency;
  if (c === undefined) return { status: "NONE" };
  return c.proof !== undefined ? { status: "VERIFIED", fromLogIndex: c.fromLogIndex!, fromSize: c.fromSize! } : { status: "UNAVAILABLE", fromLogIndex: c.fromLogIndex!, fromSize: c.fromSize!, reason: c.unavailable ?? "" };
};
type TimestampLine = Readonly<{ status: "VERIFIED" | "UNAVAILABLE" | "NONE"; url?: string; genTime?: string; reason?: string }>;
/** Part (f): what a fresh receipt says about its two timestamps (the anchor verified each token before keeping it). */
const timestampLines = (receipt: unknown): Readonly<{ attestation: TimestampLine; checkpoint: TimestampLine }> => {
  const line = (t: { url?: string; token?: string; genTime?: string; unavailable?: string } | undefined): TimestampLine => (t === undefined ? { status: "NONE" }
    : t.token !== undefined ? { status: "VERIFIED", url: t.url!, genTime: t.genTime! } : { status: "UNAVAILABLE", url: t.url!, reason: t.unavailable ?? "" });
  const r = receipt as { attestationTimestamp?: never; checkpointTimestamp?: never } | null;
  return { attestation: line(r?.attestationTimestamp), checkpoint: line(r?.checkpointTimestamp) };
};
/** Part (f), the output wording (Coordinator, 4 Nov 2026): T1 dates the attestation; only T2 dates the log's inclusion. */
const ATTESTATION_TIME = (t: string): string => `attestation existed by: ${t} (TSA's time)`;
const INCLUSION_TIME = (t: string): string => `log contained the entry by: ${t} (TSA's time over the checkpoint)`;
type AnyTimestampLine = Readonly<{ status: string; url?: string; genTime?: string; reason?: string }>;
const timestampRender = (lines: Readonly<{ attestation: AnyTimestampLine; checkpoint: AnyTimestampLine }>, indent: string): string[] => {
  const out: string[] = [];
  for (const [kind, t] of [["attestation", lines.attestation], ["checkpoint", lines.checkpoint]] as const) {
    const what = kind === "attestation" ? "the attestation" : "the checkpoint";
    if (t.status === "VERIFIED") out.push(`${indent}${kind === "attestation" ? ATTESTATION_TIME(t.genTime!) : INCLUSION_TIME(t.genTime!)}, from ${t.url ?? "the TSA"} (RFC 3161, verified to the pinned chain; the TSA's time, not the log's)`);
    else if (t.status === "UNAVAILABLE") out.push(`${indent}no timestamp over ${what}: ${t.reason}`);
  }
  return out;
};
/** Part (e): what a fresh receipt says about witnesses. */
const witnessedLine = (receipt: unknown): Readonly<{ status: "CHECKED" | "UNAVAILABLE" | "NONE"; cosigners: readonly string[]; checkpointSize?: number; reason?: string }> => {
  const w = (receipt as { witnessed?: { checkpoint?: string; cosigners?: { name: string }[]; unavailable?: string } } | null)?.witnessed;
  if (w === undefined) return { status: "NONE", cosigners: [] };
  if (w.checkpoint === undefined) return { status: "UNAVAILABLE", cosigners: [], reason: w.unavailable ?? "" };
  return { status: "CHECKED", cosigners: (w.cosigners ?? []).map((c) => c.name), checkpointSize: Number(w.checkpoint.split("\n")[1]) };
};
/** The anchor's JSON about its timestamps: both lines, and what was sent to which TSA. */
const timestampJson = (receipt: unknown, tsa: Readonly<{ url: string }> | undefined): Readonly<Record<string, unknown>> => (tsa === undefined ? {} : {
  attestationTimestamp: timestampLines(receipt).attestation, checkpointTimestamp: timestampLines(receipt).checkpoint,
  tsa: { url: tsa.url, requests: 2, sent: "a SHA-256 digest and a nonce per request" },
});
/** `--log sigstore|sigstore-staging`: the public Sigstore logs, from the pinned TUF documents (never a typed URL or key). */
const SIGSTORE_LOGS: Readonly<Record<string, SigstoreEnvironment>> = Object.freeze({ sigstore: "production", "sigstore-staging": "staging" });
const sigstoreEnvironmentOf = (value: string): SigstoreEnvironment => {
  const environment = SIGSTORE_LOGS[value];
  if (environment === undefined) throw new UsageError(`--log: unknown log "${value}" (sigstore or sigstore-staging)`);
  return environment;
};
const LOG_HELP = "a public Sigstore Rekor v2 log by name, sigstore or sigstore-staging: its URL and key come from the Sigstore TUF documents this release pins (targets metadata and hashes in the output), not from a value you type";
/** `anchor`: exactly one log. */
const rekorLogKeyOf = (p: Parsed): RekorLogKey => {
  const given = str(p, "log-key");
  if (given === undefined) throw new UsageError("--kind rekor needs --log-key <file|key>: the Rekor log's public key, pinned (PEM, base64 or a note verifier key)");
  return readLogKey(given, str(p, "log-origin"));
};
/** `anchor verify`: one or more logs; `--log-origin` values pair with the `--log-key` values in order; `--log` adds a Sigstore environment's logs. */
const rekorLogKeysOf = (p: Parsed): RekorLogKey[] => {
  const keys = list(p, "log-key") ?? [], origins = list(p, "log-origin"), named = (list(p, "log") ?? []).map(sigstoreEnvironmentOf);
  if (keys.length === 0 && named.length === 0) throw new UsageError("anchor verify needs --log-key <file|key> (the public key of each Rekor log to trust, pinned) or --log sigstore|sigstore-staging");
  if (origins !== undefined && origins.length !== keys.length) throw new UsageError(`--log-origin: give one origin per --log-key (${keys.length}), in the same order`);
  return [...keys.map((key, i) => readLogKey(key, origins?.[i])), ...[...new Set(named)].flatMap((env) => sigstoreRekorLogs(env).map((l) => l.log))];
};

function anchorRecoveryAdvice(history: string, attempt: string, journal: string, status?: number) {
  const location = `--history ${shellWord(history)} --disposition-log ${shellWord(journal)}`;
  if (existsSync(anchorReceiptPath(history, attempt))) return `Run irontrellis anchor --complete ${attempt} ${location} to record the retained receipt.`;
  if (status === 409) return `Rekor answered HTTP 409 (conflict). The entry may already exist. Verify the original with irontrellis anchor --complete ${attempt} --archived-entry <file> ${location}.`;
  return `Recover the original log entry with irontrellis anchor --complete ${attempt} --archived-entry <file> ${location}. ` +
    `To abandon local recording and permit a new submission, run irontrellis anchor --abandon ${attempt} --reason '<why>' ${location}. The original entry may already be public.`;
}

const anchor = command("anchor", "anchor [--complete <attempt> [--archived-entry <file>] | --abandon <attempt> [--lost-journal [--writer-gone]] --reason <text>] [--kind local|rekor] [(--url <url> --log-key <file|key> [--log-origin <origin>] | --log sigstore|sigstore-staging) [--publisher-key <file>] [--witness <key> …] [--tsa-url <url> --tsa-chain <file>] [--allow-remote] [--allow-public-log]]", "attest the head, submit it to an anchor log and record the receipt (evidence about the head; remote witnesses are bound with witness add)", [], [
  o("complete", "string", "record a retained Rekor receipt without submitting again", { value: "<attempt>" }),
  o("abandon", "string", "close an unresolved public submission locally with --reason; the original entry may remain public", { value: "<attempt>" }),
  o("writer-gone", "boolean", "with --lost-journal, sign the operator statement that the original submitting process has stopped"),
  o("lost-journal", "boolean", "with --abandon: confirm the original submitting command has finished and its journal was lost; the original entry may already be public"),
  o("archived-entry", "string", "with --complete, verify an independently archived Rekor entry against the original signed submission", { value: "<file>" }),
  o("kind", "string", "the anchor kind: local (default; appends to <history>.anchors) or rekor (a Sigstore Rekor v2 / rekor-tiles log; tested against Sigstore's staging and production logs and local rekor-tiles servers)", { value: "<kind>" }),
  o("log", "string", `with --kind rekor: ${LOG_HELP}; instead of --url, --log-key and --log-origin, and still needs --allow-public-log`, { value: "<name>" }),
  o("url", "string", "with --kind rekor: the Rekor v2 log's base URL (required unless --log names one; there is no default, and the Rekor v1 hosts are refused)", { value: "<url>" }),
  o("log-key", "string", `with --kind rekor: ${LOG_KEY_HELP}`, { value: "<file|key>" }),
  o("log-origin", "string", `with --kind rekor: ${LOG_ORIGIN_HELP}`, { value: "<origin>" }),
  o("publisher-key", "string", "with --kind rekor: a fixed ECDSA P-256 key (PKCS#8 PEM) to sign the log entry, created if the file does not exist (default: a fresh key for every write, so the key doesn't link your entries; the anchored digest and when you anchor are still visible in the public log; never the owner key)", { value: "<file>" }),
  o("witness", "list", `with --kind rekor: ${WITNESS_HELP}`, { value: "<key>" }),
  o("tsa-url", "string", `with --kind rekor: an RFC 3161 timestamp authority (TSA) to ask for two times; needs --tsa-chain. With --log sigstore or sigstore-staging the default is that environment's TSA (${SIGSTORE_TSA_HOSTS}), from the pinned signing config. ${TSA_DISCLOSURE.charAt(0).toUpperCase()}${TSA_DISCLOSURE.slice(1)}`, { value: "<url>" }),
  o("tsa-chain", "string", `with --tsa-url: ${TSA_HELP}`, { value: "<file>" }),
  o("allow-remote", "boolean", "with --kind rekor: allow a log that is not on this machine (https only)"),
  o("allow-public-log", "boolean", `with --kind rekor: allow a public Sigstore log. Entries in the public log are permanent and visible to anyone. By default a fresh key is used for each write (--publisher-key reuses one), but the anchored digest, when entries arrive, and the network address you send from can still be observed. Rekor v2 itself signs no time. With --log sigstore or sigstore-staging, anchor also contacts that environment's timestamp authority (${SIGSTORE_TSA_HOSTS}): ${TSA_DISCLOSURE}`),
  o("anchors-file", "string", "path of the local anchor log (default <history>.anchors)", { value: "<file>" }),
  o("reason", "string", "with --allow-remote or --allow-public-log: your override comment, one line, up to 200 characters (required when not on a terminal)", { value: "<text>" }),
  o("disposition-log", "string", "with an override: the disposition log to write (default <history>.dispositions.jsonl)", { value: "<file>" }),
], async (p, g) => {
  positionals(p, []);
  refuseOwnerWriteHeapFor(g); // every anchor route writes (plain, --complete, --abandon) and opens the history first
  // The owner key signs the attestation, the ANCHOR_RECORDED control event and the pinned head the append leaves behind.
  const keyPath = ownerKeyPathFor(historyPath(g));
  if (!existsSync(keyPath)) writableFormat((await openReader(g)).store, "anchor");
  const ownerKey = loadOwnerKeyFile(keyPath);
  const signer = ownSeam(OVERRIDE_PLAN, "anchorSigner")?.(ownerKey) ?? ownerKey; // a test seam only: counts the signatures asked for
  const complete = str(p, "complete");
  const abandon = str(p, "abandon");
  if (flag(p, "writer-gone") && !flag(p, "lost-journal")) throw new UsageError("--writer-gone requires --lost-journal and --abandon <attempt>.");
  if (flag(p, "lost-journal") && abandon === undefined) throw new UsageError("--lost-journal requires --abandon <attempt>.");
  if (abandon !== undefined) {
    for (const { name } of anchor.options) if (p.options.has(name) && !["abandon", "reason", "disposition-log", "lost-journal", "writer-gone"].includes(name))
      throw new UsageError(`--abandon uses the original attempt and journal; remove --${name}`);
    const reason = str(p, "reason");
    if (!reason) throw new UsageError("--abandon requires --reason <text>.");
    const r = await openOwnerReader(g, { signer, lockTimeoutMs: LOCK_WAIT_MS });
    const explicitLog = str(p, "disposition-log");
    const journal = overrideLogPath({ historyPath: r.path, history: { historyId: r.state.eventHistoryHashes[0]! }, ...(explicitLog ? { explicitLog } : {}) });
    if (flag(p, "lost-journal")) {
      try { await abandonLostAnchorJournal(r.store, journal, abandon, reason, signer, flag(p, "writer-gone")); }
      catch (error) {
        if (!(error instanceof EngineError && error.code === "ANCHOR_WRITER_CONFIRMATION_REQUIRED")) throw error;
        const command = `irontrellis anchor --abandon ${abandon} --lost-journal --writer-gone --reason ${shellWord(reason)} --history ${shellWord(r.path)} --disposition-log ${shellWord(journal)}`;
        throw new CliError(error.code, `The original writer ran on another host. Confirm that it has stopped, then sign that statement with ${command}. The entry may already be public.`, { attempt: abandon, journal });
      }
      const warning = "The original dispatch journal is lost. The entry may already be public.";
      return { json: { attempt: abandon, abandoned: true, journal, externalOutcome: "unknown", warning },
        render: (_s, out) => out.add(`Abandoned local recovery for ${abandon}. ${warning}`) };
    }
    await abandonAnchorAttempt(r.store, journal, abandon, reason, signer);
    return { json: { attempt: abandon, abandoned: true, externalOutcome: "unknown", journal },
      render: (_s, out) => out.add(`Abandoned anchor attempt ${abandon}. The original entry may already be public.`) };
  }
  const archivePath = str(p, "archived-entry");
  if (archivePath && !complete) throw new UsageError("--archived-entry needs --complete <attempt>");
  if (complete !== undefined) for (const { name } of anchor.options) {
    if (p.options.has(name) && name !== "complete" && name !== "archived-entry" && name !== "disposition-log") throw new UsageError(`--complete takes the original target and options from the retained receipt; remove --${name}`);
  }
  const kind = complete === undefined ? str(p, "kind") ?? "local" : "rekor";
  if (kind !== "local" && kind !== "rekor") throw new UsageError(`--kind: unknown anchor kind "${kind}" (local or rekor)`);
  if (kind === "local") for (const name of ["log", "url", "log-key", "log-origin", "publisher-key", "witness", "tsa-url", "tsa-chain", "allow-remote", "allow-public-log"]) if (p.options.has(name)) throw new UsageError(`--${name} goes with --kind rekor`);
  // Rekor: everything is checked before the history is opened for writing.
  // The publisher key: a fresh one for every entry by default (made by the anchor target, then dropped); a fixed one only
  // with --publisher-key <file> (read now, or created once the history is known to be writable).
  let rekor: { url: string; log: RekorLogKey; sigstore: SigstoreEnvironment | undefined; publisherFile: string | undefined; createdPublisher: boolean; publisherKey: ReturnType<typeof loadRekorPublisherKey> | undefined } | undefined;
  if (kind === "rekor" && complete === undefined) {
    const named = str(p, "log") === undefined ? undefined : sigstoreEnvironmentOf(str(p, "log")!);
    if (named !== undefined) for (const name of ["url", "log-key", "log-origin"]) if (p.options.has(name)) throw new UsageError(`--log names the log; --${name} cannot be given with it`);
    if (named === undefined && str(p, "url") === undefined) throw new UsageError("--kind rekor needs --url <url> (the Rekor v2 log's base URL) or --log sigstore|sigstore-staging");
    // A named Sigstore log: the signing config's Rekor v2 log valid now, with the trusted root's key for it.
    const resolved = named === undefined ? undefined : sigstoreRekorWriteLog(named);
    const log = resolved?.log ?? rekorLogKeyOf(p);
    const url = resolved?.url ?? str(p, "url")!;
    publicAnchorEndpoint(url);
    if (str(p, "tsa-url") !== undefined) publicAnchorEndpoint(str(p, "tsa-url")!);
    const publisherFile = str(p, "publisher-key") === undefined ? undefined : resolve(str(p, "publisher-key")!);
    const createdPublisher = publisherFile !== undefined && !existsSync(publisherFile);
    rekor = { url, log, sigstore: named, publisherFile, createdPublisher, publisherKey: publisherFile === undefined || createdPublisher ? undefined : loadRekorPublisherKey(publisherFile) };
  }
  // The append waits for another writer's lock instead of failing at once; the anchor target is not asked twice.
  const r = await openOwnerReader(g, { signer, lockTimeoutMs: LOCK_WAIT_MS });
  writableFormat(r.store, "anchor");
  const refusePending = (pending: { attempt: string; journal: string; status?: number }) => new CliError("ANCHOR_ATTEMPT_PENDING",
    `An earlier anchor submission is unresolved. ${anchorRecoveryAdvice(r.path, pending.attempt, pending.journal, pending.status)}`, pending);
  const checkPending = (atHandoff = false) => {
    const state = r.store.state();
    const logs = candidateLogs(r.path, state.eventHistoryHashes[0], irontrellisHome()).map(c => c.log);
    const explicit = str(p, "disposition-log");
    if (explicit) logs.push(resolve(explicit));
    const pending = pendingAnchorAttempt(r.path, state, logs);
    if (pending && atHandoff) throw new EngineError("ANCHOR_ATTEMPT_PENDING", "An earlier anchor submission is unresolved.", pending);
    if (pending) throw refusePending(pending);
  };
  if (rekor && complete === undefined) checkPending();
  const recovery = complete === undefined ? undefined : readAnchorReceipt(r.path, r.state, complete, () => overrideLogPath({
    historyPath: r.path, history: { historyId: r.state.eventHistoryHashes[0]! },
    ...(str(p, "disposition-log") === undefined ? {} : { explicitLog: str(p, "disposition-log")! })
  }), archivePath);
  if (recovery) rekor = { url: String(recovery.packet.receipt.url), log: rekorLogKey(recovery.packet.origin, recovery.packet.logKey),
    sigstore: undefined, publisherFile: undefined, publisherKey: undefined, createdPublisher: false };
  const uses = usesOf(p, [["anchor --allow-remote", "allow-remote"], ["anchor --allow-public-log", "allow-public-log"]]);
  // Both checks precede publisher creation and every target handoff, including a plain local anchor.
  const ceremony = cosignOf(g);
  const directory = ceremony && (recovery || (rekor && uses.length)) ? ceremony : undefined;
  const policy = ownerPolicyAt(r.state, r.state.head.position + 1);
  const cosignAdvice = () => {
    const action = complete === undefined ? "--kind rekor" : `--complete ${shellWord(complete)}`;
    const options = anchor.options.filter(option => option.name !== "kind" && option.name !== "complete" &&
      (option.kind === "boolean" ? flag(p, option.name) : p.options.has(option.name)))
      .map(option => option.kind === "boolean" ? `--${option.name}` : `--${option.name} ${option.value ?? "<value>"}`);
    const command = ["irontrellis anchor", action, ...options, "--history <history>", "--cosign-dir <private-directory>"].join(" ");
    return `Keep your original option values and add the private signing directory: ${command}.`;
  };
  if (!directory && (uses.length > 0 || recovery?.dispositions.length) && effectiveThreshold(policy, "OVERRIDE_DISPOSITION_RECORDED") > 1) {
    throw new CliError("CONTROL_AUTHORIZATION_INVALID", `Recording the override disposition requires additional owner signatures. ${cosignAdvice()}`, { reason: "DISPOSITION_SIGNATURE_REQUIRED" });
  }
  const required = effectiveThreshold(policy, "ANCHOR_RECORDED");
  if (required > 1 && !directory) {
    const plainAdvice = kind === "local"
      ? "Local anchoring in this release supports only one owner signature, even with --cosign-dir."
      : "Plain loopback Rekor anchoring in this release supports only one owner signature, even with --cosign-dir.";
    const advice = recovery || (rekor && uses.length) ? cosignAdvice() : plainAdvice;
    throw new CliError("CONTROL_AUTHORIZATION_INVALID",
      `Recording this anchor requires ${required} owner signatures. ${advice}`,
      { reason: "ANCHOR_SIGNATURES_REQUIRED", required });
  }
  const event = { type: "ANCHOR_RECORDED" as const, id: "anchor:eligibility", timestamp: Math.max(Date.now(), r.state.head.canonicalTime), data: {} };
  const rule = controlRuleAt(r.state, event, r.state.head.position + 1);
  const canSignAlone = eligibleSigners(event, rule).some(key => key.keyId === signer.keyId && key.credential === signer.credential &&
    key.scheme === signer.scheme && key.counts && key.class === "HUMAN");
  if (!canSignAlone && !directory) throw new CliError("CONTROL_AUTHORIZATION_INVALID",
    "Anchoring requires an eligible human owner key in force. Select the current owner key before submitting to the target.",
    { reason: "ANCHOR_SIGNER_INELIGIBLE", keyId: signer.keyId });
  if (rekor?.createdPublisher === true) rekor.publisherKey = createRekorPublisherKey(rekor.publisherFile!);
  // Part (f): the TSA to ask: --tsa-url with --tsa-chain, else the named Sigstore environment's (pinned signing config).
  if ((str(p, "tsa-url") === undefined) !== (str(p, "tsa-chain") === undefined)) throw new UsageError("--tsa-url and --tsa-chain go together");
  const timestamp = rekor === undefined ? undefined : str(p, "tsa-url") !== undefined ? { url: str(p, "tsa-url")!, authorities: [tsaChainOf(str(p, "tsa-chain")!)] }
    : rekor.sigstore !== undefined ? sigstoreTimestampAuthority(rekor.sigstore) : undefined;
  // Part (d): the newest earlier anchor of this history in the same log, whose checkpoint the new one must extend.
  const prior = rekor === undefined ? undefined : verifyRekorAnchors(r.state, { logs: [rekor.log] })
    .filter((c) => c.prefix === "PREFIX_OK" && c.report.ok && c.report.format === "rekor-v2" && c.report.log?.origin === rekor!.log.origin && c.report.checkpoint !== null && c.report.logIndex !== null).at(-1);
  const previous = prior === undefined ? undefined : { logIndex: prior.report.logIndex!, checkpoint: { size: prior.report.checkpoint!.size, rootHash: Buffer.from(prior.report.checkpoint!.rootHash.slice(2), "hex") } };
  let dispatched = false;
  const dispatch = (url: string, init: RequestInit) => {
    dispatched = true;
    return globalThis.fetch(url, init);
  };
  let transport = (url: string, init: RequestInit) => {
    if (init.method !== "POST" || !url.endsWith("/api/v2/log/entries")) return dispatch(url, init);
    // Plain loopback Rekor can share a target with an override. Exclude another writer through the start of its POST.
    return r.store.withExclusiveWriter(() => {
      checkPending(true);
      return { reply: dispatch(url, init) };
    }).reply;
  };
  const witnesses = rekor ? witnessesOf(p, rekor.sigstore !== undefined) : [];
  if (rekor && !recovery && !rekor.publisherKey) rekor.publisherKey = freshRekorPublisherKey();
  const target: AnchorTarget = rekor === undefined
    ? localAnchorLog(str(p, "anchors-file") === undefined ? `${r.path}.anchors` : resolve(str(p, "anchors-file")!))
    // A named Sigstore log is remote by definition; it still needs --allow-public-log (guardRekorUrl).
    : rekorAnchor({ baseUrl: rekor.url, log: rekor.log, fetch: (url, init) => transport(url, init), ...(rekor.publisherKey === undefined ? {} : { publisherKey: rekor.publisherKey }), ...(previous === undefined ? {} : { previous }), witnesses, ...(timestamp === undefined ? {} : { timestamp }), allowRemote: flag(p, "allow-remote") || rekor.sigstore !== undefined, allowPublicLog: flag(p, "allow-public-log") });
  const experimental = kind === "rekor";
  const state = r.state, context = anchorContextOf(state);
  // 4ge: --allow-remote and --allow-public-log are overrides. The intent is written before the attestation leaves this
  // machine (sending it is the override's effect); the ANCHOR_RECORDED event and one disposition per flag are then
  // signed against their heads and appended together.
  // O2 (the Coordinator's ruling 20261123T044914Z): this reader was opened before the override context planned the head. An
  // override's anchor is bound to the plan: the state it attests and the file as it is now, before the attestation is signed,
  // and the file again before the submission (a send to the log).
  const bindToPlan = (attested?: ReplayState) => {
    if (!overridePlanned()) return;
    if (attested !== undefined) assertPlannedHead(r.path, attested.head, attested.eventHistoryHashes[0]);
    const now = r.store.state();
    assertPlannedHead(r.path, now.head, now.eventHistoryHashes[0]);
  };
  /**
   * The history moved while a co-signing ceremony waited: mark its prepared request superseded, then refuse as moved. R2
   * (the Coordinator's ruling 20261123T083826Z): a mark that cannot be written is never swallowed; the refusal says so with
   * its own code and names the prepared file to remove.
   */
  const supersedeOrRefuse = (preparedFile: string, moved: unknown): never => {
    let marker: string;
    try {
      ownSeam(OVERRIDE_PLAN, "beforeSupersede")?.(preparedFile); // a test seam only: injects a failed write
      marker = markAnchorDisclosureSuperseded(preparedFile, "OVERRIDE_HISTORY_MOVED");
    } catch (failure) {
      // f22 step 6 (MR-193): the failed write's closed cause (its code or errno), never its message.
      const cause = causeToken(failure);
      throw withFields(new CliError("ANCHOR_DISCLOSURE_SUPERSEDE_FAILED", `The history moved while this anchor's co-signing ceremony waited, and its prepared request could not be marked superseded (${cause}). Remove the prepared request file (preparedFile) so that none of its approvals can be used. The requested operation was not applied. Run the command again.`,
        { prepared: preparedFile, cause, ...(moved instanceof CliError ? { moved: moved.context ?? null } : {}) }), { preparedFile });
    }
    writeStderr(`The anchor disclosure request was marked superseded: ${marker}\n`);
    throw moved;
  };
  const anchorOnce = async (dispositions: readonly SameAppendDisposition[], submitted: (where: string) => void = () => {}, journal?: string) => {
    bindToPlan(state);
    const attestation = recovery?.packet.attestation ?? await attestHead(signer, context.domain, state.head, context.algorithm);
    const attempt = recovery?.packet.attempt ?? dispositions[0]?.intentId ?? randomUUID().replaceAll("-", "");
    const save = !recovery && rekor ? await prepareAnchorReceipt(r.path, state, signer, attempt, attestation, rekor.log,
      guardRekorUrl(rekor.url, { allowRemote: flag(p, "allow-remote") || rekor.sigstore !== undefined, allowPublicLog: flag(p, "allow-public-log") }), dispositions, journal) : undefined;
    let disclosure: AnchorRecord["disclosure"];
    let recheckProposal: (() => void) | undefined;
    let prepared: string | undefined;
    let clock = directory && { deadline: directory.deadline, monotonicDeadline: directory.monotonicDeadline };
    if (!recovery && rekor && journal && dispositions.length) {
      const requestedAt = Date.now();
      const deadline = ceremony?.deadline ?? requestedAt + 3600000;
      const view = readDispositionLog(journal);
      const intentLineHashes = dispositions.map(d => {
        const original = intentSameAppend(view, d.intentId);
        if (!original) throw new CliError("DISPOSITION_INPUT_INVALID", "An anchor intent is missing.");
        return original.lineSha256;
      });
      // The deadline comes first (cosign.ts deadlineFirst): a core refusal once the deadline has passed is COSIGN_TIMEOUT.
      const request = await deadlineFirst(ceremony, () => prepareAnchorDisclosure(state, { attemptId: attempt, operationId: randomUUID(), journalId: anchorJournalId(r.path, journal),
        requesterKeyId: signer.keyId, requestedAt, deadline, dispositions, intentLineHashes, attestation,
        target: { url: guardRekorUrl(rekor.url, { allowRemote: flag(p, "allow-remote") || rekor.sigstore !== undefined, allowPublicLog: flag(p, "allow-public-log") }),
          origin: rekor.log.origin, logKey: rekor.log.publicKey.export({ type: "spki", format: "der" }).toString("base64"),
          publisherKey: publisherSpkiOf(rekor.publisherKey!), witnesses: witnesses.map(w => w.verifierKey),
          tsa: timestamp ? { url: timestamp.url, authorities: timestamp.authorities.map(a => ({ chain: a.chain.map(sha256Hex), validFrom: a.validFrom, validUntil: a.validUntil })) } : null } }));
      clock = { deadline, monotonicDeadline: ceremony?.monotonicDeadline ?? performance.now() + deadline - Date.now() };
      // Q3 (a) (the Coordinator's ruling 20261123T072701Z): the plan is checked again immediately before the requester's
      // approval is signed and, in a ceremony, written to the private directory: a move before this point stores nothing.
      await ownSeam(OVERRIDE_PLAN, "beforeDisclosure")?.();
      bindToPlan();
      // R1: when the wait ends without quorum (a timeout or any collection error), the plan is rechecked in collection's
      // finally path and, if the history moved, the prepared request is marked superseded (or the refusal says it could not be).
      const consent = await deadlineFirst(clock, () => collectAnchorDisclosure(state, request, signer, directory, line => writeStderr(line + "\n"),
        (prepared) => { try { bindToPlan(); } catch (moved) { supersedeOrRefuse(prepared, moved); } }));
      // Q3 (b): a move while the ceremony waited is found by the check before the submission, which then marks the
      // ceremony's prepared request superseded, so none of its approvals can be used.
      prepared = consent.prepared;
      disclosure = { request, approvals: consent.approvals };
      recheckProposal = consent.recheck;
      transport = anchorTransport(r.store, journal, request, consent.approvals, signer, clock.monotonicDeadline, dispatch, consent.recheck,
        { save: save!, previous: previous ? { fromLogIndex: previous.logIndex, fromSize: previous.checkpoint.size,
          fromRootHash: previous.checkpoint.rootHash.toString("base64") } : null });
    }
    let receipt: Awaited<ReturnType<AnchorTarget["submit"]>>;
    if (recovery) receipt = recovery.packet.receipt;
    else {
      try { bindToPlan(); } catch (error) {
        if (prepared !== undefined) supersedeOrRefuse(prepared, error);
        throw error;
      }
      try {
        receipt = await target.submit(attestation, context);
      } catch (error) {
        if (!dispatched && error instanceof EngineError && error.code === "ANCHOR_ATTEMPT_PENDING")
          throw refusePending(error.detail as { attempt: string; journal: string });
        if (dispatched && journal) {
          if (error instanceof EngineError && (error.detail as { reason?: string } | undefined)?.reason === "NOT_CONNECTED")
            // f22 step 6 (MR-193): Core's message stays inside; the code's row explains it (describe), the context names the attempt.
            throw new CliError(computedCliCode(error.code), undefined, { ...(typeof error.detail === "object" && error.detail !== null ? error.detail : {}), attempt, journal, externalOutcome: "not-delivered" });
          let pending: ReturnType<typeof pendingAnchorAttempt>;
          try { pending = pendingAnchorAttempt(r.path, r.store.state(), [journal]); }
          catch (inspectionError) { submitted("anchor delivery is uncertain"); throw inspectionError; }
          const status = pending?.attempt === attempt ? pending.status : undefined;
          const advice = anchorRecoveryAdvice(r.path, attempt, journal, status);
          const outcome = status === undefined ? "Anchor delivery is uncertain." : `Rekor answered HTTP ${status}.`;
          submitted(outcome);
          throw new CliError(computedCliCode(error instanceof EngineError ? error.code : "ANCHOR_LOG_UNAVAILABLE"),
            `${describe(error instanceof EngineError ? error.code : "ANCHOR_LOG_UNAVAILABLE", undefined, error instanceof EngineError ? error.detail : undefined)} ${outcome} ${advice}`,
            { ...(error instanceof EngineError && typeof error.detail === "object" ? error.detail : {}), attempt, journal, recoveryAdvice: advice });
        }
        if (error instanceof EngineError || error instanceof IronTrellisError) throw error;
        throw new CliError("ANCHOR_LOG_UNAVAILABLE", `${target.name} could not be reached or written (${String((error as { code?: unknown } | null)?.code ?? (error instanceof Error ? error.name : "error"))})`);
      }
      submitted(`the head attestation was submitted to ${target.name}${target.location === undefined ? "" : ` (${target.location})`}`);
    }
    const anchoredAt = recovery?.packet.anchoredAt ?? Date.now();
    const packet = recovery?.packet ?? save?.(receipt, anchoredAt);
    const eventId = packet ? `event:anchor:${attempt}` : `event:anchor:${anchoredAt}:${state.head.position}`;
    const unsigned = { ...anchorRecordedEvent(attestation, target, receipt, anchoredAt, eventId),
      timestamp: Math.max(Date.now(), anchoredAt, state.head.canonicalTime) };
    // A fresh submission commits at its original head. Completion can record that prefix at the current head.
    let signedId: string | undefined;
    let records: readonly string[] = [];
    const collect = async () => {
      if (!directory || !packet || (recovery && state.events.some(e => e.id === eventId))) return undefined;
      const saved = recovery ?? readAnchorReceipt(r.path, state, attempt, () => journal!);
      return signAnchorRecord(state, { evidence: saved.evidence, ...(disclosure ? { disclosure } : {}) },
        unsigned.timestamp, signer, writerAuthorizer(g, r.path, state.eventHistoryHashes[0]!, directory)!, disclosure?.request.input.operationId);
    };
    const result = await collect().then(batch => r.store.withExclusiveWriter(async (writer: import("@ramex-labs/irontrellis").EventStoreWriter) => {
      const previous = r.store.head();
      if (recovery) {
        const current = r.store.state();
        const existing = current.events.find(e => e.id === eventId);
        if (existing) {
          if (existing.type !== unsigned.type || canonicalEncode(controlEffect(existing.data)) !== canonicalEncode(unsigned.data) ||
              !dispositions.every(d => current.overrideDispositions.get(d.intentId)?.eventId === `event:disposition:${d.intentId}`))
            throw new CliError("HISTORY_CONFLICT", "The anchor identifier already belongs to different evidence.");
          records = dispositions.map(d => `event:disposition:${d.intentId}`);
          return { event: existing, head: current.head };
        }
      }
      if (previous === undefined || previous.hash !== state.head.hash)
        throw new CliError("HISTORY_CONFLICT", "The history moved before the receipt could be recorded.");
      recheckProposal?.();
      if (disclosure && !(await deadlineFirst(clock, () => anchorApprovalQuorum(r.store.state(), disclosure!.request, disclosure!.approvals))))
        throw new CliError("CONTROL_AUTHORIZATION_INVALID", "Anchor disclosure authority changed before commit.");
      if (batch) {
        if (Date.now() >= directory!.deadline || performance.now() >= directory!.monotonicDeadline) throw new CliError("COSIGN_TIMEOUT", "Anchor recording expired before commit.");
        signedId = batch[0]!.id;
        const head = journal && packet ? appendAgainstAnchorIntents(journal, packet.intents, writer, batch, previous, clock) :
          writer.appendAtExpectedHead(batch[0]!, previous);
        records = batch.slice(1).map(e => e.id);
        return { event: batch[0]!, head };
      }
      if (dispositions.length === 0) {
        const event = await signControlEvent(signer, unsigned, context.domain, previous, context.algorithm);
        signedId = event.id;
        return { event, head: writer.appendAtExpectedHead(event, previous) };
      }
      const signed = await signedWithSameAppendDisposition(signer, unsigned, r.store.state(), previous, dispositions, dispositions.map((d) => `event:disposition:${d.intentId}`));
      signedId = signed.event.id;
      if (writer.appendAllAtExpectedHead === undefined) throw new CliError("FAILED", "internal: this store cannot append an anchor and its disposition together");
      const singleBatch = [signed.event, ...signed.records];
      const head = journal && packet ? appendAgainstAnchorIntents(journal, packet.intents, writer, singleBatch, previous, clock) : writer.appendAllAtExpectedHead(singleBatch, previous);
      records = signed.records.map((e) => e.id);
      return { event: signed.event, head };
    })).catch((error: unknown) => {
      // The pin's attestation after the append can fail (an asynchronous signer): the anchor IS recorded, so the
      // answer is WRITTEN_UNATTESTED (exit 4), decided by whether the signed event is in the file.
      const state = signedId === undefined ? undefined : openHistoryStore(r.store.path, { inspect: true, witness: false }).state();
      const recorded = state?.events.some((e) => e.id === signedId) === true;
      if (!recorded && packet) throw new CliError("ANCHOR_RECORD_PENDING",
        `The verified Rekor receipt is retained. Run irontrellis anchor --complete ${attempt} with the same history and disposition log.`,
        { attempt, recoveryAdvice: `Run irontrellis anchor --complete ${attempt} --history ${shellWord(r.path)}${journal ? " --disposition-log " + shellWord(journal) : ""} to record the retained receipt.`, anchoredHead: attestation.head, cause: causeToken(error) });
      throw (recorded ? writtenUnattested(error, { eventId: signedId, head: state!.head }) : undefined) ?? error;
    });
    return { attestation, receipt, result, records, anchoredAt, attempt: packet?.attempt };
  };
  let anchored: Awaited<ReturnType<typeof anchorOnce>>;
  if (recovery) {
    anchored = await anchorOnce(recovery.dispositions, undefined, recovery.journal);
    if (recovery.journal) for (const intent of recovery.packet.intents) {
      try { appendOutcome(recovery.journal, intent.intentId, "done", { eventIds: [anchored.result.event.id, ...anchored.records], head: anchored.result.head }); }
      catch (error) {
        if (!(error instanceof EngineError && error.code === "DISPOSITION_OUTCOME_EXISTS"))
          writeStderr(`The anchor is recorded. Reconcile disposition ${intent.intentId}: ${error instanceof Error ? error.message : String(error)}\n`);
      }
    }
  } else if (uses.length === 0) anchored = await anchorOnce([]);
  else {
    const over = await withOverrides(await historyOverrideContext(p, g, uses, new Set(["kind", "log", "url", "log-origin", "anchors-file"])),
      (o) => anchorOnce(o.sameAppendAll(), (where) => o.markEffect(where), o.logPath), (a) => ({ eventIds: [a.result.event.id, ...a.records], head: a.result.head }));
    for (const warning of over.warnings) writeStderr(`${warning}\n`);
    anchored = over.result;
  }
  const { attestation, receipt, result, anchoredAt } = anchored;
  // The pin after the append: an asynchronous signer (ssh-agent, command) attests it now; an unreachable remote witness only queues.
  try { await r.store.flush(); } catch (error) {
    const unattested = writtenUnattested(error, { eventId: result.event.id, head: result.head });
    if (unattested !== undefined) throw unattested;
    if (!(error instanceof EngineError && ["WITNESS_UNAVAILABLE", "WITNESS_REJECTED", "WITNESS_INVALID_RESPONSE"].includes(error.code))) throw error;
  }
  return {
    json: {
      recorded: "anchor", anchor: target.name, ...(anchored.attempt ? { attempt: anchored.attempt, completedFromReceipt: !!recovery } : {}), ...(experimental ? { experimental: true } : {}), anchoredHead: attestation.head, receipt, eventId: result.event.id, head: result.head,
      ...(anchored.records.length === 0 ? {} : { dispositionEventIds: anchored.records }),
      ...(rekor === undefined ? {} : { rekor: {
        ...rekorSummary(receipt), publisherKey: (receipt as { publisher?: { publicKey?: unknown } }).publisher?.publicKey,
        ...(recovery ? {} : rekor.publisherFile === undefined ? { publisherKeyFresh: true } : { publisherKeyFile: rekor.publisherFile, ...(rekor.createdPublisher ? { publisherKeyCreated: true } : {}) }),
        consistency: consistencyLine(receipt), witnessed: witnessedLine(receipt), ...timestampJson(receipt, timestamp),
        // Where a named Sigstore log's URL and key came from.
        ...(rekor.sigstore === undefined ? {} : { sigstore: { ...sigstoreTrustSource(rekor.sigstore), url: rekor.url } }),
      } }),
    },
    render: (s, out) => {
      out.add(`ANCHORED  position ${attestation.head.position} via ${target.name}`);
      if (rekor !== undefined) {
        const summary = rekorSummary(receipt);
        out.add(`  ${s.paint("rekor   ", "secondary")}  entry ${String(summary.logIndex)} in ${rekor.log.origin} (key ${rekor.log.checkpointKeyId}), inclusion verified under a checkpoint of size ${String(summary.checkpointSize)}`);
        const cs = consistencyLine(receipt);
        if (cs.status === "VERIFIED") out.add(`  ${s.paint("consistent", "secondary")} with the previous anchor in this log (entry ${cs.fromLogIndex}, tree size ${cs.fromSize}): an RFC 9162 proof from its tiles verifies, kept in the receipt`);
        else if (cs.status === "UNAVAILABLE") out.add(s.strong(`  consistency with the previous anchor (entry ${cs.fromLogIndex}) was NOT checked: the log's tiles could not be read (${cs.reason}); the receipt says so`));
        if (timestamp !== undefined) {
          out.add(`  ${s.paint("tsa      ", "secondary")} ${new URL(timestamp.url).host}: ${TSA_DISCLOSURE.replace(/^anchor sends the timestamp authority/, "sent")}`);
          for (const line of timestampRender(timestampLines(receipt), "  ")) out.add(line.includes("no timestamp") ? s.strong(line) : line);
        }
        const wl = witnessedLine(receipt);
        if (wl.status === "CHECKED") out.add(`  ${s.paint("witnesses", "secondary")} the log's latest checkpoint (tree size ${wl.checkpointSize}) extends this entry's tree; cosigned by ${wl.cosigners.length} of the ${witnessesOf(p, rekor.sigstore !== undefined).length} configured witnesses${rekor.sigstore !== undefined && list(p, "witness") === undefined ? " (staging: Sigstore publishes no witness set yet, so none is required)" : ""}${wl.cosigners.length > 0 ? `: ${wl.cosigners.join(", ")}` : ""}`);
        else if (wl.status === "UNAVAILABLE") out.add(`  ${s.paint("witnesses", "secondary")} not checked: ${wl.reason}`);
        if (rekor.sigstore !== undefined) {
          const source = sigstoreTrustSource(rekor.sigstore);
          out.add(`  ${s.paint("sigstore", "secondary")}  ${rekor.url}, from the pinned Sigstore ${rekor.sigstore} TUF documents (targets v${source.targetsVersion}, trusted_root sha256 ${source.trustedRootSha256.slice(0, 16)}…)`);
        }
        if (recovery) out.add("  Recorded the retained receipt without contacting the anchor target.");
        else if (rekor.publisherFile === undefined) out.add(`  ${s.paint("publisher", "secondary")} a fresh key for this write (not kept), so the key doesn't link your entries; the anchored digest and when you anchor are still visible in the public log`);
        else if (rekor.createdPublisher) out.add(`  ${s.paint("publisher", "secondary")} created ${rekor.publisherFile} (a fixed key: every entry it signs is linkable to the others)`);
        out.add(s.strong("  The log accepted this head's attestation; that is all it shows (no time, nothing about the history's content). Tested against Sigstore's staging and production logs and local rekor-tiles logs."));
      }
      out.add(`  ${s.paint("attested", "secondary")}  ${headLine(attestation.head)} by ${attestation.keyId}`);
      out.add(`  ${s.paint("receipt ", "secondary")}  ${JSON.stringify(receipt)}`);
      out.add(`  ${s.paint("event   ", "secondary")}  ${result.event.id} · head now ${headLine(result.head)}`);
      out.add(s.paint(`Anchored at ${formatTime(anchoredAt)}. verify checks that every anchored head stays a prefix of the history.`, "secondary"));
    },
  };
});

/** One Rekor anchor as `anchor verify` and `verify` report it (the same code and the same wording in both). */
const rekorRowOf = (c: RekorAnchorCheck) => ({
  eventId: c.eventId, position: c.anchoredHead.position, prefix: c.prefix, format: c.report.format,
  // Part (d): a proof that does not check fails the anchor; a missing one (first anchor in a log, tiles unreadable) is said, not failed.
  status: (c.prefix === "PREFIX_OK" && c.report.ok && c.consistency.status !== "FAILED" && c.witness.status !== "FAILED" && c.timestamps.attestation.status !== "FAILED" && c.timestamps.checkpoint.status !== "FAILED" ? "VERIFIED"
    : c.report.format === "unrecognized" ? "UNRECOGNIZED" : "FAILED") as "VERIFIED" | "UNRECOGNIZED" | "FAILED",
  log: c.report.log, logIndex: c.report.logIndex, checkpoint: c.report.checkpoint, integratedTime: c.report.integratedTime, consistency: c.consistency, witness: c.witness,
  attestationTimestamp: c.timestamps.attestation, checkpointTimestamp: c.timestamps.checkpoint,
  failures: [...(c.prefix === "PREFIX_OK" ? [] : [`REKOR_HEAD_NOT_A_PREFIX: the anchored head at position ${c.anchoredHead.position} is not in this history`]), ...c.report.failures,
    ...(c.consistency.status === "FAILED" && c.consistency.reason !== undefined ? [c.consistency.reason] : []),
    ...(c.witness.status === "FAILED" && c.witness.reason !== undefined ? [c.witness.reason] : []),
    ...[c.timestamps.attestation, c.timestamps.checkpoint].flatMap((t) => (t.status === "FAILED" && t.reason !== undefined ? [t.reason] : []))],
});
type RekorRow = ReturnType<typeof rekorRowOf>;
/** The lines under one anchor: consistency, the two timestamps, witnesses (and their times), failures. */
const rekorRowLines = (row: RekorRow, stagingWitnesses: boolean, indent: string): string[] => {
  const out: string[] = [];
  const cs = row.consistency;
  if (cs.status === "VERIFIED") out.push(`${indent}consistent with the previous anchor in this log (entry ${cs.fromLogIndex}, tree size ${cs.fromSize}): its proof verifies`);
  else if (cs.status === "UNAVAILABLE") out.push(`${indent}consistency with the previous anchor (entry ${cs.fromLogIndex}) was not checked: the log's tiles could not be read when it was anchored (${cs.reason})`);
  out.push(...timestampRender({ attestation: row.attestationTimestamp, checkpoint: row.checkpointTimestamp }, indent));
  const ws = row.witness;
  if (ws.status === "CHECKED") {
    out.push(`${indent}cosigned by ${ws.cosignedBy.length} of the ${ws.configured} configured witnesses${stagingWitnesses ? " (staging)" : ""}${ws.cosignedBy.length > 0 ? `: ${ws.cosignedBy.join(", ")}` : ""} (a checkpoint of tree size ${ws.checkpointSize} extending this entry's tree)`);
    for (const c of ws.cosignedAt ?? []) out.push(`${indent}witness ${c.name}'s time over that checkpoint: ${c.time} (signed in its cosignature/v1)`);
  } else if (ws.status === "UNAVAILABLE") out.push(`${indent}witnesses not checked: ${ws.reason}`);
  for (const failure of row.failures) out.push(`${indent}${failure}`);
  return out;
};
const REKOR_MEANING = "A verified Rekor anchor shows that the pinned log signed a tree containing an entry over the owner's attestation of that head. The log signs no time; verified RFC 3161 timestamps show the TSA's: the attestation existed by T1, and the log contained the entry by T2. None of this shows anything about the history's content.";

/**
 * `verify`: the history's Rekor receipts, checked offline with anchor verify's code against the trust this release
 * pins: the Sigstore production and staging logs, their timestamp authorities, and the default witness set (no
 * threshold). A receipt from a log outside that trust, or in a shape this release cannot read, is NOT_CHECKED, said
 * plainly (anchor verify --log-key checks it); a receipt from a pinned log that does not verify is a verify failure,
 * REKOR_ANCHOR_UNVERIFIED. `undefined` when the history records no Rekor anchor (verify is then exactly as before).
 */
/** verify's optional Rekor trust, added to the pinned Sigstore trust (read before the history is opened). */
const extraRekorTrustOf = (p: Parsed): Readonly<{ logs: readonly RekorLogKey[]; authorities: readonly PinnedTsa[]; witnesses: readonly RekorWitnessKey[] | undefined }> => {
  const keys = list(p, "log-key") ?? [], origins = list(p, "log-origin");
  if (origins !== undefined && origins.length !== keys.length) throw new UsageError(`--log-origin: give one origin per --log-key (${keys.length}), in the same order`);
  return { logs: keys.map((key, i) => readLogKey(key, origins?.[i])), authorities: (list(p, "tsa-chain") ?? []).map(tsaChainOf), witnesses: list(p, "witness") === undefined ? undefined : witnessesOf(p, false) };
};

export function everydayRekorCheck(state: ReplayState, extra: Readonly<{ logs: readonly RekorLogKey[]; authorities: readonly PinnedTsa[]; witnesses: readonly RekorWitnessKey[] | undefined }> = { logs: [], authorities: [], witnesses: undefined }): Readonly<{ anchors: readonly (RekorRow & Readonly<{ checked: boolean; reason?: string }>)[]; failures: readonly string[] }> | undefined {
  if (!state.events.some((e) => e.type === "ANCHOR_RECORDED" && (e.data as { anchor?: unknown }).anchor === "rekor-v2")) return undefined;
  const logs = [...SIGSTORE_ENVIRONMENTS.flatMap((env) => sigstoreRekorLogs(env).map((l) => l.log)), ...extra.logs];
  const origins = new Set(logs.map((l) => l.origin));
  const checks = verifyRekorAnchors(state, { logs, witnesses: extra.witnesses ?? sigstoreStagingWitnessKeys(), witnessThreshold: 0, unknownTimestampAuthority: "note",
    timestampAuthorities: [...SIGSTORE_ENVIRONMENTS.flatMap((env) => sigstoreTimestampAuthorities(env)), ...extra.authorities] });
  const failures: string[] = [];
  const anchors = checks.map((c) => {
    const row = rekorRowOf(c);
    const event = state.events[c.eventPosition]?.data as { receipt?: { log?: { origin?: unknown } } } | undefined;
    const claimed = event?.receipt?.log?.origin;
    // Outside the trust: a Rekor v2 receipt whose log origin is not trusted (one that claims a trusted origin is judged,
    // so a pinned origin under another key fails), an older shape whose log key is not trusted, or a shape this release
    // cannot read. Receipts sit in owner-signed events, so the claim cannot be changed without breaking the history.
    const outside = c.report.format === "unrecognized" ? "the receipt is in a shape this release cannot read"
      : (c.report.format === "rekor-v2" ? !(typeof claimed === "string" && origins.has(claimed)) : c.report.log === null && c.report.failures.some((f) => f.startsWith("REKOR_LOG_NOT_PINNED:")))
        ? `the receipt's log${typeof claimed === "string" ? ` ${claimed}` : ""} is not one of the Sigstore logs this release pins, nor one given with --log-key`
        : undefined;
    if (outside !== undefined) return Object.freeze({ ...row, checked: false, reason: `not checked: ${outside}` });
    if (row.status !== "VERIFIED") failures.push(`REKOR_ANCHOR_UNVERIFIED: the Rekor anchor at position ${row.position}${row.logIndex === null ? "" : ` (entry ${row.logIndex}${row.log === null ? "" : ` in ${row.log.origin}`})`} does not verify: ${row.failures.join("; ")}`);
    return Object.freeze({ ...row, checked: true });
  });
  return Object.freeze({ anchors: Object.freeze(anchors), failures: Object.freeze(failures) });
}

const anchorVerify = command("anchor verify", "anchor verify (--log-key <file|key> [--log-origin <origin>] … | --log sigstore|sigstore-staging …) [--publisher-key <file>] [--witness <key> …] [--witness-threshold <n>] [--tsa-chain <file> …] [--require-timestamp]",
  "check the receipt of every Rekor anchor the history records against a pinned log key: the log's signed checkpoint and the entry's inclusion proof (offline; exit 1 unless every one verifies)", [], [
  o("log", "list", `${LOG_HELP}; every Rekor v2 log of that environment's trusted root is trusted (an older shard's receipts still verify); repeatable, and combinable with --log-key`, { value: "<name>" }),
  o("log-key", "list", `${LOG_KEY_HELP}; repeat for each log to trust`, { value: "<file|key>" }),
  o("log-origin", "list", `${LOG_ORIGIN_HELP}; one per --log-key, in order`, { value: "<origin>" }),
  o("publisher-key", "string", "also require Rekor v2 entries to be signed by this publisher key (a PEM private key file, as anchor uses)", { value: "<file>" }),
  o("witness", "list", WITNESS_HELP, { value: "<key>" }),
  o("tsa-chain", "list", `${TSA_HELP}; repeatable. With --log sigstore or sigstore-staging, that trusted root's authorities are pinned too`, { value: "<file>" }),
  o("require-timestamp", "boolean", "fail an anchor unless both of its receipt's RFC 3161 timestamps verify: over the attestation (it existed by that time) and over the inclusion checkpoint (the log contained the entry by that time)"),
  o("witness-threshold", "string", "how many of the configured witnesses must have cosigned a checkpoint that extends each entry's tree (default 0: none required, because production witnesses do not exist yet)", { value: "<n>" }),
], async (p, g) => {
  positionals(p, []);
  const logs = rekorLogKeysOf(p);
  const witnesses = witnessesOf(p, (list(p, "log") ?? []).length > 0);
  const thresholdText = str(p, "witness-threshold");
  if (thresholdText !== undefined && !/^(0|[1-9][0-9]{0,2})$/.test(thresholdText)) throw new UsageError("--witness-threshold: a whole number of witnesses");
  const witnessThreshold = thresholdText === undefined ? 0 : Number(thresholdText);
  if (witnessThreshold > witnesses.length) throw new UsageError(`--witness-threshold ${witnessThreshold}: only ${witnesses.length} witnesses are configured`);
  // MR-467: on verify the publisher key is a trust anchor: read under the trusted-input rule; a file that cannot be opened keeps
  // Core's own refusal (loadRekorPublisherKey).
  const publisherKeys = str(p, "publisher-key") === undefined ? undefined : [publisherSpkiOf(trustedPublisherKey(resolve(str(p, "publisher-key")!)))];
  const r = await openReader(g);
  const timestampAuthorities = [...(list(p, "tsa-chain") ?? []).map(tsaChainOf), ...[...new Set((list(p, "log") ?? []).map(sigstoreEnvironmentOf))].flatMap((env) => sigstoreTimestampAuthorities(env))];
  const checks = verifyRekorAnchors(r.state, { logs, witnesses, witnessThreshold, timestampAuthorities, requireTimestamp: flag(p, "require-timestamp"), ...(publisherKeys === undefined ? {} : { publisherKeys }) });
  const rows = checks.map(rekorRowOf);
  const ok = rows.length > 0 && rows.every((row) => row.status === "VERIFIED");
  const error = ok ? undefined : rows.length === 0
    ? { code: "NO_REKOR_ANCHORS", message: "the history records no Rekor anchor" }
    : { code: "REKOR_ANCHOR_UNVERIFIED", message: `${rows.filter((row) => row.status !== "VERIFIED").length} of ${rows.length} Rekor anchors did not verify` };
  return {
    json: { ok, logs: logs.map((l) => ({ origin: l.origin, checkpointKeyId: l.checkpointKeyId })), anchors: rows, ...(error === undefined ? {} : { error }) },
    render: (s, out) => {
      out.add(`${ok ? "VERIFIED" : s.strong("NOT VERIFIED")}  ${rows.length} Rekor ${rows.length === 1 ? "anchor" : "anchors"} against ${logs.map((l) => `${l.origin} (key ${l.checkpointKeyId})`).join(", ")}`);
      const staging = (list(p, "log") ?? []).length > 0 && list(p, "witness") === undefined;
      for (const row of rows) {
        out.add(`  ${row.status.padEnd(12)}  position ${row.position} · ${row.format}${row.logIndex === null ? "" : ` · entry ${row.logIndex}`}${row.checkpoint === null ? "" : ` · checkpoint size ${row.checkpoint.size}`}`);
        for (const line of rekorRowLines(row, staging, "    ")) out.add(line);
      }
      if (error !== undefined) out.add(`  ${s.strong(error.code)}  ${error.message}`);
      out.add(s.paint(REKOR_MEANING, "secondary"));
    },
    exit: ok ? 0 : 1,
  };
});

const doctorCommand = command("doctor", "doctor [<history>] [--as-agent] [--offline] [--hook-config <file>]",
  "audit owner-key custody and the deployment, read-only: who holds each key, whether this OS user can read or use it, hooks and their protect list, witnesses, pre-rotation, history size, platform (exit 1 on FAIL or HOOKS_FAIL_OPEN, 2 on usage error, 3 if missing history is the only FAIL)",
  ["history"], DOCTOR_OPTIONS, (p, g) => runDoctor(p, g));


// ---------------------------------------------------------------- co-signing (ROADMAP-RC3 1.1(b))

/** What a co-signer is shown before signing: the whole canonical event and its context, and what is and is not verified. */
const describePrepared = (c: CheckedPrepared): string[] => {
  const d = c.doc as Record<string, unknown>, head = d.previousHead as { hash?: string; position?: number } | undefined;
  const signers = (d.signers as readonly { keyId: string; counts?: boolean }[] | undefined) ?? [];
  return [
    ...(c.operation ? [
      `  operation  ${c.operation.operationId} · ${c.operation.totalRounds} rounds · expires ${new Date(c.operation.deadline).toISOString()}`,
      `  requester  ${c.operation.requesterKeyId} · ${String(d.commandId)}`,
      ...(c.operation.initialRecovery ? [`  verified starting approvals    ${[
        c.operation.initialRecovery.data.controlAuthorization,
        ...((c.operation.initialRecovery.data.additionalControlAuthorizations ?? []) as readonly { keyId: string }[]),
      ].filter(Boolean).map(entry => (entry as { keyId: string }).keyId).join(", ") || "none"}`] : []),
      ...(c.operation.remoteProofs ? [`  required recovery proofs      ${c.operation.remoteProofs.join(", ")}`] : []),
      ...(c.operation.effects[0]?.type === "WITNESSES_BOUND" ?
        (c.operation.effects[0].data.witnesses as readonly { url: string; verifierKey: string; registration?: unknown }[]).map(w =>
          `  bind witness  ${w.url} · ${w.verifierKey} · ${w.registration ? "verified registration receipt" : "offline binding requested without a registration receipt"}`) : []),
      ...(c.operation.lossWitnesses ?? []).map(w => {
        const head = w.receipt.entry.kind === "HEAD" ? w.receipt.entry.signedStatement.statement.head : undefined;
        const bound = (c.operation!.effects[0]!.data.verifierKeys as readonly string[]).includes(w.verifierKey);
        return `  remove ${bound ? "bound" : "side-configured"} witness  ${w.url} · ${w.verifierKey} · witnessed position ${head?.position} · ${head?.hash}`;
      }),
      ...c.operation.effects.map((event, i) => `  ${i + 1 <= c.operation!.signedPrefix.length ? "verified prefix" : "proposed effect"} ${i + 1}  ${canonicalEncode(c.operation!.signedPrefix[i] ?? event)}`),
      ...(c.outgoingOwners ? [`  retiring owners         ${c.outgoingOwners.join(", ")}`] : []),
      ...(c.commitmentPolicies ? [
        `  current owner policy    ${canonicalEncode(c.commitmentPolicies.outgoing)}`,
        `  proposed owner policy   ${canonicalEncode(c.commitmentPolicies.incoming)}`,
      ] : []),
      ...c.operation.effects.filter(event => event.type === "OVERRIDE_DISPOSITION_RECORDED")
        .map(event => `  notice     ${noticeForPath(String(event.data.path))!.text}`),
    ] : []),
    `  event      ${c.event.type}  ${c.event.id}  at ${new Date(c.event.timestamp).toISOString()}`,
    `  canonical  ${canonicalEncode(c.event as never)}`,
    `  history    ${String(d.historyId)}`,
    `  domain     ${canonicalEncode(d.domain as never)}`,
    `  after head position ${String(head?.position)}  ${String(head?.hash)}`,
    `  needs      ${String(d.required)} owner signature(s); may sign: ${signers.map((s) => `${s.keyId}${s.counts === false ? " (does not count)" : ""}`).join(", ")}`,
    ...(Array.isArray(d.signed) ? [`  signed     already by ${(d.signed as string[]).join(", ") || "none"} (in the asking process)`] : []),
    ...(Array.isArray(d.mustSign) ? [`  RECOVERY   ${(d.mustSign as string[]).join(", ")}: committed next key(s), not in force, revealed by this rotation; each must sign (the signature is its proof of possession)`] : []),
    `  asked by   ${String(d.commandId)}; expires ${String(d.expiresAt)}`,
    "  VERIFIED   the challenge bytes: the hash you sign is recomputed from exactly this event, domain and previous head.",
    ...(c.verifiedBase === undefined ? [
      "  NOT VERIFIED that this history, head, owner policy or request is current, genuine or authorized: a matching hash proves neither",
      "             freshness nor authority. Check your own copy (irontrellis status) and who asked before you sign.",
    ] : [
      `  verified base   ${describeBase(c.verifiedBase)} · position ${c.verifiedBase.head.position} · ${c.verifiedBase.head.hash}`,
      `  replay source   ${c.verifiedBase.replaySource}`,
      "  The history ID, domain, head and eligible owner quorum match the independently verified base. Review the proposed event and who requested it.",
    ]),
  ];
};
// MR-268 (1): the one terminal reader of the CLI (resolves the answer before it closes; end of input is "", never a hang).
const readAnswer = (prompt: string): Promise<string> => askOnTerminal(prompt);

/** The dry-run / confirmation text of `irontrellis upgrade` (what changes, who signs, the reader impact). */
/**
 * The Coordinator's torn-line ruling: the upgrade is one append with the guarantees of every append (fail-closed,
 * WRITE_UNCONFIRMED, the documented manual recovery; never an automatic repair). Its failures name that procedure.
 */
const TORN_LINE_PROCEDURE = 'the torn-line procedure: docs/OPERATOR.md §6 "Torn lines and proof-size answers" (its last-newline operation is in docs/reference/operator-monitoring-incidents.md, "Recovery command contracts")';
const upgradeFailure = (error: unknown): unknown => {
  const code = (error as { code?: unknown } | null)?.code;
  // M5 (FABLE-REVIEW-01; found by the scan's one-variable hop): Core's message never leaves. For INVALID_HISTORY only one of Core's
  // fixed reader texts does (MR-318: Core's allow-list, historyReaderText, which replaced the lower-case shape check that let a
  // history's own identifiers through); otherwise a fixed sentence. WRITE_UNCONFIRMED keeps no message at all.
  const coreText = refusalShape.ownData(error, "message");
  const plain = historyReaderText(coreText) ?? "the history file failed verification";
  // MR-346: a line rewritten by another tool is not a torn write: the refusal is explained from its closed fields only
  // (Core's finding and the template's next step, error-output.ts), never "damaged" and never the torn-line procedure.
  const coreDetail = refusalShape.ownData(error, "detail"), lineReason = refusalShape.ownData(coreDetail, "reason"), linePosition = refusalShape.ownData(coreDetail, "position");
  const at = typeof linePosition === "number" && Number.isSafeInteger(linePosition) && linePosition >= 0 ? { position: linePosition } : {};
  if (code === "INVALID_HISTORY" && typeof lineReason === "string" && Object.hasOwn(LINE_REFUSAL_TEMPLATES, lineReason)) {
    // One literal reason per line refusal, so the refusal registry lists each pair (scripts/refusal-registry.json).
    if (lineReason === "DUPLICATE_KEY") return new CliError("INVALID_HISTORY", undefined, { reason: "DUPLICATE_KEY", ...at });
    if (lineReason === "NOT_CANONICAL") return new CliError("INVALID_HISTORY", undefined, { reason: "NOT_CANONICAL", ...at });
    return new CliError("INVALID_HISTORY", undefined, { reason: "LINE_ENDING", ...at });
  }
  if (code === "INVALID_HISTORY") {
    return new CliError("INVALID_HISTORY", `${plain}. If its last line is incomplete (a torn write, for example an interrupted upgrade), stop writers, keep a copy of the damaged file and follow ${TORN_LINE_PROCEDURE}; then run the same irontrellis upgrade again`, (error as { context?: unknown }).context ?? coreDetail);
  }
  if (code === "WRITE_UNCONFIRMED") {
    return new CliError("WRITE_UNCONFIRMED", `the upgrade may or may not have been written. Run irontrellis status before anything else: if the history reads, run the same irontrellis upgrade again (it does nothing if the upgrade is already there, ALREADY_AT_VERSION); if it reports INVALID_HISTORY (an incomplete record), follow ${TORN_LINE_PROCEDURE}`, (error as { context?: unknown }).context);
  }
  return error;
};
const upgradeReasons = {
  "2.2": "version set 2.2 refusal accounting",
  "2.3": "version set 2.3 override dispositions",
  "2.4": "version set 2.4 storage recovery generations and retention policy records",
} as const;
const upgradeCommand = command("upgrade", "upgrade --to 2.2|2.3|2.4 [--dry-run] [--yes] [--reason <text>]",
  "upgrade a format-2 history to a later version set (owner-signed, one-way): 2.2 adds signed counts of rate-limited refusals; 2.3 adds signed override dispositions; 2.4 adds storage recovery generations and defines the retention policy record; releases 1.0.0-rc.2.3 and earlier can no longer open it", [], [
    o("to", "string", "the version set to upgrade to: 2.2, 2.3 or 2.4", { value: "<set>" }),
    o("dry-run", "boolean", "show what the upgrade would do and who must sign; nothing is written"),
    o("yes", "boolean", "upgrade without asking; required when not on a terminal. Read the dry run first"),
    o("reason", "string", `why, recorded in the event (defaults by target: ${Object.values(upgradeReasons).join(", ")})`, { value: "<text>" }),
  ], async (p, g) => {
    positionals(p, []);
    const to = str(p, "to");
    if (to !== "2.2" && to !== "2.3" && to !== "2.4") throw new UsageError("upgrade needs --to 2.2, --to 2.3 or --to 2.4 (the version sets this release upgrades to)");
    if (!flag(p, "dry-run")) refuseOwnerWriteHeapFor(g); // before the plan's read; the dry run reads only
    let reader: Awaited<ReturnType<typeof openReader>>;
    try { reader = await openReader(g); } catch (error) { throw upgradeFailure(error); }
    if (reader.state.format !== TRELLIS2_FORMAT) throw new CliError("FORMAT_READ_ONLY", `${reader.state.format}: only a format-2 history can be upgraded (migrate it first: irontrellis migrate)`);
    const plan = historyUpgradePlan(reader.state, to);
    const lines = upgradeLines(plan);
    if (plan.alreadyAt) {
      return { json: { upgraded: false, reason: "ALREADY_AT_VERSION", plan }, render: (s, out) => { out.add(`NOTHING TO DO  the history is at version set ${plan.current} already`); for (const line of lines) out.add(line); } };
    }
    if (flag(p, "dry-run")) return { json: { dryRun: true, plan }, render: (s, out) => { out.add("DRY RUN  nothing was written"); for (const line of lines) out.add(line); } };
    if (!flag(p, "yes") && process.stdin.isTTY !== true) throw new CliError("UPGRADE_CONFIRMATION_REQUIRED", `not on a terminal: read irontrellis upgrade --to ${to} --dry-run, then pass --yes; nothing was written`);
    if (!flag(p, "yes")) {
      writeStderr(`${lines.join("\n")}\n`);
      if (!/^y(es)?$/i.test((await readAnswer(`Upgrade this history to ${to}? Releases 1.0.0-rc.2.3 and earlier will no longer open it. [y/N] `)).trim())) throw new CliError("UPGRADE_DECLINED", "not upgraded; nothing was written");
    }
    let result: WriteResult;
    try {
      result = await write(g, (w) => { writableFormat(w.reader.store, "upgrade"); return w.owner.upgradeHistoryVersion({ to, reason: str(p, "reason") ?? upgradeReasons[to] }); });
    } catch (error) { throw upgradeFailure(error); }
    return { json: { upgraded: true, from: plan.current, to, eventId: result.eventId, head: result.head, plan },
      render: (s, out) => { out.add(`UPGRADED  version set ${plan.current} → ${to}`); out.add(`  ${s.paint("event", "secondary")}  ${result.eventId}`); for (const line of lines.slice(2)) out.add(line); } };
  });

const cosignCommand = command("cosign", "cosign <prepared.json> --key <owner key file> [--out <file>] [--trusted-history <file> | --trusted-evidence <file> --replay-history <file>] [--yes]",
  "sign another owner's prepared control event (from --cosign-dir) with your owner key: its challenge is recomputed from the event first, and you confirm what you sign", ["prepared"], [
    o("key", "string", "your owner key file, or a key reference file (ssh-agent, Vault Transit, command signer)", { value: "<file>" }),
    o("trusted-history", "string", "your independently obtained exact history. Replay it to check the requested head, domain and owner quorum before signing", { value: "<file>" }),
    id("requester-key-id", "string", "owner key ID independently confirmed as the requester when checking third-party signed evidence", { value: "<keyId>" }),
    o("trusted-evidence", "string", "independently obtained owner-signed head, signed checkpoint or witness head receipt that binds the exact replay base", { value: "<file>" }),
    o("replay-history", "string", "regular history file to replay against --trusted-evidence; may be a supplied copy", { value: "<file>" }),
    o("witness-verifier", "string", "witness verifier key from your own configuration for a --trusted-evidence receipt", { value: "<key>" }),
    o("out", "string", "where to write your entry (default: next to the prepared file, named for the event and your key)", { value: "<file>" }),
    o("yes", "boolean", "sign without asking; required when not on a terminal. Read the printed event and context first"),
  ], async (p) => {
    const [prepared] = positionals(p, ["prepared"], false); // a file path, not an identifier
    const key = str(p, "key");
    if (key === undefined) throw new UsageError("cosign needs --key <your owner key file or key reference>");
    if (!flag(p, "yes") && process.stdin.isTTY !== true) throw new CliError("COSIGN_CONFIRMATION_REQUIRED", "not on a terminal: read the event and its context, then pass --yes to sign it; nothing was signed");
    // One snapshot (Astra 193800Z): the bytes read once are checked, shown, confirmed, signed and reported; a file that
    // changes after it was shown is refused before anything is signed (COSIGN_PREPARED_CHANGED).
    const trusted = str(p, "trusted-history"), evidence = str(p, "trusted-evidence");
    const requesterKeyId = str(p, "requester-key-id");
    const replayFile = str(p, "replay-history"), witnessKey = str(p, "witness-verifier");
    if ((evidence === undefined) !== (replayFile === undefined) || (trusted !== undefined && evidence !== undefined) ||
        ((witnessKey !== undefined || requesterKeyId !== undefined) && evidence === undefined)) {
      throw new UsageError("Choose your own --trusted-history, or give --trusted-evidence with --replay-history and the independent --witness-verifier for a receipt.");
    }
    const source = trusted !== undefined ? { history: trusted } : replayFile === undefined ? undefined :
      { history: replayFile, evidence: evidence!, ...(requesterKeyId ? { requesterKeyId } : {}), ...(witnessKey === undefined ? {} : { witnessKey }) };
    let lines: string[] = [];
    const confirmBinding = async (shown: CheckedPrepared) => {
      lines = describePrepared(shown);
      if (shown.operation || shown.verifiedBase?.signers || !flag(p, "yes")) writeStderr(`${lines.join("\n")}\n`);
      // MR-456: the plain path without the co-signer's own trusted source, where folder permissions are not checked (Windows).
      const notice = shown.operation ? undefined : cosignFolderNotice(source !== undefined);
      if (notice !== undefined) writeStderr(`${notice}\n`);
      if (flag(p, "yes")) return;
      if (!/^y(es)?$/i.test((await readAnswer(shown.operation ? "Approve these ordered effects and stay attached for the signing rounds? [y/N] " : "Sign this event with your owner key? [y/N] ")).trim())) throw new CliError("COSIGN_DECLINED", "not signed");
    };
    if (basename(prepared!).startsWith("anchor-disclosure.")) {
      const done = await signAnchorDisclosure(resolve(prepared!), key, str(p, "out"), source, async (request, base) => {
        writeStderr("Verified base " + describeBase(base) + "\n");
        for (const d of request.input.dispositions) writeStderr(noticeForPath(d.path)!.text + "\n");
        writeStderr("Proposed anchor disclosure and recording rounds:\n" + JSON.stringify(request, null, 2) + "\n");
        if (!flag(p, "yes") && !/^y(es)?$/i.test((await readAnswer("Approve this disclosure and stay for the receipt and disposition rounds? [y/N] ")).trim()))
          throw new CliError("COSIGN_DECLINED", "Anchor disclosure declined.");
      });
      return { json: done, render: (_s, out) => out.add("SIGNED  anchor disclosure " + done.attemptId) };
    }
    if (basename(prepared!).startsWith("disclosure.")) {
      const done = await signWitnessDisclosure(resolve(prepared!), key, str(p, "out"), source, async (request, base) => {
        writeStderr("Verified base " + describeBase(base) + "; replay source " + base.replaySource + "\n");
        for (const disposition of request.dispositions) writeStderr(noticeForPath(disposition.path)!.text + "\n");
        writeStderr("Witness registration disclosure and planned effects:\n" + JSON.stringify(request, null, 2) + "\n");
        if (!flag(p, "yes") && !/^y(es)?$/i.test((await readAnswer("Authorize disclosure to this witness and stay for the binding rounds? [y/N] ")).trim()))
          throw new CliError("COSIGN_DECLINED", "Witness disclosure declined.");
      });
      return { json: done, render: (_s, out) => { out.add("SIGNED  witness disclosure " + done.attemptId); for (const line of lines) out.add(line); } };
    }
    const done = await cosignFlow(resolve(prepared!), key, str(p, "out"), confirmBinding, source);
    const checked = done.checked;
    const d = checked.doc as Record<string, unknown>;
    return {
      json: { signed: done.eventId, keyId: done.keyId, entry: done.written, type: checked.event.type, historyId: d.historyId, previousHead: d.previousHead, required: d.required, challengeHash: checked.challengeHash, challengeVerified: true, contextVerified: checked.operation !== undefined, ...(checked.operation ? { operationId: checked.operation.operationId, totalRounds: checked.operation.totalRounds, signedRounds: done.signedRounds } : {}), ...(checked.verifiedBase === undefined ? {} : { verifiedBase: checked.verifiedBase, quorumVerified: true }) },
      render: (s, out) => { out.add(`SIGNED  ${checked.event.type} ${done.eventId} with ${done.keyId}`); out.add(`  ${s.paint("entry", "secondary")}      ${done.written}`); for (const line of lines) out.add(line); },
    };
  });

/** 4ge: the read relaxations of the question commands are overrides recorded in the disposition log (no history event). */
const questionOverrides = (c: Command): Command => withLogOverrides(c, [[`${c.name} --allow-unpinned`, "allow-unpinned", true], [`${c.name} --no-witness`, "no-witness", true]]);
/** 4ge: verify's relaxations (read only) and --accept-rollback (it re-pins: pin-only), and repin --accept-rollback. */
const verifyLogged = withLogOverrides(verify, [
  ["verify --allow-unpinned", "allow-unpinned", true], ["verify --no-remote", "!remote", true], ["verify --allow-unreachable-witness", "allow-unreachable-witness", true],
  ["verify --accept-missing-anchor-entries", "accept-missing-anchor-entries", true], ["verify --accept-rollback", "accept-rollback", false],
]);
/** F1C: --report-lines is read only, so it is refused with any of verify's overrides before a disposition is written. */
const verifyWithOverrides: Command = Object.freeze({
  ...verifyLogged,
  run: (p: Parsed, g: Global) => {
    if (flag(p, "accept-rollback") && isContinuityDirectoryHistory(historyPath(g))) {
      throw new CliError("CONTINUITY_DIRECTORY_OPTION", "A Continuity 0.3 directory opens read-only. Run verify without --accept-rollback to check its manifest head.");
    }
    if (flag(p, "report-lines")) {
      const used = ["allow-unpinned", "allow-unreachable-witness", "accept-missing-anchor-entries", "accept-rollback"].filter((name) => flag(p, name));
      if (p.options.get("remote") === false) used.push("no-remote");
      if (used.length > 0) throw new UsageError(`--report-lines is read only and takes none of verify's overrides (--${used.join(", --")}); nothing was done`);
    }
    return verifyLogged.run(p, g);
  },
});
const repinWithOverrides = withLogOverrides(repin, [["repin --accept-rollback", "accept-rollback", false]]);

// ---------------------------------------------------------------- f25: the sign-in briefing's light part (MR-243: kept in this
// module, which every command loads anyway, so the ordinary command resolves no module of its own for it). The quick
// "already briefed" answer and the command entries of brief and operator-store; briefing-commands.ts does the rest.


const NO_AUTO_STEP = new Set(["brief", "init", "doctor", "operator-store init", "operator-store status", "demo"]);
const REBRIEF_MS = 8 * 60 * 60 * 1000, PARENT_ENTRY_MS = 15 * 60 * 1000, CACHE_LIMIT = 64 * 1024;
const small = (path: string): string | undefined => {
  try { const fd = f25fs.openSync(path, f25fs.constants.O_RDONLY | (f25fs.constants.O_NONBLOCK ?? 0)); try { const s = f25fs.fstatSync(fd); return s.isFile() && s.size <= 64 * 1024 ? f25fs.readFileSync(fd, "utf8") : undefined; } finally { f25fs.closeSync(fd); } } catch { return undefined; }
};
const fresh = (t: unknown, now: number): boolean => typeof t === "number" && now - t <= REBRIEF_MS && t <= now + 60_000;
/** True only when the full step would find this history already briefed: then nothing else is read or loaded. */
function alreadyBriefed(historyId: string, s: Seams): boolean {
  const known = new Set(["platform", "root", "now", "tty", "trace"]);
  if (Object.keys(s).some((k) => !known.has(k))) return false;
  const platform = s.platform ?? process.platform, now = typeof s.now === "number" ? s.now : Date.now();
  const interactive = typeof s.tty === "boolean" ? s.tty : process.stdin.isTTY === true && process.stderr.isTTY === true;
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  const envHome = process.env.IRONTRELLIS_HOME;
  const home = envHome !== undefined && envHome !== "" ? envHome : f25join(f25os.homedir(), ".irontrellis");
  const path = f25join(home, "operator-state.json");
  trace("cache-read", path);
  let cache: { version?: unknown; histories?: Record<string, { sessions?: Record<string, number>; lastTimeRule?: number; lastBuild?: number }>; parents?: { ppid?: unknown; boot?: unknown; key?: unknown; readAt?: unknown; loginUid?: unknown }[] };
  try {
    const fd = f25fs.openSync(path, f25fs.constants.O_RDONLY | (f25fs.constants.O_NOFOLLOW ?? 0) | (f25fs.constants.O_NONBLOCK ?? 0));
    try {
      const st = f25fs.fstatSync(fd);
      if (!st.isFile() || st.nlink !== 1 || st.size > CACHE_LIMIT || (uid !== undefined && (st.uid !== uid || (st.mode & 0o077) !== 0))) return false;
      cache = JSON.parse(f25fs.readFileSync(fd, "utf8"));
    } finally { f25fs.closeSync(fd); }
  } catch { return false; }
  if (cache === null || typeof cache !== "object" || cache.version !== "irontrellis-operator-state/1") return false;
  const hc = cache.histories?.[historyId];
  if (hc === undefined) return false;
  if (!interactive) return fresh(hc.lastBuild, now);
  const root = (p: string): string => typeof s.root === "string" ? f25join(s.root, p) : p;
  if (platform === "linux") {
    const id = (small(root("/proc/self/sessionid")) ?? "").trim();
    if (/^\d+$/.test(id) && id !== "4294967295") {
      let isFile = false;
      try { isFile = f25fs.lstatSync(root("/run/systemd/sessions/" + id)).isFile(); } catch { isFile = false; }
      if (isFile) {
        const record = small(root("/run/systemd/sessions/" + id)) ?? "";
        const login = /^UID=(\d+)$/m.exec(record)?.[1];
        if (login === undefined || (uid !== undefined && Number(login) !== uid)) return false; // sudo, or no logon account: the full step decides
        const boot = (small(root("/proc/sys/kernel/random/boot_id")) ?? "").trim() || "unknown-boot";
        return fresh(hc.sessions?.["linux-logind:" + boot + ":" + id], now);
      }
    }
    const loginuid = (small(root("/proc/self/loginuid")) ?? "").trim();
    if (/^\d+$/.test(loginuid) && loginuid !== "4294967295" && uid !== undefined && Number(loginuid) !== uid) return false;
    return fresh(hc.lastTimeRule, now);
  }
  if (platform === "darwin" || platform === "win32") {
    const boot = String(Math.round((Date.now() - f25os.uptime() * 1000) / 120_000));
    const entry = (cache.parents ?? []).find((e) => e !== null && typeof e === "object" && e.ppid === process.ppid && e.boot === boot && typeof e.readAt === "number" && now - e.readAt < PARENT_ENTRY_MS && now >= e.readAt);
    if (entry === undefined || typeof entry.key !== "string") return false;
    if (platform === "darwin" && typeof entry.loginUid === "number" && entry.loginUid !== uid) return false;
    return entry.key === "time-rule" ? fresh(hc.lastTimeRule, now) : fresh(hc.sessions?.[entry.key], now);
  }
  return false;
}
/** S6: the automatic step, after a command has run and written its output (or its refusal). Never changes the command. */
export async function autoBriefingStep(commandName: string | undefined, io: Readonly<{ stderr: (text: string) => void }>): Promise<void> {
  try {
    if (commandName === undefined || NO_AUTO_STEP.has(commandName)) return;
    const historyId = openedHistory.state?.eventHistoryHashes[0];
    if (historyId === undefined || openedHistory.path === undefined) return;
    if (alreadyBriefed(historyId, seams())) return;
    await (await loadBriefingCommands()).fullBriefingStep(commandName, io);
  } catch { /* S6 item 6: never changes the command */ }
}

// ---------------------------------------------------------------- the command table entries (loaded on every command)
const BRIEF_OPTIONS: readonly OptionSpec[] = Object.freeze([
  { name: "ack", kind: "boolean", help: "mark this briefing as seen (one line in this account's operator records; not signed)" },
  { name: "no-names", kind: "boolean", help: "say \"an operator\" for every account name and id (for output that will leave this computer)" },
  { name: "from", kind: "number", help: "brief from this position instead of the last one you marked as seen", value: "<position>" },
  { name: "known-issues", kind: "boolean", help: "list every open known issue of this release" },
  { name: "exit-status", kind: "boolean", help: "exit 0 when nothing needs anyone, 10 with open items, 20 with an item that needs attention" },
  ...READ_RELAXATION_OPTIONS,
] as OptionSpec[]);
export const BRIEF_COMMANDS: readonly Command[] = Object.freeze([
  command("brief", "brief [--history <path>] [--ack] [--json] [--no-names] [--from <position>] [--known-issues] [--exit-status]",
    "what happened to a history since you last marked a briefing as seen; --ack marks this one as seen", [], BRIEF_OPTIONS, async (p, g) => (await loadBriefingCommands()).runBrief(p, g)),
  ...(process.platform === "win32" ? [] : [
    command("operator-store init", "operator-store init --shared --group <name>", "make the shared operator-record store for a group of accounts (an administrator, as root)", [],
      [{ name: "shared", kind: "boolean", help: "the machine's shared store (the only kind that needs set-up)" }, { name: "group", kind: "string", help: "the group whose members share the store (required)", value: "<name>" }] as OptionSpec[],
      async (p) => (await loadBriefingCommands()).storeInit(p)),
    command("operator-store status", "operator-store status", "which operator-record stores exist on this computer and whether each passes its checks", [], [], async (_p, g) => (await loadBriefingCommands()).storeStatusCommand(g)),
  ]),
]);
export const BRIEF_GROUP_NAMES: readonly string[] = process.platform === "win32" ? ["brief"] : ["brief", "operator-store init", "operator-store status"];

export const COMMANDS: readonly Command[] = Object.freeze([
  init, questionOverrides(status), verifyWithOverrides, quarantineRotation, inspectRotation, repairRotation, repinWithOverrides, migrate, ownerStatus, ownerCommitNextKey, ownerRotateKey, ownerRecover, ownerExportKeyEvents,
  agentCreate, agentTerminate, roleCreate, appoint, unappoint, successionDeclare, succeed, sessionAdmit, epochAdvance,
  grant, delegate, prohibit, revoke,
  questionOverrides(authorize), questionOverrides(why), responsible, questionOverrides(survives), questionOverrides(handover), anchor, anchorVerify, capacityCommand,
  witnessAdd, witnessStatus, witnessSync, witnessRemove, witnessRecoverLock, ...SIGNER_COMMANDS, doctorCommand,
  ...FORMAT2_COMMANDS.map((c) => c.name === "export" ? questionOverrides(c) : c), cosignCommand, upgradeCommand,
  ...DISPOSITIONS_COMMANDS, ...WINDOWS_COMMANDS, ...BRIEF_COMMANDS,
]);
