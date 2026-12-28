/**
 * The command set. Each command declares its usage and options, runs against
 * the history named by `--history` / IRONTRELLIS_HISTORY, and returns one
 * outcome: a JSON document plus a human rendering (and an exit code when the
 * answer itself is the exit status, as with `verify` and `authorize`).
 */
import { withFields, withKeptKey, ownToken } from "./refusal-text.ts";
import { refusalShape } from "./refusal-shape.ts";
import { historyReaderText, LINE_REFUSAL_TEMPLATES } from "@ramex-labs/irontrellis/internal-operator";
import { isUtf8 } from "node:buffer";
import { closeSync, existsSync } from "node:fs";
import { readRegularFileSync, writeAllSync } from "@ramex-labs/irontrellis/platform";
import { basename, resolve } from "node:path";
import { IronTrellisError, noticeForPath, inspectRotationBatch, quarantineRotationBatch, repairRotationBatch, EngineError, LEGACY_FORMAT, TRELLIS2_FORMAT, createLocalDomain, createLocalAttemptOwner, createLocalOwner, generateKeyPair, loadNextOwnerKeyFile, loadOwnerKeyFile, localAnchorLog, isContinuityDirectoryHistory, openHistoryStore, ownerKeyPathFor, ownerKeysAt, ownerPolicyAt, controlThreshold, type ReplayState, type CanonicalEvent, successionsInProgress, rotationCheckpointMissing, snapshotReaderCoverage, canonicalEncode, rateCountsOf, pendingRateCounts, rateCountPendingPathFor, rateCountOverflow, acceptsRateCounts, historyVersionSetOf, historyUpgradePlan, type RateCountSummary, type Action, type AuthorizationDomain, type HistoryFormat, type HistoryStore, type SignatureScheme, type WriteResult, type AnchorTarget, type SameAppendDisposition, verifyHistory, prEffective } from "@ramex-labs/irontrellis";
import { refusalBucketStatus } from "@ramex-labs/irontrellis/runtime";
import { UsageError, flag, list, need, num, positionals, str, type OptionSpec, type Parsed } from "./args.ts";
import { CliError, LOCK_WAIT_MS, alreadyRecorded, writeStderr, READ_RELAXATION_OPTIONS, capacity, writableFormat, codeOf, evaluationTime, historyPath, observe, openReader, optionalTime, parseAmount, parseTime, profileOf, queryAt, readNotes, readRelaxationOf, submitQueued, write, writtenUnattested, type Global, type Writer } from "./history.ts";
import { describeBase } from "./cosign-base.ts";
import { signAnchorDisclosure, signWitnessDisclosure, cosignFlow, cosignFolderNotice, type CheckedPrepared } from "./cosign.ts";
import { recoveryWarning } from "./upgrade-notice.ts";
import { messageRow } from "./messages.ts";
import { noteUnmetWitnessMinimum, refuseMissing, offerRecoveryUpgrade, openNewFileAtName, strayNote, strayOf, refuseOwnerWriteHeap, refuseOwnerWriteHeapFor, openedHistory, seams, trace, loadBriefingCommands, type Seams } from "./history.ts";
import * as f25fs from "node:fs";
import * as f25os from "node:os";
import { join as f25join } from "node:path";
import { dispositionsLine, dispositionsSummary, newHistoryOverrideContext, upgradeLines, withLogOverrides, withOverrides } from "./overrides.ts";
import { shellWord, type Lines, type Style } from "./output.ts";
import { handoverReport, patternLike, permissionsStartingLater, prohibitionsInForce } from "./report.ts";
import { limitsByName } from "./report.ts";
import { SIGNER_COMMANDS, SIGNER_OPTIONS, custodyLine, successCustodyLine, inlineReference, publicKeyFlag, readReferenceFile } from "./custody.ts";
import { DOCTOR_OPTIONS, runDoctor } from "./doctor.ts";
import { identityOfFile, type Identity } from "./identity.ts";
import { FORMAT2_COMMANDS, REFUSAL_OPTIONS, format2Status, recordRefusal } from "./format2.ts";
import { DISPOSITIONS_COMMANDS } from "./dispositions-commands.ts";
import { WINDOWS_COMMANDS } from "./windows-commands.ts";
import { grantLimits, headLine, ownerKeyBackup, pinLine, renderAuthorize, renderCapacity, renderHandover, renderOwnerKeyWarnings, renderProhibitions, renderResponsible, renderStatus, renderSurvives, renderWhy, type Status } from "./render.ts";
import { type Command, TIME, checkNewId, checkpointDueLine, command, cosignedCheckpointDue, failureCode, id, o, readAnswer, written } from "./command-parts.ts";
import { anchor, anchorVerify } from "./anchor-commands.ts";
import { verify } from "./verify-command.ts";
import { nextKeyView, ownerCommitNextKey, ownerExportKeyEvents, ownerRecover, ownerRotateKey, ownerStatus } from "./owner-commands.ts";
import { witnessAdd, witnessRecoverLock, witnessRemove, witnessStatus, witnessSync } from "./witness-commands.ts";
import { migrate } from "./migrate-command.ts";

export { type Command, type Outcome } from "./command-parts.ts";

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
  o("max-transactions", "number", "transaction count ceiling (the coding-agent hook does not count calls)", { value: "<n>" }),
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

// ---------------------------------------------------------------- history lifecycle

const ONE_WITNESS_WARNING = "WARNING  This history has one witness. If it can't be reached, within a minute no command can change this history, not even to stop an agent; if it is gone for good, the history can stay locked. Bind a second witness (irontrellis witness add <url> --verifier-key <key> --quorum 2), or create the history with --no-require-on-open.";
const init = command("init", "init --history <file> [--for gateway] [--owner <id>] [--controller <id>] [--max-events <n>] [--max-state-records <n>] [--checkpoint-every <n>] [--session-time-horizon <ms>] [--owner-key-ref <file> | --signer ssh-agent|command --public-key <key> [signer options] | --signer vault-transit --vault-addr <url> --vault-key <name> [--vault-mount <path>] [--vault-key-version <n>] [--vault-namespace <ns>] [--vault-ca-file <file>] [--vault-token-file <file>]] [--no-next-key | --next-public-key <key> | --next-key-ref <file>] [--reuse-existing-key] [--witness <url> --verifier-key <key> [--token <token>] [--mode sync|async] [--no-require-on-open]]", "create a history, its owner key (a key file, or a key held by an ssh-agent, a Vault Transit key or a command signer) and its committed next key, bound to a remote witness from its first write", [], [
  o("for", "string", "gateway: make a history that an MCP gateway can serve too (irontrellis-mcp-gateway create <new-folder> --history <file> --agent <name> ...); without it only the hook and the command line can use it. It cannot be changed later", { value: "gateway" }),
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
  o("next-public-key", "string", "commit to this next key (ssh-ed25519 AAAA… or 0x + 64 hex) whose private half you keep elsewhere: IronTrellis never receives it and writes nothing for it", { value: "<key>" }),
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
  const madeFor = str(p, "for");
  if (madeFor !== undefined && madeFor !== "gateway") throw new UsageError('--for takes one value: gateway');
  // Called by name: the scan of write routes (f5-q-heap-routes) knows a creating route by its call.
  const createOwner = (options: Parameters<typeof createLocalOwner>[0]) => madeFor === "gateway" ? createLocalAttemptOwner(options) : createLocalOwner(options);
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
  if (p.options.has("owner-key-ref") && (p.options.has("signer") || p.options.has("public-key"))) throw new UsageError("give the owner key once: --owner-key-ref <file> or --signer <kind> --public-key <key>");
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
  if (uses.length === 0 && str(p, "disposition-log") !== undefined) throw new UsageError("--disposition-log goes with an override (--reuse-existing-key, --no-next-key, --no-require-on-open, --allow-insecure-http).");
  const create = (genesisDispositions: readonly SameAppendDisposition[]) => createOwner({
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
    const { code, context } = codeOf(error);
    // The file was not there when the creation began (HISTORY_EXISTS comes first), so what is there now is this creation, cut off.
    if (code === "WRITE_UNCONFIRMED") throw withFields(new CliError(code, undefined, { ...(context as object | undefined), creationCut: true }), { history: historyFile });
    throw writtenUnattested(error, undefined, { committedOnly: true }) ?? error;
  });
  let owner: Awaited<ReturnType<typeof create>>;
  if (uses.length === 0) owner = await create([]);
  else {
    const over = await withOverrides(newHistoryOverrideContext(p, historyFile, uses, new Set(["for", "deployment", "max-events", "max-state-records", "checkpoint-every", "session-time-horizon", "scheme", "mode", "key-id"])),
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
  noteUnmetWitnessMinimum(owner);
  // One witness under requireOnOpen: without its answer no owner write opens the history (docs/reference/witness-operations.md §6.4).
  if (witnessState?.policy.requireOnOpen === true && witnessState.policy.witnesses.length === 1) writeStderr(`${ONE_WITNESS_WARNING}\n`);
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
    ...(madeFor === undefined ? {} : { for: madeFor }),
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
      out.add(`  ${s.paint("historyId ", "secondary")}  ${historyId} (set it as "historyId" in the hook's config)`);
      out.add(`  ${s.paint("head      ", "secondary")}  ${headLine(head)}`);
      if (madeFor === "gateway") out.add(`  ${s.paint("made for  ", "secondary")}  an MCP gateway too: irontrellis-mcp-gateway create <new-folder> --history ${historyFile} --agent <new name> --server <name> -- <program>`);
      if (result.ownerKeyFile !== null && result.ownerKeyHolder === "reference") out.add(`  ${s.paint("owner key ", "secondary")}  ${result.ownerKeys.join(", ")} held by ${result.ownerKeySigner} · ${result.ownerKeyFile} is a reference (no secret; mode 0600)`);
      else if (result.ownerKeyFile !== null) out.add(`  ${s.paint("owner key ", "secondary")}  ${result.ownerKeyFile} (${result.ownerKeys.join(", ")}; mode 0600 — keep it private)`);
      if (result.maxEvents !== null) out.add(`  ${s.paint("capacity  ", "secondary")}  ${result.maxEvents} events`);
      if (result.sessionTimeHorizonMs !== null) out.add(`  ${s.paint("horizon   ", "secondary")}  sessions may run ${result.sessionTimeHorizonMs} ms past the latest owner event (A-179); a FIXED_WINDOW budget whose window is that long or shorter can be outrun by a session alone (A-179.4)`);
      for (const w of result.witnesses) out.add(`  ${s.paint("witness   ", "secondary")}  ${w.url} · bound in the history from position 2${result.unwitnessedEvents === 0 ? " · holds the head" : " · head queued (irontrellis witness sync)"}`);
      if (result.nextKeyFile !== null && nextKeyReference !== undefined) out.add(`  ${s.paint("next key  ", "secondary")}  committed · held by ${custodyLine(loadNextOwnerKeyFile(result.nextKeyFile))} · ${result.nextKeyFile} is a reference`);
      else if (result.nextKeyFile !== null) out.add(`  ${s.paint("next key  ", "secondary")}  ${result.nextKeyFile} (mode 0600 — the only key that can rotate the owner key)`);
      else if (result.nextKeyCommitted) out.add(`  ${s.paint("next key  ", "secondary")}  committed${nextPublicKey === undefined ? "" : " · public key only (IronTrellis did not receive its private half)"}`);
      else out.add(`  ${s.paint("next key  ", "secondary")}  none (irontrellis owner commit-next-key adds one)`);
      renderOwnerKeyWarnings(s, out, result.warnings);
      out.add(ownerKeyBackup(historyFile, result.custody));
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
  // Not revoked, but outside its own times: authorize answers EXPIRED or NOT_YET_VALID. "grants live" counts it (the old-history corpus pins that count).
  const at = evaluationTime(g);
  const outsideTime = authorities.filter((a) => a.grant.kind === "PERMISSION" && a.revocationEventId === undefined && ((a.grant.constraints.notBefore ?? at) > at || (a.grant.constraints.expiresAt ?? Infinity) <= at)).length;
  const inForce = prohibitionsInForce(state, at), notInForce = counts.prohibitions - inForce.length;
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
      migratedFrom: state.genesis.migratedFrom ?? null, counts, prohibitionsInForce: inForce, ...(st.format2 ?? {}), readOnly: st.readOnly ?? null, ok: v.ok, failures: v.failures, notes: v.notes,
      ...(outsideTime === 0 ? {} : { grantsOutsideTheirTime: outsideTime }),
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
      if (outsideTime > 0) out.add(`  grants live counts every grant nobody revoked: ${outsideTime} of them ${outsideTime === 1 ? "is" : "are"} expired or not yet valid`);
      if (notInForce > 0) out.add(`  prohibitions counts every prohibition ever recorded: ${notInForce} of them ended or ${notInForce === 1 ? "was" : "were"} revoked (a revoked one also counts under grants revoked)`);
      if (warning !== undefined) out.add(warning);
      if (versionLine !== undefined) out.add(versionLine.text);
      { const line = dispositions === undefined ? undefined : dispositionsLine(dispositions); if (line !== undefined) out.add(line); }
      if (rateLimited !== undefined) for (const line of rateLimitedLines(rateLimited)) out.add(line);
      if (due !== undefined) out.add(s.strong(checkpointDueLine(due)));
      if (rotationMissing !== undefined) out.add(s.strong(`  ROTATION_CHECKPOINT_MISSING: ${rotationMissing.message}`));
      if (cacheCoverage?.status === "UNAVAILABLE") out.add("  snapshot reader coverage: unavailable");
      if (cacheCoverage?.status === "OBSERVED") { out.add(`  snapshot reader coverage at head ${cacheCoverage.head.position} (point-in-time):`); for (const reader of cacheCoverage.readers) out.add(`    ${reader.keyId}: ${reader.result}`); }
      for (const succession of successions) out.add(s.strong(`  succession in progress: step ${succession.step} of ${succession.steps} (handover ${succession.handoverId}); other authority-granting owner events wait until it completes or is abandoned`));
      if (counts.prohibitions > 0) renderProhibitions(s, out, "Prohibitions in force", inForce, at, "irontrellis status --json");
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

/** Whether line `position` of the file, read once, is not UTF-8 or not JSON: the reader also gives those reasons for other exceptions. */
function brokenLine(path: string, position: number): boolean {
  const bytes = readRegularFileSync(path);
  let start = 0;
  for (let line = 0; line < position; line += 1) { start = bytes.indexOf(10, start) + 1; if (start === 0) return false; }
  const end = bytes.indexOf(10, start), line = bytes.subarray(start, Math.max(start, end));
  if (end === -1) return false;
  if (!isUtf8(line)) return true;
  try { JSON.parse(line.toString("utf8")); return false; } catch (error) { return error instanceof SyntaxError; }
}
/** `work` on a private copy that holds these bytes only: no lock, no pin, and nobody changes it. */
function withPrivateCopy<T>(bytes: Uint8Array, work: (copy: string) => T): T {
  const dir = f25fs.mkdtempSync(f25join(f25os.tmpdir(), "irontrellis-quarantine-")), copy = f25join(dir, "history.jsonl");
  try { f25fs.writeFileSync(copy, bytes, { mode: 0o600, flag: "wx" }); return work(copy); } finally { f25fs.rmSync(dir, { recursive: true, force: true }); }
}
/** Whether the file, read once, ends in a line that is cut off behind complete lines that verify by themselves (the cut is found before the version is read). */
function cutBehindGoodLines(path: string): boolean {
  const bytes = readRegularFileSync(path), end = bytes.lastIndexOf(10) + 1;
  if (end === 0 || end === bytes.length) return false; // no complete line, or another program has finished the last one
  return withPrivateCopy(bytes.subarray(0, end), (copy) => {
    try { return verifyHistory(copy, { allowUnpinned: true }).ok; } catch (error) { return damageNotConfirmed(error); }
  });
}
function damageNotConfirmed(error: unknown): never {
  const { code, context } = codeOf(error), nested = ownToken(context, "code");
  if (code !== "INVALID_HISTORY") throw error;
  throw new IronTrellisError("TRANSITION_REJECTED", false, undefined, { reason: "DAMAGE_NOT_CONFIRMED", cause: `${ownToken(context, "reason") ?? code}${nested === undefined ? "" : ` (${nested})`}` });
}
/**
 * The code and reason of a failed read when the content is shown to be damaged: a broken line, chain or hash after the first record
 * (the lines before it were read and replayed, so this release reads the version), or a last line cut off behind complete lines that
 * verify. Anything else is refused, with the cause named: a newer version, a signature this computer may not be able to check, a
 * failure of the reader or an unknown reason is no damage.
 */
function damageShown(error: unknown, path: string): string {
  const { code, context } = codeOf(error), reason = ownToken(context, "reason") ?? "", position = (context as { position?: unknown } | undefined)?.position;
  const shown = code === "INVALID_HISTORY" && (reason === "INCOMPLETE_RECORD" ? cutBehindGoodLines(path)
    : typeof position === "number" && position > 0 && (["HASH_CHAIN", "RECORD_INTEGRITY", "DUPLICATE_KEY"].includes(reason) || (["UNPARSABLE", "INVALID_UTF8"].includes(reason) && brokenLine(path, position))));
  return shown ? `${code} [${reason}]` : damageNotConfirmed(error);
}
/**
 * Why a history may be quarantined: "KEY_CHANGE" when a record, a staged key or a marker of one lies beside it or an owner key change
 * stands after the pinned head; the code when its content is damaged (damageShown); undefined when it verifies, or only its pin, an
 * anchor log or a witness disagrees. An error while looking (not readable, busy) is that error: nothing is marked.
 */
function quarantineGround(path: string): string | undefined {
  if ([".rotation.incomplete", ".rotation.pending.json", ".owner-key.pending.json", ".owner-next-key.pending.json"].some((end) => f25fs.lstatSync(path + end, { throwIfNoEntry: false }) !== undefined)) return "KEY_CHANGE";
  let found;
  try { found = verifyHistory(path); } catch (error) { return damageShown(error, path); }
  if (found.pinnedHeadStatus !== "AHEAD") return undefined;
  const store = openHistoryStore(path, { inspect: true, witness: false });
  try { return store.state().events.slice((store.pinnedHead()?.position ?? Infinity) + 1).some((event) => event.type === "OWNER_KEYS_ROTATED") ? "KEY_CHANGE" : undefined; } finally { store.close(); }
}
/**
 * The same judgement again, under the writer lock, so that no other writer is in the middle of a line. Damage is judged on one reading of
 * the file, in a private copy: beside the file itself, a reader takes a cut line for the unfinished line of whoever holds the lock.
 */
function confirmGround(path: string, ground: string): void {
  const again = ground === "KEY_CHANGE" ? quarantineGround(path) : withPrivateCopy(readRegularFileSync(path), (copy) => {
    try { verifyHistory(copy, { allowUnpinned: true }); return undefined; } catch (error) { return damageShown(error, copy); }
  });
  if (again === ground) return;
  if (ground === "KEY_CHANGE") throw new IronTrellisError("TRANSITION_REJECTED", false, undefined, { reason: "NO_KEY_CHANGE_SUSPECTED" });
  throw new IronTrellisError("TRANSITION_REJECTED", false, undefined, { reason: "DAMAGE_NOT_CONFIRMED", cause: ground });
}
const QUARANTINE_IS_FINAL = "No irontrellis command opens a quarantined history again";

const quarantineRotation = command("quarantine rotation-batch", "quarantine rotation-batch --history <file>", "close a history with a suspected incomplete key change, or one that does not verify, to every read and write; no irontrellis command opens it again", [], [], async (p, g) => {
  positionals(p, []);
  refuseOwnerWriteHeapFor(g); // a whole-history open, then the quarantine marker is written
  const path = historyPath(g);
  refuseMissing(path);
  const ground = quarantineGround(path);
  if (ground === undefined) throw new IronTrellisError("TRANSITION_REJECTED", false, undefined, { reason: "NO_KEY_CHANGE_SUSPECTED" });
  writeStderr(ground === "KEY_CHANGE" ? `If quarantine succeeds, future reads and writes will be refused. ${QUARANTINE_IS_FINAL}.\n`
    : `No unfinished key change was found. Verification failed: ${ground}. Quarantine closes this history for good, also after a backup is restored at this path. If you only want to examine the damage, stop here: keep the original and consult the maintainers.\n`);
  const marker = quarantineRotationBatch(path, () => { confirmGround(path, ground); });
  return { json: { status: "QUARANTINED", marker }, render: (_s, out) => out.add(`History quarantined. Preserve the marker at ${marker} with the original rotation evidence. ${QUARANTINE_IS_FINAL}: docs/reference/witness-operations.md, section 7.1, says how to go on from a verified backup.`) };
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

// ---------------------------------------------------------------- agents, roles, sessions, succession

const agentCreate = command("agent create", "agent create <id>", "register an agent under the owner and controller", ["id"], [], async (p, g) => {
  const [id] = positionals(p, ["id"]);
  checkNewId(id!);
  return written(`agent ${id}`, await write(g, (w) => w.owner.createAgent({ id: id! })).catch(alreadyRecorded(g, "an agent", (state) => state.agents.has(id!))));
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
  return written(`role ${id}`, await write(g, (w) => w.owner.createRole({ id: id! })).catch(alreadyRecorded(g, "a role", (state) => state.roles.has(id!))));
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
  })).catch(alreadyRecorded(g, "a tenure", (state) => state.tenures.has(need(p, "tenure")))));
});
const unappoint = command("unappoint", "unappoint <agent> --role <role> --tenure <id>", "close an agent's role tenure", ["agent"], [
  id("role", "string", "the role", { value: "<role>", required: true }),
  id("tenure", "string", "the tenure to close", { value: "<id>", required: true }),
], async (p, g) => {
  const [agent] = positionals(p, ["agent"]);
  const role = need(p, "role"), tenure = need(p, "tenure");
  let number: number | undefined; // the ended tenure's; only for the notice, so a failed read changes nothing
  const result = await write(g, (w) => {
    try { number = w.owner.handover(agent!).tenures.find((x) => x.tenureId === tenure)?.tenureNumber; } catch { /* the write below gives the reason */ }
    return w.owner.unappoint({ agent: agent!, role, tenure });
  });
  const name = shellWord(agent!);
  writeStderr(`NOTICE: this ends the role, not the agent's permissions. A session that is already running can still make the calls its grants allow, under the hook and through a gateway that does not record calls. To stop it now: irontrellis epoch advance ${name} --from <n> --to <n+1> (irontrellis handover ${name} shows <n>). The hook refuses its new sessions until you appoint it again: irontrellis appoint ${name} --role ${shellWord(role)} --tenure <new id> --number ${number === undefined ? "<next number>" : number + 1}\n`);
  return written(`unappointment of ${agent}`, result);
});
const successionDeclare = command("succession declare", "succession declare <id> --from <agent> --to <agent> --role <role>", "declare who succeeds whom in a role", ["id"], [
  id("from", "string", "the predecessor", { value: "<agent>", required: true }),
  id("to", "string", "the successor", { value: "<agent>", required: true }),
  id("role", "string", "the role", { value: "<role>", required: true }),
], async (p, g) => {
  const [id] = positionals(p, ["id"]);
  return written(`succession rule ${id}`, await write(g, (w) => w.owner.declareSuccession({ id: id!, from: need(p, "from"), to: need(p, "to"), role: need(p, "role") })).catch(alreadyRecorded(g, "a succession rule", (state) => state.successionRules.has(id!))));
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
  let limits: string | undefined; // read before the first step, so that nothing can fail after it
  const result = await write(g, (w) => (limits = limitsByName(w.reader.state, need(p, "from"), evaluationTime(g), need(p, "to")), w.owner).succeed({
    id: id!, rule: need(p, "rule"), fromAgent: need(p, "from"), fromTenure: need(p, "from-tenure"), toAgent: need(p, "to"), toTenure: need(p, "to-tenure"), role: need(p, "role"), number: num(p, "number")!,
  }));
  return {
    json: { recorded: `handover ${id}`, ...result, ...(limits === undefined ? {} : { limitNote: limits }) },
    render: (s, out) => {
      out.add(`${result.status}  handover ${id}: ${need(p, "from")} → ${need(p, "to")} as ${need(p, "role")}`);
      out.add(`  ${s.paint("events", "secondary")}  ${result.eventIds.join(", ")}`);
      out.add(`  ${s.paint("head  ", "secondary")}  ${headLine(result.head)}`);
      // A-174.2: the seal needs M_eff(STATE_CHECKPOINT) signers; this handle alone could not sign it.
      if (result.checkpoint !== undefined) out.add(`  ${s.paint("seal  ", "secondary")}  not written (${result.checkpoint.code} ${result.checkpoint.reason}): the handover itself is recorded; run the same succeed command again to add the seal and nothing else (with --cosign-dir if the policy needs more than one owner signature)`);
      out.add(s.paint("The successor holds the role, not the predecessor's grants; duties follow when the successor's session assigns them.", "secondary"));
      if (limits !== undefined) out.add(limits);
    },
  };
});
/** What to do with the new session key file after an admission that failed: it stays there, and the same command then finds it in its way. */
export function keyFileAfterFailure(error: unknown, session: string): string {
  const { code, mayHaveCommitted } = (error ?? {}) as { code?: unknown; mayHaveCommitted?: unknown }, effect = typeof code === "string" ? messageRow(code).effect : "possible";
  return effect === "recorded" ? "The session is admitted, so the new session key file is its key: keep it."
    : effect === "none" && mayHaveCommitted === false ? "The session was not admitted, so the key in the new session key file is unused: before you run the command again, move that file aside or name a fresh one with --new-key."
      : `It is not certain whether the session was admitted. Keep the new session key file private. Check the current history (irontrellis export) for RUNTIME_SESSION_ADMITTED with the session ID ${JSON.stringify(session)} and the same public credential as the new key. Never share the key file. If the history cannot be checked or the credential differs, keep the file and resolve the difference before retrying.`;
}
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
  const expiresAt = parseTime(need(p, "expires"), "expires"); // before the key file is made
  if (expiresAt <= Date.now()) throw new UsageError(`--expires ${new Date(expiresAt).toISOString()} has already passed: this session could do nothing. No key file was written and nothing was admitted.`);
  if (str(p, "scheme") !== undefined && str(p, "new-key") === undefined) throw new UsageError("--scheme goes with --new-key: a credential that exists already has its scheme.");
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
      if ((error as { code?: unknown }).code === "EEXIST") throw withFields(new CliError("FILE_EXISTS", "--new-key: the file already exists; a session key file is never overwritten. If an earlier session admit made it and the session was not recorded, remove the file or name another one"), { keyFile });
      // A missing directory, no permission, a name too long…: nothing was written or admitted.
      const stray = strayOf(error); // MR-483: the empty file Windows may have made at a link's target is named, never removed
      throw withFields(new CliError("FILE_UNWRITABLE", `--new-key: the file cannot be created (${String((error as { code?: unknown }).code ?? "error")}); nothing was admitted${strayNote(stray)}`), { keyFile, ...(stray === undefined ? {} : { strayTarget: stray }) });
    }
    try { writeAllSync(fd, `${JSON.stringify({ version: "irontrellis-session-key/1", keyId: pair.keyId, scheme: pair.scheme, credential: pair.credential, privateKey: pair.privateKey }, null, 2)}\n`); } finally { closeSync(fd); }
    credential = { credential: pair.credential };
  } else if (str(p, "credential") !== undefined) credential = { credential: str(p, "credential")! };
  else credential = { address: str(p, "address")! };
  const result = await write(g, (w) => w.owner.admitRuntime({ session: id!, agent: need(p, "agent"), epoch: num(p, "epoch")!, key: need(p, "key"), expiresAt, ...credential })).catch(alreadyRecorded(g, "a session", (state) => state.runtimeSessions.has(id!)))
    // The new key file stays (after some failures the key may have been admitted), so the refusal names it.
    .catch((error: unknown) => { throw keyFile === undefined ? error : withKeptKey(error, keyFile, keyFileAfterFailure(error, id!)); });
  const base = written(`session ${id}`, result);
  return { ...base, json: { ...(base.json as object), ...(keyFile === undefined ? {} : { keyFile }) }, render: (s, out) => { base.render(s, out); if (keyFile !== undefined) out.add(`  ${s.paint("key file", "secondary")}  ${keyFile} (private; the history holds only the public credential)`); } };
});
const epochAdvance = command("epoch advance", "epoch advance <agent> --from <n> --to <n+1>", "advance an agent's control epoch (fences its current sessions)", ["agent"], [
  o("from", "number", "the current epoch", { value: "<n>", required: true }),
  o("to", "number", "the next epoch (from + 1)", { value: "<n>", required: true }),
], async (p, g) => {
  const [agent] = positionals(p, ["agent"]);
  return written(`epoch ${num(p, "to")} for ${agent}`, await write(g, (w) => w.owner.advanceEpoch({ agent: agent!, from: num(p, "from")!, to: num(p, "to")! })).catch(alreadyRecorded(g, "this control epoch or a later one", (state) => (state.agents.get(agent!)?.currentControlEpoch ?? 0) >= num(p, "to")!)));
});

// ---------------------------------------------------------------- authority

function warnShellGrant(actions: readonly string[] | undefined): void {
  if (actions?.includes("run-shell")) {
    writeStderr("WARNING: If this permission is for Codex, version 0.179.0 on Linux sent no hook event for later input to a running command. " +
      "Omit run-shell if you need that input checked.\n");
  }
}

/** An end time that has already passed is recorded as asked (the history's rules accept it) and allows nothing: said, never refused. */
function noteEndedGrant(p: Parsed): void {
  const end = parseTime(need(p, "expires"), "expires");
  if (end <= Date.now()) writeStderr(`NOTICE: --expires ${new Date(end).toISOString()} has already passed: this permission is recorded, and it allows nothing (authorize answers EXPIRED).\n`);
}

/** `*` in a permission gives less than it seems to: said, never refused, because it can be a real name. */
function notePatternGrant(p: Parsed): void {
  const names = patternLike([...(list(p, "actions") ?? []), ...(list(p, "resources") ?? [])]);
  if (names.length > 0) writeStderr(`NOTICE: names are taken literally: ${names.map((n) => `"${n}"`).join(", ")} covers only what has exactly that name.\n`);
}

/**
 * A grant, delegation, prohibition or revocation that the rules refused, with its cause where the history shows it: a name already
 * used, a permission that is unknown or withdrawn, an agent that is unknown. Any other cause keeps the refusal as it is. The read
 * comes after the refusal: names are never freed, so what is unknown now was unknown then.
 */
const authorityCause = (g: Global, names: Readonly<{ create?: string; revoke?: string; parent?: string | undefined; agents?: Readonly<Record<string, string | undefined>> }>) => async (error: unknown): Promise<never> => {
  const detail = error instanceof IronTrellisError && error.code === "TRANSITION_REJECTED" && error.mayHaveCommitted !== true ? error.detail as { code?: unknown; reason?: unknown } | undefined : undefined;
  if (detail?.code !== "TRANSITION_INVALID" || detail.reason !== undefined) throw error;
  let state: ReplayState;
  try { state = (await openReader(g)).state; } catch { throw error; }
  if (names.create !== undefined && state.authorities.has(names.create)) throw new IronTrellisError("TRANSITION_REJECTED", false, undefined, { ...detail, reason: "NAME_ALREADY_USED" });
  if (names.revoke !== undefined) {
    const found = state.authorities.get(names.revoke);
    if (found === undefined) throw new IronTrellisError("TRANSITION_REJECTED", false, undefined, { ...detail, reason: "PERMISSION_UNKNOWN" });
    if (found.revocationEventId !== undefined) throw new IronTrellisError("TRANSITION_REJECTED", false, undefined, { ...detail, reason: "ALREADY_WITHDRAWN" });
  }
  for (const [option, agent] of Object.entries(names.agents ?? {})) {
    if (agent !== undefined && !state.agents.has(agent) && !state.principals.has(agent)) throw new IronTrellisError("TRANSITION_REJECTED", false, undefined, { ...detail, reason: "AGENT_UNKNOWN", option });
  }
  if (names.parent !== undefined && !state.authorities.has(names.parent)) throw new IronTrellisError("TRANSITION_REJECTED", false, undefined, { ...detail, reason: "PERMISSION_UNKNOWN", option: "parent" });
  throw error;
};
const grant = command("grant", "grant <id> --to <agent> --actions <a,b> --resources <r1,r2> --expires <t> [constraints]", "grant a permission from the owner (or --from a grantor with --parent)", ["id"], [
  ...GRANT_OPTIONS,
  id("parent", "string", "parent authority of a delegation", { value: "<id>" }),
  id("from", "string", "grantor (default the owner)", { value: "<agent>" }),
], async (p, g) => {
  const [id] = positionals(p, ["id"]);
  checkNewId(id!);
  warnShellGrant(list(p, "actions"));
  const result = await write(g, (w) => w.owner.grant(grantInput(p, id!)))
    .catch(authorityCause(g, { create: id!, parent: str(p, "parent"), agents: { to: str(p, "to"), from: str(p, "from") } }));
  noteEndedGrant(p);
  notePatternGrant(p);
  return written(`grant ${id}`, result);
});
const delegate = command("delegate", "delegate <id> --parent <grant> --from <agent> --to <agent> --actions <a,b> --resources <r1,r2> --expires <t> [constraints]", "delegate under an existing grant (attenuation is enforced on replay)", ["id"], [
  ...GRANT_OPTIONS,
  id("parent", "string", "the grant being delegated", { value: "<id>", required: true }),
  id("from", "string", "the delegating agent (holder of --parent)", { value: "<agent>", required: true }),
], async (p, g) => {
  const [id] = positionals(p, ["id"]);
  checkNewId(id!);
  const input = grantInput(p, id!);
  warnShellGrant(input.actions);
  const result = await write(g, (w) => w.owner.delegate({ ...input, parent: need(p, "parent"), from: need(p, "from") }))
    .catch(authorityCause(g, { create: id!, parent: str(p, "parent"), agents: { to: str(p, "to"), from: str(p, "from") } }));
  noteEndedGrant(p);
  notePatternGrant(p);
  return written(`delegation ${id}`, result);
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
  o("literal", "boolean", "the names given really contain * or ? (they never work as patterns)"),
], async (p, g) => {
  const [id] = positionals(p, ["id"]);
  checkNewId(id!);
  const pattern = patternLike([...list(p, "actions")!, ...list(p, "resources")!])[0];
  if (pattern !== undefined && !flag(p, "literal")) {
    throw new UsageError(`"${pattern}" looks like a pattern, but names are taken literally: this prohibition would stop only what is called exactly that. Name each action and each resource. ` +
      "To stop an agent at once, end its sessions: irontrellis epoch advance <agent> --from <current> --to <next>. Then read irontrellis handover <agent> before you revoke anything: a prohibition can depend on a permission. " +
      "If that is the real name, add --literal");
  }
  // The history's rules accept an end that has passed (old histories must replay); recorded now, it would stop nothing.
  const end = str(p, "expires") === undefined ? undefined : parseTime(str(p, "expires")!, "expires"), now = Date.now();
  if (end !== undefined && end <= now) throw new UsageError(`--expires was read as ${new Date(end).toISOString()}, and now is ${new Date(now).toISOString()}: that end has already passed, so this prohibition would stop nothing. Give a later end, or leave --expires out where no end is needed`);
  return written(`prohibition ${id}`, await write(g, (w) => w.owner.prohibit({
    id: id!, actions: list(p, "actions")!, resources: list(p, "resources")!,
    ...(str(p, "subject") === undefined ? {} : { subject: str(p, "subject")! }),
    ...(str(p, "root") === undefined ? {} : { root: str(p, "root")! }),
    ...(str(p, "anchor") === undefined ? {} : { anchor: str(p, "anchor")! }),
    ...(str(p, "from") === undefined ? {} : { from: str(p, "from")! }),
    ...(flag(p, "global") ? { global: true } : {}),
    ...(end === undefined ? {} : { expiresAt: end }), ...optionalTime(str(p, "not-before"), "notBefore"),
    ...(str(p, "max-amount") === undefined ? {} : { maxAmount: parseAmount(str(p, "max-amount")!, "max-amount") }),
  })).catch(authorityCause(g, { create: id!, agents: { subject: str(p, "subject"), from: str(p, "from") } })));
});
/** A revocation that does not reduce power by effect (a prohibition, or a permission that one is delegated under) can restore authority: said before it is done, with the signatures it needs (docs/reference/owner-policy.md §3). */
const liftNotice = (state: ReplayState, id: string): string | undefined => {
  const found = state.authorities.get(id), event = { type: "AUTHORITY_REVOKED", data: { authorityId: id } } as unknown as CanonicalEvent;
  if (found === undefined || found.revocationEventId !== undefined || prEffective(event, state)) return undefined;
  const needed = controlThreshold(ownerPolicyAt(state, state.head.position + 1), event, state);
  return `NOTICE: ${id} is a ${found.grant.kind === "PROHIBITION" ? "prohibition. Lifting this prohibition" : "permission that a prohibition is delegated under. Revoking this permission also ends that prohibition and"} can restore authority. This needs ${needed} owner signature${needed === 1 ? "" : "s"}.\n`;
};
const revoke = command("revoke", "revoke <id>", "revoke a grant, delegation or prohibition. Revocation can pass the declared event limit. Hard file and state limits still apply", ["id"], [], async (p, g) => {
  const [id] = positionals(p, ["id"]);
  let owner: Writer["owner"] | undefined, notice: string | undefined;
  const result = await write(g, (w) => {
    owner = w.owner;
    if (notice === undefined && (notice = liftNotice(w.reader.state, id!)) !== undefined) writeStderr(notice);
    return w.owner.revoke(id!);
  })
    .catch(authorityCause(g, { revoke: id! }));
  // The revocation is recorded here; the witnesses' confirmation can still be pending, and nothing else says so.
  const waiting = owner?.witnessStatus()?.unwitnessedEvents ?? 0;
  if (waiting > 0) writeStderr(`NOTICE: Witness confirmation is pending for ${waiting} event${waiting === 1 ? "" : "s"}. Run irontrellis witness sync and check the result. Do not rely on witnesses alone to detect an older copy yet.\n`);
  return written(`revocation of ${id}`, result);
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
  // The rule stays (reads ask a bound witness only under requireOnOpen); the answer says when it was not asked.
  const bound = r.store.witnessStatus();
  if (bound !== undefined && bound.bound.length > 0 && !bound.policy.requireOnOpen) readNotes.push("the bound witness was not asked whether this file is the latest copy: this history asks it before owner writes and when irontrellis verify runs, not before a read (witness add --require-on-open changes that)");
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
  const at = evaluationTime(g), report = handoverReport(r.state, agent!, at), prohibitions = prohibitionsInForce(r.state, at, agent!), later = permissionsStartingLater(r.state, at, agent!), limits = limitsByName(r.state, agent!, at);
  return {
    json: { ...report, ...(prohibitions.length === 0 ? {} : { prohibitions }), ...(later.length === 0 ? {} : { permissionsStartingLater: later }), ...(limits === undefined ? {} : { limitNote: limits }) },
    render: (s, out) => { renderHandover(s, out, report, prohibitions, (id) => grantLimits(r.state, id), later); if (limits !== undefined) out.add(limits); },
  };
});
const capacityCommand = command("capacity", "capacity", "the point-in-time capacity report", [], [], async (p, g) => {
  positionals(p, []);
  const report = capacity(await openReader(g));
  return { json: report, render: (s, out) => renderCapacity(s, out, report) };
});

const doctorCommand = command("doctor", "doctor [<history>] [--as-agent] [--offline] [--hook-config <file>]",
  "audit owner-key custody and the deployment, read-only: who holds each key, whether this OS user can read or use it, hooks and their protect list, witnesses, pre-rotation, history size, platform (exit 1 on FAIL or HOOKS_FAIL_OPEN, 2 on usage error, 3 if missing history is the only FAIL)",
  ["history"], DOCTOR_OPTIONS, (p, g) => runDoctor(p, g));


// ---------------------------------------------------------------- co-signing (ROADMAP-RC3 1.1(b))

/** The owner keys a proposed rotation drops, in words: a co-signer may be asked to end the use of the key it signs with. */
const retiringLine = (signers: readonly { keyId: string }[], next: unknown): string[] => {
  const kept = new Set((Array.isArray(next) ? next as readonly { keyId?: unknown }[] : []).map((key) => key?.keyId));
  const retiring = signers.filter((key) => !kept.has(key.keyId)).map((key) => key.keyId);
  return retiring.length === 0 ? [] : [`  RETIRES    ${retiring.join(", ")}: no longer owner key(s) once this is recorded`];
};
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
    ...(c.event.type === "AUTHORITY_GRANTED" && (c.event.data as { grant?: { kind?: unknown } }).grant?.kind === "PROHIBITION" ? ["  records    a prohibition, not a permission"] : []),
    `  canonical  ${canonicalEncode(c.event as never)}`,
    `  history    ${String(d.historyId)}`,
    `  domain     ${canonicalEncode(d.domain as never)}`,
    `  after head position ${String(head?.position)}  ${String(head?.hash)}`,
    `  needs      ${String(d.required)} owner signature(s); may sign: ${signers.map((s) => `${s.keyId}${s.counts === false ? " (does not count)" : ""}`).join(", ")}`,
    ...(!c.operation && c.event.type === "OWNER_KEYS_ROTATED" ? retiringLine(signers, c.event.data.ownerKeys) : []),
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
      const unread = ["expect-history-id", "expect-owner-key", "expect-owner-keys", "require-anchor", "require-timestamp", "anchors-file", "log-key", "log-origin", "tsa-chain", "witness"].filter((name) => p.options.has(name) && p.options.get(name) !== false);
      if (unread.length > 0) throw new UsageError(`--report-lines checks only how the lines are written, not --${unread.join(", --")}: run irontrellis verify without --report-lines for that; nothing was done`);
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
