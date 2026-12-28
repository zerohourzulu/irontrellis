import { snapshotReplayInputs } from "./command-replay-inputs.ts";
import { captureCommandMemoryCoverage } from "./command-memory-coverage.ts";
import { finishCommandMemoryReport } from "./command-memory-report.ts";
import { captureOfflineStorageBindingOption } from "./offline-storage-binding.ts";
import { withCommandBufferAccounting, recordSnapshotCensusTable, borrowCommandBuffers, borrowCommandText } from "./command-buffer-accounting.ts";
import { captureCensusTableBytes } from "./storage-census.ts";
import { rememberCompletedCommandRss } from "./command-memory-report.ts";
import { assembleExperimentalOrdinaryCommandMemory, type ExperimentalOrdinaryMemoryReport } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { dedicatedBuffer, stagingBuffer } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { oldGenerationGrowth, youngGenerationBound } from "./young-generation.ts";
import { closeSync, existsSync, fsyncSync, lstatSync, readdirSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { createHash } from "node:crypto";
import { type HistoryHead, type HistoryStore } from "@ramex-labs/irontrellis";
import { checkAt, withFields, withOperatorStep } from "./data.ts";
import { GatewayError, historySizeError, check, codeOf, exact, explained, id, privateDirectory, readPrivate } from "./data.ts";
import { judgedMismatch } from "./snapshot-judged.ts";
import { openRoot, afterPlan, betweenPasses, children, closeHeld, closeHeldChecked, confirmFile, confirmSnapshotHistory, heldChunks, createChildDirectory, createChildFile, heldPath, holdAncestry, openChildDirectory, openChildFile, readHeldFile, streamHeldFile, syncHeld, walkMode, writeAllHeld, type HeldDirectory, type OpenedFile } from "./anchored-walk.ts";
import { captureSnapshotPlanListEntries, captureSnapshotCopyListPeak, captureSnapshotPlanningListPeak, captureVerifiedManifestListEntries, capturePackedVerificationListPeak, SNAPSHOT2_MANIFEST, copyHeld, copyRecords, openManifest, openSnapshotRoot, planSnapshotFacts, snapshotBound, verifyManifest2, verifyPackedFacts2, packedCallsOf, listedRecords, readListed, type SnapshotPlan } from "./snapshot2.ts";
import { parseStrictJson } from "./strict-json.ts";
import { compareLooseRecords, recordsNote, type ListedRecord } from "./snapshot-records.ts";
import { parseGatewayConfig, storageBindingOf, type GatewayConfigFile } from "./config.ts";
import { MEMORY_PHASE } from "#test-seams";
import { captureInspectMemoryInputs, openCommonInspectHistoryFacts } from "./inspect-history-facts.ts";
import { openInspectScratch } from "./inspect-owned.ts";
import { withOwnedSnapshotFacts, verifiedOrdinaryMemory, withVerificationCleanup } from "./snapshot-verification-owner.ts";
import { throwWithCleanup } from "@ramex-labs/irontrellis/internal-memory/cleanup-error";
import { snapshotFailureDiagnostic, type SnapshotFailurePhase } from "./snapshot-public-error.ts";
import { type CaseLocation, RECORD_LIMIT, RECORD_ENTRIES, MAX_HISTORY_BYTES, historyLimit } from "./operations-case.ts";
import { ownSeam } from "./operations-seam.ts";
import { LOCK_FILE, acquireHostLease } from "./operations-lease.ts";

/**
 * Companion files a snapshot copies next to the history when they exist: the pinned head, the local anchor log and
 * the remote witness side file (`<history>.witness.json`: the witness policy, which the history does not record —
 * quorum, mode, requireOnOpen, witnesses configured but not bound —, the checkpoints remembered for split-view
 * detection, and head statements the rotated-out owner key signed that no key file in the snapshot could sign again).
 * They carry integrity evidence and policy. The side file's policy may also hold a secret: a witness's registration
 * `token`; the snapshot's copy of the side file has every `token` removed (`withoutTokens`), since secrets never belong
 * in a snapshot. Never key files.
 */
const HISTORY_COMPANIONS = [".head", ".anchors", ".witness.json"] as const;
const PIN_LIMIT = 131072, ANCHORS_LIMIT = 64 * 1024 * 1024, WITNESS_STATE_LIMIT = 1024 * 1024, CONFIG_LIMIT = 131072;
const companionLimit = (suffix: (typeof HISTORY_COMPANIONS)[number]): number => (suffix === ".head" ? PIN_LIMIT : suffix === ".anchors" ? ANCHORS_LIMIT : WITNESS_STATE_LIMIT);
/**
 * The side file as a snapshot keeps it: every registration `token` in its policy removed (a restored case registers with
 * a witness again only when the operator gives the token again). Anything else is copied as it is.
 */
function withoutTokens(bytes: Uint8Array): Uint8Array {
 const release=borrowCommandBuffers([bytes]);try{return withoutTokensScoped(bytes);}finally{release();}
}
function withoutTokensScoped(bytes:Uint8Array):Uint8Array {
  let doc: unknown;
  try {const copy=stagingBuffer(bytes),releaseCopy=borrowCommandBuffers([copy]);
    try {const text=copy.toString('utf8'),releaseText=borrowCommandText(text);try {doc=JSON.parse(text);}finally{releaseText();}}
    finally {releaseCopy();}
  } catch { throw new GatewayError("WITNESS_STATE_INVALID", false, "the remote witness side file is not JSON"); }
  const policy = (doc as { policy?: { witnesses?: unknown } } | null)?.policy;
  if (policy === undefined || !Array.isArray(policy.witnesses) || !policy.witnesses.some((w) => w !== null && typeof w === "object" && "token" in w)) return bytes;
  const witnesses = policy.witnesses.map((w) => {
    if (w === null || typeof w !== "object") return w;
    const { token: _secret, ...rest } = w as Record<string, unknown>;
    return rest;
  });
  const text=`${JSON.stringify({ ...(doc as object), policy: { ...policy, witnesses } })}\n`,releaseText=borrowCommandText(text);
  try {const result=stagingBuffer(text),releaseResult=borrowCommandBuffers([result]);try{return result;}finally{releaseResult();}}finally{releaseText();}
}

const digest = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex");

/** Top-level files a snapshot may hold besides `records/` and `snapshot.json`. */
const SNAPSHOT_TOP_FILES: Readonly<Record<string, number>> = {
  "history.jsonl": MAX_HISTORY_BYTES, "history.jsonl.head": PIN_LIMIT, "history.jsonl.anchors": ANCHORS_LIMIT, "history.jsonl.witness.json": WITNESS_STATE_LIMIT,
  "gateway.json": CONFIG_LIMIT,
};
const snapshotLimit = (path: string): number => SNAPSHOT_TOP_FILES[path] ?? RECORD_LIMIT;
/**
 * Offline private copy of a case, snapshot /2 (B2-PACKING-06 §7.2; spec r3 §15.4; SNAPSHOT2-CHOICES-02 to -05): the history,
 * its pinned head (`<history>.head`), local anchor log (`<history>.anchors`) and remote witness side file
 * (`<history>.witness.json`, its registration tokens removed) when present, the gateway configuration file when `configFile`
 * is given, and the record directory's whole tree under records/ (live orphans included, packed/ through the one loader).
 * Key files and witness tokens are never copied. The caller must stop every history writer, including owner administration.
 * Every refusal comes from the pre-pass, before the target exists.
 */
type SnapshotLocation = CaseLocation & Readonly<{ directory: string; configFile?: string }>;
// Detached scalar DATA only; no Store, State, descriptor or post-close capability.
const experimentalSnapshotReports = new WeakMap<object, ExperimentalOrdinaryMemoryReport>();

const snapshotCommandTableBytes=new WeakMap<object,number>();
/** Snapshot's specified census command table, not a complete byte ledger. */
export function captureSnapshotCommandTableBytes(result:unknown):number{
 if(typeof result!=='object'||result===null)throw new GatewayError('READ_UNAVAILABLE',false,'snapshot command table measurement unavailable');
 const bytes=snapshotCommandTableBytes.get(result);if(bytes===undefined)throw new GatewayError('READ_UNAVAILABLE',false,'snapshot command table measurement unavailable');return bytes;
}

const commandCollectionInputs=new WeakMap<object,Readonly<{complete:false;command:'snapshot'|'verify';retainedEntries:number;workingEntries:number;combinedEntries:number}>>();
/** Registered collection subtotal only; not the complete memory/1 command count. */
export function captureCommandCollectionInputs(result:unknown){
 if(typeof result!=='object'||result===null)throw new GatewayError('READ_UNAVAILABLE',false,'command collection input unavailable');
 const inputs=commandCollectionInputs.get(result);if(inputs===undefined)throw new GatewayError('READ_UNAVAILABLE',false,'command collection input unavailable');return inputs;
}
const rememberCommandCollections=(result:object,command:'snapshot'|'verify',retainedEntries:number,workingEntries:number):void=>{
 const combinedEntries=retainedEntries+workingEntries;
 if(![retainedEntries,workingEntries,combinedEntries].every(n=>Number.isSafeInteger(n)&&n>=0))throw new GatewayError('READ_UNAVAILABLE',false,'command collection count invalid');
 commandCollectionInputs.set(result,Object.freeze({complete:false,command,retainedEntries,workingEntries,combinedEntries}));
};
/** Existing native API retains the original thrown primary and cleanup chain. */
function finishSnapshotMemory<T extends object>(result:T) {
 rememberCompletedCommandRss(result);
 const ordinary=experimentalSnapshotReports.get(result);experimentalSnapshotReports.delete(result);
 const memory=ordinary===undefined?boundedCommandMemory('snapshot',result):assembleExperimentalOrdinaryCommandMemory(ordinary);
 // 3A item 10 (Coordinator ruling): the bound in effect, always present, next to memory (memory/1 is unchanged); then the
 // old-generation growth in effect (Coordinator ruling on RSS-GAP-02), always present.
 return Object.freeze(Object.assign(result,{memory,youngGenerationBound:youngGenerationBound(),oldGenerationGrowth:oldGenerationGrowth()}));
}
function boundedCommandMemory(command:'snapshot'|'verify',result:object){
 const coverage=captureCommandMemoryCoverage(command,result);
 if(coverage.missing.length||coverage.unclassifiedBytes!==0)throw new GatewayError('READ_UNAVAILABLE',false,`${command} memory accounting unavailable`);
 const {maxRss:priorRss,...values}=coverage.values;
 return finishCommandMemoryReport(command,'BOUNDED',values);
}
export function snapshotCase(location: SnapshotLocation) {
 return finishSnapshotMemory(withCommandBufferAccounting(()=>serialSnapshot(executeSnapshotCase(location,{phase:'BEFORE_TARGET'},true))));
}
/** Private CLI/native diagnostic outcome: own error field is present even when
 * its original value is undefined. The caller cannot supply a phase marker.
 */
export function attemptSnapshotCase(location: SnapshotLocation) {
  const invocation: { phase: SnapshotFailurePhase } = { phase: 'BEFORE_TARGET' };
  try {
    // execute returns only after every mandatory close/release in its finally.
    const value = withCommandBufferAccounting(()=>serialSnapshot(executeSnapshotCase(location, invocation, true)));
    const completed=finishSnapshotMemory(value);
    return Object.freeze({ ok: true as const, value: completed });
  }
  catch (error) { return Object.freeze({ ok: false as const, error, diagnostic: snapshotFailureDiagnostic(error, invocation.phase) }); }
}
/** Record syncs the ops CLI's snapshot keeps in flight. */
const RECORD_SYNC_WINDOW = 16;
/**
 * attemptSnapshotCase for the ops CLI, awaited, with up to `window` record syncs in flight (snapshot2's windowed copy).
 * The snapshot runs as synchronous steps; between two steps it waits for a record sync. Its command buffer accounting scope
 * is entered for each step and left between them, so another command in the same process, overlapping it, is never charged
 * to it or it to that one. Everything else (the plan, the history and companion copies, the checks, the trailer and the
 * closing syncs, every close) is the serial snapshot's, in the same order.
 */
export async function attemptSnapshotCaseAwaited(location: SnapshotLocation, window: number = RECORD_SYNC_WINDOW) {
  const invocation: { phase: SnapshotFailurePhase } = { phase: 'BEFORE_TARGET' };
  try {
    const value = await withCommandBufferAccounting(()=>executeSnapshotCase(location, invocation, true, window), 'awaited');
    const completed=finishSnapshotMemory(value);
    return Object.freeze({ ok: true as const, value: completed });
  }
  catch (error) { return Object.freeze({ ok: false as const, error, diagnostic: snapshotFailureDiagnostic(error, invocation.phase) }); }
}
/** A snapshot given no window copies serially and never waits, so it completes in its first step. */
function serialSnapshot<T>(steps: Generator<Promise<void>, T, void>): T {
  const step = steps.next();
  if (step.done !== true) throw new Error('a serial snapshot waited for a record sync');
  return step.value;
}
const SNAPSHOT_PARENT_STEP = "The folder that is to hold the snapshot must be there, owner-only (0700) and named without links. Make it (mkdir -m 700 <folder>) or name another one with --directory, then run snapshot again. The case itself is not the cause.";
/** The snapshot command. Without a window it never yields; with one it yields while record syncs are in flight, and the
 * caller resumes it once each yielded promise settles (none rejects). */
function* executeSnapshotCase({ historyFile, storage, directory, configFile }: SnapshotLocation, invocation: { phase: SnapshotFailurePhase }, collectMemory = false, window?: number) {
  const source = privateDirectory(storage), target = resolve(directory);
  try { explained("the snapshot's parent directory:", () => privateDirectory(dirname(target))); } catch (error) { throw withOperatorStep(error as object, SNAPSHOT_PARENT_STEP); }
  // path.relative, not a "/" prefix: Windows separates with "\\" and compares names without case.
  const within = relative(source, target);
  check(within !== "" && (within === ".." || within.startsWith(`..${sep}`) || isAbsolute(within)), "SNAPSHOT_TARGET_INVALID", "the snapshot directory must not be inside the case's storage directory");
  // MR-185: the path is a named field, not part of the detail.
  if (existsSync(target)) throw withFields(new GatewayError("SNAPSHOT_TARGET_INVALID", false, "the target already exists; a snapshot is written to a new directory"), { target });
  // 05 D3 step 1: the ancestry of every root used (the target's parent, the history's, gateway.json's; the storage's in the plan).
  const ancestries = [holdAncestry(target), holdAncestry(historyFile), ...(configFile === undefined ? [] : [holdAncestry(configFile)])];
  const lease = acquireHostLease(source);
  let plan: SnapshotPlan | undefined, historyHeld: OpenedFile | undefined, targetHeld: HeldDirectory | undefined, recordsHeld: HeldDirectory | undefined;
  let replayFacts: ReturnType<typeof openCommonInspectHistoryFacts> | undefined;
  let replayScratch: ReturnType<typeof openInspectScratch> | undefined, ordinaryStore: HistoryStore | undefined;
  let failed = false, primary: unknown;
  let closeIncompleteManifest: (() => void) | undefined;
  const retainedBufferReleases:Array<()=>void>=[];
  let ordinaryMemory: ExperimentalOrdinaryMemoryReport | undefined;
  // S11(a) owns these closes before any trailer; S12 drains them on earlier
  // failure. Detach first so even a thrown undefined is never retried.
  const closeSource = (): unknown[] => {
    const facts = replayFacts, store = ordinaryStore, scratch = replayScratch;
    replayFacts = undefined; ordinaryStore = undefined; replayScratch = undefined;
    const errors: unknown[] = [];
    for (const close of [() => facts?.close(), () => store?.close(), () => scratch?.close()])
      try { close(); } catch (error) { errors.push(error); }
    return errors;
  };
  const parentHeld = (chain: readonly HeldDirectory[]): HeldDirectory => chain[chain.length - 1]!;
  try {
    // 04aa0cb+1 (Astra-Review IMPL-02): the history, its companions and gateway.json are read through their held directories,
    // and the target is created relative to its held parent. The history is opened and bound to its name before the replay
    // (which Core opens by that name); the copy streams from the held descriptor (bounded memory, B3-S8-MEM-01 item 2), and
    // confirmFile binds the descriptor to the name again after the copy, so a file replaced or changed in place between the
    // open and the end of the copy is WALK_CHANGED. A swap restored in between is the residual CHOICES-05 accepts; verify then
    // replays the copied bytes themselves and refuses SNAPSHOT_MISMATCH unless their head is the manifest's.
    const historyParent = parentHeld(ancestries[1]!), historyName = basename(historyFile);
    historyHeld = openChildFile(historyParent, historyName, Number.MAX_SAFE_INTEGER);
    // 69e3565+1 (Astra-Sec 170951Z): the replay and the companion membership go through the held history parent too, so the
    // plan and the copy see one view of the history directory.
    // Reuse the genuine guarded owner. Ordinary formats remain their real store
    // path; no source bytes/Loaded metadata or witness:false verification changes.
    const historyPath = join(heldPath(historyParent), historyName);
    replayScratch = openInspectScratch();
    // Capture configuration once. Parse failures are reported after history replay,
    // preserving the history-before-configuration validation order.
    let config:Buffer|undefined,configReadFailed=false,configReadError:unknown;
    try{config=configFile===undefined?undefined:readHeldFile(parentHeld(ancestries[2]!),basename(configFile),CONFIG_LIMIT);}catch(error){configReadFailed=true;configReadError=error;}
    if(config!==undefined)retainedBufferReleases.push(borrowCommandBuffers([config]));
    let parsedConfig: GatewayConfigFile | undefined, configFailed=false;
    if(config!==undefined)try { parsedConfig=parseGatewayConfig(parseStrictJson(config,{maxBytes:CONFIG_LIMIT,maxDepth:24,maxNodes:8192})); } catch { configFailed=true; }
    const storageBinding=parsedConfig===undefined?undefined:captureOfflineStorageBindingOption({storageBinding:storageBindingOf(parsedConfig)});
    const opened = openCommonInspectHistoryFacts(historyFile, { workParent: replayScratch.path, ...(parsedConfig?.historyId===undefined?{}:{historyId:parsedConfig.historyId}), ...(storageBinding===undefined?{}:{storageBinding}) }, historyParent, historyHeld);
    replayFacts=opened;
    const prepare = () => {
      const limit = historyLimit(opened.identity.format), head = Object.freeze({ ...opened.identity.head });
      if (historyHeld!.size > limit) throw historySizeError(historyHeld!.size, limit);
      const present = new Set<string>();
      for(const entry of children(historyParent))if(entry.kind==='file'&&HISTORY_COMPANIONS.some(suffix=>entry.name===historyName+suffix))present.add(entry.name);
      const companions = HISTORY_COMPANIONS.flatMap((suffix) => (present.has(historyName + suffix) ? [suffix] : []));
      // Anchor logs are streamed: retain only their initial digest, never the full log.
      let anchorIdentity:Readonly<{bytes:number;sha256:string}>|undefined;
      const companionBytes = companions.map((suffix) => {
        const file=opened.companionFile(suffix);
        check(file!==undefined,'HISTORY_CHANGED_DURING_SNAPSHOT');
        if(suffix==='.anchors'){anchorIdentity=streamHeldFile(file!,()=>{});return undefined;}
        const bytes=dedicatedBuffer(file!.size);retainedBufferReleases.push(borrowCommandBuffers([bytes]));
        let offset=0;for(const chunk of heldChunks(file!)){bytes.set(chunk,offset);offset+=chunk.length;}
        return bytes;
      });
      if(configReadFailed)throw configReadError;
      if(configFailed)throw new GatewayError("INVALID_INPUT",false,"gateway.json does not parse as a gateway configuration");
      const view=opened.boundStorage();
      const slot=storageBinding?.id!==undefined&&view?.slotStorageId===storageBinding.id?storageBinding.slot:null;
      const planned = planSnapshotFacts(source, opened, slot, 1 + companions.length + (config === undefined ? 0 : 1));
      plan = planned; // Own held descriptors before the enclosing read commit may fail.
      // Owned plan handles, names/counts and detached header/companion bytes leave this read; State does not.
      return { head, companions, companionBytes, anchorIdentity, config, planned, planningCompanionEntries:present.size };
    };
    const prepared=prepare(),remoteWitnessCheck=opened.remoteWitnessCheck;
    const { head, companions, companionBytes, anchorIdentity } = prepared; plan = prepared.planned;
    ownSeam(MEMORY_PHASE,'lists')?.('snapshot',plan.census.entries,
      captureSnapshotPlanListEntries(plan).entries+companions.length+companionBytes.length);
    afterPlan(target); // a test's hook between the plan and the copy (published: inert)
    invocation.phase = 'CREATING_TARGET';
    targetHeld = createChildDirectory(parentHeld(ancestries[0]!), basename(target));
    invocation.phase = 'INCOMPLETE';
    recordsHeld = createChildDirectory(targetHeld, "records");
    const into = targetHeld;
    const manifest = openManifest(into, { head, admissions: plan.admissions, allowance: plan.allowance, bound: plan.bound, slot: plan.slot });
    closeIncompleteManifest = () => manifest.closeIncomplete();
    const put = (name: string, bytes: Uint8Array): void => {
      const release=borrowCommandBuffers([bytes]);
      try {const fd = createChildFile(into, name);
        try { writeAllHeld(fd, bytes); fsyncSync(fd); } finally { closeSync(fd); }
        manifest.file(name, bytes.length, digest(bytes));
      }finally {release();}
    };
    const h = copyHeld(historyHeld, into, "history.jsonl");
    // D26 (3B-R12; PSEUDOCODE-06 B6; IMP-5): the copied history must be the history the replay judged. copyHeld hashes the
    // bytes as it writes them; opened.identity is the completed replay's length and SHA-256, on the held format-2 route and
    // the ordinary route alike. A difference refuses before the history line, so no manifest line names the copy and no
    // trailer is written (phase INCOMPLETE). A head comparison would miss bytes that replay to the same head.
    check(h.bytes === opened.identity.bytes && h.sha256 === opened.identity.sha256, "HISTORY_CHANGED_DURING_SNAPSHOT",
      "the history copied into the snapshot is not the history that was replayed (its length or SHA-256 differs); something changed the history while the snapshot ran");
    manifest.file("history.jsonl", h.bytes, h.sha256);
    companions.forEach((suffix,i)=>{
      if(suffix!=='.anchors'){put('history.jsonl'+suffix,suffix==='.witness.json'?withoutTokens(companionBytes[i]!):companionBytes[i]!);return;}
      const file=opened.companionFile(suffix)!;
      {const copied=copyHeld(file,into,'history.jsonl'+suffix);
        check(copied.bytes===anchorIdentity!.bytes&&copied.sha256===anchorIdentity!.sha256,'HISTORY_CHANGED_DURING_SNAPSHOT');
        manifest.file('history.jsonl'+suffix,copied.bytes,copied.sha256);
      }
    });
    if (config !== undefined) put("gateway.json", config);
    if (window === undefined) copyRecords(plan, recordsHeld, manifest, () => lease.assertOwned());
    else yield* copyRecords(plan, recordsHeld, manifest, () => lease.assertOwned(), window);
    const copyCollectionEntries=Math.max(captureSnapshotCopyListPeak(plan),captureSnapshotPlanningListPeak(plan)+prepared.planningCompanionEntries);
    confirmSnapshotHistory(historyHeld, opened.identity.sha256);
    companions.forEach((suffix,i)=>{
      if(suffix!=='.anchors'){const current=readHeldFile(historyParent,historyName+suffix,companionLimit(suffix)),release=borrowCommandBuffers([current]);try{check(digest(current)===digest(companionBytes[i]!),"HISTORY_CHANGED_DURING_SNAPSHOT");}finally{release();}return;}
      const file=opened.companionFile(suffix)!;
      const current=streamHeldFile(file,()=>{});check(current.bytes===anchorIdentity!.bytes&&current.sha256===anchorIdentity!.sha256,'HISTORY_CHANGED_DURING_SNAPSHOT');
    });
    // S11(a) precedes S11(b): failed owner/work-file disposal leaves no
    // completion trailer, even after every source file has already copied.
    if (collectMemory && replayFacts?.memoryMode === 'ORDINARY') {
      const report=replayFacts.memory();
      ordinaryMemory=Object.freeze({version:report.version,mode:'ORDINARY' as const,events:report.events,admissions:report.admissions,historyBytes:report.historyBytes,maxRss:report.maxRss});
    }
    const replayMemoryInputs=replayFacts?.memoryMode==='FORMAT2'?captureInspectMemoryInputs(replayFacts):undefined;
    const sourceErrors = closeSource();
    if (sourceErrors.length !== 0) throwWithCleanup(sourceErrors[0], sourceErrors.slice(1), 'SNAPSHOT_CLOSE_FAILED');
    invocation.phase = 'TRAILER';
    const entries = manifest.finish();
    invocation.phase = 'COMPLETE';
    syncHeld(recordsHeld);
    syncHeld(targetHeld);
    const result = {
      status: "PRIVATE_SNAPSHOT_CREATED" as const, format: 2 as const, files: entries, walk: walkMode(), pinnedHead: companions.includes(".head"), anchors: companions.includes(".anchors"),
      witnessState: companions.includes(".witness.json"), configuration: config !== undefined, packedFiles: plan.packed.length, liveOrphans: plan.census.orphans,
      keysIncluded: false as const, restoreAuthorized: false as const,
      // An offline copy: the remote witnesses are not asked ("SKIPPED": the policy has requireOnOpen and the gate was not
      // waited for), so the snapshot proves integrity of what was copied, never that it is the witnessed latest.
      remoteWitnessCheck, currentnessEstablished: false as const,
    };
    if(replayMemoryInputs!==undefined)snapshotReplayInputs.set(result,replayMemoryInputs);
    const censusBytes=captureCensusTableBytes(plan.census);
    snapshotCommandTableBytes.set(result,censusBytes);recordSnapshotCensusTable(censusBytes);
    rememberCommandCollections(result,'snapshot',companions.length+companionBytes.length,copyCollectionEntries);
    if (ordinaryMemory !== undefined) experimentalSnapshotReports.set(result, ordinaryMemory);
    return result;
  } catch (error) { failed = true; primary = error; throw error; }
  finally {
    const errors = closeSource();
    for(const release of retainedBufferReleases)try{release();}catch(error){errors.push(error);}
    // Close an unfinished manifest without manufacturing its trailer. finish()
    // already takes terminal ownership of its own close, so never retry it.
    try { closeIncompleteManifest?.(); } catch (error) { errors.push(error); }
    // No frame is held while copying; no recursive target removal or retry.
    // Keep the existing descriptor-only handling for copied target/history handles.
    for (const d of [recordsHeld, targetHeld]) if (d !== undefined) { try { closeSync(d.fd); } catch { /* closed */ } }
    if (historyHeld !== undefined) { try { closeSync(historyHeld.fd); } catch { /* closed */ } }
    if (plan !== undefined) {
      // Acquired plan directories are distinct held opens. Attempt each exactly
      // once, including all root ancestors; retain close failures, never retry.
      for (const directory of plan.held.values())
        try { closeHeldChecked(directory); } catch (error) { errors.push(error); }
      try { closeHeldChecked(plan.root); } catch (error) { errors.push(error); }
    }
    for (const chain of ancestries) for (const d of chain) try { closeHeld(d); } catch (error) { errors.push(error); }
    try { lease.release(); } catch (error) { errors.push(error); }
    if (errors.length !== 0) {
      if (failed) throwWithCleanup(primary, errors, 'SNAPSHOT_AND_CLOSE_FAILED');
      throwWithCleanup(errors[0], errors.slice(1), 'SNAPSHOT_CLOSE_FAILED');
    }
  }
}
/** Verify a private snapshot: /2 (snapshot.jsonl) or /1 (snapshot.json). Offline: currentness is never established. */
export function verifySnapshot(directory: string) {
 const result=withCommandBufferAccounting(()=>executeVerifySnapshot(directory));
 const ordinary=verifiedOrdinaryMemory(result);
 const memory=ordinary===undefined?boundedCommandMemory('verify',result):assembleExperimentalOrdinaryCommandMemory(ordinary);
 return Object.freeze(Object.assign(result,{memory,youngGenerationBound:youngGenerationBound(),oldGenerationGrowth:oldGenerationGrowth()})); // 3A item 10; RSS-GAP-02 ruling
}
function executeVerifySnapshot(directory: string) {
  let v2 = false;
  try { lstatSync(join(directory, SNAPSHOT2_MANIFEST)); v2 = true; } catch (error) { if (codeOf(error) !== "ENOENT") throw error; }
  const result=v2 ? verifySnapshotV2(directory) : verifySnapshotV1(directory);
  rememberCompletedCommandRss(result);return result;
}
function verifySnapshotV2(directory: string) {
  const root = openSnapshotRoot(directory);
  let v: ReturnType<typeof verifyManifest2> | undefined;
  return withVerificationCleanup(() => {
    v = verifyManifest2(root, SNAPSHOT_TOP_FILES);
    const verified = v;
    const h = verified.header, expectedHistory = verified.expected.get("history.jsonl");
    check(expectedHistory !== undefined, "SNAPSHOT_INVALID", "the snapshot has no history.jsonl");
    // Astra-Sec 143004Z control point: between the manifest pass and the semantic pass (published: inert).
    betweenPasses(directory);
    // 04aa0cb+1 (IMPL-01): the semantic pass reads exactly the bytes the manifest pass hashed, through the held tree. The history
    // is held, its bytes checked against its manifest line (streamed), replayed through the held root, and confirmed after.
    // e2a26df+1 (Astra-Sec 161453Z finding 1): Core reads the pin (.head) and the anchor log (.anchors) by name, beside the
    // history. Before Core opens the store, the history.jsonl family in the held root must be exactly the manifest's, and
    // each listed companion is held open and checked against its manifest line; after Core has judged (state() and verify()),
    // each held file is confirmed again (descriptor and name still the same file, unchanged) and the family is listed again.
    // So the pin and anchor bytes Core judged are the listed bytes, up to the swap-and-restore residual CHOICES-05 accepts.
    const companions = HISTORY_COMPANIONS.filter((suffix) => verified.expected.has(`history.jsonl${suffix}`));
    const family = (): string => {
      const names:string[]=[];let unknown=false;
      // Exhaust the held walk, but retain only the fixed protocol companion names.
      for(const entry of children(root))if(entry.name.startsWith('history.jsonl.')){
        if(HISTORY_COMPANIONS.some(suffix=>entry.name==='history.jsonl'+suffix))names.push(entry.name);else unknown=true;
      }
      return unknown?'UNLISTED_COMPANION':names.sort().join('|');
    };
    const listedFamily = companions.map((suffix) => `history.jsonl${suffix}`).sort().join("|");
    check(family() === listedFamily, "SNAPSHOT_MISMATCH", "the history's companion files are not the ones the manifest lists", "COMPANION_SET_MISMATCH");
    const history = openChildFile(root, "history.jsonl", MAX_HISTORY_BYTES, "history"), held: OpenedFile[] = [];
    let semanticFilesPending = true;
    const closeSemanticFiles = (): void => {
      if (!semanticFilesPending) return;
      semanticFilesPending = false; // never retry a failed close or a reused fd
      withVerificationCleanup(() => undefined, [() => closeSync(history.fd), ...held.map(file => () => closeSync(file.fd))]);
    };
    return withVerificationCleanup(() => {
      const got = streamHeldFile(history, () => {});
      check(got.bytes === expectedHistory!.bytes && got.sha256 === expectedHistory!.sha256, "SNAPSHOT_MISMATCH", "history.jsonl does not match its manifest line", "HISTORY_MANIFEST_MISMATCH");
      for (const suffix of companions) {
        const name = `history.jsonl${suffix}`, file = openChildFile(root, name, companionLimit(suffix));
        held.push(file);
        const bytes = streamHeldFile(file, () => {}), want = verified.expected.get(name)!;
        check(bytes.bytes === want.bytes && bytes.sha256 === want.sha256, "SNAPSHOT_MISMATCH", `${name} does not match its manifest line`);
      }
      // Capture the manifest-checked configuration for the same offline facts pass.
      let binding:ReturnType<typeof captureOfflineStorageBindingOption>,configFailed=false;
      if(verified.expected.has('gateway.json')){
        const bytes=readListed(root,'gateway.json',CONFIG_LIMIT,verified.expected.get('gateway.json')),release=borrowCommandBuffers([bytes]);
        try {binding=captureOfflineStorageBindingOption({storageBinding:storageBindingOf(parseGatewayConfig(parseStrictJson(bytes,{maxBytes:CONFIG_LIMIT,maxDepth:24,maxNodes:8192})))});}catch {configFailed=true;}finally{release();}
      }
      return withOwnedSnapshotFacts(join(root.path, "history.jsonl"), facts => {
        const identity=facts.fullIdentity(),pinnedHeadStatus=identity.pinnedHeadStatus;
        confirmFile(history);for(const file of held)confirmFile(file);
        check(family()===listedFamily,'SNAPSHOT_MISMATCH',"the history's companion files changed while Core judged them",'COMPANION_SET_MISMATCH');
        check(identity.head.hash === h.head.hash && identity.head.position === h.head.position && identity.head.canonicalTime === h.head.canonicalTime, "SNAPSHOT_MISMATCH", "the history's head is not the head the manifest recorded");
        const judgedOff = judgedMismatch(identity, (name) => verified.expected.get(name));
        if (judgedOff?.reason === "HISTORY_MANIFEST_MISMATCH") throw new GatewayError("SNAPSHOT_MISMATCH", false, "history.jsonl as Core judged it is not the file the manifest lists", "HISTORY_MANIFEST_MISMATCH");
        if (judgedOff !== undefined) throw new GatewayError("SNAPSHOT_MISMATCH", false, `${judgedOff.name} as Core judged it is not the file the manifest lists`);
        check(identity.admissions === h.admissions, "SNAPSHOT_INVALID", "the manifest's admissions are not the history's", "HEADER_INVALID");
        if(configFailed)throw new GatewayError('SNAPSHOT_INVALID',false,"the snapshot's gateway.json does not parse",'CONFIGURATION_INVALID');
        const storage=facts.boundStorage(),slot=binding?.id!==undefined&&storage?.slotStorageId===binding.id?binding.slot:null;
        check(h.slot === slot, "SNAPSHOT_INVALID", "the manifest's slot is not the one the snapshot's gateway.json binds at its head", "SLOT_MISMATCH");
        ownSeam(MEMORY_PHASE,'lists')?.('verify',verified.entries,
          captureVerifiedManifestListEntries(verified).entries+companions.length+held.length);
        const packed = verifyPackedFacts2(verified.directories.has("records/packed") ? verified.dirAt("records/packed") : undefined, verified.expected, facts, slot, verified.dirAt("records"));
        check(h.allowance === packed.allowance && h.bound === snapshotBound(h.admissions, packed.allowance), "SNAPSHOT_INVALID", "the manifest's allowance or bound is not the one this history and its packed records give", "HEADER_INVALID");
        check(verified.entries + 1 <= h.bound, "SNAPSHOT_INVALID", `lists ${verified.entries} entries; the bound is ${h.bound}`, "BOUND_EXCEEDED");
        const records = compareLooseRecords(facts, verified.dirAt("records"), listedRecords(root, verified), packedCallsOf(packed));
        const result = {
          status: "PRIVATE_SNAPSHOT_VERIFIED" as const, ...recordsNote(records), format: 2 as const, files: verified.entries, walk: walkMode(), eventCount: identity.events, pinnedHeadStatus,
          anchors: verified.files.has("history.jsonl.anchors"), witnessState: verified.files.has("history.jsonl.witness.json"), configuration: verified.files.has("gateway.json"),
          packedIndexes: packed.indexes, packedOperations: packed.operations, records, currentnessEstablished: false as const, restoreAuthorized: false as const,
        };
        rememberCommandCollections(result,'verify',captureVerifiedManifestListEntries(verified).entries+companions.length+held.length,capturePackedVerificationListPeak(packed));
        return result;
     },binding===undefined?{}:{storageBinding:binding},root,history,new Map(held.map(file=>[file.name.slice('history.jsonl'.length),file])));
    }, [closeSemanticFiles]);
  }, [() => v?.release(), () => closeHeld(root)]);
}
function verifySnapshotV1(directory: string) {
  const heldRoot = openRoot(privateDirectory(directory));
  // Astra M40 review (HIGH): the semantic pass holds the history and each listed companion, checks them against the manifest and lends
  // exactly those descriptors to replay (as edition 2 does), so Core never reopens them by name between the passes.
  let history: OpenedFile | undefined;
  const held: OpenedFile[] = [];
  return withVerificationCleanup(() => {
    const root = heldRoot.path, recordDirectory = privateDirectory(join(root, "records"));
    const rows = new Map<string, Readonly<{ bytes: number; sha256: string }>>();
    const manifest = exact(readPrivate(join(root, "snapshot.json")), ["version", "head", "files", "restoreAuthorized"]);
    const topFiles = Object.keys(SNAPSHOT_TOP_FILES);
    check(manifest.version === "irontrellis-private-snapshot/1" && manifest.restoreAuthorized === false && Array.isArray(manifest.files) && manifest.files.length <= RECORD_ENTRIES + topFiles.length, "SNAPSHOT_INVALID");
    const seen = new Set<string>();
    for (const raw of manifest.files as unknown[]) {
      const row = exact(raw, ["path", "bytes", "sha256"]) as Readonly<{ path: string; bytes: number; sha256: string }>;
      if (!(topFiles.includes(row.path) || /^records\/[A-Za-z0-9:_.-]+$/.test(row.path))) throw withFields(new GatewayError("SNAPSHOT_INVALID", false, "lists an unexpected file"), { path: String(row.path).slice(0, 64) });
      check(!seen.has(row.path), "SNAPSHOT_INVALID", "lists a file twice");
      seen.add(row.path);
      // Hash listed files as a stream: /1 histories must not become a whole-file Buffer.
      const filePath=join(root,row.path),parent=row.path.startsWith("records/") ? openRoot(dirname(filePath)) : heldRoot;let file:OpenedFile|undefined;
      withVerificationCleanup(()=>{
        file=openChildFile(parent,basename(filePath),snapshotLimit(row.path), row.path === "history.jsonl" ? "history" : undefined);
        const got=streamHeldFile(file,()=>{});
        checkAt(got.bytes===row.bytes&&got.sha256===row.sha256,'SNAPSHOT_MISMATCH',{ path: String(row.path) },'a listed file does not match its checksum');
      },[()=>{if(file)closeSync(file.fd);},()=>{if(parent!==heldRoot)closeHeldChecked(parent); }]);
      if (row.path === "history.jsonl" || row.path.startsWith("history.jsonl.")) rows.set(row.path, row);
    }
    const topSeen:string[]=[];for(const name of seen)if(!name.startsWith('records/'))topSeen.push(name);
    const retainedCollections=manifest.files.length+seen.size+topFiles.length+topSeen.length;
    let collectionPeak=retainedCollections+topSeen.length+2;
    const expectedRoot = ["records", "snapshot.json", ...topSeen].sort().join("|");
    const rootNames=readdirSync(root);collectionPeak=Math.max(collectionPeak,retainedCollections+rootNames.length);
    const recordNames=readdirSync(recordDirectory);collectionPeak=Math.max(collectionPeak,retainedCollections+rootNames.length+recordNames.length);
    check(seen.has("history.jsonl") && rootNames.sort().join("|") === expectedRoot, "SNAPSHOT_INVALID", "the snapshot directory holds files its manifest does not list");
    check(recordNames.every((n) => n !== LOCK_FILE && seen.has("records/" + n)), "SNAPSHOT_INVALID", "records/ holds files the manifest does not list");
    betweenPasses(directory);
    const companions = HISTORY_COMPANIONS.filter((suffix) => seen.has(`history.jsonl${suffix}`));
    const family = (): string => {
      const names: string[] = []; let unknown = false;
      for (const entry of children(heldRoot)) if (entry.name.startsWith('history.jsonl.')) {
        if (HISTORY_COMPANIONS.some(suffix => entry.name === 'history.jsonl' + suffix)) names.push(entry.name); else unknown = true;
      }
      return unknown ? 'UNLISTED_COMPANION' : names.sort().join('|');
    };
    const listedFamily = companions.map((suffix) => `history.jsonl${suffix}`).sort().join("|");
    check(family() === listedFamily, "SNAPSHOT_MISMATCH", "the history's companion files are not the ones the manifest lists", "COMPANION_SET_MISMATCH");
    history = openChildFile(heldRoot, "history.jsonl", snapshotLimit("history.jsonl"), "history");
    const want = rows.get("history.jsonl")!, got = streamHeldFile(history, () => {});
    check(got.bytes === want.bytes && got.sha256 === want.sha256, "SNAPSHOT_MISMATCH", "history.jsonl does not match its checksum");
    for (const suffix of companions) {
      const name = `history.jsonl${suffix}`, file = openChildFile(heldRoot, name, companionLimit(suffix));
      held.push(file);
      const bytes = streamHeldFile(file, () => {}), row = rows.get(name)!;
      check(bytes.bytes === row.bytes && bytes.sha256 === row.sha256, "SNAPSHOT_MISMATCH", `${name} does not match its checksum`);
    }
    const lentHistory = history;
    return withOwnedSnapshotFacts(join(root, "history.jsonl"), facts => {
      const identity=facts.fullIdentity();
      confirmFile(lentHistory); for (const file of held) confirmFile(file);
      check(family() === listedFamily, 'SNAPSHOT_MISMATCH', "the history's companion files changed while Core judged them", 'COMPANION_SET_MISMATCH');
      check(identity.head.hash === (manifest.head as HistoryHead).hash, "SNAPSHOT_MISMATCH", "the history's head is not the head the manifest recorded");
      const judgedOff = judgedMismatch(identity, (name) => rows.get(name));
      if (judgedOff?.reason === "HISTORY_MANIFEST_MISMATCH") throw new GatewayError("SNAPSHOT_MISMATCH", false, "history.jsonl as Core judged it is not the file the manifest lists", "HISTORY_MANIFEST_MISMATCH");
        if (judgedOff !== undefined) throw new GatewayError("SNAPSHOT_MISMATCH", false, `${judgedOff.name} as Core judged it is not the file the manifest lists`);
      const loose = openChildDirectory(heldRoot, "records");
      const records = withVerificationCleanup(() => compareLooseRecords(facts, loose, (manifest.files as ListedRecord[]).filter((row) => row.path.startsWith("records/")), new Set()), [() => closeHeldChecked(loose)]);
      const result = {
        status: "PRIVATE_SNAPSHOT_VERIFIED" as const, ...recordsNote(records), files: seen.size, eventCount:identity.events, pinnedHeadStatus:identity.pinnedHeadStatus,
        anchors: seen.has("history.jsonl.anchors"), witnessState: seen.has("history.jsonl.witness.json"), configuration: seen.has("gateway.json"), records, currentnessEstablished: false as const, restoreAuthorized: false as const,
      };
      rememberCommandCollections(result,'verify',seen.size,collectionPeak-seen.size);
      return result;
    }, {}, heldRoot, lentHistory, new Map(held.map(file => [file.name.slice('history.jsonl'.length), file])));
  }, [
    () => { if (history !== undefined) closeSync(history.fd); },
    ...[0, 1, 2].map((i) => () => { const file = held[i]; if (file !== undefined) closeSync(file.fd); }),
    () => closeHeldChecked(heldRoot),
  ]);
}
