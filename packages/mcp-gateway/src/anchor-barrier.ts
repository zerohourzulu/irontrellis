import { h2Await } from "./h2-trace.ts";
/** Installer-selected report custody and dispatch checks. Structural codecs do not qualify node evidence. */
import { existsSync, mkdirSync, readdirSync, renameSync } from "node:fs";
import { join, dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { anchoringProfileClass, PRODUCTION_ANCHORING_PROFILE, TEST_PROFILE_LABEL, TEST_TRUSTED_NODE_BARRIER_LABEL, type AnchoringProfileClass, type ContentHash, type ExecutionDispatchContext, type AuthorizationDomain, type HistoryHead, type HistoryFormat, type ReplayState, canonicalEncode, eventHash, hasRecordedIntentEffect, historyIdOfGenesis } from "@ramex-labs/irontrellis";
import { encodeTrustRoot, decodeCanonicalAnchorVerifyReport, type ProfileTrustRoot, type AnchorVerifyReport, type AnchorVerificationMode } from "./anchor-profile/index.ts";
import { GatewayError, check, codeOf, data, durableCreate, exact, hash, privateDirectory, privateFileBytes, readPrivate, same, syncDirectory } from "./data.ts";
import { assertNotStopped, type BarrierEvidence } from "./dispatch-files.ts";
import { operatorLine } from "./operator-output.ts";
import { answerRanOut } from "./before-invoke-failure.ts";

export type ResumeHorizon = Readonly<{ kind: "HEAD_POSITIONS"; limit: number }>;
export type AnchorInstanceObservation = Readonly<{ destination: string; namespaceId: ContentHash; publisher: string; chainId: string; mode: AnchorVerificationMode }>;
/** Privileged host configuration. The report directory is written only by the installer-selected verifyAnchor integration. */
export type LiveAnchoringOptions = Readonly<{
  trustRootBytes: string | Uint8Array;
  reportDirectory: string;
  stopFile: string;
  /** One instance-immutables read at load. Supplying an observation does not authenticate consensus evidence. */
  readInstanceImmutables(request: Readonly<{ destination: string; chainId: string }>): Promise<AnchorInstanceObservation>;
  waitMs?: number;
  pollMs?: number;
  resumeHorizon?: ResumeHorizon;
  resumeUndispatched?: boolean;
  /** A-183.2 (i): a TEST-class profile (Etherlink Shadownet) is opened only with `true`; logged on every open. */
  allowTestProfile?: boolean;
  /**
   * A-195.1: the mode a TEST profile's barrier is measured in. `"TRUSTED_NODE"` is admitted only for a TEST-class profile with
   * `allowTestProfile: true` (where no independently administered validating Shadownet L1 node exists); default `"CONSENSUS_VERIFIED"`.
   */
  testBarrierMode?: "CONSENSUS_VERIFIED" | "TRUSTED_NODE";
}>;
/** Captured Core identity only; no live store or replay state crosses this boundary. */
export type AnchorHistoryIdentity = Readonly<{
  format: HistoryFormat; domain: AuthorizationDomain; historyId: ContentHash; genesisEventHash: ContentHash;
}>;
/** Only report-requested prefix hashes, bounded to the report directory limit. */
export type AnchorHistoryProgress = Readonly<{
  historyId: ContentHash; head: HistoryHead;
  anchorHashes: readonly Readonly<{ position: number; hash: ContentHash | null }>[];
}>;
/**
 * A required witness during the wait. `expiring`: undefined while its answer has enough time left (or none is required), else the
 * hash of the history's head now; it permits nothing. `ask`: asks the witness when its answer has run out; it rejects when no current
 * answer comes, and gives undefined while the answer still counts.
 */
export type AnchorWaitWitness = Readonly<{ expiring(): string | undefined; ask(): Promise<void> | undefined }>;
/** Without a new report or a change in the history no decision is due: the witness is then asked at most this often. */
export const WITNESS_QUESTION_MS = 10_000;
export type SelectedAnchorReport = Readonly<{ report: AnchorVerifyReport; evidence: BarrierEvidence }>;
const bound = (value: unknown, minimum: number, maximum: number): value is number => Number.isSafeInteger(value) && (value as number) >= minimum && (value as number) <= maximum;
const TRUST_MODES = new Set(["CONSENSUS_VERIFIED", "TRUSTED_NODE", "UNVERIFIED"]);
/**
 * The production chain, from Core's class table (A-183.1, A-195.2: the table is the one place the literal lives). A TEST
 * profile is opened only by `allowTestProfile` and is never classed PRODUCTION; no caller flag changes a class.
 */
export const LIVE_ANCHOR_CHAIN = PRODUCTION_ANCHORING_PROFILE.chainId;

/**
 * At most this many reports lie beside trust-root.json; above it no dispatch begins. The last REPORT_RESERVE places are for the reports
 * of calls that already wait, so a new call is refused before that. From REPORT_WARNING on the operator is told.
 */
const REPORT_LIMIT = 4096, REPORT_RESERVE = 256, REPORT_WARNING = 3500, REPORT_ARCHIVE = "archive";
/** Written before the first report moves. Named like a report but not one: an earlier release, which doesn't read the archive, can't decode it and sends nothing. */
const ARCHIVE_MARK = "0".repeat(64) + ".json";
const reportNames = (folder: string): string[] => readdirSync(folder).filter((name) => /^[0-9a-f]{64}\.json$/.test(name) && name !== ARCHIVE_MARK).sort();
function readReport(folder: string, name: string): Readonly<{ digest: ContentHash; report: AnchorVerifyReport; consistent: boolean }> {
  let result;
  try { result = decodeCanonicalAnchorVerifyReport(privateFileBytes(join(folder, name), 131072)); } catch { throw new GatewayError("STORAGE_UNAVAILABLE"); }
  check(name === result.reportDigest.slice(2) + ".json", "STORAGE_UNAVAILABLE");
  return Object.freeze({ digest: result.reportDigest, report: result.claimedReport, consistent: result.claimConsistency.status === "NO_LISTED_CLAIM_CONTRADICTION" });
}
/** What the reports say against a release, for the gateway's decision and for the archive step alike. */
function findings(reports: Iterable<AnchorVerifyReport>, manifest: ProfileTrustRoot["manifest"]) {
  const changed = new Set<AnchorVerifyReport>(), contradicted = new Set<ContentHash>(), first = new Map<ContentHash, AnchorVerifyReport>(), times = new Map<ContentHash, number>();
  let latestL1 = 0;
  for (const report of reports) {
    if (report.profileId !== manifest.id || report.chainId !== manifest.chain.id) continue;
    if (report.nodes.l1.operator === manifest.nodes.l1.operator) latestL1 = Math.max(latestL1, report.nodes.l1.headLevel);
    if (report.statement.historyId !== manifest.historyId) continue;
    const pins = manifest.nodes, nodes = report.nodes;
    if (nodes.evm.operator !== pins.evm.operator || nodes.l1.operator !== pins.l1.operator ||
      (pins.ownRollup === null ? nodes.ownRollup !== null : nodes.ownRollup === null || nodes.ownRollup.operator !== pins.ownRollup.operator)) changed.add(report);
    const prior = first.get(report.statement.digest);
    // A-161.2 with A-181.3 (J77-08): a different block or operation hash for one statement contradicts, and so does a different
    // block time for the same block hash (same l1BlockHash ⇒ same time; a null time, outside CONSENSUS_VERIFIED, states none).
    // The time is compared with the first one that any report of the statement states, so the order of the reports doesn't matter.
    const time = report.finality.l1BlockTime, priorTime = times.get(report.statement.digest);
    const blockTimeDiffers = time !== null && priorTime !== undefined && priorTime !== time;
    if (time !== null && priorTime === undefined) times.set(report.statement.digest, time);
    if (report.continuity.contradiction || blockTimeDiffers || (prior !== undefined && (prior.finality.l1BlockHash !== report.finality.l1BlockHash || prior.finality.operationHash !== report.finality.operationHash))) contradicted.add(report.statement.digest);
    if (prior === undefined) first.set(report.statement.digest, report);
  }
  return { changed, contradicted, latestL1 };
}
/** The lowest position that a call may still need a report for: the first admission that is neither sent, closed nor recorded (what the gateway asks before it sends), else the next one. */
function firstOpenPosition(state: ReplayState): number {
  let position = state.head.position + 1;
  for (const [id, admission] of state.intentAdmissions) {
    const obligation = state.obligationIdsBySourceIntent.get(id);
    if (state.admissionLapses.has(id) || state.intentConsumptions.has(id) || state.intentOutcomeStates.has(id) || hasRecordedIntentEffect(state, id) ||
      (obligation !== undefined && state.obligations.get(obligation)?.status === "CANCELLED")) continue;
    position = Math.min(position, admission.admissionHead.position);
  }
  return position;
}
/**
 * The operator's step for a report directory that fills up: moves old reports into `archive/` in it. `state` is the replayed history of
 * the trust root; without it the open calls are unknown, and nothing moves. The `keep` newest final reports stay and all at or beyond the
 * oldest of them, and so does every report that an admitted, unsent call may still use. Active reports that speak against a release stay
 * too (a detected contradiction, a changed node administration, the highest L1 head), so an earlier release sees them.
 * Nothing is deleted. A report is always in one of the two folders: a stop at any point is harmless and a repeat moves the rest. Run one at a time.
 */
export function archiveAnchorReports(options: Readonly<{ reportDirectory: string; state: ReplayState; keep?: number }>): Readonly<{ archived: number; remaining: number }> {
  const directory = privateDirectory(options.reportDirectory), keep = options.keep ?? 256, archive = join(directory, REPORT_ARCHIVE);
  check(bound(keep, 1, REPORT_LIMIT), "INVALID_INPUT", `keep must be an integer from 1 through ${REPORT_LIMIT}`);
  let manifest: ProfileTrustRoot["manifest"];
  try { manifest = encodeTrustRoot(canonicalEncode(readPrivate(join(directory, "trust-root.json")))).value.manifest; } catch { throw new GatewayError("TRUST_ROOT_INVALID", false, "The directory is not bound to a trust root"); }
  let needed = -1;
  try { if (historyIdOfGenesis(options.state.events[0]!) === manifest.historyId) needed = firstOpenPosition(options.state); } catch { /* refused below */ }
  check(bound(needed, 0, Number.MAX_SAFE_INTEGER), "INVALID_INPUT", "state must be the replayed history of this directory's trust root: without it the calls that wait are unknown, and nothing was moved");
  const names = reportNames(directory), reports = names.map((name) => ({ name, ...readReport(directory, name) }));
  // The archived reports count here as in the gateway's own decision: a report that disagrees with an archived one stays. Only active files move.
  const earlier = existsSync(archive) ? reportNames(privateDirectory(archive)).map((name) => readReport(archive, name)) : [];
  const { changed, contradicted, latestL1 } = findings([...reports, ...earlier].map((r) => r.report), manifest);
  const releasing = reports.filter((r) => r.consistent && ["L1_FINAL", "CEMENTED"].includes(r.report.finality.label)).map((r) => r.report.statement.head.position).sort((a, b) => b - a);
  const limit = Math.min(releasing[keep - 1] ?? 0, needed);
  const old = reports.filter(({ report }) => report.statement.head.position < limit && !changed.has(report) && !contradicted.has(report.statement.digest) && report.nodes.l1.headLevel < latestL1);
  if (old.length > 0) {
    operatorLine("irontrellis-mcp: don't go back to an earlier release after archiving: it doesn't read the archive. A mark in the directory makes it refuse.\n");
    if (!existsSync(join(directory, ARCHIVE_MARK))) durableCreate(join(directory, ARCHIVE_MARK), { version: "irontrellis-anchor-report-archive/1", notice: "This directory uses the archive format. Keep archive/ with it. Do not use an earlier release." });
    try { mkdirSync(archive, { mode: 0o700 }); } catch (error) { if (codeOf(error) !== "EEXIST") throw error; }
    privateDirectory(archive); syncDirectory(directory);
    // A report's name is its digest: the same name in the archive is the same report.
    for (const { name } of old) renameSync(join(directory, name), join(archive, name));
    syncDirectory(archive); syncDirectory(directory);
  }
  const remaining = names.length - old.length;
  operatorLine(`irontrellis-mcp: ${old.length} anchoring reports moved to the archive, ${remaining} remain; new calls are admitted up to ${REPORT_LIMIT - REPORT_RESERVE}.\n`);
  return Object.freeze({ archived: old.length, remaining });
}

export async function openAnchorBarrierFromIdentity(options: LiveAnchoringOptions, input: AnchorHistoryIdentity, storage: string) {
  const identity = data<AnchorHistoryIdentity>(input);
  exact(identity, ["format", "domain", "historyId", "genesisEventHash"]);
  let trustRoot: ProfileTrustRoot;
  try { trustRoot = encodeTrustRoot(options.trustRootBytes).value; } catch { throw new GatewayError("TRUST_ROOT_INVALID", false, "T1–T4 profile validation failed"); }
  const manifest = trustRoot.manifest;
  // T6 (A-195.2): the pair is in the class table; then the TEST opt-in (A-183.2 (i)); the class is checked before the
  // barrier mode, so TRUSTED_NODE never reaches a PRODUCTION profile (A-195.1).
  const profileClass: AnchoringProfileClass | undefined = anchoringProfileClass(manifest.chain.id, manifest.id);
  check(profileClass !== undefined, "TRUST_ROOT_INVALID", "T6: (chain.id, profile id) is not a pair of the anchoring class table (A-183.1)");
  check(options.allowTestProfile === undefined || typeof options.allowTestProfile === "boolean", "INVALID_INPUT");
  check(options.testBarrierMode === undefined || options.testBarrierMode === "CONSENSUS_VERIFIED" || options.testBarrierMode === "TRUSTED_NODE", "INVALID_INPUT");
  check(profileClass !== "TEST" || options.allowTestProfile === true, "TRUST_ROOT_INVALID", "TEST_PROFILE_NOT_ALLOWED: a TEST-class profile needs anchoring.allowTestProfile: true (A-183.2)", "TEST_PROFILE_NOT_ALLOWED");
  const barrierMode = options.testBarrierMode ?? "CONSENSUS_VERIFIED";
  check(barrierMode === "CONSENSUS_VERIFIED" || profileClass === "TEST", "TRUST_ROOT_INVALID", "TRUSTED_NODE_BARRIER_NOT_ALLOWED: a trusted-node barrier is for a TEST-class profile only (A-195.1)", "TRUSTED_NODE_BARRIER_NOT_ALLOWED");
  const classLabel = profileClass === "PRODUCTION" ? null : barrierMode === "TRUSTED_NODE" ? TEST_TRUSTED_NODE_BARRIER_LABEL : TEST_PROFILE_LABEL;
  if (profileClass === "TEST") operatorLine(`irontrellis-mcp: anchoring.allowTestProfile is set: profile ${manifest.id} on ${manifest.chain.id}, barrier mode ${barrierMode}; ${classLabel} (A-183.2, A-195.1)\n`);
  /**
   * The report and instance-observation modes that satisfy the barrier: CONSENSUS_VERIFIED under the default barrier; under a
   * TEST profile's trusted-node barrier TRUSTED_NODE alone (A-195.1; A-207.1 "(i) alone"). The independence pin is not asked
   * there, so a report claiming CONSENSUS_VERIFIED cannot have been qualified and is not eligible (independent review J77-01).
   */
  const barrierModes: ReadonlySet<string> = new Set(barrierMode === "TRUSTED_NODE" ? ["TRUSTED_NODE"] : ["CONSENSUS_VERIFIED"]);
  check(identity.format === "irontrellis-event/2" && same(manifest.domain, identity.domain) &&
    manifest.historyId === identity.historyId && manifest.genesisEventHash === identity.genesisEventHash, "TRUST_ROOT_INVALID", "History identity mismatch");
  // A-150.2 (ii): a consensus-verified barrier needs an independently administered L1 node. A TEST profile runs TRUSTED_NODE
  // exactly where no such node exists (A-183.2 (ii), A-195.1), so the independence pin is not asked of that mode.
  check(barrierMode === "TRUSTED_NODE" || (manifest.nodes.evm.operator !== manifest.nodes.l1.operator &&
    (manifest.nodes.ownRollup === null || manifest.nodes.ownRollup.operator !== manifest.nodes.l1.operator)), "TRUST_ROOT_INVALID", "Independent node administration is required");
  const directory = privateDirectory(options.reportDirectory), stopFile = join(privateDirectory(dirname(options.stopFile)), options.stopFile.split(/[\\/]/).at(-1)!);
  const waitMs = options.waitMs ?? 1000, pollMs = options.pollMs ?? 100;
  check(bound(waitMs, 0, 3_600_000) && bound(pollMs, 1, 60_000));
  check(options.resumeUndispatched === undefined || typeof options.resumeUndispatched === "boolean");
  const resumeUndispatched = options.resumeUndispatched !== false;
  const resumeHorizon = options.resumeHorizon === undefined ? undefined : data<ResumeHorizon>(options.resumeHorizon);
  if (resumeHorizon !== undefined) {
    exact(resumeHorizon, ["kind", "limit"]);
    check(resumeHorizon.kind === "HEAD_POSITIONS" && bound(resumeHorizon.limit, 0, Number.MAX_SAFE_INTEGER));
  }
  check(typeof options.readInstanceImmutables === "function", "TRUST_ROOT_INVALID");
  let observation: AnchorInstanceObservation;
  try { observation = data<AnchorInstanceObservation>(await h2Await("anchor-barrier/await-001", () => (options.readInstanceImmutables(Object.freeze({ destination: trustRoot.destination, chainId: manifest.chain.id }))))); }
  catch { throw new GatewayError("TRUST_ROOT_INVALID", false, "T5 instance observation unavailable"); }
  exact(observation, ["destination", "namespaceId", "publisher", "chainId", "mode"]);
  check(observation.destination === trustRoot.destination && observation.namespaceId === trustRoot.namespaceId &&
    observation.publisher === manifest.publisher && observation.chainId === manifest.chain.id && TRUST_MODES.has(observation.mode), "TRUST_ROOT_INVALID", "T5 instance immutables mismatch");
  // Evidence retains the actual observation and its reported mode, with no upgrade to consensus qualification.
  const observationPath = join(storage, `anchor-instance-${hash(observation).slice(2)}.json`);
  try { durableCreate(observationPath, observation); } catch (error) { if (codeOf(error) !== "EEXIST") throw error; }
  check(same(readPrivate(observationPath), observation), "TRUST_ROOT_INVALID");
  const rootPath = join(directory, "trust-root.json");
  try { readPrivate(rootPath); } catch (error) {
    if (codeOf(error) !== "ENOENT") throw error;
    check(!readdirSync(directory).some((name) => /^[0-9a-f]{64}\.json$/.test(name)), "TRUST_ROOT_INVALID", "A report directory must be bound to its trust root before its first report");
    try { durableCreate(rootPath, trustRoot); } catch (createError) { if (codeOf(createError) !== "EEXIST") throw createError; }
  }
  check(same(readPrivate(rootPath), trustRoot), "TRUST_ROOT_INVALID", "Report directory belongs to a different trust root");
  const seen = new Map<string, ContentHash>(), archivedReports = new Map<string, ReturnType<typeof readReport>>();
  let warned = false;
  /** Asked before an admission and in the wait, never by status or by a call that has its report: they go on above the limit. */
  const assertReportRoom = (admitted: boolean) => {
    const count = reportNames(directory).length, most = admitted ? REPORT_LIMIT : REPORT_LIMIT - REPORT_RESERVE;
    if (count >= REPORT_WARNING && !warned) { warned = true; operatorLine(`irontrellis-mcp: the anchoring report directory holds ${count} reports; above ${REPORT_LIMIT - REPORT_RESERVE} no new call is admitted. Move old ones with archiveAnchorReports (LIVE-ANCHORING.md, "Report custody").\n`); }
    check(count <= most, "STORAGE_UNAVAILABLE", `the anchoring report directory holds ${count} reports, more than ${most}; the operator moves old ones with archiveAnchorReports`, "ANCHOR_REPORTS_FULL");
  };
  const openWaits = new Set<string>(), lastReasons = new Map<string, string>();
  const assertRunning = () => assertNotStopped(stopFile);
  const checkProgress = (current: AnchorHistoryProgress) => {
    check(current.historyId === identity.historyId, "HISTORY_IDENTITY_MISMATCH");
    check(bound(current.head.position, 0, Number.MAX_SAFE_INTEGER) && Array.isArray(current.anchorHashes) && current.anchorHashes.length <= 4096, "STORAGE_UNAVAILABLE");
    const hashes = new Map<number, ContentHash | null>();
    for (const point of current.anchorHashes) {
      check(bound(point.position, 0, Number.MAX_SAFE_INTEGER) && !hashes.has(point.position) &&
        (point.hash === null || typeof point.hash === "string" && /^0x[0-9a-f]{64}$/.test(point.hash)) &&
        (point.position <= current.head.position || point.hash === null), "STORAGE_UNAVAILABLE");
      hashes.set(point.position, point.hash);
    }
    return hashes;
  };
  const horizon = (context: ExecutionDispatchContext, current: AnchorHistoryProgress, now: number) => {
    checkProgress(current);
    if (!context.resumed || resumeHorizon === undefined) return;
    const elapsed = current.head.position - context.admissionHead.position;
    check(bound(now, 0, Number.MAX_SAFE_INTEGER) && elapsed >= 0 && elapsed <= resumeHorizon.limit, "RESUME_HORIZON");
  };
  /** Fresh protected report bytes, shared by position selection and eligibility. */
  function readReports() {
    privateDirectory(directory);
    check(same(readPrivate(rootPath), trustRoot), "TRUST_ROOT_INVALID");
    // The directory is listed before its archive: a report that is being moved is in one of the two lists, or in both.
    const names = reportNames(directory), archive = join(directory, REPORT_ARCHIVE), archived = new Set(existsSync(archive) ? reportNames(privateDirectory(archive)) : []);
    const reports = new Map<ContentHash, AnchorVerifyReport>(), consistent = new Set<ContentHash>(), live = new Set<ContentHash>();
    for (const name of new Set([...names, ...archived])) {
      // An archived report was checked against its name when it was first read; its bytes are not read again at every poll.
      let result = archived.has(name) ? archivedReports.get(name) : undefined;
      if (result === undefined) {
        const moved = archived.has(name) || (!existsSync(join(directory, name)) && existsSync(join(archive, name)));
        result = readReport(moved ? archive : directory, name);
        if (moved) archivedReports.set(name, result); else live.add(result.digest);
      }
      check(!seen.has(name) || seen.get(name) === result.digest, "STORAGE_UNAVAILABLE");
      seen.set(name, result.digest);
      reports.set(result.digest, result.report);
      if (result.consistent) consistent.add(result.digest);
    }
    // Once observed, a report's disappearance is an incident, never a way to clear a contradiction.
    check([...seen.keys()].every((name) => reports.has(("0x" + name.slice(0, -5)) as ContentHash)), "STORAGE_UNAVAILABLE");
    return { reports, consistent, live };
  }
  /** The positions of the reports that may release a dispatch, at most the newest 4,096 (Core's bound for one question). */
  const requestedPositions = (): readonly number[] => {
    const { reports, live } = readReports();
    return Object.freeze([...new Set([...live].map((digest) => reports.get(digest)!.statement.head.position))].sort((a, b) => a - b).slice(-REPORT_LIMIT));
  };
  /** Reads protected report bytes only. It never calls a node or infers chain finality from a clock. */
  function eligible(context: ExecutionDispatchContext, current: AnchorHistoryProgress, wanted?: ContentHash): SelectedAnchorReport | undefined {
    const hashes = checkProgress(current), { reports, consistent, live } = readReports();
    for (const report of reports.values()) {
      if (report.profileId !== manifest.id || report.chainId !== manifest.chain.id || report.statement.historyId !== manifest.historyId) continue;
      const previous = report.continuity.previousReportDigest;
      check(previous === null || reports.has(previous), "STORAGE_UNAVAILABLE");
    }
    const { changed, contradicted, latestL1 } = findings(reports.values(), manifest);
    const candidates = [...reports].filter(([digest, report]) => {
      const nodes = report.nodes, pins = manifest.nodes;
      return changed.size === 0 && (wanted === undefined || digest === wanted) && live.has(digest) && consistent.has(digest) && barrierModes.has(observation.mode) && report.profileId === manifest.id && report.chainId === manifest.chain.id &&
        report.statement.historyId === manifest.historyId && report.statement.head.position >= context.admissionHead.position &&
        hashes.get(report.statement.head.position) === report.statement.head.hash &&
        ["L1_FINAL", "CEMENTED"].includes(report.finality.label) && barrierModes.has(report.finality.mode) &&
        !contradicted.has(report.statement.digest) && nodes.evm.operator === pins.evm.operator && nodes.evm.chainId === pins.evm.chainId &&
        nodes.l1.operator === pins.l1.operator && nodes.l1.chainId === pins.l1.chainId &&
        (pins.ownRollup === null ? nodes.ownRollup === null : nodes.ownRollup !== null && nodes.ownRollup.operator === pins.ownRollup.operator && nodes.ownRollup.chainId === pins.ownRollup.chainId) &&
        (manifest.maxL1HeadLag === null || latestL1 - nodes.l1.headLevel <= manifest.maxL1HeadLag);
    });
    candidates.sort(([a, x], [b, y]) => y.statement.head.position - x.statement.head.position || y.observedAt - x.observedAt || a.localeCompare(b));
    const chosen = candidates[0];
    if (chosen === undefined) return undefined;
    const [reportDigest, report] = chosen;
    return Object.freeze({ report, evidence: Object.freeze({ statementDigest: report.statement.digest, statementHead: report.statement.head,
      profileId: report.profileId, chainId: report.chainId, label: report.finality.label, mode: report.finality.mode, reportDigest }) });
  }
  // J77-10: every barrier record this gateway writes or reads must name the open trust root's pair, and (step 5b review,
  // defence in depth) the open barrier's mode, the only mode eligible() admits (A-195.1, A-207.1).
  const profile = Object.freeze({ profileId: manifest.id, chainId: manifest.chain.id, mode: barrierMode });
  return Object.freeze({ trustRoot, profile, profileClass, barrierMode, classLabel, resumeUndispatched, resumeHorizon, waitMs, assertRunning, assertReportRoom, horizon, requestedPositions, eligible,
    deadline: () => performance.now() + waitMs,
    remember(operationId: string, reason: string) { lastReasons.set(operationId, reason); },
    status(operationId: string) { return { status: openWaits.has(operationId) ? "DELAYED" : "NOT_DISPATCHED", reason: lastReasons.get(operationId) ?? "NOT_STARTED", dispatchPerformed: false,
      resumeHorizon: resumeHorizon ?? null, resumeUndispatched, profileClass, barrierMode, classLabel }; },
    async wait(context: ExecutionDispatchContext, read: (positions: readonly number[]) => AnchorHistoryProgress, assertCurrent: () => void, deadline: number, now: () => number, onProgress?: (reason: string) => void, witness?: AnchorWaitWitness): Promise<SelectedAnchorReport | undefined> {
      openWaits.add(context.operationId);
      let decided: Readonly<{ at: number; head: string; reports: number }> | undefined;
      try {
        for (;;) {
          assertRunning(); assertReportRoom(true);
          // While the witness's answer has enough time left, every poll is a full check, as without a witness. When it has not, a full
          // check needs a new answer, so it is made only when a decision is due: at the first look, for a new report, for a change in
          // this machine's own history (a withdrawal, a fence), and once in WITNESS_QUESTION_MS. A question that is under way when
          // the wait ends may still end; one full check follows, and what it finds counts. Then the wait is over.
          const head = witness?.expiring();
          if (head !== undefined) {
            const at = performance.now(), left = deadline - at;
            requestedPositions(); // reads and checks the report directory; `seen` then holds every report
            if (decided !== undefined && left > 0 && decided.head === head && decided.reports === seen.size && at - decided.at < WITNESS_QUESTION_MS) {
              await h2Await("anchor-barrier/await-002", () => (new Promise<void>((resolve) => setTimeout(resolve, Math.min(pollMs, left)))));
              continue;
            }
            // After the deadline no question begins. The first look belongs to the call itself: it is always made, also with a wait of 0 ms.
            const asked = decided === undefined || left > 0 ? witness!.ask() : undefined;
            if (asked !== undefined) await asked;
          }
          const fullCheck = (): AnchorHistoryProgress => { assertCurrent(); const seenNow = read(requestedPositions()); horizon(context, seenNow, now()); return seenNow; };
          let current: AnchorHistoryProgress;
          try { current = fullCheck(); }
          catch (error) {
            // The witness's answer ran out between the look above and this check. That says nothing about the access: the witness is
            // asked once more and the whole check made again. Without a new answer the wait ends with that error, and nothing is sent.
            const e = error as { code?: unknown; detail?: { reason?: unknown } } | null;
            if (witness === undefined || !(e?.code === "WITNESS_UNAVAILABLE" ? e.detail?.reason === "NOT_CHECKED" : answerRanOut(error))) throw error;
            // The deadline has passed: the wait is over without a decision. Nothing is sent.
            if (performance.now() >= deadline) { lastReasons.set(context.operationId, "DELAYED"); onProgress?.("DELAYED"); return undefined; }
            const again = witness.ask();
            if (again === undefined) throw error;
            await again;
            current = fullCheck();
          }
          decided = { at: performance.now(), head: current.head.hash, reports: seen.size };
          const selected = eligible(context, current);
          if (selected !== undefined) return selected;
          lastReasons.set(context.operationId, "DELAYED");
          onProgress?.("DELAYED");
          const remaining = deadline - performance.now();
          if (remaining <= 0) return undefined;
          await h2Await("anchor-barrier/await-002", () => (new Promise<void>((resolve) => setTimeout(resolve, Math.min(pollMs, remaining)))));
        }
      } finally { openWaits.delete(context.operationId); }
    },
    timeRemaining(deadline: number) { return performance.now() < deadline; },
  });
}
export type BoundedAnchorBarrier = Awaited<ReturnType<typeof openAnchorBarrierFromIdentity>>;

/** Historical replay-state API used by pinned conformance generators. The
 * shared gateway calls the bounded constructor directly. This compatibility
 * adapter projects only identity and report-requested hashes on each call;
 * it does not pass Maps or an entire historical prefix into the barrier. */
export function openAnchorBarrier(options: LiveAnchoringOptions, state: ReplayState, storage: string) {
  const genesis = state.events[0]!;
  const identity: AnchorHistoryIdentity = { format: state.format, domain: state.genesis.domain,
    historyId: historyIdOfGenesis(genesis), genesisEventHash: eventHash(genesis) };
  return openAnchorBarrierFromIdentity(options, identity, storage).then((barrier) => {
    const progress = (current: ReplayState, positions: readonly number[] = barrier.requestedPositions()): AnchorHistoryProgress => ({
      historyId: historyIdOfGenesis(current.events[0]!), head: { ...current.head },
      anchorHashes: positions.map((position) => ({ position, hash: current.eventHistoryHashes[position] ?? null })),
    });
    return Object.freeze({ ...barrier,
      horizon(context: ExecutionDispatchContext, current: ReplayState, now: number) { return barrier.horizon(context, progress(current, []), now); },
      eligible(context: ExecutionDispatchContext, current: ReplayState, wanted?: ContentHash) { return barrier.eligible(context, progress(current), wanted); },
      wait(context: ExecutionDispatchContext, read: () => ReplayState, assertCurrent: () => void, deadline: number, now: () => number) {
        return barrier.wait(context, (positions) => progress(read(), positions), assertCurrent, deadline, now);
      },
    });
  });
}

export type AnchorBarrier = Awaited<ReturnType<typeof openAnchorBarrier>>;
