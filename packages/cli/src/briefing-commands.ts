/**
 * f25 (SPEC-F25-02 with ERRATUM-01): the operator briefing at sign-in for the irontrellis command.
 *   - the automatic step after a command (S6): a digest on standard error in an interactive session, a report file otherwise;
 *   - irontrellis brief [--ack] [--json] [--no-names] [--from <position>] [--known-issues] [--exit-status] (B4, K1);
 *   - irontrellis operator-store init --shared --group <name> and operator-store status (L4; Linux and macOS only);
 *   - the refusal writer of this command (P2: writeCliError calls persistCliRefusal after the refusal is written);
 *   - doctor's findings (D1).
 * A briefing is advisory and unsigned; nothing here is a security control, and nothing depends on an acknowledgement (K7).
 * Nothing here changes a command's standard output, exit code or its own standard-error text (S6 item 6).
 */
import * as fs from "node:fs";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";
import {
  accountRef, accountWords, appendOperatorLine, cacheWriteRefusal, nameOfUid, operatorSeams, safeText, effectiveAccount, interactiveTerminal, localTime, notRecordedSentence, nowMs, operatorHome, readCache,
  readOperatorStore, recordRefusal as recordOperatorRefusal, briefedInStoreTail, sessionFacts, storeStatus, underSudo, writeCache, initSharedStore, folderProblem, flushEarlierCounts, operatorPlatform,
  windowsBriefingRead, windowsRecordsFolder, recordsFolderNotRecorded, loadBriefingModule,
  noteNotRecorded, REBRIEF_MS, REPEAT_MS, SHOWN_CAP_PER_8H, ACK_DAILY_CAP, NOT_RECORDED_WORDS,
  type WindowsRecordFacts, type AccountRef, type EffectiveAccount, type Effect, type HistoryCache, type NotRecordedCause, type OperatorCache, type SessionFacts,
} from "@ramex-labs/irontrellis/internal-operator";
import type { Briefing, BriefingModule, Built, HistoryView, KnownIssues } from "@ramex-labs/irontrellis/internal-operator";
// M6: the briefing module is loaded only when a briefing is built (a sign-in, brief, doctor's cursor check), never on the
// ordinary path of a command.
let briefingModule: BriefingModule | undefined;
const loadBriefing = async (): Promise<BriefingModule> => briefingModule ??= await loadBriefingModule();
const B = (): BriefingModule => { if (briefingModule === undefined) throw "the briefing module is not loaded"; return briefingModule; };
import { UsageError, flag, str, type OptionSpec, type Parsed } from "./args.ts";
import { dispositionsSummary, statAtName } from "./overrides.ts";
import { TRELLIS2_FORMAT, canonicalPath } from "@ramex-labs/irontrellis";
import { CliError, openReader, openedHistory, readRelaxationOf, READ_RELAXATION_OPTIONS, type Global } from "./history.ts";
import type { Command, Outcome } from "./commands.ts";
import type { Lines, Style } from "./output.ts";

/** N1: the known-issues list shipped in this package. */
export const KNOWN_ISSUES_FILE = fileURLToPath(new URL("../known-issues.json", import.meta.url));
/** S6 item 2: commands after which no automatic step runs. */
const NO_AUTO_STEP = new Set(["brief", "init", "doctor", "operator-store init", "operator-store status", "demo"]);
/** S6 item 6: the step's own time limit after the command's work. */
export const STEP_LIMIT_MS = 2000;
/** MR-275: the digest's first-time Windows record set-up has a bound of its own, after the digest is printed. */
export const SETUP_LIMIT_MS = 4000;
export const SETUP_LINE = "Setting up this account's briefing record (first time only)…";
/** B9: at most 32 report files are kept. */
const REPORTS_KEPT = 32;

type HelperApprovals = readonly Readonly<{ kind: string; account: string; valid: boolean; revoked: boolean; method: string; approver: string; at: string }>[];
type SignIn = Readonly<{ me: EffectiveAccount; session: SessionFacts; sudo: boolean; home: string; cache: OperatorCache; loginAccount?: AccountRef }>;
/** S1, S3, S5: who, which session, which home (the account database's under sudo), and the cache there. */
function signIn(): SignIn {
  const me = effectiveAccount();
  const plainHome = operatorHome(false);
  const plainCache = readCache(plainHome);
  const session = sessionFacts(plainCache.parents);
  const sudo = underSudo(session, me);
  const home = sudo ? operatorHome(true) : plainHome;
  const cache = sudo ? readCache(home) : plainCache;
  if (session.parentEntry !== undefined) cache.parents = [...cache.parents.filter((p) => p.ppid !== session.parentEntry!.ppid), session.parentEntry];
  const login = session.loginAccount;
  const loginAccount = sudo && login !== undefined ? Object.freeze({ ...(login.id === undefined ? {} : { id: login.id }), ...(login.name === undefined ? {} : { name: login.name }) }) : undefined;
  return { me, session, sudo, home, cache, ...(loginAccount === undefined ? {} : { loginAccount }) };
}
// Use only the file name, including in briefings requested with --no-names.
const stateWarning = "IronTrellis cannot load operator-state.json. Operator records cannot save refusals or count missed entries. The hook can still record refusals in the signed history.";
function stateNotice(cache: OperatorCache): string | undefined {
  return cacheWriteRefusal(cache) === undefined ? undefined : stateWarning;
}
let knownIssuesCache: KnownIssues | undefined | null = null;
const knownIssues = (): KnownIssues | undefined => { if (knownIssuesCache === null) knownIssuesCache = B().readKnownIssues(KNOWN_ISSUES_FILE); return knownIssuesCache; };
const viewOf = (state: Readonly<{ events: unknown; eventHistoryHashes: unknown; head: unknown }>): HistoryView => state as unknown as HistoryView;
const itemCount = (b: Briefing): number => b.attention.length + b.open.length + b.decisions.length + b.rotations.length + b.refusals.length + b.knownIssues.new.length;
const itemsOf = (b: Briefing): Record<string, number> => ({ attention: b.attention.length, open: b.open.length, decisions: b.decisions.length, rotations: b.rotations.length, refusals: b.refusals.length, knownIssuesNew: b.knownIssues.new.length });
const historyCache = (cache: OperatorCache, id: string): HistoryCache => cache.histories[id] ?? (cache.histories[id] = {});
/** P6: an account's briefing-shown lines are capped at 3 per history per 8 hours; past it only the cache notes it.
 * MR-274: a line that is due and could not be written is counted as not recorded (doctor and brief say so). */
type Shown = Readonly<{ written: boolean; capped?: true; cause?: NotRecordedCause }>;
function shownLine(ctx: SignIn, built: Built, path: string, trigger: string, extra: Record<string, unknown> = {}, count = true): Shown {
  const hc = historyCache(ctx.cache, built.briefing.history.historyId);
  const now = nowMs();
  hc.shown = (hc.shown ?? []).filter((t) => now - t < REBRIEF_MS && t <= now + 60_000);
  if (hc.shown.length >= SHOWN_CAP_PER_8H) return { written: false, capped: true };
  const r = appendOperatorLine("briefing-shown", { history: path, historyId: built.briefing.history.historyId }, {
    trigger, sessionKey: ctx.session.key, logon: ctx.session.logon, through: { position: built.briefing.through.position, hash: built.briefing.through.hash }, items: itemsOf(built.briefing), digest: built.hash, ...extra,
  }, { surface: "irontrellis", home: ctx.home, ...(ctx.loginAccount === undefined ? {} : { loginAccount: ctx.loginAccount }) });
  if (r.written) { hc.shown.push(now); return { written: true }; }
  const cause = r.cause ?? "STORE_NOT_WRITABLE";
  if (count) noteNotRecorded(ctx.cache, cause);
  return { written: false, cause };
}
/** B14: what the full brief's Windows read found about this account's record file, as the cache keeps it. */
const windowsFactsOf = (w: ReturnType<typeof windowsBriefingRead>): WindowsRecordFacts => ({ sid: w.read.sid, ...(w.read.name === "" ? {} : { name: w.read.name }), folder: windowsRecordsFolder(w.read),
  ...(w.recordFile === undefined ? {} : { file: w.recordFile.path, ino: w.recordFile.ino, dev: w.recordFile.dev }) });
/**
 * MR-275: the full brief's own Windows set-up (the same helper read, the same record file made if missing, the same file-id
 * capture and checks), run once by the digest for an account that has none, within SETUP_LIMIT_MS. Never throws.
 */
function firstTimeSetup(ctx: SignIn, path: string): Readonly<{ ok: boolean; reason?: string; folderMissing?: true }> {
  const started = Date.now(), deadline = started + SETUP_LIMIT_MS;
  const late = "setting up the record took longer than " + SETUP_LIMIT_MS / 1000 + " seconds";
  try {
    const seam = operatorSeams().windowsSetup;
    let facts: WindowsRecordFacts, blocked: string | undefined;
    if (seam !== undefined) {
      if (seam.delayMs !== undefined) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, seam.delayMs);
      if (seam.throw === true) throw "the record set-up failed (test seam)";
      facts = seam.facts ?? { sid: "", folder: "" };
      blocked = seam.blocked;
    } else { const w = windowsBriefingRead(path, true, deadline); facts = windowsFactsOf(w); blocked = w.blocked; }
    if (Date.now() > deadline) return { ok: false, reason: late };
    ctx.cache.windows = facts;
    writeCache(ctx.home, ctx.cache);
    if (facts.file === undefined && blocked !== undefined) return { ok: false, reason: blocked + ", so IronTrellis does not use it; an administrator can remove it" };
    // MR-294: the folder does not exist yet: the digest's last line is the one plain folder line (no "run irontrellis brief").
    return facts.file === undefined ? (folderMissing(facts) ? { ok: false, folderMissing: true } : { ok: false, reason: "this account's record file could not be made in %ProgramData%\\IronTrellis\\operator-records" }) : { ok: true };
  } catch (error) {
    if (Date.now() > deadline) return { ok: false, reason: late };
    const token = (error as { detail?: { token?: unknown } } | null)?.detail?.token;
    return { ok: false, reason: "setting up the record failed" + (typeof token === "string" ? " (" + token + ")" : "") };
  }
}
const folderMissing = (facts: WindowsRecordFacts): boolean => { try { return facts.folder !== "" && fs.lstatSync(facts.folder, { throwIfNoEntry: false }) === undefined; } catch { return false; } };
/** MR-274: the digest's own last line when its briefing-shown line could not be written. */
const notRecordedLine = (reason: string): string => reason === NOT_RECORDED_WORDS.NOT_CONFIRMED ? "This briefing may be missing from the records: " + reason + ".\n" : "This briefing was not recorded: " + reason + ". Run irontrellis brief to set up the record.\n";
/** C6: one cursor-check-failed line per distinct finding (the same cursor and the same found head write no second line). */
function noteCursorFailure(ctx: SignIn, built: Built, path: string): void {
  const status = built.briefing.cursorCheck.status;
  if (status !== "SHORTER" && status !== "DIFFERENT" && status !== "OTHER_HISTORY") return;
  const cursorId = built.cursor?.line.id ?? "none", head = built.briefing.through;
  const already = built.store.lines.some((r) => r.line.kind === "cursor-check-failed" && r.ownerId === ctx.me.id && (r.line.body as { cursorId?: unknown }).cursorId === cursorId &&
    ((r.line.body as { found?: { position?: unknown; hash?: unknown } }).found?.hash === head.hash));
  if (already) return;
  const through = (built.cursor?.line.body as { through?: unknown } | undefined)?.through;
  appendOperatorLine("cursor-check-failed", { history: path, historyId: built.briefing.history.historyId }, {
    finding: status, cursorId, cursor: through ?? null, found: { position: head.position, hash: head.hash }, ...(built.briefing.cursorCheck.agreesThrough === undefined ? {} : { agreesThrough: built.briefing.cursorCheck.agreesThrough }),
  }, { surface: "irontrellis", home: ctx.home, ...(ctx.loginAccount === undefined ? {} : { loginAccount: ctx.loginAccount }) });
}
/** B9: the report file, owner-only, in a folder this account owns, replaced by a temporary file and a rename; 32 kept. */
function writeReport(home: string, historyId: string, b: Briefing): string | undefined {
  const folder = join(home, "briefings");
  // MR-477: only ENOENT (and ENOTDIR: a component of the path is not a folder, so nothing can be there) means absent; a
  // home or report folder that cannot be examined (EPERM, EACCES, a raw UNKNOWN) gets no report: nothing is made in it.
  const examined = (path: string): boolean | undefined => {
    try { statAtName(path); return true; } catch (error) { // MR-483: a dangling link is not "absent" (nothing made there)
      const code = (error as { code?: unknown } | null)?.code;
      return code === "ENOENT" || code === "ENOTDIR" ? false : undefined;
    }
  };
  const homeThere = examined(home);
  if (homeThere === undefined || (folderProblem(home) !== undefined && homeThere)) return undefined;
  try {
    const folderThere = examined(folder);
    if (folderThere === undefined) return undefined;
    if (!folderThere) fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
    if (folderProblem(folder) !== undefined) return undefined;
    const path = join(folder, historyId.replace(/[^0-9A-Za-z]/g, "").slice(0, 80) + ".json"), temp = path + ".tmp-" + randomBytes(4).toString("hex");
    fs.writeFileSync(temp, JSON.stringify(B().briefingJson(b), null, 2) + "\n", { mode: 0o600, flag: "wx" });
    fs.renameSync(temp, path);
    const all = fs.readdirSync(folder).filter((f) => f.endsWith(".json")).map((f) => ({ f, t: fs.statSync(join(folder, f)).mtimeMs })).sort((a, b2) => b2.t - a.t);
    for (const old of all.slice(REPORTS_KEPT)) fs.unlinkSync(join(folder, old.f));
    return path;
  } catch { return undefined; }
}

/** B1 "Now" facts the CLI reads beside the history: the overrides in the disposition log not yet in the history. */
function sideFacts(path: string, state: unknown): Readonly<{ overridesNotRecorded?: number }> {
  try {
    const s = state as { format?: unknown; eventHistoryHashes: readonly string[]; overrideDispositions: ReadonlyMap<string, unknown> };
    if (s.format !== TRELLIS2_FORMAT) return {};
    const summary = dispositionsSummary(path, s);
    return { overridesNotRecorded: summary.notImportedTotal };
  } catch { return {}; }
}
const timedOut = (error: unknown): boolean => briefingModule !== undefined && error === briefingModule.BRIEFING_TIMEOUT;
/** S6: the automatic step, after a command has run and written its output (or its refusal). Never changes the command. */
const stepInteractive = (): boolean => interactiveTerminal();
export async function fullBriefingStep(commandName: string | undefined, io: Readonly<{ stderr: (text: string) => void }>): Promise<void> {
  const interactive = stepInteractive();
  const started = Date.now();
  let stepCtx: SignIn | undefined;
  try {
    if (commandName === undefined || NO_AUTO_STEP.has(commandName)) return;
    const opened = openedHistory.state;
    const path = openedHistory.path;
    if (opened === undefined || path === undefined) return;
    const historyId = opened.eventHistoryHashes[0];
    if (historyId === undefined) return;
    const ctx = signIn();
    stepCtx = ctx;
    // S1 item 4: never under sudo; the logon account's next own command is its sign-in.
    if (ctx.sudo) return;
    const hc = historyCache(ctx.cache, historyId);
    const now = nowMs();
    const key = ctx.session.key;
    // M8: a stamp in the future (a clock set back) is stale, not fresh.
    const stale = (t: number | undefined): boolean => t === undefined || now - t > REBRIEF_MS || t > now + 60_000;
    let due = interactive ? stale(key === "time-rule" ? hc.lastTimeRule : hc.sessions?.[key]) : stale(hc.lastBuild);
    // M1 (S5): with no cache entry for this history (a cache that cannot be read or kept), the store's own tail decides.
    if (due && hc.sessions === undefined && hc.lastTimeRule === undefined && hc.lastBuild === undefined && briefedInStoreTail(ctx.home, historyId, key, interactive)) due = false;
    if (!due) { if (ctx.session.childRan) writeCache(ctx.home, ctx.cache); return; }
    await loadBriefing();
    const built = B().buildBriefing({ deadline: started + STEP_LIMIT_MS, historyPath: path, historyId, view: viewOf(opened), readNotes: [], trigger: interactive ? "logon" : "report", home: ctx.home, me: ctx.me,
      logon: ctx.session.logon, ...(knownIssues() === undefined ? {} : { knownIssues: knownIssues()! }), ...(ctx.cache.notRecorded === undefined ? {} : { notRecorded: ctx.cache.notRecorded }), ...sideFacts(path, opened) });
    if (Date.now() - started > STEP_LIMIT_MS) { writeCache(ctx.home, ctx.cache); if (interactive) io.stderr("\nThe briefing took too long to build; run irontrellis brief.\n"); return; }
    noteCursorFailure(ctx, built, path);
    flushEarlierCounts(ctx.cache, new Date(now).toISOString().slice(0, 10), "irontrellis");
    const b = built.briefing;
    if (interactive) {
      const notice = stateNotice(ctx.cache);
      if (notice !== undefined) io.stderr(notice + "\n");
      if (key === "time-rule") hc.lastTimeRule = now; else hc.sessions = { ...(hc.sessions ?? {}), [key]: now };
      if (itemCount(b) > 0) {
        const repeat = hc.lastDigest !== undefined && hc.lastDigest.hash === built.hash && now - hc.lastDigest.at < REPEAT_MS && hc.lastDigest.at <= now + 60_000;
        if (!repeat) { io.stderr(B().digestText(b)); hc.lastDigest = { hash: built.hash, at: now }; }
        // MR-274/275: the first time on Windows, the record is set up after the digest (its own bound), then written; a line that
        // still could not be written is counted, and the digest's last line says so. Only when the digest itself was printed.
        let shown = shownLine(ctx, built, path, "logon", { terminal: true }, false);
        let reason: string | undefined, folderLine: string | undefined;
        if (!shown.written && shown.capped !== true) {
          reason = NOT_RECORDED_WORDS[shown.cause ?? "STORE_NOT_WRITABLE"];
          // MR-275: no facts, or facts whose record file is gone (the folder was moved aside or cleaned): set up again.
          const recorded = ctx.cache.windows?.file;
          const gone = recorded !== undefined && fs.lstatSync(recorded, { throwIfNoEntry: false }) === undefined;
          // Rehearsal 4c: facts naming a file that is no longer the one at that path (the folder was cleaned and made again)
          // refuse the write as not this account's; the same set-up captures the file anew and runs its own ownership checks.
          const replaced = recorded !== undefined && !gone && shown.cause === "STORE_NOT_YOURS";
          if (!repeat && operatorPlatform() === "win32" && (recorded === undefined || gone || replaced)) {
            io.stderr(SETUP_LINE + "\n");
            const setup = firstTimeSetup(ctx, path);
            if (setup.ok) { shown = shownLine(ctx, built, path, "logon", { terminal: true, firstTimeSetup: true }, false); if (!shown.written && shown.capped !== true) reason = NOT_RECORDED_WORDS[shown.cause ?? "STORE_NOT_WRITABLE"]; }
            else if (setup.folderMissing === true) folderLine = recordsFolderNotRecorded("briefing", path); else reason = setup.reason;
          }
          if (!shown.written && shown.capped !== true) { noteNotRecorded(ctx.cache, shown.cause ?? "STORE_NOT_WRITABLE"); if (!repeat) io.stderr(folderLine !== undefined ? folderLine + "\n" : notRecordedLine(reason ?? NOT_RECORDED_WORDS.STORE_NOT_WRITABLE)); }
        }
      }
    } else {
      hc.lastBuild = now;
      if (itemCount(b) > 0 && built.hash !== hc.lastReport?.hash) {
        const report = writeReport(ctx.home, historyId, b);
        if (report !== undefined) { hc.lastReport = { hash: built.hash, at: now, path: report }; shownLine(ctx, built, path, "report"); }
      }
    }
    writeCache(ctx.home, ctx.cache);
  } catch (error) {
    // S6 item 6: caught here; one sentence in a terminal, nothing otherwise. M5: past its time limit the build stops, the
    // sign-in stays due, and the sentence says so.
    // M7: what the session child found (or that it failed) is kept even when the step ran out of time.
    if (timedOut(error) && stepCtx !== undefined) writeCache(stepCtx.home, stepCtx.cache);
    if (interactive) io.stderr(timedOut(error) ? "\nThe briefing took too long to build; run irontrellis brief.\n" : "\nnote: the sign-in briefing could not be built; run irontrellis brief.\n");
  }
}

/** The t21 wording ruling (Coordinator, 7 Dec): on Windows, a line not written because this account's record file was never set up
 * (no cached account-file identity: no full irontrellis brief has run on this account; the predicate brief --ack's
 * WINDOWS_RECORDS_NOT_SET_UP uses) is said as that, with its next step, not as a folder that could not be written. The core
 * cause stays STORE_NOT_WRITABLE; only the words change. */
const WINDOWS_NOT_SET_UP_WORDS = "this account has no Windows operator-records file yet";
const WINDOWS_NOT_SET_UP_SENTENCE = "note: this refusal could not be recorded for the next operator's briefing (" + WINDOWS_NOT_SET_UP_WORDS + "). Run irontrellis brief once on this account to set it up.";
const windowsRecordsNotSetUp = (cache: OperatorCache, cause: NotRecordedCause | undefined): boolean =>
  operatorPlatform() === "win32" && (cause === undefined || cause === "STORE_NOT_WRITABLE") && cache.windows?.file === undefined;
/** P1, P2, P4, P9, P10: this command's refusal, recorded after it was written. Returns the sentence an interactive text run
 * adds (P9), or undefined. Never throws. */
export function persistCliRefusal(fields: Readonly<{ command: string | undefined; code: string; errorReason?: string; effect: Effect; json: boolean }>): string | undefined {
  try {
    const interactive = interactiveTerminal();
    const historyId = openedHistory.state?.eventHistoryHashes[0];
    const outcome = recordOperatorRefusal({ surface: "irontrellis", operation: fields.command ?? "irontrellis", code: fields.code, ...(fields.errorReason === undefined ? {} : { errorReason: fields.errorReason }),
      effect: fields.effect, interactive, ...(openedHistory.requestedPath === undefined ? {} : { historyPath: openedHistory.requestedPath }), ...(historyId === undefined ? {} : { historyId }) });
    if (!outcome.recorded && !outcome.counted && outcome.cause !== undefined && interactive && !fields.json) {
      return windowsRecordsNotSetUp(readCache(operatorHome(false)), outcome.cause) ? WINDOWS_NOT_SET_UP_SENTENCE : notRecordedSentence(outcome.cause);
    }
  } catch { /* P9: the writer never records its own failure and never throws */ }
  return undefined;
}

// ---------------------------------------------------------------- irontrellis brief (section 8)
type RowLookup = (code: string) => Readonly<{ meaning?: string; next?: string; effect?: string }> | undefined;
let rowsCache: RowLookup | undefined;
/** P8: the shipped refusal rows (Core's generated data), so a briefing can explain a code another package raised. */
async function rowLookup(): Promise<RowLookup> {
  if (rowsCache !== undefined) return rowsCache;
  try {
    const mod = await (await loadBriefing()).loadRefusalRows() as { REFUSAL_ROWS?: Readonly<Record<string, Readonly<{ meaning?: string; next?: string; effect?: string }>>> };
    const rows = mod.REFUSAL_ROWS ?? {};
    rowsCache = (code) => Object.hasOwn(rows, code) ? rows[code] : undefined;
  } catch { rowsCache = () => undefined; }
  return rowsCache;
}
/** K6: the acknowledgement could not be written, by its closed cause (each reason a literal, for f22's scan). MR-436 F-A: on
 * Windows, with no record file of this account in %ProgramData%\IronTrellis\operator-records (the folder an administrator's
 * approval step makes), the refusal says there is no record file for this account (MR-448: the predicate is the cached
 * account-file identity, not a fresh check that the folder exists) and how an administrator sets it up. */
const ackNotWritten = (cause: NotRecordedCause | undefined, windowsNotSetUp = false): CliError => windowsNotSetUp && (cause === undefined || cause === "STORE_NOT_WRITABLE")
  ? new CliError("BRIEFING_NOT_ACKNOWLEDGED", undefined, { reason: "WINDOWS_RECORDS_NOT_SET_UP" })
  : cause === "STORE_NOT_YOURS" ? new CliError("BRIEFING_NOT_ACKNOWLEDGED", undefined, { reason: "STORE_NOT_YOURS" })
  : cause === "STORE_NOT_PRIVATE" ? new CliError("BRIEFING_NOT_ACKNOWLEDGED", undefined, { reason: "STORE_NOT_PRIVATE" })
  : cause === "NOT_CONFIRMED" ? Object.defineProperty(new CliError("BRIEFING_NOT_ACKNOWLEDGED", undefined, { reason: "STORE_NOT_WRITABLE", unconfirmed: true }), "mayHaveCommitted", { value: true, enumerable: false }) : new CliError("BRIEFING_NOT_ACKNOWLEDGED", undefined, { reason: "STORE_NOT_WRITABLE" });
/** MR-436 U1: the briefing as --no-names prints it: each file by its name, never its folder. */
const fileNamesOnly = (b: Briefing): Briefing => ({ ...b, history: { ...b.history, path: basename(b.history.path) }, ...(b.report === undefined ? {} : { report: { ...b.report, path: basename(b.report.path) } }) });
/** K3. */
function seenSentence(ctx: SignIn, at: number, position: number, accepted: boolean): string {
  const who = ctx.loginAccount !== undefined ? accountWords(ctx.loginAccount) + ", running as " + accountWords(accountRef(ctx.me)) : accountWords(accountRef(ctx.me));
  return "Seen by " + who + " at " + localTime(at) + ", through position " + position.toLocaleString("en-US") + (accepted ? ", including the change to the history reported above" : "") + ". Recorded on this computer; not signed.";
}
export async function runBrief(p: Parsed, g: Global): Promise<Outcome> {
  await loadBriefing();
  const ack = flag(p, "ack"), noNames = flag(p, "no-names"), exitStatus = flag(p, "exit-status");
  const fromRaw = p.options.get("from");
  const from = typeof fromRaw === "number" ? fromRaw : fromRaw === undefined ? undefined : Number(fromRaw);
  if (from !== undefined && ack) throw new UsageError("--from cannot be combined with --ack");
  if (from !== undefined && (!Number.isSafeInteger(from) || from < 0)) throw new UsageError("--from takes a position (a whole number, 0 or more)");
  // Low 6: --ack with --known-issues marks nothing: only the list is shown, not a briefing.
  if (flag(p, "known-issues") && flag(p, "ack")) throw new CliError("BRIEFING_NOT_ACKNOWLEDGED", undefined, { reason: "NOTHING_SHOWN" });
  if (flag(p, "known-issues") && (exitStatus || from !== undefined)) throw new UsageError("--known-issues lists the installed release's issues only and reads no history: run brief separately, without it, for --exit-status or --from.");
  if (flag(p, "known-issues")) {
    const ki = knownIssues();
    const open = (ki?.entries ?? []).filter((e) => e.status === "open" || e.status === "partly-resolved"), first = open.filter((e) => e.readFirst === true);
    return { json: { release: ki?.release ?? null, open: open.map((e) => ({ id: e.id, title: e.title, status: e.status })) },
      render: (_s: Style, out: Lines) => { out.add("Open known issues of IronTrellis " + (ki?.release ?? "(the list is missing from this install)") + ", as shipped:");
        const list = (entries: typeof open): void => { for (const e of entries) out.add("  " + e.id + "  " + e.title + (e.status === "partly-resolved" ? " (partly resolved)" : "")); };
        // The first briefing no longer lists these (a new operator has asked for a briefing, not for the release's defects).
        if (first.length > 0) { out.add("", "Read first (" + first.length + ")"); list(first); out.add("", "The others (" + (open.length - first.length) + ")"); }
        list(open.filter((e) => !first.includes(e))); } };
  }
  const interactive = interactiveTerminal();
  const ctx = signIn();
  const notice = stateNotice(ctx.cache);
  const rows = await rowLookup();
  let reader;
  try { reader = await openReader(g, readRelaxationOf(p)); }
  catch (error) {
    // B13: what does not need the history. --ack is refused, and the cursor stays.
    if (ack) throw new CliError("BRIEFING_NOT_ACKNOWLEDGED", undefined, { reason: "HISTORY_UNREADABLE", openCode: (error as { code?: unknown }).code ?? "UNKNOWN" });
    const code = typeof (error as { code?: unknown }).code === "string" ? (error as { code: string }).code : "HISTORY_UNREADABLE";
    persistCliRefusal({ command: "brief", code, effect: "none", json: g.json });
    // MR-512 (b): a refusal line's scope.history is canonical (core scopeFor); compare canonical forms on both sides by Core's rule
    // (the real path, or for a missing file its existing parent's real path and its name: Astra 20261210T093011Z finding 3).
    const wanted = openedHistory.requestedPath === undefined ? undefined : canonicalPath(openedHistory.requestedPath);
    const lines = readOperatorStore(ctx.home).lines.filter((l) => l.line.kind === "refusal" && wanted !== undefined && l.line.scope.history !== undefined && canonicalPath(l.line.scope.history) === wanted);
    const ki = knownIssues();
    return {
      // The Coordinator's ruling (25 Dec 2026): what is printed below is "Needs attention", so --exit-status says 20 here too.
      ...(exitStatus ? { exit: 20 } : {}),
      // MR-436 U1: --no-names here too: the history by its file name only, and no account.
      json: { version: "irontrellis-briefing/1", ...(notice === undefined ? {} : { operatorStateWarning: notice }), history: { path: openedHistory.requestedPath === undefined ? null : noNames ? basename(openedHistory.requestedPath) : openedHistory.requestedPath }, attention: [{ kind: "history-unreadable", source: "history", code, nextStep: "irontrellis verify" }], refusals: lines.map((l) => ({ kind: "refusal", source: "store", at: l.line.at, code: safeText((l.line.body as { code?: unknown }).code, 64), ...(noNames ? {} : { account: { id: l.ownerId, ...(l.ownerName === undefined ? {} : { name: safeText(l.ownerName, 64) }) } }) })), knownIssues: { release: ki?.release ?? "unknown" }, advisory: true, signed: false },
      render: (_s: Style, out: Lines) => {
        if (notice !== undefined) out.add(notice);
        out.add("The history could not be read, so this briefing has no events from it.");
        out.add("", "Needs attention (1)", "  ! The history could not be opened: " + code + ".", "      Next: irontrellis verify");
        if (lines.length > 0) { out.add("", "Refusals (" + lines.length + ")"); for (const l of lines.slice(-20)) out.add("  - " + localTime(Date.parse(l.line.at)) + "  " + (safeText((l.line.body as { code?: unknown }).code, 64) || "an unknown code") + ", refused for " + (noNames ? "an operator" : accountWords({ id: l.ownerId, ...(l.ownerName === undefined ? {} : { name: l.ownerName }) }) + (l.claims === undefined ? "" : " (claiming " + accountWords(l.claims) + ")"))); }
        out.add("", "This briefing is advisory. It is read from records on this computer that are not signed; an account can change the records it wrote.");
      },
    };
  }
  const state = reader.state, path = reader.path;
  // B14 (Windows): the full brief reads the approvals from HKLM through helper-status's one read-only child, and keeps what
  // it found about this account's record file, so the digest, the report and the refusal writers need no PowerShell.
  let windowsInput: { approvals?: HelperApprovals; unreadable?: string; folderCreatedBy?: string } | undefined, windowsOwners: Map<string, { id: string; name?: string }> | undefined;
  if (operatorPlatform() === "win32") {
    try {
      const w = windowsBriefingRead(path);
      ctx.cache.windows = windowsFactsOf(w);
      writeCache(ctx.home, ctx.cache);
      windowsInput = { approvals: w.status.approvals, ...(w.status.folderCreatedBy === undefined ? {} : { folderCreatedBy: w.status.folderCreatedBy }) };
      windowsOwners = new Map(w.read.files.map((f) => [f.name.toLowerCase(), { id: f.ownerSid, ...(f.ownerName === "" ? {} : { name: f.ownerName }) }]));
    } catch (error) {
      const token = (error as { detail?: { token?: unknown } } | null)?.detail?.token;
      windowsInput = { unreadable: typeof token === "string" ? token : "HELPER_APPROVAL_UNAVAILABLE" };
    }
  }
  const historyId = state.eventHistoryHashes[0]!;
  const built = B().buildBriefing({ historyPath: path, historyId, view: viewOf(state), readNotes: [], trigger: "command",
    ...(windowsInput === undefined ? {} : { windows: windowsInput }), ...(windowsOwners === undefined ? {} : { windowsOwners }), home: ctx.home, me: ctx.me, logon: ctx.session.logon,
    ...(ctx.loginAccount === undefined ? {} : { loginAccount: ctx.loginAccount }), ...(from === undefined ? {} : { from }),
    ...(knownIssues() === undefined ? {} : { knownIssues: knownIssues()! }), ...(ctx.cache.notRecorded === undefined ? {} : { notRecorded: ctx.cache.notRecorded }), ...sideFacts(path, state) });
  const b = built.briefing;
  noteCursorFailure(ctx, built, path);
  const hc = historyCache(ctx.cache, historyId);
  const now = nowMs();
  // B9: the report a command without a terminal wrote, said once by the next interactive brief.
  let reportSentence: string | undefined;
  if (hc.lastReport !== undefined) {
    b.report = { at: new Date(hc.lastReport.at).toISOString(), path: hc.lastReport.path };
    if (interactive && hc.lastReport.shownToTerminalAt === undefined) { reportSentence = "A report was written at " + localTime(hc.lastReport.at) + " by a command run without a terminal: " + (noNames ? basename(hc.lastReport.path) : hc.lastReport.path) + "."; hc.lastReport.shownToTerminalAt = now; }
  }
  const storeProblem = folderProblem(join(ctx.home, "operator-records"));
  const storeUnreadable = built.store.unreadable.length > 0 || storeProblem !== undefined
    ? "The operator records on this computer could not be read (" + (storeProblem === undefined ? "a record file could not be opened" : NOT_RECORDED_WORDS[storeProblem]) + "), so refusals and approvals recorded there are missing below." : undefined;
  let ackSentence: string | undefined, exit = 0;
  if (exitStatus) exit = b.attention.length > 0 ? 20 : b.open.length > 0 ? 10 : 0;
  // A sign-in: the session is briefed (section 8), so no digest follows in it. H4: only when a person is at a terminal; a
  // brief run with no terminal (a script, or an agent) marks nothing, so the operator's own digest still comes.
  const key = ctx.session.key;
  if (interactive) {
    if (key === "time-rule") hc.lastTimeRule = now; else hc.sessions = { ...(hc.sessions ?? {}), [key]: now };
    hc.lastDigest = { hash: built.hash, at: now };
  }
  shownLine(ctx, built, path, "command", { terminal: interactive });
  if (ack) {
    // K1: nothing to write when the head and the briefing are those of the last acknowledgement.
    const last = built.cursor;
    const lastThrough = (last?.line.body as { through?: { position?: unknown; hash?: unknown } } | undefined)?.through;
    const lastDigest = (last?.line.body as { shown?: { digest?: unknown } } | undefined)?.shown?.digest;
    // K1: nothing new since this account's last acknowledgement (the same head, no new item, every open item still open).
    const nothingNew = b.decisions.length === 0 && b.rotations.length === 0 && b.refusals.length === 0 && b.knownIssues.new.length === 0 &&
      [...b.attention, ...b.open].every((i) => i.isNew === false);
    void lastDigest;
    if (last !== undefined && lastThrough?.position === b.through.position && lastThrough.hash === b.through.hash && nothingNew) {
      ackSentence = "Already marked as seen by you at " + localTime(Date.parse(last.line.at)) + ".";
    } else {
      const day = new Date(now).toISOString().slice(0, 10);
      // MR-480: today's count comes from the operator state. One that could not be loaded (cacheWriteRefusal) leaves the
      // count unknown: the mark is refused before anything is recorded, never counted from zero (the daily cap would not hold).
      if (cacheWriteRefusal(ctx.cache) !== undefined) throw new CliError("BRIEFING_NOT_ACKNOWLEDGED", undefined, { reason: "STATE_UNREADABLE" });
      const acks = ctx.cache.acks[day] ?? (ctx.cache.acks[day] = {});
      if ((acks[historyId] ?? 0) >= ACK_DAILY_CAP) { writeCache(ctx.home, ctx.cache); throw new CliError("BRIEFING_NOT_ACKNOWLEDGED", undefined, { reason: "DAILY_LIMIT" }); }
      const ki = knownIssues();
      const failed = b.cursorCheck.status === "SHORTER" || b.cursorCheck.status === "DIFFERENT" || b.cursorCheck.status === "OTHER_HISTORY";
      const fixed = {
        through: b.through, shown: { digest: built.hash, items: itemsOf(b) },
        knownIssues: { release: ki?.release ?? "unknown", entries: B().knownIssuesCompact(ki) }, logon: ctx.session.logon, terminal: interactive, sessionKey: key,
        ...(failed ? { acceptedChange: { finding: b.cursorCheck.status, oldCursor: (built.cursor?.line.body as { through?: unknown } | undefined)?.through ?? null, newHead: { position: b.through.position, hash: b.through.hash } } } : {}),
      };
      const r = appendOperatorLine("briefing-acknowledged", { history: path, historyId }, (fits, target) => {
        // M3: fit the real line. The writer knows the active file, including the confirmed SID on Windows.
        const files = [...built.files], ladder = [...built.ladder];
        const win = operatorPlatform() === "win32";
        const same = (a: string, b: string): boolean => win ? a.toLowerCase() === b.toLowerCase() : a === b;
        const candidate = () => ({ ...fixed, ladder, ...(files.length || !built.files.length ? B().compactFiles(files) : {}),
          ...(files.length < built.files.length ? { filesLeftOut: built.files.length - files.length } : {}) });
        // First omit other accounts' files, then the farthest earlier positions down to eight.
        for (;;) {
          const body = candidate(), full = { ...body, openItems: built.openKeys };
          if (fits(full)) return full;
          const other = files.findIndex(f => !same(basename(f.path), basename(target)));
          if (other >= 0) { files.splice(other, 1); continue; }
          if (ladder.length > 8) { ladder.pop(); continue; }
          // Open items can be shown again. Keep the active file ahead of this account's other file.
          if (fits(body)) return body;
          if (files.length === 0) break;
          const inactive = files.findIndex(f => !same(f.path, target));
          files.splice(inactive < 0 ? 0 : inactive, 1);
        }
        // No directory or omission count is worth losing the ladder. Only now can the ordinary writer
        // fall back to dropping the ladder itself and, if necessary, reporting LINE_TOO_LARGE.
        return { ...fixed, ladder };
      }, { surface: "irontrellis", home: ctx.home, ...(ctx.loginAccount === undefined ? {} : { loginAccount: ctx.loginAccount }) });
      if (!r.written) { writeCache(ctx.home, ctx.cache); throw ackNotWritten(r.cause, operatorPlatform() === "win32" && ctx.cache.windows?.file === undefined); }
      acks[historyId] = (acks[historyId] ?? 0) + 1;
      ackSentence = seenSentence(ctx, now, b.through.position, failed);
    }
  }
  writeCache(ctx.home, ctx.cache);
  // MR-436 U1: with --no-names the briefing names no folder (a path under an account's home holds the account's name): the
  // history's and the report's files are named by their file names only, in the text and in the JSON.
  const shown = noNames ? fileNamesOnly(b) : b;
  const text = B().briefingText(shown, { noNames, ...(reportSentence === undefined ? {} : { reportSentence }), ...(storeUnreadable === undefined ? {} : { storeUnreadable }), ...(ackSentence === undefined ? {} : { ackSentence }), rows });
  const json = B().briefingJson(shown, noNames);
  if (notice !== undefined) json.operatorStateWarning = notice;
  if (ackSentence !== undefined) json.acknowledged = ackSentence.startsWith("Already") ? { already: true } : { at: new Date(now).toISOString(), position: b.through.position };
  return { json, exit, render: (_s: Style, out: Lines) => { if (notice !== undefined) out.add(notice); for (const line of text.replace(/\n$/, "").split("\n")) out.add(line); } };
}

// ---------------------------------------------------------------- irontrellis operator-store
export const storeInit = async (p: Parsed): Promise<Outcome> => {
  if (!flag(p, "shared")) throw new UsageError("operator-store init needs --shared (the per-account store needs no set-up)");
  const result = initSharedStore(str(p, "group"));
  if (!result.ok) {
    const error = new CliError("OPERATOR_STORE_NOT_INITIALIZED", undefined, { reason: result.reason, folder: result.folder, ...(result.passes === undefined ? {} : { passes: result.passes }), ...(result.problem === undefined ? {} : { problem: result.problem }) });
    if (result.made.length > 0) Object.defineProperty(error, "mayHaveCommitted", { value: true, enumerable: false });
    throw error;
  }
  return { json: { folder: result.folder, group: result.group, made: result.made },
    render: (_s: Style, out: Lines) => {
      out.add("Made the shared operator-record store " + result.folder + " (owner root, group " + result.group + ", mode 3770).");
      for (const m of result.made) out.add("  made " + m);
      out.add("Members of the group can now read each other's records: names, histories by path, how they signed in, and the codes they were refused with.");
      out.add("The folder will hold every member's records. Before anyone removes it, look with irontrellis operator-store status and keep a copy: " + result.folder);
    } };
};
export const storeStatusCommand = async (g: Global): Promise<Outcome> => {
  const home = operatorHome(false);
  const s = storeStatus(home);
  void g;
  return { json: s, render: (_s: Style, out: Lines) => {
    out.add("This account's store: " + s.perAccount.folder + (s.perAccount.exists ? "" : " (not made yet)") + (s.perAccount.problem === undefined ? "" : " — " + NOT_RECORDED_WORDS[s.perAccount.problem]) + ", " + s.perAccount.bytes + " bytes.");
    if (s.shared.folder !== undefined) out.add("Shared store: " + s.shared.folder + (s.shared.exists ? (s.shared.problem === undefined ? " passes its checks" : " fails its checks: " + s.shared.problem) + (s.shared.member === true ? "; this account is a member of its group" : "; this account is not a member of its group") : " (none; an administrator can make one with irontrellis operator-store init --shared --group <name>)") + ".");
    if (s.perAccount.bytes + s.shared.bytes > 64 * 1024 * 1024) out.add("The records take more than 64 MiB. They are not pruned in this release.");
    out.add("The records are advisory and not signed; an account can change the records it wrote.");
  } };
};
// ---------------------------------------------------------------- doctor (D1)
/** MR-439: what doctor says Windows tells sign-ins apart by: this logon's id (whoami /logonid), read now or kept for this command's
 * parent process for 15 minutes, or the time rule when it could not be read. Never a POSIX tool. */
const windowsSessionWords = (session: SessionFacts): string => session.key === "time-rule" ? "the time rule (8 hours since the last briefing)"
  : session.source === "parent-entry" ? "the Windows logon id (whoami /logonid), as read for this command's parent process within the last 15 minutes" : "the Windows logon id (whoami /logonid)";
/** MR-436 F-A: doctor's step on Windows for records that could not be written (there is no operator-store command there). */
const windowsRecordsFix = (historyPath: string | undefined): string => "irontrellis brief (it sets up this account's record file in %ProgramData%\\IronTrellis\\operator-records); if that folder does not exist yet, an administrator first runs, in a terminal opened as administrator: irontrellis windows approve-helper --history " + (historyPath ?? "<path>") + " --once";
export type F25Finding = Readonly<{ level: "OK" | "WARN" | "FAIL"; code: string; message: string; fix: string | null }>;
export function operatorRecordFindings(historyPath: string | undefined): readonly F25Finding[] {
  const out: F25Finding[] = [];
  try {
    const { me, session, sudo, home, cache } = signIn();
    let s: ReturnType<typeof storeStatus> | undefined;
    try { s = storeStatus(home); } catch { /* Preserve a warning from the independent state read. */ }
    const fix = "Check ownership, permissions and file format. For a symbolic link, move only the link aside and leave its target alone.";
    if (s?.cache.exists && !s.cache.private) {
      out.push({ level: "WARN", code: "OPERATOR_CACHE_NOT_PRIVATE", message: s.cache.path + " is not a private regular file for this account. " + (stateNotice(cache) ?? "Check the file before relying on refusal counts."), fix });
    } else if (stateNotice(cache) !== undefined) {
      out.push({ level: "WARN", code: "OPERATOR_CACHE_UNREADABLE", message: stateWarning, fix });
    }
    if (s === undefined) return out;
    const who = accountWords(accountRef(me));
    for (const folder of [home, s.perAccount.folder, join(home, "briefings")]) {
      const problem = folderProblem(folder, folder !== home);
      if (problem === "STORE_NOT_YOURS") {
        let owner = "another account";
        try { owner = "uid " + fs.statSync(folder).uid; } catch { /* named above */ }
        out.push({ level: "FAIL", code: "OPERATOR_RECORDS_NOT_YOURS", message: folder + " is owned by " + owner + ", not by " + who + "; no briefing or refusal can be recorded there.", fix: "sudo chown -R " + (me.name ?? String(me.uid ?? "")) + " " + folder });
      } else if (problem === "STORE_NOT_PRIVATE") out.push({ level: "WARN", code: "OPERATOR_RECORDS_NOT_PRIVATE", message: folder + " can be read or changed by other accounts; nothing is recorded there.", fix: "chmod 700 " + folder });
    }
    // MR-436 F-A: Windows never uses the per-account folder; its records folder is reported by the Windows findings.
    if (s.perAccount.problem === undefined && operatorPlatform() !== "win32") out.push({ level: "OK", code: "OPERATOR_RECORDS", message: "This account's operator records: " + s.perAccount.folder + (s.perAccount.exists ? ", " + s.perAccount.bytes + " bytes" : " (made at the first record)") + ". They are advisory and not signed.", fix: null });
    if (s.perAccount.bytes + s.shared.bytes > 64 * 1024 * 1024) out.push({ level: "WARN", code: "OPERATOR_RECORDS_LARGE", message: "The operator records take more than 64 MiB; they are not pruned in this release.", fix: null });
    // M1: a home the cache cannot be kept in (not private, a link): briefings fall back to the store's tail, and doctor says so.
    if (fs.existsSync(home) && folderProblem(home) !== undefined && folderProblem(home) !== "STORE_NOT_YOURS") out.push({ level: "WARN", code: "OPERATOR_CACHE_NOT_WRITABLE", message: home + " can be read or changed by other accounts, so the briefing cache is not kept there; briefings are decided from the record file instead.", fix: "chmod 700 " + home });
    if (s.shared.folder !== undefined) {
      if (!s.shared.exists) out.push({ level: "OK", code: "OPERATOR_SHARED_STORE", message: "No shared operator-record store on this computer: other accounts' records are not shown in your briefings.", fix: operatorPlatform() === "win32" ? null : "sudo irontrellis operator-store init --shared --group <group>" });
      else out.push({ level: s.shared.problem === undefined ? "OK" : "WARN", code: "OPERATOR_SHARED_STORE", message: "Shared operator-record store " + s.shared.folder + (s.shared.problem === undefined ? " passes its checks" : " fails its checks: " + s.shared.problem) + (s.shared.member === true ? "; this account is a member of its group." : "; this account is not a member of its group."), fix: null });
    }
    if (cache.notRecorded !== undefined && cache.notRecorded.count > 0) out.push({ level: "WARN", code: "REFUSALS_NOT_RECORDED", message: cache.notRecorded.count + " refusals or briefing lines " + (cache.notRecorded.cause === "NOT_CONFIRMED" ? "may be missing from the records since " : "could not be recorded since ") + localTime(cache.notRecorded.first) + " (" + (windowsRecordsNotSetUp(cache, cache.notRecorded.cause) ? WINDOWS_NOT_SET_UP_WORDS : NOT_RECORDED_WORDS[cache.notRecorded.cause]) + ").", fix: operatorPlatform() === "win32" ? windowsRecordsFix(historyPath) : "irontrellis operator-store status" });
    out.push({ level: "OK", code: "SIGN_IN_SESSION", message: "Sign-in sessions are told apart by " + (operatorPlatform() === "win32" ? windowsSessionWords(session) : session.source === "time-rule" ? "the time rule (8 hours since the last briefing)" : session.source === "linux-logind" ? "the logind session record" : session.source === "macos-ps" || session.source === "parent-entry" ? "the session leader /bin/ps reports" : "the Windows logon id") + "; the sign-in method is " + (session.logon.kind === "unknown" ? "not known" : session.logon.kind) + ".", fix: null });
    if (sudo) out.push({ level: "WARN", code: "BRIEFING_UNDER_SUDO", message: "This runs as " + who + " for " + accountWords(session.loginAccount) + ": no automatic briefing is given under sudo.", fix: null });
    if (historyPath !== undefined) {
      const ids = Object.entries(cache.histories);
      void ids;
      const acks = readOperatorStore(home).lines.filter((l) => l.line.kind === "briefing-acknowledged" && l.ownerId === me.id && l.claims === undefined);
      const mine = acks.filter((l) => l.line.scope.history !== undefined && (() => { try { return fs.realpathSync(l.line.scope.history!) === fs.realpathSync(historyPath); } catch { return false; } })());
      const last = mine[mine.length - 1];
      out.push(last === undefined
        ? { level: "OK", code: "BRIEFING_CURSOR", message: "No briefing for this history was marked as seen by this account on this computer.", fix: "irontrellis brief --ack" }
        : { level: "OK", code: "BRIEFING_CURSOR", message: "This account last marked a briefing for this history as seen at " + localTime(Date.parse(last.line.at)) + "; irontrellis brief checks it against the history.", fix: null });
    }
  } catch { /* doctor reports what it can */ }
  return out;
}
/**
 * D1, with the history doctor opened: whether this account's cursor still matches the history (C3), and whether the hook
 * guarding it runs as another account while there is no shared store (its refusals could not be shown in this account's
 * briefings). Raises no briefing and writes nothing.
 */
export async function operatorStateFindings(historyPath: string, state: Readonly<{ events: unknown; eventHistoryHashes: readonly string[]; head: unknown }>, hookConfig: string | undefined): Promise<readonly F25Finding[]> {
  const out: F25Finding[] = [];
  try {
    await loadBriefing();
    const me = effectiveAccount();
    const home = operatorHome(false);
    const historyId = state.eventHistoryHashes[0];
    // Low 3: this history's newest report only.
    const report = historyId === undefined ? undefined : readCache(home).histories[historyId]?.lastReport;
    if (report !== undefined) out.push({ level: "OK", code: "BRIEFING_REPORT", message: "The newest briefing report for this history was written at " + localTime(report.at) + " by a command run without a terminal: " + report.path + ".", fix: "irontrellis brief" });
    const acks = readOperatorStore(home).lines.filter((l) => l.line.kind === "briefing-acknowledged" && l.ownerId === me.id && l.claims === undefined && l.line.scope.historyId === historyId);
    const last = acks[acks.length - 1];
    const through = (last?.line.body as { through?: { position?: unknown; hash?: unknown } } | undefined)?.through;
    if (last !== undefined && typeof through?.position === "number" && typeof through.hash === "string") {
      const ladder = (last.line.body as { ladder?: unknown }).ladder;
      const check = B().checkCursor(viewOf(state), { position: through.position, hash: through.hash }, Array.isArray(ladder) ? ladder as [unknown, unknown][] : []);
      out.push(check.status === "OK"
        ? { level: "OK", code: "BRIEFING_CURSOR_MATCHES", message: "The position this account last marked as seen (" + through.position + ") is still a prefix of this history.", fix: null }
        : { level: "WARN", code: "BRIEFING_CURSOR_MISMATCH", message: (check.status === "SHORTER" ? "The history is shorter than the position this account last marked as seen (" + through.position + ")" : "The history no longer holds the record this account last marked as seen at position " + through.position)
          + (check.agreesThrough === undefined ? "." : "; it still agrees through position " + check.agreesThrough + ".") + " Either the history changed, or the record of what was seen did.", fix: "irontrellis verify; then irontrellis brief, and irontrellis brief --ack once it is checked" });
    }
    if (hookConfig !== undefined && operatorPlatform() !== "win32") {
      const owner = operatorSeams().hookConfigOwner ?? fs.statSync(hookConfig).uid;
      const shared = storeStatus(home).shared;
      if (me.uid !== undefined && owner !== me.uid && !(shared.exists && shared.problem === undefined)) {
        out.push({ level: "WARN", code: "REFUSALS_OTHER_ACCOUNT", message: "The hook configuration " + hookConfig + " belongs to " + accountWords({ id: "uid:" + owner, ...(nameOfUid(owner) === undefined ? {} : { name: nameOfUid(owner)! }) })
          + ": refusals recorded by that account cannot be shown in your briefings, because this computer has no shared operator-record store.", fix: "sudo irontrellis operator-store init --shared --group <group> (a group both accounts are in)" });
      }
    }
  } catch { /* doctor reports what it can */ }
  return out;
}
export const notRecordedWords = (cause: NotRecordedCause): string => NOT_RECORDED_WORDS[cause];
export type { HistoryCache };
