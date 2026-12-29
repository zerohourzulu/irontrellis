/**
 * f25 (SPEC-F25-02 sections 7 to 10 and 14): building a briefing for an account (or an agent) from the history a command
 * already opened, the side files beside it and the operator-record store; the cursor and its prefix check; the full text,
 * the digest, the JSON and the agent's paragraph.
 *
 * A briefing is advisory and unsigned: it is read from the history (checked by the reader that opened it) and from records
 * on this computer that an account can change (section 12). It never opens a history itself, never replays and never
 * fetches anything.
 */
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import { constants } from "node:fs";
import { basename, dirname, join } from "node:path";
import { HISTORY_REJECTED_STEP } from "./history-reader-text.ts";
export { printable };
import {
  LINE_LIMIT, accountWords, lineEndingAt, printable, localTime, nowMs, operatorSeams, readOperatorStore, trace,
  type AccountRef, type EffectiveAccount, type Logon, type OperatorLine, type ReadLine, type StoreRead,
} from "./operator-records.ts";

export const BRIEFING_VERSION = "irontrellis-briefing/1";
/** M5: what a build past its deadline throws (a sentence, not an Error): the caller says the briefing took too long. */
export const BRIEFING_TIMEOUT = "the briefing took too long to build";
export const KNOWN_ISSUES_VERSION = "irontrellis-known-issues/1";
/** Section 13 X3 and B10. */
export const EVENT_BOUND = 200_000;
export const FIRST_WALK_BOUND = 10_000;
export const FIRST_WINDOW_MS = 14 * 24 * 60 * 60 * 1000;
/** B7. */
export const SECTION_TEXT_LIMIT = 20, ATTENTION_TEXT_LIMIT = 50, LIST_JSON_LIMIT = 200, TEXT_LINE_LIMIT = 200, JSON_BYTE_LIMIT = 256 * 1024, DIGEST_LINE_LIMIT = 12;
export const AGENT_PARAGRAPH_LIMIT = 1500;
export const ADVISORY_LINES = [
  "This briefing is advisory. It is read from this history and from records on this computer that",
  "are not signed; an account can change the records it wrote.",
];

export type HistoryView = Readonly<{
  events: ArrayLike<Readonly<{ id: string; type: string; timestamp: number; data: Readonly<Record<string, unknown>> }>>;
  eventHistoryHashes: ArrayLike<string>;
  head: Readonly<{ position: number; hash: string; canonicalTime: number }>;
  /** The replayed state's own maps, when the view is one: they show which admitted calls have no outcome, however long the history is. */
  intentAdmissions?: ReadonlyMap<string, Readonly<{ intentId: string; actorId: string; admissionEventPosition: number }>>;
  intentConsumptions?: Readonly<{ has(id: string): boolean }>; admissionLapses?: Readonly<{ has(id: string): boolean }>;
  intentOutcomeStates?: ReadonlyMap<string, Readonly<{ terminal?: unknown }>>;
  /** The recorded permissions and prohibitions, when the reader holds them: a withdrawal names only the id of what it ends. */
  authorities?: Readonly<{ get(id: string): Readonly<{ grant: Readonly<{ kind: string }> }> | undefined }>;
}>;
export type KnownIssue = Readonly<{ id: number; title: string; status: "open" | "by-design" | "partly-resolved" | "resolved"; readFirst?: boolean; audience?: readonly string[] }>;
export type KnownIssues = Readonly<{ version: string; release: string; source?: Readonly<{ path: string; sha256: string }>; entries: readonly KnownIssue[] }>;
export type CursorFinding = "OK" | "NO_CURSOR" | "SHORTER" | "DIFFERENT" | "OTHER_HISTORY" | "NOT_CHECKED";
export type ItemSource = "history" | "store" | "side-file" | "release";
export type BriefingItem = {
  kind: string; at?: string; source: ItemSource; position?: number; positions?: [number, number]; eventId?: string; eventType?: string; signer?: string; actions?: readonly string[];
  /** Set on an AUTHORITY_GRANTED or AUTHORITY_REVOKED item that records or withdraws a prohibition, not a permission. */
  prohibition?: true;
  account?: AccountRef; surface?: string; operation?: string; code?: string; errorReason?: string; effect?: string; count?: number; isNew?: boolean;
  nextStep?: string; claims?: AccountRef; comment?: { present: boolean; length: number }; asRecordedHere?: boolean;
  /** text-only fields, never in JSON (section 8): the sentence and an override's comment. */
  sentence?: string; commentText?: string; key?: string;
  /** text only: an HKLM approval's approver (Low 1: left out with --no-names). */
  approver?: string;
};
export type Briefing = {
  version: string;
  history: { path: string; historyId: string };
  account?: AccountRef; loginAccount?: AccountRef; logon?: Logon; machine?: Readonly<{ id?: string; name?: string }>;
  generatedAt: string; zone: string; trigger: string;
  since: { kind: "acknowledged" | "first" | "from"; at?: string; position?: number; hash?: string; terminal?: false };
  through: { position: number; hash: string; canonicalTime: number };
  eventsInRange: number;
  cursorCheck: { status: CursorFinding; agreesThrough?: number };
  attention: BriefingItem[]; open: BriefingItem[]; decisions: BriefingItem[]; rotations: BriefingItem[]; refusals: BriefingItem[];
  knownIssues: { release: string; open: number; new: { id: number; title: string; status: string }[]; readFirst?: { id: number; title: string }[] };
  acknowledgements: { account: AccountRef; at: string; position: number; claims?: AccountRef; logon?: string; terminal?: boolean }[];
  omitted: Record<string, number>; bounds: string[];
  store: { read: string[]; skipped: string[]; malformed: number; notRecorded?: { count: number; first: string; cause: string } };
  readNotes: string[]; report?: { at: string; path: string };
  advisory: true; signed: false;
};
export type BuildInput = Readonly<{
  historyPath: string; historyId: string; view: HistoryView; readNotes?: readonly string[];
  trigger: "logon" | "command" | "agent-session" | "report";
  home: string; me: EffectiveAccount; loginAccount?: AccountRef; logon?: Logon;
  from?: number; knownIssues?: KnownIssues; agentId?: string;
  notRecorded?: Readonly<{ count: number; first: number; cause: string }>;
  /** M5: the time (Date.now()) by which the build must end; past it the build stops ("the briefing took too long"). */
  deadline?: number;
  /** B1 "Now": the disposition log's overrides not yet recorded in the history (the CLI's dispositionsSummary). */
  overridesNotRecorded?: number;
  /** B14 (Windows, the full brief only): what the HKLM read through helper-status found, or why it could not be read. */
  windows?: Readonly<{ approvals?: readonly Readonly<{ kind: string; account: string; valid: boolean; revoked: boolean; method: string; approver: string; at: string }>[]; unreadable?: string; folderCreatedBy?: string }>;
  /** Windows: the record files' owners from that read (section 4). */
  windowsOwners?: ReadonlyMap<string, Readonly<{ id: string; name?: string }>>;
}>;
export type Built = Readonly<{ briefing: Briefing; hash: string; cursor?: ReadLine; store: StoreRead; openKeys: readonly string[]; files: readonly Readonly<{ path: string; bytes: number; lastLineHash?: string }>[]; ladder: readonly (readonly [number, string])[] }>;

const DECISION_TYPES: Readonly<Record<string, string>> = Object.freeze({
  AUTHORITY_GRANTED: "Authority granted", AUTHORITY_REVOKED: "Authority revoked", AGENT_APPOINTED: "An agent was appointed", AGENT_UNAPPOINTED: "An agent was unappointed",
  AGENT_TERMINATED: "An agent was terminated", ROLE_TRANSFERRED: "A role was transferred", SUCCESSION_RULE_DECLARED: "A succession rule was declared", PRINCIPAL_CREATED: "A principal was created",
  AGENT_CREATED: "An agent was created", ROLE_CREATED: "A role was created", RUNTIME_SESSION_ADMITTED: "A session was admitted", CONTROL_EPOCH_ADVANCED: "Sessions were fenced (an epoch advance)",
  ATTEMPT_DUTY_DISPOSITION_RECORDED: "A duty disposition was recorded", ATTEMPT_DUTY_CONTEST_RECORDED: "A duty was contested", RELAY_COMPENSATION_RECORDED: "A relay decision was recorded",
  RELAY_POLICY_SET: "A relay policy was set", OVERRIDE_DISPOSITION_RECORDED: "Override used", WITNESSES_BOUND: "Witnesses were bound", WITNESSES_UNBOUND: "Witnesses were unbound",
  BUDGET_DECLARED: "A budget was declared", BUDGET_UPDATED: "A budget was updated", BUDGET_CLOSED: "A budget was closed", COUNTERPARTY_REGISTERED: "A counterparty was registered",
  COUNTERPARTY_RETIRED: "A counterparty was retired", HISTORY_VERSION_UPGRADED: "The history's version set was upgraded", STORAGE_GENERATION_ADVANCED: "A storage recovery was recorded",
  RECORD_RETENTION_POLICY_SET: "A retention policy was set", STATE_CHECKPOINT: "A checkpoint was made", ADMISSION_LAPSE_RECORDED: "An admission lapse was recorded",
  ATTEMPT_DUTY_POLICY_ACTIVATED: "A duty policy was activated", ANCHOR_RECORDED: "An anchor was recorded",
});
/** The same two event types also record and withdraw a prohibition; only the record's kind tells it from a permission. */
const PROHIBITION_DECISIONS: Readonly<Record<string, string>> = Object.freeze({ AUTHORITY_GRANTED: "A prohibition was recorded", AUTHORITY_REVOKED: "A prohibition was withdrawn" });
const isProhibition = (view: HistoryView, e: HistoryView["events"][number]): boolean => {
  const grant = e.type === "AUTHORITY_GRANTED" ? e.data.grant as { kind?: unknown } | undefined
    : e.type === "AUTHORITY_REVOKED" && typeof e.data.authorityId === "string" ? view.authorities?.get(e.data.authorityId)?.grant : undefined;
  return grant?.kind === "PROHIBITION";
};
/** What a briefing leaves out, said wherever it says what is open: an empty list is not "nothing is open" (trial walk W4). */
const NOT_LOOKED_AT = "duties, unanswered calls, sessions, permissions or capacity: see irontrellis status, and irontrellis handover <agent> for each agent.";
/** Kinds of ordinary work: not listed, counted in the header only (section 8). */
const KNOWN_ORDINARY = new Set(["GENESIS", "TRANSACTION_INTENT_DECLARED", "TRANSACTION_INTENT_ADMITTED", "TRANSACTION_INTENT_CONSUMED", "TRANSACTION_OUTCOME_OBSERVED", "EFFECT_RECORDED",
  "COUNTERPARTY_RECEIPT_RECORDED", "RECONCILIATION_OBSERVED", "RELAY_INTENT_RECORDED", "RELAY_RESULT_RECORDED", "OBLIGATION_RECORDED", "RECEIPT_COMMITTED"]);
const hashOf = (value: unknown): string => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const iso = (ms: number): string => new Date(ms).toISOString();
const realOr = (p: string): string => { try { return fs.realpathSync(p); } catch { return p; } };
const readJsonFile = (path: string, limit = 4 * 1024 * 1024): unknown => {
  try {
    const fd = fs.openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    try { const s = fs.fstatSync(fd); if (!s.isFile() || s.size > limit) return undefined; return JSON.parse(fs.readFileSync(fd, "utf8")); } finally { fs.closeSync(fd); }
  } catch { return undefined; }
};
/** A small regular file's text, opened without following a link and without blocking (never a FIFO), or undefined. */
const readTextFile = (path: string, limit = 4 * 1024 * 1024): string | undefined => {
  try {
    const fd = fs.openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    try { const s = fs.fstatSync(fd); if (!s.isFile() || s.size > limit) return undefined; return fs.readFileSync(fd, "utf8"); } finally { fs.closeSync(fd); }
  } catch { return undefined; }
};
const exists = (path: string): boolean => fs.lstatSync(path, { throwIfNoEntry: false }) !== undefined;
const SEP = "|";
/** How many different actions of one agent's refused requests a briefing names; the rest are "and others". */
const REFUSED_ACTIONS_NAMED = 3;
/** C1, M3: the store files an acknowledgement read, with the byte count read through and the last line's hash (or its
 * first hex digits). The compact form is "dirs" (the folders, once) and "files": [folder index, name, bytes, hash prefix];
 * the older form, objects with a path, is still read. */
export function cursorFilesOf(body: unknown): { path: string; bytes: number; lastLineHash?: string }[] {
  const b = body as { files?: unknown; dirs?: unknown } | null;
  const out: { path: string; bytes: number; lastLineHash?: string }[] = [];
  if (b === null || typeof b !== "object" || !Array.isArray(b.files)) return out;
  const dirs = Array.isArray(b.dirs) ? b.dirs : [];
  for (const f of b.files as unknown[]) {
    if (Array.isArray(f)) {
      const [d, name, bytes, hash] = f as [unknown, unknown, unknown, unknown];
      const dir = typeof d === "number" ? dirs[d] : undefined;
      if (typeof dir === "string" && typeof name === "string" && /^[^/\\]+$/.test(name) && typeof bytes === "number") out.push({ path: join(dir, name), bytes, ...(typeof hash === "string" ? { lastLineHash: hash } : {}) });
    } else if (f !== null && typeof f === "object") {
      const o2 = f as { path?: unknown; bytes?: unknown; lastLineHash?: unknown };
      if (typeof o2.path === "string" && typeof o2.bytes === "number") out.push({ path: o2.path, bytes: o2.bytes, ...(typeof o2.lastLineHash === "string" ? { lastLineHash: o2.lastLineHash } : {}) });
    }
  }
  return out;
}
/** M3: the compact form of the files an acknowledgement read (see cursorFilesOf). */
export function compactFiles(files: readonly Readonly<{ path: string; bytes: number; lastLineHash?: string }>[]): Readonly<{ dirs: string[]; files: (string | number)[][] }> {
  const dirs: string[] = [];
  const list = files.map((f) => {
    const dir = dirname(f.path);
    let d = dirs.indexOf(dir);
    if (d < 0) { dirs.push(dir); d = dirs.length - 1; }
    return [d, basename(f.path), f.bytes, ...(f.lastLineHash === undefined ? [] : [f.lastLineHash.slice(0, LADDER_HEX)])];
  });
  return { dirs, files: list };
}
/** C1: the ladder, the (position, hash) pairs at distances 1, 2, 4, ... back from 'through'. So that an acknowledgement fits the
 * 2 KiB line (section 5), it keeps 20 pairs (distances up to 2^19) and the first 16 hex digits of each hash. */
export const LADDER_PAIRS = 20, LADDER_HEX = 16;
const hashPrefix = (h: string): string => h.replace(/^0x/, "").slice(0, LADDER_HEX);
export function ladderOf(view: HistoryView, through: number): [number, string][] {
  const out: [number, string][] = [];
  for (let d = 1; out.length < LADDER_PAIRS && through - d >= 0; d *= 2) { const p = through - d; const h = view.eventHistoryHashes[p]; if (h !== undefined) out.push([p, hashPrefix(h)]); }
  return out;
}
type Through = Readonly<{ position: number; hash: string; canonicalTime?: number }>;
const throughOf = (line: OperatorLine): Through | undefined => {
  const t = (line.body as { through?: unknown }).through as { position?: unknown; hash?: unknown; canonicalTime?: unknown } | undefined;
  return t !== undefined && t !== null && typeof t.position === "number" && typeof t.hash === "string" ? { position: t.position, hash: t.hash, ...(typeof t.canonicalTime === "number" ? { canonicalTime: t.canonicalTime } : {}) } : undefined;
};
/** C3, C4: the prefix check, and the best base it can prove. */
export function checkCursor(view: HistoryView, through: Through, ladder: readonly (readonly [unknown, unknown])[]): Readonly<{ status: "OK" | "SHORTER" | "DIFFERENT"; agreesThrough?: number }> {
  const head = view.head.position;
  if (through.position <= head && view.eventHistoryHashes[through.position] === through.hash) return { status: "OK" };
  const status = through.position > head ? "SHORTER" as const : "DIFFERENT" as const;
  const pairs = ladder.filter((p): p is readonly [number, string] => typeof p[0] === "number" && typeof p[1] === "string").slice().sort((a, b) => b[0] - a[0]);
  for (const [p, h] of pairs) { const at = view.eventHistoryHashes[p]; if (p <= head && at !== undefined && (at === h || hashPrefix(at) === h)) return { status, agreesThrough: p }; }
  return { status };
}
const mine = (r: ReadLine, me: EffectiveAccount): boolean => me.id !== undefined && r.ownerId === me.id && r.claims === undefined;
const ownerRef = (r: ReadLine): AccountRef => Object.freeze({ id: r.ownerId, ...(r.ownerName === undefined ? {} : { name: r.ownerName }) });
/** L6, K4: "written by <owner>, claiming <account>" when a line names someone else. */
export const writerWords = (r: Pick<BriefingItem, "account" | "claims">): string => r.claims === undefined ? accountWords(r.account) : "written by " + accountWords(r.account) + ", claiming " + accountWords(r.claims);

/** The witness alarms of <history>.witness.json (section 8): each named by its configured name or its verifier key's id, never by
 * its URL (review 1.3). */
function witnessAlarms(historyPath: string): BriefingItem[] {
  const state = readJsonFile(historyPath + ".witness.json") as { policy?: { witnesses?: unknown }; witnesses?: unknown } | undefined;
  if (state === undefined || state === null || typeof state !== "object" || state.witnesses === null || typeof state.witnesses !== "object") return [];
  const policy = Array.isArray(state.policy?.witnesses) ? state.policy!.witnesses as { url?: unknown; verifierKey?: unknown; name?: unknown }[] : [];
  const items: BriefingItem[] = [];
  for (const w of Object.values(state.witnesses as Record<string, { url?: unknown; verifierKey?: unknown; splitView?: { detectedAt?: unknown }; rejected?: { code?: unknown; detectedAt?: unknown }; headRefused?: { code?: unknown; detectedAt?: unknown; position?: unknown } }>)) {
    if (w === null || typeof w !== "object") continue;
    const configured = policy.find((p) => p.url === w.url);
    const label = typeof configured?.name === "string" && printable(configured.name, 40) !== "" ? printable(configured.name, 40)
      : "with key " + createHash("sha256").update(String(w.verifierKey ?? "")).digest("hex").slice(0, 16);
    const at = (v: unknown): string | undefined => typeof v === "number" && Number.isFinite(v) ? iso(v) : undefined;
    if (w.splitView !== undefined) items.push({ kind: "witness-split-view", source: "side-file", ...(at(w.splitView.detectedAt) === undefined ? {} : { at: at(w.splitView.detectedAt)! }), code: "WITNESS_SPLIT_VIEW", sentence: "A witness reported a split view of this history: witness " + label + ".", nextStep: "irontrellis witness status --json", key: "witness-split:" + label });
    if (w.rejected !== undefined) items.push({ kind: "witness-rejected", source: "side-file", ...(at(w.rejected.detectedAt) === undefined ? {} : { at: at(w.rejected.detectedAt)! }), code: "WITNESS_REJECTED", errorReason: typeof w.rejected.code === "string" && /^[A-Z0-9_]{1,64}$/.test(w.rejected.code) ? w.rejected.code : "REGISTRATION_REFUSED", sentence: "A witness refused to register this history: witness " + label + ".", nextStep: "irontrellis witness status --json", key: "witness-rejected:" + label });
    if (w.headRefused !== undefined) items.push({ kind: "witness-head-refused", source: "side-file", ...(at(w.headRefused.detectedAt) === undefined ? {} : { at: at(w.headRefused.detectedAt)! }), ...(typeof w.headRefused.position === "number" ? { position: w.headRefused.position } : {}), code: "WITNESS_REJECTED", errorReason: "HEAD_REFUSED", sentence: "A witness refused a head of this history: witness " + label + (typeof w.headRefused.position === "number" ? ", position " + w.headRefused.position.toLocaleString("en-US") : "") + ".", nextStep: "irontrellis witness status --json", key: "witness-head:" + label });
  }
  return items;
}
/** B1 "Now" items from the side files. */
function sideFileItems(historyPath: string): Readonly<{ attention: BriefingItem[]; open: BriefingItem[] }> {
  const attention: BriefingItem[] = [...witnessAlarms(historyPath)], open: BriefingItem[] = [];
  if (exists(historyPath + ".rotation.incomplete")) attention.push({ kind: "rotation-fence", source: "side-file", code: "ROTATION_BATCH_INCOMPLETE", sentence: "The history is quarantined: a key rotation did not finish, and writes are refused.", nextStep: "irontrellis inspect rotation-batch", key: "rotation-fence" });
  if (exists(historyPath + ".rotation.pending.json")) open.push({ kind: "rotation-pending", source: "side-file", code: "ROTATION_PENDING", sentence: "A key rotation is prepared and waits for its witnesses. Writes are refused until it is finished or cancelled.", nextStep: "irontrellis witness sync", key: "rotation-pending" });
  if (exists(historyPath + ".migrated")) open.push({ kind: "read-only", source: "side-file", code: "FORMAT_READ_ONLY", sentence: "The history is read only: it was migrated to a new file.", nextStep: "irontrellis status", key: "read-only-migrated" });
  const spool = historyPath + ".refusals.spool";
  try {
    const s = fs.lstatSync(spool, { throwIfNoEntry: false });
    if (s !== undefined && s.isFile() && s.size > 0) {
      const text = s.size > 4 * 1024 * 1024 ? undefined : readTextFile(spool);
      const count = text === undefined ? undefined : text.split("\n").filter((l) => l.trim() !== "").length;
      open.push({ kind: "refusals-spooled", source: "side-file", ...(count === undefined ? {} : { count }), sentence: (count === undefined ? "Refusals" : count === 1 ? "1 refusal" : count + " refusals") + " wait in the spool and are not yet signed into the history.", nextStep: "irontrellis status", key: "refusals-spooled" });
    }
  } catch { /* not readable: not listed */ }
  return { attention, open };
}
const refusalSentence = (r: ReadLine, b: Record<string, unknown>): string => {
  const op = printable(b.operation, 60) || "a command", code = printable(b.code, 64) || "an unknown code", reason = printable(b.errorReason, 64);
  void r;
  return printable(r.line.surface, 40) + " " + op + (b.effect === "possible" ? " ended without a known result for {{who}}: " : b.effect === "recorded" ? " was carried out, with an error, for {{who}}: " : " was refused for {{who}}: ") + code + (reason === "" ? "" : " [" + reason + "]") + "."
    + (b.effect === "possible" ? " It may have been carried out." : "");
};
/** "Open now": the admitted calls that have no outcome in the history. One of them may be running just now. */
function callsWithoutOutcome(view: HistoryView, agentId: string | undefined): BriefingItem | undefined {
  let count = 0, oldest: Readonly<{ intentId: string; actorId: string; admissionEventPosition: number }> | undefined;
  const agents = new Set<string>();
  for (const a of view.intentAdmissions?.values() ?? []) {
    if ((agentId !== undefined && a.actorId !== agentId) || view.intentConsumptions?.has(a.intentId) === true || view.admissionLapses?.has(a.intentId) === true || view.intentOutcomeStates?.get(a.intentId)?.terminal !== undefined) continue;
    count += 1; agents.add(a.actorId);
    if (oldest === undefined || a.admissionEventPosition < oldest.admissionEventPosition) oldest = a;
  }
  if (oldest === undefined) return undefined;
  const at = view.events[oldest.admissionEventPosition]?.timestamp, agent = printable(oldest.actorId, 64);
  return { kind: "calls-without-outcome", source: "history", count, position: oldest.admissionEventPosition, signer: oldest.actorId, key: "calls-without-outcome",
    sentence: (count === 1 ? "1 call was admitted and has" : count.toLocaleString("en-US") + " calls were admitted and have") + " no outcome in the history. " + (count === 1 ? "It is " : "The oldest is ") + printable(oldest.intentId, 200) + " of agent " + agent + (at === undefined ? "" : ", from " + localTime(at))
      + (agents.size > 1 ? "; " + (agents.size - 1) + " more agent" + (agents.size === 2 ? " has" : "s have") + " such calls" : "") + ". A call that is running now counts too. Any other may have been carried out: look at its destination before it is made again.",
    nextStep: "irontrellis survives " + agent };
}
const F24_REFUSAL_KINDS = new Set(["refused", "declined-or-unanswered-at-windows-prompt", "refused-no-session", "unanswered", "unavailable"]);
const F24_APPROVAL_KINDS = new Set(["approved-once", "approved-always", "revoked"]);
/** Builds a briefing (section 8). Bounded by section 13; reads the store once. */
export function buildBriefing(input: BuildInput): Built {
  const seams = operatorSeams();
  // A plain sentence, not an Error (the f22 ratchet): the seam's failure is caught by the step like any other.
  if (seams.buildThrow === true) throw "the briefing build failed (test seam)";
  if (seams.buildDelayMs !== undefined) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, seams.buildDelayMs);
  const { view, me } = input;
  const now = nowMs();
  const realPath = realOr(input.historyPath);
  const store = readOperatorStore(input.home, {}, input.windowsOwners, input.deadline);
  const bounds: string[] = [...store.bounds.map((b) => "store:" + b)];
  const forHistory = (r: ReadLine): boolean => r.line.scope.historyId === input.historyId || (r.line.scope.history !== undefined && realOr(r.line.scope.history) === realPath && r.line.scope.historyId === undefined);
  // C1: the cursor, by id; and by path.
  let cursor: ReadLine | undefined, byPath: ReadLine | undefined, agentBase: ReadLine | undefined;
  for (const r of store.lines) {
    if (input.agentId !== undefined) {
      if (r.line.kind === "briefing-shown" && mine(r, me) && (r.line.body as { subject?: unknown }).subject === "agent:" + input.agentId && r.line.scope.historyId === input.historyId) agentBase = r;
      continue;
    }
    if (r.line.kind !== "briefing-acknowledged" || !mine(r, me)) continue;
    if (r.line.scope.historyId === input.historyId) cursor = r;
    if (r.line.scope.history !== undefined && realOr(r.line.scope.history) === realPath) byPath = r;
  }
  const base = input.agentId !== undefined ? agentBase : cursor;
  const attention: BriefingItem[] = [], open: BriefingItem[] = [], decisions: BriefingItem[] = [], rotations: BriefingItem[] = [], refusals: BriefingItem[] = [];
  const cutFiles = new Set<string>();
  let status: CursorFinding = base === undefined ? "NO_CURSOR" : "OK", agreesThrough: number | undefined, from: number | undefined;
  let since: Briefing["since"] = { kind: "first" };
  if (input.agentId === undefined && byPath !== undefined && byPath.line.scope.historyId !== undefined && byPath.line.scope.historyId !== input.historyId) {
    status = "OTHER_HISTORY";
    const migrated = exists(input.historyPath + ".migrated");
    attention.push({ kind: "cursor-check-failed", source: "store", code: "OTHER_HISTORY", sentence: "This path now holds a different history (id " + printable(input.historyId, 80) + ") than the one you were last briefed on (id " + printable(byPath.line.scope.historyId, 80) + ")." + (migrated ? " The earlier history was migrated." : ""), nextStep: "irontrellis verify", key: "cursor:OTHER_HISTORY:" + byPath.line.id });
  }
  if (input.from !== undefined) { from = Math.max(-1, Math.min(input.from, view.head.position)); since = { kind: "from", position: from }; status = "NOT_CHECKED"; }
  else if (base !== undefined) {
    const through = throughOf(base.line);
    if (through !== undefined) {
      const ladder = Array.isArray((base.line.body as { ladder?: unknown }).ladder) ? (base.line.body as { ladder: [unknown, unknown][] }).ladder : [];
      const check = checkCursor(view, through, ladder);
      since = { kind: "acknowledged", at: base.line.at, position: through.position, hash: through.hash, ...((base.line.body as { terminal?: unknown }).terminal !== true ? { terminal: false } : {}) };
      if (check.status === "OK") { from = through.position; if (status !== "OTHER_HISTORY") status = "OK"; }
      else {
        status = check.status; agreesThrough = check.agreesThrough; from = check.agreesThrough;
        const when = localTime(Date.parse(base.line.at));
        const first = input.agentId !== undefined ? "The history changed in a way that does not extend what this agent's last session was told; tell the operator."
          : check.status === "SHORTER" ? "The history is shorter than what you last saw: you marked position " + through.position.toLocaleString("en-US") + " as seen on " + when + ", and the history now ends at position " + view.head.position.toLocaleString("en-US") + "."
            : "The history no longer contains what you last saw: at position " + through.position.toLocaleString("en-US") + " it now holds a different record than the one you marked as seen on " + when + ".";
        const rest = input.agentId !== undefined ? "" : " Events you were told about may have been removed or replaced. This briefing cannot tell you who did it. Next: run irontrellis verify, and irontrellis dispositions show to see whether a rollback was accepted and by whom."
          + (check.agreesThrough === undefined ? " No earlier position still agrees, so this is briefed as a first briefing." : " The history still agrees with what you saw through position " + check.agreesThrough.toLocaleString("en-US") + ".");
        attention.unshift({ kind: "cursor-check-failed", source: "store", code: check.status, sentence: first + rest, nextStep: "irontrellis verify", key: "cursor:" + check.status + ":" + base.line.id });
      }
    }
    // C8: the store files the cursor read, cut back or rewritten since.
    if (input.agentId === undefined) {
      for (const f of cursorFilesOf(base.line.body)) {
        const st = fs.lstatSync(f.path, { throwIfNoEntry: false });
        const at = f.bytes > 0 && f.lastLineHash !== undefined ? lineEndingAt(f.path, f.bytes) : undefined;
        const cut = st !== undefined && (st.size < f.bytes || (f.lastLineHash !== undefined && f.bytes > 0 && (at === undefined || !at.startsWith(f.lastLineHash))));
        if (cut) {
          const owner = store.files.find((x) => x.path === f.path);
          const named = store.lines.find((l) => l.file === f.path)?.ownerName;
          const ownerAccount = owner === undefined ? undefined : { id: store.lines.find((l) => l.file === f.path)?.ownerId ?? "uid:" + owner.ownerUid, ...(named === undefined ? {} : { name: named }) };
          // M11: a file cut back or rewritten is read again from its start below.
          cutFiles.add(f.path);
          attention.push({ kind: "records-cut-back", source: "store", code: "RECORDS_CUT_BACK", ...(ownerAccount === undefined ? {} : { account: ownerAccount }), sentence: "The record file of " + (ownerAccount === undefined ? "an account" : "{{who}}") + " on this computer was cut back or rewritten since you last looked. The briefing below may be missing refusals or approvals.", nextStep: "irontrellis operator-store status", key: "cut:" + f.path });
        }
      }
    }
  }
  // The range of history events (B1, X3, B10).
  const head = view.head.position;
  let start: number, firstWalked = 0;
  const bound = seams.maxEvents ?? EVENT_BOUND;
  if (from !== undefined) start = from + 1;
  else {
    start = head + 1;
    while (start > 0 && firstWalked < FIRST_WALK_BOUND) { const e = view.events[start - 1]; if (e === undefined || now - e.timestamp > FIRST_WINDOW_MS) break; start -= 1; firstWalked += 1; }
    if (firstWalked >= FIRST_WALK_BOUND) bounds.push("first-walk");
    trace("first-walk", String(firstWalked));
  }
  const eventsInRange = Math.max(0, head - start + 1);
  let classifyFrom = start;
  if (eventsInRange > bound) { classifyFrom = head - bound + 1; bounds.push("events:" + (classifyFrom - start)); }
  trace("history-classify", String(head - classifyFrom + 1));
  const requestRefused = new Map<string, { count: number; first: number; last: number; agent: string | undefined; code: string; actions: string[]; moreActions: boolean }>();
  const refusalIdsInRange = new Set<string>();
  let unknownKinds = 0;
  for (let p = classifyFrom; p <= head; p += 1) {
    if ((p & 4095) === 0 && input.deadline !== undefined && Date.now() > input.deadline) throw BRIEFING_TIMEOUT;
    const e = view.events[p];
    if (e === undefined) continue;
    const at = iso(e.timestamp);
    if (e.type === "REQUEST_REFUSED") {
      // The record names the refused agent as request.actorId (events.ts, REQUEST_REFUSED). One item per agent and code, however
      // many actions were tried: an agent that varies its actions cannot push another agent's refusals off the list.
      const request = e.data.request as { actorId?: unknown; action?: unknown } | undefined;
      const agent = typeof request?.actorId === "string" ? request.actorId : undefined, action = typeof request?.action === "string" ? request.action : undefined;
      const code = typeof e.data.code === "string" ? e.data.code : "REQUEST_REFUSED";
      if (typeof e.data.refusalId === "string") refusalIdsInRange.add(e.data.refusalId);
      const k = JSON.stringify([agent ?? null, code]);
      let g = requestRefused.get(k);
      if (g === undefined) requestRefused.set(k, g = { count: 1, first: p, last: p, agent, code, actions: [], moreActions: false }); else { g.count += 1; g.last = p; }
      if (action !== undefined && !g.actions.includes(action)) { if (g.actions.length < REFUSED_ACTIONS_NAMED) g.actions.push(action); else g.moreActions = true; }
      continue;
    }
    if (e.type === "REFUSALS_RATE_LIMITED") { refusals.push({ kind: "refusals-rate-limited", source: "history", at, position: p, eventId: e.id, eventType: e.type, ...(typeof e.data.count === "number" ? { count: e.data.count } : {}), sentence: "Refusals past the rate limit were counted and signed (position " + p.toLocaleString("en-US") + ")." }); continue; }
    if (e.type === "OWNER_KEYS_ROTATED") { rotations.push({ kind: "owner-keys-rotated", source: "history", at, position: p, eventId: e.id, eventType: e.type, sentence: "Owner keys rotated (position " + p.toLocaleString("en-US") + ")." }); continue; }
    const label = DECISION_TYPES[e.type];
    if (label !== undefined) {
      const prohibition = isProhibition(view, e);
      const item: BriefingItem = { kind: e.type.toLowerCase().replace(/_/g, "-"), source: "history", at, position: p, eventId: e.id, eventType: e.type, ...(prohibition ? { prohibition } : {}), sentence: (prohibition ? PROHIBITION_DECISIONS[e.type] : label) + " (position " + p.toLocaleString("en-US") + ")." };
      if (e.type === "OVERRIDE_DISPOSITION_RECORDED") {
        const reason = typeof e.data.reason === "string" ? e.data.reason : "";
        item.sentence = "Override used: " + printable(e.data.path, 60) + ", " + printable(e.data.outcome, 30).toLowerCase() + " (position " + p.toLocaleString("en-US") + ").";
        item.comment = { present: reason !== "", length: reason.length };
        if (reason !== "") item.commentText = printable(reason, 200);
      }
      decisions.push(item);
      continue;
    }
    if (!KNOWN_ORDINARY.has(e.type) && !/^[A-Z_]+$/.test(e.type)) unknownKinds += 1;
  }
  for (const g of requestRefused.values()) refusals.push({ kind: "request-refused", source: "history", code: g.code, count: g.count, ...(g.agent === undefined ? {} : { signer: g.agent }), ...(g.actions.length === 0 ? {} : { actions: g.actions.map((a) => printable(a, 64)) }), positions: [g.first, g.last], sentence: (g.count === 1 ? "1 request" : g.count + " requests") + " of " + (g.agent === undefined ? "an agent the record does not name" : "agent " + printable(g.agent, 64))
    + (g.actions.length === 0 ? "" : " for " + (g.actions.length === 1 && !g.moreActions ? "the action " : "the actions ") + g.actions.map((a) => printable(a, 64)).join(", ") + (g.moreActions ? " and others" : ""))
    + (g.count === 1 ? " was" : " were") + " refused under the grants (" + g.code + ", positions " + g.first.toLocaleString("en-US") + " to " + g.last.toLocaleString("en-US") + ")." });
  // Store items (section 8): new since the cursor's byte counts, or within the first window.
  const cursorFiles = new Map<string, number>();
  if (base !== undefined) for (const f of cursorFilesOf(base.line.body)) cursorFiles.set(f.path, cutFiles.has(f.path) ? 0 : f.bytes);
  const baseAt = base === undefined ? now - FIRST_WINDOW_MS : Date.parse(base.line.at);
  const isNewLine = (r: ReadLine): boolean => { const b = cursorFiles.get(r.file); return b !== undefined ? r.endOffset > b : Date.parse(r.line.at) >= baseAt; };
  const helperRefusals: ReadLine[] = [], helperApprovals: ReadLine[] = [], helperState: ReadLine[] = [];
  let overflowCounted = 0;
  const acks = new Map<string, ReadLine>();
  for (const r of store.lines) {
    const b = r.line.body as Record<string, unknown>;
    if (r.line.kind === "briefing-acknowledged" && r.line.scope.historyId === input.historyId && !mine(r, me)) { acks.set(r.file + SEP + r.ownerUid, r); continue; }
    if (input.agentId !== undefined && r.line.kind !== "refusal" && r.line.kind !== "fail-open") continue;
    // B1 "Now": the Windows helper's state is the newest refusal against the newest approval, new or not.
    if (forHistory(r) && F24_REFUSAL_KINDS.has(r.line.kind)) { helperRefusals.push(r); continue; }
    if (forHistory(r) && F24_APPROVAL_KINDS.has(r.line.kind) && !isNewLine(r)) { helperState.push(r); continue; }
    if (!forHistory(r) || !isNewLine(r)) continue;
    const account = ownerRef(r), claims = r.claims;
    if (r.line.kind === "refusal") {
      if (typeof b.refusalId === "string" && refusalIdsInRange.has(b.refusalId)) continue;
      if (input.agentId !== undefined && b.agentId !== input.agentId) continue;
      refusals.push({ kind: "refusal", source: "store", at: r.line.at, account, ...(claims === undefined ? {} : { claims }), ...(r.line.surface === undefined ? {} : { surface: printable(r.line.surface, 40) }),
        ...(typeof b.operation === "string" ? { operation: printable(b.operation, 60) } : {}), ...(typeof b.code === "string" ? { code: printable(b.code, 64) } : {}), ...(typeof b.errorReason === "string" ? { errorReason: printable(b.errorReason, 64) } : {}),
        ...(typeof b.effect === "string" ? { effect: printable(b.effect, 16) } : {}), sentence: refusalSentence(r, b) });
    } else if (r.line.kind === "refusal-count") { overflowCounted += typeof b.count === "number" ? b.count : 0; }
    else if (r.line.kind === "fail-open") {
      // MR-244 N4: one item per writer and class, with a count (forty lines fill nothing).
      const cls = printable(b.class, 30) || "a failure", fkey = "fail-open:" + r.ownerId + "|" + (claims?.id ?? "") + "|" + cls;
      const same = attention.find((x) => x.key === fkey);
      if (same !== undefined) { same.count = (same.count ?? 1) + 1; same.at = r.line.at; same.sentence = "The hook let " + same.count + " calls through after it failed (" + cls + "), as its failOpen setting allows."; }
      else attention.push({ kind: "fail-open", source: "store", at: r.line.at, account, ...(claims === undefined ? {} : { claims }), ...(typeof b.code === "string" ? { code: printable(b.code, 64) } : {}), sentence: "The hook let a call through after it failed (" + cls + "), as its failOpen setting allows.", nextStep: "irontrellis doctor", key: fkey });
    } else if (r.line.kind === "cursor-check-failed" && !mine(r, me)) {
      attention.push({ kind: "other-cursor-failed", source: "store", at: r.line.at, account, ...(claims === undefined ? {} : { claims }), sentence: "{{who}}'s last-seen position no longer matches this history (found on " + localTime(Date.parse(r.line.at)) + ").", nextStep: "irontrellis verify", key: "other-cursor:" + r.line.id });
    } else if (F24_APPROVAL_KINDS.has(r.line.kind)) helperApprovals.push(r);
  }
  const hklm = input.windows?.approvals;
  if (hklm !== undefined) {
    // B14: the full brief shows HKLM's approvals and tombstones, with approver and method; an echo line with no such record
    // in HKLM is shown as a claim, never as an approval.
    for (const a of hklm) decisions.push({ kind: a.revoked ? "helper-revoked" : "helper-approved", source: "side-file", ...(a.at === "" ? {} : { at: a.at }),
      approver: printable(a.approver, 80), sentence: "The Windows publication helper was " + (a.revoked ? "approved and later revoked" : "approved (" + printable(a.kind, 16) + ")") + " by {{approver}} (" + printable(a.method, 40) + "), as the Windows registry records it." });
    for (const r of helperApprovals) if (r.line.kind !== "revoked" && !hklm.some((a) => !a.revoked)) decisions.push({ kind: "helper-claimed", source: "store", at: r.line.at, account: ownerRef(r), asRecordedHere: true, sentence: "A record here says the helper was approved on " + localTime(Date.parse(r.line.at)) + "; the Windows registry has no such approval." });
  } else for (const r of helperApprovals) decisions.push({ kind: "helper-" + r.line.kind, source: "store", at: r.line.at, account: ownerRef(r), asRecordedHere: true, sentence: "The Windows publication helper was " + (r.line.kind === "revoked" ? "revoked" : "approved") + ", as recorded on this computer." });
  const lastHelper = helperRefusals[helperRefusals.length - 1];
  // M9: when HKLM was read, approvals are its records only; an echo line (an account can write one) cannot hide a refusal.
  const lastApproval = (input.windows?.approvals !== undefined
    ? input.windows.approvals.filter((a) => !a.revoked).map((a) => Date.parse(a.at))
    : [...helperState, ...helperApprovals].filter((r) => r.line.kind !== "revoked").map((r) => Date.parse(r.line.at))).filter((t) => Number.isFinite(t)).sort((a, b) => b - a)[0];
  // MR-203 (e), M9: "refused by <name> at <time>", the name being the owner of the file the line is in (section 4).
  if (lastHelper !== undefined && (lastApproval === undefined || lastApproval < Date.parse(lastHelper.line.at))) open.push({ kind: "helper-not-approved", source: "store", at: lastHelper.line.at, account: ownerRef(lastHelper), ...(lastHelper.claims === undefined ? {} : { claims: lastHelper.claims }), asRecordedHere: true, code: "HELPER_NOT_APPROVED",
    // MR-272: a Windows prompt that ended with 1223 names whose prompt it was, never who decided.
    sentence: "The Windows publication helper was " + (lastHelper.line.kind === "unanswered" || lastHelper.line.kind === "unavailable" || lastHelper.line.kind === "refused-no-session" ? "not approved (asked of {{who}} "
      : lastHelper.line.kind === "declined-or-unanswered-at-windows-prompt" ? "not approved (the Windows approval prompt for {{who}} was declined or closed unanswered " : "refused by {{who}} (") + "at " + localTime(Date.parse(lastHelper.line.at)) + "), as recorded on this computer.", nextStep: "irontrellis windows helper-status", key: "helper-not-approved" });
  if (overflowCounted > 0) refusals.push({ kind: "refusals-counted", source: "store", count: overflowCounted, sentence: "and " + overflowCounted + " more were counted and not listed." });
  const side = sideFileItems(input.historyPath);
  attention.push(...side.attention);
  open.push(...side.open);
  const without = callsWithoutOutcome(input.view, input.agentId);
  if (without !== undefined) open.push(without);
  // B1: a rollback another operator accepted (the pin's rollbackAcceptedAt and previousPin), since the base.
  const pin = readJsonFile(input.historyPath + ".head") as { rollbackAcceptedAt?: unknown; previousPin?: { position?: unknown; head?: { position?: unknown } } } | undefined;
  if (pin !== undefined && pin !== null && typeof pin.rollbackAcceptedAt === "number" && pin.rollbackAcceptedAt >= baseAt) {
    const prev = typeof pin.previousPin?.position === "number" ? pin.previousPin.position : typeof pin.previousPin?.head?.position === "number" ? pin.previousPin.head.position : undefined;
    attention.push({ kind: "rollback-accepted", source: "side-file", at: iso(pin.rollbackAcceptedAt), code: "ROLLBACK_ACCEPTED", sentence: "A rollback was accepted on " + localTime(pin.rollbackAcceptedAt) + ": the history was re-pinned at position " + head.toLocaleString("en-US") + (prev === undefined ? "" : ", back from position " + prev.toLocaleString("en-US")) + ".", nextStep: "irontrellis dispositions show", key: "rollback:" + pin.rollbackAcceptedAt });
  }
  // B1: overrides in the disposition log that are not yet recorded in the history.
  if (input.overridesNotRecorded !== undefined && input.overridesNotRecorded > 0) open.push({ kind: "overrides-not-recorded", source: "side-file", count: input.overridesNotRecorded, code: "OVERRIDES_NOT_RECORDED",
    sentence: (input.overridesNotRecorded === 1 ? "1 override is" : input.overridesNotRecorded + " overrides are") + " in the disposition log and not yet recorded in the history.", nextStep: "irontrellis dispositions show", key: "overrides-not-recorded" });
  if (input.windows?.unreadable !== undefined) open.push({ kind: "helper-approvals-unreadable", source: "side-file", sentence: "The approvals in the Windows registry could not be read (" + printable(input.windows.unreadable, 60) + "), so the approvals below are as this computer's records have them.", key: "helper-unreadable" });
  if (input.windows?.folderCreatedBy !== undefined) attention.push({ kind: "records-folder", source: "side-file", sentence: "The record folder was created by " + printable(input.windows.folderCreatedBy, 80) + ", who can change or delete these records.", nextStep: "irontrellis windows helper-status", key: "records-folder" });
  // New or still open (B1 "Now"), against the open items the cursor recorded.
  const before = new Set(Array.isArray((base?.line.body as { openItems?: unknown } | undefined)?.openItems) ? ((base!.line.body as { openItems: unknown[] }).openItems).filter((x): x is string => typeof x === "string") : []);
  for (const item of [...attention, ...open]) if (item.key !== undefined && item.kind !== "cursor-check-failed") item.isNew = !before.has(item.key);
  // Sums (section 8): the same kind more than 5 times is one line with a count.
  const sum = (list: BriefingItem[]): BriefingItem[] => {
    const byKind = new Map<string, BriefingItem[]>();
    for (const i of list) { const k = i.kind + SEP + (i.prohibition === true ? "prohibition" : "") + SEP + (i.source === "store" ? accountWords(i.account) + (i.code ?? "") : ""); byKind.set(k, [...(byKind.get(k) ?? []), i]); }
    const out: BriefingItem[] = [];
    for (const group of byKind.values()) {
      if (group.length <= 5 || group[0]!.source !== "history" || group[0]!.kind === "override-disposition-recorded") { out.push(...group); continue; }
      const first = group[0]!, last = group[group.length - 1]!;
      out.push({ kind: first.kind, source: first.source, count: group.length, ...(first.eventType === undefined ? {} : { eventType: first.eventType }), ...(first.prohibition === undefined ? {} : { prohibition: first.prohibition }), positions: [first.position ?? 0, last.position ?? 0], ...(last.at === undefined ? {} : { at: last.at }),
        sentence: ((first.prohibition === true ? PROHIBITION_DECISIONS : DECISION_TYPES)[first.eventType ?? ""] ?? first.kind) + ": " + group.length + " times (positions " + (first.position ?? 0).toLocaleString("en-US") + " to " + (last.position ?? 0).toLocaleString("en-US") + ")." });
    }
    return out;
  };
  // Known issues (section 14, N3).
  const ki = input.knownIssues;
  const kiBefore = (base?.line.body as { knownIssues?: { entries?: unknown } } | undefined)?.knownIssues?.entries;
  const seen = knownIssueStatuses(kiBefore);
  const openKi = ki === undefined ? [] : ki.entries.filter((e) => e.status === "open" || e.status === "partly-resolved");
  const knownIssues: Briefing["knownIssues"] = {
    release: ki?.release ?? "unknown", open: openKi.length,
    new: base === undefined || input.agentId !== undefined || typeof kiBefore !== "string" ? [] : (ki?.entries ?? []).filter((e) => seen.get(e.id) !== e.status && (e.status === "open" || e.status === "partly-resolved" || seen.has(e.id))).map((e) => ({ id: e.id, title: e.title, status: e.status })),
    ...(base === undefined && ki !== undefined ? { readFirst: ki.entries.filter((e) => e.readFirst === true).map((e) => ({ id: e.id, title: e.title })) } : {}),
  };
  const acknowledgements = [...acks.values()].sort((a, b) => Date.parse(b.line.at) - Date.parse(a.line.at)).slice(0, 5).map((r) => {
    const t = throughOf(r.line), b = r.line.body as { logon?: { kind?: unknown }; terminal?: unknown };
    return { account: ownerRef(r), at: r.line.at, position: t?.position ?? -1, ...(r.claims === undefined ? {} : { claims: r.claims }), ...(typeof b.logon?.kind === "string" ? { logon: printable(b.logon.kind, 20) } : {}), ...(typeof b.terminal === "boolean" ? { terminal: b.terminal } : {}) };
  });
  const omitted: Record<string, number> = {};
  const cap = (name: string, list: BriefingItem[]): BriefingItem[] => { if (list.length > LIST_JSON_LIMIT) { omitted[name] = list.length - LIST_JSON_LIMIT; bounds.push("list:" + name); return list.slice(-LIST_JSON_LIMIT); } return list; };
  if (unknownKinds > 0) decisions.push({ kind: "unknown-kinds", source: "history", count: unknownKinds, sentence: unknownKinds + " events of kinds this release does not know." });
  if (attention.length > LIST_JSON_LIMIT) omitted.attention = attention.length - LIST_JSON_LIMIT;
  const briefing: Briefing = {
    version: BRIEFING_VERSION,
    history: { path: realPath, historyId: input.historyId },
    ...(input.agentId !== undefined ? {} : { account: Object.freeze({ ...(me.id === undefined ? {} : { id: me.id }), ...(me.name === undefined ? {} : { name: me.name }) }) }),
    ...(input.loginAccount === undefined ? {} : { loginAccount: input.loginAccount }),
    ...(input.logon === undefined ? {} : { logon: input.logon }),
    generatedAt: iso(now), zone: Intl.DateTimeFormat().resolvedOptions().timeZone ?? "local", trigger: input.trigger, since,
    through: { position: head, hash: view.head.hash, canonicalTime: view.head.canonicalTime }, eventsInRange,
    cursorCheck: { status, ...(agreesThrough === undefined ? {} : { agreesThrough }) },
    attention: attention.slice(0, LIST_JSON_LIMIT), open: cap("open", open), decisions: cap("decisions", sum(decisions)), rotations: cap("rotations", rotations), refusals: cap("refusals", sum(refusals)),
    knownIssues, acknowledgements, omitted, bounds,
    store: { read: store.files.map((f) => f.path), skipped: [...store.unreadable, ...store.files.filter((f) => f.skipped !== undefined).map((f) => f.path)], malformed: store.malformed + store.tooLarge,
      ...(input.notRecorded === undefined || input.notRecorded.count === 0 ? {} : { notRecorded: { count: input.notRecorded.count, first: iso(input.notRecorded.first), cause: input.notRecorded.cause } }) },
    readNotes: [...(input.readNotes ?? [])], advisory: true, signed: false,
  };
  const hash = briefingHash(briefing);
  const openKeys = [...attention, ...open].map((i) => i.key).filter((k): k is string => k !== undefined && !k.startsWith("cursor:"));
  const files = store.files.filter((f) => f.skipped === undefined).map((f) => ({ path: f.path, bytes: f.size, ...(f.lastLineHash === undefined ? {} : { lastLineHash: f.lastLineHash }) }));
  return { briefing, hash, ...(cursor === undefined ? {} : { cursor }), store, openKeys, files, ladder: ladderOf(view, head) };
}
/** The hash a repeat rule and an acknowledgement compare: the briefing without its time, trigger, report and store notes. */
export function briefingHash(b: Briefing): string {
  const { generatedAt: _g, trigger: _t, report: _r, store: _s, readNotes: _n, ...rest } = b;
  void _g; void _t; void _r; void _s; void _n;
  return hashOf(rest);
}
/** B11: the JSON. Text-only fields (sentences, an override's comment) are left out. --no-names drops every account. */
export function briefingJson(b: Briefing, noNames = false): Record<string, unknown> {
  const strip = (i: BriefingItem): Record<string, unknown> => {
    const { sentence: _s, commentText: _c, key: _k, approver: _a, ...rest } = i;
    void _a;
    void _s; void _c; void _k;
    if (noNames) { delete (rest as { account?: unknown }).account; delete (rest as { claims?: unknown }).claims; }
    return rest;
  };
  const out: Record<string, unknown> = { ...b, omitted: { ...b.omitted }, attention: b.attention.map(strip), open: b.open.map(strip), decisions: b.decisions.map(strip), rotations: b.rotations.map(strip), refusals: b.refusals.map(strip) };
  if (noNames) {
    delete out.account; delete out.loginAccount; delete out.machine;
    // Low 1: the files read name accounts (uid-<n>, a SID) and home folders: counts only.
    out.store = { read: b.store.read.length, skipped: b.store.skipped.length, malformed: b.store.malformed, ...(b.store.notRecorded === undefined ? {} : { notRecorded: b.store.notRecorded }) };
    out.acknowledgements = b.acknowledgements.map((a) => ({ at: a.at, position: a.position, ...(a.logon === undefined ? {} : { logon: a.logon }) }));
  }
  let text = JSON.stringify(out);
  for (const name of ["decisions", "refusals", "rotations", "open"]) {
    if (Buffer.byteLength(text) <= JSON_BYTE_LIMIT) break;
    const list = out[name] as unknown[];
    const keep = Math.max(0, Math.floor(list.length / 2));
    (out.omitted as Record<string, number>)[name] = ((out.omitted as Record<string, number>)[name] ?? 0) + list.length - keep;
    out[name] = list.slice(-keep);
    text = JSON.stringify(out);
  }
  return out;
}
const n = (x: number): string => x.toLocaleString("en-US");
const wrap = (text: string, indent: string, width = 100): string[] => {
  const words = text.split(" "), lines: string[] = [];
  let line = indent, fresh = true;
  for (const w of words) {
    if (line.length + w.length + 1 > width && !fresh) { lines.push(line.trimEnd()); line = indent.replace(/[!-]/, " ") + "  "; fresh = true; }
    line += (fresh ? "" : " ") + w;
    fresh = false;
  }
  if (line.trim() !== "") lines.push(line.trimEnd());
  return lines;
};
const nameFor = (a: AccountRef | undefined, noNames: boolean): string => noNames ? "an operator" : accountWords(a);
export type TextOptions = Readonly<{ noNames?: boolean; reportSentence?: string; ackSentence?: string; storeUnreadable?: string; unreadableHistory?: boolean;
  rows?: (code: string) => Readonly<{ meaning?: string; next?: string; effect?: string }> | undefined }>;
/** B5: the full text briefing (at most 200 lines). */
export function briefingText(b: Briefing, options: TextOptions = {}): string {
  const noNames = options.noNames === true, L: string[] = [];
  const who = noNames ? "an operator" : b.loginAccount !== undefined ? accountWords(b.loginAccount) + ", running as " + accountWords(b.account) : nameFor(b.account, false);
  L.push("Briefing for " + who + (b.machine?.name !== undefined && !noNames ? " on " + printable(b.machine.name, 60) : ""));
  L.push("History: " + b.history.path + " (id " + b.history.historyId.slice(0, 10) + "...)");
  if (b.logon !== undefined && !noNames) L.push(b.logon.kind === "unknown" ? "Sign-in method not known." : "Signed in: " + (b.logon.kind === "ssh" ? "over ssh" : b.logon.kind === "remote-desktop" ? "over Remote Desktop" : b.logon.kind === "console" ? "at the console" : "as a service") + ".");
  if (options.unreadableHistory === true) L.push("The history could not be read, so this briefing has no events from it.");
  if (b.since.kind === "first") L.push("This is your first briefing for this history on this computer. It covers what is open now and the last 14 days.");
  else if (b.since.kind === "from") L.push("From position " + n(b.since.position ?? 0) + ", as you asked:");
  else {
    L.push("Since the briefing you marked as seen on " + localTime(Date.parse(b.since.at ?? "")) + ":");
    // H4: a mark made with no terminal (a script, or an agent) is said in the account's own header.
    if (b.since.terminal === false) L.push("That mark was made by a command run without a terminal, not at a terminal.");
  }
  L.push(n(b.eventsInRange) + " new events" + (b.eventsInRange > 0 ? ", positions " + n(b.through.position - b.eventsInRange + 1) + " to " + n(b.through.position) : "") + ".");
  for (const note of b.readNotes) L.push("note: " + note);
  if (options.reportSentence !== undefined) L.push(options.reportSentence);
  if (options.storeUnreadable !== undefined) L.push(options.storeUnreadable);
  // H3: the record-file bound is said, with how many files were not read.
  if (b.bounds.includes("store:total")) L.push("The records on this computer are larger than this briefing reads (32 MiB); the oldest were not read.");
  if (b.bounds.includes("store:time")) L.push("Not every record file could be read in the time a briefing has; run irontrellis brief again.");
  for (const bound of b.bounds) if (bound.startsWith("store:files:")) L.push("More than 256 record files are on this computer; " + n(Number(bound.slice(12))) + " were not read, so records may be missing below.");
  for (const bound of b.bounds) if (bound.startsWith("events:")) L.push("The oldest " + n(Number(bound.slice(7))) + " events since then were counted and not classified; irontrellis export --from lists them (slowly, late in a long history).");
  const total = b.attention.length + b.open.length + b.decisions.length + b.rotations.length + b.refusals.length;
  const kiNew = b.knownIssues.new.length;
  if (total === 0 && kiNew === 0 && b.since.kind === "acknowledged") {
    L.push("", "Nothing has happened in this history since you last signed in (" + localTime(Date.parse(b.since.at ?? b.generatedAt)) + "), and nothing on this briefing's list is open. It does not look at " + NOT_LOOKED_AT);
  } else {
    const section = (title: string, items: BriefingItem[], mark: string, limit: number, key: string): void => {
      L.push("", title + " (" + items.length + ")");
      const shown = title === "Needs attention" ? items.slice(0, limit) : items.slice().reverse().slice(0, limit);
      for (const i of shown) {
        const time = i.at !== undefined && i.source !== "side-file" ? localTime(Date.parse(i.at)) + "  " : "";
        const status = i.isNew === undefined ? "" : i.isNew ? "New: " : "Still open: ";
        let text = status + time + resolveSentence(i, noNames);
        const row = i.code !== undefined && i.source === "store" && i.kind === "refusal" ? options.rows?.(i.code) : undefined;
        if (row !== undefined) text += (row.meaning === undefined ? "" : " " + row.meaning) + (row.effect === undefined ? "" : " " + row.effect);
        else if (i.kind === "refusal" && options.rows !== undefined) text += " See docs/reference/REFUSALS.md.";
        if (i.code !== undefined && i.source !== "store") text += " [" + i.code + (i.errorReason === undefined ? "" : " " + i.errorReason) + "]";
        L.push(...wrap(text, "  " + mark + " "));
        if (i.commentText !== undefined) L.push(...wrap("Comment: \"" + i.commentText + "\"", "      "));
        const next = row !== undefined && i.code === "INVALID_HISTORY" && i.errorReason === "HISTORY_REJECTED" ? HISTORY_REJECTED_STEP : row?.next ?? i.nextStep;
        if (next !== undefined) L.push(...wrap("Next: " + next, "      "));
      }
      const more = items.length - Math.min(items.length, limit) + (b.omitted[key] ?? 0);
      if (more > 0) L.push("    and " + more + " more; irontrellis brief --json has up to " + LIST_JSON_LIMIT + ".");
    };
    section("Needs attention", b.attention, "!", ATTENTION_TEXT_LIMIT, "attention");
    section("Open now", b.open, "-", SECTION_TEXT_LIMIT, "open");
    L.push(...wrap("This list does not look at " + NOT_LOOKED_AT, "    "));
    section("Decisions", b.decisions, "-", SECTION_TEXT_LIMIT, "decisions");
    section("Key rotations", b.rotations, "-", SECTION_TEXT_LIMIT, "rotations");
    section("Refusals", b.refusals, "-", SECTION_TEXT_LIMIT, "refusals");
    L.push("");
    if (b.since.kind === "first") L.push("Known issues of IronTrellis " + b.knownIssues.release + ": irontrellis brief --known-issues");
    else L.push(...wrap("Known issues of IronTrellis " + b.knownIssues.release + ", as shipped: " + b.knownIssues.open + " open" + (kiNew > 0 ? "; " + kiNew + " new or changed since you last looked" : "") + ". irontrellis brief --known-issues lists all open ones.", ""));
    if (b.acknowledgements.length > 0) {
      L.push("");
      for (const a of b.acknowledgements) L.push(...wrap("Also seen by: " + (noNames ? "an operator" : writerWords({ account: a.account, ...(a.claims === undefined ? {} : { claims: a.claims }) })) + ", " + localTime(Date.parse(a.at)) + ", through position " + n(a.position) + (a.logon === "ssh" ? ", signed in over ssh" : "") + (a.terminal === false ? ", by a command run without a terminal" : "") + ".", ""));
    }
    if (b.decisions.some((d) => d.source === "history") || b.refusals.some((d) => d.source === "history")) L.push("", "Times of history events are as their writers recorded them.");
  }
  L.push("", ...ADVISORY_LINES);
  L.push(options.ackSentence ?? "To mark it as seen, run: irontrellis brief --ack");
  const out = L.length > TEXT_LINE_LIMIT ? [...L.slice(0, TEXT_LINE_LIMIT - 1), "(the briefing was cut at " + TEXT_LINE_LIMIT + " lines; irontrellis brief --json has the rest)"] : L;
  return out.join("\n") + "\n";
}
/** The sentence of an item with its names filled in: the writer by L6's rule, or "an operator" with --no-names (Low 1: the
 * names are put in, never swapped out of a finished text). */
export function resolveSentence(i: BriefingItem, noNames = false): string {
  return (i.sentence ?? i.kind).split("{{who}}").join(noNames ? "an operator" : writerWords({ ...(i.account === undefined ? {} : { account: i.account }), ...(i.claims === undefined ? {} : { claims: i.claims }) }))
    .split("{{approver}}").join(noNames ? "an administrator" : (i.approver ?? "an administrator"));
}
/** B8: the digest, at most 12 lines, on standard error after the command's own output. */
export function digestText(b: Briefing): string {
  const L = ["", "IronTrellis briefing for " + accountWords(b.account) + ": since " + (b.since.kind === "acknowledged" ? localTime(Date.parse(b.since.at ?? "")) + (b.since.terminal === false ? " (marked as seen by a command run without a terminal)" : "") : "your first briefing (the last 14 days)")];
  for (const a of b.attention.slice(0, 5)) L.push("! " + resolveSentence(a).split(". ")[0]!.replace(/\.$/, "") + ".");
  if (b.attention.length > 5) L.push("! and " + (b.attention.length - 5) + " more items that need attention.");
  // MR-244 N3: the record-file bound is said here too, so the counts below are known to be short.
  const filesLeft = b.bounds.find((x) => x.startsWith("store:files:"));
  if (filesLeft !== undefined) L.push("! More than 256 record files are on this computer; " + Number(filesLeft.slice(12)).toLocaleString("en-US") + " were not read.");
  const newOpen = b.open.filter((i) => i.isNew === true).length;
  L.push("Open now: " + b.open.length + (b.open.length > 0 ? " (" + newOpen + " new)" : "") + ". Decisions: " + b.decisions.length + ". Key rotations: " + b.rotations.length + ". Refusals: " + b.refusals.length + ". Known issues: " + b.knownIssues.new.length + " new.");
  L.push("Run irontrellis brief to read it, and irontrellis brief --ack to mark it as seen.");
  return L.slice(0, DIGEST_LINE_LIMIT).join("\n") + "\n";
}
/** G1 to G4: the agent's paragraph. No names, no recorded text, no writer-chosen id; only registry codes. */
export function agentParagraph(b: Briefing, agentId: string, registry: ReadonlySet<string>): string {
  const code = (c: string | undefined): string => c !== undefined && registry.has(c) ? c : "an unknown code";
  const parts = ["IronTrellis briefing for this session:"];
  for (const a of b.attention) {
    if (a.kind === "cursor-check-failed") parts.push("The history changed in a way that does not extend what this agent's last session was told; tell the operator.");
    else if (a.kind === "rotation-fence") parts.push("The history is quarantined: a key rotation did not finish; writes are refused.");
    else if (a.kind.startsWith("witness-")) parts.push("A witness raised an alarm for this history (" + code(a.code) + ").");
    else if (a.kind === "fail-open") parts.push("The hook let a call through after a failure.");
    else parts.push("An item needs the operator's attention (" + code(a.code) + ").");
  }
  if (b.open.length > 0) parts.push("Open items: " + b.open.length + " (" + b.open.map((o) => code(o.code)).join(", ") + ").");
  const decided = b.decisions.reduce((s, d) => s + (d.count ?? 1), 0), rotated = b.rotations.length;
  // H1: the base's time as a parsed UTC time, never the text a line holds.
  const sinceMs = Date.parse(b.since.at ?? "");
  const sinceAt = Number.isFinite(sinceMs) ? new Date(sinceMs).toISOString() : "an unknown time";
  parts.push("Since " + (b.since.kind === "acknowledged" ? "this agent's last session (position " + Math.trunc(Number(b.since.position ?? 0)) + ", " + sinceAt + ")" : "now (no earlier session)") + ": " + decided + " decisions and " + rotated + " key rotations, through position " + b.through.position + ".");
  // G4 (Low 2): this agent's refusals since the base, the signed ones in the history and the recorded ones in the store.
  const mineRefused = b.refusals.filter((r) => r.source === "store" || (r.kind === "request-refused" && r.signer === agentId));
  const refusedCount = mineRefused.reduce((s, r) => s + (r.source === "history" ? r.count ?? 1 : 1), 0);
  if (refusedCount > 0) parts.push("Requests of agent " + agentId + " refused since then: " + refusedCount + " (" + [...new Set(mineRefused.map((r) => code(r.code)))].join(", ") + ").");
  if (b.decisions.some((d) => d.eventType === "CONTROL_EPOCH_ADVANCED")) parts.push("Sessions were fenced since the last session.");
  // MR-244 N3: a count that may be short says so.
  if (b.bounds.some((x) => x.startsWith("store:files:"))) parts.splice(1, 0, "Not every record file on this computer was read (more than 256), so these counts may be short.");
  let text = parts.join(" ");
  if (text.length > AGENT_PARAGRAPH_LIMIT) text = text.slice(0, AGENT_PARAGRAPH_LIMIT - 3) + "...";
  return text;
}
/** K2: only open and partly resolved entries are remembered. A group lists ascending inclusive runs.
 * No colon in this form: an older reader treats every entry as unseen. */
export function knownIssuesCompact(ki: KnownIssues | undefined): string {
  const groups: string[] = [];
  for (const status of ["open", "partly-resolved"] as const) {
    const ids = (ki?.entries ?? []).filter(e => e.status === status).map(e => e.id).sort((a, b) => a - b);
    const runs: string[] = [];
    for (let i = 0; i < ids.length; i++) {
      const first = ids[i]!;
      while (i + 1 < ids.length && ids[i + 1] === ids[i]! + 1) i++;
      runs.push(first === ids[i] ? String(first) : first + "-" + ids[i]);
    }
    if (runs.length !== 0) groups.push(status[0] + "=" + runs.join(","));
  }
  return groups.join("|");
}

type IssueStatus = KnownIssue["status"];
const ISSUE_STATUS = { o: "open", b: "by-design", p: "partly-resolved", r: "resolved" } as const;
/** K2: accept the old id:s list too. On any malformed entry trust none of the line's list.
 * Bound the text and the total expansion independently. Check a range before visiting any of its IDs. */
export function knownIssueStatuses(entries: unknown): ReadonlyMap<number, IssueStatus> {
  const seen = new Map<number, IssueStatus>();
  if (typeof entries !== "string" || entries.length === 0 || entries.length > LINE_LIMIT) return seen;
  if (!entries.includes("=")) {
    for (const item of entries.split(",")) {
      const pair = /^([1-9][0-9]{0,15}):([obpr])$/.exec(item);
      if (!pair) return new Map();
      const id = Number(pair[1]);
      if (!Number.isSafeInteger(id) || seen.has(id)) return new Map();
      seen.set(id, ISSUE_STATUS[pair[2] as keyof typeof ISSUE_STATUS]);
    }
    return seen;
  }
  const groups = new Set<string>();
  for (const group of entries.split("|")) {
    const tag = group[0];
    if ((tag !== "o" && tag !== "p") || group[1] !== "=" || groups.has(tag)) return new Map();
    groups.add(tag);
    let previous = 0;
    for (const run of group.slice(2).split(",")) {
      const pair = /^([1-9][0-9]{0,15})(?:-([1-9][0-9]{0,15}))?$/.exec(run);
      if (!pair) return new Map();
      const first = Number(pair[1]), last = Number(pair[2] ?? pair[1]);
      if (!Number.isSafeInteger(first) || !Number.isSafeInteger(last) || first <= previous ||
          (pair[2] !== undefined && last <= first) || last - first >= LINE_LIMIT - seen.size) return new Map();
      for (let id = first; id <= last; id++) {
        if (seen.has(id)) return new Map();
        seen.set(id, ISSUE_STATUS[tag]);
      }
      previous = last;
    }
  }
  return seen;
}
/** N4: the known-issues list shipped with the installed release, or undefined. */
export function readKnownIssues(path: string): KnownIssues | undefined {
  const value = readJsonFile(path) as Partial<KnownIssues> | undefined;
  if (value === undefined || value === null || value.version !== KNOWN_ISSUES_VERSION || !Array.isArray(value.entries)) return undefined;
  return value as KnownIssues;
}

/** P8, G3: the shipped refusal rows (a large data module), loaded only when a briefing explains a code or the agent's
 * paragraph checks one; never on a command's ordinary path. */
export const loadRefusalRows = async (): Promise<typeof import("./refusal-rows-data.ts")> => await import("./refusal-rows-data.ts");
