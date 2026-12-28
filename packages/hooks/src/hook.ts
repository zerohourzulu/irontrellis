/**
 * The protocol-independent behaviour of the hook.
 *
 *   session-start  ensure the agent (and role) exist, admit a runtime session
 *                  for the host's session id (serialized: see admitSession),
 *                  answer with the open duties and what the session may and
 *                  may not do
 *   tool           protective rules first (protect.ts: IronTrellis state and
 *                  control commands → deny, cannot be configured away); then
 *                  the session admitted at SessionStart must still be current
 *                  (else deny SESSION_NOT_FOUND / SESSION_FENCED /
 *                  SESSION_EXPIRED); then map the tool to (action, resource)
 *                  and authorize it at now(): ALLOW → defer (no decision; the
 *                  host's own permission check runs) or allow when
 *                  decisions.onAllow is "allow", DENY → deny with the failing
 *                  code and authority, INDETERMINATE → deny (ask only for
 *                  the codes about the request itself, see
 *                  REFERRED_INDETERMINATE), unmapped → ask
 *   session-end    write `<history>.handovers/<sha256(session)>.json` from
 *                  handover(agent) and print a summary; the final
 *                  end also releases the session key
 *
 * Decisions read the history; nothing here executes anything. A tool decision writes only a refusal (a deny by the
 * grants, an INDETERMINATE the hook refuses, or a call without a current session); an allowed call is not recorded.
 */
import { existsSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { basename, isAbsolute, join } from "node:path";
import {
  EngineError, IronTrellisError, LEGACY_FORMAT, MAX_CLOCK_SKEW_MS, TRELLIS_FORMAT, clockAheadOfReader, effectiveThreshold, generateKeyPair, jsonStringifyWithBigints, readGenesisLine,
  hashCanonical, historyHashAlgorithm, openHistoryStore,
  type CanonicalEvent, type HandoverReport, type LocalOwner,
} from "@ramex-labs/irontrellis";
import { openHistoryBoundLocalOwner } from "@ramex-labs/irontrellis/adapter";
import { HookConfigError, loadConfig, loadConfigFile, type HookConfig } from "./config.ts";
import { accountPlatform, identifier, reservedHookId, sessionReleaseArgument } from "./argv.ts";
import { leaveKeyChange, ownerUncountedLimits, UNCOUNTED_FIX, withHookAccountSettings } from "@ramex-labs/irontrellis/internal-operator";
import { AccountDiskChanged, AccountNeedsInstall } from "./guard-account.ts";
import { accountLocation } from "./guard-account-reader.ts";
import { ACCOUNT_DISK_CHANGED, ACCOUNT_REFUSAL, ACCOUNT_REINSTALL } from "./guard-entry.ts";
import { ownerAgentByVariable, prepareAccountEvent } from "./guard-account-policy.ts";
import { AccountInputError } from "./hook-error.ts";
import { EVENT_WAIT_SENTENCES, HookError, hookFailure, hookFailureText, withEndedSession, startBusyLine, withFields, type StartBusyObservation } from "./failure-text.ts";
import { mapTool, rendersToolInput, staticCapabilities } from "./policy.ts";
import { recordToolRefusal } from "./refusals.ts";
import { observeWriterLock, canonicalProject, handoversDir, readPrivateJson, readPrivateJsonStrict, readRegularFile, removePrivateFile, routeSessionFile, sessionFileName, sessionsDir, sha256Hex, withLockFile, writePrivateFile } from "./paths.ts";
import { hookRoute, pluginEnabled, readRouteSessionStrict, writeRouteSession, type RouteSessionRead } from "./route.ts";
import { protection, type Protection } from "./protect.ts";
import { agentBriefing, classed, eventKindOf, failureClass, persistDenial, persistFailure, persistToolDecision, type LineContext } from "./operator-lines.ts";
import type { HookEvent, Protocol, Reply, ToolDecision, Verdict } from "./protocols/types.ts";
import { handOver } from "./handover.ts";
import { HOOK_TIMEOUTS, sessionWaitFor, sessionWaitOf } from "../bin/guard-events.mjs";
import { sessionOpening, sessionEnding, frontOrigin, latchExpiry, lookPredecessors, observeOnce, waitNoted, workersDir, hookTiming } from "./front.ts";
import { hostSessionKey } from "./protocols/types.ts";

/** `via`: "plugin" when the IronTrellis plugin's entry point runs this guard (cli.ts `plugin`), else a settings hook. */
/**
 * STEP-1-DESIGN-05-r3 section 3.2 (B2, Q1): the route of a session event as the launcher worked it out, handed down as a value;
 * "off" when the launcher found no wait for the command line; "direct" for a caller of the hook in its own process, on purpose.
 */
export type RouteValue = Readonly<{ kind: "launcher"; text: string; name: string; elapsed?: () => number }> | Readonly<{ kind: "off" }> | Readonly<{ kind: "direct" }>;
export type HookIo = Readonly<{ env: Readonly<Record<string, string | undefined>>; cwd: string; now: () => number; via?: "plugin" | "hook";
  /** B2: the launcher's route value; see RouteValue. A missing value in a launcher's session event is a fault (Q1). */
  route?: RouteValue;
  /** EXPERIMENTAL (the resident guard, daemon.ts): the owner handle for an event; default openOwner(config, now, "enforce", onWarning). */
  ownerFor?: (config: HookConfig, now: () => number, onWarning: (warning: string) => void) => LocalOwner;
  /** EXPERIMENTAL (the resident guard): the environment the protective rules read, the client's; default process.env. */
  protectEnv?: Readonly<Record<string, string | undefined>> }>;
export const HANDOVER_VERSION = "irontrellis-hook-handover/1";
export const SESSION_KEY_VERSION = "irontrellis-session-key/1";

// ---------------------------------------------------------------- history access

/**
 * The owner handle the hook decides and records with. `purpose: "enforce"` (every hook event, `check`, the init
 * verification) applies A-41: a fenced history is refused (`FORMAT_READ_ONLY {reason: MIGRATED}`), a legacy or format-1
 * history needs `enforceFromReadOnlyHistory` in the config (a warning on stderr on every open); `"admin"` (session list
 * and release) only reads and releases keys.
 */
export function openOwner(config: HookConfig, now: () => number, purpose: "enforce" | "admin" = "enforce", onWarning: (warning: string) => void = (w) => { process.stderr.write(`${w}\n`); }): LocalOwner {
  return ownerOpen(config, now, purpose, onWarning, false);
}
/** STEP-1-DESIGN-05-r4 L17 (Astra 212016Z): the open of one guard event, private; only a deliberate true opts in (promptTailFor). */
function eventOwner(config: HookConfig, now: () => number, onWarning: (warning: string) => void, promptTail: boolean): LocalOwner {
  return ownerOpen(config, now, "enforce", onWarning, promptTail === true);
}
/**
 * Hooks pins the position-zero history hash. Core's store option checks the
 * physical record hash instead. These agree for format 2. For an older
 * history, translate the pin from a validated, read-only replay and pass
 * the corresponding record pin to the ordinary open as well.
 */
function storeHistoryId(config: HookConfig, promptTail: boolean): `0x${string}` | undefined {
  const expected = config.historyId as `0x${string}` | undefined;
  if (expected === undefined) return undefined;

  // Line zero only selects the extra inspection. It never supplies the ID,
  // the domain, or the event used to compute the store pin.
  let hint;
  try { hint = readGenesisLine(config.history)?.format; }
  catch { return expected; } // Let the ordinary pinned open report its own error.
  if (hint !== LEGACY_FORMAT && hint !== TRELLIS_FORMAT) return expected;

  const inspection = openHistoryStore(config.history, {
    inspect: true, readOnlyFormats: true,
    ...(promptTail === true ? { promptBusyOnLiveIncompleteTail: true } : {}),
  });
  try {
    const state = inspection.state();
    if (state.format !== LEGACY_FORMAT && state.format !== TRELLIS_FORMAT) return expected;
    const observed = state.eventHistoryHashes[0];
    const event = state.events[0];
    if (observed !== expected || event === undefined) {
      throw new EngineError("HISTORY_IDENTITY_MISMATCH", "The history does not match the approved history ID.", { expected, observed });
    }
    // Match Core's checked older record encoding (store.ts, parseLine).
    const version = state.format === LEGACY_FORMAT ? "continuity-portable-file-store/0.2" : "irontrellis-portable-file-store/1";
    return hashCanonical({ version, previousHash: null, event }, historyHashAlgorithm(state.format));
  } finally {
    inspection.close();
  }
}
function ownerOpen(config: HookConfig, now: () => number, purpose: "enforce" | "admin", onWarning: (warning: string) => void, promptTail: boolean): LocalOwner {
  // Core owns the one ordinary resume store and derives an omitted domain only
  // from its validated data. Format policy and warning still precede key-file
  // settlement, but neither can turn a line-0 hint into an authoritative error.
  const historyId = storeHistoryId(config, promptTail);
  const owner = openHistoryBoundLocalOwner({ historyFile: config.history, owner: config.owner, controller: config.controller, now,
    ...(config.domain === undefined ? {} : { domain: config.domain }),
    ...(historyId === undefined ? {} : { historyId }),
    purpose, enforceFromReadOnlyHistory: config.enforceFromReadOnlyHistory, onWarning,
    // STEP-1-DESIGN-05-r4 L17 (MR-529): Core gives its busy outcome at once on an unfinished last record with a live writer.
    ...(promptTail === true ? { promptBusyOnLiveIncompleteTail: true } : {}),
  });
  // An interrupted owner key change is a person's to settle (irontrellis witness sync), never a tool call's: until then the hook's own writes are refused.
  leaveKeyChange(owner);
  return owner;
}
/**
 * STEP-1-DESIGN-05-r4 L17 (MR-529; Astra 20261213T201229Z and her design review): the one event whose open does not wait in
 * Core for an unfinished last record: the FINAL end of a Codex session (the exact event SessionEnd, parsed final), on a
 * launcher route (the launcher sets it only for a covered combination), where the hook opens the history itself (no owner
 * supplied). Decided from these together, not from the table of waits; a Codex stop (final false), the direct path, an off
 * or missing route and a supplied owner do not opt in.
 */
export function promptTailFor(host: string, eventName: string, event: Readonly<{ kind: string; final?: boolean }>, io: Pick<HookIo, "route" | "ownerFor">): boolean {
  return host === "codex" && eventName === "SessionEnd" && event.kind === "session-end" && event.final === true && io.route?.kind === "launcher" && io.ownerFor === undefined;
}

/**
 * A-185.3 (fail closed): a write the hook needs on an opted-in legacy or format-1 history is refused with this explicit,
 * actionable error instead of the store's FORMAT_READ_ONLY; nothing it governs happens without its record.
 */
export function readOnlyRefusal(config: HookConfig, error: unknown): unknown {
  if (!(error instanceof IronTrellisError) || error.code !== "FORMAT_READ_ONLY") return error;
  const reason = (error.detail as { reason?: unknown } | undefined)?.reason;
  if (reason !== "LEGACY" && reason !== "FORMAT_1") return error;
  const kind = reason === "LEGACY" ? "legacy" : "format-1";
  return new IronTrellisError("FORMAT_READ_ONLY", false, `the history ${config.history} is ${kind} and read-only (SPEC §16.1): enforcement from it is read-only, so this session is not admitted and nothing is recorded; run \`irontrellis migrate\` to write`, { reason, scope: "SESSION" });
}

/**
 * A-206.3: the history is a legacy or format-1 file the config opted into (`enforceFromReadOnlyHistory`; otherwise the open
 * was refused): "legacy" or "format-1", else undefined. Read from line 0 alone.
 */
export function readOnlyHistoryKind(config: HookConfig): "legacy" | "format-1" | undefined {
  const format = readGenesisLine(config.history)?.format;
  return format === LEGACY_FORMAT ? "legacy" : format === TRELLIS_FORMAT ? "format-1" : undefined;
}

const agentExists = (owner: LocalOwner, agentId: string): boolean => {
  try { owner.handover(agentId); return true; } catch (error) { if (error instanceof IronTrellisError && error.code === "INVALID_INPUT") return false; throw error; }
};

/** The agent's current control epoch from its creation and every recorded advance. */
const currentEpoch = (events: readonly CanonicalEvent[], agentId: string): number => {
  let epoch = 1;
  for (const event of events) {
    if (event.type === "AGENT_CREATED" && event.data.agentId === agentId) epoch = Number(event.data.initialControlEpoch);
    if (event.type === "CONTROL_EPOCH_ADVANCED" && event.data.agentId === agentId) epoch = Number(event.data.toEpoch);
  }
  return epoch;
};

/** Only the generated record ID can use a digest. Its subject is always the exact agent or role. */
export function generatedHookId(kind: "grant" | "tenure", subject: string, suffix: number): string {
  if (!identifier(subject) || reservedHookId(subject)) throw new HookError("invalid or reserved hook identity");
  const ordinary = `${kind}:${subject}:${suffix}`;
  return identifier(ordinary) ? ordinary : `${kind}-sha256:${sha256Hex(subject)}:${suffix}`;
}

/**
 * Create the agent, the role and the appointment that are missing; every step is idempotent. `atSessionStart`: when the
 * agent's last tenure of the role ended by the owner's unappointment, nothing is appointed and the start is refused
 * (HOOK_AGENT_UNAPPOINTED): only the owner undoes it (irontrellis appoint, or init, which says that it appoints).
 */
export async function ensureAgent(owner: LocalOwner, config: HookConfig, atSessionStart = false): Promise<readonly string[]> {
  if (reservedHookId(config.agentId) || (config.roleId !== undefined && reservedHookId(config.roleId))) {
    throw new HookError("reserved identifier prefix in a hook identity");
  }
  const steps: string[] = [];
  const events = owner.exportHistory();
  let latest = 0;
  let holder: unknown, unappointed = false; // the role's holder now, and whether the owner ended this agent's last tenure
  for (const e of events) {
    if (e.data.roleId === config.roleId && (e.type === "AGENT_APPOINTED" || e.type === "ROLE_TRANSFERRED")) {
      holder = e.type === "AGENT_APPOINTED" ? e.data.agentId : e.data.toAgentId;
      if (holder === config.agentId) unappointed = false;
    } else if (e.data.roleId === config.roleId && e.type === "AGENT_UNAPPOINTED") {
      holder = undefined;
      if (e.data.agentId === config.agentId) unappointed = true;
    }
    if (e.type === "AGENT_APPOINTED" && e.data.roleId === config.roleId) latest = Math.max(latest, Number(e.data.tenureNumber));
    if (e.type === "ROLE_TRANSFERRED" && e.data.roleId === config.roleId) latest = Math.max(latest, Number(e.data.toTenureNumber));
  }
  // The history refuses an appointment to a held role. Say so before the agent is recorded, so that nothing is.
  if (holder !== undefined && holder !== config.agentId) {
    const { agentId, roleId } = config;
    const next = atSessionStart ? "ask the owner" : "irontrellis-hook init takes another role with --role role:<name>"; // the agent can read a refused start
    throw new HookError(`the role ${roleId} is held by ${String(holder)}, so ${agentId} is not appointed to it; ${next}`);
  }
  if (!agentExists(owner, config.agentId)) { await owner.createAgent({ id: config.agentId }); steps.push(`agent ${config.agentId} created`); }
  if (config.roleId === undefined) return steps;
  if (!events.some((e) => e.type === "ROLE_CREATED" && e.data.roleId === config.roleId)) { await owner.createRole({ id: config.roleId, exclusive: true }); steps.push(`role ${config.roleId} created`); }
  const report = owner.handover(config.agentId);
  if (report.tenures.some((t) => t.roleId === config.roleId)) return steps;
  if (atSessionStart && unappointed) {
    // The agent can read this text, so it names no command; irontrellis unappoint and the incidents page give the owner's.
    const { agentId, roleId } = config;
    throw new HookError(`the owner ended this agent's appointment (${agentId}, ${roleId}); ask the owner`, "HOOK_AGENT_UNAPPOINTED");
  }
  const number = latest + 1;
  const tenure = generatedHookId("tenure", config.roleId, number);
  const appointment = { agent: config.agentId, role: config.roleId, number };
  if (reservedHookId(tenure)) await owner.appoint({ ...appointment, hookTenure: true });
  else await owner.appoint({ ...appointment, tenure });
  steps.push(`${config.agentId} appointed to ${config.roleId} (tenure ${number})`);
  return steps;
}

// ---------------------------------------------------------------- session keys

export const sessionKeyFile = (config: HookConfig, hostSessionId: string): string => join(sessionsDir(config.history), sessionFileName(hostSessionId));
export const handoverFile = (config: HookConfig, hostSessionId: string): string => join(handoversDir(config.history), sessionFileName(hostSessionId));

/**
 * STEP-1-DESIGN-05-r3 L16: the signing capability a worker keeps, in its own memory, from the decision's own read of the session
 * key file (no second read before "written"). It is bound to the agent, the host session and the admitted session, and signs only
 * this decision's one refusal, and only where the recorder's read finds that very session released. Never in a slot, a frame, a
 * log, the spool or a diagnostic; dropped after its one use and at every exit.
 */
export type SigningCapture = Readonly<{ agentId: string; sessionId: string; hostSessionId: string; scheme: unknown; keyId: unknown; privateKey: string }>;
/**
 * What a final end knows of its session's release (STEP-1-DESIGN-05-r3 L15), in one of four forms. Released by this event, and
 * already released, need nothing more; not released by this event, and not known, give the command for this one session.
 */
export function releaseNote(form: "released" | "already" | "not-released" | "not-known", hostSessionId: string, expiresAt?: number): string {
  const command = `irontrellis-hook session release ${sessionReleaseArgument(hostSessionId)}`;
  // Where the event has read it from the history: when the session ends by itself (the two forms with advice only).
  // A period is legal in a host ID. Keep all prose off the command line.
  const own = expiresAt === undefined || !Number.isFinite(expiresAt) ? "" : `\nOtherwise it ends by itself at ${new Date(expiresAt).toISOString()}.`;
  const advice = `Confirm the host session has ended and the key is still held. Use the same configuration for this command.\n${command}${own}`;
  switch (form) {
    case "released": return "Session key released.";
    case "already": return "This session was already released; nothing is left to do.";
    case "not-released": return `This session was not released by this event. Another copy of the hook may have released it or may yet do so. ${advice}`;
    case "not-known": return `Whether this session was released is not known. ${advice}`;
  }
}
/** When the session of this host session ends by itself, as the history records it (best effort: undefined when it cannot be read). */
function sessionExpiryOf(owner: LocalOwner, config: HookConfig, hostSessionId: string): number | undefined {
  try {
    const key = readSessionKey(sessionKeyFile(config, hostSessionId));
    if (key === undefined || key.agentId !== config.agentId) return undefined;
    const session = owner.runtimeSession(key.sessionId);
    return session === null || session.agentId !== config.agentId ? undefined : session.expiresAt;
  } catch { return undefined; }
}
/** A session key file; `released` once the session ended (the private key is then gone, the record of which session it was stays). */
export type SessionKeyRecord = Readonly<{ agentId: string; sessionId: string; hostSessionId: string | undefined; path: string; released: boolean }>;
const readSessionKey = (path: string): SessionKeyRecord | undefined => sessionKeyOf(readPrivateJson(path), path);
/**
 * MR-479: a session key file read strictly, before SessionStart fences a live session or writes the file: only a missing
 * file is "no key"; one that cannot be loaded (cannot be examined, opened or read, a link, not a regular file, too large,
 * not JSON, not a session key record) refuses, named, before anything is fenced, admitted or replaced.
 */
const sessionKeyOrRefuse = (path: string): SessionKeyRecord | undefined => {
  const read = readPrivateJsonStrict(path);
  if (read.kind === "missing") return undefined;
  const record = read.kind === "loaded" ? sessionKeyOf(read.value, path) : undefined;
  if (record !== undefined) return record;
  throw new HookError(`the session key file ${path} cannot be loaded (${read.kind === "refused" ? read.why : "it is not a session key record"}); nothing was fenced, admitted or replaced: check it, or move it aside, then start the session again`);
};
/** MR-479: every session key file of the sessions directory, read strictly (sessionKeyOrRefuse), for the admission's decision. */
const sessionKeysOrRefuse = (config: HookConfig): readonly SessionKeyRecord[] => {
  const dir = sessionsDir(config.history);
  let names: string[];
  try { names = readdirSync(dir); } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    if (code === "ENOENT") return [];
    throw new HookError(`the sessions folder ${dir} cannot be read (${String(code ?? "unknown")}); nothing was fenced, admitted or replaced: check it, then start the session again`);
  }
  const out: SessionKeyRecord[] = [];
  for (const name of names) {
    if (!/^[0-9a-f]{64}\.json$/.test(name)) continue;
    const record = sessionKeyOrRefuse(join(dir, name));
    if (record !== undefined && record.agentId === config.agentId) out.push(record);
  }
  return out;
};
/** The fields of a session key record, or undefined when `raw` is not one. */
function sessionKeyOf(raw: unknown, path: string): SessionKeyRecord | undefined {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const r = raw as Record<string, unknown>;
  if (r.version !== SESSION_KEY_VERSION || typeof r.agentId !== "string" || typeof r.sessionId !== "string") return undefined;
  return { agentId: r.agentId, sessionId: r.sessionId, hostSessionId: typeof r.hostSessionId === "string" ? r.hostSessionId : undefined, path, released: typeof r.privateKey !== "string" };
}

/**
 * Whether SessionStart admitted this host session for the config's agent and it has not ended (its key file holds a key).
 * The statusline's check (founder's live check 02): a session started before the project was set up is not admitted,
 * so the guard refuses its tool calls until a new session starts. The history itself is not opened.
 */
export function sessionAdmitted(config: HookConfig, hostSessionId: string): boolean {
  const key = readSessionKey(sessionKeyFile(config, hostSessionId));
  return key !== undefined && !key.released && key.agentId === config.agentId;
}

/**
 * Release a session: its key file is rewritten without the private key
 * (a tombstone naming the session), so the next SessionStart may fence it and
 * its own later tool calls are refused. Returns false when there was nothing to release.
 */
export function releaseSessionKey(record: SessionKeyRecord, now: number): boolean {
  if (record.released) return false;
  writePrivateFile(record.path, `${JSON.stringify({ version: SESSION_KEY_VERSION, agentId: record.agentId, sessionId: record.sessionId, hostSessionId: record.hostSessionId ?? null, releasedAt: now }, null, 2)}\n`);
  return true;
}

/** A session key file, or the sessions folder, that a command could not check or rewrite: a key may still be held there. */
export type SessionKeyProblem = Readonly<{ path: string; why: string }>;
/** Every session key file of this agent in the sessions directory. What could not be checked is added to `problems`. */
export function sessionKeys(config: HookConfig, problems: SessionKeyProblem[] = []): readonly SessionKeyRecord[] {
  const dir = sessionsDir(config.history);
  let names: string[];
  try { names = readdirSync(dir); } catch (error) {
    const code = String((error as { code?: unknown } | null)?.code ?? "unknown");
    if (code !== "ENOENT") problems.push({ path: dir, why: `it cannot be read (${code})` });
    return [];
  }
  const out: SessionKeyRecord[] = [];
  for (const name of names) {
    if (!/^[0-9a-f]{64}\.json$/.test(name)) continue;
    const path = join(dir, name), read = readPrivateJsonStrict(path);
    if (read.kind === "missing") continue;
    const record = read.kind === "loaded" ? sessionKeyOf(read.value, path) : undefined;
    if (record === undefined) problems.push({ path, why: read.kind === "refused" ? read.why : "it is not a session key record" });
    else if (record.agentId === config.agentId) out.push(record);
  }
  return out;
}

export type Admission = Readonly<{
  historySessionId: string | undefined; admitted: boolean; fenced: string | undefined; epoch: number; keyFile: string | undefined;
  /** Set when the session was not admitted because another session of the agent is live and still holds its key. */
  refused: Readonly<{ liveSession: string; expiresAt: number | undefined }> | undefined;
}>;

/**
 * Admit `session:<hostSessionId>` for the agent.
 *
 * - This host session's own admission is still current (resume, compact) and
 *   its key file is present: reused, nothing written.
 * - Another session of the agent is current and still holds its key:
 *   NOT admitted. The history allows one live session per agent per
 *   control epoch, and a new session must not
 *   silently fence a running one, so parallel sessions of the same agent are
 *   serialized: this session's tool calls are refused until the other one
 *   ends (its SessionEnd releases its key) or expires, or the operator
 *   releases its key after confirming that the host session ended.
 * - Another session is current but its key was released (its host session
 *   ended, or the operator released it) or is gone: the epoch is advanced,
 *   which fences it, and this one is admitted.
 * - No current session: admitted in the current epoch.
 */
export async function admitSession(owner: LocalOwner, config: HookConfig, hostSessionId: string, now: number, left?: () => number): Promise<Admission> {
  // Two copies of the guard starting the same host session (the plugin and the settings hook, or the hook installed twice)
  // serialize here: the second one then finds this session admitted with its key and admits nothing.
  // STEP-1-DESIGN-05-r3 section 3.1: the lock's wait gets what is left to the event's deadline less its reserve (`left`), never
  // more than its 20 s, asked live at every retry and before the protected work begins.
  const ended: { session?: string } = {};
  return withLockFile(`${sessionKeyFile(config, hostSessionId)}.admit.lock`, () => admitSessionLocked(owner, config, hostSessionId, now, ended).catch((error: unknown) => {
    throw ended.session === undefined ? error : withEndedSession(error, ended.session);
  }), { waitMs: 20_000, ...(left === undefined ? {} : { left }) });
}
/** The hook admits with its one owner key: refuse, before anything is written, a policy that needs more for RUNTIME_SESSION_ADMITTED. */
function assertSingleSignerAdmission(owner: LocalOwner): void {
  const policy = owner.ownerKeyStatus().ownerPolicy;
  const required = policy === null ? 1 : effectiveThreshold(policy, "RUNTIME_SESSION_ADMITTED");
  if (required < 2) return;
  throw new IronTrellisError("CONTROL_AUTHORIZATION_INVALID", false,
    `RUNTIME_SESSION_ADMITTED needs ${required} owner signature(s) under the owner approval policy in force, and the hook signs with one owner key, so it admits no session and fences none; use a policy under which a single owner key can admit sessions`,
    { required, present: 1 });
}
async function admitSessionLocked(owner: LocalOwner, config: HookConfig, hostSessionId: string, now: number, ended: { session?: string }): Promise<Admission> {
  const wanted = `session:${hostSessionId}`;
  const keyFile = sessionKeyFile(config, hostSessionId);
  // MR-479: this host session's key file, read strictly before anything is fenced, admitted or written over.
  const existing = sessionKeyOrRefuse(keyFile);
  const report = owner.handover(config.agentId, { at: now });
  const live = report.sessions.find((s) => s.current);
  let epoch = currentEpoch(owner.exportHistory(), config.agentId);
  let fenced: string | undefined;
  if (live !== undefined) {
    const mine = existing;
    if (mine !== undefined && !mine.released && mine.agentId === config.agentId && mine.sessionId === live.sessionId) {
      return { historySessionId: live.sessionId, admitted: false, fenced: undefined, epoch: live.controlEpoch, keyFile, refused: undefined };
    }
    const holder = sessionKeysOrRefuse(config).find((k) => k.sessionId === live.sessionId && !k.released);
    if (holder !== undefined) {
      return { historySessionId: undefined, admitted: false, fenced: undefined, epoch, keyFile: undefined, refused: { liveSession: live.sessionId, expiresAt: live.expiresAt === undefined ? undefined : Number(live.expiresAt) } };
    }
    // KNOWN-ISSUES 84: a policy can let one owner signature fence (CONTROL_EPOCH_ADVANCED) but need more to admit; check
    // the admission first, so a refused admission never leaves the agent fenced with no session.
    assertSingleSignerAdmission(owner);
    await owner.advanceEpoch({ agent: config.agentId, from: epoch, to: epoch + 1 });
    epoch += 1;
    fenced = ended.session = live.sessionId;
  }
  const taken = new Set(owner.handover(config.agentId, { at: now }).sessions.map((s) => s.sessionId));
  let historySessionId = wanted;
  for (let n = 2; taken.has(historySessionId); n += 1) historySessionId = `${wanted}:${n}`;
  const keyId = historySessionId.replace(/^session:/, "key:");
  const scheme = owner.format === LEGACY_FORMAT ? "eip191-personal-sign-keccak256" : "ed25519";
  const pair = generateKeyPair(scheme, keyId);
  writePrivateFile(keyFile, `${JSON.stringify({ version: SESSION_KEY_VERSION, agentId: config.agentId, sessionId: historySessionId, hostSessionId, keyId: pair.keyId, scheme: pair.scheme, credential: pair.credential, privateKey: pair.privateKey, admittedAt: now }, null, 2)}\n`);
  const credential = scheme === "ed25519" ? { credential: pair.credential } : { address: pair.credential };
  try {
    await owner.admitRuntime({ session: historySessionId, agent: config.agentId, epoch, key: keyId, expiresAt: now + config.sessionTtlMs, ...credential });
  } catch (error) {
    removePrivateFile(keyFile);
    throw error;
  }
  return { historySessionId, admitted: true, fenced, epoch, keyFile, refused: undefined };
}

export type SessionStatus =
  | Readonly<{ ok: true; sessionId: string }>
  | Readonly<{ ok: false; code: "SESSION_NOT_FOUND" | "SESSION_FENCED" | "SESSION_EXPIRED"; reason: string }>;

/**
 * Is the session admitted for this host session id at SessionStart still
 * current in the history (recorded, not expired, in the agent's current
 * control epoch, agent not terminated)? Read from the replayed state
 * (`LocalOwner.runtimeSession`): the same rule as HandoverReport.sessions[].current,
 * without the cost of a full handover query, or of exporting the history, on
 * every tool call.
 */
export function sessionStatus(owner: LocalOwner, config: HookConfig, hostSessionId: string, now: number, capture?: { value?: SigningCapture }, displayHost: Protocol["id"] | undefined = undefined): SessionStatus {
  // One read of the key file: the check, and the capability of rule L16 kept from that same read when the session is current.
  const path = sessionKeyFile(config, hostSessionId), raw = readPrivateJson(path);
  const key = sessionKeyOf(raw, path);
  if (key === undefined || key.agentId !== config.agentId) {
    if (displayHost === "codex") {
      return {
        ok: false, code: "SESSION_NOT_FOUND",
        reason: `no runtime session of ${config.agentId} is admitted for host session ${hostSessionId}. ` +
          "Close this session. An earlier Codex session may still be ending. " +
          "If you just closed Codex 0.179.0, wait about a minute before reopening it. " +
          "If the problem persists, ask the operator to match the key to the earlier session using the same configuration.\n" +
          "irontrellis-hook session list\n" +
          "Only after confirming the earlier session has ended, replace <target> with the field after `live` on that row. Skip `?`.\n" +
          "irontrellis-hook session release <target>\nThen open a new session",
      };
    }
    return { ok: false, code: "SESSION_NOT_FOUND", reason: `no runtime session of ${config.agentId} is admitted for host session ${hostSessionId} (SessionStart did not admit it, or it ended or was released); start a new session` };
  }
  // From the replayed state (session ids are unique in a history; the agent's epoch is its creation epoch advanced by
  // every CONTROL_EPOCH_ADVANCED): exporting the history to scan it cost O(events) per tool call.
  const session = owner.runtimeSession(key.sessionId);
  if (session === null || session.agentId !== config.agentId) return { ok: false, code: "SESSION_NOT_FOUND", reason: `the session recorded for host session ${hostSessionId} (${key.sessionId}) is not in ${config.history}; start a new session` };
  const epoch = session.controlEpoch, expiresAt = session.expiresAt;
  const expired = expiresAt !== undefined && now >= expiresAt;
  const fenced = epoch !== session.agentControlEpoch;
  if (session.agentTerminated) return { ok: false, code: "SESSION_FENCED", reason: `${key.sessionId}: agent ${config.agentId} is terminated` };
  if (!expired && !fenced && key.released) return { ok: false, code: "SESSION_NOT_FOUND", reason: `${key.sessionId} (host session ${hostSessionId}) has ended or was released; start a new session` };
  if (!expired && !fenced) {
    const r = raw as Record<string, unknown>;
    if (capture !== undefined && typeof r.privateKey === "string") capture.value = Object.freeze({ agentId: key.agentId, sessionId: key.sessionId, hostSessionId, scheme: r.scheme, keyId: r.keyId, privateKey: r.privateKey });
    return { ok: true, sessionId: key.sessionId };
  }
  if (fenced) return { ok: false, code: "SESSION_FENCED", reason: `${key.sessionId} (epoch ${epoch}) was fenced by a newer session of ${config.agentId}` };
  return { ok: false, code: "SESSION_EXPIRED", reason: `${key.sessionId} expired at ${new Date(expiresAt!).toISOString()}. The hook refused this call. Ask the operator; the steps are in docs/reference/REFUSALS.md under SESSION_EXPIRED` };
}

// ---------------------------------------------------------------- wording

const list = (items: readonly string[], empty: string): string => (items.length === 0 ? empty : items.join("; "));
const dutyLine = (d: HandoverReport["openDuties"][number]): string => `${d.description} (${d.kind === "OBLIGATION" ? "obligation" : "duty"} ${d.id}, ${d.status.toLowerCase()})`;

/**
 * What the policy's static (action, resource) pairs come to when authorized at `now`: may / may not. For showing only: a grant
 * can be withdrawn or run out a moment later. Every tool call is decided again (`decideTool`).
 */
export function capabilities(owner: LocalOwner, config: HookConfig, now: number): { may: string[]; mayNot: string[]; indeterminate: string[] } {
  const may: string[] = [], mayNot: string[] = [], indeterminate: string[] = [];
  for (const { action, resource } of staticCapabilities(config.policy, config.project)) {
    const { evidence } = owner.authorize({ actor: config.agentId, action, resource }, { at: now });
    const text = `${action} on ${resource}`;
    if (evidence.decision === "ALLOW") may.push(text);
    else if (evidence.decision === "DENY") mayNot.push(`${text} (${evidence.code})`);
    else indeterminate.push(`${text} (${evidence.code})`);
  }
  return { may, mayNot, indeterminate };
}

/** The session-opening line: "Session … opens with N open duties: …; this session may …; it may not …". */
export function openingContext(owner: LocalOwner, config: HookConfig, admission: Admission, hostSessionId: string, now: number, displayHost: Protocol["id"] | undefined = undefined): string {
  if (admission.refused !== undefined) return refusalText(config, admission.refused, hostSessionId, displayHost);
  const report = owner.handover(config.agentId, { at: now });
  const caps = capabilities(owner, config, now);
  const duties = report.openDuties;
  const parts = [
    `IronTrellis: session ${hostSessionId} (agent ${config.agentId}, runtime ${admission.historySessionId}, epoch ${admission.epoch}${admission.fenced === undefined ? "" : `, fences ${admission.fenced}`}) opens with ${duties.length} open ${duties.length === 1 ? "duty" : "duties"}${duties.length === 0 ? "." : `: ${list(duties.map(dutyLine), "")}.`}`,
    `This session may ${list(caps.may, "do nothing side-effecting through the hook (no live grant)")}.`,
    caps.mayNot.length === 0 ? "" : `It may not ${list(caps.mayNot, "")}.`,
    caps.indeterminate.length === 0 ? "" : `Undecidable now: ${list(caps.indeterminate, "")}.`,
    `Only tool calls routed through irontrellis-hook are checked against the grants recorded in ${config.history}. Unmapped tools use "${config.policy.unmapped}". If an event cannot ask, "${config.askFallback}" replaces "ask". Authorized calls use "${config.decisions.onAllow}" and read-only calls use "${config.decisions.onReadOnly}". "defer" leaves the decision to the host.`,
  ];
  return parts.filter((p) => p !== "").join(" ");
}

export function refusalText(config: HookConfig, refused: NonNullable<Admission["refused"]>, hostSessionId: string, displayHost: Protocol["id"] | undefined = undefined): string {
  return `IronTrellis: session ${hostSessionId} was NOT admitted: agent ${config.agentId} already has a live session (${refused.liveSession}${refused.expiresAt === undefined ? "" : `, expires ${new Date(refused.expiresAt).toISOString()}`}) in the history. ` +
    (displayHost === "codex"
      ? "The session check will refuse tool calls (SESSION_NOT_FOUND). Close this session. " +
        "The earlier session may still be ending. If you just closed it on Codex 0.179.0, wait about a minute before reopening Codex. "
      : "Tool calls in this session will be refused (SESSION_NOT_FOUND). ") +
    "Ask the operator to match the history session ID above using the same configuration.\n" +
    "irontrellis-hook session list\n" +
    "Only after confirming that host session has ended, release any key it still holds. Replace <target> with the field after `live` on that row. Skip `?`.\n" +
    "irontrellis-hook session release <target>\nThen start a new session.";
}

export function endingSummary(report: HandoverReport, hostSessionId: string, file: string, reason: string | undefined, final: boolean): string {
  const duties = report.openDuties;
  return [
    `IronTrellis: session ${hostSessionId} ${final ? "ended" : "paused"}${reason === undefined || reason === "stop" ? "" : ` (${reason})`} with ${duties.length} open ${duties.length === 1 ? "duty" : "duties"}${duties.length === 0 ? "" : `: ${list(duties.map(dutyLine), "")}`}.`,
    `Live grants held: ${report.liveGrants.length === 0 ? "none" : report.liveGrants.map((g) => `${g.actions.join(",")} on ${g.resources.join(",")} (${g.authorityId})`).join("; ")}. None of them follows a successor.`,
    `Handover record: ${file}`,
  ].join("\n");
}

// ---------------------------------------------------------------- decisions

/**
 * A refusal in the brand's voice (BRAND-001 p. 2, "Voice in practice"): the state word, then the plain fact, then the
 * code and detail in parentheses, for example "IronTrellis · DENY: claude-code may not write files in app (NO_AUTHORITY;
 * write-file on repo:/home/u/app; head 8)".
 */
export const denyText = (fact: string, detail: string): string => `IronTrellis · DENY: ${fact} (${detail})`;
/** After the code and detail of a refusal by the grants: whom the agent asks. No command and no path: the agent reads this. */
const DENIAL_STEPS: Readonly<Record<string, string>> = Object.freeze({
  NO_AUTHORITY: " The hook refused this call. Ask the owner; the steps are in docs/reference/REFUSALS.md under NO_AUTHORITY.",
  // A hook sends no amount, so of the budget codes that count use only this one is reached.
  BUDGET_COUNT_EXCEEDED: " The hook refused this call because the budget has too few operations left. Ask the owner; the steps are in docs/reference/REFUSALS.md under BUDGET_COUNT_EXCEEDED.",
});
/** An action and resource in plain words (the default policy's actions; any other action as written). */
const PLAIN_ACTIONS: Readonly<Record<string, string>> = Object.freeze({ "write-file": "write files", "run-shell": "run shell commands", "call-mcp": "call MCP tools" });
export function plainAction(action: string, resource: string): string {
  const what = Object.hasOwn(PLAIN_ACTIONS, action) ? PLAIN_ACTIONS[action]! : action;
  const where = resource.startsWith("repo:") ? `in ${basename(resource.slice("repo:".length)) || resource.slice("repo:".length)}`
    : resource.startsWith("mcp:") ? `on the MCP server ${resource.slice("mcp:".length)}` : `on ${resource}`;
  return `${what} ${where}`;
}

/** The IronTrellis plugin's own skill, as Claude Code's Skill tool names it (plugins/irontrellis/skills/irontrellis-handover). */
export const OWN_SKILL = "irontrellis:irontrellis-handover";

/**
 * The INDETERMINATE codes a person can answer. They are about the request itself (the engine could not read it), so
 * the grants were never consulted and the call is referred to the user, as an unmapped tool is. Every other INDETERMINATE
 * is about the history: its evidence is too large to list (OUTPUT_LIMIT_EXCEEDED, which a revoked or ungranted call reaches
 * on a large history), it cannot be evaluated at this host's time (CAUSAL_TIME_INVALID), or its grants are not valid
 * authority (STATE_NOT_AUTHORITATIVE). A person at a prompt cannot answer those, so the call is refused and the refusal
 * recorded (the core re-derives and records the INDETERMINATE). A code added later is refused too.
 */
export const REFERRED_INDETERMINATE: ReadonlySet<string> = new Set(["INVALID_INPUT", "UNSUPPORTED_VERSION"]);
/** Why an INDETERMINATE the hook refuses gives no usable answer, in plain words (`may` is "<agent> may <action>"). */
function unsettled(code: string, may: string): string {
  switch (code) {
    case "OUTPUT_LIMIT_EXCEEDED": return `the history's evidence on whether ${may} is too large to list, as a revoked or ungranted call's can be on a large history, so the call is refused, not referred to you`;
    case "CAUSAL_TIME_INVALID": return `the history's newest event is dated after this host's clock, so whether ${may} cannot be decided now; the call is refused, not referred to you (check the clocks, or retry shortly)`;
    case "STATE_NOT_AUTHORITATIVE": return `the history's grants are not valid authority, so whether ${may} cannot be decided; the call is refused, not referred to you`;
    default: return `the history cannot decide whether ${may}, so the call is refused, not referred to you`;
  }
}

export type DecideOptions = Readonly<{
  /** The invoking host, used only for session recovery wording. */
  displayHost?: Protocol["id"];
  /** Check the host session against the history (default true; `check` turns it off). */ checkSession?: boolean;
  /** STEP-1-DESIGN-05-r3 L16: filled in with the signing capability from the session check's own read (a worker's tool call). */ capture?: { value?: SigningCapture };
  /** The route's project, protected beside the config's (protect.ts guardProjects): CLAUDE_PROJECT_DIR, else the project the session was admitted in. */ routeProject?: string;
  /** The clock, for deciding again (bounded) when another writer moved the head past `now` (CAUSAL_TIME_INVALID); see authorizeAtReading. */ clock?: () => number;
  /**
   * The protective rules' result for this call (null: none applies), when the caller already evaluated them for the same
   * call, route project and environment: answer() does, before the history is opened, so a protected call is refused
   * even when the history cannot be read. Given, decideTool does not evaluate them a second time.
   */
  protection?: Protection | null;
  /** EXPERIMENTAL (the resident guard): the environment the protective rules read (default process.env, the hook's own). */ env?: Readonly<Record<string, string | undefined>>;
}>;

const passed = (config: HookConfig, which: "onAllow" | "onReadOnly", reason: string): ToolDecision =>
  config.decisions[which] === "allow" ? { verdict: "allow", reason } : { verdict: "defer", reason: `${reason}; left to the host's own permission check` };

/** At most this many further decisions after a CAUSAL_TIME_INVALID answer (authorizeAtReading). */
export const MAX_REDECIDE = 3;

/**
 * Decides at `at`, a real clock reading (the hook passes one taken after the history is open). Another copy of the guard
 * may append (its refusal) after that reading and before the head is read; a time before the head is CAUSAL_TIME_INVALID
 * (INDETERMINATE, so "ask"). This mitigates that race, bounded: up to MAX_REDECIDE further decisions, each at a fresh
 * reading of `clock` that is later than the last one used and not before the head. Every time used is a real reading,
 * never the larger of two, so a clock that stepped back still shows a head ahead of it (A-22.4 sees the skew). It is not a
 * race-free guarantee: a head that keeps moving leaves the last INDETERMINATE answer, never an ALLOW. Returns the
 * decision and the reading it was made at.
 */
export function authorizeAtReading<D extends Readonly<{ evidence: Readonly<{ decision: string }>; head: Readonly<{ canonicalTime: number }> }>>(
  authorize: (at: number) => D, at: number, clock?: () => number,
): Readonly<{ d: D; at: number; redecided: number }> {
  let d = authorize(at), used = at, redecided = 0;
  const causal = (x: D): boolean => x.evidence.decision === "INDETERMINATE" && (x.evidence as Readonly<{ code?: unknown }>).code === "CAUSAL_TIME_INVALID";
  while (clock !== undefined && redecided < MAX_REDECIDE && causal(d)) {
    const fresh = clock();
    if (fresh <= used || fresh < d.head.canonicalTime) break;
    used = fresh;
    redecided += 1;
    d = authorize(used);
  }
  return Object.freeze({ d, at: used, redecided });
}

/**
 * The answer for this one tool call at `now`, from the history as `owner` reads it then. Do not keep it for a later call: a
 * grant or a session can end in between. An "allow" or "defer" records nothing and uses up nothing, so repeated calls do not
 * count against a grant's number of uses or a budget; work that consumes a limit needs a recording path (an execution handle).
 */
export function decideTool(owner: LocalOwner, config: HookConfig, event: Extract<HookEvent, { kind: "tool" }>, now: number, options: DecideOptions = {}): ToolDecision {
  // 1. Protective rules: IronTrellis state and control commands. Not configurable, not affected by failOpen.
  const guard = options.protection !== undefined ? options.protection ?? undefined
    : protection(config, event.toolName, event.toolInput, event.cwd, options.routeProject === undefined ? options.env ?? process.env : { ...(options.env ?? process.env), CLAUDE_PROJECT_DIR: options.routeProject });
  if (guard !== undefined) return classed({ verdict: "deny", reason: denyText(guard.reason, guard.code) }, { class: "protective", code: guard.code });
  if (event.deferTo !== undefined) return { verdict: "defer", reason: `IronTrellis: ${event.toolName} is checked by the ${event.deferTo} hook` };
  // 2. Session fencing: the session admitted at SessionStart must still be current.
  if (options.checkSession !== false) {
    // A-206.3: on an opted-in legacy or format-1 history no session is ever admitted, so every tool call is denied, and the
    // denial says why (FORMAT_READ_ONLY with the remedy), not only SESSION_NOT_FOUND. Nothing is recorded: the file is read-only.
    const older = readOnlyHistoryKind(config);
    if (older !== undefined) return classed({ verdict: "deny", reason: denyText(`the history ${config.history} is ${older} and read-only (SPEC §16.1): no session is admitted from it, so every tool call is denied and nothing is recorded; run \`irontrellis migrate\` to write`, "FORMAT_READ_ONLY") }, { class: "read-only-history", code: "FORMAT_READ_ONLY", errorReason: older === "legacy" ? "LEGACY" : "FORMAT_1" });
    const status = sessionStatus(owner, config, event.sessionId, now, options.capture, options.displayHost);
    if (!status.ok) {
      // A-38.4: a side-effecting call of an agent without a current session is refused and, when the hook has its own
      // connector session, recorded as a CONNECTOR refusal (the code the grants give, else the session's).
      const mapped = mapTool(config.policy, { project: config.project, cwd: event.cwd, tool: event.toolName, server: event.mcpServer, toolInput: event.toolInput });
      const denial = { verdict: "deny" as const, reason: denyText(status.reason, status.code) };
      const facts = { class: "session" as const, code: status.code };
      if (mapped.kind !== "side-effect") return classed(denial, facts);
      const e = owner.authorize({ actor: config.agentId, action: mapped.action, resource: mapped.resource }, { at: now }).evidence;
      return classed({ ...denial, refusal: { action: mapped.action, resource: mapped.resource, code: e.decision === "DENY" ? e.code : status.code, template: mapped.rule.resource, rendersToolInput: rendersToolInput(mapped.rule.resource), withoutSession: true } }, facts);
    }
  }
  // The IronTrellis plugin's own skill (founder's live check 01) only explains a refusal and the handover: it is treated as
  // read-only, by its exact name; any other skill is as the policy says (unmapped by default, so referred to the user).
  if (event.toolName === "Skill" && event.toolInput.skill === OWN_SKILL) return passed(config, "onReadOnly", `IronTrellis: ${OWN_SKILL} is IronTrellis's own skill; not checked`);
  const mapping = mapTool(config.policy, { project: config.project, cwd: event.cwd, tool: event.toolName, server: event.mcpServer, toolInput: event.toolInput });
  let decision: ToolDecision, referred: string | undefined;
  switch (mapping.kind) {
    case "read-only":
      decision = passed(config, "onReadOnly", `IronTrellis: ${event.toolName} is read-only under the policy; not checked`);
      break;
    case "unmapped":
      decision = classed({ verdict: config.policy.unmapped, reason: `IronTrellis: ${mapping.why}${config.policy.unmapped === "ask" ? "" : "; refused by policy (unmapped: deny)"}` }, { class: "unmapped", code: "UNMAPPED" });
      break;
    case "side-effect": {
      const request = { actor: config.agentId, action: mapping.action, resource: mapping.resource };
      const { d, at } = authorizeAtReading((time) => owner.authorize(request, { at: time }), now, options.clock);
      const e = d.evidence, subject = `${config.agentId} ${mapping.action} on ${mapping.resource}`;
      // A-22.4: a head dated more than 300 s past this host's clock is not decided from (deny).
      if (clockAheadOfReader(d.head, at)) {
        decision = classed({ verdict: "deny", reason: denyText(`the history's last event is dated ${d.head.canonicalTime <= 8.64e15 ? new Date(d.head.canonicalTime).toISOString() : "past every calendar date"}, ${d.head.canonicalTime - at} ms ahead of this host's clock (bound ${MAX_CLOCK_SKEW_MS} ms); check the clocks`, "CLOCK_AHEAD_OF_READER") }, { class: "reader-clock", code: "CLOCK_AHEAD_OF_READER" });
        break;
      }
      if (e.decision === "ALLOW") {
        const path = e.proof.permissionPath, terminal = path[path.length - 1];
        decision = passed(config, "onAllow", `IronTrellis · ALLOW: ${subject} (authority ${terminal?.authorityId ?? "?"}, root ${e.proof.recognizedRoot.rootAuthorityId}, head ${d.head.position})`);
      } else if (e.decision === "DENY") {
        const failing = e.failures.map((f) => `${f.code}${f.failingAuthorityId === undefined ? "" : ` at ${f.failingAuthorityId}`}`).slice(0, 4);
        decision = classed({ verdict: "deny", reason: denyText(`${config.agentId} may not ${plainAction(mapping.action, mapping.resource)}`, [e.code, ...failing.filter((f) => f !== e.code), `${mapping.action} on ${mapping.resource}`, `head ${d.head.position}`].join("; ")) + (Object.hasOwn(DENIAL_STEPS, e.code) ? DENIAL_STEPS[e.code]! : ""), refusal: { action: mapping.action, resource: mapping.resource, code: e.code, template: mapping.rule.resource, rendersToolInput: rendersToolInput(mapping.rule.resource) } }, { class: "grant", code: e.code });
      } else if (REFERRED_INDETERMINATE.has(e.code)) {
        referred = e.code;
        decision = { verdict: "ask", reason: `IronTrellis · INDETERMINATE: ${subject} cannot be decided from the history (${e.code})` };
      } else {
        // Refused and recorded, never referred: a person cannot answer for the history.
        const fact = unsettled(e.code, `${config.agentId} may ${plainAction(mapping.action, mapping.resource)}`);
        decision = classed({ verdict: "deny", reason: denyText(fact, [e.code, "INDETERMINATE", `${mapping.action} on ${mapping.resource}`, `head ${d.head.position}`].join("; ")), refusal: { action: mapping.action, resource: mapping.resource, code: e.code, template: mapping.rule.resource, rendersToolInput: rendersToolInput(mapping.rule.resource) } }, { class: "grant", code: e.code, errorReason: "INDETERMINATE" });
      }
      break;
    }
  }
  if (decision.verdict !== "ask") return decision;
  if (event.canAsk) return { verdict: "ask", reason: `${decision.reason}; referred to you` };
  const fallback: Verdict = config.askFallback;
  // P3 "unmapped": a call referred to the user leaves no line; a fallback that denies does (an INDETERMINATE one keeps its code).
  return classed({ verdict: fallback, reason: `${decision.reason}; IronTrellis would ask, but this host event cannot, so askFallback "${fallback}" applies` }, { class: "unmapped", code: referred ?? "UNMAPPED", errorReason: "ASK_FALLBACK" });
}

// ---------------------------------------------------------------- handover record

export function writeHandover(owner: LocalOwner, config: HookConfig, protocol: Protocol, hostSessionId: string, reason: string | undefined, final: boolean, now: number): { file: string; report: HandoverReport } {
  const report = owner.handover(config.agentId, { at: now });
  const file = handoverFile(config, hostSessionId);
  const sessions = report.sessions.filter((s) => s.sessionId === `session:${hostSessionId}` || s.sessionId.startsWith(`session:${hostSessionId}:`));
  const record = {
    version: HANDOVER_VERSION, protocol: protocol.id, hostSessionId, historySessionIds: sessions.map((s) => s.sessionId), agent: config.agentId, history: config.history,
    endedAt: now, reason: reason ?? null, final,
    summary: { openDuties: report.openDuties.length, liveGrants: report.liveGrants.length, terminated: report.terminated },
    report,
  };
  writePrivateFile(file, `${JSON.stringify(JSON.parse(jsonStringifyWithBigints(record)), null, 2)}\n`);
  return { file, report };
}

// ---------------------------------------------------------------- the entry point

/** Plain words for each pin, anchor-log and witness finding (`detail.reason` of ROLLBACK_DETECTED / ANCHOR_LOG_UNREADABLE / WITNESS_UNREADABLE). */
const HISTORY_FINDINGS: Readonly<Record<string, string>> = Object.freeze({
  BEHIND_PIN: "the history file does not contain its pinned head: events were removed or replaced",
  PIN_MALFORMED: "the pinned head file is malformed, so it cannot vouch for the history",
  PIN_MISSING: "the history's pinned head file is missing, and a deleted pin hides a truncation",
  PIN_UNATTESTED: "the pinned head carries no owner attestation, so it cannot rule out a truncation (anyone who can write the directory can write such a pin)",
  PIN_ATTESTATION_INVALID: "the pinned head's attestation is not a valid signature by the history's owner key",
  PIN_ATTESTED_NOT_PREFIX: "the owner attested a head that the history file no longer contains: events were removed or replaced",
  ANCHOR_LOG_ROLLBACK: "the anchor log holds an owner-attested head that the history file no longer contains: events were removed, or an older copy was restored",
  ANCHOR_LOG_UNREADABLE: "the anchor log cannot be read, so a rollback cannot be ruled out",
  WITNESS_STATE_UNREADABLE: "the remote witness state file (<history>.witness.json) is malformed, so it cannot be used to rule out a rollback",
  WITNESS_AHEAD: "a remote witness holds an owner-signed head past the end of the history file: events were removed, or an older copy was restored",
  WITNESS_FORK: "a remote witness holds an owner-signed head that differs from the history file: the file was rewritten or replaced",
});
/** `irontrellis-hook: ROLLBACK_DETECTED (PIN_UNATTESTED): <plain sentence>…` for a history the engine refused to trust. */
const historyFinding = (error: unknown): string | undefined => {
  if (!(error instanceof IronTrellisError || error instanceof EngineError) || (error.code !== "ROLLBACK_DETECTED" && error.code !== "ANCHOR_LOG_UNREADABLE" && error.code !== "WITNESS_UNREADABLE")) return undefined;
  const reason = (error.detail as { reason?: unknown } | null | undefined)?.reason;
  const plain = typeof reason === "string" ? HISTORY_FINDINGS[reason] : undefined;
  if (plain === undefined) return undefined;
  // f22 step 5 (§5): the engine's own message no longer follows ("Engine: …"); hookFailureText adds the code, effect and next step.
  return `${error.code} (${String(reason)}): ${plain}. Every tool call is refused until an operator has stopped the writers, kept the history and its side files as they are and settled which copy is the right one: docs/OPERATOR.md, "When a local copy may have been rolled back", has the steps`;
};

/**
 * Findings against the history, not unavailability: a rollback behind its pin, anchor log or witness; a fork or split
 * view; a substituted history; an owner attestation of a state the history does not have; or a means of ruling a
 * rollback out that cannot be read (the anchor log, the witness state or policy). Like a protective-rule refusal, they
 * always require refusal, regardless of the operator's error policy.
 */
const TAMPER_CODES: ReadonlySet<string> = new Set(["ROLLBACK_DETECTED", "WITNESS_SPLIT_VIEW", "WITNESS_UNREADABLE", "ANCHOR_LOG_UNREADABLE", "HISTORY_IDENTITY_MISMATCH", "ATTESTED_STATE_ROOT_MISMATCH", "ATTESTED_HEAD_COMMITMENT_MISMATCH"]);
// CHECKPOINT-OUTCOME-01: a write that committed and THEN found a problem (rollback or tamper evidence, an unknown failure) is
// severe by definition: it never fails open either.
const tamperFinding = (error: unknown): boolean => (error instanceof IronTrellisError || error instanceof EngineError) && (TAMPER_CODES.has(error.code) || error.code === "COMMITTED_WITH_FINDING");

// f22 step 5 (G9, §5): the hook's own texts stay; an engine error is named by its code and a plain sentence, never its message.
const describe = (error: unknown, fields: Readonly<Record<string, string>> = {}, start = false): string => hookFailureText(error, historyFinding(error), fields, start);

/**
 * Best effort: submit queued head statements to the remote witnesses before the
 * hook process exits. An unreachable witness leaves them queued in the side
 * file (the next owner write or `irontrellis witness sync` submits them); only
 * witness evidence (rollback, equivocation, split view) is an error.
 */
export async function submitWitnessStatements(owner: LocalOwner): Promise<void> {
  if (owner.witnessStatus() === undefined) return;
  try {
    await owner.flush();
  } catch (error) {
    if (error instanceof IronTrellisError && (error.code === "ROLLBACK_DETECTED" || error.code === "WITNESS_SPLIT_VIEW")) throw error;
  }
}

/**
 * MR-487 (3), the interim for 1.0.0-rc.3: the hook runs as the account that runs the agent's host. Started BY SUDO as another account
 * (sudo sets SUDO_UID to the calling account and SUDO_COMMAND to the command it ran; MR-489 item 4: the program it ran is this
 * launcher, or this process's node with this launcher as its script, by exact path or realpath, never a substring), it is the
 * separate-account layout this build does not support end to end (the agent's host configuration and "~" would be read as this
 * account's): every event is refused, and failOpen never applies. A host itself started through sudo (`sudo -u agent -i claude`,
 * or a host whose arguments mention the hook) is the host's own account, and is not refused.
 * Limits, named: a sudo launch of a script that then starts this launcher; a node or launcher path holding a space (sudo joins its
 * arguments with spaces); POSIX only. su and runuser set no SUDO_*: on Linux foreignParent covers them at the per-event entry (cli.ts).
 */
export function foreignAccountLaunch(env: Readonly<Record<string, string | undefined>>, launcher: string | undefined = process.argv[1], node: string = process.execPath): HookError | undefined {
  if (process.platform === "win32") return undefined;
  const caller = env.SUDO_UID, me = process.getuid?.(), command = env.SUDO_COMMAND;
  if (caller === undefined || caller === "" || me === undefined || command === undefined || command === "") return undefined;
  if (/^[0-9]+$/.test(caller) && Number(caller) === me) return undefined;
  // MR-489 item 4 (Astra at 48a05d7a): never a substring test. sudo ran THIS hook when the program it ran (SUDO_COMMAND's first word)
  // is this launcher, or is this process's node with this launcher as its script (the second word); each compared by exact path or
  // realpath. A host started through sudo whose arguments merely mention the hook is the host's own account. Limit, named: sudo
  // joins its arguments with spaces, so a node or launcher path holding a space is not recognized.
  const words = command.trim().split(/\s+/);
  const same = (a: string | undefined, b: string | undefined): boolean => {
    if (a === undefined || b === undefined || a === "" || b === "") return false;
    if (a === b) return true;
    try { return realpathSync(a) === realpathSync(b); } catch { return false; }
  };
  if (!(same(words[0], launcher) || (same(words[0], node) && same(words[1], launcher)))) return undefined;
  return new HookError(`this hook was started through sudo as another account (it runs as uid ${me}; sudo was called by uid ${caller}): running the hook as another account isn't supported in this build`, "HOOK_ACCOUNT_UNSUPPORTED");
}

/**
 * MR-487 (3), Linux, the per-event entry only (cli.ts; never the resident daemon, whose parent may be init): the process that
 * started this hook runs as another account (su, runuser, a sudo the SUDO_* rule does not see: the parent's real uid is not this
 * process's). Refused, HOOK_ACCOUNT_UNSUPPORTED. A parent this account cannot see (gone, or hidden by hidepid) refuses too. Limits,
 * named: an intermediate process of the other account between the switch and this hook (a shell) hides it; macOS has no /proc (the
 * SUDO_* rule only).
 */
/**
 * Item 17, step 1 (STEP-1-DESIGN-04.md L12): one line at the session start when this host's guard entry in the project has
 * a different timeout from the installed one (lowered, old or missing). Read only;
 * no file is changed. Undefined when the entry is the installed one, or there is none to read.
 */
export function entryTimeoutWarning(protocol: Protocol, project: string): string | undefined {
  const files: Record<string, string> = { "claude-code": ".claude/settings.json", codex: ".codex/hooks.json", cursor: ".cursor/hooks.json" };
  const rel = files[protocol.id];
  if (rel === undefined) return undefined;
  let doc: unknown;
  // Never a blocking read (a FIFO planted at the host's settings): the repository's non-blocking regular-file read.
  try { doc = JSON.parse(readRegularFile(join(project, rel), 1_048_576)); } catch { return undefined; }
  const hooks = (doc as { hooks?: Record<string, unknown> } | null)?.hooks;
  if (hooks === null || typeof hooks !== "object") return undefined;
  const odd: string[] = [];
  for (const event of protocol.toolEvents) {
    const want = (HOOK_TIMEOUTS as Readonly<Record<string, Readonly<Record<string, number>>>>)[protocol.id]?.[event];
    const groups = Array.isArray(hooks[event]) ? hooks[event] as unknown[] : [];
    for (const group of groups) {
      const entries = protocol.id === "cursor" ? [group] : (Array.isArray((group as { hooks?: unknown })?.hooks) ? (group as { hooks: unknown[] }).hooks : []);
      for (const entry of entries) {
        const e = entry as { command?: unknown; args?: unknown; timeout?: unknown };
        const text = [e.command, ...(Array.isArray(e.args) ? e.args : [])].filter((x) => typeof x === "string").join(" ");
        if (!text.includes("irontrellis-hook") || want === undefined || e.timeout === want) continue;
        odd.push(`${event} (${typeof e.timeout === "number" ? `timeout ${e.timeout} s` : "no timeout"}, installed ${want} s)`);
      }
    }
  }
  return odd.length === 0 ? undefined : `IronTrellis: the ${protocol.name} guard entry in ${join(project, rel)} is not the installed one: ${odd.join("; ")}. If the timeout is too short, the host may stop waiting before the hook responds. Run irontrellis-hook install ${protocol.id} --write again, and never lower the timeout.`;
}

/** Item 17 L11: in a worker, the account check looks at the front's parent (worker.ts sets it), never at the front. */
let accountParent: number | undefined;
export function setAccountParent(pid: number | undefined): void { accountParent = pid; }
export function foreignParent(ppid: number = accountParent ?? process.ppid, me: number | undefined = process.getuid?.(), platform: string = process.platform, read: (path: string) => string = (path) => readFileSync(path, "utf8")): HookError | undefined {
  if (platform !== "linux" || me === undefined) return undefined;
  let uid: number | undefined;
  try { const m = /^Uid:\s+(\d+)/m.exec(read(`/proc/${ppid}/status`)); uid = m === null ? undefined : Number(m[1]); } catch { uid = undefined; }
  if (uid === me) return undefined;
  return new HookError(`this hook's parent process (pid ${ppid}) runs as ${uid === undefined ? "an account this hook cannot see" : `uid ${uid}`}, and the hook as uid ${me}: running the hook as another account isn't supported in this build`, "HOOK_ACCOUNT_UNSUPPORTED");
}

export const replyFailure = (protocol: Protocol, message: string, toolEvent: boolean, failOpen: boolean): Reply =>
  !toolEvent ? protocol.replyError(message, false) : failOpen ? protocol.replyFailOpen(message) : protocol.replyError(message, true);

/**
 * Legacy platforms only. Whether the user chose failOpen for this event's route: the config recorded when the host session was admitted (the
 * route-session record, route.ts) once there is one, so a config at the event's cwd or one named in the environment
 * later cannot change it; before that, or for an event without a readable session id, the route's config
 * (CLAUDE_PROJECT_DIR's, else the hook's working directory's), never the event's cwd (it follows the agent's `cd`).
 */
export function failOpenForRoute(env: HookIo["env"], cwd: string, hostSessionId?: string): boolean {
  // A legacy route lookup can never establish account approval.
  if (accountPlatform) return false;
  try {
    const route = env.CLAUDE_PROJECT_DIR !== undefined && env.CLAUDE_PROJECT_DIR !== "" && isAbsolute(env.CLAUDE_PROJECT_DIR) ? env.CLAUDE_PROJECT_DIR : cwd;
    // MR-480 (Astra HIGH at ee58edb3): read STRICTLY; a record that could not be loaded never widens to fail-open (false), where a
    // lenient read fell back to the route's config and could answer its failOpen.
    const read = hostSessionId === undefined || hostSessionId === "" ? undefined : readRouteSessionStrict(env, hostSessionId);
    if (read?.kind === "refused") return false;
    const record = read?.kind === "loaded" ? read.session : undefined;
    // A record counts for the project it was written in (a host session id seen in another project is not this route).
    if (record?.config !== undefined && record.project === canonicalProject(route)) return loadConfigFile(record.config).failOpen;
    return loadConfig(env, route).failOpen;
  } catch { return false; }
}
/** Earlier name; the event's cwd is no longer consulted (failOpenForRoute). */
export function failOpenFor(env: HookIo["env"], cwd: string, _eventCwd?: string): boolean { return failOpenForRoute(env, cwd); }

type Prepared = ReturnType<typeof prepareAccountEvent>;

/** Classify a preflight refusal before delivery or diagnostic recording. */
export function accountHookRefusal(protocol: Protocol, eventName: string, error: unknown) {
  const tool = protocol.toolEvents.includes(eventName);
  const input = error instanceof HookError && error.code === "HOOK_INPUT_INVALID";
  const reinstall = error instanceof AccountNeedsInstall && eventKindOf(protocol, eventName) === "session-start";
  const failure = input ? error : new HookError(reinstall ? ACCOUNT_REINSTALL : error instanceof AccountDiskChanged ? ACCOUNT_DISK_CHANGED : ACCOUNT_REFUSAL, "CONFIG_INVALID");
  const reply = protocol.replyError(input ? hookFailureText(failure) : failure.message, tool);
  return { tool, input, failure, reply };
}

/** Only verified calls can enter the account policy. A refusal before
 * that point has neither an agent scope nor an error-policy exception. */
export async function runAccountHook(protocol: Protocol, eventName: string, argv: readonly string[],
  payload: Readonly<Record<string, unknown>> | AccountInputError | undefined, source: Pick<HookIo, "now" | "route">): Promise<Reply> {
  let verified: Prepared;
  try {
    if (payload instanceof AccountInputError) throw payload;
    if (!payload) throw new AccountInputError("INPUT_UNREADABLE");
    verified = prepareAccountEvent(protocol, argv, payload);
    if (verified.eventName !== eventName) throw new HookError(ACCOUNT_REFUSAL);
  } catch (error) {
    const { tool, input, failure, reply } = accountHookRefusal(protocol, eventName, error);
    if (tool) await handOver(reply);
    persistFailure({ operation: eventKindOf(protocol, eventName) }, failure, input ? "malformed-input" : "config-route", false);
    return reply;
  }
  const { event, invoked, settings, config, env } = verified;
  const io: HookIo = { now: source.now, cwd: config.project, env, protectEnv: env,
    via: invoked.route === "plugin" ? "plugin" : "hook", ...(source.route ? { route: source.route } : {}) };
  return withHookAccountSettings(settings, () => runConfigured(protocol, eventName, event, config, io, verified),
    event.kind === "tool" ? { host: protocol.id, event: eventName } : undefined);
}

/** Parse one event in the calling process, load local configuration when needed and return the host reply. */
export async function runHook(protocol: Protocol, eventName: string, payload: Readonly<Record<string, unknown>>, io: HookIo): Promise<Reply> {
  let event: HookEvent;
  const isToolEvent = protocol.toolEvents.includes(eventName);
  // MR-487 (3): started through sudo as another account: refused before anything is read, never failOpen.
  const foreign = foreignAccountLaunch(io.env);
  if (foreign !== undefined) {
    const reply = replyFailure(protocol, hookFailureText(foreign), isToolEvent, false);
    await handOver(reply); // item 17 L4: the reply first; its line only after "written"
    persistFailure({ operation: eventKindOf(protocol, eventName) }, foreign, failureClass(foreign, false), false);
    return reply;
  }
  try {
    event = protocol.parse(eventName, payload);
  } catch (error) {
    event = { kind: "malformed", note: error instanceof Error ? error.message : String(error) };
  }
  if (event.kind === "ignored") return protocol.replyIgnored();
  if (event.kind === "malformed") {
    // STEP-1-DESIGN-05-r3 section 3.2 (S59): the protocol's own selector, as everywhere (Cursor reads conversation_id first).
    const sessionId = protocol.sessionIdOf(payload);
    const malformed = new HookError(`refused a malformed ${eventName} event: ${event.note}`, "HOOK_INPUT_INVALID"), failOpen = isToolEvent && failOpenForRoute(io.env, io.cwd, sessionId);
    const reply = replyFailure(protocol, hookFailureText(malformed), isToolEvent, failOpen);
    await handOver(reply); // item 17 L4
    // f25 P3: the reply first; then its line, with no configuration (empty scope, no agent).
    persistFailure({ operation: eventKindOf(protocol, eventName) }, malformed, "malformed-input", failOpen);
    return reply;
  }
  let config: HookConfig;
  // The route's project (CLAUDE_PROJECT_DIR, which Claude Code sets for hooks) picks the config, not the event's cwd (it follows `cd`).
  const routeDir = io.env.CLAUDE_PROJECT_DIR !== undefined && io.env.CLAUDE_PROJECT_DIR !== "" && isAbsolute(io.env.CLAUDE_PROJECT_DIR) ? io.env.CLAUDE_PROJECT_DIR : undefined;
  try {
    config = routeDir !== undefined ? loadConfig(io.env, routeDir) : loadConfig(io.env, io.cwd, event.cwd);
  } catch (error) {
    const reply = protocol.replyError(describe(error), event.kind === "tool");
    await handOver(reply); // item 17 L4
    persistFailure({ operation: event.kind }, error, "config-route", false); // f25 P3: before the configuration, no scope and no agent
    return reply;
  }
  return runConfigured(protocol, eventName, event, config, io);
}

async function runConfigured(protocol: Protocol, eventName: string, event: Exclude<HookEvent, { kind: "ignored" | "malformed" }>,
  config: HookConfig, io: HookIo, verified?: Prepared): Promise<Reply> {
  // L14 (a) (STEP-1-DESIGN-05-r3 sections 3.1 to 3.3): a session start, stop or end waits here, after its configuration is
  // resolved and before it reads the time or opens the history, for the predecessors its one look saw (L15 below).
  // Slot placement precedes account selection. Look in the front's
  // default directory even when the operator stores records elsewhere.
  const waited = await sessionWait(protocol, eventName, event, verified ? { ...io, env: {} } : io, config);
  if (waited?.busy !== undefined) {
    // STEP-1-DESIGN-05-r3 L15: the busy answer, then its one operator line (after the reply is built): the start, STORE_BUSY, effect none.
    const busy = new HookError(startBusyLine(waited.busy), "STORE_BUSY");
    const reply = replyFailure(protocol, verified?.warning ? busy.message + "\n" + verified.warning : busy.message, false, false);
    persistFailure({ operation: "session-start", config, ...(event.kind === "session-start" && event.sessionId !== undefined ? { hostSessionId: event.sessionId } : {}) }, busy, "history-unavailable", false);
    return reply;
  }
  const now = io.now();
  // A-41.2: the opt-in warning goes after the reply's own stderr text (hosts and tests read its first line).
  const warnings: string[] = [];
  if (waited?.sentence !== undefined) warnings.push(waited.sentence);
  // Item 17 L4: the reply as it is emitted (the warnings after its own stderr text), for the hand-over inside answer().
  const finalize = (reply: Reply): Reply => (warnings.length === 0 ? reply : Object.freeze({ ...reply, stderr: `${reply.stderr}${reply.stderr === "" || reply.stderr.endsWith("\n") ? "" : "\n"}${warnings.map((w) => `${w}\n`).join("")}` }));
  const reply = await answer(protocol, event, config, io, now, (w) => warnings.push(w), finalize, admissionLeftOf(protocol, eventName, io), promptTailFor(protocol.id, eventName, event, io), verified);
  // Successful opens include this line in the protocol's session warning.
  // A failed open or a frame too small for that warning still needs it.
  if (verified?.warning && reply.exitCode !== 0) warnings.push(verified.warning);
  return finalize(reply);
}

/**
 * L14 (a) and L15 for a session event (STEP-1-DESIGN-05-r3). Only an event of the table (section 3.1) whose launcher handed down
 * its route waits; a direct call and a command line the launcher found no wait for do not. A route value that went missing on
 * the way, in a launcher's session event, is a look that could not be made (Q1). The wait ends at its ceiling and never later
 * than the deadline less the reserve, both counted from the process's origin on both clocks. The end of a Codex session makes one
 * observation that waits for nothing. A start that ends with something still there gets the busy answer; a stop or an end goes
 * on once with one fixed sentence. An event without a host session id has no predecessors.
 */
/** Section 3.1: what is left to the event's deadline less its reserve, from the process's origin on both clocks, for a launcher's session event; else undefined (today's 20 s). */
function admissionLeftOf(protocol: Protocol, eventName: string, io: HookIo): (() => number) | undefined {
  const plan = sessionWaitFor(protocol.id, eventName);
  if (plan === undefined || io.route?.kind !== "launcher") return undefined;
  const elapsed = sessionClock(io.route, "admission");
  return latchExpiry(() => plan.deadlineMs - plan.reserveMs - elapsed());
}
/** A session worker shares the front's published wall and monotonic starts. Keep direct launcher callers local. */
function sessionClock(route: Extract<RouteValue, { kind: "launcher" }>, stage: string): () => number {
  if (route.elapsed !== undefined) return route.elapsed;
  const origin = frontOrigin();
  hookTiming("origin", { stage, ...origin });
  return () => Math.max(performance.now(), Date.now() - performance.timeOrigin) + origin.leadMs;
}
async function sessionWait(protocol: Protocol, eventName: string, event: HookEvent, io: HookIo, config: HookConfig): Promise<Readonly<{ busy?: StartBusyObservation; sentence?: string }> | undefined> {
  if (event.kind !== "session-start" && event.kind !== "session-end") return undefined;
  const plan = sessionWaitFor(protocol.id, eventName);
  if (plan === undefined) return undefined;
  const args = process.argv.slice(2);
  const route = io.route ?? (sessionWaitOf(args.at(-1)?.startsWith("--worker=") ? args.slice(0, -1) : args) !== undefined ? undefined : { kind: "direct" as const });
  if (route !== undefined && route.kind !== "launcher") return undefined;
  const start = event.kind === "session-start";
  const hashed = hostSessionKey(event.sessionId);
  if (hashed === undefined) return undefined;
  const outcome = (o: StartBusyObservation): Readonly<{ busy?: StartBusyObservation; sentence?: string }> =>
    start ? { busy: o } : { sentence: EVENT_WAIT_SENTENCES[o === "pending" ? "pending" : "unresolved"] };
  if (route === undefined) { hookTiming("session-wait-end", { outcome: "unresolved", cause: "no route value" }); return outcome("unresolved"); } // Q1: the plumbing lost the value
  const dir = workersDir(io.env, route.name);
  const elapsed = sessionClock(route, "session-wait");
  const end = Math.min(plan.ceilingMs, plan.deadlineMs - plan.reserveMs);
  hookTiming("session-wait-start", { event: eventName, deadlineMs: plan.deadlineMs, reserveMs: plan.reserveMs, ceilingMs: plan.ceilingMs, endMs: end, elapsedMs: elapsed() });
  const latched = latchExpiry((): number => end - elapsed()); // from the first pair on, latched (Astra 20261213T074423Z)
  let expirySeen = false;
  const left = (): number => { const v = latched(); if (!expirySeen && !(v > 0)) { expirySeen = true; hookTiming("session-wait-latched", { elapsedMs: elapsed(), endMs: end }); } return v; };
  /** The wait's decision, recorded where it is taken (the outcome, on the event's own clock). */
  const decided = <T>(name: "clear" | "pending" | "writer" | "unresolved", value: T): T => { hookTiming("session-wait-end", { outcome: name, elapsedMs: elapsed() }); return value; };
  // A start also observes the history's writer lock (P1), in the same wait and under the same end, again while it waits and
  // once more as the last thing before the history is opened: an earlier clear observation does not cover a later wait.
  const writer = (): "free" | "busy" | "unresolved" => (start ? observeWriterLock(config.history) : "free");
  if (plan.ceilingMs === 0 || left() <= 0) {
    // One observation that waits for nothing: no sleep, no process asked (of the slots and, for a start, of the lock).
    const seen = observeOnce(dir, hashed), lock = writer();
    if (seen.unresolved > 0 || lock === "unresolved") return decided("unresolved", outcome("unresolved"));
    if (seen.pending > 0) return decided("pending", outcome("pending"));
    if (lock === "busy") return decided("writer", outcome("writer"));
    return decided("clear", undefined);
  }
  const look = await lookPredecessors(dir, "", hashed, undefined, left);
  const waited = await waitNoted(dir, look, hashed, undefined, left);
  let lock = writer();
  while (lock !== "free" && left() > 0) {
    const askedMs = Math.min(20, Math.max(0, left())), sleptAt = performance.now();
    await new Promise((done) => setTimeout(done, askedMs));
    hookTiming("wake", { where: "writer-lock", sleptAt, wokeAt: performance.now(), askedMs });
    lock = writer();
  }
  lock = writer(); // the last observation before the open
  if (waited.end === "clear" && lock === "free") return decided("clear", undefined);
  // Q2: a deterministic choice; an incomplete check or anything unresolved gives the unresolved form, then a pending mark, then
  // a busy writer (only where a writer lock was observed).
  if (!waited.complete || waited.unresolved > 0 || lock === "unresolved" || (waited.end !== "clear" && waited.pending === 0)) return decided("unresolved", outcome("unresolved"));
  if (waited.end !== "clear") return decided("pending", outcome("pending"));
  return decided("writer", outcome("writer"));
}

/** No ssh-agent answers: name the socket the installation recorded. One that the key reference names is never shown (MR-491). */
function nameRecordedAgent(error: Error, { settings, config }: Prepared): void {
  const detail = (error as { detail?: { signer?: unknown; reason?: unknown } }).detail;
  if (detail?.signer !== "ssh-agent" || detail.reason !== "UNREACHABLE" || !settings.agentSocket) return;
  try { if (ownerAgentByVariable(config.history, accountLocation().uid)) withFields(error, { recordedAgentSocket: settings.agentSocket }); }
  catch { /* the refusal stands without it */ }
}
// A verified installation may choose to tolerate operational failures.
// Unknown failures and failed trust checks have no such permission.
const RECOVERABLE_TOOL_ERRORS = new Set(["READ_UNAVAILABLE", "FILE_UNAVAILABLE", "STORE_BUSY",
  "HISTORY_CONFLICT", "WITNESS_UNAVAILABLE", "CAPACITY_CONTROL_ONLY"]);

async function answer(protocol: Protocol, event: Exclude<HookEvent, { kind: "ignored" | "malformed" }>, config: HookConfig, io: HookIo, now: number, onWarning: (warning: string) => void, finalize: (reply: Reply) => Reply = (r) => r, admissionLeft?: () => number, promptTail = false, verified?: Prepared): Promise<Reply> {
  // The protective rules need only the config and the call (independent review A, RA-06): they decide before the history is
  // opened, so a history that cannot be read (failOpen or not) never lets a protected call through.
  // The route project the protective rules found nothing for: decideTool, given the same project, does not evaluate them again.
  let checkedFor: string | undefined;
  // f25 P2, P3: every deny and failure reply below leaves one line, written after the reply is built (persist*).
  const lineContext: LineContext = { operation: event.kind, config, hostSessionId: event.sessionId };
  // MR-480: the one strict read of this tool event's route record, reused below for decideTool's project (no second, lenient read).
  let toolRouteRecord: RouteSessionRead | undefined;
  if (event.kind === "tool") {
    // MR-479: read strictly; a record that could not be loaded is refused below (the sticky check cannot be skipped).
    const routeRecord = readRouteSessionStrict(io.env, event.sessionId);
    toolRouteRecord = routeRecord;
    const recorded = routeRecord.kind === "loaded" ? routeRecord.session : undefined;
    const routeProject = io.env.CLAUDE_PROJECT_DIR || recorded?.project || io.cwd;
    try {
      const guard = protection(config, event.toolName, event.toolInput, event.cwd, { ...(io.protectEnv ?? process.env), CLAUDE_PROJECT_DIR: routeProject });
      if (guard !== undefined) {
        const reply = protocol.replyTool(event, { verdict: "deny", reason: denyText(guard.reason, guard.code) });
        await handOver(finalize(reply)); // item 17 L4
        persistDenial(lineContext, { class: "protective", code: guard.code });
        return reply;
      }
      checkedFor = routeProject;
    } catch (error) {
      const reply = protocol.replyTool(event, { verdict: "deny", reason: denyText(`the protective rules could not check this call (${error instanceof Error ? error.message : String(error)})`, "PROTECTION_FAILED") });
      await handOver(finalize(reply)); // item 17 L4
      persistDenial(lineContext, { class: "protection-failed", code: "PROTECTION_FAILED" });
      return reply;
    }
    // MR-479 (Astra HIGH at 62a18e8c, named): the route record this session was admitted under could not be loaded (it cannot be
    // examined, opened or read, or it is not a route session record): this call cannot be checked against the config the
    // session was admitted under, so it is refused, as on the plugin route (CONFIG_CHANGED, the sticky-config code).
    if (routeRecord.kind === "refused") {
      const reply = protocol.replyTool(event, { verdict: "deny", reason: denyText(`this session's route record ${routeSessionFile(io.env, event.sessionId)} could not be loaded (${routeRecord.why}): this call cannot be checked against the config the session was admitted under; fix the record or move it aside, or start a new session`, "CONFIG_CHANGED") });
      await handOver(finalize(reply)); // item 17 L4
      persistDenial(lineContext, { class: "config-route", code: "CONFIG_CHANGED" });
      return reply;
    }
    // A session's config is sticky on the hook route too, as on the plugin route (RA-03): a call under another config than
    // the one the session was admitted with (another IRONTRELLIS_HOOK_CONFIG, a config moved in) is refused.
    // As failOpenForRoute: a record counts for the project it was written in (the same host session id in another project is not this route).
    const here = io.env.CLAUDE_PROJECT_DIR !== undefined && io.env.CLAUDE_PROJECT_DIR !== "" && isAbsolute(io.env.CLAUDE_PROJECT_DIR) ? io.env.CLAUDE_PROJECT_DIR : io.cwd;
    if (recorded?.config !== undefined && recorded.project === canonicalProject(here) && canonicalProject(recorded.config) !== canonicalProject(config.path)) {
      const reply = protocol.replyTool(event, { verdict: "deny", reason: denyText(`this session was admitted under the config ${recorded.config}, and this call would be decided under ${config.path}; restore it, or end the session, in your own terminal`, "CONFIG_CHANGED") });
      await handOver(finalize(reply)); // item 17 L4
      persistDenial(lineContext, { class: "config-route", code: "CONFIG_CHANGED" });
      return reply;
    }
  }
  try {
    const owner = io.ownerFor !== undefined ? io.ownerFor(config, io.now, onWarning) : eventOwner(config, io.now, onWarning, promptTail);
    // Remote witnesses come from <history>.witness.json and the history's own bindings. A policy with requireOnOpen is checked
    // here, before any decision reads the history: a rollback the witnesses show refuses the event (fail closed for tools).
    if (owner.witnessStatus()?.checkRequired === true) await owner.checkWitnesses();
    switch (event.kind) {
      case "session-start": {
        let admission: Awaited<ReturnType<typeof admitSession>>;
        try {
          await ensureAgent(owner, config, true);
          admission = await admitSession(owner, config, event.sessionId, now, admissionLeft);
        } catch (error) {
          if (verified && error instanceof Error) nameRecordedAgent(error, verified);
          throw readOnlyRefusal(config, error);
        }
        // This process ends with the reply: submit the head statements now (the background worker would not get the chance).
        await submitWitnessStatements(owner);
        // Evaluate after the writes: the head has moved past the clock reading taken above.
        const context = openingContext(owner, config, admission, event.sessionId, Math.max(io.now(), now), protocol.id);
        // f25 section 10 (G1 to G7): the agent's paragraph, after the admission's writes and the witness statements; a refused
        // admission gets none. Bounded (500 ms) and never thrown: a failure is said in one fixed sentence (G5).
        const briefing = admission.refused === undefined ? await agentBriefing(owner, config) : undefined;
        // Both routes present (route.ts): said once, at session start, by a settings hook only (never when the plugin itself runs
        // this guard, founder's live check 01). With the verified hook route the plugin steps aside; with another entry both run.
        const both = !verified && protocol.id === "claude-code" && io.via !== "plugin" && pluginEnabled(config.project, io.env)
          ? hookRoute(config.project, io.env).verified
            ? "IronTrellis: the IronTrellis plugin for Claude Code (`irontrellis` in /plugin) is also enabled here; it is stepping aside, and this hook is the one guard (choose one route per project)."
            : "IronTrellis: the IronTrellis plugin for Claude Code (`irontrellis` in /plugin) is also enabled here, and this settings hook is not the entry `irontrellis-hook install claude-code --write` writes, so both run the guard (choose one route per project)."
          : undefined;
        // ROTATED-RESUME-01: an owner key change with nothing signed under the new key since; every hook call replays in full.
        let rotation: string | undefined;
        try { const missing = owner.ownerKeyStatus().rotationCheckpointMissing; rotation = missing === undefined ? undefined : `IronTrellis: ROTATION_CHECKPOINT_MISSING: ${missing.message}`; } catch { rotation = undefined; }
        // The route this session is admitted under, for failOpen (failOpenForRoute) and the plugin's sticky check: kept as first recorded.
        // MR-479: read strictly. Missing: written as before; loaded: kept (rewritten only for another project, as before); a
        // record that could not be loaded is never written over: the session start's warning says so, with the next step.
        const routeProject = canonicalProject(io.env.CLAUDE_PROJECT_DIR || io.cwd), routeRead = readRouteSessionStrict(io.env, event.sessionId);
        const recorded = routeRead.kind === "loaded" ? routeRead.session : undefined;
        const routeWarning = routeRead.kind === "refused"
          ? `IronTrellis: this session's route record ${routeSessionFile(io.env, event.sessionId)} could not be loaded (${routeRead.why}); it was left as it is, and this session's route was not recorded: check it, or move it aside, then start the session again`
          : undefined;
        // For the operator, not the model: limits that this hook never uses up.
        const uncounted = ownerUncountedLimits(owner, config.agentId, new Set(config.policy.sideEffecting.map((r) => r.action)), now);
        const limits = uncounted.length === 0 ? undefined : `IronTrellis: ${uncounted.join(" ")} ${UNCOUNTED_FIX}`;
        const warning = [verified?.warning, admission.refused === undefined ? undefined : context, both, rotation, limits, routeWarning,
          verified ? undefined : entryTimeoutWarning(protocol, config.project)].filter((w): w is string => w !== undefined).join("\n\n");
        if (admission.refused === undefined && routeRead.kind !== "refused" && (recorded === undefined || recorded.project !== routeProject)) {
          try { writeRouteSession(io.env, event.sessionId, { state: "hook", project: routeProject, config: config.path }, now); } catch { /* failOpen then reads the route's config */ }
        }
        const { reply, shown } = sessionOpening(protocol, context, warning || undefined, briefing?.paragraph, admission.refused === undefined, io.route?.kind === "launcher", finalize);
        if (shown) briefing?.record(); // G6: one briefing-shown line, once the reply is final
        return reply;
      }
      case "tool": {
        const routeProject = io.env.CLAUDE_PROJECT_DIR || (toolRouteRecord?.kind === "loaded" ? toolRouteRecord.session.project : undefined) || io.cwd;
        // Decide at a reading taken after the history is open (not the larger of it and `now`: a clock that stepped back must
        // still show a head ahead of it, A-22.4). authorizeAtReading mitigates, bounded, a head another copy of the guard moves.
        // L16: the capability from the decision's own read of the key file, kept in memory for this call's one refusal only.
        const capture: { value?: SigningCapture } = {};
        const decision = decideTool(owner, config, event, io.now(), { capture, routeProject, displayHost: protocol.id, clock: io.now, ...(checkedFor === routeProject ? { protection: null } : {}), ...(io.protectEnv === undefined ? {} : { env: io.protectEnv }) });
        // Use only the format of this decision's verified owner. Do not carry a store or a replay state across delivery.
        const refusalFormat = decision.refusal === undefined ? undefined : owner.format;
        // A-38: verdict first; a format-2 history records the grant DENY through the agent's session, bounded by
        // recordBudgetMs (spooled past it), and a CONNECTOR refusal through the hook's own session (A-42, A-38.4);
        // nothing is recorded for format 1 or legacy (as in format 1).
        // Item 17 L4: the reply is handed over first (in a worker, the front delivers it); only after "written" is the denial recorded.
        const reply = protocol.replyTool(event, decision);
        await handOver(finalize(reply), decision.verdict === "deny");
        const recording: { attempted: boolean; result?: unknown; threw?: true; thrown?: unknown; refusalId?: string } = { attempted: decision.refusal !== undefined };
        if (decision.refusal !== undefined) {
          const ids: { refusalId?: string } = {};
          try {
            const signer = decision.refusal.withoutSession === true || decision.refusal.rendersToolInput === true ? undefined : capture.value;
            recording.result = await recordToolRefusal(config, event.sessionId, decision.refusal, io.now, undefined, event.toolUseId, ids, signer, refusalFormat);
          } catch (error) { recording.threw = true; recording.thrown = error; /* recording is best effort and bounded; the verdict stands */ }
          if (ids.refusalId !== undefined) recording.refusalId = ids.refusalId;
        }
        delete capture.value; // dropped after its one use, or unused
        persistToolDecision(lineContext, decision, recording, verified ? "account" : "legacy");
        return reply;
      }
      case "session-end": {
        if (!agentExists(owner, config.agentId)) return protocol.replySessionEnd(`IronTrellis: agent ${config.agentId} is not in ${config.history}; no handover written`);
        // One handover per stop: a second copy of the guard ending the same session finds the lock held and leaves the write to the first.
        const written = await withLockFile(`${handoverFile(config, event.sessionId)}.lock`, () => writeHandover(owner, config, protocol, event.sessionId, event.reason, event.final, now), { waitMs: 0, held: () => undefined });
        if (written === undefined) return protocol.replySessionEnd(`IronTrellis: another copy of the guard is writing this session's handover (${handoverFile(config, event.sessionId)})${event.final ? `\n${releaseNote("not-known", event.sessionId, sessionExpiryOf(owner, config, event.sessionId))}` : ""}`);
        const { file, report } = written;
        // The final end releases this host session's key, so the next session may fence it and start. STEP-1-DESIGN-05-r3 L15: it
        // says what it knows of the release, in one of four forms; only the last two give advice.
        let note = "";
        if (event.final) {
          const keyPath = sessionKeyFile(config, event.sessionId), raw = readPrivateJson(keyPath);
          const mine = sessionKeyOf(raw, keyPath);
          if (mine === undefined || mine.agentId !== config.agentId) note = releaseNote("not-known", event.sessionId, sessionExpiryOf(owner, config, event.sessionId));
          // S53: "already released" only on evidence of a release (the tombstone the release writes, with its release time);
          // a record without its key and without that time is a release that cannot be told.
          else if (mine.released) note = typeof (raw as Record<string, unknown>).releasedAt === "number" ? releaseNote("already", event.sessionId) : releaseNote("not-known", event.sessionId, sessionExpiryOf(owner, config, event.sessionId));
          else {
            let released: boolean | undefined;
            try { released = releaseSessionKey(mine, now); } catch { released = undefined; }
            note = released === true ? releaseNote("released", event.sessionId) : releaseNote("not-known", event.sessionId, sessionExpiryOf(owner, config, event.sessionId));
          }
          removePrivateFile(routeSessionFile(io.env, event.sessionId)); // the session's route is forgotten with it
        }
        return sessionEnding(protocol, endingSummary(report, event.sessionId, file, event.reason, event.final), note, file, io.route?.kind === "launcher", finalize);
      }
    }
  } catch (error) {
    // A tamper finding refuses a tool call even with failOpen (TAMPER_CODES).
    // MR-185/MR-190: the configured history is a named field of the reply, never part of its message.
    const tamper = tamperFinding(error);
    const classification = failureClass(error, tamper);
    // A-210. A read-only history needs operator action. The Windows
    // route setting cannot turn that tool refusal into a host decision.
    const windowsReadOnly = process.platform === "win32" && event.kind === "tool" && classification === "read-only-history";
    const failOpen = !tamper && !windowsReadOnly && (verified
      ? event.kind === "tool" && verified.config.failOpen && classification === "history-unavailable" &&
        RECOVERABLE_TOOL_ERRORS.has(hookFailure(error).code)
      : failOpenForRoute(io.env, io.cwd, event.sessionId));
    // L15: a final end that failed before its release step says so, with the command for this one session.
    const reason = windowsReadOnly ? hookFailure(error).subreason : undefined;
    const remedy = reason === "MIGRATED" ? "This history was migrated. Point the hook at the successor history identified by the target field."
      : reason === "LEGACY" || reason === "FORMAT_1" ? "This history is read-only. Migrate it to format 2 and point the hook at the new history."
      : undefined;
    const failed = remedy === undefined ? describe(error, { history: config.history }, event.kind === "session-start")
      : hookFailureText(error, remedy, { history: config.history });
    const reply = replyFailure(protocol, event.kind === "session-end" && event.final ? `${failed}\n${releaseNote("not-released", event.sessionId)}` : failed, event.kind === "tool", failOpen);
    if (event.kind === "tool") await handOver(finalize(reply)); // item 17 L4
    persistFailure(lineContext, error, classification, event.kind === "tool" && failOpen); // f25 P3: a fail-open line when failOpen let the call through
    return reply;
  }
}
