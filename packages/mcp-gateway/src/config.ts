/**
 * The private gateway configuration file (`gateway.json`, 0600): history,
 * owner profile, the runtime session and its key file, storage, upstreams and
 * either exactly-once `operations` or per-call `tools`. The signing scheme is
 * taken from the admitted session; the key must be the session's credential.
 */
import { randomBytes, randomUUID } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, realpathSync, unlinkSync } from "node:fs";
import { basename, dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { keyPairFromPrivateKey, openHistoryStore, signHashWith, type AuthorizationDomain, type ContentHash, type HistoryStore, type KeyPair, type LocalExecutionOptions, type ReplayState, minimumWitnessPolicy } from "@ramex-labs/irontrellis";
import { replaceFileSync } from "@ramex-labs/irontrellis/platform";
import { captureData, check, durableCreate, exact, explained, GatewayError, id, isPrivateMode, OWNER_ONLY_FILE_STEP, PROFILE_DOMAIN, PROFILE_HISTORY, readPrivate, same, syncDirectory, type Json, pathField, withOperatorStep } from "./data.ts";
import { awaitingWitnessCheck } from "./operations-case.ts";
import { DEFAULT_STORAGE_SLOT, type StorageBinding } from "./storage-generation.ts";
import { parseStrictJson } from "./strict-json.ts";
import { dedicatedRead } from "@ramex-labs/irontrellis/internal-memory/gateway";
import type { GatewayOptions, Job, PerCallTool } from "./gateway.ts";
import type { SessionEnd, SessionEnds } from "./session-notice.ts";
import type { UpstreamConfig } from "./upstream.ts";

export type GatewayConfigFile = Readonly<{
  historyFile: string; domain: AuthorizationDomain; owner: string; controller: string; session: string; keyFile: string;
  upstreams: readonly UpstreamConfig[]; timeoutMs?: number;
  /** A-41.2: keep enforcing from a never-migrated legacy or format-1 history (warned on every open). Set by hand only (A-85). */
  enforceFromReadOnlyHistory?: boolean;
  /** The gateway's own owner-admitted session and its key file: it signs CONNECTOR refusals, effects and receipt wrappers. */
  connector?: Readonly<{ session: string; keyFile: string }>;
  /** A-19.4: the history this gateway serves, `recordHash(0)` (irontrellis init and setup print it); another file is HISTORY_IDENTITY_MISMATCH. */
  historyId?: string;
  mode?: "exactly-once" | "per-call"; storage?: string; operations?: readonly Job[]; tools?: readonly PerCallTool[]; recordCalls?: boolean; role?: string; tenure?: string;
  /**
   * Version set 2.4 (design 02 §2.1): the storage id (0x + 64 lowercase hex) and slot of `storage`. The trusted source of
   * both; the attempt directory's own files never name them. `recover-storage` writes them (durably, before it signs the
   * first recovery event) when absent. The slot defaults to "attempts".
   */
  storageId?: string; storageSlot?: string;
  /** Relay controls are signed by the separate operator CLI, never by this process. */
  relay?: Readonly<{ expiresAfterMs?: number }>;
}>;
export type LoadedConfig = Readonly<{ config: GatewayConfigFile; options: GatewayOptions; storage: string | undefined;
  /** When the first of the two sessions ends (the agent's and the gateway's own); undefined: neither has an end. */
  sessionsEnd: number | undefined;
  /** The two, each by itself, for the operator's notices. */
  sessions: SessionEnds;
  /** What the operator's minimum witness policy asks for and this history's witnesses cannot give; undefined: nothing. */
  witnessMinimum: string | undefined;
  /** The budgets in force whose amount or per-operation cap covers this gateway's worker and one of its actions: calls through a gateway.json carry no amount. */
  amountCaps?: readonly string[] }>;

const KEY_FORM_STEP = "Name a file that holds only the private key: 0x and 64 hexadecimal digits. The file that irontrellis session admit --new-key writes is JSON; the key is the value of its \"privateKey\". Keep both files owner-only (0600).";
const SESSION_KEY_FORM_STEP = "Name the file that irontrellis session admit --new-key wrote, as it is, or a file that holds only the private key: 0x and 64 hexadecimal digits. Keep it owner-only (0600).";
const SESSION_KEY_VERSION = "irontrellis-session-key/1";
const SESSION_KEY_FIELDS = ["version", "keyId", "scheme", "credential", "privateKey"] as const;
const BARE_KEY_BYTES = 128, SESSION_KEY_BYTES = 1024;
const BARE_KEY = /^0x[0-9a-fA-F]{64}$/;
/** A key file's refusal: its text says what is wrong with the file and never repeats anything the file holds. */
const refuseKeyFile = (detail: string, step: string): never => { throw withOperatorStep(new GatewayError("KEY_UNAVAILABLE", false, detail), step); };
/** The bytes of an owner-only, unlinked, unshared file of at most `limit` bytes. */
function keyFileBytes(path: string, limit: number, step: string): Buffer {
  // Windows has no O_NOFOLLOW: a symbolic link is refused by name first there.
  if (constants.O_NOFOLLOW === undefined) check(!lstatSync(path).isSymbolicLink(), "KEY_UNAVAILABLE", "is a symbolic link");
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const s = fstatSync(fd);
    check(s.isFile() && s.nlink === 1, "KEY_UNAVAILABLE", "is not a regular file with a single link");
    if (!isPrivateMode(s.mode)) refuseKeyFile(`has mode 0${(s.mode & 0o777).toString(8)}; it must be owner-only (0600)`, OWNER_ONLY_FILE_STEP);
    if (s.size > limit) refuseKeyFile("is larger than a private key file can be", step);
    return dedicatedRead(readFileSync(fd)); // the strict JSON reader lends its input to the memory ledger: never a pooled buffer
  } finally {
    closeSync(fd);
  }
}
function bareKey(bytes: Buffer, step: string): string {
  if (bytes.length > BARE_KEY_BYTES) refuseKeyFile("is larger than a private key file can be", step);
  const key = bytes.toString("utf8").trim();
  if (!BARE_KEY.test(key)) refuseKeyFile("does not hold a 0x-prefixed 32-byte hex private key", step);
  return key;
}
/** The 0x-prefixed 32-byte private key from an owner-only, unlinked, unshared file. */
export function readKeyFile(path: string): string {
  return bareKey(keyFileBytes(path, BARE_KEY_BYTES, KEY_FORM_STEP), KEY_FORM_STEP);
}

type AdmittedKey = Readonly<{ credentialScheme: KeyPair["scheme"]; credentialKeyId: string; credentialAddressKey: string }>;
/**
 * The key pair of an admitted session from its key file: the file `irontrellis session admit --new-key` writes, as it is, or
 * a bare private key. The JSON form says what it is, so an owner key and a session key of the hook are refused for what they
 * are; its public half must be the private half's own, and its key id and scheme the session's.
 */
export function sessionKeyPair(path: string, session: AdmittedKey): KeyPair {
  const bytes = keyFileBytes(path, SESSION_KEY_BYTES, SESSION_KEY_FORM_STEP), refuse = (detail: string): never => refuseKeyFile(detail, SESSION_KEY_FORM_STEP);
  if (bytes[0] !== 0x7b) return keyPairFromPrivateKey(session.credentialScheme, session.credentialKeyId, bareKey(bytes, SESSION_KEY_FORM_STEP));
  let value: Readonly<Record<string, unknown>>;
  try { value = parseStrictJson(bytes, { maxBytes: SESSION_KEY_BYTES, maxDepth: 2, maxNodes: 32 }) as Readonly<Record<string, unknown>>; } catch { return refuse("is not a session key file: it is not strict JSON"); }
  const names = Object.keys(value);
  if (value.version === "irontrellis-owner-key/1" || value.version === "irontrellis-owner-next-key/1") refuse("holds an owner key, not a session key: the gateway never signs with an owner key");
  if (value.version !== SESSION_KEY_VERSION) refuse(`is not a session key file: its "version" is not ${SESSION_KEY_VERSION}`);
  if (names.includes("hostSessionId")) refuse("holds a session key of the hook, not one of the gateway");
  if (names.length !== SESSION_KEY_FIELDS.length || !SESSION_KEY_FIELDS.every((name) => typeof value[name] === "string")) {
    refuse(`is not a session key file: it must hold exactly ${SESSION_KEY_FIELDS.join(", ")}, each a string`);
  }
  const { keyId, scheme, credential, privateKey } = value as Readonly<Record<(typeof SESSION_KEY_FIELDS)[number], string>>;
  if (!BARE_KEY.test(privateKey)) refuse('does not hold a 0x-prefixed 32-byte hex private key in "privateKey"');
  let pair: KeyPair;
  try { pair = keyPairFromPrivateKey(scheme as KeyPair["scheme"], keyId, privateKey); } catch { return refuse("does not hold a usable key for the scheme it names"); }
  if (pair.credential.toLowerCase() !== credential.toLowerCase()) refuse("holds a public key that is not the one of its private key");
  check(scheme === session.credentialScheme && keyId === session.credentialKeyId, "KEY_MISMATCH", "names another key id or signature scheme than the admitted session has");
  return pair;
}

/** Parse the configuration file without touching the history or the key (for diagnostics). */
export function readGatewayConfig(path: string): GatewayConfigFile {
  return parseGatewayConfig(readPrivate<Json>(path, 131072, 8192));
}

const RELAY_METADATA_CONFIG_LIMITS = Object.freeze({ maxBytes: 2 * 1024 * 1024, maxNodes: 65536 });
/** Internal relay CLI metadata only; not a live Gateway loader or a package-root export. */
export function readRelayMetadataConfig(path: string): GatewayConfigFile {
  return parseConfigValue(readPrivate<Json>(path, RELAY_METADATA_CONFIG_LIMITS.maxBytes, RELAY_METADATA_CONFIG_LIMITS.maxNodes),
    RELAY_METADATA_CONFIG_LIMITS.maxBytes, RELAY_METADATA_CONFIG_LIMITS.maxNodes);
}

/** The ordinary config checks over an already-read value; snapshot verification owns the input descriptor. */
export function parseGatewayConfig(value: unknown): GatewayConfigFile {
  return parseConfigValue(value, 131072, 8192);
}

function parseConfigValue(value: unknown, maxBytes: number, maxNodes: number): GatewayConfigFile {
  const raw = exact(value, ["historyFile", "domain", "owner", "controller", "session", "keyFile", "upstreams"],
    ["timeoutMs", "mode", "storage", "operations", "tools", "recordCalls", "role", "tenure", "enforceFromReadOnlyHistory", "connector", "historyId", "storageId", "storageSlot", "relay"]);
  if (raw.relay !== undefined) {
    const relay = explained('field "relay"', () => exact(raw.relay, [], ["expiresAfterMs"]));
    check(relay.expiresAfterMs === undefined || (Number.isSafeInteger(relay.expiresAfterMs) && typeof relay.expiresAfterMs === "number" &&
      relay.expiresAfterMs >= 1_000 && relay.expiresAfterMs <= 2_592_000_000), "INVALID_INPUT", 'field "relay.expiresAfterMs" must be an integer from 1000 to 2592000000');
  }
  check(raw.storageId === undefined || (typeof raw.storageId === "string" && /^0x[0-9a-f]{64}$/.test(raw.storageId)), "INVALID_INPUT", 'field "storageId" must be 0x + 64 lowercase hex');
  if (raw.storageSlot !== undefined) explained('field "storageSlot"', () => id(raw.storageSlot));
  check((raw.storageId === undefined && raw.storageSlot === undefined) || typeof raw.storage === "string", "INVALID_INPUT", '"storageId" and "storageSlot" need "storage"');
  check(raw.historyId === undefined || (typeof raw.historyId === "string" && /^0x[0-9a-f]{64}$/.test(raw.historyId)), "INVALID_INPUT", 'field "historyId" must be 0x + 64 lowercase hex');
  if (raw.connector !== undefined) {
    const connector = explained('field "connector"', () => exact(raw.connector, ["session", "keyFile"]));
    explained('field "connector.session"', () => id(connector.session));
    explained('field "connector.keyFile"', () => pathField(connector.keyFile)); // A-185.6: a path, not an identifier
  }
  check(raw.enforceFromReadOnlyHistory === undefined || typeof raw.enforceFromReadOnlyHistory === "boolean", "INVALID_INPUT", 'field "enforceFromReadOnlyHistory" must be a boolean');
  for (const key of ["historyFile", "keyFile"] as const) explained(`field "${key}"`, () => pathField(raw[key])); // A-185.6
  for (const key of ["owner", "controller", "session"] as const) explained(`field "${key}"`, () => id(raw[key]));
  if (raw.storage !== undefined) explained('field "storage"', () => pathField(raw.storage));
  const mode = raw.mode ?? "exactly-once";
  check(mode === "exactly-once" || mode === "per-call", "INVALID_INPUT", 'field "mode" must be "exactly-once" or "per-call"');
  if (mode === "exactly-once") {
    check(typeof raw.storage === "string" && Array.isArray(raw.operations), "INVALID_INPUT", 'mode "exactly-once" needs "storage" and an "operations" array');
    check(raw.tools === undefined && raw.recordCalls === undefined, "INVALID_INPUT", 'mode "exactly-once" does not take "tools" or "recordCalls"');
  } else {
    check(Array.isArray(raw.tools) && raw.operations === undefined, "INVALID_INPUT", 'mode "per-call" needs a "tools" array and no "operations"');
    check(raw.recordCalls !== true || typeof raw.storage === "string", "INVALID_INPUT", '"recordCalls": true needs "storage"');
  }
  // A snapshot copies every record file in storage and reports keysIncluded: false, so no key file and no history (whose
  // owner key lies beside it) may be inside storage: that makes the report true by construction.
  if (typeof raw.storage === "string") {
    // Physical locations, so a symlinked alias of storage (or of a parent) does not hide a key inside it; a file that does not
    // exist yet is placed by its parent's physical location. The relative path is judged by components: "..x" is a name.
    const physical = (path: string): string => {
      const absolute = resolve(path);
      try { return realpathSync(absolute); } catch { /* not there yet */ }
      try { return resolve(realpathSync(dirname(absolute)), basename(absolute)); } catch { return absolute; }
    };
    const storage = physical(raw.storage);
    const inside = (path: string): boolean => {
      const rel = relative(storage, physical(path));
      return rel === "" || (!isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${sep}`));
    };
    const connectorKey = (raw.connector as Readonly<{ keyFile?: unknown }> | undefined)?.keyFile;
    for (const [field, value] of [["historyFile", raw.historyFile], ["keyFile", raw.keyFile], ["connector.keyFile", connectorKey]] as const) {
      if (typeof value === "string") check(!inside(value), "INVALID_INPUT", `field "${field}" lies inside "storage": snapshots copy storage, so keep keys and the history outside it`);
    }
  }
  return captureData(raw, maxBytes, maxNodes) as GatewayConfigFile;
}

/** What pack, reconcile-fenced and recover-storage need of gateway.json, each missing part named. */
export function requireAttemptConfig(config: GatewayConfigFile, exactlyOnce: boolean): asserts config is GatewayConfigFile & Readonly<{ storage: string; historyId: string }> {
  if (exactlyOnce && (config.mode ?? "exactly-once") !== "exactly-once") {
    throw withOperatorStep(new GatewayError("PROFILE_MISMATCH", false, 'this command works on a gateway of mode "exactly-once"; gateway.json has mode "per-call"'), 'Nothing is to be done here: a gateway of mode "per-call" has no exactly-once jobs, and this command is only for those.');
  }
  check(typeof config.storage === "string", "PROFILE_MISMATCH", 'gateway.json has no "storage"');
  check(typeof config.historyId === "string", "PROFILE_MISMATCH", 'gateway.json has no "historyId"');
}
/** The open history must be the one gateway.json names, by id and by domain. */
export function requireConfiguredHistory(config: GatewayConfigFile, historyId: unknown, domain: AuthorizationDomain): void {
  check(historyId === config.historyId, "PROFILE_MISMATCH", PROFILE_HISTORY);
  check(same(domain, config.domain), "PROFILE_MISMATCH", PROFILE_DOMAIN);
}
const storageFields = (config: GatewayConfigFile) => ({ ...(config.storageId === undefined ? {} : { storageId: config.storageId }), ...(config.storageSlot === undefined ? {} : { storageSlot: config.storageSlot }) });
/** The configuration's storage binding (design 02 §2.1). */
export function storageBindingOf(config: Readonly<{ storageId?: string; storageSlot?: string }>): StorageBinding {
  return Object.freeze({ id: config.storageId, slot: config.storageSlot ?? DEFAULT_STORAGE_SLOT });
}

/**
 * Acceptance condition 1 (Astra-Sec 20261110T034043Z): before the first recovery event is prepared or signed, the storage id
 * and slot are written into the trusted configuration durably (a private temp file, fsync, rename over gateway.json,
 * directory fsync). Every other field is kept exactly as read. Returns the binding now on disk; an id already present is
 * kept (never replaced here).
 */
export function ensureStorageBinding(path: string): StorageBinding {
  const config = readGatewayConfig(path);
  check(typeof config.storage === "string", "PROFILE_MISMATCH", "the configuration has no \"storage\"");
  if (config.storageId !== undefined && config.storageSlot !== undefined) return storageBindingOf(config);
  const raw = readPrivate<Record<string, unknown>>(path);
  const next = { ...raw, storageId: config.storageId ?? `0x${randomBytes(32).toString("hex")}`, storageSlot: config.storageSlot ?? DEFAULT_STORAGE_SLOT };
  const temp = `${resolve(path)}.${randomUUID()}.tmp`;
  try {
    durableCreate(temp, next, 2); // gateway.json is edited by hand: kept readable
    replaceFileSync(temp, resolve(path));
    syncDirectory(dirname(resolve(path)));
  } finally {
    try { unlinkSync(temp); } catch { /* Renamed or never created. */ }
  }
  const written = readGatewayConfig(path);
  check(written.storageId === next.storageId && written.storageSlot === next.storageSlot, "STORAGE_UNAVAILABLE", "the configuration did not keep the storage binding");
  return storageBindingOf(written);
}

const HISTORY_LABEL = "the history (historyFile):";
const openConfigured = (config: GatewayConfigFile): HistoryStore =>
  openHistoryStore(config.historyFile, { trust: "CHECKPOINT_RESUME", ...(config.historyId === undefined ? {} : { historyId: config.historyId as ContentHash }) });
/**
 * Settings of gateway.json that parse and change nothing, one sentence each for the operator at every start. They are not refused:
 * a gateway that started with them before an update must start after it.
 */
export function settingsWithoutEffect(config: GatewayConfigFile): readonly string[] {
  const said: string[] = [], recorded = config.mode === "per-call" && config.recordCalls === true;
  const kinds = new Set(((config.mode === "per-call" ? config.tools : config.operations) ?? []).flatMap((entry) => entry.records ?? []));
  const unbound = config.mode === "per-call" && !recorded ? (["effect", "receipt"] as const).filter((kind) => kinds.has(kind)).map((kind) => `"${kind}"`) : [];
  if (kinds.size > 0 && config.connector === undefined) said.push('"records" has no effect here: gateway.json has no "connector", the gateway\'s own session, so nothing of it is recorded. Name one, or remove "records".');
  else if (unbound.length > 0) said.push(`${unbound.join(" and ")} in "records" ${unbound.length === 1 ? "has" : "have"} no effect here: a per-call gateway records ${unbound.length === 1 ? "it" : "them"} only with "recordCalls": true.`);
  const unread = recorded ? [] : (["role", "tenure"] as const).filter((key) => config[key] !== undefined).map((key) => `"${key}"`);
  if (unread.length > 0) said.push(`${unread.join(" and ")} ${unread.length === 1 ? "has" : "have"} no effect here. Put role and tenure on each exactly-once operation. For per-call, both apply only with recordCalls enabled.`);
  return said;
}

/** The same words as the irontrellis command (its history.ts): a demand that nobody can meet must not look met. */
function unmetWitnessMinimum(store: Pick<HistoryStore, "witnessStatus">): string | undefined {
  const asked = minimumWitnessPolicy(), count = store.witnessStatus()?.policy.witnesses.length ?? 0;
  if (asked === undefined || (count > 0 && (asked.quorum ?? 1) <= count)) return undefined;
  if (count > 0) return `IRONTRELLIS_WITNESS_POLICY asks for quorum ${asked.quorum}, and this history has only ${count} remote witness${count === 1 ? "" : "es"}: ${count} ${count === 1 ? "witness" : "witnesses"} must hold the head for it to count as witnessed. A read checks a different threshold for each required group`;
  const demands = [...(asked.requireOnOpen === true ? ["requireOnOpen"] : []), ...(asked.quorum === undefined ? [] : [`quorum ${asked.quorum}`]), ...(asked.maxUnwitnessedEvents === undefined ? [] : [`maxUnwitnessedEvents ${asked.maxUnwitnessedEvents}`])];
  return demands.length === 0 ? undefined : `IRONTRELLIS_WITNESS_POLICY asks for ${demands.join(", ")}, and no remote witness is configured for this history: nothing of this is checked. Name the witnesses in that file, or bind one with irontrellis witness add`;
}

/** Load the configuration and bind the runtime signer; refuses a key that is not the admitted session's credential. */
/** Read from the state the start has already opened; a budget for other agents, roles or actions is not named. */
function amountCapsWithoutEffect(state: ReplayState, config: GatewayConfigFile, agentId: string, now: number): readonly string[] {
  const actions = new Set((config.mode === "per-call" ? config.tools! : config.operations!).map((entry) => entry.action ?? entry.tool));
  const held = new Set([...state.currentTenureIdsByAgent.get(agentId) ?? []].map((tenure) => state.tenures.get(tenure)?.roleId));
  return [...state.budgets.values()].filter((b) => {
    const s = b.subjects as Readonly<Record<"actorIds" | "roleIds" | "actions", readonly string[] | null>>;
    return b.status === "ACTIVE" && (b.amountCap !== null || b.perOperationCap !== null) && (b.notBefore === null || now >= (b.notBefore as number)) && (b.expiresAt === null || now < (b.expiresAt as number))
      && (s.actorIds === null || s.actorIds.includes(agentId)) && (s.roleIds === null || s.roleIds.some((role) => held.has(role))) && (s.actions === null || s.actions.some((action) => actions.has(action)));
  }).map((b) => String(b.budgetId)).sort();
}

export function loadGatewayConfig(path: string): LoadedConfig {
  const config = explained("gateway.json", () => readGatewayConfig(path));
  const { state, witnessMinimum } = explained(HISTORY_LABEL, () => {
    const store = openConfigured(config);
    return { state: store.state(), witnessMinimum: unmetWitnessMinimum(store) };
  });
  return bindSessions(config, state, witnessMinimum);
}
/**
 * loadGatewayConfig for a start: a history that must be confirmed by its witnesses before it is read (`requireOnOpen`) is
 * confirmed here. Without this the start passed only on an answer sealed with the owner key and younger than cacheMs, and the
 * gateway's own check replaces that answer by one without a seal: the first start worked and every later one was refused. Read
 * and asked on one handle, so what is read is what the witnesses confirmed, however long that took. Every other refusal comes
 * first, as before; the gateway asks for itself when it opens (gateway.ts), from the same answer while that is fresh.
 */
export async function loadWitnessedGatewayConfig(path: string): Promise<LoadedConfig> {
  const config = explained("gateway.json", () => readGatewayConfig(path)), store = explained(HISTORY_LABEL, () => openConfigured(config));
  try {
    let state: ReplayState;
    try {
      try { state = store.state(); } catch (error) {
        if (!awaitingWitnessCheck(error)) throw error;
        await store.checkWitnesses();
        state = store.state();
      }
    } catch (error) { return explained(HISTORY_LABEL, () => { throw error; }); }
    return bindSessions(config, state, unmetWitnessMinimum(store));
  } finally { store.close(); }
}
function bindSessions(config: GatewayConfigFile, state: ReplayState, witnessMinimum: string | undefined): LoadedConfig {
  const session = state.runtimeSessions.get(config.session);
  check(session !== undefined, "RUNTIME_NOT_CURRENT", 'the history has no runtime session named by "session"');
  const pair = explained("the key file (keyFile)", () => sessionKeyPair(config.keyFile, session));
  check(pair.credential.toLowerCase() === session.credentialAddressKey.toLowerCase(), "KEY_MISMATCH", "the key file does not hold the admitted session's key");
  let connector: Readonly<{ session: string; signHash: ReturnType<typeof signHashWith> }> | undefined;
  const ends: number[] = session.expiresAt === undefined ? [] : [session.expiresAt];
  if (config.connector !== undefined) {
    const own = state.runtimeSessions.get(config.connector.session);
    check(own !== undefined, "RUNTIME_NOT_CURRENT", 'the history has no runtime session named by "connector.session"');
    const ownPair = explained("the connector key file (connector.keyFile)", () => sessionKeyPair(config.connector!.keyFile, own));
    check(ownPair.credential.toLowerCase() === own.credentialAddressKey.toLowerCase(), "KEY_MISMATCH", "the connector key file does not hold the admitted connector session's key");
    connector = { session: config.connector.session, signHash: signHashWith(ownPair) };
    if (own.expiresAt !== undefined) ends.push(own.expiresAt);
  }
  const local: LocalExecutionOptions = {
    historyFile: config.historyFile, domain: config.domain, owner: config.owner, controller: config.controller, session: config.session, now: Date.now, signHash: signHashWith(pair),
    ...(config.enforceFromReadOnlyHistory === true ? { enforceFromReadOnlyHistory: true } : {}), ...(config.historyId === undefined ? {} : { historyId: config.historyId as ContentHash }),
  };
  const common = { local, upstreams: config.upstreams, ...(config.timeoutMs === undefined ? {} : { timeoutMs: config.timeoutMs }), ...(connector === undefined ? {} : { connectorSigner: connector }),
    ...(config.relay === undefined ? {} : { relay: config.relay }) };
  const options: GatewayOptions = config.mode === "per-call"
    ? { ...common, mode: "per-call", tools: config.tools!, ...(config.recordCalls === undefined ? {} : { recordCalls: config.recordCalls }),
        ...(config.storage === undefined ? {} : { storage: config.storage, ...storageFields(config) }), ...(config.role === undefined ? {} : { role: config.role }), ...(config.tenure === undefined ? {} : { tenure: config.tenure }) }
    : { ...common, mode: "exactly-once", storage: config.storage!, operations: config.operations!, ...storageFields(config) };
  const endOf = (row: NonNullable<typeof session>): SessionEnd => { const agent = state.agents.get(row.agentId), agentEnded = agent?.terminated === true; return { at: row.expiresAt, retired: agentEnded || agent?.currentControlEpoch !== row.controlEpoch, ...(agentEnded ? { agentEnded } : {}) }; };
  const gate = config.connector === undefined ? undefined : state.runtimeSessions.get(config.connector.session);
  return { config, options, storage: config.storage, sessionsEnd: ends.length === 0 ? undefined : Math.min(...ends), sessions: { agent: endOf(session), ...(gate === undefined ? {} : { gateway: endOf(gate) }) }, witnessMinimum, amountCaps: amountCapsWithoutEffect(state, config, session.agentId, Date.now()) };
}
