/**
 * The private gateway configuration file (`gateway.json`, 0600): history,
 * owner profile, the runtime session and its key file, storage, upstreams and
 * either exactly-once `operations` or per-call `tools`. The signing scheme is
 * taken from the admitted session; the key must be the session's credential.
 */
import { randomBytes, randomUUID } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, realpathSync, unlinkSync } from "node:fs";
import { basename, dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { keyPairFromPrivateKey, openHistoryStore, signHashWith, type AuthorizationDomain, type ContentHash, type LocalExecutionOptions } from "@ramex-labs/irontrellis";
import { replaceFileSync } from "@ramex-labs/irontrellis/platform";
import { captureData, check, durableCreate, exact, explained, id, isPrivateMode, readPrivate, syncDirectory, type Json, pathField } from "./data.ts";
import { DEFAULT_STORAGE_SLOT, type StorageBinding } from "./storage-generation.ts";
import type { GatewayOptions, Job, PerCallTool } from "./gateway.ts";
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
export type LoadedConfig = Readonly<{ config: GatewayConfigFile; options: GatewayOptions; storage: string | undefined }>;

/** The 0x-prefixed 32-byte private key from an owner-only, unlinked, unshared file. */
export function readKeyFile(path: string): string {
  // Windows has no O_NOFOLLOW: a symbolic link is refused by name first there.
  if (constants.O_NOFOLLOW === undefined) check(!lstatSync(path).isSymbolicLink(), "KEY_UNAVAILABLE", "is a symbolic link");
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  let key: string;
  try {
    const s = fstatSync(fd);
    check(s.isFile() && s.nlink === 1, "KEY_UNAVAILABLE", "is not a regular file with a single link");
    check(isPrivateMode(s.mode), "KEY_UNAVAILABLE", `has mode 0${(s.mode & 0o777).toString(8)}; it must be owner-only (0600)`);
    check(s.size <= 128, "KEY_UNAVAILABLE", "is larger than a private key file can be");
    key = readFileSync(fd, "utf8").trim();
  } finally {
    closeSync(fd);
  }
  check(/^0x[0-9a-fA-F]{64}$/.test(key), "KEY_UNAVAILABLE", "does not hold a 0x-prefixed 32-byte hex private key");
  return key;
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

/** Load the configuration and bind the runtime signer; refuses a key that is not the admitted session's credential. */
export function loadGatewayConfig(path: string): LoadedConfig {
  const config = explained("gateway.json", () => readGatewayConfig(path));
  const state = explained("the history (historyFile):", () => openHistoryStore(config.historyFile, { trust: "CHECKPOINT_RESUME", ...(config.historyId === undefined ? {} : { historyId: config.historyId as ContentHash }) }).state());
  const session = state.runtimeSessions.get(config.session);
  check(session !== undefined, "RUNTIME_NOT_CURRENT", 'the history has no runtime session named by "session"');
  const pair = keyPairFromPrivateKey(session.credentialScheme, session.credentialKeyId, explained("the key file (keyFile)", () => readKeyFile(config.keyFile)));
  check(pair.credential.toLowerCase() === session.credentialAddressKey.toLowerCase(), "KEY_MISMATCH", "the key file does not hold the admitted session's key");
  let connector: Readonly<{ session: string; signHash: ReturnType<typeof signHashWith> }> | undefined;
  if (config.connector !== undefined) {
    const own = state.runtimeSessions.get(config.connector.session);
    check(own !== undefined, "RUNTIME_NOT_CURRENT", 'the history has no runtime session named by "connector.session"');
    const ownPair = keyPairFromPrivateKey(own.credentialScheme, own.credentialKeyId, explained("the connector key file (connector.keyFile)", () => readKeyFile(config.connector!.keyFile)));
    check(ownPair.credential.toLowerCase() === own.credentialAddressKey.toLowerCase(), "KEY_MISMATCH", "the connector key file does not hold the admitted connector session's key");
    connector = { session: config.connector.session, signHash: signHashWith(ownPair) };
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
  return { config, options, storage: config.storage };
}
