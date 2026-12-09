/**
 * Explicit co-signing of a per-reader checkpoint pin (CHECKPOINT-READER-PINS-DESIGN-01 "explicit cosign and independent
 * computation"; Astra-Sec conditions 20261110T162921Z items 1, 3, 4; witness addendum 04's facade sequence; Astra-Sec AMEND
 * 20261110T205237Z items 1 and 2; ruling 20261110T205535Z (b)).
 *
 * The owner key `signer` signs a canonical /2 head attestation of position `p` (default: the snapshot's base) of THIS
 * history, with the head, stateRoot and projectionHead computed here from a complete full replay. Nothing supplied by a
 * caller, another signer or the cache is ever signed. The result is written only to the bounded reader-pin cache: never to
 * `.head`, the history or an anchor log.
 *
 * The facade owns its configuration. It takes exactly {historyFile, signer, position?}: no store options, so no caller can
 * enable rollback acceptance, an unpinned open, inspection, signer substitution or a weaker (or disabled) witness check.
 * Every open is the history's own default validation with trust FULL_REPLAY. The options object is read once (own data
 * properties only, unknown keys refused) and the signer is captured once (keyId, scheme, credential and signHash read one
 * time each), so nothing the caller changes across the await reaches either locked step.
 *
 * Sequence (addendum 04):
 *   1. Outside the lock: renew the history's current required witness view (core's owned renewal: one check, at most one
 *      restart on a binding change, no grace, no lease). Then, under the exclusive writer lock and complete validation:
 *      the identity, the exact head at p, the root and projection head at p, the signer's qualification (owner key at p, in
 *      force at the head, the resume-root rule with M_eff(STATE_CHECKPOINT) = 1), and the full TIP (hash, position,
 *      canonical time) and snapshot generation (base position, stateRoot and the base file's identity). A failure makes NO
 *      signer call.
 *   2. Outside the lock: the captured signer signs the statement of p.
 *   3. Outside the lock, on a FRESH store (the pre-await replay objects are discarded): the same owned renewal.
 *   4. Under the lock, complete validation from that fresh store: the same identity, head, root, projection head,
 *      qualification, tip and snapshot base, and the returned attestation verifies under the file-derived key at p. Only
 *      then is it published to the cache. ANY append while the signer worked (an exact or unrelated one, a policy rotation, a
 *      witness binding change) or a replaced snapshot discards the signature: nothing is published or returned and nothing
 *      is re-signed (READER_PIN_STATE_CHANGED). A renewal failure is its own precise refusal (WITNESS_UNAVAILABLE with the
 *      store's reason). The signer may already have produced a signature; it is simply dropped.
 */
import { statSync } from "node:fs";
import { EngineError } from "./errors.ts";
import { isFormat2 } from "./events.ts";
import { ownerKeyEpochAt, ownerKeyInForce, ownerKeysAt, pinRootFailureFor } from "./owner-keys.ts";
import { addReaderPin, readerPinsPathFor, type ReaderPin, type ReaderPinsWrite } from "./reader-pins.ts";
import { attestHead, verifyHeadAttestation, type Signer } from "./signer.ts";
import { readSnapshotFiles } from "./snapshot.ts";
import { projectionHeadAt, rootAt } from "./state-records.ts";
import { openHistoryStore, type HeadAttestation, type HistoryStore } from "./store.ts";
import type { ContentHash, HistoryHead, ReplayState } from "./types.ts";
import { renewWitnessRead } from "./witness-renewal.ts";

export type CosignReaderPinOptions = Readonly<{
  historyFile: string;
  /** The owner key that signs. It signs only what step 1 computed. Captured once. */
  signer: Signer;
  /** The position to attest; default: the snapshot base. It is computed from the file either way. */
  position?: number;
}>;
export type CosignReaderPinResult = Readonly<{ attestation: ReaderPin; position: number; keyId: string; historyId: ContentHash; cache: ReaderPinsWrite }>;

type Statement = Readonly<{ historyId: ContentHash; head: HistoryHead; stateRoot: ContentHash; projectionHead: ContentHash | null; domain: ReplayState["genesis"]["domain"]; algorithm: ReplayState["hashAlgorithm"] }>;
/** What the publication is bound to besides the statement (ruling (b)): the whole tip and the snapshot base. */
type Binding = Readonly<{ tip: HistoryHead; snapshot: Readonly<{ position: number; stateRoot: string; file: string }> | null }>;
type KeyIdentity = Readonly<{ keyId: string; scheme: string; credential: string }>;

const refuse = (code: string, message: string, detail?: Record<string, unknown>): never => { throw new EngineError(code, message, detail); };
const ALLOWED = new Set(["historyFile", "signer", "position"]);

/** The options, read once through own data properties; anything else is refused before any file is opened. */
function captureOptions(options: unknown): Readonly<{ historyFile: string; signer: Signer; position: number | undefined }> {
  if (options === null || typeof options !== "object" || Array.isArray(options)) refuse("INVALID_INPUT", "cosignReaderPin takes {historyFile, signer, position?}");
  for (const key of Reflect.ownKeys(options as object)) {
    if (typeof key !== "string" || !ALLOWED.has(key)) refuse("INVALID_INPUT", `cosignReaderPin takes only historyFile, signer and position; ${String(key)} is not accepted`, { option: String(key) });
  }
  const own = (key: string): unknown => {
    const d = Object.getOwnPropertyDescriptor(options, key);
    if (d === undefined) return undefined;
    if (!Object.hasOwn(d, "value")) refuse("INVALID_INPUT", `cosignReaderPin option ${key} must be a plain value`, { option: key });
    return d.value;
  };
  const historyFile = own("historyFile"), signer = own("signer"), position = own("position");
  if (typeof historyFile !== "string" || historyFile.length === 0) refuse("INVALID_INPUT", "historyFile must be a path");
  if (position !== undefined && !Number.isSafeInteger(position)) refuse("READER_PIN_POSITION", "position must be an integer", { position: String(position) });
  return Object.freeze({ historyFile: historyFile as string, signer: captureSigner(signer), position: position as number | undefined });
}
/** The signer's identity and callback, read exactly once; the facade never reads the caller's object again. */
function captureSigner(value: unknown): Signer {
  if (value === null || typeof value !== "object") refuse("INVALID_INPUT", "signer must be a signer object");
  const source = value as Signer, keyId = source.keyId, scheme = source.scheme, credential = source.credential, signHash = source.signHash;
  if (typeof keyId !== "string" || typeof scheme !== "string" || typeof credential !== "string" || typeof signHash !== "function") refuse("INVALID_INPUT", "signer needs keyId, scheme, credential and signHash");
  // The signing context (attestHead's {purpose: "head-attestation"}) is passed through unchanged (Astra-Sec 20261110T215055Z):
  // a custody backend logs and checks it.
  return Object.freeze({ keyId, scheme, credential,
    signHash: (hash: Parameters<Signer["signHash"]>[0], context?: Parameters<Signer["signHash"]>[1]) => Reflect.apply(signHash, source, context === undefined ? [hash] : [hash, context]),
  }) as unknown as Signer;
}

/** Why `key` cannot hold a resume root at `position` of `state` (the reader-pin qualification), or undefined. */
function qualificationFailure(state: ReplayState, key: KeyIdentity, position: number): string | undefined {
  const owner = ownerKeysAt(state, position).find((k) => k.keyId === key.keyId && k.scheme === key.scheme && k.credential.toLowerCase() === key.credential.toLowerCase());
  if (owner === undefined) return "NOT_OWNER_KEY_AT_POSITION";
  if (!ownerKeyInForce(state, state.head.position, owner)) return "NOT_IN_FORCE_AT_HEAD";
  const epoch = ownerKeyEpochAt(state.ownerKeyEpochs, position), last = state.ownerKeyEpochs.at(-1);
  if (epoch === undefined || last === undefined) return "NO_EPOCH";
  // The replayed event's time, never a claimed one (ruling (a)).
  return pinRootFailureFor(owner, key as Signer, state.events[position]!.timestamp, epoch, last) === undefined ? undefined : "RESUME_ROOT_RULE";
}

/** Step 1 and step 4 share this: everything the statement rests on, from `state`, with `signer` qualified. */
function computeStatement(state: ReplayState, signer: KeyIdentity, position: number): Statement {
  if (!isFormat2(state.format)) refuse("FORMAT_UNSUPPORTED", "reader pins are /2 attestations: format 2 histories only");
  if (!Number.isSafeInteger(position) || position < 0 || position > state.head.position) refuse("READER_PIN_POSITION", `position ${position} is not in this history (head ${state.head.position})`, { position });
  const historyId = state.eventHistoryHashes[0] as ContentHash, hash = state.eventHistoryHashes[position] as ContentHash | undefined;
  if (hash === undefined) refuse("READER_PIN_POSITION", `no record at position ${position}`, { position });
  const failure = qualificationFailure(state, signer, position);
  if (failure !== undefined) refuse("READER_PIN_NOT_QUALIFIED", `${signer.keyId} cannot hold a resume root at ${position} (${failure})`, { reason: failure, position });
  const stateRoot = rootAt(state, position), projectionHead = projectionHeadAt(state, position);
  if (stateRoot === undefined || projectionHead === undefined) refuse("READER_PIN_POSITION", `no state root at position ${position}`, { position });
  return Object.freeze({ historyId, head: Object.freeze({ hash: hash!, position, canonicalTime: state.events[position]!.timestamp }), stateRoot: stateRoot!, projectionHead: projectionHead ?? null, domain: state.genesis.domain, algorithm: state.hashAlgorithm });
}
/** The tip and the snapshot generation: its base (position, stateRoot) and the base file's identity (a replaced file differs). */
const bindingOf = (state: ReplayState, historyFile: string): Binding => {
  const base = readSnapshotFiles(historyFile)?.base;
  let file = "absent";
  try { const s = statSync(`${historyFile}.state`, { bigint: true }); file = `${s.dev}:${s.ino}:${s.size}:${s.mtimeNs}`; } catch (error) {
    // MR-481: only ENOENT (and ENOTDIR) is "no base file"; a base file that cannot be examined refuses, named: the
    // before/after binding is never blind to a replaced snapshot because the same look failed both times.
    const code = (error as { code?: unknown } | null)?.code;
    if (code !== "ENOENT" && code !== "ENOTDIR") refuse("READ_UNAVAILABLE", `the snapshot base ${historyFile}.state cannot be examined (${String(code ?? "unknown")}); nothing was written`, { path: `${historyFile}.state`, cause: code });
  }
  return Object.freeze({ tip: Object.freeze({ hash: state.head.hash, position: state.head.position, canonicalTime: state.head.canonicalTime }),
    snapshot: base === undefined ? null : Object.freeze({ position: base.position, stateRoot: base.stateRoot, file }) });
};
const sameStatement = (a: Statement, b: Statement): boolean =>
  a.historyId === b.historyId && a.head.hash === b.head.hash && a.head.position === b.head.position && a.head.canonicalTime === b.head.canonicalTime && a.stateRoot === b.stateRoot && a.projectionHead === b.projectionHead;
const sameBinding = (a: Binding, b: Binding): boolean =>
  a.tip.hash === b.tip.hash && a.tip.position === b.tip.position && a.tip.canonicalTime === b.tip.canonicalTime &&
  (a.snapshot === null ? b.snapshot === null : b.snapshot !== null && a.snapshot.position === b.snapshot.position && a.snapshot.stateRoot === b.snapshot.stateRoot && a.snapshot.file === b.snapshot.file);

/**
 * Whether a cache entry is one the reader holding `key` would use as a resume root, judged from a full replay of the file
 * (coverage's "qualified" positions; Astra-Sec 205237Z item 5): the key qualifies at the entry's position, the entry is
 * that key's and verifies under the file-derived keys there, and its head, time, root and projection head equal the
 * recomputed ones. A structural entry that fails any of these is present but not qualified.
 */
export function readerPinQualified(state: ReplayState, key: KeyIdentity, entry: ReaderPin): boolean {
  try {
    if (entry.keyId !== key.keyId || entry.scheme !== key.scheme) return false;
    const statement = computeStatement(state, key, entry.head.position);
    return entry.head.hash === statement.head.hash && entry.head.canonicalTime === statement.head.canonicalTime &&
      entry.stateRoot === statement.stateRoot && entry.projectionHead === statement.projectionHead &&
      verifyHeadAttestation(entry as unknown as HeadAttestation, state.genesis.domain, ownerKeysAt(state, entry.head.position), state.hashAlgorithm);
  } catch { return false; }
}

/** The owned renewal of the store's current required witness view, outside the lock (addendum 04); nothing when current. */
async function renewed(store: HistoryStore): Promise<void> {
  const renewal = renewWitnessRead(store);
  if (renewal !== undefined) await renewal;
}

export async function cosignReaderPin(options: CosignReaderPinOptions): Promise<CosignReaderPinResult> {
  const { historyFile, signer, position: requested } = captureOptions(options);
  const open = (): HistoryStore => openHistoryStore(historyFile, { trust: "FULL_REPLAY" });
  // Step 1: renewal outside the lock, then complete validation under it; nothing signed yet.
  let statement: Statement, binding: Binding, position: number;
  {
    const store = open();
    try {
      await renewed(store);
      ({ statement, binding, position } = store.withExclusiveWriter(() => {
        const state = store.state();
        const base = requested ?? readSnapshotFiles(historyFile)?.base.position;
        if (base === undefined) refuse("READER_PIN_POSITION", "there is no snapshot base to attest; name a position", { reason: "NO_SNAPSHOT" });
        return { statement: computeStatement(state, signer, base!), binding: bindingOf(state, historyFile), position: base! };
      }));
    } finally { store.close(); }
  }
  // Step 2: the captured signer, outside the lock, over exactly the computed statement.
  const attestation = await attestHead(signer, statement.domain, statement.head, statement.algorithm, { stateRoot: statement.stateRoot, projectionHead: statement.projectionHead }) as HeadAttestation;
  // Steps 3 and 4: a fresh store (nothing from before the await is reused), the owned renewal, then the locked recheck.
  const store = open();
  try {
    await renewed(store);
    return store.withExclusiveWriter(() => {
      const state = store.state();
      let now: Statement;
      try { now = computeStatement(state, signer, position); } catch (error) {
        throw new EngineError("READER_PIN_STATE_CHANGED", `the history changed while the signer worked; nothing was published (${(error as Error).message})`, { position });
      }
      const nowBinding = bindingOf(state, historyFile);
      if (!sameStatement(statement, now) || !sameBinding(binding, nowBinding)) {
        throw new EngineError("READER_PIN_STATE_CHANGED", "the history or its snapshot changed while the signer worked; nothing was published", {
          position, tip: binding.tip, tipNow: nowBinding.tip, snapshot: binding.snapshot, snapshotNow: nowBinding.snapshot,
        });
      }
      if (attestation === undefined || attestation.version !== "irontrellis-head-attestation/2" || attestation.keyId !== signer.keyId ||
          !verifyHeadAttestation(attestation, state.genesis.domain, ownerKeysAt(state, position), state.hashAlgorithm)) {
        throw new EngineError("SIGNER_FAILED", "the signer's attestation does not verify under the owner key at that position; nothing was published", { position });
      }
      const cache = addReaderPin(readerPinsPathFor(historyFile), now.historyId, attestation as unknown as ReaderPin);
      return Object.freeze({ attestation: attestation as unknown as ReaderPin, position, keyId: signer.keyId, historyId: now.historyId, cache });
    });
  } finally { store.close(); }
}
