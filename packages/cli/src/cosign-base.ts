/** Independently supplied base history for signer-side checks. Only the caller selects the trusted path. */
import { createHash } from "node:crypto";
import { closeSync, fstatSync, lstatSync, mkdtempSync, openSync, readSync, rmSync, type BigIntStats } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { assertRotationAuthorityAvailable, pendingRotationPathFor, canonicalEncode, MAX_FILE_BYTES, openHistoryStore, ownerKeysAt, parseStrictJson, TRELLIS2_FORMAT,
  parseVerifierKey, suiteFor, verifyHeadAttestationFacts, verifySignedHeadStatement, verifyWitnessReceipt, withProspectiveEvent,
  closeTrustedInput, openTrustedInput, trustedInputHook, trustedInputRefusal,
  type Signer, type ControlAuthorizationEntry, type ReplayState, type SignedHeadStatement, type TrustedInputRefusal, type WitnessReceipt } from "@ramex-labs/irontrellis";
import { readRegularFileSync, writeAllSync } from "@ramex-labs/irontrellis/platform";
import { CliError } from "./cli-error.ts";

export type IndependentBaseSource = Readonly<{ history: string; evidence?: string; witnessKey?: string; requesterKeyId?: string }>;
export type VerifiedBase = Readonly<{
  kind: "independent history" | "owner head attestation" | "owner head statement" | "signed checkpoint" | "witness receipt";
  signers?: readonly { keyId: string; requester: boolean }[];
  replaySource: string;
  source: string; historyId: string; domain: ReplayState["genesis"]["domain"]; head: ReplayState["head"];
}>;

const identity = (s: BigIntStats): string => [s.dev, s.ino, s.size, s.ctimeNs, s.mtimeNs].join("/");
// MR-466 (b): a closed context.reason. LINK and OUTSIDE_PROFILE say what was found; the others keep the sentence as it was.
type BaseReason = "LINK" | "NOT_REGULAR_FILE" | "SIZE" | "UNREADABLE" | "OUTSIDE_PROFILE" | "WRITABLE_BY_OTHERS" | "OWNED_BY_OTHER" | "UNKNOWN";
const unavailableText = (file: string, reason: BaseReason): string => reason === "LINK"
  ? `The independent history at ${file} is reached through a link (the file itself or a folder above it). Give the file's own path, with no link on the way, from your own trusted source.`
  : reason === "WRITABLE_BY_OTHERS"
    ? `The independent history at ${file} can be changed by another account: the file, or the folder holding it, is writable by group or others or owned by another account. Keep your trusted copy in a folder only you can write, from your own trusted source.`
  : reason === "OWNED_BY_OTHER"
    ? `The independent history at ${file} is below a folder owned by another account, which could replace it. Keep your trusted copy where every folder above it belongs to you or root, from your own trusted source.`
  : reason === "OUTSIDE_PROFILE"
    ? `The independent history at ${file} is outside your profile folder: on Windows a trusted base is read only from inside your own profile folder, where no other account can put one. Copy it there from your own trusted source.`
    : `Cannot verify the independent history at ${file}. Select a stable regular file obtained through your own trusted source.`;
// MR-472: when a folder on the path failed the rule, the sentence names it.
const textOf = (file: string, reason: BaseReason, folder: string | undefined): string => folder === undefined ? unavailableText(file, reason) : `${unavailableText(file, reason)} The folder: ${folder}`;
const unavailable = (file: string, reason: BaseReason, folder?: string) => new CliError("COSIGN_BASE_UNAVAILABLE", textOf(file, reason, folder), { reason });
const changed = (file: string) => new CliError("COSIGN_BASE_CHANGED",
  `The independent history at ${file} changed. Refresh your own trusted copy and review the operation again.`);

/** MR-466: a trusted-input refusal as this command's error (each reason a literal, so the refusal table lists it). */
const refusedAs = (file: string, r: TrustedInputRefusal): CliError => r.changed === true ? changed(file)
  : r.reason === "LINK" ? unavailable(file, "LINK", r.at) : r.reason === "NOT_REGULAR_FILE" ? unavailable(file, "NOT_REGULAR_FILE")
    : r.reason === "SIZE" ? unavailable(file, "SIZE") : r.reason === "UNREADABLE" ? unavailable(file, "UNREADABLE")
      : r.reason === "OUTSIDE_PROFILE" ? unavailable(file, "OUTSIDE_PROFILE") : r.reason === "WRITABLE_BY_OTHERS" ? unavailable(file, "WRITABLE_BY_OTHERS", r.at)
        : r.reason === "OWNED_BY_OTHER" ? unavailable(file, "OWNED_BY_OTHER", r.at) : unavailable(file, "UNKNOWN", r.at);
/**
 * MR-476: a raw file-system error (an errno) met on the trusted base's own path while its side files are looked at (the rotation
 * fence, the pending record; before or after the trusted-input rule reads it) is a named refusal, never an internal error: the
 * rule's own answer for that path names the cause (LINK through a link or junction, which Windows does not follow for the
 * standard account that made it: Redirection Guard; UNKNOWN when it cannot be examined); where the rule would open it after all,
 * UNKNOWN (it could not be examined just now). Anything that is not a raw errno is thrown as it is.
 */
function sideFileRefusal(file: string, error: unknown): CliError | undefined {
  const e = error as { code?: unknown; syscall?: unknown } | null;
  if (e === null || typeof e !== "object" || typeof e.syscall !== "string" || typeof e.code !== "string") return undefined;
  const opened = openTrustedInput(file);
  if ("refused" in opened) return refusedAs(file, opened.refused);
  closeTrustedInput(opened.fd);
  return unavailable(file, "UNKNOWN");
}
const guarded = <T>(file: string, run: () => T): T => { try { return run(); } catch (error) { throw sideFileRefusal(file, error) ?? error; } };

/** Check the name as well as the opened inode. Also used after confirmation and before publishing a signature. */
function checkIdentity(file: string, expected: string): void {
  let st: BigIntStats;
  try { st = lstatSync(file, { bigint: true }); } catch { throw changed(file); }
  if (!st.isFile() || identity(st) !== expected) throw changed(file);
}

type SourceSnapshot = Readonly<{ identity: string; sha256: string }>;
const EVIDENCE_LIMIT = 1024 * 1024;

/**
 * Hash one stable descriptor. An initial verification also copies the same chunks for replay. MR-466: the trusted-input rule
 * (core trusted-input.ts): opened once (a link as the file itself is refused by the open, or by name first on Windows), decided
 * on the opened object (POSIX: every folder above it examined, only a system link accepted; Windows: the custody profile rule
 * with a CLEAR ancestry), read only from that handle, and decided again after the read.
 */
function snapshotSource(source: string, limit: number, copy?: string): SourceSnapshot {
  const opened = openTrustedInput(source);
  if ("refused" in opened) throw refusedAs(source, opened.refused);
  const fd = opened.fd;
  try {
    trustedInputHook("opened", source);
    const refused = trustedInputRefusal(source, fd);
    if (refused !== undefined) throw refusedAs(source, refused);
    const st = fstatSync(fd, { bigint: true });
    if (!st.isFile()) throw unavailable(source, "NOT_REGULAR_FILE");
    if (st.size === 0n || st.size > BigInt(limit)) throw unavailable(source, "SIZE");
    const expected = identity(st);
    checkIdentity(source, expected);
    trustedInputHook("checked", source);
    const digest = createHash("sha256");
    const target = copy === undefined ? undefined : openSync(copy, "wx", 0o600);
    try {
      const buffer = Buffer.alloc(128 * 1024);
      let remaining = Number(st.size);
      while (remaining > 0) {
        const n = readSync(fd, buffer, 0, Math.min(buffer.length, remaining), null);
        if (n === 0) throw changed(source);
        const chunk = buffer.subarray(0, n);
        digest.update(chunk);
        if (target !== undefined) writeAllSync(target, chunk);
        remaining -= n;
      }
    } finally { if (target !== undefined) closeSync(target); }
    if (identity(fstatSync(fd, { bigint: true })) !== expected) throw changed(source);
    checkIdentity(source, expected);
    if (trustedInputRefusal(source, fd) !== undefined) throw changed(source);
    return { identity: expected, sha256: digest.digest("hex") };
  } finally { closeTrustedInput(fd); }
}

function recheckSource(path: string, limit: number, expected: SourceSnapshot): void {
  checkIdentity(path, expected.identity);
  const current = snapshotSource(path, limit);
  if (current.identity !== expected.identity || current.sha256 !== expected.sha256) throw changed(path);
}

const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const equal = (a: unknown, b: unknown) => a !== undefined && b !== undefined && canonicalEncode(a) === canonicalEncode(b);
const invalid = (message: string) => new CliError("COSIGN_BASE_EVIDENCE_INVALID", message);

type PublicKey = Pick<Signer, "keyId" | "scheme" | "credential">;
type Evidence = { kind: VerifiedBase["kind"]; keys: PublicKey[]; witness?: PublicKey };
type Participants = { signer: PublicKey; requester: string | undefined; authenticatedRequester?: boolean };

const material = (key: PublicKey) => key.scheme + "/" + suiteFor(key.scheme).normalizeCredential(key.credential);

function verifiedEvidence(raw: unknown, state: ReplayState, witnessKey?: string): Evidence {
  const owner = (id: unknown, position: number) => {
    const key = ownerKeysAt(state, position).find(key => key.keyId === id);
    if (!key) throw invalid("Cannot identify the owner key that signed the base evidence.");
    return key;
  };
  if (!object(raw)) throw invalid("Expected authenticated evidence of the exact base.");
  if (witnessKey !== undefined || raw.version === "irontrellis-witness-receipt/1") {
    if (witnessKey === undefined) throw invalid("Supply the verifier key from your independent witness configuration.");
    const verified = verifyWitnessReceipt(raw, [witnessKey]);
    if (!verified.ok) throw invalid(`The witness receipt failed verification (${verified.reason}).`);
    const { entry } = raw as unknown as WitnessReceipt;
    if (entry.kind !== "HEAD" || entry.historyId !== state.eventHistoryHashes[0] ||
        !equal(entry.signedStatement.statement.domain, state.genesis.domain) || !equal(entry.signedStatement.statement.head, state.head)) {
      throw invalid("The witnessed head must bind the identity, domain and terminal head of the replayed file.");
    }
    const verifier = parseVerifierKey(witnessKey);
    const witness: PublicKey = { keyId: verifier.name + "+" + Buffer.from(verifier.keyHash).toString("hex"),
      scheme: "ed25519", credential: "0x" + Buffer.from(verifier.publicKey).toString("hex") };
    const keys = verifySignedHeadStatement(entry.signedStatement, pos => ownerKeysAt(state, pos)).ok
      ? [owner(entry.signedStatement.keyId, state.head.position), witness] : [witness];
    return { kind: "witness receipt", keys, witness };
  }
  if (raw.type === "STATE_CHECKPOINT") {
    // An independently held checkpoint can be the terminal event or can authenticate the exact head immediately before it.
    const terminal = equal(raw, state.events[state.head.position]);
    if (!object(raw.data) || (!terminal && !(object(raw.data.head) && raw.data.head.hash === state.head.hash &&
        raw.data.head.position === state.head.position && withProspectiveEvent(state, raw).ok)))
      throw invalid("The signed checkpoint must authenticate the replayed file's exact head.");
    const position = terminal ? state.head.position : state.head.position + 1;
    const entries = [raw.data.controlAuthorization, ...(raw.data.additionalControlAuthorizations ?? []) as ControlAuthorizationEntry[]];
    return { kind: "signed checkpoint", keys: entries.map(entry => owner((entry as ControlAuthorizationEntry)?.keyId, position)) };
  }
  if (raw.statement !== undefined) {
    if (!verifySignedHeadStatement(raw, position => ownerKeysAt(state, position)).ok) throw invalid("The owner head statement did not verify.");
    const { statement } = raw as unknown as SignedHeadStatement;
    if (statement.historyId !== state.eventHistoryHashes[0] || !equal(statement.domain, state.genesis.domain) || !equal(statement.head, state.head)) {
      throw invalid("The owner head statement does not name the replayed file's identity, domain and exact head.");
    }
    return { kind: "owner head statement", keys: [owner(raw.keyId, state.head.position)] };
  }
  const a = raw.attestation ?? raw;
  if (raw.attestation !== undefined && (raw.position !== state.head.position || raw.hash !== state.head.hash || raw.canonicalTime !== state.head.canonicalTime)) {
    throw invalid("The independently supplied pin does not name the replayed file's exact head.");
  }
  if (!object(a) || !equal(a.head, state.head) || !verifyHeadAttestationFacts(a, state).valid) {
    throw invalid("The owner head attestation must verify at the exact terminal head, including its state root and projection.");
  }
  return { kind: "owner head attestation", keys: [owner(a.keyId, state.head.position)] };
}

/** A name supplied by the request can identify a conflict, but cannot establish independence by itself. */
function evidenceIdentity(evidence: Evidence, state: ReplayState, participants: Participants, confirmedId?: string) {
  const { requester, signer } = participants;
  const current = ownerKeysAt(state, state.head.position + 1);
  const requesterId = confirmedId ?? requester;
  const requesterKeys = current.filter(key => key.keyId === requesterId);
  if (confirmedId && ((requester && requester !== confirmedId) || !requesterKeys.length))
    throw invalid("The independently identified requester must match an owner at the base and the requester named by the request.");
  const requesterMaterials = new Set(requesterKeys.map(material));
  const isRequester = (key: PublicKey) => key.keyId === requesterId || requesterMaterials.has(material(key));
  const signers = evidence.keys.map(key => ({ keyId: key.keyId, requester: isRequester(key) }));
  const other = evidence.keys.filter(key => !isRequester(key));
  const ownSignature = other.some(key => material(key) === material(signer));
  const distinctKeys = new Set(evidence.keys.map(material));
  const witness = evidence.witness;
  const separateWitness = witness && !isRequester(witness) && !current.some(key => material(key) === material(witness));
  const knownRequester = requesterKeys.length > 0 && (confirmedId !== undefined || participants.authenticatedRequester);
  if (!other.length || !(ownSignature || distinctKeys.size > 1 || separateWitness || knownRequester)) {
    const labels = signers.map(key => key.keyId + (key.requester ? " (requester)" : "")).join(", ");
    throw new CliError("COSIGN_BASE_EVIDENCE_NOT_INDEPENDENT",
      `Cannot establish an independent base from ${evidence.kind} signed by ${labels}. Use your own signed pin or --trusted-history replica, a pinned witness receipt, an independently signed checkpoint, or another owner's statement. For a third owner's statement, identify the requester independently with --requester-key-id.`,
      { kind: evidence.kind, signers });
  }
  return signers;
}

export function describeBase(base: VerifiedBase): string {
  const signers = base.signers?.map(key => key.keyId + (key.requester ? " (requester)" : "")).join(", ");
  return base.kind + (signers ? " signed by " + signers : "") + " from " + base.source;
}

/** Replay only the selected bytes. Side files supplied alongside a history cannot contribute trust. */
export function withIndependentHistory<T>(input: IndependentBaseSource, inspect: (state: ReplayState, base: VerifiedBase) => T, participants?: Participants):
    Readonly<{ result: T; recheck: () => void }> {
  const replaySource = resolve(input.history), source = input.evidence === undefined ? replaySource : resolve(input.evidence);
  const dir = mkdtempSync(join(tmpdir(), "irontrellis-cosign-base-"));
  try {
    const copy = join(dir, "base.jsonl");
    guarded(replaySource, () => assertRotationAuthorityAvailable(replaySource)); // MR-476: a raw errno there is a named refusal
    const pendingFile = pendingRotationPathFor(replaySource);
    const pendingIdentity = (): string | undefined => {
      const info = guarded(replaySource, () => lstatSync(pendingFile, { bigint: true, throwIfNoEntry: false }));
      if (info && !info.isFile()) throw unavailable(pendingFile, "NOT_REGULAR_FILE");
      return info && identity(info);
    };
    const pendingBefore = pendingIdentity();
    const expected = snapshotSource(replaySource, MAX_FILE_BYTES, copy);
    let evidence: unknown, evidenceSnapshot: SourceSnapshot | undefined;
    if (input.evidence !== undefined) {
      const artifact = join(dir, "evidence.json");
      evidenceSnapshot = snapshotSource(source, EVIDENCE_LIMIT, artifact);
      try { evidence = parseStrictJson(readRegularFileSync(artifact, "utf8")); }
      catch { throw invalid("The independently supplied evidence is not a valid JSON document."); }
    }
    const store = openHistoryStore(copy, { inspect: true, witness: false, allowUnpinned: true });
    try {
      const state = store.state();
      const historyId = state.eventHistoryHashes[0];
      if (state.format !== TRELLIS2_FORMAT || historyId === undefined) throw unavailable(source, "UNREADABLE");
      const proof = input.evidence === undefined ? undefined : verifiedEvidence(evidence, state, input.witnessKey);
      const signers = proof && (participants ? evidenceIdentity(proof, state, participants, input.requesterKeyId)
        : proof.keys.map(key => ({ keyId: key.keyId, requester: false })));
      const recheck = () => {
        guarded(replaySource, () => assertRotationAuthorityAvailable(replaySource));
        recheckSource(replaySource, MAX_FILE_BYTES, expected);
        if (pendingIdentity() !== pendingBefore) throw changed(pendingFile);
        if (evidenceSnapshot !== undefined) recheckSource(source, EVIDENCE_LIMIT, evidenceSnapshot);
      };
      guarded(replaySource, () => assertRotationAuthorityAvailable(replaySource, state));
      recheck();
      const result = inspect(state, { source, replaySource, kind: proof?.kind ?? "independent history", ...(signers ? { signers } : {}), historyId, domain: state.genesis.domain, head: state.head });
      recheck();
      return { result, recheck };
    } finally { store.close(); }
  } finally { rmSync(dir, { recursive: true, force: true }); }
}
