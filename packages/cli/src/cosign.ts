/**
 * ROADMAP-RC3 1.1(b): co-signing from the command line.
 *
 * `--cosign-dir <dir>` (with `--cosign-timeout`) makes an owner-write command collect the other owners' signatures
 * for every control event that needs more than this handle's key: it writes `<event>.prepared.json` into the
 * directory, prints the `irontrellis cosign` line for the others, waits (without the writer lock) for their entry
 * files, verifies each one, and then submits. `irontrellis cosign <prepared.json> --key <file>` is the co-signer's
 * side: it recomputes the challenge from the prepared event, shows what is signed, and writes one entry file.
 *
 * Safety (Coordinator and Astra, 1.1(b) review): the directory must be the user's own and not group- or
 * world-writable; files are created atomically (temporary file, then a no-clobber link); entries are read only as
 * regular files, never through a symbolic link, never blocking on a FIFO, with size, count and polling bounds; every
 * entry is verified against the prepared event's eligible keys and a bad one is refused by name, never skipped; a
 * file that is still being written is told apart from a malformed one; no key material is printed or written; records
 * carry the command's name (a reviewed identifier), never its command line. The timeout is one deadline for the whole
 * command (a multi-step operation shares it).
 */
import { closeSync, constants, fstatSync, fsyncSync, linkSync, lstatSync, openSync, readdirSync, readSync, unlinkSync } from "node:fs";
import { ownerOnlyModeEnforced, writeAllSync, type PlatformOption } from "@ramex-labs/irontrellis/platform";
import { isUtf8 } from "node:buffer";
import { createHash, randomUUID } from "node:crypto";
import { basename, dirname, join, resolve } from "node:path";
import {
  type AnchorDisclosure, approveAnchorDisclosure, anchorApprovalQuorum, anchorRecordVisits, anchorRoundSigners, approveWitnessDisclosure, outstandingWitnessApprovals, signWitnessRequester, verifyWitnessRequester, witnessDisclosureInput, witnessDisclosureSigners,
  type ReplayState, type WitnessDisclosureRequest, type WitnessDisclosureInput,
  authorizeControlEvent, canonicalEncode, witnessAddSigningRounds, witnessLossSigningRounds, counterpartyRebindSigningRounds, nextKeyCommitmentSigningRounds, ownerRotationSigningRounds, recoveryDispositionSigningRounds, recoveryDispositionLocalKeys, recoveryRequester, rotationDispositionLocalKeys, ownerKeysAt, ownerPolicyAt, withProspectiveEvent, controlAuthorizationChallenge, controlAuthorizationHash, controlEffectHash, controlRuleAt, eligibleSigners, isControlEvent, isEventType, loadNextOwnerKeyFile, loadOwnerKeyFile, strictJsonProblem, suiteFor,
  type CanonicalEvent, type ControlAuthorizationEntry, type ControlAuthorizer, type PreparedControlEvent, type Signer, EngineError, IronTrellisError,
} from "@ramex-labs/irontrellis";
import { withIndependentHistory, type IndependentBaseSource, type VerifiedBase } from "./cosign-base.ts";
import { withFields } from "./refusal-text.ts";
import { checkOperationRound, operationCommand, operationRounds, type OperationRound, OPERATION_REQUEST_VERSION, OPERATION_REPLY_VERSION } from "./cosign-operation.ts";
import { CliError } from "./cli-error.ts";

export const COSIGN_PREPARED_VERSION = "irontrellis-cosign-prepared/1";
export const COSIGN_ENTRY_VERSION = "irontrellis-cosign-entry/1";
export const COSIGN_DEFAULT_TIMEOUT_MS = 60 * 60 * 1000;
export const COSIGN_MAX_TIMEOUT_MS = 24 * 60 * 60 * 1000;
const MAX_PREPARED_BYTES = 1024 * 1024, MAX_ENTRY_BYTES = 4096, MAX_DIR_NAMES = 4096, POLL_MS = 1000, MAX_ENTRIES_PER_EVENT = 64;

/** `--cosign-timeout`: `<n>ms|s|m|h`, at most 24 h (longer waits belong to a later prepare/submit pair). */
export function cosignTimeoutMs(text: string | undefined): number {
  if (text === undefined) return COSIGN_DEFAULT_TIMEOUT_MS;
  const m = /^([1-9][0-9]{0,8})(ms|s|m|h)$/.exec(text);
  if (m === null) throw new CliError("USAGE", `--cosign-timeout: ${text} is not a duration such as 30m or 2h`);
  const ms = Number(m[1]) * ({ ms: 1, s: 1000, m: 60_000, h: 3_600_000 } as const)[m[2] as "ms" | "s" | "m" | "h"];
  if (ms > COSIGN_MAX_TIMEOUT_MS) throw new CliError("USAGE", "--cosign-timeout: at most 24h");
  return ms;
}

/** The co-sign directory: an existing directory of this user's, not a symbolic link, not group- or world-writable. MR-436 F-B:
 * the mode bits are checked only where they mean anything (ownerOnlyModeEnforced, as the signer's checks do); on Windows the
 * folder's ACL is the operator's (docs/PLATFORMS.md section 3), and the other checks stay. */
export function checkCosignDir(dir: string, options?: PlatformOption): string {
  const path = resolve(dir);
  let st: ReturnType<typeof lstatSync>;
  try { st = lstatSync(path); } catch { throw withFields(new CliError("COSIGN_DIR_UNSAFE", "--cosign-dir: no such directory (create it, mode 0700)", { reason: "MISSING" }), { cosignDir: dir }); }
  if (st.isSymbolicLink()) throw withFields(new CliError("COSIGN_DIR_UNSAFE", "--cosign-dir: is a symbolic link", { reason: "SYMLINK" }), { cosignDir: dir });
  if (!st.isDirectory()) throw withFields(new CliError("COSIGN_DIR_UNSAFE", "--cosign-dir: is not a directory", { reason: "NOT_A_DIRECTORY" }), { cosignDir: dir });
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) throw withFields(new CliError("COSIGN_DIR_UNSAFE", "--cosign-dir: belongs to another user", { reason: "NOT_OWNER" }), { cosignDir: dir });
  if (ownerOnlyModeEnforced(options) && (st.mode & 0o022) !== 0) throw withFields(new CliError("COSIGN_DIR_UNSAFE", "--cosign-dir: is group- or world-writable (chmod 0700 it)", { reason: "WRITABLE_BY_OTHERS" }), { cosignDir: dir });
  return path;
}

export function privateOperationDir(dir: string, options?: PlatformOption): string {
  const path = checkCosignDir(dir, options);
  if (ownerOnlyModeEnforced(options) && (lstatSync(path).mode & 0o077) !== 0) throw new CliError("COSIGN_DIR_UNSAFE", "Use a private directory (mode 0700) for operation requests.");
  return path;
}

const safeName = (value: string): string => value.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 96);
/** The file-name stem of one prepared event: its id made safe, and 12 hex digits of its challenge hash. */
export const preparedStem = (eventId: string, challengeHash: string): string => `${safeName(eventId)}.${challengeHash.slice(2, 14)}`;

/** Creates `dir/name` atomically and never over an existing file (temporary file, fsync, then a no-clobber link). */
function writeNoClobber(dir: string, name: string, text: string, beforePublish?: () => void): string {
  const target = join(dir, name), temporary = join(dir, `.tmp-${randomUUID()}`);
  const fd = openSync(temporary, "wx", 0o600);
  try { writeAllSync(fd, text); fsyncSync(fd); } finally { closeSync(fd); }
  try { beforePublish?.(); linkSync(temporary, target); } catch (error) {
    try { unlinkSync(temporary); } catch { /* gone */ }
    if ((error as { code?: unknown }).code === "EEXIST") throw withFields(new CliError("COSIGN_FILE_EXISTS", "the file exists already; nothing was overwritten", { file: target }), { file: target });
    throw error;
  }
  try { unlinkSync(temporary); } catch { /* gone */ }
  return target;
}

type RegularRead = Readonly<{ publishing?: boolean; privateFile?: boolean; text?: string; problem?: string; size: number; mtimeMs: number }>;
/** A regular file read without following a symbolic link or blocking on a FIFO, at most `max` bytes. */
export function readRegular(path: string, max: number, options?: PlatformOption): RegularRead {
  // An independent publisher briefly has two links to the new inode. Never use a
  // snapshot from that interval. Reopen and apply every ordinary check afresh.
  let read = readRegularOnce(path, max, options);
  for (let i = 0; read.publishing && i < 3; i++) {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2);
    read = readRegularOnce(path, max, options);
  }
  return read;
}

function readRegularOnce(path: string, max: number, options?: PlatformOption): RegularRead {
  let link: ReturnType<typeof lstatSync>;
  try { link = lstatSync(path); } catch { return { problem: "disappeared while it was read", size: 0, mtimeMs: 0 }; }
  if (link.isSymbolicLink()) return { problem: "is a symbolic link", size: 0, mtimeMs: 0 };
  if (!link.isFile()) return { problem: "is not a regular file", size: 0, mtimeMs: 0 };
  let fd: number;
  try { fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); } catch { return { problem: "cannot be opened as a regular file", size: 0, mtimeMs: 0 }; }
  try {
    const before = fstatSync(fd, { bigint: true });
    const st = fstatSync(fd);
    if (!st.isFile()) return { problem: "is not a regular file", size: 0, mtimeMs: 0 };
    if (st.size > max) return { problem: `is larger than ${max} bytes`, size: st.size, mtimeMs: st.mtimeMs };
    const buffer = Buffer.alloc(st.size);
    let read = 0;
    while (read < st.size) { const n = readSync(fd, buffer, read, st.size - read, read); if (n === 0) break; read += n; }
    const after = fstatSync(fd, { bigint: true }), named = lstatSync(path, { bigint: true, throwIfNoEntry: false });
    const privateFile = isUtf8(buffer.subarray(0, read)) && named?.isFile() === true && after.nlink === 1n && after.dev === named.dev && after.ino === named.ino &&
      after.ctimeNs === named.ctimeNs && after.mtimeNs === named.mtimeNs && after.size === BigInt(read) && before.ctimeNs === after.ctimeNs &&
      before.mtimeNs === after.mtimeNs && (!ownerOnlyModeEnforced(options) || (after.mode & 0o077n) === 0n) && (!process.getuid || Number(after.uid) === process.getuid());
    const publishing = !privateFile && (before.nlink === 2n || after.nlink === 2n) &&
      after.dev === named?.dev && after.ino === named?.ino;
    return { publishing, privateFile, text: buffer.subarray(0, read).toString("utf8"), size: st.size, mtimeMs: st.mtimeMs };
  } finally { closeSync(fd); }
}

/** Check the original text before any parsed member can supply the signer's or collector's decision. */
function requireUnambiguousJson(text: string, file: string, code: "COSIGN_ENTRY_INVALID" | "COSIGN_PREPARED_INVALID"): void {
  const problem = strictJsonProblem(text, undefined, true);
  if (problem) {
    const message = problem.code === "DUPLICATE_KEY" ? "contains a repeated JSON member name" : "cannot be validated within the JSON format limits";
    throw new CliError(code, `${file}: ${message}`, { file, reason: problem.code });
  }
}

export type DirectoryAuthorizerOptions = Readonly<{
  dir: string; deadline: number; monotonicDeadline?: number; historyId: string; commandId: string; ownKeyId?: string; log: (line: string) => void; pollMs?: number;
}>;
/** Both the added key and a retained requester can sign under the incoming policy. */
function roundLocalKeys(op: OperationRound | undefined, requester: string | undefined,
  signers: PreparedControlEvent["signers"], required: number): readonly string[] {
  if (op && operationCommand(op) === "irontrellis owner recover") {
    const initial = op.initialRecovery ?? op.signedPrefix[0]!;
    if (op.ordinal === 1) return [...(initial.data.controlAuthorization ? [(initial.data.controlAuthorization as ControlAuthorizationEntry).keyId] : []),
      ...((initial.data.additionalControlAuthorizations ?? []) as readonly ControlAuthorizationEntry[]).map(entry => entry.keyId)];
    return recoveryDispositionLocalKeys(initial, signers, required);
  }
  if (!requester) return [];
  if (op?.anchorRecord || op?.effects[0]?.type === "WITNESSES_UNBOUND" || op?.effects[0]?.type === "WITNESSES_BOUND")
    return signers.some(key => key.keyId === requester && key.counts && (required > 1 || key.class === "HUMAN")) ? [requester] : [];
  if (!op || op.ordinal === 1 || operationCommand(op) !== "irontrellis owner rotate-key") return [requester];
  const keys = op.effects[0]!.data.ownerKeys as readonly { keyId: string }[];
  return rotationDispositionLocalKeys(signers, required, requester, keys.at(-1)!.keyId);
}
function checkLegacyRequest(event: Pick<CheckedPrepared["event"], "type" | "data">, hasOperation: boolean): void {
  if (hasOperation || (event.type === "OVERRIDE_DISPOSITION_RECORDED" && event.data.recordedFrom !== "LOG_IMPORT"))
    throw new CliError("COSIGN_OPERATION_INVALID",
      "This event requires a version 2 operation request. Prepare the complete operation and review it against independently trusted history.",
      { reason: "OPERATION_FORMAT_REQUIRED" });
}

/**
 * The `--cosign-dir` authorizer: one prepared file per control event, then entries until the count is met (this
 * handle's own signature counts when its key is an eligible, counting signer) or the command's deadline passes.
 */
export function directoryAuthorizer(o: DirectoryAuthorizerOptions): ControlAuthorizer {
  const monotonicDeadline = o.monotonicDeadline ?? (performance.now() + Math.max(0, o.deadline - Date.now()));
  const remainingMs = () => Math.min(o.deadline - Date.now(), monotonicDeadline - performance.now());
  const checkRound = operationRounds();
  const collect = async (prepared: PreparedControlEvent): Promise<readonly ControlAuthorizationEntry[]> => {
    if (remainingMs() <= 0) {
      throw new CliError("COSIGN_TIMEOUT", "The co-signing deadline passed before this request could be published.", { eventId: prepared.event.id });
    }
    const op = prepared.operation;
    if (!op) checkLegacyRequest(prepared.event, false);
    const domain = prepared.challenge.domain;
    const recovery = op && operationCommand(op) === "irontrellis owner recover";
    const requester = recovery ? recoveryRequester(op.initialRecovery ?? op.signedPrefix[0]!) : o.ownKeyId;
    if (op) {
      privateOperationDir(o.dir);
      if (!requester) throw new CliError("COSIGN_OPERATION_INVALID", "An operation request must identify the requesting owner key.");
      checkOperationRound(op, prepared.event, o.deadline);
      checkRound(op, o.historyId, domain);
    }
    const stem = op ? `operation.${op.operationId}.${op.ordinal}.${op.requestId}` : preparedStem(prepared.event.id, prepared.challengeHash);
    const doc = {
      version: op ? OPERATION_REQUEST_VERSION : COSIGN_PREPARED_VERSION, commandId: op ? operationCommand(op) : o.commandId, historyId: o.historyId, domain,
      ...(!op && requester ? { requesterKeyId: requester } : {}),
      ...(op ? { operation: { requesterKeyId: requester, operationId: op.operationId, requestId: op.requestId, ordinal: op.ordinal, totalRounds: op.effects.length,
        deadline: op.deadline, baseHead: op.baseHead, effects: op.effects, signedPrefix: op.signedPrefix, ...(op.anchorRecord ? { anchorRecord: op.anchorRecord } : {}), ...(op.witnessDisclosure ? { witnessDisclosure: op.witnessDisclosure } : {}), ...(op.lossWitnesses ? { lossWitnesses: op.lossWitnesses } : {}), ...(op.initialRecovery ? { initialRecovery: op.initialRecovery } : {}), ...(op.remoteProofs ? { remoteProofs: op.remoteProofs } : {}) } } : {}),
      previousHead: { hash: prepared.previousHead.hash, position: prepared.previousHead.position, canonicalTime: prepared.previousHead.canonicalTime },
      event: prepared.event, challenge: prepared.challenge, challengeHash: prepared.challengeHash, required: prepared.required,
      signers: prepared.signers.map((s) => ({ keyId: s.keyId, scheme: s.scheme, credential: s.credential, class: s.class, counts: s.counts })),
      // A recovery (ROADMAP-RC3 1.1(c)): keys that signed in the asking process, and revealed committed next keys that must sign.
      ...(prepared.signed === undefined ? {} : { signed: prepared.signed }), ...(prepared.mustSign === undefined || prepared.mustSign.length === 0 ? {} : { mustSign: prepared.mustSign }),
      createdAt: new Date().toISOString(), expiresAt: new Date(o.deadline).toISOString(),
    };
    const text = `${JSON.stringify(doc, null, 2)}\n`;
    if (op && Buffer.byteLength(text) > MAX_PREPARED_BYTES) throw new CliError("COSIGN_OPERATION_INVALID", "The operation exceeds the request file size limit.");
    const digest = op ? sha256Text(text) : undefined;
    const file = writeNoClobber(o.dir, `${stem}.prepared.json`, text, op ? () => {
      if (remainingMs() <= 0) throw new CliError("COSIGN_TIMEOUT", "The operation deadline passed before the request could be published.");
    } : undefined);
    if (op) o.log(`Operation ${op.operationId}, round ${op.ordinal} of ${op.effects.length}.`);
    // The keys that already signed: the asking process's (a recovery lists them), else this command's own key.
    const signedHere = prepared.signed ?? roundLocalKeys(op, requester, prepared.signers, prepared.required);
    const countedHere = prepared.signers.filter(key => signedHere.includes(key.keyId) && key.counts &&
      (op?.effects[0]?.type !== "OWNER_KEYS_ROTATED" || prepared.required > 1 || key.class === "HUMAN"));
    const need = Math.max(0, prepared.required - (requester === undefined && !prepared.signed ? 1 : countedHere.length));
    const needsHuman = !!op?.anchorRecord || op?.effects[0]?.type === "WITNESSES_BOUND" || op?.effects[0]?.type === "WITNESSES_UNBOUND" || op && op.ordinal > 1 && ["irontrellis owner rotate-key", "irontrellis owner recover"].includes(operationCommand(op));
    const mustSign = op?.ordinal === 1 && op.remoteProofs ? op.remoteProofs : prepared.mustSign ?? [];
    o.log(`co-signatures needed for ${prepared.event.type} (${prepared.event.id}): ${need} more of ${prepared.required}${mustSign.length === 0 ? "" : `, and ${mustSign.join(", ")} (revealed committed next keys: each must sign, its signature is its proof of possession)`}; waiting until ${doc.expiresAt}`);
    // An operation is refused without the co-signer's own copy (COSIGN_BASE_REQUIRED), so the line names it.
    const own = op ? " --trusted-history <their own copy of this history, not one from you>" : "";
    o.log(`  each other owner runs: irontrellis cosign ${file} --key <their owner key file>${own}`);
    if (mustSign.length > 0) o.log(`  each revealed next key runs: irontrellis cosign ${file} --key <its next-key file or reference>${own}`);
    o.log(`  on another account or computer: they sign a copy of that file, under the same name, in a private folder of their own; put their answer here, owned by you and private (0600), as ${join(o.dir, `${stem}.<key id>.entry.json`)}${op ? "; do the same with the request of every further round" : ""}`);
    if (op) o.log(`  ${STAY_OPEN}`);
    const malformed = new Map<string, { size: number; mtimeMs: number; polls: number }>();
    for (;;) {
      const names = readdirSync(o.dir);
      if (names.length > MAX_DIR_NAMES) throw new CliError("COSIGN_DIR_UNSAFE", `--cosign-dir: more than ${MAX_DIR_NAMES} entries`, { reason: "TOO_MANY_FILES" });
      const candidates = names.filter((n) => n.startsWith(`${stem}.`) && n.endsWith(".entry.json")).sort();
      if (candidates.length > MAX_ENTRIES_PER_EVENT) throw new CliError("COSIGN_ENTRY_INVALID", `more than ${MAX_ENTRIES_PER_EVENT} entry files for ${prepared.event.id}`, { reason: "TOO_MANY_ENTRIES" });
      const entries = new Map<string, ControlAuthorizationEntry>();
      for (const name of candidates) {
        const bad = (reason: string, why: string): never => { throw new CliError("COSIGN_ENTRY_INVALID", `${name}: ${why}; nothing of ${prepared.event.id} was written`, { file: name, reason }); };
        const read = readRegular(join(o.dir, name), MAX_ENTRY_BYTES);
        if (op && !read.privateFile) bad("UNSAFE_REPLY", "must be a stable, privately owned regular file");
        if (read.problem !== undefined) bad("NOT_A_REGULAR_FILE", read.problem);
        let value: Record<string, unknown>;
        try { value = JSON.parse(read.text!) as Record<string, unknown>; } catch {
          // Still being written (its size or time changed since the last look) is read again; malformed for three looks is refused.
          const before = malformed.get(name), stable = before !== undefined && before.size === read.size && before.mtimeMs === read.mtimeMs;
          const polls = stable ? before.polls + 1 : 1;
          if (polls >= 3) bad("MALFORMED", "is not a JSON entry (unchanged for three reads)");
          malformed.set(name, { size: read.size, mtimeMs: read.mtimeMs, polls });
          continue;
        }
        requireUnambiguousJson(read.text!, name, "COSIGN_ENTRY_INVALID");
        malformed.delete(name);
        if (value === null || typeof value !== "object" || Array.isArray(value) || value.version !== (op ? OPERATION_REPLY_VERSION : COSIGN_ENTRY_VERSION)) bad("MALFORMED", "has an unexpected reply format");
        if (op && (value.operationId !== op.operationId || value.requestId !== op.requestId || value.ordinal !== op.ordinal ||
            value.requestSha256 !== digest)) bad("WRONG_ROUND", "does not match this operation, round and exact request");
        if (op && Object.keys(value).some(key => !["version", "eventId", "challengeHash", "keyId", "signature", "operationId", "requestId", "ordinal", "requestSha256"].includes(key)))
          bad("UNEXPECTED_FIELD", "contains an undeclared reply field");
        if (value.eventId !== prepared.event.id || value.challengeHash !== prepared.challengeHash) bad("WRONG_EVENT", "signs another prepared event");
        if (typeof value.keyId !== "string" || typeof value.signature !== "string" || !/^0x[0-9a-f]{2,1024}$/.test(value.signature)) bad("MALFORMED", "has no keyId or signature");
        const signer = prepared.signers.find((s) => s.keyId === value.keyId);
        if (signer === undefined) bad("NOT_ELIGIBLE", `${String(value.keyId)} is not an owner key that may sign this event`);
        if ((!op && value.keyId === o.ownKeyId) || signedHere.includes(value.keyId as string)) bad("DUPLICATE_SIGNER", "is signed by a key that already signed in this command");
        if (entries.has(value.keyId as string)) bad("DUPLICATE_SIGNER", `${String(value.keyId)} signed twice`);
        let valid = false;
        try { valid = suiteFor(signer!.scheme).verify(prepared.challengeHash, value.signature as `0x${string}`, signer!.credential); } catch { valid = false; }
        if (!valid) bad("BAD_SIGNATURE", `the signature of ${String(value.keyId)} does not verify over this event's challenge`);
        entries.set(value.keyId as string, Object.freeze({ keyId: value.keyId as string, signature: value.signature as `0x${string}` }));
      }
      const counting = [...entries.keys()].filter((k) => prepared.signers.some((s) => s.keyId === k && s.counts)).length;
      const missing = mustSign.filter((k) => !entries.has(k));
      const remaining = remainingMs();
      if (remaining <= 0) {
        try { writeNoClobber(o.dir, `${stem}.expired`, `${new Date().toISOString()}\n`); } catch { /* marked already */ }
        throw new CliError("COSIGN_TIMEOUT", `${prepared.event.type} (${prepared.event.id}): the deadline ${doc.expiresAt} has passed; ${counting} of ${need} co-signatures were found${missing.length === 0 ? "" : `, and ${missing.join(", ")} (which must sign) did not`}; nothing of this event was written (the prepared file stays, marked .expired)`, { eventId: prepared.event.id, received: counting, needed: need, missing });
      }
      const humanPresent = !needsHuman || countedHere.some(key => key.class === "HUMAN") ||
        prepared.signers.some(key => entries.has(key.keyId) && key.counts && key.class === "HUMAN");
      if (counting >= need && humanPresent && missing.length === 0) return Object.freeze([...entries.values()]);
      await new Promise((r) => setTimeout(r, Math.min(o.pollMs ?? POLL_MS, Math.max(1, remaining))));
    }
  };
  return Object.assign(collect, { operationDeadline: o.deadline, operationMonotonicDeadline: monotonicDeadline });
}

/** What a prepared file holds after its challenge was recomputed and matched (the context itself is not verified). */
export type CheckedPrepared = Readonly<{
  doc: Record<string, unknown>; event: { id: string; type: string; timestamp: number; data: Record<string, unknown> }; challengeHash: string; stem: string;
  /** The SHA-256 of the exact bytes this check read: everything shown, confirmed, signed and reported comes from them (Astra 193800Z). */
  snapshotSha256: string;
  verifiedBase?: VerifiedBase;
  reviewedKey?: Pick<Signer, "scheme" | "credential">;
  operation?: OperationRound & { totalRounds: number; requesterKeyId: string };
  directoryRounds?: readonly number[];
  outgoingOwners?: readonly string[];
  commitmentPolicies?: Readonly<{ outgoing: unknown; incoming: unknown }>;
}>;
/** Reads a prepared file ONCE (a regular file, no symlink, size-capped) and returns its bytes as text. */
function readPreparedOnce(path: string): string {
  const read = readRegular(path, MAX_PREPARED_BYTES);
  if (read.problem !== undefined) throw withFields(new CliError("COSIGN_PREPARED_INVALID", `the prepared file: ${read.problem}`, { reason: "NOT_A_REGULAR_FILE" }), { path });
  const text = read.text!;
  if (!read.privateFile) {
    let version: unknown;
    try { version = JSON.parse(text)?.version; } catch { /* the parser reports malformed JSON */ }
    if (version === OPERATION_REQUEST_VERSION) throw new CliError("COSIGN_PREPARED_INVALID", "An operation request must be a stable, privately owned regular file.");
  }
  return text;
}
const sha256Text = (text: string): string => createHash("sha256").update(text, "utf8").digest("hex");
/** Reads a prepared file and recomputes its `/2` challenge from its event, domain and previous head. */
export function checkPrepared(path: string): CheckedPrepared {
  return checkPreparedText(path, readPreparedOnce(path));
}
/** The same check over bytes already read: no second read of the file. */
function checkPreparedText(path: string, text: string): CheckedPrepared {
  let doc: Record<string, unknown>;
  try { doc = JSON.parse(text) as Record<string, unknown>; } catch { throw withFields(new CliError("COSIGN_PREPARED_INVALID", "the prepared file: not JSON", { reason: "MALFORMED" }), { path }); }
  requireUnambiguousJson(text, path, "COSIGN_PREPARED_INVALID");
  if (doc === null || typeof doc !== "object" || (doc.version !== COSIGN_PREPARED_VERSION && doc.version !== OPERATION_REQUEST_VERSION)) throw withFields(new CliError("COSIGN_PREPARED_INVALID", `the prepared file: not an ${COSIGN_PREPARED_VERSION} file`, { reason: "MALFORMED" }), { path });
  const event = doc.event as CheckedPrepared["event"], previous = doc.previousHead as { hash?: unknown; position?: unknown } | undefined;
  if (event === null || typeof event !== "object" || typeof event.id !== "string" || typeof event.type !== "string" || typeof event.timestamp !== "number" || event.data === null || typeof event.data !== "object" ||
    previous === undefined || typeof previous.hash !== "string" || typeof previous.position !== "number" || typeof doc.challengeHash !== "string") {
    throw withFields(new CliError("COSIGN_PREPARED_INVALID", "the prepared file: incomplete prepared event", { reason: "MALFORMED" }), { path });
  }
  if (doc.version === COSIGN_PREPARED_VERSION) checkLegacyRequest(event, Object.hasOwn(doc, "operation"));
  let challenge: unknown, hash: string;
  try {
    const input = {
      domain: doc.domain as never, eventId: event.id, eventType: event.type as never, timestamp: event.timestamp,
      previousHead: { hash: previous.hash as `0x${string}`, position: previous.position }, effectHash: controlEffectHash(event as never, "sha256"),
    };
    challenge = controlAuthorizationChallenge(input);
    hash = controlAuthorizationHash(input, "sha256");
  } catch (error) { throw withFields(new CliError("COSIGN_PREPARED_INVALID", `the prepared file: its challenge cannot be recomputed (${String((error as { code?: unknown } | null)?.code ?? "invalid")})`, { reason: "UNCOMPUTABLE" }), { path }); }
  if (hash !== doc.challengeHash || canonicalEncode(challenge as never) !== canonicalEncode(doc.challenge as never)) {
    throw withFields(new CliError("COSIGN_PREPARED_INVALID", `the prepared file: the challenge recomputed from the event, domain and previous head (${hash}) is not the one in the file; nothing was signed`, { reason: "CHALLENGE_MISMATCH", recomputed: hash, header: doc.challengeHash }), { path });
  }
  if (doc.version === OPERATION_REQUEST_VERSION) {
    const op = doc.operation as NonNullable<CheckedPrepared["operation"]>;
    checkOperationRound(op, event as CanonicalEvent, Date.parse(String(doc.expiresAt)));
    if (doc.commandId !== operationCommand(op) || op.totalRounds !== op.effects.length || typeof op.requesterKeyId !== "string" || !op.requesterKeyId ||
        Object.keys(op).some(k => !["operationId", "requestId", "ordinal", "totalRounds", "deadline", "baseHead", "effects", "signedPrefix", "requesterKeyId", "initialRecovery", "remoteProofs", "lossWitnesses", "witnessDisclosure", "anchorRecord"].includes(k)) ||
        Object.keys(doc).some(k => !["version", "commandId", "historyId", "domain", "operation", "previousHead", "event", "challenge", "challengeHash", "required", "signers", "createdAt", "expiresAt"].includes(k)))
      throw new CliError("COSIGN_OPERATION_INVALID", "The operation request contains an unexpected field or round count.");
    return { doc, event, challengeHash: hash, operation: op, stem: `operation.${op.operationId}.${op.ordinal}.${op.requestId}`, snapshotSha256: sha256Text(text) };
  }
  return { doc, event, challengeHash: hash, stem: preparedStem(event.id, hash), snapshotSha256: sha256Text(text) };
}

function signingKey(keyFile: string, signers: readonly { keyId: string; scheme: string; credential: string }[]): Signer {
  // An owner key file (or reference); else a next-key file (or reference): a committed next key a recovery reveals, which
  // the prepared event names by the key id the recovery gave it (matched by its public key, never by the file's proposal).
  let signer: Signer;
  try { signer = loadOwnerKeyFile(resolve(keyFile)); } catch (ownerError) {
    let next: Signer;
    try { next = loadNextOwnerKeyFile(resolve(keyFile)); } catch { throw ownerError; }
    const revealed = signers.find((s) => s.scheme === next.scheme && s.credential === next.credential);
    signer = revealed === undefined ? next : Object.freeze({ ...next, keyId: revealed.keyId });
  }
  return signer;
}

function verifyPreparedBase(checked: CheckedPrepared, source: IndependentBaseSource, signerKeyFile: string, authenticatedRequester = false) {
  const key = source.evidence === undefined ? undefined : signingKey(signerKeyFile, []);
  const requester = checked.operation?.requesterKeyId ?? (typeof checked.doc.requesterKeyId === "string" ? checked.doc.requesterKeyId : undefined);
  return withIndependentHistory(source, (state, base): CheckedPrepared => {
    const { doc, event } = checked;
    const proposed = (checked.operation?.baseHead ?? doc.previousHead) as { hash: string; position: number; canonicalTime: number };
    const sameHistory = doc.historyId === base.historyId && canonicalEncode(doc.domain) === canonicalEncode(base.domain);
    if (!sameHistory || canonicalEncode(proposed) !== canonicalEncode(base.head)) {
      const first = checked.operation?.effects[0] ?? event;
      if (sameHistory && first.type === "WITNESSES_UNBOUND" && first.data.acceptedLoss &&
          Number.isSafeInteger(proposed.position) && proposed.position >= 0 && proposed.position < base.head.position &&
          state.eventHistoryHashes[proposed.position] === proposed.hash && state.events[proposed.position]?.timestamp === proposed.canonicalTime) {
        throw new CliError("COSIGN_BASE_MISMATCH", "Your verified history extends the proposed recovery base. Restore from the longer copy and check its head against the witnesses before accepting a loss.",
          { reason: "LONGER_RECOVERY_COPY", proposedHead: proposed, verifiedHead: base.head });
      }
      throw new CliError("COSIGN_BASE_MISMATCH", "The prepared event and your independent history name different bases. Refresh the exact history ID, domain, position and head hash through your trusted source before signing.");
    }
    if (!isEventType(event.type) || !isControlEvent(event.type)) throw new CliError("COSIGN_PREPARED_INVALID", "The prepared event must be an owner control event.");
    const control = event as CanonicalEvent;
    const op = checked.operation;
    const commitment = op?.effects[0]?.type === "OWNER_KEYS_ROTATED" ? op.effects[0] : undefined;
    const rotation = op && operationCommand(op) === "irontrellis owner rotate-key";
    const adding = op?.effects[0]?.type === "WITNESSES_BOUND";
    const forecast = adding ? witnessAddSigningRounds : rotation ? ownerRotationSigningRounds : commitment ? nextKeyCommitmentSigningRounds : counterpartyRebindSigningRounds;
    const recovery = op && operationCommand(op) === "irontrellis owner recover";
    const loss = op?.effects[0]?.type === "WITNESSES_UNBOUND";
    const visits = op?.anchorRecord ? anchorRecordVisits(state, op.anchorRecord, op.effects, op.requesterKeyId, op.deadline) : loss ? witnessLossSigningRounds(state, op.effects, op.requesterKeyId, op.lossWitnesses) : recovery ? recoveryDispositionSigningRounds(state, op.effects, op.signedPrefix[0], op.requesterKeyId, op.initialRecovery, undefined, op.remoteProofs) :
      adding ? witnessAddSigningRounds(state, op.effects, op.requesterKeyId, undefined, op.witnessDisclosure) : op ? forecast(state, op.effects, op.requesterKeyId) : undefined;
    const commitmentPolicies = commitment ? {
      outgoing: ownerPolicyAt(state, base.head.position + 1) ?? { threshold: 1 },
      incoming: commitment.data.ownerPolicy ?? { threshold: 1 },
    } : undefined;
    if (op && !visits?.includes(op.ordinal)) throw new CliError("COSIGN_OPERATION_INVALID", "This round does not require a directory visit.");
    const outgoing = rotation || recovery ? ownerKeysAt(state, base.head.position + 1) : undefined;
    const nextKeys = rotation || recovery ? op.effects[0]!.data.ownerKeys as readonly { keyId: string }[] : [];
    let at = state;
    for (const event of op?.signedPrefix ?? []) {
      const replay = withProspectiveEvent(at, event);
      if (!replay.ok) throw new CliError("COSIGN_PREFIX_INVALID", "A preceding signed event failed replay from the independent history.");
      if (rotation && outgoing && event.type === "OWNER_KEYS_ROTATED") {
        const entries = [event.data.controlAuthorization, ...((event.data.additionalControlAuthorizations ?? []) as ControlAuthorizationEntry[])] as ControlAuthorizationEntry[];
        if (entries.some(entry => !outgoing.some(key => key.keyId === entry.keyId)))
          throw new CliError("COSIGN_PREFIX_INVALID", "The rotation requires approval from the outgoing owner set.");
      }
      at = replay.state;
    }
    if (canonicalEncode(doc.previousHead) !== canonicalEncode(at.head)) throw new CliError("COSIGN_BASE_MISMATCH", "The verified signed prefix ends at a different head.");
    const rule = controlRuleAt(at, control, at.head.position + 1);
    const eligible = op?.anchorRecord ? anchorRoundSigners(control, rule, op.deadline) : op?.witnessDisclosure ? witnessDisclosureSigners(control, rule, op.witnessDisclosure.request) : eligibleSigners(control, rule);
    const signers = eligible.map(({ keyId, scheme, credential, class: klass, counts }) =>
      ({ keyId, scheme, credential, class: klass, counts }));
    const allowed = rotation && outgoing && op?.ordinal === 1 ? signers.filter(signer => outgoing.some(key => key.keyId === signer.keyId)) : signers;
    if (doc.required !== rule.required || canonicalEncode(doc.signers) !== canonicalEncode(allowed)) {
      throw new CliError("COSIGN_QUORUM_MISMATCH", "The signature threshold or eligible owners differ from the rule at your independently verified head.");
    }
    let signerVisits = visits;
    if (op?.anchorRecord && signerKeyFile) {
      signerVisits = anchorRecordVisits(state, op.anchorRecord, op.effects, op.requesterKeyId, op.deadline, loadOwnerKeyFile(resolve(signerKeyFile)).keyId);
      if (!signerVisits.length) throw new CliError("COSIGN_NOT_ELIGIBLE", "This key has no additional anchor signature to supply.");
    }
    if ((loss || adding) && signerKeyFile) {
      const signer = loadOwnerKeyFile(resolve(signerKeyFile));
      signerVisits = adding ? witnessAddSigningRounds(state, op.effects, op.requesterKeyId, signer.keyId, op.witnessDisclosure) :
        witnessLossSigningRounds(state, op.effects, op.requesterKeyId, op.lossWitnesses, signer.keyId);
      if (!signerVisits.length) throw new CliError("COSIGN_NOT_ELIGIBLE", "This key has no additional approval to give for this witness change.");
    }
    if ((rotation || recovery) && signerKeyFile) {
      let key: Signer;
      try { key = loadOwnerKeyFile(resolve(signerKeyFile)); } catch (error) {
        try {
          const next = loadNextOwnerKeyFile(resolve(signerKeyFile));
          const retained = (recovery ? commitment!.data.ownerKeys as readonly { keyId: string; credential: string; scheme: string }[] : outgoing)?.find(old => old.credential === next.credential && old.scheme === next.scheme);
          key = retained ? { ...next, keyId: retained.keyId } : next;
        } catch { throw error; }
      }
      signerVisits = recovery ? recoveryDispositionSigningRounds(state, op.effects, op.signedPrefix[0], op.requesterKeyId, op.initialRecovery, key.keyId, op.remoteProofs) :
        ownerRotationSigningRounds(state, op.effects, op.requesterKeyId, key.keyId);
      if (!signerVisits.length) throw new CliError("COSIGN_NOT_ELIGIBLE", "This key has no additional approval to give in the proposed rotation.");
    }
    return { ...checked, verifiedBase: base, ...(key ? { reviewedKey: { scheme: key.scheme, credential: key.credential } } : {}), ...(outgoing ? { outgoingOwners: outgoing.filter(key => !nextKeys.some(member => member.keyId === key.keyId)).map(k => k.keyId) } : {}), ...(commitmentPolicies ? { commitmentPolicies } : {}), ...(signerVisits === undefined ? {} : { directoryRounds: signerVisits }) };
  }, key ? { signer: key, requester, authenticatedRequester } : undefined);
}

async function signDirectoryOperation(path: string, first: CheckedPrepared, keyFile: string, out: string | undefined,
  confirm: (checked: CheckedPrepared) => Promise<void>, source?: IndependentBaseSource, attachment?: { request: WitnessDisclosureRequest | AnchorDisclosure; keyId: string; recheck: () => void }) {
  if (!source) throw new CliError("COSIGN_BASE_REQUIRED", "Supply your own --trusted-history or independently verified head evidence before signing this operation.");
  const dir = privateOperationDir(dirname(resolve(path)));
  const op = first.operation!;
  const consent = op.witnessDisclosure?.request ?? op.anchorRecord?.disclosure?.request;
  if (consent || attachment) {
    if (!consent || !attachment || canonicalEncode(consent) !== canonicalEncode(attachment.request))
      throw new CliError("COSIGN_CONSENT_REQUIRED", "Start with the matching disclosure before signing the resulting control events.");
  }
  const authenticatedId = consent && ("input" in consent ? consent.input.requesterKeyId : consent.requesterKeyId);
  if (authenticatedId !== undefined && authenticatedId !== op.requesterKeyId)
    throw new CliError("COSIGN_CONSENT_REQUIRED", "The operation must name the requester who signed the disclosure.");
  const monotonicEnd = performance.now() + Math.max(0, op.deadline - Date.now());
  const remaining = () => Math.min(op.deadline - Date.now(), monotonicEnd - performance.now());
  const onTime = () => {
    if (remaining() <= 0) throw new CliError("COSIGN_TIMEOUT", "The operation deadline has passed. Review a fresh operation.");
  };
  onTime();
  const initial = verifyPreparedBase(first, source, keyFile, authenticatedId !== undefined);
  const visits = initial.result.directoryRounds!;
  if (visits[0] !== op.ordinal) throw new CliError("COSIGN_CONSENT_REQUIRED", "Open the first directory round that needs this key to review the full operation.");
  const checkRound = operationRounds();
  let file = path, current = initial;
  let result: Awaited<ReturnType<typeof signChecked>> | undefined;
  const signedRounds: { ordinal: number; eventId: string; entry: string }[] = [];
  for (const ordinal of visits) {
    if (result) {
      const prefix = `operation.${op.operationId}.${ordinal}.`;
      for (;;) {
        onTime();
        const names = readdirSync(dir);
        if (names.length > MAX_DIR_NAMES) throw new CliError("COSIGN_DIR_UNSAFE", "The operation directory exceeds its entry limit.");
        const candidates = names.filter(name => name.startsWith(prefix) && name.endsWith(".prepared.json"));
        if (candidates.length > 1) throw new CliError("COSIGN_OPERATION_INVALID", "More than one request claims the next round.");
        if (candidates.length === 1) { file = join(dir, candidates[0]!); break; }
        await new Promise(done => setTimeout(done, Math.min(100, Math.max(1, remaining()))));
      }
      const next = checkPrepared(file);
      if (!next.operation || next.operation.ordinal !== ordinal || next.operation.requesterKeyId !== op.requesterKeyId ||
          next.doc.commandId !== first.doc.commandId || basename(file) !== next.stem + ".prepared.json")
        throw new CliError("COSIGN_OPERATION_INVALID", "The next file differs from the confirmed operation.");
      initial.recheck();
      current = verifyPreparedBase(next, source, keyFile, authenticatedId !== undefined);
    }
    const checked = current.result;
    checkRound(checked.operation!, String(checked.doc.historyId), checked.doc.domain);
    if (!result) await confirm(structuredClone(checked));
    const recheck = () => {
      onTime();
      attachment?.recheck();
      initial.recheck();
      if (current !== initial) current.recheck();
      if (sha256Text(readPreparedOnce(file)) !== checked.snapshotSha256)
        throw new CliError("COSIGN_PREPARED_CHANGED", "The operation request changed after review.");
      onTime();
    };
    result = await signChecked(file, checked, keyFile, result ? undefined : out, recheck, result?.keyId ?? attachment?.keyId);
    signedRounds.push({ ordinal, eventId: result.eventId, entry: result.written });
  }
  return { ...result!, signedRounds };
}

/**
 * MR-456: where the co-sign folder's permissions are not checked (ownerOnlyModeEnforced() is false: Windows, F-B), another
 * account may have written the prepared file, so on the plain path without the co-signer's own --trusted-history (or
 * --trusted-evidence) the co-signer is told so before the confirm prompt. Shown on stderr only; nothing else changes.
 */
export const COSIGN_UNCHECKED_FOLDER_NOTICE = "Notice: the co-sign folder's permissions are not checked on this system, so this request may not come from the owner it names. Confirm only if you expected exactly this event, or run cosign again with --trusted-history <your own copy of the history>.";
export function cosignFolderNotice(trustedSource: boolean, options?: PlatformOption): string | undefined {
  return !trustedSource && !ownerOnlyModeEnforced(options) ? COSIGN_UNCHECKED_FOLDER_NOTICE : undefined;
}
/**
 * The co-signer's whole flow over ONE snapshot of the prepared file (Astra 193800Z): read once, check, show and confirm
 * (`confirm` gets the checked snapshot; it throws to decline), then read the file again and refuse if its bytes changed
 * since they were shown (COSIGN_PREPARED_CHANGED, nothing signed), then sign the challenge of the snapshot that was shown.
 * Every reported field comes from that snapshot.
 */
export async function cosignFlow(path: string, keyFile: string, out: string | undefined,
  confirm: (checked: CheckedPrepared) => Promise<void>, trustedHistory?: IndependentBaseSource): Promise<Readonly<{ written: string; keyId: string; eventId: string; checked: CheckedPrepared; signedRounds?: readonly { ordinal: number; eventId: string; entry: string }[] }>> {
  const prepared = checkPreparedText(path, readPreparedOnce(path));
  if (prepared.operation) return signDirectoryOperation(path, prepared, keyFile, out, confirm, trustedHistory);
  // The command that asked stops at `expiresAt`: a later signature can never be used (an operation request checks its own deadline).
  const onTime = () => {
    if (Date.parse(String(prepared.doc.expiresAt)) <= Date.now()) throw new CliError("COSIGN_TIMEOUT", EXPIRED_REQUEST, { timeoutReason: "REQUEST_EXPIRED" });
  };
  onTime();
  const verified = trustedHistory === undefined ? undefined : verifyPreparedBase(prepared, trustedHistory, keyFile);
  const checked = verified?.result ?? prepared;
  await confirm(checked);
  onTime();
  let now: string | undefined;
  try { now = readPreparedOnce(path); } catch { now = undefined; }
  if (now === undefined || sha256Text(now) !== checked.snapshotSha256) {
    throw withFields(new CliError("COSIGN_PREPARED_CHANGED", "the prepared file changed (or disappeared) after it was shown; nothing was signed. Read it again and run cosign again", { reason: "CHANGED_AFTER_DISPLAY" }), { path });
  }
  verified?.recheck();
  return signChecked(path, checked, keyFile, out, () => { onTime(); verified?.recheck(); });
}
/** Signs `checked` (the snapshot), never the file as it is now. */
async function signChecked(path: string, checked: CheckedPrepared, keyFile: string, out: string | undefined, recheck?: () => void, expectedKeyId?: string): Promise<Readonly<{ written: string; keyId: string; eventId: string; checked: CheckedPrepared }>> {
  const signers = (checked.doc.signers as readonly { keyId: string; scheme: string; credential: string; counts: boolean; class: string }[] | undefined) ?? [];
  const signer = signingKey(keyFile, signers);
  if (checked.reviewedKey && (checked.reviewedKey.scheme !== signer.scheme || checked.reviewedKey.credential !== signer.credential))
    throw new CliError("COSIGN_SIGNER_CHANGED", "The co-signer key changed after the base evidence was checked.");
  if (expectedKeyId !== undefined && signer.keyId !== expectedKeyId)
    throw new CliError("COSIGN_SIGNER_CHANGED", "The signing key changed after this operation was confirmed.");
  const eligible = signers.find((s) => s.keyId === signer.keyId && s.scheme === signer.scheme && s.credential === signer.credential);
  // MR-493: a key the event does not list is one the history does not record here: its key id is not shown.
  if (eligible === undefined) throw new CliError("COSIGN_NOT_ELIGIBLE", "the signing key is not one of the owner keys this prepared event lists as able to sign it; nothing was signed");
  const requiredProof = checked.operation?.ordinal === 1 && checked.operation.remoteProofs?.includes(signer.keyId);
  if (checked.commitmentPolicies && !requiredProof && (roundLocalKeys(checked.operation, checked.operation!.requesterKeyId, checked.doc.signers as PreparedControlEvent["signers"], Number(checked.doc.required)).includes(signer.keyId) || !eligible.counts ||
      (checked.doc.required === 1 && eligible.class !== "HUMAN")))
    throw new CliError("COSIGN_NOT_ELIGIBLE", "This key cannot supply the additional approval required for this owner rotation round.");
  if (checked.operation) recheck?.();
  const entry = await authorizeControlEvent(signer, { challengeHash: checked.challengeHash as `0x${string}` }, typeof checked.doc.historyId === "string" ? { historyId: checked.doc.historyId as `0x${string}` } : {});
  const op = checked.operation;
  if (!op) recheck?.();
  const doc = { version: op ? OPERATION_REPLY_VERSION : COSIGN_ENTRY_VERSION,
    ...(op ? { operationId: op.operationId, requestId: op.requestId, ordinal: op.ordinal, requestSha256: checked.snapshotSha256 } : {}), eventId: checked.event.id, challengeHash: checked.challengeHash, keyId: entry.keyId, signature: entry.signature };
  const target = out === undefined ? join(dirname(resolve(path)), `${checked.stem}.${safeName(entry.keyId)}.entry.json`) : resolve(out);
  const written = writeNoClobber(dirname(target), basename(target), `${JSON.stringify(doc, null, 2)}\n`, op ? recheck : undefined);
  return { written, keyId: entry.keyId, eventId: checked.event.id, checked };
}


const disclosureStem = (request: WitnessDisclosureRequest) => "disclosure." + request.attemptId;
const disclosureReply = "irontrellis-witness-disclosure-entry/1";

function readPrivateJson(path: string, limit: number) {
  const read = readRegular(path, limit);
  if (!read.privateFile || read.text === undefined)
    throw new CliError("COSIGN_PREPARED_INVALID", "An approval file must be a stable, privately owned regular file.");
  requireUnambiguousJson(read.text, basename(path), "COSIGN_PREPARED_INVALID");
  return { value: JSON.parse(read.text), hash: sha256Text(read.text) };
}

function witnessDirectoryNames(dir: string) {
  const names = readdirSync(privateOperationDir(dir));
  if (names.length > MAX_DIR_NAMES) throw new CliError("COSIGN_DIR_UNSAFE", "The operation directory exceeds its entry limit.");
  return names;
}

function disclosureClock(deadline: number, monotonicDeadline: number) {
  const left = () => Math.min(deadline - Date.now(), monotonicDeadline - performance.now());
  return {
    check() { if (left() <= 0) throw new CliError("COSIGN_TIMEOUT", "The disclosure attempt expired."); },
    poll() { return new Promise(resolve => setTimeout(resolve, Math.min(100, Math.max(1, left())))); },
  };
}

/**
 * The deadline comes first. The core refuses a disclosure, an approval or a commit once the attempt's deadline has passed
 * (CONTROL_AUTHORIZATION_INVALID: "elapsed", "expired", "deadline"), and it reads the clock itself: near the deadline, or on
 * a slow machine, its refusal can come before the command's own clock reports COSIGN_TIMEOUT (gate1 pre-run gateH4,
 * 23 Nov: two override-matrix cases, --cosign-timeout 2s). A core refusal that is raised once the deadline has passed is
 * therefore reported as the deadline: COSIGN_TIMEOUT, with the core refusal's code (`refusal`, f22 step 6) and its detail kept in the
 * context. A refusal before the deadline, and every error that is not a core authorization refusal, is reported as it is.
 */
/**
 * f22 step 6 (MR-194): the closed reason says whose next step it is, the only thing that differs between the cases.
 * DEADLINE_PASSED (the requester's own --cosign-timeout ran out: prepare the operation again with a new deadline) and
 * REQUEST_EXPIRED (a co-signer met a request whose deadline has passed: only the owner who prepared it can start again).
 * Core's sentence differed between anchor and witness disclosures ("deadline" or "expired"), but the step is the same for
 * both, so that difference has no reason of its own.
 */
export type CosignTimeoutReason = "DEADLINE_PASSED" | "REQUEST_EXPIRED";
export async function deadlineFirst<T>(clock: Readonly<{ deadline: number; monotonicDeadline: number }> | undefined, run: () => T | Promise<T>,
  message = "The co-signing deadline (--cosign-timeout) passed before the other owners' approvals could be used.", timeoutReason: CosignTimeoutReason = "DEADLINE_PASSED"): Promise<T> {
  try {
    return await run();
  } catch (error) {
    if (clock === undefined || !(error instanceof EngineError || error instanceof IronTrellisError) || error.code !== "CONTROL_AUTHORIZATION_INVALID" ||
        (Date.now() < clock.deadline && performance.now() < clock.monotonicDeadline)) throw error;
    const detail = (error as { detail?: unknown }).detail;
    // f22 step 6 (STEP45 §6.9, MR-193): `refusal` names the core refusal by its closed code; Core's sentence stays inside.
    throw new CliError("COSIGN_TIMEOUT", message, { ...(detail !== null && typeof detail === "object" ? detail : {}), refusal: error.code, timeoutReason });
  }
}
/** A co-signer's clock for a request's deadline, read once when the request is opened. */
const requestDeadline = (deadline: number) => ({ deadline, monotonicDeadline: performance.now() + Math.max(0, deadline - Date.now()) });
/** A co-signer whose command ended between two rounds cannot join the same operation again. */
export const STAY_OPEN = "Each co-signer keeps that command open until the operation is finished. If it ends before that, start the operation again.";
const EXPIRED_REQUEST = "This request's co-signing deadline has passed; it can no longer be approved.";

export async function collectWitnessDisclosure(ceremony: { dir: string; monotonicDeadline: number }, state: ReplayState,
  input: WitnessDisclosureInput, request: WitnessDisclosureRequest, signer: Signer, log: (text: string) => void) {
  const eligible = request.requirements.some(rule => rule.eligible.some(key => key.keyId === signer.keyId));
  const local = eligible ? [await approveWitnessDisclosure(state, input, request, signer)] : [];
  if (!outstandingWitnessApprovals(state, input, request, local).length) return local;
  const dir = privateOperationDir(ceremony.dir), stem = disclosureStem(request);
  const clock = disclosureClock(request.deadline, ceremony.monotonicDeadline);
  const authority = local.length ? { requesterApproval: local[0] } : { requesterProof: await signWitnessRequester(state, input, request, signer) };
  const text = JSON.stringify({ request, ...authority }, null, 2) + "\n", digest = sha256Text(text);
  const file = writeNoClobber(dir, stem + ".prepared.json", text, clock.check);
  log("Witness registration requires additional owner consent. Each owner runs irontrellis cosign " + file + " --key <key> --trusted-history <their own copy of this history, not one from you>. " + STAY_OPEN);
  for (;;) {
    clock.check();
    const names = witnessDirectoryNames(dir).filter(name => name.startsWith(stem + ".") && name.endsWith(".entry.json"));
    if (names.length > MAX_ENTRIES_PER_EVENT) throw new CliError("COSIGN_ENTRY_INVALID", "Too many witness disclosure replies.");
    const approvals = [...local];
    for (const name of names.sort()) {
      const { value } = readPrivateJson(join(dir, name), MAX_ENTRY_BYTES);
      if (!value || Object.keys(value).sort().join(",") !== "keyId,requestSha256,signature,version" ||
          value.version !== disclosureReply || value.requestSha256 !== digest || typeof value.keyId !== "string" || typeof value.signature !== "string")
        throw new CliError("COSIGN_ENTRY_INVALID", "A witness disclosure reply differs from the current request.");
      approvals.push({ keyId: value.keyId, signature: value.signature });
    }
    if (!outstandingWitnessApprovals(state, input, request, approvals).length) { clock.check(); return approvals; }
    await clock.poll();
  }
}

export async function signWitnessDisclosure(path: string, keyFile: string, out: string | undefined, source: IndependentBaseSource | undefined,
  confirm: (request: WitnessDisclosureRequest, base: VerifiedBase) => Promise<void>) {
  if (!source) throw new CliError("COSIGN_BASE_REQUIRED", "Supply the independently trusted witness registration history.");
  const dir = privateOperationDir(dirname(path)), { value, hash } = readPrivateJson(path, MAX_PREPARED_BYTES);
  const request: WitnessDisclosureRequest = value?.request;
  const envelope = Object.keys(value ?? {}).sort().join(",");
  if (!request || !["request,requesterApproval", "request,requesterProof"].includes(envelope) ||
      (value.requesterApproval ?? value.requesterProof)?.keyId !== request.requesterKeyId || basename(path) !== disclosureStem(request) + ".prepared.json")
    throw new CliError("COSIGN_PREPARED_INVALID", "Invalid witness disclosure request.");
  const signer = loadOwnerKeyFile(resolve(keyFile));
  if (signer.keyId === request.requesterKeyId) throw new CliError("COSIGN_NOT_ELIGIBLE", "The requester has already signed.");
  const input = witnessDisclosureInput(request), expiry = requestDeadline(request.deadline);
  const trusted = await deadlineFirst(expiry, () => withIndependentHistory(source, (state, base) => {
    if (value.requesterProof) verifyWitnessRequester(state, input, request, value.requesterProof);
    const outstanding = outstandingWitnessApprovals(state, input, request, value.requesterApproval ? [value.requesterApproval] : []);
    if (!outstanding.some(rule => rule.eligible.some(key => key.keyId === signer.keyId && (rule.required > 1 || key.human))))
      throw new CliError("COSIGN_NOT_ELIGIBLE", "This owner has no additional witness approval to give.");
    return { state, base };
  }, { signer, requester: request.requesterKeyId, authenticatedRequester: true }), EXPIRED_REQUEST, "REQUEST_EXPIRED");
  const clock = disclosureClock(request.deadline, performance.now() + Math.max(0, request.deadline - Date.now()));
  const check = () => {
    clock.check();
    trusted.recheck();
    if (readPrivateJson(path, MAX_PREPARED_BYTES).hash !== hash) throw new CliError("COSIGN_PREPARED_CHANGED", "The reviewed disclosure request changed.");
  };
  await confirm(structuredClone(request), trusted.result.base);
  check();
  const signature = await deadlineFirst(expiry, () => approveWitnessDisclosure(trusted.result.state, input, request, signer), EXPIRED_REQUEST, "REQUEST_EXPIRED");
  const target = out ? resolve(out) : join(dir, disclosureStem(request) + "." + safeName(signer.keyId) + ".entry.json");
  const entry = writeNoClobber(privateOperationDir(dirname(target)), basename(target),
    JSON.stringify({ version: disclosureReply, requestSha256: hash, ...signature }) + "\n", check);
  // The committed binding may carry a registration receipt obtained only after disclosure approval.
  // Keep this process attached until the first event that requires this owner's key appears.
  const rules = [request.requirements[0]!, ...request.dispositions.map(() => request.requirements[1]!)];
  const index = rules.findIndex(rule => {
    const local = rule.eligible.find(k => k.keyId === request.requesterKeyId);
    return (rule.required > 1 || !local?.human) && rule.eligible.some(k => k.keyId === signer.keyId && (rule.required > 1 || k.human));
  });
  if (index < 0) return { entry, keyId: signer.keyId, attemptId: request.attemptId, signedRounds: [] };
  const prefix = "operation." + request.attemptId + "." + (index + 1) + ".";
  for (;;) {
    clock.check();
    const files = witnessDirectoryNames(dir).filter(name => name.startsWith(prefix) && name.endsWith(".prepared.json"));
    if (files.length > 1) throw new CliError("COSIGN_OPERATION_INVALID", "More than one binding round matches this disclosure.");
    if (files.length) {
      check();
      const file = join(dir, files[0]!), prepared = checkPrepared(file);
      if (!prepared.operation || prepared.operation.ordinal !== index + 1 || basename(file) !== prepared.stem + ".prepared.json")
        throw new CliError("COSIGN_OPERATION_INVALID", "The binding round differs from the reviewed disclosure.");
      const result = await deadlineFirst(expiry, () => signDirectoryOperation(file, prepared, keyFile, undefined, async () => { check(); }, source, { request, keyId: signer.keyId, recheck: check }), EXPIRED_REQUEST, "REQUEST_EXPIRED");
      return { entry, keyId: signer.keyId, attemptId: request.attemptId, signedRounds: result.signedRounds };
    }
    await clock.poll();
  }
}

const anchorStem = (request: AnchorDisclosure) => "anchor-disclosure." + request.input.operationId;
const anchorReply = "irontrellis-anchor-disclosure-entry/1";

/**
 * The Coordinator's ruling 20261123T072701Z, Q3 (b): when the history moves while a ceremony waits for approvals, the
 * command refuses and marks the ceremony's prepared request superseded. The marker is a file beside the request,
 * <stem>.superseded.json (the request itself is kept for the audit trail), and every later use of the request refuses
 * before anything is signed: a collection (collectAnchorDisclosure) and a co-signer's approval (signAnchorDisclosure).
 */
const SUPERSEDED_VERSION = "irontrellis-anchor-disclosure-superseded/1";
const supersededPath = (dir: string, stem: string): string => join(dir, stem + ".superseded.json");
function refuseSupersededDisclosure(dir: string, stem: string): void {
  const marker = supersededPath(dir, stem);
  if (lstatSync(marker, { throwIfNoEntry: false }) === undefined) return;
  throw new CliError("ANCHOR_DISCLOSURE_SUPERSEDED", "This anchor disclosure request was superseded: the history moved while it waited for approvals, so none of its approvals can be used. The requested operation was not applied. Run the anchor command again.", { superseded: marker });
}
/** Marks a ceremony's prepared request superseded (no-op when it already is). Returns the marker's path. */
export function markAnchorDisclosureSuperseded(prepared: string, reason: string): string {
  const dir = dirname(prepared), stem = basename(prepared).replace(/\.prepared\.json$/, "");
  const marker = supersededPath(dir, stem);
  if (lstatSync(marker, { throwIfNoEntry: false }) !== undefined) return marker;
  const { hash } = readPrivateJson(prepared, MAX_PREPARED_BYTES);
  return writeNoClobber(dir, basename(marker), JSON.stringify({ version: SUPERSEDED_VERSION, request: basename(prepared), requestSha256: hash, reason, supersededAt: Date.now() }) + "\n");
}

export async function collectAnchorDisclosure(state: ReplayState, request: AnchorDisclosure, signer: Signer,
  ceremony: { dir: string; monotonicDeadline: number } | undefined, log: (text: string) => void,
  // R1 (the Coordinator's ruling 20261123T083826Z): called with the prepared request's path whenever the ceremony's wait ends
  // without quorum (a timeout or any collection error), so the caller can recheck its plan and mark the request superseded.
  afterWaitWithoutQuorum?: (prepared: string) => void) {
  // A superseded request is refused before the requester's approval is signed (Q3 b).
  if (ceremony) refuseSupersededDisclosure(privateOperationDir(ceremony.dir), anchorStem(request));
  const local = await approveAnchorDisclosure(state, request, signer);
  if (anchorApprovalQuorum(state, request, [local])) return { approvals: [local], recheck: () => {}, prepared: undefined };
  if (!ceremony) throw new CliError("CONTROL_AUTHORIZATION_INVALID", "Anchor disclosure requires additional owners.");
  const dir = privateOperationDir(ceremony.dir), stem = anchorStem(request);
  const clock = disclosureClock(request.input.deadline, ceremony.monotonicDeadline);
  const text = JSON.stringify({ request, requesterApproval: local }, null, 2) + "\n", digest = sha256Text(text);
  if (Buffer.byteLength(text) > MAX_PREPARED_BYTES) throw new CliError("COSIGN_PREPARED_INVALID", "The anchor proposal exceeds the request size limit.");
  const file = writeNoClobber(dir, stem + ".prepared.json", text, clock.check);
  const recheck = () => {
    clock.check();
    refuseSupersededDisclosure(dir, stem);
    if (readPrivateJson(file, MAX_PREPARED_BYTES).hash !== digest) throw new CliError("COSIGN_PREPARED_CHANGED", "The published anchor proposal changed.");
  };
  log("Anchor disclosure requires owner approval. Run irontrellis cosign " + file + " --key <key> --trusted-history <their own copy of this history, not one from you>. " + STAY_OPEN);
  let collected = false;
  try {
    for (;;) {
      recheck();
      const matches = witnessDirectoryNames(dir).filter(n => n.startsWith(stem + ".") && n.endsWith(".entry.json"));
      if (matches.length > MAX_ENTRIES_PER_EVENT) throw new CliError("COSIGN_ENTRY_INVALID", "Too many anchor approval entries.");
      const approvals = [local];
      for (const name of matches.sort()) {
        const { value } = readPrivateJson(join(dir, name), MAX_ENTRY_BYTES);
        if (Object.keys(value ?? {}).sort().join(",") !== "keyId,requestSha256,signature,version" || value.version !== anchorReply ||
            value.requestSha256 !== digest || typeof value.keyId !== "string" || typeof value.signature !== "string")
          throw new CliError("COSIGN_ENTRY_INVALID", "An anchor disclosure response differs from the current request.");
        approvals.push({ keyId: value.keyId, signature: value.signature });
      }
      if (anchorApprovalQuorum(state, request, approvals)) { recheck(); collected = true; return { approvals, recheck, prepared: file }; }
      await clock.poll();
    }
  } finally {
    if (!collected) afterWaitWithoutQuorum?.(file);
  }
}

export async function signAnchorDisclosure(path: string, keyFile: string, out: string | undefined, source: IndependentBaseSource | undefined,
  confirm: (request: AnchorDisclosure, base: VerifiedBase) => Promise<void>) {
  if (!source) throw new CliError("COSIGN_BASE_REQUIRED", "Supply your independently trusted history for the proposed anchor.");
  const dir = privateOperationDir(dirname(path)), { value, hash } = readPrivateJson(path, MAX_PREPARED_BYTES);
  const request: AnchorDisclosure = value?.request;
  if (!request || Object.keys(value).sort().join(",") !== "request,requesterApproval" ||
      basename(path) !== anchorStem(request) + ".prepared.json" || value.requesterApproval?.keyId !== request.input.requesterKeyId)
    throw new CliError("COSIGN_PREPARED_INVALID", "Invalid anchor disclosure request.");
  refuseSupersededDisclosure(dir, anchorStem(request)); // Q3 (b): before anything is reviewed or signed
  const signer = loadOwnerKeyFile(resolve(keyFile)), expiry = requestDeadline(request.input.deadline);
  const trusted = await deadlineFirst(expiry, () => withIndependentHistory(source, (state, base) => {
    if (anchorApprovalQuorum(state, request, [value.requesterApproval]) || request.input.requesterKeyId === signer.keyId ||
        !request.eligible.some(k => k.keyId === signer.keyId))
      throw new CliError("COSIGN_NOT_ELIGIBLE", "This owner has no additional approval to supply.");
    return { state, base };
  }, { signer, requester: request.input.requesterKeyId, authenticatedRequester: true }), EXPIRED_REQUEST, "REQUEST_EXPIRED");
  const clock = disclosureClock(request.input.deadline, performance.now() + request.input.deadline - Date.now());
  const check = () => {
    clock.check();
    trusted.recheck();
    refuseSupersededDisclosure(dir, anchorStem(request));
    if (readPrivateJson(path, MAX_PREPARED_BYTES).hash !== hash) throw new CliError("COSIGN_PREPARED_CHANGED", "The reviewed anchor request changed.");
  };
  await confirm(structuredClone(request), trusted.result.base);
  check();
  const approval = await deadlineFirst(expiry, () => approveAnchorDisclosure(trusted.result.state, request, signer), EXPIRED_REQUEST, "REQUEST_EXPIRED");
  const target = out ? resolve(out) : join(dir, anchorStem(request) + "." + safeName(signer.keyId) + ".entry.json");
  const entry = writeNoClobber(privateOperationDir(dirname(target)), basename(target),
    JSON.stringify({ version: anchorReply, requestSha256: hash, ...approval }) + "\n", check);
  const thresholds = [request.roundThresholds[0]!, ...request.input.dispositions.map(() => request.roundThresholds[1]!)];
  const first = thresholds.findIndex(n => n > 1 || !request.eligible.some(k => k.keyId === request.input.requesterKeyId && k.human));
  if (first < 0) return { entry, attemptId: request.input.attemptId, keyId: signer.keyId, signedRounds: [] };
  const prefix = "operation." + request.input.operationId + "." + (first + 1) + ".";
  for (;;) {
    clock.check();
    refuseSupersededDisclosure(dir, anchorStem(request)); // the requester refused: none of this request's approvals can be used
    const files = witnessDirectoryNames(dir).filter(name => name.startsWith(prefix) && name.endsWith(".prepared.json"));
    if (files.length > 1) throw new CliError("COSIGN_OPERATION_INVALID", "Multiple rounds claim this anchor disclosure.");
    if (files.length) {
      check();
      const file = join(dir, files[0]!), prepared = checkPrepared(file);
      if (basename(file) !== prepared.stem + ".prepared.json") throw new CliError("COSIGN_OPERATION_INVALID", "The anchor round has a different identity.");
      const result = await deadlineFirst(expiry, () => signDirectoryOperation(file, prepared, keyFile, undefined, async () => { check(); }, source, { request, keyId: signer.keyId, recheck: check }), EXPIRED_REQUEST, "REQUEST_EXPIRED");
      return { entry, attemptId: request.input.attemptId, keyId: signer.keyId, signedRounds: result.signedRounds };
    }
    await clock.poll();
  }
}
