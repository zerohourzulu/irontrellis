/** A verified Rekor response can outlive the writer's original head. Preserve its exact
 * association with the selected history, journal and intents before attempting that append. */
import { createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { existsSync, lstatSync, realpathSync, statSync } from "node:fs";
import { anchorContextOf, attestedRootMismatch, contextKeysAt, type Receipt } from "./anchor.ts";
import { canonicalEncode } from "./canonical.ts";
import { suiteFor } from "./crypto/suites.ts";
import { verifyConsistency } from "./rekor-tiles.ts";
import { type DispositionLine, intentSameAppend, publishAtomic, readDispositionLog, readWhole } from "./dispositions.ts";
import { EngineError } from "./errors.ts";
import { hashCanonical } from "./hash.ts";
import type { SameAppendDisposition } from "./owner.ts";
import { REKOR_PUBLISHER_SCHEME, REKOR_V2_RECEIPT_VERSION, rekorLogKey, verifyRekorReceipt, type RekorLogKey } from "./rekor.ts";
import type { Signer } from "./signer.ts";
import type { HeadAttestation } from "./store.ts";
import { parseStrictJson } from "./strict-json.ts";
import type { ControlAuthorization, ReplayState } from "./types.ts";

const version = "irontrellis-anchor-receipt/1";
const limit = 4 * 1024 * 1024 + 65536;
// f22 MR-190: each refusal names its closed reason (detail.reason), so an output step can explain it without the message.
const invalid = (detail: string, reason: string) => new EngineError("ANCHOR_RECEIPT_INVALID", detail, { reason });

/**
 * MR-477: whether a retained anchor receipt is at `path`. Only ENOENT means none (and ENOTDIR: a component of the path
 * is not a folder, so no receipt can be there); a receipt that cannot be examined (EPERM, EACCES, a raw UNKNOWN) refuses,
 * named, before anything is written: it is never taken as absent (an abandonment would pass over it, and an archive
 * would be published over it).
 */
export function retainedReceiptPresent(path: string): boolean {
  try { statSync(path); return true; } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      // MR-483: stat follows a link, so its ENOENT is also a link whose target is missing: lstat decides; a dangling link at
      // the receipt's name refuses, named (an archive is never published over it, an abandonment never passes it).
      let named: ReturnType<typeof lstatSync>;
      try { named = lstatSync(path); } catch (inner) {
        const again = (inner as { code?: unknown } | null)?.code;
        if (again === "ENOENT" || again === "ENOTDIR") return false;
        throw new EngineError("READ_UNAVAILABLE", `cannot examine the retained anchor receipt ${path} (${String(again ?? "unknown")}); nothing was written`, { cause: again, path });
      }
      if (!named.isSymbolicLink()) return true;
      throw new EngineError("READ_UNAVAILABLE", `the retained anchor receipt ${path} is a symbolic link whose target is missing; nothing was written`, { cause: "DANGLING_LINK", path });
    }
    throw new EngineError("READ_UNAVAILABLE", `cannot examine the retained anchor receipt ${path} (${String(code ?? "unknown")}); nothing was written`, { cause: code, path });
  }
}

export function anchorReceiptPath(historyPath: string, attempt: string) {
  if (!/^[a-f0-9]{32}$/.test(attempt)) throw invalid("Invalid anchor attempt identifier.", "ATTEMPT_ID_INVALID");
  return `${historyPath}.anchor-receipt.${attempt}.json`;
}

type Attempt = Readonly<{
  version: string; attempt: string; historyId: string; binding: string; receiptKey: string;
  origin: string; logKey: string; url: string; attestation: HeadAttestation;
  intents: readonly { intentId: string; lineSha256: string }[];
}>;
const binding = (historyPath: string, journal?: string) =>
  hashCanonical([version, realpathSync(historyPath), journal === undefined ? null : realpathSync(journal)], "sha256");

type Packet = Attempt & Readonly<{ anchoredAt: number; receipt: Receipt }>;

type Previous = { fromLogIndex: number; fromSize: number; fromRootHash: string };
type Dispatch = { at: number; signature: string; publisher: string; previous: Previous | null; witnessed: boolean; tsa: string | null };
type ArchiveSeal = { dispatch: Dispatch; signature: string };
type ReceiptSeal = string | ArchiveSeal;
type ArchiveTicket = { intent: Attempt; authorization: ControlAuthorization; seal: ArchiveSeal };

function archivedReceipt(state: ReplayState, intent: Attempt, dispatch: Dispatch, entry: Record<string, unknown>, proof?: string[]): Receipt {
  const context = anchorContextOf(state), head = intent.attestation.head, log = rekorLogKey(intent.origin, intent.logKey);
  const receipt = { version: REKOR_V2_RECEIPT_VERSION, url: intent.url, log: { origin: log.origin, checkpointKeyId: log.checkpointKeyId },
    publisher: { scheme: REKOR_PUBLISHER_SCHEME, publicKey: dispatch.publisher }, attestation: intent.attestation, entry };
  const report = verifyRekorReceipt({ receipt, anchoredHead: head, domain: context.domain, algorithm: context.algorithm,
    ownerKeys: contextKeysAt(context, head.position), logs: [log], publisherKeys: [dispatch.publisher] });
  if (!report.ok || !report.checkpoint || typeof entry.canonicalizedBody !== "string") throw invalid("The archived entry failed its log or inclusion checks.", "ARCHIVE_CHECKS_FAILED");
  const body = parseStrictJson(Buffer.from(entry.canonicalizedBody, "base64").toString("utf8"));
  const expected = { apiVersion: "0.0.2", kind: "hashedrekord", spec: { hashedRekordV002: {
    data: { algorithm: "SHA2_256", digest: Buffer.from(report.artifactDigest!.slice(2), "hex").toString("base64") },
    signature: { content: dispatch.signature, verifier: { publicKey: { rawBytes: dispatch.publisher }, keyDetails: "PKIX_ECDSA_P256_SHA_256" } }
  } } };
  if (canonicalEncode(body) !== canonicalEncode(expected))
    throw invalid("The archived log entry differs from the exact signed submission.", "SUBMISSION_MISMATCH");
  const unavailable = "The original response was lost. The independent archive proves the log entry only.";
  const extra: Record<string, unknown> = {};
  if (dispatch.previous) {
    const { fromSize, fromRootHash } = dispatch.previous;
    if (!Array.isArray(proof) || proof.length > 64 || !proof.every(s => typeof s === "string" && Buffer.from(s, "base64").length === 32) ||
        !verifyConsistency(fromSize, report.checkpoint.size, Buffer.from(fromRootHash, "base64"), Buffer.from(report.checkpoint.rootHash.slice(2), "hex"), proof.map(s => Buffer.from(s, "base64"))))
      throw invalid("The archive needs a verified consistency proof from the original prior checkpoint.", "CONSISTENCY_PROOF_REQUIRED");
    extra.consistency = { ...dispatch.previous, proof };
  }
  if (dispatch.witnessed) extra.witnessed = { unavailable };
  if (dispatch.tsa) {
    extra.attestationTimestamp = { url: dispatch.tsa, unavailable };
    extra.checkpointTimestamp = { checkpoint: report.checkpointNote, url: dispatch.tsa, unavailable };
  }
  return { ...receipt, ...extra };
}

export function verifyPacket(state: ReplayState, packet: Packet, authorization: ControlAuthorization, seal: ReceiptSeal) {
  const { anchoredAt, receipt, ...attempt } = packet;
  const a = attempt.attestation, head = a.head, context = anchorContextOf(state);
  const keys = contextKeysAt(context, head.position);
  const key = keys.find(k => k.keyId === authorization.keyId && k.keyId === a.keyId);
  if (attempt.version !== version || state.eventHistoryHashes[0] !== attempt.historyId ||
      state.eventHistoryHashes[head.position] !== head.hash || state.events[head.position]?.timestamp !== head.canonicalTime ||
      attestedRootMismatch(a, state, head.position) || !key || !suiteFor(key.scheme).isSignature(authorization.signature) ||
      !suiteFor(key.scheme).verify(hashCanonical([version, attempt], "sha256"), authorization.signature, key.credential))
    throw invalid("The original anchor prefix or its owner's attempt seal does not verify.", "PREFIX_SEAL_INVALID");
  const publicKey = createPublicKey({ key: Buffer.from(attempt.receiptKey, "base64"), type: "spki", format: "der" });
  if (!Number.isSafeInteger(anchoredAt) || anchoredAt < 0 || publicKey.asymmetricKeyType !== "ed25519" ||
      receipt.url !== attempt.url || canonicalEncode(receipt.attestation) !== canonicalEncode(a) ||
      !verifyRekorReceipt({ receipt, anchoredHead: head, domain: context.domain, algorithm: context.algorithm,
        ownerKeys: keys, logs: [rekorLogKey(attempt.origin, attempt.logKey)] }).ok)
    throw invalid("The retained response does not verify for the authorized attempt and pinned Rekor key.", "RESPONSE_UNVERIFIED");
  if (typeof seal === "string") {
    if (!verify(null, Buffer.from(hashCanonical([version, packet], "sha256")), publicKey, Buffer.from(seal, "base64")))
      throw invalid("The retained receipt seal does not verify.", "RECEIPT_SEAL_INVALID");
  } else {
    if (anchoredAt !== seal.dispatch.at || !verify(null, Buffer.from(hashCanonical([version, "dispatch", attempt, seal.dispatch], "sha256")),
        publicKey, Buffer.from(seal.signature, "base64"))) throw invalid("The original dispatch seal does not verify.", "DISPATCH_SEAL_INVALID");
    const reconstructed = archivedReceipt(state, attempt, seal.dispatch, receipt.entry as Record<string, unknown>, (receipt.consistency as { proof?: string[] } | undefined)?.proof);
    if (canonicalEncode(receipt) !== canonicalEncode(reconstructed)) throw invalid("The archived evidence differs from the authorized recovery.", "EVIDENCE_MISMATCH");
  }
}

/** Authorize a one-attempt receipt seal before dispatch. Persisting the answer never needs another custody call. */
export async function prepareAnchorReceipt(historyPath: string, state: ReplayState, signer: Signer, attempt: string,
  attestation: HeadAttestation, log: RekorLogKey, url: string, dispositions: readonly SameAppendDisposition[], journal?: string) {
  const path = anchorReceiptPath(historyPath, attempt);
  const view = journal === undefined ? undefined : readDispositionLog(journal);
  const intents = dispositions.map(d => {
    const intent = view && intentSameAppend(view, d.intentId);
    if (!intent || view?.torn || canonicalEncode(intent.disposition) !== canonicalEncode(d)) throw invalid("The original anchor intent differs in the journal.", "INTENT_MISMATCH");
    return { intentId: d.intentId, lineSha256: intent.lineSha256 };
  });
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const intent: Attempt = { version, attempt, historyId: state.eventHistoryHashes[0]!, binding: binding(historyPath, journal),
    receiptKey: publicKey.export({ type: "spki", format: "der" }).toString("base64"), attestation,
    url, origin: log.origin, logKey: log.publicKey.export({ type: "spki", format: "der" }).toString("base64"), intents };
  const digest = hashCanonical([version, intent], "sha256");
  const signature = await signer.signHash(digest, { purpose: "anchor-receipt", historyId: state.eventHistoryHashes[0]! });
  if (!suiteFor(signer.scheme).verify(digest, signature, signer.credential)) throw invalid("The owner could not authorize receipt retention.", "RETENTION_UNAUTHORIZED");
  const authorization = { keyId: signer.keyId, signature };
  const retain = (receipt: Receipt, anchoredAt: number) => {
    const packet: Packet = { ...intent, receipt, anchoredAt };
    const seal = sign(null, Buffer.from(hashCanonical([version, packet], "sha256")), privateKey).toString("base64");
    verifyPacket(state, packet, authorization, seal);
    const bytes = Buffer.from(JSON.stringify({ packet, authorization, seal }) + "\n");
    if (bytes.length > limit) throw invalid("The anchor receipt exceeds the retention limit.", "RECEIPT_TOO_LARGE");
    publishAtomic(path, bytes, path);
    return packet;
  };
  return Object.assign(retain, { sealDispatch(dispatch: Dispatch): ArchiveTicket {
    const signed = sign(null, Buffer.from(hashCanonical([version, "dispatch", intent, dispatch], "sha256")), privateKey).toString("base64");
    return { intent, authorization, seal: { dispatch, signature: signed } };
  } });
}

export function readAnchorReceipt(historyPath: string, state: ReplayState, attempt: string, selectedJournal: () => string, archivePath?: string) {
  const path = anchorReceiptPath(historyPath, attempt);
  type Saved = { packet: Packet; authorization: ControlAuthorization; seal: ReceiptSeal };
  let imported: Saved | undefined;
  if (archivePath) {
    const log = readDispositionLog(selectedJournal());
    if (log.lines.some(l => l.kind === "anchor-abandoned" && l.attemptId === attempt)) throw invalid("This anchor attempt was abandoned by the operator.", "ATTEMPT_ABANDONED");
    const armed = log.lines.filter(l => l.kind === "anchor-disclosure-armed" && l.attemptId === attempt);
    if (log.torn || armed.length !== 1 || !armed[0]!.archiveTicket) throw invalid("A unique original signed dispatch is required to import a log entry.", "DISPATCH_REQUIRED");
    const { intent, authorization, seal } = armed[0]!.archiveTicket as ArchiveTicket;
    const archive = parseStrictJson(readWhole(archivePath, limit).toString("utf8")) as { entry?: Record<string, unknown>; consistencyProof?: string[] };
    if (!archive?.entry || Object.keys(archive).some(k => k !== "entry" && k !== "consistencyProof")) throw invalid("The archive requires an entry and optional consistencyProof.", "ARCHIVE_SHAPE_INVALID");
    const receipt = archivedReceipt(state, intent, seal.dispatch, archive.entry, archive.consistencyProof);
    imported = { packet: { ...intent, anchoredAt: seal.dispatch.at, receipt }, authorization, seal };
    verifyPacket(state, imported.packet, authorization, seal);
    if (intent.attempt !== attempt || intent.binding !== binding(historyPath, selectedJournal())) throw invalid("The archived attempt belongs to another history or journal.", "OTHER_HISTORY");
  }
  const readSaved = () => parseStrictJson(readWhole(path, limit).toString("utf8")) as Saved;
  const saved = imported && !retainedReceiptPresent(path) ? imported : readSaved();
  const { packet, authorization, seal } = saved;
  if (imported && canonicalEncode(packet.receipt.entry) !== canonicalEncode(imported.packet.receipt.entry))
    throw invalid("The supplied archive and retained receipt disagree.", "ARCHIVE_DISAGREES");
  verifyPacket(state, packet, authorization, seal);
  const journal = packet.intents.length ? selectedJournal() : undefined;
  if (packet.attempt !== attempt || packet.binding !== binding(historyPath, journal)) throw invalid("The receipt belongs to another attempt, history file or disposition journal.", "OTHER_ATTEMPT");
  const view = journal === undefined ? undefined : readDispositionLog(journal);
  if (view?.lines.some(l => l.kind === "anchor-abandoned" && l.attemptId === attempt)) throw invalid("This anchor attempt was abandoned by the operator.", "ATTEMPT_ABANDONED");
  const dispositions = packet.intents.map(i => {
    const original = view && intentSameAppend(view, i.intentId);
    if (!original || original.lineSha256 !== i.lineSha256) throw invalid("The retained receipt names a different disposition intent.", "INTENT_MISMATCH");
    return original.disposition;
  });
  const intentLines = packet.intents.map(i => view!.lines.find(l => l.kind === "intent" && l.intentId === i.intentId)!);
  if (imported && saved === imported) {
    const bytes = Buffer.from(JSON.stringify(imported) + "\n");
    if (bytes.length > limit) throw invalid("The archived receipt exceeds the retention limit.", "RECEIPT_TOO_LARGE");
    try { publishAtomic(path, bytes, path); }
    catch (error) {
      if (!existsSync(path) || canonicalEncode(readSaved()) !== canonicalEncode(imported)) throw error;
    }
  }
  return { packet, journal, dispositions, evidence: { packet, authorization, seal, intentLines } };
}

export type AnchorRecordEvidence = Readonly<{ packet: Packet; authorization: ControlAuthorization; seal: ReceiptSeal; intentLines: readonly DispositionLine[] }>;
