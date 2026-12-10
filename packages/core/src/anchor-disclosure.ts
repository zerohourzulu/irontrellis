import { createPublicKey, verify } from "node:crypto";
import { hostname } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { existsSync, realpathSync } from "node:fs";
import { anchorReceiptPath, retainedReceiptPresent, type prepareAnchorReceipt } from "./anchor-recovery.ts";
import { canonicalEncode, isContentHash, isU53 } from "./canonical.ts";
import { suiteFor } from "./crypto/suites.ts";
import { checkReason, pidAlive, lineSignatureStatus, recordAnchorPostResult, recordAnchorAbandonment, publishAtomic, readWhole, readDispositionLog, startAnchorContact, type DispositionLine } from "./dispositions.ts";
import { EngineError } from "./errors.ts";
import { hashCanonical, sha256Hex } from "./hash.ts";
import { noticeForPath, noticeSha256 } from "./notices.ts";
import { controlRuleAt, eligibleSigners, ownerKeyInForce, ownerKeysAt, ownerKeyEpochAt } from "./owner-keys.ts";
import { credentialId } from "./owner-policy.ts";
import type { SameAppendDisposition } from "./owner.ts";
import { guardRekorUrl, rekorArtifactOf, rekorLogKey } from "./rekor.ts";
import { verifyHeadAttestation, type Signer } from "./signer.ts";
import type { HeadAttestation, HistoryStore } from "./store.ts";
import type { CanonicalEvent, ControlAuthorization, HistoryHead, ReplayState } from "./types.ts";
import { anchorContextOf, boundedAnswer, contextKeysAt, REKOR_RESPONSE_MAX_BYTES } from "./anchor.ts";

const version = "irontrellis-anchor-disclosure/1";
const refused = (message: string) => new EngineError("CONTROL_AUTHORIZATION_INVALID", message);
const same = (a: unknown, b: unknown) => canonicalEncode(a) === canonicalEncode(b);
const paths = ["anchor --allow-remote", "anchor --allow-public-log"];
export const anchorJournalId = (history: string, journal: string) =>
  hashCanonical([version, realpathSync(history), realpathSync(journal)], "sha256");

type AnchorAttempt = Readonly<{ attempt: string; journal: string; writer?: { host: string; pid: number }; intentIds?: readonly string[]; status?: number }>;
const pendingPath = (history: string) => realpathSync(history) + ".anchor-pending.json";

const abandonmentDigest = (historyId: string, journalId: string, attempt: string, head: HistoryHead, reason: string) =>
  hashCanonical(["irontrellis-anchor-abandon/1", historyId, journalId, attempt, head, reason], "sha256");

function verifiedAbandonment(state: ReplayState, journalId: string, attempt: string, line: DispositionLine) {
  const head = line.head as HistoryHead | undefined, approval = line.approval as ControlAuthorization | undefined;
  if (!head || !isU53(head.position) || !approval || typeof line.reason !== "string" || state.eventHistoryHashes[head.position] !== head.hash ||
      state.events[head.position]?.timestamp !== head.canonicalTime) return false;
  const key = ownerKeysAt(state, head.position + 1).find(k => k.keyId === approval.keyId);
  const suite = key && suiteFor(key.scheme);
  return !!(key && suite && suite.isSignature(approval.signature) && suite.verify(
    abandonmentDigest(state.eventHistoryHashes[0]!, journalId, attempt, head, line.reason), approval.signature, key.credential));
}

function readAnchorPointer(history: string, historyId: string | undefined): AnchorAttempt | undefined {
  let bytes: Buffer;
  try { bytes = readWhole(pendingPath(history), 65536); }
  catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return; throw error; }
  const value = JSON.parse(bytes.toString("utf8"));
  if (value.historyId !== historyId || typeof value.journal !== "string" || value.journal !== resolve(value.journal) ||
      typeof value.attempt !== "string" || !/^[a-f0-9]{32}$/.test(value.attempt))
    throw refused("Invalid pending anchor reference. Restore the original reference and journal.");
  return value;
}

const lossWarning = "The original dispatch journal is lost. The entry may already be public.";
const lossPath = (history: string, attempt: string) => realpathSync(history) + ".anchor-abandoned." + attempt + ".json";
const lossBinding = (history: string, journal: string, writerGone?: true) => hashCanonical(
  ["irontrellis-anchor-lost-journal/1", realpathSync(history), journal, lossWarning, ...(writerGone ? ["original-writer-gone"] : [])], "sha256");

function recordedJournalLoss(history: string, state: ReplayState, attempt: string, journal: string) {
  let bytes: Buffer;
  try { bytes = readWhole(lossPath(history, attempt), 65536); }
  catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return false; throw error; }
  const record = JSON.parse(bytes.toString("utf8"));
  if (record.historyId !== state.eventHistoryHashes[0] || record.attempt !== attempt || record.journal !== journal ||
      record.warning !== lossWarning || (Object.hasOwn(record, "writerGone") && record.writerGone !== true) ||
      !verifiedAbandonment(state, lossBinding(history, journal, record.writerGone), attempt, record))
    throw refused("The owner-signed journal loss record does not verify. Restore the original record.");
  return true;
}

/**
 * MR-512: the pending pointer names its journal by its canonical path (realpathSync at submission). A lost journal cannot be
 * resolved itself, so the path given for it is made canonical by its parent folder: realpath(dirname) + basename, never following
 * a link at the final component (the lost file). A parent folder that is gone or unreadable refuses with the existing reason.
 */
function canonicalLostJournal(journal: string): string {
  let parent: string;
  try { parent = realpathSync(dirname(resolve(journal))); }
  catch { throw refused("Journal-loss recovery requires the original pending reference and a current owner key."); }
  return join(parent, basename(resolve(journal)));
}

/** Keep an independent signed decision when the original dispatch journal is unavailable. */
export async function abandonLostAnchorJournal(store: HistoryStore, givenJournal: string, attempt: string, reason: string, signer: Signer, writerGone = false) {
  const history = realpathSync(store.path), comment = checkReason(reason), journal = canonicalLostJournal(givenJournal);
  if (!/^[a-f0-9]{32}$/.test(attempt)) throw refused("Invalid anchor attempt identifier.");
  const state = store.state(), head = state.head, historyId = state.eventHistoryHashes[0]!;
  const binding = lossBinding(history, journal, writerGone ? true : undefined);
  const check = () => {
    const now = store.state(), pointer = readAnchorPointer(history, historyId);
    if (!pointer || pointer.attempt !== attempt || pointer.journal !== journal || head.hash !== now.head.hash ||
        !ownerKeyInForce(now, head.position + 1, signer)) throw refused("Journal-loss recovery requires the original pending reference and a current owner key.");
    if (recordedJournalLoss(history, now, attempt, journal)) return true;
    if (pointer.writer) {
      const { host, pid } = pointer.writer;
      if (typeof host !== "string" || !host || !Number.isSafeInteger(pid) || pid <= 0 || (host === hostname() && pidAlive(pid)))
        throw refused("Confirm that the original submitting process has finished on its host before recording journal loss.");
      if (host !== hostname() && !writerGone)
        throw new EngineError("ANCHOR_WRITER_CONFIRMATION_REQUIRED",
          `The original writer ran on ${host}. After confirming it has stopped, run irontrellis anchor --abandon ${attempt} --lost-journal --writer-gone --reason '<why>' with the original history and disposition log. The entry may already be public.`);
    }
    const view = readDispositionLog(journal);
    if (view.torn || view.lines.some(l => l.kind === "anchor-disclosure-armed" && l.attemptId === attempt))
      throw refused("The journal contains recoverable evidence. Repair it or use the original anchor recovery procedure.");
    return false;
  };
  if (check()) return;
  const digest = abandonmentDigest(historyId, binding, attempt, head, comment);
  const signature = await signer.signHash(digest, { purpose: "anchor-disclosure", historyId });
  if (!suiteFor(signer.scheme).verify(digest, signature, signer.credential)) throw refused("The journal-loss approval did not verify.");
  store.withExclusiveWriter(writer => {
    writer.guardInitiation?.();
    if (check()) return;
    const record = { historyId, journal, attempt, head, reason: comment, warning: lossWarning, ...(writerGone ? { writerGone: true } : {}), approval: { keyId: signer.keyId, signature } };
    publishAtomic(lossPath(history, attempt), Buffer.from(JSON.stringify(record) + "\n"), history);
  });
}

function postResult(view: ReturnType<typeof readDispositionLog>, armed: DispositionLine, state: ReplayState) {
  const disclosure = armed.disclosure as AnchorDisclosure;
  const key = ownerKeysAt(state, disclosure.head.position + 1).find(k => k.keyId === disclosure.input.requesterKeyId);
  const hash = view.lineHashes[view.lines.indexOf(armed)];
  const line = view.lines.find(l => l.kind === "anchor-post-result" && l.attemptId === armed.attemptId && l.armedHash === hash);
  if (!key || !line || lineSignatureStatus(line, (id, role, scheme) =>
    role === "owner" && id === key.keyId && scheme === key.scheme ? key.credential : undefined) !== "VERIFIED") return;
  if (line.result === "not-connected") return line.result;
  // Older numeric results recorded only the status. They cannot establish the origin or content of the reply.
  if (line.result === "entry-conflict") return 409;
}

/** The pointer follows the history even when a later command selects another journal. Older dispatches live in the known journals. */
export function pendingAnchorAttempt(history: string, state: ReplayState, journals: readonly string[], importIds?: ReadonlySet<string>): AnchorAttempt | undefined {
  const historyId = state.eventHistoryHashes[0];
  const complete = (id: string) => {
    const record = state.overrideDispositions.get(id);
    return record?.recordedFrom === "SAME_APPEND" && record.eventId === "event:disposition:" + id &&
      Array.isArray(record.coveredEventIds) && record.coveredEventIds.includes("event:anchor:" + id);
  };
  const reference = readAnchorPointer(history, historyId);
  const pointer = reference && !complete(reference.attempt) ? reference : undefined;
  for (const journal of new Set([...(pointer ? [pointer.journal] : []), ...journals])) {
    const view = readDispositionLog(journal);
    if (view.torn) throw refused(`Repair the incomplete disposition journal before submitting another anchor: ${journal}`);
    const abandoned = new Map(view.lines.filter(l => l.kind === "anchor-abandoned").map(l => [l.attemptId, l]));
    const armed = view.lines.filter(l => l.kind === "anchor-disclosure-armed" &&
      (l.disclosure as AnchorDisclosure | undefined)?.historyId === historyId &&
      (l.disclosure as AnchorDisclosure).input.journalId === anchorJournalId(history, journal));
    if (pointer?.journal === journal && !armed.some(l => l.attemptId === pointer.attempt) && !recordedJournalLoss(history, state, pointer.attempt, journal))
      throw new EngineError("ANCHOR_JOURNAL_MISSING", `Restore the original disposition journal for anchor attempt ${pointer.attempt}: ${journal}. If it is lost and the original submitting command has finished, use anchor --abandon ${pointer.attempt} --lost-journal --reason '<why>' with the original history and journal paths. The entry may already be public.`, { reason: "JOURNAL_MISSING", attempt: pointer.attempt, journal });
    for (const line of armed) {
      const attempt = String(line.attemptId);
      const decision = abandoned.get(attempt);
      const ids = (line.disclosure as AnchorDisclosure).input.dispositions.map(d => d.intentId);
      if (importIds && !ids.some(id => importIds.has(id))) continue;
      if (ids.every(id => state.overrideDispositions.has(id)) ||
          decision && verifiedAbandonment(state, (line.disclosure as AnchorDisclosure).input.journalId, attempt, decision)) continue;
      const result = postResult(view, line, state);
      if (result === "not-connected" || recordedJournalLoss(history, state, attempt, realpathSync(journal))) continue;
      return { attempt, journal, intentIds: ids, ...(result === undefined ? {} : { status: result }) };
    }
  }
  return undefined;
}

/** Close local recovery with the current owner's explicit decision. A later submission still needs its own approvals. */
export async function abandonAnchorAttempt(store: HistoryStore, journal: string, attempt: string, reason: string, signer: Signer): Promise<number | undefined> {
  const comment = checkReason(reason), history = realpathSync(store.path);
  const receiptPath = anchorReceiptPath(history, attempt);
  const journalId = anchorJournalId(history, journal), state = store.state(), head = state.head, historyId = state.eventHistoryHashes[0]!;
  const check = () => {
    const now = store.state();
    if (now.head.hash !== head.hash || !ownerKeyInForce(now, head.position + 1, signer))
      throw refused("Abandonment requires a current owner key at the reviewed head.");
    if (retainedReceiptPresent(receiptPath) || now.events.some(e => e.id === "event:anchor:" + attempt))
      throw new EngineError("ANCHOR_RECEIPT_AVAILABLE", "The receipt was retained or recorded. Inspect the history and complete the original attempt.");
  };
  check();
  const view = readDispositionLog(journal);
  const armed = view.lines.find(l => l.kind === "anchor-disclosure-armed" && l.attemptId === attempt);
  const original = armed?.disclosure as AnchorDisclosure | undefined;
  if (original?.historyId !== historyId || original.input.journalId !== journalId)
    throw refused("Abandonment requires the original history and armed anchor journal.");
  const digest = abandonmentDigest(historyId, journalId, attempt, head, comment);
  const signature = await signer.signHash(digest, { purpose: "anchor-disclosure", historyId });
  if (!suiteFor(signer.scheme).verify(digest, signature, signer.credential)) throw refused("The owner signature for abandonment did not verify.");
  store.withExclusiveWriter(writer => {
    writer.guardInitiation?.();
    check();
    recordAnchorAbandonment(journal, historyId, journalId, attempt, comment, { keyId: signer.keyId, signature }, head,
      signer.signHashSync ? { signer: { signer, role: "owner" } } : { keyUnavailable: "asynchronous owner approval recorded in the abandonment" });
  });
  return undefined;
}

export type AnchorDisclosureInput = Readonly<{
  attemptId: string; operationId: string; journalId: string; requesterKeyId: string; requestedAt: number; deadline: number;
  dispositions: readonly SameAppendDisposition[]; intentLineHashes: readonly string[]; attestation: HeadAttestation;
  target: Readonly<{ url: string; origin: string; logKey: string; publisherKey: string; witnesses: readonly string[];
    tsa: Readonly<{ url: string; authorities: readonly { chain: readonly string[]; validFrom: string | null; validUntil: string | null }[] }> | null }>;
}>;

export function publicAnchorEndpoint(raw: string) {
  const url = new URL(raw);
  if (url.username || url.password || url.search || url.hash) throw refused("Anchor approval requires a public endpoint without credentials, query or fragment.");
  return url;
}

export function anchorRoundSigners(event: CanonicalEvent, rule: ReturnType<typeof controlRuleAt>, deadline: number) {
  const end = eligibleSigners({ ...event, timestamp: deadline }, rule);
  return eligibleSigners(event, rule).map((k, i) => ({ ...k, counts: k.counts && end[i]!.counts,
    class: k.class === "HUMAN" ? end[i]!.class : k.class }));
}

export function prepareAnchorDisclosure(state: ReplayState, input: AnchorDisclosureInput) {
  const { attemptId, journalId, requesterKeyId, requestedAt, deadline, attestation, target, dispositions, intentLineHashes } = input;
  const exact = (value: object, names: string[]) => same(Object.keys(value).sort(), names.sort());
  if (!exact(input, ["attemptId", "operationId", "journalId", "requesterKeyId", "requestedAt", "deadline", "attestation", "target", "dispositions", "intentLineHashes"]) ||
      !exact(target, ["url", "origin", "logKey", "publisherKey", "witnesses", "tsa"]) ||
      target.tsa && !exact(target.tsa, ["url", "authorities"])) throw refused("The disclosure contains unsupported fields.");
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(input.operationId) || !/^[a-f0-9]{32}$/.test(attemptId) || !isContentHash(journalId) || !isU53(requestedAt) || !isU53(deadline) ||
      requestedAt > Date.now() || Math.max(requestedAt, state.head.canonicalTime, Date.now()) >= deadline ||
      !Array.isArray(dispositions) || !Array.isArray(intentLineHashes) || intentLineHashes.length !== dispositions.length ||
      !intentLineHashes.every(isContentHash) || dispositions.length < 1 || dispositions.length > 2 ||
      new Set(dispositions.map(d => d.intentId)).size !== dispositions.length || attemptId !== dispositions[0]!.intentId ||
      !same(dispositions.map(d => d.path), paths.filter(p => dispositions.some(d => d.path === p)))) throw refused("Invalid anchor attempt, deadline or override sequence.");
  for (const d of dispositions) {
    const notice = noticeForPath(d.path)!;
    if (!/^[a-f0-9]{32}$/.test(d.intentId) || checkReason(d.reason) !== d.reason || !isU53(d.intentAt) || d.intentAt > requestedAt ||
        notice.noticeId !== d.noticeId || noticeSha256(notice.text) !== d.noticeSha256) throw refused("An anchor intent or installed notice differs.");
  }
  const epoch = ownerKeyEpochAt(state, state.head.position + 1)!;
  const context = anchorContextOf(state);
  if (!epoch.keys.some(k => k.keyId === requesterKeyId) || attestation.keyId !== requesterKeyId || !same(state.head, attestation.head) ||
      !verifyHeadAttestation(attestation, context.domain, contextKeysAt(context, state.head.position), context.algorithm))
    throw refused("The anchor attestation must name the independently verified current head and its requester.");
  publicAnchorEndpoint(target.url);
  const explicit = dispositions.map(d => d.path);
  if (target.url !== guardRekorUrl(target.url, { allowRemote: explicit.includes(paths[0]!), allowPublicLog: explicit.includes(paths[1]!) }) ||
      rekorLogKey(target.origin, target.logKey).publicKey.export({ type: "spki", format: "der" }).toString("base64") !== target.logKey)
    throw refused("The anchor destination or its pinned verification key differs.");
  if (target.tsa) {
    const u = publicAnchorEndpoint(target.tsa.url);
    if (u.protocol !== "https:" && !(u.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname))) throw refused("Invalid timestamp authority URL.");
    if (!target.tsa.authorities.length || target.tsa.authorities.some(a => !a.chain.length || a.chain.some(h => !isContentHash(h)))) throw refused("Invalid timestamp authority trust chain.");
  }
  const timestamp = Math.max(state.head.canonicalTime, requestedAt);
  const rules = (["ANCHOR_RECORDED", "OVERRIDE_DISPOSITION_RECORDED"] as const).map(type => {
    const event = { type, timestamp, id: attemptId, data: {} };
    const rule = controlRuleAt(state, event, state.head.position + 1);
    return { required: rule.required, keys: anchorRoundSigners(event, rule, deadline) };
  });
  const eligible = rules[0]!.keys.filter(k => k.counts && rules[1]!.keys.some(b => b.keyId === k.keyId && b.counts))
    .map(k => ({ keyId: k.keyId, human: k.class === "HUMAN" && rules[1]!.keys.some(b => b.keyId === k.keyId && b.class === "HUMAN") }));
  const required = Math.max(...rules.map(r => r.required));
  if (eligible.length < required || !eligible.some(k => k.human)) throw refused("The owner set cannot approve this disclosure through the deadline.");
  return { version, input, historyId: state.eventHistoryHashes[0]!, domain: state.genesis.domain, head: state.head, epoch: epoch.fromPosition,
    disclosed: { log: "attestation digest and publisher signature", ...(target.tsa ? { tsa: ["attestation digest and nonce", "verified inclusion checkpoint digest and nonce"] } : {}) },
    artifactSha256: sha256Hex(rekorArtifactOf(attestation)), roundThresholds: rules.map(r => r.required), required, eligible };
}
export type AnchorDisclosure = ReturnType<typeof prepareAnchorDisclosure>;

export async function approveAnchorDisclosure(state: ReplayState, request: AnchorDisclosure, signer: Signer) {
  const expected = prepareAnchorDisclosure(state, request.input);
  const key = ownerKeyEpochAt(state, state.head.position + 1)!.keys.find(k => k.keyId === signer.keyId);
  if (!same(request, expected) || !key || credentialId(key) !== credentialId(signer) || !request.eligible.some(k => k.keyId === signer.keyId))
    throw refused("The proposed anchor or disclosure signer differs from the trusted replay.");
  const signature = await signer.signHash(hashCanonical([version, request], "sha256"), { purpose: "anchor-disclosure", historyId: request.historyId });
  return { keyId: signer.keyId, signature };
}

export function anchorApprovalQuorum(state: ReplayState, request: AnchorDisclosure, signatures: readonly ControlAuthorization[]) {
  if (!same(prepareAnchorDisclosure(state, request.input), request)) throw refused("The approval no longer matches the trusted history.");
  const ids = new Set<string>(), credentials = new Set<string>(), digest = hashCanonical([version, request], "sha256");
  for (const entry of signatures) {
    const key = ownerKeyEpochAt(state, state.head.position + 1)!.keys.find(k => k.keyId === entry.keyId);
    const suite = key && suiteFor(key.scheme);
    if (!key || !suite || !request.eligible.some(k => k.keyId === key.keyId) || ids.has(key.keyId) || credentials.has(credentialId(key)) ||
        !suite.isSignature(entry.signature) || !suite.verify(digest, entry.signature, key.credential)) throw refused("Invalid or repeated anchor disclosure approval.");
    ids.add(key.keyId);
    credentials.add(credentialId(key));
  }
  return ids.size >= request.required && request.eligible.some(k => k.human && ids.has(k.keyId));
}

function connectionNeverMade(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  if (error instanceof AggregateError) return error.errors.length > 0 && error.errors.every(connectionNeverMade);
  return ["ECONNREFUSED", "ENOTFOUND", "EAI_AGAIN"].includes(String((error as NodeJS.ErrnoException).code));
}

/** Each network handoff begins inside both locks. The reply is awaited after release. */
export function anchorTransport(store: HistoryStore, journal: string, request: AnchorDisclosure, approvals: readonly ControlAuthorization[],
  signer: Signer, monotonicDeadline: number, send: (url: string, init: RequestInit) => Promise<Response>, recheckProposal: () => void,
  retention?: { save: Awaited<ReturnType<typeof prepareAnchorReceipt>>; previous: { fromSize: number; fromRootHash: string; fromLogIndex: number } | null }) {
  let armed: DispositionLine | undefined;
  let posted = false;
  return (url: string, init: RequestInit) => {
    const target = request.input.target;
    const entryPost = url === target.url + "/api/v2/log/entries" && init.method === "POST" && new Headers(init.headers).get("content-type") === "application/json";
    const tsaPost = url === target.tsa?.url && init.method === "POST" && new Headers(init.headers).get("content-type") === "application/timestamp-query";
    const logRead = init.method === "GET" && init.body == null && url.startsWith(target.url + "/api/v2/") &&
      /^(checkpoint|tile\/\d+\/(x\d{3}\/)*\d{3}(\.p\/\d+)?)$/.test(url.slice((target.url + "/api/v2/").length));
    if ((!entryPost && !tsaPost && !logRead) || init.redirect !== "error" || new Headers(init.headers).has("authorization"))
      throw refused("The transport exceeds the approved anchor destinations.");
    let entrySignature: string | undefined;
    if (entryPost) {
      const body = JSON.parse(String(init.body)), entry = body.hashedRekordRequestV002;
      const signature = entry?.signature?.content;
      const digest = Buffer.from(request.artifactSha256.slice(2), "hex").toString("base64");
      const expected = { hashedRekordRequestV002: { digest, signature: { content: signature,
        verifier: { publicKey: { rawBytes: target.publisherKey }, keyDetails: "PKIX_ECDSA_P256_SHA_256" } } } };
      const publisher = createPublicKey({ key: Buffer.from(target.publisherKey, "base64"), type: "spki", format: "der" });
      if (posted || typeof signature !== "string" || !same(body, expected) ||
          !verify("sha256", rekorArtifactOf(request.input.attestation), publisher, Buffer.from(signature, "base64"))) throw refused("The actual Rekor entry differs from the approved digest or publisher.");
      entrySignature = signature;
    }
    const result = store.withExclusiveWriter(writer => {
      if (entryPost) {
        const pending = pendingAnchorAttempt(store.path, store.state(), [journal]);
        if (pending) throw new EngineError("ANCHOR_ATTEMPT_PENDING", "An earlier anchor submission is unresolved.", pending);
      }
      const recheck = () => {
        recheckProposal();
        writer.guardInitiation?.();
        if (store.readOnlyReason() || performance.now() >= monotonicDeadline || signer.keyId !== request.input.requesterKeyId ||
            anchorJournalId(store.path, journal) !== request.input.journalId || !anchorApprovalQuorum(store.state(), request, approvals))
          throw refused("The anchor disclosure no longer has authority at this head.");
      };
      return startAnchorContact(journal, request, approvals, armed, recheck, () => {
        if (entryPost) {
          const path = pendingPath(store.path);
          publishAtomic(path, Buffer.from(JSON.stringify({ historyId: request.historyId, attempt: request.input.attemptId,
            journal: realpathSync(journal), writer: { host: hostname(), pid: process.pid } }) + "\n"), journal, { replace: true });
          posted = true;
        }
        return send(url, init);
      }, signer, entrySignature && retention ? retention.save.sealDispatch({ at: Date.now(), signature: entrySignature, publisher: target.publisherKey,
        previous: retention.previous, witnessed: target.witnesses.length > 0, tsa: target.tsa?.url ?? null }) : undefined);
    });
    armed = result.armed;
    if (!entryPost || !signer.signHashSync) return result.reply;
    return result.reply.then(async response => {
      if (response.status !== 409 || response.redirected || response.url !== url) return response;
      const body = await boundedAnswer(response, REKOR_RESPONSE_MAX_BYTES, url);
      let status;
      try { status = JSON.parse(body); } catch { /* An unrecognized response leaves the dispatch uncertain. */ }
      if (!response.headers.has("via") && !response.headers.has("proxy-status") &&
          response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() === "application/json" &&
          status?.code === 6 && typeof status.message === "string" && status.message.trim())
        recordAnchorPostResult(journal, result.armed, "entry-conflict", signer);
      throw new EngineError("ANCHOR_LOG_REJECTED", "The entry POST answered HTTP 409.", { status: 409 });
    }, error => {
      if (connectionNeverMade(error?.cause)) {
        recordAnchorPostResult(journal, result.armed, "not-connected", signer);
        throw new EngineError("ANCHOR_LOG_REJECTED", "The connection to Rekor was never made. The submission was not delivered and the attempt is closed.",
          { reason: "NOT_CONNECTED" });
      }
      throw error;
    });
  };
}
