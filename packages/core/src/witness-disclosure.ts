import { realpathSync } from "node:fs";
import { canonicalEncode, isContentHash, isU53 } from "./canonical.ts";
import { suiteFor } from "./crypto/suites.ts";
import { checkReason, saveWitnessRegistration, startWitnessDisclosureContact, type DispositionLine } from "./dispositions.ts";
import { EngineError } from "./errors.ts";
import { hashCanonical } from "./hash.ts";
import { noticeForPath, noticeSha256 } from "./notices.ts";
import { controlRuleAt, eligibleSigners, ownerKeyEpochAt } from "./owner-keys.ts";
import { credentialId } from "./owner-policy.ts";
import type { SameAppendDisposition } from "./owner.ts";
import { acceptsOverrideDispositions } from "./state.ts";
import type { HistoryStore } from "./store.ts";
import type { Signer } from "./signer.ts";
import type { CanonicalEvent, ControlAuthorization, ReplayState } from "./types.ts";
import { normalizeWitnessConfig, normalizeWitnessPolicy, remoteWitness, withoutWitnessContact, withSingleAttemptContact, withWitnessRegistrationReads, type RemoteWitnessConfig, type WitnessPolicy } from "./witness-client.ts";
import { bindingPolicyOf, boundPolicyOf, boundWitnessesOf } from "./witness-session.ts";

const version = "irontrellis-witness-disclosure/1";
const insecure = "witness add --allow-insecure-http";
const offline = "witness add --allow-offline";
const refused = (message: string) => new EngineError("CONTROL_AUTHORIZATION_INVALID", message);

export type WitnessDisclosureInput = Readonly<{
  attemptId: string; journalId?: string; requesterKeyId: string; requestedAt: number; deadline: number;
  witness: Pick<RemoteWitnessConfig, "url" | "verifierKey" | "allowInsecureHttp" | "name" | "timeoutMs">;
  registrationCredentialPresent: boolean; allowOffline: boolean;
  changes: Pick<WitnessPolicy, "quorum" | "requireOnOpen" | "maxUnwitnessedEvents" | "cacheMs" | "mode">;
  dispositions: readonly Pick<SameAppendDisposition, "intentId" | "intentAt" | "path" | "reason" | "noticeId" | "noticeSha256">[];
}>;

/** Bind the requester’s selected local journal and history. A copy of an open journal cannot repeat a dispatch. */
export function witnessRegistrationJournalId(historyPath: string, logPath: string): string {
  return hashCanonical(["irontrellis-witness-registration-journal/1", realpathSync(historyPath), realpathSync(logPath)], "sha256");
}

export function witnessDisclosureRules(state: ReplayState, id: string, start: number, deadline: number) {
  return (["WITNESSES_BOUND", "OVERRIDE_DISPOSITION_RECORDED"] as const).map(type => {
    // Neither rule changes the epoch or derives its threshold from a receipt.
    const event: CanonicalEvent = { id, type, timestamp: start, data: {} };
    const rule = controlRuleAt(state, event, state.head.position + 1);
    const ending = eligibleSigners({ ...event, timestamp: deadline }, rule);
    const eligible = eligibleSigners(event, rule).filter((s, i) => s.counts && ending[i]!.counts)
      .map(s => ({ keyId: s.keyId, human: s.class === "HUMAN" && ending.some(k => k.keyId === s.keyId && k.class === "HUMAN") }));
    return { type, required: rule.required, eligible };
  });
}

/** Rebuild from the signer's exact trusted replay and the operation they intend to approve. */
export function prepareWitnessDisclosure(state: ReplayState, input: WitnessDisclosureInput) {
  const { attemptId, requesterKeyId, requestedAt, deadline } = input;
  if (typeof attemptId !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(attemptId) ||
      !isU53(requestedAt) || !isU53(deadline) || requestedAt > Date.now() || Date.now() >= deadline || deadline <= requestedAt ||
      state.head.canonicalTime >= deadline || (input.journalId !== undefined && !isContentHash(input.journalId)) || typeof input.allowOffline !== "boolean" || typeof input.registrationCredentialPresent !== "boolean")
    throw refused("Invalid or elapsed witness disclosure attempt.");
  const witness = normalizeWitnessConfig(input.witness);
  if (witness.token !== undefined || witness.fetch !== undefined) throw refused("Only public witness options belong in the disclosure request.");
  if (!witness.allowInsecureHttp) throw refused("Expected the insecure witness override.");
  const paths = input.allowOffline ? [insecure, offline] : [insecure];
  if (!Array.isArray(input.dispositions) || input.dispositions.length !== paths.length || new Set(input.dispositions.map(d => d.intentId)).size !== paths.length)
    throw refused("Expected one distinct intent per witness override.");
  const dispositions = input.dispositions.map((d, i) => {
    const notice = noticeForPath(paths[i]!)!;
    if (d.path !== paths[i] || d.noticeId !== notice.noticeId || d.noticeSha256 !== noticeSha256(notice.text) ||
        typeof d.intentId !== "string" || !/^[0-9a-f]{32}$/.test(d.intentId) || !isU53(d.intentAt) || d.intentAt > requestedAt || checkReason(d.reason) !== d.reason)
      throw refused("Witness intent, order or installed notice differs.");
    return { path: d.path, noticeId: d.noticeId, noticeSha256: d.noticeSha256, intentId: d.intentId, intentAt: d.intentAt, reason: d.reason };
  });
  const epoch = ownerKeyEpochAt(state, state.head.position + 1);
  if (!acceptsOverrideDispositions(state) || !epoch?.keys.some(k => k.keyId === requesterKeyId))
    throw refused("Witness disclosure requires a current owner and a history supporting override dispositions.");
  const existing = boundWitnessesOf(state).filter(w => w.verifierKey !== witness.verifierKey);
  const { quorum, requireOnOpen, maxUnwitnessedEvents, mode, cacheMs } = input.changes;
  const changes = { ...(quorum === undefined ? {} : { quorum }), ...(requireOnOpen === undefined ? {} : { requireOnOpen }),
    ...(maxUnwitnessedEvents === undefined ? {} : { maxUnwitnessedEvents }), ...(mode === undefined ? {} : { mode }), ...(cacheMs === undefined ? {} : { cacheMs }) };
  // Validate the requested options independently of this machine's editable side file.
  // The signed policy below uses only witnesses bound in the verified history.
  normalizeWitnessPolicy({ witnesses: [], ...changes });
  const policy = bindingPolicyOf({ ...boundPolicyOf(state), ...changes }, existing.length + 1);
  return { version, attemptId, ...(input.journalId === undefined ? {} : { journalId: input.journalId }), requesterKeyId, requestedAt, deadline, historyId: state.eventHistoryHashes[0]!, domain: state.genesis.domain,
    originalHead: state.head, epochFromPosition: epoch.fromPosition, dispositions, totalRounds: 2 + dispositions.length,
    destination: { url: witness.url, verifierKey: witness.verifierKey, ...(witness.name === undefined ? {} : { name: witness.name }),
      ...(witness.timeoutMs === undefined ? {} : { timeoutMs: witness.timeoutMs }) },
    changes, policy, disclosure: { registrationCredentialPresent: input.registrationCredentialPresent,
      material: ["genesis", "owner-signed heads", "owner key history"], throughHead: state.head.hash },
    requirements: witnessDisclosureRules(state, attemptId, Math.max(requestedAt, state.head.canonicalTime), deadline) };
}

export type WitnessDisclosureRequest = ReturnType<typeof prepareWitnessDisclosure>;
/** Preserve both event-time eligibility and the eligibility reviewed for the whole attempt. */
export function witnessDisclosureSigners(event: CanonicalEvent, rule: ReturnType<typeof controlRuleAt>, request: WitnessDisclosureRequest) {
  const expected = request.requirements.find(r => r.type === event.type);
  if (!expected || expected.required !== rule.required) throw refused("The witness approval rule changed before signing.");
  const ending = eligibleSigners({ ...event, timestamp: request.deadline }, rule);
  return eligibleSigners(event, rule).map((key, i) => {
    const approved = expected.eligible.find(k => k.keyId === key.keyId);
    return { ...key, counts: key.counts && approved !== undefined && ending[i]!.counts,
      class: key.class === "HUMAN" && !approved?.human ? ending[i]!.class : key.class };
  });
}

/** Interpret a public proposal for independent replay. Rebuilding it checks all derived fields. */
export function witnessDisclosureInput(request: WitnessDisclosureRequest): WitnessDisclosureInput {
  return { attemptId: request.attemptId, ...(request.journalId === undefined ? {} : { journalId: request.journalId }), requesterKeyId: request.requesterKeyId,
    requestedAt: request.requestedAt, deadline: request.deadline, witness: { ...request.destination, allowInsecureHttp: true },
    registrationCredentialPresent: request.disclosure.registrationCredentialPresent, changes: request.changes,
    allowOffline: request.dispositions.some(d => d.path === offline), dispositions: request.dispositions };
}

function checked(state: ReplayState, expected: WitnessDisclosureInput, offered: WitnessDisclosureRequest) {
  const request = prepareWitnessDisclosure(state, expected);
  if (canonicalEncode(request) !== canonicalEncode(offered)) throw refused("The witness disclosure differs from the intended operation or independent history.");
  return { request, hash: hashCanonical([version, request], "sha256") };
}

/** An owner may convene a ceremony even when only other keys can approve it through expiry. */
export function verifyWitnessRequester(state: ReplayState, input: WitnessDisclosureInput, request: WitnessDisclosureRequest, proof: ControlAuthorization) {
  checked(state, input, request);
  const key = ownerKeyEpochAt(state, state.head.position + 1)?.keys.find(k => k.keyId === request.requesterKeyId);
  const challenge = hashCanonical(["irontrellis-witness-disclosure-requester/1", request], "sha256");
  if (!key || proof.keyId !== key.keyId || !suiteFor(key.scheme).isSignature(proof.signature) || !suiteFor(key.scheme).verify(challenge, proof.signature, key.credential))
    throw refused("The witness request is not signed by its current requester.");
}

export async function signWitnessRequester(state: ReplayState, input: WitnessDisclosureInput, request: WitnessDisclosureRequest, signer: Signer) {
  checked(state, input, request);
  if (signer.keyId !== request.requesterKeyId) throw refused("A different owner convened the witness request.");
  const challenge = hashCanonical(["irontrellis-witness-disclosure-requester/1", request], "sha256");
  const proof = { keyId: signer.keyId, signature: await signer.signHash(challenge, { purpose: "witness-disclosure-requester", historyId: request.historyId }) };
  verifyWitnessRequester(state, input, request, proof);
  return proof;
}

export async function approveWitnessDisclosure(state: ReplayState, expected: WitnessDisclosureInput, offered: WitnessDisclosureRequest, signer: Signer): Promise<ControlAuthorization> {
  const { request, hash } = checked(state, expected, offered);
  const key = ownerKeyEpochAt(state, state.head.position + 1)!.keys.find(k => k.keyId === signer.keyId);
  if (!key || credentialId(key) !== credentialId(signer) || !request.requirements.some(r => r.eligible.some(k => k.keyId === signer.keyId)))
    throw refused("The signer is ineligible for witness disclosure.");
  const signature = await signer.signHash(hash, { purpose: "witness-disclosure", historyId: request.historyId });
  if (Date.now() >= request.deadline || !suiteFor(key.scheme).verify(hash, signature, key.credential))
    throw refused("Witness disclosure signature failed or expired.");
  return { keyId: signer.keyId, signature };
}

/** Validate every supplied signature, including partial rounds. Return the rules that still need an approval. */
export function outstandingWitnessApprovals(state: ReplayState, expected: WitnessDisclosureInput, offered: WitnessDisclosureRequest, signatures: readonly ControlAuthorization[]) {
  const { request, hash } = checked(state, expected, offered);
  const keys = ownerKeyEpochAt(state, state.head.position + 1)!.keys;
  const signed = new Set<string>(), credentials = new Set<string>();
  for (const entry of signatures) {
    const key = keys.find(k => k.keyId === entry.keyId);
    if (!key || signed.has(key.keyId) || credentials.has(credentialId(key)) ||
        !request.requirements.some(r => r.eligible.some(k => k.keyId === key.keyId)) ||
        !suiteFor(key.scheme).isSignature(entry.signature) || !suiteFor(key.scheme).verify(hash, entry.signature, key.credential))
      throw refused("Duplicate, ineligible or invalid witness disclosure signature.");
    signed.add(key.keyId);
    credentials.add(credentialId(key));
  }
  if (Date.now() >= request.deadline) throw refused("Witness disclosure approval expired.");
  return request.requirements.filter(rule => {
    const counted = rule.eligible.filter(k => signed.has(k.keyId));
    return counted.length < rule.required || !counted.some(k => k.human);
  });
}

/** Run again with the actual transport inputs and the current replay immediately before dispatch. */
export function verifyWitnessDisclosure(state: ReplayState, expected: WitnessDisclosureInput, offered: WitnessDisclosureRequest, signatures: readonly ControlAuthorization[]): void {
  const [missing] = outstandingWitnessApprovals(state, expected, offered, signatures);
  if (missing) throw refused(missing.type + " lacks witness disclosure approval through the deadline.");
}

/**
 * Register the genesis covered by these independent approvals and save the verified receipt beside the history.
 * Prepare the request with witnessRegistrationJournalId(store.path, logPath) and the original open intents.
 * A successful call leaves those intents open for the separately signed binding and dispositions.
 * After a lost POST reply, reconcile the armed journal entry before starting another attempt.
 */
export async function registerApprovedWitness(store: HistoryStore, logPath: string, target: RemoteWitnessConfig,
  expected: WitnessDisclosureInput, offered: WitnessDisclosureRequest, signatures: readonly ControlAuthorization[], requester: Signer) {
  return registerAfterWitnessChecks(store, logPath, target, expected, offered, signatures, requester);
}

/** An existing sole freshness witness can supply its ordinary read-only opening check.
 * The target's proposed credential and policy never configure this store. */
export function checkWitnessesBeforeRegistration(store: HistoryStore, destination: string, verifierKey?: string) {
  const status = store.witnessStatus();
  const old = status?.policy.witnesses;
  if (verifierKey && status?.checkRequired && status.policy.requireOnOpen && old?.length === 1 &&
      old[0]!.url === destination && old[0]!.verifierKey === verifierKey &&
      status.bound.some(binding => binding.url === destination && binding.verifierKey === verifierKey)) {
    return withWitnessRegistrationReads({ url: destination, verifierKey, start: send => send() }, () => store.checkWitnesses());
  }
  return withoutWitnessContact(destination, () => store.checkWitnesses());
}

/** The owner may need its existing witness policy checked under the armed approval before registration. */
export async function registerAfterWitnessChecks(store: HistoryStore, logPath: string, target: RemoteWitnessConfig,
  expected: WitnessDisclosureInput, offered: WitnessDisclosureRequest, signatures: readonly ControlAuthorization[], requester: Signer,
  openingCheck?: () => Promise<void>) {
  const normalized = normalizeWitnessConfig(target);
  const { token, fetch: _transport, ...witness } = normalized;
  const actual = structuredClone({ ...expected, witness, registrationCredentialPresent: token !== undefined });
  const request = structuredClone(offered), approvals = structuredClone(signatures);
  const client = remoteWitness(normalized);
  const stopAt = performance.now() + (actual.deadline - Date.now());
  const options = requester.signHashSync ? { signer: { signer: requester, role: "owner" as const } } : { keyUnavailable: "asynchronous owner signer" };
  let armed: DispositionLine | undefined;
  const contact = <T>(start: (state: ReplayState) => Promise<T>) => store.withExclusiveWriter(writer => {
    const state = store.state();
    const recheck = () => {
      if (request.journalId !== witnessRegistrationJournalId(store.path, logPath))
        throw refused("The witness disclosure names a different dispatch journal or history file.");
      const owner = ownerKeyEpochAt(state, state.head.position + 1)?.keys.find(key => key.keyId === request.requesterKeyId);
      if (store.readOnlyReason() !== undefined || !owner || requester.keyId !== owner.keyId || credentialId(requester) !== credentialId(owner))
        throw refused("Registration requires the original requester and a writable history.");
      writer.guardInitiation?.();
      if (performance.now() >= stopAt) throw refused("Witness disclosure deadline elapsed before dispatch.");
      verifyWitnessDisclosure(state, actual, request, approvals);
    };
    // Its recheck covers one attempt: the transport never sends a request started here again (Astra 20261213T043836Z decision 3).
    return startWitnessDisclosureContact(logPath, request, approvals, options, armed, recheck, () => withSingleAttemptContact(() => start(state)));
  });
  const info = contact(() => client.info());
  armed = info.armed;
  await info.reply;
  if (openingCheck) await withWitnessRegistrationReads({
    url: witness.url, verifierKey: witness.verifierKey, start: send => contact(send).reply,
  }, openingCheck);
  const post = contact(async state => {
    const genesis = state.events[0]!;
    let registration;
    try { registration = await client.register(genesis); }
    catch (error) {
      if (error instanceof EngineError && (error.detail as { registrationRefused?: boolean } | undefined)?.registrationRefused) throw error;
      throw new EngineError("WITNESS_UNAVAILABLE", "A registration request was sent and its result is unknown. Keep the armed intents open.", {
        witnessRegistration: { status: "unknown", attemptId: request.attemptId, url: witness.url, verifierKey: witness.verifierKey },
        cause: error instanceof EngineError ? error.code : "WITNESS_UNAVAILABLE" });
    }
    try { saveWitnessRegistration(store.path, armed!, genesis, registration.receipt); }
    catch (error) {
      throw new EngineError("DISPOSITION_INPUT_INVALID", "The witness registered the history, but its verified receipt could not be saved.", {
        witnessRegistration: { status: "registered", attemptId: request.attemptId, url: witness.url, verifierKey: witness.verifierKey, receipt: registration.receipt },
        cause: error instanceof EngineError ? error.code : "RECEIPT_PUBLICATION_FAILED" });
    }
    return registration.receipt;
  });
  return post.reply;
}
