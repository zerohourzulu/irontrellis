import { randomUUID } from "node:crypto";
import { anchorApprovalQuorum, anchorRoundSigners, type AnchorDisclosure } from "./anchor-disclosure.ts";
import { verifyPacket, type AnchorRecordEvidence } from "./anchor-recovery.ts";
import { canonicalEncode } from "./canonical.ts";
import { anchorIntentFromLine } from "./dispositions.ts";
import { EngineError } from "./errors.ts";
import { controlAuthorizationChallenge, controlAuthorizationHash, controlEffectHash } from "./events.ts";
import { controlRuleAt, ownerKeysAt } from "./owner-keys.ts";
import { sameAppendRecordData, type ControlAuthorizer } from "./owner.ts";
import { withProspectiveEvent } from "./replay.ts";
import type { Signer } from "./signer.ts";
import type { CanonicalEvent, ControlAuthorization, ReplayState } from "./types.ts";

export type AnchorRecord = Readonly<{ evidence: AnchorRecordEvidence; disclosure?: { request: AnchorDisclosure; approvals: readonly ControlAuthorization[] } }>;
const refused = (message: string) => new EngineError("CONTROL_AUTHORIZATION_INVALID", message);
const same = (a: unknown, b: unknown) => canonicalEncode(a) === canonicalEncode(b);

export function anchorRecordEffects(state: ReplayState, record: AnchorRecord, at: number): readonly CanonicalEvent[] {
  const { packet, authorization, seal, intentLines } = record.evidence;
  verifyPacket(state, packet, authorization, seal);
  if (intentLines.length !== packet.intents.length || at < state.head.canonicalTime || at < packet.anchoredAt)
    throw refused("The anchor completion timestamp or original intents differ.");
  const dispositions = packet.intents.map((i, index) => anchorIntentFromLine(intentLines[index]!, i.intentId, i.lineSha256));
  const allowed = ["anchor --allow-remote", "anchor --allow-public-log"];
  if (!same(dispositions.map(d => d.path), allowed.filter(path => dispositions.some(d => d.path === path))))
    throw refused("Only the original anchor flags may accompany a retained receipt.");
  if (record.disclosure) {
    const { request, approvals } = record.disclosure;
    const t = request.input.target, publisher = packet.receipt.publisher as { publicKey?: string };
    if (!anchorApprovalQuorum(state, request, approvals) || packet.attempt !== request.input.attemptId ||
        !same(dispositions, request.input.dispositions) || !same(packet.attestation, request.input.attestation) ||
        t.url !== packet.url || t.logKey !== packet.logKey || t.origin !== packet.origin || publisher?.publicKey !== t.publisherKey)
      throw refused("The actual anchor or its disposition differs from the approved disclosure.");
  }
  const id = "event:anchor:" + packet.attempt;
  return [{ id, type: "ANCHOR_RECORDED", timestamp: at, data: {
    anchor: "rekor-v2", receipt: packet.receipt, anchoredHead: packet.attestation.head, anchoredAt: packet.anchoredAt } },
    ...dispositions.map(d => ({ id: "event:disposition:" + d.intentId, type: "OVERRIDE_DISPOSITION_RECORDED" as const,
      timestamp: at, data: sameAppendRecordData(d, [id]) }))];
}

export function anchorRecordVisits(state: ReplayState, record: AnchorRecord, effects: readonly CanonicalEvent[], requester: string, deadline: number, coSigner?: string) {
  if (!effects.length || !same(anchorRecordEffects(state, record, effects[0]!.timestamp), effects) ||
      !ownerKeysAt(state, state.head.position + 1).some(k => k.keyId === requester) || effects[0]!.timestamp >= deadline ||
      record.disclosure && (record.disclosure.request.input.deadline !== deadline || record.disclosure.request.input.requesterKeyId !== requester))
    throw refused("The receipt-bearing rounds differ from the independently verified recording plan.");
  const visits: number[] = [];
  for (const [index, event] of effects.entries()) {
    const rule = controlRuleAt(state, event, state.head.position + 1);
    const keys = anchorRoundSigners(event, rule, deadline).filter(k => k.counts);
    if (keys.length < rule.required || !keys.some(k => k.class === "HUMAN")) throw refused("Insufficient eligible owners for anchor recording.");
    if (rule.required === 1 && keys.some(k => k.keyId === requester && k.class === "HUMAN")) continue;
    if (!coSigner || keys.some(k => k.keyId === coSigner && k.keyId !== requester && (rule.required > 1 || k.class === "HUMAN"))) visits.push(index + 1);
  }
  return visits;
}

export async function signAnchorRecord(state: ReplayState, record: AnchorRecord, at: number, signer: Signer, authorize: ControlAuthorizer, operationId = randomUUID() as string) {
  const deadline = authorize.operationDeadline!;
  const checkTime = () => {
    if (Date.now() >= deadline || performance.now() >= (authorize.operationMonotonicDeadline ?? Infinity)) throw refused("The anchor recording approval expired.");
  };
  const effects = anchorRecordEffects(state, record, at), visits = anchorRecordVisits(state, record, effects, signer.keyId, deadline);
  const signed: CanonicalEvent[] = [];
  let trial = state;
  for (const [index, event] of effects.entries()) {
    checkTime();
    const previousHead = trial.head;
    const rule = controlRuleAt(trial, event, previousHead.position + 1), signers = anchorRoundSigners(event, rule, deadline);
    const input = { domain: trial.genesis.domain, eventId: event.id, eventType: event.type, timestamp: event.timestamp,
      previousHead, effectHash: controlEffectHash(event, trial.hashAlgorithm) };
    const challengeHash = controlAuthorizationHash(input, trial.hashAlgorithm);
    const entries: ControlAuthorization[] = [];
    if (signers.some(k => k.keyId === signer.keyId && k.credential === signer.credential && k.counts && (rule.required > 1 || k.class === "HUMAN")))
      entries.push({ keyId: signer.keyId, signature: await signer.signHash(challengeHash, { purpose: "control-authorization" }) });
    if (visits.includes(index + 1)) entries.push(...await authorize({ event, challengeHash, challenge: controlAuthorizationChallenge(input),
      previousHead, required: rule.required, signers, operation: { operationId, requestId: randomUUID(), ordinal: index + 1,
        deadline, baseHead: state.head, effects, signedPrefix: signed.slice(), anchorRecord: record } }));
    checkTime();
    const [first, ...others] = entries;
    if (!first || !entries.some(e => signers.some(k => k.keyId === e.keyId && k.counts && k.class === "HUMAN")) ||
        entries.some(e => !signers.some(k => k.keyId === e.keyId && k.counts))) throw refused("The anchor round lacks eligible owner signatures.");
    const result = { ...event, data: { ...event.data, controlAuthorization: first, ...(others.length ? { additionalControlAuthorizations: others } : {}) } };
    const next = withProspectiveEvent(trial, result);
    if (!next.ok) throw refused("The signed anchor round failed replay: " + next.reason);
    trial = next.state;
    signed.push(result);
  }
  return signed;
}
