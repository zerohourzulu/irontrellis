import {
  canonicalEncode, controlEffect, signedControlEffect, noticeForPath, noticeSha256, TRELLIS2_FORMAT, validateEvent,
  type CanonicalEvent, type PreparedControlEvent,
} from "@ramex-labs/irontrellis";
import { CliError } from "./cli-error.ts";

export const OPERATION_REQUEST_VERSION = "irontrellis-cosign-prepared/2";
export const OPERATION_REPLY_VERSION = "irontrellis-cosign-entry/2";
export type OperationRound = NonNullable<PreparedControlEvent["operation"]>;
const uuid4 = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const same = (a: unknown, b: unknown): boolean => canonicalEncode(a) === canonicalEncode(b);
const invalid = (message: string): never => { throw new CliError("COSIGN_OPERATION_INVALID", message); };

/** Validate the complete public operation before writing it or presenting it to a signer. */
export function checkOperationRound(op: OperationRound, event: CanonicalEvent, deadline: number): void {
  if (!op || !uuid4.test(op.operationId) || !uuid4.test(op.requestId) || op.requestId === op.operationId ||
      !Number.isSafeInteger(op.deadline) || op.deadline !== deadline ||
      !op.baseHead || Object.keys(op.baseHead).length !== 3 || !Number.isSafeInteger(op.baseHead.position) || op.baseHead.position < 0 ||
      !Number.isSafeInteger(op.baseHead.canonicalTime) || !/^0x[a-f0-9]{64}$/.test(op.baseHead.hash) ||
      !Array.isArray(op.effects) || !(op.anchorRecord ? [1, 2, 3] : [2, 3, 4]).includes(op.effects.length) ||
      !Number.isSafeInteger(op.ordinal) || op.ordinal < 1 || op.ordinal > op.effects.length ||
      !Array.isArray(op.signedPrefix) || op.signedPrefix.length !== op.ordinal - 1)
    invalid("The operation identifiers, original head, deadline or round boundaries are invalid.");

  const effects = op.effects;
  if (op.witnessDisclosure && (effects[0]?.type !== "WITNESSES_BOUND" || op.witnessDisclosure.request.attemptId !== op.operationId ||
      op.witnessDisclosure.request.deadline !== deadline)) invalid("The witness disclosure belongs to a different operation.");
  for (const [index, effect] of effects.entries()) {
    const checked = validateEvent(effect, TRELLIS2_FORMAT, op.baseHead.position + index + 1, { commentReasons: true });
    if (!checked.ok || !same(effect.data, controlEffect(effect.data))) invalid("The plan contains an invalid or pre-signed public effect.");
  }
  const ids = effects.map(effect => effect.id);
  if (new Set(ids).size !== ids.length || !same(effects[op.ordinal - 1], event)) invalid("The current event must be the unique event planned for this round.");
  const recovery = effects[0]!.type === "OWNER_KEYS_ROTATED" && effects[1]?.data.path === "owner recover";
  const loss = effects[0]!.type === "WITNESSES_UNBOUND";
  if (loss !== (op.lossWitnesses !== undefined)) invalid("A loss-removal operation must include its selected witness receipts.");
  if (op.remoteProofs !== undefined && (!recovery || !op.initialRecovery || !Array.isArray(op.remoteProofs) ||
      !op.remoteProofs.length || op.remoteProofs.length > 64 || op.remoteProofs.some(id => typeof id !== "string") ||
      new Set(op.remoteProofs).size !== op.remoteProofs.length))
    invalid("Remote proofs must name distinct revealed keys of a recovery.");
  if (effects.length > 3 && !recovery) invalid("Only compound recovery can contain four events.");
  if (op.initialRecovery !== undefined) {
    const initial = op.initialRecovery;
    if (!recovery || !validateEvent(initial, TRELLIS2_FORMAT, op.baseHead.position + 1, { commentReasons: true }).ok ||
        !same({ ...initial, data: controlEffect(initial.data) }, effects[0]))
      invalid("The starting recovery approvals must match the proposed rotation.");
  }
  if (recovery && op.ordinal === 1 && !op.initialRecovery) invalid("A recovery rotation request must include its starting approvals.");
  if (Boolean(op.anchorRecord) !== (effects[0]!.type === "ANCHOR_RECORDED")) invalid("Anchor recording requires its retained receipt evidence.");
  if (op.anchorRecord) {
    if (op.anchorRecord.disclosure && op.anchorRecord.disclosure.request.input.operationId !== op.operationId)
      invalid("The receipt round belongs to a different disclosure.");
    if (effects.slice(1).some(e => e.type !== "OVERRIDE_DISPOSITION_RECORDED" || !same(e.data.coveredEventIds, [ids[0]])))
      invalid("Each anchor disposition must cover this receipt.");
  } else if (effects[0]!.type === "OWNER_KEYS_ROTATED") {
    const command = operationCommand(op).slice("irontrellis ".length);
    if (!effects.slice(1).every(record => record.type === "OVERRIDE_DISPOSITION_RECORDED" &&
        ((recovery && record.data.path === command) || record.data.path === command + " --emergency" || record.data.path === command + " --reset-policy")))
      invalid("The owner key event must be followed by its own override records.");
  } else if (effects[0]!.type === "WITNESSES_BOUND") {
    const record = effects[1];
    if (op.witnessDisclosure) {
      if (effects.length !== 1 + op.witnessDisclosure.request.dispositions.length) invalid("The disclosure and effect counts differ.");
    } else if (effects.length !== 2 || record?.type !== "OVERRIDE_DISPOSITION_RECORDED" || record.data.path !== "witness add --allow-offline" ||
        record.data.recordedFrom !== "SAME_APPEND" || record.data.outcome !== "done" || record.timestamp !== effects[0]!.timestamp ||
        !same(record.data.coveredEventIds, [ids[0]])) invalid("The witness binding must be followed by its offline override.");
  } else if (loss) {
    const record = effects[1];
    const lossData = effects[0]!.data.acceptedLoss as { reason?: string } | undefined;
    if (effects.length !== 2 || !lossData || record?.type !== "OVERRIDE_DISPOSITION_RECORDED" ||
        record.data.path !== "witness remove --accept-loss" || record.data.recordedFrom !== "SAME_APPEND" || record.data.outcome !== "done" ||
        record.timestamp !== effects[0]!.timestamp || record.data.reason !== lossData.reason || !same(record.data.coveredEventIds, [ids[0]]))
      invalid("The unbinding and disposition must describe the same reviewed loss.");
  } else {
    const record = effects[effects.length - 1]!;
    const register = effects[effects.length - 2]!;
    const path = record.data.path;
    if (record.type !== "OVERRIDE_DISPOSITION_RECORDED" || register.type !== "COUNTERPARTY_REGISTERED" ||
        (path !== "counterparty register --allow-key-rebind" && path !== "counterparty rotate --allow-key-rebind") ||
        (effects.length === 3 && (path !== "counterparty rotate --allow-key-rebind" || effects[0]!.type !== "COUNTERPARTY_RETIRED" ||
          effects[0]!.data.counterpartyId !== register.data.counterpartyId)) ||
        record.data.recordedFrom !== "SAME_APPEND" || record.data.outcome !== "done" || !same(record.data.coveredEventIds, ids.slice(0, -1)))
      invalid("The ordered counterparty effects and their disposition do not describe one supported rebind.");
  }
  for (const record of effects.filter(effect => effect.type === "OVERRIDE_DISPOSITION_RECORDED")) {
    const notice = noticeForPath(String(record.data.path));
    if (!notice || record.data.noticeId !== notice.noticeId || record.data.noticeSha256 !== noticeSha256(notice.text))
      invalid("The disposition differs from the installed notice for this override.");
  }
  for (const [i, signed] of op.signedPrefix.entries()) {
    const effect = i === 0 && op.remoteProofs ? signedControlEffect : controlEffect;
    if (!validateEvent(signed, TRELLIS2_FORMAT, op.baseHead.position + i + 1, { commentReasons: true }).ok ||
        !same({ ...signed, data: effect(signed.data) }, { ...effects[i], data: effect(effects[i]!.data) })) invalid("The signed prefix differs from the ordered public effects.");
  }
}

/** The requester label is determined by the verified disposition path. */
export function operationCommand(op: OperationRound): string {
  if (op.anchorRecord) return op.anchorRecord.disclosure ? "irontrellis anchor" : "irontrellis anchor --complete";
  if (op.effects[0]!.type === "WITNESSES_BOUND") return "irontrellis witness add";
  if (op.effects[0]!.type === "WITNESSES_UNBOUND") return "irontrellis witness remove";
  if (op.effects[0]!.type === "OWNER_KEYS_ROTATED") {
    const path = op.effects[1]?.data.path;
    if (path === "owner recover") return "irontrellis owner recover";
    return path === "owner rotate-key --emergency" || path === "owner rotate-key --reset-policy"
      ? "irontrellis owner rotate-key" : "irontrellis owner commit-next-key";
  }
  const path = op.effects.at(-1)!.data.path;
  return path === "counterparty rotate --allow-key-rebind" ? "irontrellis counterparty rotate" : "irontrellis counterparty register";
}

/** One collector invocation is one attempt. Local-only rounds can occur between directory rounds. */
export function operationRounds() {
  let fixed: string | undefined, priorOrdinal = 0;
  let priorPrefix: readonly CanonicalEvent[] = [];
  const seen = new Set<string>();
  return (op: OperationRound, historyId: string, domain: unknown) => {
    const snapshot = canonicalEncode({ operationId: op.operationId, historyId, domain, baseHead: op.baseHead, deadline: op.deadline, effects: op.effects, ...(op.anchorRecord ? { anchorRecord: op.anchorRecord } : {}), ...(op.witnessDisclosure ? { witnessDisclosure: op.witnessDisclosure } : {}), ...(op.lossWitnesses ? { lossWitnesses: op.lossWitnesses } : {}), ...(op.initialRecovery ? { initialRecovery: op.initialRecovery } : {}), ...(op.remoteProofs ? { remoteProofs: op.remoteProofs } : {}) });
    if ((fixed !== undefined && fixed !== snapshot) || op.ordinal <= priorOrdinal || seen.has(op.requestId) ||
        !same(priorPrefix, op.signedPrefix.slice(0, priorPrefix.length))) invalid("The operation, round order or previously signed prefix changed.");
    fixed = snapshot;
    priorOrdinal = op.ordinal;
    priorPrefix = structuredClone(op.signedPrefix);
    seen.add(op.requestId);
  };
}
