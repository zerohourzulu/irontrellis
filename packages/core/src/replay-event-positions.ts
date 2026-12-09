// Position selectors for bounded rule evaluation. A trial borrows only the immutable
// prefix it inherited. Its appended events are private and precede record publication.
import {entityRuntime} from "./entity-runtime-registry.ts";
import {EVENT_TYPE_CODES, type EventType, type ReplayState} from "./types.ts";
import type {EntityRuntime} from "./entity-runtime.ts";

type Prefix = {owner: EntityRuntime; length: number};
const inherited = new WeakMap<ReplayState, Prefix>();
function prefixOf(state: ReplayState): Prefix | undefined {
  const owner = entityRuntime(state);
  if (owner !== undefined) return {owner, length: owner.eventPayloads.table.length};
  return inherited.get(state);
}
export function inheritEventPositions(source: ReplayState, trial: ReplayState): void {
  const prefix = prefixOf(source);
  if (prefix !== undefined) inherited.set(trial, {owner: prefix.owner, length: Math.min(source.events.length, prefix.length)});
}

export function* candidatePositions(state: ReplayState, first: number, end: number, a: EventType, b: EventType) {
  const prefix = prefixOf(state);
  let p = first;
  if (prefix !== undefined) {
    const table = prefix.owner.eventPayloads.table, stop = Math.min(end, prefix.length);
    const left = EVENT_TYPE_CODES.get(a), right = EVENT_TYPE_CODES.get(b);
    for (; p < stop; p++) {
      const type = table.typeCodeAt(p);
      if (type === left || type === right) yield p;
    }
  }
  for (; p < end; p++) yield p;
}

/** The same transfer must close the obligation's creation tenure and open the
 * successor's current tenure. Both ids are single-use, and an agent terminates
 * only once. Join their indexed records before fetching either event body.
 * A trial's record overlay includes accepted events in its private suffix. */
export function* successionCandidates(state: ReplayState, agentId: string, fromTenure: string, toTenure: string) {
  const prefix = prefixOf(state);
  if (prefix === undefined) {
    yield* candidatePositions(state, 0, state.events.length, "AGENT_TERMINATED", "ROLE_TRANSFERRED");
    return;
  }
  const transfer = state.stateRecords.get("tenure\0" + fromTenure)?.record.endedPosition;
  if (typeof transfer !== "number" || transfer !== state.stateRecords.get("tenure\0" + toTenure)?.record.position) return;
  const termination = state.stateRecords.get("agent\0" + agentId)?.record.terminatedPosition;
  if (typeof termination !== "number" || termination >= transfer) return;
  // Authenticate only the two candidates. The transition checks both bodies,
  // including the transfer kind, rule, principal and tenure identities.
  for (const [position, expected] of [[termination, "AGENT_TERMINATED"], [transfer, "ROLE_TRANSFERRED"]] as const) {
    if (position >= prefix.length || prefix.owner.eventPayloads.table.typeCodeAt(position) === EVENT_TYPE_CODES.get(expected)) yield position;
  }
}

export function* generationCandidates(state: ReplayState, id: string) {
  const prefix = prefixOf(state);
  if (prefix !== undefined) {
    const stored = prefix.owner.packedItemGenerations.get(id);
    if (stored !== undefined && Number(stored) < prefix.length) yield Number(stored);
  }
  for (let p = prefix?.length ?? 0; p < state.events.length; p++) yield p;
}

type Positioned = Readonly<{position: number}>;
export function* dutyEvidenceEvents(state: ReplayState, dutyId: string, source: string) {
  const prefix = prefixOf(state);
  if (prefix === undefined) { yield* state.events; return; }
  const duty = state.stateRecords.get("duty\0" + dutyId)!.record;
  const intent = state.stateRecords.get("intent\0" + source)!.record;
  const positions = new Set<number>();
  const add = (p: unknown) => { if (typeof p === "number" && p < prefix.length) positions.add(p); };
  add(duty.position);
  add((duty.policy as Positioned).position);
  add(intent.declarationPosition);
  add(intent.admissionPosition);
  add(intent.consumptionPosition);
  for (const group of [duty.assignments, duty.reviews, intent.outcomes, intent.observations])
    for (const row of group as readonly Positioned[]) add(row.position);
  for (const row of duty.dispositions as readonly (Positioned & {type: EventType})[])
    if (row.type === "ATTEMPT_DUTY_CONTEST_RECORDED") add(row.position);
  for (const p of prefix.owner.outcomeReferences!.receiptPositions(source)) add(p);
  for (const p of [...positions].sort((a,b) => a-b)) yield state.events[p]!;
  for (let p = prefix.length; p < state.events.length; p++) yield state.events[p]!;
}
