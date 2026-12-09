import {entityRuntime} from './entity-runtime-registry.ts';
/**
 * B3 stage 1 (spec r3 §5.1, §9.2; Coordinator ruling (a) 20261111T0516Z; Astra-Sec 20261111T051829Z, 052352Z, 052743Z;
 * Astra 20261111T052619Z, 052654Z): the facts a format-2 gateway needs to verify ONE packed item, derived inside Core's
 * validated query from the state it already holds, and returned as constant-size detached data.
 *
 * The request names one item: its final position and, when the item holds a used recovery permit, that permit's approved
 * position and generation id. The answer echoes the exact captured request, so the gateway can require that the tuple it
 * verifies is the tuple Core answered (a changed final position, permit position or generation id refuses). It holds:
 * - `admissions`: the history's admission count (O(1); B3 §14's allowance when no high-water record exists). Observation only.
 * - `retention`: the binding a full replay derives at `finalPosition` for the fixed slot, `{storageId, policy}`, or null
 *   when no storage id was bound to the slot by then. `policy` is "default" or the newest retention record of that storage
 *   id at or before the position, as `retentionAt` in the gateway derives it.
 * - `permit`: the history point at `approvedPosition` (`{hash, canonicalTime}`, or null when the position is beyond the
 *   history), and whether that exact generation id was recorded for the fixed slot.
 *
 * No ReplayState, map, function or store escapes. The slot is the constructor's, never the caller's.
 *
 * Backing (no per-call scan): one index per state object, built from the validated events once and extended over each new
 * suffix. The index is fenced on the history hash of its last indexed position, so a truncated, rolled-back or replaced
 * history in the same object is re-indexed from the start, never trusted. It keeps:
 * - storage-id ACTIVATIONS of the slot: the first STORAGE_GENERATION_ADVANCED position of each storage id. At most
 *   STORAGE_ID_LIMIT (64) rows. Repeated advances of the active id add no row, and a retired id never reactivates, so
 *   "the last activation at or before r" is "the storage id of the last advance at or before r".
 * - per storage id, its RECORD_RETENTION_POLICY_SET events in position order. At most RETENTION_POLICY_LIMIT (256) each.
 * - the set of every generation id recorded for the slot, the latest and previous ones and all older ones alike.
 * Lookups are binary searches over those rows and one set membership.
 */
import { types } from "node:util";
import type { ReplayState } from "./types.ts";
import { STORE_COUNTERS } from "#test-seams";

export type PackedItemRequest = Readonly<{ finalPosition: number; permit?: Readonly<{ approvedPosition: number; generationId: string }> }>;
export type PackedItemRetention = Readonly<{ storageId: string; policy: "default" | Readonly<{ eventId: string; position: number }> }>;
export type PackedItemFacts = Readonly<{
  request: PackedItemRequest;
  admissions: number;
  retention: PackedItemRetention | null;
  permit?: Readonly<{ approvedPosition: number; head: Readonly<{ hash: string; canonicalTime: number }> | null; generationRecordedForSlot: boolean }>;
}>;

const INVALID = (): never => { throw new TypeError("INVALID_INPUT"); };
/** A frozen null-prototype record: an absent key reads as undefined, never an inherited Object.prototype member. */
const rec = <T extends object>(fields: T): T => Object.freeze(Object.assign(Object.create(null) as T, fields));
/** An own member of a record or undefined; nothing inherited is ever read (Astra-Sec 20261111T060904Z). */
const own = (value: object, key: string): unknown => (Object.hasOwn(value, key) ? (value as Record<string, unknown>)[key] : undefined);
const u53 = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;
/**
 * Own enumerable data properties exactly `required` (+ `optional`), on a plain object; accessors are never invoked. A Proxy
 * is refused UNREAD, before any reflective operation (prototype, keys, descriptors) that could run one of its traps
 * (Astra-Sec 20261111T055050Z): `types.isProxy` and `typeof` run no trap.
 */
function closedData(value: unknown, required: readonly string[], optional: readonly string[] = []): Readonly<Record<string, unknown>> {
  if (value === null || typeof value !== "object" || types.isProxy(value) || Array.isArray(value)) INVALID();
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) INVALID();
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Object.getOwnPropertySymbols(value as object).length > 0) INVALID();
  // A null-prototype copy: a key the input lacks reads as undefined, never an inherited Object.prototype value or getter
  // (Astra 20261111T055540Z item 1).
  const out: Record<string, unknown> = Object.create(null);
  for (const [key, d] of Object.entries(descriptors)) {
    if (!required.includes(key) && !optional.includes(key)) INVALID();
    // Own descriptor members only: an accessor descriptor has no own `value`, and an inherited one is never consulted.
    if (!Object.hasOwn(d, "value") || !Object.hasOwn(d, "enumerable") || d.enumerable !== true) INVALID();
    out[key] = d.value;
  }
  for (const key of required) if (!Object.hasOwn(out, key)) INVALID();
  return out;
}
/** Capture and validate the closed request before any use: safe non-negative integers, a 0x+64-hex generation id. */
export function capturePackedItemRequest(input: unknown): PackedItemRequest {
  const r = closedData(input, ["finalPosition"], ["permit"]);
  if (!u53(r.finalPosition)) INVALID();
  // The optional permit counts only as an OWN property of the input (checked on the null-prototype copy).
  if (!Object.hasOwn(r, "permit")) return rec({ finalPosition: r.finalPosition as number });
  const p = closedData(own(r, "permit"), ["approvedPosition", "generationId"]);
  const approvedPosition = own(p, "approvedPosition"), generationId = own(p, "generationId");
  if (!u53(approvedPosition) || typeof generationId !== "string" || !/^0x[0-9a-f]{64}$/.test(generationId)) INVALID();
  return rec({ finalPosition: r.finalPosition as number, permit: rec({ approvedPosition: approvedPosition as number, generationId: generationId as string }) });
}

type Activation = Readonly<{ position: number; storageId: string }>;
type Retention = Readonly<{ position: number; eventId: string }>;
type SlotIndex = { upTo: number; lastHash: string | undefined; activations: Activation[]; seen: Set<string>; retentions: Map<string, Retention[]>; generations: {has(id:string):boolean;add?(id:string):unknown} };
/** The no-rescan control counts index builds and indexed events through the inert STORE_COUNTERS seam (published: inert). */
function ownSeam<T extends object, K extends keyof T>(seams: T, key: K): T[K] | undefined {
  const d = Object.getOwnPropertyDescriptor(seams, key);
  return d !== undefined && Object.hasOwn(d, "value") ? (d.value as T[K]) : undefined;
}
const count = (name: "packedItemIndexBuilds" | "packedItemIndexEvents", amount = 1): void => { ownSeam(STORE_COUNTERS, "count")?.(name, amount); };
const indexes = new WeakMap<object, Map<string, SlotIndex>>();
type Rec = Readonly<Record<string, unknown>>;

function indexFor(state: ReplayState, slot: string): SlotIndex {
  const owner=entityRuntime(state);
  let bySlot = indexes.get(state);
  if (bySlot === undefined) { bySlot = new Map(); indexes.set(state, bySlot); }
  let index = bySlot.get(slot);
  const length = state.events.length;
  // The fence: the indexed prefix must still be this history's prefix, else index again from the start.
  if (index === undefined || index.upTo > length || (index.upTo > 0 && state.eventHistoryHashes[index.upTo - 1] !== index.lastHash)) {
    // A bounded replay owner has an immutable committed prefix. Do not reuse persisted membership across a broken fence.
    if(owner!==undefined&&index!==undefined){owner.stopped=true;throw Error('PACKED_ITEM_OWNER_PREFIX_CHANGED');}
    const generations=owner===undefined?new Set<string>():{has(id:string){
      const position=owner.packedItemGenerations.get(id);
      if(position===undefined)return false;
      const event=state.events[Number(position)]!;
      return event.type==="STORAGE_GENERATION_ADVANCED" && event.data.generationId===id && event.data.slot===slot;
    }};
    index = { upTo: 0, lastHash: undefined, activations: [], seen: new Set(), retentions: new Map(), generations };
    bySlot.set(slot, index);
    count("packedItemIndexBuilds");
  }
  for (let p = index.upTo; p < length; p += 1) {
    const e = state.events[p]!, d = e.data as Rec;
    if (e.type === "STORAGE_GENERATION_ADVANCED" && d.slot === slot) {
      index.generations.add?.(d.generationId as string);
      if (!index.seen.has(d.storageId as string)) { index.seen.add(d.storageId as string); index.activations.push(Object.freeze({ position: p, storageId: d.storageId as string })); }
    } else if (e.type === "RECORD_RETENTION_POLICY_SET" && d.slot === slot) {
      const list = index.retentions.get(d.storageId as string) ?? [];
      list.push(Object.freeze({ position: p, eventId: e.id }));
      index.retentions.set(d.storageId as string, list);
    }
  }
  if (length > index.upTo) count("packedItemIndexEvents", length - index.upTo);
  index.upTo = length;
  index.lastHash = length === 0 ? undefined : state.eventHistoryHashes[length - 1];
  return index;
}
/** The last row with position <= r (rows are in increasing position order), or undefined. */
function lastAtOrBefore<T extends { position: number }>(rows: readonly T[], r: number): T | undefined {
  let lo = 0, hi = rows.length - 1, found: T | undefined;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (rows[mid]!.position <= r) { found = rows[mid]; lo = mid + 1; } else hi = mid - 1;
  }
  return found;
}

/** The facts for one captured request, from `state`, for the fixed `slot`. Constant-size frozen data. */
export function packedItemFacts(state: ReplayState, slot: string, request: PackedItemRequest): PackedItemFacts {
  const index = indexFor(state, slot), r = own(request, "finalPosition") as number;
  const asked = own(request, "permit") as PackedItemRequest["permit"];
  const active = lastAtOrBefore(index.activations, r);
  let retention: PackedItemRetention | null = null;
  if (active !== undefined) {
    const policy = lastAtOrBefore(index.retentions.get(active.storageId) ?? [], r);
    retention = rec({ storageId: active.storageId, policy: policy === undefined ? "default" as const : rec({ eventId: policy.eventId, position: policy.position }) });
  }
  let permit: PackedItemFacts["permit"];
  if (asked !== undefined) {
    const p = own(asked, "approvedPosition") as number, generationId = own(asked, "generationId") as string;
    const event = state.events[p], hash = state.eventHistoryHashes[p];
    permit = rec({
      approvedPosition: p,
      head: event === undefined || hash === undefined ? null : rec({ hash, canonicalTime: event.timestamp }),
      generationRecordedForSlot: index.generations.has(generationId),
    });
  }
  return rec({ request, admissions: state.intentAdmissions.size, retention, ...(permit === undefined ? {} : { permit }) });
}
