/**
 * INTERNAL (re-exported by the subpath "./internal-operator", never by the package's index): the open state of a
 * LocalOwner, so the hook's agent briefing (SPEC-F25-02 section 10) reads the history hashes the owner already holds
 * instead of hashing every event again. Read only; the state is the owner's current one.
 */
import type { BudgetRecord } from "./budgets.ts";
import type { Signer } from "./signer.ts";
import type { ReplayState } from "./types.ts";
import type { RemoteWitnessConfig } from "./witness-client.ts";

const states = new WeakMap<object, () => ReplayState>();
const stores = new WeakMap<object, object>();
/** Called once by openLocalOwner for the handle it returns. */
export function registerOwnerState(owner: object, read: () => ReplayState, store: object): void { states.set(owner, read); stores.set(owner, store); }
/** The events, the history hash at each position and the head of an owner handle this process opened, or undefined. */
export function ownerHistoryView(owner: object): Readonly<{ events: ReplayState["events"]; eventHistoryHashes: ReplayState["eventHistoryHashes"]; head: ReplayState["head"] }> | undefined {
  const read = states.get(owner);
  if (read === undefined) return undefined;
  const s = read();
  return Object.freeze({ events: s.events, eventHistoryHashes: s.eventHistoryHashes, head: s.head });
}

const FEW = 5;
/** An id as it stands when it is plain, else quoted and escaped. */
const shown = (id: string): string => /^[\w.:@/-]+$/.test(id) ? id : JSON.stringify(id);
/**
 * One sentence for each kind of limit which reaches `agentId` for one of `actions` at `at` and which the coding-agent hook never
 * uses up. The hook records no allowed call: maxTransactions and a budget's countCap. A tool call carries no amount, which a budget
 * counts as 0: amountCap and perOperationCap. (A grant with an amount limit refuses such a call: AMOUNT_REQUIRED.) A withdrawn grant
 * (or one below a withdrawn grant), an ended grant and a closed or ended budget are left out.
 */
export function uncountedLimits(state: ReplayState, agentId: string, actions: ReadonlySet<string>, at: number): readonly string[] {
  const ended = (end: number | null | undefined): boolean => end !== null && end !== undefined && at >= end;
  const withdrawn = (id: string | undefined): boolean => {
    for (let r = id === undefined ? undefined : state.authorities.get(id); r !== undefined; r = r.grant.kind === "PERMISSION" && r.grant.parentAuthorityId !== undefined ? state.authorities.get(r.grant.parentAuthorityId) : undefined) if (r.revocationEventId !== undefined) return true;
    return false;
  };
  const counts: string[] = [], amounts: string[] = [];
  for (const [id, { grant }] of state.authorities) {
    if (grant.kind !== "PERMISSION" || grant.granteeId !== agentId || grant.constraints.maxTransactions === undefined) continue;
    if (ended(grant.constraints.expiresAt) || withdrawn(id) || !grant.constraints.actions.some((a) => actions.has(a))) continue;
    counts.push(`grant ${shown(id)} (max transactions ${grant.constraints.maxTransactions})`);
  }
  const roles = new Set([...state.currentTenureIdsByAgent.get(agentId) ?? []].map((id) => state.tenures.get(id)).filter((t) => t !== undefined && !t.closed).map((t) => t!.roleId));
  for (const b of state.budgets.values() as Iterable<BudgetRecord>) {
    if (b.status !== "ACTIVE" || ended(b.expiresAt)) continue;
    const { actorIds, roleIds, actions: only } = b.subjects;
    if ((actorIds !== null && !actorIds.includes(agentId)) || (roleIds !== null && !roleIds.some((r) => roles.has(r))) || (only !== null && !only.some((a) => actions.has(a)))) continue;
    if (b.countCap !== null) counts.push(`budget ${shown(b.budgetId)} (count ${b.countCap})`);
    // A count cap that other calls have used up still refuses; a used-up amount cap doesn't, because 0 more fits. The gateway's start names the same caps for its own calls.
    if (b.amountCap !== null || b.perOperationCap !== null) amounts.push(`The amount cap of budget ${shown(b.budgetId)} counts no hook call: a tool call carries no amount.`);
  }
  const more = (n: number, what: string): string[] => n > FEW ? [`${n - FEW} more ${what}`] : [];
  return [
    ...(counts.length === 0 ? [] : [`The hook doesn't count calls, so these limits count no hook call: ${[...counts.slice(0, FEW), ...more(counts.length, "limits")].join(", ")}.`]),
    ...amounts.slice(0, FEW), ...more(amounts.length, "budgets have an amount cap.").map((s) => `And ${s}`),
  ];
}
/** The same for an owner handle this process opened (the hook's session start). */
export function ownerUncountedLimits(owner: object, agentId: string, actions: ReadonlySet<string>, at: number): readonly string[] {
  const read = states.get(owner);
  return read === undefined ? [] : uncountedLimits(read(), agentId, actions, at);
}
/** What to do about it, the same words in the doctor and at the session start. */
export const UNCOUNTED_FIX = "To limit the number of calls, use the gateway, which records each call, or give a grant that ends soon. A grant with --max-amount never allows a tool call.";

/**
 * The options with which a witness check may complete an interrupted key change through the closed `requireOnOpen` gate
 * (witness-session.ts #completeCounted). An object made here, not an option by name: only the command line's owner commands
 * ask for one, and nothing a public caller writes into the options has this effect.
 */
const completing = new WeakMap<object, CommandRegistration | undefined>();
export function rotationCompletingCheck(registration?: CommandRegistration): Readonly<{ force?: boolean }> {
  const options = Object.freeze({});
  completing.set(options, registration);
  return options;
}
export const completesRotation = (options: object): boolean => completing.has(options);
/**
 * With it, such a check may also register the history with a witness that the signed binding names without a receipt (bound while it
 * was away) and that does not know the history (witness-session.ts #registerCounted). `signer`: the owner key this command holds,
 * read only when such a witness is found; it is compared with the keys in force and signs nothing here. `given`: the witness that
 * `witness add` names on this command line; its token goes before the side file's.
 */
export type CommandRegistration = Readonly<{ signer: () => Signer | undefined; given?: RemoteWitnessConfig }>;
export const commandRegistration = (options: object): CommandRegistration | undefined => completing.get(options);

/**
 * `handle` (a store, or an owner's handle) leaves an interrupted key change alone: it neither sends it to a witness again nor
 * completes nor discards it (witness-operations.md §7.1), and its writes are refused until an owner command settled it. For the
 * programs of this product that run without a person before them (the hooks, a connector renewal, the gateway), and for questions.
 * A program with its own library handle is not concerned: there the next owner call settles the change, as documented.
 */
const leaving = new WeakSet<object>();
export function leaveKeyChange(handle: object): void { leaving.add(stores.get(handle) ?? handle); }
export const leavesKeyChange = (store: object): boolean => leaving.has(store);

/**
 * `handle` belongs to one of the two commands that settle an interrupted owner key change also without an owner key in force:
 * `witness sync` and `owner recover`. After the loss of the owner key no handle has one, so without this nothing could send the
 * prepared recovery or rotation again, and every owner write would stay refused. The record holds every signature it needs; this
 * handle makes none. Set by those two commands alone, never by the hooks, the gateway, a connector renewal, a background worker
 * or a question; `leaveKeyChange` is stronger.
 */
const settling = new WeakSet<object>();
export function settleKeyChange(handle: object): void { settling.add(stores.get(handle) ?? handle); }
export const settlesKeyChange = (store: object): boolean => settling.has(store);

/**
 * The next key change of `handle` is not made once the history holds the event `eventId`: an earlier change that the caller found
 * prepared and undecided. Whoever completes it, up to the write itself, one command makes one change. Asked by `owner rotate-key`.
 */
const instead = new WeakMap<object, string>();
export function onlyUnlessRecorded(handle: object, eventId: string): void { instead.set(stores.get(handle) ?? handle, eventId); }
export const earlierKeyChangeOf = (store: object): string | undefined => instead.get(store);
/**
 * What an override's command did when it only recorded a change sealed by an earlier run: that change stands in an append of its own, so no
 * SAME_APPEND record can name it. `withDisposition` refuses with DISPOSITION_NOT_RECORDED; the command line takes the result from here and
 * records the override from its disposition log (LOG_IMPORT), as `irontrellis dispositions record` does.
 */
const alone = new WeakMap<object, unknown>();
export function recordedAlone<E extends object>(error: E, result: unknown): E { alone.set(error, result); return error; }
export const resultRecordedAlone = (error: unknown): unknown => (typeof error === "object" && error !== null ? alone.get(error) : undefined);
/** The earlier change was completed meanwhile: nothing was written for the one asked for. Internal: the command reports the earlier one. */
export class EarlierKeyChangeRecorded extends Error {}
