/**
 * INTERNAL (re-exported by the subpath "./internal-operator", never by the package's index): the open state of a
 * LocalOwner, so the hook's agent briefing (SPEC-F25-02 section 10) reads the history hashes the owner already holds
 * instead of hashing every event again. Read only; the state is the owner's current one.
 */
import type { ReplayState } from "./types.ts";

const states = new WeakMap<object, () => ReplayState>();
/** Called once by openLocalOwner for the handle it returns. */
export function registerOwnerState(owner: object, read: () => ReplayState): void { states.set(owner, read); }
/** The events, the history hash at each position and the head of an owner handle this process opened, or undefined. */
export function ownerHistoryView(owner: object): Readonly<{ events: ReplayState["events"]; eventHistoryHashes: ReplayState["eventHistoryHashes"]; head: ReplayState["head"] }> | undefined {
  const read = states.get(owner);
  if (read === undefined) return undefined;
  const s = read();
  return Object.freeze({ events: s.events, eventHistoryHashes: s.eventHistoryHashes, head: s.head });
}
