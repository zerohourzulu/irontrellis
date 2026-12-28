/**
 * A job is recorded with its server's entry in gateway.json as it was then, also with the names in "env" and "envReviewed", and with the
 * approval of its tool. With another entry or approval no run sends the job, and a kept reply is not shown. This file only finds out whether
 * one of them is the reason, and what differs. It decides nothing. What differs is for the operator (names, never a value); the agent learns
 * only that the entry or the approval changed.
 */
import { same, type Json } from "./data.ts";
import { approvalChanges } from "./tool-refused.ts";

const TOLD = "The operator changed this server's entry in the gateway's settings after this job was admitted";
const ASK = "Tell the operator, and don't make the call in another way.";
export const ENTRY_CHANGED_WAITING = `${TOLD}, so the gateway doesn't send the job now. ${ASK}`;
export const ENTRY_CHANGED_MAYBE_SENT = `${TOLD}. The job may already have been sent; if a reply was kept, it can't be shown now. ${ASK}`;
export const ENTRY_NEXT_WAITING = "Put the old entry back in gateway.json and start the gateway again. Change the entry when the job has finished.";
export const ENTRY_NEXT_MAYBE_SENT = "The job may already have been sent, so look at the provider first. A kept reply is shown again when the old entry is back in gateway.json and the gateway was started again.";
const APPROVED = "The operator approved another definition of this job's tool in the gateway's settings after this job was admitted";
export const APPROVAL_CHANGED_WAITING = `${APPROVED}, so the gateway doesn't send the job now. ${ASK}`;
export const APPROVAL_CHANGED_MAYBE_SENT = `${APPROVED}. The job may already have been sent; if a reply was kept, it can't be shown now. ${ASK}`;
export const APPROVAL_NEXT_WAITING = "The job is sent only under the approval it was admitted with, and only while the server lists the tool like that. Put the old \"approval\" back into this job in gateway.json, run the server's older version, and start the gateway again.";
export const APPROVAL_NEXT_MAYBE_SENT = "The job may already have been sent, so look at the provider first. A kept reply is shown again when the old \"approval\" is back in this job in gateway.json and the gateway was started again; the server can stay as it is.";

const LISTS = ["env", "envReviewed"] as const;
const names = (entry: Json, field: string): readonly string[] => Array.isArray(entry[field]) ? entry[field] as string[] : [];
const equal = (a: unknown, b: unknown): boolean => same({ value: a ?? null }, { value: b ?? null });

/** The recorded terms and today's differ in the server's entry, or in the approval of the tool, and in nothing else. The arguments are compared by the caller. */
export function onlyEntryDiffers(recorded: Json, now: Json): boolean {
  const rest = (terms: Json): Json => ({ ...terms, upstream: null, approval: null, arguments: null });
  return (!equal(recorded.upstream, now.upstream) || !equal(recorded.approval, now.approval)) && same(rest(recorded), rest(now));
}
/** What differs in the two terms, the entry first; `approval`: the entry is the same, so only the approval is the reason. */
export function termsChanges(before: Json, now: Json): Readonly<{ changes: readonly string[]; approval: boolean }> {
  const entry = entryChanges(before.upstream as Json, now.upstream as Json), approved = approvalChanges((before.approval ?? {}) as Json, (now.approval ?? {}) as Json);
  return { changes: [...entry, ...approved.map((change) => `${change} in "approval"`)], approval: entry.length === 0 };
}
/** What differs: the names of variables, and of the other fields. No value of a field is repeated: an argument can hold a secret. */
export function entryChanges(before: Json, now: Json): readonly string[] {
  const changes: string[] = [];
  for (const field of LISTS) {
    const old = names(before, field), current = names(now, field);
    const added = current.filter((name) => !old.includes(name)), gone = old.filter((name) => !current.includes(name));
    changes.push(...added.map((name) => `${name} was added to "${field}"`), ...gone.map((name) => `${name} was taken out of "${field}"`));
    if (added.length + gone.length === 0 && !equal(old, current)) changes.push(`the order in "${field}" changed`);
  }
  const others = [...new Set([...Object.keys(before), ...Object.keys(now)])].filter((field) => !(LISTS as readonly string[]).includes(field)).sort();
  for (const field of others) if (!equal(before[field], now[field])) changes.push(`"${field}" changed`);
  return changes;
}
/**
 * Where only the fingerprint of the recorded terms is known: the entry without names that were added since, if one fits. Tried are both
 * lists left out, each list, and each single name. Names that were taken out or exchanged can't be found this way.
 */
export function entryBeforeAdditions(terms: Json, fits: (terms: Json) => boolean): Json | undefined {
  const entry = terms.upstream as Json;
  const without = (drop: (field: string, name: string) => boolean): Json => {
    const { env: _env, envReviewed: _reviewed, ...rest } = entry, kept: Record<string, unknown> = { ...rest };
    for (const field of LISTS) { const left = names(entry, field).filter((name) => !drop(field, name)); if (left.length > 0) kept[field] = left; }
    return kept;
  };
  const all = LISTS.flatMap((field) => names(entry, field));
  if (all.length === 0) return undefined;
  const tries = [() => true, (field: string) => field === "env", (field: string) => field === "envReviewed", ...all.map((one) => (_field: string, name: string) => name === one)];
  for (const drop of tries) { const before = without(drop); if (!equal(before, entry) && fits({ ...terms, upstream: before })) return before; }
  return undefined;
}
