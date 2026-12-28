// Witness side-file lock tests: what the observer log and the sentinel say about two writers inside at once.
// The log (fs-gates.mjs and witness-lock-child.mjs append to it, one line per event, O_APPEND) holds for each tenure "inside", then
// "leaving" just BEFORE the call that releases the lock, then "unlock" after it. A tenure is read from "inside" to "leaving": the next
// writer may enter as soon as the lock is gone, before the leaving one has written "unlock". Until 23 December 2026 the end was
// "unlock", and a writer that was held up between its unlink and that note looked as if it were still inside.
// A release that failed ("stayed <code>") ended nothing: the tenure goes on.
// What this reading leaves open: an entry between a holder's "leaving" and its release. The holder has published by then and does
// nothing more to the side file.
import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";

/** The name of the sentinel file in the test's folder: a writer started with `sentinel: true` creates it exclusively for as long as
 * its change runs. The file system decides, whatever the order of the log. */
export const SENTINEL = "inside.sentinel";

/** The observer log as [{ id, ev }], in the order it was written. */
export function readEvents(observer) {
  if (!existsSync(observer)) return [];
  return readFileSync(observer, "utf8").split("\n").filter((line) => line !== "").map((line) => { const at = line.indexOf(" "); return { id: line.slice(0, at), ev: line.slice(at + 1) }; });
}

/** Every pair of writers that were inside at the same time, and every writer that found another one's sentinel. */
export function overlaps(list) {
  const open = new Set(), released = new Set(), found = [];
  for (const { id, ev } of list) {
    if (ev === "inside") { for (const other of open) if (other !== id) found.push(other + " was inside when " + id + " entered"); open.add(id); released.delete(id); }
    else if (ev === "leaving" && open.has(id)) { open.delete(id); released.add(id); }
    else if (ev.startsWith("stayed ") && released.has(id)) { released.delete(id); open.add(id); }
    else if (ev === "killed") { open.delete(id); released.delete(id); }
    else if (ev.startsWith("sentinel ")) found.push(id + " found another writer's sentinel (" + ev.slice("sentinel ".length) + ")");
  }
  return found;
}

/** A killed writer cannot remove its sentinel: the test that killed it does, once the process has ended. */
export const clearSentinel = (dir) => { rmSync(join(dir, SENTINEL), { force: true }); };

/** The log for a failure's message: its last `limit` lines (the file is gone with the test's folder). */
export function showEvents(list, limit = 200) {
  return "\nobserver log" + (list.length > limit ? ", last " + limit + " of " + list.length + " lines" : "") + ":\n" + list.slice(-limit).map((e) => e.id + " " + e.ev).join("\n");
}
