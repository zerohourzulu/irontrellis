// Optional diagnostics only. The front's parent observes its spawn and exit. The detached
// worker can outlive that front. Compare its startup, never its completion, with these bounds.
const pid = (n) => Number.isSafeInteger(n) && n > 0;
const time = (n) => Number.isFinite(n) && n >= 0;
export function withMarkSource(answer, handle, exitMs, origin, enabled) {
  if (!enabled || answer.role !== "deny" || !pid(handle.pid) || !time(handle.t0) || !time(exitMs) || !time(origin)) return answer;
  const start = origin + handle.t0;
  return { ...answer, markSource: { frontPid: handle.pid, start, end: start + exitMs } };
}

const markOutcomes = new Set([
  "published", "no-session", "invalid-session", "no-route", "lock-unavailable", "unreadable-slot",
  "invalid-mark", "invalid-mark-session", "own-slot-absent", "wrong-generation", "wrong-route",
  "overflow", "too-large", "open-error", "write-error", "close-error", "short-write", "rename-error", "exception",
]);
const expired = /^(lock|entry|scan|commit)-expired-(caller|allowance|both)$/;
function ordered(records) {
  if (!Array.isArray(records) || records.length < 1 || records.length > 2) return false;
  for (const v of records) {
    if (v?.kind !== "recording-mark" || typeof v.outcome !== "string" ||
        !time(v.at) || !time(v.wall) || !time(v.elapsedMs) || v.elapsedMs > v.at) return false;
  }
  const [first, last] = records;
  if (records.length === 1) return markOutcomes.has(first.outcome) || expired.test(first.outcome);
  return first.outcome === "published" && last.at >= first.at &&
    (last.outcome === "cleared" || last.outcome === "clear-unconfirmed");
}

// Offline only. Supply all preceding answers and mark-only receipts from one diagnostic folder.
// Count both directions before interpreting any record. Never resolve an ambiguous match by elimination.
export function matchMarkReceipts(answers, receipts) {
  const workers = new Set(), repeated = new Set(), owners = new Map();
  for (const r of receipts) {
    if (!pid(r?.pid)) continue;
    if (workers.has(r.pid)) repeated.add(r.pid);
    workers.add(r.pid);
  }
  const matches = answers.map((answer) => {
    const s = answer?.markSource;
    if (answer?.role !== "deny" || !pid(s?.frontPid) || !time(s.start) || !time(s.end) || s.end < s.start) return [];
    const candidates = receipts.filter((r) => r?.ppid === s.frontPid && time(r.timeOrigin) && r.timeOrigin >= s.start && r.timeOrigin <= s.end);
    for (const r of candidates) owners.set(r, (owners.get(r) ?? 0) + 1);
    return candidates;
  });
  return matches.map((hits) => {
    if (hits.length !== 1) return undefined;
    const [r] = hits;
    if (owners.get(r) !== 1 || !pid(r.pid) || r.pid === r.ppid || repeated.has(r.pid)) return undefined;
    return r.dropped === 0 && ordered(r.records) ? r : undefined;
  });
}
