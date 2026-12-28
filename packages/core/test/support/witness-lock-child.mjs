// Witness side-file lock tests: one process that updates the side file with real schema fields (witness-state-lock.test.mjs).
// argv[2] is a JSON spec: { id, dir, module, statePath, lockPath, observer, edit, repeat?, hold?, backdate?, sentinel?, clockOriginNs? }.
// With `sentinel`, the change creates <dir>/inside.sentinel exclusively and removes it at its end; "<id> sentinel EEXIST" is noted when
// it was there already, because another writer is inside (witness-tenures.mjs).
// It writes <dir>/<id>.inside each time its change runs, and <dir>/<id>.result.json at the end ({ ok } or { ok: false, code,
// detail }). A child killed by the test cannot write the result; the test then relies on its markers and its exit signal.
import { appendFileSync, closeSync, existsSync, openSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { SENTINEL } from "./witness-tenures.mjs";

const spec = JSON.parse(process.argv[2]);
const { updateWitnessState } = await import(spec.module);
const pause = (ms) => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };
const note = (line) => { if (spec.observer) appendFileSync(spec.observer, spec.id + " " + line + "\n"); };
const waitFor = (file) => { const end = Date.now() + 30000; while (!existsSync(file)) { if (Date.now() > end) throw new Error("gate timeout " + file); pause(5); } };
const hash = (n) => "0x" + n.toString(16).padStart(64, "0");
const KEY = "w1.example+16a07cbd+ARERERERERERERERERERERERERERERERERERERERERER"; // a valid note verifier key (transparency/note.ts verifierKey("w1.example", 32 bytes of 0x11))
const witness = (doc, origin) => doc.witnesses[origin] ?? { url: "https://" + origin + "/", verifierKey: KEY, registered: false };

/** Each edit changes real fields of the side file (witness-state.ts:5-12), keeping everything else as it is. */
function apply(doc, edit, i) {
  const o = edit.origin ?? "w1.example";
  switch (edit.kind) {
    case "headRefused": return { ...doc, witnesses: { ...doc.witnesses, [o]: { ...witness(doc, o), headRefused: { code: "HEAD_REFUSED_BY_TEST", message: "refused " + spec.id, detectedAt: 1765584000000, position: 3, config: hash(7) } } } };
    case "splitView": return { ...doc, witnesses: { ...doc.witnesses, [o]: { ...witness(doc, o), splitView: { detectedAt: 1765584000000, message: "split view seen by " + spec.id } } } };
    case "latestCheckpoint": return { ...doc, witnesses: { ...doc.witnesses, [o]: { ...witness(doc, o), latest: { head: { hash: hash(5), position: 5, canonicalTime: 1765584000005 }, fetchedAt: 1765584000123 }, checkpoint: { size: 6, rootB64: "AAAA", note: "checkpoint by " + spec.id } } } };
    case "policyAdd": { const base = doc.policy ?? { witnesses: [], quorum: 1, mode: "async", maxUnwitnessedEvents: 1000, requireOnOpen: false, cacheMs: 60000 }; return { ...doc, policy: { ...base, witnesses: [...base.witnesses.filter((w) => w.verifierKey !== edit.key), { url: edit.url, verifierKey: edit.key }] } }; }
    case "sameWitness": {
      // A later edit of one witness by another writer: its policy entry renamed, and a new split-view alarm on its entries.
      const witnesses = Object.fromEntries(Object.entries(doc.witnesses).map(([o, e]) => [o, e.verifierKey === edit.key ? { ...e, splitView: { detectedAt: 1765584000999, message: "a later alarm" } } : e]));
      const policy = doc.policy === undefined ? undefined : { ...doc.policy, witnesses: doc.policy.witnesses.map((w) => (w.verifierKey === edit.key ? { ...w, name: "later-edit" } : w)) };
      return { ...doc, witnesses, ...(policy === undefined ? {} : { policy }) };
    }
    case "policy": return { ...doc, policy: { witnesses: [{ url: "https://" + o + "/", verifierKey: KEY }], quorum: 1, mode: "async", maxUnwitnessedEvents: 1000, requireOnOpen: false, cacheMs: 60000 } };
    case "pending": { const position = edit.base + i; return { ...doc, pending: [...doc.pending, { kind: "statement", head: { hash: hash(position), position, canonicalTime: 1765584000000 + position } }] }; }
    default: throw new Error("unknown edit " + edit.kind);
  }
}

// With `clockOriginNs` (a process.hrtime value of the test process), the result carries `marks`: ms after that origin on the same
// system-wide monotonic clock (the test then has one time line for both processes).
const origin = spec.clockOriginNs === undefined ? undefined : BigInt(spec.clockOriginNs);
const marks = {};
const mark = (name) => { if (origin !== undefined) marks[name] = Math.round(Number(process.hrtime.bigint() - origin) / 1000) / 1000; };
let result;
const accepted = [], busy = [];
try {
  for (let i = 0; i < (spec.repeat ?? 1); i += 1) {
    // With `collect`, a busy update (STORE_BUSY: not acquired, nothing written) is recorded and the next one is tried.
    try {
    updateWitnessState(spec.statePath, undefined, (doc) => {
      note("inside");
      mark("inside");
      let mine = false;
      if (spec.sentinel === true) { try { closeSync(openSync(join(spec.dir, SENTINEL), "wx")); mine = true; } catch (error) { if (error?.code !== "EEXIST") throw error; note("sentinel EEXIST"); } }
      // A stalled holder, as another process sees it: its lock's modification time is older than ten seconds. (Where the lock
      // cannot be touched, as under a Windows handle without sharing, the attempt is skipped: only an old release reads it.)
      if (spec.backdate === true) { try { const past = new Date(Date.now() - 11000); utimesSync(spec.lockPath, past, past); } catch { /* see above */ } }
      writeFileSync(spec.dir + "/" + spec.id + ".inside", String(i));
      if (spec.hold !== undefined) { waitFor(spec.hold); mark("holdSeen"); }
      if (spec.stallMs !== undefined) pause(spec.stallMs);
      const next = apply(doc, spec.edit, i);
      if (mine) unlinkSync(join(spec.dir, SENTINEL));
      note("changed");
      mark("changed");
      return next;
    });
    mark("returned");
    accepted.push(i);
    } catch (error) { if (spec.collect === true && error?.code === "STORE_BUSY") { busy.push(i); continue; } throw error; }
  }
  result = { ok: true, accepted, busy, ...(origin === undefined ? {} : { marks }) };
} catch (error) {
  result = { ok: false, code: error?.code, message: String(error?.message ?? error), detail: error?.detail === undefined ? undefined : JSON.parse(JSON.stringify(error.detail, (k, v) => (typeof v === "bigint" ? String(v) : v))) };
}
note("result " + (result.ok ? "ok" : result.code));
writeFileSync(spec.dir + "/" + spec.id + ".result.json", JSON.stringify(result));
