// MR-221 M1: one start in the three-starter race of host-lease-h1-m1-m2.test.mjs. Run with --conditions=irontrellis-test.
// argv: <role A|B|C> <storage> <markers directory>. Each role waits for and writes marker files at acquireHostLease's seam
// points, so the three starts interleave exactly as the review's scenario: B judges the ended lease, A takes it over, C passes
// its leftover sweep, B sets A's live lease aside, C creates its own, then B's link-back meets C's lease. MR-229: B holds the
// takeover guard from before its judgement, so A and C are refused at their sweep (C never reaches "swept") and B takes over.
import { existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const [role, storage, markers] = process.argv.slice(2);
const HOST_LEASE = (await import("#test-seams")).HOST_LEASE ?? {};
const ops = await import("../../dist/operations.js");
const mark = (name) => writeFileSync(join(markers, name), String(process.pid));
// A wait ends at the first of the names given (MR-229: with the takeover guard, C is refused before it reaches "swept").
const wait = (...names) => { const until = Date.now() + 30_000; while (!names.some((name) => existsSync(join(markers, name)))) { if (Date.now() > until) throw new Error(role + " timed out waiting for " + names.join(" or ")); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10); } };
const plan = {
  A: { before: "B-judged", at: {}, after: "A-done" },
  B: { at: { judged: () => wait("C-swept", "C-done"), aside: () => { if (!existsSync(join(markers, "C-done"))) { mark("B-aside"); wait("C-created"); } } }, after: "B-done" },
  C: { before: "A-done", at: { swept: () => { mark("C-swept"); wait("B-aside"); }, created: () => { mark("C-created"); wait("B-done"); } }, after: "C-done" },
}[role];
HOST_LEASE.at = (point) => { if (role === "B" && point === "judged") mark("B-judged"); plan.at[point]?.(); };
if (plan.before) wait(plan.before);
let outcome, lease, leftover;
try { lease = ops.acquireHostLease(storage); outcome = "OWNS"; } catch (error) { outcome = String(error?.code ?? error); leftover = error?.hostOwned?.leftover; }
HOST_LEASE.at = undefined;
mark(plan.after);
const named = leftover === undefined ? {} : { leftover };
if (role === "A") { wait("end"); let still = "NO_LEASE"; if (lease) { try { lease.assertOwned(); still = "OWNS"; } catch (error) { still = String(error?.code ?? error); } } process.stdout.write(JSON.stringify({ role, outcome, ...named, atEnd: still })); try { lease?.release(); } catch { /* not ours */ } }
else { process.stdout.write(JSON.stringify({ role, outcome, ...named })); if (lease) lease.release(); }
