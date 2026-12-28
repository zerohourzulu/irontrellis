/**
 * PART A of item 17, step 1 (STEP-1-DESIGN-04.md, sha256 c8bf67da...): the answer before the writes, the front's operator lines,
 * failOpen and the limit, and parity. Each test names its design id. RED on 1.0.0-rc.3.1: S4 (the record still comes before the
 * answer), S24 and S27 (there is no front). CONTROL, green today and after: S2 (today's bytes and writes, through front and
 * worker). S12, S13 and S37 (the deny path) moved to step1b-deny.test.mjs (Part B). Row S24 as amended by
 * STEP-1-DESIGN-04-AMEND-S24-01 (Astra's s24-order-ruling-01, 16 Dec 2026): the replies in order, the operator lines by code.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { fileURLToPath } from "node:url"; import { isDeepStrictEqual } from "node:util"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs";
import {
  LIMIT_MS, START_MARGIN_MS, answerWithin, assertWorkerStarted, envOf, events, eventsOf, frontReason, held, newProject, operatorLines, releaseAndSettle, runSync,
  settle, sleep, slots, startHook, startSession, unrelease, waitHeld,
} from "./support/step1-harness.mjs";

const POSIX = { skip: process.platform === "win32" ? "design 2.5: Windows keeps today's direct path until probes W1 to W4 pass (S41)" : false };
const write = (p, s = "s1") => events["claude-code"].tool(p, "Write", { file_path: `${p.dir}/a.txt`, content: "x" }, s);
const refusals = (p) => eventsOf(p.history).filter((e) => e.type === "REQUEST_REFUSED");

// ---------------------------------------------------------------- S4
test("S4 (Part A): verdict first: a recorded deny whose append is held back: the answer arrives before the record exists and the front leaves at most the allowance (250 ms) after it; the record arrives afterward; with the append not held, the front leaves at \"done\" with the record already there", withLinuxAccountSkip({ ...POSIX, timeout: 120_000 }), async () => {
  const p = newProject({ allow: "run-shell" }); // Write is not granted: a grant DENY, recorded as REQUEST_REFUSED
  startSession(p);
  const before = refusals(p).length;
  const handle = startHook(p, "claude-code", "PreToolUse", write(p), { env: { STEP1_HOLD: "refusal-append" } });
  try {
    await waitHeld(p, 30_000, "the refusal's append");
    const r = await answerWithin(handle, (performance.now() - handle.t0) + 10_000);
    assert.ok(r !== undefined, "S4: no answer within 10 s while the refusal's append was held back: the record still comes before the answer (L4; today hook.ts records, then replies)");
    assert.equal(r.code, 2, `S4: the deny (exit 2): ${r.stderr}`);
    assert.match(r.stderr, /^\nIronTrellis · DENY: /, "S4: the hook's own deny, not a front refusal");
    assert.equal(frontReason(r), undefined, "S4: the worker's verdict, not one of the front's reasons");
    assert.equal(refusals(p).length, before, "S4: when the answer arrived the record did not exist yet");
    const stayed = r.exitMs - r.firstOutputMs;
    assert.ok(stayed >= 150 && stayed <= 1_000, `S4: the front left ${Math.round(stayed)} ms after its reply; -03 L4: it stays for the worker's writes the allowance of 250 ms, no more`);
  } finally { await releaseAndSettle(p); await handle.done; }
  assert.equal(refusals(p).length, before + 1, "S4: the record arrived afterward (the race-safe wait: every process of the call ended)");
  // The append not held: the front leaves at "done", and the record is there when it leaves (no wait for the other processes).
  const quick = startHook(p, "claude-code", "PreToolUse", events["claude-code"].tool(p, "mcp__s4__x", {}));
  const q = await quick.done;
  const atExit = refusals(p).length;
  await settle(p);
  assert.equal(q.code, 2, q.stderr);
  assert.match(q.stderr, /^\nIronTrellis · DENY: /, "S4: the deny is what stderr carries: " + q.stderr);
  assert.equal(atExit, before + 2, "S4: with a fast record, it exists when the front leaves (the front stayed for \"done\")");
});

// ---------------------------------------------------------------- S24 (-04 L10)
const LIMIT = LIMIT_MS["claude-code"].tool;
const bash = (p, s) => events["claude-code"].tool(p, "Bash", { command: "ls" }, s);
const CLASSES = { HOOK_TIME_LIMIT: "history-unavailable", HOOK_STILL_WORKING: "history-unavailable", HOOK_NO_ANSWER: "failure" };
const S24_CODES = Object.freeze(["HOOK_TIME_LIMIT", "HOOK_STILL_WORKING", "HOOK_NO_ANSWER"]);
/**
 * The collected operator lines of S24, by code (design 04 row S24 as amended by STEP-1-DESIGN-04-AMEND-S24-01, Astra's
 * s24-order-ruling-01): each refusal's line is written by its own detached helper, one best-effort attempt after the reply
 * (L10), and the line is stamped where it is written, so no order of the lines across calls is promised. Exactly three
 * lines and exactly one per expected code, before any lookup; each line is then checked by its code. The replies' own
 * order stays strict in the test.
 */
const s24Lines = (added) => {
  const all = JSON.stringify(added);
  assert.equal(added.length, S24_CODES.length, `S24: exactly three operator lines, one per refusal, written by the helpers (L10): ${all}`);
  const byCode = new Map();
  for (const l of added) {
    assert.ok(S24_CODES.includes(l?.code), `S24: a line whose code is not one of the front's three refusals (${l?.code}): ${all}`);
    assert.ok(!byCode.has(l.code), `S24: more than one line of ${l.code}: ${all}`);
    byCode.set(l.code, l);
  }
  return byCode;
};
const startSession2 = (p, s) => { const r = runSync(p, ["claude-code", "SessionStart"], { stdin: JSON.stringify(events["claude-code"].start(p, s)) }); assert.equal(r.code, 0, r.stderr); };
const hashed = (s) => createHash("sha256").update(s, "utf8").digest("hex").slice(0, 16);

test("S24 (Part A): the operator line (-04 L10, row S24 as amended by STEP-1-DESIGN-04-AMEND-S24-01): the front's three refusals answered in order, and one line for each, in any order (each from its own detached helper): kind refusal, L10's class and code, effect none, the agent and history of the route's own configuration; the hashed host session in the lines of HOOK_TIME_LIMIT and HOOK_NO_ANSWER only from the call's own slot, never in HOOK_STILL_WORKING's; a second session's refused call carries nothing of the first; with the call's slot removed before the helper reads it, the line has no session", withLinuxAccountSkip({ ...POSIX, timeout: 300_000 }), async () => {
  const p = newProject();
  startSession(p, "claude-code");
  startSession2(p, "s24-second");
  const before = operatorLines(p).length;
  const a = startHook(p, "claude-code", "PreToolUse", bash(p, "s1"), { env: { STEP1_HOLD: "history-open" } });
  const codes = [];
  try {
    await waitHeld(p, 30_000, "the history's open");
    const ra = await answerWithin(a, LIMIT + START_MARGIN_MS);
    assert.ok(ra !== undefined, `S24: no answer within the limit of ${LIMIT / 1000} s while held in the open: the front's first refusal (HOOK_TIME_LIMIT) cannot be given`);
    codes.push(frontReason(ra));
    // The second session's call, refused while the first session's worker is late.
    const rb = await answerWithin(startHook(p, "claude-code", "PreToolUse", bash(p, "s24-second")), 3_000);
    assert.ok(rb !== undefined, "S24: no answer at once while the late worker lives");
    codes.push(frontReason(rb));
    // The helpers write after their fronts have left (L10): wait (bounded) for both lines while the late worker still holds its slot.
    const until = performance.now() + 10_000;
    while (operatorLines(p).length < before + 2 && performance.now() < until) await sleep(50);
  } finally { await releaseAndSettle(p); await a.done; }
  unrelease(p);
  const c = startHook(p, "claude-code", "PreToolUse", bash(p, "s1"), { env: { STEP1_WORKER_MODE: "killed" } });
  const rc = await answerWithin(c, LIMIT + START_MARGIN_MS);
  await settle(p);
  assert.ok(rc !== undefined, "S24: no answer after the worker was ended");
  codes.push(frontReason(rc));
  assert.deepEqual(codes, ["HOOK_TIME_LIMIT", "HOOK_STILL_WORKING", "HOOK_NO_ANSWER"], "S24: the front's three refusals");
  const added = operatorLines(p).slice(before);
  const byCode = s24Lines(added);
  for (const code of S24_CODES) {
    const l = byCode.get(code);
    assert.equal(l.code, code, `S24: the line looked up for ${code}`);
    assert.equal(l.kind, "refusal", "S24: a refusal line, never fail-open (L9)");
    assert.equal(l.class, CLASSES[l.code], `S24: ${l.code}'s class (L10)`);
    assert.equal(l.effect, "none", `S24: ${l.code}: effect none`);
    assert.equal(l.agentId, p.config.agentId, `S24: ${code}: the agent of the route's own configuration: ${JSON.stringify(l.raw)}; all three: ${JSON.stringify(added.map((x) => x.raw))}`);
    assert.equal(l.historyPath, p.config.history, `S24: ${code}: the history of the route's own configuration: ${JSON.stringify(l.raw)}`);
  }
  const lt = byCode.get("HOOK_TIME_LIMIT"), ls = byCode.get("HOOK_STILL_WORKING"), ln = byCode.get("HOOK_NO_ANSWER");
  assert.equal(lt.hostSession, hashed("s1"), "S24: HOOK_TIME_LIMIT's line carries this call's session, from its own slot");
  assert.equal(ln.hostSession, hashed("s1"), "S24: HOOK_NO_ANSWER's line carries this call's session, from its own slot");
  assert.equal(ls.hostSession, undefined, "S24: HOOK_STILL_WORKING's line carries no session at all");
  assert.ok(!JSON.stringify(ls).includes(hashed("s1")), "S24: the second session's refused call carries nothing of the first (the blocker's slot is never read for it)");
  // The call's slot removed before the helper reads it: the line is written without the session.
  unrelease(p);
  const before2 = operatorLines(p).length;
  const d = startHook(p, "claude-code", "PreToolUse", bash(p, "s1"), { env: { STEP1_WORKER_MODE: "killed", STEP1_HOLD: "helper-start", STEP1_HOLD_WHO: "any" } });
  try {
    await answerWithin(d, LIMIT + START_MARGIN_MS);
    await waitHeld(p, 20_000, "the helper's start");
    for (const s of slots(p)) rmSync(s.path, { force: true });
  } finally { await releaseAndSettle(p); await d.done; }
  const [lr] = operatorLines(p).slice(before2);
  assert.ok(lr !== undefined && lr.code === "HOOK_NO_ANSWER", "S24: the helper still wrote its line");
  assert.equal(lr.hostSession, undefined, "S24: without the call's slot the line has no session");
});

test("S24 (Part A, the line check, no process): the collected lines are checked by code (STEP-1-DESIGN-04-AMEND-S24-01): the order seen in X6 under load (rc33-10k-02, 17-x6-step1-load e74753d1) and the reverse are taken, which the old order check refused; two lines of one code, a missing line, a fourth line and an unknown code are refused before any lookup", () => {
  const line = (code) => ({ kind: "refusal", code, class: CLASSES[code], effect: "none" });
  const seen = ["HOOK_STILL_WORKING", "HOOK_TIME_LIMIT", "HOOK_NO_ANSWER"].map(line);
  const reversed = [...S24_CODES].reverse().map(line);
  for (const fixture of [seen, reversed]) {
    assert.throws(() => assert.deepEqual(fixture.map((l) => l.code), S24_CODES), { code: "ERR_ASSERTION" }, "S24 line check: the old check (one fixed order) refused this order");
    const byCode = s24Lines(fixture);
    for (const code of S24_CODES) assert.equal(byCode.get(code)?.code, code, `S24 line check: the line of ${code}`);
  }
  assert.throws(() => s24Lines([line("HOOK_TIME_LIMIT"), line("HOOK_TIME_LIMIT"), line("HOOK_NO_ANSWER")]), /^AssertionError \[ERR_ASSERTION\]: S24: more than one line of HOOK_TIME_LIMIT/);
  assert.throws(() => s24Lines([line("HOOK_TIME_LIMIT"), line("HOOK_NO_ANSWER")]), /^AssertionError \[ERR_ASSERTION\]: S24: exactly three operator lines/);
  assert.throws(() => s24Lines([...reversed, line("HOOK_NO_ANSWER")]), /^AssertionError \[ERR_ASSERTION\]: S24: exactly three operator lines/);
  assert.throws(() => s24Lines([line("HOOK_TIME_LIMIT"), line("HOOK_STILL_WORKING"), { ...line("HOOK_NO_ANSWER"), code: "HOOK_OTHER" }]), /^AssertionError \[ERR_ASSERTION\]: S24: a line whose code is not one of the front's three refusals \(HOOK_OTHER\)/);
});

test("S24 (Part A): one attempt, best effort (-04 L10): the front does not wait for its helper; a store that cannot be written and a helper that fails leave no line, and the answer is the same bytes", withLinuxAccountSkip({ ...POSIX, timeout: 180_000 }), async () => {
  const p = newProject();
  startSession(p);
  // The helper held at its open of the operator-record store: the front's answer (HOOK_NO_ANSWER) does not wait for it.
  const held1 = startHook(p, "claude-code", "PreToolUse", bash(p), { env: { STEP1_WORKER_MODE: "killed", STEP1_HOLD: "operator-append" } });
  let first;
  try {
    first = await answerWithin(held1, LIMIT + START_MARGIN_MS);
    assertWorkerStarted(p, "S24");
    assert.ok(first !== undefined, "S24: no answer");
    assert.equal(frontReason(first), "HOOK_NO_ANSWER", `S24: the front's refusal: ${first.stderr}`);
    await waitHeld(p, 20_000, "the helper's open of the operator-record store");
    assert.ok(held(p).every((h) => !h.worker), "S24: what is held is the helper, not the worker");
  } finally { await releaseAndSettle(p); await held1.done; }
  // The store made unwritable: no line; the answer is the same, byte for byte.
  unrelease(p);
  const folder = join(p.home, "operator-records");
  mkdirSync(folder, { recursive: true, mode: 0o700 });
  const linesBefore = operatorLines(p).length;
  // The store's files read-only and its folder closed (as f25-hook.test.mjs's lockStore): no line can be added.
  const storeFiles = readdirSync(folder).map((n) => join(folder, n));
  for (const f of storeFiles) chmodSync(f, 0o400);
  chmodSync(folder, 0o500);
  let second;
  try {
    second = await answerWithin(startHook(p, "claude-code", "PreToolUse", bash(p), { env: { STEP1_WORKER_MODE: "killed" } }), LIMIT + START_MARGIN_MS);
    await settle(p);
  } finally { chmodSync(folder, 0o700); for (const f of storeFiles) chmodSync(f, 0o600); }
  assert.ok(second !== undefined, "S24: no answer with the store unwritable");
  assert.deepEqual([second.code, second.stdout, second.stderr], [first.code, first.stdout, first.stderr], "S24: a store that cannot be written changes nothing in the answer");
  assert.equal(operatorLines(p).length, linesBefore, "S24: and no line");
  // A helper that fails as it starts: no line; the same answer.
  const third = await answerWithin(startHook(p, "claude-code", "PreToolUse", bash(p), { env: { STEP1_WORKER_MODE: "killed", STEP1_HELPER_MODE: "exit-1" } }), LIMIT + START_MARGIN_MS);
  await settle(p);
  assert.deepEqual([third.code, third.stdout, third.stderr], [first.code, first.stdout, first.stderr], "S24: a helper that fails changes nothing in the answer");
  assert.equal(operatorLines(p).length, linesBefore, "S24: and leaves no line");
});

// ---------------------------------------------------------------- S2 (control): today's bytes
const FIXTURE = fileURLToPath(new URL("./fixtures/step1-s2-parity.json", import.meta.url));
/** The versions the fixture's entries come from (its recordedFrom). */
const S2_FROM = ["1.0.0-rc.3.1", "1.0.0-rc.4", "1.0.0-rc.5"];
/** The release's agreement sequence (daemon.test.mjs "agreement") in short, for the three hosts, as [agent, event, payload]. */
function sequence(p) {
  const cc = events["claude-code"], cx = events.codex, cu = events.cursor;
  return [
    ["claude-code", "SessionStart", cc.start(p, "s2")],
    ["claude-code", "PreToolUse", cc.tool(p, "Bash", { command: "ls" }, "s2")],
    ["claude-code", "PreToolUse", cc.tool(p, "Read", { file_path: `${p.dir}/a.txt` }, "s2")],
    ["claude-code", "PreToolUse", cc.tool(p, "Deploy", { target: "prod" }, "s2")],
    ["claude-code", "PreToolUse", cc.tool(p, "Write", { file_path: p.history, content: "" }, "s2")],
    ["claude-code", "PreToolUse", cc.tool(p, "Write", { file_path: join(p.dir, "irontrellis-hook.json"), content: "{}" }, "s2")],
    ["claude-code", "PreToolUse", cc.tool(p, "Bash", { command: "irontrellis grant g --to claude-code --actions write-file" }, "s2")],
    ["claude-code", "PreToolUse", cc.tool(p, "mcp__github__create_issue", { title: "x" }, "s2")],
    ["claude-code", "PreToolUse", cc.tool(p, "Bash", { command: "ls" }, "cc-unknown")],
    ["claude-code", "PreToolUse", "not json"],
    ["claude-code", "PreToolUse", ""],
    ["claude-code", "SessionEnd", cc.end(p, "s2")],
    ["codex", "PreToolUse", cx.tool(p, "Bash", { command: "ls" }, "thr-s2")],
    ["cursor", "beforeShellExecution", cu.beforeShellExecution(p)],
    ["cursor", "beforeMCPExecution", cu.beforeMCPExecution(p)],
    ["cursor", "preToolUse", cu.preToolUse(p)],
    ["gemini", "PreToolUse", "{}"],
  ];
}
const normalized = (p, text) => text
  .split(p.history).join("<history>").split(p.dir).join("<project>").split(p.home).join("<ith>").split(p.root).join("<root>")
  .replace(/\b[0-9a-f]{12,}\b/g, "<hex>").replace(/(toolu|call|tu)[-_]s1[-_]\d+/g, "<toolid>").replace(/\d{4}-\d\d-\d\dT[\d:.]+Z/g, "<time>")
  .replace(/\b\d{10,}\b/g, "<n>").replace(/\b\d+(\.\d+)? ?ms\b/g, "<ms>");

test("S2 (Part A, control): parity: the agreement sequence, through front and worker, gives today's bytes and exit codes and, once every process has ended, today's writes: the history's events, the spool, the counts, the side log and the operator lines (fixtures/step1-s2-parity.json: calls 2 to 9 and 12 recorded from 1.0.0-rc.3.1 at c62cbf32, call 1 from 1.0.0-rc.5, with the notice of an admitted session, the other calls and the writes from 1.0.0-rc.4)", withLinuxAccountSkip({ ...POSIX, timeout: 300_000 }), () => {
  const p = newProject({ allow: "run-shell" });
  const from = eventsOf(p.history).length;
  const got = sequence(p).map(([agent, event, payload]) => {
    const r = runSync(p, [agent, event], { stdin: typeof payload === "string" ? payload : JSON.stringify(payload) });
    return { agent, event, code: r.code, stdout: normalized(p, r.stdout), stderr: normalized(p, r.stderr) };
  });
  // -03 S2: the same writes as the direct path (runSync has waited for every process of each call).
  const count = (path) => (existsSync(path) ? readFileSync(path, "utf8").split("\n").filter((l) => l.trim() !== "").length : 0);
  got.push({ writes: {
    events: eventsOf(p.history).slice(from).map((e) => [e.type, e.data?.request?.action ?? null, e.data?.refusalSource ?? null, e.data?.code ?? e.data?.connector?.refusalCode ?? null]),
    spool: count(`${p.history}.refusals.spool`), counts: count(`${p.history}.refusals.ratelimited`), sideLog: count(`${p.history}.refusals.rendered.log`),
    operator: operatorLines(p).map((l) => [l.kind, l.code ?? null, l.class ?? null, l.operation ?? null]),
  } });
  assert.ok(existsSync(FIXTURE), "S2: the fixture of today's bytes is missing");
  const read = () => JSON.parse(readFileSync(FIXTURE, "utf8")).map(({ recordedFrom, ...entry }) => ({ recordedFrom, entry }));
  // Recording (STEP1_S2_RECORD=1, on a clean head, after each difference has its ruling) replaces only the entries that differ and names the version they come from.
  if (process.env.STEP1_S2_RECORD === "1") {
    const old = read();
    writeFileSync(FIXTURE, JSON.stringify(got.map((g, i) => ({ recordedFrom: isDeepStrictEqual(old[i]?.entry, g) ? old[i].recordedFrom ?? S2_FROM[0] : S2_FROM[2], ...g })), null, 1) + "\n");
  }
  const recorded = read(), want = recorded.map((r) => r.entry);
  assert.equal(got.length, want.length);
  assert.deepEqual(recorded.map((r) => r.recordedFrom), want.map((_, i) => S2_FROM[[2, 3, 4, 5, 6, 7, 8, 9, 12].includes(i + 1) ? 0 : i === 0 ? 2 : 1]), "S2: the version each entry was recorded from");
  for (let i = 0; i < want.length; i += 1) assert.deepEqual(got[i], want[i], want[i].writes !== undefined ? "S2: the writes of the sequence" : `S2: call ${i + 1} (${want[i].agent} ${want[i].event})`);
  assert.deepEqual(readdirSync(join(FIXTURE, "..")).filter((n) => n.startsWith("step1-")), ["step1-s2-parity.json"]);
});

// ---------------------------------------------------------------- S27

test("S27 (Part A): failOpen and the limit: with the setting on and off a held check is refused at the limit; a \"let through\" that comes in time is relayed and its fail-open line is written; a \"let through\" that comes after the limit is not: the host has the refusal, no line says \"let through\", and there is one refusal line", withLinuxAccountSkip({ ...POSIX, timeout: 240_000 }), async () => {
  // (a) A held check, failOpen off and on: the limit's refusal, whatever failOpen says (-03 L9).
  const runs = [false, true].map((on) => {
    const p = newProject({ failOpen: on }); // failOpen is in the project file before the account approves it (support/step1-harness.mjs newProject)
    startSession(p);
    return { on, p, handle: startHook(p, "claude-code", "PreToolUse", bash(p), { env: { STEP1_HOLD: "history-open" } }) };
  });
  try {
    for (const x of runs) {
      await waitHeld(x.p, 20_000, "the history's open");
      const r = await answerWithin(x.handle, LIMIT + START_MARGIN_MS);
      assert.ok(r !== undefined, `S27 (failOpen ${x.on ? "on" : "off"}): no answer within the limit while the check was held: the hook has no limit of its own`);
      assert.equal(r.code, 2, `S27 (failOpen ${x.on ? "on" : "off"}): the limit's refusal is never let through (L9): ${r.stdout}${r.stderr}`);
      assert.equal(frontReason(r), "HOOK_TIME_LIMIT", r.stderr);
      assert.match(r.stderr, /HOOK_TIME_LIMIT/, "S27: the reason is on stderr");
    }
  } finally { for (const x of runs) { await releaseAndSettle(x.p); await x.handle.done; } }
  // (b) failOpen on, a history that cannot be read (not a finding): the let-through comes in time, is relayed, and leaves its line.
  const q = newProject({ failOpen: true });
  startSession(q);
  chmodSync(q.history, 0o000);
  let rb;
  try { rb = await (startHook(q, "claude-code", "PreToolUse", bash(q))).done; await settle(q); } finally { chmodSync(q.history, 0o600); }
  assert.equal(rb.code, 0, `S27 (b): failOpen lets the call through when the history cannot be read: ${rb.stdout}${rb.stderr}`);
  assert.equal(operatorLines(q).filter((l) => l.kind === "fail-open").length, 1, "S27 (b): one fail-open line, written after \"written\"");
  // (c) failOpen on, the same failure only after the limit: the host already has the refusal; no fail-open line; one refusal line.
  unrelease(q);
  const linesBefore = operatorLines(q).length;
  const c = startHook(q, "claude-code", "PreToolUse", bash(q), { env: { STEP1_HOLD: "history-open" } });
  let rc;
  try {
    await waitHeld(q, 20_000, "the history's open");
    chmodSync(q.history, 0o000);
    rc = await answerWithin(c, LIMIT + START_MARGIN_MS);
  } finally { await releaseAndSettle(q); await c.done; chmodSync(q.history, 0o600); }
  assert.ok(rc !== undefined, "S27 (c): no answer within the limit");
  assert.equal(frontReason(rc), "HOOK_TIME_LIMIT", `S27 (c): the host has the refusal: ${rc.stderr}`);
  const added = operatorLines(q).slice(linesBefore);
  assert.equal(added.filter((l) => l.kind === "fail-open").length, 0, "S27 (c): no line says \"let through\" beside a refusal of the front (L4 point 3)");
  assert.deepEqual(added.map((l) => [l.kind, l.code]), [["refusal", "HOOK_TIME_LIMIT"]], "S27 (c): one refusal line");
});
