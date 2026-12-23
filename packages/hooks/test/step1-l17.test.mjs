/**
 * STEP-1-DESIGN-05-r4 L17 (MR-529; Astra 20261213T201229Z; design PASS, review files/20261213-astra-rc33-design05-r4-review-01.md):
 * the FINAL end of a Codex session, on a covered combination where the hook itself opens the history, does not wait in Core
 * for an unfinished last record that a live writer holds: Core gives STORE_BUSY {INCOMPLETE_TAIL_LIVE_WRITER} at once and the
 * end answers through its failure reply with the third form of L15 ("not released by this event", the command for this one
 * session, no expiry, no handover). S61 (red first), S53 amended, S62 (5) (every other caller keeps Core's 2 s when it reaches
 * that branch), and the opt-in itself (route, exact event, final, no supplied owner, a deliberate true).
 * The history holds STEP1_L17_RECORDS filler records first (default 100; the gate runs 10000 too).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createLocalDomain, createLocalOwner } from "@ramex-labs/irontrellis";
import { BIN, RISK, answerWithin, events, held, releaseAndSettle, runSync, settle, startHook, startSession, waitHeld } from "./support/step1-harness.mjs";
import { macProjectHome, prepareMacProject } from "./support/step1-account.mjs";
import { tracked } from "./support/tmp.mjs"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs"; import { droppedRouteSkip } from "./support/dropped-route.mjs";

const POSIX = { skip: process.platform === "win32" ? "design 2.5: Windows keeps today's direct path (the front's combinations are Linux and macOS)" : false };
const RECORDS = Number(process.env.STEP1_L17_RECORDS ?? 100);
const READER_SETTLE_MS = 2_000;
const PATCH = "*** Begin Patch\n*** Add File: a.txt\n+x\n*** End Patch\n";
const HOSTS = {
  "claude-code": { sid: "s1", deny: (p) => ["PreToolUse", events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" })], end: (p) => ["SessionEnd", events["claude-code"].end(p)] },
  codex: { sid: "thr_s1", deny: (p) => ["PreToolUse", events.codex.tool(p, "apply_patch", { command: PATCH })], end: (p) => ["SessionEnd", { ...events.codex.start(p), hook_event_name: "SessionEnd", reason: "exit" }],
    stop: (p) => ["Stop", { ...events.codex.start(p), hook_event_name: "Stop", turn_id: "turn_1", stop_hook_active: false, last_assistant_message: "Done." }] },
  cursor: { sid: "conv-s1", deny: (p) => ["beforeMCPExecution", events.cursor.beforeMCPExecution(p)], end: (p) => ["sessionEnd", { ...events.cursor.base(p, "sessionEnd"), session_id: "conv-s1", reason: "completed", duration_ms: 1200, is_background_agent: false, final_status: "completed" }] },
};

/** A project whose history first holds RECORDS filler agents (a bare Core history adopted by init --history), its session started. */
async function project(agent) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "s1l17-"))));
  // macOS (as support/step1-harness.mjs newProject): the project gets a private checkout account home of its own, the state home
  // is that account's (<account home>/.irontrellis; support/step1-account-preload.mjs refuses a hook process with any other),
  // and init and the account's approval of the project run bound to it (support/step1-account.mjs prepareMacProject, which
  // names the history <root>/history.jsonl itself: the filler history is made there and adopted in the same way).
  const mac = process.platform === "darwin";
  const homes = mac ? macProjectHome(root) : { home: join(root, "ith"), user: join(root, "u") };
  const p = { agent, root, dir: join(root, "app"), ...homes, s1: join(root, "s1") };
  for (const d of [p.dir, p.user, p.s1]) mkdirSync(d, { recursive: true, mode: 0o700 });
  const owner = await createLocalOwner({ historyFile: mac ? join(root, "history.jsonl") : join(p.dir, "history.jsonl"), domain: createLocalDomain(), owner: "principal:owner", controller: "controller:irontrellis-hook", now: () => Date.now() });
  try { for (let i = 0; i < RECORDS; i += 1) await owner.createAgent({ id: "l17-filler-" + i }); } finally { owner.close(); }
  if (mac) prepareMacProject(p, BIN, ["init", "--agent", agent, "--allow", "run-shell", "--expires", "+1d", RISK]);
  else {
    const r = runSync(p, ["init", "--agent", agent, "--history", "history.jsonl", "--allow", "run-shell", "--expires", "+1d", RISK]);
    assert.equal(r.code, 0, `init (${agent}): ${r.stdout}${r.stderr}`);
  }
  p.config = JSON.parse(readFileSync(join(p.dir, "irontrellis-hook.json"), "utf8"));
  p.history = resolve(p.dir, p.config.history);
  startSession(p, agent);
  return p;
}
/** A real recorder of this session that lives and holds the last record unfinished, in the middle of its line (append-inside). */
async function holdMidLine(p, agent) {
  const [event, payload] = HOSTS[agent].deny(p);
  const h = startHook(p, agent, event, payload, { env: { STEP1_HOLD: "append-inside", STEP1_HOLD_WHO: "worker" } });
  await waitHeld(p, 120_000, "the deny's append-inside");
  return h;
}
const sha = (f) => (existsSync(f) ? createHash("sha256").update(readFileSync(f)).digest("hex") : null);
const filesOf = (dir) => (existsSync(dir) ? Object.fromEntries(readdirSync(dir).sort().map((n) => [n, sha(join(dir, n))])) : {});
const sessionState = (p) => ({ history: sha(p.history), sessions: filesOf(p.history + ".sessions"), handovers: filesOf(p.history + ".handovers") });
const handoverOf = (p, sid) => join(p.history + ".handovers", createHash("sha256").update(sid).digest("hex") + ".json");

test(`S61 (red first) and S53 amended: the final end of a Codex session on a covered combination, while a live recorder holds the last record unfinished (${RECORDS} records): Core's busy outcome at once, the third form of L15, nothing written`, withLinuxAccountSkip({ ...POSIX, timeout: 1_200_000 }), async () => {
  // The control: the same end on an identical project with nothing held (the end's own time at this size).
  const q = await project("codex");
  const [ce, cp] = HOSTS.codex.end(q);
  const ch = startHook(q, "codex", ce, cp, {});
  const control = await answerWithin(ch, 30_000);
  await ch.done; await settle(q);
  assert.ok(control !== undefined && control.code === 0, `the control end answered normally: ${control?.stdout}${control?.stderr}`);
  // The control is the ordinary end (Astra 212016Z): its handover is written and this event released the session.
  assert.equal(existsSync(handoverOf(q, HOSTS.codex.sid)), true, "the control end wrote its handover");
  assert.match(control.stdout + control.stderr, /Session key released\./, "the control end released the session");
  const p = await project("codex");
  const held1 = await holdMidLine(p, "codex");
  let r, before, after;
  try {
    assert.ok(held(p).some((x) => x.what === "append-inside"), "precondition: the recorder is held inside its append");
    before = sessionState(p);
    const [event, payload] = HOSTS.codex.end(p);
    const h = startHook(p, "codex", event, payload, {});
    r = await answerWithin(h, 30_000);
    await h.done;
    after = sessionState(p);
  } finally { await releaseAndSettle(p); await held1.done; await settle(p); }
  assert.ok(r !== undefined, "the end answered");
  const text = r.stdout + r.stderr;
  // DIAGNOSTIC ONLY (Astra: the before/after receipts give the figures): both ends' times from the parent's spawn.
  console.log("L17 S61 " + JSON.stringify({ records: RECORDS, control: { exitMs: Math.round(control.exitMs), code: control.code }, held: { exitMs: Math.round(r.exitMs), firstOutputMs: r.firstOutputMs === undefined ? null : Math.round(r.firstOutputMs), code: r.code } }));
  // Codex's failure reply for a session end (protocols/codex.ts replyError, not blocking): exit 1, the text on stderr, no stdout.
  assert.equal(r.code, 1, `the held end's exit code: ${text}`);
  assert.equal(r.stdout, "", "the held end prints nothing on stdout");
  assert.ok(r.stderr.trim() !== "", "the held end says why on stderr");
  assert.match(text, /STORE_BUSY/, text);
  assert.match(text, /INCOMPLETE_TAIL_LIVE_WRITER|incomplete record while a live writer/, text);
  // The no-wait check, kept apart from the end-to-end result (Astra's review): no Core wait on top of the end's own time.
  assert.ok(r.exitMs - control.exitMs < 500, `L17: the held end took ${Math.round(r.exitMs)} ms against ${Math.round(control.exitMs)} ms with nothing held (expected red before L17: Core's ${READER_SETTLE_MS} ms wait on top)`);
  // The end-to-end result: the parent sees the answer and the exit inside the end's 2.4 s (G5's margins unchanged).
  assert.ok(r.exitMs < 2_400, `the end exited after ${Math.round(r.exitMs)} ms, past Codex's 2,400 ms deadline`);
  assert.doesNotMatch(text, /\b2 s\b|within 2/, "no text names 2 s where nothing was waited for");
  // S53, amended: "not released by this event", the command for this one session, no expiry, no claim of a handover.
  assert.match(text, /This session was not released by this event/, text);
  assert.ok(text.includes(`irontrellis-hook session release ${HOSTS.codex.sid}`), text);
  assert.doesNotMatch(text, /ends by itself at/, "no expiry: none was read");
  assert.doesNotMatch(text, /handover written|ended with \d+ open/, "no claim of a handover");
  assert.equal(existsSync(handoverOf(p, HOSTS.codex.sid)), false, "no handover file is written");
  assert.deepEqual(after, before, "the history, the session keys and the handovers are unchanged by the end");
});

for (const [name, agent, which] of [["a Codex stop", "codex", "stop"], ["the end of Claude Code", "claude-code", "end"], ["the end of Cursor", "cursor", "end"]]) {
  test(`S62 (5): ${name}, with the same unfinished record and a live writer, keeps Core's allowance (${RECORDS} records)`, withLinuxAccountSkip({ ...POSIX, skip: POSIX.skip || droppedRouteSkip([agent, { cursor: "beforeMCPExecution" }[agent] ?? "PreToolUse"]), timeout: 1_200_000 }), async () => {
    const p = await project(agent);
    const held1 = await holdMidLine(p, agent);
    let r;
    try {
      const [event, payload] = HOSTS[agent][which](p);
      const h = startHook(p, agent, event, payload, {});
      r = await answerWithin(h, 60_000);
      await h.done;
    } finally { await releaseAndSettle(p); await held1.done; await settle(p); }
    assert.ok(r !== undefined, "answered");
    const text = r.stdout + r.stderr;
    console.log("L17 S62(5) " + JSON.stringify({ records: RECORDS, case: name, exitMs: Math.round(r.exitMs), code: r.code })); // DIAGNOSTIC ONLY
    assert.match(text, /STORE_BUSY/, text);
    assert.ok(r.exitMs >= READER_SETTLE_MS, `${name}: answered after ${Math.round(r.exitMs)} ms; it reached Core's branch and must keep its ${READER_SETTLE_MS} ms`);
  });
}

test("L17's opt-in: only the exact Codex SessionEnd, parsed final, on a launcher route, with the hook's own owner", async () => {
  const hook = await import("../src/hook.ts");
  assert.equal(typeof hook.promptTailFor, "function", "promptTailFor is not exported (RED before L17)");
  const end = { kind: "session-end", sessionId: "thr_s1", cwd: "/", reason: "exit", final: true };
  const stop = { ...end, reason: "stop", final: false };
  const launcher = { kind: "launcher", text: "t", name: "n" };
  const io = (extra = {}) => ({ env: {}, cwd: "/", now: () => 0, route: launcher, ...extra });
  const cases = [
    ["codex SessionEnd final, launcher, own owner", "codex", "SessionEnd", end, io(), true],
    ["codex Stop (final false)", "codex", "Stop", stop, io(), false],
    ["codex SessionEnd parsed not final", "codex", "SessionEnd", stop, io(), false],
    ["codex SessionEnd on an off route", "codex", "SessionEnd", end, io({ route: { kind: "off" } }), false],
    ["codex SessionEnd on the direct path", "codex", "SessionEnd", end, io({ route: { kind: "direct" } }), false],
    ["codex SessionEnd with no route value", "codex", "SessionEnd", end, io({ route: undefined }), false],
    ["codex SessionEnd with a supplied owner (the resident guard)", "codex", "SessionEnd", end, io({ ownerFor: () => { throw new Error("unused"); } }), false],
    ["claude-code SessionEnd", "claude-code", "SessionEnd", end, io(), false],
    ["cursor sessionEnd", "cursor", "sessionEnd", end, io(), false],
    ["codex SessionStart", "codex", "SessionStart", { kind: "session-start", sessionId: "thr_s1", cwd: "/", source: "startup" }, io(), false],
    ["codex PreToolUse", "codex", "PreToolUse", { kind: "tool", sessionId: "thr_s1" }, io(), false],
  ];
  for (const [what, host, eventName, event, ioValue, want] of cases) assert.equal(hook.promptTailFor(host, eventName, event, ioValue), want, what);
});
