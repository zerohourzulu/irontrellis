// Complete, ordinary tool calls. The real cold selector runs in process,
// with a new local project. No daemon, transport, slots or host effects.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync, unlinkSync, rmdirSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { PassThrough, Readable } from "node:stream";
import { GUARD_EVENTS, frontIsOn } from "../bin/guard-events.mjs";
import { nodeClientEntry } from "../dist/guard-clock.js";
import { handBackLine } from "../dist/guard-handback-wire.js";
import { receiveWorkerInput } from "../dist/guard-input-frame.js";
import { MAX_REQUEST_BYTES as cap } from "../dist/guard-limits.js";
import { prepareNodeTool } from "../dist/guard-node-route.js";
import { coldGuardFor } from "../dist/guard-screen.js";
import { GUARD_LAST_SEND_MS } from "../dist/guard-wait.js";
import manifest from "../package.json" with { type: "json" };
import { rowClock } from "./support/row-clock.mjs";
import { droppedRouteSkip } from "./support/dropped-route.mjs"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs";
// MR-586 C: macOS, one private checkout account home bound in this process (support/mac-account.mjs), so that the product's own account lookup answers for the calls this file makes in its own process. Linux: nothing is bound; the rows that need it are named skips.
import { boundCheckoutAccount } from "./support/mac-account.mjs";
boundCheckoutAccount();

const sha = data => createHash("sha256").update(data).digest("hex");
async function check(t, action, budget, data) {
  assert.equal(action.kind, "run-full-hook");
  assert.equal(action.budget, budget);
  const pipe = new PassThrough({ highWaterMark: 8192 });
  const [read] = await Promise.all([
    receiveWorkerInput(pipe),
    action.input.send(pipe, () => budget.elapsed() < budget.limitMs),
  ]);
  assert.equal(sha(read), sha(data));
  assert.deepEqual(read, data);
  t.diagnostic(read.length + " bytes " + sha(read));
}

for (const [host, events] of Object.entries(GUARD_EVENTS)) {
  for (const event of events) {
    const args = [host, event];
    test("choosing the local hook before connection preserves input and budget for " + args.join(" "),
      { skip: droppedRouteSkip(args) || !frontIsOn(args), timeout: 15000 }, async t => {
        const cwd = process.cwd();
        const body = Buffer.from(JSON.stringify({
          cwd, session_id: "local", conversation_id: "local", hook_event_name: event,
          tool_name: "Read", tool_input: { file_path: "café.txt" }, command: "pwd",
        }) + "\r\n");
        const { budget: entry } = nodeClientEntry(args);
        assert.ok(entry);
        const budget = rowClock(entry);
        const call = await prepareNodeTool(budget, {
          source: Readable.from([body], { objectMode: false }), cwd, env: {}, clientVersion: manifest.version,
        });
        assert.equal(call.kind, "connect", "at " + budget.elapsed() + " ms of the row");
        const actions = [];
        const link = call.arm(action => actions.push(action));
        assert.ok(link);
        // The supervisor opts for the full hook without opening a connection.
        link.stop();
        assert.equal(actions.length, 1);
        await check(t, actions[0], budget, body);
      });
    test("ordinary cold hand-back retains the Node input and budget for " + args.join(" "), withLinuxAccountSkip({ skip: droppedRouteSkip(args) || !frontIsOn(args), timeout: 15000 }), async t => {
        const cwd = mkdtempSync(join(tmpdir(), "guard-node-route-"));
        const settings = join(cwd, "irontrellis-hook.json");
        writeFileSync(settings, JSON.stringify({
          history: "ledger", owner: "owner:1", agentId: host,
          policy: { readOnly: ["Read"], sideEffecting: [{ tool: "Run", action: "run-shell", resource: "local" }] },
        }), { flag: "wx", mode: 0o600 });
        t.after(() => { unlinkSync(settings); rmdirSync(cwd); });
        const env = { HOME: cwd, IRONTRELLIS_HOME: join(cwd, "home") };
        const guard = coldGuardFor(manifest.version, env);
        const body = Buffer.from(JSON.stringify({
          cwd, session_id: "example", conversation_id: "example", hook_event_name: event,
          tool_name: "Read", tool_input: { file_path: "café.txt" }, command: "pwd",
        }) + "\r\n");
        const { budget: entry } = nodeClientEntry(args);
        assert.ok(entry);
        const budget = rowClock(entry);
        const call = await prepareNodeTool(budget, {
          source: Readable.from([body], { objectMode: false }), cwd, env, clientVersion: manifest.version,
        });
        assert.equal(call.kind, "connect", "at " + budget.elapsed() + " ms of the row");
        const actions = [];
        const link = call.arm(action => actions.push(action));
        assert.ok(link);
        const line = link.begin();
        assert.ok(Buffer.isBuffer(line));
        const request = JSON.parse(line.toString());
        assert.equal(request.startedAt, Math.floor(budget.origin.wallStart));
        assert.equal(request.stdin, body.toString());
        const { answer } = guard.dispatchFrame(line);
        assert.equal(answer.reason, "NO_VERIFIED_HANDLE");
        assert.match(guard.summary(), /NO_VERIFIED_HANDLE=1/);
        assert.equal(actions.length, 0);
        link.receive(handBackLine(answer));
        assert.equal(actions.length, 1);
        await check(t, actions[0], budget, body);
      });
  }
}

const args = ["claude-code", "PreToolUse"];
// The limit itself, with the age fixed on purpose: no row above depends on how fast this file was loaded.
test("exactly at the last send time a call still connects, and just after it the local hook gets the same input",
  { skip: droppedRouteSkip(args) || !frontIsOn(args), timeout: 15000 }, async t => {
    const body = Buffer.from('{"tool_name":"Read","tool_input":{"file_path":"café.txt"}}\r\n');
    for (const [age, kind] of [[GUARD_LAST_SEND_MS, "connect"], [GUARD_LAST_SEND_MS + 0.001, "run-full-hook"]]) {
      const { budget: entry } = nodeClientEntry(args);
      assert.ok(entry);
      const budget = rowClock(entry, () => age);
      let action = await prepareNodeTool(budget, {
        source: Readable.from([body], { objectMode: false }), cwd: tmpdir(), env: {}, clientVersion: manifest.version,
      });
      assert.equal(action.kind, kind, "at " + age + " ms");
      if (kind === "connect") {
        const actions = [];
        const link = action.arm(next => actions.push(next));
        assert.ok(link, "at " + age + " ms");
        link.stop();
        assert.equal(actions.length, 1);
        [action] = actions;
      }
      await check(t, action, budget, body);
    }
  });
test("the complete local route carries all bytes at and beyond the request limit",
  { skip: droppedRouteSkip(args) || !frontIsOn(args), timeout: 15000 }, async t => {
    for (const n of [cap - 1, cap, cap + 1, cap + 131073]) {
      const data = Buffer.alloc(n, 32);
      data.write('{"tool_name":"Read","tool_input":{"file_path":"notes"}}');
      data.write("\r\n", n - 2);
      const { budget } = nodeClientEntry(args);
      const action = await prepareNodeTool(budget, {
        source: Readable.from([data], { objectMode: false }), cwd: tmpdir(), env: {}, clientVersion: manifest.version,
      });
      await check(t, action, budget, data);
    }
  });
