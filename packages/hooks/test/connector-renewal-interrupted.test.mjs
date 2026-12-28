// A lost connector key and the owner's renewal, on a real project: the renewed session signs a refusal in the history again; the ordinary
// init never fences on its own; and the renewal, killed before every one of its changes, has a way on: the same command once more.
import assert from "node:assert/strict";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { openOwner } from "../dist/hook.js";
import { connectorKeyFile } from "../dist/paths.js";
import { PROTOCOLS } from "../dist/protocols/index.js";
import { recordToolRefusal } from "../dist/refusals.js";
import { ensureConnector, init } from "../dist/setup.js";
import { renewConnector } from "../dist/connector-renewal.js";
import { spawnSync } from "./support/spawn-guard.mjs";

const STOPPER = new URL("./support/stop-at-write.mjs", import.meta.url).href;
const CHILD = fileURLToPath(new URL("./support/connector-child.mjs", import.meta.url));
const now = () => Date.now();

async function project(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "connector-cut-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const dir = join(root, "project");
  mkdirSync(dir, { mode: 0o700 });
  const { config } = await init({ protocol: PROTOCOLS["claude-code"], project: dir, history: "history.jsonl", stateHome: join(root, "state"), owner: undefined, controller: undefined,
    agentId: undefined, roleId: undefined, allow: [], expiresAt: now() + 86_400_000, force: false, acceptSameUserRisk: false, now });
  const agent = config.connector.agentId, key = connectorKeyFile(config.history);
  const view = () => {
    const store = openHistoryStore(config.history, { inspect: true, witness: false });
    try {
      const s = store.state(), epoch = s.agents.get(agent).currentControlEpoch;
      return { id: s.eventHistoryHashes[0], epoch, head: JSON.stringify(s.head), live: [...s.runtimeSessions].filter(([, r]) => r.agentId === agent && r.controlEpoch === epoch).map(([session]) => session),
        refusals: s.events.filter((e) => e.type === "REQUEST_REFUSED").map((e) => [e.data.refusalSource, e.data.runtimeSessionId]) };
    } finally { store.close(); }
  };
  /** A call without a session of the agent: only the connector can sign its refusal. */
  let calls = 0;
  const refused = () => recordToolRefusal(config, "host-" + (++calls), { action: "write-file", resource: "file:/outside/" + calls, code: "NO_AUTHORITY", withoutSession: true }, now, 20_000);
  rmSync(key);
  return { root, dir, config, agent, key, view, refused, target: { history: config.history, historyId: view().id, agent } };
}

test("without its key the connector signs nothing; after the owner's renewal the refusal is in the history, signed by the new session", async (t) => {
  const p = await project(t), before = p.view();
  assert.equal(await p.refused(), undefined);
  assert.equal(p.view().head, before.head);
  const { session, epoch } = await renewConnector(p.target, now, () => {});
  assert.equal(epoch, before.epoch + 1);
  assert.deepEqual(p.view().live, [session]);
  assert.equal(typeof (await p.refused()).eventId, "string");
  assert.deepEqual(p.view().refusals, [["CONNECTOR", session]]);
});

test("the ordinary init refuses while the lost key's session is current, writes nothing, and admits after the owner's fence", async (t) => {
  const p = await project(t), before = p.view(), owner = openOwner(p.config, now, "admin");
  t.after(() => owner.close());
  await assert.rejects(ensureConnector(owner, p.config, now()), /Only the owner may run init --renew-connector/);
  assert.equal(p.view().head, before.head); assert.equal(existsSync(p.key), false);
  await owner.advanceEpoch({ agent: p.agent, from: before.epoch, to: before.epoch + 1 });
  await ensureConnector(owner, p.config, now());
  const after = p.view();
  assert.equal(after.epoch, before.epoch + 1); assert.equal(after.live.length, 1);
  assert.equal(JSON.parse(readFileSync(p.key, "utf8")).sessionId, after.live[0]);
});

test("the renewal killed before every change: the same command once more ends with one session whose key signs", { timeout: 1_800_000 }, async (t) => {
  const p = await project(t), copy = join(p.root, "copy"), start = p.view();
  cpSync(p.dir, copy, { recursive: true });
  const back = () => { rmSync(p.dir, { recursive: true }); cpSync(copy, p.dir, { recursive: true }); chmodSync(p.dir, 0o700); };
  /** One refusal, signed in a process of its own: the rate limit counts per process, and a hook call is one process. */
  const signed = () => {
    const r = spawnSync(process.execPath, [CHILD, "refusal", JSON.stringify(p.config)], { cwd: p.dir, encoding: "utf8", timeout: 120_000 });
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout);
  };
  /** The two steps docs/reference/operator-monitoring-incidents.md gives for a writer that died in the middle of a write: a lock
   * nobody can read is removed once the writer is known to be gone, and a cut-off last line is cut back to the last newline. */
  const byHand = { lock: 0, line: 0 };
  const documented = () => {
    const lock = p.config.history + ".writer-lock";
    if (existsSync(lock)) { try { JSON.parse(readFileSync(lock, "utf8")); } catch { rmSync(lock); byHand.lock += 1; } }
    const text = readFileSync(p.config.history);
    if (text.at(-1) !== 10) { writeFileSync(p.config.history, text.subarray(0, text.lastIndexOf(10) + 1)); byHand.line += 1; }
  };
  const run = (log, at) => {
    const r = spawnSync(process.execPath, ["--import", STOPPER, CHILD, "renew", JSON.stringify(p.target)],
      { cwd: p.dir, env: { ...process.env, STOP_ROOTS: JSON.stringify([p.dir]), STOP_LOG: join(p.root, log), STOP_AT: String(at) }, encoding: "utf8", timeout: 120_000 });
    assert.equal(r.error, undefined);
    return r;
  };
  const whole = run("whole.log", 0);
  assert.equal(whole.status, 0, whole.stderr);
  const changes = readFileSync(join(p.root, "whole.log"), "utf8").trim().split("\n"), stuck = [], ends = new Map();
  assert.ok(changes.length > 5, "the renewal makes changes: " + changes.length);
  for (let at = 1; at <= changes.length; at += 1) {
    back();
    const what = "killed before change " + at + " of " + changes.length + ": " + changes[at - 1].replace(p.dir, "");
    assert.equal(run("cut-" + at + ".log", at).signal, "SIGKILL", what);
    documented();
    const again = run("again-" + at + ".log", 0);
    if (again.status !== 0) { stuck.push(what + " -> " + again.stderr.trim().split("\n")[0]); continue; }
    const v = p.view(), held = JSON.parse(readFileSync(p.key, "utf8"));
    assert.deepEqual(v.live, [held.sessionId], what);
    assert.ok(v.epoch > start.epoch && v.epoch <= start.epoch + 2, what + ": epoch " + v.epoch);
    const answer = signed();
    if (typeof answer?.eventId !== "string") { stuck.push(what + " -> renewed, but the refusal is not recorded: " + JSON.stringify(answer)); continue; }
    assert.deepEqual(p.view().refusals.at(-1), ["CONNECTOR", held.sessionId], what);
    ends.set(v.epoch, (ends.get(v.epoch) ?? 0) + 1);
  }
  t.diagnostic(changes.length + " changes, epochs at the end " + JSON.stringify([...ends]) + ", documented steps by hand " + JSON.stringify(byHand));
  assert.deepEqual(stuck, []);
});
