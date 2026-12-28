// The next steps the irontrellis command and the doctor print while a witness is involved, taken literally: real command line,
// real witness server behind a proxy. A step that is refused in the state it is printed for, or that does something the owner
// did not ask for, is a wrong step.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { CLI_BIN, cliFor, diskState, historyIdOf, scratch, startProxy, startWitnessServer } from "./e2e-harness.mjs";

const T = { timeout: 300_000 };
async function witnessed(t, name) {
  const space = scratch();
  t.after(() => space.cleanup());
  const server = await startWitnessServer(space, { name }), proxy = await startProxy(space, server);
  const history = space.path("history.jsonl"), cli = cliFor(history);
  await cli.ok(["init", "--owner", "ops", "--witness", proxy.url, "--verifier-key", server.verifierKey, "--token", server.token]);
  await cli.ok(["agent", "create", "agent:1"]);
  await cli.ok(["witness", "sync"]);
  return { history, cli, proxy };
}

test("a witness that denies the registration it signed: the next step is its operator's data, not witness sync, which is refused", T, async (t) => {
  const h = await witnessed(t, "denied.witness"), id = historyIdOf(h.history);
  h.proxy.before = (request) => (request.method === "GET" && request.path === `/v1/histories/${id}` ? { status: 404, body: { error: { code: "NOT_REGISTERED", message: "unknown history" } } } : undefined);
  const { code, json } = await h.cli(["agent", "create", "agent:2"], { json: true });
  assert.deepEqual([code, json?.error?.code, json?.error?.context?.reason], [1, "WITNESS_UNAVAILABLE", "REGISTRATION_DENIED"]);
  assert.match(json.error.nextStep, /^Ask the operator of that witness to bring back the data that holds this history, then run the command again\. Do not run irontrellis witness sync before that: it is refused\./);
  const denied = h.proxy.before;
  h.proxy.before = undefined;
  await h.cli.ok(["agent", "create", "agent:2"]);
  h.proxy.before = denied;
  const sync = await h.cli(["witness", "sync"], { json: true });
  assert.deepEqual([sync.code, sync.json?.error?.code], [1, "WITNESS_UNAVAILABLE"], "the old step is refused");
});

/** owner rotate-key, killed after the witness took the key change and before the history holds it. */
async function cutOff(t, name) {
  const h = await witnessed(t, name);
  const child = spawn(process.execPath, [CLI_BIN, "owner", "rotate-key", "--json"], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HISTORY: h.history }, stdio: "ignore" });
  const ended = new Promise((done) => child.on("close", (code, signal) => done(signal ?? code)));
  h.proxy.transform = async (request, response) => {
    if (request.method === "POST" && request.path.endsWith("/key-events") && response.status < 300) { child.kill("SIGKILL"); await ended; }
    return undefined;
  };
  assert.equal(await ended, "SIGKILL");
  h.proxy.transform = undefined;
  assert.equal(existsSync(`${h.history}.rotation.pending.json`), true, "guard: the prepared record is there");
  return { ...h, changes: () => diskState(h.history).events.filter((event) => event.type === "OWNER_KEYS_ROTATED").length };
}
const doctorFix = async (h, code) => (await h.cli(["doctor", h.history], { json: true })).json.findings.find((finding) => finding.code === code)?.fix;

test("an interrupted key change: the doctor sends the owner to witness sync, which finishes that one change", T, async (t) => {
  const h = await cutOff(t, "one-change.witness");
  assert.match(await doctorFix(h, "ROTATION_PENDING"), /^run irontrellis witness sync while the witnesses answer, and check its result; do not start another rotation$/);
  const brief = (await h.cli(["brief"], { json: true })).json;
  assert.ok(JSON.stringify(brief).includes('"nextStep":"irontrellis witness sync"'), JSON.stringify(brief));
  assert.equal(h.changes(), 0);
  await h.cli.ok(["witness", "sync"]);
  assert.equal(h.changes(), 1);
  assert.equal(await doctorFix(h, "ROTATION_PENDING"), undefined, "nothing is pending any more");
});

test("owner rotate-key after an interrupted key change finishes that one, says so, and makes no second", T, async (t) => {
  const h = await cutOff(t, "two-changes.witness");
  const { code, stdout, stderr } = await h.cli(["owner", "rotate-key"]);
  assert.equal(code, 0, stdout + stderr);
  assert.match(stdout, /^FINISHED  an earlier owner key change: /m);
  assert.equal(h.changes(), 1);
});

test("verify with one of two witnesses behind or away: the note counts the usable replies that confirm the head", T, async (t) => {
  const space = scratch();
  t.after(() => space.cleanup());
  const one = await startWitnessServer(space, { name: "ahead.witness" }), two = await startWitnessServer(space, { name: "behind.witness" }), behind = await startProxy(space, two);
  const cli = cliFor(space.path("history.jsonl"));
  await cli.ok(["init", "--owner", "ops", "--witness", one.url, "--verifier-key", one.verifierKey, "--token", one.token]);
  await cli.ok(["witness", "add", behind.url, "--verifier-key", two.verifierKey, "--token", two.token, "--quorum", "2"]);
  await cli.ok(["witness", "sync"]);
  behind.before = (request) => (request.method === "POST" ? { status: 503, body: { error: { code: "INTERNAL", message: "test" } } } : undefined);
  await cli(["agent", "create", "agent:1"]);
  const said = async () => JSON.stringify((await cli(["verify"], { json: true })).json), counts = "Among the usable replies, 1 confirms the current head\\. The configured quorum is 2\\.\"";
  assert.match(await said(), new RegExp("UNWITNESSED_TAIL 1: .* are not confirmed by a quorum of the usable replies\\. " + counts));
  behind.down = true;
  assert.match(await said(), new RegExp("UNWITNESSED_TAIL: too few usable replies to say which events a quorum holds\\. " + counts), "one reply, and it is current: no claim where the tail begins");
});
