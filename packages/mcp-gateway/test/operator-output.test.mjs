// Lines for the operator are best effort: whatever happens to the gateway's error output, the gateway answers its client,
// records what it did and stays. Three states of that output: closed by the client, open and full with nobody reading, and
// read as usual. Build first (pnpm -r build).
import "../../../scripts/test-runner-only.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { closeSync, constants, existsSync, mkdtempSync, openSync, readFileSync, renameSync, rmSync, writeFileSync, writeSync } from "node:fs";
import { connect, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { createDemoCase } from "../dist/demo.js";
import { homeEnv } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";

const at = (path) => fileURLToPath(new URL(path, import.meta.url)), CLI = at("../dist/cli.js");
const HOME = tracked(mkdtempSync(join(tmpdir(), "it-oohome-")));
const LIMIT = 15_000;
const pause = (ms) => new Promise((done) => setTimeout(done, ms));

async function demo(t, options = { mode: "per-call" }) {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-output-")));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const made = await createDemoCase(join(root, "case"), options), config = JSON.parse(readFileSync(made.configFile, "utf8"));
  const save = (value) => writeFileSync(made.configFile, JSON.stringify(value) + "\n", { mode: 0o600 });
  return { ...made, root, config, save, withoutUpstreams: () => save({ ...config, upstreams: config.upstreams.map((u) => ({ ...u, command: join(root, "no-such-program"), args: [] })) }) };
}
/** A pipe that is open and already full, and that nobody reads: the descriptor for the gateway's error output. */
function unread(t, root) {
  const path = join(root, "unread");
  assert.equal(spawnSync("mkfifo", ["-m", "600", path]).status, 0);
  const holder = openSync(path, constants.O_RDWR | constants.O_NONBLOCK), output = openSync(path, constants.O_WRONLY);
  t.after(() => { closeSync(holder); closeSync(output); });
  for (const size of [4096, 1]) { const bytes = Buffer.alloc(size, 10); try { for (;;) writeSync(holder, bytes); } catch (error) { assert.equal(error.code, "EAGAIN"); } }
  return output;
}
/**
 * The same with a socket, or on Windows a named pipe: the kind of connection a Node client makes for a server it starts. No file is needed, so
 * these rows run on Windows too. It is full when a write of ours stays open; its other end is never read.
 */
async function unreadSocket(t, root) {
  const path = process.platform === "win32" ? "\\\\.\\pipe\\it-unread-" + process.pid + "-" + randomUUID() : join(root, "s");
  const server = createServer({ pauseOnConnect: true }), held = new Promise((done) => server.once("connection", done));
  await new Promise((done, failed) => { server.once("error", failed); server.listen(path, done); });
  const output = connect(path); output.on("error", () => {});
  const other = await held; other.on("error", () => {});
  t.after(() => { other.destroy(); output.destroy(); server.close(); });
  for (let writes = 1, open = true; open; writes += 1) {
    assert.ok(writes < 4096, "a connection that nobody reads fills up");
    let taken = false; output.write(Buffer.alloc(4096, 10), () => { taken = true; });
    for (let n = 0; n < 10 && !taken; n += 1) await pause(5);
    open = taken;
  }
  return output;
}
/** What spawn takes for the error output: a descriptor or a connection as it is, a word as a pipe of this process. */
const channel = (output) => typeof output === "string" ? "pipe" : output;
/** The gateway as an MCP client starts it. `output`: "closed", "read", a descriptor or a connection. */
async function start(t, file, output) {
  const child = spawn(process.execPath, [CLI, "--config", file], { stdio: ["pipe", "pipe", channel(output)], env: { ...process.env, ...homeEnv(HOME) } });
  const answers = new Map(), waiting = new Map();
  let id = 0, ended, stderr = "";
  const exit = new Promise((done) => child.once("exit", (code, signal) => { ended = { code, signal }; done(ended); }));
  t.after(async () => { child.kill("SIGKILL"); await exit; });
  child.stdin.on("error", () => {});
  if (output === "closed") child.stderr.destroy(); else if (output === "read") child.stderr.on("data", (chunk) => { stderr += chunk; });
  createInterface({ input: child.stdout }).on("line", (line) => { const m = JSON.parse(line); answers.set(m.id, m); waiting.get(m.id)?.(m); });
  const write = (value) => child.stdin.write((typeof value === "string" ? value : JSON.stringify(value)) + "\n");
  /** The answer, or a failed check that says whether the gateway ended or stands still. */
  const answer = async (which) => {
    const got = answers.get(which) ?? await Promise.race([new Promise((done) => waiting.set(which, done)), exit.then(() => pause(100)).then(() => undefined), pause(LIMIT).then(() => undefined)]);
    if (got === undefined) assert.fail(ended === undefined ? `the gateway runs but gave no answer in ${LIMIT} ms` : `the gateway ended (code ${ended.code}, signal ${ended.signal}) without an answer`);
    return got.result;
  };
  const send = (method, params) => { write({ jsonrpc: "2.0", id: ++id, method, params }); return id; };
  await answer(send("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test-host", version: "1" } }));
  write({ jsonrpc: "2.0", method: "notifications/initialized" });
  return {
    write, answer, exit, stderr: () => stderr,
    begin: (name, args = {}) => send("tools/call", { name, arguments: args }),
    call: async (name, args = {}) => (await answer(send("tools/call", { name, arguments: args }))).structuredContent,
    stays: async () => { await answer(send("ping", {})); assert.equal(ended, undefined); },
  };
}

/** `output` as above, or "closed later": read until the gateway waits, then closed, so that the sweep's own line is the first one that fails. */
function relaySweep(name, output, skip) {
  test(`error output ${name}: the relay sweep's record is kept, its line is best effort, and the next call goes on`, { skip, timeout: 60_000 }, async (t) => {
    const root = tracked(mkdtempSync(join(tmpdir(), "it-output-relay-"))), facts = join(root, "facts"), go = join(root, "go"), stderr = await output(t, root), later = stderr === "closed later";
    const child = spawn(process.execPath, [at("./support/operator-output-relay-child.mjs"), facts, ...(later ? [go] : [])], { stdio: ["ignore", "ignore", channel(stderr)], env: { ...process.env, ...homeEnv(HOME) } });
    let text = "";
    if (stderr === "closed") child.stderr.destroy(); else if (typeof stderr === "string") child.stderr.on("data", (chunk) => { text += chunk; });
    const exit = new Promise((done) => child.once("exit", (code, signal) => done({ code, signal })));
    t.after(async () => { child.kill("SIGKILL"); await exit; });
    if (later) {
      for (const end = Date.now() + LIMIT; !existsSync(facts);) { assert.ok(Date.now() < end, "both calls wait for a report"); await pause(10); }
      child.stderr.destroy(); await pause(50); writeFileSync(go, "");
    }
    const ended = await Promise.race([exit, pause(30_000).then(() => "stands still")]);
    const steps = existsSync(facts) ? readFileSync(facts, "utf8").trim().split("\n").map((line) => JSON.parse(line)) : [];
    t.diagnostic(JSON.stringify({ ended, steps }));
    if (name === "read") assert.match(text, /relay mcp:[0-9a-f]{64}: COMMITTED_WITH_FINDING/, "the sweep writes its line");
    assert.deepEqual(steps[0], { step: "both wait for a report", other: "DELAYED", waiting: "DELAYED" });
    assert.equal(steps[1]?.recorded, true);
    assert.equal(steps[2]?.status, "RESPONSE_RETAINED", "the call after the sweep is answered"); assert.equal(steps[2].otherRelay, "EXPIRED");
    assert.deepEqual(ended, { code: 0, signal: null }); assert.equal(steps.at(-1).step, "ended by itself");
  });
}
const OUTPUTS = { read: () => "read", closed: () => "closed", "full and unread": unread, "full and unread, a socket": unreadSocket };
for (const [name, output] of Object.entries(OUTPUTS)) {
  const skip = name === "full and unread" && process.platform === "win32" && "Windows has no named pipe file; the rows with a socket run there";
  test(`error output ${name}: a gateway whose upstream programs are missing answers both calls and stays`, { skip, timeout: 60_000 }, async (t) => {
    const f = await demo(t); f.withoutUpstreams();
    const gateway = await start(t, f.configFile, await output(t, f.root));
    const read = await gateway.call("read_incident", { document: "incident" });
    const ticket = await gateway.call("create_incident_ticket", { title: "Synthetic" });
    for (const answer of [read, ticket]) assert.deepEqual([answer.status, answer.reason], ["REFUSED", "GATEWAY_UNAVAILABLE"], JSON.stringify(answer)); // the cause is for the operator
    await gateway.stays();
    if (name === "read") t.diagnostic("lines for the operator: " + JSON.stringify(gateway.stderr()));
  });
  // From either side of the gateway. A line of the upstream server that is not JSON ends that server's connection: the call was sent, so
  // its outcome is unknown, and the gateway answers so and stays.
  for (const [side, line, status] of [["the client", "{}", "RESPONSE_RETAINED"], ["the upstream server", "{}", "RESPONSE_RETAINED"], ["the upstream server", "not JSON", "OUTCOME_UNKNOWN"]])
  test(`error output ${name}: a call in progress is answered when ${side} sends a line that is not ${line === "{}" ? "MCP" : "JSON"}`, { skip, timeout: 60_000 }, async (t) => {
    const f = await demo(t, { mode: "exactly-once" }), called = join(f.root, "called"), release = join(f.root, "release");
    f.save({ ...f.config, upstreams: f.config.upstreams.map((u) => ({ ...u, args: [at("./support/hold-answer-upstream.mjs"), called, release, ...u.args] })) });
    const gateway = await start(t, f.configFile, await output(t, f.root)), job = gateway.begin("create_incident_ticket", { title: "Synthetic" });
    for (const end = Date.now() + LIMIT; !existsSync(called);) { assert.ok(Date.now() < end, "the call reached the upstream"); await pause(10); }
    try {
      if (side === "the client") gateway.write(line);
      else {
        writeFileSync(release + ".new", line + "\n"); renameSync(release + ".new", release + ".say");
        for (const end = Date.now() + LIMIT; existsSync(release + ".say");) { assert.ok(Date.now() < end, "the upstream server sent its line"); await pause(10); }
      }
      await gateway.stays();
      writeFileSync(release, "");
      const answer = (await gateway.answer(job)).structuredContent;
      assert.equal(answer.status, status, JSON.stringify(answer));
      assert.equal((await gateway.call("irontrellis_status", { job: "create_incident_ticket" })).status, status);
      if (name === "read" && side === "the client") assert.match(gateway.stderr(), /GATEWAY_TRANSPORT_ERROR/, "the message leaves its line");
    } catch (error) {
      // What the next gateway finds when this one ended or stood still with the call already sent.
      writeFileSync(release, ""); await Promise.race([gateway.exit, pause(500)]);
      try { t.diagnostic("a gateway started afterwards says: " + JSON.stringify(await (await start(t, f.configFile, "read")).call("irontrellis_status", { job: "create_incident_ticket" }))); } catch (next) { t.diagnostic("a gateway started afterwards: " + next.message); }
      throw error;
    }
  });
  relaySweep(name, output, skip);
  // cause790's notice, after an earlier line of the process and as its very first one.
  for (const [script, when] of [["access-answer-child", "whether its notice can be written or not"], ["access-answer-first-line-child", "also when the notice is the first line this process writes"]]) test(`error output ${name}: a call refused because access is not current is answered, ${when}`, { skip: skip || !existsSync(at("./support/access-answer-child.mjs")) && "this source has no such notice", timeout: 60_000 }, async (t) => {
    const root = tracked(mkdtempSync(join(tmpdir(), "it-output-notice-"))), stderr = await output(t, root), { NODE_TEST_CONTEXT: _context, ...env } = process.env;
    const child = spawn(process.execPath, [at(`./support/${script}.mjs`)], { stdio: ["ignore", "pipe", channel(stderr)], env: { ...env, ...homeEnv(HOME), TMPDIR: root, TEMP: root, TMP: root } });
    let text = "";
    if (stderr === "closed") child.stderr.destroy(); else if (stderr === "read") child.stderr.on("data", (chunk) => { text += chunk; });
    const exit = new Promise((done) => child.once("close", (code) => done("the process ended with code " + code)));
    t.after(async () => { child.kill("SIGKILL"); await exit; });
    const answered = new Promise((done) => createInterface({ input: child.stdout }).on("line", (line) => { if (line.startsWith('{"first":')) done(JSON.parse(JSON.parse(line).answer)); }));
    const answer = await Promise.race([answered, exit, pause(30_000).then(() => "no answer in 30 s")]);
    assert.equal(answer.reason, "ACCESS_NOT_CURRENT", JSON.stringify(answer));
    if (name === "read") { await exit; assert.match(text, /"notice":"ACCESS_NOT_CURRENT"/); }
  });
}
relaySweep("closed while the gateway waits", () => "closed later", false);
