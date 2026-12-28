// A server started through another program (npx, a shell) can outlive it and then holds the gateway's end of its output open. The
// gateway must still stop: everything written, the storage directory given back, exit 0, one line for the operator. The program that
// is left is named to the operator and never hunted. A server that is named directly is stopped as before. Build first (pnpm -r build).
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { createDemoCase } from "../dist/demo.js";
import { ProtectedStdioTransport } from "../dist/stdio.js";
import { homeEnv } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const STAYS = new URL("./support/stays-preload.mjs", import.meta.url).href;
const NOTES = fileURLToPath(new URL("./support/notes-server.mjs", import.meta.url)), HOME = tracked(mkdtempSync(join(tmpdir(), "it-lefthome-")));
// These rows check that a stop comes to its end, not how fast: without the bound in stdio.ts it never does. END_MS only ends a wait.
const END_MS = 15_000, SECRET = "synthetic-argument-not-to-be-printed";
const POSIX = { skip: process.platform === "win32" && "the server is started through /bin/sh here; Windows keeps the wait without a bound", timeout: 120_000 };
const env = () => ({ ...getDefaultEnvironment(), ...homeEnv(HOME) }), q = (s) => "'" + s + "'";
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (error) { return error.code === "EPERM"; } };
const until = async (done, what) => { const end = Date.now() + END_MS; while (!done()) { assert.ok(Date.now() < end, "not seen: " + what); await sleep(10); } };
const notices = (text) => text.split("\n").filter((l) => l.includes("UPSTREAM_MAY_STILL_RUN")).map((l) => JSON.parse(l));
/** The one line, with fixed words and the upstream's id: never the command or an argument. */
function saidOnce(text, upstream) {
  const said = notices(text);
  assert.equal(said.length, 1, text);
  assert.deepEqual(Object.keys(said[0]), ["notice", "upstream", "detail", "nextStep"]);
  assert.equal(said[0].upstream, upstream); assert.match(said[0].detail, /may still be running/);
  assert.ok(!text.includes(SECRET) && !text.includes("stays-preload"), "no argument is printed: " + text);
}
/** A folder; `leftover()` is the process id of the last server started in it. Every server a row leaves running is ended by its process id. */
function place(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "it-leftover-")))), pids = join(root, "servers.pid");
  const started = () => existsSync(pids) ? readFileSync(pids, "utf8").split("\n").slice(0, -1).map(Number) : [], leftover = () => started().at(-1);
  t.after(async () => { for (const pid of started()) if (alive(pid)) { try { process.kill(pid, "SIGKILL"); } catch { /* gone */ } await until(() => !alive(pid), "the end of a server that was left"); } });
  return { root, pids, leftover };
}
/** The same program, started directly or by a shell that waits for it and ends on SIGTERM without passing it on. */
const program = (f, launcher, says, args) => {
  const all = ["--import", STAYS + "?says=" + encodeURIComponent(JSON.stringify({ pids: f.pids, ...says })), ...args, SECRET];
  return launcher ? { command: "/bin/sh", args: ["-c", [process.execPath, ...all].map(q).join(" ") + "; true"] } : { command: process.execPath, args: all };
};
async function demo(t, launcher, says = {}, { timeoutMs, mode = "exactly-once" } = {}) {
  const f = place(t), made = await createDemoCase(join(f.root, "case"), { mode }), config = JSON.parse(readFileSync(made.configFile, "utf8"));
  config.upstreams = config.upstreams.map((u) => u.id === "documents" ? { ...u, ...program(f, launcher, says, u.args) } : u);
  if (timeoutMs !== undefined) config.timeoutMs = timeoutMs;
  writeFileSync(made.configFile, JSON.stringify(config, null, 2) + "\n", { mode: 0o600 });
  const calls = join(made.directory, "documents.calls.jsonl");
  return { ...f, file: made.configFile, directory: made.directory, calls: () => existsSync(calls) ? readFileSync(calls, "utf8").trim().split("\n").length : 0, lease: () => existsSync(join(made.directory, "records", "gateway-host.lock.json")) };
}
async function start(t, file) {
  const p = spawn(process.execPath, [CLI, "--config", file], { stdio: ["pipe", "pipe", "pipe"], env: env() });
  let out = "", err = "", ended;
  p.stdout.on("data", (d) => { out += d; }); p.stderr.on("data", (d) => { err += d; }); p.stdin.on("error", () => {}); p.once("close", (code, signal) => { ended = { code, signal }; });
  t.after(() => { if (p.exitCode === null && p.signalCode === null) p.kill("SIGKILL"); });
  const ask = (id, method, params) => p.stdin.write(JSON.stringify({ jsonrpc: "2.0", ...(id === undefined ? {} : { id }), method, params }) + "\n");
  const answer = (id) => out.split("\n").slice(0, -1).map((l) => JSON.parse(l)).find((m) => m.id === id);
  const answered = async (id) => { await until(() => answer(id) !== undefined || ended !== undefined, "an answer; stderr: " + err); assert.ok(answer(id) !== undefined, "ended without an answer: " + err); return answer(id); };
  ask(1, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test-host", version: "1" } }); await answered(1); ask(undefined, "notifications/initialized", {});
  return { p, err: () => err, answer, answered, call: (id) => ask(id, "tools/call", { name: "read_incident", arguments: { document: "incident" } }),
    end: async () => { await until(() => ended !== undefined, "the gateway's end; stderr: " + err); return ended; } };
}

for (const mode of ["exactly-once", "per-call"]) for (const how of ["the end of its input", "one SIGTERM"]) for (const launcher of [true, false]) test(`${how} stops the gateway (${mode}); its server was started ${launcher ? "through a shell and stays" : "directly"}`, POSIX, async (t) => {
  const f = await demo(t, launcher, {}, { mode }), g = await start(t, f.file);
  g.call(2);
  const first = (await g.answered(2)).result; assert.ok(!first.isError, JSON.stringify(first));
  const server = f.leftover(); assert.ok(alive(server));
  if (how === "one SIGTERM") g.p.kill("SIGTERM"); else g.p.stdin.end();
  assert.deepEqual(await g.end(), { code: 0, signal: null }, g.err());
  assert.equal(f.lease(), false, "the storage directory is given back");
  if (launcher) { saidOnce(g.err(), "documents"); assert.ok(alive(server), "the program that is left is not hunted"); }
  else { assert.deepEqual(notices(g.err()), [], g.err()); assert.ok(!alive(server), "ended by the gateway, as before"); }
  const second = await start(t, f.file);
  second.call(2);
  const again = (await second.answered(2)).result; assert.ok(!again.isError, JSON.stringify(again));
  assert.deepEqual(again.structuredContent.upstreamResult, first.structuredContent.upstreamResult); assert.equal(f.calls(), mode === "exactly-once" ? 1 : 2, "a kept reply is not asked for again");
});

test("a large reply that is still coming when the input ends arrives whole and is kept", POSIX, async (t) => {
  // The second half comes later than the wait after the program's end: a call that is running is waited for, whatever its server.
  const [text, b, c, d] = ["a", "b", "c", "d"].map((letter) => `synthetic ${letter.repeat(3500)} end`), more = { b, c, d }, seen = [];
  for (const launcher of [true, false]) {
    const f = await demo(t, launcher, { pause: 1500 });
    writeFileSync(join(f.directory, "incident.txt"), text); writeFileSync(join(f.directory, "documents.control.json"), JSON.stringify({ report: more }));
    const g = await start(t, f.file);
    g.call(2); await until(() => f.calls() === 1, "the call at the server"); await sleep(100); g.p.stdin.end();
    assert.deepEqual(await g.end(), { code: 0, signal: null }, g.err());
    assert.equal(notices(g.err()).length, launcher ? 1 : 0, g.err());
    const second = await start(t, f.file);
    second.call(2);
    assert.deepEqual((await second.answered(2)).result.structuredContent.upstreamResult, { content: [{ type: "text", text }], isError: false, structuredContent: more });
    assert.equal(f.calls(), 1, "it is not asked for again"); seen.push(g.answer(2)?.result.structuredContent.upstreamResult);
  }
  assert.deepEqual(seen[0], seen[1], "the client of the first gateway reads the same as with a direct server");
});

test("a call without a reply when the input ends keeps its outcome: unknown, and never sent again", POSIX, async (t) => {
  const seen = [];
  for (const launcher of [true, false]) {
    const f = await demo(t, launcher, { pause: 60_000 }, { timeoutMs: 1500 }), g = await start(t, f.file);
    g.call(2); await until(() => f.calls() === 1, "the call at the server"); g.p.stdin.end();
    assert.deepEqual(await g.end(), { code: 0, signal: null }, g.err());
    assert.equal(f.lease(), false);
    const second = await start(t, f.file);
    second.call(2);
    const { status, reason, externalOutcome } = (await second.answered(2)).result.structuredContent;
    assert.equal(f.calls(), 1, "never sent again"); seen.push({ status, reason, externalOutcome });
  }
  assert.deepEqual(seen[0], seen[1], "the same outcome as with a direct server"); assert.notEqual(seen[0].status, "RESPONSE_RETAINED");
});

test("a line that is not JSON from a server that stays: the call's outcome is unknown and the gateway stops", POSIX, async (t) => {
  const seen = [];
  for (const launcher of [true, false]) {
    const f = await demo(t, launcher, { noise: true }, { timeoutMs: 5000 }), g = await start(t, f.file);
    g.call(2);
    const { status, reason, externalOutcome } = (await g.answered(2)).result.structuredContent; seen.push({ status, reason, externalOutcome });
    g.p.stdin.end(); assert.deepEqual(await g.end(), { code: 0, signal: null }, g.err());
  }
  assert.equal(seen[0].status, "OUTCOME_UNKNOWN"); assert.deepEqual(seen[0], seen[1]);
});

for (const launcher of [true, false]) test(`a call to a server that never answers is refused in time, and the gateway stops (${launcher ? "through a shell" : "direct"})`, POSIX, async (t) => {
  const f = await demo(t, false, {}, { timeoutMs: 2000 }), config = JSON.parse(readFileSync(f.file, "utf8"));
  config.upstreams = config.upstreams.map((u) => u.id === "documents" ? { ...u, ...program(f, launcher, {}, ["-e", "process.stdin.resume()", "--"]) } : u);
  writeFileSync(f.file, JSON.stringify(config, null, 2) + "\n", { mode: 0o600 });
  const g = await start(t, f.file);
  g.call(2);
  const { status, reason, mayHaveCommitted } = (await g.answered(2)).result.structuredContent;
  assert.deepEqual({ status, reason, mayHaveCommitted }, { status: "REFUSED", reason: "GATEWAY_UNAVAILABLE", mayHaveCommitted: false });
  g.p.stdin.end(); assert.deepEqual(await g.end(), { code: 0, signal: null }, g.err());
  assert.equal(f.lease(), false);
});

const ONE_TOOL = [{ name: "add_note", inputSchema: { type: "object", properties: {} } }];
for (const [what, says, refusal] of [["lists its tools", { tools: ONE_TOOL }], ["answers something else", { noise: "Welcome!\n", tools: ONE_TOOL }, /^the program ended, or answered something else/], ["never answers", { stay: true }, /^the program did not answer as an MCP server .* in time/]])
  test(`create comes to its end when the server it started through a shell stays: one that ${what}`, POSIX, async (t) => {
    const f = place(t), file = join(f.root, "says.json"), target = join(f.root, "case"), server = program(f, true, {}, [NOTES, file]);
    writeFileSync(file, JSON.stringify(says));
    // 30 s is what create gives a server that does not answer.
    const r = spawnSync(process.execPath, [CLI, "create", target, "--server", "notes", "--", server.command, ...server.args], { encoding: "utf8", timeout: 30_000 + END_MS, killSignal: "SIGKILL", env: env(), cwd: f.root });
    assert.equal(r.error, undefined, "create came to its end: " + r.stderr); assert.equal(r.status, refusal === undefined ? 0 : 2, r.stderr);
    assert.equal(existsSync(join(target, "gateway.json")), refusal === undefined); assert.equal(existsSync(target), refusal === undefined);
    if (refusal !== undefined) { const line = r.stderr.split("\n").filter((l) => l.includes('"status"')).map((l) => JSON.parse(l)); assert.equal(line.length, 1, r.stderr); assert.equal(line[0].code, "UPSTREAM_UNAVAILABLE"); assert.match(line[0].detail, refusal); }
    saidOnce(r.stderr, "notes"); assert.ok(alive(f.leftover()), "not hunted");
  });

/** A transport of its own, and what it wrote for the operator. */
async function transport(t, command, args) {
  const said = [], c = new ProtectedStdioTransport({ id: "notes", command, args }), messages = [];
  t.mock.method(process.stderr, "write", (line) => { said.push(String(line)); return true; });
  let closes = 0; c.onclose = () => { closes++; }; c.onmessage = (m) => messages.push(m);
  await c.start();
  return { c, messages, said: () => said.join(""), closes: () => closes, close: async () => { const from = Date.now(); let done = false; void c.close().then(() => { done = true; }); await until(() => done, "the end of close()"); return Date.now() - from; } };
}
const echo = (f, launcher, says = {}) => program(f, launcher, says, ["-e", 'process.stdin.on("data", (line) => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: JSON.parse(line).id, result: {} }) + "\\n"))', "--"]);

test("a shell that ignores SIGTERM is killed, and its server is left and named", POSIX, async (t) => {
  const f = place(t), s = echo(f, true), h = await transport(t, s.command, ["-c", "trap '' TERM; " + s.args[1]]);
  await until(() => f.leftover() > 0, "the server");
  await h.close();
  saidOnce(h.said(), "notes"); assert.equal(h.closes(), 1); assert.ok(alive(f.leftover()));
});

test("a server that goes on after its shell has ended is still used, and close() ends", POSIX, async (t) => {
  const f = place(t), s = echo(f, true), h = await transport(t, s.command, ["-c", "exec 3<&0; " + s.args[1].replace(/; true$/, " <&3 &")]);
  await until(() => f.leftover() > 0, "the server"); await sleep(1000);
  assert.equal(h.closes(), 0, "the end of the shell alone ends nothing"); assert.equal(h.said(), "");
  assert.equal(h.c.closed, true, "the end of the started program is known");
  await h.close();
  saidOnce(h.said(), "notes"); assert.equal(h.closes(), 1);
});

test("a server that ends while the gateway is busy is not named: the wait does not run out before the output is read", POSIX, async (t) => {
  const f = place(t), s = echo(f, true, { endsAfter: 900 }), h = await transport(t, s.command, s.args);
  await until(() => f.leftover() > 0, "the server"); await sleep(300);
  // The shell's end is seen after the first 700 ms and the server ends during the next: one timer over the whole wait would run out before the end is read.
  let stop = false; t.after(() => { stop = true; });
  setImmediate(function busy() { const end = Date.now() + 700; while (Date.now() < end); if (!stop) setImmediate(busy); });
  await h.close(); stop = true; await sleep(700);
  assert.equal(h.said(), ""); assert.equal(h.closes(), 1);
});

test("a direct server that takes longer to end than the wait is waited for as before, and not named", POSIX, async (t) => {
  const h = await transport(t, process.execPath, ["-e", "process.on('SIGTERM',()=>setTimeout(()=>process.exit(0),800));setInterval(()=>{},1000);process.stdout.write('{\"jsonrpc\":\"2.0\",\"method\":\"notifications/ready\"}\\n')"]);
  await until(() => h.messages.length === 1, "the server's first line");
  const took = await h.close(); await sleep(700);
  assert.ok(took >= 700, "its own end is waited for: " + took); assert.equal(h.said(), ""); assert.equal(h.closes(), 1);
});
