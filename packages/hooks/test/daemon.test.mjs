/**
 * The resident guard (EXPERIMENTAL, src/daemon.ts) against the hook, as a release gate: one sequence of host events played
 * through `irontrellis-hook <agent> <event>` and through `irontrellis-hook-client <agent> <event>` with a running daemon,
 * each pass from the same saved project and state, must give the same replies byte for byte (stdout, stderr, exit code),
 * and the daemon must have answered them itself (not sent them back to the hook). The sequence covers allow, deny and
 * ask; the protective rules; malformed input; owner changes made outside the guard (a grant, a revoke, a large grant set
 * past the evidence bound); a file tool's path that is not a string; an anchor log that cannot be read under failOpen; a
 * second host; and an unknown agent (sent back to the hook by design). Build first (pnpm -r build): the bins run dist/.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { runBounded, spawnBounded } from "./support/bounded-child.mjs";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { openLocalOwner } from "@ramex-labs/irontrellis";
import { CLIENT_ENV, ENGINE_ENV, startDaemon } from "../dist/daemon.js";
import { tracked } from "./support/tmp.mjs";
import { homeEnv } from "./support/home-env.mjs";

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
/** MR-473 item 2: every hook call here is bounded (60 s for one call); a call that hangs fails its test, named, instead of stalling the run. */
const HANG_MS = 60_000;
const noHang = (r, what) => { assert.notEqual(r.error?.code, "ETIMEDOUT", `the hook call hung past ${HANG_MS / 1000} s: ${what}`); return r; };
/** spawnSync with the bound and the named-hang check, for the hook, the client and the commands that run them. */
const hookSync = (command, args, options) => noHang(spawnSync(command, args, { ...options, timeout: HANG_MS }), (command === process.execPath ? args : [command, ...args]).join(" "));
const CLIENT = resolve(fileURLToPath(new URL("../bin/irontrellis-hook-client.mjs", import.meta.url)));
const C_CLIENT = resolve(fileURLToPath(new URL("../contrib/irontrellis-hook-client.c", import.meta.url)));
/** A compiled contrib/irontrellis-hook-client.c, when the gate built one: the agreement test then plays a third pass through it. */
const C_BINARY = process.env.IRONTRELLIS_TEST_C_CLIENT;
const DAY = 86_400_000;
const RISK = "--i-understand-same-user-risk";
const unix = process.platform !== "win32";

/**
 * A short directory for the socket (Unix socket paths are limited to about 100 bytes), under directories only this user
 * or root can write, as the daemon requires: /tmp on Linux (a test runner's TMPDIR may sit under group-writable
 * directories), the per-user temporary directory elsewhere.
 */
const socketDir = (t) => {
  let base = tracked(mkdtempSync(process.platform === "linux" ? "/tmp/itd-" : join(tmpdir(), "itd-")));
  if (base.length > 80) { rmSync(base, { recursive: true, force: true }); base = tracked(mkdtempSync("/tmp/itd-")); }
  t.after(() => rmSync(base, { recursive: true, force: true }));
  const dir = join(base, "run");
  mkdirSync(dir, { mode: 0o700 });
  return dir;
};
// MR-475 item 3: the daemon child is bound to its test: killed with its process group past 120 s (it lives for one test,
// stopped by stopChild); the waits then reject naming the command.
const startChild = (env, socket) => new Promise((resolveStart, reject) => {
  const child = spawnBounded(process.execPath, [BIN, "daemon", "--socket", socket], { env, stdio: ["ignore", "pipe", "pipe"] }, { limitMs: 120_000 });
  child.ended.catch(reject); // the bound reached before it listened
  let out = "", err = "";
  child.stdout.on("data", (d) => { out += d; if (out.includes("listening")) resolveStart({ child, stderr: () => err }); });
  child.stderr.on("data", (d) => { err += d; });
  child.once("exit", (code) => reject(new Error(`daemon exited ${code}: ${out}${err}`)));
});
// 'close', not 'exit': 'exit' can come before the stderr pipe delivers its last data (the stop line), under load.
const stopChild = ({ child, stderr }) => new Promise((done, fail) => { child.removeAllListeners("exit"); child.ended.then(() => done(stderr()), fail); child.kill("SIGTERM"); });
/** This process's engine settings (ENGINE_ENV), for a client of a daemon started in this process (startDaemon). */
const engineEnv = () => Object.fromEntries(ENGINE_ENV.filter((name) => process.env[name] !== undefined).map((name) => [name, process.env[name]]));

test("both clients' lists of variables are the daemon's (CLIENT_ENV)", () => {
  for (const [file, start, end] of [[CLIENT, "const CLIENT_ENV", "]);"], [C_CLIENT, "CLIENT_ENV[] = {", "};"]]) {
    const text = readFileSync(file, "utf8"), at = text.indexOf(start);
    assert.ok(at >= 0, file);
    assert.deepEqual([...text.slice(at, text.indexOf(end, at)).matchAll(/"([A-Z_]+)"/g)].map((m) => m[1]), [...CLIENT_ENV], file);
  }
});

test("startDaemon refuses a socket directory others can reach, and a socket a live daemon already answers on", { skip: !unix }, async (t) => {
  const dir = socketDir(t);
  chmodSync(dir, 0o755);
  await assert.rejects(startDaemon(join(dir, "s.sock")), /must be 700/);
  chmodSync(dir, 0o700);
  const first = await startDaemon(join(dir, "s.sock"));
  t.after(() => first.close());
  await assert.rejects(startDaemon(join(dir, "s.sock")), /already answers/);
});

// MR-473: an async spawn here is bounded only by this test's own timeout (pnpm test passes no --test-timeout); ~3x its Mac time, at least 60 s.
test("a socket directory under a directory others can write: the daemon refuses it, and a client finding one turns to the hook", { skip: !unix || process.getuid?.() === 0, timeout: 60_000 }, async (t) => {
  const dir = socketDir(t), parent = join(dir, "..");
  const daemon = await startDaemon(join(dir, "s.sock"));
  t.after(() => daemon.close());
  // The daemon runs in this process, so it keeps this process's engine settings (ENGINE_ENV), and it sends a client with
  // other values to the hook by design. macOS sets SSH_AUTH_SOCK for every login session, so the client must carry the
  // same values or the "safe directory" run is a fallback, not an answer.
  // MR-464 (real-home rule): the client's own home and IronTrellis home (neither is in ENGINE_ENV, so the daemon's match is the same);
  // its fallback to the hook records its refusal there, never in the account's real ~/.irontrellis.
  const env = { PATH: process.env.PATH ?? "/usr/bin:/bin", ...homeEnv(join(dir, "home")), IRONTRELLIS_HOME: join(dir, "ith"), NO_COLOR: "1", IRONTRELLISD_SOCKET: join(dir, "s.sock"), ...engineEnv() };
  // Asynchronous, so this process's daemon could answer if the client (wrongly) connected.
  const client = () => runBounded(process.execPath, [CLIENT, "claude-code", "PreToolUse"], { env, stdio: ["pipe", "pipe", "pipe"] }, { input: "not json", limitMs: HANG_MS })
    .then(({ code, stderr }) => ({ status: code, stderr }));
  const trustedRun = await client();
  assert.equal(trustedRun.status, 2);
  assert.equal(daemon.stats.answered, 1, "a safe directory: the daemon answers");
  chmodSync(parent, 0o777);
  try {
    const unsafeRun = await client();
    assert.deepEqual([unsafeRun.status, unsafeRun.stderr], [trustedRun.status, trustedRun.stderr], "the hook's own answer");
    assert.equal(daemon.stats.answered, 1, "the client did not use the daemon");
    await assert.rejects(startDaemon(join(dir, "t.sock")), /is writable by others \(mode 777\)/);
  } finally { chmodSync(parent, 0o700); }
});

// MR-473: an async spawn here is bounded only by this test's own timeout (pnpm test passes no --test-timeout); ~3x its Mac time, at least 60 s.
test("a client whose engine settings (ENGINE_ENV) differ from the daemon's is sent to the hook; with the same settings the daemon answers", { skip: !unix || process.getuid?.() === 0, timeout: 60_000 }, async (t) => {
  // Whatever this host sets (macOS sets SSH_AUTH_SOCK for every login session; Linux runners often do not), a client with
  // another SSH_AUTH_SOCK is a fallback and a client with this process's engine settings is answered.
  const dir = socketDir(t);
  const daemon = await startDaemon(join(dir, "s.sock"));
  t.after(() => daemon.close());
  const base = { PATH: process.env.PATH ?? "/usr/bin:/bin", ...homeEnv(join(dir, "home")), IRONTRELLIS_HOME: join(dir, "ith"), NO_COLOR: "1", IRONTRELLISD_SOCKET: join(dir, "s.sock") }; // MR-464: own homes
  const client = (env) => runBounded(process.execPath, [CLIENT, "claude-code", "PreToolUse"], { env, stdio: ["pipe", "pipe", "pipe"] }, { input: "not json", limitMs: HANG_MS })
    .then(({ code }) => code);
  assert.equal(await client({ ...base, ...engineEnv(), SSH_AUTH_SOCK: `${process.env.SSH_AUTH_SOCK ?? ""}/differs` }), 2);
  assert.deepEqual([daemon.stats.answered, daemon.stats.fallbacks], [0, 1], "another SSH_AUTH_SOCK: sent to the hook");
  assert.equal(await client({ ...base, ...engineEnv() }), 2);
  assert.deepEqual([daemon.stats.answered, daemon.stats.fallbacks], [1, 1], "the same engine settings: the daemon answers");
});

// MR-473: an async spawn here is bounded only by this test's own timeout (pnpm test passes no --test-timeout); ~3x its Mac time, at least 60 s.
// P16: this budget bounds the TEST'S DURATION only (a hang), not a product latency. Measured: 22.2 s on 4 CPUs (machine 1, Node 22.23.5);
// over 62 s on GitHub's 4-vCPU ubuntu runner (CI run 48682754588, timed out at 60 s); the runner is about 3.5x slower here, so 2x that: 180 s.
test("agreement (release gate): the daemon answers a host-event sequence byte for byte as the hook does, from the same saved state", { skip: !unix, timeout: 180_000 }, async (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-daemon-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "app"), state = join(root, "state");
  mkdirSync(project); mkdirSync(state);
  const socket = join(socketDir(t), "irontrellisd.sock");
  const env = { PATH: process.env.PATH ?? "/usr/bin:/bin", ...homeEnv(process.env.HOME ?? root), NO_COLOR: "1", IRONTRELLIS_HOME: state, CLAUDE_PROJECT_DIR: project, IRONTRELLISD_SOCKET: socket };
  const cli = (args) => hookSync(process.execPath, [BIN, ...args], { cwd: project, env, encoding: "utf8" });
  assert.equal(cli(["init", "--allow", "run-shell", "--expires", "+1d", RISK]).status, 0);
  const config = JSON.parse(readFileSync(join(project, "irontrellis-hook.json"), "utf8"));
  const history = resolve(project, config.history);
  const ownerOf = () => openLocalOwner({ historyFile: history, domain: config.domain, owner: config.owner, controller: config.controller, now: () => Date.now() });
  const base = { session_id: "cc-1", transcript_path: `${project}/.claude/t.jsonl`, cwd: project, permission_mode: "default" };
  assert.equal(hookSync(process.execPath, [BIN, "claude-code", "SessionStart"], { cwd: project, env, input: JSON.stringify({ ...base, hook_event_name: "SessionStart", source: "startup" }), encoding: "utf8" }).status, 0);
  const saved = join(root, "saved");
  cpSync(project, join(saved, "app"), { recursive: true }); cpSync(state, join(saved, "state"), { recursive: true });
  const restore = () => {
    rmSync(project, { recursive: true, force: true }); rmSync(state, { recursive: true, force: true });
    cpSync(join(saved, "app"), project, { recursive: true }); cpSync(join(saved, "state"), state, { recursive: true });
  };
  let n = 0;
  const tool = (tool_name, tool_input, session = "cc-1") => ["claude-code", "PreToolUse", JSON.stringify({ ...base, session_id: session, hook_event_name: "PreToolUse", tool_name, tool_input, tool_use_id: `toolu_${(n += 1)}` })];
  // The sequence: [agent, event, stdin] calls, with owner changes between them (made outside the guard, alike in both passes).
  const sequence = async (call) => {
    n = 0;
    const r = [];
    const play = (agent, event, stdin) => r.push(call(agent, event, stdin));
    play(...tool("Bash", { command: "ls" }));                                                 // ALLOW: no decision
    play(...tool("Read", { file_path: `${project}/a.txt` }));                                  // read-only
    play(...tool("Deploy", { target: "prod" }));                                               // unmapped: ask
    play(...tool("Write", { file_path: history, content: "" }));                               // protective: the history
    play(...tool("Write", { file_path: join(project, "irontrellis-hook.json"), content: "{}" })); // protective: the config
    play(...tool("Bash", { command: "irontrellis grant g --to claude-code --actions write-file" })); // protective: a control command
    play(...tool("Write", { file_path: [join(project, ".claude", "settings.json")], content: "{}" })); // a path that is not a string
    play(...tool("Write", { file_path: `${project}/a.txt`, content: "x" }));                    // no grant: DENY
    play(...tool("Bash", { command: "ls" }, "cc-unknown"));                                    // no session
    play("claude-code", "PreToolUse", "not json");
    play("claude-code", "PreToolUse", "");
    play("claude-code", "PreToolUse", "[1,2]");
    play("claude-code", "PreToolUse", JSON.stringify({ ...base, hook_event_name: "PreToolUse", tool_input: {} }));
    play("codex", "PreToolUse", JSON.stringify({ session_id: "thr-1", cwd: project, hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "ls" }, tool_use_id: "call_1" }));
    play("gemini", "PreToolUse", "{}");                                                        // unknown agent: the hook's own answer
    let owner = ownerOf();
    await owner.grant({ id: "grant:write", to: "claude-code", actions: ["write-file"], resources: [`repo:${project}`], expiresAt: Date.now() + DAY });
    play(...tool("Write", { file_path: `${project}/a.txt`, content: "x" }));                    // granted outside the guard: ALLOW
    await owner.revoke("grant:write");
    play(...tool("Write", { file_path: `${project}/a.txt`, content: "x" }));                    // revoked: DENY REVOKED
    owner = ownerOf();
    for (let i = 0; i < 80; i += 1) await owner.grant({ id: `grant:server-${i}`, to: "claude-code", actions: ["call-mcp"], resources: [`mcp:server-${i}`], expiresAt: Date.now() + DAY });
    play(...tool("mcp__github__create_issue", { title: "x" }));                                 // past the evidence bound: refused, recorded
    play(...tool("Bash", { command: "ls" }));                                                 // still ALLOW on the large grant set
    writeFileSync(join(project, "irontrellis-hook.json"), JSON.stringify({ ...config, failOpen: true }));
    writeFileSync(`${history}.anchors`, "not an anchor log entry\n");
    play(...tool("Bash", { command: "ls" }));                                                 // a finding: refused even with failOpen
    play("claude-code", "SessionEnd", JSON.stringify({ ...base, hook_event_name: "SessionEnd", reason: "other" }));
    return r;
  };
  const run = (command) => (agent, event, stdin) => {
    const x = hookSync(command[0], [...command.slice(1), agent, event], { cwd: project, env: { ...env, IRONTRELLISD_FALLBACK: BIN }, input: stdin, encoding: "utf8" });
    return { agent, event, status: x.status, stdout: x.stdout, stderr: x.stderr };
  };
  const viaHook = await sequence(run([process.execPath, BIN]));
  const through = async (command) => {
    restore();
    const daemon = await startChild(env, socket);
    let replies, stopped;
    try { replies = await sequence(run(command)); } finally { stopped = await stopChild(daemon); }
    return { replies, stopped };
  };
  const { replies: viaDaemon, stopped } = await through([process.execPath, CLIENT]);
  assert.equal(viaDaemon.length, viaHook.length);
  for (let i = 0; i < viaHook.length; i += 1) assert.deepEqual(viaDaemon[i], viaHook[i], `call ${i + 1} (${viaHook[i].agent} ${viaHook[i].event})`);
  if (C_BINARY !== undefined && C_BINARY !== "") {
    const viaC = await through([C_BINARY]);
    for (let i = 0; i < viaHook.length; i += 1) assert.deepEqual(viaC.replies[i], viaHook[i], `C client, call ${i + 1} (${viaHook[i].agent} ${viaHook[i].event})`);
    assert.match(viaC.stopped, new RegExp(`stopped \\(${viaHook.length - 1} answered, 1 sent to the hook;`), viaC.stopped);
  }
  // The replies cover what the sequence means to show (so a hook change cannot make the comparison vacuous).
  const codes = viaHook.map((r) => r.status);
  assert.ok(codes.filter((c) => c === 2).length >= 8, `refusals: ${codes}`);
  assert.match(viaHook[6].stderr, /file_path is not a string/);
  assert.match(viaHook[17].stderr, /OUTPUT_LIMIT_EXCEEDED; INDETERMINATE/);
  assert.match(viaHook[19].stderr, /ANCHOR_LOG_UNREADABLE/);
  // The daemon answered every call itself but the unknown agent's, which it sends back to the hook.
  assert.match(stopped, new RegExp(`stopped \\(${viaHook.length - 1} answered, 1 sent to the hook;`), stopped);
  assert.equal(existsSync(socket), false, "the socket is removed at stop");
});

test("with no daemon the client is the hook: the same reply, through the hook", { skip: !unix }, (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-daemon-none-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const env = { PATH: process.env.PATH ?? "/usr/bin:/bin", ...homeEnv(root), NO_COLOR: "1", IRONTRELLIS_HOME: join(root, "state"), IRONTRELLISD_SOCKET: join(root, "missing", "s.sock") };
  for (const program of [BIN, CLIENT]) {
    const r = hookSync(process.execPath, [program, "claude-code", "PreToolUse"], { cwd: root, env, input: "not json", encoding: "utf8" });
    assert.equal(r.status, 2, `${program}: ${r.stderr}`);
  }
  const hook = hookSync(process.execPath, [BIN, "--version"], { env, encoding: "utf8" }), client = hookSync(process.execPath, [CLIENT, "--version"], { env, encoding: "utf8" });
  assert.deepEqual([client.status, client.stdout], [hook.status, hook.stdout]);
});

// Regression (9 Nov 2026): file identity alone missed same-size edits made inside one coarse clock tick (748 of 2,000 on
// irontrellistest, Linux 6.8 ext4). Inside one tick a same-size edit leaves dev, inode, size, mtime and ctime unchanged, so
// the identity check can't see it; the cache must reuse a warm handle only when the content digest also matches. The test
// simulates that clock with a fingerprint of names and sizes only, which is what identity amounts to within one tick.
test("a same-size history edit that identity can't see still forces the verifying open (content digest)", { skip: !unix }, async (t) => {
  const { OwnerCache } = await import("../dist/daemon.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-daemon-tick-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "app"), state = join(root, "state");
  mkdirSync(project); mkdirSync(state);
  const env = { PATH: process.env.PATH ?? "/usr/bin:/bin", ...homeEnv(process.env.HOME ?? root), NO_COLOR: "1", IRONTRELLIS_HOME: state, CLAUDE_PROJECT_DIR: project };
  assert.equal(hookSync(process.execPath, [BIN, "init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: project, env, encoding: "utf8" }).status, 0);
  const config = loadConfigFile(join(project, "irontrellis-hook.json"));
  const history = resolve(project, config.history);
  const sameTick = (h) => readdirSync(dirname(h)).filter((n) => n === basename(h) || n.startsWith(`${basename(h)}.`)).sort()
    .map((n) => `${n}:${statSync(join(dirname(h), n)).size}`).join("|");
  const cache = new OwnerCache({ fingerprint: sameTick });
  t.after(() => cache.close());
  cache.ownerFor(config, () => Date.now(), () => {});
  cache.ownerFor(config, () => Date.now(), () => {});
  assert.equal(cache.stats.opens, 1, "an unchanged history reuses the warm handle");
  assert.equal(cache.stats.hits, 1);
  // A same-size edit of a record before the last one: identity (as simulated) is unchanged.
  const original = readFileSync(history), at = original.indexOf(Buffer.from('"type"'));
  assert.ok(at > 0 && at < original.lastIndexOf(10, original.length - 2));
  const edited = Buffer.from(original); edited[at + 2] = edited[at + 2] === 0x79 ? 0x7a : 0x79; // "type" -> "tzpe"
  const print = sameTick(history); writeFileSync(history, edited); assert.equal(sameTick(history), print);
  // Identity alone would return the warm handle (a hit, no error). The content rule forces the verifying open, which refuses.
  assert.throws(() => cache.ownerFor(config, () => Date.now(), () => {}), (e) => e?.code === "INVALID_HISTORY", "the verifying open refuses the edited record");
  assert.equal(cache.stats.hits, 1, "the warm handle was not reused");
  // The same for a side file: a same-size edit of the pin.
  writeFileSync(history, original);
  cache.ownerFor(config, () => Date.now(), () => {}); cache.ownerFor(config, () => Date.now(), () => {});
  const hits = cache.stats.hits, pin = readFileSync(`${history}.head`), changed = Buffer.from(pin);
  changed[Math.floor(pin.length / 2)] ^= 0x01;
  writeFileSync(`${history}.head`, changed);
  assert.throws(() => cache.ownerFor(config, () => Date.now(), () => {}), (e) => e?.code === "ROLLBACK_DETECTED", "the verifying open refuses the altered pin");
  assert.equal(cache.stats.hits, hits, "the warm handle was not reused after a same-size pin edit");
});

// GUARD-FIX-02 (9 Nov 2026, Astra-Sec's read of 8061c08). A project with a started session, for the tests below.
const startedProject = (t, prefix) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), prefix))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "app"), state = join(root, "state");
  mkdirSync(project); mkdirSync(state);
  const env = { PATH: process.env.PATH ?? "/usr/bin:/bin", ...homeEnv(process.env.HOME ?? root), NO_COLOR: "1", IRONTRELLIS_HOME: state, CLAUDE_PROJECT_DIR: project };
  assert.equal(hookSync(process.execPath, [BIN, "init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: project, env, encoding: "utf8" }).status, 0);
  const base = { session_id: "cc-1", transcript_path: `${project}/.claude/t.jsonl`, cwd: project, permission_mode: "default" };
  assert.equal(hookSync(process.execPath, [BIN, "claude-code", "SessionStart"], { cwd: project, env, input: JSON.stringify({ ...base, hook_event_name: "SessionStart", source: "startup" }), encoding: "utf8" }).status, 0);
  const configPath = join(project, "irontrellis-hook.json"), config = JSON.parse(readFileSync(configPath, "utf8"));
  let n = 0;
  const request = (tool_name = "Bash", tool_input = { command: "ls" }) => ({ v: 1, protocol: "claude-code", event: "PreToolUse", cwd: project, env,
    stdin: JSON.stringify({ ...base, hook_event_name: "PreToolUse", tool_name, tool_input, tool_use_id: `toolu_${(n += 1)}` }) });
  return { root, project, env, configPath, config, history: resolve(project, config.history), request };
};
const sameSizeEdit = (path) => {
  const original = readFileSync(path), at = original.indexOf(Buffer.from('"type"'));
  assert.ok(at > 0 && at < original.lastIndexOf(10, original.length - 2));
  const edited = Buffer.from(original); edited[at + 2] = edited[at + 2] === 0x79 ? 0x7a : 0x79;
  writeFileSync(path, edited);
};

test("a history reached through a symbolic link is never served from the cache: the daemon sends the event to the hook, and the cache opens afresh every time", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest, cacheEligible } = await import("../dist/daemon.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const p = startedProject(t, "irontrellis-daemon-link-");
  const cache = new OwnerCache();
  t.after(() => cache.close());
  // The warm path still works on the real path (so the fallback below is caused by the link, not by the setup).
  assert.ok("stdout" in await answerRequest(cache, p.request(), {}));
  // The same history through a directory symlink, as a config may name it.
  const alias = join(p.root, "alias");
  symlinkSync(dirname(p.history), alias);
  writeFileSync(p.configPath, JSON.stringify({ ...p.config, history: join(alias, basename(p.history)) }));
  assert.equal(cacheEligible(join(alias, basename(p.history)), {}), false);
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "SYMLINKED_PATH" });
  // Any other caller of the cache: every event is a verifying open, so a target edit or a pin change is seen at once.
  const config = loadConfigFile(p.configPath), opens = cache.stats.opens;
  cache.ownerFor(config, () => Date.now(), () => {}); cache.ownerFor(config, () => Date.now(), () => {});
  assert.deepEqual([cache.stats.opens - opens, cache.stats.hits], [2, 0], "no reuse through a link");
  const pin = readFileSync(`${p.history}.head`), original = readFileSync(p.history);
  sameSizeEdit(p.history);
  assert.throws(() => cache.ownerFor(config, () => Date.now(), () => {}), (e) => e?.code === "INVALID_HISTORY", "a same-size edit of the link's target is refused");
  writeFileSync(p.history, original);
  cache.ownerFor(config, () => Date.now(), () => {}); // the restored history opens again
  const changed = Buffer.from(pin); changed[Math.floor(pin.length / 2)] ^= 0x01; writeFileSync(`${p.history}.head`, changed);
  assert.throws(() => cache.ownerFor(config, () => Date.now(), () => {}), (e) => e?.code === "ROLLBACK_DETECTED", "a changed pin beside the link's target is refused");
  assert.equal(cache.stats.hits, 0);
});

test("a witness policy reached through a symbolic link: the daemon sends the event to the hook", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest, cacheEligible } = await import("../dist/daemon.js");
  const p = startedProject(t, "irontrellis-daemon-policy-");
  const real = join(p.root, "policy.json"), link = join(p.root, "policy-link.json");
  writeFileSync(real, JSON.stringify({ minimum: 0 })); symlinkSync(real, link);
  assert.equal(cacheEligible(p.history, { IRONTRELLIS_WITNESS_POLICY: real }), true);
  assert.equal(cacheEligible(p.history, { IRONTRELLIS_WITNESS_POLICY: link }), false);
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const request = p.request();
  assert.deepEqual(await answerRequest(cache, { ...request, env: { ...request.env, IRONTRELLIS_WITNESS_POLICY: link } }, { IRONTRELLIS_WITNESS_POLICY: link }), { fallback: "SYMLINKED_PATH" });
  assert.equal(cache.stats.opens, 0, "nothing was opened for it");
});

// MR-473: an async spawn here is bounded only by this test's own timeout (pnpm test passes no --test-timeout); ~3x its Mac time, at least 60 s.
test("bounded digest reads: a huge sparse file, a FIFO in place of a regular file and a file growing while read never block or run unbounded; nothing is cached then", { skip: !unix, timeout: 60_000 }, async (t) => {
  const { OwnerCache, historyContentDigest, DIGEST_CAPS } = await import("../dist/daemon.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const p = startedProject(t, "irontrellis-daemon-bounded-");
  assert.equal(typeof historyContentDigest(p.history, {}), "string");
  const timed = (fn) => { const t0 = process.hrtime.bigint(); const v = fn(); return { v, ms: Number(process.hrtime.bigint() - t0) / 1e6 }; };
  // Huge and sparse: over the side-file cap, refused from its size alone (no read).
  const side = `${p.history}.refusals.log`;
  writeFileSync(side, ""); truncateSync(side, DIGEST_CAPS.other + 1);
  const huge = timed(() => historyContentDigest(p.history, {}));
  assert.equal(huge.v, undefined); assert.ok(huge.ms < 1000, `${huge.ms} ms`);
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const config = loadConfigFile(p.configPath);
  cache.ownerFor(config, () => Date.now(), () => {}); cache.ownerFor(config, () => Date.now(), () => {});
  assert.deepEqual([cache.stats.opens, cache.stats.hits], [2, 0], "not hashable: every event opens afresh");
  rmSync(side);
  // A FIFO where a trusted regular file is expected: opened non-blocking, seen as not regular, no read.
  assert.equal(spawnSync("mkfifo", [side]).status, 0);
  const fifo = timed(() => historyContentDigest(p.history, {}));
  assert.equal(fifo.v, undefined); assert.ok(fifo.ms < 1000, `${fifo.ms} ms`);
  rmSync(side);
  // A file a writer keeps growing: each digest reads at most the size it found first, so every call ends.
  writeFileSync(side, "");
  const writer = spawnBounded(process.execPath, ["-e", "const fs=require('node:fs');const b=Buffer.alloc(65536,120);const end=Date.now()+1500;while(Date.now()<end)fs.appendFileSync(process.argv[1],b);", "--", side], { stdio: "ignore" }, { limitMs: HANG_MS });
  const done = writer.ended; // MR-475 item 3: bound (killed past HANG_MS, the wait then rejects naming the command)
  let calls = 0, worst = 0;
  const until = Date.now() + 1200;
  while (Date.now() < until) { const r = timed(() => historyContentDigest(p.history, {})); calls += 1; worst = Math.max(worst, r.ms); assert.ok(r.v === undefined || typeof r.v === "string"); }
  await done;
  assert.ok(calls > 0 && worst < 2000, `${calls} calls, worst ${worst} ms`);
});

test("a history whose identity changes during the decision: the cached entry is dropped and the allow is not sent (the hook decides)", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest } = await import("../dist/daemon.js");
  const p = startedProject(t, "irontrellis-daemon-race-");
  // A deterministic seam: the real fingerprint, plus a marker that can change between the reuse check and the re-check.
  let armed = false, marker = 0;
  const { historyFingerprint } = await import("../dist/daemon.js");
  const fingerprint = (h) => { const value = `${historyFingerprint(h)}#${marker}`; if (armed) { armed = false; marker += 1; } return value; };
  const cache = new OwnerCache({ fingerprint });
  t.after(() => cache.close());
  const first = await answerRequest(cache, p.request(), {}), second = await answerRequest(cache, p.request(), {});
  assert.deepEqual([first.exitCode, second.exitCode], [0, 0], `${first.stderr}${second.stderr}`);
  assert.equal(cache.stats.hits, 1, "the second event was served warm");
  // The next reuse check sees the old identity; the re-check after the decision sees a new one.
  armed = true;
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "CHANGED_DURING_DECISION" });
  const opens = cache.stats.opens;
  assert.equal((await answerRequest(cache, p.request(), {})).exitCode, 0);
  assert.equal(cache.stats.opens, opens + 1, "the entry was dropped: the next event opens afresh");
  // A refusal is sent as decided: the re-check never turns a deny into anything else.
  await answerRequest(cache, p.request(), {});
  armed = true;
  const denied = await answerRequest(cache, p.request("Write", { file_path: `${p.project}/a.txt`, content: "x" }), {});
  assert.equal(denied.exitCode, 2, JSON.stringify(denied));
});

// GUARD-FIX-03 (9 Nov 2026, Astra-Sec's read of 422dcca). A fresh open reconciles a crashed rotation and staged or retired
// owner keys (owner.ts settleOwnerKeyFilesLocked; witness-session.ts reads them too). While any such file is present, the
// history is never served from the cache: the event goes to the hook, and the cache opens afresh even with a frozen
// identity fingerprint. Each family is shown on its own.
const RECONCILED_FAMILIES = [".rotation.pending.json", ".owner-key.pending.json", ".owner-next-key.pending.json"];
for (const suffix of RECONCILED_FAMILIES) test(`a history with ${suffix} beside it (a pending rotation or a staged key) is never served from the cache`, { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest } = await import("../dist/daemon.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const p = startedProject(t, "irontrellis-daemon-family-");
  const config = loadConfigFile(p.configPath);
  {
    const frozen = () => "frozen"; // identity can't see anything: only the eligibility rule can refuse reuse
    const cache = new OwnerCache({ fingerprint: frozen });
    t.after(() => cache.close());
    assert.ok("stdout" in await answerRequest(cache, p.request(), {}), `${suffix}: served while absent`);
    writeFileSync(`${p.history}${suffix}`, "{}", { mode: 0o600 });
    assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "PENDING_KEY_OR_ROTATION_FILE" }, suffix);
    // The cache itself, frozen identity and all: the warm handle is not reused while the file is there. (That fresh open
    // may reconcile the file away, as any fresh open does: an invalid pending rotation record is dropped.)
    const opens = cache.stats.opens, hits = cache.stats.hits;
    cache.ownerFor(config, () => Date.now(), () => {});
    assert.deepEqual([cache.stats.opens - opens, cache.stats.hits - hits], [1, 0], `${suffix}: a fresh open, no reuse`);
    rmSync(`${p.history}${suffix}`, { force: true });
    assert.ok("stdout" in await answerRequest(cache, p.request(), {}), `${suffix}: served again once it is gone`);
  }
});

test("an unknown side file, too many side files or too large a directory: the hook decides; the walk stays bounded", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest, NAMESPACE_CAPS } = await import("../dist/daemon.js");
  const p = startedProject(t, "irontrellis-daemon-walk-");
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const timed = async (request) => { const t0 = process.hrtime.bigint(); const r = await answerRequest(cache, request, {}); return { r, ms: Number(process.hrtime.bigint() - t0) / 1e6 }; };
  writeFileSync(`${p.history}.something-new`, "x");
  assert.deepEqual((await timed(p.request())).r, { fallback: "UNKNOWN_SIDE_FILE" });
  rmSync(`${p.history}.something-new`);
  for (let i = 0; i <= NAMESPACE_CAPS.ordinarySideFiles; i += 1) writeFileSync(`${p.history}.writer-lock${i === 0 ? "" : `-x${i}`}`, "");
  // The count is checked before any name is judged.
  assert.deepEqual((await timed(p.request())).r, { fallback: "TOO_MANY_SIDE_FILES" });
  for (const name of readdirSync(dirname(p.history))) if (name.startsWith(`${basename(p.history)}.writer-lock`)) rmSync(join(dirname(p.history), name));
  assert.ok("stdout" in (await timed(p.request())).r, "served again");
  for (let i = 0; i < NAMESPACE_CAPS.entries + 1; i += 1) writeFileSync(join(dirname(p.history), `zz-${i}`), "");
  const large = await timed(p.request());
  assert.deepEqual(large.r, { fallback: "DIRECTORY_TOO_LARGE" });
  assert.ok(large.ms < 2000, `${large.ms} ms`);
});

test("the side-file budget counts names OTHER than the history: exactly 64 others pass the count, the 65th trips it (Astra-Sec, vm-final-01 review)", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest, NAMESPACE_CAPS } = await import("../dist/daemon.js");
  assert.equal(NAMESPACE_CAPS.ordinarySideFiles, 64);
  const p = startedProject(t, "irontrellis-daemon-sidecap-");
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const dir = dirname(p.history), base = basename(p.history);
  // The ordinary side files the project already has (the history itself, retired key files and bundles are not counted).
  const others = () => readdirSync(dir).filter((n) => n.startsWith(`${base}.`) && !/^\.owner-key\.[A-Za-z0-9._-]+\.retired\.json$/.test(n.slice(base.length)) && !/^\.key-event-\d+\.bundle\.json$/.test(n.slice(base.length))).length;
  const existing = others();
  assert.ok(existing > 0 && existing < 64, `the project has ${existing} ordinary side files`);
  // Only 21 side-file names are known, so the names that make up 64 are unknown ones: under the cap the walk finishes and
  // judges them (UNKNOWN_SIDE_FILE); over it, the walk stops on the count (TOO_MANY_SIDE_FILES). The difference is the boundary.
  for (let i = 0; i < 64 - existing; i += 1) writeFileSync(`${p.history}.extra-${i}`, "");
  assert.equal(others(), 64);
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "UNKNOWN_SIDE_FILE" }, "64 other names: within the budget");
  writeFileSync(`${p.history}.extra-last`, "");
  assert.equal(others(), 65);
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "TOO_MANY_SIDE_FILES" }, "65 other names: over it");
});

test("the pin is never read whole outside the bounded digest: a huge pin, or a pin that is a link, sends the event to the hook", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest, historyFingerprint, DIGEST_CAPS } = await import("../dist/daemon.js");
  const p = startedProject(t, "irontrellis-daemon-pin-");
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const pin = readFileSync(`${p.history}.head`);
  truncateSync(`${p.history}.head`, DIGEST_CAPS.other + 1);
  const t0 = process.hrtime.bigint(); historyFingerprint(p.history, {}); const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  assert.ok(ms < 200, `the fingerprint reads no content: ${ms} ms`);
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "NOT_HASHABLE" });
  writeFileSync(join(p.root, "pin-target"), pin); rmSync(`${p.history}.head`); symlinkSync(join(p.root, "pin-target"), `${p.history}.head`);
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "NOT_HASHABLE" });
  assert.equal(cache.stats.opens, 0, "nothing was opened by the daemon for these events");
});

// GUARD-FIX-04 (9 Nov 2026, Astra-Sec's read of 6942b65). A key-reference owner signer (a command with passEnv names,
// Vault Transit's token, namespace and CA, ssh-agent) signs through the daemon's own environment, which the client neither
// sends nor can be compared on. Such a history always goes to the hook, before any open or signature, whichever side holds
// the signing credential; only a plain local key file is served from the cache.
const keyReferenceFile = (history, signer) => {
  const local = JSON.parse(readFileSync(`${history}.owner-key.json`, "utf8"));
  writeFileSync(`${history}.owner-key.json`, JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: local.keyId, scheme: local.scheme, publicKey: local.credential, signer }), { mode: 0o600 });
};
for (const [label, signerOf, variable] of [
  ["a command reference with a passEnv name", (marker) => ({ kind: "command", argv: [process.execPath, "-e", `require("node:fs").writeFileSync(${JSON.stringify(marker)}, "signed")`], passEnv: ["IT_SIGN_TOKEN"] }), "IT_SIGN_TOKEN"],
  ["a Vault Transit reference (ambient token)", () => ({ kind: "vault-transit", address: "https://vault.invalid:8200", key: "irontrellis-owner" }), "VAULT_TOKEN"],
]) for (const side of ["the daemon", "the client"]) test(`${label}, the signing variable set only for ${side}: the hook decides, before any open or signature`, { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest } = await import("../dist/daemon.js");
  const p = startedProject(t, "irontrellis-daemon-keyref-");
  const marker = join(p.root, "signed.marker");
  keyReferenceFile(p.history, signerOf(marker));
  const before = sideFilesOf(p.history);
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const request = p.request();
  const reply = await answerRequest(cache, side === "the client" ? { ...request, env: { ...request.env, [variable]: "client-credential" } } : request, side === "the daemon" ? { [variable]: "daemon-credential" } : {});
  // The behavior first: nothing was opened, signed or written.
  assert.equal(cache.stats.opens, 0, "nothing opened by the daemon");
  assert.equal(existsSync(marker), false, "the command signer never ran");
  assert.deepEqual(sideFilesOf(p.history), before, "the history and its side files are unchanged");
  assert.deepEqual(reply, { fallback: "KEY_REFERENCE_SIGNER" });
});
const sideFilesOf = (history) => Object.fromEntries(readdirSync(dirname(history)).filter((n) => n === basename(history) || n.startsWith(`${basename(history)}.`)).sort()
  .map((n) => { const path = join(dirname(history), n); return [n, statSync(path).isFile() ? readFileSync(path).toString("base64") : "dir"]; }));

test("a plain local owner key file is served from the cache; an unreadable one goes to the hook", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest } = await import("../dist/daemon.js");
  const p = startedProject(t, "irontrellis-daemon-localkey-");
  const cache = new OwnerCache();
  t.after(() => cache.close());
  assert.ok("stdout" in await answerRequest(cache, p.request(), {}), "a local key: served");
  const key = readFileSync(`${p.history}.owner-key.json`);
  writeFileSync(`${p.history}.owner-key.json`, "{ not json", { mode: 0o600 });
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "OWNER_KEY_UNREADABLE" });
  writeFileSync(`${p.history}.owner-key.json`, key, { mode: 0o600 });
  writeFileSync(`${p.history}.refusals.rendered.log`, "{}\n", { mode: 0o600 });
  assert.ok("stdout" in await answerRequest(cache, p.request(), {}), "the rendered refusal side log is a known non-trust file: still served");
});

// Astra-Sec's integration note on 5a7b6e2: beside the hand-written records, a schema-valid Vault Transit reference built
// and parsed by core itself (keyReference, keyReferenceText, loadOwnerKeyFile). The rule is the key file's version alone.
test("a schema-valid Vault Transit owner key reference (built and loaded by core) goes to the hook before any open", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest } = await import("../dist/daemon.js");
  const { keyReference, keyReferenceText, loadOwnerKeyFile } = await import("@ramex-labs/irontrellis");
  const p = startedProject(t, "irontrellis-daemon-vaultref-");
  const local = JSON.parse(readFileSync(`${p.history}.owner-key.json`, "utf8"));
  const reference = keyReference({ keyId: local.keyId, publicKey: local.credential, signer: { kind: "vault-transit", address: "https://vault.invalid:8200", mount: "transit", key: "irontrellis-owner", keyVersion: 1 } });
  writeFileSync(`${p.history}.owner-key.json`, keyReferenceText(reference), { mode: 0o600 });
  assert.equal(typeof loadOwnerKeyFile(`${p.history}.owner-key.json`).signHash, "function", "core loads it as a reference signer (schema-valid)");
  const before = sideFilesOf(p.history);
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const reply = await answerRequest(cache, p.request(), { VAULT_TOKEN: "daemon-credential" });
  assert.equal(cache.stats.opens, 0, "nothing opened by the daemon");
  assert.deepEqual(sideFilesOf(p.history), before, "the history and its side files are unchanged");
  assert.deepEqual(reply, { fallback: "KEY_REFERENCE_SIGNER" });
});

// GUARD-RETIRED-01 (9 Nov 2026; the founder's question, the Coordinator's ruling (a)). A history whose owner key was rotated
// keeps retired key files (<history>.owner-key.<fragment>[-N].retired.json). They are trusted inputs (the witness path reads
// up to 256), so they are hashed with the other trusted files instead of sending every event to the hook: any change to
// one, or to the set, reopens the history. Pending key files and .rotation.pending.json still go to the hook.
const retiredFiles = (history) => readdirSync(dirname(history)).filter((n) => n.startsWith(`${basename(history)}.owner-key.`) && n.endsWith(".retired.json"));
const flipByte = (path) => { const b = readFileSync(path); b[Math.floor(b.length / 2)] ^= 0x01; writeFileSync(path, b, { mode: 0o600 }); };

// ROTATED-RESUME-01 (core f7f301b): a key change writes a checkpoint signed by the new key, so an open with the owner key
// loaded resumes from it instead of replaying and rewriting the snapshot (new inodes) every time, which kept the identity
// check from ever letting the handle be kept. This test was expected red (todo) until that fix; it is a real test now.
test("a rotated history (retired owner key files beside it) is served from the cache and answers as a fresh hook does", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest } = await import("../dist/daemon.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const { openOwner } = await import("../dist/hook.js");
  const p = startedProject(t, "irontrellis-daemon-rotated-");
  const cache = new OwnerCache();
  t.after(() => cache.close());
  assert.ok("stdout" in await answerRequest(cache, p.request(), {}), "served before the rotation");
  // Another handle rotates the owner key: the history gains the rotation, the old key file is archived as retired.
  const other = openOwner(loadConfigFile(p.configPath), () => Date.now());
  const rotated = await other.rotateOwnerKey({ reason: "test rotation" });
  other.close();
  assert.equal(typeof rotated.checkpointEventId, "string", `the key change wrote its checkpoint under the new key: ${JSON.stringify(rotated.checkpoint)}`);
  assert.ok(retiredFiles(p.history).length >= 1, `a retired key file: ${retiredFiles(p.history)}`);
  const opens = cache.stats.opens, hits = cache.stats.hits;
  const request = p.request();
  const viaDaemon = await answerRequest(cache, request, {});
  assert.ok("stdout" in viaDaemon, `served after the rotation, not sent to the hook: ${JSON.stringify(viaDaemon)}`);
  assert.equal(cache.stats.opens, opens + 1, "the rotation reopened the history");
  // The same event through the ordinary hook gives the same reply.
  const viaHook = hookSync(process.execPath, [BIN, "claude-code", "PreToolUse"], { cwd: p.project, env: p.env, input: request.stdin, encoding: "utf8" });
  assert.deepEqual([viaDaemon.exitCode, viaDaemon.stdout], [viaHook.status, viaHook.stdout]);
  // Then it is served from the cache. (The first open after a rotation rewrites the snapshot, so that handle isn't kept and
  // the next event opens once more, as for any open that rewrites the snapshot; after that, hits.)
  for (let i = 0; i < 3; i += 1) assert.ok("stdout" in await answerRequest(cache, p.request(), {}));
  assert.ok(cache.stats.opens <= opens + 2, `at most one more open: ${cache.stats.opens - opens}`);
  assert.ok(cache.stats.hits >= hits + 2, `served from the cache: ${cache.stats.hits - hits} hits`);
});

test("a retired key file's bytes, or the set of retired key files, changed under a frozen identity: the cache reopens", { skip: !unix }, async (t) => {
  const { OwnerCache } = await import("../dist/daemon.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const { openOwner } = await import("../dist/hook.js");
  const p = startedProject(t, "irontrellis-daemon-retired-edit-");
  const config = loadConfigFile(p.configPath);
  const other = openOwner(config, () => Date.now()); await other.rotateOwnerKey({ reason: "test rotation" }); other.close();
  const [retired] = retiredFiles(p.history);
  const cache = new OwnerCache({ fingerprint: () => "frozen" }); // identity can't see anything: only the content digest can
  t.after(() => cache.close());
  const use = () => cache.ownerFor(config, () => Date.now(), () => {});
  // Warm (the first open after the rotation rewrites the snapshot, so it takes up to two opens before a hit).
  for (let i = 0; i < 3 && cache.stats.hits === 0; i += 1) use();
  assert.ok(cache.stats.hits >= 1 && cache.stats.opens <= 2, `warm: ${cache.stats.opens} opens, ${cache.stats.hits} hits`);
  for (const [label, change] of [
    ["a retired file's bytes edited", () => flipByte(join(dirname(p.history), retired))],
    ["a retired file added", () => writeFileSync(`${p.history}.owner-key.extra-2.retired.json`, readFileSync(join(dirname(p.history), retired)), { mode: 0o600 })],
    ["a retired file removed", () => rmSync(`${p.history}.owner-key.extra-2.retired.json`)],
  ]) {
    const opens = cache.stats.opens, hits = cache.stats.hits;
    change();
    try { use(); } catch { /* an edited key may make the fresh open refuse it: still not a reuse */ }
    assert.deepEqual([cache.stats.opens - opens, cache.stats.hits - hits], [1, 0], `${label}: reopened, not reused`);
  }
});

test("retired key files the cache can't trust safely go to the hook: 257 of them, a link, a name outside the grammar", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest } = await import("../dist/daemon.js");
  const p = startedProject(t, "irontrellis-daemon-retired-bounds-");
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const key = readFileSync(`${p.history}.owner-key.json`);
  writeFileSync(join(p.root, "retired-target.json"), key, { mode: 0o600 });
  symlinkSync(join(p.root, "retired-target.json"), `${p.history}.owner-key.linked.retired.json`);
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "NOT_HASHABLE" }, "a link");
  rmSync(`${p.history}.owner-key.linked.retired.json`);
  writeFileSync(`${p.history}.owner-key.bad name.retired.json`, key, { mode: 0o600 });
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "UNKNOWN_SIDE_FILE" }, "a name outside the grammar");
  rmSync(`${p.history}.owner-key.bad name.retired.json`);
  for (let i = 0; i < 257; i += 1) writeFileSync(`${p.history}.owner-key.k${i}.retired.json`, key, { mode: 0o600 });
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "TOO_MANY_RETIRED_KEYS" }, "257 retired files");
  rmSync(`${p.history}.owner-key.k256.retired.json`);
  assert.ok("stdout" in await answerRequest(cache, p.request(), {}), "256 retired files: served");
  assert.equal(cache.stats.opens, 1, "nothing was opened for the refused events");
});

// Astra-Sec, GUARD-RETIRED-01 integration note 1: every rotation leaves a retired key file AND a key-event bundle, so the
// budget is per family. Production-shaped: one real rotation gives a real retired file and a real bundle; 256 of each (as
// 256 rotations leave) are served; one more of either family goes to the hook, naming that family. With one shared cap of
// 320 names (the code before), the 512 names went to the hook.
test("side-file budget per family: 256 retired key files and 256 key-event bundles (256 rotations) are served; a 257th of either goes to the hook", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest } = await import("../dist/daemon.js");
  const { loadConfigFile } = await import("../dist/config.js");
  const { openOwner } = await import("../dist/hook.js");
  const p = startedProject(t, "irontrellis-daemon-family-caps-");
  const owner = openOwner(loadConfigFile(p.configPath), () => Date.now());
  await owner.rotateOwnerKey({ reason: "test rotation" });
  const exported = await owner.exportKeyEvents();
  owner.close();
  const [retiredName] = retiredFiles(p.history);
  const bundle = exported.find((e) => e.path !== undefined)?.path;
  assert.ok(retiredName !== undefined && bundle !== undefined, `a real retired file and a real bundle: ${JSON.stringify(exported)}`);
  const retired = readFileSync(join(dirname(p.history), retiredName)), bundleBytes = readFileSync(bundle);
  for (let i = 0; i < 255; i += 1) {
    writeFileSync(`${p.history}.owner-key.pad-${i}.retired.json`, retired, { mode: 0o600 });
    writeFileSync(`${p.history}.key-event-${1000 + i}.bundle.json`, bundleBytes);
  }
  assert.equal(retiredFiles(p.history).length, 256);
  const cache = new OwnerCache();
  t.after(() => cache.close());
  // The behavior first: 256 + 256 (and the ordinary side files) are served from the cache.
  for (let i = 0; i < 3; i += 1) assert.ok("stdout" in await answerRequest(cache, p.request(), {}), `served with 256 retired files and 256 bundles (${i})`);
  assert.ok(cache.stats.hits >= 1, `from the cache: ${cache.stats.hits} hits`);
  writeFileSync(`${p.history}.key-event-9999.bundle.json`, bundleBytes);
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "TOO_MANY_KEY_EVENT_BUNDLES" }, "257 bundles");
  rmSync(`${p.history}.key-event-9999.bundle.json`);
  writeFileSync(`${p.history}.owner-key.pad-extra.retired.json`, retired, { mode: 0o600 });
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "TOO_MANY_RETIRED_KEYS" }, "257 retired files");
});

test("a retired key file that appears between the reuse check and the post-decision re-check: no allow is sent", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest, historyFingerprint } = await import("../dist/daemon.js");
  const p = startedProject(t, "irontrellis-daemon-retired-race-");
  let armed = false;
  const key = readFileSync(`${p.history}.owner-key.json`);
  // The real fingerprint; when armed, a retired key file is written right after the reuse check took its sample.
  const fingerprint = (h) => { const value = historyFingerprint(h); if (armed) { armed = false; writeFileSync(`${h}.owner-key.late.retired.json`, key, { mode: 0o600 }); } return value; };
  const cache = new OwnerCache({ fingerprint });
  t.after(() => cache.close());
  await answerRequest(cache, p.request(), {}); await answerRequest(cache, p.request(), {});
  assert.equal(cache.stats.hits, 1, "warm");
  armed = true;
  assert.deepEqual(await answerRequest(cache, p.request(), {}), { fallback: "CHANGED_DURING_DECISION" });
  const opens = cache.stats.opens;
  assert.ok("stdout" in await answerRequest(cache, p.request(), {}));
  assert.equal(cache.stats.opens, opens + 1, "the next event reopens with the new retired file in the digest");
});

// CHECKPOINT-READER-PINS (Astra-Sec 20261110T205237Z item 4): the per-reader pin cache is a trusted resume input. It is hashed
// with the history's other trusted files (bounded, non-blocking, no-follow, at its own 1 MiB cap): any change to it means a
// fresh open; a link, a non-regular file or one over the cap is never hashed, so nothing is reused; unchanged, the warm
// handle is reused. It is never UNKNOWN_SIDE_FILE.
test("the reader-pin cache: absent/present, same-size mutation and rename-over change the digest; a symlink, a FIFO and an over-cap file are never reused; unchanged, the warm handle is", { skip: !unix }, async (t) => {
  const { OwnerCache, answerRequest, historyContentDigest, DIGEST_CAPS, TRUSTED_SUFFIXES } = await import("../dist/daemon.js");
  const { loadConfigFile } = await import("../dist/config.js");
  assert.ok(TRUSTED_SUFFIXES.includes(".reader-pins"));
  assert.equal(DIGEST_CAPS.readerPins, 1024 * 1024);
  const p = startedProject(t, "irontrellis-daemon-pins-");
  const cache = new OwnerCache();
  t.after(() => cache.close());
  const config = loadConfigFile(p.configPath);
  const pins = `${p.history}.reader-pins`;
  const warm = () => { const opens = cache.stats.opens, hits = cache.stats.hits; cache.ownerFor(config, () => Date.now(), () => {}); return [cache.stats.opens - opens, cache.stats.hits - hits]; };
  const absent = historyContentDigest(p.history, {});
  assert.equal(typeof absent, "string");
  warm();
  assert.deepEqual(warm(), [0, 1], "absent, unchanged: the warm handle is reused");
  writeFileSync(pins, "a".repeat(64) + "\n", { mode: 0o600 });
  const present = historyContentDigest(p.history, {});
  assert.notEqual(present, absent, "absent -> present changes the digest");
  assert.ok("stdout" in await answerRequest(cache, p.request(), {}), "a present cache is a known side file (never UNKNOWN_SIDE_FILE)");
  assert.deepEqual(warm(), [0, 1], "present, unchanged: reused");
  writeFileSync(pins, "b".repeat(64) + "\n", { mode: 0o600 });
  assert.notEqual(historyContentDigest(p.history, {}), present, "same size, other bytes: another digest");
  assert.deepEqual(warm(), [1, 0], "a mutated cache: a fresh open");
  writeFileSync(`${pins}.next`, "c".repeat(64) + "\n", { mode: 0o600 }); renameSync(`${pins}.next`, pins);
  assert.deepEqual(warm(), [1, 0], "renamed over: a fresh open");
  assert.deepEqual(warm(), [0, 1], "then unchanged: reused again");
  const hold = `${p.history}.pins-real`; renameSync(pins, hold); symlinkSync(hold, pins);
  assert.equal(historyContentDigest(p.history, {}), undefined, "a symlink is never followed or hashed");
  assert.deepEqual([warm(), warm()], [[1, 0], [1, 0]], "never reused while it is a link");
  rmSync(pins); renameSync(hold, pins);
  rmSync(pins); assert.equal(spawnSync("mkfifo", [pins]).status, 0);
  assert.equal(historyContentDigest(p.history, {}), undefined, "a FIFO is not hashed (and does not block)");
  rmSync(pins); writeFileSync(pins, "", { mode: 0o600 }); truncateSync(pins, DIGEST_CAPS.readerPins + 1);
  assert.equal(historyContentDigest(p.history, {}), undefined, "over the 1 MiB cap: not hashed");
  assert.deepEqual(warm(), [1, 0], "never reused over the cap");
  rmSync(pins);
  assert.equal(historyContentDigest(p.history, {}), absent, "removed: back to the absent digest");
});
