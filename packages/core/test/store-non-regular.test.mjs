// A history or pin path that is not a regular file (a FIFO, a directory) is refused at once with READ_UNAVAILABLE,
// never waited on: before, a FIFO at the history path blocked the reader in open(2) until a writer appeared, which hung
// the hook's tool checks and `irontrellis verify`. Each FIFO case runs in a child process with a time limit, so a
// regression fails the test instead of hanging the suite.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const INDEX = fileURLToPath(new URL("../src/index.ts", import.meta.url));
const POSIX = process.platform !== "win32";
const hasMkfifo = POSIX && spawnSync("mkfifo", ["--help"], { stdio: "ignore" }).error === undefined;
const mkfifo = (path) => { const r = spawnSync("mkfifo", [path]); assert.equal(r.status, 0, String(r.stderr)); };

/** Runs `body` (an async function source taking `core` and `path`) in a child process; returns its JSON line, or the timeout. */
function inChild(body, path) {
  const code = `const core = await import(${JSON.stringify(INDEX)}); const path = process.argv[1];
    const out = (v) => process.stdout.write(JSON.stringify(v));
    try { out({ value: await (${body})(core, path) }); } catch (e) { out({ code: e?.code ?? null, message: String(e?.message ?? e) }); }`;
  const r = spawnSync(process.execPath, ["--experimental-strip-types", "--input-type=module", "-e", code, "--", path], { encoding: "utf8", timeout: 20_000 });
  if (r.error?.code === "ETIMEDOUT" || r.signal !== null) return { timedOut: true, stderr: r.stderr };
  return JSON.parse(r.stdout);
}

async function realHistory() {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-nonregular-")));
  const historyFile = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now() });
  await owner.createAgent({ id: "bea" });
  return { dir, historyFile, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

test("a FIFO at the history path: readGenesisLine and opening the store refuse at once (READ_UNAVAILABLE), they do not hang", { skip: !hasMkfifo && "needs mkfifo (POSIX)" }, () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-fifo-")));
  try {
    const fifo = join(dir, "history.jsonl");
    mkfifo(fifo);
    const genesis = inChild("async (core, path) => core.readGenesisLine(path)", fifo);
    assert.notEqual(genesis.timedOut, true, "readGenesisLine must not block on a FIFO");
    assert.equal(genesis.code, "READ_UNAVAILABLE", JSON.stringify(genesis));
    assert.match(genesis.message, /not a regular file/);
    const opened = inChild("async (core, path) => { core.openHistoryStore(path).state(); return 'opened'; }", fifo);
    assert.notEqual(opened.timedOut, true, "opening the store must not block on a FIFO");
    assert.equal(opened.code, "READ_UNAVAILABLE", JSON.stringify(opened));
    assert.match(opened.message, /not a regular file/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a FIFO at the pin path of a real history: opening it refuses at once (READ_UNAVAILABLE), it does not hang", { skip: !hasMkfifo && "needs mkfifo (POSIX)" }, async () => {
  const h = await realHistory();
  try {
    const pin = `${h.historyFile}.head`;
    rmSync(pin);
    mkfifo(pin);
    const opened = inChild("async (core, path) => { core.openHistoryStore(path).state(); return 'opened'; }", h.historyFile);
    assert.notEqual(opened.timedOut, true, "a FIFO pin must not block the open");
    assert.equal(opened.code, "READ_UNAVAILABLE", JSON.stringify(opened));
    assert.match(opened.message, /pinned head.*not a regular file/);
  } finally {
    h.cleanup();
  }
});

test("a directory at the history path is refused (READ_UNAVAILABLE, not a regular file)", { skip: !POSIX && "POSIX error text" }, () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-dirhist-")));
  try {
    const path = join(dir, "history.jsonl");
    mkdirSync(path);
    assert.throws(() => core.readGenesisLine(path), (e) => e.code === "READ_UNAVAILABLE" && /not a regular file/.test(e.message));
    assert.throws(() => core.openHistoryStore(path).state(), (e) => e.code === "READ_UNAVAILABLE");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a regular history still reads exactly as before (genesis line, state, verify), and an absent one is still empty", async () => {
  const h = await realHistory();
  try {
    const bytes = readFileSync(h.historyFile);
    const genesis = core.readGenesisLine(h.historyFile);
    assert.equal(typeof genesis.format, "string");
    assert.equal(genesis.event.type, "DEPLOYMENT_INITIALIZED");
    const state = core.openHistoryStore(h.historyFile).state();
    assert.ok(state.events.length > 1);
    assert.ok(state.events.some((e) => e.type === "AGENT_CREATED" && e.data.agentId === "bea"));
    assert.deepEqual(readFileSync(h.historyFile), bytes, "reading changed nothing");
    assert.equal(core.readGenesisLine(join(h.dir, "absent.jsonl")), undefined);
    // A history renamed away and back reads the same (the descriptor path, not a cached one).
    renameSync(h.historyFile, `${h.historyFile}.x`); renameSync(`${h.historyFile}.x`, h.historyFile);
    assert.equal(core.openHistoryStore(h.historyFile).state().events.length, state.events.length);
  } finally {
    h.cleanup();
  }
});
