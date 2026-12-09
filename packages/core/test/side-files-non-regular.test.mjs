// Every side file of a history (pin, migration marker, writer lock, snapshots, anchor log, witness state, pending
// rotation, owner key files, refusal spool and side log, migration plan, key-event bundle) that is not a regular file is
// refused at once instead of blocking: a FIFO there used to hang the reader in open(2), or a writer in an append open,
// until another process opened its other end. Each FIFO case runs in a child process with a time limit, so a regression
// fails instead of hanging the suite.
//
// Two guards keep the list complete: every `…PathFor` helper core exports must have a row here, and no source file of
// core, the CLI, the witness or the hooks may read or append a file by path except through the regular-file helpers
// (platform.ts) or on a descriptor it has checked.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const platform = await import("../src/platform.ts");
const INDEX = fileURLToPath(new URL("../src/index.ts", import.meta.url));
const PLATFORM = fileURLToPath(new URL("../src/platform.ts", import.meta.url));
const PACKAGES = fileURLToPath(new URL("../../", import.meta.url));
const POSIX = process.platform !== "win32";
const hasMkfifo = POSIX && spawnSync("mkfifo", ["--help"], { stdio: "ignore" }).error === undefined;
const mkfifo = (path) => { const r = spawnSync("mkfifo", [path]); assert.equal(r.status, 0, String(r.stderr)); };

/** Runs `body` (an async function source taking `core`, `platform`, the history path and the side-file path) in a child. */
// "Blocked" is decided by what the kernel says the child waits on, not by wall time: on a loaded machine a child that
// is merely slow must not look blocked (7 Nov 2026, a 20 s timeout tripped under full-suite load). Where /proc exists, a
// watchdog thread in the child reads the main thread's wchan every 250 ms; waiting in a pipe or FIFO wait kills it at
// once with BLOCKED_ON_FIFO, and anything else gets a generous 120 s. Without /proc the old 20 s limit stands.
const HAS_PROC = existsSync("/proc/self/wchan");
const WATCHDOG = `const fs = require("node:fs"), pid = process.pid;
  setInterval(() => { let w = ""; try { w = fs.readFileSync("/proc/" + pid + "/task/" + pid + "/wchan", "utf8"); } catch {}
    if (/fifo|pipe|partner/i.test(w)) { fs.writeSync(2, "BLOCKED_ON_FIFO " + w + "\\n"); process.kill(pid, "SIGKILL"); } }, 250);`;
function inChild(body, history, side) {
  const watchdog = HAS_PROC ? `{ const { Worker } = await import("node:worker_threads"); new Worker(${JSON.stringify(WATCHDOG)}, { eval: true, execArgv: [] }).unref(); }` : "";
  const code = `${watchdog} const core = await import(${JSON.stringify(INDEX)}); const platform = await import(${JSON.stringify(PLATFORM)});
    const [h, p] = process.argv.slice(1);
    const out = (v) => process.stdout.write(JSON.stringify(v));
    try { out({ value: await (${body})(core, platform, h, p) ?? null }); } catch (e) { out({ code: e?.code ?? null, message: String(e?.message ?? e) }); }`;
  const r = spawnSync(process.execPath, ["--experimental-strip-types", "--input-type=module", "-e", code, "--", history, side], { encoding: "utf8", timeout: HAS_PROC ? 120_000 : 20_000 });
  if (/BLOCKED_ON_FIFO/.test(r.stderr ?? "")) return { timedOut: true, blockedOn: r.stderr.trim(), stderr: r.stderr };
  if (r.error?.code === "ETIMEDOUT" || r.signal !== null) return { timedOut: true, stderr: r.stderr };
  try { return JSON.parse(r.stdout); } catch { return { unparsable: r.stdout, stderr: r.stderr }; }
}

async function realHistory() {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-sidefiles-")));
  const historyFile = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now() });
  await owner.createAgent({ id: "bea" });
  return { dir, historyFile, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

const VALID_BASE = JSON.stringify({ version: "irontrellis-snapshot/2", position: 0, stateRoot: `0x${"0".repeat(64)}`, records: [] });
const helperRefuses = "async (core, platform, h, p) => platform.openRegularFileForAppendSync(p)";

/**
 * One row per side file: how to reach it from the history path, what reads (or appends to) it, and how a FIFO there is
 * reported. `expect.code` is the error the reader already uses for a file it cannot read; `expect.value` a reader that
 * treats such a file as absent (the refusal spool counts 0) and must still return at once.
 */
const SIDE_FILES = {
  migratedMarkerPathFor: { path: (h) => core.migratedMarkerPathFor(h), op: "async (core, platform, h) => { core.openHistoryStore(h).state(); }", expect: { code: "READ_UNAVAILABLE" } },
  snapshotPathFor: { path: (h) => core.snapshotPathFor(h), op: "async (core, platform, h) => core.readSnapshotBase(h)", expect: { code: "READ_UNAVAILABLE" } },
  journalPathFor: { path: (h) => core.journalPathFor(h), before: (h) => writeFileSync(core.snapshotPathFor(h), VALID_BASE), op: "async (core, platform, h) => core.readSnapshotFiles(h)", expect: { code: "READ_UNAVAILABLE" } },
  anchorsPathFor: { path: (h) => core.anchorsPathFor(h), op: "async (core, platform, h, p) => core.localAnchorLog(p).entries()", expect: { code: "ANCHOR_LOG_UNREADABLE" } },
  witnessStatePathFor: { path: (h) => core.witnessStatePathFor(h), op: "async (core, platform, h, p) => core.readWitnessState(p)", expect: { code: "WITNESS_UNREADABLE" } },
  pendingRotationPathFor: { path: (h) => core.pendingRotationPathFor(h), op: "async (core, platform, h, p) => core.readPendingRotation(p)", expect: { code: "READ_UNAVAILABLE" } },
  ownerKeyPathFor: { path: (h) => core.ownerKeyPathFor(h), op: "async (core, platform, h, p) => { core.loadOwnerKeyFile(p); }", expect: { code: "KEY_UNAVAILABLE" } },
  pendingOwnerKeyPathFor: { path: (h) => core.pendingOwnerKeyPathFor(h), op: "async (core, platform, h, p) => { core.loadOwnerKeyFile(p); }", expect: { code: "KEY_UNAVAILABLE" } },
  retiredOwnerKeyPathFor: { path: (h) => core.retiredOwnerKeyPathFor(h, "k1"), op: "async (core, platform, h, p) => { core.loadOwnerKeyFile(p); }", expect: { code: "KEY_UNAVAILABLE" } },
  nextOwnerKeyPathFor: { path: (h) => core.nextOwnerKeyPathFor(h), op: "async (core, platform, h, p) => { core.loadNextOwnerKeyFile(p); }", expect: { code: "KEY_UNAVAILABLE" } },
  pendingNextOwnerKeyPathFor: { path: (h) => core.pendingNextOwnerKeyPathFor(h), op: "async (core, platform, h, p) => { core.loadNextOwnerKeyFile(p); }", expect: { code: "KEY_UNAVAILABLE" } },
  rekorPublisherKeyPathFor: { path: (h) => core.rekorPublisherKeyPathFor(h), op: "async (core, platform, h, p) => { core.loadRekorPublisherKey(p); }", expect: { code: "KEY_UNAVAILABLE" } },
  refusalSpoolPathFor: { path: (h) => core.refusalSpoolPathFor(h), op: "async (core, platform, h) => core.spooledRefusalCount(h)", expect: { value: 0 } },
  // The rate-count pending file reads as empty (nothing pending), at once.
  rateCountPendingPathFor: { path: (h) => core.rateCountPendingPathFor(h), op: "async (core, platform, h) => core.pendingRateCounts(h).size", expect: { value: 0 } },
  // Appended to only (the refusal side log) or read by the CLI / witness (plan, bundle): the helper those writers use.
  refusalSideLogPathFor: { path: (h) => core.refusalSideLogPathFor(h), op: helperRefuses, expect: { code: "ENOTREGULAR" } },
  migrationPlanPathFor: { path: (h) => core.migrationPlanPathFor(h), op: "async (core, platform, h, p) => platform.readRegularFileSync(p, 'utf8')", expect: { code: "ENOTREGULAR" } },
  keyEventBundlePathFor: { path: (h) => core.keyEventBundlePathFor(h, 1), op: "async (core, platform, h, p) => platform.readRegularFileSync(p, 'utf8')", expect: { code: "ENOTREGULAR" } },
  // 4ge G1: the disposition log beside the history (dispositionLogPathFor's default).
  dispositionLogPathFor: { path: (h) => core.dispositionLogPathFor(h), op: "async (core, platform, h, p) => core.readDispositionLog(p)", expect: { code: "DISPOSITION_LOG_UNREADABLE" } },
};

test("every side-file path helper core exports has a row in this test (a new side file must be added here)", () => {
  const exported = Object.keys(core).filter((name) => name.endsWith("PathFor") && typeof core[name] === "function").sort();
  assert.deepEqual(exported, Object.keys(SIDE_FILES).sort());
});

test("a FIFO at each side file of a real history is refused at once (or, for the spool, counted as empty), never waited on", { skip: !hasMkfifo && "needs mkfifo (POSIX)" }, async () => {
  for (const [name, row] of Object.entries(SIDE_FILES)) {
    const h = await realHistory();
    try {
      const side = row.path(h.historyFile);
      rmSync(side, { force: true });
      row.before?.(h.historyFile);
      mkfifo(side);
      const result = inChild(row.op, h.historyFile, side);
      assert.notEqual(result.timedOut, true, `${name}: blocked on a FIFO at ${side}`);
      if ("value" in row.expect) assert.deepEqual(result, { value: row.expect.value }, `${name}: ${JSON.stringify(result)}`);
      else {
        assert.equal(result.code, row.expect.code, `${name}: ${JSON.stringify(result)}`);
        assert.match(result.message, /not a regular file/, `${name}: ${result.message}`);
      }
      assert.ok(lstatSync(side).isFIFO(), `${name}: the FIFO is left where it was`);
    } finally {
      h.cleanup();
    }
  }
});

test("the child watchdog: a real blocking open of a FIFO is caught within seconds, not at the time limit", { skip: (!hasMkfifo || !HAS_PROC) && "needs mkfifo and /proc" }, () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-watchdog-"))), fifo = join(dir, "f");
  try {
    mkfifo(fifo);
    const started = Date.now();
    const result = inChild("async (core, platform, h, p) => { (await import('node:fs')).openSync(p, 'r'); }", fifo, fifo);
    assert.equal(result.timedOut, true, JSON.stringify(result));
    assert.match(result.blockedOn ?? "", /^BLOCKED_ON_FIFO /, JSON.stringify(result));
    assert.ok(Date.now() - started < 15_000, `caught after ${Date.now() - started} ms`);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("a FIFO at the writer lock: a write refuses at once with STORE_BUSY saying it is not a regular file; the lock is never removed", { skip: !hasMkfifo && "needs mkfifo (POSIX)" }, async () => {
  const h = await realHistory();
  try {
    const lock = `${h.historyFile}.writer-lock`;
    mkfifo(lock);
    for (const body of [
      "async (core, platform, h) => { core.openHistoryStore(h).withExclusiveWriter(() => {}); }",
      "async (core, platform, h) => { core.openHistoryStore(h, { lockTimeoutMs: 200 }).withExclusiveWriter(() => {}); }",
    ]) {
      const result = inChild(body, h.historyFile, lock);
      assert.notEqual(result.timedOut, true, "a FIFO lock must not block the write");
      assert.equal(result.code, "STORE_BUSY", JSON.stringify(result));
      assert.match(result.message, /not a regular file.*never removed automatically.*remove it by hand/);
      assert.ok(lstatSync(lock).isFIFO(), "the FIFO is not reclaimed");
    }
    rmSync(lock);
    assert.equal(inChild("async (core, platform, h) => { core.openHistoryStore(h).withExclusiveWriter(() => {}); return 'wrote'; }", h.historyFile, lock).value, "wrote", "removed by hand: writes go on");
  } finally {
    h.cleanup();
  }
});

test("the regular-file helpers refuse a FIFO and a directory at once (read, append, read-write), and read and append regular files as before", { skip: !hasMkfifo && "needs mkfifo (POSIX)" }, () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-helpers-")));
  try {
    const fifo = join(dir, "f");
    mkfifo(fifo);
    for (const op of [
      "async (core, platform, h, p) => platform.openRegularFileSync(p)",
      "async (core, platform, h, p) => platform.readRegularFileSync(p)",
      "async (core, platform, h, p) => platform.openRegularFileForAppendSync(p)",
      "async (core, platform, h, p) => platform.openRegularFileForAppendSync(p, 0o600, { readWrite: true, create: false })",
      "async (core, platform, h, p) => { const handle = await platform.openRegularFileForAppend(p); await handle.close(); }",
    ]) {
      const result = inChild(op, fifo, fifo);
      assert.notEqual(result.timedOut, true, op);
      assert.equal(result.code, "ENOTREGULAR", `${op}: ${JSON.stringify(result)}`);
      assert.match(result.message, /not a regular file/);
    }
    // A directory too; a regular file reads and appends as before; an absent one is ENOENT (append creates it).
    assert.throws(() => platform.readRegularFileSync(dir), (e) => e.code === "ENOTREGULAR" && /not a regular file/.test(e.message));
    const file = join(dir, "r.txt");
    writeFileSync(file, "one\n");
    const ok = inChild("async (core, platform, h, p) => { const fs = await import('node:fs'); const fd = platform.openRegularFileForAppendSync(p); fs.writeSync(fd, 'two\\n'); fs.closeSync(fd); return platform.readRegularFileSync(p, 'utf8'); }", file, file);
    assert.deepEqual(ok, { value: "one\ntwo\n" });
    assert.equal(inChild("async (core, platform, h, p) => platform.readRegularFileSync(p)", join(dir, "absent"), join(dir, "absent")).code, "ENOENT");
    const created = join(dir, "new.log");
    assert.equal(typeof inChild("async (core, platform, h, p) => platform.openRegularFileForAppendSync(p)", created, created).value, "number");
    assert.ok(existsSync(created));
    const asyncAppended = inChild("async (core, platform, h, p) => { const handle = await platform.openRegularFileForAppend(p); await handle.appendFile('three\\n'); await handle.sync(); await handle.close(); return platform.readRegularFileSync(p, 'utf8'); }", file, file);
    assert.deepEqual(asyncAppended, { value: "one\ntwo\nthree\n" });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("readInputFileSync (inputs the operator names): a pipe is read to its end up to the cap, past it INPUT_TOO_LARGE; a regular file is read whole", { skip: !hasMkfifo && "needs mkfifo (POSIX)" }, () => {
  const fifoDir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-input-fifo-")));
  let n = 0;
  // A FIFO with a writer process (as <(…) gives): the reader waits for it, by design, and reads to its end.
  const read = (limit, input) => {
    const fifo = join(fifoDir, `p${(n += 1)}`);
    mkfifo(fifo);
    const code = `const p = await import(${JSON.stringify(PLATFORM)}); const { spawn } = await import("node:child_process");
      const [fifo, input] = process.argv.slice(1);
      spawn("sh", ["-c", 'printf %s "$1" > "$2"', "sh", input, fifo], { stdio: "ignore" });
      try { const b = p.readInputFileSync(fifo${limit === undefined ? "" : `, ${limit}`}); process.stdout.write(JSON.stringify({ length: b.length, head: b.subarray(0, 5).toString() })); } catch (e) { process.stdout.write(JSON.stringify({ code: e.code, message: e.message })); }`;
    const r = spawnSync(process.execPath, ["--experimental-strip-types", "--input-type=module", "-e", code, "--", fifo, input], { encoding: "utf8", timeout: 20_000 });
    assert.equal(r.signal, null, `timed out: ${r.stderr}`);
    return JSON.parse(r.stdout);
  };
  try {
    assert.deepEqual(read(undefined, "hello pipe"), { length: 10, head: "hello" });
    assert.deepEqual(read(10, "0123456789"), { length: 10, head: "01234" }, "exactly the cap is read");
    const over = read(10, "0123456789A");
    assert.equal(over.code, "INPUT_TOO_LARGE");
    assert.match(over.message, /more than 10 bytes.*pass a regular file instead/);
    assert.deepEqual(read(undefined, ""), { length: 0, head: "" });
    // /dev/stdin is read from descriptor 0, also when stdin is a socket (spawnSync's input), which Linux will not reopen.
    const viaStdin = spawnSyncBounded(process.execPath, ["--experimental-strip-types", "--input-type=module", "-e",
      `const p = await import(${JSON.stringify(PLATFORM)}); process.stdout.write(p.readInputFileSync("/dev/stdin").toString())`], { encoding: "utf8", input: "from stdin", timeout: 20_000 });
    assert.equal(viaStdin.stdout, "from stdin", viaStdin.stderr);
  } finally {
    rmSync(fifoDir, { recursive: true, force: true });
  }
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-input-")));
  try {
    const file = join(dir, "big.json");
    writeFileSync(file, "x".repeat(100));
    assert.equal(platform.readInputFileSync(file, 10).length, 100, "a regular file has no cap");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------- the source guard

const SYNC_CALLS = ["openSync", "readFileSync", "appendFileSync", "writeFileSync", "createReadStream", "createWriteStream", "truncateSync"];
const ASYNC_CALLS = ["open", "readFile", "appendFile", "writeFile", "truncate"];
const FS_MODULE = /^(node:)?fs(\/promises)?$/;
const GUARDED = ["core/src", "cli/src", "witness/src", "hooks/src", "managed-agents/src", "remote", "remote-tools", "anchor-outbox/src", "agent-shims"];

/** The argument text of the call whose "(" is at `open` (balanced parentheses, strings skipped), or undefined. */
function argumentsAt(text, open) {
  let depth = 0, quote;
  for (let i = open; i < text.length; i += 1) {
    const c = text[i];
    if (quote !== undefined) { if (c === "\\") i += 1; else if (c === quote) quote = undefined; continue; }
    if (c === '"' || c === "'" || c === "`") quote = c;
    else if (c === "(") depth += 1;
    else if (c === ")" && (depth -= 1) === 0) return text.slice(open + 1, i);
  }
  return undefined;
}
const firstArgument = (args) => { let depth = 0; for (let i = 0; i < args.length; i += 1) { const c = args[i]; if ("([{".includes(c)) depth += 1; else if (")]}".includes(c)) depth -= 1; else if (c === "," && depth === 0) return args.slice(0, i).trim(); } return args.trim(); };

/** Which argument of each followed call carries its open flags: [index, property]. A property names the options-object
 * key that holds the flags (`flag` for the file calls, `flags` for the streams); null means the argument itself is the
 * flags. truncate has none. Only this argument can make a call safe by its flags (Astra-Sec 20261123T114938Z item 1). */
const FLAG_POSITION = { openSync: [1, null], open: [1, null], readFileSync: [1, "flag"], readFile: [1, "flag"],
  writeFileSync: [2, "flag"], writeFile: [2, "flag"], appendFileSync: [2, "flag"], appendFile: [2, "flag"],
  createReadStream: [1, "flags"], createWriteStream: [1, "flags"] };
/** The top-level comma-separated parts of an argument (or object-literal) list, strings and nesting respected. */
function splitTopLevel(text) {
  const parts = []; let depth = 0, quote, start = 0;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (quote !== undefined) { if (c === "\\") i += 1; else if (c === quote) quote = undefined; continue; }
    if (c === '"' || c === "'" || c === "`") quote = c;
    else if ("([{".includes(c)) depth += 1;
    else if (")]}".includes(c)) depth -= 1;
    else if (c === "," && depth === 0) { parts.push(text.slice(start, i).trim()); start = i + 1; }
  }
  const last = text.slice(start).trim();
  if (last !== "") parts.push(last);
  return parts;
}
/** The flags expression of a call (`name` is the fs function), or undefined when it has none the guard can read: no such
 * argument, or an options argument that is not an object literal (an encoding string, a variable). */
function flagExpression(name, args) {
  const position = FLAG_POSITION[name];
  if (position === undefined) return undefined;
  const arg = splitTopLevel(args)[position[0]];
  if (arg === undefined || position[1] === null) return arg;
  if (!arg.startsWith("{") || !arg.endsWith("}")) return undefined;
  for (const property of splitTopLevel(arg.slice(1, -1))) {
    const m = property.match(/^["']?(\w+)["']?\s*:\s*([\s\S]+)$/);
    if (m !== null && m[1] === position[1]) return m[2].trim();
  }
  return undefined;
}
/** An exclusive create: exactly "wx", "wx+", "ax" or "ax+", or a numeric expression with BOTH O_CREAT and O_EXCL. */
const exclusiveCreate = (flags) => flags !== undefined &&
  (/^(["'`])[wa]x\+?\1$/.test(flags) || (/\bO_CREAT\b/.test(flags) && /\bO_EXCL\b/.test(flags)));

/**
 * Every call in `text` that opens, reads, writes or appends a file by its path through node:fs or node:fs/promises:
 * named imports (also aliased), namespace and default imports (`fs.x`, `fs.promises.x`), and the `promises` export. A
 * call is allowed when its first argument is a descriptor or handle, or when its FLAGS (the argument FLAG_POSITION names,
 * and only that argument) open without blocking (O_NONBLOCK), create a new file exclusively (exactly "wx", "wx+", "ax" or
 * "ax+", or a numeric expression with both O_CREAT and O_EXCL: anything already there, a FIFO included, fails with
 * EEXIST), or open a directory (O_DIRECTORY). A
 * `require` or dynamic import of fs, or destructuring from an fs namespace, cannot be followed and is reported as such.
 */
function pathCallsIn(text) {
  const named = new Map(), namespaces = new Set(), found = [];
  for (const m of text.matchAll(/import\s+(?:type\s+)?\{([^}]*)\}\s*from\s*["']([^"']+)["']/g)) {
    if (!FS_MODULE.test(m[2])) continue;
    for (const part of m[1].split(",")) {
      const [imported, local] = part.trim().replace(/^type\s+/, "").split(/\s+as\s+/);
      if (imported === "promises") namespaces.add(local ?? imported);
      else if (imported) named.set(local ?? imported, imported);
    }
  }
  for (const m of text.matchAll(/import\s+(?:\*\s+as\s+)?(\w+)\s*(?:,\s*\{[^}]*\})?\s*from\s*["']([^"']+)["']/g)) if (FS_MODULE.test(m[2])) namespaces.add(m[1]);
  for (const m of text.matchAll(/require\(\s*["'](node:)?fs(\/promises)?["']\s*\)|import\(\s*["'](node:)?fs(\/promises)?["']\s*\)/g)) found.push({ at: m.index, call: m[0], why: "a require or dynamic import of fs (not followed)" });
  for (const ns of namespaces) for (const m of text.matchAll(new RegExp(`\\}\\s*=\\s*${ns}(\\.promises)?\\b`, "g"))) found.push({ at: m.index, call: m[0], why: "destructuring from an fs namespace (not followed)" });
  const calls = [];
  for (const [local, imported] of named) if (SYNC_CALLS.includes(imported) || ASYNC_CALLS.includes(imported)) calls.push([new RegExp(`(?<![\\w.])${local}\\(`, "g"), () => imported]);
  for (const ns of namespaces) calls.push([new RegExp(`(?<![\\w.])${ns}(?:\\.promises)?\\.(${[...SYNC_CALLS, ...ASYNC_CALLS].join("|")})\\(`, "g"), (m) => m[1]]);
  for (const [re, nameOf] of calls) {
    for (const m of text.matchAll(re)) {
      const lineStart = text.lastIndexOf("\n", m.index) + 1, line = text.slice(lineStart, text.indexOf("\n", m.index) >>> 0).trim();
      if (/^(\/\/|\*|\/\*)/.test(line) || /^(export\s+)?(async\s+)?function\s/.test(line.slice(0, line.indexOf(m[0]) + 1) + m[0])) continue;
      const before = text.slice(lineStart, m.index);
      if (/\b(async\s+)?function\s+\w*$|\bstatic\s+(async\s+)?$|^\s*(async\s+)?$/.test(before) && /\)\s*(:[^{]*)?\{/.test(text.slice(m.index, m.index + 400).split("\n")[0])) continue; // a method or function declared with that name
      const args = argumentsAt(text, m.index + m[0].length - 1) ?? "";
      if (line.includes("fifo-guard: operator-named input")) { found.push({ at: m.index, call: `${m[0]}${args.slice(0, 80)})`, why: "operator-input marker", marker: true }); continue; }
      const first = firstArgument(args);
      if (/^(fd|handle|\w+Fd|\w+Handle)$/.test(first)) continue;
      const flags = flagExpression(nameOf(m), args);
      if (flags !== undefined && /O_NONBLOCK|nonBlocking/.test(flags)) continue;
      if (exclusiveCreate(flags)) continue;
      if ((flags !== undefined && /O_DIRECTORY/.test(flags)) || (/^(dir|directory|parent|d)$|^dirname\(/.test(first) && flags !== undefined && /^["']r["']$/.test(flags))) continue;
      found.push({ at: m.index, call: `${m[0]}${args.slice(0, 80)})`, why: "a path open, read, write or append that could block on a FIFO" });
    }
  }
  return found;
}

test("the source guard: it finds blocking path opens through named, aliased, namespace, promises and async imports, and passes the safe forms", () => {
  const bad = [
    'import { open } from "node:fs/promises"; const h = await open(path, "a", 0o600);',
    'import { open as o } from "fs/promises"; await o(p, "r");',
    'import * as fs from "node:fs"; fs.readFileSync(p);',
    'import fs from "node:fs"; await fs.promises.open(p, "a");',
    'import { promises } from "node:fs"; await promises.appendFile(p, "x");',
    'import { promises as fsp } from "node:fs"; await fsp.readFile(p);',
    'import { readFileSync as rf } from "node:fs"; rf(p, "utf8");',
    'import { writeFileSync } from "node:fs"; writeFileSync(configFile, text);',
    'import { openSync } from "node:fs"; const fd = openSync(\n  path,\n  constants.O_RDONLY | constants.O_NOFOLLOW,\n);',
    'import { openSync } from "node:fs"; const fd = openSync(path, constants.O_RDONLY); // fifo-guard: operator-named input',
    'const fs = require("node:fs");',
    'import { openSync } from "node:fs"; openSync(stage, "w+", 0o600);',
    'import { openSync } from "node:fs"; openSync(p, "a+");',
    'import * as fs from "node:fs"; const { openSync: o } = fs;',
    'import { writeFileSync } from "node:fs"; writeFileSync(path, "wx");',
    'import { openSync, constants } from "node:fs"; openSync(path, "r", constants.O_EXCL);',
    'import { openSync } from "node:fs"; openSync(path, O_RDONLY | O_EXCL);',
    'import { openSync, constants } from "node:fs"; openSync(path, "r", constants.O_NONBLOCK);',
    'import { openSync, constants } from "node:fs"; openSync(path, "r", constants.O_DIRECTORY);',
    'import { readFileSync } from "node:fs"; readFileSync(path, "wx");',
  ];
  for (const source of bad) assert.ok(pathCallsIn(source).length > 0, `not caught: ${source}`);
  const good = [
    'import { openSync, readFileSync } from "node:fs"; const fd = openSync(p, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0)); readFileSync(fd);',
    'import { openSync } from "node:fs"; openSync(temporary, "wx", 0o600);',
    'import { openSync } from "node:fs"; openSync(stage, "wx+", 0o600);',
    'import { openSync } from "node:fs"; openSync(p, "ax");',
    'import { lstatSync, type BigIntStats } from "node:fs"; const f = (stat: BigIntStats) => stat.isFile();',
    'import { openSync } from "node:fs"; openSync(dir, "r");',
    'import { open, type FileHandle } from "node:fs/promises"; handle = await open(path, constants.O_WRONLY | nonBlocking, mode);',
    'import { writeFileSync } from "node:fs"; writeFileSync(fd, bytes);',
    'import { openSync, constants } from "node:fs"; openSync(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600);',
    'import { writeFileSync } from "node:fs"; writeFileSync(copy, text, { mode: 0o600, flag: "wx" });',
    'import { createWriteStream } from "node:fs"; createWriteStream(p, { flags: "ax" });',
    'import * as fs from "node:fs"; fs.openSync(p, "wx+", 0o600);',
    'import type { FileHandle } from "node:fs/promises"; class L { static async open(path: string): Promise<L> { return x; } }',
  ];
  for (const source of good) assert.deepEqual(pathCallsIn(source), [], `flagged: ${source}`);
});

test("no source file of core, the CLI, the witness, the hooks, managed agents or the remote packages opens a file by path in a way that can block", () => {
  const files = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, entry.name);
      if (entry.isDirectory()) { if (!["node_modules", "dist", "test", "tests"].includes(entry.name)) walk(p); }
      else if (/\.(ts|mjs|js)$/.test(entry.name) && !/\.d\.(ts|mts)$/.test(entry.name) && !/\.test\./.test(entry.name)) files.push(p);
    }
  };
  for (const root of GUARDED) if (existsSync(join(PACKAGES, root))) walk(join(PACKAGES, root));
  assert.ok(files.length > 100, `scanned ${files.length} files`);
  const found = [];
  for (const file of files) {
    const text = readFileSync(file, "utf8");
    // The one open allowed to wait on a pipe: readInputFileSync in platform.ts, for inputs the operator names explicitly.
    for (const f of pathCallsIn(text)) if (!(f.marker === true && relative(PACKAGES, file).split("\\").join("/") === "core/src/platform.ts")) found.push(`${relative(PACKAGES, file)}:${text.slice(0, f.at).split("\n").length}: ${f.why}: ${f.call}`);
  }
  assert.deepEqual(found, [], `blocking path opens:\n${found.join("\n")}`);
});
