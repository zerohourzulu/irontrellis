// SPEC-HEAP-SELF-RAISE-05 5.1: the harness of the heap-step tests. Children run the real entry script (or a recording wrapper
// that imports it) with NODE_OPTIONS holding only --conditions=irontrellis-test and the seam variables of 4.8. Every threshold
// is computed from the exported functions. Real histories come from the 1 MiB fixture; refusal cases that need a history larger
// than the heap use a sparse file of the needed size (the step and A only stat it, and A refuses before any read).
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { runBounded } from "./bounded-child.mjs";
import { createHash } from "node:crypto";
import { closeSync, existsSync, ftruncateSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tracked } from "./tmp.mjs";
import { baseHistory, copyFixture, MiB } from "../../../core/test/support/f5-fixture.mjs";

export { MiB };
export const BIN = fileURLToPath(new URL("../../bin/irontrellis.mjs", import.meta.url));
export const heap = await import(pathToFileURL(fileURLToPath(new URL("../../../core/dist/mem-internal/heap-start.js", import.meta.url))).href);
export const workDir = (name) => tracked(mkdtempSync(join(realpathSync(tmpdir()), "heap-b-" + name + "-")));
let baseDir;
/** A fresh copy of the 1 MiB fixture in its own folder: { dir, historyFile }. */
export async function freshHistory(name) {
  if (baseDir === undefined) { baseDir = workDir("base"); let clock = Date.now(); await baseHistory(join(baseDir, "h"), 1 * MiB, { now: () => (clock += 1) }); }
  const dir = workDir(name);
  return { dir, historyFile: copyFixture(join(baseDir, "h"), join(dir, "h")) };
}
/** A sparse file of exactly bytes, standing in for a history larger than this heap. */
export function sparseHistory(dir, bytes) { const p = join(dir, "big.jsonl"); const fd = openSync(p, "w"); ftruncateSync(fd, bytes); closeSync(fd); return p; }
/** Every file under dir: name, size and sha256, sorted (so "nothing written" compares listings). */
export function listing(dir) {
  const out = [];
  // f25 (P4): the operator-record store, the cache and the briefing reports under the IronTrellis home are not files of the
  // history; a refusal's record there is not a write "nothing written" speaks of.
  const walk = (d, rel) => { for (const name of readdirSync(d).sort()) { if (/^(operator-records|operator-state\.json|briefings)$/.test(name)) continue; const p = join(d, name), r = rel === "" ? name : rel + "/" + name, s = statSync(p);
    if (s.isDirectory()) walk(p, r); else out.push([r, s.size, createHash("sha256").update(readFileSync(p)).digest("hex")]); } };
  walk(dir, ""); return out;
}
/** The environment of a child: the test condition only in NODE_OPTIONS, a private home, no colour, no hook config, and an empty
 * control-group root (so the host's own groups never decide), plus the given variables. */
export function childEnv(dir, extra = {}) {
  const cgroups = join(dir, "no-cgroups"); mkdirSync(cgroups, { recursive: true });
  const env = { ...process.env, NODE_OPTIONS: "--conditions=irontrellis-test", NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", IRONTRELLIS_HOME: join(dir, "home"),
    IRONTRELLIS_TEST_CGROUP_ROOT: cgroups, ...extra };
  for (const [k, v] of Object.entries(env)) if (v === undefined) delete env[k];
  return env;
}
/** The seams that ask for a raise: the default limit one MiB under the need, plenty of memory, a trace file. */
export function raiseSeams(dir, need, extra = {}) {
  return { IRONTRELLIS_TEST_HEAP_DEFAULT_LIMIT_MIB: String(need - 1), IRONTRELLIS_TEST_MEMORY_TOTAL_MIB: "262144", IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB: "0",
    IRONTRELLIS_TEST_HEAP_TRACE: join(dir, "trace.jsonl"), IRONTRELLIS_TEST_START_OPTIONS_VERIFIED: "1", ...extra };
}
/** The recording wrapper (as mcp-gateway/test/ops-young-generation.test.mjs:33-46 does): one line per process image, then the
 * real entry. HEAPB_HOLD=1 holds the restarted image; HEAPB_NO_EXECVE, HEAPB_THROW_EXECVE and HEAPB_EXECPATH break the restart;
 * HEAPB_FAKE_MARKER plants a marker with this pid and no flag; HEAPB_FS_WATCH records the file calls made up to the step's
 * decision on the paths named in it (comma-separated), by count; HEAPB_EXIT_RECORD=1 appends, at exit, the arguments, the
 * environment (names and value hashes) and a hash of what is left on stdin; HEAPB_SEAMS_URL names the live seam module, whose
 * heap-start values the restarted image records before the entry runs. */
export function wrapper(dir, bin = BIN) {
  const p = join(dir, "wrapper.mjs");
  writeFileSync(p, [
    'import fs from "node:fs";',
    'import { createHash } from "node:crypto";',
    'import { syncBuiltinESMExports } from "node:module";',
    'const log = process.env.HEAPB_WRAP_LOG;',
    'const env = Object.keys(process.env).sort().map((k) => [k, createHash("sha256").update(process.env[k]).digest("hex")]);',
    'fs.appendFileSync(log, JSON.stringify({ pid: process.pid, execArgv: process.execArgv, marker: process.env.IRONTRELLIS_HEAP_RAISE ?? null, nodeOptions: process.env.NODE_OPTIONS ?? null, env, cwd: process.cwd() }) + "\\n");',
    'if (process.env.HEAPB_SEAMS_URL !== undefined && process.env.IRONTRELLIS_HEAP_RAISE !== undefined) { const s = (await import(process.env.HEAPB_SEAMS_URL)).HEAP_START; fs.appendFileSync(log, JSON.stringify({ pid: process.pid, seams: { defaultHeapLimitMiB: s.defaultHeapLimitMiB ?? null, totalMemoryBytes: s.totalMemoryBytes ?? null, constrainedMemoryBytes: s.constrainedMemoryBytes ?? null, cgroupRoot: s.cgroupRoot ?? null, trace: typeof s.trace, startOptionsVerified: s.startOptionsVerified ?? null } }) + "\\n"); }',
    'if (process.env.HEAPB_EXIT_RECORD === "1") process.on("exit", (code) => { const chunks = []; const buf = Buffer.alloc(65536); for (;;) { let n = 0; try { n = fs.readSync(0, buf, 0, buf.length, null); } catch { break; } if (n === 0) break; chunks.push(Buffer.from(buf.subarray(0, n))); } const left = Buffer.concat(chunks); fs.appendFileSync(log, JSON.stringify({ pid: process.pid, exit: code, argv: process.argv.slice(2), env: Object.keys(process.env).sort().map((k) => [k, createHash("sha256").update(process.env[k]).digest("hex")]), stdinLeft: createHash("sha256").update(left).digest("hex"), stdinBytes: left.length }) + "\\n"); });',
    'if (process.env.HEAPB_HOLD === "1" && process.env.IRONTRELLIS_HEAP_RAISE !== undefined) { fs.appendFileSync(log, JSON.stringify({ pid: process.pid, holding: true }) + "\\n"); setInterval(() => {}, 1000); await new Promise(() => {}); }',
    'if (process.env.HEAPB_NO_EXECVE === "1") delete process.execve;',
    'if (process.env.HEAPB_THROW_EXECVE === "1") process.execve = () => { throw new Error("execve unavailable (test)"); };',
    'if (process.env.HEAPB_EXECPATH !== undefined && process.env.IRONTRELLIS_HEAP_RAISE === undefined) Object.defineProperty(process, "execPath", { value: process.env.HEAPB_EXECPATH, configurable: true, writable: true });',
    'if (process.env.HEAPB_FAKE_MARKER === "1" && process.env.IRONTRELLIS_HEAP_RAISE === undefined) process.env.IRONTRELLIS_HEAP_RAISE = "1:" + process.pid + ":512";',
    'if (process.env.HEAPB_FS_WATCH !== undefined) {',
    '  const watched = process.env.HEAPB_FS_WATCH.split(","), trace = process.env.IRONTRELLIS_TEST_HEAP_TRACE, counts = {};',
    '  const hit = (name, target) => { const t = typeof target === "number" ? (target === 0 ? "<stdin>" : "<fd>") : String(target ?? ""); if (t === "<stdin>" || watched.some((w) => t.startsWith(w))) counts[name + " " + t] = (counts[name + " " + t] ?? 0) + 1; };',
    '  const openFds = new Map();',
    '  for (const name of ["openSync", "statSync", "lstatSync", "existsSync", "readFileSync", "readdirSync", "opendirSync", "accessSync"]) { const orig = fs[name]; fs[name] = function (target, ...rest) { const r = orig.call(this, target, ...rest); if (name === "openSync" && typeof r === "number") openFds.set(r, String(target)); hit(name, target); return r; }; }',
    '  const readOrig = fs.readSync; fs.readSync = function (fd, ...rest) { hit("readSync", openFds.get(fd) ?? fd); return readOrig.call(this, fd, ...rest); };',
    '  const appendOrig = fs.appendFileSync; fs.appendFileSync = function (path, data, ...rest) { if (path === trace && String(data).includes("\\"kind\\":\\"decision\\"")) appendOrig.call(this, path, JSON.stringify({ kind: "io-at-decision", counts }) + "\\n"); return appendOrig.call(this, path, data, ...rest); };',
    '  syncBuiltinESMExports();',
    '}',
    'await import(' + JSON.stringify(pathToFileURL(bin).href) + ');',
  ].join("\n"));
  return p;
}
/** Runs the entry (or the wrapper) with node options, arguments and env; spawnSync, so no test-hosted server is involved. */
export function run(entry, nodeArgs, args, env, opts = {}) {
  return spawnSyncBounded(process.execPath, [...nodeArgs, entry, ...args], { encoding: "utf8", input: opts.input ?? "", timeout: opts.timeout ?? 120000, env, cwd: opts.cwd });
}
/** The same, asynchronously (when the command must reach a server this test process hosts, such as a fake witness). MR-475
 * item 3: bound to its test as `run` is (opts.limitMs, default 120 s): past it the child is killed with its process group and the
 * wait rejects naming the command. */
export function runAsync(entry, nodeArgs, args, env, opts = {}) {
  return runBounded(process.execPath, [...nodeArgs, entry, ...args], { env, cwd: opts.cwd, stdio: ["pipe", "pipe", "pipe"] }, { input: opts.input ?? "", limitMs: opts.limitMs ?? 120_000 })
    .then(({ code, signal, stdout, stderr, pid }) => ({ status: code, signal, stdout, stderr, pid }));
}
export const lines = (file) => existsSync(file) ? readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
/** P15: for a poll while the writer may still be appending (T11): every COMPLETE line, parsed. A line is complete at its newline;
 * an unterminated last line is not yet a line (one append of more than 4 KiB can be seen half-written: "Unterminated string in
 * JSON at position 4096"). A complete line that is not JSON still throws, and a final read after the writer has ended uses
 * lines(), which parses every line, so a truly broken line still fails. */
export const completeLines = (file) => {
  if (!existsSync(file)) return [];
  const text = readFileSync(file, "utf8"), end = text.lastIndexOf("\n");
  return end < 0 ? [] : text.slice(0, end).split("\n").filter(Boolean).map((l) => JSON.parse(l));
};
/** "Restarted once" (5.1): exactly one restart line; the restarted image's decision is "raised" by its own marker; same pid. */
export function restartedOnce(trace) {
  const restarts = trace.filter((r) => r.kind === "restart"), raised = trace.filter((r) => r.kind === "decision" && r.outcome === "raised");
  return restarts.length === 1 && raised.length === 1 && raised[0].reasonDetail === "own marker" && raised[0].pid === restarts[0].pid;
}
export const noRestart = (trace) => trace.every((r) => r.kind !== "restart");
export const json = (r) => { try { return JSON.parse(r.stdout); } catch { return undefined; } };
