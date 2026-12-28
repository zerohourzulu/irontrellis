// T-SPAWN-00 (MEM52-RULINGS-09 MR-21; r9e N1; Coordinator 20261127T030655Z): every program or thread launch in packages/core/src
// and packages/mcp-gateway/src sits in an allowlisted module, named with its reason, and each module's launch lines are pinned.
// MR-15: Core never launches a program on its own initiative (round 5's /usr/bin/python3 stale-spill collector was one). A new
// launch site, a changed pinned line or an allowlisted module that no longer launches anything fails here until it is reviewed
// and the list re-pinned, as T-LED-00 pins its registration sites.
// The scan reads every code line (a line whose text starts with //, /* or * is a comment) for: the child_process, worker_threads
// and cluster modules (import, require or dynamic import), process.binding / internalBinding and 'spawn_sync', and process.execve
// (with its helper execveHidingWarning and execve.call). It is a static scan; the zero-spawn runtime test in
// work-file-stale.test.mjs covers the collector itself. Contrasts: round 5's collector import planted into work-file-recovery.ts,
// and a changed line in an allowlisted module, each fail it.
// The re-exec modules (execPathOnly; Coordinator 20261127T031648Z) are checked by the program they launch, too: every
// execveHidingWarning(execve, PROGRAM, ...) call anywhere in Core and gateway src, and every spawn, spawnSync, execFile,
// execFileSync or fork call in an execPathOnly module, must launch process.execPath; execve.call is allowed only as the helper's
// own call of its `file` parameter in start-reexec.ts. So a later edit that launches anything else fails even inside an
// allowlisted file, and even after a re-pin.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = fileURLToPath(new URL('../../../', import.meta.url));
const ROOTS = ['packages/core/src', 'packages/mcp-gateway/src'];
const SOURCE = /\.(?:ts|mts|cts|js|mjs|cjs)$/;
const PATTERNS = [
  /["'](?:node:)?child_process["']/, /["'](?:node:)?worker_threads["']/, /["'](?:node:)?cluster["']/,
  /\bprocess\s*\.\s*binding\s*\(/, /\binternalBinding\s*\(/, /["']spawn_sync["']/,
  /\.execve\b/, /\bexecve\s*\.\s*(?:call|apply)\s*\(/, /\bexecveHidingWarning\s*\(/,
];
const ALLOWLIST = {
  'packages/core/src/custody/command.ts': {
    reason: "the operator-configured command signer (MR-21): running the command the operator names is that feature's documented purpose; on Windows it stops that signer's process tree with taskkill",
    lines: ["import { spawn } from \"node:child_process\";"],
  },
  'packages/core/src/crypto/parallel-verify.ts': {
    reason: "the signature verification pool: worker_threads are threads in this Node process, not a program launch (r9e N1)",
    lines: ["import { Worker } from \"node:worker_threads\";","const { parentPort } = require(\"node:worker_threads\");","const worker = new Worker(`require(\"node:worker_threads\").parentPort.on(\"message\", (b) => { const s = new Int32Array(b.status); for (let i = 0; i < b.count; i += 1) Atomics.compareExchange(s, i, 0, 1); });`, { eval: true });"],
  },
  'packages/core/src/kept-history.ts': {
    reason: "item 13's kept bytes: isMainThread only, to keep nothing in a worker thread; it starts no thread and no program",
    lines: ["import { isMainThread } from \"node:worker_threads\";"],
  },
  'packages/core/src/platform.ts': {
    reason: "f21 (SPEC-F21-02 section 3A, MR-174(2)): on Windows only, icacls.exe and whoami.exe from %SystemRoot%\\System32 by absolute path (spawnSync, no shell, no window, 15 s, an environment of SystemRoot only) make each new work folder private and read its access list back; never on Linux or macOS, never in the recovery pass. f24 (SPEC-F24-06 R4, R19, A2, A3): on Windows only, %SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe by absolute path runs the one constant rotation publication helper (check, publish, approval and request modes; no shell, no window, working folder System32, 15 s or 130 s for the request, an environment of SystemRoot, PSModulePath, a private TEMP and TMP and the IRX_ values only), and, from a terminal opened as administrator, the constant elevated approval step; never on Linux or macOS",
    lines: ["import * as childProcess from \"node:child_process\";"],
  },
  'packages/core/src/operator-records.ts': {
    reason: "f25 (SPEC-F25-02 S3, ERRATUM-01 E5): the session key with no prompt: on macOS one /bin/ps by absolute path (no shell, an emptied environment, a 2 s limit, fixed arguments), on Windows System32 whoami.exe /logonid (no shell, no window, an environment of SystemRoot only, 2 s), at most once per 15 minutes per parent; on macOS, operator-store init (root only) reads a group id with /usr/bin/dscl; never PowerShell, never sudo",
    lines: ["import * as childProcess from \"node:child_process\";"],
  },
  'packages/core/src/mem-internal/start-reexec.ts': {
    reason: "re-exec of process.execPath (Core's heap self-raise, MEM-01 D15(c)): its execveHidingWarning runs execve.call(process, file, ...) with the program its callers pass, and every caller is checked to pass process.execPath; it returns only if execve threw",
    execPathOnly: true,
    lines: ["export const processExecve=():Execve|undefined=>{const execve=(process as unknown as {execve?:Execve}).execve;return typeof execve==='function'?execve:undefined;};","export function execveHidingWarning(execve:Execve,file:string,args:readonly string[],env:Record<string,string|undefined>):'unavailable'{","if(type==='ExperimentalWarning'&&String(typeof warning==='string'?warning:warning.message).startsWith('process.execve'))return;","try{execve.call(process,file,args,env);}catch{/* unavailable here: the caller runs on in-process */}"],
  },
  'packages/core/src/mem-internal/heap-start.ts': {
    reason: "re-exec of process.execPath (Core's heap self-raise): execveHidingWarning(execve, process.execPath, ...) with the raised heap flags",
    execPathOnly: true,
    lines: ["execveHidingWarning(execve, process.execPath, args, env);"],
  },
  'packages/mcp-gateway/src/stdio.ts': {
    reason: "the operator-configured MCP upstream command (MR-21)",
    lines: ["import { spawn, type ChildProcess } from \"node:child_process\";"],
  },
  'packages/mcp-gateway/src/operations-lease.ts': {
    reason: "batch 15, Windows only, recover-dead-host --confirm-all-stopped's volume qualification (EMPTY-LEASE-DESIGN-03.md section 3b; Astra's implementation reviews of 11 and 12 Dec 2026), two call sites and no other: (1) windowsDrive runs %SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe by absolute path (spawnSync; no shell, no window, working folder System32, 15 s, an environment of SystemRoot and IRX_ROOT only) to read the storage drive's type and file system; (2) startClaimHolder spawns process.execPath -e HOLDER_SCRIPT once per process and storage directory (no shell, no window, no execArgv, an environment of SystemRoot only, no Node option variable in any spelling) to hold an ordinary handle on the control's scratch file: it ends when its stdin pipe closes (the control's end, or its parent's end in any way) and after 20 s in any case, its error event is always handled, and a failed launch fails the control (the lease kept). Never on Linux or macOS",
    lines: ["import { spawn, spawnSync, type ChildProcess } from \"node:child_process\";"],
  },
  'packages/mcp-gateway/src/young-generation.ts': {
    reason: "launches process.execPath only (ruling RSS-GAP-02): the ops CLI's start-up probe spawnSync(process.execPath, [...flags, '-e', '0']) runs this Node binary once with the flags it is about to add, then process.execve of process.execPath restarts it in place",
    execPathOnly: true,
    lines: ["import {spawnSync} from 'node:child_process';","execveHidingWarning(execve,process.execPath,args,env);notApplied=YOUNG_GENERATION_NOT_APPLIED.reexec;growthNotApplied=OLD_GENERATION_GROWTH_NOT_APPLIED.reexec;"],
  },
  'packages/mcp-gateway/src/http-nonce-ki205-test.test.mjs': {
    reason: "a test file that sits in gateway src (fork of a test child), run by the gateway test command's src/*-test.test.mjs glob; not shipped (the package's files are dist, docs, server.json and the notices)",
    lines: ["import {fork} from 'node:child_process';"],
  },
  'packages/mcp-gateway/src/http-test-tls.mjs': {
    reason: "a test helper that sits in gateway src (execFileSync of openssl makes the TLS fixture for src/http-twohop-test.test.mjs); not shipped",
    lines: ["import {execFileSync} from 'node:child_process';"],
  },
};

/** The launch lines of one source text: trimmed code lines that match any pattern. */
export function launchLines(text) {
  const hits = [];
  for (const line of text.split('\n')) {
    const t = line.trim();
    if (/^(?:\/\/|\/\*|\*)/.test(t)) continue;
    if (PATTERNS.some((p) => p.test(t))) hits.push(t);
  }
  return hits;
}
function sourceFiles(root) {
  const out = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name === 'dist') continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile() && SOURCE.test(entry.name)) out.push(path.relative(repo, full).split(path.sep).join('/'));
    }
  };
  walk(path.join(repo, root));
  return out.sort();
}
function scanTree(override = {}) {
  const found = {};
  for (const root of ROOTS) for (const file of sourceFiles(root)) {
    const hits = launchLines(Object.hasOwn(override, file) ? override[file] : fs.readFileSync(path.join(repo, file), 'utf8'));
    if (hits.length > 0) found[file] = hits;
  }
  return found;
}
/** Every difference between the launch sites found and the allowlist, one line each; [] when they agree exactly. */
function judge(found) {
  const problems = [];
  for (const [file, hits] of Object.entries(found)) {
    const entry = ALLOWLIST[file];
    if (entry === undefined) { problems.push(`not allowlisted: ${file}: ${hits.join(' | ')}`); continue; }
    const pinned = [...entry.lines].sort(), now = [...hits].sort();
    if (JSON.stringify(pinned) !== JSON.stringify(now)) problems.push(`changed: ${file}: now ${JSON.stringify(now)}, pinned ${JSON.stringify(pinned)}`);
  }
  for (const file of Object.keys(ALLOWLIST)) if (found[file] === undefined) problems.push(`stale: ${file} is allowlisted but launches nothing`);
  return problems;
}

/** The source texts of Core and gateway src, with overrides, as code lines only (comments dropped as in launchLines). */
function codeLines(override = {}) {
  const out = {};
  for (const root of ROOTS) for (const file of sourceFiles(root)) {
    const text = Object.hasOwn(override, file) ? override[file] : fs.readFileSync(path.join(repo, file), 'utf8');
    out[file] = text.split('\n').map((l) => l.trim()).filter((t) => !/^(?:\/\/|\/\*|\*)/.test(t));
  }
  return out;
}
const argsOf = (line, at) => {
  // The arguments of the call whose "(" is at `at`, split at top-level commas.
  const args = []; let depth = 0, cur = '';
  for (let i = at + 1; i < line.length; i += 1) {
    const c = line[i];
    if ('([{'.includes(c)) depth += 1;
    if (')]}'.includes(c)) { if (depth === 0) { args.push(cur.trim()); return args; } depth -= 1; }
    if (c === ',' && depth === 0) { args.push(cur.trim()); cur = ''; } else cur += c;
  }
  args.push(cur.trim()); return args;
};
/** Every launch in a re-exec module, and every execve helper call, whose program is not process.execPath. */
function programProblems(override = {}) {
  const problems = [];
  for (const [file, lines] of Object.entries(codeLines(override))) {
    const execPathOnly = ALLOWLIST[file]?.execPathOnly === true;
    for (const line of lines) {
      for (const m of line.matchAll(/\bexecveHidingWarning\s*\(/g)) {
        if (/\bfunction\s+execveHidingWarning\s*\($/.test(line.slice(0, m.index + m[0].length))) continue;
        const program = argsOf(line, m.index + m[0].length - 1)[1];
        if (program !== 'process.execPath') problems.push(`${file}: execveHidingWarning launches ${program}`);
      }
      for (const m of line.matchAll(/\bexecve\s*\.\s*(?:call|apply)\s*\(/g)) {
        const program = argsOf(line, m.index + m[0].length - 1)[1];
        if (file !== 'packages/core/src/mem-internal/start-reexec.ts' || program !== 'file') problems.push(`${file}: a direct execve of ${program}`);
      }
      if (execPathOnly) for (const m of line.matchAll(/\b(?:spawn|spawnSync|execFile|execFileSync|fork)\s*\(/g)) {
        const program = argsOf(line, m.index + m[0].length - 1)[0];
        if (program !== 'process.execPath') problems.push(`${file}: ${m[0].replace(/\s*\($/, '')} launches ${program}`);
      }
    }
  }
  return problems;
}

test('T-SPAWN-00: every launch site in Core and gateway src is allowlisted, with its reason, and pinned', () => {
  for (const [file, entry] of Object.entries(ALLOWLIST)) assert.ok(entry.reason.length > 20 && entry.lines.length > 0, file);
  assert.deepEqual(judge(scanTree()), []);
});
test('T-SPAWN-00: the re-exec modules launch process.execPath only (each execve helper call, and each spawn in them)', () => {
  assert.deepEqual(programProblems(), []);
  // The checks see the calls they are for.
  const lines = codeLines();
  assert.ok(lines['packages/core/src/mem-internal/heap-start.ts'].some((l) => l.includes('execveHidingWarning(execve, process.execPath')));
  assert.ok(lines['packages/mcp-gateway/src/young-generation.ts'].some((l) => /\bspawnSync\(process\.execPath,/.test(l)));
});
test('T-SPAWN-00 contrast: a re-exec of another program fails, inside an allowlisted module and after its line is re-pinned', () => {
  const heap = 'packages/core/src/mem-internal/heap-start.ts', young = 'packages/mcp-gateway/src/young-generation.ts';
  const read = (f) => fs.readFileSync(path.join(repo, f), 'utf8');
  const heapOther = read(heap).replace('execveHidingWarning(execve, process.execPath, args, env);', "execveHidingWarning(execve, '/bin/sh', args, env);");
  const youngOther = read(young).replace('spawnSync(process.execPath,', "spawnSync('/usr/bin/python3',");
  assert.notEqual(heapOther, read(heap)); assert.notEqual(youngOther, read(young));
  assert.deepEqual(programProblems({ [heap]: heapOther }), [`${heap}: execveHidingWarning launches '/bin/sh'`]);
  assert.deepEqual(programProblems({ [young]: youngOther }), [`${young}: spawnSync launches '/usr/bin/python3'`]);
});
test("T-SPAWN-00 contrast: round 5's collector line (spawnSync of /usr/bin/python3 through node:child_process) fails the scan", () => {
  const file = 'packages/core/src/s1/work-file-recovery.ts', current = fs.readFileSync(path.join(repo, file), 'utf8');
  // Round 5 (f78b2214) work-file-recovery.ts:3 and :196.
  const planted = "import { spawnSync } from 'node:child_process';\n" + current + "\n  const result = spawnSync('/usr/bin/python3', ['-I', '-S', '-c', collectTree,\n";
  assert.deepEqual(judge(scanTree({ [file]: planted })), [`not allowlisted: ${file}: import { spawnSync } from 'node:child_process';`]);
});
test('T-SPAWN-00 contrast: a changed launch line in an allowlisted module fails the scan until it is re-pinned', () => {
  const file = 'packages/core/src/custody/command.ts', current = fs.readFileSync(path.join(repo, file), 'utf8');
  const changed = current.replace('import { spawn } from "node:child_process";', 'import { spawn, execFileSync } from "node:child_process";');
  assert.notEqual(changed, current);
  const problems = judge(scanTree({ [file]: changed }));
  assert.equal(problems.length, 1); assert.match(problems[0], /^changed: packages\/core\/src\/custody\/command\.ts: /);
});
