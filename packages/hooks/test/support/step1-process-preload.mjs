// TEST ONLY (item 17, step 1: STEP-1-DESIGN-03.md section 6). Preloaded with --import through NODE_OPTIONS into every Node
// process a step-1 test starts. The front starts the worker and the helper with its own environment unchanged (design 2.6), so
// they carry this preload as they carry the test seams' --conditions flag. Nothing here knows how the front and the worker are
// built beyond what -03 fixes: the worker carries the word --worker=<front pid>.<nonce> (2.2); the worker's FIRST write on
// descriptor 3 is its reply frame, one synchronous write (L3); "done" is a later write on descriptor 3 (L4); the front's words
// to the worker go on descriptor 4. Where a mode relies on the front writing to descriptor 4 with fs.writeSync, it says so.
//
// Roles: a process with the worker word is the WORKER; a process without it whose parent is the test (STEP1_HOST_PID) is the
// FRONT (on today's build: the one hook process), and so is the hook launcher's process with neither word under a shell of the
// installed entry when STEP1_FRONT_UNDER_SHELL=1; any other is a helper (L10) or a child.
//
// With STEP1_DIR set, each process writes <dir>/proc/<pid>.json ({pid, ppid, argv, worker, front, startedAt, timeOrigin, envDigest,
// envNames}; timeOrigin: Node's performance.timeOrigin, the wall time of the process's own clock origin; on Linux kernelLeadMs,
// and kernelLeadFallback where it could not be told) as it starts and
// <dir>/proc/<pid>.ended ({code, at, perf, fd3Writes, seen}) when it exits (not when the system ends it).
//
// STEP1_HOLD holds a process, once, until <dir>/release exists (bounded by STEP1_HOLD_MAX_MS), writing <dir>/held.<pid> first.
// STEP1_HOLD_WHO = any (default) | worker | front. The points (S28's matrix and the others):
//   config-read          the first open of the project's irontrellis-hook.json            (before the open)
//   history-open         the first open of STEP1_HOLD_PATH (the configured history)         (in the open)
//   reply-handover       the worker's first write on descriptor 3 (its reply), before it    (just before the reply is handed over)
//   done                 the worker's second write on descriptor 3 ("done"), before it
//   spool-drain          the first look for <history>.refusals.spool when it exists (refusals.ts: existsSync before the drain), or its open
//   refusal-append       before the write of a REQUEST_REFUSED line
//   append-inside        after HALF the bytes of a REQUEST_REFUSED line are written
//   admission-inside     after HALF the bytes of a RUNTIME_SESSION_ADMITTED line are written (Part B: S6)
//   after-line-before-sync  the first fsync of the history's descriptor after a REQUEST_REFUSED line
//   pin                  the first open for writing, or rename onto, <history>.head after a REQUEST_REFUSED line
//   side-log             the first open of <history>.refusals.rendered.log (Core's appendSideLogLine opens it with fs/promises)
//   counts               the first open of <history>.refusals.bucket or <history>.refusals.ratelimited
//   operator-append      the first open of a file under <IRONTRELLIS_HOME>/operator-records
//   front-written        the front's "written": a write of under 200 bytes carrying a SHA-256, on its end of the worker's
//                        descriptor 4 (any number above 2; -04 L4 point 4), before it
//   helper-start         a helper of L10 (a process whose parent is a front), as it starts
//   helper-published     a helper, right after the rename that publishes its identity into its reservation (helper-<n>.json)
// STEP1_HELPER_MODE=exit-1: a helper exits 1 as it starts.
// STEP1_HELPER_MODE=publish-fails: the helper's rename onto its reservation fails (EACCES): its publication is unsuccessful.
// STEP1_WARN_AFTER_RELEASE=1: right after a hold is released, the process prints a warning on its standard output and error (S32).
// STEP1_LAUNCH_NOTES=1: the exit note's "seen" also holds preloadStart, firstReplyWrite and procReads (the M7 measurement, G7).
// STEP1_CLOCK_PAIR=1 (with STEP1_TRIAL_ID): the process note's clockPair {trialId, pid, ppid, timeOrigin, c0, a, c1, timeNs},
//   taken first thing (plan 07 section 5.2, MR-531 B).
// STEP1_CLOCK_JUMP_AFTER_RELEASE_MS: right after a hold is released, this process's two clocks jump forward by that much (S32).
//
// STEP1_WORKER_MODE (a WORKER only, at its first open of STEP1_HOLD_PATH unless said otherwise):
//   stdout-answer      prints an allow on its own standard output and exits 0                       (S9)
//   frame-malformed    writes bytes that are no frame on descriptor 3 and exits 0                    (S9)
//   frame-cut          its first write on descriptor 3 is cut in half, then it is ended              (S9)
//   frame-oversized    writes 32 MiB on descriptor 3 and exits 0                                     (S9)
//   frame-second-reply its first write on descriptor 3 (the reply) is written twice                  (S9)
//   frame-other-version its first write on descriptor 3 carries another version (a "v" or "version" field moved by one;
//                      when the frame has no such field, <dir>/frame-format-unknown is written and the frame goes as it is)
//   killed             writes STEP1_WORKER_TEXT on standard error and ends itself with SIGKILL     (S23)
//   exit-3             writes STEP1_WORKER_TEXT on standard error and exits 3 with no reply         (S23)
//   orphan-exit-3      starts a detached child that keeps descriptors 1 to 4 for 15 s, then exit-3   (S23)
//   child-holds-pipes  starts a detached child that keeps descriptors 1 to 4 for 15 s, then goes on (S26)
//   frame-short        its reply write puts out only half the bytes, and the worker sees the short count       (S9, -04 L3)
//   frame-trailing     its reply write carries two bytes after the frame                                       (S9)
//   frame-split        its reply goes out in two pieces 60 ms apart (one frame, several reads: read rightly)    (S9)
//   frame-second-after-commit  its second write on descriptor 3 is the reply again, in place of "done"        (S9)
//   exit-after-reply   writes its reply and exits 0 at once                                                    (S23: the reply counts)
//   stall-at-start     sleeps STEP1_STALL_MS (default 3 s) as it starts, before the launcher's binding checks   (S8 (11), S22 (d))
//   exit-0-silent      exits 0 with no frame and no output at all (Astra: "absence of a frame can never mean defer")
//   reply-short-now    from the start (not at the history's open): its first write on descriptor 3 puts out half and the short count is seen
//   done-short         its second write on descriptor 3 ("done") puts out half and the short count is seen
//
// STEP1_FRONT_MODE (the FRONT only):
//   spawn-fails        every process the front spawns is started from a path that does not exist     (S23)
//   written-twice      the front's "written" goes out twice                                           (S31)
//   written-wrong      the front's "written" carries a SHA-256 with one digit changed                 (S31)
//   slow-entry         the front is held STEP1_FRONT_STALL_MS (default 3 s) as it starts, before any of the launcher runs: its
//                      code (runFront) begins that much after its process started (Astra 20261212T200551Z A6, the origin)
// STEP1_FRONT_WALL_OFFSET_MS: the front's wall clock (only) is that far off from its start                 (S8 (12))
// STEP1_WITNESS_CLAIMS=1: the front notes each attempt to claim a worker slot (claim.<pid>.<n>; S8 (12b), S55)
// STEP1_FRONT_CLOCK_OFFSET_MS: the front's two clocks run that far ahead from its start               (S29)
// STEP1_FRONT_WALL_JUMP=<after ms>:<delta ms>: after that much real time the front's wall clock moves   (S30)
// STEP1_FRONT_FRAMES=one-read | rest-in-delivery | rest-in-delivery-partial | observe: the order in which the front's receiver is
//   handed the worker's reply and what follows it (waiting, delivering, committed; Astra 20261215T045525Z). See its block below.
// STEP1_FRONT_WALL_JUMP_ON_OUTPUT=<delta ms>: right after the front has delivered the worker's reply and sent "written" (the
//   decision is closed; the front waits for "done"), its wall clock moves (Astra: "a clock step must never reopen a closed
//   decision"). It watches the front's own "written" word; it watched writes on descriptors 1 and 2 that the front never makes.
//
// STEP1_MUTANT=front-ends-worker (Part B's S6 mutant, through its patch file): the front ends every child it spawned with SIGKILL
// as it writes a text holding HOOK_TIME_LIMIT on descriptor 1 or 2.
// STEP1_MUTANT=front-ends-worker-on-exit (S28's mutant of "nothing is ended", -03 S31, through its patch file): the front ends every
// child it spawned with SIGKILL as it leaves.
import fs from "node:fs";
import fsp from "node:fs/promises";
import cp from "node:child_process";
import net from "node:net";
import { createHash } from "node:crypto";
import { syncBuiltinESMExports } from "node:module";
import { basename, join, resolve, sep } from "node:path";

// Plan 07 section 5.2 (MR-531 B; Astra 20261215T192037Z): with STEP1_CLOCK_PAIR=1 (the measured call only), the first
// measurement point after Node's start, before any setup or I/O of this preload: C0, a (this process's own performance.now(),
// ms) and C1, consecutively, C0 and C1 on Node's monotonic clock (process.hrtime.bigint(): uv_hrtime, Linux CLOCK_MONOTONIC),
// kept as canonical decimal strings. Noted below in this process's note with STEP1_TRIAL_ID, its pid, parent and origin.
let clockPair;
if (process.env.STEP1_CLOCK_PAIR === "1") { const c0 = process.hrtime.bigint(), a = performance.now(), c1 = process.hrtime.bigint(); clockPair = { c0: String(c0), a, c1: String(c1) }; }

const dir = process.env.STEP1_DIR;
if (dir !== undefined && dir !== "") {
  const real = { openSync: fs.openSync, writeSync: fs.writeSync, writeFileSync: fs.writeFileSync, existsSync: fs.existsSync, mkdirSync: fs.mkdirSync, fsyncSync: fs.fsyncSync, renameSync: fs.renameSync };
  const args = process.argv.slice(2);
  const worker = args.some((a) => a.startsWith("--worker="));
  // STEP1_FRONT_UNDER_SHELL=1 (a hook run through the host's installed entry, a shell between the test and the front; Astra
  // 20261215T055241Z, the installed Codex path): the hook launcher's own process with no reserved word is the front as well.
  const front = !worker && process.env.STEP1_HOST_PID !== undefined && (process.ppid === Number(process.env.STEP1_HOST_PID) ||
    (process.env.STEP1_FRONT_UNDER_SHELL === "1" && !args.some((a) => a.startsWith("--helper=")) && /irontrellis-hook\.mjs$/.test(process.argv[1] ?? "")));
  const procDir = join(dir, "proc");
  const note = (path, value) => { try { real.writeFileSync.call(fs, path, JSON.stringify(value)); } catch { /* the test's folder is gone */ } };
  try { real.mkdirSync.call(fs, procDir, { recursive: true }); } catch { /* noted below or not at all */ }
  const entries = Object.entries(process.env).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  // Linux: how much earlier the kernel started this process than Node's origin (as front.ts linuxLead reads it: field 22 of
  // /proc/self/stat at 100 ticks a second, against /proc/uptime), so that a measurement can put the process's own origin where
  // the hook puts it; 0 with the reason where it cannot be told.
  let kernelLead = {};
  if (process.platform === "linux") {
    try {
      const own = fs.readFileSync("/proc/self/stat", "utf8"), uptime = fs.readFileSync("/proc/uptime", "utf8"), perfAt = performance.now();
      const close = own.lastIndexOf(")"), ticks = Number(close < 0 ? NaN : own.slice(close + 2).split(" ")[19]), up = Number(uptime.split(" ")[0]);
      const lead = (up - ticks / 100) * 1000 - perfAt;
      kernelLead = !Number.isFinite(lead) ? { kernelLeadMs: 0, kernelLeadFallback: "malformed" } : lead < 0 ? { kernelLeadMs: 0, kernelLeadFallback: "kernel start after Node's origin" } : lead > 2_000 ? { kernelLeadMs: 0, kernelLeadFallback: "lead over 2 s" } : { kernelLeadMs: lead };
    } catch { kernelLead = { kernelLeadMs: 0, kernelLeadFallback: "unreadable" }; }
  }
  // the clock pair (above), with the trial it belongs to and, on Linux, this process's time namespace (plan 07 section 5.2)
  if (clockPair !== undefined) {
    let timeNs = null;
    if (process.platform === "linux") { try { timeNs = fs.readlinkSync("/proc/self/ns/time"); } catch { /* no time namespace link: noted as null */ } }
    clockPair = { trialId: process.env.STEP1_TRIAL_ID ?? null, pid: process.pid, ppid: process.ppid, timeOrigin: performance.timeOrigin, ...clockPair, timeNs };
  }
  note(join(procDir, `${process.pid}.json`), { pid: process.pid, ppid: process.ppid, argv: args, worker, front, startedAt: Date.now(), timeOrigin: performance.timeOrigin, ...kernelLead, ...(clockPair === undefined ? {} : { clockPair }),
    envDigest: createHash("sha256").update(JSON.stringify(entries)).digest("hex"), envNames: entries.map(([k]) => k) });
  // fd3Writes: how many writes the process made on descriptor 3 (a worker's frames; Astra 20261212T173725Z: one reply, no second).
  // Declared before the exit note that reads it: a process that exits earlier (a helper in exit-1 mode) reads 0, not a variable
  // still in its temporal dead zone (which threw inside the exit handler).
  let fd3Writes = 0, fd3Mode, firstFrame;
  // seen: when this process first opened the configured history (STEP1_HOLD_PATH) and when it first and last tried to make an
  // admission lock (a name ending .admit.lock), each on both clocks ({wall, perf}); written with the exit note (measurement M7).
  const seen = {};
  const seenNow = () => ({ wall: Date.now(), perf: performance.now() });
  // STEP1_LAUNCH_NOTES=1 (the M7 measurement's measured call only; G7, Astra 20261214T151704Z): seen also holds the preload's
  // own start, the first write of the reply on descriptor 1 or 2, and every read this process makes of /proc/self/stat and
  // /proc/uptime (the very bytes the hook's origin is computed from, with the time each read returned), so a measurement
  // takes the hook's own lead and fallback, not a sample of its own.
  const launchNotes = process.env.STEP1_LAUNCH_NOTES === "1";
  if (launchNotes) { seen.preloadStart = seenNow(); seen.procReads = []; }
  process.on("exit", (code) => note(join(procDir, `${process.pid}.ended`), { code, at: Date.now(), perf: performance.now(), fd3Writes, seen }));
  // The helper of L10: neither worker nor front, started by a front (its parent's note says front).
  let helper = false;
  if (!worker && !front) { try { helper = args.some((a) => a.startsWith("--helper=")) || JSON.parse(fs.readFileSync(join(procDir, `${process.ppid}.json`), "utf8")).front === true; } catch { helper = args.some((a) => a.startsWith("--helper=")); } }

  const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
  // ---------------------------------------------------------------- clocks
  const realNow = Date.now, realPerf = performance.now.bind(performance), realHr = process.hrtime, realHrBig = process.hrtime.bigint;
  let shift = 0, wallOnly = 0;
  const setClocks = () => {
    Date.now = () => realNow() + shift + wallOnly;
    performance.now = () => realPerf() + shift;
    process.hrtime = Object.assign((prev) => { const t = realHrBig() + BigInt(Math.round(shift * 1e6)); const s = [Number(t / 1_000_000_000n), Number(t % 1_000_000_000n)]; if (!prev) return s; let ns = s[1] - prev[1], sec = s[0] - prev[0]; if (ns < 0) { ns += 1e9; sec -= 1; } return [sec, ns]; }, { bigint: () => realHrBig() + BigInt(Math.round(shift * 1e6)) });
  };
  if (front && process.env.STEP1_FRONT_CLOCK_OFFSET_MS !== undefined) { shift = Number(process.env.STEP1_FRONT_CLOCK_OFFSET_MS); setClocks(); }
  if (front && process.env.STEP1_FRONT_WALL_OFFSET_MS !== undefined) { wallOnly = Number(process.env.STEP1_FRONT_WALL_OFFSET_MS); setClocks(); }
  if (front && process.env.STEP1_FRONT_WALL_JUMP !== undefined) {
    const [after, delta] = process.env.STEP1_FRONT_WALL_JUMP.split(":").map(Number);
    setClocks();
    setTimeout(() => { wallOnly = delta; note(join(dir, `wall-jump.${process.pid}`), { at: realNow(), delta }); }, after).unref();
  }

  // A6 (the origin): a front whose code begins late (module loading or start-up under load), held here before the launcher.
  if (front && process.env.STEP1_FRONT_MODE === "slow-entry") { const ms = Number(process.env.STEP1_FRONT_STALL_MS ?? 3_000); note(join(dir, `slow-entry.${process.pid}`), { at: realNow(), ms }); sleep(ms); }

  // ---------------------------------------------------------------- holds
  const mode = process.env.STEP1_HOLD, who = process.env.STEP1_HOLD_WHO ?? "any";
  const holdPath = process.env.STEP1_HOLD_PATH === undefined || process.env.STEP1_HOLD_PATH === "" ? undefined : resolve(process.env.STEP1_HOLD_PATH);
  const operatorRecords = process.env.IRONTRELLIS_HOME === undefined ? undefined : resolve(process.env.IRONTRELLIS_HOME, "operator-records") + sep;
  const mine = who === "any" || (who === "worker" && worker) || (who === "front" && front);
  let holdDone = false;
  const hold = (what) => {
    holdDone = true;
    note(join(dir, `held.${process.pid}`), { what, worker, front, at: Date.now() });
    const until = realNow() + Number(process.env.STEP1_HOLD_MAX_MS ?? 300_000);
    // STEP1_RELEASE_NAME (default "release"): the file this process's hold waits for, so that two held processes of one test
    // can be let go apart.
    while (!real.existsSync.call(fs, join(dir, process.env.STEP1_RELEASE_NAME ?? "release")) && realNow() < until) sleep(20);
    note(join(dir, `released.${process.pid}`), { at: Date.now() });
    if (process.env.STEP1_CLOCK_JUMP_AFTER_RELEASE_MS !== undefined) { shift += Number(process.env.STEP1_CLOCK_JUMP_AFTER_RELEASE_MS); setClocks(); }
    if (process.env.STEP1_WARN_AFTER_RELEASE === "1") { try { process.stdout.write("IronTrellis: step1 S32 warning\n"); process.stderr.write("IronTrellis: step1 S32 warning\n"); } catch { /* a closed pipe */ } }
  };
  const at = (point) => mode === point && mine && !holdDone;
  // A worker that stalls before anything of the launcher runs (before its binding checks): S8 (11), S22 (d).
  if (worker && process.env.STEP1_WORKER_MODE === "stall-at-start") { note(join(dir, `stalled.${process.pid}`), { at: Date.now() }); sleep(Number(process.env.STEP1_STALL_MS ?? 3000)); }
  // STEP1_FRONT_MODE=slow-start-check (a front): its first check of when a slot's holder started (macOS: the /bin/ps it runs;
  // Linux: the lstat of /proc/<pid>) takes 1.5 s longer, after writing <dir>/slow-check.<pid>, so that a test can change the
  // slot folder during the scan (a slot released by its worker meanwhile).
  // STEP1_WITNESS_CLAIMS=1 (a front): every attempt to claim a worker slot (the route's lock opened to be made, or a link made
  // at a slot's name) leaves a note claim.<pid>.<n> in the observation folder (Astra 20261212T210450Z section 3: witness that a
  // front spent at entry made no admission entry and no slot link attempt).
  if (front && process.env.STEP1_WITNESS_CLAIMS === "1") {
    let claims = 0;
    // The worker slots' own files only (the route's .lock, slot-<n>.json and its temporary name); the helper's reservations
    // (helper-<n>.json, .helper-lock) are the optional refusal helper's, told apart.
    const inWorkers = (p) => typeof p === "string" && p.includes(`${sep}run${sep}workers${sep}`) && /^(\.lock|\..*\.slot-\d+\.json\.tmp|slot-\d+\.json)$/.test(basename(p));
    const claim = (what, p) => { claims += 1; note(join(dir, `claim.${process.pid}.${claims}`), { what, path: basename(p), at: Date.now() }); };
    const open = fs.openSync, link = fs.linkSync;
    fs.openSync = function (p, flags, ...rest) { if (inWorkers(p) && typeof flags === "number" && (flags & fs.constants.O_CREAT) !== 0) claim("open-create", p); return open.call(this, p, flags, ...rest); };
    fs.linkSync = function (from, to, ...rest) { if (inWorkers(to)) claim("link", to); return link.call(this, from, to, ...rest); };
  }
  if (front && process.env.STEP1_FRONT_MODE === "slow-start-check") {
    let slowed = false;
    const mark = () => { if (slowed) return false; slowed = true; note(join(dir, `slow-check.${process.pid}`), { at: Date.now() }); return true; };
    const execFile = cp.execFile;
    cp.execFile = function (file, ...rest) {
      if (file === "/bin/ps" && mark()) { const cb = rest.find((x) => typeof x === "function"); const i = rest.indexOf(cb); rest[i] = (...a) => setTimeout(() => cb(...a), 1_500); }
      return execFile.call(this, file, ...rest);
    };
    const lstat = fs.lstatSync;
    fs.lstatSync = function (path, ...rest) { if (typeof path === "string" && /^\/proc\/\d+$/.test(path) && mark()) sleep(1_500); return lstat.call(this, path, ...rest); };
    // Linux, from the start-time fix on: the holder's start is read from /proc/<pid>/stat (front.ts processStart).
    const open = fs.openSync;
    fs.openSync = function (path, ...rest) { if (typeof path === "string" && /^\/proc\/\d+\/stat$/.test(path) && mark()) sleep(1_500); return open.call(this, path, ...rest); };
  }
  // STEP1_WORKER_MODE=stall-after-arm (a worker; also STEP1_HELPER_MODE=stall-after-arm, a helper): right after the process arms
  // its first 500 ms timer (the binding's wait for the nonce), it is held synchronously for STEP1_STALL_MS (default 800): the
  // nonce is already in its pipe, but the timer has run out before the process reads it (a process descheduled under load).
  if ((worker && process.env.STEP1_WORKER_MODE === "stall-after-arm") || (helper && process.env.STEP1_HELPER_MODE === "stall-after-arm")) {
    const realSetTimeout = globalThis.setTimeout;
    let stalled = false;
    globalThis.setTimeout = function (fn, ms, ...rest) {
      const t = realSetTimeout.call(this, fn, ms, ...rest);
      if (!stalled && ms === 500) { stalled = true; note(join(dir, `stalled.${process.pid}`), { at: Date.now() }); sleep(Number(process.env.STEP1_STALL_MS ?? 800)); }
      return t;
    };
  }
  if (helper && at("helper-start")) hold("helper-start");
  // STEP1_HELPER_MODE=exit-1: a helper that fails as it starts (S24: no line, and the answer is the same bytes).
  if (helper && process.env.STEP1_HELPER_MODE === "exit-1") process.exit(1);
  const side = (p, suffix) => holdPath !== undefined && p === holdPath + suffix;
  let refusalLineWritten = false;
  const historyFds = new Set();

  // ---------------------------------------------------------------- the worker's misbehaviours
  const workerMode = worker ? process.env.STEP1_WORKER_MODE : undefined;
  const workerText = process.env.STEP1_WORKER_TEXT ?? "step1 worker error text";
  const textOf = (data, offset, length) => {
    if (typeof data === "string") return data;
    const view = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
    const from = typeof offset === "number" ? offset : 0;
    return view.subarray(from, typeof length === "number" ? from + length : view.length).toString("utf8");
  };
  const bytesOf = (data, offset, length) => {
    if (typeof data === "string") return Buffer.from(data, "utf8");
    const view = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
    const from = typeof offset === "number" ? offset : 0;
    return view.subarray(from, typeof length === "number" ? from + length : view.length);
  };
  const keepPipes = () => {
    const child = cp.spawn(process.execPath, ["-e", "setTimeout(() => {}, 15000)"], { stdio: ["ignore", "inherit", "inherit", "inherit", "inherit"], detached: true, env: { ...process.env, STEP1_HOLD: "", STEP1_WORKER_MODE: "" } });
    child.unref();
  };
  const workerModeNow = worker ? process.env.STEP1_WORKER_MODE : undefined;
  let misbehaved = false;
  const misbehave = () => {
    misbehaved = true;
    switch (workerMode) {
      case "stdout-answer":
        real.writeSync.call(fs, 1, JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow", permissionDecisionReason: "step1 S9: printed, not framed" } }));
        process.exit(0);
        break;
      case "frame-malformed": try { real.writeSync.call(fs, 3, "this is not a reply frame\n"); } catch { /* closed */ } process.exit(0); break;
      case "frame-oversized": {
        const chunk = Buffer.alloc(1024 * 1024, 0x7b);
        try { for (let i = 0; i < 32; i += 1) real.writeSync.call(fs, 3, chunk); } catch { /* the front stopped reading */ }
        process.exit(0);
        break;
      }
      case "frame-cut": case "frame-second-reply": case "frame-other-version": case "frame-short": case "frame-trailing": case "frame-split":
      case "frame-second-after-commit": case "exit-after-reply": fd3Mode = workerMode; break;
      case "killed": real.writeSync.call(fs, 2, workerText + "\n"); process.kill(process.pid, "SIGKILL"); sleep(5_000); break;
      case "exit-3": real.writeSync.call(fs, 2, workerText + "\n"); process.exit(3); break;
      case "orphan-exit-3": keepPipes(); real.writeSync.call(fs, 2, workerText + "\n"); process.exit(3); break;
      case "child-holds-pipes": keepPipes(); break;
      case "exit-0-silent": process.exit(0); break;
      default: break;
    }
  };

  // ---------------------------------------------------------------- the front's modes
  const frontMode = front ? process.env.STEP1_FRONT_MODE : undefined;
  if (frontMode === "spawn-fails") {
    for (const name of ["spawn", "fork"]) {
      const original = cp[name];
      cp[name] = function (command, ...rest) { return name === "fork" ? original.call(this, "/nonexistent/step1-module.mjs", ...rest) : original.call(this, "/nonexistent/step1-node", ...rest); };
    }
  }
  let frontWords = 0, holdPathOpens = 0;

  // The wrappers installed above (slow-start-check, the claim witness) stay in the chain: this one calls the openSync it found,
  // not the real one (the gate-08 run of 9bc800a6: on Linux the holder check reads /proc/<pid>/stat through openSync, and its
  // slowing was dropped here, so "the front is checking the slot's holder" was never seen).
  const openBefore = fs.openSync;
  fs.openSync = function (path, flags, ...rest) {
    const p = typeof path === "string" ? resolve(path) : undefined;
    if (p !== undefined) {
      if (holdPath !== undefined && p === holdPath) {
        seen.firstHistoryOpen ??= seenNow();
        if (workerMode !== undefined && !misbehaved) misbehave();
        if (at("history-open")) hold("history-open");
        // nth-open: the STEP1_HOLD_NTH-th open (default 2) of STEP1_HOLD_PATH by this process (L16: the recorder's own read of
        // the session key file, after the decision's).
        holdPathOpens += 1;
        if (at("nth-open") && holdPathOpens === Number(process.env.STEP1_HOLD_NTH ?? 2)) hold("nth-open");
      }
      if (p.endsWith(".admit.lock")) { seen.firstAdmitLockTry ??= seenNow(); seen.lastAdmitLockTry = seenNow(); seen.admitLockTries = (seen.admitLockTries ?? 0) + 1; }
      if (at("config-read") && basename(p) === "irontrellis-hook.json") hold("config-read");
      if (at("spool-drain") && side(p, ".refusals.spool")) hold("spool-drain");
      if (at("side-log") && side(p, ".refusals.rendered.log")) hold("side-log");
      if (at("counts") && (side(p, ".refusals.bucket") || side(p, ".refusals.ratelimited"))) hold("counts");
      if (at("pin") && refusalLineWritten && side(p, ".head") && typeof flags !== "undefined" && flags !== "r" && flags !== 0) hold("pin");
      if (at("operator-append") && operatorRecords !== undefined && p.startsWith(operatorRecords)) hold("operator-append");
    }
    const fd = openBefore.call(this, path, flags, ...rest);
    if (p !== undefined && holdPath !== undefined && p === holdPath) historyFds.add(fd);
    if (launchNotes && (p === "/proc/self/stat" || p === "/proc/uptime")) procFds.set(fd, { path: p, text: "" });
    return fd;
  };
  const procFds = new Map();
  if (launchNotes) {
    const readBefore = fs.readSync, closeBefore = fs.closeSync, writeSyncBefore = fs.writeSync, writeBefore = fs.write, socketWrite = net.Socket.prototype.write;
    fs.readSync = function (fd, buffer, ...rest) {
      const n = readBefore.call(this, fd, buffer, ...rest);
      const proc = procFds.get(fd);
      if (proc !== undefined && typeof n === "number" && n > 0) {
        const offset = typeof rest[0] === "number" ? rest[0] : (rest[0]?.offset ?? 0);
        proc.text += Buffer.from(buffer.buffer ?? buffer, buffer.byteOffset ?? 0, buffer.byteLength ?? buffer.length).subarray(offset, offset + n).toString("latin1");
        proc.at = seenNow();
      }
      return n;
    };
    fs.closeSync = function (fd, ...rest) {
      const proc = procFds.get(fd);
      if (proc !== undefined) { procFds.delete(fd); if (seen.procReads.length < 16) seen.procReads.push({ path: proc.path, text: proc.text.slice(0, 600), at: proc.at ?? seenNow() }); }
      return closeBefore.call(this, fd, ...rest);
    };
    const reply = (fd) => { if ((fd === 1 || fd === 2) && seen.firstReplyWrite === undefined) seen.firstReplyWrite = { ...seenNow(), fd }; };
    fs.writeSync = function (fd, ...rest) { reply(fd); return writeSyncBefore.call(this, fd, ...rest); };
    fs.write = function (fd, ...rest) { reply(fd); return writeBefore.call(this, fd, ...rest); };
    net.Socket.prototype.write = function (...a) { reply(this._handle?.fd); return socketWrite.apply(this, a); };
  }
  const realExists = fs.existsSync;
  fs.existsSync = function (path) {
    const found = realExists.call(this, path);
    if (found && at("spool-drain") && typeof path === "string" && side(resolve(path), ".refusals.spool")) hold("spool-drain");
    return found;
  };
  const realOpen = fsp.open;
  fsp.open = function (path, ...rest) {
    if (typeof path === "string") {
      const p = resolve(path);
      if (at("side-log") && side(p, ".refusals.rendered.log")) hold("side-log");
      if (at("operator-append") && operatorRecords !== undefined && p.startsWith(operatorRecords)) hold("operator-append");
    }
    return realOpen.call(this, path, ...rest);
  };
  fs.renameSync = function (from, to, ...rest) {
    if (at("pin") && refusalLineWritten && typeof to === "string" && side(resolve(to), ".head")) hold("pin");
    // The helper's publication of its own identity: the rename onto its reservation (helper-<n>.json).
    const publication = helper && typeof to === "string" && /^helper-\d+\.json$/.test(basename(to));
    if (publication && process.env.STEP1_HELPER_MODE === "publish-fails") { note(join(dir, `publish-failed.${process.pid}`), { at: Date.now() }); throw Object.assign(new Error("EACCES: step1 publication refused"), { code: "EACCES" }); }
    const r = real.renameSync.call(this, from, to, ...rest);
    if (publication) { note(join(dir, `published.${process.pid}`), { at: Date.now(), to: basename(to) }); if (at("helper-published")) hold("helper-published"); }
    return r;
  };
  fs.fsyncSync = function (fd, ...rest) {
    if (at("after-line-before-sync") && refusalLineWritten && historyFds.has(fd)) hold("after-line-before-sync");
    return real.fsyncSync.call(this, fd, ...rest);
  };
  fs.writeSync = function (fd, data, ...rest) {
    if (worker && fd === 3) {
      fd3Writes += 1;
      if (fd3Writes === 1 && at("reply-handover")) hold("reply-handover");
      if (fd3Writes === 2 && at("done")) hold("done");
      if (fd3Writes === 2 && fd3Mode === "frame-second-after-commit" && firstFrame !== undefined) return real.writeSync.call(fs, 3, firstFrame); // a second reply in place of "done"
      // Astra 20261212T173725Z (L3 write counts): set from the start, not at the history's open, so that a worker whose command
      // graph cannot load (load-failure.ts) is reached too: its first frame, or its "done", goes out half and the short count is seen.
      if ((fd3Writes === 1 && workerModeNow === "reply-short-now") || (fd3Writes === 2 && workerModeNow === "done-short")) {
        const bytes = bytesOf(data, rest[0], rest[1]);
        return real.writeSync.call(fs, 3, bytes, 0, Math.max(1, Math.floor(bytes.length / 2)));
      }
      if (fd3Writes === 1 && fd3Mode !== undefined) {
        const bytes = bytesOf(data, rest[0], rest[1]);
        if (fd3Mode === "frame-cut") { try { real.writeSync.call(fs, 3, bytes, 0, Math.max(1, Math.floor(bytes.length / 2))); } catch { /* closed */ } process.kill(process.pid, "SIGKILL"); sleep(5_000); }
        if (fd3Mode === "frame-second-reply") { real.writeSync.call(fs, 3, bytes); return real.writeSync.call(fs, 3, bytes); }
        if (fd3Mode === "frame-short") return real.writeSync.call(fs, 3, bytes, 0, Math.max(1, Math.floor(bytes.length / 2))); // the worker sees the short count
        if (fd3Mode === "frame-trailing") { const n = real.writeSync.call(fs, 3, Buffer.concat([bytes, Buffer.from("xx")])); return Math.min(n, bytes.length); }
        if (fd3Mode === "frame-split") { const half = Math.floor(bytes.length / 2); real.writeSync.call(fs, 3, bytes, 0, half); sleep(60); real.writeSync.call(fs, 3, bytes, half, bytes.length - half); return bytes.length; }
        if (fd3Mode === "frame-second-after-commit") firstFrame = bytes;
        if (fd3Mode === "exit-after-reply") { real.writeSync.call(fs, 3, bytes); process.exit(0); }
        if (fd3Mode === "frame-other-version") {
          const text = bytes.toString("latin1"), m = /"(v|version)"\s*:\s*(\d+)/.exec(text);
          if (m === null) { note(join(dir, "frame-format-unknown"), { at: Date.now(), length: bytes.length }); return real.writeSync.call(fs, 3, bytes); }
          const moved = Buffer.from(text.slice(0, m.index) + `"${m[1]}":${Number(m[2]) + 1}`.padEnd(m[0].length, " ") + text.slice(m.index + m[0].length), "latin1");
          return real.writeSync.call(fs, 3, moved);
        }
      }
    }
    // The front's "written" (-04 L4 point 4): a write of under 200 bytes, on the front's end of the worker's descriptor 4 (any
    // number above 2), that carries a SHA-256 in hexadecimal. The nonce write before it carries none.
    if (front && fd > 2) {
      const bytes = bytesOf(data, rest[0], rest[1]), text = bytes.toString("latin1"), sha = /[0-9a-f]{64}/.exec(text);
      if (bytes.length < 200 && sha !== null) {
        frontWords += 1;
        if (frontWords === 1 && at("front-written")) hold("front-written");
        if (frontWords === 1 && frontMode === "written-twice") { real.writeSync.call(fs, fd, bytes); note(join(dir, `written-twice.${process.pid}`), { at: Date.now() }); }
        if (frontWords === 1 && frontMode === "written-wrong") {
          const flipped = text.slice(0, sha.index) + (sha[0][0] === "0" ? "1" : "0") + text.slice(sha.index + 1);
          note(join(dir, `written-wrong.${process.pid}`), { at: Date.now() });
          return real.writeSync.call(fs, fd, Buffer.from(flipped, "latin1"));
        }
      }
    }
    if (mine && !holdDone && (mode === "refusal-append" || mode === "append-inside" || mode === "admission-inside")) {
      const text = textOf(data, rest[0], rest[1]);
      if (mode === "refusal-append" && text.includes('"type":"REQUEST_REFUSED"')) hold("refusal-append");
      else if ((mode === "append-inside" && text.includes('"type":"REQUEST_REFUSED"')) || (mode === "admission-inside" && text.includes('"type":"RUNTIME_SESSION_ADMITTED"'))) {
        const bytes = bytesOf(data, rest[0], rest[1]), half = Math.floor(bytes.length / 2);
        const written = real.writeSync.call(fs, fd, bytes, 0, half);
        if (mode === "append-inside") refusalLineWritten = true;
        hold(mode);
        // The store's writeFully writes the rest itself (store.ts: it loops until every byte is written).
        return written;
      }
    }
    const result = real.writeSync.call(this, fd, data, ...rest);
    if (!refusalLineWritten && historyFds.has(fd) && textOf(data, rest[0], rest[1]).includes('"type":"REQUEST_REFUSED"')) refusalLineWritten = true;
    return result;
  };
  if (front && process.env.STEP1_FRONT_WALL_JUMP_ON_OUTPUT !== undefined) {
    setClocks();
    const jump = () => { if (wallOnly === 0) { wallOnly = Number(process.env.STEP1_FRONT_WALL_JUMP_ON_OUTPUT); note(join(dir, `wall-jump.${process.pid}`), { at: realNow(), on: "output" }); } };
    for (const stream of [process.stdout, process.stderr]) {
      const write = stream.write;
      stream.write = function (...a) { const r = write.apply(this, a); jump(); return r; };
    }
    const writeSync = fs.writeSync;
    fs.writeSync = function (fd, data, ...a) {
      const r = writeSync.call(this, fd, data, ...a);
      const text = typeof data === "string" ? data : Buffer.isBuffer(data) ? data.subarray(0, 8).toString("latin1") : "";
      if (fd === 1 || fd === 2 || text.startsWith("written ")) jump();
      return r;
    };
  }
  // The front's delivery to the host (MR-539 addendum 30 item 1): since the host writer (scripts/hook-host-writer.mjs, bundled into
  // both bins) the reply goes out with fs.writeSync on descriptor 1 or 2 and the writer calls back synchronously, so "the callback
  // of the write" below is the RETURN of that fs.writeSync. (Until addendum 30 these modes hooked net.Socket.prototype.write,
  // which the front no longer calls: they never fired.)
  // STEP1_FRONT_DELIVERY_CALLBACK_DELAY_MS=<ms> (a front): the bytes of its delivery to the host go out as always, but the
  // writer is told so that much later (EAGAIN until then, and then the count; S29: a notification that comes after the limit).
  // STEP1_FRONT_WALL_AT_DELIVERY=<entry|after>:<elapsed ms>[:<fd>] (a front): at the return of its FIRST write on descriptor <fd>
  // (default 2: the last stream of the reply), its wall clock is set, ONCE, so that its elapsed time reads <elapsed ms>: at the
  // return itself (the completion is seen after the step), or right after the completion was seen (Astra 20261212T230402Z:
  // "before the promise continuation"). The note wall-at-delivery.<pid> proves the step was made and where (see the block).
  // STEP1_FRONT_DELIVERY_CALLBACK_HOLD_MS=<ms>[:<fd>] (a front; STEP-1-DESIGN-05-r3 section 3.5, Astra 20261213T001306Z): the
  // return of its first write on descriptor <fd> (default 2) is held SYNCHRONOUSLY for <ms>, so that no timer of the
  // front can run before it (timer starvation): the completion is then seen that much later, on both clocks.
  // STEP1_FRONT_FD2_STAT_DELAY_MS=<ms> (a front; Astra 20261213T023659Z): once a write on descriptor 1 has returned a count, an
  // fstat of descriptor 2 (the setup of an unused standard error) is held that long, synchronously.
  if (front && process.env.STEP1_FRONT_FD2_STAT_DELAY_MS !== undefined) {
    const ms = Number(process.env.STEP1_FRONT_FD2_STAT_DELAY_MS);
    let afterOut = false;
    const realStat = fs.fstatSync, prevWriteSyncS = fs.writeSync;
    fs.fstatSync = function (fd, ...rest) {
      if (fd === 2 && afterOut) { note(join(dir, `fd2-stat.${process.pid}`), { at: realNow(), ms }); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); }
      return realStat.call(this, fd, ...rest);
    };
    // the host writer writes a pipe with fs.writeSync: a positive count on descriptor 1 is the completion of standard output
    fs.writeSync = function (fd, ...rest) { const n = prevWriteSyncS.call(this, fd, ...rest); if (fd === 1 && n > 0) afterOut = true; return n; };
  }
  if (front && (process.env.STEP1_FRONT_DELIVERY_CALLBACK_DELAY_MS !== undefined || process.env.STEP1_FRONT_WALL_AT_DELIVERY !== undefined || process.env.STEP1_FRONT_DELIVERY_CALLBACK_HOLD_MS !== undefined)) {
    const delay = Number(process.env.STEP1_FRONT_DELIVERY_CALLBACK_DELAY_MS ?? 0);
    const [holdText, holdOn] = (process.env.STEP1_FRONT_DELIVERY_CALLBACK_HOLD_MS ?? "0").split(":");
    const holdMs = Number(holdText), holdFd = holdOn === undefined || holdOn === "" ? 2 : Number(holdOn);
    const [where, target, onFd] = (process.env.STEP1_FRONT_WALL_AT_DELIVERY ?? ":").split(":");
    const stepFd = onFd === undefined || onFd === "" ? 2 : Number(onFd); // the descriptor of the reply's last stream
    if (where !== "") setClocks();
    // MR-539 addendum 30 item 1, addendum 32 M8: the front delivers through the host writer (scripts/hook-host-writer.mjs io(),
    // bundled into both bins), which writes a pipe with fs.writeSync and calls back synchronously: the RETURN of that write is
    // the completion the front sees. Each mode acts there, on descriptor 1 or 2, never on net.Socket.prototype.write.
    // The step is made ONCE, by moving this process's wall clock (an injected clock: no thread is blocked for it), and its note
    // wall-at-delivery.<pid> records {where, target, at, pid, role, fd, bytes, hostWrite, writerState, attempts}: hostWrite counts this
    // front's writes on the host streams (1: the write that takes the writer from "none" to "begun"; the preload sees the
    // writer's state only through that count). delivery-hold.<pid> and delivery-callback.<pid> carry the same fields.
    let hostWrites = 0, stepped = false, heldOnce = false, late;
    const eagainD = () => Object.assign(new Error("EAGAIN: resource temporarily unavailable, write (step1 fixture: the completion is reported late)"), { code: "EAGAIN", syscall: "write" });
    // attempts: how many times the step's condition came up (a second write on the step's descriptor would make it 2: the
    // clock moves only at the first, and the note is rewritten with the count, so a test can require exactly one)
    let stepNote, attempts = 0;
    const step = (info) => {
      attempts += 1;
      if (!stepped) { stepped = true; wallOnly = Number(target) - (realNow() - performance.timeOrigin); stepNote = { where, target: Number(target), at: realNow(), pid: process.pid, role: "front", ...info }; }
      note(join(dir, `wall-at-delivery.${process.pid}`), { ...stepNote, attempts });
    };
    const prevWriteSyncD = fs.writeSync;
    fs.writeSync = function (fd, data, ...rest) {
      if (fd !== 1 && fd !== 2) return prevWriteSyncD.call(this, fd, data, ...rest);
      // the delayed notification: the bytes went out at the first attempt (below); the writer is told EAGAIN until the delay
      // has passed (its timers run meanwhile: it asks again each millisecond while its gate is open), then the count
      if (late !== undefined && data === late.data && !late.told) {
        if (realPerf() < late.until) throw eagainD();
        late.told = true;
        return late.n;
      }
      const hostWrite = ++hostWrites;
      const n = prevWriteSyncD.call(this, fd, data, ...rest);
      const info = { fd, bytes: n, hostWrite, writerState: hostWrite === 1 ? "none-to-begun" : "begun" };
      if (delay > 0 && late === undefined && typeof data !== "string") {
        late = { data, n, until: realPerf() + delay, told: false };
        note(join(dir, `delivery-callback.${process.pid}`), { at: realNow(), delay, pid: process.pid, role: "front", ...info });
        throw eagainD();
      }
      if (fd === holdFd && holdMs > 0 && !heldOnce) { heldOnce = true; note(join(dir, `delivery-hold.${process.pid}`), { at: realNow(), holdMs, pid: process.pid, role: "front", ...info }); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, holdMs); }
      if (fd === stepFd && where === "entry") step(info);
      // "after": the writer's callback, the front's completion and its one reading of both clocks all run synchronously on this
      // return; a microtask queued here runs after them and before any continuation they queue
      else if (fd === stepFd && where === "after") queueMicrotask(() => step(info));
      return n;
    };
  }
  // STEP1_FRONT_TRACE=<dir> (a front; DIAGNOSTIC ONLY, no behaviour change, off unless set; the Builder's request on g15): the
  // front's own timeline on its own clocks (its real performance.now, ms since its process origin, and its real wall clock),
  // written as one JSON file <dir>/front-<pid>.json when it exits: the preload's start (as near the process start as a preload
  // gets), every timer of a second or more armed and fired (the limit's timer among them), the worker's spawn, the first write of
  // its answer on descriptor 1 or 2, and the exit with its code.
  if (front && process.env.STEP1_FRONT_TRACE !== undefined && process.env.STEP1_FRONT_TRACE !== "") {
    const traceDir = process.env.STEP1_FRONT_TRACE, events = [];
    const mark = (what, extra = {}) => { if (events.length < 200) events.push({ what, mono: Math.round(realPerf() * 10) / 10, wall: realNow(), ...extra }); };
    mark("preload");
    const realSetTimeout = globalThis.setTimeout;
    globalThis.setTimeout = function (fn, ms, ...rest) {
      if (typeof fn === "function" && typeof ms === "number" && ms >= 1_000) { mark("timer-armed", { ms }); return realSetTimeout.call(this, (...a) => { mark("timer-fired", { ms }); return fn(...a); }, ms, ...rest); }
      return realSetTimeout.call(this, fn, ms, ...rest);
    };
    const realSpawnT = cp.spawn;
    cp.spawn = function (...a) { const child = realSpawnT.apply(this, a); mark("child-spawned", { pid: child?.pid }); return child; };
    let wrote = false;
    const firstOut = (fd) => { if (!wrote && (fd === 1 || fd === 2)) { wrote = true; mark("first-output", { fd }); } };
    const realSockWrite = net.Socket.prototype.write;
    net.Socket.prototype.write = function (chunk, ...rest) { firstOut(this._handle?.fd); return realSockWrite.call(this, chunk, ...rest); };
    const realWriteSyncT = fs.writeSync, realWriteT = fs.write;
    fs.writeSync = function (fd, ...rest) { firstOut(fd); return realWriteSyncT.call(this, fd, ...rest); };
    fs.write = function (fd, ...rest) { firstOut(fd); return realWriteT.call(this, fd, ...rest); };
    process.on("exit", (code) => {
      mark("exit", { code });
      try { real.writeFileSync.call(fs, join(traceDir, `front-${process.pid}.json`), JSON.stringify({ pid: process.pid, ppid: process.ppid, timeOrigin: performance.timeOrigin, events })); } catch { /* the folder is gone */ }
    });
  }
  // STEP1_WORKER_LOCK_CLOSE_EIO=<n> (a worker; Astra 20261213T043440Z): the close of its n-th exclusively created route lock
  // (1: its publication, 2: its metadata, 3: its marking, in the ordinary order) throws EIO after the descriptor is closed.
  if (worker && process.env.STEP1_WORKER_LOCK_CLOSE_EIO !== undefined) {
    const nth = Number(process.env.STEP1_WORKER_LOCK_CLOSE_EIO);
    const realOpenL = fs.openSync, realCloseL = fs.closeSync;
    let created = 0, target;
    fs.openSync = function (path, flags, ...rest) { const fd = realOpenL.call(this, path, flags, ...rest); if (typeof path === "string" && path.endsWith("/.lock") && typeof flags === "number" && (flags & fs.constants.O_EXCL) !== 0 && ++created === nth) target = fd; return fd; };
    fs.closeSync = function (fd) { realCloseL.call(this, fd); if (target !== undefined && fd === target) { target = undefined; note(join(dir, `lock-close-eio.${process.pid}`), { at: realNow(), nth }); throw Object.assign(new Error("injected close failure"), { code: "EIO" }); } };
  }
  // STEP1_HOLD=before-look (a worker; STEP-1-DESIGN-05-r3 S47 (3)): after its second replacement of its own slot (its
  // metadata), its next look at a slot file, before the look of L14 (b).
  if (worker && mode === "before-look") {
    let slotRenames = 0;
    const realRenameB = fs.renameSync, realLstatB = fs.lstatSync;
    fs.renameSync = function (from, to, ...rest) { const out = realRenameB.call(this, from, to, ...rest); if (typeof to === "string" && /slot-\d+\.json$/.test(to)) slotRenames += 1; return out; };
    fs.lstatSync = function (path, ...rest) { if (slotRenames >= 2 && typeof path === "string" && /slot-\d+\.json$/.test(path) && at("before-look")) hold("before-look"); return realLstatB.call(this, path, ...rest); };
  }
  // STEP1_WORKER_MODE=linger (a worker): a timer of 20 s that has nothing to do with the recording keeps the worker alive
  // (STEP-1-DESIGN-05-r3 S49: the mark must not be kept by such a handle).
  if (worker && process.env.STEP1_WORKER_MODE === "linger") { note(join(dir, `linger.${process.pid}`), { at: realNow() }); setTimeout(() => undefined, 20_000); }
  // STEP1_WORKER_MODE=slow-metadata (a worker): its second replacement of its own slot (the session and configuration it
  // publishes after reading the event) waits STEP1_STALL_MS first (a slow metadata wait).
  if (worker && process.env.STEP1_WORKER_MODE === "slow-metadata") {
    let renames = 0;
    const realRename = fs.renameSync;
    fs.renameSync = function (from, to, ...rest) { if (typeof to === "string" && /slot-\d+\.json$/.test(to) && ++renames === 2) { note(join(dir, `slow-metadata.${process.pid}`), { at: realNow() }); sleep(Number(process.env.STEP1_STALL_MS ?? 3_000)); } return realRename.call(this, from, to, ...rest); };
  }
  if (process.env.STEP1_MUTANT === "front-ends-worker-on-exit" && front) {
    // S28's mutant: the front ends every child it spawned as it leaves (so a worker inside an append is cut).
    const children = new Set();
    for (const name of ["spawn", "fork", "execFile"]) {
      const original = cp[name];
      cp[name] = function (...a) { const child = original.apply(this, a); if (child?.pid !== undefined) children.add(child.pid); return child; };
    }
    process.on("exit", () => { for (const pid of children) { try { process.kill(pid, "SIGKILL"); } catch { /* gone */ } } });
  }
  if (process.env.STEP1_MUTANT === "front-ends-worker" && front) {
    const children = new Set();
    for (const name of ["spawn", "fork", "execFile"]) {
      const original = cp[name];
      cp[name] = function (...a) { const child = original.apply(this, a); if (child?.pid !== undefined) children.add(child.pid); return child; };
    }
    const endAll = (text) => { if (String(text).includes("HOOK_TIME_LIMIT")) for (const pid of children) { try { process.kill(pid, "SIGKILL"); } catch { /* gone */ } } };
    const writeSync = fs.writeSync;
    fs.writeSync = function (fd, data, ...rest) { if (fd === 1 || fd === 2) endAll(textOf(data, rest[0], rest[1])); return writeSync.call(this, fd, data, ...rest); };
    for (const stream of [process.stdout, process.stderr]) {
      const write = stream.write;
      stream.write = function (chunk, ...rest) { endAll(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8")); return write.call(this, chunk, ...rest); };
    }
  }
  // STEP1_FRONT_FRAMES (a front; Astra 20261215T045525Z, -04 L3 and L4): the ORDER in which the front's receiver is handed the
  // worker's bytes, made explicit (no sleep, no timing). The worker's own writes are those of its STEP1_WORKER_MODE; what follows
  // its reply is complete when it is the 2 bytes of frame-trailing, or one whole frame by its length otherwise. Each 'data' event
  // of the spawned worker's descriptor 3 (the front's messages stream) is taken here and handed on as the mode says:
  //   one-read                  the reply and what follows it are handed on in ONE event, once all of it has come: the front sees
  //                             them together while WAITING (no byte of its answer is out)
  //   (MR-539 addendum 30 item 1: the "write of its answer" is the host writer's fs.writeSync; held = EAGAIN, no byte out, which the
  //   writer retries each millisecond while its gate is open; let go = the next retry goes out. The writer's own fixed reason, written
  //   as the front leaves, is another buffer and is never held.)
  //   rest-in-delivery          the reply alone first. The front's first write of its answer on descriptor 1 or 2 is then held (no
  //                             byte goes out and its callback does not come): the front is DELIVERING, not committed. What follows
  //                             the reply is handed on only once that write is held, in a later turn; the held write is let go on
  //                             the turn after that hand-on, if the front is still there
  //   rest-in-delivery-partial  the same, but the held write puts out the first half of its bytes at once (the host holds part of
  //                             the answer when what follows the reply is handed on)
  //   observe                   nothing changes: each event is handed on as it came, noted with whether the front had sent its
  //                             "written" before it (after the commitment)
  // The notes: <dir>/front-frames.<pid> ({mode, events: [{n, what, bytes, deliveryHeld, afterWritten, sameAsReply}], heldWrites,
  // heldText, partialOut, released}), rewritten at each step, before the event is handed on.
  const framesMode = front ? process.env.STEP1_FRONT_FRAMES : undefined;
  if (framesMode !== undefined && framesMode !== "") {
    const log = { mode: framesMode, events: [], heldWrites: 0, heldText: "", partialOut: 0, released: false };
    const save = () => note(join(dir, `front-frames.${process.pid}`), log);
    const trailing = process.env.STEP1_WORKER_MODE === "frame-trailing";
    const frameEnd = (b) => (b.length >= 4 ? 4 + b.readUInt32BE(0) : Infinity);
    const restComplete = (r) => (trailing ? r.length >= 2 : r.length >= 4 && r.length >= frameEnd(r));
    const inDelivery = framesMode === "rest-in-delivery" || framesMode === "rest-in-delivery-partial";
    let held = Buffer.alloc(0), replyBytes, replyHandedOn = false, restHandedOn = false, deliveryHeld = false, emitData = () => undefined;
    // The answer goes out through the host writer (scripts/hook-host-writer.mjs io(), bundled into both bins): fs.writeSync on
    // descriptor 1 or 2. A held write is a write the stream does not take: EAGAIN, no byte out, which the writer retries each
    // millisecond while its gate is open. heldData: the buffer of the answer (the writer passes the same buffer again with
    // its offset); any other write on the host streams (the writer's own fixed reason as the front leaves) is never held.
    let heldData;
    const eagainF = () => Object.assign(new Error("EAGAIN: resource temporarily unavailable, write (step1 fixture: the host stream is held)"), { code: "EAGAIN", syscall: "write" });
    const handOn = (bytes, what) => {
      log.events.push({ n: log.events.length + 1, what, bytes: bytes.length, deliveryHeld, afterWritten: frontWords > 0, sameAsReply: replyBytes !== undefined && bytes.equals(replyBytes) });
      save();
      emitData(bytes);
    };
    const release = () => { log.released = true; save(); }; // the next retry of the held write goes out, if the front is still there
    const handOnRest = () => {
      if (restHandedOn || !deliveryHeld || !restComplete(held)) return;
      restHandedOn = true;
      const rest = held;
      held = Buffer.alloc(0);
      handOn(rest, "after-reply");
      setImmediate(release);
    };
    if (inDelivery) {
      const prevWriteSyncF = fs.writeSync;
      fs.writeSync = function (fd, data, ...rest) {
        if ((fd === 1 || fd === 2) && replyHandedOn && !log.released && typeof data !== "string" && (heldData === undefined || data === heldData)) {
          const bytes = bytesOf(data, rest[0], rest[1]);
          if (heldData === undefined) {
            heldData = data;
            log.heldText = bytes.toString("utf8");
            log.fd = fd;
            log.heldWrites = 1;
            if (framesMode === "rest-in-delivery-partial") {
              // the first half goes out and the writer sees the short count; its continuation with the rest is held below
              const n = prevWriteSyncF.call(this, fd, bytes, 0, Math.floor(bytes.length / 2));
              log.partialOut = n;
              deliveryHeld = true;
              save();
              setImmediate(handOnRest);
              return n;
            }
          }
          if (!deliveryHeld) { deliveryHeld = true; save(); }
          setImmediate(handOnRest);
          throw eagainF();
        }
        return prevWriteSyncF.call(this, fd, data, ...rest);
      };
    }
    const onData = (chunk) => {
      held = Buffer.concat([held, chunk]);
      if (replyBytes === undefined && held.length >= 4 && held.length >= frameEnd(held)) replyBytes = Buffer.from(held.subarray(0, frameEnd(held)));
      if (framesMode === "observe") { const b = held; held = Buffer.alloc(0); handOn(b, "as-read"); return; }
      if (replyBytes === undefined) return; // the reply is not complete yet
      if (framesMode === "one-read") {
        if (!restComplete(held.subarray(replyBytes.length))) return;
        const b = held;
        held = Buffer.alloc(0);
        handOn(b, "reply-and-after");
        return;
      }
      if (!inDelivery) return;
      if (!replyHandedOn) {
        replyHandedOn = true;
        const first = Buffer.from(held.subarray(0, replyBytes.length));
        held = Buffer.from(held.subarray(replyBytes.length));
        handOn(first, "reply");
      }
      setImmediate(handOnRest); // never in the turn that handed on the reply
    };
    const realSpawnF = cp.spawn;
    cp.spawn = function (command, argv, ...rest) {
      const child = realSpawnF.call(this, command, argv, ...rest);
      const messages = child?.stdio?.[3];
      if (Array.isArray(argv) && argv.some((a) => typeof a === "string" && a.startsWith("--worker=")) && messages) {
        const realEmit = messages.emit;
        emitData = (b) => realEmit.call(messages, "data", b);
        messages.emit = function (event, ...a) {
          if (event === "data") { onData(Buffer.from(a[0])); return true; }
          return realEmit.call(this, event, ...a);
        };
      }
      return child;
    };
  }
  syncBuiltinESMExports();
}
