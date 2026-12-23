// Sole source of the writer in both Node entries. Bundle it so even the
// first package import can fail without leaving an event unanswered.
// Run node scripts/hook-host-writer.mjs --sync after editing this module.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

// BEGIN bundled host writer
import fs from "node:fs";
// Check the runtime before any package import or host operation.
const [runtimeMajor, runtimeMinor] = process.versions.node.split(".").map(Number);
if (runtimeMajor < 22 || (runtimeMajor === 22 && runtimeMinor < 18)) {
  const early = hostWriter(process.argv.slice(2));
  if (early.active) early.fail();
  process.exitCode = 1;
  try { fs.writeSync(2, "IronTrellis requires Node 22.18.0 or later.\n"); } catch { /* Exit stays nonzero. */ }
  process.exit(1);
}

function fixedHostReply(host, event, session, clock, stage) {
  const load = "IronTrellis: the IronTrellis hook could not load.";
  if (session) {
    const end = ["SessionEnd", "sessionEnd"].includes(event) ? " Session release is unconfirmed." : "";
    if (stage === "load") return ["", load + " [HOOK_NO_ANSWER]" + end + " Run irontrellis doctor before retrying.\n"];
    return ["", "IronTrellis: the session hook gave no usable answer. [HOOK_NO_ANSWER] Work already started may still finish." + end + " Check session status before retrying.\n"];
  }
  let text;
  if (clock) text = "IronTrellis: the hook time limit could not be verified. The call is refused. [HOOK_TIME_LIMIT] Nothing was changed. Check the installation before retrying.";
  else if (stage === "guard") text = "IronTrellis: the guard gave no answer that counts. The call is refused. [HOOK_NO_ANSWER] Some files may have been written; check the history with irontrellis status.";
  else if (stage === "worker") text = "IronTrellis: the check gave no usable answer. The call is refused. [HOOK_NO_ANSWER] Work already started may still finish. Check the history with irontrellis status.";
  else if (stage === "usage") text = "IronTrellis: the hook ended before an answer. The call is refused. [HOOK_NO_ANSWER] No settings were changed.";
  else if (stage === "ready") text = "IronTrellis: the hook ended before an answer. The call is refused. [HOOK_NO_ANSWER] Nothing was changed.";
  else text = load + " The call is refused. [HOOK_NO_ANSWER] Nothing was changed.";
  if (stage !== "worker" && !clock) text += host === "cursor" ? " Run irontrellis doctor before retrying."
    : " Next: Have the operator run irontrellis doctor in their own terminal, then make the call again.";
  const stderr = host === "claude-code" ? text.replace(/^IronTrellis: /, "\nIronTrellis · DENY: ") : text;
  const stdout = host === "cursor" ? JSON.stringify({ permission: "deny", user_message: text, agent_message: text }) + "\n" : "";
  return [stdout, stderr + "\n"];
}

function eventLists() {
  return {
    "claude-code": { tools: ["PreToolUse"], sessions: ["SessionStart", "Stop", "SessionEnd"] },
    codex: { tools: ["PreToolUse"], sessions: ["SessionStart", "Stop", "SessionEnd"] },
    cursor: { tools: ["beforeShellExecution", "beforeMCPExecution", "preToolUse"], sessions: ["sessionStart", "stop", "sessionEnd"] },
  };
}
function eventClass(host, event) {
  const lists = eventLists();
  const row = Object.prototype.hasOwnProperty.call(lists, host) ? lists[host] : undefined;
  return { tool: !!row && row.tools.includes(event), session: !!row && row.sessions.includes(event) };
}

function operatorCommand(args) {
  return ["init", "install", "check", "choose", "session", "statusline", "daemon", "pin-runtime", "help", "version"].includes(args[0]);
}

// Only an exact pair can run. On invalid lines, retain the host form
// even when extra words precede the host or separate it from the event.
// Operator commands may legitimately take host and event names as data.
function hostWords(args) {
  const offset = args[0] === "plugin" ? 1 : 0;
  const pair = [args[offset], args[offset + 1]];
  if (args.length <= offset + 2 || eventClass(...pair).tool || operatorCommand(args)) return pair;
  const lists = eventLists();
  for (const host of Object.keys(lists)) {
    const index = args.indexOf(host);
    if (index < 0) continue;
    const event = lists[host].tools.find(word => args.includes(word, index + 1));
    if (event) return [host, event];
  }
  return pair;
}

function hostWriter(args, client = false) {
  const clockWord = a => a === "--client-clock" || a.startsWith("--client-clock=");
  const clock = args.some(clockWord);
  const route = clock ? args.filter(a => !clockWord(a)) : args;
  const [host, event] = hostWords(route);
  const { tool, session } = eventClass(host, event);
  // Marked workers and helpers can answer only through their bound front.
  const marked = args.some(a => a.startsWith("--worker=") || a.startsWith("--helper="));
  // Missing or unsupported host names cannot turn a client tool event
  // into an operator command. Operator arguments may contain event names.
  const hostless = client && !marked && !clock && !tool && !session && !operatorCommand(route) &&
    !Object.hasOwn(eventLists(), host) &&
    Object.values(eventLists()).some(row => row.tools.includes(host) || row.tools.includes(event));
  const active = hostless || ((tool || session) && (!marked || clock));
  const failure = tool || hostless ? 2 : 1;
  let phase = "none", exitCode = failure, stage = "load", ended = false;
  let refusalComplete = false;
  const counts = [0, 0, 0];
  const sleepWord = new Int32Array(new SharedArrayBuffer(4));

  // Allocate the complete fallback, including the newline needed after
  // partial stderr, before any host operation. No exception text is used.
  function reserve(name, asTool = false) {
    const [out, err] = fixedHostReply(host, event, !asTool && session, clock, name);
    const denial = host === "codex" && tool ? JSON.stringify({ hookSpecificOutput: {
      hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: err.trimEnd(),
    } }) + "\n" : "";
    return { out: Buffer.from(out), err: Buffer.from(err), tail: Buffer.from("\n" + err), denial: Buffer.from(denial) };
  }
  const forms = active ? { load: reserve("load"), ready: reserve("ready"), guard: reserve("guard"), worker: reserve("worker"), usage: reserve("usage") } : {};
  function fdOf(fd) {
    return (fd === 1 ? process.stdout : process.stderr).fd;
  }
  function count(fd, bytes, offset, n, reason) {
    if (n > 0) counts[fd] += n;
    if (fd === 2 && reason && n > 0 && offset + n === bytes.length) refusalComplete = true;
    return n;
  }
  function put(fd, bytes, offset, length, reason) {
    return count(fd, bytes, offset, fs.writeSync(fdOf(fd), bytes, offset, length), reason);
  }
  // Each fixed form fits a 512-byte pipe write. Other descriptors may
  // accept a prefix. Continue only the remainder under the original cap.
  function sync(fd, bytes, until) {
    if (!bytes.length) return true;
    phase = "begun";
    let at = 0;
    do {
      try {
        const n = put(fd, bytes, at, bytes.length - at, fd === 2);
        if (!(n > 0)) return false;
        at += n;
        if (at === bytes.length) return true;
      } catch (err) {
        const left = until - performance.now();
        if (err?.code !== "EAGAIN" || !(left > 0)) return false;
        Atomics.wait(sleepWord, 0, 0, Math.min(left, 1));
      }
    } while (performance.now() < until);
    return false;
  }
  function commit(code) {
    if (ended || phase === "committed") return;
    phase = "committed";
    process.exitCode = exitCode = code;
  }
  function status() {
    return phase === "committed" ? { state: phase, exitCode } : { state: phase };
  }
  function finish() {
    process.exitCode = exitCode;
    if (ended || phase === "committed") return;
    ended = true;
    try {
      const initial = phase === "none", fixed = forms[stage];
      const start = performance.now(), until = start + 100;
      // Reserve the second half for the Codex structured refusal when
      // no answer has started and stderr accepts zero bytes.
      const stderrUntil = initial && fixed.denial.length ? start + 50 : until;
      if (initial) sync(1, fixed.out, until);
      if (refusalComplete) return;
      const complete = sync(2, counts[2] ? fixed.tail : fixed.err, stderrUntil);
      // Codex needs a reason to block on exit 2. If a new answer could
      // not start on stderr, it can still consume a whole structured deny.
      // No stdout retry or second decision after any accepted host byte.
      if (initial && !complete && !counts[1] && !counts[2] && fixed.denial.length && performance.now() < until &&
          sync(1, fixed.denial, until)) {
        phase = "committed";
        exitCode = 0;
      }
    } catch { /* The forced exit remains even if a descriptor throws. */ }
    finally { process.exitCode = exitCode; }
  }
  function fail() {
    try { finish(); } finally { process.exit(exitCode); }
  }
  // A positive write count is the only evidence of accepted bytes.
  // The caller owns the deadline. A short write must go through its
  // gate again before the next piece, including after backpressure.
  function io(fd, mayContinue, refusal = false) {
    // Set up the descriptor before the front's first-write deadline check.
    // Keep regular-file writes asynchronous. Never send a pipe write to
    // the thread pool, since a stalled pool can hold process exit.
    let regular = false;
    try { regular = fs.fstatSync(fdOf(fd)).isFile(); } catch { /* report at hand-in */ }
    return { stream: null, write(bytes, offset, length, done) {
      phase = "begun";
      if (regular) {
        try {
          fs.write(fd, bytes, offset, length, null, (error, n) => {
            if (n > 0) count(fd, bytes, offset, n, refusal);
            done(error, n);
          });
        } catch (error) { done(error, 0); }
        return;
      }
      const step = () => {
        let n;
        try {
          n = put(fd, bytes, offset, length, refusal);
        } catch (err) {
          if (err?.code === "EAGAIN") {
            setTimeout(() => { if (!ended && mayContinue()) step(); else done(err, 0); }, 1);
            return;
          }
          done(err, 0);
          return;
        }
        if (n > 0 && offset + n < bytes.length) setImmediate(() => done(null, n));
        else done(null, n);
      };
      step();
    } };
  }
  async function deliver(stdout, stderr, code) {
    const end = performance.now() + 1000;
    const live = () => !ended && performance.now() < end;
    const timer = setTimeout(fail, 1000);
    for (const [fd, bytes] of [[1, stdout], [2, stderr]]) {
      if (!bytes.length) continue;
      const target = io(fd, live, tool && code === 2);
      let at = 0;
      while (at < bytes.length) {
        if (!live()) return fail();
        const n = await new Promise(resolve => target.write(bytes, at, bytes.length - at, (err, n) => resolve(err ? 0 : n)));
        if (!(n > 0)) return fail();
        at += n;
      }
    }
    if (!live()) return fail();
    clearTimeout(timer);
    commit(code);
  }
  const output = {
    active, tool, session, hostless, clock, failure, fail, io, commit, deliver, status,
    usage() { stage = "usage"; fail(); },
    mismatch() {
      exitCode = 2;
      forms.load = reserve("load", true);
      stage = "load";
      fail();
    },
    loadFailed() {
      if (stage === "ready") stage = "load";
      fail();
    },
    sent() { stage = "guard"; },
    ready() { if (stage === "load") stage = "ready"; },
    loading() { if (stage === "ready") stage = "load"; },
    started() { if (stage !== "guard") stage = "worker"; },
    local() { stage = "ready"; },
    bound(reply) {
      if (stage === "worker" && !reply.writes && reply.exitCode === failure &&
          reply.stdout === forms.load.out.toString() && reply.stderr === forms.load.err.toString()) stage = "load";
    },
    async clockRefusal() {
      await deliver(forms.load.out, forms.load.err, failure);
    },
    early(text) {
      if (!active) return false;
      if (sync(2, Buffer.from(text), performance.now() + 100)) commit(failure);
      return true;
    },
  };
  if (active) {
    process.exitCode = failure;
    process.on("exit", finish);
    for (const name of ["beforeExit", "uncaughtException", "unhandledRejection", "SIGTERM", "SIGINT", "SIGHUP"]) process.on(name, fail);
  }
  return output;
}

// All entry imports start after the writer is armed. A missing shared
// module gets the same load reply as any later package import failure.
async function startHost(entry) {
  const args = process.argv.slice(2);
  const output = hostWriter(args, entry === "launchClient");
  async function loadError() {
    const worker = args.some(a => a.startsWith("--worker="));
    const marked = worker || args.some(a => a.startsWith("--helper="));
    if (output.active) return output.loadFailed();
    if (worker) {
      let sent = "unbound";
      try {
        sent = await (await import("../dist/load-failure.js")).loadFailureReply(args, fixedHostReply);
      } catch { /* no validated channel */ }
      if (sent !== "unbound") process.exit(2);
    }
    if (!marked) process.stderr.write("IronTrellis: the hook could not load.\n");
    process.exit(output.failure);
  }
  let run;
  try {
    run = (await import("../hook-launch.mjs"))[entry];
    if (typeof run !== "function") return loadError();
  } catch { return loadError(); }
  return run(args, output, loadError);
}

// END bundled host writer

export { eventClass, eventLists, fixedHostReply };
const here = new URL(import.meta.url);
const begin = "// BEGIN bundled host writer", end = "// END bundled host writer";
const source = readFileSync(here, "utf8");
const body = source.slice(source.indexOf(begin), source.indexOf(end) + end.length);
export function writerProblems(sync = false) {
  const problems = [];
  for (const name of ["irontrellis-hook", "irontrellis-hook-client"]) {
    const file = new URL("../packages/hooks/bin/" + name + ".mjs", here);
    const text = readFileSync(file, "utf8");
    const entry = name === "irontrellis-hook" ? "launch" : "launchClient";
    const expected = '#!/usr/bin/env node\n// Generated from scripts/hook-host-writer.mjs.\n' + body +
      '\n\nawait startHost("' + entry + '");\n';
    if (text !== expected) {
      if (sync) writeFileSync(file, expected);
      else problems.push(name + ": refresh with node scripts/hook-host-writer.mjs --sync");
    }
  }
  return problems;
}
if (process.argv[1] && pathToFileURL(process.argv[1]).href === here.href) {
  for (const problem of writerProblems(process.argv[2] === "--sync")) { console.error(problem); process.exitCode = 1; }
}
