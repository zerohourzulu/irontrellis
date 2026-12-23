#!/usr/bin/env node
// MEASUREMENT, not a test (item 17, step 1: STEP-1-DESIGN-05-r3 section 6, M7 to M9). It decides nothing by itself and prints no
// pass or fail: it prints what it measured, as JSON, for the reserves and ceilings of section 3.1 (trial figures until then).
// All three hosts (Claude Code, Codex, Cursor), each with its own events and its own figures from bin/guard-events.mjs
// (SESSION_WAITS: the deadline, the reserve, the ceiling).
//
// Run from packages/hooks under the test seams, with a HOME and TMPDIR of its own:
//   HOME=... TMPDIR=... node ../../scripts/with-test-seams.mjs test/support/step1-m7-m9.mjs MODE [options]
//   MODE m7: each host's session start, stop and end, from the spawn to the exit as the parent sees it, in five cases:
//       none                  nothing before it;
//       predecessor           a denied tool call of the session held just before its refusal is written (its mark stands);
//       predecessor-mid-line  the same, held after HALF of its refusal's line is written (a mark, the writer's lock, and an
//                             unfinished last record at the open: Core's 2 s);
//       admission-held        a start of a session new to the history held after HALF of its admission's line is written,
//                             and the measured event of that same session (its admission's lock, the writer's lock, an
//                             unfinished last record);
//       combined              admission-held, and a denied tool call of that session (not admitted yet: a connector
//                             refusal) whose worker waits behind it with its mark standing (counted: markStood).
//       Per host, event and case: the median, the slowest hundredth, the maximum, the raw times, the runs past the deadline,
//       and the deadline, reserve and ceiling they are judged against.
//   MODE m8: the length of a recording, from the answer (the end of the front's standard output) to the clearing of its mark
//       and to the freeing of its slot. Per host: a refusal signed by the agent's session (a denied call of the started
//       session) and by the connector session (a call of a session never started: the hook records it as a CONNECTOR
//       refusal); each with the history free and with it busy (a live writer's lock of this process held until the slot
//       is free, so a session refusal goes to the spool and a connector refusal is not recorded). Counted: the refusals the
//       history holds after the run, the spool's lines, and HOOK_STILL_WORKING for a call started right after the answer.
//   MODE m9: per host, a session start and a permitted tool call, right after a denied call and with no denial before, with
//       the count of HOOK_STILL_WORKING.
//   MODE merge FILE... [--out FILE]: outputs of one mode and record count put together, every case's times joined and its
//       figures counted again; M7's verdict counts (verdicts, valid, seamCheckFailures, reserveVerdicts) counted again from the
//       joined trials after each input's own counts are checked against its own trials; the declared deadline, reserve and
//       ceiling equal in every input; a case field with no merge rule stops the merge (exit 1, the reason on standard error).
// Options:
//   --records N      the history holds N filler records (agents) before anything else (M7: 10,000 and 100,000).
//   --runs K         runs per case (default 5).
//   --hosts LIST     comma-separated, of claude-code,codex,cursor (default all three).
//   --cases LIST     m7 only: comma-separated, of none,predecessor,predecessor-mid-line,admission-held,combined (default all).
//   --fixture FILE   keep the filled history and each host's project in FILE.d, described in FILE, for later invocations
//                    under the same TMPDIR (the record count is checked; older than 20 hours is refused: the grants last a day).
//   --before-each C  a shell command run after each restore and before the run's first process (a cold cell drops the page
//                    cache there); a failure stops the invocation.
//   --out FILE       write the JSON there (the test runner may print its own summary on standard output). With --out, the file is
//                    also written after every finished case (marked "partial": true until the run ends).
//   --bound-scale S  the scaled bounds (below): S history opens added to each fixed bound (default 4).
//   --history-open-ms MS  the history-open time the bounds scale with, given instead of measured.
//
// Scaled bounds (Astra 20261214T030610Z and the 100k cells: M7's fixed 20 s and 5 s waits stopped its waiting cases at 100,000
// records, and M8's 60 s window ended before the answer's observations): before a host's first run the script times two opens
// of that host's restored history in this process (inspect mode, the larger kept: historyOpenMs), and every bound of a wait for
// a hook process is its fixed figure plus S x historyOpenMs. The figures used are in the output ("bounds", per host).
//
// Added output (nothing older renamed or removed):
//   script             this file's sha256, the Git head of its tree and whether the file differs from it (merge: also
//                      inputScripts, each input's);
//   bounds[host]       historyOpenMs (measured or given, with how), scale, and every bound in ms;
//   per case: n and of first (the answered or observed count and its denominator, before any percentile); answerKinds (every
//       answer by kind, the expected ones too, e.g. "exit 1 STORE_BUSY"); trials (one record per trial, below);
//   per trial (M7, M9): i; parent clock: spawnWall (ms since the epoch), exitMs, answerMs (end of standard output),
//       firstOutputMs; in-process clock (the hook process's own origin: Node's performance.timeOrigin less, on Linux, the
//       kernel's lead, from the step-1 preload): inProcess {originWall, leadMs, exitWall, exitMs, originLagMs (its origin after
//       the parent's spawn)}; answer {class (expected, unexpected, missing, timedOut), kind, text}; preceding answers;
//   per trial (M8): the answer and the later observation timed apart: answerSeen and answerMs (parent clock from the spawn);
//       generation (the denied call's slot, found by its front's pid) and probeGeneration (the probe's own slot, never
//       followed); markSeen, cleared, slotFree with their times from the spawn and from the answer; probeStarted (after the
//       answer), probeAnswered and its answer; missing (each reason); lockHeldToFree (busy: whether the writer lock this script
//       held was removed only after the slot was free); refusalIds {recorded, spooled, both} (REQUEST_REFUSED ids in the
//       history and refusal ids in the spool after this trial; each trial starts from a snapshot with none); the deny's
//       in-process clock;
//   M8 accounting (support/step1-m8-account.mjs; Astra 20261214T145759Z): an answer is seen only if its raw stdout end is at
//       or before the fixed answer cutoff; a later one is kept apart (lateAnswerMs); a clearing or freeing counts only by its
//       own look time inside the observation window (else clearedLateMs, freedLateMs); answerKnownInLoop says whether the
//       loop knew the answer while it observed; answerCutoffMs and observeMs are on each trial;
//   per case (M8): counts {trials, answerSeen, markSeen, cleared, slotFree, probeStarted, probeAnswered}, missingReasons,
//       spawnToAnswer (stats); refusal-id totals recordedIds, spooledIds, idsInBoth;
//   historyShape[host] how the history was built, its events by type, the witness configuration, its size and age;
//   per M7 trial also: declared {predecessorWaitEndMs (the ceiling, never past the deadline less the reserve), admissionEndMs
//       (starts only: the deadline less the reserve, the end of the admission lock's wait)}; in-process firstHistoryOpenMs (the first step
//       after the predecessor wait), firstAdmitLockTryMs, lastAdmitLockTryMs, admitLockTries, and admissionLeftAtFirstTryMs;
//       for every end, effects {handoverWritten, releasedByEvent, alreadyReleasedBefore, keysGone, replySays} against the
//       session files just before the end started, read when it exited (atExit) and after the held calls were let go (atSettle).
//       waitSays (the wait's outcome as the reply states it: pending, unresolved, writer, or null). Every clock in a trial is unrounded. Not measured (no seam): the time inside Core's read, and when the hook decided to
//       stop waiting (only the first open after it is seen).
//   per M7 trial also (Astra 20261214T151704Z, option 2 and G7): core {state recorded or missing; reached; calls: one per
//       completeTail call of the measured process (start and end on its process clock, reads, decision wait or prompt-busy and
//       its time, each sleep and wake, outcome returned or threw with code and reason, intervalMs, decisionToEndMs)}, from Core's
//       test seam TAIL_TIMING (IRONTRELLIS_TEST_TAIL_TIMING, set for the measured call only); launch {spawnToNodeMs (Node's
//       timeOrigin less the parent's spawn), preloadStartMs, firstReplyWriteMs, parentAnswerMs, inProcessExitMs, parentExitMs,
//       parentCloseMs}; inProcess.hookLead (the hook's own /proc readings turned into its lead and fallback, Linux; the preload's
//       leadMs is its own sample, labelled leadSource); diagnostics.firstHistoryOpenToExitMs (a labelled diagnostic only);
//   per M7 trial also (Astra 20261214T155335Z, the plan-05 ruling): valid and invalidReasons (a required record missing,
//       dropped or from another process; nothing defaults); verdict {deadline, reserve (the "none" control), event: exitNodeMs,
//       leadLowerMs and leadUpperMs over the stages taken (from the hook's own origins), exitLowerMs, exitUpperMs, coreReached},
//       each bound "in time", "late" (a measured miss, with by which clock) or "inconclusive" (never a pass), or "invalid";
//       hook {origins (stage, lead, fallback, pair), sessionWait {start, wakes, latched, end}, front {entry, spent, delivery}}
//       from the hooks test seam HOOK_TIMING (IRONTRELLIS_TEST_HOOK_TIMING, the measured call only); per case verdicts,
//       reserveVerdicts and valid. inProcess.exitMs no longer adds the preload's lead (= exitNodeMs); launch stays diagnostic;
//   per M8 and M9 trial also: hook (the guard front's entry and delivery, G7 evidence, where the measured call is a guarded call);
//   plan 06 conditions (Astra's plan-06 review): per M7 trial seamCheck {pass, failures} (section 1, kept apart from valid) and
//       requiredStages; per case seamCheckFailures; Core required for every M7 event; the reserve verdict strict; and the
//       parent's actual close (closeMs, from the harness) beside exitMs and answerMs on every M7, M8 and M9 trial (G7);
//   plan 07 section 5.2 (MR-531 B): top-level invocation {id, attempt, segment} and clock {platform, bootId, timeNs,
//       timeForChildrenNs, clocksource, parentPid, node, uv, execPath, execSha256}; per M7 trial trialId (invocation/attempt/
//       host/event/case/ordinal, bound before timing and carried to the child), idParts, clock {P, E, parentPid, childPid} (the
//       parent's monotonic readings before the spawn and at the exit callback) and inProcess.clockPair (the child's C0, a, C1);
//       hook.recordCounts; merge: one trial id twice stops it;
//   on an error or SIGTERM/SIGINT: what was measured so far is written all the same, with "partial": true, the error, and the
//       case in progress (its finished trials, "incomplete": true); the exit code stays 1.
// The history is filled ONCE (about 16 to 20 ms a record on the Mac) as a bare Core history; each host's project adopts a
// copy of it (init --history) and is kept as a snapshot; before every run the snapshot is copied back to the project's
// place, so every run begins from the same history (nothing of an earlier run in it, no refusal coalesced into an earlier
// one's count). Linux and macOS only (the front's systems).
import { setTimeout as sleep } from "node:timers/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, realpathSync, writeFileSync, rmSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { spawnSync } from "./spawn-guard.mjs";
import { createHash, randomUUID } from "node:crypto";
import { createLocalDomain, createLocalOwner } from "@ramex-labs/irontrellis";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { macProjectHome, prepareMacProject } from "./step1-account.mjs";
import { BIN, answerWithin, events, frontReason, held, isAllowed, releaseAndSettle, RISK, runSync, settle, slots, startHook, startSession, unrelease, waitHeld } from "./step1-harness.mjs";
import { removeTree, tracked } from "./tmp.mjs";
import { sessionWaitFor } from "../../bin/guard-events.mjs";
import { m8Account } from "./step1-m8-account.mjs";
import { judgeTrial, m7Requirements } from "./step1-m7-verdict.mjs";
import { withMarkSource } from "./step1-mark-source.mjs";

const args = process.argv.slice(2), mode = args[0];
const value = (name) => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined);
const records = Number(value("--records") ?? 0), runs = Number(value("--runs") ?? 5);
const outFile = value("--out"), fixture = value("--fixture"), beforeEach = value("--before-each");
const boundScale = Number(value("--bound-scale") ?? 4), givenOpenMs = value("--history-open-ms") === undefined ? undefined : Number(value("--history-open-ms"));
// plan 07 section 5.2 (MR-531 B): the identity every measured M7 trial is bound to before timing
const invocationId = value("--invocation-id") ?? randomUUID(), attempt = Number(value("--attempt") ?? 1), segmentArg = value("--segment");
const ALL_HOSTS = ["claude-code", "codex", "cursor"], ALL_CASES = ["none", "predecessor", "predecessor-mid-line", "admission-held", "combined"];
const hostList = (value("--hosts") ?? ALL_HOSTS.join(",")).split(",");
const caseList = (value("--cases") ?? ALL_CASES.join(",")).split(",");
const usage = "usage: step1-m7-m9.mjs m7|m8|m9 [--records N] [--runs K] [--hosts LIST] [--cases LIST] [--fixture FILE] [--before-each CMD] [--bound-scale S] [--history-open-ms MS] [--invocation-id ID] [--attempt N] [--segment S] [--out FILE] | merge FILE... [--out FILE]\n";
if (!["m7", "m8", "m9", "merge"].includes(mode) || hostList.some((h) => !ALL_HOSTS.includes(h)) || caseList.some((c) => !ALL_CASES.includes(c)) || !(boundScale >= 0) || (givenOpenMs !== undefined && !(givenOpenMs >= 0)) || !(Number.isInteger(attempt) && attempt >= 1) || invocationId.includes("/")) { process.stderr.write(usage); process.exit(64); }

const stats = (xs) => {
  const s = [...xs].filter(Number.isFinite).sort((a, b) => a - b);
  const at = (q) => (s.length === 0 ? null : Math.round(s[Math.min(s.length - 1, Math.floor(q * s.length))]));
  return { runs: xs.length, median: at(0.5), p99: at(0.99), max: s.length === 0 ? null : Math.round(s[s.length - 1]), times: xs.map((x) => (Number.isFinite(x) ? Math.round(x) : null)) };
};
/** The denominator first (Astra 20261214T030610Z): n values present of `of` trials, then the figures over those n. */
/**
 * Which script made an output: this file's sha256, and the Git head of its tree with whether this file differs from that
 * head (a head that cannot be read is null, with the reason).
 */
function scriptIdentity() {
  const path = fileURLToPath(import.meta.url), sha256 = createHash("sha256").update(readFileSync(path)).digest("hex");
  const git = (...a) => spawnSync("git", ["-C", dirname(path), ...a], { encoding: "utf8" });
  const head = git("rev-parse", "HEAD"), dirty = head.status === 0 ? git("status", "--porcelain", "--", path) : undefined;
  return { file: "packages/hooks/test/support/step1-m7-m9.mjs", sha256, head: head.status === 0 ? head.stdout.trim() : null,
    ...(head.status === 0 ? { differsFromHead: dirty.status === 0 ? dirty.stdout.trim() !== "" : null } : { headUnread: (head.stderr || String(head.error?.code ?? head.status)).trim().slice(0, 200) }) };
}
const counted = (xs, of) => ({ n: xs.filter(Number.isFinite).length, of, ...stats(xs) });
const emit = (doc) => { const text = JSON.stringify(doc, null, 2) + "\n"; if (outFile === undefined) process.stdout.write(text); else writeFileSync(outFile, text); };

// ---------------------------------------------------------------- merge
if (mode === "merge") {
  const files = args.slice(1).filter((a, i, all) => a !== "--out" && all[i - 1] !== "--out");
  const docs = files.map((f) => JSON.parse(readFileSync(f, "utf8")));
  const kinds = new Set(docs.map((d) => d.mode + "/" + d.records));
  if (docs.length === 0 || kinds.size !== 1) throw new Error("merge needs outputs of one mode and one record count: " + [...kinds].join(", "));
  const SUMMED = new Set(["pastDeadline", "markStood", "stillWorkingRefusals", "recordedRefusals", "spoolLines", "generationUnseen", "expected", "unexpected", "missing", "timedOut", "of", "recordedIds", "spooledIds", "idsInBoth"]);
  // maps of counts summed key by key; trial records joined in order
  const MAPS = new Set(["counts", "missingReasons", "kinds", "answerKinds"]);
  // Astra 20261215T033219Z (the X3 + X5 merge bf53dc1e showed 10 valid of 30): a case's figures from its times; its declared
  // figures, the same in every input or no merge; M7's verdict counts counted again from the joined trials, each input's own
  // counts first checked against its own trials; a case field with none of these rules stops the merge (no first-input value)
  const STATS = new Set(["n", "of", "runs", "median", "p99", "max", "times"]);
  const SAME = new Set(["deadlineMs", "reserveMs", "ceilingMs"]);
  const RECOUNTED = ["verdicts", "valid", "seamCheckFailures", "reserveVerdicts"];
  const KINDS = ["in time", "late", "inconclusive", "invalid"];
  const stop = (why) => { throw new Error("merge: " + why); };
  const recount = (trials, where) => {
    const zero = () => Object.fromEntries(KINDS.map((k) => [k, 0])), verdicts = zero(), reserveVerdicts = zero();
    let valid = 0, seamCheckFailures = 0;
    for (const t of trials) {
      const d = t?.verdict?.deadline?.verdict, r = t?.verdict?.reserve?.verdict;
      if (!KINDS.includes(d)) stop(where + ": trial " + t?.i + " has no deadline verdict of " + KINDS.join(", "));
      if (r !== undefined && !KINDS.includes(r)) stop(where + ": trial " + t?.i + " has a reserve verdict " + JSON.stringify(r));
      verdicts[d] += 1;
      if (r !== undefined) reserveVerdicts[r] += 1;
      if (t.valid === true) valid += 1;
      if (t.seamCheck?.pass !== true) seamCheckFailures += 1;
    }
    return { verdicts, valid, seamCheckFailures, reserveVerdicts };
  };
  const sumMaps = (objs) => { const m = {}; for (const o of objs) for (const [k, n] of Object.entries(o ?? {})) m[k] = (m[k] ?? 0) + n; return m; };
  const keysOf = (objs) => [...new Set(objs.flatMap((o) => (o === undefined || o === null ? [] : Object.keys(o))))];
  // plan 07 (Astra 20261215T192533Z): the original trial identities are kept; one trial id twice stops the merge
  const seenIds = new Map();
  const joinTrials = (objs, path) => objs.flatMap((o, i) => (o?.trials ?? []).map((t) => {
    if (typeof t?.trialId === "string") { if (seenIds.has(t.trialId)) stop(path + ": trial id " + t.trialId + " seen twice (" + seenIds.get(t.trialId) + " and " + files[i] + ")"); seenIds.set(t.trialId, files[i]); }
    return t;
  }));
  const joinAll = (objs, path) => {
    const first = objs.find((o) => o !== undefined);
    if (first !== null && typeof first === "object" && Array.isArray(first.times)) {
      const keys = keysOf(objs), given = objs.map((o, i) => [o, files[i]]).filter(([o]) => o !== undefined);
      const tally = (k) => objs.some((o) => o?.[k]?.unexpectedKinds !== undefined);
      for (const k of keys) if (!(STATS.has(k) || SUMMED.has(k) || MAPS.has(k) || SAME.has(k) || RECOUNTED.includes(k) || k === "trials" || k === "incomplete" || tally(k))) stop(path + ': the case field "' + k + '" has no merge rule');
      const all = objs.flatMap((o) => (o?.times ?? []).map((t) => (t === null ? Infinity : t)));
      const merged = { ...first, ...stats(all) };
      for (const k of keys) if (SUMMED.has(k)) merged[k] = objs.reduce((n, o) => n + (o?.[k] ?? 0), 0);
      if (keys.includes("n")) merged.n = all.filter(Number.isFinite).length;
      for (const k of keys) if (MAPS.has(k)) merged[k] = sumMaps(objs.map((o) => o?.[k]));
      for (const k of keys) if (SAME.has(k)) { const seen = [...new Set(given.map(([o]) => JSON.stringify(o[k])))]; if (seen.length !== 1) stop(path + ": " + k + " differs between the inputs (" + given.map(([o, f]) => f + " " + JSON.stringify(o[k])).join("; ") + ")"); }
      if (keys.includes("incomplete")) merged.incomplete = objs.some((o) => o?.incomplete === true);
      if (keys.includes("trials")) merged.trials = joinTrials(objs, path);
      if (RECOUNTED.some((k) => keys.includes(k))) {
        for (const [o, f] of given) {
          if (!Array.isArray(o.trials) || o.trials.length !== o.of) stop(path + ": " + f + " holds " + (Array.isArray(o.trials) ? o.trials.length : "no") + " trials for its count of " + o.of);
          const own = recount(o.trials, path + " in " + f);
          for (const k of RECOUNTED) if (k in o && JSON.stringify(o[k]) !== JSON.stringify(own[k])) stop(path + ": " + f + "'s " + k + " " + JSON.stringify(o[k]) + " disagrees with its own trials (" + JSON.stringify(own[k]) + ")");
        }
        const counts = recount(merged.trials, path);
        for (const k of RECOUNTED) if (keys.includes(k)) merged[k] = counts[k];
      }
      for (const k of keys) if (tally(k)) merged[k] = joinAll(objs.map((o) => o?.[k]), path + "." + k); // answer tallies summed
      return merged;
    }
    if (first !== null && typeof first === "object" && objs.some((o) => o?.unexpectedKinds !== undefined)) {
      // an answer tally (Astra 20261213T165611Z): every count summed, the unexpected kinds summed kind by kind
      const kinds = {};
      for (const o of objs) for (const [k, n] of Object.entries(o?.unexpectedKinds ?? {})) kinds[k] = (kinds[k] ?? 0) + n;
      const samples = {};
      for (const o of objs) for (const [k, t] of Object.entries(o?.unexpectedSamples ?? {})) samples[k] ??= t;
      return { expected: 0, unexpected: 0, missing: 0, timedOut: 0, ...Object.fromEntries(["expected", "unexpected", "missing", "timedOut"].map((k) => [k, objs.reduce((n, o) => n + (o?.[k] ?? 0), 0)])), unexpectedKinds: kinds, ...(Object.keys(samples).length === 0 ? {} : { unexpectedSamples: samples }), ...(objs.some((o) => o?.kinds !== undefined) ? { kinds: sumMaps(objs.map((o) => o?.kinds)) } : {}) };
    }
    if (first !== null && typeof first === "object") {
      const keys = keysOf(objs);
      for (const k of keys) if (typeof objs.find((o) => o?.[k] !== undefined)?.[k] === "number" && !SUMMED.has(k)) stop(path + ': the count "' + k + '" has no merge rule');
      return Object.fromEntries(keys.map((k) => [k, SUMMED.has(k) ? objs.reduce((n, o) => n + (o?.[k] ?? 0), 0) : MAPS.has(k) ? sumMaps(objs.map((o) => o?.[k])) : k === "trials" ? joinTrials(objs, path + "." + k) : k === "incomplete" ? objs.some((o) => o?.[k] === true) : joinAll(objs.map((o) => o?.[k]), path + "." + k)]));
    }
    return first;
  };
  emit({ mode: docs[0].mode, records: docs[0].records, merged: files, script: scriptIdentity(), inputScripts: docs.map((d) => d.script ?? null), platform: docs[0].platform, node: docs[0].node, hosts: joinAll(docs.map((d) => d.hosts), "hosts"), bounds: docs.map((d) => d.bounds ?? null), partial: docs.some((d) => d.partial === true) });
  process.exit(0);
}

// ---------------------------------------------------------------- the hosts
// Cursor names its session by conversation_id first (and session_id on the session events): another session sets both
const cursorSession = (payload, sid) => (sid === undefined ? payload : { ...payload, conversation_id: sid, ...("session_id" in payload ? { session_id: sid } : {}) });
const PATCH = "*** Begin Patch\n*** Add File: a.txt\n+x\n*** End Patch\n";
const HOSTS = {
  "claude-code": {
    names: { start: "SessionStart", stop: "Stop", end: "SessionEnd" },
    payload: {
      start: (p, sid) => events["claude-code"].start(p, sid),
      stop: (p, sid) => ({ ...events["claude-code"].start(p, sid), hook_event_name: "Stop", stop_hook_active: false, last_assistant_message: "Done." }),
      end: (p, sid) => events["claude-code"].end(p, sid),
    },
    deny: (p, sid) => ["PreToolUse", events["claude-code"].tool(p, "Write", { file_path: p.dir + "/a.txt", content: "x" }, sid)],
    permit: (p) => ["PreToolUse", events["claude-code"].tool(p, "Bash", { command: "ls" })],
  },
  codex: {
    names: { start: "SessionStart", stop: "Stop", end: "SessionEnd" },
    payload: {
      start: (p, sid) => events.codex.start(p, sid),
      stop: (p, sid) => ({ ...events.codex.start(p, sid), hook_event_name: "Stop", turn_id: "turn_1", stop_hook_active: false, last_assistant_message: "Done." }),
      end: (p, sid) => ({ ...events.codex.start(p, sid), hook_event_name: "SessionEnd", reason: "exit" }),
    },
    deny: (p, sid) => ["PreToolUse", events.codex.tool(p, "apply_patch", { command: PATCH }, sid)],
    permit: (p) => ["PreToolUse", events.codex.tool(p, "Bash", { command: "ls" })],
  },
  cursor: {
    names: { start: "sessionStart", stop: "stop", end: "sessionEnd" },
    payload: {
      start: (p, sid) => cursorSession({ ...events.cursor.start(p) }, sid),
      stop: (p, sid) => cursorSession({ ...events.cursor.base(p, "stop"), status: "completed", loop_count: 1 }, sid),
      end: (p, sid) => cursorSession({ ...events.cursor.base(p, "sessionEnd"), session_id: "conv-s1", reason: "completed", duration_ms: 1200, is_background_agent: false, final_status: "completed" }, sid),
    },
    deny: (p, sid) => ["beforeMCPExecution", cursorSession(events.cursor.beforeMCPExecution(p), sid)],
    permit: (p) => ["beforeShellExecution", events.cursor.beforeShellExecution(p)],
  },
};

// ---------------------------------------------------------------- the filled history, the projects, their snapshots
let saved, snapRoot, fillMs = 0;
const placesOurs = new Set();
// the test runner's cleanup does not run when this script stops on an error: the places and a snapshot made here go at
// exit too (never a fixture's snapshot)
const cleanup = new Set();
process.on("exit", () => { for (const d of cleanup) { try { removeTree(d); } catch { /* best effort */ } } });
const MARKER = ".step1-m7-m9-copy", MAC = process.platform === "darwin";
function copyTree(from, to) {
  const r = spawnSync("cp", ["-Rp", from, to], { encoding: "utf8" });
  if (r.status !== 0) throw new Error("cp -Rp " + from + " " + to + ": " + r.stderr);
}
function writeFixture() { if (fixture !== undefined) writeFileSync(fixture, JSON.stringify(saved) + "\n"); }
async function base() {
  if (saved === undefined && fixture !== undefined && existsSync(fixture)) {
    saved = JSON.parse(readFileSync(fixture, "utf8"));
    if (saved.records !== records) throw new Error("the fixture holds " + saved.records + " records, not " + records);
    if (!(Date.now() - saved.filledAt < 20 * 3_600_000)) throw new Error("the fixture is older than 20 hours (its grants last a day): fill it again");
    snapRoot = fixture + ".d"; fillMs = saved.fillMs;
  }
  if (saved !== undefined) return;
  if (fixture !== undefined) { snapRoot = fixture + ".d"; mkdirSync(snapRoot, { recursive: true }); }
  else { snapRoot = tracked(mkdtempSync(join(tmpdir(), "s1m-snap-"))); cleanup.add(snapRoot); }
  const t0 = performance.now(), dir = join(snapRoot, "base");
  mkdirSync(dir, { mode: 0o700 });
  const owner = await createLocalOwner({ historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "principal:owner", controller: "controller:irontrellis-hook", now: () => Date.now() });
  try { for (let i = 0; i < records; i += 1) await owner.createAgent({ id: "m-filler-" + i }); } finally { owner.close(); }
  fillMs = Math.round(performance.now() - t0);
  saved = { records, fillMs, filledAt: Date.now(), hosts: {} };
  writeFixture();
}
async function projectOf(host) {
  await base();
  if (saved.hosts[host] === undefined) {
    const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "s1m-"))));
    cleanup.add(root); placesOurs.add(root);
    // macOS: the project belongs to a private test account of its own, which approves it (as step1-harness.mjs newProject). The filled
    // history is then beside the project folder, where prepareMacProject names it.
    const homes = MAC ? macProjectHome(root) : { home: join(root, "ith"), user: join(root, "u") };
    const p = { agent: host, root, dir: join(root, "app"), ...homes, s1: join(root, "s1") };
    for (const d of [p.dir, p.user, p.s1]) mkdirSync(d, { recursive: true, mode: 0o700 });
    for (const name of readdirSync(join(snapRoot, "base"))) copyTree(join(snapRoot, "base", name), join(MAC ? root : p.dir, name));
    if (MAC) prepareMacProject(p, BIN, ["init", "--agent", host, "--allow", "run-shell", "--expires", "+1d", RISK]);
    else {
      const r = runSync(p, ["init", "--agent", host, "--history", "history.jsonl", "--allow", "run-shell", "--expires", "+1d", RISK]);
      if (r.code !== 0) throw new Error("init (" + host + "): " + r.stdout + r.stderr);
    }
    p.config = JSON.parse(readFileSync(join(p.dir, "irontrellis-hook.json"), "utf8"));
    p.history = resolve(p.dir, p.config.history);
    startSession(p, host);
    mkdirSync(join(snapRoot, "hosts"), { recursive: true });
    copyTree(root, join(snapRoot, "hosts", host));
    saved.hosts[host] = p;
    writeFixture();
  }
  // the snapshot, copied back to the project's place; a copy an earlier run or invocation left carries this script's marker
  // and is replaced; anything else in the place stops the run
  const p = saved.hosts[host];
  if (existsSync(p.root)) {
    if (!placesOurs.has(p.root) && !existsSync(join(p.root, MARKER))) throw new Error("the project's place is taken: " + p.root);
    if (!MAC) removeTree(p.root);
    // macOS: the account's approval names the project folder itself (device and inode), so that folder stays and only its content is replaced
    else for (const d of [p.dir, p.root]) for (const name of readdirSync(d)) if (join(d, name) !== p.dir) removeTree(join(d, name));
  } else if (MAC) throw new Error("macOS: the project folder the test account approved is gone, and a copy is another folder: fill the fixture again");
  copyTree(MAC ? join(snapRoot, "hosts", host) + "/." : join(snapRoot, "hosts", host), p.root);
  writeFileSync(join(p.root, MARKER), "a copy of " + join(snapRoot, "hosts", host) + "\n");
  placesOurs.add(p.root); tracked(p.root); cleanup.add(p.root);
  unrelease(p);
  if (beforeEach !== undefined) {
    const r = spawnSync("/bin/sh", ["-c", beforeEach], { encoding: "utf8" });
    if (r.status !== 0) throw new Error("--before-each failed (" + r.status + "): " + r.stdout + r.stderr);
  }
  return p;
}

// ---------------------------------------------------------------- the bounds, scaled with the history's open time
// Every wait for a hook process: its fixed figure (the figures before the scaling) plus boundScale x historyOpenMs.
const FIXED = Object.freeze({ held: 20_000, mark: 5_000, admission: 20_000, combinedMark: 15_000, answer: 60_000, observe: 60_000, probe: 30_000, preceding: 180_000, slotSeen: 2_000 });
const bounds = {};
/**
 * The history each run starts from (Astra's 10k plan review, point 6): how it was built, its events by type, and whether a
 * witness is configured, read from a restored copy of the host's snapshot.
 */
async function shapeOf(host) {
  const p = await projectOf(host), byType = {};
  const s = openHistoryStore(p.history, { inspect: true, witness: false });
  let events;
  try { events = s.state().events; } finally { s.close(); }
  for (const e of events) byType[e.type] = (byType[e.type] ?? 0) + 1;
  (out.historyShape ??= {})[host] = {
    builtBy: "a bare Core history (createLocalOwner) with " + records + " createAgent filler records, adopted by irontrellis-hook init --history (agent " + host + ", --allow run-shell, a day), then one session started; restored from that snapshot before every run",
    fillerRecords: records, events: events.length, eventsByType: byType, sessionsStartedBeforeRuns: 1,
    witness: { configured: p.config.witness ?? null, sideFiles: readdirSync(p.dir).filter((n) => /witness/i.test(n)) },
    historyBytes: readFileSync(p.history).length, filledAt: saved.filledAt ?? null, fixtureAgeMs: saved.filledAt === undefined ? null : Date.now() - saved.filledAt,
  };
}
/** The history's open time for this host, in this process: two opens of the restored history (inspect mode), the larger kept. */
async function boundsOf(host) {
  if (bounds[host] !== undefined) return bounds[host];
  let historyOpenMs = givenOpenMs, how = "given (--history-open-ms)";
  if (historyOpenMs === undefined) {
    const p = await projectOf(host), times = [];
    for (let k = 0; k < 2; k += 1) {
      const t0 = performance.now(), s = openHistoryStore(p.history, { inspect: true, witness: false });
      try { s.state(); } finally { s.close(); }
      times.push(performance.now() - t0);
    }
    historyOpenMs = Math.max(...times); how = "measured: two inspect opens of the restored history in this process, the larger"; bounds[host] = { opens: times };
  }
  const add = boundScale * historyOpenMs;
  bounds[host] = { historyOpenMs, how, ...bounds[host], scale: boundScale, ...Object.fromEntries(Object.entries(FIXED).map(([k, v]) => [k + "Ms", v + (k === "slotSeen" ? 0 : add)])) };
  out.bounds = bounds;
  await shapeOf(host);
  return bounds[host];
}

// ---------------------------------------------------------------- what a run sets up
const marked = (p) => slots(p).some((x) => x.json?.recording !== undefined);
async function waitFor(check, boundMs, what) {
  const until = performance.now() + boundMs;
  while (performance.now() < until) { if (check()) return true; await sleep(20); }
  throw new Error("no " + what + " within " + boundMs / 1000 + " s");
}
async function holdDeny(p, host, hold, b) {
  const [event, payload] = HOSTS[host].deny(p);
  const h = startHook(p, host, event, payload, { env: { STEP1_HOLD: hold, STEP1_HOLD_WHO: "worker" } });
  h.role = "deny";
  await waitHeld(p, b.heldMs, "the deny's " + hold);
  await waitFor(() => marked(p), b.markMs, "mark of the held deny");
  return [h];
}
// A start of a session new to the history, held after half of its admission's line (a session admitted already writes no
// admission again, and an agent has one live session: the snapshot's session is ended first): the measured event is of
// the same new session, so it meets that session's admission lock.
async function holdAdmission(p, host, sid, b) {
  // one live session per agent: the snapshot's session ends first, so the new one is admitted
  const ended = runSync(p, [host, HOSTS[host].names.end], { stdin: JSON.stringify(HOSTS[host].payload.end(p)) });
  if (ended.code !== 0) throw new Error("the end of the snapshot's session (" + host + "): " + ended.stdout + ended.stderr);
  const h = startHook(p, host, HOSTS[host].names.start, HOSTS[host].payload.start(p, sid), { env: { STEP1_HOLD: "admission-inside" } });
  h.role = "session";
  await waitFor(() => held(p).some((x) => x.what === "admission-inside"), b.admissionMs, "start held inside its admission");
  return h;
}
const setups = {
  none: async () => ({ handles: [] }),
  predecessor: async (p, host, i, b) => ({ handles: await holdDeny(p, host, "refusal-append", b) }),
  "predecessor-mid-line": async (p, host, i, b) => ({ handles: await holdDeny(p, host, "append-inside", b) }),
  "admission-held": async (p, host, i, b) => { const sid = "adm-" + i; return { sid, handles: [await holdAdmission(p, host, sid, b)] }; },
  // the deny is of the same new session, not yet admitted: the hook records it as a connector refusal, whose worker waits
  // behind the held admission with its mark standing
  combined: async (p, host, i, b) => {
    const sid = "adm-" + i;
    const a = await holdAdmission(p, host, sid, b);
    const [event, payload] = HOSTS[host].deny(p, sid);
    const d = startHook(p, host, event, payload, {});
    d.role = "deny";
    let stood = true;
    try { await waitFor(() => marked(p), b.combinedMarkMs, "mark of the deny behind the held admission"); } catch { stood = false; }
    return { sid, handles: [a, d], stood };
  },
};
const stillWorking = (r) => r !== undefined && r !== "missing" && frontReason(r) === "HOOK_STILL_WORKING";
// Astra 20261213T165611Z: the timing says nothing of WHAT a call answered. Each answer is classified against the answer its
// role intends, and counted per case: expected, unexpected (by kind: exit code and front reason or refusal code), missing (no
// call, or an exit with no output at all) and timed out (no exit by its bound). Misses stay visible; the times are unchanged.
// Every answer's kind is also counted (kinds; the expected ones too) and kept on its trial, so a case says what was answered.
//   deny     the product's own refusal: no front reason, exit 2 or the host's deny decision;
//   permit   allowed (the harness's isAllowed);
//   session  a session start, stop or end answered normally: exit 0, no front reason, no refusal code in the output.
const refusalCode = (r) => /\[([A-Z][A-Z0-9_]{2,}(?: [A-Z][A-Z0-9_]{2,})*)\]/.exec(r.stdout + r.stderr)?.[1]; // one code or several ("[STORE_BUSY INCOMPLETE_TAIL_LIVE_WRITER]")
const isDenyAnswer = (r) => frontReason(r) === undefined && (r.code === 2 || /"permission"\s*:\s*"deny"|"permissionDecision"\s*:\s*"deny"/.test(r.stdout));
const intended = {
  deny: (host, r) => isDenyAnswer(r),
  permit: (host, r) => isAllowed(host, r),
  session: (host, r) => r.code === 0 && frontReason(r) === undefined && refusalCode(r) === undefined,
};
const newTally = () => ({ expected: 0, unexpected: 0, missing: 0, timedOut: 0, unexpectedKinds: {}, kinds: {} });
/** r: the call's result; "missing": no call or no output at all; undefined: no exit by its bound. Returns the answer's record. */
function classify(tally, role, host, r) {
  let answer;
  if (r === "missing" || (r !== undefined && r.code !== 0 && (r.stdout + r.stderr).trim() === "")) { tally.missing += 1; answer = { class: "missing", kind: "missing" }; }
  else if (r === undefined) { tally.timedOut += 1; answer = { class: "timedOut", kind: "timed out" }; }
  else {
    const kind = "exit " + r.code + " " + (frontReason(r) ?? refusalCode(r) ?? "no-code"), text = (r.stderr.trim() || r.stdout.trim()).slice(0, 200);
    if (intended[role](host, r)) { tally.expected += 1; answer = { class: "expected", kind, text }; }
    else {
      tally.unexpected += 1;
      tally.unexpectedKinds[kind] = (tally.unexpectedKinds[kind] ?? 0) + 1;
      // the first answer of each unexpected kind, its text cut short (what the host would show)
      (tally.unexpectedSamples ??= {})[kind] ??= (r.stderr.trim() || r.stdout.trim()).slice(0, 300);
      answer = { class: "unexpected", kind, text };
    }
  }
  tally.kinds[answer.kind] = (tally.kinds[answer.kind] ?? 0) + 1;
  return { role, ...answer };
}
/** A preceding call (held during the run) once released: its answer, bounded. */
async function classifyHandle(tally, role, host, h, boundMs) {
  const r = await answerWithin(h, boundMs);
  const a = classify(tally, role, host, r);
  const done = await h.done;
  return withMarkSource(a, h, done.exitMs, performance.timeOrigin, Boolean(process.env.IRONTRELLIS_TEST_MARK_TIMING));
}
const PID_NAMESPACE = process.platform === "linux" ? readlinkSync("/proc/self/ns/pid") : "none:" + process.platform;
const countOf = (path, needle) => (existsSync(path) ? readFileSync(path, "utf8").split(needle).length - 1 : 0);
const linesOf = (path) => (existsSync(path) ? readFileSync(path, "utf8").split("\n").filter((l) => l.trim() !== "").length : 0);
/** The refusal ids this trial left: REQUEST_REFUSED lines of the history, and the spool's entries (each trial starts with none). */
function refusalIdsOf(p) {
  const recorded = [], spooled = [];
  if (existsSync(p.history)) for (const line of readFileSync(p.history, "utf8").split("\n")) if (line.includes('"type":"REQUEST_REFUSED"')) { const m = /"refusalId":"([^"]+)"/.exec(line); recorded.push(m === null ? null : m[1]); }
  const spool = p.history + ".refusals.spool";
  if (existsSync(spool)) for (const line of readFileSync(spool, "utf8").split("\n")) { if (line.trim() === "") continue; let id = null; try { id = JSON.parse(line).refusalId ?? null; } catch { /* a line that is no JSON: counted, no id */ } spooled.push(id); }
  const ids = new Set(recorded.filter((x) => x !== null));
  return { recorded, spooled, both: spooled.filter((x) => x !== null && ids.has(x)).length };
}
/**
 * The hook process's own clock (the preload's notes, read before the next restore removes them): its origin (Node's
 * performance.timeOrigin less the kernel's lead on Linux), its exit on that clock, and how long after the parent's spawn it began.
 */
function inProcessOf(p, h) {
  const spawnWall = performance.timeOrigin + h.t0;
  try {
    const info = JSON.parse(readFileSync(join(p.s1, "proc", h.pid + ".json"), "utf8"));
    const ended = existsSync(join(p.s1, "proc", h.pid + ".ended")) ? JSON.parse(readFileSync(join(p.s1, "proc", h.pid + ".ended"), "utf8")) : undefined;
    if (typeof info.timeOrigin !== "number") return { missing: "the preload noted no clock origin", clockPair: info.clockPair ?? null };
    const leadMs = typeof info.kernelLeadMs === "number" ? info.kernelLeadMs : 0;
    // elapsed as the hook counts it: the larger of the monotonic and the wall reading since Node's origin, plus the lead
    // Node's clock only (the larger reading since timeOrigin): no in-process time takes the observer's lead (Astra 20261214T155335Z)
    const at = (x) => (x === undefined ? null : Math.max(x.perf, x.wall - info.timeOrigin));
    const seen = ended?.seen ?? {};
    return { timeOrigin: info.timeOrigin, leadMs, leadSource: "the preload's own sample (independent of the hook's reading; see hookLead)", ...(info.kernelLeadFallback === undefined ? {} : { leadFallback: info.kernelLeadFallback }), originWall: info.timeOrigin - leadMs, originLagMs: info.timeOrigin - leadMs - spawnWall,
      spawnToNodeMs: info.timeOrigin - spawnWall, hookLead: hookLeadOf(seen, info.timeOrigin),
      preloadStartMs: at(seen.preloadStart), firstReplyWriteMs: at(seen.firstReplyWrite), firstReplyFd: seen.firstReplyWrite?.fd ?? null,
      exitWall: ended?.at ?? null, exitPerf: ended?.perf ?? null,
      // Astra 20261214T155335Z: no exit takes the observer's lead. exitNodeMs is the larger of the exit's two readings since Node's
      // origin; the event's own exit (with the hook's own lead) is in the trial's verdict. exitMs is kept as that same Node
      // reading (it no longer adds the preload's lead).
      exitNodeMs: ended === undefined || typeof ended.perf !== "number" ? null : Math.max(ended.perf, ended.at - info.timeOrigin),
      exitMs: ended === undefined || typeof ended.perf !== "number" ? null : Math.max(ended.perf, ended.at - info.timeOrigin),
      notes: ended === undefined || typeof ended.perf !== "number" ? undefined : { timeOrigin: info.timeOrigin, exit: { perf: ended.perf, wall: ended.at } },
      firstHistoryOpenMs: at(seen.firstHistoryOpen), firstAdmitLockTryMs: at(seen.firstAdmitLockTry), lastAdmitLockTryMs: at(seen.lastAdmitLockTry), admitLockTries: seen.admitLockTries ?? 0,
      // plan 07 section 5.2: the child's C0, a, C1 with its trial id, pid, parent, origin and time namespace (null: none noted)
      clockPair: info.clockPair ?? null };
  } catch (error) { return { missing: "the preload's notes could not be read: " + (error?.code ?? error?.message) }; }
}
/** Which form of L15 a session event's reply carries: the wait's outcome as the reply states it (null: none). */
const waitSaysOf = (r) => { const t = r === undefined || r === "missing" ? "" : r.stdout + r.stderr; return /may still be recording; this event went on|An earlier tool call of this session may still be recording\. \[STORE_BUSY\]/.test(t) ? "pending" : /could not verify that earlier work had finished/.test(t) ? "unresolved" : /writer lock was busy/.test(t) ? "writer" : null; };
/**
 * The hook's own origin readings (Linux): each pair of its reads of /proc/self/stat and /proc/uptime, as the step-1 preload
 * saw them (STEP1_LAUNCH_NOTES), turned into the lead by the hook's own rule (front.ts linuxLead: field 22 at 100 ticks a
 * second against the uptime, less Node's age when the uptime read returned; 0 with the reason outside [0, 2000] ms or on a
 * read of another form). Elsewhere the hook reads nothing and uses lead 0 ("not Linux").
 */
function hookLeadOf(seen, timeOrigin, platform = process.platform) {
  if (platform !== "linux") return { readings: [], rule: "not Linux: the hook reads no /proc and uses lead 0" };
  const reads = seen?.procReads;
  if (!Array.isArray(reads)) return { readings: [], rule: "no launch notes" };
  const readings = [];
  for (let k = 0; k < reads.length; k += 1) {
    if (reads[k].path !== "/proc/self/stat" || reads[k + 1]?.path !== "/proc/uptime") continue;
    const own = reads[k].text, up = reads[k + 1].text, perfAt = reads[k + 1].at.perf, close = own.lastIndexOf(")");
    const tickText = close < 0 ? "" : own.slice(close + 2).split(" ")[19] ?? "", upText = (up.split(" ")[0] ?? "").trim();
    let leadMs = 0, fallback;
    if (!/^\d+$/.test(tickText) || !/^\d+(\.\d+)?$/.test(upText)) fallback = "malformed";
    else {
      const sinceBoot = Number(tickText) / 100, upS = Number(upText), lead = (upS - sinceBoot) * 1000 - perfAt;
      if (!(upS > 0) || sinceBoot > upS) fallback = "out of range"; else if (lead < 0) fallback = "kernel start after Node's origin"; else if (lead > 2_000) fallback = "lead over 2 s"; else leadMs = lead;
    }
    readings.push({ leadMs, ...(fallback === undefined ? {} : { fallback }), perfAt, elapsedAtReadingMs: Math.max(perfAt, reads[k + 1].at.wall - timeOrigin) + leadMs });
    k += 1;
  }
  return { readings, rule: "the hook's own reads (front.ts linuxLead), as the preload saw them" };
}
/**
 * Plan 07 section 5.2 (MR-531 B): the measuring process's clock identity, recorded once: the boot, its time namespace and the
 * one its children get, the clocksource (Linux), and the runtime (Node and libuv versions, the binary's path and sha256).
 */
function clockIdentity() {
  const read = (f, how) => { try { return how === "link" ? readlinkSync(f) : readFileSync(f, "utf8").trim(); } catch (error) { return "unreadable: " + (error?.code ?? error?.message); } };
  const linux = process.platform === "linux";
  const boot = linux ? read("/proc/sys/kernel/random/boot_id") : "darwin:" + hostname() + ":" + (spawnSync("/usr/sbin/sysctl", ["-n", "kern.boottime"], { encoding: "utf8" }).stdout ?? "").trim();
  return { platform: process.platform, bootId: boot, timeNs: linux ? read("/proc/self/ns/time", "link") : null, timeForChildrenNs: linux ? read("/proc/self/ns/time_for_children", "link") : null,
    clocksource: linux ? read("/sys/devices/system/clocksource/clocksource0/current_clocksource") : null, parentPid: process.pid, node: process.version, uv: process.versions.uv,
    execPath: process.execPath, execSha256: createHash("sha256").update(readFileSync(process.execPath)).digest("hex") };
}
/** The hook's own timing for one hook process (the hooks test seam HOOK_TIMING): recorded (records) or missing (no file). */
function hookTimingOf(dir, pid) {
  const path = join(dir, "hook-" + pid + ".json");
  if (!existsSync(path)) return { state: "missing", reason: "no hook-" + pid + ".json: the process wrote none" };
  try { const d = JSON.parse(readFileSync(path, "utf8")); return { state: "recorded", timeOrigin: d.timeOrigin, dropped: d.dropped, records: d.records }; } catch (error) { return { state: "missing", reason: "unreadable: " + (error?.message ?? error) }; }
}
/** The parts of the hook's records a trial reports: its origins (per stage), the session wait, and the guard front. */
function hookPartsOf(h) {
  if (h.state !== "recorded") return { state: h.state, reason: h.reason };
  const of = (kind) => h.records.filter((r) => r.kind === kind);
  const recordCounts = {};
  for (const r of h.records) recordCounts[r.kind] = (recordCounts[r.kind] ?? 0) + 1;
  return { state: "recorded", dropped: h.dropped, timeOrigin: h.timeOrigin, recordCounts,
    origins: of("origin"),
    sessionWait: { start: of("session-wait-start")[0] ?? null, wakes: of("wake"), latched: of("session-wait-latched")[0] ?? null, end: of("session-wait-end")[0] ?? null },
    front: { entry: of("front-entry")[0] ?? null, spent: of("front-spent")[0] ?? null, delivery: of("front-delivery")[0] ?? null, refusalDelivery: of("front-refusal-delivery")[0] ?? null } };
}
/** Core's completeTail timing for one hook process (the test seam TAIL_TIMING): recorded (calls, empty = never reached) or missing (no file). */
function coreTimingOf(dir, pid) {
  const path = join(dir, "tail-" + pid + ".json");
  if (!existsSync(path)) return { state: "missing", reason: "no tail-" + pid + ".json: the process wrote none (no data, not 'never reached')" };
  try {
    const d = JSON.parse(readFileSync(path, "utf8"));
    const calls = d.calls.map((c) => ({ ...c, intervalMs: c.endedAt - c.startedAt, decisionToEndMs: c.decision === null ? null : c.endedAt - c.decision.at }));
    return { state: "recorded", reached: calls.length > 0, calls, dropped: d.dropped, timeOrigin: d.timeOrigin };
  } catch (error) { return { state: "missing", reason: "unreadable: " + (error?.message ?? error) }; }
}
const parentOf = (h, r) => ({ spawnWall: performance.timeOrigin + h.t0, exitMs: r === undefined ? null : r.exitMs, answerMs: r?.outputEndMs ?? null, firstOutputMs: r?.firstOutputMs ?? null, closeMs: r?.closeMs ?? null });
/** The session's handover and key files (by name: their digest, and for a key whether it is released: no private key left, as the hook reads it), read as they are now. */
const sha = (f) => createHash("sha256").update(readFileSync(f)).digest("hex");
function sessionFilesOf(p) {
  const of = (dir, key) => { if (!existsSync(dir)) return {}; const o = {}; for (const n of readdirSync(dir).sort()) { const f = join(dir, n); try { const text = readFileSync(f, "utf8"); let released = null; if (key) { try { released = typeof JSON.parse(text).privateKey !== "string"; } catch { /* not JSON */ } } o[n] = { sha256: sha(f), ...(key ? { released } : {}) }; } catch { o[n] = { unreadable: true }; } } return o; };
  return { handovers: of(p.history + ".handovers", false), sessions: of(p.history + ".sessions", true) };
}
/** What the end did to the handover and the session's release, against the state just before it was started. */
function endEffects(before, after, r) {
  const names = (o) => Object.keys(o);
  const handoverWritten = names(after.handovers).filter((n) => before.handovers[n]?.sha256 !== after.handovers[n]?.sha256);
  const released = names(after.sessions).filter((n) => before.sessions[n]?.released === false && after.sessions[n]?.released === true);
  const alreadyReleased = names(before.sessions).filter((n) => before.sessions[n]?.released === true);
  const keysGone = names(before.sessions).filter((n) => after.sessions[n] === undefined);
  const text = r === undefined || r === "missing" ? "" : r.stdout + r.stderr;
  return { handoverWritten, handoversBefore: names(before.handovers).length, releasedByEvent: released, alreadyReleasedBefore: alreadyReleased, keysGone,
    replySays: /Session key released\./.test(text) ? "released" : /not released by this event/.test(text) ? "not released by this event" : /already released/i.test(text) ? "already released" : null };
}

// ---------------------------------------------------------------- the modes
const out = { mode, records, runs, script: scriptIdentity(), hosts: {}, platform: process.platform, node: process.version, startedAt: new Date().toISOString(),
  ...(mode === "m7" ? { invocation: { id: invocationId, attempt, segment: segmentArg ?? null }, clock: clockIdentity() } : {}) };
// The case being measured (its finished trials), so that an error or a signal still writes what was measured.
let current;
const finish = (extra) => { out.fillMs = fillMs; out.fixture = fixture ?? null; out.endedAt = new Date().toISOString(); Object.assign(out, extra); };
const partialOut = (why) => {
  if (current !== undefined) (out.hosts[current.host] ??= {})[current.key] = { ...current.value(), incomplete: true };
  finish({ partial: true, error: why });
  emit(out);
};
/** With --out: the file after every finished case, marked partial until the run ends. */
const checkpoint = () => { if (outFile !== undefined) { try { writeFileSync(outFile, JSON.stringify({ ...out, partial: true, checkpointAt: new Date().toISOString() }, null, 2) + "\n"); } catch { /* the final write reports */ } } };
for (const signal of ["SIGTERM", "SIGINT"]) process.on(signal, () => { partialOut({ message: "stopped by " + signal }); process.exit(1); });
try {
  for (const host of hostList) {
    const H = HOSTS[host], mine = (out.hosts[host] = {});
    const b = await boundsOf(host);
    if (mode === "m7") {
      for (const kind of ["start", "stop", "end"]) {
        const name = H.names[kind], figures = sessionWaitFor(host, name);
        for (const c of caseList) {
          const times = [], answers = newTally(), preceding = newTally(), trials = [];
          const verdicts = { "in time": 0, late: 0, inconclusive: 0, invalid: 0 }, reserveVerdicts = { "in time": 0, late: 0, inconclusive: 0, invalid: 0 };
          let markStood = 0, seamCheckFailures = 0;
          const value = () => ({ ...counted(times, times.length), verdicts: { ...verdicts }, valid: trials.filter((t) => t.valid).length, seamCheckFailures, ...(c === "none" ? { reserveVerdicts: { ...reserveVerdicts } } : {}), pastDeadline: times.filter((t) => !(t <= figures.deadlineMs)).length, deadlineMs: figures.deadlineMs, reserveMs: figures.reserveMs, ceilingMs: figures.ceilingMs, ...(c === "combined" ? { markStood } : {}), answers, ...(c === "none" ? {} : { preceding }), answerKinds: { ...answers.kinds }, trials });
          current = { host, key: name + " / " + c, value };
          for (let i = 0; i < runs; i += 1) {
            const p = await projectOf(host);
            const set = await setups[c](p, host, i, b);
            if (set.stood) markStood += 1;
            const filesBefore = kind === "end" ? sessionFilesOf(p) : undefined;
            // the measured call only: Core's completeTail timing (TAIL_TIMING) and the preload's launch notes
            const tailDir = join(p.s1, "tail-timing");
            mkdirSync(tailDir, { recursive: true });
            // plan 07 section 5.2: the trial's identity, bound before timing and carried to the measured child (STEP1_TRIAL_ID)
            const trialId = [invocationId, attempt, host, name, c, i].join("/");
            const idParts = { bootId: out.clock.bootId, segment: segmentArg ?? saved?.filledAt ?? null, invocation: invocationId, attempt, host, event: name, case: c, ordinal: i };
            const h = startHook(p, host, name, H.payload[kind](p, set.sid), { env: { IRONTRELLIS_TEST_TAIL_TIMING: tailDir, IRONTRELLIS_TEST_HOOK_TIMING: tailDir, STEP1_LAUNCH_NOTES: "1", STEP1_CLOCK_PAIR: "1", STEP1_TRIAL_ID: trialId }, clock: true });
            let closedAt;
            h.child.once("close", () => { closedAt = performance.now(); });
            const r = await answerWithin(h, b.answerMs);
            times.push(r === undefined ? Infinity : r.exitMs);
            const answer = classify(answers, "session", host, r);
            const atExit = kind === "end" ? endEffects(filesBefore, sessionFilesOf(p), r) : undefined;
            await releaseAndSettle(p);
            const before = [];
            for (const x of set.handles) before.push(await classifyHandle(preceding, x.role, host, x, b.precedingMs));
            const done = await h.done; await settle(p);
            const inProcess = inProcessOf(p, h), core = coreTimingOf(tailDir, h.pid), hookTiming = hookTimingOf(tailDir, h.pid);
            const parent = parentOf(h, r ?? done);
            // The verdict by the plan-05 ruling's event clock rule (step1-m7-verdict.mjs): required records (the process notes, the
            // hook's own origins, and for an end Core's timing) missing, dropped or from another process make the trial invalid.
            // Astra's plan-06 review, item 2: Core's and the hook's records required for EVERY M7 event, and every stage actually taken
            const required = m7Requirements({ eventKind: kind, hook: hookTiming });
            const verdict = judgeTrial({ platform: process.platform, deadlineMs: figures.deadlineMs, ...(c === "none" ? { reserveMs: figures.reserveMs } : {}), parentExitMs: r === undefined ? null : r.exitMs,
              notes: inProcess.notes, hook: hookTiming, core, ...required });
            if (!verdict.seamCheck.pass) seamCheckFailures += 1;
            verdicts[verdict.deadline.verdict] += 1;
            if (verdict.reserve !== undefined) reserveVerdicts[verdict.reserve.verdict] += 1;
            // Launch DIAGNOSTICS only (Astra 20261214T155335Z and the plan-05 ruling): preloadStartMs is the earliest observed point of
            // a session trial, firstReplyWriteMs the first write ATTEMPT; neither is the guard front's entry or delivery (M7's
            // session events do not run the front). inProcessExitMs here is the Node reading, no lead.
            const launch = { spawnToNodeMs: inProcess.spawnToNodeMs ?? null, preloadStartMs: inProcess.preloadStartMs ?? null, firstReplyWriteMs: inProcess.firstReplyWriteMs ?? null,
              parentAnswerMs: parent.answerMs, inProcessExitMs: inProcess.exitMs ?? null, parentExitMs: parent.exitMs, parentCloseMs: closedAt === undefined ? null : closedAt - h.t0 };
            // a labelled diagnostic only (it mixes Core's read with the event's other work and misses the time before the open)
            const diagnostics = { firstHistoryOpenToExitMs: typeof inProcess.firstHistoryOpenMs === "number" && typeof inProcess.exitMs === "number" ? inProcess.exitMs - inProcess.firstHistoryOpenMs : null };
            const declared = { deadlineMs: figures.deadlineMs, predecessorWaitEndMs: Math.min(figures.ceilingMs, figures.deadlineMs - figures.reserveMs), admissionEndMs: kind === "start" ? figures.deadlineMs - figures.reserveMs : null };
            const admissionLeftAtFirstTryMs = typeof inProcess.firstAdmitLockTryMs === "number" ? declared.admissionEndMs - inProcess.firstAdmitLockTryMs : null;
            const { notes: _notes, ...inProcessShown } = inProcess;
            trials.push({ i, trialId, idParts, clock: done.clock ?? null, ...parent, answered: r !== undefined, valid: verdict.valid, invalidReasons: verdict.invalidReasons, seamCheck: verdict.seamCheck, requiredStages: required.requiredStages, verdict: { deadline: verdict.deadline, ...(verdict.reserve === undefined ? {} : { reserve: verdict.reserve }), event: verdict.event },
              hook: hookPartsOf(hookTiming), inProcess: inProcessShown, launch, core, diagnostics, declared, admissionLeftAtFirstTryMs, waitSays: waitSaysOf(r), answer, ...(c === "none" ? {} : { preceding: before }), ...(c === "combined" ? { markStood: set.stood } : {}),
              ...(kind === "end" ? { effects: { atExit, atSettle: endEffects(filesBefore, sessionFilesOf(p), r) } } : {}) });
          }
          mine[name + " / " + c] = value();
          current = undefined; checkpoint();
        }
      }
    } else if (mode === "m8") {
      for (const signer of ["agent session", "connector session"]) {
        for (const history of ["free", "busy"]) {
          const toClear = [], toFree = [], toAnswer = [], trials = [];
          let stillWorkingRefusals = 0, recordedRefusals = 0, spoolLines = 0, generationUnseen = 0, recordedIds = 0, spooledIds = 0, idsInBoth = 0;
          const denial = newTally(), next = newTally();
          const counts = { trials: 0, answerSeen: 0, markSeen: 0, cleared: 0, slotFree: 0, probeStarted: 0, probeAnswered: 0 }, missingReasons = {};
          const value = () => ({ answerToMarkCleared: counted(toClear, counts.trials), answerToSlotFreed: counted(toFree, counts.trials), stillWorkingRefusals, recordedRefusals, spoolLines, generationUnseen, denial, next,
            counts: { ...counts }, missingReasons: { ...missingReasons }, spawnToAnswer: counted(toAnswer, counts.trials), recordedIds, spooledIds, idsInBoth, trials });
          current = { host, key: signer + " / history " + history, value };
          for (let i = 0; i < runs; i += 1) {
            const p = await projectOf(host);
            const lock = realpathSync(p.history) + ".writer-lock";
            const lockText = JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now(), pidNamespace: PID_NAMESPACE });
            if (history === "busy") writeFileSync(lock, lockText, { mode: 0o600 });
            const [event, payload] = H.deny(p, signer === "connector session" ? "never-started-" + i : undefined);
            const timingDir = join(p.s1, "hook-timing");
            mkdirSync(timingDir, { recursive: true });
            const h = startHook(p, host, event, payload, { env: { IRONTRELLIS_TEST_HOOK_TIMING: timingDir } });
            let probe, probeHandle, probeStartedAt, generation, probeGeneration;
            // the accounting of this trial, from timestamps (support/step1-m8-account.mjs)
            const acc = m8Account({ t0: h.t0, answerCutoffMs: b.answerMs, observeMs: b.observeMs, slotSeenMs: b.slotSeenMs });
            // the answer: the end of the front's standard output, as the host reads it (the mark can clear before the front exits)
            void h.outputEnded.then(({ outputEndMs }) => { acc.answerEnd(h.t0 + outputEndMs); });
            // Astra 20261213T143856Z: the mark and the slot are the denied call's own, followed by its slot's generation, found by
            // its front's pid and never by the probe's (the probe started after the answer has a slot of its own, noted apart).
            const own = (s) => {
              if (generation === undefined) { const o = s.find((x) => x.json?.front?.pid === h.child?.pid); if (o !== undefined) generation = o.json.generation; }
              if (probeHandle !== undefined && probeGeneration === undefined) { const q = s.find((x) => x.json?.front?.pid === probeHandle.child?.pid); if (q !== undefined) probeGeneration = q.json.generation; }
              return generation === undefined ? undefined : s.find((x) => x.json?.generation === generation);
            };
            // Astra 20261214T030610Z: the answer and the later observation are timed apart. Up to the answer the bound is the
            // answer's (from the spawn); from the answer on, the observation's own window (from the answer).
            let ended;
            for (;;) {
              ended = acc.stopReason(performance.now());
              if (ended !== undefined) break;
              // Astra (33e1757a timing review): the observation's own time, taken before the follow-up call is started.
              const o = own(slots(p)), seenAt = performance.now();
              acc.record(seenAt, { generationKnown: generation !== undefined, present: o !== undefined, marked: o?.json?.recording !== undefined });
              if (acc.answered() && probe === undefined) { const [pe, pp] = H.permit(p); probeHandle = startHook(p, host, pe, pp, {}); probeStartedAt = performance.now(); probe = answerWithin(probeHandle, b.probeMs); }
              if (acc.slotNeverSeen(performance.now(), generation !== undefined)) { ended = "its slot never seen"; break; } // its slot never seen
              await sleep(5);
            }
            // the observations are fixed at the loop's stop; the answer's outcome is fixed by its raw time against the cutoff
            let { answeredAt, lateAnswerAt, answerKnownInLoop } = acc.result();
            const { markAt, everMarked, clearedAt, freedAt, clearedLateAt, freedLateAt } = acc.result();
            if (generation === undefined) generationUnseen += 1;
            const lockHeldToFree = history === "busy" ? freedAt !== undefined : null;
            const probed = probe === undefined ? "missing" : await probe;
            if (stillWorking(probed)) stillWorkingRefusals += 1;
            const probeAnswer = classify(next, "permit", host, probed);
            if (history === "busy" && existsSync(lock) && readFileSync(lock, "utf8") === lockText) rmSync(lock);
            // the deny's completion (exit and streams closed) is classified under its own bound, apart from the answer's time
            const r = await answerWithin(h, b.answerMs);
            const denyAnswer = classify(denial, "deny", host, r);
            const done = await h.done; await settle(p);
            // a stdout end whose callback had not run yet: its raw time, judged against the same fixed cutoff
            if (done.outputEndMs !== undefined) acc.answerEnd(h.t0 + done.outputEndMs);
            ({ answeredAt, lateAnswerAt, answerKnownInLoop } = acc.result());
            if (answeredAt !== undefined && clearedAt !== undefined) toClear.push(clearedAt - answeredAt);
            if (answeredAt !== undefined && freedAt !== undefined) toFree.push(freedAt - answeredAt);
            if (probeHandle !== undefined) await probeHandle.done;
            const ids = refusalIdsOf(p);
            recordedRefusals += countOf(p.history, '"type":"REQUEST_REFUSED"');
            spoolLines += linesOf(p.history + ".refusals.spool");
            recordedIds += ids.recorded.length; spooledIds += ids.spooled.length; idsInBoth += ids.both;
            const fromSpawn = (x) => (x === undefined ? null : x - h.t0), fromAnswer = (x) => (x === undefined || answeredAt === undefined ? null : x - answeredAt);
            const missing = [];
            if (answeredAt === undefined) missing.push(lateAnswerAt === undefined ? "no answer within " + b.answerMs + " ms of the spawn" : "the answer came late, past the " + b.answerMs + " ms bound (its time kept apart)");
            if (answeredAt !== undefined && !answerKnownInLoop) missing.push("the answer was in time by its own timestamp but known only after the observation stopped");
            if (clearedLateAt !== undefined) missing.push("its mark seen cleared only after the observation window (kept apart)");
            if (freedLateAt !== undefined) missing.push("its slot seen free only after the observation window (kept apart)");
            if (generation === undefined) missing.push(answeredAt === undefined ? "the call's slot not seen before the answer bound" : "the call's slot not seen within " + b.slotSeenMs + " ms of the answer");
            if (generation !== undefined && !everMarked) missing.push("its mark never seen");
            if (everMarked && clearedAt === undefined) missing.push("its mark not seen cleared (" + ended + ")");
            if (generation !== undefined && freedAt === undefined) missing.push("its slot not seen free (" + ended + ")");
            if (answeredAt !== undefined && clearedAt === undefined && freedAt !== undefined && !everMarked) missing.push("cleared not timed: no mark seen before the slot was free");
            if (probe === undefined) missing.push("probe not started: no answer seen");
            else if (probed === undefined) missing.push("probe gave no answer within " + b.probeMs + " ms");
            for (const m of missing) { const k = m.replace(/\d+ ms/g, "N ms"); missingReasons[k] = (missingReasons[k] ?? 0) + 1; }
            counts.trials += 1;
            if (answeredAt !== undefined) { counts.answerSeen += 1; toAnswer.push(answeredAt - h.t0); }
            if (everMarked) counts.markSeen += 1;
            if (clearedAt !== undefined) counts.cleared += 1;
            if (freedAt !== undefined) counts.slotFree += 1;
            if (probe !== undefined) counts.probeStarted += 1;
            if (probed !== undefined && probed !== "missing") counts.probeAnswered += 1;
            trials.push({ i, hook: hookPartsOf(hookTimingOf(timingDir, h.pid)), answerSeen: answeredAt !== undefined, answerMs: fromSpawn(answeredAt), lateAnswerMs: fromSpawn(lateAnswerAt), answerKnownInLoop, answerCutoffMs: b.answerMs, observeMs: b.observeMs, parent: parentOf(h, r ?? done), inProcess: (({ notes: _n, ...x }) => x)(inProcessOf(p, h)), answer: denyAnswer,
              generation: generation ?? null, probeGeneration: probeGeneration ?? null,
              markSeen: everMarked, markSeenMs: fromSpawn(markAt), cleared: clearedAt !== undefined, clearedMs: fromSpawn(clearedAt), answerToClearedMs: fromAnswer(clearedAt),
              slotFree: freedAt !== undefined, freedMs: fromSpawn(freedAt), answerToFreedMs: fromAnswer(freedAt), clearedLateMs: fromSpawn(clearedLateAt), freedLateMs: fromSpawn(freedLateAt), observation: ended,
              probeStarted: probe !== undefined, probeStartedMs: fromAnswer(probeStartedAt), probeAnswered: probed !== undefined && probed !== "missing", probeAnswer,
              lockHeldToFree, refusalIds: ids, missing });
          }
          mine[signer + " / history " + history] = value();
          current = undefined; checkpoint();
        }
      }
    } else {
      for (const [what, kind] of [["a session start", "start"], ["a permitted tool call", "permit"]]) {
        for (const afterDenial of [false, true]) {
          const times = [], answers = newTally(), preceding = newTally(), trials = [];
          let stillWorkingRefusals = 0;
          const value = () => ({ ...counted(times, times.length), stillWorkingRefusals, answers, ...(afterDenial ? { preceding } : {}), answerKinds: { ...answers.kinds }, trials });
          current = { host, key: what + (afterDenial ? " right after a denied call" : " with no denial before"), value };
          for (let i = 0; i < runs; i += 1) {
            const p = await projectOf(host);
            const before = afterDenial ? await (async () => { const [de, dp] = H.deny(p); return classifyHandle(preceding, "deny", host, startHook(p, host, de, dp, {}), b.precedingMs); })() : undefined;
            const [event, payload] = kind === "start" ? [H.names.start, H.payload.start(p)] : H.permit(p);
            const timingDir = join(p.s1, "hook-timing");
            mkdirSync(timingDir, { recursive: true });
            const h = startHook(p, host, event, payload, { env: { IRONTRELLIS_TEST_HOOK_TIMING: timingDir } });
            const r = await answerWithin(h, b.answerMs);
            if (stillWorking(r)) stillWorkingRefusals += 1;
            const answer = classify(answers, kind === "start" ? "session" : "permit", host, r);
            times.push(r === undefined ? Infinity : r.exitMs);
            const done = await h.done; await settle(p);
            const { notes: _n, ...inProcessShown } = inProcessOf(p, h);
            trials.push({ i, ...parentOf(h, r ?? done), answered: r !== undefined, inProcess: inProcessShown, hook: hookPartsOf(hookTimingOf(timingDir, h.pid)), answer, ...(afterDenial ? { preceding: before } : {}) });
          }
          mine[current.key] = value();
          current = undefined; checkpoint();
        }
      }
    }
  }
} catch (error) {
  // the test runner's handler of an uncaught error ends the process without an exit event: caught here, so the cleanup runs.
  // What was measured is written all the same (never an empty result), marked partial, with the error.
  process.stderr.write("step1-m7-m9: " + (error?.stack ?? error) + "\n");
  try { partialOut({ message: String(error?.message ?? error), stack: String(error?.stack ?? "").split("\n").slice(0, 8).join("\n") }); } catch (e) { process.stderr.write("step1-m7-m9: the partial output could not be written: " + e + "\n"); }
  process.exit(1);
}
finish({ partial: false });
emit(out);
