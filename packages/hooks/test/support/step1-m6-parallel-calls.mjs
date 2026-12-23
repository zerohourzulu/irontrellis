#!/usr/bin/env node
// MEASUREMENT, not a test (item 17, step 1: STEP-1-DESIGN-04.md section 7, M6): how many hook calls each named host starts at
// once, in ordinary use and at the host's own bound. The largest number seen for a route sets WORKERS_PER_ROUTE (L8: proposed
// 12, at or above the largest number a named host starts at once, never above 16). It decides nothing by itself and prints no
// pass or fail: it prints what it counted.
//
//   node step1-m6-parallel-calls.mjs wrap <log file> -- <the host's hook command and its arguments>
//       Run as the host's hook entry in place of the command it wraps (for example, in .claude/settings.json:
//       "command": "node /abs/step1-m6-parallel-calls.mjs wrap /abs/m6.jsonl -- /abs/irontrellis-hook claude-code PreToolUse").
//       Notes the call's start, runs the command with the same standard input, environment and directory, passes its
//       output and exit code through unchanged, and notes the end. One JSON line per start and per end (appended).
//   node step1-m6-parallel-calls.mjs report <log file> [--json]
//       Reads the log and prints, per host and event and per route (the host, the project directory, the configuration
//       variable, as -04 L8 defines it), the number of calls, the largest number running at once, how often each number
//       was reached, and the longest call; then the value the measurement supports for WORKERS_PER_ROUTE.
//
// What it cannot see: calls the host never started, and a host that serializes its hooks on its own (then the count is 1).
// Run it for each host and version named in the release, once in ordinary use and once at the host's own bound (many tool
// calls at once), and keep the log and the report as receipts.
import { appendFileSync, readFileSync } from "node:fs";
import { spawn } from "./spawn-guard.mjs";
import { randomBytes, createHash } from "node:crypto";
import { resolve } from "node:path";

const [mode, log, ...rest] = process.argv.slice(2);
const usage = () => { process.stderr.write("usage: step1-m6-parallel-calls.mjs wrap <log> -- <command...> | report <log> [--json]\n"); process.exit(64); };
if (log === undefined) usage();

if (mode === "wrap") {
  const at = rest.indexOf("--");
  const command = at < 0 ? rest : rest.slice(at + 1);
  if (command.length === 0) usage();
  const id = randomBytes(8).toString("hex");
  const project = process.env.CLAUDE_PROJECT_DIR && process.env.CLAUDE_PROJECT_DIR.startsWith("/") ? process.env.CLAUDE_PROJECT_DIR : process.cwd();
  const routeText = JSON.stringify([command.find((a) => ["claude-code", "codex", "cursor"].includes(a)) ?? "unknown", resolve(project), process.env.IRONTRELLIS_HOOK_CONFIG ?? null]);
  const route = createHash("sha256").update(routeText).digest("hex").slice(0, 16);
  const hostEvent = command.slice(-2).join(" ");
  const note = (kind, extra = {}) => { try { appendFileSync(log, JSON.stringify({ kind, id, route, routeText, hostEvent, pid: process.pid, wall: Date.now(), mono: Number(process.hrtime.bigint() / 1_000_000n), ...extra }) + "\n"); } catch { /* the measurement never changes the call */ } };
  note("start");
  const child = spawn(command[0], command.slice(1), { stdio: "inherit" });
  child.on("error", () => { note("end", { code: null, error: true }); process.exit(2); });
  child.on("exit", (code, signal) => { note("end", { code, signal }); process.exit(code ?? 2); });
} else if (mode === "report") {
  const lines = readFileSync(log, "utf8").split("\n").filter((l) => l.trim() !== "").map((l) => JSON.parse(l));
  const calls = new Map();
  for (const l of lines) { const c = calls.get(l.id) ?? { route: l.route, routeText: l.routeText, hostEvent: l.hostEvent }; c[l.kind] = l.wall; calls.set(l.id, c); }
  const groups = new Map();
  for (const c of calls.values()) { const k = `${c.hostEvent} | route ${c.route}`; if (!groups.has(k)) groups.set(k, { routeText: c.routeText, calls: [] }); groups.get(k).calls.push(c); }
  const out = [];
  for (const [key, g] of groups) {
    const points = g.calls.flatMap((c) => [[c.start, 1], [c.end ?? Infinity, -1]]).sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    let now = 0, max = 0; const reached = {};
    for (const [, d] of points) { now += d; if (d > 0) { max = Math.max(max, now); reached[now] = (reached[now] ?? 0) + 1; } }
    const longest = Math.max(...g.calls.map((c) => (c.end ?? NaN) - c.start).filter(Number.isFinite), 0);
    out.push({ key, route: g.routeText, calls: g.calls.length, unfinished: g.calls.filter((c) => c.end === undefined).length, maxAtOnce: max, reached, longestMs: longest });
  }
  const largest = Math.max(0, ...out.map((o) => o.maxAtOnce));
  const supported = Math.min(16, Math.max(largest, 1));
  if (rest.includes("--json")) process.stdout.write(JSON.stringify({ groups: out, largestAtOnce: largest, workersPerRouteSupported: supported, proposed: 12, ceiling: 16 }, null, 2) + "\n");
  else {
    process.stdout.write(`M6: hook calls at once, from ${log} (${calls.size} calls)\n`);
    for (const o of out) process.stdout.write(`  ${o.key}\n    route ${o.route}\n    calls ${o.calls} (unfinished ${o.unfinished}), at most ${o.maxAtOnce} at once, longest ${o.longestMs} ms, reached ${JSON.stringify(o.reached)}\n`);
    process.stdout.write(`largest number at once for one route: ${largest}\n`);
    process.stdout.write(`WORKERS_PER_ROUTE the measurement supports: at least ${supported}${largest > 16 ? " (the ceiling of 16 is below what was seen: say so in the record)" : ""}; proposed 12; never above 16\n`);
  }
} else usage();
