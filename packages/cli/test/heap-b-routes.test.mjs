// SPEC-HEAP-SELF-RAISE-05 T16: the route table and the frozen writing-override shapes (RC-23, RC-33). Table A is held as a
// separate normative fixture (fixtures/heap-b-table-a.json). The route names equal the write routes of the routes test's source
// scan; on the 1 MiB fixture with the raise seams, "the step planned a raise" equals "the route called the refusal check"; every
// Table A shape and every combination of its flags on one command restarts once through its listed entry; every Table B shape
// runs as without the seams; arguments that do not parse give no plan; and a writing override in the source that Table A does
// not list fails the scan.
import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { BIN, childEnv, freshHistory, heap, json, lines, noRestart, raiseSeams, restartedOnce, run } from "./support/heap-b-harness.mjs";
import { assertRaisedOrPlanned, assertRaisedOrRefused } from "./support/heap-restart.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const SRC = fileURLToPath(new URL("../src/", import.meta.url));
const FIXTURE = JSON.parse(readFileSync(new URL("./fixtures/heap-b-table-a.json", import.meta.url), "utf8"));
const routes = await import("../dist/heap-routes.js");
const { heapRaisePlan } = await import("../dist/cli.js");
const { OVERRIDE_HISTORY_PATHS } = await import("@ramex-labs/irontrellis");
const TEMPLATE = "$" + "{";
const BACKTICK = String.fromCharCode(96);
const errorOf = (r) => json(r)?.error;
const keys = (r) => { const v = json(r); return v === undefined ? null : Object.keys(v).sort(); };
const URL9 = "http://127.0.0.1:9";
/** One run of the irontrellis entry with the raise seams for this route's need on a fresh 1 MiB fixture. */
async function seamed(name, route, args, { history = true } = {}) {
  const { dir, historyFile } = await freshHistory(name);
  const need = heap.ownerWriteHeapNeedMiB(statSync(historyFile).size, route);
  const argv = (typeof args === "function" ? args(historyFile, dir) : args).concat(history ? ["--history", historyFile] : [], ["--json"]);
  const env = childEnv(dir, raiseSeams(dir, need));
  const r = run(BIN, [], argv, env);
  return { r, trace: lines(join(dir, "trace.jsonl")), argv, dir, historyFile, plain: () => run(BIN, [], argv, childEnv(dir)) };
}

test("T16 route table: rows 1 and 2 are the routes test's write routes; the step plans a raise exactly where the route calls the refusal check", async () => {
  const text = readFileSync(new URL("./f5-q-heap-routes.test.mjs", import.meta.url), "utf8");
  const literal = /const EXPECTED = (\{[\s\S]*?\n\});/.exec(text);
  assert.ok(literal !== null, "the routes test's EXPECTED lists");
  const expected = new Function("return " + literal[1])();
  assert.deepEqual(routes.SHARED_WRITER_ROUTES.map((r) => r.command).sort(), [...expected.helper].sort(), "row 1: the shared-writer routes");
  assert.deepEqual(routes.OWN_CHECK_ROUTES.map((r) => r.command).sort(), [...expected.guard].sort(), "row 2: the routes with their own check");
  const invocations = [
    ["agent create", ["agent", "create", "bot-heap"], true], ["upgrade", ["upgrade", "--to", "2.4", "--yes"], true], ["anchor", ["anchor"], true],
    ["anchor", ["anchor", "--abandon", "attempt-1", "--reason", "T16"], true], ["repin", ["repin"], true],
    ["session admit", ["session", "admit", "s-heap", "--agent", "bot", "--epoch", "0", "--key", "k-heap", "--expires", "2030-01-01T00:00:00Z", "--credential", "0x" + "11".repeat(32)], true],
    ["checkpoint cosign", ["checkpoint", "cosign"], true], ["verify", ["verify", "--accept-rollback"], true], ["dispositions record", ["dispositions", "record"], true],
    ["dispositions repair", ["dispositions", "repair", "--reason", "T16"], true], ["witness remove", ["witness", "remove", URL9], true],
    ["upgrade", ["upgrade", "--to", "2.4", "--dry-run"], false], ["verify", ["verify"], false], ["dispositions record", ["dispositions", "record", "--dry-run"], false], ["status", ["status"], false],
    ["authorize", ["authorize", "--actor", "bot", "--action", "read", "--resource", "doc:x", "--record-refusal", "--session", "s-none", "--session-key", "/nonexistent-key.json"], true],
    ["authorize", ["authorize", "--actor", "bot", "--action", "read", "--resource", "doc:x"], false],
  ];
  for (const [route, args, writes] of invocations) {
    const s = await seamed("t16r", route, args);
    const planned = s.trace.some((x) => x.kind === "restart"), checked = s.trace.some((x) => x.kind === "check");
    assert.equal(planned, writes, args.join(" ") + ": planned a raise: " + JSON.stringify(s.trace));
    assert.equal(planned, checked, args.join(" ") + ": planned equals checked");
    // MR-464: restarted once through the route, or (where this Node cannot restart in place: Windows) A's documented refusal.
    if (writes) assertRaisedOrRefused(args.join(" "), { trace: s.trace, r: s.r, command: route });
  }
  const m = await seamed("t16m", "migrate", (h, dir) => ["migrate", h, join(dir, "migrated.jsonl")], { history: false });
  assertRaisedOrRefused("migrate, sized from its source", { trace: m.trace, r: m.r, command: "migrate" });
  assert.ok(m.trace.some((x) => x.kind === "check"), "migrate, sized from its source: checked");
});

/** The arguments that reach each Table A shape's command, with its option flags. */
const ARGS = {
  "migrate": (flags) => (h, dir) => ["migrate", h, join(dir, "migrated.jsonl"), ...flags],
  "witness add": (flags) => ["witness", "add", URL9, "--verifier-key", "fake+00000000+AAAA", "--mode", "sync", ...flags],
  "witness remove": (flags) => ["witness", "remove", URL9, ...flags],
  "owner rotate-key": (flags) => ["owner", "rotate-key", ...flags, "--reason", "T16"],
  "owner commit-next-key": (flags) => ["owner", "commit-next-key", ...flags, "--reason", "T16"],
  "owner recover": (flags) => ["owner", "recover", ...flags, "--reason", "T16"],
  "counterparty register": (flags) => ["counterparty", "register", "cp-heap", "--key", "k1=0x" + "22".repeat(32), ...flags, "--reason", "T16"],
  "counterparty rotate": (flags) => ["counterparty", "rotate", "cp-heap", "--key", "k2=0x" + "33".repeat(32), ...flags, "--reason", "T16"],
  "anchor": (flags) => ["anchor", ...flags],
  "verify": (flags) => ["verify", ...flags],
  "repin": (flags) => ["repin", ...flags],
};
const flagsOf = (shape, route) => shape.slice(route.length).trim().split(" ").filter(Boolean);

test("T16 writing overrides, positive: the code's shapes equal the fixture; each of the 19 shapes, each combination of a command's flags and the mixed example restart once through the listed entry", async () => {
  assert.equal(FIXTURE.tableA.length, 19);
  assert.deepEqual([...routes.FROZEN_OVERRIDE_SHAPES].sort(), FIXTURE.tableA.map((r) => r.shape).sort(), "Table A in the code equals the fixture");
  for (const row of FIXTURE.tableA) {
    const list = row.row === 1 ? routes.SHARED_WRITER_ROUTES : routes.OWN_CHECK_ROUTES;
    assert.ok(list.some((r) => r.command === row.route), row.shape + ": its route is a row " + row.row + " entry");
    assert.equal(row.writes === "history", Object.hasOwn(OVERRIDE_HISTORY_PATHS, row.shape), row.shape + ": writes the history exactly when it is a history path");
  }
  const runs = FIXTURE.tableA.map((row) => [row.route, flagsOf(row.shape, row.route)]);
  const byRoute = new Map();
  for (const [route, flags] of runs) if (flags.length > 0) byRoute.set(route, [...(byRoute.get(route) ?? []), flags[0]]);
  for (const [route, flags] of byRoute) {
    if (flags.length < 2) continue;
    for (let mask = 1; mask < 1 << flags.length; mask += 1) {
      const subset = flags.filter((_, i) => mask & (1 << i));
      if (subset.length >= 2) runs.push([route, subset]);
    }
  }
  runs.push(["verify", ["--allow-unpinned", "--accept-rollback"]]);
  assert.equal(runs.length, 19 + 4 + 1 + 1 + 1 + 1 + 1 + 1, "every shape, every combination, the mixed example");
  for (const [route, flags] of runs) {
    const s = await seamed("t16p", route, ARGS[route](flags), { history: route !== "migrate" });
    const label = route + " " + flags.join(" ");
    // MR-464: on Windows the plan is the point here (some shapes' arguments are refused before A's check): planned and tried.
    assertRaisedOrPlanned(label, { trace: s.trace.filter((x) => x.kind !== "cgroup-read"), command: route });
  }
});

test("the start step's plan reads --version as the command does: none beside it, the ordinary plan when it stands behind a \"--\"", () => {
  const rotate = ["owner", "rotate-key", "--history", "/tmp/h.jsonl"];
  const plan = heapRaisePlan([...rotate, "--", "word"]);
  assert.equal(plan?.command, "owner rotate-key");
  assert.equal(heapRaisePlan([...rotate, "--version"]), undefined);
  assert.deepEqual(heapRaisePlan([...rotate, "--", "--version"]), plan);
});

test("T16 writing overrides, negative: every Table B shape runs with no restart and no refusal, as it does without the seams", async () => {
  const B = FIXTURE.tableB;
  const cases = [
    ...B.newHistory.map((shape) => [shape, "init", (h, dir) => ["init", "--history", join(dir, "new", "history.jsonl"), ...(shape === "init --no-require-on-open" ? ["--witness", URL9, "--verifier-key", "fake+00000000+AAAA"] : []), ...shape.split(" ").slice(1)], false]),
    ...B.recoverDryRun.map((shape) => [shape, "owner recover", [...shape.split(" "), "--reason", "T16"], true]),
    ...B.readOnly.map((shape) => {
      const words = shape.split(" "), at = words.findIndex((w) => w.startsWith("--")), command = words.slice(0, at), flags = words.slice(at);
      const extra = command[0] === "authorize" ? ["--actor", "bot", "--action", "read", "--resource", "doc:x"] : command[0] === "why" ? ["bot", "read", "doc:x"] : command.join(" ") === "export verify" ? ["/nonexistent-export.json"] : [];
      return [shape, command.join(" "), [...command, ...extra, ...flags], true];
    }),
  ];
  assert.equal(cases.length, 4 + 3 + 17);
  for (const [shape, route, args, history] of cases) {
    const s = await seamed("t16n", route, args, { history });
    assert.ok(noRestart(s.trace), shape + ": no restart");
    assert.notEqual(errorOf(s.r)?.code, "OWNER_WRITE_HEAP_TOO_SMALL", shape + ": no refusal");
    assert.ok(!s.trace.some((x) => x.kind === "check" && x.refused === true), shape + ": the check did not refuse");
    const plain = s.plain();
    assert.deepEqual([s.r.status, keys(s.r), errorOf(s.r)?.code ?? null], [plain.status, keys(plain), errorOf(plain)?.code ?? null], shape + ": as without the seams: " + s.r.stdout.slice(0, 300) + " | " + plain.stdout.slice(0, 300));
  }
});

test("T16 writing overrides, bad arguments: no plan, no restart; the usage error as without the seams", async () => {
  const bad = [["owner", "rotate-key", "--no-such-option"], ["owner", "rotate-key", "--owner-policy"], ["witness", "add", "--mode"], ["migrate", "--no-such-option"]];
  for (const args of bad) {
    assert.equal(heapRaisePlan([...args, "--history", "/tmp/h.jsonl"]), undefined, args.join(" ") + ": heapRaisePlan returns undefined");
    const s = await seamed("t16b", args.slice(0, 2).join(" "), args);
    assert.ok(noRestart(s.trace), args.join(" "));
    assert.deepEqual(s.trace.filter((x) => x.kind === "decision").map((d) => [d.outcome, d.why]), [["no raise needed", "no plan"]], args.join(" "));
    const plain = s.plain();
    assert.deepEqual([s.r.status, errorOf(s.r)?.code], [plain.status, errorOf(plain)?.code], args.join(" "));
  }
});

test("T16 writing overrides, source scan: every writing override the CLI declares is in Table A (or is an init shape of Table B, which creates a new history)", () => {
  const files = readdirSync(SRC).filter((f) => f.endsWith(".ts"));
  const constants = new Map();
  for (const f of files) for (const m of readFileSync(join(SRC, f), "utf8").matchAll(/\b([A-Z][A-Z_]+) = "([^"]+)"/g)) constants.set(m[1], m[2]);
  const value = (token) => token.startsWith('"') || token.startsWith(BACKTICK) ? token.slice(1, -1) : constants.get(token);
  const TRIPLE = new RegExp("\\[\\s*(\"[^\"]+\"|" + BACKTICK + "[^" + BACKTICK + "]+" + BACKTICK + ")\\s*,\\s*\"[^\"]+\"\\s*,\\s*(true|false)\\s*\\]", "g");
  const uses = [];
  for (const f of files) {
    const text = readFileSync(join(SRC, f), "utf8").split("\n").map((l) => l.replace(/\/\/.*$/, "")).join("\n");
    for (const m of text.matchAll(/\{\s*path:\s*"([^"]+)",\s*readOnly:\s*(true|false)\s*\}/g)) uses.push({ path: m[1], readOnly: m[2] === "true", at: f });
    for (const m of text.matchAll(/usesOf\(p, \[([\s\S]*?)\]\)(?:, (true|false))?\)?/g)) for (const pair of m[1].matchAll(/\[\s*("[^"]+"|[A-Z_]+)\s*,\s*"[^"]+"\s*\]/g)) uses.push({ path: value(pair[1]), readOnly: m[2] === "true", at: f });
    for (const m of text.matchAll(/withLogOverrides\(\w+, \[([\s\S]*?)\]\)/g)) for (const triple of m[1].matchAll(TRIPLE)) uses.push({ path: value(triple[1]), readOnly: triple[2] === "true", at: f });
  }
  assert.ok(uses.length >= 30, "the scan finds the CLI's override uses: " + uses.length);
  for (const u of uses) assert.ok(typeof u.path === "string", "every use resolves to a path: " + JSON.stringify(u));
  for (const u of uses.filter((x) => x.path.includes(TEMPLATE))) assert.equal(u.readOnly, true, u.path + ": a per-command template is read-only");
  const writing = uses.filter((u) => !u.readOnly || (!u.path.includes(TEMPLATE) && Object.hasOwn(OVERRIDE_HISTORY_PATHS, u.path)));
  const allowed = new Set([...FIXTURE.tableA.map((r) => r.shape), ...FIXTURE.tableB.newHistory]);
  assert.deepEqual([...new Set(writing.map((u) => u.path))].filter((p) => !allowed.has(p)).sort(), [], "writing overrides absent from Table A");
  assert.deepEqual(FIXTURE.tableA.map((r) => r.shape).filter((s) => !writing.some((u) => u.path === s)).sort(), [], "every Table A shape is declared in the source");
});
