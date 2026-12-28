// The early heap refusal on every owner-write route (Astra 20261123T011439Z item 3; the Coordinator 20261123T014805Z fix 2):
// the guard comes before the route's first whole-history open, and a dry run or a read stays as it was. A source scan lists
// every CLI command: an owner-write route is guarded by its own refuseOwnerWriteHeap call before its first open, or its first
// open is a guarded helper (write, openWriter, historyOverrideContext), or it creates a new history; a new owner-write route
// without the guard fails here. Then, on a 1 MiB history in a process whose heap is under every line: one direct writer and
// the read-before-write routes are refused with nothing written; the dry runs and reads run as before.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { isolateHome } from "./support/home-env.mjs"; // MR-464: status writes a briefing, refusals write records
import { baseHistory, copyFixture, MiB } from "../../core/test/support/f5-fixture.mjs";

isolateHome(); // before env below copies this process's environment; holds also when the file is started without the runner

const SRC = fileURLToPath(new URL("../src/", import.meta.url));
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));

const START = /^(?:export )?const \w+ = command\(\s*"([^"]+)"/;
const HANDLER = /async \(p[^)]*\)\s*=>\s*\{\s*$/;
const DECL = /^(?:export )?(?:async )?function\*? (\w+)|^(?:export )?(?:const|let) (\w+)\b/;
// A write: an owner write, a session-signed write, or a rotation-batch write (the Coordinator's ruling 20261123T033737Z).
const WRITE = /(?<![.\w])write\(g\b|(?<![.\w])(?:openWriter|openOwnerReader|openLocalOwner|withExclusiveWriter|migrateHistory|createLocalOwner|cosignReaderPin|historyOverrideContext|recordRefusal|dutyWriter|openLocalRuntime|quarantineRotationBatch|repairRotationBatch|verifyPortable|playScenario)\(|\.repin\(|(?<![.\w])context\(p, g, "write"\)|flag\(p, "accept-rollback"\)|(?<![."\w])acceptRollback\b/;
// A whole-history open (any mode).
const OPEN = /(?<![.\w])(?:openReader|openOwnerReader|openHistoryStore|historyOverrideContext|openWriter|openLocalOwner|migrateHistory|withContinuityDirectoryCopy|reportHistoryLines|verifyPortable|context|quarantineRotationBatch|repairRotationBatch|inspectRotationBatch|recordRefusal|verifyHistoryAsync|verifyHistoryWithWitnesses)\(|(?<![.\w])write\(g\b/;
const HELPERS = ["write(g", "openWriter(", "historyOverrideContext("];
const GUARD = /(?<![.\w])refuseOwnerWriteHeap(?:For)?\(/;

/** Each file's routes (the command(...) calls) and its other top-level declarations, with numbered, comment-free lines. */
const ADDED = new Map(); // contrast rows only: text put after a source file's own
function chunks(file) {
  const lines = (readFileSync(join(SRC, file), "utf8") + (ADDED.get(file) ?? "")).split("\n");
  const marks = lines.flatMap((l, i) => { const m = START.exec(l); if (m) return [{ i, name: m[1], route: true }]; const d = DECL.exec(l); return d ? [{ i, name: d[1] ?? d[2], route: false }] : []; });
  return marks.map((s, k) => {
    let end = k + 1 < marks.length ? marks[k + 1].i : lines.length;
    if (s.route) {
      // The route is the command(...) call: to the handler's closing line at the handler's indent, or, for a
      // one-expression handler (doctor), to the line that closes the call.
      const h = lines.findIndex((l, j) => j >= s.i && j < end && HANDLER.test(l));
      const close = h === -1 ? lines.findIndex((l, j) => j >= s.i && /\);\s*$/.test(l))
        : lines.findIndex((l, j) => j > h && new RegExp("^" + /^ */.exec(lines[h])[0] + "\\}\\);?\\s*$").test(l));
      end = close + 1;
    }
    const body = lines.slice(s.i, end).map((text, j) => ({ text: text.replace(/\/\/.*$/, ""), line: s.i + j + 1 }));
    return { ...s, file, body };
  });
}
/** What comes before a chunk's first whole-history open: its own guard, a guarded helper, or nothing. */
function classify(c, forceWrite = false) {
  const lines = c.route ? c.body : c.body.slice(1); // a declaration's own name is not a call
  const first = (re) => lines.find((l) => re.test(l.text));
  const open = first(OPEN), guard = first(GUARD), at = (l) => c.file + ":" + l.line;
  if ((!forceWrite && !first(WRITE)) || !open) return { kind: "read" }; // no write, or no whole-history open of its own
  if (guard && (!open || guard.line < open.line)) return { kind: "guard", at: at(guard), firstOpen: open && at(open) };
  const opened = open === undefined ? undefined : open.text.slice(open.text.search(OPEN)).replace(/^[^\w]/, "");
  const helper = opened === undefined ? undefined : HELPERS.find((name) => opened.startsWith(name));
  if (helper) return { kind: "helper", at: at(open), helper };
  return { kind: "unguarded", at: open ? at(open) : at(lines[0] ?? c.body[0]) };
}
const sources = () => readdirSync(SRC).filter((f) => f.endsWith(".ts")).sort();
const scanRoutes = () => sources().flatMap(chunks).filter((c) => c.route).map((c) => ({ name: c.name, file: c.file, body: c.body, ...classify(c) }));
// The writer's own open and the override context have no write call in them but open for writes: checked as writes.
const WRITER_OPENS = new Set(["openOwnerReader", "historyOverrideContext"]);
const scanHelpers = () => sources().flatMap(chunks).filter((c) => !c.route).map((c) => ({ name: c.name, file: c.file, body: c.body, ...classify(c, WRITER_OPENS.has(c.name)) })).filter((c) => c.kind !== "read");

const EXPECTED = {
  guard: ["verify", "repin", "migrate", "session admit", "owner recover", "witness remove", "anchor", "upgrade", "dispositions record", "dispositions repair", "checkpoint cosign",
    "authorize", "duty activate", "duty dispose", "duty contest", "quarantine rotation-batch", "repair rotation-batch"],
  helper: ["agent create", "agent terminate", "role create", "appoint", "unappoint", "succession declare", "succeed", "epoch advance", "grant", "delegate", "prohibit", "revoke",
    "owner rotate-key", "owner commit-next-key", "owner export-key-events", "witness add", "witness sync", "budget declare", "budget update", "budget close",
    "checkpoint create", "checkpoint ensure", "counterparty register", "counterparty retire", "counterparty rotate"],
};
/** Write routes with no guard of their own, each with its reason. A write route that is neither guarded nor here fails. */
const EXEMPT_ROUTES = {
  "init": "creates a new history: no existing history is opened before the write",
  "duty describe": "builds the session writer only to describe a duty policy: it appends nothing",
};
/** Helpers (outside the routes) that open the whole history for a write without a guard of their own, each with its reason. */
const EXEMPT_HELPERS = {
  "openOwnerReader": { reason: "the writer's own open: every caller has guarded first", callersGuarded: true },
  "verifyPortable": { reason: "verify --accept-rollback's re-pin: verify guards --accept-rollback before calling it", callersGuarded: true },
  "recordRefusal": { reason: "authorize --record-refusal's append: authorize guards --record-refusal before calling it", callersGuarded: true },
  "playScenario": { reason: "the demo's scenario writes only the new history it creates in the demo's own temporary directory", callersGuarded: false },
  "demo": { reason: "the demo command (not a command(...) route): plays the scenario into a new history in its own temporary directory, then reads it", callersGuarded: false },
};
// finishEarlierKeyChange opens the history first through write(), which checks the heap before it reads; it records only the owner key
// change already prepared. Two commands call it: owner rotate-key, whose first open is a guarded helper, and owner recover, which guards first.
const EXPECTED_HELPERS = { guard: ["openWriter", "historyOverrideContext"], helper: ["write", "withLogOverrides", "finishEarlierKeyChange"] };

/** Every call of a helper outside its own declaration comes after a guard: in a guarded route or a guarding helper. */
function callersGuarded(name, routes, helpers) {
  const call = new RegExp("(?<![.\\w])" + name + "\\(");
  const holders = [...routes, ...helpers, ...sources().flatMap(chunks).filter((c) => !c.route)];
  const calls = [];
  for (const c of routes.concat(sources().flatMap(chunks).filter((h) => !h.route && h.name !== name))) {
    for (const l of c.body) if (call.test(l.text)) {
      const own = c.route ? routes.find((r) => r.name === c.name && r.file === c.file) : classify(c, WRITER_OPENS.has(c.name));
      const guardLine = c.body.find((b) => GUARD.test(b.text))?.line;
      calls.push({ in: c.name, at: c.file + ":" + l.line, guarded: guardLine !== undefined && guardLine < l.line && own.kind === "guard" });
    }
  }
  void holders;
  return calls;
}

test("source scan: every whole-history open for a write is guarded first or on a named exemption with its reason", (t) => {
  const routes = scanRoutes(), helpers = scanHelpers();
  const routeNames = (kind) => routes.filter((r) => r.kind === kind).map((r) => r.name).sort();
  const unguarded = routes.filter((r) => r.kind === "unguarded" && !Object.hasOwn(EXEMPT_ROUTES, r.name)).map((r) => r.name + " at " + r.at);
  assert.deepEqual(unguarded, [], "write routes whose first whole-history open has no guard before it and no named exemption");
  assert.deepEqual(routeNames("unguarded"), Object.keys(EXEMPT_ROUTES).sort(), "each route exemption names a write route that is otherwise unguarded");
  for (const kind of Object.keys(EXPECTED)) assert.deepEqual(routeNames(kind), [...EXPECTED[kind]].sort(), kind + " routes");
  assert.ok(routeNames("read").length > 20 && ["status", "cosign", "inspect rotation-batch"].every((n) => routeNames("read").includes(n)), "the other commands write no history");
  const helperNames = (kind) => helpers.filter((h) => h.kind === kind).map((h) => h.name).sort();
  assert.deepEqual(helperNames("unguarded"), Object.keys(EXEMPT_HELPERS).sort(), "helpers that open for a write without their own guard are exactly the named exemptions");
  for (const kind of Object.keys(EXPECTED_HELPERS)) assert.deepEqual(helperNames(kind), [...EXPECTED_HELPERS[kind]].sort(), kind + " helpers");
  for (const [name, { callersGuarded: must }] of Object.entries(EXEMPT_HELPERS)) {
    if (!must) continue;
    const calls = callersGuarded(name, routes, helpers);
    assert.ok(calls.length > 0, name + " has callers");
    assert.deepEqual(calls.filter((c) => !c.guarded), [], name + ": every caller has guarded before the call");
  }
  // The helper that finishes an earlier owner key change belongs to two commands. owner recover calls it after its own guard; owner rotate-key
  // has no guard line of its own (the helper's write() checks the heap), so this scan can't call its two calls guarded.
  assert.deepEqual(helpers.filter((h) => h.name === "finishEarlierKeyChange").map((h) => h.file), ["owner-commands.ts"]);
  const finishing = callersGuarded("finishEarlierKeyChange", routes, helpers);
  assert.deepEqual([...new Set(finishing.map((c) => c.in))].sort(), ["owner recover", "owner rotate-key"]);
  assert.deepEqual(finishing.filter((c) => c.in === "owner recover").map((c) => c.guarded), [true], "owner recover guards before the call");
  for (const r of routes.filter((r) => r.kind !== "read")) t.diagnostic(r.name + " | " + (Object.hasOwn(EXEMPT_ROUTES, r.name) ? "exempt: " + EXEMPT_ROUTES[r.name] : r.kind) + " | " + r.at + (r.helper ? " " + r.helper : ""));
  for (const h of helpers) t.diagnostic("helper " + h.name + " | " + (Object.hasOwn(EXEMPT_HELPERS, h.name) ? "exempt: " + EXEMPT_HELPERS[h.name].reason : h.kind) + " | " + h.at + (h.helper ? " " + h.helper : ""));
  // The guarded helpers guard before they open anything.
  const firstAt = (body, re) => body.slice(1).find((l) => re.test(l.text))?.line ?? Infinity;
  const openWriter = functionBody("history.ts", "export async function openWriter(");
  assert.ok(firstAt(openWriter, GUARD) < firstAt(openWriter, /openOwnerReader\(|openReader\(|openHistoryStore\(/), "openWriter guards first");
  const write = functionBody("history.ts", "export const write = ");
  assert.equal(write.find((l) => /openWriter\(|openReader\(|openHistoryStore\(/.test(l.text))?.text.trim().startsWith("const w = await openWriter("), true, "write opens through openWriter");
  const context = functionBody("overrides.ts", "export async function historyOverrideContext(");
  assert.ok(firstAt(context, GUARD) < firstAt(context, /overrideContextState|openHistoryStore\(|withContinuityDirectoryCopy\(/), "the override context guards first");
});

test("source scan, contrast: another helper that opens for a write, and another caller of finishEarlierKeyChange, are both found", () => {
  ADDED.set("doctor.ts", "\nasync function another(g: Global) {\n  return write(g, async (w) => w);\n}\nasync function outside(g: Global) {\n  return finishEarlierKeyChange(g, false, undefined);\n}\n");
  try {
    const routes = scanRoutes(), helpers = scanHelpers();
    assert.deepEqual(helpers.filter((h) => h.kind === "helper").map((h) => h.name).sort(), [...EXPECTED_HELPERS.helper, "another"].sort());
    assert.deepEqual([...new Set(callersGuarded("finishEarlierKeyChange", routes, helpers).map((c) => c.in))].sort(), ["outside", "owner recover", "owner rotate-key"]);
  } finally { ADDED.clear(); }
});

/** The body of a top-level function in a source file, with line numbers. */
function functionBody(file, signature) {
  const lines = readFileSync(join(SRC, file), "utf8").split("\n");
  const start = lines.findIndex((l) => l.startsWith(signature));
  const end = lines.findIndex((l, j) => j > start && /^(\};?|\}\);?)\s*$/.test(l));
  return lines.slice(start, end + 1).map((text, j) => ({ text: text.replace(/\/\/.*$/, ""), line: start + j + 1 }));
}

const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" };
const run = (node, args) => spawnSyncBounded(process.execPath, [...node, BIN, ...args], { encoding: "utf8", input: "", timeout: 120_000, env });
const heapLimitMiB = (oldSpaceMiB) => Math.floor(Number(spawnSync(process.execPath, ["--max-old-space-size=" + oldSpaceMiB, "-p",
  "require('node:v8').getHeapStatistics().heap_size_limit"], { encoding: "utf8" }).stdout.trim()) / 2 ** 20);
const listing = (dir) => readdirSync(dir).sort().map((name) => { const s = statSync(join(dir, name)); return [name, s.size, s.mtimeMs, createHash("sha256").update(readFileSync(join(dir, name))).digest("hex")]; });

test("under every line: a direct writer and the read-before-write routes are refused, nothing written; dry runs and reads run as before", async () => {
  const { ownerWriteHeapNeedMiB } = await import("../dist/history.js");
  let clock = Date.now();
  const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), "f5-q-routes-")));
  const { historyFile } = await baseHistory(join(root, "base"), 1 * MiB, { now: () => (clock += 1) });
  const bytes = statSync(historyFile).size;
  const writes = {
    "agent create": ["agent", "create", "bot-heap"],
    "upgrade": ["upgrade", "--to", "2.4", "--yes"],
    "anchor": ["anchor"],
    "anchor --abandon": ["anchor", "--abandon", "attempt-1", "--reason", "heap control"],
    "repin": ["repin"],
    "session admit": ["session", "admit", "s-heap", "--agent", "bot", "--epoch", "0", "--key", "k-heap", "--expires", "2030-01-01T00:00:00Z", "--credential", "0x" + "11".repeat(32)],
    "checkpoint cosign": ["checkpoint", "cosign"],
    "verify --accept-rollback": ["verify", "--accept-rollback"],
    "dispositions record": ["dispositions", "record"],
    "dispositions repair": ["dispositions", "repair", "--reason", "heap control"],
    "witness remove": ["witness", "remove", "http://127.0.0.1:9"],
  };
  // SPEC-HEAP-SELF-RAISE-05: the lowest need among the routes run here (each is unmeasured: the highest measured need plus the
  // margin), so every one is refused; the measured rotation's need at 1 MiB leaves too little old space to load the command.
  const lowest = Math.min(...[...Object.keys(writes), "migrate"].map((label) => ownerWriteHeapNeedMiB(bytes, label.split(" --")[0])));
  const oldSpace = lowest - (heapLimitMiB(64) - 64) - 4;
  assert.ok(heapLimitMiB(oldSpace) < lowest);
  const small = ["--max-old-space-size=" + oldSpace];
  for (const [label, args] of Object.entries(writes)) {
    const dir = join(root, label.replace(/[^a-z]+/g, "-"));
    const copy = copyFixture(join(root, "base"), dir);
    const before = listing(dir);
    const r = run(small, [...args, "--history", copy, "--json"]);
    assert.notEqual(r.status, 0, label + ": " + r.stdout + r.stderr);
    assert.equal(JSON.parse(r.stdout).error?.code, "OWNER_WRITE_HEAP_TOO_SMALL", label + ": " + r.stdout + r.stderr);
    assert.deepEqual(listing(dir), before, label + ": the history and every side file are unchanged");
  }
  const migrateDir = join(root, "migrate");
  const source = copyFixture(join(root, "base"), migrateDir);
  const beforeMigrate = listing(migrateDir);
  const m = run(small, ["migrate", source, join(migrateDir, "migrated.jsonl"), "--json"]);
  assert.equal(JSON.parse(m.stdout).error?.code, "OWNER_WRITE_HEAP_TOO_SMALL", "migrate: " + m.stdout + m.stderr);
  assert.deepEqual(listing(migrateDir), beforeMigrate, "migrate: no target written, the source unchanged");
  const reads = { "upgrade --dry-run": ["upgrade", "--to", "2.4", "--dry-run"], "verify": ["verify"], "dispositions record --dry-run": ["dispositions", "record", "--dry-run"], "status": ["status"] };
  for (const [label, args] of Object.entries(reads)) {
    const dir = join(root, "read-" + label.replace(/[^a-z]+/g, "-"));
    const copy = copyFixture(join(root, "base"), dir);
    const roomy = run([], [...args, "--history", copy, "--json"]);
    const r = run(small, [...args, "--history", copy, "--json"]);
    assert.doesNotMatch(r.stdout + r.stderr, /OWNER_WRITE_HEAP_TOO_SMALL|heap out of memory/i, label);
    assert.deepEqual([r.status, Object.keys(JSON.parse(r.stdout)).sort()], [roomy.status, Object.keys(JSON.parse(roomy.stdout)).sort()], label + ": as with Node's default heap");
  }
});
