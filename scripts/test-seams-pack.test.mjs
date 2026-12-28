// TEST-SEAMS-01: the packed packages hold no live test seam, and the test condition cannot make one live.
//   node --test scripts/test-seams-pack.test.mjs        (after `pnpm -r build`; needs npm and tar, plus the pinned pnpm on macOS and Linux)
// Packs core, mcp-gateway and anchor-outbox (and the workspace packages they depend on) with `npm pack`, installs the tarballs
// into a temporary node_modules (third-party dependencies are linked from the workspace, so no registry is needed), and then:
//   - each tarball holds dist/seams-inert.js and nothing under test/ or src/ (no live module, no hook);
//   - with --conditions=irontrellis-test, and with NODE_OPTIONS=--conditions=irontrellis-test, each package FAILS to load
//     (ERR_MODULE_NOT_FOUND naming test/support/seams-live.mjs): nothing live or partly live loads;
//   - without the condition each loads; the test-only subpaths are not exported; a directly reached dist/seams-inert.js
//     holds only `SEAMS_LIVE === false` and frozen, empty, null-prototype objects or undefined (Astra-Sec 131736Z
//     finding 1: a polluted Object.prototype adds nothing to them);
//   - an outside package cannot import `#test-seams` (it is the package's own import map);
//   - no published entry opens a format-1 writer, with no mark or a forged one: `{ undefined: true }`, a Symbol.for key, a
//     fresh symbol with the mark's description, or a Proxy (Astra-Sec 20261109T100202Z, condition 2); and no writer exported
//     by ANY packed module, reached by its file path past "exports" (dist/store.js, dist/internal-format1.js …), does either
//     (Astra-Sec 131736Z finding 2);
//   - with Object.prototype poisoned with every seam property before anything loads, no seam callback fires, no connector or
//     platform is taken from it and no synthetic opener is captured; and no packed module reads a seam other than by
//     its own property (Astra-Sec 131736Z finding 1).
// Every child process is started without NODE_OPTIONS, so running this file under scripts/with-test-seams.mjs changes nothing.
import test from "node:test";
import { registerAccountPackRows } from "./account-pack-rows.mjs";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CONDITION = "irontrellis-test";
const WITH_SEAMS = ["core", "mcp-gateway", "anchor-outbox", "cli", "hooks"];
const env = { ...Object.fromEntries(Object.entries(process.env).filter(([k]) => k !== "NODE_OPTIONS")), NODE_DISABLE_COMPILE_CACHE: "1" }; // npm would leave its compile cache in TMPDIR
// Every property a production call site reads from a seam object (src/seams-inert.ts of the five packages).
const SEAM_NAMES = ["attestation", "witness", "hook", "count", "connector", "platform", "storageGeneration", "registerSyntheticOpener", "register",
  "envValue", "beforeCheckpoint", "skip", "legacy", "beforeLockedAccept", "afterIdentityCheck", "afterIdentity", "beforeRecheck", "afterRead", "listed", "opened", "beforeUnlink",
  "maxFrames", "windowMs", "frameClock",
  // WITNESS_CLOCK (MR-212, MR-217): the witness session's monotonic and wall clocks, and the report of each answer it records.
  "mono", "wall", "learned",
  // HOST_LEASE (MR-221 M1, M2): acquireHostLease's step hook and the forced Windows open-file replace proof.
  "at", "replaceRefused",
  // HOST_LEASE.place (MR-224 N6): this process's own place, replaced for the tests of the "none" and "unreadable" rules.
  "place",
  // The remaining HOST_LEASE properties in the TS-PACK-8 inventory.
  "beforeSync", "exposePlaceMatches", "holder", "volume",
  // EARLY_READER (MR-221 L4): the early reader's unfinished-frame wait and the hook before each server/discover answer.
  "frameTimeoutMs", "beforeAnswer",
  // PACK_STEPS (B2 step 3): the crash point after each durable pack step.
  "after",
  // RECORD_LOOKUP (B3 §16): the resolver's between-steps point (WALK uses the same name).
  "between",
  // WALK (snapshot /2, CHOICES-05): forces route A (private ancestry) on Linux.
  "ancestry",
  // WALK.chunks (D26, 77ba69c): replaces the chunks a held-file reader hands on, for the snapshot copy-identity tests.
  "chunks",
  // H2_TRACE (Astra, H2 line): the trace recorder and the await hook.
  "record", "awaitHook",
  // HISTORY_READS: metadata-only logical entries and exact host brackets.
  "beginEntry", "settleEntry", "enterHost", "leaveHostContext", "settleHost",
  // CLOSE_BUDGET (PCQ-200-01): each close-budget checkpoint, and the forced expiry for the sweep.
  "observe",
  // Real host policy port also uses ownSeam: poison it to catch inherited callbacks.
  "readMinimumPolicy",
  // LEDGER (MEM-01 Stage 2, fcda19d; onCapture from a99efbb): the owner memory ledger's step switches, dense audit, stamp
  // start and capture counter.
  "steps", "denseAudit", "stampStart", "onCapture",
  // LEDGER.sealCounterStart (MEM-01 3B commit 4d): where a stage-3A ledger's seal phase token and each seal entry's write
  // counter start, so the overflow rows (core seal-3b-r02-overflow.test.mjs) reach both guards.
  "sealCounterStart",
  // LEDGER.orderKeySalt (MEM-01 3B commit 7): a stage-3A logical index's order-key salt, seen or fixed by the order-key
  // tests (core entity-runtime-3b-r06-order-key.test.mjs).
  "orderKeySalt",
  // LEDGER.residentRowBytes (MEM-01 3B commit 8): the size of a stage-3A owner's resident arena, set by the resident-tier
  // tests (core entity-runtime-3b-r08-resident*.test.mjs) and by older rows that pin the physical path.
  "residentRowBytes",
  // ALLOCATION_ORIGINS (MEM-01 3A, 7e50206): the record of dedicated stores, written by the staging-buffer helpers and read
  // by stage-3A ledgers and the Gateway's borrow check.
  "add", "has",
  // OVERRIDE_PLAN (the CLI, F5; the Coordinator's rulings 20261123T044914Z, T055453Z, T072701Z Q3 and T083826Z R2): the override
  // plan's move points, the anchor signer wrapper and the injected failure of a superseded mark.
  "afterPlan", "beforeAuthoritativeOpen", "anchorSigner", "beforeDisclosure", "beforeRecoveryOpen", "beforeSupersede",
  // HEAP_START (SPEC-HEAP-SELF-RAISE-05 4.8; startOptionsVerified since Astra-Sec finding 3): the heap step's figures, the
  // control-group root, its trace and the start-options flag.
  "defaultHeapLimitMiB", "totalMemoryBytes", "constrainedMemoryBytes", "cgroupRoot", "trace", "startOptionsVerified",
  // LEDGER's memory observation (FIX-MEMCAPS-01 with w2's observer; MemoryObservation in core memory-observation-types.ts): the
  // staging-poll audit, the buffer and commit observers, the facts-pass observer and the test budgets.
  "auditStagingPolls", "buffers", "commit", "pass", "budgets",
  // MEMORY_PHASE (the Gateway, FIX-MEMCAPS-01 with w2's observer): the command scope's observer, the Core owner's end and the
  // complete command lists' counts.
  "scope", "ownerEnd", "lists",
  // TAIL_TIMING (Core, STEP-1 M7 and design r4 section 4, Astra 20261214T151704Z): completeTail's timing record, one per call.
  "tail"];
const SEAM_OBJECTS = ["POST_APPEND", "STORE_CUT", "STORE_COUNTERS", "AGENT_CONNECTOR", "RECONCILE_STORAGE", "ANCHOR_OUTBOX", "WITNESS_OBSERVED",
  // WITNESS_CLOCK (MR-212, MR-217): the witness session's clocks, replaced by the load-proof witness tests.
  "WITNESS_CLOCK",
  "TEST_ENV", "KEY_CHANGE", "CHECKPOINT_PLACEMENT", "STORE_ACCEPT", "VERIFY_IDENTITY", "TEST_HOOKS", "IDENTITY",
  // RECOVER_STORAGE (version set 2.4, Astra-Sec 20261110T061611Z): the recover-storage decision-point seam for the race tests.
  "RECOVER_STORAGE",
  // BARRIER_LISTING (B2-PACKING-04 §7.1): counts the entries each barrier listing returns, for the bounded-listing contrast.
  "BARRIER_LISTING",
  // UPSTREAM_RATE (GATEWAY-RATE-01, ff91c9f): the frame window's maxFrames, windowMs and frameClock for the rate tests.
  "UPSTREAM_RATE",
  // PACK_STEPS (B2 step 3, B2-PACKING-06 §8): a crash after each durable step of a pack batch and of its recovery.
  "PACK_STEPS",
  // RECORD_LOOKUP (B3 §16): runs code between a resolver's look, list and entry steps.
  "RECORD_LOOKUP",
  // CLOSE_BUDGET (PCQ-200-01): observes each pack-at-close checkpoint and can force one past the deadline.
  "CLOSE_BUDGET",
  // WALK (snapshot /2, SNAPSHOT2-CHOICES-05): route A forced on Linux, and a hook before each post-copy confirmation.
  "WALK",
  // H2_TRACE (Astra, H2 line): core and gateway each publish a separate inert H2_TRACE object; only their unpublished live
  // test modules share one trace/hook for boundary ordering.
  "H2_TRACE", "HISTORY_READS",
  // LEDGER (MEM-01 Stage 2, fcda19d) and ALLOCATION_ORIGINS (MEM-01 3A, 7e50206): Core's memory-ledger seams.
  "LEDGER", "ALLOCATION_ORIGINS",
  // OVERRIDE_PLAN (the CLI, F5): the override plan's test points (afterPlan, beforeAuthoritativeOpen, anchorSigner,
  // beforeDisclosure, beforeRecoveryOpen, beforeSupersede).
  "OVERRIDE_PLAN",
  // HEAP_START (Core, SPEC-HEAP-SELF-RAISE-05 4.8): the heap step's seams.
  "HEAP_START",
  // MEMORY_PHASE (the Gateway, FIX-MEMCAPS-01 with w2's observer): the command scope's memory-phase observer.
  "MEMORY_PHASE",
  // HOST_LEASE (the Gateway, MR-221 M1 and M2): the host lease's step hook and the forced open-file replace proof.
  "HOST_LEASE",
  // EARLY_READER (the Gateway, MR-221 L4): the early reader's frame wait and answer hook.
  "EARLY_READER",
  // TAIL_TIMING (Core, STEP-1 M7, design r4 section 4): completeTail's timing, off unless a test or measurement sets it.
  "TAIL_TIMING",
  // HOOK_TIMING (the hooks package, STEP-1 M7 and G7, Astra 20261214T155335Z): the hook's own origins, session-wait decisions and
  // wakes, and the guard front's entry and delivery, off unless a test or measurement sets it.
  "HOOK_TIMING"];
// Separate inert objects per package: Core 18 (LEDGER and ALLOCATION_ORIGINS since MEM-01, HEAP_START since HEAP-B, WITNESS_CLOCK since MR-217, TAIL_TIMING since the rc.3.3 M7 measurement), Gateway 13
// (MEMORY_PHASE since FIX-MEMCAPS-01, found missing here by the rc3-full-01 Linux pre-run, 27 Nov 2026; HOST_LEASE and EARLY_READER since MR-221),
// anchor-outbox 1, hooks 1 (HOOK_TIMING, the rc.3.3 M7 measurement), CLI 3 (OVERRIDE_PLAN since F5; found missing here by the gate1 pre-run gateH4, 23 Nov 2026; HEAP_START found
// missing by HEAP-B's full gate heapb2, 25 Nov 2026).
const INERT_OBJECTS = 36;

const workspace = new Map(); // package name → directory
for (const dir of readdirSync(join(ROOT, "packages"))) {
  const file = join(ROOT, "packages", dir, "package.json");
  if (existsSync(file)) workspace.set(JSON.parse(readFileSync(file, "utf8")).name, join(ROOT, "packages", dir));
}
const nameOf = (dir) => JSON.parse(readFileSync(join(ROOT, "packages", dir, "package.json"), "utf8")).name;
const SEAMED = WITH_SEAMS.map(nameOf);

const TMP = mkdtempSync(join(realpathSync(tmpdir()), "irontrellis-seams-pack-"));
test.after(() => rmSync(TMP, { recursive: true, force: true }));
const NM = join(TMP, "node_modules"), TARBALLS = join(TMP, "tarballs");
mkdirSync(NM); mkdirSync(TARBALLS);
writeFileSync(join(TMP, "package.json"), JSON.stringify({ name: "seams-consumer", private: true, type: "module" }));

// Pack the seamed packages and the workspace packages they need; link everything else from the workspace's install.
const contents = new Map(); // package name → packed paths
const pending = [...SEAMED], done = new Set();
while (pending.length > 0) {
  const name = pending.shift();
  if (done.has(name)) continue;
  done.add(name);
  const dir = workspace.get(name);
  const packed = JSON.parse(execFileSync("npm", ["pack", "--json", "--ignore-scripts", "--pack-destination", TARBALLS], { cwd: dir, env, encoding: "utf8" }));
  const tgz = join(TARBALLS, packed[0].filename);
  if (name === "@ramex-labs/irontrellis-hooks" && (process.platform === "darwin" || process.platform === "linux")) {
    registerAccountPackRows(dir, tgz, env);
  }
  contents.set(name, execFileSync("tar", ["-tzf", tgz], { encoding: "utf8" }).split("\n").filter(Boolean).map((p) => p.replace(/^package\//, "")));
  const unpack = join(TMP, "unpack", name.replace("/", "__"));
  mkdirSync(unpack, { recursive: true });
  execFileSync("tar", ["-xzf", tgz, "-C", unpack]);
  const target = join(NM, ...name.split("/"));
  mkdirSync(dirname(target), { recursive: true });
  renameSync(join(unpack, "package"), target);
  const manifest = JSON.parse(readFileSync(join(target, "package.json"), "utf8"));
  for (const dep of Object.keys({ ...manifest.dependencies, ...manifest.optionalDependencies })) {
    if (workspace.has(dep)) { pending.push(dep); continue; }
    const link = join(NM, ...dep.split("/"));
    if (existsSync(link)) continue;
    // Both a package-local pnpm link and a retained workspace-root link are
    // normal Node resolution locations. This checkout uses the latter.
    const from = [join(dir, "node_modules", ...dep.split("/")), join(ROOT, "node_modules", ...dep.split("/"))].find(existsSync);
    if (from === undefined) continue; // an optional dependency the workspace did not install
    mkdirSync(dirname(link), { recursive: true });
    symlinkSync(realpathSync(from), link, "dir");
  }
}

const node = (args, extraEnv = {}) => spawnSync(process.execPath, args, { cwd: TMP, env: { ...env, ...extraEnv }, encoding: "utf8", timeout: 120_000 });
const script = (name, text) => { writeFileSync(join(TMP, name), text); return name; };
const json = (r, what) => { assert.equal(r.status, 0, `${what}: exit ${r.status}\n${r.stderr}`); return JSON.parse(r.stdout.trim().split("\n").at(-1)); };

test("TS-PACK-1: each tarball holds dist/seams-inert.js and no test/ or src/ file (no live module, no hook)", () => {
  for (const name of SEAMED) {
    const paths = contents.get(name);
    assert.ok(paths.includes("dist/seams-inert.js"), `${name}: dist/seams-inert.js packed`);
    assert.deepEqual(paths.filter((p) => /^(test|src)\//.test(p) || /seams-live|internal\.(js|d\.ts)$/.test(p)), [], `${name}: nothing test-only packed`);
    const manifest = JSON.parse(readFileSync(join(NM, ...name.split("/"), "package.json"), "utf8"));
    assert.equal(manifest.imports["#test-seams"][CONDITION], "./test/support/seams-live.mjs");
    assert.equal(existsSync(join(NM, ...name.split("/"), "test")), false, `${name}: no test/ directory installed`);
  }
});

const loadAll = script("load-all.mjs", `const out = {};
for (const s of ${JSON.stringify(SEAMED)}) { try { await import(s); out[s] = "LOADED"; } catch (e) { out[s] = (e.code ?? "") + " " + e.message; } }
console.log(JSON.stringify(out));
`);

for (const [how, args, extraEnv] of [["--conditions", [`--conditions=${CONDITION}`, loadAll], {}], ["NODE_OPTIONS", [loadAll], { NODE_OPTIONS: `--conditions=${CONDITION}` }]]) {
  test(`TS-PACK-2 (${how}): with the test condition every packed package fails to load: ERR_MODULE_NOT_FOUND naming test/support/seams-live.mjs`, () => {
    const out = json(node(args, extraEnv), how);
    for (const name of SEAMED) assert.match(out[name], /^ERR_MODULE_NOT_FOUND .*test\/support\/seams-live\.mjs/, `${name}: ${out[name]}`);
  });
}

// The runtime symbols of the private Gateway bridge (@ramex-labs/irontrellis/internal-memory/gateway), each one consumed by
// packages/mcp-gateway/src. A symbol joins only with the Gateway file that imports it and the reason.
const GATEWAY_BRIDGE = ["CompactAnchorJsonText", "EngineError", "InspectMetadataWork", "InspectSequenceSet", "IronTrellisError", "OwnerMemoryLedger",
  "assembleExperimentalOrdinaryCommandMemory", "assertHistoryFactsMayOpen", "captureAdmittedCallsInput", "captureData", "capturePositionPage",
  "capturePositions", "captureRecordReadSelector", "contentHash", "createHistoryFactsQueries", "enterOrdinaryReaderTenure", "entityRuntime",
  "finishCommandMemoryReport", "finishOrdinaryMemoryReport", "identifier", "inspectMinimumPolicyMetadata", "inspectMinimumPolicyPath",
  "inspectMinimumPolicyReadFailure", "judgeInspectReplay", "openCombinedReplaySession", "openHeldHistoryFacts", "openInspectAnchorBacking",
  "openOfflineFactsWitnessSession", "openOrdinaryHeldReplay", "openPreparedFactsReplay", "parseInspectMinimumPolicy", "parseInspectPin",
  "parseInspectWitnessReadEvidence", "parseInspectWitnessReadParts", "parseInspectWitnessReadSource", "parseInspectWitnessState",
  "projectRecordReadFacts", "record", "snapshotAnchorChunks", "takeExperimentalOrdinaryStoreMemoryReport", "time",
  // f24 (MR-226): mcp-gateway/src/refusal-complete.ts, the next step of an approval refusal on irontrellis-mcp-ops.
  "WINDOWS_APPROVE_STEP",
  // MR-417 (gate69 row 44), MR-476 D: mcp-gateway/src/exit-after-tree-kills.ts, the gateway's stop waits for a command signer's
  // pending tree kill on Windows before process.exit, and says on stderr each one it could not confirm (treeKillOutcomes replaced
  // treeKillsSettled there, which the Gateway no longer imports).
  "treeKillOutcomes",
  // MEM-01 3A (cb103a3, 7e50206, a390a80): the dedicated-storage helpers of core/src/staging-buffer.ts and the change counter,
  // so the Gateway's buffers are exact stores an owner memory ledger can count (never views of Node's shared pool).
  "dedicatedBuffer", // cb103a3: zero-filled read targets and tables (anchored-walk, snapshot2, pack-format, operations, held-core-facts, census-admissions, inspect-*, command-buffer-accounting)
  "dedicatedBytes", // cb103a3: exact Uint8Array copies of read members (pack.ts, pack-format.ts, record-lookup.ts)
  "dedicatedRead", // cb103a3: readFileSync results moved off the shared pool (data.ts, record-lookup.ts, pack.ts)
  "stagingBuffer", // cb103a3: text and bytes encoded into dedicated staging copies (operations, pack, pack-format, pack-records, snapshot2)
  "dedicatedArray", // 7e50206: dedicated typed-array tables (census-admissions.ts, inspect-page.ts)
  "storeOf", // 7e50206: the whole backing store of a view, shown to the ledger (inspect-index-stream.ts, inspect-witness-snapshot.ts)
  "BackingVersion", // a390a80: the exact change counter of a command's borrowed buffer set (command-buffer-accounting.ts)
  "allocationOriginReader", // a390a80: the borrow check's reader of the allocation-origin record (command-buffer-accounting.ts); undefined when published
  "readHeldHistoryFormat", // P14 (f11 689b3e8e, MR-121): reads a held history descriptor's format line for the early size refusals (mcp-gateway/src/anchored-walk.ts:170)
  "snapshotBorrowedAnchors", // f20 (MR-148): the gateway library route reads the anchor log through Core's reader, as the commands do (packages/mcp-gateway/src/inspect-history-facts.ts:171)
  "withNativeOwner", // f20 (MR-147 item 4): the gateway library route charges native-operand scratch to its own ledger (mcp-gateway/src/inspect-history-facts.ts:86, 310)
  "refusalShape", // f22 step 2 (MR-173, LAYER-DESIGN-02 §2): the pure refusal helpers, read by the output steps (mcp-gateway/src/refusal-complete.ts, snapshot-public-error.ts)
  // MR-317/318: Core's allow-list of fixed INVALID_HISTORY reader texts and the absolute-path guard (core/src/history-reader-text.ts),
  // shared with the CLI so every surface prints the same texts (mcp-gateway/src/history-reader-text.ts re-exports them for
  // snapshot-public-error.ts, refusal-complete.ts and gateway.ts historyRefusal).
  "historyReaderText", "ABSOLUTE_PATH",
  // MR-341/342: the closed INVALID_HISTORY errorReason set (snapshot-public-error.ts keeps errorReason only for a member) and the
  // line-refusal templates (snapshot-public-error.ts, the NOT_CANONICAL / DUPLICATE_KEY finding and next step), re-exported by
  // mcp-gateway/src/history-reader-text.ts.
  "INVALID_HISTORY_REASONS", "LINE_REFUSAL_TEMPLATES",
  // MR-352: the operator's next step for INTERNAL_INVARIANT (refusal-complete.ts), re-exported by mcp-gateway/src/history-reader-text.ts.
  "INTERNAL_INVARIANT_STEP",
  // The denial repair (f1c747be; the Coordinator's yes of 24 December 2026 for this one name): the coded refusal of a permission
  // result that is too large. Two uses, both in mcp-gateway/src/data.ts: line 174 (over a limit) and line 209 (Core's limit error).
  "permissionSnapshotLimit",
];

test("TS-PACK-3: without the condition every package loads, the test-only subpaths are not exported, and each dist/seams-inert.js is inert", () => {
  const out = json(node([script("plain.mjs", `const out = {};
for (const s of ${JSON.stringify(SEAMED)}) { try { await import(s); out[s] = "LOADED"; } catch (e) { out[s] = "ERROR " + e.message; } }
for (const s of ["@ramex-labs/irontrellis/internal-format1", "@ramex-labs/irontrellis/test-seams"]) { try { await import(s); out[s] = "RESOLVED"; } catch (e) { out[s] = e.code; } }
out.gatewayBridge = Object.keys(await import("@ramex-labs/irontrellis/internal-memory/gateway")).sort();
const { createRequire } = await import("node:module");
const SEAM_NAMES = ${JSON.stringify(SEAM_NAMES)};
for (const s of ${JSON.stringify(SEAMED)}) {
  const pkg = createRequire(import.meta.url).resolve(s + "/package.json");
  const m = await import(pkg.slice(0, -"package.json".length) + "dist/seams-inert.js");
  for (const k of SEAM_NAMES) Object.defineProperty(Object.prototype, k, { configurable: true, set(v) { Object.defineProperty(this, k, Object.assign(Object.create(null), { value: v, writable: true, enumerable: true, configurable: true })); }, get: () => "POISON" });
  out["inert:" + s] = Object.fromEntries(Object.entries(m).map(([k, v]) => [k, v === undefined ? "undefined" : typeof v === "object" ? (Object.isFrozen(v) && Reflect.ownKeys(v).length === 0 && Object.getPrototypeOf(v) === null && SEAM_NAMES.every((n) => v[n] === undefined) ? "frozen-empty-null-prototype" : "MUTABLE-SET-OR-INHERITING") : typeof v === "boolean" ? String(v) : "OTHER " + typeof v]));
  for (const k of SEAM_NAMES) delete Object.prototype[k];
}
console.log(JSON.stringify(out));
`)]), "plain");
  for (const name of SEAMED) assert.equal(out[name], "LOADED", name);
  assert.deepEqual(out.gatewayBridge, [...GATEWAY_BRIDGE].sort(), "the private Gateway bridge exposes exactly its audited consumed runtime symbols");
  assert.equal(out["@ramex-labs/irontrellis/internal-format1"], "ERR_PACKAGE_PATH_NOT_EXPORTED");
  assert.equal(out["@ramex-labs/irontrellis/test-seams"], "ERR_PACKAGE_PATH_NOT_EXPORTED");
  for (const name of SEAMED) {
    const inert = out[`inert:${name}`];
    assert.equal(inert.SEAMS_LIVE, "false", name);
    for (const [k, v] of Object.entries(inert)) if (k !== "SEAMS_LIVE") assert.ok(v === "frozen-empty-null-prototype" || v === "undefined", `${name}.${k}: ${v}`);
  }
  assert.equal(out["inert:@ramex-labs/irontrellis-hooks"].ACCOUNT_START, "undefined", "no checkout account inputs in the Hooks archive");
  assert.equal(out["inert:@ramex-labs/irontrellis"].FORMAT1_TEST_TOOLING, "undefined", "no format-1 mark in a packed install");
});

test("TS-PACK-4: an outside package cannot import #test-seams, with or without the condition", () => {
  const probe = script("outside.mjs", `try { await import("#test-seams"); console.log("RESOLVED"); } catch (e) { console.log(e.code); }\n`);
  assert.equal(node([probe]).stdout.trim(), "ERR_PACKAGE_IMPORT_NOT_DEFINED");
  assert.equal(node([`--conditions=${CONDITION}`, probe]).stdout.trim(), "ERR_PACKAGE_IMPORT_NOT_DEFINED");
});

test("TS-PACK-5: no published entry opens a format-1 writer, with no mark or a forged one ({ undefined: true }, Symbol.for, a same-description symbol, a Proxy)", () => {
  // A format-1 history and genesis, written by the workspace's own build with the live seams (test tooling).
  const fixture = join(TMP, "format1");
  mkdirSync(fixture);
  const made = spawnSync(process.execPath, [`--conditions=${CONDITION}`, "--input-type=module", "-e", `
    const core = await import(${JSON.stringify(join(ROOT, "packages/core/dist/index.js"))});
    const f1 = await import(${JSON.stringify(join(ROOT, "packages/core/dist/internal-format1.js"))});
    const historyFile = ${JSON.stringify(join(fixture, "history.jsonl"))};
    const owner = await f1.createFormat1TestOwner({ historyFile, domain: core.createLocalDomain({ format: core.TRELLIS_FORMAT }), owner: "o", controller: "c", now: () => 1, format: core.TRELLIS_FORMAT });
    await owner.createAgent({ id: "a" });
    const events = owner.exportHistory(); owner.close();
    (await import("node:fs")).writeFileSync(${JSON.stringify(join(fixture, "genesis.json"))}, JSON.stringify(events));
  `], { env: { ...env, IRONTRELLIS_TEST_RUN: "with-test-seams-v1" }, encoding: "utf8" }); // the live seams load only for the checkout runner
  assert.equal(made.status, 0, made.stderr);
    // Every packed .js module, with the writers its text exports (an export declaration or an export list naming one).
  const WRITER = /^(createLocalOwner|openLocalOwner|openHistoryStore|createHistoryStore|openHistoryStoreInternal|createHistoryStoreInternal|createFormat1TestOwner|openFormat1TestOwner)$/;
  const MODULES = [];
  for (const [name, paths] of contents) {
    for (const path of paths.filter((x) => /^dist\/.*\.js$/.test(x))) {
      const file = join(NM, ...name.split("/"), path), text = readFileSync(file, "utf8"), found = new Set();
      for (const m of text.matchAll(/export\s+(?:async\s+)?(?:function\s*\*?|const|let|var)\s+([A-Za-z0-9_$]+)/g)) if (WRITER.test(m[1])) found.add(m[1]);
      for (const m of text.matchAll(/export\s*\{([^}]*)\}/g)) for (const part of m[1].split(",")) { const as = part.trim().split(/\s+as\s+/).at(-1); if (WRITER.test(as)) found.add(as); }
      MODULES.push([file, name === "@ramex-labs/irontrellis", [...found]]);
    }
  }
  const out = json(node([script("format1.mjs", `
const { readFileSync, existsSync, readdirSync } = await import("node:fs"), { join } = await import("node:path");
const dir = ${JSON.stringify(fixture)}, historyFile = join(dir, "history.jsonl"), genesis = JSON.parse(readFileSync(join(dir, "genesis.json"), "utf8"));
const before = readFileSync(historyFile);
const yes = { value: true, writable: true, enumerable: true, configurable: true };
const DESC = "irontrellis.internal-format1.test-tooling";
const forged = {
  "no mark": (o) => o,
  "undefined key": (o) => ({ ...o, undefined: true }),
  "Symbol.for": (o) => ({ ...o, [Symbol.for(DESC)]: true }),
  "same-description symbol": (o) => ({ ...o, [Symbol(DESC)]: true }),
  "Proxy": (o) => new Proxy(o, { getOwnPropertyDescriptor: (t, k) => (typeof k === "symbol" ? yes : Reflect.getOwnPropertyDescriptor(t, k)), has: () => true }),
};
// Astra-Sec 131736Z finding 2: not only the "exports" entries. Every packed .js module of every packed package can be
// reached by its file path, so every one that exports a writer is tried: found by reading the tarball's files, and for
// core checked against what each module really exports when loaded.
const WRITER = ${WRITER.toString()};
const modules = ${JSON.stringify(MODULES)};
const core = await import("@ramex-labs/irontrellis"), f1 = core.TRELLIS_FORMAT; // format 1 ("irontrellis-event/1")
const out = {}; let n = 0;
out.scanMissed = [];
for (const [file, isCore] of modules) {
  if (!isCore) continue;
  const names = Object.keys(await import(file)).filter((k) => WRITER.test(k));
  if (names.length > 0 && !modules.some(([f, c, w]) => f === file && w.length > 0)) out.scanMissed.push(file + ": " + names.join(","));
}
const attempt = async (label, fn, file) => {
  try { const r = await fn(); try { r?.close?.(); } catch {} out[label] = "OPENED"; }
  catch (e) { out[label] = (e.code ?? e.name) + (file !== undefined && existsSync(file) ? " (file written)" : ""); }
};
for (const [file, , writers] of modules) {
  if (writers.length === 0) continue;
  const m = await import(file), at = file.slice(file.indexOf("node_modules/") + "node_modules/".length);
  for (const name of writers) {
    if (typeof m[name] !== "function") { out[at + " " + name + " / exported"] = "NOT A FUNCTION"; continue; }
    for (const [how, mark] of Object.entries(forged)) {
      const label = at + " " + name + " / " + how, base = { domain: core.createLocalDomain({ format: f1 }), owner: "o", controller: "c", now: () => 2 };
      if (/^create(LocalOwner|Format1TestOwner)$/.test(name)) { const f = join(dir, "new-" + (n += 1) + ".jsonl"); await attempt(label, () => m[name](mark({ ...base, historyFile: f, format: f1 })), f); }
      else if (/^open(LocalOwner|Format1TestOwner)$/.test(name)) await attempt(label, async () => { const h = m[name](mark({ ...base, historyFile, format: f1 })); await h.createAgent({ id: "x" + (n += 1) }); return h; });
      else if (/^openHistoryStore/.test(name)) await attempt(label, () => { const s = m[name](historyFile, mark({ readOnlyFormats: false })); s.appendAll?.([{ id: "y" + (n += 1), type: "PRINCIPAL_CREATED", timestamp: 3, data: { id: "y" } }]); return s; });
      else { const f = join(dir, "store-" + (n += 1) + ".jsonl"); await attempt(label, () => m[name](f, genesis.slice(0, 1), mark({})), f); }
    }
  }
}
out.historyUnchanged = Buffer.compare(before, readFileSync(historyFile)) === 0;
out.leftovers = readdirSync(dir).filter((f) => f.startsWith("new-") || f.startsWith("store-"));
console.log(JSON.stringify(out));
`)]), "format1 probe");
  assert.equal(out.historyUnchanged, true, "the format-1 history is unchanged");
  assert.deepEqual(out.leftovers, [], "no file was created");
  assert.deepEqual(out.scanMissed, [], "the text scan found every core module that exports a writer");
  const attempts = Object.entries(out).filter(([k]) => k.includes(" / "));
  // Not vacuous: the raw writers and the test-tooling helpers were reached by their file paths, each with every forgery.
  for (const must of ["dist/store.js openHistoryStore", "dist/store.js createHistoryStore", "dist/store-public.js openHistoryStore", "dist/owner.js createLocalOwner", "dist/owner.js openLocalOwner",
    "dist/internal-format1.js openHistoryStoreInternal", "dist/internal-format1.js createHistoryStoreInternal", "dist/internal-format1.js createFormat1TestOwner", "dist/internal-format1.js openFormat1TestOwner", "dist/index.js createHistoryStore"]) {
    assert.equal(attempts.filter(([k]) => k.startsWith("@ramex-labs/irontrellis/" + must + " / ")).length, 5, `${must}: tried with every forgery`);
  }
  for (const [label, result] of attempts) assert.match(result, /^(INVALID_INPUT|FORMAT_READ_ONLY)$/, `${label}: ${result}`);
});

test("TS-PACK-6: no packed declaration imports the test seams (types → src/seams-inert.ts never reaches a consumer's types)", () => {
  const IMPORT = /(?:\bfrom\s*|\bimport\s*\(\s*|^\s*import\s+)["']([^"']+)["']/gm;
  const hits = [];
  for (const name of SEAMED) {
    const dir = join(NM, ...name.split("/"));
    for (const path of contents.get(name).filter((p) => /\.d\.m?ts$/.test(p))) {
      for (const m of readFileSync(join(dir, path), "utf8").matchAll(IMPORT)) if (/^#|seams-live|test\/support/.test(m[1])) hits.push(`${name}/${path}: ${m[1]}`);
    }
  }
  assert.deepEqual(hits, []);
  // The inert module's own declaration is plain: a frozen-object type, with no live type behind it.
  assert.match(readFileSync(join(NM, "@ramex-labs", "irontrellis", "dist", "seams-inert.d.ts"), "utf8"), /export declare const FORMAT1_TEST_TOOLING: symbol \| undefined;/);
});

test("TS-PACK-7: Object.prototype poisoned with every seam property before anything loads: no seam callback fires, no connector or platform is taken, no synthetic opener is captured", () => {
  const out = json(node([script("pollute.mjs", `
const fired = [], inert = new Set();
// The poison is in place before any package module loads. It answers only on the packages' own inert seam objects (the very
// instances their modules import), so other code is unaffected and a seam that inherited from Object.prototype would be
// handed it.
for (const name of ${JSON.stringify(SEAM_NAMES)}) {
  Object.defineProperty(Object.prototype, name, { configurable: true, set(v) { Object.defineProperty(this, name, Object.assign(Object.create(null), { value: v, writable: true, enumerable: true, configurable: true })); }, get() {
    if (!inert.has(this)) return undefined;
    fired.push("read " + name);
    return name === "platform" ? "win32" : (...args) => { fired.push("called " + name + (typeof args[0] === "function" ? " (opener captured)" : "")); if (name === "connector") throw new Error("poisoned connector"); };
  } });
}
const { createRequire } = await import("node:module");
for (const s of ${JSON.stringify(SEAMED)}) {
  const pkg = createRequire(import.meta.url).resolve(s + "/package.json");
  for (const v of Object.values(await import(pkg.slice(0, -"package.json".length) + "dist/seams-inert.js"))) if (v !== null && typeof v === "object") inert.add(v);
}
if (inert.size !== ${INERT_OBJECTS}) throw new Error("expected " + ${INERT_OBJECTS} + " inert seam objects, found " + inert.size);
await import(${JSON.stringify(SEAMED[2])});
await import(${JSON.stringify(SEAMED[1])});
const core = await import(${JSON.stringify(SEAMED[0])});
const { mkdtempSync, realpathSync, rmSync } = await import("node:fs"), { tmpdir } = await import("node:os"), { join } = await import("node:path");
const dir = mkdtempSync(join(realpathSync(tmpdir()), "seams-pollute-")), historyFile = join(dir, "history.jsonl");
const out = {};
const owner = await core.createLocalOwner({ historyFile, domain: core.createLocalDomain(), owner: "o", controller: "c", now: () => 1 });
try { await owner.createAgent({ id: "a" }); out.append = "APPENDED"; } catch (e) { out.append = e.code ?? e.message; }
owner.close();
core.openHistoryStore(historyFile, { inspect: true }).close?.();
out.socket = core.agentSocketPath({}, {}) ?? "none";
try { await core.listAgentIdentities({ socket: join(dir, "no-agent.sock"), timeoutMs: 2000 }); out.agent = "LISTED"; } catch (e) { out.agent = e.code ?? e.message; }
out.fired = fired;
rmSync(dir, { recursive: true, force: true });
console.log(JSON.stringify(out));
`)]), "pollute");
  assert.deepEqual(out.fired, [], `poisoned seams reached: ${out.fired}`);
  assert.equal(out.append, "APPENDED");
  if (process.platform !== "win32") assert.equal(out.socket, "none");
  assert.notEqual(out.agent, "LISTED");
  assert.doesNotMatch(String(out.agent), /poisoned/);
});

test("TS-PACK-8: no packed module reads a seam except through its own property (no `SEAM.x`, `SEAM?.x` or `SEAM[x]`)", () => {
  const hits = [], reads = [];
  for (const name of SEAMED) {
    for (const path of contents.get(name).filter((p) => /^dist\/.*\.js$/.test(p) && p !== "dist/seams-inert.js")) {
      const text = readFileSync(join(NM, ...name.split("/"), path), "utf8");
      // A seam object imported under another name (`import { LEDGER as LEDGER_SEAMS } from "#test-seams"`) is checked under
      // that name too, and its reads are reported under the seam's own name. Either quote style is read.
      const local = new Map(SEAM_OBJECTS.map((seam) => [seam, seam]));
      for (const m of text.matchAll(/import\s*\{([^}]*)\}\s*from\s*["']#test-seams["']/g)) {
        for (const part of m[1].split(",")) { const [from, as] = part.trim().split(/\s+as\s+/); if (as !== undefined && SEAM_OBJECTS.includes(from)) local.set(as, from); }
      }
      const names = [...local.keys()].join("|");
      const ACCESS = new RegExp(`\\b(${names})\\s*(\\?\\.|\\.|\\[)`, "g"), OWN_READ = new RegExp(`\\bown\\((${names}), ["'](\\w+)["']\\)`, "g");
      // The Gateway's command-buffer-accounting.ts reads MEMORY_PHASE.scope and .ownerEnd as
      // Object.getOwnPropertyDescriptor(MEMORY_PHASE, "x")?.value: an own-data-property read too.
      const OWN_DESCRIPTOR = new RegExp(`\\bObject\\.getOwnPropertyDescriptor\\((${names}), ["'](\\w+)["']\\)`, "g");
      for (const m of text.matchAll(ACCESS)) hits.push(`${name}/${path}: ${m[0]}`);
      for (const m of text.matchAll(/ownSeam\((\w+), ["'](\w+)["']\)/g)) reads.push(`${local.get(m[1]) ?? m[1]}.${m[2]}`);
      for (const m of text.matchAll(OWN_READ)) reads.push(`${local.get(m[1])}.${m[2]}`);
      for (const m of text.matchAll(OWN_DESCRIPTOR)) reads.push(`${local.get(m[1])}.${m[2]}`);
    }
  }
  assert.deepEqual(hits, []);
  // Not vacuous: each seam property is read through the own-data-property helper (Core ownSeam / Gateway own).
  assert.deepEqual([...new Set(reads)].sort(), expectedSeamReads());
});

test("TS-PACK-8a checks that TS-PACK-3 and TS-PACK-7 cover every audited property", () => {
  // Different objects can share a property name. Keep the independent inventory exact and duplicate-free.
  const properties = new Set(expectedSeamReads().map((read) => read.split(".")[1]));
  assert.deepEqual([...SEAM_NAMES].sort(), [...properties].sort());
});

test("TS-PACK-8b: the packed account override is undefined and its reads retain the production fallbacks", async () => {
  const { checkAccountStartReads } = await import("../packages/hooks/test/support/account-start-reads.mjs");
  const name = "@ramex-labs/irontrellis-hooks";
  const { scripts } = checkAccountStartReads(join(NM, ...name.split("/")), contents.get(name));
  assert.ok(scripts > 0);
});

test("TS-PACK-8c: packed Core uses the OS home for the install owner lookup", async () => {
  const { checkInstallHomeReads } = await import("../packages/core/test/support/install-home-reads.mjs");
  const name = "@ramex-labs/irontrellis";
  const { scripts } = checkInstallHomeReads(join(NM, ...name.split("/")), contents.get(name));
  assert.ok(scripts > 0);
});

function expectedSeamReads() {
  return ["AGENT_CONNECTOR.connector", "AGENT_CONNECTOR.platform",
    // Kept (MEM-01 3A, 7e50206): staging-buffer.ts records each dedicated store (add); owner-memory-ledger.ts and the
    // Gateway's borrow check (through allocationOriginReader) ask whether a store is one (has). Live only in Core's test seams.
    "ALLOCATION_ORIGINS.add", "ALLOCATION_ORIGINS.has",
    "ANCHOR_OUTBOX.registerSyntheticOpener",
    "BARRIER_LISTING.beforeUnlink", "BARRIER_LISTING.listed", "BARRIER_LISTING.opened", "CHECKPOINT_PLACEMENT.legacy", "CLOSE_BUDGET.observe",
    // Kept (MR-221 L4): cli.ts reads the early reader's seams as ownSeam(EARLY_READER, "..."). Live only in the Gateway's test seams.
    "EARLY_READER.beforeAnswer", "EARLY_READER.frameTimeoutMs",
    "H2_TRACE.awaitHook", "H2_TRACE.record",
    // Kept (SPEC-HEAP-SELF-RAISE-05 4.8): heap-start.ts reads each of the heap step's seams as an own property. Live only in Core's
    // test seams.
    "HEAP_START.cgroupRoot", "HEAP_START.constrainedMemoryBytes", "HEAP_START.defaultHeapLimitMiB", "HEAP_START.startOptionsVerified", "HEAP_START.totalMemoryBytes", "HEAP_START.trace",
    "HISTORY_READS.beginEntry", "HISTORY_READS.enterHost", "HISTORY_READS.leaveHostContext", "HISTORY_READS.settleEntry", "HISTORY_READS.settleHost",
    // Kept (the rc.3.3 M7 measurement, 5fecfe1d; Astra 20261214T181029Z): hooks front.ts hookTiming reads HOOK_TIMING.record as
    // Object.getOwnPropertyDescriptor(HOOK_TIMING, "record"). Live only in the hooks package's test seams.
    "HOOK_TIMING.record",
    // Kept (MR-221 M1, M2): operations.ts reads the host lease's step hook and forced proof as ownSeam(HOST_LEASE, "..."). Live
    // only in the Gateway's test seams.
    "HOST_LEASE.at",
    // Kept (batch 15, the empty-lease recovery): operations.ts reads the folder-sync hook, the Windows volume rules and the
    // control holder's options as ownSeam(HOST_LEASE, "..."). Live only in the Gateway's test seams.
    // Kept (1.0.0-rc.3.2, the shared place vectors, 6bb9c65c): operations.ts hands placeMatches to the vectors' test as
    // ownSeam(HOST_LEASE, "exposePlaceMatches")?.(placeMatches). Live only in the Gateway's test seams.
    "HOST_LEASE.beforeSync", "HOST_LEASE.exposePlaceMatches", "HOST_LEASE.holder", "HOST_LEASE.place", "HOST_LEASE.replaceRefused", "HOST_LEASE.volume",
    "IDENTITY.afterIdentity", "IDENTITY.beforeRecheck", "KEY_CHANGE.beforeCheckpoint", "KEY_CHANGE.skip",
    // Kept (FIX-MEMCAPS-01 with w2's observer): owner-memory-ledger.ts reads auditStagingPolls and buffers, replay-held-combined-
    // owner.ts budgets and commit, and history-facts-held-owner.ts pass (below), each as an own property. Live only in Core's
    // test seams.
    "LEDGER.auditStagingPolls", "LEDGER.budgets", "LEDGER.buffers", "LEDGER.commit",
    // Kept (MEM-01 Stage 2, fcda19d; onCapture a99efbb): owner-memory-ledger.ts reads the step switches, dense audit, stamp
    // start and capture counter, and slab-pool.ts the dense audit, each as an own property. Live only in Core's test seams.
    "LEDGER.denseAudit", "LEDGER.onCapture",
    // Kept (MEM-01 3B commit 7): entity-runtime.ts reads orderKeySalt once per stage-3A logical index, as an own property,
    // so a test can see the salt drawn from the CSPRNG or fix it (literal and forced-collision order-key tests). Live only
    // in Core's test seams.
    "LEDGER.orderKeySalt",
    "LEDGER.pass",
    // Kept (MEM-01 3B commit 8): resident-rows.ts reads residentRowBytes once per stage-3A owner, as an own property, so a
    // test can give an owner a zero arena (the physical path and the head comparator), a small one (rows on both tiers) or
    // the default. Live only in Core's test seams.
    "LEDGER.residentRowBytes",
    // Kept (MEM-01 3B commit 4d): owner-memory-ledger.ts reads sealCounterStart once at construction, as an own property, to
    // start the seal phase token and the write counters near Number.MAX_SAFE_INTEGER for the overflow rows. Live only in
    // Core's test seams.
    "LEDGER.sealCounterStart",
    "LEDGER.stampStart", "LEDGER.steps",
    // Kept (FIX-MEMCAPS-01 with w2's observer): the Gateway's command-buffer-accounting.ts reads scope and ownerEnd through
    // Object.getOwnPropertyDescriptor, and operations.ts reads lists as ownSeam(MEMORY_PHASE, "lists"). Live only in the
    // Gateway's test seams.
    "MEMORY_PHASE.lists", "MEMORY_PHASE.ownerEnd", "MEMORY_PHASE.scope",
    // Kept (F5, the CLI): overrides.ts reads afterPlan, history.ts beforeAuthoritativeOpen, anchor-commands.ts anchorSigner,
    // beforeDisclosure and beforeSupersede, and witness-commands.ts beforeRecoveryOpen, each as ownSeam(OVERRIDE_PLAN, "..."). Live only in the CLI's
    // test seams.
    "OVERRIDE_PLAN.afterPlan", "OVERRIDE_PLAN.anchorSigner", "OVERRIDE_PLAN.beforeAuthoritativeOpen", "OVERRIDE_PLAN.beforeDisclosure",
    "OVERRIDE_PLAN.beforeRecoveryOpen", "OVERRIDE_PLAN.beforeSupersede",
    "PACK_STEPS.after", "POST_APPEND.attestation",
    "POST_APPEND.witness", "RECONCILE_STORAGE.storageGeneration", "RECORD_LOOKUP.between", "RECOVER_STORAGE.afterRead", "STORE_ACCEPT.beforeLockedAccept", "STORE_COUNTERS.count", "STORE_CUT.hook",
    // Kept (the rc.3.3 M7 measurement, 525506a4; Astra 20261214T181029Z): core store.ts completeTail reads TAIL_TIMING.tail as
    // ownSeam(TAIL_TIMING, "tail"). Live only in Core's test seams.
    "TAIL_TIMING.tail", "TEST_ENV.envValue",
    "TEST_HOOKS.register", "UPSTREAM_RATE.frameClock", "UPSTREAM_RATE.maxFrames", "UPSTREAM_RATE.windowMs", "VERIFY_IDENTITY.afterIdentityCheck", "WALK.ancestry", "WALK.between",
    // Kept (D26, 77ba69c): anchored-walk.ts heldChunks reads it as ownSeam(WALK, "chunks"), the same own-property form as
    // WALK.between; live only in the gateway's test seams, so a test can hand the snapshot copy other bytes.
    "WALK.chunks",
    // Kept (MR-212, MR-217): witness-session.ts reads its clocks (mono, wall) and the answer report (learned) as own
    // properties. Live only in Core's test seams.
    "WITNESS_CLOCK.learned", "WITNESS_CLOCK.mono", "WITNESS_CLOCK.wall",
    "WITNESS_OBSERVED.register", "host.readMinimumPolicy"];
}

// TS-PACK-9 is a TARGETED regression check of the generated JS (the export forms tsc emits), not a complete parser of
// JavaScript aliasing (Astra-Sec 20261110T001724Z). In an export list it checks BOTH names of each entry, the local one and
// the exported one, so `export { setCapacityLimitsForTests as capacity }` is caught by its local name.
test("TS-PACK-9: no packed module of any package exports a test hook (*ForTests, *_TEST_SEAMS) or reads a test or debug environment switch", () => {
  const EXPORT = /export\s+(?:async\s+)?(?:function\s*\*?|const|let|var|class)\s+(\w*(?:ForTests|_TEST_SEAMS|TestSeams)\w*)|export\s*\{([^}]*)\}/g;
  const ENV = /process\.env(?:\s*\.\s*|\s*\[\s*["'`])(IRONTRELLIS_(?:TEST|DEBUG)_\w*)|process\.env\s*\[\s*(\w*TEST\w*)\s*\]/g;
  const exported = [], envReads = []; let scanned = 0;
  for (const [name, paths] of contents) {
    for (const path of paths.filter((x) => /\.(m?js)$/.test(x))) {
      const text = readFileSync(join(NM, ...name.split("/"), path), "utf8"); scanned += 1;
      for (const m of text.matchAll(EXPORT)) {
        if (m[1] !== undefined) exported.push(`${name}/${path}: ${m[1]}`);
        else for (const part of m[2].split(",")) {
          // Both sides of `local as exported` (or the single name): a test hook re-exported under an innocent alias still counts.
          for (const n of part.trim().split(/\s+as\s+/)) if (/ForTests|_TEST_SEAMS|TestSeams/.test(n)) exported.push(`${name}/${path}: ${part.trim()}`);
        }
      }
      if (path.endsWith("seams-inert.js")) continue;
      for (const m of text.matchAll(ENV)) envReads.push(`${name}/${path}: ${m[1] ?? m[2]}`);
    }
  }
  assert.ok(scanned > 100, `every packed module scanned (${scanned})`);
  assert.deepEqual(exported, [], "no packed module exports a test hook");
  assert.deepEqual(envReads, [], "no packed module reads a test or debug environment switch");
});

test("TS-PACK-10: a published build ignores every attempt at KEY_CHANGE.skip and the test environment: a key rotation still writes its checkpoint", () => {
  const out = json(node([script("key-change.mjs", `
const { createRequire } = await import("node:module");
const corePkg = createRequire(import.meta.url).resolve(${JSON.stringify(SEAMED[0])} + "/package.json");
const inertSeams = await import(corePkg.slice(0, -"package.json".length) + "dist/seams-inert.js");
const out = {};
// 1. The inert seam cannot be set (frozen; assignment throws in module code).
try { inertSeams.KEY_CHANGE.skip = true; out.assign = "SET"; } catch (e) { out.assign = e.name; }
try { inertSeams.CHECKPOINT_PLACEMENT.legacy = true; out.assignLegacy = "SET"; } catch (e) { out.assignLegacy = e.name; }
// 2. A polluted prototype offers skip/legacy to every object.
for (const k of ["skip", "legacy"]) Object.defineProperty(Object.prototype, k, { configurable: true, get: () => true, set(v) { Object.defineProperty(this, k, Object.assign(Object.create(null), { value: v, writable: true, enumerable: true, configurable: true })); } });
const core = await import(${JSON.stringify(SEAMED[0])});
const { mkdtempSync, realpathSync, rmSync } = await import("node:fs"), { tmpdir } = await import("node:os"), { join } = await import("node:path");
const dir = mkdtempSync(join(realpathSync(tmpdir()), "seams-keychange-")), historyFile = join(dir, "history.jsonl");
const owner = await core.createLocalOwner({ historyFile, domain: core.createLocalDomain(), owner: "o", controller: "c", now: Date.now, witness: false });
for (let i = 0; i < 3; i += 1) await owner.createAgent({ id: "agent:" + i });
const rotated = await owner.rotateOwnerKey({ reason: "test" });
const events = owner.exportHistory(), at = events.findIndex((e) => e.type === "OWNER_KEYS_ROTATED");
out.checkpointEventId = typeof rotated.checkpointEventId === "string";
out.suppressed = rotated.checkpoint?.reason ?? null;
out.next = events[at + 1]?.type ?? null;
// 3. The test environment switch (async-only signers) is ignored: a key-file signer still signs synchronously.
out.syncSigner = typeof core.loadOwnerKeyFile(core.ownerKeyPathFor(historyFile)).signHashSync;
owner.close();
rmSync(dir, { recursive: true, force: true }); // tmp-leftovers: this run's history folder
console.log(JSON.stringify(out));
`)], { IRONTRELLIS_TEST_ASYNC_SIGNERS: "1", IRONTRELLIS_DEBUG_RESUME: "1" }), "key change");
  assert.deepEqual([out.assign, out.assignLegacy], ["TypeError", "TypeError"], "the inert seams are frozen");
  assert.equal(out.checkpointEventId, true, `the key change wrote its checkpoint (suppressed: ${out.suppressed})`);
  assert.equal(out.suppressed, null);
  assert.equal(out.next, "STATE_CHECKPOINT");
  assert.equal(out.syncSigner, "function", "IRONTRELLIS_TEST_ASYNC_SIGNERS is ignored by a published build");
});

// MR-469 (pre95 item 5): the cross-process reader-uid seam, IRONTRELLIS_TEST_WITNESS_POLICY_READER_UID, is read only through the
// TEST_ENV seam (absent from the inert module), so a published build never reads it. Static: every packed occurrence of the name
// is the argument of that seam's reader and nothing else (and there is one: the scan is not vacuous). Behaviour: a published
// build with the variable set still refuses a policy owned by the account reading it in the agent's context (READER_OWNED).
const READER_UID_NAME = "IRONTRELLIS_TEST_WITNESS_POLICY_READER_UID";
test("TS-PACK-11a: in every packed module IRONTRELLIS_TEST_WITNESS_POLICY_READER_UID appears only as the TEST_ENV seam's argument", () => {
  const NAME = READER_UID_NAME;
  const SEAM_READ = /ownSeam\(\s*TEST_ENV\s*,\s*"envValue"\s*\)\?\.\(\s*"IRONTRELLIS_TEST_WITNESS_POLICY_READER_UID"\s*\)/g;
  const outside = []; let seamReads = 0;
  for (const [name, paths] of contents) {
    for (const path of paths.filter((x) => /\.(m?js)$/.test(x))) {
      const text = readFileSync(join(NM, ...name.split("/"), path), "utf8");
      const all = text.split(NAME).length - 1, viaSeam = [...text.matchAll(SEAM_READ)].length;
      seamReads += viaSeam;
      if (all !== viaSeam) outside.push(`${name}/${path}: ${all - viaSeam} use(s) of ${NAME} other than the TEST_ENV seam's reader`);
    }
  }
  assert.deepEqual(outside, [], "the name is read only through TEST_ENV");
  assert.ok(seamReads >= 1, "the seam's reader is in the packed core (the scan is not vacuous)");
});
test("TS-PACK-11b: a published build with IRONTRELLIS_TEST_WITNESS_POLICY_READER_UID set still refuses a policy the reading account owns (READER_OWNED)", { skip: process.getuid === undefined ? "POSIX only: the reader-owned refusal is the POSIX rule (Windows checks no owner)" : false }, () => {
  const NAME = READER_UID_NAME;
  const out = json(node([script("reader-uid.mjs", `
const core = await import(${JSON.stringify(SEAMED[0])});
const inert = await import((await import("node:module")).createRequire(import.meta.url).resolve(${JSON.stringify(SEAMED[0])} + "/package.json").slice(0, -"package.json".length) + "dist/seams-inert.js");
const { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } = await import("node:fs"), { tmpdir } = await import("node:os"), { join } = await import("node:path");
const dir = mkdtempSync(join(realpathSync(tmpdir()), "seams-reader-uid-")), folder = join(dir, "policy"), file = join(folder, "policy.json");
mkdirSync(folder); chmodSync(folder, 0o755); writeFileSync(file, JSON.stringify({ witnesses: [] })); chmodSync(file, 0o644);
process.env.IRONTRELLIS_WITNESS_POLICY = file;
const out = { envValue: typeof inert.TEST_ENV.envValue, variable: process.env.${NAME} };
try { core.minimumWitnessPolicy(); out.read = "ACCEPTED"; } catch (e) { out.read = e.detail?.cause ?? e.code; }
rmSync(dir, { recursive: true, force: true }); // tmp-leftovers: this run's policy folder
console.log(JSON.stringify(out));
`)], { [NAME]: String(process.getuid() + 1) }), "reader uid");
  assert.deepEqual(out, { envValue: "undefined", variable: String(process.getuid() + 1), read: "READER_OWNED" }, "the variable reaches the published build and is ignored: the reader's own policy is still refused");
});
