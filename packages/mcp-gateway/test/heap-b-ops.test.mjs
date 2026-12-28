// SPEC-HEAP-SELF-RAISE-05 T19 (and T24's one message across entries): the operations command's three heap routes. revoke (on
// its own points), recover-storage in its three forms (no flag, --new, --new --rebind) and reconcile-fenced: with the default
// heap limit one MiB under the need, each restarts once and completes; with trusted memory one MiB under the minimum for a raise,
// each is refused on stderr (exit 2, OWNER_WRITE_HEAP_TOO_SMALL) with the history, gateway.json and the storage directory byte
// for byte unchanged and no lease taken. A --config that is not a regular file gives no restart.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { canonicalEncode, eventHash, historyIdOfGenesis, openHistoryStore, PRODUCTION_ANCHORING_PROFILE } from "@ramex-labs/irontrellis";
import * as heap from "@ramex-labs/irontrellis/internal-memory/heap-start";
import { setup } from "./fixtures.mjs";
import { createGateway, operationIdentity } from "../dist/gateway.js";
import { deriveNamespace, encodeTrustRoot } from "../dist/anchor-profile/index.js";
import { ensureStorageBinding, readGatewayConfig } from "../dist/config.js";
import { tracked } from "./support/tmp.mjs";
const WIN_SKIP_EXECVE = process.platform === "win32" && "needs process.execve to restart the command in place (heap and young-generation flags); Windows has none, so the command runs without them (docs/PLATFORMS.md)";

const OPS = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url));
const WATCH = pathToFileURL(fileURLToPath(new URL("./support/heap-b-config-watch-preload.mjs", import.meta.url))).href;
const CLI = fileURLToPath(new URL("../../cli/bin/irontrellis.mjs", import.meta.url));
const sha = (b) => createHash("sha256").update(b).digest("hex");
const lines = (file) => existsSync(file) ? readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
function tree(dir) {
  const out = [];
  const walk = (d, rel) => { if (!existsSync(d)) return; for (const name of readdirSync(d).sort()) { const p = join(d, name), r = rel === "" ? name : rel + "/" + name, s = statSync(p); if (s.isDirectory()) { out.push([r + "/"]); walk(p, r); } else out.push([r, s.size, sha(readFileSync(p))]); } };
  walk(dir, ""); return out;
}
/** The history, gateway.json, the history's folder and the storage directory, byte for byte. */
function snapshot(f) { const c = readGatewayConfig(f.configFile); return { config: sha(readFileSync(f.configFile)), history: sha(readFileSync(c.historyFile)), historyDir: tree(dirname(c.historyFile)), storage: tree(c.storage) }; }
const restartedOnce = (t) => { const r = t.filter((x) => x.kind === "restart"), d = t.filter((x) => x.kind === "decision" && x.outcome === "raised"); return r.length === 1 && d.length === 1 && d[0].reasonDetail === "own marker" && d[0].pid === r[0].pid; };
async function caseFixture(t, options = {}) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "heap-b-ops-")))), f = await setup(join(root, "case"), options);
  t.after(async () => { try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  mkdirSync(join(root, "no-cgroups"));
  return { ...f, root };
}
/** The seams for a route: the default limit one MiB under its need; memory plenty, or one MiB under the minimum for a raise. */
function seams(f, route, { short = false } = {}) {
  const c = readGatewayConfig(f.configFile), need = heap.ownerWriteHeapNeedMiB(statSync(c.historyFile).size, route);
  const peak = heap.expectedPeakMemoryMiB(heap.suggestedOldSpaceMiB(need)), fits = Math.ceil((4 * peak) / 3);
  const trace = join(f.root, "trace-" + Math.random().toString(36).slice(2) + ".jsonl");
  return { trace, need, env: { ...process.env, NODE_OPTIONS: "--conditions=irontrellis-test", IRONTRELLIS_TEST_HEAP_DEFAULT_LIMIT_MIB: String(need - 1),
    IRONTRELLIS_TEST_MEMORY_TOTAL_MIB: String(short ? fits - 1 : 262144), IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB: "0", IRONTRELLIS_TEST_CGROUP_ROOT: join(f.root, "no-cgroups"), IRONTRELLIS_TEST_HEAP_TRACE: trace, IRONTRELLIS_TEST_START_OPTIONS_VERIFIED: "1" } };
}
const ops = (args, env) => spawnSync(process.execPath, [OPS, ...args], { encoding: "utf8", env, timeout: 120_000 });
/** The refused path, then the raised path, of one ops invocation. */
function bothPaths(f, route, args, done) {
  const before = snapshot(f);
  const short = seams(f, route, { short: true });
  const refused = ops(args, short.env);
  assert.equal(refused.status, 2, route + " refused: " + refused.stdout + refused.stderr);
  const error = JSON.parse(refused.stderr.trim().split("\n").at(-1));
  assert.equal(error.reason, "OWNER_WRITE_HEAP_TOO_SMALL", refused.stderr);
  assert.match(error.detail, / IronTrellis did not raise the limit itself: the write could use about \d+ MiB of memory and this machine has \d+ MiB; it raises the limit only when the write fits in three quarters of the memory\. Nothing was written\./);
  assert.ok(!lines(short.trace).some((x) => x.kind === "restart"), route + ": no restart without the memory");
  assert.deepEqual(snapshot(f), before, route + ": the history, gateway.json and the storage directory unchanged, no lease");
  const plenty = seams(f, route);
  const raised = ops(args, plenty.env);
  assert.equal(raised.status, 0, route + " raised: " + raised.stdout + raised.stderr);
  const trace = lines(plenty.trace);
  assert.ok(restartedOnce(trace), route + ": restarted once: " + JSON.stringify(trace));
  assert.equal(trace.find((x) => x.kind === "restart").command, route);
  const value = JSON.parse(raised.stdout);
  assert.ok(done(value), route + ": completes: " + raised.stdout);
  return error.detail;
}
const storageEvents = (file) => { const s = openHistoryStore(file, { inspect: true, witness: false }); try { return s.state().events.filter((e) => e.type === "STORAGE_GENERATION_ADVANCED").length; } finally { s.close(); } };

test("T19 revoke (on its own points): refused with nothing changed when the memory is short; raised once and complete", { skip: WIN_SKIP_EXECVE }, async (t) => {
  const f = await caseFixture(t);
  await f.owner.close();
  const c = readGatewayConfig(f.configFile);
  bothPaths(f, "irontrellis-mcp-ops revoke", ["revoke", "--authority", "write", "--history", c.historyFile], (v) => v.status === "AUTHORITY_REVOKED");
});

test("T19 recover-storage with no flag (a recovery appended but not published): refused, then raised once and republished", { skip: WIN_SKIP_EXECVE }, async (t) => {
  const f = await caseFixture(t);
  const c = readGatewayConfig(f.configFile);
  await f.owner.advanceStorageGeneration({ slot: c.storageSlot, storageId: c.storageId, reason: "T19 crash" });
  await f.owner.close();
  const count = storageEvents(c.historyFile);
  bothPaths(f, "irontrellis-mcp-ops recover-storage", ["recover-storage", "--config", f.configFile], (v) => v.status === "STORAGE_REPUBLISHED");
  assert.equal(storageEvents(c.historyFile), count, "a republish writes no event");
});

test("T19 recover-storage --new (lost storage): refused, then raised once and recovered", { skip: WIN_SKIP_EXECVE }, async (t) => {
  const f = await caseFixture(t);
  await f.owner.close();
  const c = readGatewayConfig(f.configFile);
  rmSync(c.storage, { recursive: true });
  mkdirSync(c.storage, { mode: 0o700 });
  const count = storageEvents(c.historyFile);
  bothPaths(f, "irontrellis-mcp-ops recover-storage", ["recover-storage", "--config", f.configFile, "--new"], (v) => v.status === "STORAGE_RECOVERED");
  assert.equal(storageEvents(c.historyFile), count + 1);
});

test("T19 recover-storage --new --rebind (a new storage id): refused, then raised once and recovered with the rebind", { skip: WIN_SKIP_EXECVE }, async (t) => {
  const f = await caseFixture(t, { versionSet: "2.4" });
  await f.owner.close();
  const raw = JSON.parse(readFileSync(f.configFile, "utf8"));
  delete raw.storageId; delete raw.storageSlot;
  writeFileSync(f.configFile, JSON.stringify(raw, null, 2), { mode: 0o600 });
  ensureStorageBinding(f.configFile);
  bothPaths(f, "irontrellis-mcp-ops recover-storage", ["recover-storage", "--config", f.configFile, "--new", "--rebind"], (v) => v.status === "STORAGE_RECOVERED");
});

test("T19 reconcile-fenced (a fenced, undispatched admission): refused, then raised once and closed", { skip: WIN_SKIP_EXECVE }, async (t) => {
  const f = await caseFixture(t, { versionSet: "2.4" });
  const reportDirectory = join(f.root, "reports");
  mkdirSync(reportDirectory, { mode: 0o700 });
  const initial = openHistoryStore(f.local.historyFile).state();
  // The synthetic anchoring of anchor-barrier.test.mjs's fixture (not chain evidence): enough for a DELAYED admission.
  const manifest = { version: "irontrellis-profile-manifest/1", id: PRODUCTION_ANCHORING_PROFILE.profileId, domain: initial.genesis.domain,
    historyId: historyIdOfGenesis(initial.events[0]), genesisEventHash: eventHash(initial.events[0]), chain: { id: "eip155:42793" }, publisher: "0x" + "44".repeat(20),
    operatorKeys: [{ keyId: "public-test-base-point", scheme: "ed25519", credential: "0x58" + "66".repeat(31) }],
    nodes: { evm: { chainId: "eip155:42793", operator: "synthetic-evm" }, l1: { chainId: "synthetic-tezos", operator: "synthetic-l1" }, ownRollup: null }, bodyStore: null, maxL1HeadLag: null, supersedes: null };
  const namespace = deriveNamespace(canonicalEncode(manifest));
  const root = { version: "irontrellis-profile-trust-root/1", manifest, manifestHash: namespace.manifestHash, namespaceId: namespace.namespaceId, destination: "0x" + "55".repeat(20) };
  const anchoring = { trustRootBytes: encodeTrustRoot(canonicalEncode(root)).canonicalText, reportDirectory, stopFile: join(f.root, "stop.json"), waitMs: 0, pollMs: 5,
    async readInstanceImmutables() { return { destination: root.destination, namespaceId: root.namespaceId, publisher: manifest.publisher, chainId: manifest.chain.id, mode: "CONSENSUS_VERIFIED" }; } };
  const operationId = operationIdentity(f.local.domain, f.config.operations[1].businessKey);
  const g = await createGateway({ ...f.config, local: f.local, anchoring });
  try { assert.equal((await g.run("create_incident_ticket", { title: "Synthetic barrier ticket" })).status, "DELAYED"); } finally { await g.close(); }
  await f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 });
  await f.owner.close();
  bothPaths(f, "irontrellis-mcp-ops reconcile-fenced", ["reconcile-fenced", "--config", f.configFile, "--operation", operationId, "--provider-shows-no-call"], (v) => v.status === "NOT_DISPATCHED_AUTHORITY_LAPSED");
});

test("T19 a --config that is not a regular file gives no restart; T24 the operations command and the CLI refuse in one message text", async (t) => {
  const f = await caseFixture(t);
  await f.owner.close();
  const s = seams(f, "irontrellis-mcp-ops recover-storage");
  const notFile = join(f.root, "a-folder");
  mkdirSync(notFile);
  ops(["recover-storage", "--config", notFile], s.env);
  const trace = lines(s.trace);
  assert.ok(!trace.some((x) => x.kind === "restart"), "no restart");
  assert.deepEqual(trace.filter((x) => x.kind === "decision").map((d) => [d.outcome, d.why]), [["no raise needed", "no plan"]]);
  // One message text: the same history, the same unmeasured need, the same step outcome, through the two entries.
  const c = readGatewayConfig(f.configFile);
  const short = seams(f, "irontrellis-mcp-ops recover-storage", { short: true });
  const viaOps = ops(["recover-storage", "--config", f.configFile], short.env);
  const viaCli = spawnSync(process.execPath, [CLI, "anchor", "--history", c.historyFile, "--json"], { encoding: "utf8", env: { ...short.env, IRONTRELLIS_HOOK_CONFIG: "" }, timeout: 120_000 });
  const opsMessage = JSON.parse(viaOps.stderr.trim().split("\n").at(-1)).detail, cliMessage = JSON.parse(viaCli.stdout).error.message;
  assert.equal(opsMessage, cliMessage, "one message text");
});

test("AR-F1: arguments the command refuses give no plan: no read of gateway.json, no restart, the command's own USAGE refusal", async (t) => {
  const f = await caseFixture(t);
  await f.owner.close();
  const F = f.configFile, G = join(f.root, "other-gateway.json");
  writeFileSync(G, readFileSync(F));
  const cases = [
    [["recover-storage", "--config", F, "--bogus", "x"], 'unknown option "--bogus"'],
    [["recover-storage", "--config", F, "--config", G], "--config is given twice"],
    [["reconcile-fenced", "--config", F, "--operation", "op", "--new"], "--new is a recover-storage option"],
    [["recover-storage", "--config", F, "--new", "--new"], "--new is given twice"],
    [["recover-storage", "--config", F, "--rebind"], "--rebind needs --new"],
  ];
  for (const [args, detail] of cases) {
    const s = seams(f, "irontrellis-mcp-ops recover-storage"), counts = join(f.root, "watch-" + Math.random().toString(36).slice(2) + ".json");
    const watched = spawnSync(process.execPath, ["--import", WATCH, OPS, ...args], { encoding: "utf8", env: { ...s.env, HEAPB_WATCH_PATH: F, HEAPB_WATCH_OUT: counts }, timeout: 120_000 });
    const plain = spawnSync(process.execPath, [OPS, ...args], { encoding: "utf8", env: { ...process.env, NODE_OPTIONS: "--conditions=irontrellis-test" }, timeout: 120_000 });
    const label = args.join(" ");
    assert.deepEqual(JSON.parse(readFileSync(counts, "utf8")), {}, label + ": gateway.json was never opened, read or stat'ed");
    const trace = lines(s.trace);
    assert.ok(!trace.some((x) => x.kind === "restart"), label + ": no restart");
    assert.deepEqual(trace.filter((x) => x.kind === "decision").map((d) => [d.outcome, d.why]), [["no raise needed", "no plan"]], label);
    assert.equal(watched.status, 2, label);
    assert.deepEqual([watched.status, watched.stdout, watched.stderr], [plain.status, plain.stdout, plain.stderr], label + ": the command's own result");
    const refusal = JSON.parse(watched.stderr.trim().split("\n").at(-1));
    // MR-173 (f22 step 3, G13): a USAGE refusal gains its effect sentence (raised before the command does anything).
    assert.deepEqual([refusal.status, refusal.reason, refusal.detail], ["REFUSED", "USAGE", detail + ". Nothing was changed."], label);
  }
});

// Astra-Sec finding 2 (AS-2), carried to the ops entry: its only static import is the start module, so the step removes its
// restart marker before any command module evaluates. The observer (core/test/support/heap-b-eval-wrapper.mjs) records the marker
// as each module's own code starts.
const OBSERVER = fileURLToPath(new URL("../../core/test/support/heap-b-eval-wrapper.mjs", import.meta.url));
const OPS_START_SET = ["core/test/support/seams-live.mjs", "core/dist/seam-read.js", "core/dist/mem-internal/start-reexec.js", "core/dist/mem-internal/heap-start.js",
  "mcp-gateway/dist/ops-argv.js", "mcp-gateway/dist/young-generation.js", "mcp-gateway/dist/ops-cli-young-generation.js", "mcp-gateway/dist/ops-cli.js"];
const OPS_COMMAND_SIDE = ["mcp-gateway/dist/ops-main.js", "mcp-gateway/dist/config.js", "mcp-gateway/dist/data.js", "core/dist/index.js"];
function observeOps(f, route, args, entry = OPS) {
  const s = seams(f, route), log = join(f.root, "eval-" + Math.random().toString(36).slice(2) + ".jsonl");
  const r = spawnSync(process.execPath, [OBSERVER, ...args], { encoding: "utf8", env: { ...s.env, HEAPB_EVAL_LOG: log, HEAPB_EVAL_BIN: entry }, timeout: 120_000 });
  const images = [];
  for (const l of lines(log)) { if (l.image) images.push({ marker: l.marker, modules: [] }); else images.at(-1).modules.push({ module: l.url.replace(/^.*\/packages\//, ""), marker: l.marker }); }
  return { r, images, trace: lines(s.trace) };
}
const markerSeen = (image) => image.modules.filter((m) => m.marker !== null).map((m) => m.module);

test("AS-2 (ops entry): revoke's restart marker is gone before any command module evaluates, and no command module evaluates in the image that restarts", { skip: WIN_SKIP_EXECVE }, async (t) => {
  const f = await caseFixture(t);
  await f.owner.close();
  const c = readGatewayConfig(f.configFile);
  const { r, images, trace } = observeOps(f, "irontrellis-mcp-ops revoke", ["revoke", "--authority", "write", "--history", c.historyFile]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.equal(JSON.parse(r.stdout).status, "AUTHORITY_REVOKED");
  assert.ok(restartedOnce(trace), JSON.stringify(trace));
  assert.equal(images.length, 2, "two process images");
  assert.equal(images[0].marker, null);
  assert.match(images[1].marker ?? "", /^1:\d+:\d+$/, "the restarted image starts with the marker");
  assert.deepEqual(images[0].modules.map((m) => m.module), OPS_START_SET, "the image that restarts evaluates the start set and nothing else");
  assert.deepEqual(images[1].modules.slice(0, OPS_START_SET.length).map((m) => m.module), OPS_START_SET, "the restarted image evaluates the start set first");
  assert.deepEqual(markerSeen(images[1]), OPS_START_SET, "and only the start set while the marker is set");
  const after = images[1].modules.filter((m) => m.marker === null).map((m) => m.module);
  for (const m of OPS_COMMAND_SIDE) assert.ok(after.includes(m), m + " evaluates after the marker is removed");
});

test("AS-2 (ops entry): recover-storage --config: the gateway's config reader, which the plan needs, loads only in the image without a marker; in the restarted image only the start set sees the marker", { skip: WIN_SKIP_EXECVE }, async (t) => {
  const f = await caseFixture(t);
  await f.owner.close();
  const { r, images, trace } = observeOps(f, "irontrellis-mcp-ops recover-storage", ["recover-storage", "--config", f.configFile]);
  assert.ok(restartedOnce(trace), JSON.stringify(trace) + r.stdout + r.stderr);
  assert.equal(images.length, 2, "two process images");
  assert.ok(images[0].modules.some((m) => m.module === "mcp-gateway/dist/config.js"), "the first image loads the config reader for the plan");
  assert.deepEqual(markerSeen(images[0]), [], "no marker in the first image");
  assert.deepEqual(markerSeen(images[1]), OPS_START_SET, "in the restarted image only the start set evaluates while the marker is set");
  assert.ok(images[1].modules.some((m) => m.module === "mcp-gateway/dist/config.js" && m.marker === null), "the restarted image loads the reader after the marker is removed");
});

test("AS-2 contrast (ops entry): a start that waits before its step, ahead of the command's static imports (as the old top-level await did), lets command modules see the marker", { skip: WIN_SKIP_EXECVE }, async (t) => {
  const f = await caseFixture(t);
  await f.owner.close();
  const c = readGatewayConfig(f.configFile);
  const href = (rel) => pathToFileURL(fileURLToPath(new URL(rel, import.meta.url))).href;
  const start = join(f.root, "old-start.mjs"), old = join(f.root, "old-entry.mjs");
  writeFileSync(start, "import { startOps } from " + JSON.stringify(href("../dist/ops-cli-young-generation.js")) + ";\nawait Promise.resolve();\nawait startOps(process.argv);\n");
  writeFileSync(old, "import " + JSON.stringify(pathToFileURL(start).href) + ";\nimport " + JSON.stringify(href("../dist/ops-main.js")) + ";\n");
  const { r, images, trace } = observeOps(f, "irontrellis-mcp-ops revoke", ["revoke", "--authority", "write", "--history", c.historyFile], old);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.ok(restartedOnce(trace));
  assert.equal(images.length, 2);
  for (const m of OPS_COMMAND_SIDE) {
    assert.ok(images[0].modules.some((x) => x.module === m), m + " evaluated in the image that was replaced");
    assert.ok(images[1].modules.some((x) => x.module === m && x.marker !== null), m + " saw the marker");
  }
});
