import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, realpathSync, rmSync, readFileSync, readdirSync, statSync, writeFileSync, symlinkSync, chmodSync, existsSync, truncateSync } from "node:fs";
import { tmpdir, hostname } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { EngineError, anchorHead, loadOwnerKeyFile, localAnchorLog, openHistoryStore, ownerKeyPathFor } from "@ramex-labs/irontrellis";
import { setup } from "./fixtures.mjs";
import { acquireHostLease, recoverDeadHost, inspectCase, packCase, snapshotCase, verifySnapshot, revokeAuthority } from "../dist/operations.js";
import { createGateway } from "../dist/gateway.js";
import { tracked } from "./support/tmp.mjs";
import { onlyRecoveryAppended } from "./support/storage.mjs";
const WIN_SKIP_EXECVE = process.platform === "win32" && "needs process.execve to restart the command in place (heap and young-generation flags); Windows has none, so the command runs without them (docs/PLATFORMS.md)";
const WIN_SKIP_SYMLINK = process.platform === "win32" && "creates a symbolic link; on Windows that needs administrator rights or developer mode";

const OPS = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url));
/** The parsed lines of a /2 snapshot's manifest. */
const manifestRows = (directory) => readFileSync(join(directory, "snapshot.jsonl"), "utf8").trimEnd().split("\n").map((l) => JSON.parse(l));
const ops = (...args) => spawnSync(process.execPath, [OPS, ...args], { encoding: "utf8" });
async function fixture(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-ops-")))), f = await setup(join(root, "case"));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  return { ...f, root, location: { historyFile: f.local.historyFile, storage: f.config.storage } };
}

test("reconcile-fenced refuses storage and history overrides", async (t) => {
  const f = await fixture(t), otherStorage = join(f.root, "other-storage");
  mkdirSync(otherStorage, { mode: 0o700 });
  const before = readFileSync(f.local.historyFile);
  for (const [flag, value] of [["--storage", otherStorage], ["--history", f.local.historyFile]]) {
    const result = ops("reconcile-fenced", "--config", f.configFile, "--operation", "fixture", flag, value);
    assert.equal(result.status, 2);
    assert.match(result.stderr, /reconcile-fenced takes its history and storage only from --config/);
  }
  assert.deepEqual(readFileSync(f.local.historyFile), before);
  assert.deepEqual(readdirSync(otherStorage), []);
});

test("inspection counts local STOPPING filenames without attributing or reading them", { skip: WIN_SKIP_SYMLINK }, async (t) => {
  const f = await fixture(t), name = "a".repeat(64) + ".stopping.json", path = join(f.config.storage, name);
  assert.equal(inspectCase(f.location).stoppingFiles, 0);
  writeFileSync(path, "{private:unparsed", { mode: 0o600 });
  const before = readFileSync(path), result = inspectCase(f.location), text = JSON.stringify(result);
  assert.equal(result.stoppingFiles, 1);
  assert.ok(result.warnings.includes("LOCAL_STOPPING_FILES_PRESENT"));
  assert.match(result.stoppingNotice, /irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id>/);
  assert.equal(text.includes("private:unparsed"), false);
  assert.equal(text.includes(name), false);
  assert.deepEqual(readFileSync(path), before);
  rmSync(path); symlinkSync(join(f.root, "missing"), path);
  assert.throws(() => inspectCase(f.location), /PRIVATE_FILE_INVALID/);
});

test("one live host owns a case, release is idempotent and cannot be force-reclaimed", async (t) => {
  const f = await fixture(t), lease = acquireHostLease(f.config.storage);
  assert.throws(() => acquireHostLease(f.config.storage), /HOST_ALREADY_OWNED/);
  assert.throws(() => recoverDeadHost(f.config.storage), /HOST_STILL_RUNNING/);
  lease.assertOwned();
  lease.release();
  lease.release();
  const next = acquireHostLease(f.config.storage);
  next.release();
});

test("explicit dead same-host recovery changes no history or authority", async (t) => {
  const f = await fixture(t), child = spawnSync(process.execPath, ["-e", "process.stdout.write(String(process.pid))"]), pid = Number(child.stdout.toString());
  const before = readFileSync(f.local.historyFile);
  // MR-224 N1: recover-dead-host judges a pid only in the place it was recorded in: this process's own lease record, with the
  // ended pid (a version-1 record is refused: packclose-01.test.mjs).
  const own = acquireHostLease(f.config.storage), record = JSON.parse(readFileSync(join(f.config.storage, "gateway-host.lock.json"), "utf8"));
  own.release();
  writeFileSync(join(f.config.storage, "gateway-host.lock.json"), JSON.stringify({ ...record, pid, nonce: "fixture" }), { mode: 0o600 });
  assert.equal(recoverDeadHost(f.config.storage).historyChanged, false);
  assert.deepEqual(readFileSync(f.local.historyFile), before);
  acquireHostLease(f.config.storage).release();
});

test("different host, bad metadata and symlink leases are never reclaimed", { skip: WIN_SKIP_SYMLINK }, async (t) => {
  const f = await fixture(t), path = join(f.config.storage, "gateway-host.lock.json");
  writeFileSync(path, JSON.stringify({ version: "irontrellis-gateway-host/1", host: "another-host", pid: 99999999, nonce: "fixture" }), { mode: 0o600 });
  assert.throws(() => recoverDeadHost(f.config.storage), /HOST_RECOVERY_UNVERIFIED/);
  rmSync(path);
  writeFileSync(path, "{}", { mode: 0o600 });
  // Batch 15 (EMPTY-LEASE-DESIGN-03.md section 4, T3; expectation change, named in its commit): "{}" is valid JSON that is not a
  // lease record (class B): HOST_RECOVERY_UNVERIFIED with reason LEASE_RECORD_INVALID, the file kept. rc.3: INVALID_INPUT from the
  // record's field check.
  assert.throws(() => recoverDeadHost(f.config.storage), (error) => error?.code === "HOST_RECOVERY_UNVERIFIED" && error.reason === "LEASE_RECORD_INVALID");
  assert.equal(readFileSync(path, "utf8"), "{}", "kept");
  rmSync(path);
  symlinkSync(f.local.historyFile, path);
  assert.throws(() => recoverDeadHost(f.config.storage), /ELOOP/);
});

test("a replaced lease is detected and never removed by the former owner", async (t) => {
  const f = await fixture(t), lease = acquireHostLease(f.config.storage), path = join(f.config.storage, "gateway-host.lock.json");
  const record = JSON.parse(readFileSync(path));
  record.nonce = "replacement";
  writeFileSync(path, JSON.stringify(record));
  assert.throws(() => lease.assertOwned(), /HOST_NOT_OWNED/);
  assert.throws(() => lease.release(), /HOST_NOT_OWNED/);
});

test("inspection reports counts, capacity and chain status without private content or paths", async (t) => {
  const f = await fixture(t);
  writeFileSync(join(f.config.storage, "private.json"), "secret:should-not-appear", { mode: 0o600 });
  const result = inspectCase(f.location), text = JSON.stringify(result);
  assert.ok(result.eventCount > 0);
  assert.equal(result.maxEvents, null);
  assert.equal(result.mode, "OPEN");
  assert.equal(result.chain, "OK");
  assert.equal(result.rollback, false);
  assert.equal(result.format, "irontrellis-event/2");
  assert.equal(text.includes("secret"), false);
  assert.equal(text.includes(f.root), false);
  assert.equal(text.includes("worker"), false);
});

test("private offline snapshot verifies without signing keys or live restore authority", async (t) => {
  const f = await fixture(t), directory = join(f.root, "snapshot");
  writeFileSync(join(f.config.storage, "note.json"), "{}", { mode: 0o600 });
  assert.equal(snapshotCase({ ...f.location, directory }).status, "PRIVATE_SNAPSHOT_CREATED");
  const verified = verifySnapshot(directory);
  assert.equal(verified.currentnessEstablished, false);
  assert.equal(verified.restoreAuthorized, false);
  assert.equal(manifestRows(directory).some((row) => typeof row.path === "string" && row.path.includes("key")), false);
  assert.equal(inspectCase(f.location).leasePresent, false);
  assert.throws(() => snapshotCase({ ...f.location, directory }), /SNAPSHOT_TARGET_INVALID/);
});

test("snapshot refuses an active gateway, a public directory and symlink records", { skip: WIN_SKIP_SYMLINK }, async (t) => {
  const f = await fixture(t), directory = join(f.root, "snapshot"), lease = acquireHostLease(f.config.storage);
  assert.throws(() => snapshotCase({ ...f.location, directory }), /HOST_ALREADY_OWNED/);
  lease.release();
  symlinkSync(f.config.keyFile, join(f.config.storage, "link.json"));
  assert.throws(() => snapshotCase({ ...f.location, directory }), /PRIVATE_FILE_INVALID/);
  assert.equal(existsSync(join(f.config.storage, "gateway-host.lock.json")), false);
});

test("snapshot checksum alteration and unlisted additions are refused", async (t) => {
  const f = await fixture(t), directory = join(f.root, "snapshot");
  snapshotCase({ ...f.location, directory });
  writeFileSync(join(directory, "records", "injected.json"), "{}", { mode: 0o600 });
  assert.throws(() => verifySnapshot(directory), /SNAPSHOT_INVALID/);
  rmSync(join(directory, "records", "injected.json"));
  writeFileSync(join(directory, "history.jsonl"), "changed", { mode: 0o600 });
  assert.throws(() => verifySnapshot(directory), /SNAPSHOT_MISMATCH/);
});

test("unsafe record permissions and oversized files are refused in diagnostics", async (t) => {
  const f = await fixture(t), path = join(f.config.storage, "bad.json");
  writeFileSync(path, "{}", { mode: 0o644 });
  // Windows: mode bits are synthetic and not checked (docs/PLATFORMS.md §3); the size check below applies everywhere.
  if (process.platform !== "win32") assert.throws(() => inspectCase(f.location), /PRIVATE_FILE_INVALID/);
  chmodSync(path, 0o600);
  writeFileSync(path, Buffer.alloc(131073));
  assert.throws(() => inspectCase(f.location), /PRIVATE_FILE_INVALID/);
});

test("revoke writes one control event, is idempotent and takes effect on the running gateway", async (t) => {
  const f = await fixture(t), g = await createGateway({ ...f.config, local: f.local });
  t.after(() => g.close());
  assert.equal(g.why("create_incident_ticket").decision, "ALLOW");
  const before = openHistoryStore(f.local.historyFile).state().events.length;
  const revoked = await revokeAuthority({ historyFile: f.local.historyFile, authority: "write" });
  assert.equal(revoked.status, "AUTHORITY_REVOKED");
  assert.equal(revoked.authorityChanged, true);
  assert.equal(openHistoryStore(f.local.historyFile).state().events.length, before + 1);
  assert.equal(g.why("create_incident_ticket").decision, "DENY");
  const denied = await g.run("create_incident_ticket", { title: "after revocation" });
  assert.equal(denied.status, "DENIED");
  // Format 2 (SPEC §10.1): the DENY is recorded as a CORE refusal signed by the worker's own session.
  assert.equal(denied.refusal.recorded, true);
  const refusal = openHistoryStore(f.local.historyFile).state().events.at(-1);
  assert.equal(refusal.type, "REQUEST_REFUSED");
  assert.deepEqual([refusal.data.refusalSource, refusal.data.request.actorId, refusal.data.code], ["CORE", "worker", "REVOKED"]);
  const again = await revokeAuthority({ historyFile: f.local.historyFile, authority: "write" });
  assert.equal(again.status, "ALREADY_REVOKED");
  assert.equal(again.eventId, revoked.eventId);
  assert.equal(openHistoryStore(f.local.historyFile).state().events.length, before + 2);
  await assert.rejects(revokeAuthority({ historyFile: f.local.historyFile, authority: "absent" }), /UNKNOWN_AUTHORITY/);
});

test("after a revoke, a job that already ran reconciles with its retained reply and is not sent again", async (t) => {
  const f = await fixture(t), g = await createGateway({ ...f.config, local: f.local });
  t.after(() => g.close());
  const first = await g.run("create_incident_ticket", { title: "before revocation" });
  assert.equal(first.status, "RESPONSE_RETAINED");
  assert.equal((await revokeAuthority({ historyFile: f.local.historyFile, authority: "write" })).status, "AUTHORITY_REVOKED");
  const repeat = await g.run("create_incident_ticket", { title: "before revocation" });
  assert.equal(repeat.status, "RECONCILIATION_ONLY");
  assert.ok(first.upstreamResult !== undefined);
  assert.deepEqual(repeat.upstreamResult, first.upstreamResult);
  assert.equal(readdirSync(f.directory).filter((n) => n.startsWith("ticket-")).length, 1);
});

test("the ops CLI has --help, revoke, inspect by --config, and bounded refusals", async (t) => {
  const f = await fixture(t);
  for (const flag of ["--help", "-h", "help"]) {
    const help = ops(flag);
    assert.equal(help.status, 0);
    assert.match(help.stdout, /Usage: irontrellis-mcp-ops/);
    assert.match(help.stdout, /revoke/);
  }
  const none = ops();
  assert.equal(none.status, 2);
  assert.match(none.stdout, /Usage/);
  const inspect = ops("inspect", "--config", f.configFile);
  assert.equal(inspect.status, 0, inspect.stderr);
  assert.equal(JSON.parse(inspect.stdout).mode, "OPEN");
  const revoke = ops("revoke", "--config", f.configFile, "--authority", "read");
  assert.equal(revoke.status, 0, revoke.stderr);
  assert.equal(JSON.parse(revoke.stdout).status, "AUTHORITY_REVOKED");
  const byHistory = ops("revoke", "--history", f.local.historyFile, "--authority", "read");
  assert.equal(JSON.parse(byHistory.stdout).status, "ALREADY_REVOKED");
  const unknown = ops("revoke", "--history", f.local.historyFile, "--authority", "absent");
  assert.equal(unknown.status, 2);
  // MR-173 (f22 step 3, G5): the generic ops form gains its sentence, effect and next step (keys added, none renamed).
  assert.deepEqual(JSON.parse(unknown.stderr.trim().split("\n").at(-1)), { status: "REFUSED", reason: "UNKNOWN_AUTHORITY",
    detail: "The command refused (UNKNOWN_AUTHORITY). Nothing was revoked.", nextStep: "Find the authority id with irontrellis handover <agent>, which lists the permissions of an agent, then run revoke again." });
  const bad = ops("frobnicate", "--storage", f.config.storage);
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /Usage/);
  // MR-173 (f22 step 3, G13): USAGE gains its effect sentence and next step.
  assert.deepEqual(JSON.parse(bad.stderr.trim().split("\n").at(-1)), { status: "REFUSED", reason: "USAGE", detail: 'unknown command "frobnicate". Nothing was changed.',
    nextStep: "Run irontrellis-mcp-ops --help and check the command's options." });
  const flag = ops("inspect", "--bogus", "x");
  // MR-173 (f22 step 3, G13): USAGE gains its effect sentence (inspect: "Nothing was reported.") and next step.
  assert.deepEqual(JSON.parse(flag.stderr.trim().split("\n").at(-1)), { status: "REFUSED", reason: "USAGE", detail: 'unknown option "--bogus". Nothing was reported.',
    nextStep: "Run irontrellis-mcp-ops --help and check the command's options." });
  assert.equal(ops("snapshot", "--help").status, 0);
  const missing = ops("inspect", "--history", f.local.historyFile);
  assert.equal(missing.status, 2);
  assert.match(JSON.parse(missing.stderr.trim().split("\n").at(-1)).detail, /missing --storage/);
  if (process.platform !== "win32") { // Windows: mode bits are synthetic and not checked (docs/PLATFORMS.md §3)
    chmodSync(f.configFile, 0o644);
    const exposed = JSON.parse(ops("inspect", "--config", f.configFile).stderr.trim().split("\n").at(-1));
    assert.equal(exposed.reason, "STORAGE_UNAVAILABLE");
    // MR-173 (f22 step 3, G5): the same detail, then inspect's effect sentence.
    assert.match(exposed.detail, /^gateway\.json: has mode 0644; it must be owner-only \(0600\)\. Nothing was reported\.$/);
  }
});

test("a snapshot holds the pinned head, the anchor log and gateway.json, and never a key file", { skip: WIN_SKIP_EXECVE }, async (t) => {
  const f = await fixture(t), directory = join(f.root, "snapshot"), history = f.local.historyFile;
  const signer = loadOwnerKeyFile(ownerKeyPathFor(history));
  await anchorHead(openHistoryStore(history, { signer }), signer, localAnchorLog(history + ".anchors"), { id: "event:anchor:snapshot-test", anchoredAt: Date.now() });
  assert.ok(existsSync(history + ".head") && existsSync(history + ".anchors") && existsSync(ownerKeyPathFor(history)));
  const made = ops("snapshot", "--config", f.configFile, "--directory", directory);
  assert.equal(made.status, 0, made.stderr);
  const { memory, ...snapshot } = JSON.parse(made.stdout);
  assert.equal(memory.version, "irontrellis-memory/1");
  assert.equal(memory.mode, "BOUNDED");
  const numericFields = ["events", "admissions", "historyBytes", "stateRecords", "migratedPrefixEvents", "indexEntries", "plannedPositions", "largestBody",
    "tables", "bodiesInMemory", "buffers", "staging", "commandTables", "eventCacheLineBytes", "hydratedBodyBytes", "pinnedBodyBytesPeak",
    "residentPopulationBodyBytes", "commandListEntries", "workFileLiveBytes", "workFileAppendedBytes", "workFileLength", "workFileCompactions", "deterministicBound", "maxRss"];
  assert.deepEqual(Object.keys(memory).sort(), ["version", "mode", ...numericFields].sort());
  for (const field of numericFields) assert.ok(Number.isSafeInteger(memory[field]) && memory[field] >= 0 && !Object.is(memory[field], -0), field);
  assert.equal(memory.historyBytes, statSync(history).size);
  assert.equal(memory.events, readFileSync(history, "utf8").trimEnd().split("\n").length);
  assert.ok(memory.stateRecords >= memory.events && memory.migratedPrefixEvents <= memory.events);
  assert.ok(memory.workFileLiveBytes <= memory.workFileLength && memory.workFileLength <= memory.workFileAppendedBytes);
  assert.equal(memory.deterministicBound, 98 * 1024 * 1024 + 140 * memory.events + 32 * memory.migratedPrefixEvents +
    176 * (memory.stateRecords - memory.events) + 32 * memory.indexEntries + 88 * memory.plannedPositions + 3 * memory.largestBody + 96 * memory.admissions);
  assert.ok(memory.maxRss > 0);
  // Compare the complete non-memory snapshot contract; do not discard unknown fields.
  // 3A fix M10 (Coordinator ruling, 18 Nov 2026; D40): the result gains youngGenerationBound (the ops CLI re-executes this
  // command with --max-semi-space-size=8, so "applied:8"); memory/1 above is unchanged.
  // Coordinator ruling on RSS-GAP-02 (D40): and oldGenerationGrowth, "applied:30" (the same re-exec adds --heap-growing-percent=30
  // when a probe of this Node with the flag exits 0; elsewhere it restarts without the flag: slice-A review High 2, D40).
  const growthAccepted = spawnSync(process.execPath, ["--max-semi-space-size=8", "--heap-growing-percent=30", "-e", "0"], { stdio: "ignore" }).status === 0;
  assert.deepEqual({ ...snapshot, files: undefined, walk: undefined, liveOrphans: undefined }, { status: "PRIVATE_SNAPSHOT_CREATED", format: 2, files: undefined, walk: undefined, pinnedHead: true, anchors: true, witnessState: false, configuration: true, packedFiles: 0, liveOrphans: undefined, keysIncluded: false, restoreAuthorized: false, remoteWitnessCheck: "NOT_REQUIRED", currentnessEstablished: false, youngGenerationBound: "applied:8", oldGenerationGrowth: growthAccepted ? "applied:30" : `not applied:unsupported by this Node (${process.version})` });
  assert.match(JSON.parse(made.stdout).walk, /^(linux-proc-fd|macos-private-ancestry)$/);
  assert.deepEqual(readdirSync(directory).sort(), ["gateway.json", "history.jsonl", "history.jsonl.anchors", "history.jsonl.head", "records", "snapshot.jsonl"]);
  for (const [copy, original] of [["history.jsonl", history], ["history.jsonl.head", history + ".head"], ["history.jsonl.anchors", history + ".anchors"], ["gateway.json", f.configFile]]) {
    assert.deepEqual(readFileSync(join(directory, copy)), readFileSync(original), copy);
  }
  assert.equal(manifestRows(directory).some((row) => typeof row.path === "string" && /key/.test(row.path)), false);
  const verified = verifySnapshot(directory);
  assert.equal(verified.pinnedHeadStatus, "MATCHES");
  assert.equal(verified.anchors, true);
  assert.equal(verified.configuration, true);
  writeFileSync(join(directory, "history.jsonl.head"), "{}", { mode: 0o600 });
  assert.throws(() => verifySnapshot(directory), /SNAPSHOT_MISMATCH/);
  // Without --config there is no gateway.json to copy, and a missing pin is simply not copied.
  const bare = join(f.root, "bare");
  rmSync(history + ".anchors");
  assert.equal(snapshotCase({ ...f.location, directory: bare }).anchors, false);
  assert.deepEqual(readdirSync(bare).sort(), ["history.jsonl", "history.jsonl.head", "records", "snapshot.jsonl"]);
  assert.equal(verifySnapshot(bare).configuration, false);
});

test("snapshot into a directory whose parent is not 0700 says why", { skip: process.platform === "win32" && "Windows has no POSIX modes: the directory's ACL protects it (docs/PLATFORMS.md §3)" }, async (t) => {
  const f = await fixture(t), parent = join(f.root, "shared");
  mkdirSync(parent, { mode: 0o755 });
  chmodSync(parent, 0o755);
  const refused = ops("snapshot", "--config", f.configFile, "--directory", join(parent, "snapshot"));
  assert.equal(refused.status, 2);
  const line = JSON.parse(refused.stderr.trim().split("\n").at(-1));
  assert.equal(line.reason, "STORAGE_UNAVAILABLE");
  // MR-185 (f22, the Coordinator's ruling 2026-11-29T16:35:36Z): the path is the named field "path" (kept in full), and the
  // authored detail names none.
  assert.match(line.detail, /^the snapshot's parent directory: the directory has mode 0755; it must be owner-only \(0700\)/);
  assert.match(line.path, /shared$/);
});

test("snapshot into a directory whose parent is missing or open to others: the next step speaks of that folder, not of the record directory", async (t) => {
  const f = await fixture(t), open = join(f.root, "open"), cases = [[join(f.root, "absent"), /does not exist/]];
  mkdirSync(open, { mode: 0o755 }); chmodSync(open, 0o755);
  if (process.platform !== "win32") cases.push([open, /has mode 0755/]); // Windows has no modes: only the missing folder there
  for (const [parent, why] of cases) {
    const line = JSON.parse(ops("snapshot", "--config", f.configFile, "--directory", join(parent, "snapshot")).stderr.trim().split("\n").at(-1));
    assert.equal(line.reason, "STORAGE_UNAVAILABLE"); assert.match(line.detail, why);
    assert.match(line.nextStep, /^The folder that is to hold the snapshot must be there/); assert.doesNotMatch(line.nextStep, /record directory/);
  }
});

test("operator tools accept valid histories above 8 MiB; legacy size limits and bounded invalid-line refusals remain distinct", async (t) => {
  const f = await fixture(t);
  // Past the former 8 MiB cap of the operator tools (about 1,000 large grants here; about 10,000 ordinary events).
  const actions = Array.from({ length: 32 }, (_, i) => `act:${"y".repeat(110)}:${i}`), resources = Array.from({ length: 32 }, (_, i) => `document:${"x".repeat(110)}:${i}`);
  for (let n = 0; statSync(f.local.historyFile).size <= 8 * 1024 * 1024 + 4096; n++) {
    await f.owner.grant({ id: `bulk:${n}`, to: "worker", actions, resources, expiresAt: Date.now() + 3600000 });
  }
  const inspected = ops("inspect", "--config", f.configFile);
  assert.equal(inspected.status, 0, inspected.stderr);
  assert.equal(JSON.parse(inspected.stdout).limits.historyBytes, 1024 * 1024 * 1024);
  const directory = join(f.root, "snapshot");
  assert.equal(ops("snapshot", "--config", f.configFile, "--directory", directory).status, 0);
  assert.equal(ops("verify", "--directory", directory).status, 0);
  // The legacy inspectCase API rejects total size first. The bounded CLI reads
  // the retained file boundary first, so this zero-filled sparse file is invalid input,
  // not a valid large history proving a whole-history capacity limit.
  const huge = join(f.root, "huge.jsonl");
  writeFileSync(huge, "", { mode: 0o600 });
  truncateSync(huge, 1024 * 1024 * 1024 + 1);
  assert.throws(() => inspectCase({ historyFile: huge, storage: f.config.storage }), (error) =>
    error.code === "PRIVATE_FILE_TOO_LARGE" && /is 1073741825 bytes; the limit is 1073741824 bytes/.test(error.detail));
  const bounded = ops("inspect", "--history", huge, "--storage", f.config.storage);
  assert.notEqual(bounded.status, 0);
  const refused = JSON.parse(bounded.stderr.trim().split("\n").at(-1));
  assert.equal(refused.reason, "INVALID_HISTORY");
  assert.match(refused.detail, /history file has an incomplete record/);
  // The same defect below both historical size caps establishes that this
  // verdict describes invalid records, not a relabelled total-size limit.
  truncateSync(huge, 4096);
  const smallInvalid = ops("inspect", "--history", huge, "--storage", f.config.storage);
  assert.notEqual(smallInvalid.status, 0);
  const smallRefusal = JSON.parse(smallInvalid.stderr.trim().split("\n").at(-1));
  assert.equal(smallRefusal.reason, "INVALID_HISTORY");
  assert.match(smallRefusal.detail, /history file has an incomplete record/);
});

test("irontrellis-mcp-ops and irontrellis-mcp-gateway answer --version with the package version", () => {
  const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const r = ops("--version");
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout, `irontrellis-mcp-ops ${version}\n`);
  const gateway = spawnSync(process.execPath, [fileURLToPath(new URL("../dist/cli.js", import.meta.url)), "--version"], { encoding: "utf8" });
  assert.equal(gateway.status, 0, gateway.stderr);
  assert.equal(gateway.stdout, `irontrellis-mcp-gateway ${version}\n`);
});

test("B2 step 1: inspect counts barriers/<stem>/ records and refuses a stray entry; snapshot /1 refuses a case with barrier folders", async (t) => {
  const f = await fixture(t), stem = "ab".repeat(32), folder = join(f.config.storage, "barriers", stem);
  const before = inspectCase(f.location);
  mkdirSync(folder, { recursive: true, mode: 0o700 });
  writeFileSync(join(folder, "barrier-0.json"), "{}", { mode: 0o600 });
  const after = inspectCase(f.location);
  assert.equal(after.recordFiles, before.recordFiles + 1);
  assert.equal(after.recordBytes, before.recordBytes + 2);
  const directory = join(f.root, "with-barriers");
  // Snapshot /2 (B2 §7.2, CHOICES-04 D1): an unadmitted barrier folder is a live orphan tree, kept, counted and verified.
  assert.equal(snapshotCase({ ...f.location, directory }).status, "PRIVATE_SNAPSHOT_CREATED");
  assert.ok(existsSync(join(directory, "records", "barriers", stem, "barrier-0.json")));
  assert.equal(verifySnapshot(directory).status, "PRIVATE_SNAPSHOT_VERIFIED");
  writeFileSync(join(folder, "notes.txt"), "x", { mode: 0o600 });
  assert.throws(() => inspectCase(f.location), (e) => e.code === "RECORD_NAME_INVALID");
});

test("snapshot /2 keeps up to 4,096 live orphans and refuses 4,097 before anything is written (B2 §7.2, RECORD_CAPACITY {LIVE_ORPHANS})", async (t) => {
  const f = await fixture(t), kept = join(f.root, "kept"), refused = join(f.root, "refused");
  const before = readdirSync(f.config.storage).length;
  for (let n = 0; n < 4096 - before; n += 1) writeFileSync(join(f.config.storage, `${n.toString(16).padStart(64, "0")}.report.json`), "{}", { mode: 0o600 });
  assert.equal(snapshotCase({ ...f.location, directory: kept }).status, "PRIVATE_SNAPSHOT_CREATED");
  assert.equal(verifySnapshot(kept).status, "PRIVATE_SNAPSHOT_VERIFIED");
  writeFileSync(join(f.config.storage, `${"f".repeat(64)}.report.json`), "{}", { mode: 0o600 });
  assert.throws(() => snapshotCase({ ...f.location, directory: refused }), (e) => e.code === "RECORD_CAPACITY" && e.reason === "LIVE_ORPHANS");
  assert.equal(existsSync(refused), false, "no partial snapshot directory");
});

test("recover-storage CLI refuses overrides and live lease; an empty replacement needs --new, which records only the recovery", async (t) => {
  const f = await fixture(t), before = readFileSync(f.local.historyFile), other = join(f.root, "other");
  mkdirSync(other, { mode: 0o700 });
  const override = ops("recover-storage", "--config", f.configFile, "--storage", other);
  assert.equal(override.status, 2);
  assert.match(override.stderr, /only from --config/);
  assert.deepEqual(readdirSync(other), []);
  const lease = acquireHostLease(f.config.storage);
  const occupied = ops("recover-storage", "--config", f.configFile);
  assert.equal(occupied.status, 2);
  assert.match(occupied.stderr, /HOST_ALREADY_OWNED/);
  lease.release();
  rmSync(f.config.storage, { recursive: true });
  const missing = ops("recover-storage", "--config", f.configFile);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /STORAGE_UNAVAILABLE/);
  mkdirSync(f.config.storage, { mode: 0o700 });
  // Version set 2.4: published storage that was lost is never republished (that would keep the old boundary).
  const plain = ops("recover-storage", "--config", f.configFile);
  assert.equal(plain.status, 2);
  assert.match(plain.stderr, /recover-storage --config <gateway\.json> --new/);
  assert.deepEqual(readFileSync(f.local.historyFile), before);
  const result = ops("recover-storage", "--config", f.configFile, "--new");
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).status, "STORAGE_RECOVERED");
  onlyRecoveryAppended(f.local.historyFile, before);
  const misplaced = ops("snapshot", "--config", f.configFile, "--new");
  assert.equal(misplaced.status, 2);
  assert.match(misplaced.stderr, /--new is a recover-storage option/);
});

test("B3 stage 1 (spec r3 §15.3, §15.4): after a pack, inspect counts packed/ through the one loader and answers; snapshot /2 copies packed records with the slot from gateway.json (full gate 0729Z, verify-install)", async (t) => {
  const f = await fixture(t);
  const g = await createGateway({ ...f.config, local: f.local });
  assert.equal((await g.run("create_incident_ticket", { title: "Investigate incident 42" })).status, "RESPONSE_RETAINED");
  await g.close();
  const before = inspectCase(f.location);
  assert.deepEqual({ ...before.packed }, { indexes: 0, operations: 0, admissions: 1 });
  assert.equal((await packCase(f.configFile)).committed.length, 1);
  // The gateway's own close packs too (cli.ts); inspect after that is what verify-install runs.
  const after = inspectCase(f.location);
  assert.deepEqual({ ...after.packed }, { indexes: 1, operations: 1, admissions: 1 });
  assert.equal(after.recordFiles, before.recordFiles, "packed/ is not counted as record files; the loose originals stay until W5");
  const r = ops("inspect", "--config", f.configFile);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(JSON.parse(r.stdout).packed.indexes, 1);
  const directory = join(f.root, "with-packed");
  // Snapshot /2 (CHOICES-04 D4): packed records need gateway.json, whose storage binding gives the slot.
  assert.throws(() => snapshotCase({ ...f.location, directory }), (e) => e.code === "SNAPSHOT_UNSUPPORTED" && e.reason === "CONFIGURATION_REQUIRED");
  assert.equal(existsSync(directory), false, "nothing written");
  assert.equal(snapshotCase({ ...f.location, directory, configFile: f.configFile }).packedFiles, 2);
  const verified = verifySnapshot(directory);
  assert.deepEqual([verified.format, verified.packedIndexes, verified.packedOperations], [2, 1, 1]);
});

test("--help beside another argument of irontrellis-mcp-ops may be a value that a script passes on: exit 2, and nothing is done", () => {
  // Beside another argument it may be a value that a script passes on: exit 2, and nothing is done.
  for (const value of ["--help", "-h"]) for (const args of [["verify", "--directory", value], ["verify", "--directory", "d", value], ["revoke", "--history", "h", "--authority", value]]) {
    const r = ops(...args);
    assert.deepEqual([r.status, r.stdout], [2, ""], args.join(" ")); assert.match(r.stderr, /\n\{"status":"REFUSED","reason":"USAGE","detail":"--help stands alone or directly after the command\. Nothing was /);
  }
});

// UNR-2: the guide promised a report with `rollback: true`; a history behind its pin gets no report at all.
test("inspect refuses a history cut back behind its pin, and the guide says so", async (t) => {
  const f = await fixture(t), history = f.local.historyFile;
  assert.equal(ops("inspect", "--config", f.configFile).status, 0);
  const pinned = openHistoryStore(history).pinnedHead().position;
  writeFileSync(history, readFileSync(history, "utf8").split("\n").slice(0, pinned).join("\n") + "\n", { mode: 0o600 });
  const r = ops("inspect", "--config", f.configFile), answer = JSON.parse(r.stderr.trim().split("\n").at(-1));
  assert.equal(r.status, 2, r.stderr);
  assert.equal(r.stdout, "");
  assert.match(r.stderr, /ROLLBACK_DETECTED/);
  assert.deepEqual([answer.status, answer.reason, answer.errorReason, answer.pinnedPosition, answer.headPosition], ["REFUSED", "ROLLBACK_DETECTED", "BEHIND_PIN", pinned, pinned - 1]);
  assert.throws(() => inspectCase(f.location), (e) => e?.code === "ROLLBACK_DETECTED");
  const guide = readFileSync(new URL("../docs/OPERATIONS.md", import.meta.url), "utf8");
  assert.equal(guide.includes("`rollback: true`"), false);
  assert.match(guide, /behind its pin, `inspect` gives no report and refuses with `ROLLBACK_DETECTED`/);
});

// INS-1: the preload changes the history's time during the look, as a call admitted by a running gateway does.
test("inspect beside a writer refuses in words of its own: run it again, not a snapshot with every writer stopped", async (t) => {
  const step = "A running gateway that takes a call during the look causes this: run inspect again. If it happens every time, pause the calls or stop the gateway first, and make sure no restore, copy, backup or sync tool is working on the case.";
  const f = await fixture(t), writer = join(f.root, "writer.mjs");
  writeFileSync(writer, `import fs from "node:fs"; import { syncBuiltinESMExports } from "node:module"; const open = fs.opendirSync; let n = 0;
    fs.opendirSync = (...a) => { fs.utimesSync(${JSON.stringify(f.local.historyFile)}, ++n, n); return open(...a); }; syncBuiltinESMExports();`);
  const r = spawnSync(process.execPath, ["--import", pathToFileURL(writer).href, OPS, "inspect", "--config", f.configFile], { encoding: "utf8" });
  assert.equal(r.status, 2, r.stderr);
  assert.equal(r.stdout, "");
  assert.match(r.stderr, /WALK_CHANGED/);
  assert.deepEqual(JSON.parse(r.stderr.trim().split("\n").at(-1)), { status: "REFUSED", reason: "WALK_CHANGED",
    detail: "A file of the case changed while inspect read it. Nothing was reported.", nextStep: step });
  // What a call during the replay gives, and most often does: the same step; a snapshot keeps its own.
  const { publicRefusalDiagnostic } = await import("../dist/snapshot-public-error.js"), conflict = new EngineError("HISTORY_CONFLICT", "changed", { reason: "CHANGED_DURING_RUN" });
  assert.equal(publicRefusalDiagnostic(conflict, "inspect").nextStep, step);
  assert.match(publicRefusalDiagnostic(conflict, "snapshot").nextStep, /^Make sure no gateway/);
  assert.equal(ops("inspect", "--config", f.configFile).status, 0, "again, with nobody writing");
});
