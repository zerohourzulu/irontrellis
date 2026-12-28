// verify and export verify confirm a history's identity from outside the file (founder decision 4cb): --expect-history-id,
// --expect-owner-key and --expect-owner-keys. A substitute history (the same events signed under other keys) verifies
// clean on its own terms and is refused only against the published id and keys.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createLocalOwner, createLocalDomain, keyPairFromPrivateKey, signHashWith, sshPublicKeyOf } from "@ramex-labs/irontrellis";
import { tracked } from "./support/tmp.mjs";
import { expectedWord, runPrinted } from "./support/printed-command.mjs";
import { homeEnv, isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
// Public, synthetic test-only seeds. No user key or live service is used.
const pair = (id, n) => keyPairFromPrivateKey("ed25519", id, `0x${n.toString(16).padStart(64, "0")}`);
const publicKey = ({ keyId, scheme, credential }) => ({ keyId, scheme, credential });
// 4ge: export verify --allow-unauthenticated-start keeps its comment in the per-user log: never the real one in a test.
const HOME = tracked(mkdtempSync(join(tmpdir(), "irontrellis-verify-identity-home-")));
test.after(() => rmSync(HOME, { recursive: true, force: true }));
// MR-464: the whole home is the test's own folder (homeEnv), not only IRONTRELLIS_HOME.
const run = (args) => spawnSyncBounded(process.execPath, [BIN, ...args], { encoding: "utf8", input: "", env: { ...process.env, NO_COLOR: "1", ...homeEnv(HOME), IRONTRELLIS_HOME: HOME } }, 60_000);
const UNAUTHENTICATED = ["--allow-unauthenticated-start", "--reason", "test: check the transition of a partial view"];
const json = (args) => { const r = run([...args, "--json"]); return { code: r.status, doc: JSON.parse(r.stdout), stderr: r.stderr }; };
const verifyArgs = (history, ...rest) => ["verify", "--history", history, "--no-remote", "--reason", "test: offline identity check of a local history", ...rest];

/** A history written by `owner` (with co-owner keys `co`); the same calls on the same domain give the same events but for the keys. */
async function history(dir, name, owner, co = [], domain = createLocalDomain()) {
  const file = join(dir, `${name}.jsonl`);
  const handle = await createLocalOwner({ historyFile: file, domain, owner: "operations", controller: "operator", now: () => 1000,
    signer: { ...publicKey(owner), signHash: signHashWith(owner) }, ...(co.length === 0 ? {} : { coOwnerKeys: co.map(publicKey) }) });
  await handle.flush(); handle.close();
  return file;
}
const tempDir = (t) => { const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-4cb-"))); t.after(() => rmSync(dir, { recursive: true, force: true })); return dir; };

test("4cb: verify states the identity it read; with the published history id and owner keys it confirms them", async (t) => {
  const dir = tempDir(t), o1 = pair("owner:1", 0x4cb01);
  const file = await history(dir, "h", o1);
  const plain = json(verifyArgs(file));
  assert.equal(plain.code, 0, plain.stderr);
  assert.equal(plain.doc.ok, true);
  const { historyId, ownerKeys } = plain.doc.identity;
  assert.match(historyId, /^0x[0-9a-f]{64}$/);
  assert.deepEqual(ownerKeys, [o1.credential]);
  assert.equal(plain.doc.identity.confirmed, false);
  assert.deepEqual(plain.doc.identity.mismatches, []);
  // Without the options the human report says, in plain words, where the identity came from.
  const human = run(verifyArgs(file));
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /history id +0x[0-9a-f]{64} \(read from the file\)/);
  assert.match(human.stdout, /The history id and the first owner keys were read from the file itself, not confirmed against a source outside it: a substitute history signed with other keys would verify the same way\./);
  // A match passes and says so.
  const matched = json(verifyArgs(file, "--expect-history-id", historyId, "--expect-owner-key", o1.credential));
  assert.equal(matched.code, 0, matched.stderr);
  assert.equal(matched.doc.ok, true);
  assert.equal(matched.doc.identity.confirmed, true);
  assert.match(run(verifyArgs(file, "--expect-history-id", historyId.toUpperCase().replace("0X", "0x"), "--expect-owner-key", o1.credential)).stdout,
    /The history id and the first owner keys match the values you gave from outside the file\./);
  // One part alone confirms only that part.
  const idOnly = run(verifyArgs(file, "--expect-history-id", historyId));
  assert.equal(idOnly.status, 0);
  assert.match(idOnly.stdout, /The history id matches the value you gave; the first owner key set was read from the file itself, not confirmed against a source outside it\./);
});

test("4cb: a wrong history id is refused before anything else is checked (HISTORY_ID_MISMATCH, expected and found)", async (t) => {
  const dir = tempDir(t), o1 = pair("owner:1", 0x4cb02);
  const file = await history(dir, "h", o1);
  const found = json(verifyArgs(file)).doc.identity.historyId;
  const wrong = `0x${"ab".repeat(32)}`;
  const r = json(verifyArgs(file, "--expect-history-id", wrong, "--expect-owner-key", o1.credential));
  assert.equal(r.code, 1);
  assert.equal(r.doc.ok, false);
  assert.equal(r.doc.error.code, "HISTORY_ID_MISMATCH");
  assert.deepEqual(r.doc.identity.mismatches.map((m) => [m.code, m.expected, m.found]), [["HISTORY_ID_MISMATCH", wrong, found]]);
  assert.match(r.doc.failures[0], /^HISTORY_ID_MISMATCH: the history id is 0x[0-9a-f]{64}, not the expected 0x(ab){32}$/);
  assert.equal(r.doc.report, undefined, "nothing else was checked");
  assert.match(run(verifyArgs(file, "--expect-history-id", wrong)).stdout, /This is not the history you named: its identity differs from the values you gave\./);
  // --accept-rollback re-pins (a write); a mismatch stops before it.
  const bytes = readFileSync(file), pin = readFileSync(`${file}.head`);
  assert.equal(run(["verify", "--history", file, "--accept-rollback", "--reason", "test: a wrong history id stops before the re-pin", "--expect-history-id", wrong]).status, 1);
  assert.deepEqual(readFileSync(file), bytes);
  assert.deepEqual(readFileSync(`${file}.head`), pin);
  // A malformed value is a usage error (exit 1, like every failure), not a verdict.
  const malformed = run(verifyArgs(file, "--expect-history-id", "0x1234"));
  assert.equal(malformed.status, 1);
  assert.match(malformed.stderr, /USAGE.*--expect-history-id needs 0x \+ 64 hex/s);
});

test("4cb: the owner keys are compared as a set: a missing key or an extra key is refused (OWNER_KEYS_MISMATCH); order and key ids do not matter", async (t) => {
  const dir = tempDir(t), o1 = pair("owner:1", 0x4cb11), o2 = pair("owner:2", 0x4cb12), other = pair("owner:1", 0x4cb13);
  const file = await history(dir, "h", o1, [o2]);
  const id = json(verifyArgs(file)).doc.identity.historyId;
  assert.deepEqual(json(verifyArgs(file)).doc.identity.ownerKeys, [o1.credential, o2.credential].sort());
  // Both, in either order, with --expect-owner-key repeated or comma-separated.
  assert.equal(run(verifyArgs(file, "--expect-history-id", id, "--expect-owner-key", o2.credential, "--expect-owner-key", o1.credential)).status, 0);
  assert.equal(run(verifyArgs(file, "--expect-history-id", id, "--expect-owner-key", `${o1.credential},${o2.credential}`)).status, 0);
  // The history has a key the verifier did not expect.
  const missing = json(verifyArgs(file, "--expect-owner-key", o1.credential));
  assert.equal(missing.code, 1);
  assert.equal(missing.doc.error.code, "OWNER_KEYS_MISMATCH");
  assert.deepEqual(missing.doc.identity.mismatches[0].expected, [o1.credential]);
  assert.deepEqual(missing.doc.identity.mismatches[0].found, [o1.credential, o2.credential].sort());
  assert.match(missing.doc.failures[0], new RegExp(`^OWNER_KEYS_MISMATCH: .* \\(not expected ${o2.credential}\\)$`));
  // The verifier expects a key the history does not have.
  const extra = json(verifyArgs(file, "--expect-owner-key", [o1.credential, o2.credential, other.credential].join(",")));
  assert.equal(extra.code, 1);
  assert.equal(extra.doc.error.code, "OWNER_KEYS_MISMATCH");
  assert.match(extra.doc.failures[0], new RegExp(`\\(missing ${other.credential}\\)$`));
  // Both parts wrong: both codes, the id's first.
  const both = json(verifyArgs(file, "--expect-history-id", `0x${"cd".repeat(32)}`, "--expect-owner-key", other.credential));
  assert.deepEqual(both.doc.identity.mismatches.map((m) => m.code), ["HISTORY_ID_MISMATCH", "OWNER_KEYS_MISMATCH"]);
  assert.equal(both.doc.error.code, "HISTORY_ID_MISMATCH");
});

test("4cb: --expect-owner-keys reads a file of keys (0x hex or OpenSSH lines; blank lines and # comments skipped)", async (t) => {
  const dir = tempDir(t), o1 = pair("owner:1", 0x4cb21), o2 = pair("owner:2", 0x4cb22);
  const file = await history(dir, "h", o1, [o2]);
  const keys = join(dir, "published-keys.txt");
  writeFileSync(keys, `# the owner keys of this history, as published\n\n${sshPublicKeyOf(o1.credential, "owner one")}\n${o2.credential.toUpperCase().replace("0X", "0x")}\n`);
  const r = json(verifyArgs(file, "--expect-owner-keys", keys));
  assert.equal(r.code, 0, r.stderr);
  assert.deepEqual(r.doc.identity.expected.ownerKeys, [o1.credential, o2.credential].sort());
  writeFileSync(join(dir, "empty.txt"), "# nothing\n");
  assert.match(run(verifyArgs(file, "--expect-owner-keys", join(dir, "empty.txt"))).stderr, /USAGE.*lists no key/s);
  writeFileSync(join(dir, "bad.txt"), "not a key\n");
  const bad = run(verifyArgs(file, "--expect-owner-keys", join(dir, "bad.txt")));
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /USAGE.*bad\.txt:1/s);
  assert.match(run(verifyArgs(file, "--expect-owner-keys", join(dir, "absent.txt"))).stderr, /FILE_NOT_FOUND/);
  assert.equal(existsSync(join(dir, "absent.txt")), false);
});

test("4cb: a substitute history (the same events signed under new keys) passes on its own, with the caveat, and is refused under the published id and keys", async (t) => {
  const dir = tempDir(t), domain = createLocalDomain();
  const real = pair("owner:1", 0x4cb31), forged = pair("owner:1", 0x4cb32);
  const original = await history(dir, "original", real, [], domain);
  const substitute = await history(dir, "substitute", forged, [], domain);
  const published = json(verifyArgs(original)).doc.identity;
  // The substitute is internally consistent: it verifies, and only the caveat says what that rests on.
  const alone = run(verifyArgs(substitute));
  assert.equal(alone.status, 0, alone.stdout + alone.stderr);
  assert.match(alone.stdout, /^VERIFIED/m);
  assert.match(alone.stdout, /a substitute history signed with other keys would verify the same way/);
  // Same owner, controller, domain and time: the events differ only by the keys they carry and their signatures.
  const lines = (f) => readFileSync(f, "utf8").trim().split("\n").length;
  assert.equal(lines(substitute), lines(original));
  // Under the published values it is refused, with both codes.
  const r = json(verifyArgs(substitute, "--expect-history-id", published.historyId, "--expect-owner-key", published.ownerKeys[0]));
  assert.equal(r.code, 1);
  assert.deepEqual(r.doc.identity.mismatches.map((m) => m.code), ["HISTORY_ID_MISMATCH", "OWNER_KEYS_MISMATCH"]);
  assert.deepEqual(r.doc.identity.mismatches[1].found, [forged.credential]);
  // Only the published keys (no id) still tell them apart.
  assert.equal(json(verifyArgs(substitute, "--expect-owner-key", real.credential)).doc.error.code, "OWNER_KEYS_MISMATCH");
  assert.equal(run(verifyArgs(original, "--expect-history-id", published.historyId, "--expect-owner-key", real.credential)).status, 0);
});

test("AUD-3: after a key change, the right history id with a later owner key is still refused (exit 1), and the text says which key it is; any other key keeps the words of a wrong history", (t) => {
  const dir = tempDir(t), file = join(dir, "h.jsonl");
  assert.equal(run(["--history", file, "init"]).status, 0);
  const { historyId, ownerKeys: [first] } = json(verifyArgs(file)).doc.identity;
  const rotated = run(["--history", file, "owner", "rotate-key", "--reason", "planned"]);
  assert.equal(rotated.status, 0, rotated.stderr);
  const publish = "\nFor readers, publish the history id and the FIRST owner keys (irontrellis verify shows both): a key change does not change them.\n";
  assert.ok(rotated.stdout.includes(publish), rotated.stdout);
  assert.ok(run(["--history", file, "owner", "status"]).stdout.includes(publish));
  const status = json(["--history", file, "owner", "status"]).doc, present = status.ownerKeys[0].credential, from = status.fromPosition;
  assert.notEqual(present, first);
  assert.deepEqual(json(verifyArgs(file)).doc.identity.ownerKeys, [first], "the first keys stay what verify shows");
  const NOT_NAMED = "This is not the history you named: its identity differs from the values you gave.";
  const later = `The history id is the one you gave. ${present} is a later owner key in this file (from position ${from}), not one of its first owner keys. Ask the history's owner for the first owner keys: a key change does not change them.`;
  const view = join(dir, "view.json");
  writeFileSync(view, run(["export", "--history", file, "--view", "--records", "--attestations"]).stdout);
  for (const args of [verifyArgs(file), ["export", "verify", view]]) {
    const ask = (...keys) => ["--expect-history-id", historyId, ...keys.flatMap((k) => ["--expect-owner-key", k])];
    assert.equal(run([...args, ...ask(first)]).status, 0);
    const refused = run([...args, ...ask(present)]);
    assert.equal(refused.status, 1, refused.stdout + refused.stderr);
    assert.match(refused.stdout, /OWNER_KEYS_MISMATCH: the first owner keys are /);
    assert.ok(refused.stdout.includes(later) && !refused.stdout.includes(NOT_NAMED), refused.stdout);
    const doc = json([...args, ...ask(present)]).doc;
    assert.deepEqual([doc.ok, doc.identity.confirmed, doc.identity.mismatches.map((m) => m.code), doc.identity.laterOwnerKeys], [false, false, ["OWNER_KEYS_MISMATCH"], [{ key: present, fromPosition: from }]]);
    // A key this history never had, alone or beside the later one; the later key without the history id, or with a wrong one.
    const stranger = pair("owner:1", 0x4cb3f).credential;
    for (const other of [ask(stranger), ask(present, stranger), ["--expect-owner-key", present], ["--expect-history-id", `0x${"ab".repeat(32)}`, "--expect-owner-key", present]]) {
      const wrong = run([...args, ...other]);
      assert.equal(wrong.status, 1);
      assert.ok(wrong.stdout.includes(NOT_NAMED) && !wrong.stdout.includes("later owner key"), wrong.stdout);
      assert.equal(json([...args, ...other]).doc.identity.laterOwnerKeys, undefined);
    }
  }
});

test("4cb: export verify checks the view's history id first and its first owner keys after the view verified", async (t) => {
  const dir = tempDir(t), o1 = pair("owner:1", 0x4cb41), forged = pair("owner:1", 0x4cb42);
  const file = await history(dir, "h", o1);
  const id = json(verifyArgs(file)).doc.identity.historyId;
  const exported = run(["export", "--history", file, "--view"]);
  assert.equal(exported.status, 0, exported.stderr);
  const view = join(dir, "view.json");
  writeFileSync(view, exported.stdout);
  assert.equal(JSON.parse(exported.stdout).historyId, id, "the id the CLI derives from genesisEventHash is the view's and init's historyId");
  const plain = json(["export", "verify", view]);
  assert.equal(plain.code, 0, plain.stderr);
  assert.deepEqual([plain.doc.identity.historyId, plain.doc.identity.ownerKeys, plain.doc.identity.confirmed], [id, [o1.credential], false]);
  assert.match(run(["export", "verify", view]).stdout, /not confirmed against a source outside it/);
  const matched = json(["export", "verify", view, "--expect-history-id", id, "--expect-owner-key", o1.credential]);
  assert.equal(matched.code, 0, matched.stderr);
  assert.equal(matched.doc.identity.confirmed, true);
  const wrongId = json(["export", "verify", view, "--expect-history-id", `0x${"ef".repeat(32)}`]);
  assert.equal(wrongId.code, 1);
  assert.equal(wrongId.doc.code, "HISTORY_ID_MISMATCH");
  assert.equal(wrongId.doc.from, undefined, "the view was not checked");
  assert.equal(wrongId.doc.identity.ownerKeys, null);
  const wrongKey = json(["export", "verify", view, "--expect-history-id", id, "--expect-owner-key", forged.credential]);
  assert.equal(wrongKey.code, 1);
  assert.equal(wrongKey.doc.code, "OWNER_KEYS_MISMATCH");
  assert.deepEqual(wrongKey.doc.identity.mismatches[0].found, [o1.credential]);
});

test("export verify --allow-unauthenticated-start is an override when used: notice, comment (required off a terminal), the disposition in the per-user log only, never a history (Astra G3 R2; the Coordinator's ruling)", async (t) => {
  const dir = tempDir(t), o1 = pair("owner:1", 0x4cb52);
  const file = join(dir, "h.jsonl"), home = join(dir, "home");
  const handle = await createLocalOwner({ historyFile: file, domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => 1000, signer: { ...publicKey(o1), signHash: signHashWith(o1) } });
  for (const id of ["bea", "cal", "dee"]) await handle.createAgent({ id });
  await handle.flush(); handle.close();
  const exported = run(["export", "--history", file, "--from", "2", "--records"]);
  const view = join(dir, "range.json"); writeFileSync(view, exported.stdout);
  const argv = (...a) => spawnSyncBounded(process.execPath, [BIN, "export", "verify", view, ...a, "--json"], { encoding: "utf8", input: "", env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: home } }, 60_000);
  const perUser = join(home, "dispositions.jsonl");
  const lines = () => existsSync(perUser) ? readFileSync(perUser, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
  // Off a terminal without --reason: refused before anything is logged, after the notice.
  const bare = argv("--allow-unauthenticated-start");
  assert.equal(bare.status, 1);
  assert.equal(JSON.parse(bare.stdout).error.code, "OVERRIDE_REASON_REQUIRED");
  assert.match(bare.stderr, /^NOTICE export\.verify\.allow-unauthenticated-start\/1/m);
  assert.deepEqual(lines(), []);
  // With the comment (the installed executable's argv): verified as a transition; intent then done in the per-user log.
  const done = argv("--allow-unauthenticated-start", "--reason", "test: a partial view from a colleague");
  assert.equal(done.status, 0, done.stderr);
  const doc = JSON.parse(done.stdout);
  assert.deepEqual([doc.ok, doc.dispositionLog], [true, perUser]);
  const [intent, outcome] = lines();
  assert.deepEqual([intent.kind, intent.path, intent.readOnly, intent.reason, "history" in intent], ["intent", "export verify --allow-unauthenticated-start", true, "test: a partial view from a colleague", false]);
  assert.deepEqual([outcome.kind, outcome.result, outcome.details.fromPosition, outcome.details.view], ["outcome", "done", 2, view]);
  assert.match(done.stderr, /it belongs to no history/);
  // --reason alone (no override): a usage error.
  assert.equal(JSON.parse(argv("--reason", "x").stdout).error.code, "USAGE");
  // The command handler itself (parsed arguments, as Astra's control drives it): the same disposition.
  const { COMMANDS } = await import("../dist/commands.js");
  const before = lines().length;
  const saved = process.env.IRONTRELLIS_HOME; process.env.IRONTRELLIS_HOME = home;
  try {
    const cmd = COMMANDS.find((c) => c.name === "export verify");
    const result = await cmd.run({ positionals: [view], options: new Map([["allow-unauthenticated-start", true], ["reason", "test: handler path"]]) }, { history: undefined, json: true });
    assert.deepEqual([result.json.ok, result.exit], [true, 0]);
  } finally { if (saved === undefined) delete process.env.IRONTRELLIS_HOME; else process.env.IRONTRELLIS_HOME = saved; }
  assert.deepEqual(lines().slice(before).map((l) => [l.kind, l.reason ?? l.result]), [["intent", "test: handler path"], ["outcome", "done"]]);
});

test("export verify: a view that starts after the genesis with no owner signature over its state there fails (START_NOT_AUTHENTICATED), a fabricated start too; --allow-unauthenticated-start checks the transition alone and never confirms the identity", async (t) => {
  const core = await import("@ramex-labs/irontrellis");
  const dir = tempDir(t), o1 = pair("owner:1", 0x4cb51);
  const file = join(dir, "h.jsonl");
  const handle = await createLocalOwner({ historyFile: file, domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => 1000, signer: { ...publicKey(o1), signHash: signHashWith(o1) } });
  for (const id of ["bea", "cal", "dee"]) await handle.createAgent({ id });
  await handle.flush(); handle.close();
  const id = json(verifyArgs(file)).doc.identity.historyId;
  const exported = run(["export", "--history", file, "--from", "2", "--records"]);
  assert.equal(exported.status, 0, exported.stderr);
  const view = JSON.parse(exported.stdout);
  assert.equal(view.fromAuthenticated, false);
  const write = (name, v) => { const path = join(dir, name); writeFileSync(path, JSON.stringify(v)); return path; };
  const genuine = write("range.json", view);
  // The engine's report keeps the spec's ok (SPEC §15: the transition verifies); the CLI does not call the view verified.
  assert.deepEqual([core.verifyExportView(view).ok, core.verifyExportView(view).from.authenticated], [true, null]);
  const refused = json(["export", "verify", genuine]);
  assert.equal(refused.code, 1);
  assert.deepEqual([refused.doc.ok, refused.doc.code], [false, "START_NOT_AUTHENTICATED"]);
  assert.match(refused.doc.failures[0], /^START_NOT_AUTHENTICATED: the view starts at position 2 with no owner signature over its state there \(a checkpoint at 3 or a head attestation of 2\)/);
  assert.deepEqual([refused.doc.from.verified, refused.doc.from.authenticated, refused.doc.to.verified], [true, null, true]);
  assert.match(run(["export", "verify", genuine]).stdout, /^FAILED {2}export view/m);
  // The transition alone, on request: exit 0, said plainly, and the identity is not confirmed even when both values match.
  const transition = json(["export", "verify", genuine, ...UNAUTHENTICATED, "--expect-history-id", id, "--expect-owner-key", o1.credential]);
  assert.equal(transition.code, 0, transition.stderr);
  assert.equal(transition.doc.ok, true);
  assert.deepEqual([transition.doc.identity.confirmed, transition.doc.identity.ownerKeys], [false, null]);
  // The keys the view carries confirm nothing here, but keys that differ from the given ones refuse it.
  const otherKey = json(["export", "verify", genuine, ...UNAUTHENTICATED, "--expect-owner-key", pair("owner:1", 0x4cb5f).credential]);
  assert.equal(otherKey.code, 1, "another owner's key: refused, not passed as unchecked");
  assert.deepEqual([otherKey.doc.ok, otherKey.doc.code, otherKey.doc.identity.confirmed, otherKey.doc.identity.ownerKeys], [false, "OWNER_KEYS_MISMATCH", false, null]);
  const plain = run(["export", "verify", genuine, ...UNAUTHENTICATED]);
  assert.equal(plain.status, 0, plain.stderr);
  assert.match(plain.stdout, /^VERIFIED {2}export view/m);
  assert.match(plain.stdout, /Only the transition was checked \(--allow-unauthenticated-start\): every hash and root was recomputed from what the view carries, except the projection head at position 2, which cannot be recomputed from it\. No owner signature covers its state at position 2, so/);
  // A fabricated start: an agent that never existed added to fromRecords, the root recomputed over them, the end set to
  // what the replay then gives. The engine's transition check passes it; export verify refuses it.
  const real = view.fromRecords.find((r) => r.kind === "agent");
  assert.ok(real !== undefined, "the start state holds an agent");
  const fromRecords = [...view.fromRecords, { kind: "agent", key: "mallory", record: { ...real.record, agentId: "mallory", eventId: "event:forged" } }];
  const recomputed = core.recomputeRoot(fromRecords);
  const forged = { ...view, fromRecords, from: { ...view.from, stateRoot: recomputed.root, recordCount: recomputed.count } };
  delete forged.toRecords;
  for (const [pattern, field, number] of [[/to\.stateRoot (0x[0-9a-f]+) is not the replayed root (0x[0-9a-f]+)/, "stateRoot", false], [/to\.recordCount (\d+) is not the replayed record count (\d+)/, "recordCount", true]]) {
    const m = core.verifyExportView(forged).failures.join("\n").match(pattern);
    if (m) forged.to = { ...forged.to, [field]: number ? Number(m[2]) : m[2] };
  }
  assert.equal(core.verifyExportView(forged).ok, true, "the fabricated start is consistent with itself");
  const fabricated = json(["export", "verify", write("forged.json", forged), "--expect-history-id", id, "--expect-owner-key", o1.credential]);
  assert.equal(fabricated.code, 1);
  assert.deepEqual([fabricated.doc.ok, fabricated.doc.code, fabricated.doc.identity.confirmed], [false, "START_NOT_AUTHENTICATED", false]);
  // A view from the genesis needs no flag (its start is the genesis).
  const whole = run(["export", "--history", file, "--view", "--records"]);
  assert.equal(json(["export", "verify", write("whole.json", JSON.parse(whole.stdout))]).code, 0);
});

test("export verify: a view from the genesis and one from a start that a checkpoint signs say what was recomputed and what was compared with the owner's signature", async (t) => {
  const dir = tempDir(t), o1 = pair("owner:1", 0x4cb61), file = join(dir, "h.jsonl");
  const handle = await createLocalOwner({ historyFile: file, domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => 1000, signer: { ...publicKey(o1), signHash: signHashWith(o1) } });
  await handle.createAgent({ id: "bea" });
  await handle.checkpoint();
  await handle.createAgent({ id: "cal" });
  const start = handle.exportHistory().findIndex((e) => e.type === "STATE_CHECKPOINT") - 1;
  await handle.flush(); handle.close();
  assert.ok(start > 0);
  for (const from of [0, start]) {
    const exported = run(["export", "--history", file, "--from", String(from), "--records", "--attestations"]);
    assert.equal(exported.status, 0, exported.stderr);
    const path = join(dir, `from-${from}.json`);
    writeFileSync(path, exported.stdout);
    const verified = run(["export", "verify", path]);
    assert.equal(verified.status, 0, verified.stdout + verified.stderr);
    assert.match(verified.stdout, new RegExp(`from +position ${from} · root recomputed · ${from === 0 ? "GENESIS" : "STATE_CHECKPOINT"}`));
    assert.match(verified.stdout, /Every hash and root the view states was recomputed from what it carries; for a start after the genesis, the projection head there was compared with the owner's signature instead\./);
  }
});

// ---------------------------------------------------------------- post5-09: the re-check and what init publishes

const { main } = await import("../dist/cli.js");
const { IDENTITY_TEST_SEAMS } = await import("#test-seams");
/** verify in this process (the test seams are module state), with --json. */
async function verifyHere(args) {
  let stdout = "";
  const code = await main([...args, "--json"], { stdout: (text) => { stdout += text; }, stderr: () => {} });
  return { code, doc: JSON.parse(stdout) };
}
const replace = (target, source) => { for (const suffix of ["", ".head"]) writeFileSync(`${target}${suffix}`, readFileSync(`${source}${suffix}`)); };

test("AUD-5: the step that START_NOT_AUTHENTICATED names leads out: a start that a listed checkpoint covers passes, and so does 0", async (t) => {
  const dir = tempDir(t), o1 = pair("owner:1", 0x4cb62), file = join(dir, "h.jsonl");
  const handle = await createLocalOwner({ historyFile: file, domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => 1000, signer: { ...publicKey(o1), signHash: signHashWith(o1) } });
  await handle.createAgent({ id: "bea" });
  await handle.checkpoint();
  for (const id of ["cal", "dee", "eve"]) await handle.createAgent({ id });
  const last = handle.exportHistory().length - 1;
  await handle.flush(); handle.close();
  const verified = (from) => {
    const path = join(dir, `from-${from}.json`);
    writeFileSync(path, run(["export", "--history", file, "--from", String(from), "--to", String(last), "--records", "--attestations"]).stdout);
    return run(["export", "verify", path]);
  };
  // --attestations was given, but no checkpoint covers this start.
  const refused = verified(last - 1);
  assert.equal(refused.status, 1);
  assert.match(refused.stdout, /START_NOT_AUTHENTICATED: .*; export the view again with --attestations and with --from 0 or a position that a checkpoint covers \(irontrellis checkpoint list shows them\), or pass --allow-unauthenticated-start to check the transition alone/);
  const covered = run(["--history", file, "checkpoint", "list"]).stdout.match(/covers position (\d+) /);
  assert.ok(covered !== null && Number(covered[1]) > 0);
  for (const from of [Number(covered[1]), 0]) assert.equal(verified(from).status, 0, `from ${from}`);
});

test("checkpoint verify without a checkpoint says that it had none to compare, in text and JSON; the exit code stays 0", (t) => {
  const file = join(tempDir(t), "h.jsonl"), said = "History replay passed. No checkpoints to compare.";
  assert.equal(run(["--history", file, "init"]).status, 0);
  const verify = () => [run(["--history", file, "checkpoint", "verify"]), json(["--history", file, "checkpoint", "verify"])];
  const [none, noneJson] = verify();
  assert.deepEqual([none.status, noneJson.code, noneJson.doc.checkpoints, noneJson.doc.note], [0, 0, [], said]);
  assert.ok(none.stdout.includes(`\n${said}\n`), none.stdout);
  assert.doesNotMatch(none.stdout, /VERIFIED|state root was recomputed/);
  assert.equal(run(["--history", file, "checkpoint", "create"]).status, 0);
  const [one, oneJson] = verify();
  assert.deepEqual([one.status, oneJson.doc.checkpoints.length, oneJson.doc.note], [0, 1, undefined]);
  assert.ok(!one.stdout.includes(said)); assert.match(one.stdout, /VERIFIED  1 checkpoint against a full replay[^]*state root was recomputed/);
});

test("AUD table: checkpoint verify and anchor verify say what they did not compare, however they end", async (t) => {
  const dir = tempDir(t), file = join(dir, "h.jsonl"), logKey = join(dir, "log.pem");
  writeFileSync(logKey, generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }), { mode: 0o600 }); // any umask: a key file that others can write is refused
  assert.equal(run(["--history", file, "init"]).status, 0);
  const anchors = ["anchor", "verify", "--log-key", logKey, "--log-origin", "log.example"];
  const says = (args, code, list) => {
    const human = run(["--history", file, ...args]), doc = json(["--history", file, ...args]);
    assert.deepEqual([human.status, doc.code], [code, code], human.stdout + human.stderr);
    assert.ok(human.stdout.trimEnd().endsWith(`\nNot compared with: ${list.join(", ")}.`), human.stdout);
    assert.deepEqual(doc.doc.notCompared, list);
  };
  const all = ["the published history id", "the published first owner keys", "a newer copy"];
  says(["checkpoint", "verify"], 0, all); // no checkpoint yet
  assert.equal(run(["--history", file, "checkpoint", "create"]).status, 0);
  says(["checkpoint", "verify"], 0, all);
  says(anchors, 1, all); // NO_REKOR_ANCHORS
  // An older copy with its own pin passes: the list names it.
  const older = [readFileSync(file), readFileSync(`${file}.head`)];
  assert.equal(run(["--history", file, "agent", "create", "bea"]).status, 0);
  writeFileSync(file, older[0]); writeFileSync(`${file}.head`, older[1]);
  says(["checkpoint", "verify"], 0, all);
});

test("post5-09: a file replaced between the identity read and the verification is refused with HISTORY_CHANGED, also when it is put back before the re-check", async (t) => {
  const dir = tempDir(t), domain = createLocalDomain();
  const real = pair("owner:1", 0x4cb51), forged = pair("owner:1", 0x4cb52);
  const original = await history(dir, "original", real, [], domain);
  const substitute = await history(dir, "substitute", forged, [], domain);
  const saved = join(dir, "saved");
  replace(saved, original);
  const { historyId } = json(verifyArgs(original)).doc.identity;
  const args = verifyArgs(original, "--expect-history-id", historyId, "--expect-owner-key", real.credential);
  t.after(() => { delete IDENTITY_TEST_SEAMS.afterIdentity; delete IDENTITY_TEST_SEAMS.beforeRecheck; });
  // No swap: the re-check runs and passes.
  let rechecked = 0;
  IDENTITY_TEST_SEAMS.beforeRecheck = () => { rechecked += 1; };
  const same = await verifyHere(args);
  assert.equal(same.code, 0, JSON.stringify(same.doc.failures));
  assert.equal(same.doc.identity.confirmed, true);
  assert.equal(rechecked, 1);
  // Without values given there is nothing to re-check.
  await verifyHere(verifyArgs(original));
  assert.equal(rechecked, 1);
  // The substitute is put in place after the identity read: the verification judges it, the re-check refuses.
  IDENTITY_TEST_SEAMS.afterIdentity = () => replace(original, substitute);
  delete IDENTITY_TEST_SEAMS.beforeRecheck;
  const swapped = await verifyHere(args);
  assert.equal(swapped.code, 1);
  assert.equal(swapped.doc.ok, false);
  assert.equal(swapped.doc.error.code, "HISTORY_CHANGED");
  assert.match(swapped.doc.failures[0], /^HISTORY_CHANGED: the history id changed during the verification/);
  assert.equal(swapped.doc.identity.confirmed, false);
  assert.match(swapped.doc.identity.changed, /^HISTORY_CHANGED: /);
  // A → B → A: the substitute is verified and the original put back before the re-check; the judged head is not on its chain.
  replace(original, saved);
  IDENTITY_TEST_SEAMS.beforeRecheck = () => replace(original, saved);
  const restored = await verifyHere(args);
  assert.equal(restored.code, 1);
  assert.equal(restored.doc.error.code, "HISTORY_CHANGED");
  assert.match(restored.doc.failures[0], /^HISTORY_CHANGED: the head the verification judged \(position \d+\) is not on the chain of the file whose identity was checked$/);
  // The human report says what that means.
  delete IDENTITY_TEST_SEAMS.afterIdentity; delete IDENTITY_TEST_SEAMS.beforeRecheck;
  replace(original, saved);
  let text = "";
  IDENTITY_TEST_SEAMS.afterIdentity = () => replace(original, substitute);
  await main(args, { stdout: (s) => { text += s; }, stderr: () => {} });
  assert.match(text, /The file changed while it was being verified, so the identity checked first may not be the verified file's/);
});

test("post5-09: irontrellis init ends with what to publish (also in --json), in the form verify --expect-… takes", async (t) => {
  const dir = tempDir(t);
  const file = join(dir, "h.jsonl");
  const created = run(["--history", file, "init"]);
  assert.equal(created.status, 0, created.stderr);
  const { historyId, ownerKeys } = json(verifyArgs(file)).doc.identity;
  const tail = created.stdout.trimEnd().split("\n").slice(-4);
  assert.deepEqual(tail.slice(0, 3), ["Publish these where readers can check them independently of this file:", `  history id  ${historyId}`, `  owner key   ${ownerKeys[0]}`]);
  // MR-464: the path as this platform's shell rule quotes it (a Windows path, with its backslashes, is PowerShell-quoted).
  assert.equal(tail[3], `A reader checks them with: irontrellis --history ${expectedWord(file)} verify --expect-history-id ${historyId} --expect-owner-key ${ownerKeys[0]}`);
  // The printed command, as printed, confirms the history: split into words by this platform's shell (/bin/sh, or PowerShell).
  const printedLine = tail[3].replace(/^A reader checks them with: /, "");
  const confirmedRun = runPrinted(`${printedLine} --no-remote --reason 'test: offline run of the printed reader command' --json`, { env: { ...process.env, NO_COLOR: "1", ...homeEnv(HOME), IRONTRELLIS_HOME: HOME, IT_NODE: process.execPath, IT_BIN: BIN }, define: { irontrellis: "bin" } });
  assert.equal(confirmedRun.status, 0, confirmedRun.stderr);
  assert.equal(JSON.parse(confirmedRun.stdout).identity.confirmed, true);
  const second = json(["--history", join(dir, "h2.jsonl"), "init"]);
  assert.equal(second.code, 0);
  const identity = json(verifyArgs(join(dir, "h2.jsonl"))).doc.identity;
  assert.deepEqual(second.doc.publish, { historyId: identity.historyId, ownerKeys: identity.ownerKeys });
});

test("post5-10: irontrellis init's reader command quotes a history path the shell would split, and the command, run by a shell, confirms the history", async (t) => {
  const dir = join(tempDir(t), "it's a dir");
  mkdirSync(dir);
  const file = join(dir, "h.jsonl");
  const created = run(["--history", file, "init"]);
  assert.equal(created.status, 0, created.stderr);
  const line = created.stdout.trimEnd().split("\n").at(-1);
  // MR-464: quoted by this platform's shell rule (POSIX '\\'', or PowerShell's doubled ''), and run by that shell.
  assert.ok(line.startsWith(`A reader checks them with: irontrellis --history ${expectedWord(file)} verify `), line);
  assert.ok(expectedWord(file).startsWith("'"), "the quote and the space make the path quoted on every platform");
  const command = line.replace(/^A reader checks them with: /, "");
  const r = runPrinted(`${command} --no-remote --reason 'test: offline run of the printed reader command' --json`, { env: { ...process.env, NO_COLOR: "1", IT_NODE: process.execPath, IT_BIN: BIN }, define: { irontrellis: "bin" } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(JSON.parse(r.stdout).identity.confirmed, true);
});

