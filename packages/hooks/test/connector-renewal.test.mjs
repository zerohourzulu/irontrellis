import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { copyFileSync, existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import test from "node:test";
import { createLocalDomain, createLocalOwner, generateKeyPair, loadOwnerKeyFile, migrateHistory, openHistoryStore, openLocalOwner, signControlEvent, TRELLIS_FORMAT } from "@ramex-labs/irontrellis";
import { FORMAT1_TEST_TOOLING, openHistoryStoreInternal } from "@ramex-labs/irontrellis/internal-format1";
import { parse, configurationProblem } from "../dist/argv.js";
import { hookHeapRaisePlan } from "../dist/start-plan.js";
import { renewConnector } from "../dist/connector-renewal.js";
import { CONNECTOR_KEY_VERSION } from "../dist/paths.js";
import { recordToolRefusal } from "../dist/refusals.js";
import { ensureConnector } from "../dist/setup.js";

const at = 1800000000000;
const agent = "hooks:trial";
const now = () => at + 1000;

async function fixture(t, advanced = false) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "connector-renew-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const history = join(root, "history.jsonl");
  const owner = await createLocalOwner({ historyFile: history, domain: createLocalDomain(), owner: "o", controller: "c", now: () => at });
  try {
    await owner.createAgent({ id: agent });
    const session = agent + ":" + at;
    const { credential } = generateKeyPair("ed25519", session);
    await owner.admitRuntime({ session, agent, epoch: 1, key: session, credential, expiresAt: at + 60000 });
    if (advanced) await owner.advanceEpoch({ agent, from: 1, to: 2 });
    await owner.flush();
  } finally { owner.close(); }
  const store = openHistoryStore(history, { inspect: true, witness: false });
  try { return { history, historyId: store.state().eventHistoryHashes[0], agent }; }
  finally { store.close(); }
}

test("renewal is separate from setup and sizes only the named history", () => {
  const history = join(tmpdir(), "history.jsonl");
  const args = ["init", "--renew-connector", agent, "--history", history, "--history-id", "0x" + "a".repeat(64)];
  assert.equal(configurationProblem(parse(args)), undefined);
  assert.equal(hookHeapRaisePlan(args, {}, process.cwd()).historyPath, history);
  for (const extra of [["--force"], ["--allow", "read"], ["--agent", "codex"], ["--dir", "."]])
    assert.ok(configurationProblem(parse([...args, ...extra])));
  assert.ok(configurationProblem(parse(args.slice(0, -2))));
  assert.ok(configurationProblem(parse(["init", ...args.slice(-2)])));
});

for (const advanced of [false, true]) test("owner renews a lost connector key " +
  (advanced ? "at the already advanced epoch" : "after announcing the fence"), async t => {
  const input = await fixture(t, advanced);
  const before = readFileSync(input.history);
  const notices = [];
  const result = await renewConnector(input, now, message => {
    assert.deepEqual(readFileSync(input.history), before);
    notices.push(message);
  });
  assert.equal(result.epoch, 2);
  assert.equal(result.renewed, true);
  const keyPath = input.history + ".connector.json";
  const key = lstatSync(keyPath);
  assert.ok(key.isFile());
  if (process.platform !== "win32") assert.equal(key.mode & 0o077, 0);
  assert.deepEqual(readdirSync(dirname(keyPath)).filter(name => name.startsWith(basename(keyPath))), [basename(keyPath)]);
  assert.equal(JSON.parse(readFileSync(keyPath, "utf8")).sessionId, result.session);
  assert.equal(notices.length, 1);
  if (!advanced) assert.match(notices[0], /fence.*1.*2/i);
  const store = openHistoryStore(input.history, { inspect: true, witness: false });
  try {
    const state = store.state();
    const pin = JSON.parse(readFileSync(input.history + ".head", "utf8"));
    assert.equal(pin.attestation.head.position, state.head.position);
    assert.equal(pin.attestation.head.hash, state.head.hash);
    assert.equal(state.agents.get(agent).currentControlEpoch, 2);
    assert.equal(state.runtimeSessions.get(result.session).controlEpoch, 2);
    assert.equal(state.events.filter(e => e.type === "CONTROL_EPOCH_ADVANCED").length, 1);
  } finally { store.close(); }
  const after = readFileSync(input.history);
  assert.equal((await renewConnector(input, now, () => assert.fail("no new write"))).renewed, false);
  assert.deepEqual(readFileSync(input.history), after);
});

test("a restored history without an owner key stays unchanged", async t => {
  const input = await fixture(t);
  const history = input.history + ".copy";
  copyFileSync(input.history, history);
  const before = readFileSync(history);
  await assert.rejects(renewConnector({ ...input, history }, now, () => assert.fail("no announcement")), /owner key/i);
  assert.deepEqual(readFileSync(history), before);
  const { main } = await import("../dist/cli.js");
  const { PassThrough } = await import("node:stream");
  const stdout = new PassThrough(), stderr = new PassThrough();
  assert.equal(await main(["init", "--renew-connector", agent, "--history", history, "--history-id", input.historyId],
    { cwd: tmpdir(), env: {}, now, stdin: new PassThrough(), stdout, stderr }), 1);
  assert.equal(stdout.read(), null);
  assert.match(stderr.read().toString(), /owner key is missing or unavailable/i);
  assert.deepEqual(readFileSync(history), before);
  for (const suffix of [".head", ".connector.json", ".owner-key.json"]) assert.equal(existsSync(history + suffix), false);
});

test("the owner command names the fence and leaves setup out of the renewal", async t => {
  const { PassThrough } = await import("node:stream");
  const { main } = await import("../dist/cli.js");
  const { history, historyId } = await fixture(t);
  const stdout = new PassThrough(), stderr = new PassThrough();
  const code = await main(["init", "--renew-connector", agent, "--history", history, "--history-id", historyId, "--json"],
    { cwd: tmpdir(), env: {}, now, stdin: new PassThrough(), stdout, stderr });
  assert.equal(code, 0);
  assert.match(stderr.read().toString(), /fence.*1.*2/i);
  const result = JSON.parse(stdout.read().toString());
  assert.equal(result.renewed, true);
  assert.equal(result.epoch, 2);
  assert.deepEqual(Object.keys(result).sort(), ["epoch", "renewed", "session"]);
});

/**
 * A history migrated from format 1, whose connector session (with or without an end date) has its key in the connector key file.
 * The owner API asks for an end date in every format; the format-1 record may lack it. So the admission is signed and appended here.
 */
async function migrated(t, end) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "connector-old-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const source = join(root, "format1.jsonl"), history = join(root, "history.jsonl"), session = agent + ":" + at;
  const pair = generateKeyPair("ed25519", session), old = { format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true };
  const writer = await createLocalOwner({ historyFile: source, domain: createLocalDomain(old), owner: "o", controller: "c", now: () => at, ...old });
  try {
    for (const id of ["agent", agent]) await writer.createAgent({ id });
  } finally { writer.close(); }
  const signer = loadOwnerKeyFile(source + ".owner-key.json"), format1 = openHistoryStoreInternal(source, { signer, witness: false, readOnlyFormats: false });
  try {
    format1.append(await signControlEvent(signer, { id: "event:connector", type: "RUNTIME_SESSION_ADMITTED", timestamp: at, data: { sessionId: session, agentId: agent,
      controllerId: "c", controlEpoch: 1, credentialKeyId: session, credentialScheme: pair.scheme, credentialPublicKey: pair.credential, ...end } }, format1.state().genesis.domain, format1.head(), "sha256"));
  } finally { format1.close(); }
  const { sessionsWithoutExpiry } = await migrateHistory({ source, target: history, now: () => at });
  assert.deepEqual(sessionsWithoutExpiry, end.expiresAt === undefined ? [session] : []);
  const key = history + ".connector.json";
  writeFileSync(key, JSON.stringify({ version: CONNECTOR_KEY_VERSION, agentId: agent, sessionId: session, keyId: pair.keyId, scheme: pair.scheme,
    credential: pair.credential, privateKey: pair.privateKey, admittedAt: at }), { mode: 0o600 });
  const store = openHistoryStore(history, { inspect: true, witness: false });
  let state;
  try { state = store.state(); } finally { store.close(); }
  const domain = state.genesis.domain, target = { history, historyId: state.eventHistoryHashes[0], agent };
  const config = { history, domain, owner: "o", controller: "c", agentId: "agent", connector: { agentId: agent } };
  return { session, key, target, before: readFileSync(history),
    /** The connector step of the ordinary init. */
    setup: async () => {
      const owner = openLocalOwner({ historyFile: history, domain, owner: "o", controller: "c", now });
      try { return await ensureConnector(owner, config, now()); } finally { owner.close(); }
    },
    /** A call without a session of the agent: only the connector can sign its refusal. */
    refusal: () => recordToolRefusal(config, "host", { action: "write-file", resource: "file:/outside", code: "NO_AUTHORITY", withoutSession: true }, now, 20_000) };
}

test("a migrated connector session with an end date is usable to init, to the renewal and to the hook", async (t) => {
  const m = await migrated(t, { expiresAt: at + 60000 });
  assert.deepEqual(await m.setup(), []);
  assert.deepEqual(await renewConnector(m.target, now, () => assert.fail("no announcement")), { renewed: false, epoch: 1, session: m.session });
  assert.deepEqual(readFileSync(m.target.history), m.before);
  assert.equal(typeof (await m.refusal()).eventId, "string");
});

// Two rules for one question. In format 2 Core takes a session without an end date as expired (session-auth.ts sessionExpiredAt, A-52.2),
// and so does the renewal. The connector step of init (setup.ts ensureConnector) takes it as usable. This row holds today's answers. It
// changes when init follows Core: init then admits a new session, and the refusal is recorded.
test("a migrated connector session without an end date: init finds nothing to do, yet the hook can't sign with it", async (t) => {
  const m = await migrated(t, {});
  assert.deepEqual(await m.setup(), [], "init: the session is usable");
  await assert.rejects(m.refusal(), { code: "RUNTIME_NOT_CURRENT" }, "Core: the refusal isn't recorded");
  await assert.rejects(renewConnector(m.target, now, () => assert.fail("no announcement")), /Preserve the existing connector key file/);
  assert.deepEqual(readFileSync(m.target.history), m.before, "nothing was written");
  // The way on today: the owner puts the key file aside.
  renameSync(m.key, m.key + ".aside");
  const renewed = await renewConnector(m.target, now, () => {});
  assert.equal(renewed.renewed, true);
  assert.equal(renewed.epoch, 1);
  assert.equal(typeof (await m.refusal()).eventId, "string");
});
