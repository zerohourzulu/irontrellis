// TWO-WITNESS-TEST: real witness processes and the public prepared-rotation API.
// No fault seam, fake witness, private-state rewrite, owner-key export or protocol extension.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  checkLog, cliFor, core, diskHead, diskState, historyIdOf, historyLog, ownerOn,
  scratch, startProxy, startWitnessServer, waitFor, witnessLatest,
} from "./e2e-harness.mjs";

const CORE = new URL("../../core/dist/index.js", import.meta.url).href;
const PENDING = [".rotation.pending.json", ".owner-key.pending.json", ".owner-next-key.pending.json"];
const isKeyEvent = request => request.method === "POST" && request.path.endsWith("/key-events");
const keyEventCount = proxy => proxy.log.filter(row => row.startsWith("POST ") && row.endsWith("/key-events")).length;
const hash = bytes => createHash("sha256").update(bytes).digest("hex");

// Retained evidence is opt-in and contains public histories/receipts and key-file hashes, never key/token files.
function recorder(label) {
  const root = process.env.IRONTRELLIS_TWO_WITNESS_EVIDENCE;
  if (root === undefined) return () => {};
  assert.equal(resolve(root), root, "evidence root must be absolute");
  const directory = join(root, label);
  mkdirSync(directory, { mode: 0o700 });
  return (name, value) => writeFileSync(join(directory, name),
    Buffer.isBuffer(value) ? value : JSON.stringify(value, null, 2) + "\n", { flag: "wx", mode: 0o600 });
}

async function twoWitnesses(space) {
  const servers = [await startWitnessServer(space, { name: "prepared-one.witness" }),
    await startWitnessServer(space, { name: "prepared-two.witness" })];
  const proxies = [await startProxy(space, servers[0]), await startProxy(space, servers[1])];
  const history = space.path("history.jsonl"), cli = cliFor(history);
  const initialized = await cli(["init", "--owner", "ops", "--witness", proxies[0].url, "--verifier-key", servers[0].verifierKey,
    "--token", servers[0].token, "--mode", "sync", "--no-require-on-open", "--reason", "two-witness prepared-rotation test"]);
  assert.equal(initialized.code, 0, "real owner/witness initialization must succeed (credential-bearing argv omitted)");
  const bound = await cli(["witness", "add", proxies[1].url, "--verifier-key", servers[1].verifierKey,
    "--token", servers[1].token, "--quorum", "2", "--mode", "sync"]);
  assert.equal(bound.code, 0, "second real witness binding must succeed (credential-bearing argv omitted)");
  await cli.ok(["agent", "create", "agent:before"]);
  await cli.ok(["witness", "sync"]);
  const state = diskState(history), id = historyIdOf(history);
  assert.equal(core.boundWitnessesOf(state).length, 2);
  assert.equal(core.boundPolicyOf(state).quorum, 2);
  for (const server of servers) assert.deepEqual(await witnessLatest(server, id), diskHead(history));
  return { servers, proxies, history, cli, id };
}

// The competing owner is opened BEFORE preparation. A new open after prepare would settle the staged files and
// test KEY_UNAVAILABLE instead of the intended stale-head HISTORY_CONFLICT (pre-rotation.test.mjs:620-636).
function ownerChild(space, history, action) {
  assert.ok(action === "advance" || action === "prepare-and-commit");
  const program = `
import assert from 'node:assert/strict';
import * as core from ${JSON.stringify(CORE)};
const history = ${JSON.stringify(history)};
const inspecting = core.openHistoryStore(history, { inspect: true, witness: false });
let state;
try { state = inspecting.state(); } finally { inspecting.close(); }
assert.equal(state.format, 'irontrellis-event/2');
const owner = core.openLocalOwner({ historyFile: history, domain: state.genesis.domain,
  owner: 'ops', controller: 'ops', now: () => Date.now(), format: state.format });
const emit = value => process.stdout.write(JSON.stringify(value) + '\\n');
const input = (async () => { let value = ''; for await (const chunk of process.stdin) {
  value += chunk.toString(); if (value.length > 16) throw Error('invalid test input');
} return value; })();
try {
  emit({ stage: 'READY', pid: process.pid });
  assert.equal(await input, 'go\\n');
  if (${JSON.stringify(action)} === 'advance') {
    const result = await owner.createAgent({ id: 'agent:race-winner' });
    emit({ stage: 'RESULT', eventId: result.eventId, head: result.head });
  } else {
    const prepared = await owner.prepareOwnerKeyRotation({ reason: 'two-witness unknown delivery' });
    emit({ stage: 'PREPARED', event: prepared.event, previousHead: prepared.previousHead, head: prepared.head, keyId: prepared.keyId });
    const result = await owner.commitOwnerKeyRotation(prepared);
    emit({ stage: 'RESULT', eventId: result.eventId, head: result.head });
  }
} catch (error) {
  emit({ stage: 'ERROR', code: error.code ?? null, reason: error.detail?.reason ?? null });
  process.exitCode = 2;
} finally { owner.close(); }
`;
  const child = spawn(process.execPath, ["--input-type=module", "--eval", program],
    { env: { ...process.env, NO_COLOR: "1" }, stdio: ["pipe", "pipe", "pipe"] });
  const rows = [], streams = { stdout: "", stderr: "" };
  let exit, pending = "", parseError, spawnError;
  child.stdout.on("data", chunk => {
    streams.stdout += chunk; pending += chunk;
    let newline;
    while ((newline = pending.indexOf("\n")) >= 0) {
      const line = pending.slice(0, newline); pending = pending.slice(newline + 1);
      try { rows.push(JSON.parse(line)); } catch (error) { parseError = error; }
    }
  });
  child.stderr.on("data", chunk => { streams.stderr += chunk; });
  child.once("error", error => { spawnError = error; });
  child.once("close", (code, signal) => { exit = { code, signal }; });
  const completed = async () => {
    await waitFor(() => exit, { timeoutMs: 20_000, what: "owned owner child close" });
    assert.equal(spawnError, undefined); assert.equal(parseError, undefined); assert.equal(pending, "");
    return { pid: child.pid, ...exit, rows, ...streams, programSha256: hash(Buffer.from(program)) };
  };
  const stop = async () => {
    if (exit === undefined) child.kill("SIGKILL");
    await waitFor(() => exit, { timeoutMs: 10_000, what: "owned owner child cleanup" });
  };
  space.defer(stop);
  return {
    ready: () => waitFor(() => {
      if (spawnError !== undefined) throw spawnError;
      const row = rows.find(value => value.stage === "READY");
      if (row === undefined && exit !== undefined) throw Error("owner child closed before READY");
      return row;
    }, { timeoutMs: 10_000, what: "owner handle READY after open" }),
    release: () => child.stdin.end("go\n"), completed, stop,
  };
}

async function auditPair(pair, save) {
  const logs = [];
  for (let i = 0; i < pair.servers.length; i++) {
    const server = pair.servers[i];
    assert.deepEqual(await witnessLatest(server, pair.id), diskHead(pair.history));
    logs.push(await historyLog(server, pair.id));
    await server.stop();
    const audit = checkLog(server.dataDir);
    assert.equal(audit.status, "VALID", JSON.stringify(audit.problems));
    assert.equal(audit.exitCode, 0);
    save(`witness-${i + 1}-audit.json`, audit);
  }
  save("witness-history-logs.json", logs);
  save("history-final.jsonl", readFileSync(pair.history));
  return logs;
}

test("TWO-WITNESS: a preopened real owner wins the prepared-head race; stale commit reaches neither witness, fresh commit reaches both", { timeout: 180_000 }, async t => {
  const space = scratch("itw-two-race-"), save = recorder("stale-head");
  let owner, worker;
  try {
    const pair = await twoWitnesses(space), { history, cli, proxies } = pair;
    owner = ownerOn(history);
    worker = ownerChild(space, history, "advance");
    const ready = await worker.ready();
    const currentKey = readFileSync(`${history}.owner-key.json`), nextKey = readFileSync(`${history}.owner-next-key.json`);
    const prepared = await owner.prepareOwnerKeyRotation({ reason: "must not rebase a prepared rotation" });
    save("prepared-public.json", { event: prepared.event, previousHead: prepared.previousHead, head: prepared.head });
    assert.deepEqual(diskHead(history), prepared.previousHead);
    assert.ok(PENDING.slice(1).every(suffix => existsSync(history + suffix)));
    const deliveries = proxies.map(keyEventCount);
    worker.release();
    const advanced = await worker.completed(); save("advancing-owner.json", advanced);
    assert.equal(advanced.pid, ready.pid); assert.equal(advanced.code, 0, advanced.stderr); assert.equal(advanced.signal, null);
    assert.ok(advanced.rows.some(row => row.stage === "RESULT"));
    assert.equal(diskHead(history).position, prepared.previousHead.position + 1);
    assert.ok(PENDING.slice(1).every(suffix => existsSync(history + suffix)), "the preopened writer must leave the prepared keys intact");
    const beforeRefusal = readFileSync(history);
    await assert.rejects(owner.commitOwnerKeyRotation(prepared), error => error.code === "HISTORY_CONFLICT");
    assert.deepEqual(proxies.map(keyEventCount), deliveries, "stale consent reaches neither real witness");
    assert.deepEqual(readFileSync(history), beforeRefusal);
    assert.equal(diskState(history).events.some(event => event.id === prepared.event.id), false);
    assert.ok(PENDING.every(suffix => !existsSync(history + suffix)));
    assert.deepEqual(readFileSync(`${history}.owner-key.json`), currentKey);
    assert.deepEqual(readFileSync(`${history}.owner-next-key.json`), nextKey);
    save("history-after-stale-refusal.jsonl", beforeRefusal);
    save("unchanged-key-hashes.json", { current: hash(currentKey), next: hash(nextKey) });
    const fresh = await owner.prepareOwnerKeyRotation({ reason: "fresh prepared-head positive" });
    const beforeDelivery = [];
    for (const proxy of proxies) proxy.before = request => {
      if (isKeyEvent(request) && JSON.parse(request.body).event.id === fresh.event.id)
        beforeDelivery.push({ url: proxy.url, head: diskHead(history) });
      return undefined;
    };
    const rotated = await owner.commitOwnerKeyRotation(fresh);
    assert.deepEqual([...rotated.witnesses.accepted].sort(), proxies.map(proxy => proxy.url).sort());
    assert.equal(rotated.rotationIncomplete, false);
    assert.deepEqual(beforeDelivery.map(row => row.url).sort(), proxies.map(proxy => proxy.url).sort());
    for (const row of beforeDelivery) assert.deepEqual(row.head, fresh.previousHead, "both real deliveries precede local append");
    save("positive-delivery-before-local-append.json", beforeDelivery);
    const events = diskState(history).events;
    assert.deepEqual(events[fresh.head.position], fresh.event);
    assert.equal(events.filter(event => event.id === fresh.event.id).length, 1);
    await assert.rejects(owner.commitOwnerKeyRotation(fresh), error => error.code === "INVALID_INPUT");
    assert.ok(PENDING.every(suffix => !existsSync(history + suffix)));
    await cli.ok(["verify"]);
    const logs = await auditPair(pair, save);
    for (const log of logs) assert.equal(log.filter(line => line === `ROTATED ${fresh.previousHead.position}->${fresh.head.position}`).length, 1);
    t.diagnostic(JSON.stringify({ stale: "HISTORY_CONFLICT", staleKeyEventDeliveries: 0, freshWitnesses: 2, freshRotationRecordedOnce: true }));
  } finally {
    owner?.close();
    try { await worker?.stop(); } finally { await space.cleanup(); }
  }
});

test("TWO-WITNESS: real accepted-but-lost response leaves a prepared rotation; a fresh owner reconciles exactly once and both real witnesses catch up", { timeout: 180_000 }, async t => {
  const space = scratch("itw-two-reconcile-"), save = recorder("unknown-accepted");
  let worker;
  try {
    const pair = await twoWitnesses(space), { history, cli, id, servers, proxies } = pair;
    const before = readFileSync(history), beforeHead = diskHead(history);
    let acceptedThenLost = 0, droppedBeforeForward = 0;
    proxies[0].transform = (request, response) => {
      if (!isKeyEvent(request)) return undefined;
      assert.ok(response.status >= 200 && response.status < 300, "real witness accepted before the reply is lost");
      acceptedThenLost++; proxies[0].down = true;
      throw Error("test transport: drop the already-accepted response"); // existing proxy catches and resets the socket
    };
    proxies[1].before = request => {
      if (isKeyEvent(request)) { droppedBeforeForward++; proxies[1].down = true; }
      return undefined; // existing proxy resets after before(), so this key event never reaches witness2
    };
    worker = ownerChild(space, history, "prepare-and-commit");
    await worker.ready(); worker.release();
    const attempted = await worker.completed(); save("interrupted-owner.json", attempted);
    assert.equal(attempted.code, 2, attempted.stderr); assert.equal(attempted.signal, null);
    assert.deepEqual(attempted.rows.filter(row => row.stage === "ERROR"),
      [{ stage: "ERROR", code: "WITNESS_UNAVAILABLE", reason: "ROTATION_OUTCOME_UNKNOWN" }]);
    assert.equal(acceptedThenLost, 1); assert.equal(droppedBeforeForward, 1);
    const prepared = attempted.rows.find(row => row.stage === "PREPARED"); assert.ok(prepared);
    assert.deepEqual(readFileSync(history), before);
    assert.ok(PENDING.every(suffix => existsSync(history + suffix)));
    const pendingBytes = readFileSync(`${history}.rotation.pending.json`), pending = JSON.parse(pendingBytes);
    assert.deepEqual(pending.event, prepared.event); assert.deepEqual(pending.head, prepared.head);
    assert.deepEqual(pending.previousHead, beforeHead);
    assert.deepEqual(await witnessLatest(servers[0], id), prepared.head);
    assert.deepEqual(await witnessLatest(servers[1], id), beforeHead);
    save("history-before-reconciliation.jsonl", before); save("prepared-record.json", pendingBytes);
    // Both remain unreachable: a separate real owner process must not fork the accepted prepared head.
    const blocked = await cli(["agent", "create", "agent:must-wait"], { json: true });
    assert.equal(blocked.code, 1, blocked.stdout + blocked.stderr);
    assert.equal(blocked.json.error.code, "WITNESS_UNAVAILABLE");
    assert.equal(blocked.json.error.context?.reason, "ROTATION_PENDING");
    assert.deepEqual(readFileSync(history), before); assert.deepEqual(readFileSync(`${history}.rotation.pending.json`), pendingBytes);
    proxies[0].transform = undefined; proxies[1].before = undefined;
    proxies[0].down = false; proxies[1].down = false;
    const synced = await cli(["witness", "sync"], { json: true });
    assert.equal(synced.code, 0, "fresh owner sync must succeed (credential-bearing response omitted)");
    assert.deepEqual(diskState(history).events[prepared.head.position], prepared.event);
    assert.equal(diskState(history).events.filter(event => event.id === prepared.event.id).length, 1);
    assert.ok(PENDING.every(suffix => !existsSync(history + suffix)));
    assert.equal(core.loadOwnerKeyFile(`${history}.owner-key.json`).keyId, prepared.keyId);
    await cli.ok(["agent", "create", "agent:after-reconciliation"]);
    await cli.ok(["witness", "sync"]);
    await cli.ok(["verify"]);
    const logs = await auditPair(pair, save);
    for (const log of logs) assert.equal(log.filter(line => line === `ROTATED ${prepared.previousHead.position}->${prepared.head.position}`).length, 1);
    save("fresh-owner-sync.json", { childExitCode: synced.code, historyHead: diskHead(history), preparedEventId: prepared.event.id });
    t.diagnostic(JSON.stringify({ witnesses: 2, acceptedThenLost, droppedBeforeForward,
      initial: "ROTATION_OUTCOME_UNKNOWN", blocked: "ROTATION_PENDING", preparedEventRecordedOnce: true, finalWitnessHeadsEqualHistory: true }));
  } finally {
    try { await worker?.stop(); } finally { await space.cleanup(); }
  }
});
