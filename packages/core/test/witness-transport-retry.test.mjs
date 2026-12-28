// Transport recovery (Astra 20261213T030938Z, option 1): an idempotent GET whose pooled connection the server had already
// closed (a failure before any response) is sent once more, on a fresh connection, within the same deadline. Never a POST,
// never twice, never through a custom transport that cannot promise a fresh connection (that limit is said).
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { startFakeWitness } from "./helpers/fake-witness.mjs";

const { remoteWitness, withSingleAttemptContact } = await import("../src/witness-client.ts");

/** A TCP proxy in front of the witness that closes the first `kill` connections as soon as their request arrives. */
async function proxy(t, w, kill) {
  let connections = 0;
  const target = new URL(w.url);
  const server = net.createServer((socket) => {
    connections += 1;
    if (connections <= kill) { socket.once("data", () => socket.destroy()); return; }
    const up = net.connect(Number(target.port), target.hostname);
    socket.pipe(up); up.pipe(socket);
    socket.on("error", () => up.destroy()); up.on("error", () => socket.destroy());
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  return { url: `http://127.0.0.1:${server.address().port}`, connections: () => connections };
}

test("TR1 a GET whose connection closes before any response is sent once more on a fresh connection and answers", async (t) => {
  const w = await startFakeWitness({ name: "tr1", seed: 121 });
  t.after(() => w.close());
  const p = await proxy(t, w, 1);
  const checkpoint = await remoteWitness({ url: p.url, verifierKey: w.verifierKey, timeoutMs: 3000 }).checkpoint();
  assert.ok(checkpoint.size >= 0);
  assert.equal(p.connections(), 2, "one fresh connection for the retry");
  assert.equal(w.state.requests.filter((r) => r === "GET /v1/checkpoint").length, 1, "the witness answered once");
});

test("TR2 at most one retry, on the same deadline: two closed connections give WITNESS_UNAVAILABLE with both attempts counted", async (t) => {
  const w = await startFakeWitness({ name: "tr2", seed: 122 });
  t.after(() => w.close());
  const p = await proxy(t, w, 10);
  const started = performance.now();
  await assert.rejects(remoteWitness({ url: p.url, verifierKey: w.verifierKey, timeoutMs: 1500 }).checkpoint(), (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail?.attempts === 2);
  assert.equal(p.connections(), 2);
  assert.ok(performance.now() - started < 1500, "within the original deadline");
});

test("TR3 a POST is never sent again: one closed connection, one attempt", async (t) => {
  const w = await startFakeWitness({ name: "tr3", seed: 123 });
  t.after(() => w.close());
  const p = await proxy(t, w, 10);
  await assert.rejects(remoteWitness({ url: p.url, verifierKey: w.verifierKey, timeoutMs: 1500 }).register({}), (e) => e.code === "WITNESS_UNAVAILABLE");
  assert.equal(p.connections(), 1, "no replay of a POST");
});

test("TR4 a custom transport is not retried, and the refusal says why", async (t) => {
  const w = await startFakeWitness({ name: "tr4", seed: 124 });
  t.after(() => w.close());
  let calls = 0;
  const transport = async () => { calls += 1; throw Object.assign(new TypeError("fetch failed"), { cause: Object.assign(new Error("other side closed"), { code: "UND_ERR_SOCKET" }) }); };
  await assert.rejects(remoteWitness({ url: w.url, verifierKey: w.verifierKey }, { fetch: transport }).checkpoint(), (e) => e.code === "WITNESS_UNAVAILABLE" && /custom transport/.test(e.message));
  assert.equal(calls, 1);
});

test("TR5 the retry goes out on a connection that never carried a request before, even when warm connections freed meanwhile", async (t) => {
  const w = await startFakeWitness({ name: "tr5", seed: 125 });
  t.after(() => w.close());
  const client = remoteWitness({ url: w.url, verifierKey: w.verifierKey, timeoutMs: 3000 });
  // The checkpoint request's connection is closed 150 ms after it arrives; meanwhile two other requests, on two other connections,
  // complete, so warm pooled connections are idle when the first attempt fails (Astra 20261213T040711Z item 3).
  // Warm the pool: three connections, each has carried a request.
  await Promise.all([client.info(), client.info(), client.info()]);
  // Two of them busy (slow answers) when the checkpoint is dispatched; they are freed long before its connection is closed.
  w.delayRequests(/^GET \/v1\/witness$/, 40);
  const busy = Promise.all([client.info(), client.info()]);
  await new Promise((resolve) => setTimeout(resolve, 5));
  w.dropRequests(/^GET \/v1\/checkpoint$/, 1, 150);
  const first = client.checkpoint();
  await busy;
  w.delayRequests(undefined);
  await first;
  const checkpoints = w.state.connections.filter((c) => c.path === "/v1/checkpoint");
  assert.equal(checkpoints.length, 2, "the dropped request and its one retry: " + JSON.stringify(w.state.connections));
  assert.ok(w.state.connections.some((c) => c.path === "/v1/witness" && c.id !== checkpoints[0].id), "guard: other connections served meanwhile");
  assert.equal(checkpoints[1].served, 0, "the retry's connection had carried no request before: " + JSON.stringify(w.state.connections));
});

test("TR6 a history GET that fails twice: no head POST, no invented refusal, the delivery stays pending", async (t) => {
  const w = await startFakeWitness({ name: "tr6", seed: 126 });
  t.after(() => w.close());
  const ownerApi = await import("../src/owner.ts");
  const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
  const { TRELLIS_FORMAT } = await import("../src/events.ts");
  const { mkdtempSync, realpathSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const fmt = (o) => ({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...o });
  const { tracked } = await import("./support/tmp.mjs");
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wtr6-"))));
  const owner = await ownerApi.createLocalOwner(fmt({ historyFile: join(dir, "history.jsonl"), domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now: () => Date.now() }));
  t.after(() => owner.close());
  await owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync" });
  w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  w.dropRequests(/^GET \/v1\/histories\/[^/]+$/, 1000);
  const posts = () => w.state.requests.filter((r) => /^POST \/v1\/histories\/[^/]+\/heads$/.test(r)).length;
  const before = posts();
  let failure;
  try { await owner.createAgent({ id: "agent:1" }); } catch (e) { failure = e; }
  assert.equal(posts(), before, "no head POST without the history's answer");
  assert.notEqual(failure?.detail?.finding?.cause, "WITNESS_REJECTED", "no refusal is invented: " + String(failure));
  const status = owner.witnessStatus().witnesses.find((x) => x.verifierKey === w.verifierKey);
  assert.equal(status?.lastError?.code, "WITNESS_UNAVAILABLE", "the delivery is said pending (unavailable): " + JSON.stringify(status?.lastError));
});

test("TR7 an answer larger than the limit is refused on the retry as on the first attempt (never a truncated success)", async (t) => {
  const w = await startFakeWitness({ name: "tr7", seed: 127 });
  t.after(() => w.close());
  const client = remoteWitness({ url: w.url, verifierKey: w.verifierKey, timeoutMs: 5000 });
  // Control: the first attempt itself refuses an oversized answer.
  w.oversizeRequests(/^GET \/v1\/witness$/, 4194304 + 1024, 1);
  await assert.rejects(client.info(), (e) => e.code === "WITNESS_UNAVAILABLE" && /too large/.test(e.message), "the first attempt refuses it");
  // The retry: the first attempt's connection is closed before any response, the retry gets the oversized answer.
  w.dropRequests(/^GET \/v1\/witness$/, 1);
  w.oversizeRequests(/^GET \/v1\/witness$/, 4194304 + 1024, 1);
  await assert.rejects(client.info(), (e) => e.code === "WITNESS_UNAVAILABLE" && /too large/.test(e.message), "the retry refuses it too");
});

test("TR8 a GET inside a single-attempt contact (a guarded disclosure or authorized read) is never sent again by the transport", async (t) => {
  const w = await startFakeWitness({ name: "tr8", seed: 128 });
  t.after(() => w.close());
  const client = remoteWitness({ url: w.url, verifierKey: w.verifierKey, timeoutMs: 3000 });
  w.dropRequests(/^GET \/v1\/checkpoint$/, 1);
  assert.equal(typeof withSingleAttemptContact, "function", "the contact scope exists");
  await assert.rejects(withSingleAttemptContact(() => client.checkpoint()), (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail?.attempts === 1);
  assert.equal(w.state.connections.filter((c) => c.path === "/v1/checkpoint").length, 1, "one attempt: its initiation check covered only it");
});
