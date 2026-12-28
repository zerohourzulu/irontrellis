// Who the rate limits are charged to (docs/reference/witness-service.md §4.2, `rateLimit`). History ids are public and signed
// statements can be read from the log, so anyone can post for any history. What an address posts counts against that address;
// the allowance of the history itself is charged only for a statement or key event that verified and was recorded. The
// clients here are told apart by X-Forwarded-For (`trustProxy`), and the clock stands still unless a row moves it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { buildHistory, buildKeyEventHistory, startWitness, t, tempDir, TestClient } from "./helpers.mjs";

const OWNER = "198.51.100.7";
const stranger = (n) => `203.0.113.${n}`;

async function withLimits({ perIpPerMinute = 0, perHistoryPerMinute = 0 }, body) {
  const { dir, cleanup } = tempDir();
  const clock = { now: 1_000_000 };
  const handle = await startWitness({ dir, now: () => clock.now, override: { rateLimit: { perIpPerMinute, perHistoryPerMinute }, trustProxy: true } });
  const client = new TestClient(handle.url, handle.witness.verifierKey);
  const post = (address, path, payload, headers = {}) => client.post(path, payload, { "x-forwarded-for": address, ...headers });
  try {
    await body({ handle, client, clock, post });
  } finally {
    await handle.close();
    cleanup();
  }
}

const answered = (reply, status, code) => {
  assert.equal(reply.status, status, `${reply.status} ${reply.text}`);
  if (code !== undefined) assert.equal(reply.json?.error?.code, code, reply.text);
};
const routes = (id) => ({ heads: `/v1/histories/${id}/heads`, keyEvents: `/v1/histories/${id}/key-events` });

/** The owner's deliveries up to and including the pre-rotated rotation: three heads and two key events, all new. */
async function ownerDelivers(h, post) {
  const { heads, keyEvents } = routes(h.historyId);
  answered(await post(OWNER, heads, await h.statement(0, null)), 201);
  answered(await post(OWNER, heads, await h.statement(h.commitAt, 0)), 201);
  answered(await post(OWNER, keyEvents, h.keyEvent(h.commitment, h.commitAt)), 201);
  answered(await post(OWNER, heads, await h.statement(h.rotateAt, h.commitAt)), 201);
  answered(await post(OWNER, keyEvents, h.keyEvent(h.rotation, h.rotateAt)), 201);
}

test("a stranger's flood of requests that do not verify leaves the owner's heads and rotation through", async () => {
  await withLimits({ perHistoryPerMinute: 3 }, async ({ handle, client, post }) => {
    const h = await buildKeyEventHistory({ name: "flood" });
    answered(await client.register(h.genesis), 201);
    const { heads, keyEvents } = routes(h.historyId);
    const good = await h.statement(0, null);
    const broken = { ...good, signature: `${good.signature.slice(0, -2)}${good.signature.endsWith("00") ? "01" : "00"}` };
    const wrongKey = await t.signHeadStatement(h.thiefSigner, good.statement);
    const wrongRotation = h.keyEvent({ ...h.commitment, data: { ...h.commitment.data, reason: "another reason" } }, h.commitAt);
    const floods = [
      ["not JSON", heads, "{", 400, "INVALID_REQUEST"],
      ["another content type", heads, "x", 415, "INVALID_REQUEST", { "content-type": "text/plain" }],
      ["no statement", heads, {}, 400, "INVALID_STATEMENT"],
      ["too large", heads, JSON.stringify({ pad: "x".repeat(65 * 1024) }), 413, "PAYLOAD_TOO_LARGE"],
      ["a signature that does not verify", heads, broken, 400, "SIGNATURE_INVALID"],
      ["a key that is not the owner's", heads, wrongKey, 400, "SIGNATURE_INVALID"],
      ["not JSON (key event)", keyEvents, "{", 400, "INVALID_REQUEST"],
      ["no key event", keyEvents, {}, 400, "INVALID_REQUEST"],
      ["a rotation the owner did not sign", keyEvents, wrongRotation, 400, "KEY_EVENT_INVALID"],
    ];
    const size = handle.witness.size;
    for (const [n, [what, path, payload, status, code, headers]] of floods.entries()) {
      for (let i = 0; i < 3; i += 1) {
        const reply = await post(stranger(n), path, payload, headers);
        assert.equal(reply.status, status, `${what}: ${reply.text}`);
        assert.equal(reply.json.error.code, code, what);
      }
      answered(await post(stranger(n), path, payload, headers), 429, "RATE_LIMITED");
    }
    assert.equal(handle.witness.size, size, "nothing of the flood is recorded");
    await ownerDelivers(h, post);
  });
});

test("correctly signed new heads and key events still meet the history's own limit, from however many addresses they come", async () => {
  await withLimits({ perHistoryPerMinute: 3 }, async ({ handle, client, clock, post }) => {
    const h = await buildKeyEventHistory({ name: "signed" });
    answered(await client.register(h.genesis), 201);
    const { heads, keyEvents } = routes(h.historyId);
    answered(await post(stranger(1), heads, await h.statement(0, null)), 201);
    answered(await post(stranger(2), heads, await h.statement(1, 0)), 201);
    answered(await post(stranger(3), heads, await h.statement(h.commitAt, 1)), 201);
    const size = handle.witness.size;
    const fourth = await h.statement(h.commitAt + 1, h.commitAt);
    const limited = await post(stranger(4), heads, fourth);
    answered(limited, 429, "RATE_LIMITED");
    assert.equal(limited.headers.get("retry-after"), "20");
    assert.equal(handle.witness.size, size, "a head over the limit is not recorded");
    // Heads signed with a leaked key use up the heads' allowance only: the owner's key events have their own.
    answered(await post(OWNER, keyEvents, h.keyEvent(h.commitment, h.commitAt)), 201);
    clock.now += 20_000;
    answered(await post(stranger(4), heads, fourth), 201);
  });
  await withLimits({ perHistoryPerMinute: 1 }, async ({ handle, client, clock, post }) => {
    const h = await buildKeyEventHistory({ name: "signed-events" });
    answered(await client.register(h.genesis), 201);
    const { heads, keyEvents } = routes(h.historyId);
    answered(await post(stranger(1), heads, await h.statement(h.commitAt, null)), 201);
    clock.now += 60_000;
    answered(await post(stranger(2), heads, await h.statement(h.rotateAt, h.commitAt)), 201);
    answered(await post(stranger(3), keyEvents, h.keyEvent(h.commitment, h.commitAt)), 201);
    const size = handle.witness.size;
    answered(await post(stranger(4), keyEvents, h.keyEvent(h.rotation, h.rotateAt)), 429, "RATE_LIMITED");
    assert.equal(handle.witness.size, size, "a key event over the limit is not recorded");
    clock.now += 60_000;
    answered(await post(stranger(4), keyEvents, h.keyEvent(h.rotation, h.rotateAt)), 201);
  });
});

test("statements and key events the witness already holds, sent again by others, do not use up the owner's allowance", async () => {
  await withLimits({ perHistoryPerMinute: 3 }, async ({ handle, client, post }) => {
    const h = await buildKeyEventHistory({ name: "repeats" });
    answered(await client.register(h.genesis), 201);
    const { heads, keyEvents } = routes(h.historyId);
    const first = await h.statement(0, null), second = await h.statement(h.commitAt, 0);
    answered(await post(OWNER, heads, first), 201);
    answered(await post(OWNER, heads, second), 201);
    answered(await post(OWNER, keyEvents, h.keyEvent(h.commitment, h.commitAt)), 201);
    const size = handle.witness.size;
    for (let n = 1; n <= 4; n += 1) {
      for (const statement of [first, second]) {
        const again = await post(stranger(n), heads, statement);
        answered(again, 200);
        assert.equal(again.json.status, "ALREADY_WITNESSED");
      }
      // Signed by the owner, but it extends a head that is no longer the latest: verified, and nothing new to record.
      answered(await post(stranger(n), heads, await h.statement(h.rotateAt, 0)), 409, "STALE_PREVIOUS");
      answered(await post(stranger(n), keyEvents, h.keyEvent(h.commitment, h.commitAt)), 200);
    }
    assert.equal(handle.witness.size, size, "nothing new was recorded");
    answered(await post(OWNER, heads, await h.statement(h.rotateAt, h.commitAt)), 201);
    answered(await post(OWNER, keyEvents, h.keyEvent(h.rotation, h.rotateAt)), 201);
  });
});

test("one address meets its own limits first, before its body is read, and no other address pays for it", async () => {
  // The limit of the address, over all routes.
  await withLimits({ perIpPerMinute: 2 }, async ({ handle, client, post }) => {
    const h = await buildHistory({ name: "address" });
    answered(await client.register(h.genesis), 201);
    const { heads } = routes(h.historyId);
    const statement = await h.statement(0, null);
    for (let i = 0; i < 2; i += 1) answered(await post(stranger(1), heads, {}), 400, "INVALID_STATEMENT");
    answered(await post(stranger(1), heads, "x", { "content-type": "text/plain" }), 429, "RATE_LIMITED");
    const size = handle.witness.size;
    answered(await post(stranger(1), heads, statement), 429, "RATE_LIMITED");
    assert.equal(handle.witness.size, size);
    answered(await post(OWNER, heads, statement), 201);
  });
  // Its share of one history: this bounds the bodies and signatures it can have checked there.
  await withLimits({ perHistoryPerMinute: 2 }, async ({ handle, client, post }) => {
    const a = await buildHistory({ name: "share-a" }), b = await buildHistory({ name: "share-b" });
    answered(await client.register(a.genesis), 201);
    answered(await client.register(b.genesis), 201);
    const statement = await a.statement(0, null);
    for (let i = 0; i < 2; i += 1) answered(await post(stranger(1), routes(a.historyId).heads, {}), 400, "INVALID_STATEMENT");
    answered(await post(stranger(1), routes(a.historyId).heads, "x", { "content-type": "text/plain" }), 429, "RATE_LIMITED");
    const size = handle.witness.size;
    answered(await post(stranger(1), routes(a.historyId).heads, statement), 429, "RATE_LIMITED");
    assert.equal(handle.witness.size, size);
    answered(await post(stranger(1), routes(b.historyId).heads, {}), 400, "INVALID_STATEMENT");
    answered(await post(OWNER, routes(a.historyId).heads, statement), 201);
  });
});
