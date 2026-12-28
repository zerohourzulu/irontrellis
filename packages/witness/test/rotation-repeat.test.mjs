// What the owner's client relies on when the answer to a delivered key rotation got lost (packages/core/test/rotation-lost-answer.test.mjs):
// a witness answers GET from what it has stored, without waiting for an append that is under way, so the old head there does not
// say that the rotation will not be recorded; and the same rotation sent again is decided after that append, is recorded once,
// and gets the first receipt, also after a restart and when the history has moved on. A witness of 1.0.0-rc.4 (its build, frozen
// in test/fixtures/rc4-witness) does the same, so an owner may be updated before the witness.
import { test } from "node:test";
import assert from "node:assert/strict";
import { closeSync, openSync } from "node:fs";
import { open } from "node:fs/promises";
import { join } from "node:path";
import { buildFormat2Rotation, startWitness, TestClient, witnessLib } from "./helpers.mjs";

const rc4 = await import(new URL("./fixtures/rc4-witness/built/index.js", import.meta.url).href);

/** Every file sync of this process waits from now on until `release`. */
async function holdSyncs(dir) {
  const path = join(dir, "probe");
  closeSync(openSync(path, "w"));
  const probe = await open(path, "r"), prototype = Object.getPrototypeOf(probe), names = ["sync", "datasync"], own = names.map((name) => prototype[name]);
  await probe.close();
  let release, reach;
  const released = new Promise((done) => { release = done; }), reached = new Promise((done) => { reach = done; });
  names.forEach((name, i) => { prototype[name] = async function held() { reach(); await released; return own[i].call(this); }; });
  const restore = () => names.forEach((name, i) => { prototype[name] = own[i]; });
  return { reached, restore, release: () => { restore(); release(); } };
}

for (const [edition, lib] of [["this witness", witnessLib], ["the witness of 1.0.0-rc.4", rc4]]) {
  test(`${edition}: a GET shows the old head while the rotation is being stored; the same rotation sent again waits behind it, is recorded once and gets the same receipt, also after a restart and when the history has moved on`, async (t) => {
    const h = await buildFormat2Rotation(1_800_000_000_000), { r, heads } = h, dir = join(h.dir, "witness"), path = `/v1/histories/${h.id}`;
    let handle = await startWitness({ dir, lib });
    t.after(async () => { await handle.close().catch(() => {}); h.cleanup(); });
    let client = new TestClient(handle.url, handle.witness.verifierKey);
    assert.equal((await client.register(h.events[0])).status, 201);
    assert.equal((await client.post(`${path}/heads`, await h.sign(h.old, heads[r - 1], null))).status, 201);
    const body = h.rotation({ statement: await h.sign(h.old, heads[r], heads[r - 1]) }), size = handle.witness.size;
    const send = () => new TestClient(handle.url, handle.witness.verifierKey).post(`${path}/key-events`, body);
    const hold = await holdSyncs(h.dir);
    let first, second;
    try {
      first = send();
      await hold.reached;
      assert.deepEqual((await client.get(path)).json.latest.head, heads[r - 1], "GET answers at once, with the old head");
      let answered = false;
      second = send().then((reply) => { answered = true; return reply; });
      await new Promise((done) => setTimeout(done, 200));
      assert.equal(answered, false, "the second one waits for the first");
      hold.release();
    } finally { hold.restore(); }
    const [stored, repeated] = [await first, await second];
    assert.deepEqual([stored.status, repeated.status, repeated.json.receipt.index], [201, 200, stored.json.receipt.index]);
    const grown = handle.witness.size;
    assert.equal(grown, size + 2, "the rotation's head and the rotation, once");
    const again = async (what, latest) => {
      const reply = await send();
      assert.deepEqual([reply.status, reply.json.receipt.index, reply.json.latest.head], [200, stored.json.receipt.index, latest], what);
    };
    await again("at once", heads[r]);
    await handle.close();
    handle = await startWitness({ dir, init: false, lib });
    client = new TestClient(handle.url, handle.witness.verifierKey);
    await again("after a restart", heads[r]);
    assert.equal(handle.witness.size, grown);
    assert.equal((await client.post(`${path}/heads`, await h.sign(h.current, heads[r + 1], heads[r]))).status, 201);
    await again("after the next event", heads[r + 1]);
    assert.equal(handle.witness.size, grown + 1);
  });
}
