// A server whose server.lock another server took over while a write of its own was under way: it signs and confirms nothing more, so
// one witness never hands out two different trees. The take-over is a real second server on the same directory (--force-unlock).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { open } from "node:fs/promises";
import { join } from "node:path";
import { ADMIN_TOKEN, buildHistory, collectingLogger, silentLogger, startWitness, t, tempDir, TestClient, witnessLib } from "./helpers.mjs";

const probe = await open(process.execPath);
const FileHandle = Object.getPrototypeOf(probe);
await probe.close();

/** The next write whose text matches waits until `go()`; `reached` resolves when it is about to be made. */
function holdWrite(match) {
  const write = FileHandle.write;
  let go, atWrite;
  const reached = new Promise((resolve) => { atWrite = resolve; }), released = new Promise((resolve) => { go = resolve; });
  FileHandle.write = async function (bytes, ...rest) {
    if (match(Buffer.from(bytes).toString("utf8"))) { FileHandle.write = write; atWrite(); await released; }
    return write.call(this, bytes, ...rest);
  };
  return { reached, go, restore: () => { FileHandle.write = write; } };
}
const second = (dir) => witnessLib.serve({ dataDir: dir, listen: "127.0.0.1:0", forceUnlock: true, logger: silentLogger, configOverride: { adminTokenHashes: [witnessLib.hashToken(ADMIN_TOKEN)] } });
const lines = (dir, file) => readFileSync(join(dir, file), "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line));
/** Tree sizes for which two different roots were signed. */
const twoTrees = (dir) => {
  const roots = new Map();
  for (const { note, size } of lines(dir, "checkpoints.jsonl")) roots.set(size, new Set([...(roots.get(size) ?? []), t.encodeBase64(t.parseCheckpoint(note.slice(0, note.indexOf("\n\n") + 1)).root)]));
  return [...roots].filter(([, set]) => set.size > 1).map(([size]) => size);
};

test("server.lock taken over while a server only answers reads: asked for the latest head with a nonce, it signs no answer over its old state", async () => {
  const { dir, cleanup } = tempDir();
  const a = await startWitness({ dir });
  let b;
  try {
    const h = await buildHistory({ name: "lost-read", seed: 0x6401 }), first = new TestClient(a.url, a.witness.verifierKey);
    const latest = `/v1/histories/${h.historyId}?nonce=${Buffer.alloc(16, 7).toString("base64url")}`;
    assert.equal((await first.register(h.genesis)).status, 201);
    assert.equal((await first.post(`/v1/histories/${h.historyId}/heads`, await h.statement(0, null))).status, 201);
    assert.equal((await first.get(latest)).json.latest.head.position, 0, "guard: it answers while it holds the lock");
    b = await second(dir); // the first server sleeps meanwhile: nothing is asked of it
    const next = new TestClient(b.url, b.witness.verifierKey);
    assert.equal((await next.post(`/v1/histories/${h.historyId}/heads`, await h.statement(3, 0))).status, 201, "guard: the second server records a newer head");
    const old = await first.get(latest);
    assert.equal(old.json?.latestNote, undefined, "a signed answer that calls an old head the latest: " + old.text);
    assert.equal(old.status, 503);
    assert.equal((await next.get(latest)).json.latest.head.position, 3);
  } finally {
    await a.close();
    await b?.close();
    cleanup();
  }
});

for (const [what, override, match] of [
  ["its log write is under way", {}, (text) => text.includes('"entry"')],
  ["its checkpoint write is under way", {}, (text) => text.includes('"note"')],
  ["it waits for the next checkpoint", { checkpointIntervalMs: 1500 }, undefined],
]) test(`server.lock taken over while ${what}: the first server confirms nothing for it and signs no second tree`, async () => {
  const { dir, cleanup } = tempDir();
  const { lines: logged, logger } = collectingLogger();
  const a = await startWitness({ dir, override, logger });
  let b, held;
  try {
    const one = await buildHistory({ name: "lost-one", seed: 0x6101 }), two = await buildHistory({ name: "lost-two", seed: 0x6201 }), zero = await buildHistory({ name: "lost-zero", seed: 0x6301 });
    const first = new TestClient(a.url, a.witness.verifierKey);
    assert.equal((await first.register(zero.genesis)).status, 201, "guard: the first server records while it holds the lock");
    held = match === undefined ? undefined : holdWrite(match);
    const pending = first.register(one.genesis);
    if (held === undefined) while (lines(dir, "log.jsonl").length < 2) await new Promise((resolve) => setTimeout(resolve, 5));
    else await held.reached;
    b = await second(dir);
    assert.equal((await new TestClient(b.url, b.witness.verifierKey).register(two.genesis)).status, 201, "guard: the second server records");
    const before = lines(dir, "checkpoints.jsonl").length;
    held?.go();
    const reply = await pending;
    assert.notEqual(reply.status, 201, "the first server confirmed an entry after it had lost the lock: " + reply.text);
    assert.equal(reply.json?.receipt, undefined);
    if (!what.includes("checkpoint write")) {
      assert.equal(lines(dir, "checkpoints.jsonl").length, before, "the first server signed a checkpoint after it had lost the lock");
      assert.deepEqual(twoTrees(dir), [], "two different trees of one size were signed");
    }
    assert.ok(logged.some((line) => line.level === "error" && /was taken over by another process/.test(line.error ?? "")), "the first server's log says why");
    assert.equal((await first.register(one.genesis)).status, 503, "it accepts no further write");
  } finally {
    held?.restore();
    held?.go();
    await a.close();
    await b?.close();
    cleanup();
  }
});
