// checkpoints.jsonl on a disk that takes only a part of a line, or whose sync fails. The witness is the file's one writer, under its own
// lock: it cuts its own bytes back, stops taking writes and records no further checkpoint, also when there is room again. So the next
// start always works. Before, a mere question then brought the next whole line behind the incomplete one, and every later start refused.
import { test } from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, copyFileSync, readFileSync, renameSync, statSync, truncateSync, writeFileSync } from "node:fs";
import { open } from "node:fs/promises";
import { join } from "node:path";
import { writeWitnessError } from "../dist/cli.js";
import { buildHistory, silentLogger, startWitness, tempDir, TestClient, witnessLib } from "./helpers.mjs";

const FULL = Object.assign(new Error("no space left on device"), { code: "ENOSPC" });
const FAILED_SYNC = Object.assign(new Error("input/output error"), { code: "EIO" });

/**
 * A disk that fails once at `path`: the next write stores `take` bytes and then fails, or with `sync` stores everything and its sync
 * fails; `truncate` makes the cut fail too. Everything later works. It changes every FileHandle of this process until `restore`.
 */
async function failingDisk(path, { take = 0, sync, truncate, after = () => {} }) {
  const probe = await open(path, "r"), proto = Object.getPrototypeOf(probe), real = { write: proto.write, truncate: proto.truncate, sync: proto.sync };
  await probe.close();
  const { dev, ino } = statSync(path), disk = { steps: [], writes: 0, line: "" };
  const isFile = async (handle) => { const s = await handle.stat(); return s.dev === dev && s.ino === ino; };
  let left = take, failed = false, syncFails = sync !== undefined;
  proto.write = async function (bytes, offset, length, ...rest) {
    if (!(await isFile(this))) return real.write.call(this, bytes, offset, length, ...rest);
    disk.writes += 1;
    if (disk.line === "") disk.line = Buffer.from(bytes).toString("utf8");
    if (failed || sync !== undefined) return real.write.call(this, bytes, offset, length, ...rest);
    if (left > 0) { const part = Math.min(left, length); left = 0; return real.write.call(this, bytes, offset, part, ...rest); }
    failed = true; after();
    throw FULL;
  };
  proto.truncate = async function (length) {
    if (!(await isFile(this))) return real.truncate.call(this, length);
    disk.steps.push("cut to " + length);
    if (truncate !== undefined) throw truncate;
    return real.truncate.call(this, length);
  };
  proto.sync = async function () {
    if (syncFails && await isFile(this)) { syncFails = false; throw sync; }
    return real.sync.call(this);
  };
  return Object.assign(disk, { restore: () => Object.assign(proto, real) });
}

/** Runs `work` against a new witness with two histories; both have a head that a published checkpoint covers. */
async function scene(work, override = {}) {
  const { dir, cleanup } = tempDir(), w = { dir, file: join(dir, "checkpoints.jsonl"), log: join(dir, "log.jsonl") };
  try {
    w.handle = await startWitness({ dir, override });
    w.client = new TestClient(w.handle.url, w.handle.witness.verifierKey);
    w.a = await buildHistory({ name: "partial-a", agents: 6 });
    w.b = await buildHistory({ name: "partial-b", agents: 3, seed: 0x6000 });
    w.post = async (h, at, previous) => w.client.post("/v1/histories/" + h.historyId + "/heads", await h.statement(at, previous));
    w.ask = (h) => w.client.get("/v1/histories/" + h.historyId);
    for (const h of [w.a, w.b]) { await w.client.register(h.genesis); assert.equal((await w.post(h, 0, null)).status, 201); }
    w.before = readFileSync(w.file);
    w.published = (await w.client.get("/v1/checkpoint")).text;
    w.restart = async () => { await w.handle.close(); w.handle = undefined; w.handle = await startWitness({ dir, init: false }); w.client.url = w.handle.url; };
    await work(w);
  } finally { await w.handle?.close(); cleanup(); }
}
const same = (w) => assert.ok(readFileSync(w.file).equals(w.before), "checkpoints.jsonl is as before");
const refused = (answer) => assert.deepEqual([answer.status, answer.json?.error?.code, "receipt" in (answer.json ?? {}), "checkpoint" in (answer.json ?? {})], [503, "INTERNAL", false, false], answer.text);
/** After the failure, with room again: what a published checkpoint covers is answered as before, everything else is refused. */
async function afterTheFailure(w, error) {
  assert.equal(w.handle.witness.failure?.message, error.message);
  refused(await w.ask(w.a));
  refused(await w.post(w.a, 3, 2));
  refused(await w.post(w.b, 1, 0));
  const covered = await w.ask(w.b);
  assert.deepEqual([covered.status, covered.json.latest.head.position], [200, 0]);
  assert.equal((await w.client.get("/v1/checkpoint")).text, w.published, "the last published checkpoint, not a newer one");
}
/** The next start works, covers the head that was stored, and takes heads again; the old clients see one log. */
async function startsAgain(w) {
  await w.restart();
  const again = await w.post(w.a, 2, 0);
  assert.deepEqual([again.status, again.json.status], [200, "ALREADY_WITNESSED"]);
  assert.equal((await w.post(w.a, 3, 2)).status, 201);
  assert.equal((await w.post(w.b, 1, 0)).status, 201);
  for (const line of readFileSync(w.file, "utf8").trimEnd().split("\n")) JSON.parse(line);
  assert.equal(witnessLib.checkLog(w.dir, { verifierKey: w.handle.witness.verifierKey, origin: w.handle.witness.origin }).ok, true);
}
const during = async (path, disk, work) => { const d = await failingDisk(path, disk); try { return [await work(), d]; } finally { d.restore(); } };

for (const take of [1, 40, 150]) test("the write fails after " + take + " bytes: cut back, no further checkpoint, and the next start works", () => scene(async (w) => {
  const [answer, disk] = await during(w.file, { take }, async () => { const first = await w.post(w.a, 2, 0); await afterTheFailure(w, FULL); return first; });
  refused(answer);
  assert.deepEqual([disk.steps, disk.writes], [["cut to " + w.before.length], 2], "one attempt, and no other write");
  same(w);
  await startsAgain(w);
}));

test("the write fails at its first byte: there is nothing to cut", () => scene(async (w) => {
  const [answer, disk] = await during(w.file, { take: 0 }, () => w.post(w.a, 2, 0));
  refused(answer);
  assert.deepEqual(disk.steps, []);
  await afterTheFailure(w, FULL);
  same(w);
  await startsAgain(w);
}));

test("the sync fails: the whole line was never published, so it is cut back too and nothing confirmed is lost", () => scene(async (w) => {
  const [answer, disk] = await during(w.file, { sync: FAILED_SYNC }, () => w.post(w.a, 2, 0));
  refused(answer);
  assert.deepEqual(disk.steps, ["cut to " + w.before.length]);
  await afterTheFailure(w, FAILED_SYNC);
  same(w);
  // The note that was cut: signed, but in no answer, and no client had it.
  const { note, size } = JSON.parse(disk.line);
  assert.equal(size, w.handle.witness.size);
  assert.equal([answer.text, w.published, (await w.ask(w.a)).text, (await w.ask(w.b)).text].some((text) => text.includes(note) || text.includes(JSON.stringify(note).slice(1, -1))), false);
  assert.ok(w.client.checkpoints.every((c) => c.size < size), "the client saw no checkpoint of that size");
  await startsAgain(w);
}));

test("the cut fails too: nothing is appended behind the incomplete line, and the next start cuts it", () => scene(async (w) => {
  const [answer, disk] = await during(w.file, { take: 40, truncate: Object.assign(new Error("refused"), { code: "EPERM" }) }, () => w.post(w.a, 2, 0));
  refused(answer);
  assert.deepEqual(disk.steps, ["cut to " + w.before.length]);
  await afterTheFailure(w, FULL);
  assert.equal(readFileSync(w.file).length, w.before.length + 40);
  await startsAgain(w);
}));

test("many questions at once, during the failure and after it: each is refused or answered from the published checkpoint", () => scene(async (w) => {
  const crowd = () => Promise.all(Array.from({ length: 24 }, (_, i) => w.ask(i % 2 === 0 ? w.a : w.b)));
  const [[answer, first], disk] = await during(w.file, { take: 40 }, async () => { const write = w.post(w.a, 2, 0); return [await write, await crowd()]; });
  refused(answer);
  for (const answers of [first, await crowd()]) answers.forEach((one, i) => i % 2 === 0 ? refused(one) : assert.equal(one.status, 200));
  assert.equal(disk.writes, 2);
  same(w);
  await startsAgain(w);
}));

test("a write fails while a checkpoint waits for its interval: it is not recorded after the wait", () => scene(async (w) => {
  // The head of a is stored and waits for its checkpoint; the head of b meets the full disk in log.jsonl.
  const waiting = w.post(w.a, 2, 0), size = w.handle.witness.size;
  while (w.handle.witness.size === size) await new Promise((resolve) => setTimeout(resolve, 5));
  const [failed] = await during(w.log, { take: 30 }, () => w.post(w.b, 1, 0));
  refused(failed);
  refused(await waiting);
  await afterTheFailure(w, FULL);
  same(w);
  await startsAgain(w);
}, { checkpointIntervalMs: 1500 }));

test("another process took the data directory over: its file is left alone", () => scene(async (w) => {
  const lock = join(w.dir, "server.lock"), taken = () => { renameSync(lock, lock + ".kept"); writeFileSync(lock, "{}"); };
  const [answer, disk] = await during(w.file, { take: 40, after: taken }, () => w.post(w.a, 2, 0));
  refused(answer);
  assert.deepEqual([disk.steps, readFileSync(w.file).length], [[], w.before.length + 40]);
  renameSync(lock + ".kept", lock);
  await startsAgain(w);
}));

test("another server takes the data directory over while a checkpoint waits for its interval: nothing more is written into its files", () => scene(async (w) => {
  const lock = join(w.dir, "server.lock"), size = w.handle.witness.size, waiting = w.post(w.a, 2, 0);
  while (w.handle.witness.size === size) await new Promise((resolve) => setTimeout(resolve, 5));
  renameSync(lock, lock + ".kept"); writeFileSync(lock, "{}");
  const log = readFileSync(w.log);
  refused(await waiting);
  assert.match(w.handle.witness.failure?.message, /server\.lock was taken over by another process$/);
  refused(await w.ask(w.a));
  refused(await w.post(w.b, 1, 0));
  assert.equal((await w.ask(w.b)).status, 200);
  const latest = await w.client.get("/v1/histories/" + w.b.historyId + "?nonce=" + "A".repeat(22));
  refused(latest);
  assert.match(latest.text, /another server took over this witness's data directory/);
  same(w);
  assert.ok(readFileSync(w.log).equals(log));
  renameSync(lock + ".kept", lock);
  await startsAgain(w);
}, { checkpointIntervalMs: 1500 }));

test("a signed latest needs the lock: refused as soon as another server holds it, given by a witness opened without a lock", () => scene(async (w) => {
  const lock = join(w.dir, "server.lock"), nonce = "A".repeat(22), latest = () => w.client.get("/v1/histories/" + w.b.historyId + "?nonce=" + nonce);
  const held = await latest();
  assert.deepEqual([held.status, typeof held.json.latestNote], [200, "string"]);
  renameSync(lock, lock + ".kept"); writeFileSync(lock, "{}");
  refused(await latest());
  refused(await w.post(w.b, 1, 0));
  renameSync(lock + ".kept", lock);
  await w.handle.close();
  // Nobody serves the directory now. Opened without a lock, on purpose, it has none to lose.
  const key = witnessLib.loadWitnessKey(join(w.dir, "witness-key.json"));
  const quiet = await witnessLib.Witness.open({ dataDir: w.dir, origin: w.handle.witness.origin, signer: key.signer, verifierKey: key.verifierKey, lock: false, logger: silentLogger });
  try { assert.equal(typeof (await quiet.history(w.b.historyId, nonce)).body.latestNote, "string"); } finally { await quiet.close(); }
}));

test("log.jsonl: a failed write is cut back, but not once another server holds the data directory", () => scene(async (w) => {
  const before = readFileSync(w.log), lock = join(w.dir, "server.lock");
  const [own, disk] = await during(w.log, { take: 30 }, () => w.post(w.a, 2, 0));
  refused(own);
  assert.deepEqual([disk.steps, readFileSync(w.log).equals(before)], [["cut to " + before.length], true]);
  await w.restart();
  // The other server's line, written between this server's failed write and its cut, stays.
  const line = Buffer.from("the other server's line\n"), at = statSync(w.log).size;
  const taken = () => { renameSync(lock, lock + ".kept"); writeFileSync(lock, "{}"); appendFileSync(w.log, line); };
  const [lost, second] = await during(w.log, { take: 0, after: taken }, () => w.post(w.a, 2, 0));
  refused(lost);
  assert.deepEqual(second.steps, []);
  assert.ok(readFileSync(w.log).subarray(at).equals(line));
  truncateSync(w.log, at);
  renameSync(lock + ".kept", lock);
}));

test("a broken line in the middle still stops the start; the step it names works, and an older backup is not offered", () => scene(async (w) => {
  const good = readFileSync(w.file, "utf8"), lines = good.trimEnd().split("\n");
  await w.handle.close();
  // What the earlier edition left behind: half a line with a whole one joined to it.
  appendFileSync(w.file, lines.at(-1).slice(0, 20) + lines.at(-1) + "\n");
  const broken = lines.length + 1, out = { out: "", err: "" }, io = { out: (s) => { out.out += s; }, err: (s) => { out.err += s; }, env: {}, isTTY: false };
  const stopped = await startWitness({ dir: w.dir, init: false }).then(() => undefined, (error) => error);
  assert.equal(stopped?.message, "checkpoints.jsonl line " + broken + ": not JSON");
  writeWitnessError(stopped, false, io, "check-log");
  assert.match(out.err, /check-log on a private copy.*one line of checkpoints\.jsonl that is not JSON, follow docs\/reference\/witness-service\.md §4\.6 on that copy.*Never put an older backup in place: it is a rollback/);
  const report = witnessLib.checkLog(w.dir, { verifierKey: w.handle.witness.verifierKey, origin: w.handle.witness.origin });
  assert.deepEqual(report.problems.map((p) => [p.file, p.line]), [["checkpoints.jsonl", broken]]);
  copyFileSync(w.file, w.file + ".broken");
  writeFileSync(w.file, readFileSync(w.file + ".broken", "utf8").split("\n").filter((_, i) => i !== broken - 1).join("\n"));
  assert.equal(witnessLib.checkLog(w.dir, { verifierKey: w.handle.witness.verifierKey, origin: w.handle.witness.origin }).ok, true);
  w.handle = await startWitness({ dir: w.dir, init: false }); w.client.url = w.handle.url;
  assert.equal((await w.post(w.a, 2, 0)).status, 201);
}));
