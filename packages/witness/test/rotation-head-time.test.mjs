// A thief of the old key gives a witness the rotation's genuine hash at its position, with another canonicalTime, before the
// rotation arrives. The witness cannot tell then (it has not seen the event). In a format-2 history the event fixes the time,
// so the head the witness holds there is not the rotation's. Without a chain every form of the rotation is refused, as in
// 1.0.0-rc.4. With the owner's chain from an earlier head, the rotation replaces that head like any other the retired key
// signed, and it stays in the log as evidence. Never without a chain, for a head with the right time, or for one that a key
// the rotation keeps signed (that last row and the recovery path are in recovery-signer.test.mjs). Format 1, where the event
// does not fix a head's time, is the contrast. And the logs: 1.0.0-rc.4's witness (test/fixtures/rc4-witness: its build,
// frozen) and this one replay every other log to the same state; a log that used the repair stops the older one, which leaves
// it as it was. In-process witnesses and real processes, test keys, receipts verified.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ADMIN_TOKEN, buildFormat2Rotation, buildKeyEventHistory, startWitness, t, tempDir, TestClient, witnessLib } from "./helpers.mjs";

const RC4 = new URL("./fixtures/rc4-witness/", import.meta.url), rc4 = await import(new URL("built/index.js", RC4).href);
const ref = (head) => ({ hash: head.hash, position: head.position });
const TIME = /the head held at \d+ names canonicalTime \d+, not the rotation's timestamp/;
const logLines = (dir) => readFileSync(join(dir, "log.jsonl"), "utf8").split("\n").filter((line) => line !== "");
const entriesOf = (dir) => logLines(dir).map((line) => JSON.parse(line).entry);

/** The rotation's own hash with another time (later, or by `shift` -1 one millisecond earlier), signed with the old key; and a later head of the thief's. */
const retimedOf = (h, shift = 1000) => ({ ...h.heads[h.r], canonicalTime: h.heads[h.r].canonicalTime + shift });
const forgedOf = (h, position = h.r + 3) => ({ hash: `0x${"c3".repeat(32)}`, position, canonicalTime: h.heads[h.r].canonicalTime + 1001 });

/** A witness (`lib`: whose build) that holds the head at `last` of the history, and what a row does with it. */
async function withWitness(h, name, body, { last = h.r - 1, lib = witnessLib } = {}) {
  const dir = join(h.dir, name), path = `/v1/histories/${h.id}`, w = { dir };
  const attach = (handle) => { w.handle = handle; w.client = new TestClient(handle.url, handle.witness.verifierKey); };
  attach(await startWitness({ dir, lib }));
  w.restart = async (between = () => {}) => { await w.handle.close(); await between(); attach(await startWitness({ dir, init: false, lib })); };
  w.head = async (signer, head, previous) => w.client.post(`${path}/heads`, await h.sign(signer, head, previous));
  w.event = (extra) => w.client.post(`${path}/key-events`, h.rotation(extra));
  w.bundle = (extra) => w.client.post("/v1/admin/key-events", { version: "irontrellis-key-event-bundle/1", historyId: h.id, ...h.rotation(extra) }, { authorization: `Bearer ${ADMIN_TOKEN}` });
  w.latest = async () => (await w.client.get(path)).json.latest.head;
  w.valid = async () => { await w.handle.close(); const report = witnessLib.checkLog(dir, { verifierKey: w.handle.witness.verifierKey, origin: w.handle.witness.origin }); assert.equal(report.ok, true, JSON.stringify(report.problems)); };
  try {
    accepted(await w.client.register(h.events[0]), "registration");
    if (last !== null) accepted(await w.head(h.old, h.heads[last], null), "the last good head");
    await body(w);
  } finally { await w.handle.close().catch(() => {}); }
}
function accepted(reply, what) { assert.equal(reply.status, 201, `${what}: ${reply.text}`); return reply; }
/** The reply is a refusal with this code (and reason), and the log did not grow. */
async function refused(w, send, what, code = "KEY_EVENT_INVALID", reason = TIME) {
  const size = w.handle.witness.size, reply = await send();
  assert.deepEqual([reply.status, reply.json.error?.code], [400, code], `${what}: ${reply.text}`);
  assert.match(reply.json.error.message, reason, what);
  assert.equal(w.handle.witness.size, size, `${what}: nothing was recorded`);
}

test("HT1 format 2: the rotation's hash with another time (a second later, or one millisecond earlier), signed with the old key before the rotation arrives: every form without a chain is refused and nothing is recorded, also after a restart; with the owner's chain the rotation replaces that head and the thief's later one, both stay in the log, and only the new key counts", async () => {
  const h = await buildFormat2Rotation(1_800_000_000_000), { r, heads } = h;
  try {
    for (const shift of [1000, -1]) for (const [form, later] of [["chain", false], ["chain", true], ["both", false], ["bundle", true]]) await withWitness(h, `ht1-${form}-${later}-${shift}`, async (w) => {
      const retimed = retimedOf(h, shift);
      accepted(await w.head(h.old, retimed, heads[r - 1]), "accepted: the witness has not seen the rotation yet");
      const statement = await h.sign(h.old, heads[r], heads[r - 1]), without = async () => {
        await refused(w, () => w.event(), "plain");
        await refused(w, () => w.event({ statement }), "with the statement");
        await refused(w, () => w.bundle({ statement }), "as a bundle");
      };
      await without();
      assert.equal((await w.head(h.current, heads[r + 1], heads[r])).json.error?.code, "SIGNATURE_INVALID", "the new key does not count here yet");
      if (later) accepted(await w.head(h.old, forgedOf(h), heads[r]), "the old key still does");
      await w.restart();
      await without();
      const size = w.handle.witness.size, send = () => (form === "bundle" ? w.bundle({ statement, chain: statement }) : w.event(form === "both" ? { statement, chain: statement } : { chain: statement }));
      const replaced = accepted(await send(), form);
      const evidence = replaced.json.superseded.entry, count = later ? 2 : 1;
      assert.deepEqual([evidence.supersededCount, evidence.supersededLatest.hash, replaced.json.latest.head], [count, later ? forgedOf(h).hash : retimed.hash, heads[r]]);
      const log = entriesOf(w.dir);
      assert.deepEqual(log.slice(size).map((entry) => entry.kind), ["SUPERSEDED", "HEAD", "ROTATED"]);
      assert.deepEqual(log.slice(evidence.supersededFromIndex + 1, evidence.supersededToIndex).map((entry) => entry.signedStatement.statement.head), later ? [retimed, forgedOf(h)] : [retimed], "the replaced heads stay in the log");
      // The owner sends it again: the recorded receipt, nothing appended. The old key adds no head any more.
      const again = await send();
      assert.deepEqual([again.status, again.json.receipt.index, w.handle.witness.size], [200, replaced.json.receipt.index, size + 3]);
      assert.equal((await w.head(h.old, forgedOf(h), heads[r])).json.error?.code, "SIGNATURE_INVALID", "after the rotation's head the old key does not count");
      assert.equal((await w.head(h.old, retimed, heads[r - 1])).json.error?.code, "EQUIVOCATION", "at the rotation's position its other statement is evidence only");
      await w.restart();
      assert.deepEqual(await w.latest(), heads[r]);
      assert.equal((await send()).status, 200, "and after a restart");
      accepted(await w.head(h.current, heads[r + 1], heads[r]), "the new key goes on");
      await w.valid();
    });
  } finally { h.cleanup(); }
});

test("HT2 (contrast) format 1: the same head does not block the rotation: with its chain it is recorded, also with a later head of the old key, which the chain replaces", async () => {
  for (const later of [false, true]) {
    const k = await buildKeyEventHistory({ name: `ht2-${later}`, commitAt: 2, rotateAt: 4, agents: 2, seed: later ? 0x9211 : 0x9201 }), r = k.rotateAt, { dir, cleanup } = tempDir("itw-headtime1-");
    const handle = await startWitness({ dir: join(dir, "witness") }), client = new TestClient(handle.url, handle.witness.verifierKey), path = `/v1/histories/${k.historyId}`;
    try {
      assert.equal((await client.register(k.genesis)).status, 201);
      assert.equal((await client.post(`${path}/heads`, await k.statement(2, null))).status, 201);
      assert.equal((await client.post(`${path}/key-events`, k.keyEvent(k.commitment, 2))).status, 201);
      assert.equal((await client.post(`${path}/heads`, await k.statement(r - 1, 2))).status, 201);
      const sign = (head, previous) => t.signHeadStatement(k.signer1, { version: t.HEAD_STATEMENT_VERSION, historyId: k.historyId, domain: k.domain, head, previous: ref(previous) });
      const retimed = { ...k.heads[r], canonicalTime: k.heads[r].canonicalTime + 1000 };
      assert.equal((await client.post(`${path}/heads`, await sign(retimed, k.heads[r - 1]))).status, 201);
      if (later) assert.equal((await client.post(`${path}/heads`, await sign({ hash: `0x${"c4".repeat(32)}`, position: r + 2, canonicalTime: r + 2 }, k.heads[r]))).status, 201);
      const reply = await client.post(`${path}/key-events`, k.keyEvent(k.rotation, r, { chain: await k.statement(r, r - 1) }));
      assert.equal(reply.status, 201, reply.text);
      assert.deepEqual([reply.json.superseded?.entry.supersededCount, reply.json.latest.head], later ? [2, k.heads[r]] : [undefined, retimed]);
      assert.equal((await client.post(`${path}/heads`, await k.statement(r + 1, r))).status, 201, "the new key goes on");
    } finally {
      await handle.close();
      cleanup();
    }
  }
});

test("HT3 only the owner's chain from a head held before it replaces the retimed head: other chains, a rotation that is not pre-rotated and a witness that holds no earlier head are refused and nothing is recorded", async () => {
  const h = await buildFormat2Rotation(1_800_000_100_000), plain = await buildFormat2Rotation(1_800_000_200_000, { committed: false }), { r, heads } = h, retimed = retimedOf(h);
  try {
    await withWitness(h, "ht3", async (w) => {
      accepted(await w.head(h.old, retimed, heads[r - 1]), "the retimed head");
      const late = forgedOf(h);
      accepted(await w.head(h.old, late, heads[r]), "the thief's later head");
      for (const [what, chain, code, reason] of [
        ["a chain from no head", await h.sign(h.old, heads[r], null)],
        ["a chain from a head this witness never held", await h.sign(h.old, heads[r], heads[r - 2])],
        ["a chain from another head at that position", await h.sign(h.old, heads[r], { ...heads[r - 1], hash: late.hash })],
        ["a chain from the retimed head itself", await h.sign(h.old, heads[r], retimed)],
        ["not a statement", { statement: {} }],
        ["a chain with the wrong time", await h.sign(h.old, retimed, heads[r - 1]), "INVALID_STATEMENT", /a statement of the rotation's head names canonicalTime/],
        ["a chain by the new key", await h.sign(h.current, heads[r], heads[r - 1]), "SIGNATURE_INVALID", /not in force/],
      ]) await refused(w, () => w.event({ chain }), what, code, reason);
      accepted(await w.event({ chain: await h.sign(h.old, heads[r], heads[r - 1]) }), "the owner's chain");
    });
    await withWitness(h, "ht3-first", async (w) => {
      accepted(await w.head(h.old, retimed, null), "the retimed head is the first head held");
      await refused(w, async () => w.event({ chain: await h.sign(h.old, heads[r], heads[r - 1]) }), "no earlier head");
    }, { last: null });
    await withWitness(plain, "ht3-plain", async (w) => {
      accepted(await w.head(plain.old, retimedOf(plain), plain.heads[plain.r - 1]), "the retimed head");
      await refused(w, async () => w.event({ chain: await plain.sign(plain.old, plain.heads[plain.r], plain.heads[plain.r - 1]) }), "the rotation is not pre-rotated");
    });
    // The right time: nothing is replaced when the rotation's own head is the latest.
    await withWitness(h, "ht3-right", async (w) => {
      const chain = await h.sign(h.old, heads[r], heads[r - 1]);
      accepted(await w.head(h.old, heads[r], heads[r - 1]), "the rotation's genuine head");
      assert.equal(accepted(await w.event({ chain }), "the rotation with a chain").json.superseded, undefined);
      assert.deepEqual(entriesOf(w.dir).map((entry) => entry.kind), ["REGISTERED", "HEAD", "HEAD", "ROTATED"]);
    });
  } finally { h.cleanup(); plain.cleanup(); }
});

test("HT4 two witnesses at different heads, each with a retimed head: each takes the chain from the head it held and refuses the other's; one stops after its first new line, restarts, and the owner's next delivery completes it", async () => {
  const h = await buildFormat2Rotation(1_800_000_300_000), { r, heads } = h;
  try {
    const chains = new Map();
    for (const last of [r - 1, r - 2]) chains.set(last, await h.sign(h.old, heads[r], heads[last]));
    for (const last of chains.keys()) await withWitness(h, `ht4-${last}`, async (w) => {
      accepted(await w.head(h.old, retimedOf(h), heads[last]), "the retimed head");
      const chain = chains.get(last), other = chains.get(last === r - 1 ? r - 2 : r - 1), size = w.handle.witness.size;
      await refused(w, () => w.event({ chain: other }), "the chain for the other witness");
      const checkpoints = readFileSync(join(w.dir, "checkpoints.jsonl"), "utf8");
      accepted(await w.event({ chain }), "its own chain");
      if (last === r - 2) {
        await w.restart(() => {
          writeFileSync(join(w.dir, "log.jsonl"), `${logLines(w.dir).slice(0, size + 1).join("\n")}\n`);
          writeFileSync(join(w.dir, "checkpoints.jsonl"), checkpoints);
        });
        assert.equal(w.handle.witness.size, size + 1, "only SUPERSEDED is left");
        accepted(await w.event({ chain }), "the owner's next delivery");
      }
      assert.deepEqual(entriesOf(w.dir).slice(size).map((entry) => entry.kind), ["SUPERSEDED", "HEAD", "ROTATED"]);
      assert.deepEqual([(await w.event({ chain })).status, await w.latest()], [200, heads[r]]);
      accepted(await w.head(h.current, heads[r + 1], heads[r]), "the new key goes on");
      await w.valid();
    }, { last });
  } finally { h.cleanup(); }
});

test("fixture: the frozen witness is the build of 1.0.0-rc.4's source, byte for byte, as its manifest lists", () => {
  const manifest = JSON.parse(readFileSync(new URL("manifest.json", RC4), "utf8"));
  assert.equal(manifest.sourceCommit, "5be14adaf4e7575a6b2ede09ff9e2281f9f9c6be");
  assert.deepEqual(Object.keys(manifest.files), readdirSync(new URL("built/", RC4)).sort());
  for (const [name, sha] of Object.entries(manifest.files)) assert.equal(createHash("sha256").update(readFileSync(new URL(`built/${name}`, RC4))).digest("hex"), sha, name);
  assert.equal(rc4.VERSION, "1.0.0-rc.4");
});

test("HT5 1.0.0-rc.4's witness on a log that used the repair: serve does not start and check-log is INVALID, both name the line and the reason, and the log and its checkpoints stay as they were; this witness then opens the same log", async () => {
  const h = await buildFormat2Rotation(1_800_000_400_000), { r, heads } = h;
  try {
    await withWitness(h, "ht5", async (w) => {
      accepted(await w.head(h.old, retimedOf(h), heads[r - 1]), "the retimed head");
      const line = w.handle.witness.size + 1;
      accepted(await w.event({ chain: await h.sign(h.old, heads[r], heads[r - 1]) }), "the rotation with its chain");
      await w.restart(() => {
        const files = () => ["log.jsonl", "checkpoints.jsonl", "config.json", "witness-key.json"].map((name) => readFileSync(join(w.dir, name), "utf8")), before = files();
        const older = (...args) => spawnSync(process.execPath, ["--input-type=module", "-e", `import { main } from ${JSON.stringify(new URL("built/cli.js", RC4).href)}; process.exitCode = await main(process.argv.slice(1));`, "--", ...args], { encoding: "utf8", timeout: 60_000 });
        const reason = new RegExp(`supersede: the head held at ${r} names canonicalTime ${heads[r].canonicalTime + 1000}, not the rotation's timestamp ${heads[r].canonicalTime}`);
        const serve = older("serve", "--data", w.dir, "--listen", "127.0.0.1:0"), check = older("check-log", "--data", w.dir, "--json");
        assert.equal(serve.status, 1, serve.stderr);
        assert.match(serve.stderr, reason);
        assert.match(serve.stderr, new RegExp(`log\\.jsonl line ${line}\\b`));
        assert.doesNotMatch(serve.stderr, /"listening"/);
        assert.equal(check.status, 1, check.stdout + check.stderr);
        const problem = JSON.parse(check.stdout).problems.find((one) => one.file === "log.jsonl");
        assert.deepEqual([problem.line, reason.test(problem.message)], [line, true], check.stdout);
        assert.deepEqual(files(), before, "nothing was changed");
      });
      assert.deepEqual(await w.latest(), heads[r]);
    });
  } finally { h.cleanup(); }
});

test("HT6 every other log gives the same state in both: written by 1.0.0-rc.4 or by this witness, honest, blocked by a retimed head, superseded, or left with the retired key's head as the latest", async () => {
  const h = await buildFormat2Rotation(1_800_000_500_000), { r, heads } = h;
  const chain = await h.sign(h.old, heads[r], heads[r - 1]);
  const steps = {
    honest: async (w) => { accepted(await w.event({ statement: chain }), "the rotation"); accepted(await w.head(h.current, heads[r + 1], heads[r]), "the next head"); },
    blocked: async (w) => {
      accepted(await w.head(h.old, retimedOf(h), heads[r - 1]), "the retimed head");
      await w.event({ statement: chain });
      await w.client.post(`/v1/histories/${h.id}/heads`, chain); // evidence
      accepted(await w.head(h.old, forgedOf(h), heads[r]), "the old key goes on");
    },
    superseded: async (w) => {
      accepted(await w.head(h.old, forgedOf(h, r), heads[r - 1]), "another head at the rotation's position");
      accepted(await w.event({ chain }), "the rotation with its chain");
      accepted(await w.head(h.current, heads[r + 1], heads[r]), "the next head");
    },
    left: async (w) => {
      accepted(await w.head(h.old, heads[r], heads[r - 1]), "the genuine head");
      accepted(await w.head(h.old, forgedOf(h), heads[r]), "the thief's head");
      await w.event(); // 1.0.0-rc.4 records it here, this witness asks for the chain
    },
  };
  try {
    for (const [writer, lib] of [["rc4", rc4], ["this", witnessLib]]) for (const [name, step] of Object.entries(steps)) await withWitness(h, `ht6-${writer}-${name}`, async (w) => {
      await step(w);
      const entries = entriesOf(w.dir), lookup = (index) => entries[index];
      if (name === "left") assert.equal(entries.at(-1).kind, writer === "rc4" ? "ROTATED" : "HEAD");
      for (const verify of [true, false]) {
        const [older, newer] = [rc4, witnessLib].map((one) => {
          const state = one.emptyState();
          entries.forEach((entry, index) => assert.equal(one.applyEntry(state, entry, index, { verify, lookup }), null, `${writer} ${name} line ${index + 1}`));
          return state;
        });
        assert.equal(newer.histories.get(h.id).heads.size > 1, true, "guard: there is a state to compare");
        assert.deepEqual(newer, older, `${writer} ${name}`);
      }
      await w.valid();
    }, { lib });
  } finally { h.cleanup(); }
});
