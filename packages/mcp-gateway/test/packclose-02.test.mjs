// B3-S1-PACKCLOSE-01 correction (88e2964 AMEND: Astra-Review 220609Z, Astra-Sec 215901Z; PCQ-88E-04 Astra-Review 222050Z,
// Astra-Sec 221826Z). PCQ-88E-04 rows: the pack the gateway's close runs on its OWN open store's state must refuse when the
// freshly read gateway.json names another history (a byte clone with the same history id, domain, storage and binding), and
// must still accept another spelling of the same history. The clone row is Astra's native control (221552Z,
// CONTROL-01.test.mjs, sha256 a21e3f5a…) with its strict oracle kept and the evidence-file writes left out.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { setup } from "./fixtures.mjs";
import { createGateway } from "../dist/gateway.js";
import { readGatewayConfig, loadGatewayConfig } from "../dist/config.js";
import { acquireHostLease, packAtCloseWithLease } from "../dist/operations.js";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { tracked } from "./support/tmp.mjs";
const WIN_SKIP_SYMLINK = process.platform === "win32" && "creates a symbolic link; on Windows that needs administrator rights or developer mode";

const sha = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");
function head(path) {
  const s = openHistoryStore(path, { inspect: true, validateLikeWriter: true, witness: false, trust: "FULL_REPLAY" });
  try { const x = s.state(); return { historyId: x.eventHistoryHashes[0], position: x.head.position, consumptions: x.intentConsumptions.size }; } finally { s.close(); }
}
const packedNames = (storage) => existsSync(join(storage, "packed")) ? readdirSync(join(storage, "packed")).sort() : [];

/** A fixture whose history A has one recorded call, and a byte clone B of A taken before that call (same id, head, anchor). */
async function cloneCase(t) {
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-packclose-owned-")));
  const fixture = await setup(join(directory, "case"));
  t.after(async () => { await fixture.owner?.close?.(); });
  const cfg = readGatewayConfig(fixture.configFile), a = cfg.historyFile, b = join(fixture.directory, "history-clone.jsonl");
  const anchors = readdirSync(fixture.directory).filter((n) => n.startsWith(basename(a) + ".attempt-storage-") && n.endsWith(".json"));
  assert.equal(anchors.length, 1);
  for (const [from, to] of [[a, b], [a + ".head", b + ".head"], [join(fixture.directory, anchors[0]), b + anchors[0].slice(basename(a).length)]]) { copyFileSync(from, to); chmodSync(to, 0o600); }
  return { fixture, cfg, a, b };
}
/** Open the gateway on A, make one recorded call through it, then close it with the pack hook reading `configHistory`. */
async function closeAfterRetarget({ fixture, cfg, a }, configHistory) {
  const lease = acquireHostLease(cfg.storage);
  const gateway = await createGateway(loadGatewayConfig(fixture.configFile).options);
  const result = await gateway.run("create_incident_ticket", { title: "PCQ-88E-04 owned history" });
  assert.equal(result.status, "RESPONSE_RETAINED", JSON.stringify(result));
  const raw = JSON.parse(readFileSync(fixture.configFile, "utf8"));
  writeFileSync(fixture.configFile, JSON.stringify({ ...raw, historyFile: configHistory }, null, 2) + "\n", { mode: 0o600 });
  assert.deepEqual({ ...readGatewayConfig(fixture.configFile), historyFile: a }, cfg, "only historyFile changed");
  let report, refusal, hookCalls = 0;
  try {
    await gateway.close({ packAtClose: async (withPackState) => {
      hookCalls += 1;
      try { report = await packAtCloseWithLease(fixture.configFile, lease, withPackState); } catch (error) { refusal = error; }
    } });
  } finally { lease.release(); }
  return { report, refusal, hookCalls, lease };
}

test("PCQ-88E-04: close refuses PROFILE_MISMATCH when gateway.json now names a byte clone of the open history; nothing packed, the clone untouched, the lease released once", { timeout: 30_000 }, async (t) => {
  const c = await cloneCase(t);
  const bBefore = sha(c.b);
  const { report, refusal, hookCalls, lease } = await closeAfterRetarget(c, c.b);
  assert.equal(hookCalls, 1);
  assert.equal(report, undefined, "no pack report");
  assert.equal(refusal?.code, "PROFILE_MISMATCH", String(refusal?.code ?? refusal));
  assert.doesNotMatch(String(refusal?.message), /\//, "the refusal names no path");
  assert.deepEqual(packedNames(c.cfg.storage), [], "no final, pending or temporary packed name");
  assert.equal(sha(c.b), bBefore, "clone B is byte-identical");
  const ha = head(c.a), hb = head(c.b);
  assert.equal(ha.historyId, hb.historyId);
  assert.ok(ha.position > hb.position && ha.consumptions > hb.consumptions, "A advanced through the gateway, B did not");
  assert.throws(() => lease.assertOwned(), (e) => e?.code === "HOST_NOT_OWNED", "the lease is released");
});

test("PCQ-88E-04: another spelling of the same open history (a symlink alias) is the same history; close packs", { skip: WIN_SKIP_SYMLINK, timeout: 30_000 }, async (t) => {
  const c = await cloneCase(t);
  const alias = join(c.fixture.directory, "history-alias.jsonl");
  symlinkSync(c.a, alias);
  const { report, refusal, hookCalls } = await closeAfterRetarget(c, alias);
  assert.equal(hookCalls, 1);
  assert.equal(refusal, undefined, String(refusal?.code ?? refusal));
  assert.equal(report?.committed.length, 1, JSON.stringify(report));
  assert.deepEqual(packedNames(c.cfg.storage), ["seg-00000001.index.json", "seg-00000001.jsonl"]);
});

test("PCQ-88E-02: committed pairs are joined in linear time: each final index meets its segment, a missing segment is undefined, and 100,000 pairs in reversed order join well within a second", async () => {
  const { committedPairs } = await import("../dist/pack.js");
  const small = committedPairs([{ kind: "segment", seq: 2 }, { kind: "index", seq: 1 }, { kind: "pending", seq: 3 }, { kind: "index", seq: 2 }]);
  assert.deepEqual(small.pairs.map((p) => [p.index.seq, p.segment?.seq]), [[1, undefined], [2, 2]]);
  assert.deepEqual([...small.finalSeqs].sort(), [1, 2]);
  const n = 100_000, entries = [];
  for (let seq = n; seq >= 1; seq -= 1) entries.push({ kind: "index", seq });
  for (let seq = 1; seq <= n; seq += 1) entries.push({ kind: "segment", seq });
  const started = performance.now(), joined = committedPairs(entries), ms = performance.now() - started;
  assert.equal(joined.pairs.length, n);
  assert.ok(joined.pairs.every((p) => p.segment?.seq === p.index.seq));
  assert.equal(joined.finalSeqs.size, n);
  assert.ok(ms < 1000, `100,000 pairs joined in ${Math.round(ms)} ms (a search per index takes minutes)`);
});
