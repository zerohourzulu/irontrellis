// RECOVER-STORAGE-ORDER and RSO-1 (the Coordinator's rulings 20261125T165728Z and 20261125T170033Z): recover-storage decides
// the version-set refusal before the lease and the whole-history open, from the genesis line and a bounded scan. The refusal is
// today's (code, reason, message, exit); the store's open counters prove no whole-history open was spent on it. The scan falls
// back to today's order whenever the bytes may hold an upgrade. And the required proof: every encoding the writer produces for
// HISTORY_VERSION_UPGRADED carries the literal token.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { canonicalEncode } from "@ramex-labs/irontrellis";
import { setup } from "./fixtures.mjs";
import { recoverAttemptStorage } from "../dist/operations.js";
import { refuseVersionSetEarly, STORAGE_REMEDIES } from "../dist/storage-generation.js";
import { readGatewayConfig } from "../dist/config.js";
import { tracked } from "./support/tmp.mjs";

const { storeCounters, resetStoreCountersForTests } = await import(pathToFileURL(fileURLToPath(new URL("../../core/test/support/seams-live.mjs", import.meta.url))).href);
const OPS = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url));
const CLI = fileURLToPath(new URL("../../cli/bin/irontrellis.mjs", import.meta.url));
/** The two bytes of a JSON unicode escape: a backslash and "u". */
const ESCAPE = String.fromCharCode(92) + "u";
const sha = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
const opens = () => storeCounters.fullReplays + storeCounters.resumes;
const refusal = (e) => e?.code === "FORMAT_READ_ONLY" && e?.reason === "STORAGE_GENERATION_REQUIRED" && e?.detail === STORAGE_REMEDIES.STORAGE_GENERATION_REQUIRED;
async function caseAt(t, versionSet, before) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "rso-1-")))), f = await setup(join(root, "case"), { versionSet });
  t.after(async () => { try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  if (before !== undefined) await before(f);
  await f.owner.close();
  return { ...f, root, config: readGatewayConfig(f.configFile) };
}

test("RSO-1: on a 2.3 history recover-storage refuses as today, with no whole-history open, no lease and gateway.json unchanged", async (t) => {
  const f = await caseAt(t, "2.3");
  const lock = join(f.config.storage, "gateway-host.lock.json"), config = sha(f.configFile), history = sha(f.config.historyFile);
  resetStoreCountersForTests();
  await assert.rejects(recoverAttemptStorage(f.configFile), (e) => refusal(e));
  assert.equal(opens(), 0, "no whole-history open was spent on the refusal");
  assert.equal(existsSync(lock), false, "no lease was taken");
  assert.deepEqual([sha(f.configFile), sha(f.config.historyFile)], [config, history]);
  const child = spawnSync(process.execPath, [OPS, "recover-storage", "--config", f.configFile], { encoding: "utf8" });
  assert.equal(child.status, 2, child.stderr);
  const printed = JSON.parse(child.stderr.trim().split("\n").at(-1));
  // MR-173 (f22 step 3, §3), narrowed by MR-183 (f22, the Coordinator's ruling 2026-11-29T16:35:36Z): the same refusal, with
  // recover-storage's "none" sentence: this code is proven pre-write (the no-write test below).
  assert.deepEqual([printed.status, printed.reason, printed.detail], ["REFUSED", "FORMAT_READ_ONLY",
    STORAGE_REMEDIES.STORAGE_GENERATION_REQUIRED + ". Nothing was changed."], "the same refusal on the command line");
});

test("RSO-1: whenever the bytes may hold an upgrade (the token anywhere, or any unicode escape), today's order decides after the open", async (t) => {
  const f = await caseAt(t, "2.3", (c) => c.owner.createAgent({ id: "agent-named-HISTORY_VERSION_UPGRADED" }));
  resetStoreCountersForTests();
  await assert.rejects(recoverAttemptStorage(f.configFile), (e) => refusal(e));
  assert.ok(opens() > 0, "the token in an agent's name sends it the old way: the open decides, with the same refusal");
  // The scan on files built from the 2.3 genesis line: no needle refuses early; the token or an escape returns; both are found
  // across the 1 MiB chunk boundary.
  const genesis = readFileSync(f.config.historyFile, "utf8").split("\n")[0];
  const file = (name, text) => { const p = join(f.root, name); writeFileSync(p, text); return p; };
  assert.throws(() => refuseVersionSetEarly(file("plain.jsonl", genesis + "\n" + "{\"x\":1}\n")), (e) => refusal(e));
  for (const [name, needle] of [["token", "HISTORY_VERSION_UPGRADED"], ["escape", ESCAPE + "0048ISTORY_VERSION_UPGRADED"]]) {
    assert.doesNotThrow(() => refuseVersionSetEarly(file(name + ".jsonl", genesis + "\n{\"t\":\"" + needle + "\"}\n")), name);
    const pad = (1 << 20) - Buffer.byteLength(genesis + "\n") - 10;
    assert.doesNotThrow(() => refuseVersionSetEarly(file(name + "-straddle.jsonl", genesis + "\n" + "x".repeat(pad) + needle + "\n")), name + " across the chunk boundary");
  }
  const at24 = await caseAt(t, "2.4");
  assert.doesNotThrow(() => refuseVersionSetEarly(at24.config.historyFile), "a 2.4 genesis never refuses early");
});

test("RSO-1 proof: every encoding the writer produces for HISTORY_VERSION_UPGRADED carries the literal token, never an escaped form", async (t) => {
  for (const text of [canonicalEncode({ type: "HISTORY_VERSION_UPGRADED" }), JSON.stringify({ type: "HISTORY_VERSION_UPGRADED" })]) {
    const s = typeof text === "string" ? text : (text.canonicalText ?? new TextDecoder().decode(text));
    assert.ok(s.includes("\"HISTORY_VERSION_UPGRADED\""), s);
    assert.ok(!s.includes(ESCAPE), s);
  }
  const f = await caseAt(t, "2.3");
  const before = readFileSync(f.config.historyFile, "utf8").split("\n").filter(Boolean).length;
  const up = spawnSync(process.execPath, [CLI, "upgrade", "--to", "2.4", "--yes", "--history", f.config.historyFile, "--json"], { encoding: "utf8", env: { ...process.env, IRONTRELLIS_HOOK_CONFIG: "" } });
  assert.equal(up.status, 0, up.stdout + up.stderr);
  const added = readFileSync(f.config.historyFile, "utf8").split("\n").filter(Boolean).slice(before);
  const line = added.find((l) => l.includes("HISTORY_VERSION_UPGRADED"));
  assert.ok(line !== undefined && line.includes("\"type\":\"HISTORY_VERSION_UPGRADED\""), "the written upgrade line holds the literal type: " + added.join(" | ").slice(0, 400));
  assert.ok(!line.includes(ESCAPE));
  assert.doesNotThrow(() => refuseVersionSetEarly(f.config.historyFile), "after the upgrade the pre-check lets the open decide");
  resetStoreCountersForTests();
  await recoverAttemptStorage(f.configFile).then(() => {}, (e) => assert.ok(!refusal(e), "an upgraded history is not refused for its version set: " + e?.code));
  assert.ok(opens() > 0);
});

/** Every name under a directory with its kind, size, inode and modification time (MR-183's no-write evidence). */
function treeState(dir) {
  const out = [];
  const walk = (d, rel) => {
    for (const name of readdirSync(d).sort()) {
      const p = join(d, name), st = lstatSync(p, { bigint: true });
      out.push([rel + name, st.isDirectory() ? "d" : st.isSymbolicLink() ? "l" : "f", String(st.size), String(st.ino), String(st.mtimeNs)]);
      if (st.isDirectory()) walk(p, rel + name + "/");
    }
  };
  walk(dir, "");
  return out;
}

test("MR-183 no-write: recover-storage's FORMAT_READ_ONLY {STORAGE_GENERATION_REQUIRED} leaves the case tree as it was, so its refusal says nothing was changed", async (t) => {
  const f = await caseAt(t, "2.3");
  const before = treeState(f.root);
  const child = spawnSync(process.execPath, [OPS, "recover-storage", "--config", f.configFile], { encoding: "utf8" });
  assert.equal(child.status, 2, child.stderr);
  const printed = JSON.parse(child.stderr.trim().split("\n").at(-1));
  assert.deepEqual([printed.reason, printed.errorReason], ["FORMAT_READ_ONLY", "STORAGE_GENERATION_REQUIRED"]);
  // The proof: every name, kind, size, inode and modification time under the case is unchanged. A write anywhere on this
  // path (a lease, a temporary, gateway.json, the history, the record directory) fails here.
  assert.deepEqual(treeState(f.root), before, "nothing under the case was written, replaced or removed");
  assert.ok(printed.detail.endsWith("Nothing was changed."), printed.detail);
  assert.doesNotMatch(printed.detail, /Some files may have been written/);
});
