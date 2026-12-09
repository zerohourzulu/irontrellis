// CHECKPOINT-READER-PINS through the production CLI (design 01 "public-cli-api"): `checkpoint cosign` signs with the
// history's owner key file a pin of the snapshot base computed from a full replay, writes only <history>.reader-pins
// (never the history or .head), and `checkpoint coverage` reports each owner key's root. `checkpoint create` is unchanged.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createLocalOwner, createLocalDomain, openHistoryStore } from "@ramex-labs/irontrellis";
import { tracked } from "./support/tmp.mjs";
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const run = (args) => spawnSyncBounded(process.execPath, [BIN, ...args], { encoding: "utf8" }, 60_000);

test("checkpoint cosign writes only the reader-pin cache; checkpoint coverage reports the key's root; history and .head unchanged", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-reader-pins-cli-"))); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl");
  const owner = await createLocalOwner({ historyFile: history, domain: createLocalDomain(), owner: "operations", controller: "operator", now: Date.now, witness: false });
  for (let i = 0; i < 3; i += 1) await owner.createAgent({ id: `agent:${i}` });
  await owner.checkpoint(); await owner.flush(); owner.close();
  const resume = openHistoryStore(history, { trust: "CHECKPOINT_RESUME", witness: false }); resume.state(); resume.close(); // writes the snapshot
  const before = readFileSync(history), pin = readFileSync(`${history}.head`);
  const cosign = run(["checkpoint", "cosign", "--history", history, "--json"]);
  assert.equal(cosign.status, 0, cosign.stdout + cosign.stderr);
  const out = JSON.parse(cosign.stdout).cosigned;
  assert.equal(typeof out.keyId, "string"); assert.match(out.stateRoot, /^0x[0-9a-f]{64}$/); assert.equal(out.unchanged, false);
  assert.equal(existsSync(`${history}.reader-pins`), true);
  assert.deepEqual(readFileSync(history), before, "the history is not written");
  assert.deepEqual(readFileSync(`${history}.head`), pin, ".head is not written");
  const again = run(["checkpoint", "cosign", "--history", history, "--json"]);
  assert.equal(again.status, 0, again.stderr); assert.equal(JSON.parse(again.stdout).cosigned.unchanged, true);
  const coverage = run(["checkpoint", "coverage", "--history", history, "--json"]);
  assert.equal(coverage.status, 0, coverage.stdout + coverage.stderr);
  const c = JSON.parse(coverage.stdout).coverage;
  const me = c.readers.find((r) => r.keyId === out.keyId);
  assert.deepEqual([me.result, me.baseUsable, me.presentPositions, me.qualifiedPositions], ["CHECKPOINT_RESUME", true, [out.position], [out.position]]);
  const human = run(["checkpoint", "coverage", "--history", history]);
  assert.equal(human.status, 0, human.stderr); assert.match(human.stdout, /COVERAGE {2}snapshot base/);
  assert.match(human.stdout, new RegExp(`cache: usable ${out.position}`), "the human line says the entry is usable, not merely cached");
});

test("checkpoint cosign refuses a position past the head, and writes nothing", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-reader-pins-cli-"))); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl");
  const owner = await createLocalOwner({ historyFile: history, domain: createLocalDomain(), owner: "operations", controller: "operator", now: Date.now, witness: false });
  await owner.createAgent({ id: "a" }); await owner.flush(); owner.close();
  const r = run(["checkpoint", "cosign", "--history", history, "--position", "999", "--json"]);
  assert.notEqual(r.status, 0);
  assert.match(r.stdout + r.stderr, /READER_PIN_POSITION/);
  assert.equal(existsSync(`${history}.reader-pins`), false);
});

test("checkpoint cosign with the owner key file as a key reference (command custody): the signer process is asked once, for head-attestation, and the pin is published", async (t) => {
  const core = await import("@ramex-labs/irontrellis");
  const { commandSignerScript } = await import("../../core/test/helpers/ssh-agent.mjs");
  const { rmSync: rm, writeFileSync } = await import("node:fs");
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-reader-pins-cli-ref-"))); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl");
  const pair = core.keyPairFromPrivateKey("ed25519", "owner:1", `0x${"5a".repeat(32)}`);
  // The owner key lives only behind a command signer (a custody backend); the history is created with it too.
  const log = join(dir, "purposes.log"); writeFileSync(log, "");
  const script = commandSignerScript(dir, pair.privateKey, "ok", "owner-1.mjs", { logFile: log });
  const reference = core.keyReference({ keyId: "owner:1", publicKey: pair.credential, signer: { kind: "command", argv: [process.execPath, script] } });
  const owner = await createLocalOwner({ historyFile: history, domain: createLocalDomain(), owner: "operations", controller: "operator", now: Date.now, witness: false, signer: core.referenceSigner(reference), nextKey: false });
  for (let i = 0; i < 3; i += 1) await owner.createAgent({ id: `agent:${i}` });
  await owner.checkpoint(); await owner.flush(); owner.close();
  const resume = openHistoryStore(history, { trust: "CHECKPOINT_RESUME", witness: false }); resume.state(); resume.close();
  // The owner key file is the reference (no key material on disk), as `irontrellis signer ref` writes it.
  rm(`${history}.owner-key.json`, { force: true });
  core.writeKeyReferenceFile(`${history}.owner-key.json`, reference);
  writeFileSync(log, "");
  const cosign = run(["checkpoint", "cosign", "--history", history, "--json"]);
  assert.equal(cosign.status, 0, cosign.stdout + cosign.stderr);
  assert.equal(JSON.parse(cosign.stdout).cosigned.keyId, "owner:1");
  assert.deepEqual(readFileSync(log, "utf8").trim().split("\n"), ["head-attestation"], "one signer request, for its stated purpose");
  assert.equal(existsSync(`${history}.reader-pins`), true);
});
