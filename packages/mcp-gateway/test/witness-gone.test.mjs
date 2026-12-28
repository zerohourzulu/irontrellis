import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { createGateway } from "../dist/gateway.js";
import { setup } from "./fixtures.mjs";
import { tracked } from "./support/tmp.mjs";

/**
 * The witness dies while a gateway is open. The gateway asks again once its own last answer is older than cacheMs, so it
 * stops by itself; but that answer is the gateway's, not one sealed by the owner, so until then it goes on dispatching
 * while the owner's own commands are already refused. These rows write down today's answers.
 */
const CLI = fileURLToPath(new URL("../../cli/bin/irontrellis.mjs", import.meta.url)), WINDOW = 15_000;
/** Longer than opening a gateway or one call takes, so the answer it asked for still counts at the end; the wait before it is longer. */
const SHORT = 8_000;
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const revoke = (history) => new Promise((done, fail) => {
  const child = spawn(process.execPath, [CLI, "revoke", "write", "--json"], { env: { ...process.env, IRONTRELLIS_HISTORY: history }, stdio: ["ignore", "pipe", "ignore"] });
  let out = "";
  child.stdout.on("data", (chunk) => { out += chunk; });
  child.on("error", fail);
  child.on("close", (exit) => { const { error } = JSON.parse(out); done(exit === 0 ? [exit] : [exit, error?.code, error?.context?.reason]); });
});
const REFUSED = [1, "WITNESS_UNAVAILABLE", "UNREACHABLE"];

for (const mode of ["per-call", "exactly-once"]) test(`witness gone, ${mode} gateway open: it dispatches until its own last answer is cacheMs old, while the owner cannot revoke`, { timeout: 120_000 }, async (t) => {
  const witness = await startFakeWitness({ name: `gone-${mode}` }), root = tracked(mkdtempSync(join(tmpdir(), "it-gateway-gone-")));
  const gateways = [];
  t.after(async () => { for (const gateway of gateways) await gateway.close(); await witness.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const cases = [];
  // An exactly-once job runs once, so each of the two moments has a case of its own.
  for (const moment of ["inside", "after"]) {
    const f = await setup(join(root, moment), { mode });
    await f.owner.addWitness({ url: witness.url, verifierKey: witness.verifierKey }, { mode: "sync", requireOnOpen: true, cacheMs: WINDOW });
    cases.push({ f, history: f.local.historyFile, tickets: () => readdirSync(f.directory).filter((name) => /^ticket-\d+\.json$/.test(name)).length });
  }
  await sleep(WINDOW + 500);
  for (const c of cases) gateways.push(c.gateway = await createGateway({ ...c.f.config, local: c.f.local }));
  const opened = Date.now(), [inside, after] = cases;
  witness.down = true;
  assert.deepEqual(await revoke(inside.history), REFUSED, "the owner's last sealed answer is too old");
  assert.equal((await inside.gateway.run("create_incident_ticket", { title: "inside" })).status, mode === "per-call" ? "FORWARDED" : "RESPONSE_RETAINED");
  assert.ok(Date.now() - opened < WINDOW, "the call above ran inside the gateway's window");
  assert.equal(inside.tickets(), 1, "the tool ran although the owner could no longer stop it");
  await sleep(opened + WINDOW + 2_000 - Date.now());
  assert.deepEqual(await revoke(after.history), REFUSED);
  const late = await after.gateway.run("create_incident_ticket", { title: "after" });
  assert.deepEqual([late.status, late.reason], ["REFUSED", "WITNESS_UNAVAILABLE"]);
  assert.equal(after.tickets(), 0);
});

for (const mode of ["per-call", "exactly-once"]) test(`${mode} gateway: its checks replace the owner's sealed answer, so raising cacheMs opens nothing; a copy kept before them does`, { timeout: 120_000 }, async (t) => {
  const witness = await startFakeWitness({ name: `seal-${mode}` }), root = tracked(mkdtempSync(join(tmpdir(), "it-gateway-seal-")));
  let gateway;
  t.after(async () => { await gateway?.close(); await witness.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const f = await setup(join(root, "case"), { mode }), history = f.local.historyFile, side = `${history}.witness.json`;
  await f.owner.addWitness({ url: witness.url, verifierKey: witness.verifierKey }, { mode: "sync", requireOnOpen: true, cacheMs: SHORT });
  const sealed = () => Object.values(JSON.parse(readFileSync(side, "utf8")).witnesses)[0].latest.seal !== undefined;
  const raise = () => { const saved = JSON.parse(readFileSync(side, "utf8")); writeFileSync(side, JSON.stringify({ ...saved, policy: { ...saved.policy, cacheMs: 86_400_000 } }), { mode: 0o600 }); };
  assert.equal(sealed(), true);
  const kept = readFileSync(side);
  await sleep(SHORT + 500);
  gateway = await createGateway({ ...f.config, local: f.local });
  assert.equal(sealed(), false, "opening the gateway is enough");
  assert.notEqual((await gateway.run("create_incident_ticket", { title: "asked" })).status, "REFUSED");
  await gateway.close();
  gateway = undefined;
  witness.down = true;
  raise();
  assert.deepEqual(await revoke(history), REFUSED);
  writeFileSync(side, kept, { mode: 0o600 });
  raise();
  assert.deepEqual(await revoke(history), [0]);
});
