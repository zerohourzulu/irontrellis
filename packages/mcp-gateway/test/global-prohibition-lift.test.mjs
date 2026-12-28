// irontrellis-mcp-ops revoke lifts a global prohibition, and a gateway that was open sees it on its next call. Lifting it gives
// power back: with the witness away beyond the limit it waits like a grant, and withdrawing a permission does not. Build first.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setup } from "./fixtures.mjs";
import { createGateway } from "../dist/gateway.js";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const OPS = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url));
// Asynchronous child: the fake witness in this process must be able to answer it.
const revoke = (history, authority) => new Promise((done) => {
  const child = spawn(process.execPath, [OPS, "revoke", "--history", history, "--authority", authority]);
  let stdout = "", stderr = "";
  child.stdout.on("data", (chunk) => { stdout += chunk; });
  child.stderr.on("data", (chunk) => { stderr += chunk; });
  child.on("close", (status) => done({ status, stdout, stderr }));
});
const STOP = { id: "stop", actions: ["create-ticket"], resources: ["queue:incident"], global: true };
const TICKET = ["create_incident_ticket", { title: "Synthetic lift test" }];

test("irontrellis-mcp-ops revoke lifts a global prohibition; the open gateway refuses before it and runs the call after it; a second revoke says ALREADY_REVOKED", { timeout: 120_000 }, async (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-ops-lift-"))));
  const f = await setup(join(root, "case")), gateway = await createGateway({ ...f.config, local: f.local });
  t.after(async () => { await gateway.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.prohibit(STOP);
  assert.equal((await gateway.run(...TICKET)).status, "DENIED");
  const lifted = await revoke(f.local.historyFile, "stop");
  assert.equal(lifted.status, 0, lifted.stderr);
  assert.equal(JSON.parse(lifted.stdout).status, "AUTHORITY_REVOKED");
  assert.equal((await gateway.run(...TICKET)).status, "RESPONSE_RETAINED");
  assert.equal(JSON.parse((await revoke(f.local.historyFile, "stop")).stdout).status, "ALREADY_REVOKED");
  assert.notEqual((await revoke(f.local.historyFile, "nothing")).status, 0);
});

test("irontrellis-mcp-ops revoke with the witness away beyond the limit: a permission is withdrawn, a prohibition is not lifted until the witness is back", { timeout: 120_000 }, async (t) => {
  const w = await startFakeWitness({ name: "ops-lift", seed: 7620 });
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-ops-lift-"))));
  t.after(async () => { await w.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const f = await setup(join(root, "case")), history = f.local.historyFile;
  await f.owner.prohibit(STOP);
  await f.owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "async", maxUnwitnessedEvents: 1 });
  await f.owner.flush();
  w.down = true;
  await f.owner.createAgent({ id: "late" });
  f.owner.close?.();
  const before = readFileSync(history, "utf8"), refused = await revoke(history, "stop");
  assert.notEqual(refused.status, 0, refused.stdout);
  assert.match(refused.stdout + refused.stderr, /WITNESS_UNAVAILABLE/);
  assert.match(refused.stdout + refused.stderr, /irontrellis witness sync/);
  assert.equal(readFileSync(history, "utf8"), before, "nothing was written");
  assert.equal(JSON.parse((await revoke(history, "read")).stdout).status, "AUTHORITY_REVOKED");
  w.down = false;
  assert.equal(JSON.parse((await revoke(history, "stop")).stdout).status, "AUTHORITY_REVOKED");
});
