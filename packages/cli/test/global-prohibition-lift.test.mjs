// irontrellis revoke lifts a global prohibition; a second revoke and an unknown name name their cause as for a grant. While the
// witness is away beyond the limit, or the last event is dated later than the clock, lifting it gets the answer a grant gets.
// Build first (pnpm build).
import test from "node:test";
import assert from "node:assert/strict";
import { runBounded } from "./support/bounded-child.mjs";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const setup = async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-lift-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  mkdirSync(join(dir, "own"), { mode: 0o700 });
  const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", IRONTRELLIS_HISTORY: join(dir, "own", "h.jsonl") };
  const run = (...args) => runBounded(process.execPath, [BIN, ...args], { env });
  const ok = async (...args) => { const r = await run(...args); assert.equal(r.code, 0, `${args.join(" ")}\n${r.stdout}\n${r.stderr}`); return r; };
  await ok("init", "--owner", "ops");
  await ok("agent", "create", "bea");
  await ok("grant", "docs", "--to", "bea", "--actions", "read", "--resources", "r:1", "--expires", "+1d");
  await ok("prohibit", "stop", "--global", "--actions", "read", "--resources", "r:1");
  return { run, ok, decision: async () => JSON.parse((await run("authorize", "--actor", "bea", "--action", "read", "--resource", "r:1", "--json")).stdout).decision,
    refusal: async (...args) => JSON.parse((await run(...args, "--json")).stdout).error };
};

test("revoke lifts a global prohibition: DENY before, ALLOW after; a second revoke is ALREADY_WITHDRAWN and an unknown name PERMISSION_UNKNOWN", async (t) => {
  const c = await setup(t);
  assert.equal(await c.decision(), "DENY");
  const lifted = await c.ok("revoke", "stop");
  assert.match(lifted.stdout, /^RECORDED {2}revocation of stop$/m);
  assert.equal(lifted.stderr, "NOTICE: stop is a prohibition. Lifting this prohibition can restore authority. This needs 1 owner signature.\n");
  assert.equal(await c.decision(), "ALLOW");
  assert.equal((await c.refusal("revoke", "stop")).context.reason, "ALREADY_WITHDRAWN");
  assert.equal((await c.refusal("revoke", "spot")).context.reason, "PERMISSION_UNKNOWN");
  assert.equal((await c.ok("revoke", "docs")).stderr, "", "a permission: no such notice");
  await c.ok("grant", "lead", "--to", "bea", "--actions", "read", "--resources", "r:1", "--expires", "+1d", "--delegable", "1");
  await c.ok("prohibit", "below", "--root", "lead", "--anchor", "lead", "--from", "bea", "--actions", "read", "--resources", "r:1", "--expires", "+1h");
  assert.equal((await c.ok("revoke", "lead")).stderr, "NOTICE: lead is a permission that a prohibition is delegated under. Revoking this permission also ends that prohibition and can restore authority. This needs 1 owner signature.\n");
  await c.ok("verify");
});

test("with the witness away beyond the limit lifting a prohibition gets a grant's answer, with the way out; withdrawing a permission is recorded; after witness sync the prohibition is lifted", async (t) => {
  const w = await startFakeWitness({ name: "cli-lift", seed: 7630 });
  t.after(() => w.close());
  const c = await setup(t);
  await c.ok("witness", "add", w.url, "--verifier-key", w.verifierKey, "--max-unwitnessed", "1");
  w.down = true;
  await c.ok("agent", "create", "late");
  const asGrant = await c.refusal("grant", "more", "--to", "bea", "--actions", "read", "--resources", "r:2", "--expires", "+1d");
  assert.deepEqual([asGrant.code, asGrant.context.reason], ["WITNESS_UNAVAILABLE", "MAX_UNWITNESSED"]);
  assert.match(asGrant.message, /irontrellis witness sync/);
  assert.deepEqual(await c.refusal("revoke", "stop"), asGrant);
  await c.ok("revoke", "docs");
  w.down = false;
  await c.ok("witness", "sync");
  await c.ok("revoke", "stop");
});

test("a last event dated 30 days ahead: a plain permission is withdrawn; lifting a prohibition, or withdrawing a permission that one is delegated under, gets a grant's CLOCK_INVALID", async (t) => {
  const { createLocalDomain, createLocalOwner } = await import("@ramex-labs/irontrellis");
  const DAY = 86_400_000, at = Date.now() + 30 * DAY, limits = { actions: ["read"], resources: ["r:1"], expiresAt: at + 90 * DAY };
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-lift-"))), history = join(dir, "h.jsonl");
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  let now = Date.now() - 60_000;
  const owner = await createLocalOwner({ historyFile: history, domain: createLocalDomain(), owner: "ops", controller: "operator", now: () => now, witness: false });
  for (const id of ["bea", "eve"]) await owner.createAgent({ id });
  await owner.grant({ id: "plain", to: "bea", ...limits });
  await owner.grant({ id: "bounded", to: "eve", delegable: 1, ...limits });
  await owner.prohibit({ id: "stop-root", root: "bounded", anchor: "bounded", from: "eve", ...limits });
  await owner.prohibit({ id: "stop-global", actions: ["read"], resources: ["r:1"], global: true });
  now = at;
  await owner.createAgent({ id: "cal" });
  await owner.flush();
  owner.close();
  const run = (...args) => runBounded(process.execPath, [BIN, "--history", history, ...args], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" } });
  // The refusal without the time of the call itself.
  const refusal = async (...args) => {
    const r = await run(...args, "--json");
    assert.notEqual(r.code, 0, r.stdout);
    const { error } = JSON.parse(r.stdout), called = error.context?.now;
    return JSON.stringify(error, (key, value) => key === "now" ? undefined : typeof value === "string" && called !== undefined ? value.replaceAll(new Date(called).toISOString(), "NOW") : value);
  };
  const before = readFileSync(history, "utf8"), asGrant = await refusal("grant", "more", "--to", "bea", "--actions", "read", "--resources", "r:2", "--expires", "+60d");
  assert.equal(JSON.parse(asGrant).code, "CLOCK_INVALID");
  for (const id of ["stop-global", "stop-root", "bounded"]) assert.equal(await refusal("revoke", id), asGrant, id);
  assert.equal(readFileSync(history, "utf8"), before, "nothing was written");
  const plain = await run("revoke", "plain");
  assert.equal(plain.code, 0, plain.stderr);
});
