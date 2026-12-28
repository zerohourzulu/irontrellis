import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { openGatewaySharedCore } from "@ramex-labs/irontrellis/adapter";
import { createGateway, publicError } from "../dist/gateway.js";
import { loadGatewayConfig } from "../dist/config.js";
import { createGatewayStorageInspector } from "../dist/shared-snapshot.js";
import { setup, HOUR } from "./fixtures.mjs";
import { tracked } from "./support/tmp.mjs";

test("recorded per-call permission evidence can exceed the inspection limit before the query limit", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "permission-output-")));
  const f = await setup(join(dir, "case"), { mode: "per-call", recordCalls: true });
  t.after(() => f.owner.close());
  const gateway = await createGateway(loadGatewayConfig(f.configFile).options);
  t.after(() => gateway.close());
  const path = join(f.directory, "tickets.calls.jsonl");
  const sent = () => existsSync(path) ? readFileSync(path, "utf8").trim().split("\n").length : 0;
  const call = () => gateway.run("create_incident_ticket", { title: "incident" });
  const oversized = await gateway.run("create_incident_ticket", { title: "x".repeat(131073) });
  assert.deepEqual([oversized.status, oversized.reason, sent()], ["REFUSED", "INVALID_INPUT", 0]);
  assert.equal((await call()).status, "FORWARDED");
  let id = "write";
  const results = [];
  for (let n = 1; n <= 44; n++) {
    await f.owner.revoke(id);
    if ([33, 34, 43, 44].includes(n)) {
      const r = await call();
      const actual = [r.status, r.reason, r.why?.decision, r.why?.code];
      t.diagnostic(JSON.stringify({ revoked: n, result: actual }));
      assert.equal(sent(), 1, "no additional ticket at " + n);
      results.push(actual);
      if (n === 34 || n === 43) {
        if (r.reason === "OUTPUT_LIMIT_EXCEEDED") {
          assert.equal(r.detail, "The evidence for this permission check is too large to return. The call was refused and nothing was sent.");
        }
        assert.equal(r.mayHaveCommitted, false);
        assert.equal(r.operationId, undefined);
      }
    }
    if (n < 44) {
      id = "again-" + n;
      await f.owner.grant({ id, to: "worker", actions: ["create_ticket", "create-ticket"],
        resources: ["queue:incident"], expiresAt: Date.now() + HOUR });
    }
  }
  assert.deepEqual(results, [
    ["DENIED", "CORE_POLICY", "DENY", "REVOKED"],
    ["REFUSED", "OUTPUT_LIMIT_EXCEEDED", undefined, undefined],
    ["REFUSED", "OUTPUT_LIMIT_EXCEEDED", undefined, undefined],
    ["DENIED", "CORE_POLICY", "INDETERMINATE", "OUTPUT_LIMIT_EXCEEDED"],
  ]);
});

for (const revoked of [34, 44]) for (const recordCalls of [true, false]) {
  test("fresh grant after " + revoked + " revokes, recorded=" + recordCalls, async (t) => {
    const dir = tracked(mkdtempSync(join(tmpdir(), "fresh-grant-")));
    const f = await setup(join(dir, "case"), { mode: "per-call", recordCalls });
    t.after(() => f.owner.close());
    let id = "write";
    for (let n = 1; n <= revoked; n++) {
      await f.owner.revoke(id);
      id = "again-" + n;
      await f.owner.grant({ id, to: "worker", actions: ["create_ticket", "create-ticket"],
        resources: ["queue:incident"], expiresAt: Date.now() + HOUR });
    }
    const g = await createGateway(loadGatewayConfig(f.configFile).options);
    t.after(() => g.close());
    const r = await g.run("create_incident_ticket", { title: "incident" });
    const file = join(f.directory, "tickets.calls.jsonl");
    const tickets = existsSync(file) ? readFileSync(file, "utf8").trim().split("\n").length : 0;
    assert.deepEqual([r.status, r.decision, tickets], ["FORWARDED", "ALLOW", 1]);
  });
}

test("an admitted job with an oversized inspection cannot claim that nothing was sent", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "permission-job-")));
  const f = await setup(join(dir, "case"));
  t.after(() => f.owner.close());
  const g = await createGateway(loadGatewayConfig(f.configFile).options);
  t.after(() => g.close());
  const name = "create_incident_ticket", args = { title: "incident" };
  assert.equal((await g.run(name, args)).status, "RESPONSE_RETAINED");
  let id = "inspect";
  for (let i = 0; i < 36; i++) {
    await f.owner.revoke(id);
    if (i === 35) break;
    id = "inspect-" + i;
    await f.owner.grant({ id, to: "worker", actions: ["inspect-operation"],
      resources: ["queue:incident"], expiresAt: Date.now() + HOUR });
  }
  const replies = [await g.run(name, args), g.status(name), g.why(name)];
  const tickets = readFileSync(join(f.directory, "tickets.calls.jsonl"), "utf8").trim().split("\n");
  assert.equal(tickets.length, 1);
  t.diagnostic(JSON.stringify(replies));
  for (const r of replies) {
    assert.equal(r.status, "REFUSED");
    assert.equal(r.reason, "OUTPUT_LIMIT_EXCEEDED");
    assert.doesNotMatch(JSON.stringify(r), /nothing was (sent|dispatched)/i);
    assert.equal(r.mayHaveCommitted, true);
    assert.match(r.nextStep, /^Do not repeat/);
  }
});

test("the shared storage envelope can exceed one MiB even when the permission facts fit", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "permission-envelope-")));
  const f = await setup(join(dir, "case"));
  const inspector = createGatewayStorageInspector({ historyFile: f.local.historyFile });
  const facts = { permissions: [{ decision: "DENY", evidence: Array(255).fill("x".repeat(4096)) }] };
  const shared = await openGatewaySharedCore({ ...f.local, inspectOperation: () => inspector.inspect(facts) });
  try {
    const bytes = () => Buffer.byteLength(JSON.stringify(facts));
    facts.permissions[0].evidence.push("x".repeat(1048576 - bytes() - 3));
    assert.equal(bytes(), 1048576);
    assert.throws(() => inspector.inspect(facts), { code: "OUTPUT_LIMIT_EXCEEDED" });
    const request = { action: "read-document", resource: "document:incident" };
    const inspect = () => shared.inspectOperationStatus("intent:check", [], [request]);
    assert.throws(inspect, { code: "OUTPUT_LIMIT_EXCEEDED" });
    assert.throws(() => shared.permission({ ...request, resource: "x".repeat(65537) }), { code: "INVALID_INPUT" });
    facts.permissions[0].evidence.pop();
    assert.equal(inspect().storage.status, "PERMISSION_DENIED");
  } finally {
    await shared.close();
    inspector.dispose();
    f.owner.close();
  }
});

test("a permission output refusal does not claim absence of dispatch without proof", () => {
  for (const dispatch of ["UNKNOWN", "DISPATCHED"]) {
    const result = publicError({ code: "OUTPUT_LIMIT_EXCEEDED" }, dispatch);
    assert.equal(result.reason, "OUTPUT_LIMIT_EXCEEDED");
    assert.equal(result.detail, "The evidence for this permission check is too large to return. The call was refused.");
  }
});
