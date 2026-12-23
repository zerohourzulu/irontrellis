// Addendum 08. Spawn only the compiled offline reader. No daemon or host.
import assert from "node:assert/strict";
import { plain } from "./spawn-guard.mjs";
import { resolve } from "node:path";
import { GuardClient } from "../../dist/guard-client.js";
import { clientCases, id } from "./step1b-client-cases.mjs";
import { verdictSha256 } from "./step1b-reply.mjs";

assert.equal(process.argv.length, 3);
const program = resolve(process.argv[2]);
let deliveries = 0;
for (const { name, host, tool, line, outcome, reply, end } of clientCases) {
  const node = new GuardClient(id, host, tool);
  assert.equal(node.beginRequest(101), true, name);
  node.receive(line, 900);
  const times = [1100, end];
  const result = node.finish(() => times.shift());
  assert.equal(result.kind === "refuse" ? result.reason : result.kind, outcome, name);
  const bytes = [Buffer.from(outcome + "\n")];
  if (outcome === "deliver-denial") {
    assert.deepEqual(result.reply, reply, name);
    const word = result.receipt.delivered("in-time", 2100);
    assert.deepEqual(word, Buffer.from(JSON.stringify({ v: 2, kind: "written", id, sha256: verdictSha256("replyTool", reply) }) + "\n"), name);
    const out = Buffer.from(reply.stdout);
    const err = Buffer.from(reply.stderr);
    bytes.push(word, Buffer.from([reply.exitCode, out.length, out.length + err.length].join(" ") + "\n"), out, err);
    deliveries++;
  }
  const child = plain.spawnSync(program, [host, tool, id, String(end)], { input: line, timeout: 5000 });
  assert.ifError(child.error);
  assert.equal(child.status, 0, name + " " + child.stderr.toString());
  assert.deepEqual(child.stdout, Buffer.concat(bytes), name);
}
assert.equal(deliveries, 7);
console.log("H8 client Node/C agreement on %d exchanges, %d single denials", clientCases.length, deliveries);
