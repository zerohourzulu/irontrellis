// A second program with the same journal: it records the calls it is given, one after the other, and sends what each one gave.
import { appendFileSync } from "node:fs";
import { signHashWith } from "@ramex-labs/irontrellis";
import { governed } from "../../dist/index.js";

process.once("message", async ({ local, key, route, journalPath, lines, calls }) => {
  const backend = governed({
    local: { ...local, now: () => 100, signHash: signHashWith(key) }, route, journalPath, assertCurrent() {}, assertFence() {},
    awaitFinality: async (i) => ({ status: "FINALIZED", idempotencyKey: i.idempotencyKey, admissionHeadHash: i.admissionHead.hash, fencingToken: "lease-1" }),
    mappings: { write: { version: "1", action: "write", role: "payer", tenure: "shift", destination: "synthetic-local", map: () => ({ resource: "notes" }),
      execute(args) { appendFileSync(lines, args.text + "\n"); return { ok: true }; } } },
  });
  const results = {};
  for (const call of calls)
    results[call.callId] = await backend.record(call).then((r) => r.status + " " + (r.error?.code ?? r.receiptError?.code ?? ""), (e) => "THROWN " + e.code);
  backend.close();
  process.send(results, () => process.disconnect());
});
