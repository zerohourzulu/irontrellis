// An admission that may have been written (the disk took its line and failed to keep it: fsync): the client's result says
// mayHaveCommitted, and the operator record says possible. The history is the real one.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { mkdtempSync, readdirSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createGateway } from "../dist/gateway.js";
import { recordClientResult } from "../dist/operator-refusals.js";
import { reply } from "../dist/server.js";
import { setup } from "./fixtures.mjs";
import { ownStore, storeLinesOf } from "./support/f25-store.mjs";
import { tracked } from "./support/tmp.mjs";

for (const mode of ["exactly-once", "per-call"]) test(`${mode}: the flush of the admission fails`, async (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "it-admission-possible-")))), home = ownStore(realpathSync(tracked(mkdtempSync(join(tmpdir(), "admission-home-"))))), saved = process.env.IRONTRELLIS_HOME;
  process.env.IRONTRELLIS_HOME = home;
  const f = await setup(join(root, "case"), mode === "per-call" ? { mode, recordCalls: true } : { mode }), gateway = await createGateway({ ...f.config, local: f.local });
  const fs = createRequire(import.meta.url)("node:fs"), { writeSync, fsyncSync } = fs, restore = () => { Object.assign(fs, { writeSync, fsyncSync }); syncBuiltinESMExports(); };
  t.after(async () => { restore(); await gateway.close().catch(() => {}); if (saved === undefined) delete process.env.IRONTRELLIS_HOME; else process.env.IRONTRELLIS_HOME = saved; for (const dir of [root, home]) rmSync(dir, { recursive: true, force: true, maxRetries: 10 }); });
  let written, hits = 0;
  fs.writeSync = (fd, bytes, ...rest) => { if (typeof bytes !== "string" && Buffer.from(bytes).includes('"TRANSACTION_INTENT_ADMITTED"')) written = fd; return writeSync(fd, bytes, ...rest); };
  fs.fsyncSync = (fd) => { if (hits === 0 && fd === written) { hits += 1; throw Object.assign(new Error("ENOSPC: no space left on device, fsync"), { code: "ENOSPC", errno: -28, syscall: "fsync" }); } return fsyncSync(fd); };
  syncBuiltinESMExports();
  const said = await gateway.run("create_incident_ticket", { title: "Investigate incident 42" });
  restore();
  assert.equal(hits, 1, "guard: the flush of the admission failed: " + JSON.stringify(said));
  assert.deepEqual([said.status, said.coreStatus, said.mayHaveCommitted], ["REFUSED", "NOT_ADMITTED", true], JSON.stringify(said));
  assert.equal(reply(said).isError, true);
  assert.equal(readdirSync(f.directory).filter((file) => /^ticket-/.test(file)).length, 0, "guard: nothing was sent");
  recordClientResult(said);
  assert.deepEqual(storeLinesOf(home).filter((l) => l.kind === "refusal").map((l) => l.body.effect), ["possible"]);
});
