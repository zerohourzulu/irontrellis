// What a refused collection says about its effect: the reply, its mayHaveCommitted and the operator record agree. The history is the
// real one; the fault is a disk that takes the admission's line and fails to keep it (fsync), so the line may be there or not.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { appendFileSync, mkdtempSync, realpathSync, rmSync, truncateSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ownStore, storeLinesOf } from "../../mcp-gateway/test/support/f25-store.mjs";
import { createDemo } from "../dist/setup.js";
import { loadEvidenceTool } from "../dist/config.js";
import { evidenceToolRefusal, recordEvidenceToolResult, summary } from "../dist/server.js";
import { tracked } from "./support/tmp.mjs";

async function started(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-mcp-effect-")))), home = ownStore(realpathSync(tracked(mkdtempSync(join(tmpdir(), "effect-home-"))))), saved = process.env.IRONTRELLIS_HOME;
  process.env.IRONTRELLIS_HOME = home;
  t.after(() => { if (saved === undefined) delete process.env.IRONTRELLIS_HOME; else process.env.IRONTRELLIS_HOME = saved; for (const dir of [root, home]) rmSync(dir, { recursive: true, force: true, maxRetries: 10 }); });
  const demo = await createDemo(join(root, "case")), tool = loadEvidenceTool(demo.configFile);
  return { ...demo, tool, noted: () => storeLinesOf(home).filter((l) => l.kind === "refusal").map((l) => [l.body.code, l.body.effect]),
    /** As the server answers and notes a call. */
    collect: async (operationId) => {
      let value;
      try { value = summary(await tool.collect({ operationId, resource: "incident:42" }), operationId); } catch (error) { value = evidenceToolRefusal(error, operationId); }
      recordEvidenceToolResult(value);
      return value;
    } };
}
/** The flush after the next line that holds `text` fails. */
function flushFailsAfter(t, text) {
  const fs = createRequire(import.meta.url)("node:fs"), { writeSync, fsyncSync } = fs;
  let written, hit = 0;
  const restore = () => { Object.assign(fs, { writeSync, fsyncSync }); syncBuiltinESMExports(); };
  t.after(restore);
  fs.writeSync = (fd, bytes, ...rest) => { if (typeof bytes !== "string" && Buffer.from(bytes).includes(text)) written = fd; return writeSync(fd, bytes, ...rest); };
  fs.fsyncSync = (fd) => { if (hit === 0 && fd === written) { hit += 1; throw Object.assign(new Error("ENOSPC: no space left on device, fsync"), { code: "ENOSPC", errno: -28, syscall: "fsync" }); } return fsyncSync(fd); };
  syncBuiltinESMExports();
  return () => { restore(); return hit; };
}

test("an admission that may have been written: the reply says mayHaveCommitted, and the operator record says possible", async (t) => {
  const f = await started(t), hits = flushFailsAfter(t, '"TRANSACTION_INTENT_ADMITTED"'), said = await f.collect("full");
  assert.equal(hits(), 1, "guard: the flush of the admission failed");
  assert.deepEqual([said.status, said.reason, said.mayHaveCommitted], ["REFUSED", "UNAVAILABLE", true], JSON.stringify(said));
  assert.deepEqual(f.noted(), [["UNAVAILABLE", "possible"]]);
  const known = summary({ result: { status: "NOT_ADMITTED", admission: { status: "UNAVAILABLE", admissionMayHavePersisted: false } }, packet: { status: "NOT_STARTED" } }, "busy");
  assert.equal(Object.hasOwn(known, "mayHaveCommitted"), false, "an admission that was not written: as before");
});

test("a history that cannot be read when a call begins: nothing was dispatched, in the reply and in the operator record", async (t) => {
  const f = await started(t), size = statSync(f.config.historyFile).size;
  assert.equal((await f.collect("one")).status, "RECORDED");
  const whole = statSync(f.config.historyFile).size;
  assert.ok(whole > size);
  appendFileSync(f.config.historyFile, "{}\n");
  const said = await f.collect("two");
  assert.deepEqual([said.status, said.reason, said.mayHaveCommitted, said.outcome], ["REFUSED", "GATEWAY_UNAVAILABLE", false, "Nothing was dispatched."], JSON.stringify(said));
  assert.match(said.nextStep, /verify/);
  assert.deepEqual(f.noted(), [["GATEWAY_UNAVAILABLE", "none"]]);
  truncateSync(f.config.historyFile, whole);
  assert.equal((await f.collect("two")).status, "RECORDED", "the same operationId works when the history can be read again");
});
