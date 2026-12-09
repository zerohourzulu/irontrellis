// RSO-2 (the Coordinator's ruling 20261125T170033Z): reconcile-fenced decides the version-set refusal with the same pre-check
// before its whole-history open. Same refusal as today; no open is spent on it.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { setup } from "./fixtures.mjs";
import { operationIdentity } from "../dist/gateway.js";
import { reconcileFencedAdmission } from "../dist/operations.js";
import { STORAGE_REMEDIES } from "../dist/storage-generation.js";
import { tracked } from "./support/tmp.mjs";

const { storeCounters, resetStoreCountersForTests } = await import(pathToFileURL(fileURLToPath(new URL("../../core/test/support/seams-live.mjs", import.meta.url))).href);

test("RSO-2: on a 2.3 history reconcile-fenced refuses as today, with no whole-history open", async (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "rso-2-")))), f = await setup(join(root, "case"), { versionSet: "2.3" });
  t.after(async () => { try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.close();
  const operationId = operationIdentity(f.local.domain, f.config.operations[1].businessKey);
  resetStoreCountersForTests();
  await assert.rejects(reconcileFencedAdmission({ configFile: f.configFile, operationId }),
    (e) => e?.code === "FORMAT_READ_ONLY" && e?.reason === "STORAGE_GENERATION_REQUIRED" && e?.detail === STORAGE_REMEDIES.STORAGE_GENERATION_REQUIRED);
  assert.equal(storeCounters.fullReplays + storeCounters.resumes, 0, "no whole-history open was spent on the refusal");
});
