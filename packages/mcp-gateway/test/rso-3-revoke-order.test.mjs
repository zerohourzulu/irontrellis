// RSO-3 (the Coordinator's ruling 20261125T170033Z): revoke decides UNKNOWN_AUTHORITY and ALREADY_REVOKED from the state its
// first open holds, before the owner open. Same codes and results; one whole-history open where today there were two. (The
// reconcile-fenced checks need the owner open or the writer-locked state and are left as they are.)
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { setup } from "./fixtures.mjs";
import { revokeAuthority } from "../dist/operations.js";
import { tracked } from "./support/tmp.mjs";

const { storeCounters, resetStoreCountersForTests } = await import(pathToFileURL(fileURLToPath(new URL("../../core/test/support/seams-live.mjs", import.meta.url))).href);
const opens = () => storeCounters.fullReplays + storeCounters.resumes;

test("RSO-3: revoke refuses an unknown authority and answers an already revoked one from its first open; a revocation still opens the owner", async (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "rso-3-")))), f = await setup(join(root, "case"));
  t.after(async () => { try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.close();
  const historyFile = f.local.historyFile;
  resetStoreCountersForTests();
  await assert.rejects(revokeAuthority({ historyFile, authority: "no-such-authority" }), (e) => e?.code === "UNKNOWN_AUTHORITY");
  assert.equal(opens(), 1, "UNKNOWN_AUTHORITY from the first open alone");
  resetStoreCountersForTests();
  const revoked = await revokeAuthority({ historyFile, authority: "write" });
  assert.equal(revoked.status, "AUTHORITY_REVOKED");
  assert.equal(opens(), 2, "a revocation opens the owner as before");
  resetStoreCountersForTests();
  const again = await revokeAuthority({ historyFile, authority: "write" });
  assert.deepEqual([again.status, again.historyChanged, again.authorityChanged], ["ALREADY_REVOKED", false, false]);
  assert.equal(again.eventId, revoked.eventId);
  assert.equal(opens(), 1, "ALREADY_REVOKED from the first open alone");
});
