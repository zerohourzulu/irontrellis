import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { installOwner, newInstallOwner } from "@ramex-labs/irontrellis/internal-operator";
import { INSTALL_HOME } from "@ramex-labs/irontrellis/test-seams";
import { accountLocation } from "../dist/guard-account-reader.js";
import { breakStaleInstallLock } from "../dist/guard-account-publish.js";
import * as seams from "#test-seams";

test("the owner lookup and preview use one checkout account", {
  skip: process.platform !== "darwin" && "the checkout account binding is macOS only",
}, async (t) => {
  assert.equal(seams.SEAMS_LIVE, true);
  assert.throws(() => INSTALL_HOME(), /No checkout account home is bound/);
  assert.deepEqual(installOwner(), { state: "unverified" });
  const directory = mkdtempSync(join(realpathSync.native(tmpdir()), "hooks-owner-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const { home } = seams.createAccountHomeForTests(directory);
  assert.equal(INSTALL_HOME(), home);
  assert.equal(accountLocation().home, home);
  assert.deepEqual(installOwner(), { state: "free" });
  assert.deepEqual(readdirSync(home), []);

  // A lock whose owner this computer cannot judge (its name changed since, or another computer shares the home): it stays, and
  // both forms of the command say how the operator gets out.
  const lock = join(home, ".irontrellis", "guard", "install.lock");
  mkdirSync(lock, { recursive: true, mode: 0o700 });
  const name = newInstallOwner().replace(/[0-9a-f]{64}/, "0".repeat(64)), started = installed => new Date(Number(installed.split(".")[2])).toISOString();
  writeFileSync(join(lock, name), "", { mode: 0o600, flag: "wx" });
  assert.equal(installOwner().state, "unknown");
  const said = "Install lock held by PID " + process.pid + ", started " + started(name) + ". This computer cannot tell whether that process still runs. " +
    "Its name may have changed since, or the lock may come from another computer or container that uses this home folder. " +
    "If no installation is running on any of them, remove the folder ~/.irontrellis/guard/install.lock yourself. Otherwise leave it in place.";
  assert.equal(await breakStaleInstallLock(false), said);
  await assert.rejects(() => breakStaleInstallLock(true), { message: said });
  assert.deepEqual(readdirSync(lock), [name], "the command removed nothing");
});
