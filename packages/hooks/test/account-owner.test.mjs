import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { installOwner } from "@ramex-labs/irontrellis/internal-operator";
import { INSTALL_HOME } from "@ramex-labs/irontrellis/test-seams";
import { accountLocation } from "../dist/guard-account-reader.js";
import * as seams from "#test-seams";

test("the owner lookup and preview use one checkout account", {
  skip: process.platform !== "darwin" && "the checkout account binding is macOS only",
}, (t) => {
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
});
