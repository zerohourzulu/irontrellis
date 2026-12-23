// TEST ONLY, macOS checkout (Builder; Fable review A545-06, finding M2 and K1). Started by test/account-owner-child.test.mjs
// with support/step1-account-preload.mjs imported first through NODE_OPTIONS, the order of a real hook process: the preload
// binds the private home through the Hooks seams, which load Core's seam module with require; only then does this file
// import Core's built code, whose owner lookup reads the home from its own import of the same seam module. Nothing here
// binds a home: what the lookup sees is the preload's binding alone.
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { userInfo } from "node:os";
import { dirname, join } from "node:path";
import { installOwner, newInstallOwner } from "@ramex-labs/irontrellis/internal-operator";
import { INSTALL_HOME } from "@ramex-labs/irontrellis/test-seams";
import { accountLocation } from "../../dist/guard-account-reader.js";

const home = process.env.HOME;
assert.equal(process.platform, "darwin");
assert.ok(typeof home === "string" && home !== userInfo().homedir && !home.startsWith(userInfo().homedir + "/"), "a private home, not the account's");
assert.ok((process.env.NODE_OPTIONS ?? "").includes("step1-account-preload.mjs?home="), "the binding preload came through NODE_OPTIONS");
// One seam module for the preload's require and Core's import: the home bound before Core loaded is the one Core reads.
assert.equal(INSTALL_HOME(), home, "Core's seam holds the home the preload bound");
assert.equal(accountLocation().home, home, "the account reader uses the same home");
const lock = join(home, ".irontrellis", "guard", "install.lock");
const free = installOwner();
assert.deepEqual(free, { state: "free" }, "no install lock in the private home");
// A lock that exists only in the private home: the lookup must find it there.
mkdirSync(lock, { recursive: true, mode: 0o700 });
for (const d of [dirname(lock), lock]) chmodSync(d, 0o700);
const name = newInstallOwner();
writeFileSync(join(lock, name), "", { mode: 0o600, flag: "wx" });
const held = installOwner();
assert.deepEqual({ state: held.state, pid: held.pid, name: held.name }, { state: "live", pid: process.pid, name }, "the lookup reports the owner planted in the private home");
process.stdout.write(JSON.stringify({ pid: process.pid, home, lock, free, held }) + "\n");
