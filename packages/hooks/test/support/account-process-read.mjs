// No explicit binding here. The same inherited preload must work at each level.
import assert from "node:assert/strict";
import { spawnSync } from "./spawn-guard.mjs";
import { dirname, join } from "node:path";
import { userInfo } from "node:os";
import { accountLocation, readAccount } from "../../dist/guard-account-reader.js";
import { SEAMS_LIVE } from "#test-seams";

assert.equal(SEAMS_LIVE, true);
const location = accountLocation();
assert.equal(location.uid, process.getuid());
assert.equal(location.home, process.env.HOME);
assert.notEqual(location.home, userInfo().homedir);
assert.equal(dirname(location.home), dirname(process.cwd()));
const account = readAccount();
assert.equal(account.entries.length, 1);
const entry = account.entries[0];
assert.equal(entry.host, process.argv[2]);
assert.equal(entry.project.path, process.cwd());
assert.equal(entry.selectors.stateHome, join(location.home, ".irontrellis"));
assert.equal(entry.selectors.history, join(dirname(location.home), "history.jsonl"));
process.stdout.write("read account\n");
if (process.argv.length === 3) {
  const next = spawnSync(process.execPath, [...process.execArgv, process.argv[1], entry.host, "last"], {
    env: process.env, cwd: process.cwd(), stdio: "inherit", timeout: 30_000,
  });
  assert.ifError(next.error);
  assert.equal(next.status, 0);
}
