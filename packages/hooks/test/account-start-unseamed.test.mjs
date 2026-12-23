import assert from "node:assert/strict";
import { UNSEAMED_START_SKIP, spawnSync } from "./support/spawn-guard.mjs";
import { fileURLToPath } from "node:url";
import test from "node:test";

const posix = process.platform === "darwin" || process.platform === "linux";

test("unseamed checkout refuses a non-account SessionStart with reinstall guidance", { skip: !posix || UNSEAMED_START_SKIP }, () => {
  const bin = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
  // A fresh Node process outside the checkout runner, even in a seamed suite.
  const result = spawnSync(process.execPath, [bin, "claude-code", "SessionStart"], {
    env: { PATH: "/usr/bin:/bin", LC_ALL: "C" }, encoding: "utf8", input: "", timeout: 10000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.equal(result.stderr, "IronTrellis needs a new hook installation for this account. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.\n");
});

// Match an empty, valid approval list with no checkout condition. Exercise
// the same refusal classification as runAccountHook, without recording an
// operator diagnostic or reading this machine's installed account.
// MR-586 addendum 18 (S1): the child loads the product's modules WITHOUT the test condition, where accountLocation() names the
// OS account's own home. Off the disposable Linux account that is a person's real home, so the row is a named skip there (it
// neither computes nor asserts that path on a Mac); on the disposable account it runs through the guard's checked start.
test("an unseamed project without a recorded approval gets CONFIG_INVALID", { skip: !posix || UNSEAMED_START_SKIP }, () => {
  const code = `
    import assert from "node:assert/strict";
    import { userInfo } from "node:os";
    import { realpathSync } from "node:fs";
    import { ACCOUNT_START, SEAMS_LIVE } from "#test-seams";
    import { ACCOUNT_VERSION, AccountNeedsInstall, decodeAccount, entryToken } from "./dist/guard-account.js";
    import { accountLocation, matchAccount } from "./dist/guard-account-reader.js";
    import { accountHookRefusal } from "./dist/hook.js";
    import { ACCOUNT_REFUSAL } from "./dist/guard-entry.js";
    import { PROTOCOLS } from "./dist/protocols/index.js";
    assert.equal(SEAMS_LIVE, false);
    assert.equal(ACCOUNT_START, undefined);
    const { home, uid } = accountLocation();
    assert.equal(home, userInfo().homedir);
    const image = JSON.stringify({ version: ACCOUNT_VERSION, uid, home, entries: [] }) + "\\n";
    const empty = decodeAccount(image, uid, home);
    const host = "claude-code";
    const protocol = PROTOCOLS[host];
    // The reader uses AccountNeedsInstall for a missing document.
    const absent = accountHookRefusal(protocol, "PreToolUse", new AccountNeedsInstall());
    assert.equal(absent.failure.code, "CONFIG_INVALID");
    assert.deepEqual(absent.reply, protocol.replyError(ACCOUNT_REFUSAL, true));
    assert.equal(absent.reply.exitCode, 2);
    assert.throws(() => matchAccount(empty, { host, route: "hook", token: entryToken("project") },
      realpathSync.native(process.cwd())), error => {
      assert.equal(error.name, "HookError");
      const { failure, reply } = accountHookRefusal(protocol, "PreToolUse", error);
      assert.equal(failure.code, "CONFIG_INVALID");
      assert.deepEqual(reply, protocol.replyError(ACCOUNT_REFUSAL, true));
      assert.equal(reply.exitCode, 2);
      return true;
    });
  `;
  const result = spawnSync(process.execPath, ["--input-type=module", "-e", code], {
    cwd: fileURLToPath(new URL("../", import.meta.url)),
    env: { PATH: "/usr/bin:/bin", LC_ALL: "C" }, encoding: "utf8", timeout: 10000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "");
});
