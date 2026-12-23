import assert from "node:assert/strict";
import { fork } from "./support/spawn-guard.mjs";
import { once } from "node:events";
import { AccountNeedsInstall } from "../dist/guard-account.js";
import { lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir, userInfo } from "node:os";
import test from "node:test";
import { createLocalDomain, createLocalOwner } from "@ramex-labs/irontrellis";
import { accountLocation, readAccount, readApprovedPolicy } from "../dist/guard-account-reader.js";
import { approvedHookConfig } from "../dist/guard-account-policy.js";
import { accountHookRefusal } from "../dist/hook.js";
import { PROTOCOLS } from "../dist/protocols/index.js";
import * as seams from "#test-seams";

test("the checkout account publishes a fresh direct project and reads it through the ordinary reader", {
  skip: process.platform !== "darwin" && "the checkout account binding is macOS only",
}, async (t) => {
  assert.equal(seams.SEAMS_LIVE, true);
  const directory = mkdtempSync(join(realpathSync.native(tmpdir()), "hooks-private-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const { home } = seams.createAccountHomeForTests(directory);
  assert.notEqual(home, userInfo().homedir);
  assert.equal(accountLocation().home, home);
  assert.equal(accountLocation().uid, process.getuid());
  assert.throws(() => readAccount(), error => {
    assert.ok(error instanceof AccountNeedsInstall);
    const { failure, reply } = accountHookRefusal(PROTOCOLS["claude-code"], "PreToolUse", error);
    assert.equal(failure.code, "CONFIG_INVALID");
    assert.equal(reply.exitCode, 2);
    assert.equal(reply.stdout, "");
    assert.equal(reply.stderr, "\nIronTrellis · DENY: IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.");
    return true;
  });
  const project = join(directory, "project");
  mkdirSync(project, { mode: 0o700 });
  const history = join(project, "history.jsonl");
  const owner = "owner:checkout";
  await createLocalOwner({ historyFile: history, domain: createLocalDomain(), owner,
    controller: "controller:irontrellis-hook", now: Date.now });
  writeFileSync(join(project, "irontrellis-hook.json"),
    JSON.stringify({ history, owner, agentId: "agent:checkout", policy: { sideEffecting: [], readOnly: [], unmapped: "deny" } }) + "\n", { mode: 0o600, flag: "wx" });
  const account = await seams.publishAccountForTests(project, "claude-code");
  assert.deepEqual(readAccount(), account);
  assert.equal(account.home, home);
  assert.equal(account.entries.length, 1);
  const row = account.entries[0];
  assert.equal(row.project.path, project);
  assert.equal(approvedHookConfig(row, readApprovedPolicy(row)).history, history);
  const st = lstatSync(accountLocation().document);
  assert.equal(st.uid, process.getuid());
  assert.equal(st.mode & 0o7777, 0o600);
  assert.equal(st.nlink, 1);
  const child = fork(new URL("./support/account-home-child.mjs", import.meta.url), [], {
    execArgv: ["--conditions=irontrellis-test"], timeout: 10000,
    env: { PATH: "/usr/bin:/bin", LC_ALL: "C", TMPDIR: tmpdir(), HOME: home, IRONTRELLIS_TEST_RUN: process.env.IRONTRELLIS_TEST_RUN },
  });
  const finished = once(child, "exit");
  child.send({ directory, home, project });
  assert.deepEqual(await finished, [0, null]);
});
