import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { lstatSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { Readable, Writable } from "node:stream";
import test from "node:test";
import { createLocalDomain, createLocalOwner } from "@ramex-labs/irontrellis";
import { main } from "../dist/cli.js";
import { accountLocation } from "../dist/guard-account-reader.js";
import * as seams from "#test-seams";

test("a local settings cache leaves the direct Claude Code policy unverified", {
  skip: process.platform !== "darwin" && "the checkout account binding is macOS only",
}, async t => {
  assert.equal(seams.SEAMS_LIVE, true);
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "hooks-cache-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const { home } = seams.createAccountHomeForTests(root);
  assert.notEqual(home, userInfo().homedir);
  assert.equal(accountLocation().home, home);
  assert.equal(accountLocation().uid, process.getuid());
  const project = join(root, "project"), config = join(home, ".claude");
  for (const path of [project, config]) mkdirSync(path, { mode: 0o700 });
  // An ordinary empty cache still leaves the current server policy unknown.
  writeFileSync(join(config, "remote-settings.json"), "{}\n", { mode: 0o600, flag: "wx" });
  const history = join(project, "history.jsonl"), owner = "owner:checkout";
  await createLocalOwner({ historyFile: history, domain: createLocalDomain(), owner,
    controller: "controller:irontrellis-hook", now: Date.now });
  writeFileSync(join(project, "irontrellis-hook.json"),
    JSON.stringify({ history, owner, agentId: "agent:checkout", policy: { sideEffecting: [], readOnly: [], unmapped: "deny" } }) + "\n",
    { mode: 0o600, flag: "wx" });
  await seams.publishAccountForTests(project, "claude-code");

  const snapshot = () => ["", ...readdirSync(root, { recursive: true }).sort()].map(name => {
    const s = lstatSync(join(root, name), { bigint: true });
    return [name, s.ino, s.mode, s.size, s.mtimeNs, s.ctimeNs];
  });
  const before = snapshot();
  async function report(args) {
    const stdout = [], stderr = [];
    const collect = chunks => new Writable({
      write(chunk, _encoding, done) { chunks.push(chunk); done(); },
    });
    const code = await main(args, {
      cwd: project, env: { HOME: home, IRONTRELLIS_HOME: join(home, ".irontrellis") },
      stdin: Readable.from([]), stdout: collect(stdout), stderr: collect(stderr),
    });
    assert.deepEqual(snapshot(), before);
    assert.equal(code, 0);
    assert.equal(Buffer.concat(stderr).length, 0);
    return Buffer.concat(stdout).toString();
  }

  const preview = "irontrellis-hook install claude-code --scope project --dir <project>";
  const managedHooksWarning = "Managed hook policy could not be verified. Check it with your administrator and verify activation in Claude Code.";
  assert.deepEqual(JSON.parse(await report(["choose", "--status", "--json"])), {
    legacyChoice: "none", recorded: { route: "hook", scope: "project", failOpen: false },
    files: "unverified", managedHooksWarning, activation: "unchecked", preview,
  });
  assert.equal(await report(["choose", "--status"]),
    "Legacy preference: none\nRecorded route: hook (project), fail-open off\n" +
    "Installation files: unverified\n" + managedHooksWarning + "\nHost activation was not checked.\n" + preview + "\n");
  assert.equal(await report(["statusline"]), "IronTrellis: recorded hook (project), fail-open off, session unchecked\n");
});
