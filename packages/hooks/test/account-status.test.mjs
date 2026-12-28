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

// Observe directory entries and file metadata without reading the owner's key.
function snapshot(root) {
  return ["", ...readdirSync(root, { recursive: true }).sort()].map(name => {
    const st = lstatSync(join(root, name), { bigint: true });
    return [name, st.ino, st.mode, st.size, st.mtimeNs, st.ctimeNs];
  });
}

test("Mac account reports distinguish recorded files from activation", {
  skip: process.platform !== "darwin" && "the checkout account binding is macOS only",
}, async (t) => {
  assert.equal(seams.SEAMS_LIVE, true);
  const directory = mkdtempSync(join(realpathSync.native(tmpdir()), "hooks-status-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const { home } = seams.createAccountHomeForTests(directory);
  assert.notEqual(home, userInfo().homedir);
  assert.equal(accountLocation().home, home);
  assert.equal(accountLocation().uid, process.getuid());
  const env = { HOME: home, IRONTRELLIS_HOME: join(home, ".irontrellis") };
  const project = join(directory, "project"), child = join(project, "src"), other = join(directory, "other");
  for (const dir of [project, child, other]) mkdirSync(dir, { mode: 0o700 });

  async function report(cwd, argv, input) {
    const before = snapshot(directory);
    const stdout = [], stderr = [];
    const collect = chunks => new Writable({
      write(chunk, _encoding, done) { chunks.push(chunk); done(); },
    });
    const code = await main(argv, {
      cwd, env, stdin: Readable.from(input ? [JSON.stringify(input)] : []),
      stdout: collect(stdout), stderr: collect(stderr),
    });
    assert.deepEqual(snapshot(directory), before);
    assert.equal(code, 0);
    assert.equal(Buffer.concat(stderr).length, 0);
    return Buffer.concat(stdout).toString();
  }

  const preview = "irontrellis-hook install claude-code --scope project --dir <project>";
  const json = ["choose", "--status", "--json"];
  const missing = { legacyChoice: "none", recorded: null, files: "no matching record", activation: "unchecked", preview };
  await t.test("a fresh home has no recorded route", async () => {
    assert.deepEqual(JSON.parse(await report(project, json)), missing);
    assert.equal(await report(project, ["statusline"]), "IronTrellis: installation unverified\n");
  });

  const history = join(project, "history.jsonl"), owner = "owner:checkout";
  await createLocalOwner({ historyFile: history, domain: createLocalDomain(), owner,
    controller: "controller:irontrellis-hook", now: Date.now });
  writeFileSync(join(project, "irontrellis-hook.json"),
    JSON.stringify({ history, owner, agentId: "agent:checkout", policy: { sideEffecting: [], readOnly: [], unmapped: "deny" } }) + "\n",
    { mode: 0o600, flag: "wx" });
  await seams.publishAccountForTests(project, "claude-code");

  await t.test("text and JSON report a file match and leave host activation unchecked", async () => {
    assert.deepEqual(JSON.parse(await report(other, [...json, "--dir", project])), {
      legacyChoice: "none", recorded: { route: "hook", scope: "project", failOpen: false },
      files: "match", activation: "unchecked", preview,
    });
    assert.equal(await report(project, ["choose", "--status"]),
      "Legacy preference: none\nRecorded route: hook (project), fail-open off\n" +
      "Installation files: match\nHost activation was not checked.\n" + preview + "\n");
    assert.deepEqual(JSON.parse(await report(other, json)), missing);
  });

  await t.test("statusline uses --dir, current directory, cwd, launch directory, then working directory", async () => {
    const recorded = "IronTrellis: recorded hook (project), fail-open off, session unchecked\n";
    const none = "IronTrellis: no matching installation\n";
    const input = { workspace: { current_dir: child, project_dir: other }, cwd: other };
    assert.equal(await report(project, ["statusline", "--dir", other], input), none);
    assert.equal(await report(other, ["statusline"], input), recorded);
    assert.equal(await report(other, ["statusline"], { cwd: child, workspace: { project_dir: other } }), recorded);
    assert.equal(await report(other, ["statusline"], { workspace: { project_dir: project } }), recorded);
    assert.equal(await report(child, ["statusline"]), recorded);
    assert.equal(await report(other, ["statusline"]), none);
  });
});
