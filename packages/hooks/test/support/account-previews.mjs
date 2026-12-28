import assert from "node:assert/strict";
import { lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { Readable, Writable } from "node:stream";
import { isDeepStrictEqual } from "node:util";
import { createLocalDomain, createLocalOwner } from "@ramex-labs/irontrellis";
import { main } from "../../dist/cli.js";
import { accountLocation } from "../../dist/guard-account-reader.js";
import * as seams from "#test-seams";

// Observe directory entries and file metadata without reading the owner's key.
function snapshot(root) {
  return ["", ...readdirSync(root, { recursive: true }).sort()].map(name => {
    const st = lstatSync(join(root, name), { bigint: true });
    return [name, st.ino, st.mode, st.size, st.mtimeNs, st.ctimeNs];
  });
}

// Bind only one fresh account per process. Each host has its own test file.
export async function checkPreviews(t, host, file, events) {
  assert.equal(seams.SEAMS_LIVE, true);
  const directory = mkdtempSync(join(realpathSync.native(tmpdir()), "hooks-previews-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const { home } = seams.createAccountHomeForTests(directory);
  assert.notEqual(home, userInfo().homedir);
  assert.equal(accountLocation().home, home);
  assert.equal(accountLocation().uid, process.getuid());
  const env = { HOME: home, IRONTRELLIS_HOME: join(home, ".irontrellis") };
  const project = join(directory, "app"), cwd = join(directory, "other");
  for (const dir of [project, cwd]) mkdirSync(dir, { mode: 0o700 });
  const history = join(project, "history.jsonl"), owner = "owner:checkout";
  await createLocalOwner({ historyFile: history, domain: createLocalDomain(), owner,
    controller: "controller:irontrellis-hook", now: Date.now });
  writeFileSync(join(project, "irontrellis-hook.json"),
    JSON.stringify({ history, owner, agentId: "agent:checkout", policy: { sideEffecting: [], readOnly: [], unmapped: "deny" } }) + "\n",
    { mode: 0o600, flag: "wx" });
  const saved = await seams.publishAccountForTests(project, host);
  const account = accountLocation().document, settings = join(project, file);
  assert.equal(saved.entries.length, 1);
  assert.equal(saved.entries[0].host, host);
  assert.equal(saved.entries[0].settings, settings);
  const original = snapshot(directory);
  const record = readFileSync(account), handlers = readFileSync(settings);
  assert.deepEqual(Object.keys(JSON.parse(handlers.toString()).hooks), events);
  const scope = ["--scope", "project", "--dir", project];

  async function preview(args, notice = "") {
    const stdout = [], stderr = [];
    const collect = chunks => new Writable({
      write(chunk, _encoding, done) { chunks.push(chunk); done(); },
    });
    const code = await main(["install", host, ...args], {
      cwd, env, stdin: Readable.from([]), stdout: collect(stdout), stderr: collect(stderr),
    });
    assert.deepEqual(snapshot(directory), original);
    assert.equal(readFileSync(account).equals(record), true);
    assert.equal(readFileSync(settings).equals(handlers), true);
    assert.equal(code, 0);
    assert.equal(Buffer.concat(stderr).toString(), notice);
    const report = JSON.parse(Buffer.concat(stdout).toString());
    assert.match(report.review, /^[a-f0-9]{64}$/);
    return report;
  }

  await t.test("removal lists exactly the recorded entry and installed events", async () => {
    const args = ["--remove", ...scope];
    const notice = "Preview only. Check the entry and paths, then repeat with --write in your own terminal to remove it.\n";
    const dryNotice = "Preview only. Check the entry and paths, then replace --dry-run with --write in your own terminal to remove it.\n";
    const report = await preview(args, notice);
    // The selected record includes captured settings. Keep it out of assertion output.
    const { removed, ...summary } = report;
    assert.equal(isDeepStrictEqual(removed, saved.entries[0]), true);
    assert.deepEqual(summary, {
      written: false, action: "remove", account, uid: process.getuid(), home, entry: 1, remaining: 0,
      // MR-577 L2 G1 (39faed3f): every project removal PREVIEW carries this sentence, also when the device and inode
      // numbers match (src/guard-account-publish.ts:607-609 removalText: !written && image.removed.project).
      projectIdentityLimit: "The directory check cannot detect inode reuse on the same device. Review the proposed changes before confirming.",
      hostChange: { action: "remove recorded handlers", events },
      review: report.review,
    });
    for (const flags of [["--dry-run"], ["--json"], ["--dry-run", "--json"]]) {
      const next = await preview([...args, ...flags], flags.includes("--json") ? "" : dryNotice);
      assert.equal(isDeepStrictEqual(next, report), true);
    }
  });

  await t.test("record-only review reports fail-open already off without a write prompt", async () => {
    const args = [...scope, "--no-fail-open", "--record-only"];
    const report = await preview([...args, "--json"]);
    assert.deepEqual(report, {
      recordOnly: true, entry: 1, host, route: "hook", scope: "project",
      location: project, priorFailOpen: false, failOpen: false, changed: false, review: report.review, written: false,
    });
    assert.deepEqual(await preview(args), report);
    assert.deepEqual(await preview([...args, "--dry-run"]), report);
    assert.deepEqual(await preview([...args, "--dry-run", "--json"]), report);
  });

  await t.test("a reserved project policy stops installation but leaves the removal preview available", async () => {
    const sibling = join(project, host === "codex" ? "irontrellis-hook.cursor.json" : "irontrellis-hook.codex.json");
    writeFileSync(sibling, "{}\n", { flag: "wx" });
    const before = snapshot(directory);
    const run = async args => {
      const stdout = [], stderr = [];
      const collect = target => new Writable({ write(chunk, _encoding, done) { target.push(chunk); done(); } });
      const code = await main(["install", host, ...scope, "--json", ...args], {
        cwd, env, stdin: Readable.from([]), stdout: collect(stdout), stderr: collect(stderr),
      });
      assert.deepEqual(snapshot(directory), before);
      assert.equal(readFileSync(account).equals(record), true);
      assert.equal(readFileSync(settings).equals(handlers), true);
      return { code, out: Buffer.concat(stdout).toString(), err: Buffer.concat(stderr).toString() };
    };
    for (const flags of [[], ["--dry-run"]]) {
      const refusal = await run(flags);
      assert.equal(refusal.code, 1);
      assert.equal(refusal.out, "");
      assert.ok(refusal.err.includes(sibling));
      assert.match(refusal.err, /Nothing was written/);
      assert.match(refusal.err, /irontrellis doctor/);
    }
    const removal = await run(["--remove"]);
    assert.equal(removal.code, 0);
    assert.equal(removal.err, "");
    const report = JSON.parse(removal.out);
    assert.equal(report.action, "remove");
    assert.equal(report.written, false);
    assert.equal(report.remaining, 0);
    assert.equal(isDeepStrictEqual(report.removed, saved.entries[0]), true);
    assert.deepEqual(report.hostChange.events, events);
  });
}
