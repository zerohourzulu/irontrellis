import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, rmdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable, Writable } from "node:stream";
import test from "node:test";
import { assertUsage, scoped } from "./support/command-usage.mjs";
import { configurationProblem, parse } from "../src/argv.ts";
import { main, hookHeapRaisePlan } from "../src/cli.ts";

for (const [command, ...args] of [
  ["init"],
  scoped ? ["install", "codex", "--scope", "project", "--dir", "project", "--write"]
    : ["install", "codex", "--write"],
  ["choose", "2"], ["pin-runtime"], ["uninstall", "codex"],
]) {
  test(`${command} rejects unknown options and extra words before writing`, async () => {
    const cwd = mkdtempSync(join(tmpdir(), "it-usage-"));
    const env = { HOME: cwd, IRONTRELLIS_HOME: join(cwd, "state") };
    try {
      for (const extra of ["--no-such-word", "extra"]) {
        const argv = [command, ...args, extra];
        assert.equal(hookHeapRaisePlan(argv, env, cwd), undefined);
        const out = [], err = [];
        const stream = chunks => new Writable({ write(chunk, _encoding, done) { chunks.push(chunk); done(); } });
        const exit = await main(argv, { stdin: Readable.from([]), stdout: stream(out), stderr: stream(err), env, cwd });
        assert.equal(exit, 1);
        assert.equal(Buffer.concat(out).length, 0);
        assertUsage(command, err);
        assert.deepEqual(readdirSync(cwd), []);
      }
    } finally {
      if (readdirSync(cwd).length === 0) rmdirSync(cwd);
    }
  });
}

test("configuration options use their command's value and switch rules", () => {
  for (const argv of [
    ...(scoped ? [
      ["install", "cursor", "--scope=project", "--dir", "project", "--dry-run", "--json"],
      ["install", "cursor", "--scope=user", "--account-policy", "policy.json", "--write", "--json"],
    ] : [["install", "cursor", "--write", "--dry-run", "--json", "--command=custom"]]),
    ["init", "--agent", "codex", "--allow", "write-file", "--expires=+7d"],
    ["choose", "--status", "--json"], ["choose", "2", "--verbose"], ["pin-runtime"],
  ]) assert.equal(configurationProblem(parse(argv)), undefined);
  for (const argv of [
    ["install", "cursor", "--write=false"], ["install", "codex", "--command"], ["init", "--expires="],
    ["choose", "--reset", "extra"], ["choose", "2", "--reset"], ["pin-runtime", "--write"],
  ]) assert.ok(configurationProblem(parse(argv)));
});
