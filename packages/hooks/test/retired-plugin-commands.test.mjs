import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, rmdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable, Writable } from "node:stream";
import test from "node:test";
import { hookHeapRaisePlan, main } from "../src/cli.ts";

// Windows still supports these commands. The account platforms offer only
// the read-only status report and a separate, scoped installation.
const scoped = process.platform === "darwin" || process.platform === "linux";
const commands = [
  ["pin-runtime"], ["choose", "1"], ["choose", "2"], ["choose", "2", "--verbose"],
  ["choose", "3"], ["choose", "--decline"], ["choose", "--use-hook"], ["choose", "--reset"],
];
for (const argv of commands) {
  test(`${argv.join(" ")} directs the operator to scoped installation before setup`, { skip: !scoped }, async () => {
    const cwd = mkdtempSync(join(tmpdir(), "it-old-choice-"));
    const env = { HOME: cwd, IRONTRELLIS_HOME: join(cwd, "state") };
    const stdout = [], stderr = [];
    const collect = chunks => new Writable({
      write(chunk, _encoding, done) { chunks.push(chunk); done(); },
    });
    try {
      assert.equal(hookHeapRaisePlan(argv, env, cwd), undefined);
      const status = await main(argv, {
        cwd, env, stdin: Readable.from([]), stdout: collect(stdout), stderr: collect(stderr),
      });
      assert.equal(status, 1);
      assert.equal(Buffer.concat(stdout).length, 0);
      const preparation = argv[1] === "2" ? "Prepare a new project with irontrellis-hook init if needed. " : "";
      assert.equal(Buffer.concat(stderr).toString(),
        "No pin or choice was written. " + preparation +
        "Use irontrellis-hook install claude-code --plugin with an explicit scope in your own terminal. " +
        "Use choose --status to inspect the recorded scope.\n");
      assert.deepEqual(readdirSync(cwd), []);
    } finally {
      if (readdirSync(cwd).length === 0) rmdirSync(cwd);
    }
  });
}
