import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const bin = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
for (const id of ["grant-sha256:test", "tenure-sha256:test"]) {
  test(`the CLI reserves ${id} on creation of identities, tenures and authorities`, t => {
    const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-new-"));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const history = join(root, "history.jsonl");
    const env = { HOME: root, USERPROFILE: root, TMPDIR: root, TEMP: root, TMP: root, IRONTRELLIS_HOME: root };
    const grant = ["--to", "dev", "--actions", "write-file", "--resources", "repo:app", "--expires", "+1d"];
    for (const words of [
      ["--owner", id, "init"], ["--controller", id, "init"], ["agent", "create", id], ["role", "create", id],
      ["appoint", "dev", "--role", "team", "--tenure", id, "--number", "1"],
      ["succeed", "next", "--rule", "rule", "--role", "team", "--from", "dev", "--from-tenure", "first",
        "--to", "next-dev", "--to-tenure", id, "--number", "2"],
      ["grant", id, ...grant], ["delegate", id, "--parent", "parent", "--from", "holder", ...grant],
      ["prohibit", id, "--actions", "write-file", "--resources", "repo:app", "--global"],
    ]) {
      const result = spawnSync(process.execPath, [bin, "--history", history, ...words], { cwd: root, env, encoding: "utf8" });
      assert.equal(result.status, 1, words.join(" "));
      assert.match(result.stderr, /reserved identifier prefix for a generated hook grant or tenure/, words.join(" "));
      assert.equal(existsSync(history), false);
    }
  });
}
