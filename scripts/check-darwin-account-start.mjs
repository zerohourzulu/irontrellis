// Standalone Mac check after building Hooks. The child checks the startup
// token only. No account reader, installation or host call is involved.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

assert.equal(process.platform, "darwin", "Run this check on macOS");
const cwd = fileURLToPath(new URL("../packages/hooks/", import.meta.url));
const program = [
  'import { ACCOUNT_START, SEAMS_LIVE } from "#test-seams";',
  'import { accountStartToken } from "./dist/guard-entry.js";',
  'const seen = process.env.__CF_USER_TEXT_ENCODING;',
  'const token = accountStartToken("--entry=1.project");',
  'console.log(JSON.stringify({ inert: SEAMS_LIVE === false && ACCOUNT_START === undefined,',
  '  keys: Object.keys(process.env).sort(), seen, uid: process.getuid(),',
  '  path: process.env.PATH, locale: process.env.LC_ALL, token: token === undefined ? "refused" : token }));',
].join("\n");

for (const [tail, expected] of [
  ["0x0:0x2", "1.project"], ["0:0x3", "1.project"], ["0x1:0xE", "1.project"], ["zz:0", null],
]) {
  test("Darwin startup under env -i " + tail + (expected ? " admits project" : " refuses project"), () => {
    const uid = process.getuid();
    const value = "0x" + uid.toString(16).toUpperCase() + ":" + tail;
    const child = spawnSync("/usr/bin/env", ["-i", "PATH=/usr/bin:/bin", "LC_ALL=C",
      "__CF_USER_TEXT_ENCODING=" + value, process.execPath, "--input-type=module", "-e", program],
      { cwd, encoding: "utf8", timeout: 30_000 });
    assert.equal(child.error, undefined);
    assert.equal(child.status, 0, child.stderr);
    assert.equal(child.stderr, "");
    // A replacement by macOS, an additional name or a wrong UID must fail
    // even the refusal row, which otherwise could pass for another reason.
    assert.deepEqual(JSON.parse(child.stdout), {
      inert: true, keys: ["LC_ALL", "PATH", "__CF_USER_TEXT_ENCODING"], seen: value, uid,
      path: "/usr/bin:/bin", locale: "C", token: expected ?? "refused",
    });
  });
}
