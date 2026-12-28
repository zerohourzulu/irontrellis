// A Node.js whose OpenSSL can't check Ed25519 (a FIPS provider without it) refuses a true history as INVALID_HISTORY
// [HISTORY_REJECTED]. The next step must have a copy verified on another computer before anything is restored over the file.
// Here the library is made to refuse Ed25519 keys as that provider does; the same file verifies without it.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const NO_ED25519_SCRIPT = `import crypto from "node:crypto"; import { syncBuiltinESMExports } from "node:module";
const real = crypto.createPublicKey; crypto.createPublicKey = (k) => { const key = real(k); if (key.asymmetricKeyType === "ed25519") throw new Error("unsupported"); return key; }; syncBuiltinESMExports();`;
const NO_ED25519 = new URL("data:text/javascript," + encodeURIComponent(NO_ED25519_SCRIPT)).href;

test("INVALID_HISTORY [HISTORY_REJECTED]: keep the original and verify a copy on another computer first (a library without Ed25519)", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "rejected-step-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl"), env = { ...process.env, IRONTRELLIS_HOME: join(dir, "home") };
  const run = (args, without = false) => spawnSync(process.execPath, [...(without ? ["--import", NO_ED25519] : []), BIN, ...args], { encoding: "utf8", env });
  const init = run(["init", "--history", history]);
  assert.equal(init.status, 0, init.stderr);
  const before = readFileSync(history);
  for (const args of [["verify", "--history", history], ["status", "--history", history], ["agent", "create", "a1", "--history", history]]) {
    const r = run(args, true), text = (r.stdout + r.stderr).replace(/\s+/g, " ");
    assert.equal(r.status, 1, text);
    assert.match(text, /INVALID_HISTORY \[HISTORY_REJECTED\]/, args[0]);
    assert.match(text, /Next: Stop writers\. Keep the original and its side files\. Verify a private copy on another trusted computer with the same release\. .*before restoring or restarting\. If uncertain, stay stopped and ask the maintainers\./, args[0]);
  }
  assert.deepEqual(readFileSync(history), before);
  assert.equal(run(["verify", "--history", history]).status, 0, "the same file verifies with the usual library");
  const brief = run(["brief", "--history", history]);
  assert.match(brief.stdout.replace(/\s+/g, " "), /Next: Stop writers\. Keep the original and its side files\. Verify a private copy on another trusted computer/, brief.stdout + brief.stderr);
});
