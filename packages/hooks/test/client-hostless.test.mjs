import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const client = fileURLToPath(new URL("../bin/irontrellis-hook-client.mjs", import.meta.url));
const message = "IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.\n";

function invoke(args, options = {}) {
  const result = spawnSync(process.execPath, [client, ...args], {
    input: "", encoding: "utf8", timeout: 15000, windowsHide: true, ...options,
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  return result;
}

test("the client refuses a tool event without a supported host", () => {
  for (const args of [["gemini", "PreToolUse"], ["PreToolUse"], ["plugin", "gemini", "PreToolUse"]]) {
    const result = invoke(args);
    assert.equal(result.status, 2);
    assert.equal(result.stdout, "");
    assert.equal(result.stderr, message);
  }
});

test("the client keeps the ordinary version command", () => {
  const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const result = invoke(["version"]);
  assert.equal(result.status, 0);
  assert.equal(result.stdout, version + "\n");
  assert.equal(result.stderr, "");
});

/** Every entry under `root`: kind, mode, modification time, and a file's size and content hash. */
function snapshot(root) {
  return Object.fromEntries(readdirSync(root, { recursive: true }).map(String).sort().map((name) => {
    const path = join(root, name), st = lstatSync(path, { bigint: true });
    return [name, [st.isDirectory() ? "folder" : st.isFile() ? "file" : "other", String(st.mode), String(st.mtimeNs), ...(st.isFile() ? [String(st.size), createHash("sha256").update(readFileSync(path)).digest("hex")] : [])].join(" ")];
  }));
}

test("the client refuses a session event that carries the private clock word, with the fixed line and exit 1, and writes nothing", () => {
  const root = tracked(mkdtempSync(join(tmpdir(), "hook-clock-")));
  const home = join(root, "home"), project = join(root, "project");
  for (const dir of [join(home, ".irontrellis", "guard"), join(project, ".irontrellis")]) mkdirSync(dir, { recursive: true });
  writeFileSync(join(home, ".irontrellis", "guard", "kept.json"), "{}\n");
  writeFileSync(join(project, ".irontrellis", "kept.jsonl"), "{}\n");
  const env = { ...process.env, HOME: home, USERPROFILE: home };
  delete env.IRONTRELLIS_HOME; // or a write would go to the runner's folder, outside what is compared
  for (const [host, event] of [["claude-code", "SessionStart"], ["claude-code", "SessionEnd"], ["codex", "SessionStart"], ["cursor", "sessionStart"], ["cursor", "sessionEnd"]]) {
    for (const word of ["--client-clock=1.1.1", "--client-clock"]) {
      const before = snapshot(root);
      const result = invoke([host, event, word], { cwd: project, env, input: JSON.stringify({ cwd: project, session_id: "sample", hook_event_name: event }) + "\n" });
      const call = [host, event, word].join(" ");
      assert.deepEqual([result.status, result.stdout, result.stderr], [1, "", "IronTrellis: --client-clock is reserved for the private client.\n"], call);
      assert.deepEqual(snapshot(root), before, call + " writes nothing");
    }
  }
});
