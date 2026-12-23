import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { closeSync, mkdtempSync, openSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { GUARD_EVENTS, HOOK_TIMEOUTS } from "../bin/guard-events.mjs";

const refusal = "IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.";
const reinstall = "IronTrellis needs a new hook installation for this account. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.";

test("the development C client refuses every host event with fixed output and exit 2", (t) => {
  const compilers = ["cc", "clang", "gcc"];
  if (process.platform === "win32") compilers.push("cl");
  const cc = compilers.find(name => spawnSync(name, [name === "cl" ? "/?" : "--version"]).status === 0);
  if (!cc) return t.skip("No C compiler available");
  const dir = mkdtempSync(join(tmpdir(), "hook-client-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const client = join(dir, process.platform === "win32" ? "client.exe" : "client");
  const source = fileURLToPath(new URL("../contrib/irontrellis-hook-client.c", import.meta.url));
  const flags = cc === "cl" ? ["/nologo", "/TC", source, "/Fe:" + client] : ["-std=c99", source, "-o", client];
  const build = spawnSync(cc, flags, { cwd: dir, encoding: "utf8" });
  assert.ifError(build.error);
  assert.equal(build.status, 0, build.stdout + build.stderr);

  // The refusal can finish before a parent writes to a pipe. Give each
  // call the same input at offset zero without a concurrent write.
  const input = join(dir, "input.json");
  writeFileSync(input, "{}\n", { flag: "wx", mode: 0o600 });
  function check(args, out, err) {
    const fd = openSync(input, "r");
    let result;
    try {
      result = spawnSync(client, args, { cwd: dir, stdio: [fd, "pipe", "pipe"], encoding: "utf8", timeout: 10_000 });
    } finally {
      closeSync(fd);
    }
    const label = args.join(" ");
    assert.ifError(result.error);
    assert.equal(result.status, 2, label);
    assert.equal(result.stdout, out, label);
    assert.equal(result.stderr, err + "\n", label);
  }

  for (const [host, events] of Object.entries(HOOK_TIMEOUTS)) {
    for (const event of Object.keys(events)) {
      const tool = GUARD_EVENTS[host].includes(event);
      const opening = event === "SessionStart" || event === "sessionStart";
      const out = host === "cursor" && tool
        ? JSON.stringify({ permission: "deny", user_message: refusal, agent_message: refusal }) + "\n" : "";
      const err = host === "claude-code" && tool ? "\nIronTrellis · DENY: " + refusal : refusal;
      const pair = [host, event];
      check(pair, out, opening ? reinstall : err);
      for (const scope of ["project", "user"]) check([...pair, "--entry=1." + scope], out, err);
      if (host === "claude-code") {
        check(["plugin", ...pair], out, opening ? reinstall : err);
        check(["plugin", ...pair, "--entry=plugin.v1"], out, err);
      }
    }
  }
  check([], "", refusal);
  check(["gemini", "PreToolUse"], "", refusal);
});
