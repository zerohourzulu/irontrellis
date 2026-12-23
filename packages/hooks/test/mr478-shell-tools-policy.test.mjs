// MR-478 item 1 (named for Astra; found while writing the F-C proof): every shell-capable tool a host may report (protect.ts
// SHELL_TOOLS) is a run-shell in that host's default policy, so it is authorized or refused, never left unmapped (referred to
// the user). Red at 62a18e8c: Claude Code's PowerShell tool (on by default on Windows) and Monitor were unmapped ("ASK"), as
// were Codex's shell, local_shell, exec_command and container.exec, and Cursor's "shell".
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs"; import { macProjectSet } from "./support/mac-account.mjs"; const MAC = macProjectSet(); // MR-586 addendum 8 (3): on macOS each project of this file has a private test account, published before its first host event

const { mapTool, PROTOCOLS } = await import("../dist/index.js");
const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
const STATE_HOME = tracked(mkdtempSync(join(tmpdir(), "irontrellis-home-")));
const RISK = "--i-understand-same-user-risk";
const HANG_MS = 60_000;
const run = (args, cwd) => {
  const mac = MAC?.of(cwd); const r = spawnSync(process.execPath, [BIN, ...(mac ? mac.args(args) : args)], { cwd, encoding: "utf8", env: mac ? mac.env() : { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: STATE_HOME }, timeout: HANG_MS });
  assert.notEqual(r.error?.code, "ETIMEDOUT", "the hook call hung: irontrellis-hook " + args.join(" "));
  return r;
};
const project = () => MAC?.create("irontrellis-mr478-") ?? realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-mr478-"))));

const SHELL = { "claude-code": ["Bash", "PowerShell", "Monitor"], codex: ["Bash", "shell", "local_shell", "exec_command", "container.exec"], cursor: ["Shell", "shell"] };
for (const [agent, tools] of Object.entries(SHELL)) {
  test(`MR-478 ${agent}: every shell-capable tool (${tools.join(", ")}) is a run-shell in the default policy, never unmapped`, () => {
    const policy = PROTOCOLS[agent].defaultPolicy();
    for (const tool of tools) {
      const m = mapTool(policy, { project: "/p", cwd: "/p", tool, server: undefined, toolInput: { command: "echo x" } });
      assert.deepEqual({ kind: m.kind, action: m.action, resource: m.resource }, { kind: "side-effect", action: "run-shell", resource: "repo:/p" }, `${agent} ${tool}: ${m.kind} ${m.why ?? ""}`);
    }
  });
}

test("MR-478 claude-code end to end (check): without a run-shell grant a PowerShell or Monitor call is REFUSED (was ASK); with the grant it is allowed, as Bash", { skip: LINUX_ACCOUNT_SKIP }, () => {
  const bare = project();
  assert.equal(run(["init"], bare).status, 0, "init without a grant");
  for (const tool of ["PowerShell", "Monitor", "Bash"]) {
    const r = run(["check", "claude-code", tool, "--input", JSON.stringify({ command: "echo mr478" }), "--json"], bare);
    assert.equal(r.status, 2, `${tool} without a grant is refused (exit 2), not referred to the user: ${r.stdout}${r.stderr}`);
    assert.equal(JSON.parse(r.stdout).verdict, "deny", tool);
  }
  const granted = project();
  assert.equal(run(["init", "--allow", "run-shell", "--expires", "+1d", RISK], granted).status, 0, "init with a run-shell grant");
  for (const tool of ["PowerShell", "Monitor", "Bash"]) {
    const r = run(["check", "claude-code", tool, "--input", JSON.stringify({ command: "echo mr478" })], granted);
    assert.equal(r.status, 0, tool + ": " + r.stdout + r.stderr);
    assert.match(r.stdout, /^DEFER  IronTrellis · ALLOW/, tool + " with the grant is allowed as the hook would answer it");
  }
});
