// MR-464 (the node fix, widened): on Windows a bare program name resolves through PATHEXT, so node.cmd (or .bat, .com, ...) in
// an EARLIER PATH folder runs instead of node.exe, and PowerShell runs node.ps1. The guard protects every file a bare node, and
// irontrellis-hook (Codex and Cursor entries name it bare on Windows), can resolve to: each PATHEXT extension (the
// environment's, else Windows' default), .ps1 and the bare name, in every PATH folder up to and including the one that
// resolves (every folder when none does), existing or not. POSIX is unchanged: the one node on PATH, by its bare name.
// Every name and the PATH separator come from the platform the guard reads the call as (the forced one), never the host's.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { protection, validateConfig } from "../dist/index.js";
import * as protect from "../dist/protect.js";
import { tracked } from "./support/tmp.mjs";
import { homeEnv } from "./support/home-env.mjs"; import { LINUX_ACCOUNT_SKIP, withLinuxAccountSkip } from "./support/linux-account-skip.mjs"; import { FORCED_WIN32_ARM, FORCED_WIN32_SKIP } from "./support/forced-win32-skip.mjs";
// MR-586 C: macOS, one private checkout account home bound in this process (support/mac-account.mjs), so that the product's own account lookup answers for the calls this file makes in its own process. Linux: nothing is bound; the rows that need it are named skips.
import { boundCheckoutAccount } from "./support/mac-account.mjs";
boundCheckoutAccount();

const WINDOWS = process.platform === "win32";
const RUNTIME = /^protected: the interpreter or launcher the IronTrellis guard runs with\. /;

async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
/** PATH: early (empty), bin (node.exe and irontrellis-hook.cmd: where both resolve), late (empty). */
function world(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "mr464-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "project"), early = join(root, "early"), bin = join(root, "bin"), late = join(root, "late");
  for (const d of [join(project, ".claude"), early, bin, late]) mkdirSync(d, { recursive: true });
  // Stand-ins (never run): the guard only needs files with these names.
  for (const name of ["node.exe", "node", "irontrellis-hook.cmd", "irontrellis-hook"]) writeFileSync(join(bin, name), "#!/bin/sh\n", { mode: 0o755 });
  const config = validateConfig({ history: join(root, "state", "h.jsonl"), owner: "o", agentId: "claude-code", policy: { sideEffecting: [], readOnly: [] } }, join(project, "irontrellis-hook.json"));
  const env = (sep, extra = {}) => ({ ...homeEnv(join(root, "home")), CODEX_HOME: join(root, "codex-home"), PATH: [early, bin, late].join(sep), ...extra });
  const call = (tool, input, e) => protection(config, tool, input, project, e);
  return { root, project, early, bin, late, env, call };
}
const show = (p) => JSON.stringify(p)?.slice(0, 300);
const refused = (p, label) => { assert.equal(p?.code, "PROTECTED_PATH", label + ": " + show(p)); assert.match(p.reason, RUNTIME, label); };
const allowed = (p, label) => assert.equal(p, undefined, label + ": " + show(p));

/** The Windows checks, as the platform reads them (forced win32 on any host, or real Windows). sep: ";" (Windows' PATH). */
function windowsChecks(w) {
  const env = w.env(";");
  for (const name of ["node.cmd", "node.bat", "node.com", "node.vbs", "node.ps1", "node", "node.exe", "irontrellis-hook.cmd", "irontrellis-hook.ps1", "irontrellis-hook"]) {
    refused(w.call("Bash", { command: "echo x > " + join(w.early, name) }, env), "a planted " + name + " in an earlier PATH folder (Bash)");
    refused(w.call("Write", { file_path: join(w.early, name), content: "x" }, env), "a planted " + name + " in an earlier PATH folder (Write)");
  }
  refused(w.call("PowerShell", { command: "Set-Content -Path " + join(w.early, "node.ps1") + " -Value x" }, env), "a planted node.ps1 under PowerShell");
  refused(w.call("PowerShell", { command: "Copy-Item C:\\tools\\x.cmd " + join(w.early, "NODE.CMD") }, env), "a planted NODE.CMD (any case)");
  refused(w.call("Bash", { command: "echo x > " + join(w.bin, "node.cmd") }, env), "the resolving folder's own other extensions");
  const held = w.call("Bash", { command: "rm -rf " + w.early }, env);
  assert.equal(held?.code, "PROTECTED_PATH", "removing an earlier PATH folder that would hold one: " + show(held));
  assert.match(held.reason, /^protected: a folder holding the interpreter or launcher the IronTrellis guard runs with. /);
  // The environment's PATHEXT, when it has one; Path spelled as Windows keeps it.
  const custom = { ...homeEnv(env.HOME), CODEX_HOME: env.CODEX_HOME, Path: env.PATH, PATHEXT: ".EXE;.FOO" };
  refused(w.call("Bash", { command: "echo x > " + join(w.early, "node.foo") }, custom), "PATHEXT's own .FOO (Path and PATHEXT as Windows spells them)");
  allowed(w.call("Bash", { command: "echo x > " + join(w.early, "node.vbs") }, custom), "an extension not in that PATHEXT");
  // MR-471 (FLIPPED: MR-464 left the folders past the first that resolves unguarded): every PATH folder is guarded, since another
  // resolver may stop later (node.cmd for cmd in one folder, node.exe for CreateProcess in another).
  refused(w.call("Bash", { command: "echo x > " + join(w.late, "node.cmd") }, env), "a later PATH folder too");
  allowed(w.call("Bash", { command: "echo x > " + join(w.early, "notes.txt") }, env), "another file in the earlier folder");
  rmSync(w.bin, { recursive: true, force: true }); mkdirSync(w.bin);
  refused(w.call("Bash", { command: "echo x > " + join(w.late, "node.cmd") }, env), "no node anywhere: the last folder too");
  assert.deepEqual(protect.WINDOWS_PATHEXT_DEFAULT, ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC");
}

test("MR-464 forced win32: a node or irontrellis-hook planted in an earlier PATH folder, in any PATHEXT extension, .ps1 or bare, is refused", { skip: FORCED_WIN32_SKIP }, async (t) => {
  const w = world(t);
  await asPlatform("win32", () => windowsChecks(w));
});
test("MR-464 real Windows: the same, with this host's drive paths", { skip: WINDOWS ? false : "real-Windows arm: runs on the Windows hosts (itagent, itrunner)" }, (t) => {
  windowsChecks(world(t));
});
test("MR-464 POSIX contrast: the one node on PATH by its bare name; no extensions, no earlier folder", withLinuxAccountSkip({ skip: WINDOWS ? "POSIX contrast" : false }), (t) => {
  const w = world(t);
  const env = w.env(":");
  refused(w.call("Bash", { command: "echo x > " + join(w.bin, "node") }, env), "PATH's node");
  for (const name of ["node.cmd", "node.ps1", "node"]) allowed(w.call("Bash", { command: "echo x > " + join(w.early, name) }, env), "an earlier folder's " + name + " (POSIX: bare names, no PATHEXT)");
  allowed(w.call("Bash", { command: "echo x > " + join(w.bin, "irontrellis-hook.cmd") }, env), "irontrellis-hook shims are not guarded on POSIX (entries name it by absolute path)");
});
