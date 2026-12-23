// MR-464, MR-465: running hook entries the way each host runs them, on every OS the Windows runs use.
// - The hook route on Windows is the exec form: Claude Code starts <node> <launcher> claude-code <Event> with no shell. There is
//   no wrapper: a failure (a non-zero exit, or a node that cannot start) is refused by the host because install's PreToolUse
//   entry carries "onFailure": "block" (BLOCK_ON_FAILURE; the verified route requires it); the other events only warn.
// - The plugin route runs /bin/sh launch.sh. MR-473: it is NOT SUPPORTED on Windows in this release (MR-465's "needs Git Bash" is
//   superseded): under Git Bash launch.sh refuses guard events and gives other events a notice. pluginRoute() returns /bin/sh
//   off Windows; on Windows it asserts that refusal where a POSIX sh (Git Bash) exists, or the premise that none exists where it
//   does not (shOrPremise), records the limitation and returns undefined, so the caller leaves its plugin half out. posixSh()
//   finds Git for Windows' sh in its standard places and on PATH.
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { spawnSync } from "./spawn-guard.mjs";
import { join } from "node:path";

export const WINDOWS = process.platform === "win32";

/** A POSIX sh: /bin/sh off Windows; on Windows Git Bash's sh.exe (Program Files, Program Files (x86), the per-user install, PATH). */
export function posixSh(env = process.env) {
  if (!WINDOWS) return { sh: "/bin/sh", looked: ["/bin/sh"] };
  const roots = [env.ProgramFiles, env["ProgramFiles(x86)"], env.ProgramW6432, env.LOCALAPPDATA === undefined ? undefined : join(env.LOCALAPPDATA, "Programs")].filter((r) => typeof r === "string" && r !== "");
  const looked = [...new Set([...roots.flatMap((r) => [join(r, "Git", "bin", "sh.exe"), join(r, "Git", "usr", "bin", "sh.exe")]),
    ...(env.PATH ?? "").split(";").filter((d) => d !== "").map((d) => join(d, "sh.exe"))])];
  return { sh: looked.find((p) => existsSync(p)), looked };
}

/**
 * The sh for a plugin-route (launch.sh) half: returned when there is one. Without one (Windows, no Git Bash) the premise is
 * asserted (every place looked at holds no sh.exe) and the limitation recorded on the test; undefined is returned and the
 * caller leaves the plugin half out of this run.
 */
export function shOrPremise(t) {
  const { sh, looked } = posixSh();
  if (sh !== undefined) return sh;
  assert.ok(WINDOWS, "only Windows may lack a POSIX sh");
  for (const p of looked) assert.equal(existsSync(p), false, p);
  t.diagnostic("WINDOWS-LIMITATION (MR-465): the plugin route runs /bin/sh launch.sh; this host has no POSIX sh (Git Bash). Looked at: " + looked.join("; "));
  return undefined;
}

/**
 * MR-473 (c), as 1.0.0-rc.4 answers: launch.sh under the given sh refuses the tool call (PreToolUse, exit 2) and gives
 * SessionStart, Stop and SessionEnd a warning (exit 1). Each answer is one fixed line on standard error, and standard
 * output stays empty. The text depends on how the file is named, and both ways are checked:
 * - by its Windows path (C:\...): the text for an installation that cannot be verified;
 * - by its Git Bash path (/c/...): the text that names Windows.
 * Every call is bounded (60 s) and gets a scratch home, state and project. The caller gives no environment: rc.4 fixed
 * texts name no value from it.
 */
export function assertPluginRefusedOnWindows(sh, launch) {
  const root = mkdtempSync(join(tmpdir(), "mr473-"));
  try {
    const project = join(root, "project"), home = join(root, "home"); mkdirSync(project); mkdirSync(home);
    const env = { HOME: home, USERPROFILE: home, IRONTRELLIS_HOME: join(root, "state"), CLAUDE_PROJECT_DIR: project, PATH: "/usr/bin:/bin", ...(process.env.SystemRoot === undefined ? {} : { SystemRoot: process.env.SystemRoot }) };
    // 1.0.0-rc.4: launch.sh accepts only a path that starts with "/". A Windows path gets the refusal for an installation that
    // cannot be verified; the same file by its Git Bash path (/c/...) reaches the uname check, which names Windows. Either way
    // the tool call is refused (exit 2, nothing on standard output) and every other event is a warning (exit 1).
    const unsupported = "The IronTrellis plugin is unsupported on Windows. Use the hook route.\n";
    const answers = [[launch, { PreToolUse: "IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.\n",
      SessionStart: "IronTrellis needs a new hook installation for this account. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.\n",
      Stop: "IronTrellis could not verify the plugin installation.\n", SessionEnd: "IronTrellis could not verify the plugin installation.\n" }],
      [launch.replace(/^([A-Za-z]):/, (_, drive) => "/" + drive.toLowerCase()).replaceAll("\\", "/"), { PreToolUse: unsupported, SessionStart: unsupported, Stop: unsupported, SessionEnd: unsupported }]];
    assert.match(answers[1][0], /^\/[a-z]\//, "premise: the Git Bash path of launch.sh");
    for (const [path, texts] of answers) for (const [event, text] of Object.entries(texts)) {
      const r = spawnSync(sh, [path, event], { cwd: project, input: "{}", encoding: "utf8", env, timeout: 60_000 });
      assert.notEqual(r.error?.code, "ETIMEDOUT", "launch.sh " + event + " hung past 60 s");
      assert.deepEqual({ status: r.status, stdout: r.stdout, stderr: r.stderr }, { status: event === "PreToolUse" ? 2 : 1, stdout: "", stderr: text }, "launch.sh on Windows, " + event + ", started as " + path);
    }
  } finally { rmSync(root, { recursive: true, force: true }); }
}

/**
 * MR-473: the sh for a plugin-route half. POSIX: /bin/sh. Windows: the plugin route is not supported; with a POSIX sh the
 * refusal is asserted, without one the premise (shOrPremise); the limitation is recorded and undefined returned.
 */
export function pluginRoute(t, launch) {
  const sh = shOrPremise(t);
  if (!WINDOWS || sh === undefined) return sh;
  assertPluginRefusedOnWindows(sh, launch);
  t.diagnostic("WINDOWS-LIMITATION (MR-473): the plugin route is not supported on Windows in this release; launch.sh's refusal and notices were asserted under " + sh);
  return undefined;
}

/** The hook route's entry as the host runs it: POSIX, install's /bin/sh wrapper (program); Windows, the exec form (no shell). */
export function runHookEntry(program, node, launcher, event, options) {
  // MR-473: bounded; a hang fails the calling test and names the entry instead of stalling the run.
  const r = WINDOWS ? spawnSync(node, [launcher, "claude-code", event], { encoding: "utf8", input: "{}", timeout: 60_000, ...options })
    : spawnSync("/bin/sh", ["-c", program(node, launcher) + " claude-code " + event], { encoding: "utf8", input: "{}", timeout: 60_000, ...options });
  assert.notEqual(r.error?.code, "ETIMEDOUT", "the hook entry (" + event + ") hung past " + (options?.timeout ?? 60_000) / 1000 + " s");
  return r;
}

/**
 * A hook-route failure the host refuses: POSIX, the wrapper's exit 2; Windows, the exec form failing (a non-zero exit, or a
 * node that cannot start) on an event install's entry blocks on (blockOnFailure: BLOCK_ON_FAILURE from the package).
 */
export function assertFailureRefused(r, event, blockOnFailure, label) {
  if (!WINDOWS) { assert.equal(r.status, 2, label + ": " + (r.stderr ?? "")); return; }
  assert.ok(blockOnFailure.includes(event), label + ": install's " + event + " entry blocks on a failure");
  assert.ok(r.error !== undefined || (r.status !== 0 && r.status !== null), label + ": the exec form fails (exit " + r.status + ", " + (r.error?.code ?? "started") + ")");
}
