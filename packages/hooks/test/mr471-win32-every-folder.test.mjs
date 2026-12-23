// MR-471 (Astra at 4202564b, HIGH 1): every resolver stops at its own place (cmd: its current folder, then PATHEXT order per
// folder; PowerShell: its own command order; CreateProcess: .exe; npm's shims), so the guard stops nowhere: every candidate name
// (each PATHEXT extension, .ps1, the bare name) of node and irontrellis-hook is guarded in EVERY PATH folder, and in the project
// folder (cmd's current folder). A PATH that holds a relative or empty entry, or a PATHEXT element outside ".<letters, digits>",
// cannot be read in full: a write, move, copy or delete whose TARGET is a file called node or irontrellis-hook (any extension) is
// then UNCHECKABLE_INPUT; running node or irontrellis-hook never is. An empty PATH entry is skipped, as Windows skips it.
// Every Windows name and the ";" separator are the forced platform's.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { protection, validateConfig } from "../dist/index.js";
import { tracked } from "./support/tmp.mjs";
import { homeEnv } from "./support/home-env.mjs"; import { LINUX_ACCOUNT_SKIP, withLinuxAccountSkip } from "./support/linux-account-skip.mjs"; import { FORCED_WIN32_ARM, FORCED_WIN32_SKIP } from "./support/forced-win32-skip.mjs";
// MR-586 C: macOS, one private checkout account home bound in this process (support/mac-account.mjs), so that the product's own account lookup answers for the calls this file makes in its own process. Linux: nothing is bound; the rows that need it are named skips.
import { boundCheckoutAccount } from "./support/mac-account.mjs";
boundCheckoutAccount();

const WINDOWS = process.platform === "win32";
const RUNTIME = /^protected: (a folder holding )?the interpreter or launcher the IronTrellis guard runs with\. /;
const UNCHECKABLE = (why) => "protected: " + why + ", so IronTrellis cannot tell which files a bare node or irontrellis-hook runs, so IronTrellis cannot check all of what the call touches";

async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
/** PATH: A (node.cmd, irontrellis-hook.ps1), B (node.exe, irontrellis-hook.cmd), C (empty): a resolver may stop in A or in B. */
function world(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "mr471-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "project"), a = join(root, "a"), b = join(root, "b"), c = join(root, "c");
  for (const d of [join(project, ".claude"), a, b, c]) mkdirSync(d, { recursive: true });
  for (const [dir, name] of [[a, "node.cmd"], [a, "irontrellis-hook.ps1"], [b, "node.exe"], [b, "irontrellis-hook.cmd"]]) writeFileSync(join(dir, name), "@rem stand-in\r\n");
  const config = validateConfig({ history: join(root, "state", "h.jsonl"), owner: "o", agentId: "claude-code", policy: { sideEffecting: [], readOnly: [] } }, join(project, "irontrellis-hook.json"));
  const env = (extra = {}) => ({ ...homeEnv(join(root, "home")), CODEX_HOME: join(root, "codex-home"), PATH: [a, b, c].join(";"), ...extra });
  const call = (command, e = env()) => protection(config, "Bash", { command }, project, e);
  const write = (file_path, e = env()) => protection(config, "Write", { file_path, content: "x" }, project, e);
  return { root, project, a, b, c, env, call, write };
}
const show = (p) => JSON.stringify(p)?.slice(0, 300);
const refused = (p, label) => { assert.equal(p?.code, "PROTECTED_PATH", label + ": " + show(p)); assert.match(p.reason, RUNTIME, label); };
const uncheckable = (p, why, label) => { assert.equal(p?.code, "UNCHECKABLE_INPUT", label + ": " + show(p)); assert.equal(p.reason, UNCHECKABLE(why), label); };
const allowed = (p, label) => assert.equal(p, undefined, label + ": " + show(p));
const oddExt = (e) => "PATHEXT holds " + JSON.stringify(e) + ", which is not an extension IronTrellis can name";

function windowsChecks(w) {
  // Both endpoints, and every other candidate in every folder, existing or not, for both programs.
  for (const [dir, name] of [[w.a, "node.cmd"], [w.b, "node.exe"], [w.a, "irontrellis-hook.ps1"], [w.b, "irontrellis-hook.cmd"], [w.c, "node.bat"], [w.c, "irontrellis-hook"], [w.b, "node.ps1"], [w.a, "irontrellis-hook.exe"]]) {
    refused(w.call("echo x > " + join(dir, name)), name + " in " + dir);
  }
  refused(w.call("echo x > " + join(w.project, "node.cmd")), "the project folder (cmd looks in its current folder first)");
  refused(w.call("echo x > " + join(w.project, "irontrellis-hook.bat")), "the project folder, irontrellis-hook");
  allowed(w.call("node notes.txt"), "a command that runs node is not a write to the project's node");
  allowed(w.call("echo x > " + join(w.project, "node.ps1")), "PowerShell does not run from its current folder");
  allowed(w.call("echo x > " + join(w.b, "notes.txt")), "another file in a PATH folder");
  // PATH or PATHEXT that cannot be read in full (a relative PATH entry, an odd PATHEXT element): a write whose target is any file
  // named node or irontrellis-hook is inconclusive; other files are not, and RUNNING node or irontrellis-hook never is.
  const cases = [["PATH holds the relative entry " + JSON.stringify("bin"), w.env({ PATH: [w.a, "bin"].join(";") })],
    [oddExt("EXE"), w.env({ PATHEXT: ".COM;EXE" })], [oddExt(""), w.env({ PATHEXT: ".COM;;.EXE" })],
    [oddExt(".E*"), w.env({ PATHEXT: ".COM;.E*" })], [oddExt(".a\\b"), w.env({ PATHEXT: ".COM;.a\\b" })]];
  for (const [why, env] of cases) {
    for (const target of [join(w.root, "elsewhere", "node.cmd"), join(w.root, "elsewhere", "NODE"), join(w.root, "x", "irontrellis-hook.weird")]) {
      uncheckable(w.call("echo x > " + target, env), why, why + ": " + target);
      uncheckable(w.write(target, env), why, why + ": Write " + target);
    }
    allowed(w.call("echo x > " + join(w.root, "elsewhere", "notes.txt"), env), why + ": a file with another name stays allowed");
    for (const command of ["node x.js", "node --version", "npx tsc", "irontrellis-hook statusline", "cat node.cmd"]) allowed(w.call(command, env), why + ": " + command + " runs or reads, names no target");
  }
  // MR-471 (b), NAMED CHANGE (was UNCHECKABLE in the first MR-471 cut): an empty PATH entry (";;", a trailing ";") is skipped, as
  // Windows skips it: the normal decision (a file outside the PATH folders is allowed; the PATH folders' candidates refused).
  for (const env of [w.env({ PATH: w.a + ";;" + w.b }), w.env({ PATH: w.a + ";" })]) {
    allowed(w.call("echo x > " + join(w.root, "elsewhere", "node.cmd"), env), "an empty PATH entry: no folder, nothing uncertain");
    refused(w.call("echo x > " + join(w.a, "node.exe"), env), "an empty PATH entry: the real folders stay guarded");
  }
  // MR-471 (a): a trailing ";" AND a relative entry: ordinary calls stay allowed; a write to a node file is inconclusive.
  const mixed = w.env({ PATH: [w.a, "rel\\bin", w.b, ""].join(";") }), why = "PATH holds the relative entry " + JSON.stringify("rel\\bin");
  for (const command of ["node x.js", "npx tsc", "git status"]) allowed(w.call(command, mixed), "mixed PATH: " + command);
  allowed(w.write(join(w.project, "src", "app.js"), mixed), "mixed PATH: Write src/app.js");
  uncheckable(w.write(join(w.root, "x", "node.cmd"), mixed), why, "mixed PATH: Write C:\\x\\node.cmd");
  allowed(w.call("echo x > " + join(w.root, "elsewhere", "node.cmd"), w.env({ PATH: undefined })), "no PATH at all: no folder, nothing uncertain");
}

test("MR-471 forced win32: node and irontrellis-hook are guarded in every PATH folder and the project; a PATH or PATHEXT that cannot be read in full is UNCHECKABLE for those names", { skip: FORCED_WIN32_SKIP }, async (t) => {
  const w = world(t);
  await asPlatform("win32", () => windowsChecks(w));
});
test("MR-471 real Windows: the same, with this host's drive paths", { skip: WINDOWS ? false : "real-Windows arm: runs on the Windows hosts (itagent, itrunner)" }, (t) => {
  windowsChecks(world(t));
});
test("MR-471 POSIX contrast: PATH's node by its bare name only; a relative PATH entry changes nothing", withLinuxAccountSkip({ skip: WINDOWS ? "POSIX contrast" : false }), (t) => {
  const w = world(t);
  const env = w.env({ PATH: [w.a, "bin", w.b].join(":") });
  allowed(w.call("echo x > " + join(w.a, "node.cmd"), env), "no PATHEXT on POSIX");
  allowed(w.call("echo x > " + join(w.root, "elsewhere", "node"), env), "a relative PATH entry is not uncertain on POSIX");
});
