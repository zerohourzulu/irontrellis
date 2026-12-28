// MR-483 item 4 (the premise re-check of the MR-481 hooks table): rows whose "absent" rested on statSync's ENOENT. stat
// follows links, so ENOENT also means "a symbolic link whose target is missing", which is something at the name. In
// hooks/src/setup.ts presentOrRefuse (install's settings file, init's config) and hooks/src/guarded-paths.ts configNameAt (the
// extraction-target rule) a dangling link read as absent: install and init wrote over the link, and an extraction into
// a folder holding a dangling .claude link was allowed. Now lstat decides: a dangling link refuses (named) or counts as
// there. The fixed code has no platform branch (Node's lstat reports Windows symbolic links and junctions as links), so
// these POSIX arms reach it; Windows evidence comes from the r-runs. Red first at a0ef71ee; contrasts: a name that is
// genuinely missing still reads as absent.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs";
// MR-586 C: macOS, one private checkout account home bound in this process (support/mac-account.mjs), so that the product's own account lookup answers for the calls this file makes in its own process. Linux: nothing is bound; the rows that need it are named skips.
import { boundCheckoutAccount } from "./support/mac-account.mjs";
boundCheckoutAccount();
const here = fileURLToPath(new URL(".", import.meta.url));
const setup = await import("../dist/setup.js");
const { protection } = await import("../dist/protect.js");
const { CONFIG_FILE } = await import("../dist/config.js");
const { PROTOCOLS } = await import("../dist/protocols/index.js");
const { homeEnv } = await import("./support/home-env.mjs");
// MR-464: this process's own home is a folder the test made, never the real profile.
const PROCESS_HOME = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr483-home-")));
Object.assign(process.env, homeEnv(PROCESS_HOME));
process.on("exit", () => fs.rmSync(PROCESS_HOME, { recursive: true, force: true }));
const claudeCode = PROTOCOLS["claude-code"];
const launcher = resolve(here, "../bin/irontrellis-hook.mjs");
const SKIP = process.platform === "win32" && "a symbolic link needs the symlink privilege on Windows: the r-runs carry the Windows evidence";

function scratch(t) {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr483-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
const linkState = (p) => { const s = fs.lstatSync(p, { throwIfNoEntry: false }); return s === undefined ? "absent" : s.isSymbolicLink() ? `link -> ${fs.readlinkSync(p)}` : s.isFile() ? "file" : "other"; };
const initOptions = (root, project) => ({ protocol: claudeCode, project, history: "history.jsonl", stateHome: join(root, "state"), owner: undefined, controller: undefined, agentId: undefined,
  roleId: undefined, allow: [], expiresAt: Date.now() + 86_400_000, force: false, acceptSameUserRisk: false, now: () => Date.now() });

test("MR-483 setup.ts install: a settings file that is a dangling symbolic link is not written over; refused, named", { skip: SKIP }, (t) => {
  const root = scratch(t), project = join(root, "project"), settings = join(project, ".claude", "settings.json");
  fs.mkdirSync(join(project, ".claude"), { recursive: true });
  fs.symlinkSync(join(root, "dotfiles", "settings.json"), settings);
  const before = linkState(settings);
  let refusal;
  try { setup.install(claudeCode, project, `${process.execPath} ${launcher}`, true, { exec: [process.execPath, launcher] }); } catch (error) { refusal = error; }
  assert.equal(linkState(settings), before, "the link is kept (a0ef71ee: replaced by a new settings file)");
  assert.equal(refusal?.message, `the settings file ${settings} is a symbolic link whose target is missing; nothing was written: fix the link or remove it, then run the command again`);
});
test("MR-483 setup.ts install, contrast: a settings file that is genuinely missing is written", { skip: SKIP }, (t) => {
  const root = scratch(t), project = join(root, "project"), settings = join(project, ".claude", "settings.json");
  fs.mkdirSync(project, { recursive: true });
  setup.install(claudeCode, project, `${process.execPath} ${launcher}`, true, { exec: [process.execPath, launcher] });
  assert.equal(linkState(settings), "file");
});

test("MR-483 setup.ts init: a config that is a dangling symbolic link is not written over; refused, named, nothing created", { skip: SKIP }, async (t) => {
  const root = scratch(t), project = join(root, "project"), config = join(project, CONFIG_FILE);
  fs.mkdirSync(project, { recursive: true, mode: 0o700 });
  fs.symlinkSync(join(root, "elsewhere", CONFIG_FILE), config);
  const before = linkState(config);
  let refusal;
  try { await setup.init(initOptions(root, project)); } catch (error) { refusal = error; }
  assert.equal(linkState(config), before, "the link is kept (a0ef71ee: a history was made and a new config written over the link)");
  assert.equal(fs.existsSync(join(project, "history.jsonl")), false, "no history was created");
  assert.equal(refusal?.message, `the config ${config} is a symbolic link whose target is missing; nothing was written: fix the link or remove it, then run the command again`);
});

test("MR-483 protect.ts extraction target: a dangling .claude link in the folder counts as a configuration name (refused)", withLinuxAccountSkip({ skip: SKIP }), async (t) => {
  const root = scratch(t), project = join(root, "project");
  fs.mkdirSync(project, { recursive: true, mode: 0o700 });
  const result = await setup.init(initOptions(root, project));
  const env = { HOME: join(root, "home"), IRONTRELLIS_HOME: join(root, "state"), PATH: process.env.PATH };
  fs.mkdirSync(env.HOME, { recursive: true });
  const into = join(root, "elsewhere");
  fs.mkdirSync(into, { recursive: true });
  fs.symlinkSync(join(root, "gone", ".claude"), join(into, ".claude"));
  const verdict = protection(result.config, "Bash", { command: `tar -xf ${join(root, "a.tar")} -C ${into}` }, project, env);
  assert.ok(verdict !== undefined, "refused (a0ef71ee: the dangling link read as no .claude, and the extraction was allowed)");
  assert.ok(verdict.reason.includes("a folder holding Claude Code's configuration or IronTrellis state"), verdict.reason);
});
