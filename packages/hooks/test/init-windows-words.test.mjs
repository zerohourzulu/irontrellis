// init --verbose names what protects the state folder: the modes, or on Windows, where no mode exists, the folder's access list.
// Any host: process.platform reports "win32" in the child (the cli's support/as-win32.mjs). Build first (pnpm build).
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
const { tracked } = await import("./support/tmp.mjs");
const BIN = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
const AS_WIN32 = new URL("../../cli/test/support/as-win32.mjs", import.meta.url).href;

test("init --verbose on Windows says that the folder's access list decides, and no POSIX mode for the state folder", (t) => {
  const made = (name) => { const d = realpathSync(tracked(mkdtempSync(join(tmpdir(), name)))); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
  const project = made("irontrellis-initwin-"), home = made("irontrellis-initwin-home-");
  const r = spawnSync(process.execPath, [...(process.platform === "win32" ? [] : ["--import", AS_WIN32]), BIN, "init", "--agent", "claude-code", "--verbose"],
    { cwd: project, encoding: "utf8", timeout: 60_000, env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: home, HOME: home, USERPROFILE: home } });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const line = r.stdout.split("\n").find((l) => l.startsWith("state: "));
  assert.match(line ?? r.stdout, /session keys and handovers \(the folder's access list decides who can read them\)/);
  assert.doesNotMatch(r.stdout + r.stderr, /0700|0600/, "no step and no warning names a mode");
  assert.match(r.stdout, /history .* created \(owner key .*, its folder's access list decides who can read it; committed next owner key /);
});
