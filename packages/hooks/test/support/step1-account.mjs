// Mac checkout fixtures only. The harness can create several projects without
// ever selecting a project home in the parent process.
import assert from "node:assert/strict";
import { spawnSync } from "./spawn-guard.mjs";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import * as seams from "#test-seams";
import { homeEnv } from "./home-env.mjs";

export function macProjectHome(root) {
  assert.equal(seams.SEAMS_LIVE, true);
  const user = seams.makeAccountHomeForChild(root);
  return { user, home: join(user, ".irontrellis") };
}

export function macAccountEnvironment(p, env) {
  assert.equal(process.platform, "darwin");
  assert.equal(seams.SEAMS_LIVE, true);
  assert.equal(env.IRONTRELLIS_TEST_RUN === "with-test-seams-v1", true);
  assert.ok(env.NODE_OPTIONS?.split(/\s+/).includes("--conditions=irontrellis-test"));
  const preload = new URL("./step1-account-preload.mjs", import.meta.url);
  preload.searchParams.set("home", p.user);
  // The front already passes its environment to both the worker and helper.
  const child = { ...env, NODE_OPTIONS: `--import=${preload.href} ${env.NODE_OPTIONS}` };
  // Setup and later readers must both use the fixture's profile and history.
  for (const key of ["CLAUDE_CONFIG_DIR", "CODEX_HOME", "IRONTRELLIS_HISTORY"]) delete child[key];
  return child;
}

/**
 * `init`, then the account's approval of the project AS IT IS THEN (the checkout publisher). Options (MR-586 AC-05): what a test
 * must have in the project file is written BEFORE the approval, because the account approves the file's bytes
 * (src/guard-account-policy.ts approvedHookConfig: the digest of the text) and a file edited afterward is refused.
 *   configure(config)  the project file's parsed content after `init`; what it returns is written back (JSON.stringify).
 *   failOpen           the approval records fail-open, as "install --fail-open" does in the operator's own terminal (only the
 *                      account's value takes effect; support/account-home.mjs publish, through mac-account-republish.mjs).
 * With neither, exactly the two steps it always ran.
 */
export function prepareMacProject(p, bin, init, { configure, failOpen = false, captured = {} } = {}) {
  const env = macAccountEnvironment(p, {
    ...process.env, ...homeEnv(p.user), IRONTRELLIS_HOME: p.home, NO_COLOR: "1",
  });
  const history = join(p.root, "history.jsonl");
  const publish = fileURLToPath(new URL("./step1-account-publish.mjs", import.meta.url));
  const republish = fileURLToPath(new URL("./mac-account-republish.mjs", import.meta.url));
  const hostFolder = join(p.dir, { "claude-code": ".claude", codex: ".codex", cursor: ".cursor" }[p.agent] ?? ".claude");
  // Setup is synchronous and outside the measured processes. Explicit history
  // keeps the fresh account directory available for exclusive creation.
  for (const [name, argv] of [
    ["init", () => [bin, ...init, "--history", history]],
    ["publish", () => {
      if (configure !== undefined) {
        const path = join(p.dir, "irontrellis-hook.json");
        writeFileSync(path, JSON.stringify(configure(JSON.parse(readFileSync(path, "utf8")))));
      }
      // captured (MR-586 round 6, b44653c0): values the install would capture from the operator's environment, IRONTRELLIS_HOME
      // for one: the account record then names THAT folder as the state home (src/guard-account.ts:154), not <home>/.irontrellis.
      return failOpen === true || Object.keys(captured).length > 0
        ? [republish, p.agent, JSON.stringify({ failOpen: failOpen === true, hostFolder: existsSync(hostFolder), stateHome: existsSync(p.home), captured })]
        : [publish, p.agent];
    }],
  ]) {
    const args = argv(); // lazily: the project file is edited after init has ended and before the approval starts
    const result = spawnSync(process.execPath, args, {
      cwd: p.dir, env, stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", timeout: 120_000,
    });
    if (result.error || result.status !== 0) {
      const reason = result.error?.message ?? result.signal ?? `exit ${result.status}`;
      assert.fail([`Mac checkout ${name} failed (${p.agent}), ${reason}`,
        `stdout: ${result.stdout ?? ""}`, `stderr: ${result.stderr ?? ""}`].join("\n"));
    }
  }
  return history;
}
