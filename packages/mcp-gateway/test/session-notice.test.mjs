// What a gateway prints on the last day of its sessions is a command that works then. Build first (pnpm -r build).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createDemoCase } from "../dist/demo.js";
import { shellWord } from "../dist/create-command.js";
import { sessionsEndNotice } from "../dist/session-notice.js";
import { homeEnv } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url)), HOUR = 3_600_000;

test("the renew command of the last day renews the sessions while they are in force; after their end it is the shorter one", async (t) => {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-lastday-"))), env = { ...process.env, ...homeEnv(root) }; t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const { configFile } = await createDemoCase(join(root, "case"), { mode: "per-call" }), now = Date.now(), soon = JSON.parse(sessionsEndNotice(now + HOUR, now, configFile)), ended = JSON.parse(sessionsEndNotice(now, now, configFile));
  const command = (line) => { const before = "Run irontrellis-mcp-gateway renew --config " + shellWord(configFile); assert.ok(line.nextStep.startsWith(before), line.nextStep); return line.nextStep.slice(before.length).split(" where the owner key is")[0].trim().split(" ").filter(Boolean); };
  assert.equal(soon.notice, "SESSIONS_END_SOON"); assert.equal(ended.notice, "SESSIONS_ENDED"); assert.deepEqual(command(ended), []);
  const run = (options) => spawnSync(process.execPath, [CLI, "renew", "--config", configFile, ...options], { encoding: "utf8", timeout: 60_000, env }), before = readFileSync(configFile, "utf8");
  const plain = run([]); assert.equal(plain.status, 2, plain.stdout); assert.match(plain.stderr, /still in force/); assert.equal(readFileSync(configFile, "utf8"), before, "contrast: without --fence nothing is renewed");
  const r = run(command(soon)); assert.equal(r.status, 0, r.stderr); assert.notEqual(readFileSync(configFile, "utf8"), before); assert.match(soon.nextStep, /ends the present sessions first, so wait until running calls have ended/);
});
