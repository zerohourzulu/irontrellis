/** The notice before the sessions end: with the renew command it says what renewing early does; the manual path and the later notices do not. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { shellWord } from "../dist/create-command.js";
import { homeEnv } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";
import { notCurrentNotice, sessionsEndNotice } from "../dist/session-notice.js";
const HOUR = 3_600_000, NOW = 1_800_000_000_000, FILE = "/case/gateway.json";
const EARLY = / then restart the MCP client\. It ends the present sessions first, so wait until running calls have ended\. This warning changes nothing\. Before expiry, the owner should finish waiting jobs and plan a restart\. Early renewal requires --fence and ends other current sessions for both agents too\.$/;
const both = (at) => ({ agent: { at, retired: false }, gateway: { at, retired: false } });

test("sessions that end soon: the renew step also says what an early renewal ends", () => {
  const n = JSON.parse(sessionsEndNotice(NOW + HOUR, NOW, FILE, both(NOW + HOUR)));
  assert.equal(n.notice, "SESSIONS_END_SOON"); assert.match(n.nextStep, /^Run irontrellis-mcp-gateway renew --config \/case\/gateway\.json --fence /); assert.match(n.nextStep, EARLY);
});

test("contrast: the step by hand and the notices after the end stay as they were", () => {
  const texts = [sessionsEndNotice(NOW + HOUR, NOW, undefined, both(NOW + HOUR)), sessionsEndNotice(NOW - HOUR, NOW, FILE, both(NOW - HOUR)), notCurrentNotice(FILE)({ reason: "RUNTIME_NOT_CURRENT" })];
  for (const text of texts) assert.doesNotMatch(JSON.parse(text).nextStep, /This warning changes nothing/);
});

for (const [when, ago] of [["still in force", 0], ["ended in the meantime", 2 * HOUR]]) test("sessions that end soon, without their single ends: the printed command works, the sessions " + when, async (t) => {
  const { planCase, discoverTools, writeCase } = await import("../dist/create-case.js");
  const root = tracked(mkdtempSync(join(tmpdir(), "it-early-"))), says = join(root, "says.json"), home = join(root, "home");
  mkdirSync(home); t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  writeFileSync(says, JSON.stringify({ tools: [{ name: "add_note", description: "Adds a note.", inputSchema: { type: "object", properties: {} } }] }));
  const plan = planCase({ directory: join(root, "case"), server: "notes", command: process.execPath, args: [fileURLToPath(new URL("./support/notes-server.mjs", import.meta.url)), says], lastsMs: HOUR });
  const { configFile } = await writeCase(plan, await discoverTools(plan), () => Date.now() - ago), n = JSON.parse(sessionsEndNotice(NOW + HOUR, NOW, configFile));
  assert.equal(n.notice, "SESSIONS_END_SOON"); assert.ok(n.nextStep.startsWith(`Run irontrellis-mcp-gateway renew --config ${shellWord(configFile)} --fence where the owner key is`), n.nextStep); assert.match(n.nextStep, EARLY);
  const r = spawnSync(process.execPath, [fileURLToPath(new URL("../dist/cli.js", import.meta.url)), "renew", "--config", configFile, "--fence"], { encoding: "utf8", timeout: 60_000, env: { ...getDefaultEnvironment(), ...homeEnv(home) } });
  assert.equal(r.status, 0, r.stdout + r.stderr); assert.match(r.stdout, /worker:1 -> worker:2/);
});
