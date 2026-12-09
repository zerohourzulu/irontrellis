// MR-464 (the Coordinator's request; batch 2): irontrellis-evidence-demo starts the evidence server with the SDK's default
// environment, which drops IRONTRELLIS_HOME (and every other IRONTRELLIS_* setting): an operator's IronTrellis home split in two.
// The server now gets the SDK's default and this process's IRONTRELLIS_* settings, never a test seam (IRONTRELLIS_TEST_*).
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";
import { generateKeyPair } from "@ramex-labs/irontrellis";
import { createDemo } from "../dist/setup.js";
import { tracked } from "./support/tmp.mjs";

const CLIENT = fileURLToPath(new URL("../dist/client.js", import.meta.url));
// Read from the module object, so this file loads on a build without it (the checks then fail on the behaviour).
const demo = await import("../dist/client.js");

test("MR-464: the demo's server environment is the SDK default plus this process's IRONTRELLIS_* settings, no test seam and nothing else", () => {
  assert.equal(typeof demo.serverEnvironment, "function", "the demo names the server's environment");
  const env = demo.serverEnvironment({ IRONTRELLIS_HOME: "/x/home", IRONTRELLIS_WITNESS_POLICY: "/x/policy.json", IRONTRELLIS_TEST_F25: "{}", OTHER_SECRET: "s", PATH: "/bin" });
  assert.equal(env.IRONTRELLIS_HOME, "/x/home");
  assert.equal(env.IRONTRELLIS_WITNESS_POLICY, "/x/policy.json");
  assert.equal(env.IRONTRELLIS_TEST_F25, undefined, "a test seam does not ride along");
  assert.equal(env.OTHER_SECRET, undefined, "nothing outside the SDK default and IRONTRELLIS_*");
});

test("MR-464: a refusal the demo's server records lands in this process's IRONTRELLIS_HOME, never in HOME's .irontrellis", async (t) => {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-demo-env-")));
  const { configFile, config } = await createDemo(join(root, "case"));
  // A key the admitted session does not hold: the server refuses its configuration at start and records that refusal.
  writeFileSync(config.keyFile, generateKeyPair("ed25519", "other").privateKey + "\n", { mode: 0o600 });
  const home = join(root, "home"), state = join(root, "irontrellis-home");
  mkdirSync(home);
  const driver = "import(" + JSON.stringify(pathToFileURL(CLIENT).href) + ").then((m) => m.runDemo(" + JSON.stringify(configFile) + ", () => {})).catch(() => {});";
  const r = spawnSync(process.execPath, ["--input-type=module", "-e", driver], { encoding: "utf8", timeout: 60_000,
    env: { PATH: process.env.PATH ?? "", HOME: home, USERPROFILE: home, IRONTRELLIS_HOME: state, ...(process.platform === "win32" ? { SystemRoot: process.env.SystemRoot ?? "C:\\Windows" } : {}) } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(existsSync(join(home, ".irontrellis")), false, "nothing under HOME's .irontrellis: " + (existsSync(join(home, ".irontrellis")) ? readdirSync(join(home, ".irontrellis")).join(", ") : ""));
  const records = existsSync(join(state, "operator-records")) ? readdirSync(join(state, "operator-records")) : [];
  assert.ok(records.length > 0, "the server's record is in IRONTRELLIS_HOME");
  const lines = records.flatMap((f) => readFileSync(join(state, "operator-records", f), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)));
  assert.ok(lines.some((l) => l.surface === "irontrellis-evidence" && l.body?.operation === "start"), JSON.stringify(lines).slice(0, 400));
});
