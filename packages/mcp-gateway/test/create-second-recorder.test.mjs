// TWO-GATEWAYS-4: `create --history --agent --record-calls` for a second agent on one history. The history has one place for a
// folder of recorded calls; the second case is refused before anything is signed, and its agent's name stays free.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { createLocalAttemptOwner, createLocalDomain, openHistoryStore } from "@ramex-labs/irontrellis";
import { homeEnv } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url)), SERVER = fileURLToPath(new URL("./support/notes-server.mjs", import.meta.url));
const NOTES = [{ name: "add_note", description: "Adds a note.", inputSchema: { type: "object", properties: { title: { type: "string" } } } }];

test("a second case with recorded calls on one history is refused before anything is signed; without --record-calls it is made", async (t) => {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-second-recorder-"))), home = tracked(mkdtempSync(join(tmpdir(), "it-second-recorder-home-")));
  t.after(() => { for (const d of [root, home]) rmSync(d, { recursive: true, force: true, maxRetries: 10 }); });
  const says = join(root, "says.json"), history = join(root, "shared.jsonl");
  writeFileSync(says, JSON.stringify({ tools: NOTES }));
  (await createLocalAttemptOwner({ domain: createLocalDomain(), owner: "owner", controller: "owner", now: Date.now, historyFile: history })).close();
  const create = (name, options) => spawnSync(process.execPath, [CLI, "create", join(root, name), "--server", "notes", "--history", history, "--agent", name, ...options, "--", process.execPath, SERVER, says],
    { encoding: "utf8", timeout: 120_000, env: { ...getDefaultEnvironment(), ...homeEnv(home) }, cwd: root });
  const agents = () => { const store = openHistoryStore(history, { inspect: true, witness: false }); try { return [...store.state().agents.keys()]; } finally { store.close(); } };

  const first = create("first", ["--record-calls"]);
  assert.equal(first.status, 0, first.stderr);
  const before = readFileSync(history, "utf8");

  const second = create("second", ["--record-calls"]);
  assert.equal(second.status, 2, second.stdout + second.stderr);
  const line = JSON.parse(second.stderr.trim().split("\n").at(-1));
  assert.equal(second.stdout, "");
  assert.equal(second.stderr, JSON.stringify(line) + "\n", "one line, and nothing else");
  assert.equal(line.status, "REFUSED");
  assert.equal(line.detail, "this history already keeps the recorded calls of another gateway, and it has one place for them. Make this case without --history, so that it gets a history of its own, or without --record-calls. Nothing was created.");
  assert.doesNotMatch(JSON.stringify(line), /STORAGE_ID_MISMATCH/);
  assert.equal(readFileSync(history, "utf8"), before, "nothing was signed");
  assert.ok(!existsSync(join(root, "second")), "no folder is left");
  assert.ok(!agents().includes("second"), "the name is still free");

  const plain = create("second", []);
  assert.equal(plain.status, 0, plain.stderr);
  assert.ok(agents().includes("second"));
});
