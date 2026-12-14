// Q3 through the CLI (Astra 20261213T020553Z): init --witness whose side-file policy cannot be written exits 4 with the real
// receipt (the history's last creation event and its position), the side-file outcome and the follow-on said as it is.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as core from "@ramex-labs/irontrellis";
import { runBounded } from "./support/bounded-child.mjs";
import { tracked } from "./support/tmp.mjs";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");

test("init --witness with the side file's lock taken (an empty lock): exit 4, the real receipt, the side-file outcome, the follow-on said", async (t) => {
  const w = await startFakeWitness({ name: "init-q3", seed: 94 });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-init-q3-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const file = join(dir, "history.jsonl");
  writeFileSync(file + ".witness.json.lock", ""); // as an rc.3.1 writer leaves it: never removed for its age
  const r = await runBounded(process.execPath, [BIN, "init", "--owner", "ops", "--witness", w.url, "--verifier-key", w.verifierKey, "--json"], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HISTORY: file } });
  assert.ok(existsSync(file), "guard: the history exists");
  assert.equal(r.code, 4, r.stdout + r.stderr);
  const out = JSON.parse(r.stdout);
  const context = out.error?.context ?? {};
  const state = core.openHistoryStore(file, { inspect: true, witness: false }).state();
  assert.equal(context.eventId, state.events.at(-1).id, "the real last creation event: " + r.stdout.slice(0, 600));
  assert.equal(context.position, state.head.position);
  assert.ok(context.findings.some((f) => f.sideFile?.publication === "unchanged" && f.sideFile?.acquired === false), "the side-file outcome is in the finding: " + JSON.stringify(context.findings));
  assert.equal(context.delivery?.followOnSubmit, "not run", JSON.stringify(context));
});
