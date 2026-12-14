import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import { tracked } from "./tmp.mjs";

// Shared by the witness side-file lock tests that run writer processes (crash, platform and outcome cases).
export const NEW = new URL("../../src/witness-state.ts", import.meta.url).href;
const CHILD = fileURLToPath(new URL("./witness-lock-child.mjs", import.meta.url));
const GATES = new URL("./fs-gates.mjs", import.meta.url).href;
const { witnessStatePathFor } = await import("../../src/witness-state.ts");
export const ORIGIN = "w1.example";
export function setup(prefix = "irontrellis-wlock2-") {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), prefix))));
  const statePath = witnessStatePathFor(join(dir, "history.jsonl"));
  return { dir, statePath, lockPath: statePath + ".lock", observer: join(dir, "observer.log") };
}
/** One writer process (support/witness-lock-child.mjs) with fs gate `rules`; killed past `boundMs`. */
export function start(ws, id, spec = {}, rules = [], module = NEW, gate = {}) {
  const full = { id, dir: ws.dir, module, statePath: ws.statePath, lockPath: ws.lockPath, observer: ws.observer, ...spec };
  const env = { ...process.env, W1_FSGATE: JSON.stringify({ id, observer: ws.observer, lockPath: ws.lockPath, statePath: ws.statePath, rules, ...gate }) };
  const cp = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", "--import", GATES, CHILD, JSON.stringify(full)], { env, stdio: ["ignore", "ignore", "pipe"] });
  const begun = performance.now();
  const bound = setTimeout(() => cp.kill("SIGKILL"), spec.boundMs ?? 20000);
  const ended = new Promise((resolve) => cp.on("exit", (code, signal) => { clearTimeout(bound); resolve({ code, signal, ms: performance.now() - begun }); }));
  const resultFile = join(ws.dir, id + ".result.json");
  return { cp, ended, inside: join(ws.dir, id + ".inside"), result: () => (existsSync(resultFile) ? JSON.parse(readFileSync(resultFile, "utf8")) : { ok: false, code: "NO_RESULT" }) };
}
export async function until(condition, what, ms = 15000) {
  const end = Date.now() + ms;
  while (!condition()) { if (Date.now() > end) throw new Error("timed out waiting for " + what); await sleep(5); }
}
export const show = (value) => JSON.stringify(value);
