// f25 X1 (MR-235 item 7): the automatic step's own cost, timed in process. Modes: "<n>" (n timed calls after a warm-up),
// "<n> keep <state> <dir>" (also keeps the briefed cache), "1 cold <state> <dir>" (a fresh process whose command ran with the
// step removed by the no-auto-step mutant: the one step of the process is timed). Prints {medianMs, p95Ms, maxMs, ops}.
import { performance } from "node:perf_hooks";
import fs from "node:fs"; import os from "node:os"; import { join } from "node:path";
// MR-418: imported by file URL (a bare Windows path is not a URL); the folder is only ever used for import().
const T = new URL("../../dist/", import.meta.url).href;
const dir = process.argv[3] === undefined ? fs.mkdtempSync(join(os.tmpdir(), "f25cost-")) : process.argv[5];
process.env.IRONTRELLIS_HOME = join(dir, "home"); process.env.IRONTRELLIS_HISTORY = join(dir, "h.jsonl");
const { main } = await import(T + "cli.js");
const { autoBriefingStep } = await import(T + "commands.js");
const trace = join(dir, "cost-trace-" + process.pid);
const io = { stdout: () => {}, stderr: () => {} };
if (process.argv[3] !== "cold") { await main(["init"], io); await main(["agent", "create", "a1"], io); }
process.env.IRONTRELLIS_TEST_F25 = JSON.stringify({ ...JSON.parse(process.env.IRONTRELLIS_TEST_F25 ?? "{}"), tty: true });
if (process.argv[3] === "cold") {
  // A fresh process whose command ran with the step removed (mutant no-auto-step on cli.js): the session is already briefed
  // (the cache is copied from a warm run), so this is the first and only step of the process, cold.
  fs.mkdirSync(process.env.IRONTRELLIS_HOME, { recursive: true, mode: 0o700 });
  fs.copyFileSync(process.argv[4], join(process.env.IRONTRELLIS_HOME, "operator-state.json"));
  await main(["status"], io);
} else {
  await main(["status"], io); // the sign-in: briefed
  await main(["status"], io); // the reader's state stays in the per-invocation slot
  if (process.argv[3] === "keep") fs.copyFileSync(join(process.env.IRONTRELLIS_HOME, "operator-state.json"), process.argv[4]);
}
const N = Number(process.argv[2] ?? 2000), t = [];
if (process.argv[3] !== "cold") for (let i = 0; i < 200; i++) await autoBriefingStep("status", io);
for (let i = 0; i < N; i++) { const s = performance.now(); await autoBriefingStep("status", io); t.push(performance.now() - s); }
t.sort((a, b) => a - b);
// One more call with the trace seam: what the ordinary path touched.
process.env.IRONTRELLIS_TEST_F25 = JSON.stringify({ ...JSON.parse(process.env.IRONTRELLIS_TEST_F25), trace });
await autoBriefingStep("status", io);
const ops = fs.existsSync(trace) ? [...new Set(fs.readFileSync(trace, "utf8").trim().split("\n").map((l) => JSON.parse(l).op))].join(",") : "";
fs.rmSync(trace, { force: true });
console.log(JSON.stringify({ runs: N, medianMs: t[Math.floor(N / 2)], p95Ms: t[Math.floor(N * 0.95)], maxMs: t[N - 1], ops }));
if (process.argv[3] === undefined) fs.rmSync(dir, { recursive: true, force: true });
