// A demo upstream that stops answering. Arguments: the file it writes its process id into, one line for each start; the control file; then the
// upstream's own arguments. The control file holds JSON: "list": the starts (1, 2, ...) that hang at the question for the tool list, for good
// and with the whole program, as a server in an endless loop does; "call": for so many milliseconds the first call keeps the whole program busy
// before its work is done; "late": for so many milliseconds it does
// nothing at each question for the tool list, then answers it; "down": the program ends at once; "tools": the names that
// it lists itself instead of its upstream;
// "swallow": it does nothing with a call, and a notice that this call is cancelled gets no answer ("none") or an error at once ("error").
// With "call", "order" says how the lines that waited reach the upstream: "apart" (or nothing): the call alone, the rest after its answer;
// "together": the call and the notice that it is cancelled in one piece, as on a loaded machine. An upstream made with the SDK then does the
// work and gives that call no answer.
import { spawn } from "node:child_process";
import { appendFileSync, readFileSync } from "node:fs";
import { createInterface } from "node:readline";

const [starts, controlFile, ...args] = process.argv.slice(2);
const control = () => { try { return JSON.parse(readFileSync(controlFile, "utf8")); } catch { return {}; } };
if (control().down) process.exit(3);
appendFileSync(starts, process.pid + "\n");
const start = readFileSync(starts, "utf8").trim().split("\n").length, busy = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const upstream = spawn(process.execPath, args, { stdio: ["pipe", "pipe", "inherit"] });
upstream.on("close", (code) => process.exit(code ?? 1));
/** The call that kept the program busy, and the lines that wait for its answer or for its cancellation. */
let first, called = false;
const release = () => { const { lines } = first; first = undefined; for (const line of lines) pass(line); };
createInterface({ input: upstream.stdout }).on("line", (line) => {
  process.stdout.write(line + "\n");
  if (first?.order === "apart" && JSON.parse(line).id === first.id) release();
});
function pass(line) {
  const { id, method, params } = JSON.parse(line), { list, late, call, order = "apart", swallow, tools } = control();
  if (swallow !== undefined && method === "tools/call") return;
  if (swallow !== undefined && method === "notifications/cancelled") { if (swallow === "error") process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: params.requestId, error: { code: 0, message: "Request cancelled" } }) + "\n"); return; }
  // At most 30 seconds, so that no row leaves one for good.
  if (method === "tools/list" && list?.includes(start)) { busy(30_000); process.exit(4); }
  if (method === "tools/list" && late > 0) busy(late);
  if (method === "tools/list" && tools !== undefined) { process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id, result: { tools: tools.map((name) => ({ name, inputSchema: { type: "object" } })) } }) + "\n"); return; }
  if (method === "tools/call" && !called && start === 1 && call > 0) { called = true; busy(call); first = { id, order, line, lines: [] }; if (order === "together") return; }
  upstream.stdin.write(line + "\n");
}
createInterface({ input: process.stdin }).on("line", (line) => {
  if (first === undefined) { pass(line); return; }
  const { method, params } = JSON.parse(line);
  if (first.order === "together" && method === "notifications/cancelled" && params.requestId === first.id) { upstream.stdin.write(first.line + "\n" + line + "\n"); release(); } else first.lines.push(line);
}).on("close", () => upstream.stdin.end());