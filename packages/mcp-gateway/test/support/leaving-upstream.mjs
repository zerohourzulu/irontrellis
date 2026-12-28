// A demo upstream that ends at a chosen moment, while the file named first is there; without that file it stays. What the file says: nothing, it
// ends right after its answer to tools/list; "held", so too, and a program it started still holds its output; "answer", it ends before its answer
// to tools/call has come out, and a program it started writes that. It writes its process id into the second file before it ends (and the other
// program's into <second file>.holder). Then the upstream's own arguments.
import { spawn } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline";

const [leave, gone, ...args] = process.argv.slice(2), lists = new Set(), calls = new Set();
const upstream = spawn(process.execPath, args, { stdio: ["pipe", "pipe", "inherit"] });
upstream.on("exit", (code) => process.exit(code ?? 1));
createInterface({ input: process.stdin }).on("line", (line) => {
  const message = JSON.parse(line);
  if (message.method === "tools/list") lists.add(message.id);
  if (message.method === "tools/call") calls.add(message.id);
  upstream.stdin.write(line + "\n");
}).on("close", () => upstream.stdin.end());
const end = () => { writeFileSync(gone, String(process.pid)); process.exit(0); };
/** A program of its own that has this one's output; at most 20 seconds, so that no row leaves one for good. */
const holder = (code, ...more) => writeFileSync(gone + ".holder", String(spawn(process.execPath, ["-e", code, ...more], { stdio: ["ignore", "inherit", "ignore"], detached: true }).pid));
createInterface({ input: upstream.stdout }).on("line", (line) => {
  const id = JSON.parse(line).id, how = existsSync(leave) ? readFileSync(leave, "utf8") : undefined;
  if (how === "answer" && calls.has(id)) { holder('setTimeout(() => process.stdout.write(process.argv[1] + "\\n"), 700)', line); end(); }
  const last = lists.has(id) && how !== undefined && how !== "answer";
  if (last && how === "held") holder("setTimeout(() => {}, 20_000)");
  process.stdout.write(line + "\n", () => { if (last) end(); });
});
