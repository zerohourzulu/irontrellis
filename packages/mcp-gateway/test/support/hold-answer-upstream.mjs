// A demo upstream whose answer to tools/call is held until the test lets it go. Arguments: the file it writes once the
// upstream has answered the call, the file it waits for, then the upstream's own arguments. What a test writes into the second
// file's name with ".say" goes to the gateway as it is, while the answer is held. That file goes first: a line that is not JSON makes the
// gateway end this program at once.
import { spawn } from "node:child_process";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline";

const [called, release, ...args] = process.argv.slice(2), calls = new Set();
const upstream = spawn(process.execPath, args, { stdio: ["pipe", "pipe", "inherit"] });
upstream.on("exit", (code) => process.exit(code ?? 1));
createInterface({ input: process.stdin }).on("line", (line) => {
  const message = JSON.parse(line);
  if (message.method === "tools/call") calls.add(message.id);
  upstream.stdin.write(line + "\n");
}).on("close", () => upstream.stdin.end());
createInterface({ input: upstream.stdout }).on("line", (line) => {
  if (!calls.has(JSON.parse(line).id)) { process.stdout.write(line + "\n"); return; }
  writeFileSync(called, "");
  const timer = setInterval(() => { if (existsSync(release + ".say")) { const say = readFileSync(release + ".say"); rmSync(release + ".say"); process.stdout.write(say); } else if (existsSync(release)) { clearInterval(timer); process.stdout.write(line + "\n"); } }, 10);
});
