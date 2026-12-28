// STORE-1 (leftover-temporary.test.mjs): loaded with --import before the worker. It gives the temporary files a killed process
// left beside the history this process's own pid, as in a container, where every command is process 1.
import { readdirSync, renameSync } from "node:fs";
import { basename, dirname, join } from "node:path";

const history = process.argv[2], dir = dirname(history), prefix = basename(history) + ".head.tmp-";
let count = 0;
for (const name of readdirSync(dir)) {
  if (!name.startsWith(prefix)) continue;
  renameSync(join(dir, name), join(dir, prefix + process.pid + name.slice(name.indexOf("-", prefix.length))));
  count += 1;
}
process.stderr.write("LEFTOVER RENAMED " + count + "\n");
