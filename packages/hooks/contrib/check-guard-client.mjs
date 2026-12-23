// Unsupported development code. Observations from a matching checkout
// never install, enable or invoke a hook.
import { execFileSync } from "node:child_process";
import { accessSync, constants, readFileSync, realpathSync, statSync } from "node:fs";
import { dirname, isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";

const unsupported = "HOOKS_LAUNCHER_UNSUPPORTED. IronTrellis 1.0.0-rc.4 does not include a C client. Reinstall the ordinary hook.";
function requireCheck(ok, why) {
  if (!ok) throw new Error(why);
}
const pair = "check the installed hooks package and both launchers";
const clock = "time budget could not be established";
const descriptors = "the native input feeder cannot list its open file descriptors";

export function observeClient(checker, fallback) {
  requireCheck(typeof checker === "string" && isAbsolute(checker), "use the absolute path to the compiled check");
  requireCheck(typeof fallback === "string" && isAbsolute(fallback), "set IRONTRELLISD_FALLBACK to the installed hook");
  const ordinary = realpathSync(fallback);
  const root = dirname(dirname(ordinary));
  const local = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  requireCheck(pkg.name === "@ramex-labs/irontrellis-hooks" && pkg.version === local.version &&
    ordinary === join(root, "bin/irontrellis-hook.mjs"), pair);
  for (const name of ["bin/guard-events.mjs", "dist/start.js", "dist/front.js", "dist/worker.js",
    "dist/guard-clock.js", "dist/guard-input-frame.js"]) {
    const file = join(root, name);
    requireCheck(statSync(file).isFile(), pair);
    accessSync(file, constants.R_OK);
  }
  const first = process.hrtime.bigint(), wall = Date.now();
  let line;
  try {
    line = execFileSync(checker, [ordinary], {
      stdio: ["ignore", "pipe", "ignore"], encoding: "ascii", env: {}, timeout: 5000, maxBuffer: 512,
    });
  } catch (err) {
    if (err?.status === 4) throw new Error(descriptors);
    throw new Error(err?.status === 2 ? clock : err?.status === 3 ? pair : "could not run the native check");
  }
  const last = process.hrtime.bigint(), end = Date.now();
  const fields = /^(\S+) (darwin|linux) (arm64|x64) (\d+) (\d+) (\d+)\n$/.exec(line);
  requireCheck(fields && fields[1] === pkg.version && fields[2] === process.platform && fields[3] === process.arch, pair);
  const [, , , , a, b, ms] = fields;
  requireCheck(first <= BigInt(a) && BigInt(a) <= BigInt(b) && BigInt(b) <= last &&
    wall <= Number(ms) && Number(ms) <= end, clock);
  const key = [pkg.version, process.platform, process.arch, process.version, process.versions.uv].join("/");
  return Object.freeze({ key, clocks: "available", pair: "matched", qualified: false });
}

// Installation is unavailable on every platform, before probing a file,
// invoking a compiler or running a development check.
export function checkClient() {
  throw new Error(unsupported);
}

if (isAbsolute(process.argv[1] ?? "") && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  console.error(unsupported);
  process.exitCode = 1;
}
