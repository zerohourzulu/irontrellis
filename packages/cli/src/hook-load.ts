/** Doctor's local import check. Neither the project nor its settings
 * supply an executable, import specifier, environment or working directory. */
import { spawnSync } from "node:child_process";
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, realpathSync, writeSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, sep } from "node:path";
import { pathToFileURL } from "node:url";

const here = realpathSync(import.meta.filename);
const cli = dirname(dirname(here));
const packages = dirname(cli);
const packageName = "@ramex-labs/irontrellis-hooks";
const launchers = ["bin/irontrellis-hook.mjs", "bin/irontrellis-hook-client.mjs"];

// Keep the probe's own imports limited to built-ins. Resolving Core here
// could read package.json before this check or fail before the child can
// report which Hooks module failed to load.
function readManifest(path: string): { name?: unknown; version?: unknown; private?: unknown } | undefined {
  if (!lstatSync(path).isFile()) return undefined;
  // The path can change after lstat. Open without waiting and check the
  // same descriptor we read, even when the original file was regular.
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0));
  try {
    if (!fstatSync(fd).isFile()) return undefined;
    return JSON.parse(readFileSync(fd, "utf8"));
  } finally { closeSync(fd); }
}

function sibling(): string | undefined {
  if (basename(packages) === "node_modules" && basename(cli) === "irontrellis") return join(packages, packageName);
  if (basename(packages) !== "packages" || basename(cli) !== "cli") return undefined;
  try {
    const root = readManifest(join(dirname(packages), "package.json"));
    if (root?.private === true && root.name === "irontrellis-workspace") return join(packages, "hooks");
  } catch { /* No development workspace. */ }
  return undefined;
}

function matchingVersion(root: string): string | null {
  if (realpathSync(root) !== root) return null;
  const hooks = readManifest(join(root, "package.json"));
  if (hooks === undefined) return null;
  const current = readManifest(join(cli, "package.json"));
  return current?.name === "irontrellis" && typeof current.version === "string" && current.version.length > 0 &&
    hooks?.name === packageName && hooks.version === current.version ? hooks.version : null;
}

export function adjacentHooksVersion(): string | null {
  try {
    const root = sibling();
    return root ? matchingVersion(root) : null;
  } catch { return null; }
}

function contains(directory: string, path: string): boolean {
  const part = relative(directory, path);
  return !isAbsolute(part) && part !== ".." && !part.startsWith(".." + sep);
}

// These are imports of the two launchers, including the worker's CLI.
// Do not invoke any of their entry points, read settings or contact a guard.
const modules = [
  ["hook-launch.mjs", "launch", "launchClient"],
  ["bin/guard-events.mjs", "frontIsOn", "isGuardEvent"],
  ["dist/start.js", "startStep"],
  ["dist/front.js", "runFront", "runNodeFront"],
  ["dist/cli.js", "main"],
  ["dist/worker.js", "runMarked"],
  ["dist/load-failure.js", "loadFailureReply"],
  ["dist/state-paths.js", "defaultStateHome"],
  ["dist/guard-clock.js", "nodeClientEntry"],
  ["dist/guard-node-route.js", "prepareNodeTool"],
] as const;

function cause(error: unknown): string {
  const code = (error as NodeJS.ErrnoException | null)?.code;
  if (typeof code === "string" && /^(?:E[A-Z0-9_]{1,63})$/.test(code)) return code;
  if (error instanceof SyntaxError) return "SyntaxError";
  if (error instanceof TypeError) return "TypeError";
  if (error instanceof ReferenceError) return "ReferenceError";
  if (error instanceof RangeError) return "RangeError";
  return "Error";
}

// Only the child enters this function. Send fixed labels and error
// classes on a separate descriptor. Discard all module output.
async function probe(): Promise<void> {
  const note = (word: string): void => { writeSync(3, word + "\n"); };
  try {
    const root = sibling();
    if (!root) return note("!NO_SIBLING");
    note("package.json");
    if (!matchingVersion(root)) return note("!UNVERIFIED");
    for (const folder of ["bin", "dist"]) {
      note(folder + "/");
      if (!lstatSync(join(root, folder)).isDirectory()) return note("!NOT_DIRECTORY");
    }
    for (const relative of modules.map(([name]) => name)) {
      note(relative);
      if (!lstatSync(join(root, relative)).isFile()) return note("!NOT_FILE");
    }
    for (const [relative, ...required] of modules) {
      note(relative);
      const loaded = await import(pathToFileURL(join(root, relative)).href);
      if (required.some(name => typeof loaded[name] !== "function")) return note("!MISSING_EXPORT");
    }
    note("OK");
  } catch (error) { note("!" + cause(error)); }
}

export type HookLoad = Readonly<{ root: string; result: "ok" | "unverified" }> |
  Readonly<{ root: string; result: "failed"; file: string; cause: string }>;

/** A CLI without an adjacent Hooks package can still check a history.
 * Host settings can only qualify which paths the report calls unverified. */
export function checkHookLoad(excluded: readonly string[] | undefined): HookLoad | undefined {
  const root = sibling();
  if (!root) return undefined;
  const unverified = { root, result: "unverified" } as const;
  try {
    const stat = lstatSync(root, { throwIfNoEntry: false });
    if (!stat) return undefined;
    if (!stat.isDirectory() || !excluded?.length || excluded.some(dir => contains(dir, root) || contains(dir, cli))) return unverified;
    if (!matchingVersion(root)) return unverified;
  } catch { return unverified; }
  let file = "bin/";
  try {
    const end = performance.now() + 5000;
    const options = { cwd: cli, env: {}, windowsHide: true, killSignal: "SIGKILL" as const, maxBuffer: 8192 };
    const left = (): number => Math.max(0, Math.floor(end - performance.now()));
    if (!lstatSync(join(root, file)).isDirectory()) return { root, result: "failed", file, cause: "NOT_DIRECTORY" };
    for (file of launchers) {
      const target = join(root, file);
      if (!lstatSync(target).isFile()) return { root, result: "failed", file, cause: "NOT_FILE" };
      const timeout = left();
      if (!timeout) return { root, result: "failed", file, cause: "ETIMEDOUT" };
      const syntax = spawnSync(process.execPath, ["--check", target], { ...options, timeout, stdio: "ignore" });
      if (syntax.error || syntax.status !== 0) return { root, result: "failed", file,
        cause: syntax.error ? cause(syntax.error) : "SYNTAX_CHECK_FAILED" };
    }
    file = "dist/";
    const timeout = left();
    if (!timeout) return { root, result: "failed", file, cause: "ETIMEDOUT" };
    const child = spawnSync(process.execPath, [here], {
      ...options, timeout, stdio: ["ignore", "ignore", "ignore", "pipe"], encoding: "utf8",
    });
    const lines = String(child.output?.[3] ?? "").trimEnd().split("\n");
    const last = lines.at(-1) ?? "";
    file = [...lines].reverse().find(line => ["package.json", "bin/", "dist/"].includes(line) ||
      modules.some(([name]) => name === line)) ?? "dist/";
    if (!child.error && child.status === 0) {
      if (last === "OK") return { root, result: "ok" };
      if (last === "!UNVERIFIED") return { root, result: "unverified" };
    }
    return { root, result: "failed", file, cause: child.error ? cause(child.error)
      : /^![A-Za-z0-9_]{1,64}$/.test(last) ? last.slice(1) : "IMPORT_INCOMPLETE" };
  } catch (error) {
    return { root, result: "failed", file, cause: cause(error) };
  }
}

// Keep the CLI import graph synchronous for CommonJS consumers. Only the
// dedicated child starts the probe. Its parent requires the final OK record.
if (process.argv[1] === here) {
  void probe().catch(() => { process.exitCode = 1; });
}
