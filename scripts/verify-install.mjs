#!/usr/bin/env node
/**
 * Install verification: build, pack every publishable package with pnpm, and install the tarballs
 * in fresh projects OUTSIDE the workspace, the way a user would, then run what the READMEs say.
 *
 *   node scripts/verify-install.mjs [--keep] [--skip-build] [--no-python] [--json <file>] [--verbose]
 *                                   [--upstream-registry <url>] [--tarballs <dir>] [--no-account-preview]
 *                                   [--confirmed-install --disposable-account-home <home>]
 *
 * Hooks on macOS and Linux (MR-545 addendum 12). Every run keeps the package, version, help, quickstart-preparation and
 * read-only preview checks on each route (npm project, pnpm project, global prefix), and shows that each way of finding the
 * CLI (node_modules/.bin, npx, pnpm exec, PATH) starts the packed command: section "discover". Finding the CLI installs no
 * hook: without the entry `install --write` records, a host event is refused, and the run checks that too.
 * `--confirmed-install` adds section "events": on a DISPOSABLE account, for each package layout and each host (Claude Code,
 * Codex, Cursor; project and user scope), a real `install --write` confirmed by typing the product's phrase on a real
 * pseudo-terminal (no seam, no bypass), real hook calls through the entry it wrote with the decision checked, the refusal
 * paths on the real account file, and `install --remove`. It writes to the account's own home (~/.irontrellis/guard,
 * ~/.claude, ~/.codex, ~/.cursor), so it refuses to start unless `--disposable-account-home` names this account's home, HOME
 * is that home, the home is not under /Users (never a Mac account), the account is not root, and no host session is around
 * it. `--no-account-preview` skips the previews (they read the account home); a skipped row fails the verdict, as always.
 *
 * `--tarballs <dir>` verifies tarballs packed earlier (one `<name>-<version>.tgz` per publishable package, as
 * `pnpm pack` names them) instead of building and packing: the release workflow packs once, verifies those files
 * with this mode and publishes exactly them (.github/workflows/release.yml). The sha512 of every verified tarball is
 * printed (and written to --json), so the log shows what was verified.
 *
 * Third-party tooling is pinned: the MCP SDK, TypeScript and @types/node the consumer projects install are the
 * versions in pnpm-lock.yaml (exact, never a range); the optional peers our packages declare are
 * installed as declared (an exact version) or, for a "^X.Y.Z" range, at the package's exact devDependency and, in a
 * separate project, at the floor X.Y.Z; and the workspace's `overrides` (pnpm-workspace.yaml) apply in every consumer; and the Python build frontend, backend and twine come from
 * scripts/requirements-release.txt (exact versions with hashes, `pip install --require-hashes`).
 *
 * Steps (each one row of the PASS/FAIL table printed at the end; exit 1 when any row fails):
 *   1. `pnpm -r build`, then `pnpm pack` of every publishable package into a temporary directory.
 *   2. Tarball checks, publint-style, by reading the tarballs themselves: the allowed file set
 *      (dist, README, LICENSE, NOTICE and what `files` lists, including ES modules and `.d.mts`
 *      declarations at the root of a package shipped without a build step; no tests, sources, keys
 *      or secrets),
 *      LICENSE equal to the repository's, NOTICE beginning with it, sizes, `workspace:*` rewritten to the packed
 *      version, `exports` (every target present, `types` first, `default` last), `bin` (packed,
 *      `#!/usr/bin/env node`, executable), `engines`, no install scripts, MCP `server.json` in step
 *      with the package, and every import in dist/ (or in root ES modules) resolvable (relative files
 *      present, bare specifiers declared as dependencies and, for our own packages, exported).
 *   3. npm consumer installing the tarball FILES only (the scoped registry is pointed at a dead
 *      port, so nothing of ours can come from npm): one copy of the core, from its tarball;
 *      `npm ls` clean; every bin's --help and --version; ESM import and require() of every public
 *      subpath; `tsc --noEmit` of a consumer importing every subpath that publishes declarations
 *      (module/moduleResolution nodenext and bundler, skipLibCheck off); the README quickstarts (core JS block, CLI, witness,
 *      hooks, MCP gateway, evidence server); the CLI end to end (init with and without a witness
 *      started from its tarball, writes, verify, status, owner rotate-key with pre-rotation,
 *      witness add/status/sync); `irontrellis-hook`: the README quickstart's preparation, its documented install lines and
 *      the read-only install preview, then CLI discovery (node_modules/.bin, `npx --no-install irontrellis-hook`, npx);
 *      with --confirmed-install, realistic Claude Code, Codex and Cursor payloads through the entry a typed
 *      `install --write` recorded; the MCP gateway and evidence servers driven by a real
 *      `@modelcontextprotocol/client` over stdio, in the 2025 era and at protocol revision 2026-07-28.
 *   4. A throwaway local registry that serves only the packed tarballs (anything else is
 *      redirected to the upstream registry) for: a pnpm consumer (strict node_modules: an
 *      undeclared dependency fails here; `workspace:*` must resolve to the packed core); the
 *      README install commands run verbatim (`npm install -g …@next`, `npm install …@next`,
 *      `npx irontrellis@next demo`); `npm i -g <cli tarball>` into a temporary prefix.
 *   5. Python: build the source distribution and wheel. With the pinned tools, build the wheel
 *      from the source distribution and run twine check --strict. Check both archives. In a fresh
 *      environment, install the wheel and check the expected refusals for three format-2 histories
 *      and a format-2 witness receipt. In another environment, install from the source distribution,
 *      verify a format-1 history and check that the CLI's format-2 history is refused.
 *
 * Deterministic: fixed ids and inputs, ports chosen by the OS, fresh npm/pnpm caches inside the
 * temporary directory. Everything is written under one temporary directory, removed at the end
 * (and on SIGINT/SIGTERM) unless --keep; every child process is killed. POSIX only (Linux, macOS).
 */
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { builtinModules } from "node:module";
import { tmpdir, userInfo } from "node:os";
import { delimiter, dirname, join, posix, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { hooksPackage } from "./hooks-release.mjs";
import { PTY_DRIVER, confirmedInstallRefusals } from "./verify-install-confirmed.mjs";
import { gunzipSync } from "node:zlib";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PACKAGES = join(ROOT, "packages");

// ------------------------------------------------------------------ options

const USAGE = `usage: node scripts/verify-install.mjs [--keep] [--skip-build] [--no-python] [--json <file>] [--verbose] [--upstream-registry <url>] [--tarballs <dir>] [--no-account-preview] [--confirmed-install --disposable-account-home <home>]

  --keep                  keep the temporary directory (its path is printed) instead of removing it
  --skip-build            do not run pnpm -r build first (dist/ must be current)
  --no-python             skip the Python sdist/wheel checks
  --json <file>           also write the results as JSON
  --verbose               print each command as it runs
  --upstream-registry <u> where the local registry sends everything that is not ours (default https://registry.npmjs.org)
  --tarballs <dir>        verify the tarballs in <dir> (one per publishable package) instead of building and packing
  --no-account-preview    do not run the read-only install previews (they read this account's ~/.irontrellis/guard); those rows are SKIP
  --confirmed-install     also run real, typed-confirmation installs, hook calls and removals in this account's own home
                          (macOS and Linux hooks, MR-545). Only on a disposable test account: needs the next option
  --disposable-account-home <home>
                          states that the account whose home is <home> is disposable; must be exactly this account's home,
                          equal to HOME, and not under /Users
`;
const OPT = { keep: false, skipBuild: false, python: true, json: undefined, verbose: false, upstream: "https://registry.npmjs.org", tarballs: undefined, accountPreview: true, confirmed: false, disposableHome: undefined };
{
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--keep") OPT.keep = true;
    else if (arg === "--skip-build") OPT.skipBuild = true;
    else if (arg === "--no-python") OPT.python = false;
    else if (arg === "--verbose") OPT.verbose = true;
    else if (arg === "--json" && argv[i + 1]) OPT.json = resolve(argv[++i]);
    else if (arg === "--upstream-registry" && argv[i + 1]) OPT.upstream = argv[++i].replace(/\/+$/, "");
    else if (arg === "--tarballs" && argv[i + 1]) { OPT.tarballs = resolve(argv[++i]); OPT.skipBuild = true; }
    else if (arg === "--no-account-preview") OPT.accountPreview = false;
    else if (arg === "--confirmed-install") OPT.confirmed = true;
    else if (arg === "--disposable-account-home" && argv[i + 1]) OPT.disposableHome = argv[++i]; // compared as given, never resolved
    else if (arg === "--help" || arg === "-h") { process.stdout.write(USAGE); process.exit(0); }
    else { process.stderr.write(`unknown argument ${arg}\n${USAGE}`); process.exit(2); }
  }
}
if (process.platform === "win32") { console.error("verify-install runs on Linux and macOS only"); process.exit(2); }

// The confirmed-install mode writes into the account's own home. Refuse, before anything is created or run, unless the
// caller has said the account is disposable and it is plainly not a person's Mac account. No option relaxes any of these
// (scripts/verify-install-confirmed.mjs holds the rule; its test covers it without ever starting the mode).
if (OPT.confirmed || OPT.disposableHome !== undefined) {
  const account = userInfo();
  let realHome;
  try { realHome = realpathSync(account.homedir); } catch { realHome = undefined; }
  const why = confirmedInstallRefusals(OPT, { homedir: account.homedir, uid: account.uid, realUid: process.getuid?.(), effectiveUid: process.geteuid?.(), realHome }, process.env, process.platform);
  if (why.length > 0) {
    console.error(`verify-install --confirmed-install REFUSED; nothing was created, run or written:\n  ${why.join("\n  ")}`);
    process.exit(2);
  }
}

// ------------------------------------------------------------------ temporary directory, children, cleanup

if (!relative(ROOT, realpathSync(tmpdir())).startsWith("..")) { console.error(`the temporary directory ${tmpdir()} is inside the workspace; set TMPDIR elsewhere`); process.exit(2); }
const TMP = mkdtempSync(join(realpathSync(tmpdir()), "irontrellis-verify-install-"));
const dirs = {
  tarballs: join(TMP, "tarballs"), extract: join(TMP, "extract"), npmCache: join(TMP, "npm-cache"), pnpmStore: join(TMP, "pnpm-store"),
  pnpmCache: join(TMP, "pnpm-cache"), home: join(TMP, "irontrellis-home"), tmp: join(TMP, "tmp"), offline: join(TMP, "offline"),
};
for (const dir of Object.values(dirs)) mkdirSync(dir, { recursive: true });

const children = new Set();
const servers = new Set();
const killTree = (child, signal = "SIGKILL") => {
  try { process.kill(-child.pid, signal); } catch { try { child.kill(signal); } catch { /* gone */ } }
};
/** Short folders for Unix sockets whose path under TMP would pass the socket limit (removed with TMP). */
const socketDirs = [];
let cleaned = false;
function cleanup() {
  if (cleaned) return;
  cleaned = true;
  for (const child of children) killTree(child);
  for (const server of servers) { try { server.closeAllConnections?.(); server.close(); } catch { /* closed */ } }
  if (!OPT.keep) for (const dir of [TMP, ...socketDirs]) { try { rmSync(dir, { recursive: true, force: true, maxRetries: 3 }); } catch (error) { console.error(`could not remove ${dir}: ${error.message}`); } }
}
process.on("exit", cleanup);
for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(signal, () => { console.error(`\n${signal}: cleaning up`); cleanup(); process.exit(130); });

// The environment every child gets: the caller's, minus anything that could steer npm/pnpm or
// IronTrellis toward the workspace or the user's own state (proxy and CA settings are kept).
const KEEP_NPM_CONFIG = /^npm_config_(https?_proxy|proxy|no_?proxy|cafile|ca|strict_ssl|userconfig)$/i;
const BASE_ENV = (() => {
  const env = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (/^npm_/i.test(key) && !KEEP_NPM_CONFIG.test(key)) continue;
    if (/^(pnpm_|PNPM_|IRONTRELLIS_|INIT_CWD$|COREPACK_)/.test(key)) continue;
    if (key === "__proto__") continue;
    env[key] = value;
  }
  return Object.assign(env, {
    NO_COLOR: "1", FORCE_COLOR: "0", CI: env.CI ?? "1", TMPDIR: dirs.tmp, IRONTRELLIS_HOME: dirs.home,
    npm_config_update_notifier: "false", npm_config_fund: "false", npm_config_audit: "false", npm_config_cache: dirs.npmCache,
    npm_config_loglevel: "warn", PIP_DISABLE_PIP_VERSION_CHECK: "1", PYTHONDONTWRITEBYTECODE: "1",
  });
})();
const envWith = (binDirs = [], extra = {}) => ({ ...BASE_ENV, PATH: [...binDirs, BASE_ENV.PATH].join(delimiter), ...extra });

const tail = (text, lines = 12) => text.trim().split("\n").slice(-lines).join("\n");
const shown = (command, args) => [command, ...args].map((a) => (/[\s"'$]/.test(a) ? JSON.stringify(a) : a)).join(" ").replaceAll(TMP, "$TMP");

/** Run a command; resolves { code, stdout, stderr } when the exit code is in `codes`, rejects otherwise. */
function run(command, args = [], { cwd = TMP, env = BASE_ENV, input, timeout = 120_000, codes = [0] } = {}) {
  if (OPT.verbose) console.log(`    $ ${shown(command, args)}${cwd === TMP ? "" : `   (in ${cwd.replaceAll(TMP, "$TMP")})`}`);
  return new Promise((resolveRun, reject) => {
    const child = spawn(command, args, { cwd, env, stdio: ["pipe", "pipe", "pipe"], detached: true });
    children.add(child);
    let stdout = "", stderr = "", timedOut = false;
    child.stdout.setEncoding("utf8").on("data", (chunk) => { stdout += chunk; });
    child.stderr.setEncoding("utf8").on("data", (chunk) => { stderr += chunk; });
    child.stdin.on("error", () => { /* the child may exit before reading its input */ });
    const timer = setTimeout(() => { timedOut = true; killTree(child); }, timeout);
    child.on("error", (error) => { clearTimeout(timer); children.delete(child); reject(new Error(`${shown(command, args)}: ${error.message}`)); });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      children.delete(child);
      if (timedOut) return reject(new Error(`${shown(command, args)} timed out after ${timeout / 1000}s\n${tail(stderr || stdout)}`));
      if (!codes.includes(code)) return reject(new Error(`${shown(command, args)} exited ${code ?? signal} (expected ${codes.join("/")})\n${tail(stderr || stdout)}`));
      resolveRun({ code, stdout, stderr });
    });
    child.stdin.end(input ?? "");
  });
}

/** Start a long-running process and wait for a line on stderr or stdout that `ready` accepts. */
function start(command, args, { cwd = TMP, env = BASE_ENV, ready, timeout = 30_000 }) {
  if (OPT.verbose) console.log(`    $ ${shown(command, args)} &`);
  return new Promise((resolveStart, reject) => {
    const child = spawn(command, args, { cwd, env, stdio: ["ignore", "pipe", "pipe"], detached: true });
    children.add(child);
    let buffer = "", settled = false, log = "";
    const exited = new Promise((resolveExit) => child.on("close", (code, signal) => { children.delete(child); resolveExit({ code, signal }); }));
    const onData = (chunk) => {
      log += chunk;
      buffer += chunk;
      let index;
      while ((index = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, index);
        buffer = buffer.slice(index + 1);
        const value = settled ? undefined : ready(line);
        if (value !== undefined) { settled = true; clearTimeout(timer); resolveStart({ child, value, exited, log: () => log }); }
      }
    };
    child.stdout.setEncoding("utf8").on("data", onData);
    child.stderr.setEncoding("utf8").on("data", onData);
    const timer = setTimeout(() => { if (!settled) { settled = true; killTree(child); reject(new Error(`${shown(command, args)} not ready after ${timeout / 1000}s\n${tail(log)}`)); } }, timeout);
    exited.then(({ code, signal }) => { if (!settled) { settled = true; clearTimeout(timer); reject(new Error(`${shown(command, args)} exited ${code ?? signal} before it was ready\n${tail(log)}`)); } });
  });
}

// ------------------------------------------------------------------ results

const results = [];
async function check(section, name, fn, ready = true, skipped = "a step it needs failed") {
  const started = Date.now();
  let status = "PASS", detail = "";
  if (!ready) { status = "SKIP"; detail = skipped; }
  else {
    try { detail = (await fn()) ?? ""; } catch (error) { status = "FAIL"; detail = String(OPT.verbose && !(error instanceof CheckError) ? error?.stack ?? error : error?.message ?? error); }
  }
  const ms = Date.now() - started;
  results.push({ section, name, status, ms, detail: String(detail).replaceAll(TMP, "$TMP") });
  const first = String(detail).replaceAll(TMP, "$TMP").split("\n");
  console.log(`${status.padEnd(4)}  ${section.padEnd(8)} ${name}  (${(ms / 1000).toFixed(1)}s)${first[0] ? `  ${first[0]}` : ""}`);
  if (status === "FAIL") for (const line of first.slice(1, 16)) console.log(`        ${line}`);
  return status === "PASS";
}
class CheckError extends Error {}
const fail = (message) => { throw new CheckError(message); };
const expect = (condition, message) => { if (!condition) fail(message); };
const problems = (list, ok) => { if (list.length) fail(list.join("\n")); return ok; };
const parseJson = (text, what) => { try { return JSON.parse(text); } catch { return fail(`${what} is not JSON: ${tail(text, 4)}`); } };

// ------------------------------------------------------------------ tarballs

/** Read a .tgz without a tar binary: [{ path, mode, size, data }] for regular files. */
function readTarGz(file) {
  const buffer = gunzipSync(readFileSync(file));
  const entries = [];
  let offset = 0, paxPath, longName;
  while (offset + 512 <= buffer.length) {
    const header = buffer.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break;
    const str = (start, length) => { const bytes = header.subarray(start, start + length); const end = bytes.indexOf(0); return bytes.subarray(0, end < 0 ? length : end).toString("utf8"); };
    const octal = (start, length) => parseInt(str(start, length).trim() || "0", 8);
    let name = str(0, 100);
    const mode = octal(100, 8), size = octal(124, 12), type = str(156, 1) || "0";
    const prefix = str(257, 6).startsWith("ustar") ? str(345, 155) : "";
    if (prefix) name = `${prefix}/${name}`;
    const data = buffer.subarray(offset + 512, offset + 512 + size);
    offset += 512 + Math.ceil(size / 512) * 512;
    if (type === "x") { paxPath = /(?:^|\n)\d+ path=([^\n]*)\n/.exec(data.toString("utf8"))?.[1]; continue; }
    if (type === "g") continue;
    if (type === "L") { longName = data.toString("utf8").replace(/\0[\s\S]*$/, ""); continue; }
    if (paxPath !== undefined) { name = paxPath; paxPath = undefined; }
    if (longName !== undefined) { name = longName; longName = undefined; }
    if (type === "0" || type === "\0") entries.push({ path: name, mode: mode & 0o7777, size, data: Buffer.from(data) });
    else if (type !== "5") entries.push({ path: name, mode, size, type, data: Buffer.alloc(0) });
  }
  return entries;
}
const sha512 = (buffer) => `sha512-${createHash("sha512").update(buffer).digest("base64")}`;
const sha1 = (buffer) => createHash("sha1").update(buffer).digest("hex");
const tarballName = (name, version) => `${name.replace(/^@/, "").replace("/", "-")}-${version}.tgz`;
const pep440 = (version) => version.replace(/-(alpha|a)\.?(\d+)$/, "a$2").replace(/-(beta|b)\.?(\d+)$/, "b$2").replace(/-rc\.?(\d+)$/, "rc$1");

const rootManifest = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
const LICENSE = readFileSync(join(ROOT, "LICENSE"));
const NOTICE = readFileSync(join(ROOT, "NOTICE"));
const workspace = readdirSync(PACKAGES, { withFileTypes: true })
  .filter((entry) => entry.isDirectory() && existsSync(join(PACKAGES, entry.name, "package.json")))
  .map((entry) => ({ dir: join(PACKAGES, entry.name), manifest: JSON.parse(readFileSync(join(PACKAGES, entry.name, "package.json"), "utf8")) }))
  .filter(({ manifest }) => manifest.private !== true);
const byName = new Map(workspace.map((pkg) => [pkg.manifest.name, pkg]));
const VERSION = workspace[0]?.manifest.version;
const packed = new Map(); // name -> { file, integrity, shasum, manifest, files: Map(path -> entry) }

const ALWAYS = /^(package\.json|README\.md|LICENSE|NOTICE|dist\/.+\.(js|mjs|d\.ts|d\.mts|js\.map))$/;
// Root ES modules: packages shipped without a build step list `*.mjs` and `*.d.mts` in `files` (and then need no dist/).
const OPTIONAL = [
  { entry: "bin", pattern: /^bin\/[^/]+\.(mjs|js)$/ }, { entry: "bin", only: "@ramex-labs/irontrellis-hooks", pattern: /^bin\/guard-events\.d\.mts$/ }, { entry: "server.json", pattern: /^server\.json$/ }, { entry: "docs", pattern: /^docs\/[^/]+\.md$/ },
  { entry: "*.mjs", pattern: /^[^/]+\.mjs$/ }, { entry: "*.d.mts", pattern: /^[^/]+\.d\.mts$/ },
  { entry: "LICENSING.md", pattern: /^LICENSING\.md$/ }, { entry: "THIRD-PARTY-NOTICES.md", pattern: /^THIRD-PARTY-NOTICES\.md$/ },
  { entry: "known-issues.json", pattern: /^known-issues\.json$/ },
];
const rootModules = (manifest) => (manifest.files ?? []).includes("*.mjs") && (manifest.files ?? []).includes("*.d.mts");
// TEST-SEAMS-01: the condition under which the test-only seams and subpaths resolve, and the subpaths allowed to be test-only.
const TEST_CONDITION = "irontrellis-test";
const TEST_ONLY_EXPORTS = new Set(["@ramex-labs/irontrellis/internal-format1", "@ramex-labs/irontrellis/test-seams"]);
const testOnlyExport = (target) => typeof target === "object" && target !== null && JSON.stringify(Object.keys(target)) === JSON.stringify([TEST_CONDITION]);
const FORBIDDEN = [
  [/(^|\/)(test|tests|__tests__|fixtures?)\//, "test files"], [/\.test\.|\.spec\./, "test files"], [/(^|\/)src\/|(?<!\.d)\.ts$/, "TypeScript sources"],
  [/\.tsbuildinfo$|(^|\/)tsconfig[^/]*\.json$/, "build config"], [/(^|\/)\.(env|npmrc|git|DS_Store)/, "dotfiles"], [/\.(pem|key|p12|pfx|tgz)$|\.owner-(next-)?key[^/]*\.json$|witness-key\.json$|\.sessions\//, "keys or archives"],
  [/(^|\/)history\.jsonl/, "a history"],
];
const SECRETS = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, "a PEM private key"], [/"privateKey"\s*:\s*"(0x)?[0-9a-fA-F]{64}"/, "an inline private key"],
  [/\bitw_[A-Za-z0-9_-]{43}\b/, "a witness admin token"], [/\bnpm_[A-Za-z0-9]{36}\b/, "an npm token"], [/\bgh[pousr]_[A-Za-z0-9]{36}\b/, "a GitHub token"],
  [/\bAKIA[0-9A-Z]{16}\b/, "an AWS key id"], [/\bpypi-[A-Za-z0-9_-]{50,}/, "a PyPI token"],
];
// Unpacked bytes; everything else 1.5 MB. Core 9 MB from the release after 1.0.0-rc.2.3 (Coordinator ruling 5 Nov 2026):
// Rekor anchoring with timestamps, the signed refusal count, the 2.2 upgrade and the reader-race fix grew core from
// 7.04 MB (1.0.0-rc.2.3) to 8.06 MB; 4.9 MB of it is source maps with inlineSources. Revisit for 1.0. (Before: 8 MB, when
// format 2 grew the engine source 24,703 → 34,182 lines, 6.67 MB at 1.0.0-rc.2; KNOWN-ISSUES.)
// Core 10 MB and the CLI (`irontrellis`) 2 MB from 1.0.0-rc.3 (Coordinator ruling 9 Nov 2026, option (iii)): the source maps
// inline the TypeScript source (inlineSources), so stack traces and adopters' bundlers resolve every file without our
// shipping src/; measured on 9 Nov at 3.26 MB of core's 9.33 MB and 0.60 MB of the CLI's 1.78 MB. The growth after 1.0.0-rc.2.3 is
// product code (override dispositions, notices and the CLI's override and dispositions commands, co-signing, RFC 3161 and
// Rekor anchoring, refusal counts, the continuity directory) and its maps; no fixtures, vectors or docs ship. Not slimmed:
// maps without their sources would make bundlers warn "missing source" (the map check above).
// The MCP gateway 2 MB from 1.0.0-rc.3 (Coordinator ruling 11 Nov 2026): store packing grew it to 1.52 MB, and the relay comes next.
// Raised to 2.1 MB (Coordinator ruling 11 Nov 2026, option (b)): B3 stage 1 and snapshot /2 are product code, with their maps
// and inlined sources, and took it to 2,009,976 bytes. At integration it becomes the measured merged tarball size plus 10%.
// Raised to 2.2 MB (Coordinator ruling 12 Nov 2026, option (a)): the PCQ-200-01 close budget (close-budget.js and the
// checkpoints in five modules, with maps) took it to 2,121,171 bytes at cd7eaff. The integration rule above still applies.
// MEM integration (16 Nov 2026): audited Core 12,487,189 B and Gateway 3,398,698 B; the 1.0.0-rc.3 gate pre-run (gateH4, 23 Nov
// 2026): Core 14,455,089 B and the CLI 2,220,898 B. Predominantly runtime/declarations plus inlined source maps, no test or dependency payloads.
// Rounded measured size plus approximately 10% headroom; retain map/source integrity checks. Release check of 1.0.0-rc.3 (Coordinator ruling 10 Dec 2026): Core 17,114,504 B, the CLI 2,928,631 B, the gateway 3,961,284 B, hooks 1,551,854 B (its own entry now); product code grown in step with the sources since 23 Nov. Hooks measurement (Astra hooks-budget-01, Coordinator 16 Dec 2026): hooks 2,021,894 B measured, +10% rounded up: 2,230,000 B. 1.0.0-rc.4 integrated release-style pack (MR-541, Builder M-MEASURE-01 at c723a5b6, 20 Dec 2026): hooks 2,897,927 B measured, +10% rounded up: 3,190,000 B.
const SIZE_BUDGET = { "@ramex-labs/irontrellis": 18_800_000, "irontrellis": 3_720_000, "@ramex-labs/irontrellis-mcp-gateway": 5_240_000, "@ramex-labs/irontrellis-hooks": 3_290_000 };
const BUILTINS = new Set([...builtinModules, ...builtinModules.map((m) => `node:${m}`)]);

const bareName = (specifier) => (specifier.startsWith("@") ? specifier.split("/").slice(0, 2).join("/") : specifier.split("/")[0]);
const subpathOf = (specifier) => { const rest = specifier.slice(bareName(specifier).length); return rest === "" ? "." : `.${rest}`; };
const specifiers = (text) => {
  const found = new Set();
  for (const match of text.matchAll(/^\s*(?:import|export)\s(?:[^'";]*?\sfrom\s*)?["']([^"'\n]+)["']/gm)) found.add(match[1]);
  for (const match of text.matchAll(/\bimport\(\s*["']([^"'\n]+)["']\s*\)/g)) found.add(match[1]);
  return [...found];
};

function contentsProblems(name, files) {
  const pkg = byName.get(name), listed = new Set((pkg.manifest.files ?? []).map((entry) => entry.replace(/^\.\//, "").replace(/(\/\*\*)?(\/\*[^/]*)?\/?$/, "")));
  const allowed = [ALWAYS, ...OPTIONAL.filter(({ entry, only }) => listed.has(entry) && (only === undefined || only === name)).map(({ pattern }) => pattern)];
  const list = [];
  const hooks = name === "@ramex-labs/irontrellis-hooks";
  const hookFiles = hooksPackage.files;
  if (hooks) list.push(...hooksPackage.manifestProblems(pkg.manifest));
  for (const path of files.keys()) {
    if (!(hooks && hookFiles.includes(path) && listed.has(path)) &&
        !allowed.some((pattern) => pattern.test(path))) list.push(`unexpected file ${path}`);
    for (const [pattern, what] of FORBIDDEN) if (pattern.test(path)) list.push(`${path}: ${what} must not ship`);
  }
  for (const required of ["package.json", "README.md", "LICENSE", "NOTICE"]) if (!files.has(required)) list.push(`missing ${required}`);
  if (files.has("LICENSE") && !files.get("LICENSE").data.equals(LICENSE)) list.push("LICENSE differs from the repository LICENSE");
  // The repository NOTICE, optionally followed by the package's own third-party attribution lines (founder, 2026-10-13).
  if (files.has("NOTICE") && !files.get("NOTICE").data.subarray(0, NOTICE.length).equals(NOTICE)) list.push("NOTICE does not begin with the repository NOTICE");
  if (rootModules(pkg.manifest)) { if (![...files.keys()].some((path) => /^[^/]+\.mjs$/.test(path))) list.push("no ES module at the package root"); }
  else if (![...files.keys()].some((path) => path.startsWith("dist/") && /\.m?js$/.test(path))) list.push("dist/ has no JavaScript (build first)");
  // Stale output: tsc never deletes, so a renamed or removed source leaves its old .js behind in dist/.
  for (const path of files.keys()) {
    const match = /^dist\/(.+)\.js$/.exec(path);
    if (match && !existsSync(join(pkg.dir, "src", `${match[1]}.ts`))) {
      const jsSource = join(pkg.dir, "src", `${match[1]}.js`);
      // The Core copier retains hand-written helpers and rewrites only relative .ts suffixes.
      // Require the actual packed bytes to match that documented transformation, never just a name.
      const copiedCoreHelper = pkg.manifest.name === "@ramex-labs/irontrellis" &&
        (/^mem-internal\/[^/]+$/.test(match[1]) || ["session-loaded-replay"].includes(match[1]));
      let expected;
      if (existsSync(jsSource)) {
        const source = readFileSync(jsSource);
        expected = copiedCoreHelper ? Buffer.from(source.toString("utf8").replace(/(['"])(\.[^'"\n]+)\.ts\1/g, '$1$2.js$1')) : source;
      }
      if (expected === undefined || !files.get(path).data.equals(expected)) list.push(`${path} has no matching source (stale or unexpected copied build output)`);
    }
    // A hand-written module copied (or passed through tsc with allowJs) into dist/ keeps its src/ original.
    const copied = /^dist\/(.+)\.(mjs|d\.mts)$/.exec(path);
    if (copied && !existsSync(join(pkg.dir, "src", `${copied[1]}.${copied[2]}`)) && !(copied[2] === "d.mts" && existsSync(join(pkg.dir, "src", `${copied[1]}.mjs`)))) list.push(`${path} has no source in src/ (stale build output; rm -rf dist and rebuild)`);
    if (/^dist\/.+\.js$/.test(path) && !files.has(path.replace(/\.js$/, ".d.ts"))) list.push(`${path} has no declaration file`);
  }
  // Source maps must be usable where they ship: every source packed or inlined (sourcesContent).
  for (const [path, entry] of files) {
    if (!path.endsWith(".map")) continue;
    const map = JSON.parse(entry.data.toString("utf8"));
    map.sources.forEach((source, index) => {
      const target = posix.normalize(posix.join(posix.dirname(path), map.sourceRoot ?? "", source));
      if (!files.has(target) && typeof map.sourcesContent?.[index] !== "string") list.push(`${path}: source ${source} is neither packed nor inlined (a bundler warns "points to missing source files")`);
    });
  }
  for (const [path, entry] of files) {
    const text = entry.data.toString("utf8");
    for (const [pattern, what] of SECRETS) if (pattern.test(text)) list.push(`${path} contains ${what}`);
    if (text.includes(ROOT)) list.push(`${path} contains the build machine path ${ROOT}`);
  }
  const unpacked = [...files.values()].reduce((sum, entry) => sum + entry.size, 0);
  const budget = SIZE_BUDGET[name] ?? 1_500_000;
  if (unpacked > budget) list.push(`unpacked size ${unpacked} bytes exceeds the budget of ${budget}`);
  return { list, summary: `${files.size} files, ${(unpacked / 1024).toFixed(0)} KiB unpacked (budget ${(budget / 1024).toFixed(0)} KiB)` };
}

function manifestProblems(name, manifest, files) {
  const list = [], notes = [];
  const exportTarget = (target) => target.replace(/^\.\//, "");
  if (manifest.version !== VERSION) list.push(`version ${manifest.version} is not the shared ${VERSION}`);
  if (JSON.stringify(manifest.engines) !== JSON.stringify(rootManifest.engines)) list.push(`engines ${JSON.stringify(manifest.engines)} differ from the workspace's ${JSON.stringify(rootManifest.engines)}`);
  if (manifest.type !== "module") list.push('"type" is not "module"');
  if (manifest.license !== "Apache-2.0") list.push(`license is ${manifest.license}`);
  for (const script of ["preinstall", "install", "postinstall", "prepare", "prepublish"]) if (manifest.scripts?.[script]) list.push(`install-time script "${script}" would run on every consumer`);
  for (const field of ["dependencies", "peerDependencies", "optionalDependencies", "devDependencies"]) {
    for (const [dep, spec] of Object.entries(manifest[field] ?? {})) {
      if (/^(workspace|file|link|portal):/.test(spec)) list.push(`${field}.${dep} is "${spec}" in the packed manifest`);
      if (field !== "devDependencies" && byName.has(dep)) {
        const source = byName.get(name).manifest[field]?.[dep];
        if (spec !== byName.get(dep).manifest.version) list.push(`${field}.${dep} is "${spec}", not the packed ${byName.get(dep).manifest.version}`);
        else notes.push(`${dep}: ${source} → ${spec}`);
      }
    }
  }
  // exports: every target packed, "types" first and "default" last in every condition object.
  if (JSON.stringify(manifest).includes(TEST_CONDITION)) list.push("release manifest contains the checkout test condition");
  const exportsMap = manifest.exports;
  if (typeof exportsMap !== "object" || exportsMap === null) list.push("no exports map");
  else {
    if (exportsMap["./package.json"] !== "./package.json") list.push('exports lacks "./package.json"');
    for (const [subpath, target] of Object.entries(exportsMap)) {
      if (typeof target === "string") { if (!files.has(exportTarget(target))) list.push(`exports["${subpath}"] → ${target} is not packed`); continue; }
      const keys = Object.keys(target);
      if (testOnlyExport(target)) { list.push("test-only export in release manifest: " + subpath); continue; }
      if (keys.includes(TEST_CONDITION)) list.push(`exports["${subpath}"] mixes the ${TEST_CONDITION} condition with public ones`);
      if (keys[0] !== "types") list.push(`exports["${subpath}"]: "types" must come first (has ${keys.join(", ")})`);
      if (keys.at(-1) !== "default") list.push(`exports["${subpath}"]: "default" must come last`);
      for (const [condition, file] of Object.entries(target)) {
        if (!files.has(exportTarget(file))) list.push(`exports["${subpath}"].${condition} → ${file} is not packed`);
        if (condition === "types" && !/\.d\.m?ts$/.test(file)) list.push(`exports["${subpath}"].types → ${file} is not a .d.ts or .d.mts`);
      }
    }
    const dot = exportsMap["."];
    if (manifest.main && exportTarget(manifest.main) !== exportTarget(dot?.default ?? "")) list.push(`main ${manifest.main} is not exports["."].default`);
    if (manifest.types && exportTarget(manifest.types) !== exportTarget(dot?.types ?? "")) list.push(`types ${manifest.types} is not exports["."].types`);
  }
  // Only the inert runtime and declaration are published. A raw checkout
  // pack must fail verification even if its live files happen to be absent.
  for (const subpath of Object.keys(exportsMap ?? {})) {
    if (TEST_ONLY_EXPORTS.has(name + subpath.slice(1))) list.push("private subpath in release manifest: " + subpath);
  }
  const sourceMap = byName.get(name).manifest.imports?.["#test-seams"];
  if (sourceMap !== undefined || manifest.imports !== undefined) {
    const expected = { "#test-seams": { types: "./dist/seams-inert.d.ts", default: "./dist/seams-inert.js" } };
    if (sourceMap === undefined || JSON.stringify(manifest.imports) !== JSON.stringify(expected)) list.push("unexpected release import map");
    for (const path of Object.values(expected["#test-seams"])) {
      if (!files.has(exportTarget(path))) list.push("missing inert target " + path);
    }
  }
  // bin: packed, a node shebang, executable in the tarball.
  const bins = typeof manifest.bin === "string" ? { [manifest.name]: manifest.bin } : (manifest.bin ?? {});
  for (const [bin, target] of Object.entries(bins)) {
    const entry = files.get(exportTarget(target));
    if (!entry) { list.push(`bin ${bin} → ${target} is not packed`); continue; }
    if (!entry.data.toString("utf8").startsWith("#!/usr/bin/env node\n")) list.push(`bin ${bin} → ${target} does not start with "#!/usr/bin/env node"`);
    if ((entry.mode & 0o111) !== 0o111) list.push(`bin ${bin} → ${target} is mode ${entry.mode.toString(8)} in the tarball, not executable`);
  }
  if (name === "@ramex-labs/irontrellis-hooks") {
    list.push(...hooksPackage.manifestProblems(manifest));
    list.push(...hooksPackage.memberProblems(files, manifest.version, true));
  }
  // MCP registry metadata must name this package and version.
  if (files.has("server.json")) {
    const server = JSON.parse(files.get("server.json").data.toString("utf8"));
    if (server.name !== manifest.mcpName) list.push(`server.json name ${server.name} is not mcpName ${manifest.mcpName}`);
    if (server.version !== manifest.version) list.push(`server.json version ${server.version} is not ${manifest.version}`);
    for (const entry of server.packages ?? []) {
      if (entry.identifier !== manifest.name) list.push(`server.json package ${entry.identifier} is not ${manifest.name}`);
      if (entry.version !== manifest.version) list.push(`server.json package version ${entry.version} is not ${manifest.version}`);
    }
  } else if (manifest.mcpName) list.push("mcpName is set but server.json is not packed");
  return { list, summary: `${Object.keys(exportsMap ?? {}).length} exports, ${Object.keys(bins).length} bins${notes.length ? `; workspace deps rewritten: ${notes.join(", ")}` : ""}` };
}

function importProblems(name, manifest, files) {
  const list = [];
  const declared = new Set([...Object.keys(manifest.dependencies ?? {}), ...Object.keys(manifest.peerDependencies ?? {}), ...Object.keys(manifest.optionalDependencies ?? {})]);
  const used = new Set();
  let scanned = 0;
  for (const [path, entry] of files) {
    const isJs = /\.(m?js)$/.test(path) && (path.startsWith("dist/") || path.startsWith("bin/") || /^[^/]+\.mjs$/.test(path));
    const isDts = /\.d\.m?ts$/.test(path);
    if (!isJs && !isDts) continue;
    scanned += 1;
    for (const specifier of specifiers(entry.data.toString("utf8"))) {
      if (specifier.startsWith(".")) {
        const target = posix.normalize(posix.join(posix.dirname(path), specifier));
        const candidates = isDts ? [target.replace(/\.(ts|js)$/, ".d.ts"), target.replace(/\.(mts|mjs)$/, ".d.mts"), target] : [target];
        if (!candidates.some((candidate) => files.has(candidate))) list.push(`${path} imports ${specifier}, which is not packed`);
        continue;
      }
      if (BUILTINS.has(specifier) || BUILTINS.has(specifier.split("/")[0])) continue;
      if (specifier.startsWith("#")) { if (isDts || !(manifest.imports ?? {})[specifier]) list.push(`${path} imports ${specifier}, which the package's "imports" does not map${isDts ? " (or a declaration names it)" : ""}`); continue; }
      const dep = bareName(specifier);
      if (dep === name) continue;
      used.add(dep);
      if (!declared.has(dep)) { list.push(`${path} imports ${specifier}, but ${dep} is not a dependency`); continue; }
      const ours = packed.get(dep)?.manifest;
      if (ours && !(ours.exports ?? {})[subpathOf(specifier)]) list.push(`${path} imports ${specifier}, which ${dep} does not export`);
    }
  }
  const unused = [...declared].filter((dep) => !used.has(dep));
  return { list, summary: `${scanned} modules scanned; imports ${[...used].sort().join(", ") || "only node: builtins"}${unused.length ? `; declared but not imported: ${unused.join(", ")}` : ""}` };
}

// ------------------------------------------------------------------ the local registry

/** Serves the packed tarballs as a registry; every other package is redirected to the upstream registry. */
async function startRegistry() {
  const packuments = new Map();
  const server = createServer((request, response) => {
    const path = decodeURIComponent(new URL(request.url, "http://registry").pathname);
    if (path.startsWith("/-/tarballs/")) {
      const file = join(dirs.tarballs, posix.basename(path));
      if (!existsSync(file)) { response.writeHead(404).end(); return; }
      response.writeHead(200, { "content-type": "application/octet-stream" }).end(readFileSync(file));
      return;
    }
    const name = path.slice(1);
    const packument = packuments.get(name);
    if (packument) { response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(packument)); return; }
    if (byName.has(name)) { response.writeHead(404, { "content-type": "application/json" }).end('{"error":"not packed"}'); return; }
    response.writeHead(302, { location: `${OPT.upstream}${request.url}` }).end();
  });
  servers.add(server);
  await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const url = `http://127.0.0.1:${server.address().port}`;
  for (const [name, entry] of packed) {
    // As release.yml publishes: a pre-release under the `next` dist-tag, a stable version under `latest`.
    const tag = entry.manifest.version.includes("-") ? "next" : "latest";
    packuments.set(name, {
      _id: name, name, "dist-tags": { [tag]: entry.manifest.version },
      versions: { [entry.manifest.version]: { ...entry.manifest, _id: `${name}@${entry.manifest.version}`, dist: { tarball: `${url}/-/tarballs/${posix.basename(entry.file)}`, shasum: entry.shasum, integrity: entry.integrity } } },
    });
  }
  return url;
}

// ------------------------------------------------------------------ consumer helpers

/**
 * The exact version pnpm-lock.yaml resolved for `dependency` of the workspace package at `importer` (installing these
 * third-party packages from ranges would let an upstream release on the day fail the gate or run new code in it). Throws when the lockfile does not name it: no fallback to a range.
 */
function lockedVersion(importer, dependency) {
  const lines = readFileSync(join(ROOT, "pnpm-lock.yaml"), "utf8").split("\n");
  const start = lines.indexOf(`  ${importer}:`);
  const keys = [`      ${dependency}:`, `      '${dependency}':`];
  for (let i = start + 1; start >= 0 && i < lines.length && (lines[i] === "" || lines[i].startsWith("    ")); i += 1) {
    if (!keys.includes(lines[i])) continue;
    for (let j = i + 1; j < lines.length && lines[j].startsWith("        "); j += 1) {
      const match = /^ {8}version: ([^\s(]+)/.exec(lines[j]);
      if (match) return match[1];
    }
  }
  throw new Error(`pnpm-lock.yaml has no locked version of ${dependency} for ${importer}`);
}
// Exact versions (the consumer installs `name@<version>`, never a range).
const MCP_CLIENT_VERSION = lockedVersion("packages/mcp-evidence", "@modelcontextprotocol/client");
const TS_RANGE = lockedVersion("packages/core", "typescript");
const TYPES_NODE_RANGE = lockedVersion("packages/core", "@types/node");
const RELEASE_REQUIREMENTS = join(ROOT, "scripts", "requirements-release.txt");
/** The workspace's `overrides:` (pnpm-workspace.yaml, flat `name: version` lines), applied in every consumer project. */
const WORKSPACE_OVERRIDES = (() => {
  const lines = readFileSync(join(ROOT, "pnpm-workspace.yaml"), "utf8").split("\n"), out = {};
  for (let i = lines.indexOf("overrides:") + 1; i > 0 && i < lines.length && /^\s+\S/.test(lines[i]); i += 1) {
    const match = /^\s+(['"]?)([^'":]+)\1:\s*(['"]?)([^'"\s]+)\3\s*$/.exec(lines[i]);
    if (match === null) throw new Error(`pnpm-workspace.yaml: cannot read override line "${lines[i]}"`);
    out[match[2]] = match[4];
  }
  return out;
})();
/**
 * The optional peers our publishable packages declare: an exact version, or a caret range "^X.Y.Z". For a range, the
 * consumers install the exact version the workspace tests with (the same package's devDependency, which must be exact
 * and inside the range), and PEER_FLOORS holds X.Y.Z, the lowest version the range admits, for the floor check.
 */
const { PEER_SPECS, PEER_FLOORS } = (() => {
  const exact = /^\d+\.\d+\.\d+(-[\w.]+)?$/;
  const peers = new Map();
  const floors = new Map();
  for (const { manifest } of workspace) for (const [name, spec] of Object.entries(manifest.peerDependencies ?? {})) {
    let tested = spec;
    const caret = /^\^(\d+)\.(\d+)\.(\d+)$/.exec(spec);
    if (caret !== null) {
      tested = manifest.devDependencies?.[name];
      const t = exact.test(tested ?? "") ? tested.split(/[.-]/).slice(0, 3).map(Number) : undefined;
      const f = caret.slice(1).map(Number);
      const inside = t !== undefined && t[0] === f[0] && (t[1] > f[1] || (t[1] === f[1] && t[2] >= f[2]));
      if (!inside) throw new Error(`${manifest.name}: peer ${name} "${spec}" needs an exact devDependency inside the range (found ${tested})`);
      if (floors.has(name) && floors.get(name) !== caret.slice(1).join(".")) throw new Error(`peer ${name} has different floors in different packages`);
      floors.set(name, caret.slice(1).join("."));
    } else if (!exact.test(spec)) throw new Error(`${manifest.name}: peer ${name} "${spec}" is neither an exact version nor ^X.Y.Z`);
    if (peers.has(name) && peers.get(name) !== tested) throw new Error(`peer ${name} is tested at ${peers.get(name)} and ${tested} in different packages`);
    peers.set(name, tested);
  }
  return { PEER_SPECS: [...peers].map(([name, spec]) => `${name}@${spec}`), PEER_FLOORS: [...floors].map(([name, spec]) => `${name}@${spec}`) };
})();

/** Every public subpath of every packed package, as import specifiers. */
const subpaths = () => [...packed.values()].flatMap(({ manifest }) => Object.entries(manifest.exports).filter(([key, target]) => key !== "./package.json" && !testOnlyExport(target)).map(([key]) => (key === "." ? manifest.name : `${manifest.name}${key.slice(1)}`)));
const allBins = () => [...packed.values()].flatMap(({ manifest }) => Object.keys(manifest.bin ?? {}).map((bin) => ({ bin, pkg: manifest.name, version: manifest.version })));

/**
 * A consumer project: `.npmrc` carries the registry and npm's settings, `pnpm-workspace.yaml` pnpm's (pnpm 11 reads only
 * registry and auth settings from .npmrc). Both refuse a Node outside the packages' `engines`.
 */
function makeProject(dir, npmrc = {}, pnpmSettings = {}) {
  mkdirSync(dir, { recursive: true });
  const overrides = Object.keys(WORKSPACE_OVERRIDES).length ? { overrides: WORKSPACE_OVERRIDES } : {};
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: `verify-${posix.basename(dir)}`, version: "0.0.0", private: true, type: "module", ...overrides }, null, 2) + "\n");
  writeFileSync(join(dir, ".npmrc"), Object.entries({ "engine-strict": "true", ...npmrc }).map(([k, v]) => `${k}=${v}\n`).join(""));
  writeFileSync(join(dir, "pnpm-workspace.yaml"), Object.entries({ engineStrict: true, ...overrides, ...pnpmSettings }).map(([k, v]) => `${k}: ${JSON.stringify(v)}\n`).join(""));
  writeFileSync(join(dir, "mcp-probe.mjs"), MCP_PROBE);
  return realpathSync(dir);
}

/** A real MCP client over stdio: connect (2025 era, or pinned to `spec.protocol`), list the tools, make the calls given, print JSON. */
const MCP_PROBE = `import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
const spec = JSON.parse(process.argv[2]);
const client = new Client({ name: "irontrellis-verify-install", version: "1.0.0" }, spec.protocol ? { versionNegotiation: { mode: { pin: spec.protocol } } } : {});
const transport = new StdioClientTransport({ command: spec.command, args: spec.args ?? [], ...(spec.env ? { env: spec.env } : {}), stderr: "pipe" });
let stderr = "";
transport.stderr?.on("data", (chunk) => { stderr += chunk; });
const timer = setTimeout(() => { console.error("timed out; server stderr:\\n" + stderr); process.exit(3); }, 60000);
try {
  await client.connect(transport);
  const out = { server: client.getServerVersion(), protocol: client.getNegotiatedProtocolVersion(), protocolTools: (await client.listTools()).tools.map((tool) => tool.name), calls: [] };
  for (const call of spec.calls ?? []) {
    const result = await client.callTool({ name: call.name, arguments: call.arguments ?? {} });
    out.calls.push({ name: call.name, isError: result.isError === true, structuredContent: result.structuredContent ?? null, text: String(result.content?.[0]?.text ?? "").slice(0, 600) });
  }
  await client.close();
  clearTimeout(timer);
  console.log(JSON.stringify(out));
} catch (error) {
  console.error(String(error?.stack ?? error) + "\\nserver stderr:\\n" + stderr);
  process.exit(2);
}
`;
const probe = async (project, spec, env = BASE_ENV) => parseJson((await run(process.execPath, [join(project, "mcp-probe.mjs"), JSON.stringify(spec)], { cwd: project, env, timeout: 90_000 })).stdout, "MCP probe output");

/** A README line, verbatim (whitespace runs collapsed), or the check fails: the docs must say what we run. */
function docLine(file, line) {
  const text = readFileSync(join(ROOT, file), "utf8").replace(/[ \t]+/g, " ");
  expect(text.includes(line.replace(/[ \t]+/g, " ")), `${file} no longer contains "${line}"; update verify-install to what the docs say`);
  return line;
}
/** Split a shell command line (single and double quotes, no expansion) into argv. */
function argvOf(line) {
  const out = [];
  let current = "", quote = null, has = false;
  for (let i = 0; i < line.length; i++) {
    const char = line[i];
    // shellWord closes the single quotes, escapes an apostrophe and reopens them.
    if (quote === "'" && line.startsWith("'\\''", i)) { current += "'"; i += 3; continue; }
    if (quote) { if (char === quote) quote = null; else current += char; continue; }
    if (char === "'" || char === '"') { quote = char; has = true; continue; }
    if (/\s/.test(char)) { if (has || current) { out.push(current); current = ""; has = false; } continue; }
    current += char;
  }
  if (has || current) out.push(current);
  return out;
}
const substitute = (argv, map) => argv.map((arg) => Object.entries(map).reduce((value, [from, to]) => value.replaceAll(from, to), arg));
const codeBlock = (file, after, lang) => {
  const text = readFileSync(join(ROOT, file), "utf8");
  const from = text.indexOf(after);
  expect(from >= 0, `${file}: "${after}" not found`);
  const match = new RegExp("```" + lang + "\\n([\\s\\S]*?)```").exec(text.slice(from));
  expect(match, `${file}: no \`\`\`${lang} block after "${after}"`);
  return match[1];
};

// ------------------------------------------------------------------ flows run inside an installed project

async function binsRespond(binDir, env) {
  const list = [];
  for (const { bin, version } of allBins()) {
    const path = join(binDir, bin);
    if (!existsSync(path)) { list.push(`${bin} is not installed in ${binDir}`); continue; }
    const help = await run(path, ["--help"], { env, codes: [0, 1, 2] });
    if (help.code !== 0 || help.stdout.trim() === "") list.push(`${bin} --help exited ${help.code}${help.stdout.trim() ? "" : " with nothing on stdout"}`);
    const ver = await run(path, ["--version"], { env, codes: [0, 1, 2] });
    if (ver.code !== 0 || !ver.stdout.includes(version)) list.push(`${bin} --version exited ${ver.code}: ${tail(ver.stdout || ver.stderr, 2)}`);
  }
  return problems(list, `${allBins().length} commands exited 0 for both options. --help printed text and --version included ${VERSION}`);
}

/**
 * The release routes have no live test condition. Exercise public imports
 * and private subpath refusals in all modes. Keep the separate writer checks.
 */
async function installedSeams(project, env) {
  const result = await run(process.execPath, [join(ROOT, "scripts", "check-installed-seams.mjs"), project], { cwd: project, env });
  return result.stdout.trim();
}
async function testSeamsFailClosed(project, env) {
  const list = [];
  const withSeams = [...packed.values()].filter(({ manifest }) => manifest.imports?.["#test-seams"] !== undefined).map(({ manifest }) => manifest.name);
  if (withSeams.length === 0) return problems(["no packed package maps #test-seams"], "");
  await installedSeams(project, env);
  const plain = `const out = {};
for (const s of ${JSON.stringify(withSeams)}) { try { await import(s); out[s] = "LOADED"; } catch (e) { out[s] = "ERROR " + e.message; } }
for (const s of ${JSON.stringify([...TEST_ONLY_EXPORTS])}) { try { await import(s); out[s] = "RESOLVED"; } catch (e) { out[s] = e.code; } }
const { createRequire } = await import("node:module");
for (const s of ${JSON.stringify(withSeams)}) {
  const dir = createRequire(import.meta.url).resolve(s + "/package.json").slice(0, -"package.json".length);
  const { pathToFileURL } = await import("node:url");
  const m = await import(pathToFileURL(dir + "dist/seams-inert.js").href);
  const bad = Object.entries(m).filter(([k, v]) => !(k === "SEAMS_LIVE" ? v === false : v === undefined || (typeof v === "object" && Object.isFrozen(v) && Object.keys(v).length === 0)));
  out["inert:" + s] = bad.length === 0 ? "INERT" : "LIVE " + bad.map(([k]) => k).join(",");
}
const core = await import("@ramex-labs/irontrellis"), { join } = await import("node:path"), { mkdtempSync, existsSync } = await import("node:fs"), { tmpdir } = await import("node:os");
const dir = mkdtempSync(join(tmpdir(), "seams-format1-"));
const base = { domain: core.createLocalDomain({ format: core.TRELLIS_FORMAT }), owner: "o", controller: "c", now: () => 1, format: core.TRELLIS_FORMAT };
const yes = { value: true, writable: true, enumerable: true, configurable: true };
const tries = {
  "undefined key": (historyFile) => ({ ...base, historyFile, undefined: true }),
  "Symbol.for": (historyFile) => ({ ...base, historyFile, [Symbol.for("irontrellis.internal-format1.test-tooling")]: true }),
  "Proxy": (historyFile) => new Proxy({ ...base, historyFile }, { getOwnPropertyDescriptor: (t, k) => (typeof k === "symbol" ? yes : Reflect.getOwnPropertyDescriptor(t, k)), has: () => true }),
};
for (const [label, options] of Object.entries(tries)) {
  const historyFile = join(dir, label.split(" ").join("_").split(".").join("_") + ".jsonl");
  try { await core.createLocalOwner(options(historyFile)); out["format1:" + label] = "OPENED"; }
  catch (e) { out["format1:" + label] = e.code + (existsSync(historyFile) ? " (file written)" : ""); }
}
console.log(JSON.stringify(out));
`;
  writeFileSync(join(project, "seams-plain.mjs"), plain);
  const out = parseJson((await run(process.execPath, ["seams-plain.mjs"], { cwd: project, env })).stdout, "seams plain");
  for (const s of withSeams) if (out[s] !== "LOADED") list.push(`import("${s}") without the condition: ${out[s]}`);
  for (const s of TEST_ONLY_EXPORTS) if (out[s] !== "ERR_PACKAGE_PATH_NOT_EXPORTED") list.push(`import("${s}") without the condition: ${out[s]} (expected ERR_PACKAGE_PATH_NOT_EXPORTED)`);
  for (const s of withSeams) if (out[`inert:${s}`] !== "INERT") list.push(`${s} dist/seams-inert.js: ${out[`inert:${s}`]}`);
  for (const label of ["undefined key", "Symbol.for", "Proxy"]) if (out[`format1:${label}`] !== "INVALID_INPUT") list.push(`format-1 create with ${label}: ${out[`format1:${label}`]} (expected INVALID_INPUT, nothing written)`);
  return problems(list, `${withSeams.length} packages load inert by default, under --conditions and under NODE_OPTIONS; test-only subpaths unexported; no format-1 mark`);
}

async function importsWork(project, env) {
  const list = [];
  const specs = subpaths();
  const esm = `const out = {};\nfor (const s of ${JSON.stringify(specs)}) { try { out[s] = Object.keys(await import(s)).length; } catch (e) { out[s] = "ERROR " + e.message; } }\nfor (const s of ${JSON.stringify([...packed.keys()].map((n) => `${n}/package.json`))}) { try { out[s] = (await import(s, { with: { type: "json" } })).default.version; } catch (e) { out[s] = "ERROR " + e.message; } }\nconsole.log(JSON.stringify(out));\n`;
  writeFileSync(join(project, "imports.mjs"), esm);
  const esmOut = parseJson((await run(process.execPath, ["imports.mjs"], { cwd: project, env })).stdout, "import results");
  for (const [spec, value] of Object.entries(esmOut)) if (typeof value === "string" && value.startsWith("ERROR")) list.push(`import("${spec}"): ${value}`); else if (value === 0) list.push(`import("${spec}") has no exports`);
  // Public entry points and their static dependencies must load synchronously for require() on all supported Node versions.
  const cjs = `const out = {};\nfor (const s of ${JSON.stringify(specs)}) { try { out[s] = Object.keys(require(s)).length; } catch (e) { out[s] = "ERROR " + (e.code ?? e.message); } }\nconsole.log(JSON.stringify(out));\n`;
  writeFileSync(join(project, "requires.cjs"), cjs);
  const cjsOut = parseJson((await run(process.execPath, ["--no-warnings", "requires.cjs"], { cwd: project, env })).stdout, "require results");
  for (const [spec, value] of Object.entries(cjsOut)) if (typeof value === "string") list.push(`require("${spec}"): ${value}`);
  return problems(list, `${specs.length} subpaths import (ESM) and require() cleanly; ${packed.size} package.json exports`);
}

/** The subpaths whose export names a `types` file (a string export, such as remote-tools' internal modules, ships no declarations). */
const typedSubpaths = () => [...packed.values()].flatMap(({ manifest }) => Object.entries(manifest.exports).filter(([key, target]) => key !== "./package.json" && typeof target === "object" && target !== null && "types" in target).map(([key]) => (key === "." ? manifest.name : `${manifest.name}${key.slice(1)}`)));

/** The declarations that do not type-check with the library ESNext yet: none. The step fails when a listed one is gone, so the list cannot outlive its repair. */
const ESNEXT_KNOWN = [];

async function typesResolve(project, env) {
  const specs = typedSubpaths(), untyped = subpaths().length - specs.length;
  const lines = specs.map((spec, i) => `import * as m${i} from "${spec}";`);
  lines.push(`export const all = [${specs.map((_, i) => `m${i}`).join(", ")}] as const;`);
  lines.push(`import { createLocalOwner } from "@ramex-labs/irontrellis/local";\nexport type Owner = Awaited<ReturnType<typeof createLocalOwner>>;`);
  // The outbox's observed connector carries verifyAnchor in its type, so a TypeScript caller needs no cast.
  lines.push(`import { createObservedConnector, type Connector, type ObservedConnector } from "@ramex-labs/irontrellis-anchor-outbox";\nexport type VerifyAnchor = ReturnType<typeof createObservedConnector>["verifyAnchor"];\nexport const optionalOnConnector: Connector["verifyAnchor"] = undefined;\nexport type Observed = ObservedConnector;`);
  writeFileSync(join(project, "consumer.ts"), lines.join("\n") + "\n");
  const done = [];
  for (const resolution of ["nodenext", "bundler"]) {
    const module = resolution === "nodenext" ? "nodenext" : "preserve";
    writeFileSync(join(project, `tsconfig.${resolution}.json`), JSON.stringify({ compilerOptions: { module, moduleResolution: resolution, target: "es2023", strict: true, noEmit: true, skipLibCheck: false, types: ["node"] }, files: ["consumer.ts"] }, null, 2));
    await run(join(project, "node_modules", ".bin", "tsc"), ["-p", `tsconfig.${resolution}.json`], { cwd: project, env, timeout: 180_000 });
    done.push(resolution);
  }
  // A consumer whose tsconfig names the newest library reads the same declarations against more of the standard types.
  writeFileSync(join(project, "tsconfig.esnext.json"), JSON.stringify({ compilerOptions: { module: "nodenext", moduleResolution: "nodenext", target: "es2023", lib: ["esnext", "dom"], strict: true, noEmit: true, skipLibCheck: false, types: ["node"] }, files: ["consumer.ts"] }, null, 2));
  const next = await run(join(project, "node_modules", ".bin", "tsc"), ["-p", "tsconfig.esnext.json", "--pretty", "false"], { cwd: project, env, timeout: 180_000, codes: [0, 1, 2] });
  const errors = next.stdout.split("\n").filter((l) => /error TS[0-9]+/.test(l));
  const found = [...new Set(errors.map((l) => { const m = /(?:^|[\/])([^\/]+)\([0-9]+,[0-9]+\): error (TS[0-9]+)/.exec(l); return m ? `${m[1]} ${m[2]}` : l; }))].sort();
  if (found.join("|") !== ESNEXT_KNOWN.join("|") || (next.code !== 0) !== (found.length > 0)) throw new Error(`tsc with the library ESNext found ${JSON.stringify(found)}, expected ${JSON.stringify(ESNEXT_KNOWN)}\n${tail(next.stdout + next.stderr)}`);
  return `tsc --noEmit (skipLibCheck off) over ${specs.length} subpaths with moduleResolution ${done.join(" and ")}; with the library ESNext ${ESNEXT_KNOWN.length} known gaps and no other${untyped ? `; ${untyped} subpaths publish no declarations` : ""}`;
}

const HOOK_SESSION = "verify-install-session-1";
/** Claude Code hook payloads as the host sends them (https://code.claude.com/docs/en/hooks). */
const claudePayload = (event, cwd, extra = {}, session = HOOK_SESSION) => JSON.stringify({
  session_id: session, transcript_path: join(cwd, ".claude", "transcripts", `${session}.jsonl`), cwd, hook_event_name: event,
  ...(event === "PreToolUse" || event === "PostToolUse" ? { permission_mode: "default", tool_use_id: "toolu_01VerifyInstall000000000" } : {}),
  ...extra,
});

/**
 * A Claude Code session through one way of starting the hook: SessionStart, PreToolUse (allow, deny, protected, read-only,
 * unmapped, malformed), Stop and SessionEnd. start(event, input, codes) runs the entry for that event. On macOS and Linux
 * only an installed, recorded entry answers these (MR-545), so this runs in the confirmed-install mode alone.
 * grantedWrite: the Write is inside the project the grant names (false for a user-scope entry working in another folder).
 */
async function claudeSession(label, start, project, history, session, grantedWrite) {
  const hook = (event, extra = {}, codes = [0]) => start(event, claudePayload(event, project, extra, session), codes);
  const list = [];
  // A deny is exit 2 with the reason on stderr and nothing on stdout; ask and allow are JSON at exit 0; no output is no decision.
  const decision = (r) => (r.code === 2 && r.stdout.trim() === "" ? "deny" : r.stdout.trim() === "" ? "none" : JSON.parse(r.stdout).hookSpecificOutput?.permissionDecision);
  const begun = await hook("SessionStart", { source: "startup" }, [0, 1, 2]);
  let context;
  try { context = begun.stdout.trim() ? JSON.parse(begun.stdout).hookSpecificOutput : undefined; } catch { context = undefined; }
  if (begun.code !== 0 || context?.hookEventName !== "SessionStart" || !/IronTrellis: session/.test(context.additionalContext ?? "")) list.push(label + ": SessionStart answered exit " + begun.code + " " + tail(begun.stdout || begun.stderr, 3));
  const write = await hook("PreToolUse", { tool_name: "Write", tool_input: { file_path: join(project, "notes", "a.txt"), content: "hello\n" } }, [0, 2]);
  if (grantedWrite && decision(write) !== "none") list.push(label + ": PreToolUse Write (granted) answered exit " + write.code + " " + (write.stdout.trim() || tail(write.stderr, 2)) + " instead of no decision");
  const bash = await hook("PreToolUse", { tool_name: "Bash", tool_input: { command: "npm test", description: "Run the tests" } }, [0, 2]);
  if (decision(bash) !== "deny" || !/^\nIronTrellis · DENY: .*ACTION_NOT_ALLOWED/.test(bash.stderr)) list.push(label + ": PreToolUse Bash (not granted) answered exit " + bash.code + " " + (bash.stdout.trim() || bash.stderr.trim() || "nothing"));
  const key = await hook("PreToolUse", { tool_name: "Read", tool_input: { file_path: history + ".owner-key.json" } }, [0, 2]);
  if (decision(key) !== "deny" || !/^\nIronTrellis · DENY: .*PROTECTED_PATH/.test(key.stderr)) list.push(label + ": PreToolUse Read of the owner key answered exit " + key.code + " " + (key.stdout.trim() || key.stderr.trim() || "nothing"));
  const read = await hook("PreToolUse", { tool_name: "Read", tool_input: { file_path: join(project, "package.json") } }, [0, 2]);
  if (decision(read) !== "none") list.push(label + ": PreToolUse Read (read-only) answered exit " + read.code + " " + read.stdout.trim());
  const unknown = await hook("PreToolUse", { tool_name: "Deploy", tool_input: { target: "prod" } }, [0, 2]);
  if (decision(unknown) !== "ask") list.push(label + ": PreToolUse of an unmapped tool answered " + (unknown.stdout.trim() || "nothing") + " instead of ask");
  const broken = await start("PreToolUse", "not json", [0, 1, 2]);
  if (broken.code !== 2) list.push(label + ": a malformed PreToolUse exited " + broken.code + ", not 2 (fail closed)");
  await hook("Stop", { stop_hook_active: false }, [0, 1, 2]);
  const handover = join(history + ".handovers", createHash("sha256").update(session).digest("hex") + ".json");
  if (!existsSync(handover) || JSON.parse(readFileSync(handover, "utf8")).final !== false) list.push(label + ": Stop wrote no interim handover record");
  await hook("SessionEnd", { reason: "prompt_input_exit" }, [0, 1, 2]);
  if (!existsSync(handover) || JSON.parse(readFileSync(handover, "utf8")).final !== true) list.push(label + ": SessionEnd wrote no final handover record");
  return list;
}

// ------------------------------------------------------------------ hooks on macOS and Linux (MR-545): discovery, preview, installed events
//
// Two kinds of evidence, kept apart in the table (sections "discover" and "events") and in --json ("evidence"):
//   discover  a way of FINDING the CLI (node_modules/.bin, npx, pnpm exec, the global PATH) starts the packed command.
//             It proves no installed hook: a host event started this way, without the entry form install writes, is refused.
//   events    a host event through the entry a real, confirmed install wrote, on a recorded account (--confirmed-install only).

const ACCOUNT_REFUSAL_TEXT = "could not verify this project's hook configuration";
const ACCOUNT_REINSTALL_TEXT = "needs a new hook installation for this account";
const SETTINGS_OF = { "claude-code": ".claude/settings.json", codex: ".codex/hooks.json", cursor: ".cursor/hooks.json" };
/** Every event install writes an entry for, per host (packages/hooks/bin/guard-events.mjs HOOK_TIMEOUTS; a dependency-free module). */
const { HOOK_TIMEOUTS: HOST_TIMEOUT_EVENTS } = await import(new URL("../packages/hooks/bin/guard-events.mjs", import.meta.url).href);

/** CLI discovery: the command is found and is the packed version; a host event without the installed entry form is refused. Reads no account file. */
async function cliDiscovery(label, command, project, env) {
  const list = [];
  const sh = (words, input) => run("/bin/sh", ["-c", command + " " + words], { cwd: project, env, input, codes: [0, 1, 2, 126, 127] });
  const version = await sh("--version", "");
  if (version.code !== 0 || version.stdout.trim() !== VERSION) list.push(label + ": --version exited " + version.code + " and printed " + tail(version.stdout || version.stderr, 2));
  const tool = await sh("claude-code PreToolUse", claudePayload("PreToolUse", project, { tool_name: "Bash", tool_input: { command: "npm test", description: "Run the tests" } }));
  if (tool.code !== 2 || tool.stdout.trim() !== "" || !tool.stderr.includes(ACCOUNT_REFUSAL_TEXT)) list.push(label + ": PreToolUse without the installed entry form answered exit " + tool.code + " " + tail(tool.stdout || tool.stderr, 2) + " instead of the fixed refusal (exit 2)");
  const begun = await sh("claude-code SessionStart", claudePayload("SessionStart", project, { source: "startup" }));
  if (begun.code === 0 || /IronTrellis: session/.test(begun.stdout) || !begun.stderr.includes(ACCOUNT_REINSTALL_TEXT)) list.push(label + ": SessionStart without the installed entry form answered exit " + begun.code + " " + tail(begun.stdout || begun.stderr, 2) + " instead of the reinstall notice");
  return list;
}

/** The read-only preview of a project-scope install: what it proposes, and that it writes nothing. It reads the account home. */
async function installPreview(bin, host, project, env, argv = ["install", host, "--scope", "project", "--dir", project]) {
  const settings = join(project, SETTINGS_OF[host]);
  const before = existsSync(settings) ? readFileSync(settings, "utf8") : undefined;
  const shown = await run(bin, argv, { cwd: project, env });
  const preview = parseJson(shown.stdout, "the install preview");
  const proposed = preview.proposed ?? {};
  expect(preview.written === false && proposed.host === host && proposed.scope === "project" && proposed.route === "hook" && proposed.token === "1.project",
    "the preview proposes " + JSON.stringify({ written: preview.written, host: proposed.host, scope: proposed.scope, route: proposed.route, token: proposed.token }));
  expect(proposed.project?.path === project && proposed.settings === settings, "the preview names project " + proposed.project?.path + " and settings " + proposed.settings);
  expect(proposed.selectors?.failOpen === false && preview.errorPolicy === "Refuse on errors for this route.", "a new entry does not default to refuse: " + preview.errorPolicy);
  expect(Array.isArray(preview.changes) && preview.changes.length > 0 && /^[0-9a-f]{64}$/.test(preview.review ?? ""), "the preview lists no changes or no review digest");
  if (host === "claude-code") expect(String(preview.entryScript?.path).endsWith("/.irontrellis/guard/claude-entry"), "the preview names no entry script: " + JSON.stringify(preview.entryScript));
  expect(shown.stderr.includes("Preview only."), "the preview did not say it is a preview: " + tail(shown.stderr, 2));
  expect((existsSync(settings) ? readFileSync(settings, "utf8") : undefined) === before, "the preview changed " + settings);
  return preview;
}

/** install --write with no terminal on stdin is refused before anything is read or written. */
async function writeNeedsTerminal(bin, argv, project, host, env) {
  const settings = join(project, SETTINGS_OF[host]);
  const before = existsSync(settings) ? readFileSync(settings, "utf8") : undefined;
  const refusedWrite = await run(bin, argv, { cwd: project, env, codes: [0, 1, 2] });
  expect(refusedWrite.code === 1 && refusedWrite.stderr.includes("Run install --write in your own terminal outside the host session."), "install --write without a terminal exited " + refusedWrite.code + ": " + tail(refusedWrite.stderr || refusedWrite.stdout, 2));
  expect((existsSync(settings) ? readFileSync(settings, "utf8") : undefined) === before, "install --write without a terminal changed " + settings);
}

// ------------------------------------------------------------------ the confirmed-install mode (MR-545 addenda 03, 12 and 14)

/**
 * The terminal driver: runs a command on a real pseudo-terminal (python3 pty.fork: stdin, stdout and stderr of the command are
 * the terminal), waits for the product's own prompt "Type <phrase> to confirm this change.", and types the phrase only when
 * it matches what the caller expects (anything else gets an empty line, which cancels). No seam and no bypass: the product
 * sees a terminal because there is one. Prints { code, typed, output } as JSON.
 */
const PTY_DRIVER_FILE = join(TMP, "terminal-driver.py");
async function typedCommand(argv, expectPattern, { cwd, env }) {
  if (!existsSync(PTY_DRIVER_FILE)) writeFileSync(PTY_DRIVER_FILE, PTY_DRIVER);
  const out = await run("python3", [PTY_DRIVER_FILE, expectPattern, "180", ...argv], { cwd, env, timeout: 240_000 });
  return parseJson(out.stdout, "the terminal driver's report");
}

/** Host payloads as each host sends them (the protocol modules' own notes), and the events used per host. */
const hostPayload = (host, event, cwd, session, extra = {}) => (host === "claude-code" ? claudePayload(event, cwd, extra, session)
  : host === "codex" ? JSON.stringify({ session_id: session, transcript_path: null, cwd, hook_event_name: event, model: "gpt-5.2-codex", ...(event === "PreToolUse" ? { permission_mode: "default", turn_id: "turn-verify-install-1", tool_use_id: "call_VerifyInstall0000000001" } : {}), ...extra })
    : JSON.stringify({ conversation_id: session, generation_id: "gen-verify-install-1", model: "default", hook_event_name: event, cursor_version: "0.0.0-verify-install", workspace_roots: [cwd], user_email: null, transcript_path: null, cwd, ...extra }));
const HOST_EVENTS = {
  "claude-code": { start: ["SessionStart", { source: "startup" }], shell: ["PreToolUse", { tool_name: "Bash", tool_input: { command: "npm test", description: "Run the tests" } }], end: ["SessionEnd", { reason: "prompt_input_exit" }] },
  codex: { start: ["SessionStart", { source: "startup" }], shell: ["PreToolUse", { tool_name: "shell", tool_input: { command: "npm test" } }], end: ["SessionEnd", { reason: "exit" }] },
  cursor: { start: ["sessionStart", { is_background_agent: false, composer_mode: "agent" }], shell: ["beforeShellExecution", { command: "npm test" }], end: ["sessionEnd", { reason: "completed" }] },
};
/** The verdict a host would read from a tool reply. */
function verdictOf(host, r) {
  let body;
  try { body = r.stdout.trim() ? JSON.parse(r.stdout) : undefined; } catch { body = undefined; }
  if (host === "cursor") return { verdict: body?.permission ?? (r.code === 2 ? "deny" : "none"), reason: String(body?.user_message ?? r.stderr) };
  const out = body?.hookSpecificOutput;
  return { verdict: out?.permissionDecision ?? (r.code === 2 ? "deny" : "none"), reason: String(out?.permissionDecisionReason ?? r.stderr) };
}
/** The policy decided: a deny that names ACTION_NOT_ALLOWED (the history was read and the grant checked). */
const policyDeny = (host, r) => { const v = verdictOf(host, r); return v.verdict === "deny" && /ACTION_NOT_ALLOWED/.test(v.reason) && (host === "claude-code" ? r.code === 2 : r.code === 0 || r.code === 2); };
/** The entry refused without deciding: exit 2, reason bytes, and no policy outcome. */
const refusedUnverified = (r) => r.code === 2 && !/ACTION_NOT_ALLOWED/.test(r.stdout + r.stderr) && (r.stdout + r.stderr).trim().length >= 20;
const said = (r) => "exit " + r.code + " " + tail(r.stdout.trim() || r.stderr.trim() || "nothing", 2).slice(0, 300);

/** The IronTrellis handler install wrote for one event of a host settings file: { command, args? }, or undefined. */
function installedHandler(host, settingsFile, event) {
  if (!existsSync(settingsFile)) return undefined;
  const groups = JSON.parse(readFileSync(settingsFile, "utf8")).hooks?.[event];
  if (!Array.isArray(groups)) return undefined;
  const handlers = groups.flatMap((group) => (Array.isArray(group?.hooks) ? group.hooks : [group]));
  const ours = handlers.filter((h) => typeof h?.command === "string" && (h.command.endsWith("/.irontrellis/guard/claude-entry") || h.command.includes("/bin/irontrellis-hook.mjs")));
  expect(ours.length <= 1, settingsFile + " has " + ours.length + " IronTrellis handlers for " + event);
  return ours[0];
}

const CONFIRMED = OPT.confirmed ? (() => {
  const home = userInfo().homedir, guard = join(home, ".irontrellis", "guard");
  return { home, guard, account: join(guard, "account.json"), base: join(home, "irontrellis-verify-confirmed-" + process.pid), entriesAtStart: undefined };
})() : undefined;
/** The operator's environment for install: the caller's, with no IRONTRELLIS_* at all (nothing to capture) and the layout's bin first. */
const operatorEnv = (binDirs) => { const env = envWith(binDirs); delete env.IRONTRELLIS_HOME; return env; };
/** What a host passes to a hook: its own environment, with values a project could set. The entry must ignore every one of them. */
const hostEnvFor = (project) => ({ PATH: BASE_ENV.PATH, HOME: CONFIRMED.home, CLAUDE_PROJECT_DIR: project, IRONTRELLIS_HOME: "/nonexistent/verify-install", IRONTRELLIS_HOOK_CONFIG: "/nonexistent/verify-install/irontrellis-hook.json", IRONTRELLIS_HISTORY: "/nonexistent/verify-install/history.jsonl", NODE_OPTIONS: "--no-such-option-verify-install" });
const dispatch = (handler, cwd, input, codes = [0, 1, 2]) => (handler.args
  ? run(handler.command, handler.args, { cwd, env: hostEnvFor(cwd), input, codes })
  : run("/bin/sh", ["-c", handler.command], { cwd, env: hostEnvFor(cwd), input, codes }));
function accountFile() {
  const text = readFileSync(CONFIRMED.account, "utf8"), st = lstatSync(CONFIRMED.account, { bigint: true });
  return { text, doc: JSON.parse(text), mode: Number(st.mode & 0o7777n), mtimeNs: st.mtimeNs, regular: st.isFile() && st.nlink === 1n };
}
const mtimeNs = (path) => lstatSync(path, { bigint: true }).mtimeNs;

/**
 * One entry, end to end, on the real account: init, the read-only preview, install --write confirmed by typing the phrase on a
 * terminal, the account record and host settings it wrote, real hook calls through the written entry (with the decision
 * checked), the refusal paths on the real account file, then install --remove (previewed, typed) and what it leaves.
 */
async function confirmedEntry(layout, host, scope) {
  const label = layout.name + " " + host + " " + scope, list = [], done = [];
  const dir = join(CONFIRMED.base, layout.name, host, scope);
  const project = join(dir, scope === "project" ? "project" : "seed"), work = scope === "project" ? project : join(dir, "work");
  for (const made of [project, work]) mkdirSync(made, { recursive: true, mode: 0o700 });
  await run(layout.bin, ["init", "--agent", host, "--dir", project, "--allow", "write-file", "--expires", "+7d"], { cwd: project, env: layout.env });
  let policyFile = join(project, "irontrellis-hook.json");
  if (scope === "user") {
    // The account policy: the file init wrote, moved out of any project folder (a user policy may not sit in a project or in the call's folder).
    mkdirSync(join(dir, "policy"), { mode: 0o700 });
    renameSync(policyFile, join(dir, "policy", "account-policy.json"));
    policyFile = join(dir, "policy", "account-policy.json");
  }
  const history = JSON.parse(readFileSync(policyFile, "utf8")).history;
  const location = scope === "project" ? project : policyFile;
  const scopeArgs = scope === "project" ? ["--scope", "project", "--dir", project] : ["--scope", "user", "--account-policy", policyFile];
  const before = existsSync(CONFIRMED.account) ? accountFile().doc.entries.length : 0;

  // 1. The read-only preview.
  const shown = await run(layout.bin, ["install", host, ...scopeArgs], { cwd: work, env: layout.env });
  const preview = parseJson(shown.stdout, label + ": the install preview");
  expect(preview.written === false && preview.proposed?.host === host && preview.proposed?.scope === scope && preview.proposed?.selectors?.failOpen === false && /^[0-9a-f]{64}$/.test(preview.review ?? ""), label + ": the preview proposes " + tail(shown.stdout, 6));
  expect((existsSync(CONFIRMED.account) ? accountFile().doc.entries.length : 0) === before, label + ": the preview changed account.json");

  // 2. The confirmed install: the phrase the product asks for is the one the preview's review digest gives.
  const phrase = "install " + preview.review.slice(0, 12);
  const typed = await typedCommand([layout.bin, "install", host, ...scopeArgs, "--write"], "install [0-9a-f]{12}", { cwd: work, env: layout.env });
  expect(typed.code === 0 && typed.typed === phrase && typed.output.includes("Installation saved."), label + ": install --write on a terminal exited " + typed.code + " after typing " + JSON.stringify(typed.typed) + " (the preview's phrase: " + phrase + "): " + tail(typed.output, 4));
  const account = accountFile();
  expect(account.mode === 0o600 && account.regular && (statSync(CONFIRMED.guard).mode & 0o7777) === 0o700, label + ": account.json mode " + account.mode.toString(8) + ", guard folder mode " + (statSync(CONFIRMED.guard).mode & 0o7777).toString(8));
  const rows = account.doc.entries.filter((e) => e.host === host && e.scope === scope && e.route === "hook" && (e.project?.path ?? e.defaults?.path) === location);
  expect(rows.length === 1 && account.doc.entries.length === before + 1, label + ": account.json holds " + rows.length + " matching entries of " + account.doc.entries.length + " (before: " + before + ")");
  const row = rows[0];
  expect(row.selectors.failOpen === false, label + ": the recorded entry is fail-open");
  expect(row.launcher.path === layout.launcher(), label + ": the recorded launcher " + row.launcher.path + " is not this layout's " + layout.launcher());
  expect(account.doc.uid === userInfo().uid && account.doc.home === CONFIRMED.home, label + ": account.json names uid " + account.doc.uid + " and home " + account.doc.home);
  const settingsFile = row.settings;
  const expectedSettings = join(scope === "project" ? project : CONFIRMED.home, SETTINGS_OF[host]);
  expect(settingsFile === expectedSettings && existsSync(settingsFile), label + ": the entry was written to " + settingsFile + ", expected " + expectedSettings);
  // install publishes the record before the host entry (the reverse of removal).
  expect(account.mtimeNs <= mtimeNs(settingsFile), label + ": account.json was written after the host settings");
  const ev = HOST_EVENTS[host];
  const handler = (event) => { const h = installedHandler(host, settingsFile, event); expect(h !== undefined, label + ": " + settingsFile + " has no IronTrellis handler for " + event); return h; };
  const form = handler(ev.shell[0]);
  if (host === "claude-code") expect(Array.isArray(form.args) && form.command === join(CONFIRMED.guard, "claude-entry") && (statSync(form.command).mode & 0o7777) === 0o700, label + ": the Claude Code entry is " + JSON.stringify(form).slice(0, 200));
  done.push("installed (typed " + phrase + "; " + (form.args ? "exec form" : "command-string form") + " in " + settingsFile.replace(CONFIRMED.home, "~") + ")");

  // 3. Real hook calls through the written entry, and the decision.
  const session = "verify-install-" + layout.name + "-" + host + "-" + scope;
  const send = (name, cwd, id, extra) => dispatch(handler(name), cwd, hostPayload(host, name, cwd, id, extra));
  if (host === "claude-code") list.push(...await claudeSession(label, (event, input, codes) => dispatch(handler(event), work, input, codes), work, history, session, scope === "project"));
  else {
    const begun = await send(ev.start[0], work, session, ev.start[1]);
    if (begun.code !== 0 || !/IronTrellis/.test(begun.stdout)) list.push(label + ": " + ev.start[0] + " answered " + said(begun));
    const denied = await send(ev.shell[0], work, session, ev.shell[1]);
    if (!policyDeny(host, denied)) list.push(label + ": " + ev.shell[0] + " (not granted) answered " + said(denied) + " instead of a deny naming ACTION_NOT_ALLOWED");
    await send(ev.end[0], work, session, ev.end[1]);
  }
  if (list.length === 0) done.push("dispatched (session admitted; the ungranted shell call denied: ACTION_NOT_ALLOWED)");

  // 4. The refusal paths, on the real account file and the real bound files. Every change is undone, then the policy must decide again.
  const second = session + "-refusals";
  await send(ev.start[0], work, second, ev.start[1]);
  const tool = (cwd = work) => send(ev.shell[0], cwd, second, ev.shell[1]);
  const decides = async (when) => { const r = await tool(); if (!policyDeny(host, r)) list.push(label + ": " + when + ": expected the policy's deny (ACTION_NOT_ALLOWED), got " + said(r)); };
  const refuses = async (what, cwd) => { const r = await tool(cwd); if (refusedUnverified(r)) done.push("refused: " + what); else list.push(label + ": " + what + ": expected a refusal (exit 2, no decision), got " + said(r)); };
  await decides("before the refusal rows");
  const original = readFileSync(CONFIRMED.account), moved = CONFIRMED.account + ".verify-install-moved";
  try {
    chmodSync(CONFIRMED.account, 0o640);
    await refuses("account.json group-readable (0640)");
    chmodSync(CONFIRMED.account, 0o600);
    writeFileSync(CONFIRMED.account, Buffer.concat([original, Buffer.from(" ")]));
    await refuses("account.json with one byte appended (tamper)");
    writeFileSync(CONFIRMED.account, original);
    renameSync(CONFIRMED.account, moved);
    await refuses("account.json missing");
    symlinkSync(moved, CONFIRMED.account);
    await refuses("account.json replaced by a symbolic link to the same bytes");
    unlinkSync(CONFIRMED.account);
    renameSync(moved, CONFIRMED.account);
  } finally {
    // Whatever happened above, leave the account file as install wrote it.
    if (existsSync(moved)) { try { unlinkSync(CONFIRMED.account); } catch { /* absent */ } renameSync(moved, CONFIRMED.account); }
    if (!readFileSync(CONFIRMED.account).equals(original)) writeFileSync(CONFIRMED.account, original);
    chmodSync(CONFIRMED.account, 0o600);
  }
  const bound = readFileSync(policyFile);
  try {
    writeFileSync(policyFile, Buffer.concat([bound, Buffer.from("\n")]));
    await refuses("the bound " + (scope === "project" ? "project config" : "account policy") + " changed by one byte (tamper)");
  } finally { writeFileSync(policyFile, bound); }
  if (scope === "project") {
    const nested = join(project, "verify-install-nested"), outside = join(dir, "unregistered");
    mkdirSync(nested, { mode: 0o700 });
    writeFileSync(join(nested, "irontrellis-hook.json"), bound, { mode: 0o600 });
    await refuses("CONFIGURED-UNREGISTERED: an unbound irontrellis-hook.json nearer than the bound one", nested);
    rmSync(nested, { recursive: true, force: true });
    mkdirSync(outside, { mode: 0o700 });
    await refuses("a folder no entry records", outside);
  } else {
    writeFileSync(join(work, "irontrellis-hook.json"), bound, { mode: 0o600 });
    await refuses("CONFIGURED-UNREGISTERED: an unbound irontrellis-hook.json in a folder the user entry would cover");
    unlinkSync(join(work, "irontrellis-hook.json"));
  }
  await decides("after every file was put back");
  await send(ev.end[0], work, second, ev.end[1]);

  // 5. install --remove: previewed, typed, the host entry first and then the record; account.json stays.
  const stale = handler(ev.shell[0]);
  const removalShown = await run(layout.bin, ["install", host, "--remove", ...scopeArgs], { cwd: work, env: layout.env });
  const removal = parseJson(removalShown.stdout, label + ": the removal preview");
  expect(removal.written === false && removal.action === "remove" && removal.removed?.host === host && removal.remaining === before, label + ": the removal preview says " + tail(removalShown.stdout, 6));
  expect(accountFile().text === account.text && installedHandler(host, settingsFile, ev.shell[0]) !== undefined, label + ": the removal preview changed something");
  const removed = await typedCommand([layout.bin, "install", host, "--remove", ...scopeArgs, "--write"], "remove " + host + " " + scope, { cwd: work, env: layout.env });
  expect(removed.code === 0 && removed.typed === "remove " + host + " " + scope, label + ": install --remove --write on a terminal exited " + removed.code + " after typing " + JSON.stringify(removed.typed) + ": " + tail(removed.output, 4));
  expect(existsSync(CONFIRMED.account), label + ": account.json was deleted by the removal");
  const after = accountFile();
  expect(after.mode === 0o600 && after.doc.entries.length === before && !after.doc.entries.some((e) => e.host === host && e.scope === scope && (e.project?.path ?? e.defaults?.path) === location), label + ": after removal account.json holds " + after.doc.entries.length + " entries (expected " + before + ")");
  if (existsSync(settingsFile)) {
    for (const event of Object.keys(HOST_TIMEOUT_EVENTS[host])) expect(installedHandler(host, settingsFile, event) === undefined, label + ": " + settingsFile + " still has the handler for " + event);
    // The host entry is removed first, then the record: the settings file is never newer than account.json.
    expect(mtimeNs(settingsFile) <= after.mtimeNs, label + ": the host settings were written after account.json during removal");
  }
  const late = await dispatch(stale, work, hostPayload(host, ev.shell[0], work, second, ev.shell[1]));
  if (!refusedUnverified(late)) list.push(label + ": the removed entry's command still answered " + said(late));
  else done.push("removed (typed remove " + host + " " + scope + "; " + after.doc.entries.length + " entries left; the old command now refuses)");
  return problems(list, done.join("; "));
}


async function mcpFlows(project, bin, env, label) {
  const list = [];
  // Gateway, exactly-once: the README quickstart through a real MCP client.
  const gatewayCase = join(TMP, `${label}-gateway-case`);
  const setup = docLine("packages/mcp-gateway/README.md", "irontrellis-mcp-gateway setup /absolute/new-case");
  await run(bin("irontrellis-mcp-gateway"), substitute(argvOf(setup), { "/absolute/new-case": gatewayCase }).slice(1), { env });
  const config = join(gatewayCase, "gateway.json");
  const serve = docLine("packages/mcp-gateway/README.md", "irontrellis-mcp-gateway --config /absolute/new-case/gateway.json");
  const serveArgs = substitute(argvOf(serve), { "/absolute/new-case": gatewayCase }).slice(1);
  const first = await probe(project, { command: bin("irontrellis-mcp-gateway"), args: serveArgs, calls: [
    { name: "read_incident", arguments: { document: "incident" } },
    { name: "create_incident_ticket", arguments: { title: "Investigate incident 42" } },
    { name: "create_incident_ticket", arguments: { title: "Investigate incident 42" } },
    { name: "irontrellis_why", arguments: { job: "create_incident_ticket" } },
  ] }, env);
  const expectedTools = ["create_incident_ticket", "irontrellis_status", "irontrellis_why", "read_incident"];
  if (JSON.stringify([...first.protocolTools].sort()) !== JSON.stringify(expectedTools)) list.push(`gateway tools ${first.protocolTools.join(", ")}, expected ${expectedTools.join(", ")}`);
  if (first.server?.name !== "irontrellis-mcp-gateway" || first.server?.version !== VERSION) list.push(`gateway serverInfo ${JSON.stringify(first.server)}`);
  const statuses = first.calls.map((call) => call.structuredContent?.status ?? (call.isError ? "ERROR" : "?"));
  if (statuses[0] !== "RESPONSE_RETAINED" || statuses[1] !== "RESPONSE_RETAINED" || statuses[2] !== "RECONCILIATION_ONLY" || first.calls[3].isError) list.push(`gateway calls answered ${statuses.join(", ")}: ${first.calls.map((call) => call.text.slice(0, 160)).join(" | ")}`);
  const inspect = docLine("packages/mcp-gateway/README.md", "irontrellis-mcp-ops inspect --config /absolute/new-case/gateway.json");
  parseJson((await run(bin("irontrellis-mcp-ops"), substitute(argvOf(inspect), { "/absolute/new-case": gatewayCase }).slice(1), { env })).stdout, "irontrellis-mcp-ops inspect");
  const revoke = docLine("packages/mcp-gateway/README.md", "irontrellis-mcp-ops revoke --config /absolute/new-case/gateway.json --authority write");
  await run(bin("irontrellis-mcp-ops"), substitute(argvOf(revoke), { "/absolute/new-case": gatewayCase }).slice(1), { env });
  // README: after the revoke, a job that already ran answers RECONCILIATION_ONLY with the retained reply.
  const after = await probe(project, { command: bin("irontrellis-mcp-gateway"), args: ["--config", config], calls: [{ name: "create_incident_ticket", arguments: { title: "Investigate incident 42" } }] }, env);
  if (after.calls[0].structuredContent?.status !== "RECONCILIATION_ONLY") list.push(`gateway after revoke answered ${after.calls[0].text.slice(0, 200)}`);
  // Per-call mode.
  const perCallCase = join(TMP, `${label}-gateway-per-call`);
  await run(bin("irontrellis-mcp-gateway"), ["setup", perCallCase, "--mode", "per-call"], { env });
  const perCall = await probe(project, { command: bin("irontrellis-mcp-gateway"), args: ["--config", join(perCallCase, "gateway.json")], calls: [{ name: "create_incident_ticket", arguments: { title: "one" } }] }, env);
  if (perCall.calls[0].structuredContent?.status !== "FORWARDED") list.push(`per-call gateway answered ${perCall.calls[0].text.slice(0, 200)}`);
  const modern = await probe(project, { command: bin("irontrellis-mcp-gateway"), args: ["--config", join(perCallCase, "gateway.json")], protocol: "2026-07-28", calls: [{ name: "create_incident_ticket", arguments: { title: "two" } }] }, env);
  if (modern.protocol !== "2026-07-28" || modern.calls[0].structuredContent?.status !== "FORWARDED") list.push(`per-call gateway at 2026-07-28 (${modern.protocol}) answered ${modern.calls[0].text.slice(0, 200)}`);

  // Evidence server: README quickstart (setup + demo), then our own client against both bin names.
  const evidenceCase = join(TMP, `${label}-evidence-case`);
  const evSetup = docLine("packages/mcp-evidence/README.md", "irontrellis-evidence-setup /absolute/new-case");
  await run(bin("irontrellis-evidence-setup"), substitute(argvOf(evSetup), { "/absolute/new-case": evidenceCase }).slice(1), { env });
  const evDemo = docLine("packages/mcp-evidence/README.md", "irontrellis-evidence-demo /absolute/new-case/gateway.json");
  const demo = await run(bin("irontrellis-evidence-demo"), substitute(argvOf(evDemo), { "/absolute/new-case": evidenceCase }).slice(1), { env, timeout: 90_000 });
  for (const expected of ["Tools: irontrellis_collect_evidence", '"RECORDED"', '"RECONCILIATION_ONLY"', '"packetVerified": true']) if (!demo.stdout.includes(expected)) list.push(`evidence demo output lacks ${expected}`);
  for (const name of ["irontrellis-evidence", "irontrellis-mcp"]) for (const protocol of [undefined, "2026-07-28"]) {
    const operationId = `verify-install:${name}:${protocol ?? "2025"}`;
    const out = await probe(project, { command: bin(name), args: ["--config", join(evidenceCase, "gateway.json")], ...(protocol ? { protocol } : {}), calls: [
      { name: "irontrellis_collect_evidence", arguments: { operationId, resource: "incident:42" } },
      { name: "irontrellis_collect_evidence", arguments: { operationId, resource: "incident:42" } },
    ] }, env);
    if (out.protocolTools.join(",") !== "irontrellis_collect_evidence") list.push(`${name} tools: ${out.protocolTools.join(", ")}`);
    if (protocol && out.protocol !== protocol) list.push(`${name} negotiated ${out.protocol}, expected ${protocol}`);
    const got = out.calls.map((call) => `${call.structuredContent?.status}/${call.structuredContent?.packetVerified}`);
    if (got.join(",") !== "RECORDED/true,RECONCILIATION_ONLY/true") list.push(`${name} (${out.protocol}) calls answered ${got.join(", ")}: ${out.calls.map((call) => call.text.slice(0, 160)).join(" | ")}`);
  }
  return problems(list, `gateway (exactly-once: RESPONSE_RETAINED, RECONCILIATION_ONLY, revoke; per-call: FORWARDED, also at 2026-07-28) and evidence server (irontrellis-evidence and irontrellis-mcp, 2025 era and 2026-07-28: RECORDED, RECONCILIATION_ONLY) over stdio with @modelcontextprotocol/client ${MCP_CLIENT_VERSION}`);
}

// ------------------------------------------------------------------ Python

const PYTHON = process.env.PYTHON ?? "python3";
// The Python package is frozen at format 1 and keeps the version it was frozen at (BUILD §8; scripts/check-versions.mjs).
const PYTHON_VERSION = "1.0.0rc1";
const venvBin = (venv, name) => join(venv, "bin", name);

// ------------------------------------------------------------------ main

console.log(`verify-install: ${workspace.length} publishable packages at ${VERSION}, node ${process.version} on ${process.platform}/${process.arch}; temporary directory ${TMP}\n`);
const state = {};

const built = await check("build", "pnpm -r build", async () => {
  if (OPT.skipBuild) return "skipped (--skip-build)";
  await run("pnpm", ["-r", "build"], { cwd: ROOT, env: { ...BASE_ENV, TMPDIR: tmpdir() }, timeout: 600_000 });
  return "all packages built";
});

const pnpmVersion = built ? (await run("pnpm", ["--version"], { cwd: ROOT }).catch(() => ({ stdout: "?" }))).stdout.trim() : "?";
// The workspace pins its package manager (`packageManager`, also PNPM_VERSION in the workflows and corepack in the
// witness image): the tarballs are packed by exactly that pnpm.
const pinnedPnpm = /^pnpm@(\d+\.\d+\.\d+)$/.exec(rootManifest.packageManager ?? "")?.[1];
await check("build", `pnpm ${pinnedPnpm ?? "?"} (the packageManager pin) packs`, () => {
  expect(pinnedPnpm !== undefined, `package.json packageManager ${JSON.stringify(rootManifest.packageManager)} is not pnpm@<x.y.z>`);
  expect(pnpmVersion === pinnedPnpm, `pnpm --version is ${pnpmVersion}, the workspace pins ${pinnedPnpm}`);
  return `pnpm ${pnpmVersion}`;
}, built);
const packTitle = OPT.tarballs === undefined ? `pnpm pack (pnpm ${pnpmVersion}) of ${workspace.length} packages` : `the ${workspace.length} tarballs in ${OPT.tarballs} (packed earlier; not rebuilt, not repacked)`;
const didPack = await check("pack", packTitle, async () => {
  const list = [];
  if (OPT.tarballs !== undefined) {
    // Exactly one tarball per publishable package at this version, and nothing else: what is verified is what is published.
    const expected = new Set(workspace.map(({ manifest }) => tarballName(manifest.name, manifest.version)));
    const present = readdirSync(OPT.tarballs).filter((file) => file.endsWith(".tgz"));
    for (const file of present) if (!expected.has(file)) list.push(`${file}: not a publishable package at ${VERSION}`);
    for (const file of expected) if (!present.includes(file)) list.push(`${file}: missing`);
    if (list.length) return problems(list, "");
    for (const file of expected) cpSync(join(OPT.tarballs, file), join(dirs.tarballs, file));
  }
  for (const { dir, manifest } of workspace) {
    if (OPT.tarballs === undefined) await run("pnpm", ["pack", "--config.pnpmfile=" + join(ROOT, "scripts", "pack-hooks.cjs"), "--pack-destination", dirs.tarballs], { cwd: dir, env: { ...BASE_ENV, TMPDIR: tmpdir() }, timeout: 180_000 });
    const file = join(dirs.tarballs, tarballName(manifest.name, manifest.version));
    if (!existsSync(file)) { list.push(`${manifest.name}: ${posix.basename(file)} was not written`); continue; }
    const data = readFileSync(file);
    const entries = readTarGz(file);
    const files = new Map();
    for (const entry of entries) {
      if (!entry.path.startsWith("package/")) { list.push(`${manifest.name}: ${entry.path} is outside package/`); continue; }
      if (entry.type !== undefined) { list.push(`${manifest.name}: ${entry.path} is not a regular file`); continue; }
      files.set(entry.path.slice("package/".length), entry);
    }
    const packedManifest = JSON.parse(files.get("package.json").data.toString("utf8"));
    packed.set(manifest.name, { file, integrity: sha512(data), shasum: sha1(data), manifest: packedManifest, files, bytes: data.length });
  }
  state.tarballs = [...packed.values()].map(({ file, bytes, integrity }) => ({ file: posix.basename(file), bytes, integrity }));
  return problems(list, [...packed.values()].map(({ file, bytes, integrity }) => `${posix.basename(file)} ${(bytes / 1024).toFixed(0)} KiB ${integrity}`).join(", "));
}, built);

await check("tarball", "release archives omit test bindings and keep the ordinary client results", async () => {
  await run(process.execPath, [join(ROOT, "scripts", "check-release-seams.mjs"), dirs.tarballs]);
  return "five inert release maps, three modes and exact client outputs";
}, didPack);

for (const name of byName.keys()) {
  const ok = didPack && packed.has(name);
  await check("tarball", `${name}: files`, () => { const { list, summary } = contentsProblems(name, packed.get(name).files); return problems(list, summary); }, ok);
  await check("tarball", `${name}: manifest, exports, bin`, () => { const { manifest, files } = packed.get(name); const { list, summary } = manifestProblems(name, manifest, files); return problems(list, summary); }, ok);
  await check("tarball", `${name}: imports resolve and are declared`, () => { const { manifest, files } = packed.get(name); const { list, summary } = importProblems(name, manifest, files); return problems(list, summary); }, ok);
}

// ---------------------------------------------------------------- npm, tarball files only

const npmProject = join(TMP, "npm-consumer");
const npmBin = (name) => join(npmProject, "node_modules", ".bin", name);
const npmEnv = envWith([join(npmProject, "node_modules", ".bin")]);
const npmInstalled = await check("npm", "npm install <tarball files> (no registry for @ramex-labs)", async () => {
  // A dead registry for our scope: anything of ours that does not come from a tarball fails at once.
  makeProject(npmProject, { "@ramex-labs:registry": "http://127.0.0.1:9/", "fetch-retries": "0" });
  const tarballs = [...packed.values()].map(({ file }) => file);
  await run("npm", ["install", "--no-audit", "--no-fund", ...tarballs, ...PEER_SPECS, `@modelcontextprotocol/client@${MCP_CLIENT_VERSION}`, `typescript@${TS_RANGE}`, `@types/node@${TYPES_NODE_RANGE}`], { cwd: npmProject, env: npmEnv, timeout: 600_000 });
  const lock = JSON.parse(readFileSync(join(npmProject, "package-lock.json"), "utf8"));
  const list = [];
  const ours = Object.entries(lock.packages).filter(([path]) => [...packed.keys()].some((name) => path.endsWith(`node_modules/${name}`)));
  for (const [path, entry] of ours) {
    if (path.split("node_modules/").length > 2) list.push(`${path}: a second, nested copy`);
    if (!String(entry.resolved ?? "").startsWith("file:")) list.push(`${path} resolved from ${entry.resolved}`);
    const name = path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length);
    if (entry.integrity && entry.integrity !== packed.get(name)?.integrity) list.push(`${path}: integrity differs from the packed tarball`);
  }
  if (ours.length !== packed.size) list.push(`${ours.length} of our packages in the lockfile, expected ${packed.size}`);
  const ls = await run("npm", ["ls", "--all", "--json"], { cwd: npmProject, env: npmEnv, codes: [0, 1] });
  if (ls.code !== 0) list.push(`npm ls --all reports problems: ${JSON.stringify(parseJson(ls.stdout, "npm ls").problems ?? tail(ls.stderr))}`);
  const core = byName.has("@ramex-labs/irontrellis") ? "; the core resolved once, from its tarball, for every dependent" : "";
  return problems(list, `${ours.length} packages from their tarballs${core}; npm ls --all clean`);
}, didPack);

await check("npm", "every bin: --help and --version", () => binsRespond(join(npmProject, "node_modules", ".bin"), npmEnv), npmInstalled);
await check("npm", "ESM import and require() of every public subpath", () => importsWork(npmProject, npmEnv), npmInstalled);
await check("npm", "public imports stay inert and test-only exports stay closed in all three modes", () => testSeamsFailClosed(npmProject, npmEnv), npmInstalled);
await check("npm", "consumer type-check (tsc --noEmit)", () => typesResolve(npmProject, npmEnv), npmInstalled);

// A ranged peer is tested at both ends: above at the version the workspace tests with, here at the range's floor
// (a fresh project, today's registry for everything else, so a transitive package that raises its own peer floor
// past ours shows up as an npm ls problem).
const floorProject = join(TMP, "npm-peer-floor");
await check("npm", `ranged peers at their floor (${PEER_FLOORS.join(", ") || "none"}): npm ls --all, every public subpath imports`, async () => {
  if (PEER_FLOORS.length === 0) return "no ranged peers";
  makeProject(floorProject, { "@ramex-labs:registry": "http://127.0.0.1:9/", "fetch-retries": "0" });
  const floorEnv = envWith([join(floorProject, "node_modules", ".bin")]);
  const floorNames = new Set(PEER_FLOORS.map((spec) => spec.slice(0, spec.lastIndexOf("@"))));
  const others = PEER_SPECS.filter((spec) => !floorNames.has(spec.slice(0, spec.lastIndexOf("@"))));
  const tarballs = [...packed.values()].map(({ file }) => file);
  await run("npm", ["install", "--no-audit", "--no-fund", ...tarballs, ...PEER_FLOORS, ...others, `@modelcontextprotocol/client@${MCP_CLIENT_VERSION}`], { cwd: floorProject, env: floorEnv, timeout: 600_000 });
  const ls = await run("npm", ["ls", "--all", "--json"], { cwd: floorProject, env: floorEnv, codes: [0, 1] });
  if (ls.code !== 0) return problems([`npm ls --all reports problems: ${JSON.stringify(parseJson(ls.stdout, "npm ls").problems ?? tail(ls.stderr))}`], "");
  return `npm ls --all clean; ${await importsWork(floorProject, floorEnv)}`;
}, didPack);

await check("anchor-outbox", "installed public exports, raw-call preparation and closed inputs", async () => {
  writeFileSync(join(npmProject, "anchor-outbox-smoke.mjs"), readFileSync(join(ROOT, "scripts/anchor-outbox-install-smoke.mjs")));
  return (await run(process.execPath, ["anchor-outbox-smoke.mjs"], { cwd: npmProject, env: npmEnv })).stdout.trim();
}, npmInstalled);

await check("docs", "core README quickstart (the JS block, verbatim)", async () => {
  const dir = join(npmProject, "core-quickstart");
  mkdirSync(dir);
  writeFileSync(join(dir, "quickstart.mjs"), codeBlock("packages/core/README.md", "## 60-second quickstart", "js"));
  const out = (await run(process.execPath, ["quickstart.mjs"], { cwd: dir, env: npmEnv })).stdout;
  const expected = ["ALLOW", "[ 'collect' ]", "DENY REVOKED", "true MATCHES VERIFIED"];
  const lines = out.trim().split("\n");
  expect(JSON.stringify(lines) === JSON.stringify(expected), `printed ${JSON.stringify(lines)}, the README says ${JSON.stringify(expected)}`);
  writeFileSync(join(dir, "read-only.mjs"), codeBlock("packages/core/README.md", "## Read-only use", "js") + "\nif (report.ok !== true) { console.error(JSON.stringify(report.failures)); process.exit(1); }\n");
  await run(process.execPath, ["read-only.mjs"], { cwd: dir, env: npmEnv });
  return `printed ${expected.join(" / ")} as documented; the read-only block verifies the history`;
}, npmInstalled);

await check("docs", "managed-agents README: your own tool, type-checked, run and started again (verbatim)", async () => {
  const file = "packages/managed-agents/README.md", heading = "## Your own tool, from start to restart";
  const dir = join(npmProject, "own-tool");
  mkdirSync(dir);
  writeFileSync(join(dir, "agent.ts"), codeBlock(file, heading, "ts"));
  const tsc = argvOf(docLine(file, "npx tsc --noEmit --strict --module nodenext --target es2023 --types node agent.ts"));
  await run(npmBin("tsc"), tsc.slice(2), { cwd: dir, env: npmEnv, timeout: 180_000 });
  let printed = "";
  for (let start = 0; start < 2; start += 1) printed += (await run(process.execPath, ["agent.ts"], { cwd: dir, env: npmEnv })).stdout;
  expect(printed === codeBlock(file, heading, "text"), `printed ${JSON.stringify(printed)}, not what the README says`);
  const types = readFileSync(join(dir, "history.jsonl"), "utf8").trim().split("\n").map((line) => JSON.parse(line).event.type);
  expect(types.filter((type) => type === "REQUEST_REFUSED").length > 0, "the refused call is not in the history, though the README says so");
  return "type-checks under --strict; the tool ran once in two starts, and the refusal is recorded";
}, npmInstalled);

await check("docs", "core README: the quickstart runs under the file name it gives, in a project as npm init makes it", async () => {
  const doc = "packages/core/README.md";
  docLine(doc, "Save this as `quickstart.mjs` and run `node quickstart.mjs`.");
  const dir = join(npmProject, "core-commonjs");
  mkdirSync(dir);
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "app", version: "1.0.0", type: "commonjs" }));
  writeFileSync(join(dir, "quickstart.mjs"), codeBlock(doc, "## 60-second quickstart", "js"));
  const out = (await run(process.execPath, ["quickstart.mjs"], { cwd: dir, env: npmEnv })).stdout;
  expect(out.startsWith("ALLOW\n"), `printed ${tail(out, 4)}`);
  return "runs as quickstart.mjs in a commonjs project";
}, npmInstalled);

await check("docs", "core README: opening the quickstart's history again (the JS block, verbatim)", async () => {
  const dir = join(npmProject, "core-again"), doc = "packages/core/README.md";
  mkdirSync(dir);
  const again = codeBlock(doc, "### Open it again", "js");
  writeFileSync(join(dir, "quickstart.mjs"), codeBlock(doc, "## 60-second quickstart", "js"));
  writeFileSync(join(dir, "again.mjs"), again);
  await run(process.execPath, ["quickstart.mjs"], { cwd: dir, env: npmEnv });
  const twice = await run(process.execPath, ["quickstart.mjs"], { cwd: dir, env: npmEnv, codes: [1] });
  expect(twice.stderr.includes("HISTORY_EXISTS"), `the second run said ${tail(twice.stderr, 4)}`);
  const fresh = again.replace(/const \{ domain \} = .*/, 'import { createLocalDomain } from "@ramex-labs/irontrellis/local"; const domain = createLocalDomain();');
  writeFileSync(join(dir, "fresh.mjs"), fresh);
  const refused = await run(process.execPath, ["fresh.mjs"], { cwd: dir, env: npmEnv, codes: [1] });
  expect(fresh !== again && refused.stderr.includes("PROFILE_MISMATCH"), `a new domain said ${tail(refused.stderr, 4)}`);
  const out = (await run(process.execPath, ["again.mjs"], { cwd: dir, env: npmEnv })).stdout;
  expect(out === "DENY REVOKED\n", `printed ${JSON.stringify(out)}`);
  return "a second quickstart is HISTORY_EXISTS, a new domain PROFILE_MISMATCH, the block prints DENY REVOKED";
}, npmInstalled);

await check("docs", "docs/reference/api-runtime.md: the worked example (the JS block, verbatim)", async () => {
  const dir = join(npmProject, "runtime-example");
  mkdirSync(dir);
  writeFileSync(join(dir, "worked.mjs"), codeBlock("docs/reference/api-runtime.md", "**Worked example:**", "js"));
  const out = (await run(process.execPath, ["worked.mjs"], { cwd: dir, env: npmEnv })).stdout;
  const expected = ["SIMULATION_RESULT SUBMITTED", "RECEIPT_RESULT ADMITTED", "[ [ 'OBLIGATION', 'duty:42', 'OPEN' ] ]"];
  expect(out === expected.join("\n") + "\n", `printed ${JSON.stringify(out)}, the page says ${JSON.stringify(expected)}`);
  return `printed ${expected.join(" / ")} as documented`;
}, npmInstalled);

await check("docs", "core README: verifyHistory compares with the published id and owner keys", async () => {
  docLine("packages/core/README.md", "`verifyHistory(path, { expectHistoryId, expectOwnerKeys })` with the values the owner published. A mismatch fails with `HISTORY_ID_MISMATCH` or `OWNER_KEYS_MISMATCH`");
  const dir = join(npmProject, "core-identity");
  mkdirSync(dir);
  writeFileSync(join(dir, "identity.mjs"), `import { createLocalOwner, createLocalDomain, verifyHistory } from "@ramex-labs/irontrellis/local";
const path = "./history.jsonl", owner = await createLocalOwner({ historyFile: path, domain: createLocalDomain(), owner: "operations", controller: "operator", now: Date.now });
owner.close();
const { historyId, ownerKeys } = verifyHistory(path).identity, other = "0x" + "ab".repeat(32);
const right = verifyHistory(path, { expectHistoryId: historyId, expectOwnerKeys: ownerKeys });
const wrong = verifyHistory(path, { expectHistoryId: other, expectOwnerKeys: [other] });
console.log(JSON.stringify({ right: [right.ok, right.identity.confirmed], wrong: [wrong.ok, /HISTORY_ID_MISMATCH/.test(wrong.failures.join()), /OWNER_KEYS_MISMATCH/.test(wrong.failures.join())] }));
`);
  const out = (await run(process.execPath, ["identity.mjs"], { cwd: dir, env: npmEnv })).stdout.trim();
  expect(out === '{"right":[true,true],"wrong":[false,true,true]}', `printed ${out}`);
  return "the published values are confirmed; others are HISTORY_ID_MISMATCH and OWNER_KEYS_MISMATCH";
}, npmInstalled);

await check("docs", "README dependency claims match the packed manifests", () => {
  const list = [];
  const deps = (name) => Object.keys(packed.get(name)?.manifest.dependencies ?? {}).sort().join(", ");
  const claims = [
    ["packages/core/README.md", "zero runtime dependencies", "@ramex-labs/irontrellis", ""],
    ["packages/cli/README.md", "one runtime dependency, `@ramex-labs/irontrellis`", "irontrellis", "@ramex-labs/irontrellis"],
    ["packages/mcp-evidence/README.md", "Dependencies: `@ramex-labs/irontrellis`, `@modelcontextprotocol/server` and `@modelcontextprotocol/client`", "@ramex-labs/irontrellis-mcp", "@modelcontextprotocol/client, @modelcontextprotocol/server, @ramex-labs/irontrellis"],
    ["packages/mcp-gateway/README.md", "Dependencies: `@ramex-labs/irontrellis`, `@ramex-labs/irontrellis-remote`, `jose`, `@modelcontextprotocol/server` and `@modelcontextprotocol/client`", "@ramex-labs/irontrellis-mcp-gateway", "@modelcontextprotocol/client, @modelcontextprotocol/server, @ramex-labs/irontrellis, @ramex-labs/irontrellis-remote, jose"],
  ];
  for (const [file, claim, name, expected] of claims) {
    docLine(file, claim);
    if (deps(name) !== expected) list.push(`${file} says "${claim}", but ${name} depends on ${deps(name) || "nothing"}`);
  }
  // The MCP packages pin the SDK exactly; the consumer must have installed those versions.
  const pins = new Set();
  for (const name of ["@ramex-labs/irontrellis-mcp", "@ramex-labs/irontrellis-mcp-gateway"]) {
    for (const [dep, pin] of Object.entries(packed.get(name)?.manifest.dependencies ?? {})) {
      if (!dep.startsWith("@modelcontextprotocol/")) continue;
      if (!/^\d+\.\d+\.\d+$/.test(pin)) list.push(`${name} declares ${dep}@${pin}, not an exact version`);
      const installed = JSON.parse(readFileSync(join(npmProject, "node_modules", ...dep.split("/"), "package.json"), "utf8")).version;
      if (installed !== pin) list.push(`${dep} installed ${installed}, but ${name} pins ${pin}`);
      pins.add(`${dep}@${pin}`);
    }
  }
  return problems(list, `core: none; CLI: the core only; MCP packages: the core and the MCP SDK, pinned exactly (${[...pins].sort().join(", ")})`);
}, npmInstalled);

// The CLI end to end, and the witness from its own tarball.
const cli = npmBin("irontrellis");
const historyA = join(TMP, "cli", "history.jsonl");
const cliRan = await check("cli", "README 'your own history' + owner rotate-key (pre-rotation)", async () => {
  mkdirSync(dirname(historyA), { recursive: true });
  const env = { ...npmEnv, IRONTRELLIS_HISTORY: historyA };
  const cwd = dirname(historyA);
  const doc = "packages/cli/README.md";
  // The README's "Your own history" block, verbatim; `why --json` is run after it (the README lists `why`).
  const lines = [
    "irontrellis init --owner operations",
    "irontrellis agent create bea",
    "irontrellis grant collect --to bea --actions read --resources incident:42 --expires +12h",
    "irontrellis authorize --actor bea --action read --resource incident:42",
    "irontrellis verify",
  ].map((line) => docLine(doc, line));
  lines.splice(4, 0, "irontrellis why --actor bea --action read --resource incident:42 --json");
  docLine(doc, "export IRONTRELLIS_HISTORY=./history.jsonl");
  docLine(doc, "mv -n history.jsonl.owner-next-key.json /media/offline/");
  await run(cli, argvOf(lines[0]).slice(1), { cwd, env });
  // "mv -n history.jsonl.owner-next-key.json /media/offline/": the next key leaves the host.
  cpSync(`${historyA}.owner-next-key.json`, join(dirs.offline, "history.jsonl.owner-next-key.json"));
  rmSync(`${historyA}.owner-next-key.json`);
  for (const line of lines.slice(1, 3)) await run(cli, argvOf(line).slice(1), { cwd, env });
  const allow = await run(cli, argvOf(lines[3]).slice(1), { cwd, env });
  expect(/^ALLOW\s+bea: read on incident:42/m.test(allow.stdout), `authorize printed ${tail(allow.stdout, 3)}`);
  const why = parseJson((await run(cli, argvOf(lines[4]).slice(1), { cwd, env })).stdout, "why --json");
  expect(JSON.stringify(why).includes('"collect"'), "why --json does not name the grant collect");
  await run(cli, argvOf(lines[5]).slice(1), { cwd, env });
  const status = parseJson((await run(cli, ["status", "--json"], { cwd, env })).stdout, "status --json");
  const owner = parseJson((await run(cli, ["owner", "status", "--json"], { cwd, env })).stdout, "owner status --json");
  expect(!JSON.stringify(owner.warnings ?? []).includes("next key"), `owner status still warns about the next key: ${JSON.stringify(owner.warnings)}`);
  // Pre-rotation: the committed next key comes back from offline storage for the rotation.
  docLine("docs/OPERATOR.md", "irontrellis owner rotate-key [--next-key <file>] --reason \"<why>\"");
  await run(cli, ["owner", "rotate-key", "--next-key", join(dirs.offline, "history.jsonl.owner-next-key.json"), "--reason", "verify-install scheduled rotation"], { cwd, env });
  const verified = parseJson((await run(cli, ["verify", "--json"], { cwd, env })).stdout, "verify --json");
  expect(verified.ok === true, `verify after rotate-key: ${JSON.stringify(verified.failures)}`);
  const rotated = parseJson((await run(cli, ["owner", "status", "--json"], { cwd, env })).stdout, "owner status --json");
  expect(JSON.stringify(rotated).includes("owner:2"), "owner status does not show owner:2 in force after the rotation");
  state.historyAEvents = (await run(cli, ["export"], { cwd, env }).then((r) => JSON.parse(r.stdout).length));
  return `init, grant, authorize ALLOW, why, verify, status (${status.events ?? status.eventCount ?? "?"} events), owner status (next key offline), rotate-key --next-key: VERIFIED with owner:2`;
}, npmInstalled);

// Owner-key custody from the installed CLI. The owner key behind a command signer (examples/signers/file-signer.mjs)
// and, when OpenSSH is installed, a real ssh-agent; the next key committed by public key only; signer test/ref/list/to-ssh.
await check("cli", "custody: init --owner-key-ref (command signer), signer test/ref/list/to-ssh, doctor, commit by public key, rotate-key --next-key-ref (ssh-agent)", async () => {
  const doc = "packages/cli/README.md";
  const home = join(TMP, "cli-custody");
  mkdirSync(home, { recursive: true });
  const history = join(home, "history.jsonl");
  const env = { ...npmEnv, IRONTRELLIS_HISTORY: history };
  const json = async (args, options = {}) => parseJson((await run(cli, [...args, "--json"], { cwd: home, env, ...options })).stdout, `irontrellis ${args.slice(0, 2).join(" ")} --json`);
  // The CLI README lists the custody commands; docs/CUSTODY.md gives the command lines.
  docLine(doc, "| key custody | `signer test`, `signer ref`, `signer list`, `signer to-ssh`, `doctor` |");
  docLine("docs/CUSTODY.md", "irontrellis --history h.jsonl signer test --key current");
  docLine("docs/CUSTODY.md", "irontrellis owner rotate-key --next-key-ref <file>");
  // A key file only the signing program reads; the history gets a reference to it.
  const keyGen = await json(["init", "--history", join(home, "keysource.jsonl"), "--no-next-key", "--reason", "install check: a key source history needs no next key"]);
  expect(keyGen.ownerKeyHolder === "file", `a plain init reports its key file: ${JSON.stringify(keyGen.ownerKeyHolder)}`);
  const secureKey = join(home, "secure-owner-1.json");
  cpSync(join(home, "keysource.jsonl.owner-key.json"), secureKey);
  const signerProgram = join(ROOT, "examples/signers/file-signer.mjs");
  const publicKey = (await run(process.execPath, [signerProgram, "--key", secureKey, "--public-key"])).stdout.trim();
  const ref = join(home, "owner-1.owner-key-ref.json");
  await json(["signer", "ref", "--out", ref, "--signer", "command", "--public-key", publicKey, "--signer-command", JSON.stringify([process.execPath, signerProgram, "--key", secureKey])]);
  await json(["init", "--history", join(home, "nextsource.jsonl"), "--no-next-key", "--reason", "install check: a key source history needs no next key"]);
  const nextKey = JSON.parse(readFileSync(join(home, "nextsource.jsonl.owner-key.json"), "utf8")).credential;
  const created = await json(["init", "--owner-key-ref", ref, "--next-public-key", nextKey]);
  expect(created.ownerKeyHolder === "reference" && created.nextKeyCommitted === true && created.nextKeyFile === null, `init --owner-key-ref: ${JSON.stringify({ holder: created.ownerKeyHolder, next: created.nextKeyFile })}`);
  await run(cli, ["agent", "create", "bea"], { cwd: home, env });
  const tested = await json(["signer", "test", "--key", "current"]);
  expect(tested.ok === true && tested.standing === "an owner key in force", `signer test: ${JSON.stringify(tested)}`);
  const status = await json(["owner", "status"]);
  expect(status.custody?.[0]?.code === "OWNER_KEY_REFERENCE" && status.custody?.[1]?.code === "NEXT_KEY_OFF_HOST", `owner status custody: ${JSON.stringify(status.custody?.map((c) => c.code))}`);
  const verified = await json(["verify"]);
  expect(verified.ok === true && verified.report.pinnedAttestation === "VERIFIED", `verify: ${JSON.stringify(verified.failures)}`);
  // doctor (read-only): the command signer is not started, the history verifies, no FAIL.
  const doctor = await json(["doctor", history, "--offline"]);
  const codes = (doctor.findings ?? []).map((f) => f.code);
  expect(doctor.ok === true && codes.includes("OWNER_KEY_REFERENCE") && codes.includes("SIGNER_NOT_CHECKED") && codes.includes("HISTORY_VERIFIES"), `doctor: ${JSON.stringify(codes)}`);
  // signer to-ssh: the next key's file as an OpenSSH key; with OpenSSH installed, it goes into a real agent for the rotation.
  const sshKey = join(home, "next.ssh");
  await json(["signer", "to-ssh", "--from", join(home, "nextsource.jsonl.owner-key.json"), "--out", sshKey]);
  if (!existsSync("/usr/bin/ssh-agent") || !existsSync("/usr/bin/ssh-add")) return "command signer: init, write, signer test, owner status, verify; ssh-agent not installed: rotation skipped";
  // A Unix socket path holds 103 bytes on macOS (107 on Linux): under a deep TMPDIR the agent socket goes to a short folder
  // in /tmp instead (docs/PLATFORMS.md), so the row does not fail on the host's path length.
  let socketHome = home;
  if (Buffer.byteLength(join(home, "agent.sock")) > 103) { socketHome = mkdtempSync("/tmp/itvi-"); socketDirs.push(socketHome); }
  const socket = join(socketHome, "agent.sock");
  const agent = spawn("/usr/bin/ssh-agent", ["-a", socket, "-D"], { stdio: "ignore", detached: true });
  children.add(agent);
  for (let i = 0; i < 200 && !existsSync(socket); i += 1) await new Promise((resolveWait) => setTimeout(resolveWait, 10));
  await run("/usr/bin/ssh-add", [sshKey], { env: { ...BASE_ENV, SSH_AUTH_SOCK: socket } });
  const listed = await json(["signer", "list", "--agent-socket", socket]);
  expect(listed.keys?.[0]?.publicKey === nextKey, `signer list: ${JSON.stringify(listed.keys)}`);
  const nextRef = join(home, "owner-2.owner-next-key-ref.json");
  await json(["signer", "ref", "--out", nextRef, "--next", "--key-id", "owner:2", "--signer", "ssh-agent", "--agent-socket", socket, "--public-key", nextKey]);
  await json(["init", "--history", join(home, "thirdsource.jsonl"), "--no-next-key", "--reason", "install check: a key source history needs no next key"]);
  const thirdKey = JSON.parse(readFileSync(join(home, "thirdsource.jsonl.owner-key.json"), "utf8")).credential;
  const rotated = await json(["owner", "rotate-key", "--next-key-ref", nextRef, "--new-next-public-key", thirdKey]);
  expect(rotated.preRotated === true && rotated.keyId === "owner:2", `rotate-key --next-key-ref: ${JSON.stringify({ preRotated: rotated.preRotated, keyId: rotated.keyId })}`);
  await run(cli, ["agent", "create", "cid"], { cwd: home, env });
  const after = await json(["verify"]);
  expect(after.ok === true, `verify after the rotation: ${JSON.stringify(after.failures)}`);
  killTree(agent, "SIGTERM");
  return "command signer: init --owner-key-ref, write, signer test, custody OK, verify, doctor OK; ssh-agent: to-ssh, ssh-add, signer list, rotate-key --next-key-ref onto the agent key: VERIFIED";
}, npmInstalled);

let witness;
const witnessData = join(TMP, "witness-data");
const witnessUp = await check("witness", "README quickstart: init, token create, serve, GET /v1/witness", async () => {
  const doc = "packages/witness/README.md";
  const bin = npmBin("irontrellis-witness");
  const init = argvOf(docLine(doc, "irontrellis-witness init --data ./witness-data --name witness.example.com"));
  const initOut = await run(bin, substitute(init, { "./witness-data": witnessData }).slice(1), { env: npmEnv });
  const verifierKey = /witness\.example\.com\+[0-9a-f]{8}\+[A-Za-z0-9+/=]+/.exec(initOut.stdout)?.[0];
  expect(verifierKey, `init printed no verifier key: ${tail(initOut.stdout, 3)}`);
  const token = argvOf(docLine(doc, "irontrellis-witness token create --data ./witness-data"));
  const tokenOut = await run(bin, substitute(token, { "./witness-data": witnessData }).slice(1), { env: npmEnv });
  const admin = /itw_[A-Za-z0-9_-]+/.exec(tokenOut.stdout)?.[0];
  expect(admin, "token create printed no itw_ token");
  // The README serves on the default 127.0.0.1:8411; a free port is asked for here instead.
  const serve = argvOf(docLine(doc, "irontrellis-witness serve --data ./witness-data"));
  const started = await start(bin, [...substitute(serve, { "./witness-data": witnessData }).slice(1), "--listen", "127.0.0.1:0"], {
    env: npmEnv, ready: (line) => { try { const entry = JSON.parse(line); return entry.msg === "listening" ? entry.url : undefined; } catch { return undefined; } },
  });
  witness = { url: started.value, verifierKey, token: admin, child: started.child, exited: started.exited };
  docLine(doc, "curl -s http://127.0.0.1:8411/v1/witness");
  const info = await (await fetch(`${witness.url}/v1/witness`)).json();
  expect(info.version === "irontrellis-witness/1" && info.origin === "irontrellis-witness/witness.example.com" && info.verifierKey === verifierKey, `/v1/witness answered ${JSON.stringify(info)}`);
  expect(String(info.software).includes(VERSION), `software ${info.software} is not ${VERSION}`);
  return `serving ${info.software} on a free port; verifier key ${verifierKey.split("+").slice(0, 2).join("+")}+…`;
}, npmInstalled);

const historyB = join(TMP, "cli-witnessed", "history.jsonl");
await check("cli", "init --witness (bound from the first write), writes, witness status/sync, verify", async () => {
  mkdirSync(dirname(historyB), { recursive: true });
  const env = { ...npmEnv, IRONTRELLIS_HISTORY: historyB };
  const cwd = dirname(historyB);
  docLine("packages/cli/README.md", "`--witness <url> --verifier-key <key>` binds a remote witness from the first write");
  docLine("docs/WITNESS.md", "irontrellis init --witness <url> --verifier-key <key> [--token <token>] [--mode sync|async]");
  await run(cli, ["init", "--owner", "operations", "--controller", "operator", "--witness", witness.url, "--verifier-key", witness.verifierKey, "--token", witness.token, "--no-next-key", "--reason", "install check: witnessed history without a next key"], { cwd, env });
  await run(cli, ["agent", "create", "bea"], { cwd, env });
  await run(cli, ["grant", "collect", "--to", "bea", "--actions", "read", "--resources", "incident:42", "--expires", "+12h"], { cwd, env });
  await run(cli, ["witness", "sync"], { cwd, env });
  const status = parseJson((await run(cli, ["witness", "status", "--json"], { cwd, env })).stdout, "witness status --json");
  const remote = status.witnesses?.[0];
  expect(remote?.bound === true && remote?.registered === true && status.unwitnessedEvents === 0, `witness status: ${JSON.stringify({ bound: remote?.bound, registered: remote?.registered, unwitnessed: status.unwitnessedEvents })}`);
  const verified = parseJson((await run(cli, ["verify", "--json"], { cwd, env })).stdout, "verify --json");
  expect(verified.ok === true, `verify: ${JSON.stringify(verified.failures)}`);
  // A receipt the witness signed, for the Python verifier.
  const answer = await (await fetch(`${witness.url}/v1/histories/${status.historyId}`)).json();
  expect(answer.latest?.receipt, `the witness holds no receipt for ${status.historyId}`);
  writeFileSync(join(TMP, "witness-response.json"), JSON.stringify(answer, null, 2));
  state.receiptReady = true;
  return `bound, registered, witnessed up to position ${status.witnessedPosition}; verify OK against the running witness`;
}, cliRan && witnessUp);

await check("cli", "witness add on an existing history, status, sync; rotate-key again (two-phase with a bound witness)", async () => {
  const env = { ...npmEnv, IRONTRELLIS_HISTORY: historyA };
  const cwd = dirname(historyA);
  docLine("docs/WITNESS.md", "irontrellis witness add https://witness.example.com --verifier-key 'witness.example.com+1a2b3c4d+AX…' --token itw_…");
  docLine("docs/WITNESS.md", "The policy options given to `witness add` (`--quorum`, `--require-on-open`, `--max-unwitnessed`)");
  await run(cli, ["witness", "add", witness.url, "--verifier-key", witness.verifierKey, "--token", witness.token, "--quorum", "1", "--mode", "async"], { cwd, env });
  await run(cli, ["witness", "sync"], { cwd, env });
  // The first rotation left a fresh next key beside the history; the second rotation uses it and must reach the witness first.
  await run(cli, ["owner", "rotate-key", "--reason", "verify-install second rotation"], { cwd, env });
  const status = parseJson((await run(cli, ["witness", "status", "--json"], { cwd, env })).stdout, "witness status --json");
  const remote = status.witnesses?.[0];
  expect(remote?.pendingRotations === 0 && status.rotationIncomplete === false && status.keyRotations === 2, `rotation state: ${JSON.stringify({ keyRotations: status.keyRotations, incomplete: status.rotationIncomplete, pending: remote?.pendingRotations })}`);
  const verified = parseJson((await run(cli, ["verify", "--json"], { cwd, env })).stdout, "verify --json");
  expect(verified.ok === true, `verify: ${JSON.stringify(verified.failures)}`);
  state.historyAEvents = JSON.parse((await run(cli, ["export"], { cwd, env })).stdout).length;
  return `witness add + sync, 2 rotations recorded by the witness, verify OK (${state.historyAEvents} events)`;
}, cliRan && witnessUp);

await check("cli", "demo, and the follow-up commands it prints", async () => {
  const out = await run(cli, ["demo"], { env: npmEnv, timeout: 120_000 });
  const followUps = [...out.stdout.matchAll(/^\s+irontrellis (--history .+)$/gm)].map((match) => argvOf(match[1]));
  expect(followUps.length >= 4, `demo printed ${followUps.length} follow-up commands`);
  for (const argv of followUps) await run(cli, argv, { env: npmEnv, codes: argv.includes("authorize") ? [0, 2, 3] : [0] });
  state.demoHistory = followUps[0][1];
  return `demo and its ${followUps.length} printed commands ran (history under TMPDIR)`;
}, npmInstalled);

// Hooks: the quickstart's preparation and read-only preview, then discovery of the CLI. Windows keeps its earlier entry
// contract (this script does not run there). Real installs and installed events: the confirmed-install mode, further down.
const PREVIEW_SKIPPED = "--no-account-preview: the preview reads this account's ~/.irontrellis/guard";
await check("hooks", "README quickstart: init, the install lines as documented, --write refused without a terminal, check", async () => {
  const doc = "packages/hooks/README.md";
  const project = npmProject;
  const init = docLine(doc, "irontrellis-hook init --agent claude-code --allow write-file --expires +7d");
  await run(npmBin("irontrellis-hook"), argvOf(init).slice(1), { cwd: project, env: npmEnv });
  // The documented pair: the preview line, then the same line with --write (MR-545 addendum 05 item 3).
  state.hooksPreviewLine = docLine(doc, "irontrellis-hook install claude-code --scope project --dir /work/app");
  const install = docLine(doc, "irontrellis-hook install claude-code --scope project --dir /work/app --write");
  // --write needs the operator's own terminal: with stdin a pipe it is refused, and nothing is written.
  await writeNeedsTerminal(npmBin("irontrellis-hook"), substitute(argvOf(install), { "/work/app": project }).slice(1), project, "claude-code", npmEnv);
  // The legacy --command override is outside the macOS and Linux grammar (addendum 05 item 3): a usage error, no settings.
  const legacy = await run(npmBin("irontrellis-hook"), ["install", "claude-code", "--dir", project, "--command", "npx --no-install irontrellis-hook"], { cwd: project, env: npmEnv, codes: [0, 1, 2] });
  expect(legacy.code === 1 && /usage error: unknown option --command/.test(legacy.stderr) && legacy.stdout === "", "install --command exited " + legacy.code + ": " + tail(legacy.stderr || legacy.stdout, 2));
  const bare = await run(npmBin("irontrellis-hook"), ["install", "claude-code", "--write"], { cwd: project, env: npmEnv, codes: [0, 1, 2] });
  expect(bare.code === 1 && /install requires --scope project or --scope user/.test(bare.stderr), "install claude-code --write (the earlier syntax) exited " + bare.code + ": " + tail(bare.stderr || bare.stdout, 2));
  expect(!existsSync(join(project, ".claude", "settings.json")), "a refused install wrote .claude/settings.json");
  const allowed = docLine(doc, "irontrellis-hook check claude-code Write --input '{\"file_path\":\"/work/app/a.txt\"}'");
  const ok = await run(npmBin("irontrellis-hook"), substitute(argvOf(allowed), { "/work/app": project }).slice(1), { cwd: project, env: npmEnv });
  expect(/^DEFER\s+IronTrellis · ALLOW/.test(ok.stdout), "check Write printed " + tail(ok.stdout, 2));
  const denied = docLine(doc, "irontrellis-hook check claude-code Bash --input '{\"command\":\"npm test\"}'");
  const no = await run(npmBin("irontrellis-hook"), argvOf(denied).slice(1), { cwd: project, env: npmEnv, codes: [2] });
  expect(/^DENY\s+IronTrellis · DENY: .*\(ACTION_NOT_ALLOWED[;)]/.test(no.stdout), "check Bash printed " + tail(no.stdout, 2));
  state.hooksReady = true;
  return "init; the documented install lines; --write without a terminal refused, --command and the earlier syntax are usage errors, nothing written; check Write DEFER, check Bash DENY ACTION_NOT_ALLOWED (exit 2)";
}, npmInstalled);

await check("hooks", "README quickstart: the install preview, as documented (read-only)", async () => {
  const project = npmProject;
  const preview = await installPreview(npmBin("irontrellis-hook"), "claude-code", project, npmEnv, substitute(argvOf(state.hooksPreviewLine), { "/work/app": project }).slice(1));
  // The entry the preview proposes is the exec form: an absolute launcher script of the account as the command, the rest as args.
  expect(preview.entryScript.sha256 !== undefined && preview.proposed.runtime.startsWith("/") && preview.proposed.launcher.path.endsWith("/bin/irontrellis-hook.mjs") && existsSync(preview.proposed.launcher.path), "the preview proposes " + JSON.stringify({ entryScript: preview.entryScript, runtime: preview.proposed.runtime, launcher: preview.proposed.launcher }));
  return "proposes one project entry for " + preview.changes.length + " events (exec form through " + preview.entryScript.path.replace(/^.*\/\.irontrellis\//, "~/.irontrellis/") + "), refuse on errors; nothing written";
}, npmInstalled && (state.hooksReady ?? false) && OPT.accountPreview, OPT.accountPreview ? undefined : PREVIEW_SKIPPED);

await check("discover", "npm project: the CLI through node_modules/.bin, npx --no-install and npx; a host event without the installed entry is refused", async () => {
  const project = npmProject;
  const list = await cliDiscovery("node_modules/.bin", npmBin("irontrellis-hook"), project, npmEnv);
  // The README's spelling for a PATH that lacks the bin (its Windows paragraph): npx --no-install irontrellis-hook.
  const npx = docLine("packages/hooks/README.md", 'use `--command "npx --no-install irontrellis-hook"`').match(/"(npx[^"]+)"/)[1];
  const npxEnv = { ...npmEnv, PATH: BASE_ENV.PATH }; // no node_modules/.bin on PATH: npx must find the local bin itself
  list.push(...await cliDiscovery("npx --no-install", npx, project, npxEnv));
  // Plain npx finds the project's own bin first (outside such a project it would fetch the unscoped npm name irontrellis-hook, which is not ours).
  list.push(...await cliDiscovery("npx", "npx irontrellis-hook", project, { ...npxEnv, npm_config_registry: "http://127.0.0.1:9/", npm_config_fetch_retries: "0" }));
  return problems(list, "each prints " + VERSION + "; PreToolUse without the installed entry form: the fixed refusal, exit 2, nothing on stdout; SessionStart: the reinstall notice, no session");
}, npmInstalled);


await check("mcp", "gateway and evidence servers: README quickstarts and a real MCP client over stdio", () => mcpFlows(npmProject, npmBin, npmEnv, "npm"), npmInstalled);

// ---------------------------------------------------------------- Python

let pythonDist;
if (OPT.python) {
  const pyVersion = PYTHON_VERSION;
  const pyBuilt = await check("python", `sdist + wheel (${pyVersion})`, async () => {
    const source = join(TMP, "python-src");
    cpSync(join(ROOT, "python"), source, { recursive: true, filter: (path) => !/(__pycache__|\.pytest_cache|\.ruff_cache|\.egg-info|\/build$|\/dist$|\.pyc$)/.test(path) });
    const pyproject = readFileSync(join(source, "pyproject.toml"), "utf8");
    const declared = /^version\s*=\s*"([^"]+)"/m.exec(pyproject)?.[1];
    expect(declared === pyVersion, `pyproject version ${declared} is not ${pyVersion} (the npm ${VERSION} in PEP 440 form)`);
    pythonDist = join(TMP, "python-dist");
    const buildVenv = join(TMP, "py-build");
    await run(PYTHON, ["-m", "venv", buildVenv]);
    let how;
    // The pinned tooling (exact versions and hashes): build, twine and the setuptools backend, which the build then
    // uses (--no-isolation) instead of whatever setuptools PyPI serves that day.
    const frontend = await run(venvBin(buildVenv, "python"), ["-m", "pip", "install", "--quiet", "--require-hashes", "--only-binary", ":all:", "-r", RELEASE_REQUIREMENTS], { timeout: 300_000, codes: [0, 1, 2] });
    if (frontend.code !== 0 && process.env.CI !== undefined) fail(`could not install the pinned Python release tooling (${posix.basename(RELEASE_REQUIREMENTS)}): ${tail(frontend.stderr, 6)}`);
    if (frontend.code === 0) {
      // No --sdist/--wheel: build the sdist, then the wheel FROM the sdist, which proves the sdist is complete.
      await run(venvBin(buildVenv, "python"), ["-m", "build", "--no-isolation", "--outdir", pythonDist, source], { timeout: 300_000 });
      const versions = (await run(venvBin(buildVenv, "python"), ["-c", "import importlib.metadata as m; print(' '.join(f'{p} {m.version(p)}' for p in ('build', 'setuptools', 'twine')))"])).stdout.trim();
      how = `python -m build --no-isolation (wheel built from the sdist; pinned ${versions})`;
    } else {
      mkdirSync(pythonDist);
      const script = "import sys, setuptools.build_meta as b; dest=sys.argv[1]; print(b.build_sdist(dest)); print(b.build_wheel(dest))";
      await run(PYTHON, ["-c", script, pythonDist], { cwd: source, timeout: 300_000 });
      how = "the project's setuptools backend (UNPINNED: the pinned build frontend could not be installed, offline?; a CI run fails instead)";
    }
    const made = readdirSync(pythonDist);
    const wheel = made.find((file) => file.endsWith(".whl")), sdist = made.find((file) => file.endsWith(".tar.gz"));
    expect(wheel === `irontrellis-${pyVersion}-py3-none-any.whl` && sdist === `irontrellis-${pyVersion}.tar.gz`, `built ${made.join(", ")}`);
    let twine = "";
    if (frontend.code === 0) { await run(venvBin(buildVenv, "twine"), ["check", "--strict", join(pythonDist, wheel), join(pythonDist, sdist)]); twine = "; twine check --strict passes"; }
    return `${sdist}, ${wheel} via ${how}${twine}`;
  });

  await check("python", "sdist and wheel contents", async () => {
    const list = [];
    const dist = readdirSync(pythonDist);
    const wheel = join(pythonDist, dist.find((file) => file.endsWith(".whl")));
    // Keep member data out of diagnostics, including run() and JSON parse errors.
    const readWheel = [
      "import json, sys, zipfile",
      "with zipfile.ZipFile(sys.argv[1]) as archive:",
      "    entries = [[item.filename, archive.read(item).decode('utf8', 'replace')] for item in archive.infolist()]",
      "print(json.dumps(entries))",
    ].join("\n");
    let wheelEntries;
    try {
      wheelEntries = JSON.parse((await run(PYTHON, ["-I", "-B", "-c", readWheel, wheel])).stdout);
    } catch {
      fail("Could not read the built wheel for inspection.");
    }
    const paths = wheelEntries.map(([path]) => path);
    expect(new Set(paths).size === paths.length, "Wheel member names must be unique.");
    const names = Object.fromEntries(wheelEntries);
    for (const required of ["irontrellis/__init__.py", "irontrellis/__main__.py", "irontrellis/py.typed", "irontrellis/crypto/__init__.py", "irontrellis/crypto/ed25519.py", "irontrellis/transparency.py"]) if (!paths.includes(required)) list.push(`wheel lacks ${required}`);
    for (const path of paths) if (/__pycache__|\.pyc$|(^|\/)tests?\//.test(path)) list.push(`wheel ships ${path}`);
    const metadata = Object.entries(names).find(([path]) => path.endsWith(".dist-info/METADATA"))?.[1] ?? "";
    if (!metadata.includes(`Version: ${PYTHON_VERSION}`)) list.push("METADATA has another version");
    if (!/Requires-Python: >=3\.11/.test(metadata)) list.push("METADATA lacks Requires-Python >=3.11");
    if (!/Description-Content-Type: text\/markdown/.test(metadata)) list.push("METADATA: the README is not declared as Markdown");
    for (const file of ["LICENSE", "NOTICE"]) if (!paths.some((path) => new RegExp(`\\.dist-info/(licenses/)?${file}$`).test(path))) list.push(`wheel lacks ${file} in its .dist-info`);
    const entryPoints = Object.entries(names).find(([path]) => path.endsWith("entry_points.txt"))?.[1] ?? "";
    if (!/irontrellis-py\s*=\s*irontrellis\.__main__:main/.test(entryPoints)) list.push("wheel lacks the irontrellis-py console script");
    const sdist = readTarGz(join(pythonDist, dist.find((file) => file.endsWith(".tar.gz"))));
    const top = `irontrellis-${PYTHON_VERSION}/`;
    const sdistPaths = sdist.map((entry) => entry.path.slice(top.length));
    for (const required of ["PKG-INFO", "pyproject.toml", "README.md", "LICENSE", "NOTICE", "src/irontrellis/__init__.py", "src/irontrellis/py.typed", "src/irontrellis/crypto/__init__.py"]) if (!sdistPaths.includes(required)) list.push(`sdist lacks ${required}`);
    for (const path of sdistPaths) if (/__pycache__|\.pyc$|\.pytest_cache|\.ruff_cache/.test(path)) list.push(`sdist ships ${path}`);
    for (const [index, [, text]] of wheelEntries.entries()) {
      for (const [pattern, what] of SECRETS) if (pattern.test(text)) list.push(`wheel member ${index + 1} contains ${what}`);
    }
    for (const entry of sdist) {
      const text = entry.data.toString("utf8");
      for (const [pattern, what] of SECRETS) if (pattern.test(text)) list.push(`sdist ${entry.path} contains ${what}`);
    }
    const license = sdist.find((entry) => entry.path === `${top}LICENSE`);
    if (license && !license.data.equals(LICENSE)) list.push("sdist LICENSE differs from the repository LICENSE");
    return problems(list, `wheel: ${paths.length} files (package, crypto/, py.typed, LICENSE, NOTICE, irontrellis-py); sdist: ${sdistPaths.length} files; no caches or tests in the wheel`);
  }, pyBuilt);

  const venv = join(TMP, "py-venv");
  const pyEnv = envWith([join(venv, "bin")], { PIP_NO_INDEX: "1", PIP_FIND_LINKS: pythonDist ?? "" });
  const pyInstalled = await check("python", "fresh venv: README 'pip install --pre irontrellis' from the wheel only", async () => {
    await run(PYTHON, ["-m", "venv", venv]);
    const line = docLine("python/README.md", "pip install --pre irontrellis");
    await run("pip", [...argvOf(line).slice(1), "--only-binary", ":all:"], { env: pyEnv, timeout: 180_000 });
    const shown = await run(venvBin(venv, "python"), ["-m", "pip", "show", "irontrellis"], { env: pyEnv });
    expect(shown.stdout.includes(`Version: ${PYTHON_VERSION}`), `pip show: ${tail(shown.stdout, 3)}`);
    return `irontrellis ${PYTHON_VERSION} installed with --no-index from the built wheel`;
  }, pyBuilt);

  // The Python package is frozen at format 1 (python/README.md): the packed CLI writes format 2 only, so the Python
  // verifier must refuse those histories with UNSUPPORTED_VERSION (BUILD §8) rather than read them.
  await check("python", "python -m irontrellis refuses the format-2 histories the packed CLI wrote (UNSUPPORTED_VERSION; frozen at format 1)", async () => {
    const py = (args) => run(venvBin(venv, "python"), ["-m", "irontrellis", ...args], { env: pyEnv, codes: [1] });
    for (const history of [historyA, historyB, state.demoHistory]) {
      const refused = parseJson((await py(["verify", history])).stdout, "verify");
      expect(refused.code === "UNSUPPORTED_VERSION", `verify ${history}: ${JSON.stringify(refused)}`);
    }
    return "UNSUPPORTED_VERSION for the CLI's, the witnessed and the demo history";
  }, pyInstalled && cliRan && state.demoHistory !== undefined);

  await check("python", "python -m irontrellis verify-receipt on a receipt the packed witness signed", async () => {
    const response = join(TMP, "witness-response.json");
    const line = docLine("python/README.md", "python -m irontrellis verify-receipt receipt.json --verifier-key 'witness.example+1a2b3c4d+AQ…'");
    const argv = substitute(argvOf(line), { "receipt.json": response, "witness.example+1a2b3c4d+AQ…": witness.verifierKey });
    // The witnessed history is format 2; the frozen Python verifier reads format-1 statement domains only (KNOWN-ISSUES).
    const refused = parseJson((await run(venvBin(venv, "python"), argv.slice(1), { env: pyEnv, codes: [1] })).stdout, "verify-receipt");
    expect(refused.status === "ERROR" && refused.code === "UNIMPLEMENTED", `verify-receipt: ${JSON.stringify(refused)}`);
    return "ERROR (UNIMPLEMENTED): the format-1 Python verifier gives no verdict on a format-2 statement";
  }, pyInstalled && (state.receiptReady ?? false));

  await check("python", "a second venv installs from the sdist (isolated build)", async () => {
    const venv2 = join(TMP, "py-venv-sdist");
    await run(PYTHON, ["-m", "venv", venv2]);
    const sdist = join(pythonDist, readdirSync(pythonDist).find((file) => file.endsWith(".tar.gz")));
    await run(venvBin(venv2, "python"), ["-m", "pip", "install", "--quiet", sdist], { env: { ...BASE_ENV }, timeout: 300_000 });
    // Frozen at format 1: it verifies a format-1 history (a conformance/v1 fixture) and refuses the CLI's format-2 one.
    const fixture = join(ROOT, "conformance", "v1", "histories", "authority-v1.jsonl");
    const out = parseJson((await run(venvBin(venv2, "python"), ["-m", "irontrellis", "verify", fixture], { env: BASE_ENV })).stdout, "verify");
    expect(out.status === "ACCEPTED" && out.format === "irontrellis-event/1", `verify ${fixture}: ${out.status} ${out.format}`);
    const refused = parseJson((await run(venvBin(venv2, "python"), ["-m", "irontrellis", "verify", historyA], { env: BASE_ENV, codes: [1] })).stdout, "verify");
    expect(refused.code === "UNSUPPORTED_VERSION", `verify ${historyA}: ${JSON.stringify(refused)}`);
    return "built from the sdist; verifies a format-1 history (conformance/v1 authority-v1) and refuses the CLI's format-2 history (UNSUPPORTED_VERSION)";
  }, pyBuilt && cliRan);
}

// Stop the witness: SIGTERM finishes in-flight work and exits 0 (packages/witness/README.md).
if (witness) {
  await check("witness", "SIGTERM stops the server with exit 0", async () => {
    witness.child.kill("SIGTERM");
    const result = await Promise.race([witness.exited, new Promise((resolveTimeout) => setTimeout(() => resolveTimeout({ code: "timeout" }), 15_000))]);
    expect(result.code === 0, `exited ${result.code ?? result.signal}`);
    return "exit 0";
  });
}

// ---------------------------------------------------------------- the local registry: pnpm, global npm, npx, docs

let registry;
const registryUp = await check("registry", "local registry serving only the packed tarballs", async () => {
  registry = await startRegistry();
  const packument = await (await fetch(`${registry}/${encodeURIComponent("@ramex-labs/irontrellis").replace("%40", "@")}`)).json();
  expect(packument["dist-tags"]?.next === VERSION || packument["dist-tags"]?.latest === VERSION, "the core is not served");
  return `${packed.size} packages under dist-tag ${VERSION.includes("-") ? "next" : "latest"} (as release.yml publishes); everything else redirected to ${OPT.upstream}`;
}, didPack);

const pnpmProject = join(TMP, "pnpm-consumer");
const pnpmBin = (name) => join(pnpmProject, "node_modules", ".bin", name);
const pnpmEnv = envWith([join(pnpmProject, "node_modules", ".bin")]);
const pnpmInstalled = await check("pnpm", "pnpm add <every package>@next (strict node_modules)", async () => {
  makeProject(pnpmProject, { registry, "fetch-retries": "0" }, { storeDir: dirs.pnpmStore, cacheDir: dirs.pnpmCache, strictPeerDependencies: true, fetchRetries: 0 });
  const specs = [...packed.keys()].map((name) => `${name}@${VERSION.includes("-") ? "next" : "latest"}`);
  await run("pnpm", ["add", ...specs, ...PEER_SPECS, `@modelcontextprotocol/client@${MCP_CLIENT_VERSION}`, `typescript@${TS_RANGE}`, `@types/node@${TYPES_NODE_RANGE}`], { cwd: pnpmProject, env: pnpmEnv, timeout: 600_000 });
  const lock = readFileSync(join(pnpmProject, "pnpm-lock.yaml"), "utf8");
  const list = [];
  for (const [name, entry] of packed) {
    const match = new RegExp(`\\n  '?${name.replace(/[/.]/g, "\\$&")}@${VERSION.replace(/\./g, "\\.")}'?:\\n    resolution: \\{integrity: ([^,}\\s]+)`).exec(lock);
    if (!match) list.push(`${name}@${VERSION} is not in pnpm-lock.yaml`);
    else if (match[1].trim() !== entry.integrity) list.push(`${name}: installed integrity ${match[1].trim()} is not the packed tarball's`);
  }
  const copies = readdirSync(join(pnpmProject, "node_modules", ".pnpm")).filter((dir) => /^@ramex-labs\+irontrellis@/.test(dir));
  if (copies.length !== 1) list.push(`${copies.length} copies of the core in node_modules/.pnpm: ${copies.join(", ")}`);
  return problems(list, `${packed.size} packages with the packed tarballs' integrity; workspace:* resolved to the one packed core (${copies[0]})`);
}, registryUp);
await check("pnpm", "public imports stay inert and test-only exports stay closed in all three modes", () => installedSeams(pnpmProject, pnpmEnv), pnpmInstalled);
await check("pnpm", "every bin: --help and --version", () => binsRespond(join(pnpmProject, "node_modules", ".bin"), pnpmEnv), pnpmInstalled);
await check("pnpm", "ESM import and require() of every public subpath", () => importsWork(pnpmProject, pnpmEnv), pnpmInstalled);
await check("pnpm", "consumer type-check (tsc --noEmit)", () => typesResolve(pnpmProject, pnpmEnv), pnpmInstalled);
await check("pnpm", "CLI demo, hooks init, MCP servers", async () => {
  await run(pnpmBin("irontrellis"), ["demo", "--quiet"], { env: pnpmEnv });
  await run(pnpmBin("irontrellis-hook"), ["init", "--agent", "claude-code", "--allow", "write-file", "--expires", "+7d"], { cwd: pnpmProject, env: pnpmEnv });
  state.pnpmHooksReady = true;
  return `demo; hooks init; ${await mcpFlows(pnpmProject, pnpmBin, pnpmEnv, "pnpm")}`;
}, pnpmInstalled);
await check("pnpm", "hooks: the install preview (read-only)", async () => {
  const preview = await installPreview(pnpmBin("irontrellis-hook"), "claude-code", realpathSync(pnpmProject), pnpmEnv);
  expect(preview.proposed.launcher.path.startsWith(realpathSync(pnpmProject) + "/node_modules/.pnpm/"), `the preview's launcher ${preview.proposed.launcher.path} is not the strict pnpm layout's`);
  return `proposes one project entry for ${preview.changes.length} events; launcher in node_modules/.pnpm; nothing written`;
}, pnpmInstalled && (state.pnpmHooksReady ?? false) && OPT.accountPreview, OPT.accountPreview ? undefined : PREVIEW_SKIPPED);
await check("discover", "pnpm project: the CLI through pnpm exec; a host event without the installed entry is refused", async () => {
  await writeNeedsTerminal(pnpmBin("irontrellis-hook"), ["install", "claude-code", "--scope", "project", "--dir", pnpmProject, "--write"], pnpmProject, "claude-code", pnpmEnv);
  return problems(await cliDiscovery("pnpm exec", "pnpm exec irontrellis-hook", pnpmProject, { ...pnpmEnv, PATH: BASE_ENV.PATH }), `prints ${VERSION}; PreToolUse without the installed entry form: the fixed refusal, exit 2; --write without a terminal refused`);
}, pnpmInstalled && (state.pnpmHooksReady ?? false));

// The install commands of the docs, verbatim, against the local registry.
const globalPrefix = join(TMP, "global");
const globalBin = join(globalPrefix, "bin");
let globalEnv;
const docInstalls = [
  ["packages/cli/README.md", "npm install -g irontrellis@next"],
  ["packages/hooks/README.md", "npm install -g @ramex-labs/irontrellis-hooks@next"],
  ["packages/witness/README.md", "npm install -g @ramex-labs/irontrellis-witness@next"],
  ["docs/WITNESS.md", "npm install -g @ramex-labs/irontrellis-witness@next"],
  ["packages/mcp-gateway/README.md", "npm install -g @ramex-labs/irontrellis-mcp-gateway@next"],
  ["packages/mcp-evidence/README.md", "npm install -g @ramex-labs/irontrellis-mcp@next"],
];
const globalInstalled = await check("global", `the docs' ${docInstalls.length} 'npm install -g …@next' commands, verbatim, into a temporary prefix`, async () => {
  globalEnv = envWith([globalBin], { npm_config_registry: registry, npm_config_prefix: globalPrefix });
  for (const [file, line] of docInstalls) await run("npm", argvOf(docLine(file, line)).slice(1), { env: globalEnv, timeout: 600_000 });
  const missing = allBins().filter(({ bin }) => !existsSync(join(globalBin, bin))).map(({ bin }) => bin);
  expect(missing.length === 0, `not on the global PATH: ${missing.join(", ")}`);
  return `${allBins().length} commands on the prefix's PATH`;
}, registryUp && VERSION.includes("-"));
await check("global", "every global bin: --help and --version", () => binsRespond(globalBin, globalEnv), globalInstalled);
await check("global", "irontrellis demo; irontrellis-hook init from PATH; witness serve; gateway and evidence setup", async () => {
  await run("irontrellis", ["demo", "--quiet"], { env: globalEnv });
  const project = join(TMP, "global-hook-project");
  mkdirSync(project);
  await run("irontrellis-hook", ["init", "--agent", "claude-code", "--allow", "write-file", "--expires", "+7d"], { cwd: project, env: globalEnv });
  state.globalHookProject = realpathSync(project);
  const data = join(TMP, "global-witness");
  await run("irontrellis-witness", ["init", "--data", data, "--name", "global.test"], { env: globalEnv });
  const served = await start(join(globalBin, "irontrellis-witness"), ["serve", "--data", data, "--listen", "127.0.0.1:0"], { env: globalEnv, ready: (line) => { try { const entry = JSON.parse(line); return entry.msg === "listening" ? entry.url : undefined; } catch { return undefined; } } });
  const health = await (await fetch(`${served.value}/healthz`)).json();
  served.child.kill("SIGTERM");
  const stopped = await served.exited;
  expect(health.status === "ok" && stopped.code === 0, `healthz ${JSON.stringify(health)}, exit ${stopped.code}`);
  await run("irontrellis-mcp-gateway", ["setup", join(TMP, "global-gateway-case")], { env: globalEnv });
  await run("irontrellis-mcp-ops", ["inspect", "--config", join(TMP, "global-gateway-case", "gateway.json")], { env: globalEnv });
  await run("irontrellis-evidence-setup", [join(TMP, "global-evidence-case")], { env: globalEnv });
  const demo = await run("irontrellis-evidence-demo", [join(TMP, "global-evidence-case", "gateway.json")], { env: globalEnv, timeout: 90_000 });
  expect(demo.stdout.includes('"RECONCILIATION_ONLY"'), "the global evidence demo did not reconcile");
  const probeOut = await probe(npmProject, { command: join(globalBin, "irontrellis-mcp-gateway"), args: ["--config", join(TMP, "global-gateway-case", "gateway.json")], calls: [{ name: "read_incident", arguments: { document: "incident" } }] }, globalEnv);
  expect(probeOut.calls[0].structuredContent?.status === "RESPONSE_RETAINED", `global gateway answered ${probeOut.calls[0].text.slice(0, 200)}`);
  return "demo; hooks init via PATH; witness serve/healthz/SIGTERM; gateway setup + MCP call; evidence setup + demo";
}, globalInstalled);
await check("global", "hooks: the install preview from PATH (read-only)", async () => {
  const preview = await installPreview("irontrellis-hook", "claude-code", state.globalHookProject, globalEnv);
  expect(preview.proposed.launcher.path.startsWith(realpathSync(globalPrefix) + "/lib/node_modules/"), `the preview's launcher ${preview.proposed.launcher.path} is not under the global prefix`);
  return `proposes one project entry for ${preview.changes.length} events; launcher under the global prefix; nothing written`;
}, globalInstalled && state.globalHookProject !== undefined && OPT.accountPreview, OPT.accountPreview ? undefined : PREVIEW_SKIPPED);
await check("discover", "global prefix: irontrellis-hook from PATH; a host event without the installed entry is refused", async () => {
  await writeNeedsTerminal("irontrellis-hook", ["install", "claude-code", "--scope", "project", "--dir", state.globalHookProject, "--write"], state.globalHookProject, "claude-code", globalEnv);
  return problems(await cliDiscovery("PATH", "irontrellis-hook", state.globalHookProject, globalEnv), `prints ${VERSION}; PreToolUse without the installed entry form: the fixed refusal, exit 2; --write without a terminal refused`);
}, globalInstalled && state.globalHookProject !== undefined);

await check("global", "npm i -g <cli tarball> into a temporary prefix", async () => {
  const prefix = join(TMP, "global-tarball");
  const env = envWith([join(prefix, "bin")], { npm_config_registry: registry, npm_config_prefix: prefix });
  await run("npm", ["i", "-g", packed.get("irontrellis").file], { env, timeout: 600_000 });
  const version = await run(join(prefix, "bin", "irontrellis"), ["--version"], { env });
  expect(version.stdout.trim() === `irontrellis ${VERSION}`, `--version printed ${version.stdout.trim()}`);
  await run(join(prefix, "bin", "irontrellis"), ["demo", "--quiet"], { env });
  return `irontrellis ${VERSION}; its core dependency resolved from the registry to the packed tarball; demo runs`;
}, registryUp && packed.has("irontrellis"));

// ---------------------------------------------------------------- confirmed installs and installed events (--confirmed-install)

if (OPT.confirmed) {
  const hooksLauncher = ["@ramex-labs", "irontrellis-hooks", "bin", "irontrellis-hook.mjs"];
  const layouts = [
    { name: "npm", what: "npm project (node_modules)", ready: () => npmInstalled, bin: npmBin("irontrellis-hook"), env: operatorEnv([join(npmProject, "node_modules", ".bin")]), launcher: () => realpathSync(join(npmProject, "node_modules", ...hooksLauncher)) },
    { name: "pnpm", what: "pnpm project (strict node_modules/.pnpm)", ready: () => pnpmInstalled, bin: pnpmBin("irontrellis-hook"), env: operatorEnv([join(pnpmProject, "node_modules", ".bin")]), launcher: () => realpathSync(join(pnpmProject, "node_modules", ...hooksLauncher)) },
    { name: "global", what: "global prefix (npm install -g)", ready: () => globalInstalled, bin: join(globalBin, "irontrellis-hook"), env: operatorEnv([globalBin]), launcher: () => realpathSync(join(globalPrefix, "lib", "node_modules", ...hooksLauncher)) },
  ];
  const accountReady = await check("events", "disposable account: the terminal driver runs, and account.json holds no entries", async () => {
    const python = await run("python3", ["--version"], { codes: [0] });
    // The driver itself, on a command that asks the same way and never touches the account: the right phrase is typed, a wrong one is not.
    const asker = join(TMP, "terminal-driver-check.mjs");
    writeFileSync(asker, 'import { createInterface } from "node:readline/promises";\nif (process.stdin.isTTY !== true) { console.error("no terminal"); process.exit(3); }\nconst prompt = createInterface({ input: process.stdin, output: process.stderr, terminal: true });\nconst reply = await prompt.question("{\\n  \\"review\\": \\"0123456789abcdef\\"\\n}\\nType install 0123456789ab to confirm this change. ");\nprompt.close();\nconsole.log(reply === "install 0123456789ab" ? "CONFIRMED" : "CANCELED");\nprocess.exit(reply === "install 0123456789ab" ? 0 : 1);\n');
    const yes = await typedCommand([process.execPath, asker], "install [0-9a-f]{12}", { cwd: TMP, env: BASE_ENV });
    expect(yes.code === 0 && yes.typed === "install 0123456789ab" && yes.output.includes("CONFIRMED"), "the terminal driver did not confirm: " + JSON.stringify(yes).slice(0, 300));
    const no = await typedCommand([process.execPath, asker], "remove codex user", { cwd: TMP, env: BASE_ENV });
    expect(no.code === 1 && no.typed === "" && no.output.includes("CANCELED"), "the terminal driver typed a phrase it was not asked for: " + JSON.stringify(no).slice(0, 300));
    CONFIRMED.entriesAtStart = existsSync(CONFIRMED.account) ? accountFile().doc.entries.length : 0;
    expect(CONFIRMED.entriesAtStart === 0, CONFIRMED.account + " already holds " + CONFIRMED.entriesAtStart + " entries: start from an account with none (remove them, or use a fresh account)");
    mkdirSync(CONFIRMED.base, { mode: 0o700 });
    return python.stdout.trim() + "; home " + CONFIRMED.home + " (uid " + userInfo().uid + "); this run's own stdin " + (process.stdin.isTTY ? "is" : "is not") + " a terminal; account.json " + (existsSync(CONFIRMED.account) ? "present with no entries" : "absent") + "; work under " + CONFIRMED.base;
  });
  for (const layout of layouts) {
    const ready = accountReady && layout.ready();
    await check("events", layout.name + ": the entry form with no record is refused (" + layout.what + ")", async () => {
      // The form install writes, started by hand before anything is recorded: exit 2 and no decision.
      const r = await run("/usr/bin/env", ["-i", "PATH=/usr/bin:/bin", "LC_ALL=C", process.execPath, layout.launcher(), "claude-code", "PreToolUse", "--entry=1.project"], { cwd: CONFIRMED.base, env: hostEnvFor(CONFIRMED.base), input: claudePayload("PreToolUse", CONFIRMED.base, HOST_EVENTS["claude-code"].shell[1]), codes: [0, 1, 2] });
      expect(refusedUnverified(r), "answered " + said(r));
      return (existsSync(CONFIRMED.account) ? "account.json with no entries" : "no account.json") + ": " + said(r).split("\n").pop().slice(0, 140);
    }, ready);
    for (const host of ["claude-code", "codex", "cursor"]) {
      for (const scope of ["project", "user"]) {
        await check("events", layout.name + ": " + host + ", " + scope + " scope: confirmed install, hook calls, refusal paths, removal", () => confirmedEntry(layout, host, scope), ready);
      }
    }
    await check("events", layout.name + ": --client is refused (not offered in this release); --plugin enrolls nothing unless the plugin is enabled", async () => {
      const project = join(CONFIRMED.base, layout.name, "routes");
      mkdirSync(project, { recursive: true, mode: 0o700 });
      await run(layout.bin, ["init", "--agent", "claude-code", "--dir", project, "--allow", "write-file", "--expires", "+7d"], { cwd: project, env: layout.env });
      const before = existsSync(CONFIRMED.account) ? accountFile().text : undefined;
      const client = await run(layout.bin, ["install", "claude-code", "--client", "--scope", "project", "--dir", project], { cwd: project, env: layout.env, codes: [0, 1, 2] });
      expect(client.code === 1 && /--client is not available in this release/.test(client.stderr), "install --client exited " + client.code + ": " + tail(client.stderr || client.stdout, 2));
      const plugin = await run(layout.bin, ["install", "claude-code", "--plugin", "--scope", "project", "--dir", project], { cwd: project, env: layout.env, codes: [0, 1, 2] });
      // With the plugin enabled by a real Claude Code this preview succeeds, and the confirmed plugin rows are run by hand (the README): this verifier does not stage a marketplace install.
      expect(plugin.code === 1 && plugin.stderr.trim() !== "" && plugin.stdout.trim() === "", plugin.code === 0 ? "the plugin is enabled on this account: run the confirmed plugin rows by hand; this verifier covers the plugin only where it is not enabled" : "install --plugin exited " + plugin.code + ": " + tail(plugin.stderr || plugin.stdout, 2));
      expect((existsSync(CONFIRMED.account) ? accountFile().text : undefined) === before, "a refused route changed account.json");
      return "--client: usage error; --plugin (plugin not enabled here): \"" + tail(plugin.stderr, 1).slice(0, 160) + "\"; account.json unchanged. The confirmed PLUGIN install was NOT exercised";
    }, ready);
  }
  await check("events", "after every removal account.json is kept, owner-only, with no entries", () => {
    const account = accountFile();
    expect(account.mode === 0o600 && account.regular && Array.isArray(account.doc.entries) && account.doc.entries.length === 0, "account.json: mode " + account.mode.toString(8) + ", " + account.doc.entries?.length + " entries");
    if (!OPT.keep) rmSync(CONFIRMED.base, { recursive: true, force: true });
    return account.text.trim().slice(0, 160);
  }, accountReady && existsSync(CONFIRMED.account));
}

await check("docs", "'npx irontrellis@next demo', npx -p <hooks>, 'npm install @ramex-labs/irontrellis@next'", async () => {
  const empty = join(TMP, "npx");
  mkdirSync(empty);
  const env = envWith([], { npm_config_registry: registry, npm_config_cache: join(TMP, "npx-cache"), npm_config_yes: "true" });
  docLine("packages/cli/README.md", "npx irontrellis@next demo");
  const npx = await run("npx", argvOf(docLine("packages/cli/README.md", "npx irontrellis@next demo")).slice(1), { cwd: empty, env, timeout: 600_000 });
  expect(/WHY was bea allowed/.test(npx.stdout) && /After the handover/.test(npx.stdout), `npx demo printed ${tail(npx.stdout, 4)}`);
  // The follow-up commands it prints start the way it was launched (no `irontrellis` is on PATH after npx exits), and run as printed.
  const npxFollowUps = [...npx.stdout.matchAll(/^\s+(npx \S+ --history .+)$/gm)].map((match) => argvOf(match[1]));
  expect(npxFollowUps.length >= 4 && npxFollowUps.every((argv) => argv[1] === `irontrellis@${VERSION}`), `npx demo printed follow-ups ${JSON.stringify(npxFollowUps.slice(0, 1))}`);
  const npxVerify = npxFollowUps.find((argv) => argv.at(-1) === "verify");
  if (npxVerify !== undefined) await run("npx", [...npxVerify.slice(1), "--json"], { cwd: empty, env, timeout: 600_000 });
  // Without a local install: npx with the scoped package named explicitly.
  const hookVersion = await run("npx", ["--yes", "-p", "@ramex-labs/irontrellis-hooks@next", "irontrellis-hook", "--version"], { cwd: empty, env, timeout: 600_000 });
  expect(hookVersion.stdout.trim() === VERSION, `npx -p @ramex-labs/irontrellis-hooks@next irontrellis-hook --version printed ${hookVersion.stdout.trim()}`);
  const project = makeProject(join(TMP, "docs-core"), { registry });
  docLine("packages/core/README.md", "npm install @ramex-labs/irontrellis@next");
  await run("npm", argvOf(docLine("packages/core/README.md", "npm install @ramex-labs/irontrellis@next")).slice(1), { cwd: project, env: envWith([], { npm_config_registry: registry }), timeout: 600_000 });
  writeFileSync(join(project, "quickstart.mjs"), codeBlock("packages/core/README.md", "## 60-second quickstart", "js"));
  const out = await run(process.execPath, ["quickstart.mjs"], { cwd: project, env: BASE_ENV });
  expect(out.stdout.includes("DENY REVOKED"), `quickstart printed ${tail(out.stdout, 4)}`);
  const manifest = JSON.parse(readFileSync(join(project, "package.json"), "utf8"));
  expect(Object.keys(manifest.dependencies).join() === "@ramex-labs/irontrellis", `installed ${Object.keys(manifest.dependencies)}`);
  const tree = readdirSync(join(project, "node_modules")).filter((name) => !name.startsWith("."));
  expect(tree.join() === "@ramex-labs", `the core pulled in runtime dependencies: ${tree.join(", ")} (its README says zero)`);
  return "npx demo prints the three answers; npx -p @ramex-labs/irontrellis-hooks@next irontrellis-hook runs; the core installs with zero runtime dependencies and its quickstart runs";
}, registryUp && VERSION.includes("-"));

// ---------------------------------------------------------------- report

const counts = { PASS: 0, FAIL: 0, SKIP: 0 };
for (const result of results) counts[result.status] += 1;
const width = Math.min(90, Math.max(...results.map((result) => result.name.length)));
const clip = (text, length) => (text.length > length ? `${text.slice(0, length - 1)}…` : text);
console.log(`\n${"#".padStart(3)}  ${"section".padEnd(8)}  ${"check".padEnd(width)}  result  ${"time".padStart(6)}`);
console.log(`${"-".repeat(3)}  ${"-".repeat(8)}  ${"-".repeat(width)}  ------  ${"-".repeat(6)}`);
results.forEach((result, index) => {
  console.log(`${String(index + 1).padStart(3)}  ${result.section.padEnd(8)}  ${clip(result.name, width).padEnd(width)}  ${result.status.padEnd(6)}  ${`${(result.ms / 1000).toFixed(1)}s`.padStart(6)}`);
});
for (const result of results.filter((entry) => entry.status === "FAIL")) console.log(`\nFAIL ${result.section} / ${result.name}\n  ${result.detail.split("\n").join("\n  ")}`);
const verdict = counts.FAIL === 0 && counts.SKIP === 0 ? "PASS" : "FAIL";
console.log(`\nverify-install ${verdict}: ${counts.PASS} passed, ${counts.FAIL} failed, ${counts.SKIP} skipped (${packed.size} packages at ${VERSION}, node ${process.version}, ${process.platform})`);
// Hook evidence, kept apart (MR-545 addendum 12): finding the CLI is one thing, an installed entry answering events another.
const evidence = {
  cliDiscovery: results.filter((result) => result.section === "discover"),
  installedEvents: results.filter((result) => result.section === "events"),
  confirmedInstall: OPT.confirmed ? { ran: true, home: CONFIRMED.home, uid: userInfo().uid, stdinIsTerminal: process.stdin.isTTY === true } : { ran: false },
};
const tally = (rows) => `${rows.filter((row) => row.status === "PASS").length}/${rows.length} passed`;
console.log(`\nhook evidence: CLI discovery (npx, pnpm exec, PATH) ${tally(evidence.cliDiscovery)}; installed events (confirmed install, dispatch, removal) ${OPT.confirmed ? tally(evidence.installedEvents) : "NOT RUN (needs --confirmed-install on a disposable account)"}`);
if (OPT.json) writeFileSync(OPT.json, JSON.stringify({ verdict, version: VERSION, node: process.version, platform: process.platform, tarballs: state.tarballs ?? [], evidence, results }, null, 2) + "\n");
if (OPT.keep) console.log(`kept ${[TMP, ...socketDirs].join(", ")}`);
cleanup();
process.exit(verdict === "PASS" ? 0 : 1);
