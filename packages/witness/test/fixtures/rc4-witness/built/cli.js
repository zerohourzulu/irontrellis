/**
 * The `irontrellis-witness` command (docs/reference/witness-service.md):
 *
 *   init --data <dir> --name <name> [--origin <origin>]
 *   serve --data <dir> [--config <file>] [--listen host:port] [--force-unlock] [--reload-interval <seconds>]
 *   token create --data <dir> [--config <file>]
 *   verifier-key --data <dir>
 *   check-log --data <dir> [--verifier-key <vkey> --origin <origin>]
 *   import-key-events --data <dir> [--config <file>] [--force-unlock] <bundle>...
 *
 * Every command takes `--json`. `serve` logs one JSON object per line to
 * stderr (access log lines carry no bodies).
 */
import { statSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { parseVerifierKey } from "@ramex-labs/irontrellis/transparency";
import { ownerOnlyModeEnforced, readInputFileSync, resolveInputPath } from "@ramex-labs/irontrellis/platform";
import { checkLog } from "./check.js";
import { ConfigError, configText, hashToken, initDataDir, isValidOrigin, isValidWitnessName, loadConfig, loadWitnessKey, newAdminToken, parseListen, writePrivateFile, } from "./config.js";
import { CONFIG_FILE, DataError, KEY_FILE } from "./log.js";
import { WITNESS_COMMAND_ROWS, WITNESS_READ_ONLY, WITNESS_WRITE_ERRNO } from "./refusal-steps.js";
import { refusalShape } from "./refusal-shape.js";
import { createWitnessServer } from "./server.js";
import { Witness } from "./witness.js";
import { causeToken } from "./cause-token.js";
import { recordRefusal } from "@ramex-labs/irontrellis/internal-operator";
export const VERSION = createRequire(import.meta.url)("../package.json").version;
export const SOFTWARE = `irontrellis-witness ${VERSION}`;
const processIo = () => ({ out: (text) => process.stdout.write(text), err: (text) => process.stderr.write(text), env: process.env, isTTY: process.stdout.isTTY === true });
const paint = (io, text, colour) => (io.isTTY && io.env.NO_COLOR === undefined && io.env.TERM !== "dumb" ? `\u001b[38;5;${colour}m${text}\u001b[0m` : text);
const glyph = (io) => {
    const locale = io.env.LC_ALL || io.env.LC_CTYPE || io.env.LANG;
    return locale === undefined || locale === "" || /utf-?8/i.test(locale) ? "◆" : "*";
};
const header = (io) => `${paint(io, `${glyph(io)} irontrellis-witness`, 208)} ${VERSION} ${paint(io, "—", 245)} agents change. the structure holds.`;
const dim = (io, text) => paint(io, text, 245);
const json = (value) => `${JSON.stringify(value, null, 2)}\n`;
const rows = (io, pairs) => {
    const width = Math.max(...pairs.map(([key]) => key.length));
    return pairs.map(([key, value]) => `  ${dim(io, key.padEnd(width))}  ${value}`);
};
/** One JSON object per line on stderr: the server log. */
export function jsonLogger(write = (line) => process.stderr.write(line)) {
    const at = (level) => (message, fields = {}) => {
        write(`${JSON.stringify({ time: new Date().toISOString(), level, msg: message, ...fields })}\n`);
    };
    return Object.freeze({ info: at("info"), warn: at("warn"), error: at("error") });
}
// ---------------------------------------------------------------- arguments
class UsageError extends Error {
}
const VALUE_FLAGS = new Set(["data", "name", "origin", "config", "listen", "verifier-key", "reload-interval"]);
const BOOLEAN_FLAGS = new Set(["json", "help", "version", "force-unlock"]);
function parseArgs(argv) {
    const positional = [];
    const flags = new Map();
    for (let index = 0; index < argv.length; index += 1) {
        const arg = argv[index];
        if (arg === "-h") {
            flags.set("help", true);
            continue;
        }
        if (arg === "-v") {
            flags.set("version", true);
            continue;
        }
        if (!arg.startsWith("--")) {
            positional.push(arg);
            continue;
        }
        const eq = arg.indexOf("=");
        const name = arg.slice(2, eq < 0 ? undefined : eq);
        if (BOOLEAN_FLAGS.has(name)) {
            if (eq >= 0)
                throw new UsageError(`--${name} takes no value`);
            flags.set(name, true);
        }
        else if (VALUE_FLAGS.has(name)) {
            const value = eq >= 0 ? arg.slice(eq + 1) : argv[(index += 1)];
            if (value === undefined || value === "")
                throw new UsageError(`--${name} needs a value`);
            flags.set(name, value);
        }
        else {
            throw new UsageError(`unknown option --${name}`);
        }
    }
    return { positional, flags };
}
const flag = (parsed, name) => {
    const value = parsed.flags.get(name);
    return typeof value === "string" ? value : undefined;
};
const requireFlag = (parsed, name) => {
    const value = flag(parsed, name);
    if (value === undefined)
        throw new UsageError(`--${name} is required`);
    return value;
};
const dataDirOf = (parsed) => resolve(requireFlag(parsed, "data"));
const configPathOf = (parsed, dataDir) => resolve(flag(parsed, "config") ?? join(dataDir, CONFIG_FILE));
export const HELP = `irontrellis-witness ${VERSION}: a witness server for IronTrellis histories.
It records owner-signed head statements in an append-only Merkle log and
returns signed receipts, so a history cannot be rolled back unnoticed.

Usage:
  irontrellis-witness init --data <dir> --name <name> [--origin <origin>]
      Create the data directory (0700), a checkpoint key and a config; print the verifier key.
  irontrellis-witness serve --data <dir> [--config <file>] [--listen host:port] [--force-unlock] [--reload-interval <seconds>]
      Serve the HTTP API (plain HTTP; put TLS in a reverse proxy). Default listen ${"127.0.0.1:8411"}.
      --reload-interval: re-read the admin token hashes whenever the config file changes, checked
      every <seconds> (0 = off, else at least 1; default 0, and 5 on Windows, which has no SIGHUP).
  irontrellis-witness token create --data <dir> [--config <file>]
      Print a new admin token for registration and store its SHA-256 in the config.
  irontrellis-witness verifier-key --data <dir>
      Print the verifier key clients configure.
  irontrellis-witness check-log --data <dir> [--verifier-key <vkey> --origin <origin>]
      Offline audit: replay the log, re-verify every signature, recompute the tree
      and check every checkpoint. Exit 1 when anything does not verify.
  irontrellis-witness import-key-events --data <dir> [--config <file>] [--force-unlock] <bundle>...
      Offline delivery of owner key-event bundles (irontrellis owner export-key-events)
      while the server is stopped: takes the server lock and runs exactly the checks
      of POST /v1/histories/:id/key-events. Exit 1 when a bundle is refused.

Options:
  --json       machine-readable output
  --help, -h   this help
  --version    print the version

Signals (serve): SIGTERM/SIGINT stop accepting, finish in-flight appends and release
the lock; SIGHUP reloads the admin token hashes from the config. On Windows (no SIGHUP
to send; a hard kill is not graceful, the log's crash recovery covers it): Ctrl+C
(SIGINT), Ctrl+Break (SIGBREAK) and closing the console (SIGHUP) stop the server, and
the token hashes are reloaded by --reload-interval.
`;
// ---------------------------------------------------------------- commands
function cmdInit(parsed, io) {
    const dataDir = dataDirOf(parsed);
    // A bad flag value is a usage error (exit 2, like every other; K1 #22), checked before anything is created.
    const name = requireFlag(parsed, "name"), origin = flag(parsed, "origin");
    if (!isValidWitnessName(name))
        throw new UsageError("--name must be 1..128 of letters, digits and ._:/-, starting with a letter or digit (it names the checkpoint key)");
    if (origin !== undefined && !isValidOrigin(origin))
        throw new UsageError("--origin must be one printable ASCII line");
    const result = initDataDir(dataDir, name, origin);
    if (parsed.flags.has("json")) {
        io.out(json({ dataDir: result.dataDir, name: result.name, origin: result.origin, verifierKey: result.verifierKey, keyFile: result.keyPath, configFile: result.configPath }));
        return 0;
    }
    io.out([
        header(io), "", "Initialized a witness data directory.",
        ...rows(io, [["data", result.dataDir], ["name", result.name], ["origin", result.origin], ["key file", `${result.keyPath} (0600, keep it secret and backed up)`], ["config", result.configPath]]),
        "", "Verifier key (give this to clients):", `  ${result.verifierKey}`, "",
        dim(io, "Registration needs an admin token by default: irontrellis-witness token create --data <dir>"), "",
    ].join("\n"));
    return 0;
}
function cmdVerifierKey(parsed, io) {
    const key = loadWitnessKey(join(dataDirOf(parsed), KEY_FILE));
    if (parsed.flags.has("json"))
        io.out(json({ name: key.name, verifierKey: key.verifierKey }));
    else
        io.out(`${key.verifierKey}\n`);
    return 0;
}
function cmdTokenCreate(parsed, io) {
    const dataDir = dataDirOf(parsed);
    const path = configPathOf(parsed, dataDir);
    const config = loadConfig(path);
    const token = newAdminToken();
    const hash = hashToken(token);
    const updated = { ...config, adminTokenHashes: [...config.adminTokenHashes, hash] };
    writePrivateFile(path, configText(updated));
    if (parsed.flags.has("json")) {
        io.out(json({ token, sha256: hash, config: path }));
        return 0;
    }
    io.out([
        header(io), "", "Created an admin token. It is shown once; the config keeps only its SHA-256.", "", `  ${token}`, "",
        ...rows(io, [["sha256", hash], ["config", path]]),
        "", dim(io, "A running server picks it up on SIGHUP (or, on Windows and with --reload-interval, when it next checks the config) or on restart. Remove the hash from adminTokenHashes to revoke it."), "",
    ].join("\n"));
    return 0;
}
function trustFor(parsed, dataDir) {
    const vkey = flag(parsed, "verifier-key");
    const origin = flag(parsed, "origin");
    if (vkey !== undefined || origin !== undefined) {
        if (vkey === undefined || origin === undefined)
            throw new UsageError("--verifier-key and --origin go together");
        try {
            parseVerifierKey(vkey);
        }
        catch {
            throw new UsageError("--verifier-key is not a valid verifier key");
        }
        if (!isValidOrigin(origin))
            throw new UsageError("--origin must be one printable ASCII line");
        return { verifierKey: vkey, origin };
    }
    const key = loadWitnessKey(join(dataDir, KEY_FILE));
    const config = loadConfig(configPathOf(parsed, dataDir));
    return { verifierKey: key.verifierKey, origin: config.origin };
}
function cmdCheckLog(parsed, io) {
    const dataDir = dataDirOf(parsed);
    const report = checkLog(dataDir, trustFor(parsed, dataDir));
    if (parsed.flags.has("json")) {
        io.out(json({ status: report.ok ? "VALID" : "INVALID", ...report }));
        return report.ok ? 0 : 1;
    }
    const status = report.ok ? paint(io, "VALID", 35) : paint(io, "INVALID", 203);
    const lines = [
        header(io), "", `Log ${status}`,
        ...rows(io, [
            ["entries", String(report.entries)], ["histories", `${report.histories}${report.equivocatingHistories > 0 ? ` (${report.equivocatingHistories} with recorded equivocations)` : ""}`],
            ["kinds", Object.entries(report.kinds).map(([kind, count]) => `${kind} ${count}`).join(", ")], ["root", report.root],
            ["checkpoints", `${report.checkpoints}${report.lastCheckpointSize === null ? "" : ` (last covers ${report.lastCheckpointSize})`}`],
        ]),
    ];
    for (const problem of report.problems)
        lines.push(`  ${paint(io, "problem", 203)}  ${problem.file}${problem.line === undefined ? "" : `:${problem.line}`}  ${problem.message}`);
    for (const warning of report.warnings)
        lines.push(`  ${paint(io, "note", 178)}     ${warning}`);
    lines.push("", dim(io, report.ok
        ? "Every entry follows the witness rules, every owner signature verifies, and every checkpoint matches the log. This establishes the log is internally consistent and signed by this key; it does not show that clients were shown the same log."
        : "The log or its checkpoints do not verify. Do not serve from this directory until the cause is understood; restore from a backup if the log was altered."), "");
    io.out(lines.join("\n"));
    return report.ok ? 0 : 1;
}
/**
 * `import-key-events`: opens the data directory like `serve` (taking `server.lock`, replaying the log), delivers each
 * bundle through the key-event rules (`Witness#importBundle`, the admin route's checks), signs a checkpoint and closes.
 */
export async function importKeyEvents(options) {
    const dataDir = resolve(options.dataDir);
    const config = loadConfig(options.configPath ?? join(dataDir, CONFIG_FILE));
    const key = loadWitnessKey(join(dataDir, KEY_FILE));
    if (key.name !== config.name)
        throw new ConfigError(`the config names the witness ${JSON.stringify(config.name)} but the key is ${JSON.stringify(key.name)}`);
    const bundles = options.files.map((file) => {
        const path = resolveInputPath(file);
        let value;
        try {
            value = JSON.parse(readInputFileSync(path).toString("utf8")); /* named by the operator: may be a pipe */
        }
        catch (error) {
            if (error?.code === "INPUT_TOO_LARGE")
                throw error;
            throw new UsageError(`${path} is not a readable JSON bundle: ${causeToken(error)}`);
        }
        return { file: path, value };
    });
    const witness = await Witness.open({
        dataDir, origin: config.origin, signer: key.signer, verifierKey: key.verifierKey, checkpointIntervalMs: 0, maxHistories: config.maxHistories,
        logger: options.logger ?? jsonLogger(), forceUnlock: options.forceUnlock === true, ...(options.now === undefined ? {} : { now: options.now }),
    });
    const outcomes = [];
    try {
        for (const { file, value } of bundles) {
            const reply = await witness.importBundle(value);
            const body = reply.body;
            const historyId = value?.historyId;
            outcomes.push(Object.freeze({
                file, status: reply.status, accepted: reply.status === 200 || reply.status === 201, ...(typeof historyId === "string" ? { historyId } : {}),
                ...(body.error === undefined ? {} : { code: body.error.code, message: body.error.message }), ...(typeof body.receipt?.index === "number" ? { index: body.receipt.index } : {}),
                ...(body.superseded === undefined ? {} : { superseded: true }),
            }));
        }
    }
    finally {
        await witness.close();
    }
    return Object.freeze(outcomes);
}
async function cmdImportKeyEvents(parsed, files, io) {
    if (files.length === 0)
        throw new UsageError("usage: irontrellis-witness import-key-events --data <dir> <bundle>...");
    const dataDir = dataDirOf(parsed);
    const outcomes = await importKeyEvents({ dataDir, configPath: configPathOf(parsed, dataDir), files, forceUnlock: parsed.flags.has("force-unlock"), logger: jsonLogger(() => undefined) });
    const ok = outcomes.every((outcome) => outcome.accepted);
    if (parsed.flags.has("json")) {
        io.out(json({ status: ok ? "IMPORTED" : "REFUSED", outcomes }));
        return ok ? 0 : 1;
    }
    const lines = [header(io), ""];
    for (const outcome of outcomes) {
        lines.push(`${outcome.accepted ? paint(io, outcome.status === 201 ? "IMPORTED" : "ALREADY RECORDED", 35) : paint(io, "REFUSED", 203)}  ${outcome.file}`);
        lines.push(...rows(io, [
            ["history", outcome.historyId ?? "—"], ...(outcome.index === undefined ? [] : [["leaf", String(outcome.index)]]),
            ...(outcome.superseded === true ? [["superseded", "yes: a pre-rotated rotation overrode heads signed after the last good head"]] : []),
            ...(outcome.code === undefined ? [] : [[outcome.code, outcome.message ?? ""]]),
        ]));
    }
    lines.push("", dim(io, "Every bundle got the checks of POST /v1/histories/:id/key-events: owner signatures and the key-event rules against the epochs this witness knows. Start the server again to serve the new entries."), "");
    io.out(lines.join("\n"));
    return ok ? 0 : 1;
}
/** The default of `serve --reload-interval`, in milliseconds: off (SIGHUP reloads) except on Windows, which has no SIGHUP to send. */
export const defaultReloadIntervalMs = (platform = process.platform) => (platform === "win32" ? 5000 : 0);
/** Re-reads the admin token hashes from `configPath` into the running server; a config that does not load keeps the previous tokens. */
export function reloadAdminTokens(server, configPath, logger, why) {
    try {
        server.setAdminTokenHashes(loadConfig(configPath).adminTokenHashes);
        logger.info("reloaded admin token hashes", { trigger: why });
        return true;
    }
    catch (error) {
        logger.error("config reload failed; keeping the previous tokens", { trigger: why, error: error instanceof Error ? error.message : String(error) });
        return false;
    }
}
/**
 * The portable alternative to SIGHUP (`serve --reload-interval`): every `intervalMs` the config file's size, mtime and
 * inode are compared with the last look, and a change reloads the admin token hashes. The timer does not keep the
 * process alive. Returns the function that stops watching.
 */
export function watchAdminTokens(server, configPath, intervalMs, logger) {
    const look = () => {
        try {
            const info = statSync(configPath, { bigint: true });
            return `${info.size}:${info.mtimeNs}:${info.ino}`;
        }
        catch (error) {
            return `unreadable:${error?.code ?? "?"}`;
        }
    };
    let last = look();
    const timer = setInterval(() => {
        const now = look();
        if (now === last)
            return;
        last = now;
        reloadAdminTokens(server, configPath, logger, "config changed");
    }, intervalMs);
    timer.unref();
    return () => clearInterval(timer);
}
/**
 * The signals `serve` answers. POSIX: SIGTERM and SIGINT stop, SIGHUP reloads the admin tokens. Windows delivers no
 * SIGTERM to a Node process (a service stop or `taskkill /F` terminates it outright) and has no SIGHUP to send: Node
 * raises SIGINT on Ctrl+C, SIGBREAK on Ctrl+Break and SIGHUP when the console window closes, and all three stop.
 */
export function serveSignals(platform = process.platform) {
    return platform === "win32"
        ? Object.freeze({ SIGTERM: "stop", SIGINT: "stop", SIGBREAK: "stop", SIGHUP: "stop" })
        : Object.freeze({ SIGTERM: "stop", SIGINT: "stop", SIGHUP: "reload" });
}
/** Starts the witness server (used by `serve`, and by tests in-process). */
export async function serve(options) {
    const dataDir = resolve(options.dataDir);
    const logger = options.logger ?? jsonLogger();
    const configPath = options.configPath ?? join(dataDir, CONFIG_FILE);
    const loaded = loadConfig(configPath);
    const config = { ...loaded, ...(options.listen === undefined ? {} : { listen: options.listen }), ...options.configOverride };
    const { host, port } = parseListen(config.listen);
    const key = loadWitnessKey(join(dataDir, KEY_FILE));
    if (key.name !== config.name)
        throw new ConfigError(`the config names the witness ${JSON.stringify(config.name)} but the key is ${JSON.stringify(key.name)}`);
    if (ownerOnlyModeEnforced() && (statSync(dataDir).mode & 0o077) !== 0)
        logger.warn("the data directory is accessible by other users; chmod 700 it", { dataDir });
    const witness = await Witness.open({
        dataDir, origin: config.origin, signer: key.signer, verifierKey: key.verifierKey, checkpointIntervalMs: config.checkpointIntervalMs,
        maxHistories: config.maxHistories, logger, forceUnlock: options.forceUnlock === true, ...(options.now === undefined ? {} : { now: options.now }),
    });
    const server = createWitnessServer({ witness, config, software: SOFTWARE, logger, ...(options.now === undefined ? {} : { now: options.now }) });
    let address;
    try {
        address = await server.listen(host, port);
    }
    catch (error) {
        await witness.close();
        throw error;
    }
    const hostText = address.family === "IPv6" ? `[${address.address}]` : address.address;
    const url = `http://${hostText}:${address.port}`;
    // Every start-up warning precedes "listening", the readiness line supervisors and tests wait for.
    if (config.registration === "token" && config.adminTokenHashes.length === 0)
        logger.warn("registration needs an admin token but none is configured; run: irontrellis-witness token create", {});
    logger.info("listening", { url, origin: witness.origin, verifierKey: witness.verifierKey, entries: witness.size, registration: config.registration, software: SOFTWARE });
    return Object.freeze({ witness, server, url, config, close: () => server.close() });
}
/** The shortest `serve --reload-interval` (seconds; 0 turns the reload off): a stat of the config file per interval. */
export const MIN_RELOAD_INTERVAL_SECONDS = 1;
async function cmdServe(parsed) {
    const dataDir = dataDirOf(parsed);
    const configPath = configPathOf(parsed, dataDir);
    const logger = jsonLogger();
    const listen = flag(parsed, "listen");
    // f22 step 6 (MR-193): parseListen's own ConfigError text is this command's (authored in config.ts); anything else gives its closed cause.
    if (listen !== undefined) {
        try {
            parseListen(listen);
        }
        catch (error) {
            throw new UsageError(`--listen ${error instanceof ConfigError ? error.message : causeToken(error)}`);
        }
    }
    const reloadText = flag(parsed, "reload-interval");
    const reloadSeconds = reloadText === undefined ? defaultReloadIntervalMs() / 1000 : Number(reloadText);
    if (!Number.isFinite(reloadSeconds) || reloadSeconds < 0 || reloadSeconds > 86_400 || (reloadText !== undefined && !/^[0-9]+(\.[0-9]+)?$/.test(reloadText))) {
        throw new UsageError(`--reload-interval is a number of seconds: 0 (off) or ${MIN_RELOAD_INTERVAL_SECONDS} to 86400`);
    }
    // An interval that rounds to 0 ms would be a busy polling loop. Refused, not clamped, so the operator
    // sees that the value was not used.
    if (reloadSeconds !== 0 && reloadSeconds < MIN_RELOAD_INTERVAL_SECONDS) {
        throw new UsageError(`--reload-interval ${reloadText} is below the minimum of ${MIN_RELOAD_INTERVAL_SECONDS} second (0 turns the reload off)`);
    }
    const handle = await serve({ dataDir, configPath, ...(listen === undefined ? {} : { listen }), forceUnlock: parsed.flags.has("force-unlock"), logger });
    let stopping = false;
    const stop = (signal) => {
        if (stopping)
            return;
        stopping = true;
        logger.info("shutting down", { signal });
        handle.close().then(() => {
            logger.info("stopped", { entries: handle.witness.size });
            process.exit(0);
        }, (error) => {
            logger.error("shutdown failed", { error: error instanceof Error ? error.message : String(error) });
            process.exit(1);
        });
    };
    for (const [signal, action] of Object.entries(serveSignals())) {
        process.on(signal, action === "stop" ? () => stop(signal) : () => { reloadAdminTokens(handle.server, configPath, logger, signal); });
    }
    if (reloadSeconds > 0)
        watchAdminTokens(handle.server, configPath, Math.round(reloadSeconds * 1000), logger);
    return undefined;
}
/** Runs one command; resolves to its exit code (`undefined` for `serve`, which runs until a signal). */
export async function main(argv, io = processIo()) {
    let parsed;
    try {
        parsed = parseArgs(argv);
    }
    catch (error) {
        io.err(`irontrellis-witness: ${error.message}\nRun irontrellis-witness --help for usage.\n`);
        return 2;
    }
    const asJson = parsed.flags.has("json");
    if (parsed.flags.has("version")) {
        io.out(asJson ? json({ name: "irontrellis-witness", version: VERSION }) : `${VERSION}\n`);
        return 0;
    }
    const [command, sub, ...rest] = parsed.positional;
    if (parsed.flags.has("help") || command === undefined || command === "help") {
        io.out(HELP);
        return command === undefined && !parsed.flags.has("help") ? 2 : 0;
    }
    try {
        const extra = command === "token" || command === "import-key-events" ? rest : [sub, ...rest].filter((value) => value !== undefined);
        if (extra.length > 0 && command !== "import-key-events")
            throw new UsageError(`unexpected argument ${JSON.stringify(extra[0])}`);
        switch (command) {
            case "init": return cmdInit(parsed, io);
            case "serve": return await cmdServe(parsed);
            case "verifier-key": return cmdVerifierKey(parsed, io);
            case "check-log": return cmdCheckLog(parsed, io);
            case "import-key-events": return await cmdImportKeyEvents(parsed, [sub, ...rest].filter((value) => value !== undefined), io);
            case "token":
                if (sub !== "create")
                    throw new UsageError("usage: irontrellis-witness token create --data <dir>");
                return cmdTokenCreate(parsed, io);
            default:
                throw new UsageError(`unknown command ${JSON.stringify(command)}`);
        }
    }
    catch (error) {
        const data = flag(parsed, "data");
        return writeWitnessError(error, asJson, io, command, data === undefined ? {} : { dataDir: data });
    }
}
const ownCode = (error) => {
    if (error === null || typeof error !== "object")
        return undefined;
    const d = Object.getOwnPropertyDescriptor(error, "code");
    return d !== undefined && Object.hasOwn(d, "value") ? d.value : undefined;
};
/**
 * The command's output for a failure, returning the exit code (f22 step 1: moved out of main, so a test runs the same
 * code). f22 step 5 (G10; LAYER-DESIGN-02 §4, §5, §7; MR-175): a closed code for every class (USAGE, INPUT_TOO_LARGE,
 * CONFIG, DATA; a system file error is FILE_UNAVAILABLE with its errno as errorReason; an IronTrellis library refusal keeps
 * its own code; anything else is INTERNAL), a next step and an effect sentence. The command's own texts stay; a library
 * or runtime message never leaves. --json keeps error.code and error.message and adds errorReason, nextStep and outcome.
 */
/** The byte limit an INPUT_TOO_LARGE error carries (its own data property), or undefined. */
const ownLimit = (error) => {
    const d = error !== null && typeof error === "object" ? Object.getOwnPropertyDescriptor(error, "limit") : undefined;
    return d !== undefined && Object.hasOwn(d, "value") && Number.isSafeInteger(d.value) ? d.value : undefined;
};
export function writeWitnessError(error, asJson, io, command, scope = {}) {
    const usage = error instanceof UsageError;
    const raw = ownCode(error);
    // An input named on the command line that was a pipe past its cap (readInputFileSync): its own code, exit 1.
    const tooLarge = raw === "INPUT_TOO_LARGE";
    const known = usage || tooLarge || error instanceof ConfigError || error instanceof DataError;
    // §7 through the Route D copy of Core's refusal-shape.ts (MR-190).
    const errno = known ? undefined : refusalShape.fileErrno(error)?.errno;
    const library = !known && errno === undefined && error instanceof Error && typeof raw === "string" && /^[A-Z][A-Z0-9_]{2,63}$/.test(raw) && !raw.startsWith("ERR_") ? raw : undefined;
    const code = usage ? "USAGE" : tooLarge ? "INPUT_TOO_LARGE" : error instanceof DataError ? "DATA" : error instanceof ConfigError ? "CONFIG"
        : errno !== undefined ? "FILE_UNAVAILABLE" : library ?? "INTERNAL";
    const row = WITNESS_COMMAND_ROWS[code] ?? WITNESS_COMMAND_ROWS.REFUSED;
    // A library refusal names its own closed subreason (detail.reason); an unexpected error whose message is only a code token
    // names that token. Never their text.
    const detail = error?.detail;
    const libraryReason = library !== undefined && detail !== null && typeof detail === "object" ? Object.getOwnPropertyDescriptor(detail, "reason")?.value : undefined;
    const reasonToken = typeof libraryReason === "string" && /^[A-Z][A-Z0-9_]{2,63}$/.test(libraryReason) ? libraryReason
        : code === "INTERNAL" && error instanceof Error && /^[A-Z][A-Z0-9_]{2,63}$/.test(error.message) ? error.message : undefined;
    const errorReason = errno ?? reasonToken;
    // What a library refusal says about the write it stopped (LAYER-DESIGN-02 §3): recorded, possibly written, or nothing.
    const effect = library !== undefined && ["WRITTEN_UNATTESTED", "COMMITTED_WITH_FINDING", "DISPOSITION_NOT_RECORDED", "WRITTEN_PENDING"].includes(library) ? "recorded"
        // Astra 20261213T041451Z section C: a witness side-file conflict may have replaced the side file, whatever its reason.
        : library !== undefined && (library === "WRITE_UNCONFIRMED" || library === "WITNESS_STATE_CONFLICT" || error.mayHaveCommitted === true) ? "possible"
            // M3 (the MR-183 rule): a raw file error is "possible" on a command that writes (or one not named), unless a no-write test
            // lists it (none does), and a write-class errno on every command.
            : code === "FILE_UNAVAILABLE" && ((typeof raw === "string" && WITNESS_WRITE_ERRNO.has(raw)) || command === undefined || !WITNESS_READ_ONLY.has(command)) ? "possible"
                : row.effect;
    // f22 step 6: INPUT_TOO_LARGE is the platform's own text (it names the path): a fixed sentence stands instead.
    const limit = tooLarge ? ownLimit(error) : undefined;
    const message = tooLarge ? `an input named on the command line gave more than ${limit ?? "its limit of"} bytes; a pipe or device is read up to that many bytes: pass a regular file instead`
        : known ? error.message
            : errno !== undefined ? "a file the command needs cannot be used"
                : library !== undefined ? "the IronTrellis library refused the input"
                    : "unexpected error: the command stopped on an internal error; its details are not shown";
    const outcome = effect === "recorded" ? "The change was recorded." : effect === "possible" ? "Some files may have been written; check the witness data directory." : "Nothing was changed.";
    const stated = effect === "none" && /\bnothing (was|is) [a-z]+/i.test(message);
    const stop = /[.!?]$/.test(message) ? "" : ".", tag = errorReason === undefined ? code : `${code} ${errorReason}`;
    if (asJson)
        io.out(json({ error: { code, message, ...(errorReason === undefined ? {} : { errorReason }), nextStep: row.nextStep, outcome } }));
    else
        io.err(`irontrellis-witness: ${message}${stop} [${tag}]${stated ? "" : ` ${outcome}`}\n${usage ? "Run irontrellis-witness --help for usage.\n" : `Next: ${row.nextStep}\n`}`);
    // f25 P2: one operator-record line per refusal, after it is written: its code, closed subreason and effect, the command, and
    // the data folder only when one exists there (P10). USAGE is not persisted (P4). It never throws and changes no byte.
    try {
        recordRefusal({ surface: "irontrellis-witness", operation: command ?? "unknown", code, ...(errorReason === undefined ? {} : { errorReason }), effect,
            ...(scope.dataDir === undefined ? {} : { service: "irontrellis-witness", dataDir: scope.dataDir }) });
    }
    catch { /* P9: the refusal is primary */ }
    return usage ? 2 : 1;
}
//# sourceMappingURL=cli.js.map