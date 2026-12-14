/**
 * The command signer: a generic external program (like git's `gpg.program`)
 * signs for a key reference whose `signer` is
 * `{ kind: "command", argv: ["/abs/program", …], timeoutMs?, env?, passEnv? }`.
 *
 * Protocol (docs/CUSTODY.md §6): the program is started without a shell
 * (`argv[0]` must be an absolute path), with a minimal environment (PATH, HOME,
 * the platform essentials, plus `passEnv` names and `env` values), and gets one
 * JSON document on stdin:
 *
 *   {"version":"irontrellis-sign-request/1","keyId":"owner:1","scheme":"ed25519",
 *    "publicKey":"0x…","message":"<base64 of the 32 bytes>","purpose":"control-authorization","historyId":"0x…"}
 *
 * It answers on stdout with `{"signature":"<base64 of the 64-byte Ed25519 signature>"}` and exit status 0. Any other
 * exit status is a failure; stdout `{"error":{"code":"KEY_UNAVAILABLE","message":"…"}}` marks a key the program does
 * not hold (KEY_UNAVAILABLE), anything else is SIGNER_FAILED. The signature is verified locally before use
 * (reference.ts), so a wrong one is SIGNER_FAILED and never written.
 */
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { parse as parsePath, win32 as win32Path } from "node:path";
import { TEST_HOOKS } from "#test-seams";
import { EngineError } from "../errors.js";
import { isFullyQualifiedPath } from "../platform.js";
import { ownSeam } from "../seam-read.js";
import { unknownFieldsReason } from "./shown.js";
export const SIGN_REQUEST_VERSION = "irontrellis-sign-request/1";
export const DEFAULT_COMMAND_TIMEOUT_MS = 30_000;
const MAX_STDOUT = 64 * 1024;
const MAX_STDERR = 8 * 1024;
/**
 * MR-415 (gate69 row 44): on Windows a timed-out signer's tree is stopped by taskkill /T while the signer is still alive (taskkill
 * finds the tree through the parent), and the signer itself is killed directly only when taskkill has ended, failed, or run past
 * this bound. Killing the signer at once orphaned a detached grandchild (round 3). MR-453: the refusal waits for taskkill's outcome
 * (at most this bound), so that it can say whether the tree was stopped. MR-455: then the signer's end is looked for (at most
 * SIGNER_END_BOUND_MS), also where taskkill is not run.
 */
export const TASKKILL_BOUND_MS = 2_000;
/**
 * MR-455: after the direct kill (or the decision that none was needed) the signer's end is looked for this long; the refusal says
 * the signer "was stopped" only for an end it saw, and otherwise that its end was not confirmed.
 */
export const SIGNER_END_BOUND_MS = 1_000;
/** The tree kills now waiting on taskkill (Windows), each settled when its outcome and the signer's end are known (MR-417, MR-455). */
const pendingTreeKills = new Set();
/**
 * Windows: resolves once every tree kill now waiting on taskkill has ended or reached its bound (at most TASKKILL_BOUND_MS, then
 * SIGNER_END_BOUND_MS for the signer's end). A
 * host about to call process.exit waits for it: exiting ends taskkill with the host (libuv's kill-on-close job), and a signer's
 * grandchild could then survive. Resolves at once when nothing is pending (always, off Windows).
 */
export function treeKillsSettled() {
    return pendingTreeKills.size === 0 ? Promise.resolve() : Promise.all([...pendingTreeKills]).then(() => undefined);
}
/** MR-476 D: as treeKillsSettled, with the outcome of each tree kill that was pending when it was called. */
export function treeKillOutcomes() {
    return Promise.all([...pendingTreeKills]);
}
let taskkillForTests;
/** Tests: stand in for %SystemRoot%\System32\taskkill.exe (a missing file, a slow or hanging one); undefined: the real one. */
function setTaskkillForTests(program) { taskkillForTests = program; }
ownSeam(TEST_HOOKS, "register")?.("setTaskkillForTests", setTaskkillForTests);
/**
 * MR-493 (batch 13): tests on any platform take the Windows teardown (taskkill through the stand-in above, then the direct kill), so the
 * refusal's words where taskkill cannot stop the tree (a standard Windows account over ssh) are reached on every run, not only there.
 * Registered only in a with-test-seams build, like the stand-in.
 */
let windowsTeardownForTests = false;
ownSeam(TEST_HOOKS, "register")?.("setWindowsTeardownForTests", (on) => { windowsTeardownForTests = on === true; });
/**
 * MR-453: taskkill's short reason for a refusal, from what it wrote on stderr: the text after "Reason:" if there is one (as in
 * "ERROR: The process with PID 1 (child process of PID 2) could not be terminated. Reason: Access is denied."), else its first
 * line without "ERROR:" (as in "ERROR: Access denied"). undefined unless it is short plain printable text (a translated or odd
 * message is left out; the exit status is named instead).
 */
function taskkillReason(text) {
    const line = text.split(/\r?\n/).map((part) => part.trim()).find((part) => part !== "");
    if (line === undefined)
        return undefined;
    const reason = (/Reason:[ \t]*([^\r\n]*)/i.exec(text)?.[1] ?? line.replace(/^ERROR:\s*/i, "")).trim().replace(/\.$/, "");
    return /^[\x20-\x7e]{1,120}$/.test(reason) ? reason : undefined;
}
/**
 * %SystemRoot%\System32\taskkill.exe, found as platform.ts finds whoami.exe (SystemRoot, else SYSTEMROOT, must be a
 * drive-qualified path; no PATH search, so a folder on PATH cannot stand in for it), run with SystemRoot as its only
 * environment. undefined: SystemRoot is not usable.
 */
function taskkillProgram(pid) {
    if (taskkillForTests !== undefined)
        return taskkillForTests(pid);
    const root = process.env.SystemRoot ?? process.env.SYSTEMROOT;
    if (typeof root !== "string" || !/^[A-Za-z]:\\/.test(root))
        return undefined;
    return { file: win32Path.join(root, "System32", "taskkill.exe"), args: ["/T", "/F", "/PID", String(pid)], env: { SystemRoot: root } };
}
/**
 * What every command signer gets from this process's environment, besides `passEnv`. PATH is NOT among them: the child gets `FIXED_PATH` (or the reference's `path`), never the caller's, which may name a directory
 * the agent can write.
 */
const BASE_ENV = Object.freeze(["HOME", "LANG", "TMPDIR", "SystemRoot", "SYSTEMROOT", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PATHEXT", "COMSPEC"]);
/** The PATH a command signer runs with unless its reference sets `path` (POSIX; on Windows the system directories). */
export const COMMAND_SIGNER_PATH = "/usr/bin:/bin";
/** Arguments that name a file: they must be absolute (the child runs in the file-system root, and must not resolve anything against a caller's directory). */
const SCRIPT_EXTENSION = /\.(?:m?js|cjs|ts|mts|py|sh|bash|rb|pl|php|ps1|cmd|bat|exe|jar|json|pem|key)$/i;
/**
 * A relative file argument: starts with `.` or `~`, or ends in a script or key-file extension. Other arguments (resource
 * names such as `projects/…/cryptoKeyVersions/1`, ARNs, URLs, words) pass as they are; the program runs in the
 * file-system root, so nothing resolves against the caller's directory either way.
 */
const looksLikePath = (value) => SCRIPT_EXTENSION.test(value) || value.startsWith(".") || value.startsWith("~");
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const failed = (message, detail) => new EngineError("SIGNER_FAILED", message, { signer: "command", ...detail });
const parseSpec = (spec) => {
    const allowed = ["kind", "argv", "timeoutMs", "env", "passEnv", "path"];
    const extra = Object.keys(spec).filter((key) => !allowed.includes(key));
    if (extra.length > 0)
        throw new Error(`command signer: ${unknownFieldsReason(extra.length)} (allowed: argv, timeoutMs, env, passEnv, path)`);
    const argv = spec.argv;
    if (!Array.isArray(argv) || argv.length === 0 || argv.length > 64 || !argv.every((a) => typeof a === "string" && a.length <= 4096 && !a.includes("\0"))) {
        throw new Error("command signer: argv must be a list of 1..64 strings (the program and its arguments; no shell is used)");
    }
    if (!isFullyQualifiedPath(argv[0]))
        throw new Error("command signer: argv[0] must be an absolute path to the program; PATH is not searched");
    // Every other argument that names a file (it starts with . or ~, or has a script/key extension), also as the value of
    // --option=value, must be absolute.
    for (const [index, arg] of argv.slice(1).entries()) {
        const value = arg.startsWith("-") && arg.includes("=") ? arg.slice(arg.indexOf("=") + 1) : arg.startsWith("-") ? "" : arg;
        if (value !== "" && looksLikePath(value) && !isFullyQualifiedPath(value) && !/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
            throw new Error(`command signer: argv[${index + 1}] names a file by a relative path; every file argument must be absolute (the program runs in the file-system root, never in the caller's directory)`);
        }
    }
    if (spec.timeoutMs !== undefined && !(Number.isSafeInteger(spec.timeoutMs) && spec.timeoutMs >= 100 && spec.timeoutMs <= 600_000)) {
        throw new Error("command signer: timeoutMs must be an integer from 100 to 600000");
    }
    const env = spec.env;
    if (env !== undefined && (env === null || typeof env !== "object" || Array.isArray(env) || Object.entries(env).some(([k, v]) => !ENV_NAME.test(k) || typeof v !== "string" || v.includes("\0")))) {
        throw new Error("command signer: env must map variable names to string values");
    }
    const passEnv = spec.passEnv;
    if (passEnv !== undefined && (!Array.isArray(passEnv) || passEnv.length > 64 || !passEnv.every((name) => typeof name === "string" && ENV_NAME.test(name)))) {
        throw new Error("command signer: passEnv must be a list of variable names");
    }
    const pathNames = [...(Array.isArray(passEnv) ? passEnv : []), ...(env !== undefined && env !== null && typeof env === "object" ? Object.keys(env) : [])].filter((name) => name.toUpperCase() === "PATH");
    if (pathNames.length > 0)
        throw new Error("command signer: PATH is not taken from passEnv or env; set the reference's path field (absolute directories) if the program needs more than /usr/bin:/bin");
    const path = spec.path;
    const sep = process.platform === "win32" ? ";" : ":";
    if (path !== undefined && (typeof path !== "string" || path.length === 0 || path.length > 4096 || !path.split(sep).every((dir) => isFullyQualifiedPath(dir)))) {
        throw new Error(`command signer: path must be a ${sep}-separated list of absolute directories`);
    }
    return Object.freeze({
        kind: "command", argv: Object.freeze([...argv]),
        ...(spec.timeoutMs === undefined ? {} : { timeoutMs: spec.timeoutMs }),
        ...(env === undefined ? {} : { env: Object.freeze({ ...env }) }),
        ...(passEnv === undefined ? {} : { passEnv: Object.freeze([...passEnv]) }),
        ...(path === undefined ? {} : { path: path }),
    });
};
/** The child's environment: the base names and `passEnv` copied from this process, then `env`. Nothing else. */
export function commandEnvironment(spec, from = process.env) {
    const out = {};
    for (const name of [...BASE_ENV, ...(spec.passEnv ?? [])]) {
        const value = from[name];
        if (value !== undefined)
            out[name] = value;
    }
    // Own keys only (Object.assign would run the __proto__ setter and drop that variable).
    for (const [k, v] of Object.entries(spec.env ?? {}))
        Object.defineProperty(out, k, { value: v, enumerable: true, writable: true, configurable: true });
    const root = from.SystemRoot ?? from.SYSTEMROOT ?? "C:\\Windows";
    out.PATH = typeof spec.path === "string" ? spec.path : process.platform === "win32" ? `${root}\\System32;${root}` : COMMAND_SIGNER_PATH;
    return out;
}
/**
 * Redacts what may be a credential in a signer's stderr or error message (an error may reach the agent's context through a
 * hook, and a cloud CLI's output may carry secrets). In order:
 * - "Authorization: <scheme> <credential>" keeps the scheme's name (Bearer, Basic, Token, Negotiate, Digest) and loses the
 *   credential ("Authorization: Bearer s.x" becomes "Authorization: Bearer [redacted]");
 * - the value after token, secret, password, passwd, authorization, bearer, api_key, credential (AWS4's Credential=),
 *   signature, session or basic, with any delimiter: whitespace, "=" or ":", spaces around it allowed;
 * - after "key": always a `key=`/`key:` value; a plain following word only with `looseKey` (stderr), so a signer's
 *   "no such key version" stays readable;
 * - runs of 32 or more base64, hex or JWT-like characters.
 */
function redactSecrets(text, looseKey) {
    const SCHEMES = "bearer|basic|token|negotiate|digest";
    // A delimiter is whitespace, "=" or ":", with optional spaces around it ("token = x", "Bearer: x", "Bearer=x").
    const DELIM = "(\\s*[:=]\\s*|\\s+)";
    return text
        // "Authorization: <scheme> <credential>": the scheme's name stays, its credential goes.
        .replace(new RegExp(`\\b(authorization)\\b${DELIM}(${SCHEMES})\\b${DELIM}(?!\\[redacted\\])[^\\s,;]+`, "gi"), "$1$2$3$4[redacted]")
        // Every secret name, with any delimiter; a scheme word after "authorization" was handled above.
        .replace(new RegExp(`\\b(token|secret|password|passwd|authorization|bearer|api[_-]?key|credential|signature|session|basic)\\b${DELIM}(?!\\[redacted\\])(?!(?:${SCHEMES})\\b${DELIM}\\[redacted\\])[^\\s,;]+`, "gi"), "$1$2[redacted]")
        .replace(looseKey ? /\b(key)\b(\s*[:=]\s*|\s+)(?!\[redacted\])\S+/gi : /\b(key)\b(\s*[:=]\s*)(?!\[redacted\])\S+/gi, "$1$2[redacted]")
        .replace(/[A-Za-z0-9+/_=.-]{32,}/g, "[redacted]");
}
/** The signer's own error message for an error message: control characters removed, redacted (redactSecrets), at most 240 characters. */
export function signerMessage(message) {
    let text = message.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, " ").replace(/\s+/g, " ").trim();
    if (text === "")
        return "";
    text = redactSecrets(text, false);
    if (text.length > 240)
        text = `${text.slice(0, 237)}...`;
    return `: ${text}`;
}
/**
 * The last lines of a signer's stderr for an error message: at most 3 lines and 240 characters, control characters and
 * anything that looks like a credential (redactSecrets, with the looser rule after "key") replaced: an
 * error may reach the agent's context through a hook, and a cloud CLI's stderr may carry secrets.
 */
export function stderrTail(stderr) {
    const text = stderr.toString("utf8").replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, " ").trim();
    if (text === "")
        return "";
    let tail = text.split("\n").map((line) => line.trim()).filter((line) => line !== "").slice(-3).join(" | ");
    tail = redactSecrets(tail, true);
    if (tail.length > 240)
        tail = `${tail.slice(0, 237)}...`;
    return `: ${tail}`;
}
const decodeBase64 = (text) => (/^[A-Za-z0-9+/_-]+={0,2}$/.test(text) ? Buffer.from(text.replace(/-/g, "+").replace(/_/g, "/"), "base64") : undefined);
export const COMMAND_BACKEND = Object.freeze({
    kind: "command",
    parse: parseSpec,
    describe() {
        return "command signer the key reference names"; // MR-493: never the argv (its arguments can carry anything)
    },
    ownerDescription(spec) {
        return `command ${spec.argv.join(" ")}`;
    },
    identity(spec) {
        return JSON.stringify(spec.argv);
    },
    sign(spec, key, message, context) {
        const argv = spec.argv;
        const timeoutMs = typeof spec.timeoutMs === "number" ? spec.timeoutMs : DEFAULT_COMMAND_TIMEOUT_MS;
        const program = argv[0];
        const request = `${JSON.stringify({
            version: SIGN_REQUEST_VERSION, keyId: key.keyId, scheme: key.scheme, publicKey: key.publicKey, message: Buffer.from(message).toString("base64"),
            purpose: context.purpose ?? "unspecified", ...(context.historyId === undefined ? {} : { historyId: context.historyId }),
        })}\n`;
        return new Promise((resolve, reject) => {
            let settled = false;
            let timer;
            const finish = (error, value) => {
                if (settled)
                    return;
                settled = true;
                clearTimeout(timer);
                if (error !== undefined)
                    reject(error);
                else
                    resolve(value);
            };
            let child;
            try {
                // cwd: the file-system root (never the caller's directory, which may be the agent's project); detached on POSIX so
                // that a timeout kills the whole process group, grandchildren included.
                child = spawn(program, argv.slice(1), { shell: false, windowsHide: true, stdio: ["pipe", "pipe", "pipe"], env: commandEnvironment(spec), cwd: parsePath(program).root || "/", detached: process.platform !== "win32" });
            }
            catch (error) {
                finish(failed(`the command signer the key reference names could not be started (${error?.code ?? "an error"})`, { reason: "SPAWN" })); // MR-491: spawn's text carries the program's path
                return;
            }
            // How the tree was stopped, for the refusal's detail. "direct" (Windows only): the signer was killed directly at once because
            // taskkill could not be started (not found, SystemRoot unusable, or the spawn refused, which Node reports synchronously as a
            // missing pid), so a grandchild may survive (stop: "direct-kill"). "exited" (both platforms): the signer had already exited
            // (a grandchild of it may still hold the pipes), so nothing was sent: its pid, and on POSIX its process group id once no
            // member is left in that group, may now be another process's or another group's, and its tree can no longer be found
            // through it (stop: "signer-exited"; the refusal then does not say "was stopped"). MR-453 (Windows): a taskkill that starts
            // but exits non-zero ("tree-failed": as a standard user in a non-interactive session Windows refuses it, "Access denied") or
            // is still running at its bound ("tree-timeout") did not stop the tree (stop: "tree-kill-failed" or "tree-kill-timeout",
            // with taskkill's exit status when it exited); the signer is then killed directly.
            let stop;
            // MR-455 (both platforms): the signer's own end is reported apart from the tree's. signerEnded: its exit was SEEN (at most
            // SIGNER_END_BOUND_MS after the kill, or the decision that none was needed); killSent: a kill was asked for; killDelivered:
            // it was delivered (Windows: child.kill returned true; POSIX: the group kill did not throw, or the child.kill fallback returned
            // true); killThrew: the kill failed (it threw, or Node reported its error). MR-459: alreadyEnded: the kill found the signer
            // already gone (POSIX: ESRCH from the group kill; both: child.kill returned false with no error, which is Node's ESRCH).
            // "Stopped" is said only for an end that was seen after a kill that was delivered (and did not find it gone), or after a
            // taskkill that exited 0; an end seen after "already gone" is said as such.
            let taskkillExit, taskkillStderr = "", signerEnded = false, killSent = false, killDelivered, killThrew = false, alreadyEnded = false;
            // MR-455: ONE teardown. The first cause (the timeout, or an overflow) is latched, the signing timer is disarmed, and the one
            // teardown's result (Windows: taskkill's outcome and the signer's seen end; POSIX: the signer's seen end) gives the one refusal.
            let cause;
            const stoppedByUs = () => signerEnded && (taskkillExit === 0 || (killDelivered === true && !alreadyEnded));
            const requestDetail = () => (!killSent || (killDelivered === true && !alreadyEnded) ? {} : { stopRequest: alreadyEnded ? "already-ended" : killThrew ? "failed" : "not-delivered" });
            /**
             * MR-459: the plain kill of the signer, with what Node reports: delivered (true); gone (false with no error: Node's ESRCH);
             * undelivered (false with an "error" event); threw.
             */
            const plainKill = () => {
                let reported = false;
                const onError = () => { reported = true; };
                child.prependListener("error", onError);
                try {
                    return child.kill("SIGKILL") ? "delivered" : reported ? "undelivered" : "gone";
                }
                catch {
                    return "threw";
                }
                finally {
                    child.removeListener("error", onError);
                }
            };
            const recordKill = (result) => { killDelivered = result === "delivered"; if (result === "gone")
                alreadyEnded = true; if (result === "threw")
                killThrew = true; };
            const stopDetail = () => {
                if (stop === "exited")
                    return { stop: "signer-exited" };
                if (stop === "tree-failed" || stop === "tree-timeout")
                    return { stop: stop === "tree-failed" ? "tree-kill-failed" : "tree-kill-timeout", ...(stop === "tree-failed" && typeof taskkillExit === "number" ? { taskkillExit } : {}), signerEnded, ...requestDetail() };
                const base = stop === "direct" ? { stop: "direct-kill" } : {};
                // Where the stop was seen, the detail is today's (both platforms).
                return stoppedByUs() ? base : { ...base, signerEnded, ...requestDetail() };
            };
            const NEXT = `Next step: end any processes left from the signing program the key reference names (${process.platform === "win32" ? "look in Task Manager, or run tasklist /v" : "look for them with ps"})`;
            // What a refusal adds, undefined where today's words hold: the tree was not stopped (MR-453, Windows), or the signer's stop
            // was not seen (MR-455, both platforms).
            const treeNote = () => {
                if (stop === "exited")
                    return undefined;
                if (stop === "tree-failed" || stop === "tree-timeout") {
                    const reason = taskkillReason(taskkillStderr);
                    const tree = stop === "tree-timeout" ? `taskkill did not finish within ${TASKKILL_BOUND_MS} ms, so the processes it started may still run`
                        : `taskkill could not stop the processes it started (${reason ?? (taskkillExit === null || taskkillExit === undefined ? "it was ended before it finished" : `it exited with status ${taskkillExit}`)}), so they may still run`;
                    const who = stoppedByUs() ? "the signer was stopped, but" : signerEnded && alreadyEnded ? "the signer had already ended before it could be stopped, but" : signerEnded ? "the signer has ended, but" : "a stop of the signer was requested, but its end was not confirmed, and";
                    return `${who} ${tree}; nothing was signed. ${NEXT}. For example, Windows does not let a standard user in a non-interactive session (a service, or ssh) stop a program's child processes this way`;
                }
                if (stoppedByUs())
                    return undefined;
                if (signerEnded && alreadyEnded)
                    return "it had already ended before it could be stopped (a process it started may still run); nothing was signed";
                return signerEnded ? "it has ended (a process it started may still run); nothing was signed"
                    : `a stop was requested, but its end was not confirmed (it, and any process it started, may still run); nothing was signed. ${NEXT}`;
            };
            const running = () => child.exitCode === null && child.signalCode === null;
            /** Windows: taskkill /T, then the direct kill, then the signer's end looked for; resolves when all three are known (bounded). */
            const windowsTeardown = () => {
                const taskkill = child.pid === undefined || !running() ? undefined : taskkillProgram(child.pid);
                if (child.pid !== undefined && !running()) {
                    stop = "exited";
                    return undefined;
                } // no taskkill, no direct kill: see "exited" above
                return new Promise((resolve) => {
                    let directDone = false, settled = false, bound, release, taskkillRan = false;
                    const settle = () => { if (settled)
                        return; settled = true; release?.(); resolve(); };
                    // MR-455: the signer's end is SEEN (its exit), at most SIGNER_END_BOUND_MS after the direct kill; else it is not claimed.
                    const observe = () => {
                        if (!running()) {
                            signerEnded = true;
                            settle();
                            return;
                        }
                        const wait = setTimeout(settle, SIGNER_END_BOUND_MS);
                        child.once("exit", () => { clearTimeout(wait); signerEnded = true; settle(); });
                    };
                    const direct = () => {
                        if (directDone)
                            return;
                        directDone = true;
                        clearTimeout(bound);
                        // MR-453: a taskkill that exited non-zero, or has not ended (its bound), did not stop the tree.
                        if (taskkillRan && taskkillExit !== 0)
                            stop = taskkillExit === undefined ? "tree-timeout" : "tree-failed";
                        if (running()) {
                            killSent = true;
                            recordKill(plainKill());
                        }
                        observe();
                    };
                    if (taskkill === undefined || !existsSync(taskkill.file)) {
                        stop = "direct";
                        direct();
                        return;
                    }
                    try {
                        const killer = spawn(taskkill.file, taskkill.args, { shell: false, windowsHide: true, stdio: ["ignore", "ignore", "pipe"], env: taskkill.env });
                        if (killer.pid === undefined) {
                            // The spawn was refused (EACCES, a policy block): Node leaves the pid unset now and emits "error" later.
                            killer.on("error", () => { });
                            stop = "direct";
                            direct();
                            return;
                        }
                        taskkillRan = true;
                        // MR-453: its stderr (bounded) names why it failed; "close" comes once that is read. An "error" here (a pid was
                        // given) is a failed kill of a taskkill at its bound.
                        killer.stderr?.on("data", (chunk) => { if (taskkillStderr.length < 1024)
                            taskkillStderr = (taskkillStderr + chunk.toString("utf8")).slice(0, 1024); });
                        killer.on("error", direct);
                        killer.on("close", (code) => { taskkillExit = code; direct(); });
                        release = () => { try {
                            killer.stderr?.destroy();
                        }
                        catch { /* closed */ } };
                        // Past the bound a taskkill that still runs is stopped and no longer holds this process open (round 5: a hung one
                        // kept it alive).
                        bound = setTimeout(() => { killer.unref(); try {
                            killer.kill();
                        }
                        catch { /* gone */ } direct(); }, TASKKILL_BOUND_MS);
                    }
                    catch {
                        stop = "direct";
                        direct();
                    }
                });
            };
            /** The tree kill; a promise when its result is known only later (the signer's end looked for), undefined when it is known now. */
            const killTree = () => {
                let result;
                if (process.platform === "win32" || windowsTeardownForTests) {
                    result = windowsTeardown();
                    if (result !== undefined) {
                        // MR-476 D: the kill settles with its outcome (the refusal's own words when its tree or the signer's end is not confirmed).
                        const pending = result.then(() => {
                            pendingTreeKills.delete(pending);
                            const note = treeNote();
                            return Object.freeze({ signerPid: child.pid, program, stopped: note === undefined, ...(note === undefined ? {} : { note }) });
                        });
                        pendingTreeKills.add(pending);
                    }
                }
                else if (child.pid !== undefined) {
                    // A running signer (not yet reaped, so its pid and group id are still its own) is stopped with its whole process group.
                    // One that has exited gets no signal: a grandchild that left the group (setsid) leaves the id free for an unrelated
                    // new group leader, so a group kill could stop another program's processes. See "exited" above.
                    if (!running())
                        stop = "exited";
                    else {
                        // MR-455: the kill's delivery is recorded (ESRCH: the group is already gone), and the refusal waits for the signer's
                        // exit to be SEEN (at most SIGNER_END_BOUND_MS) before it says "was stopped".
                        killSent = true;
                        try {
                            process.kill(-child.pid, "SIGKILL");
                            killDelivered = true;
                        }
                        catch (error) {
                            // As before, the signer itself is killed when its group kill throws. MR-459: ESRCH (no such group) means the signer
                            // had already ended before it could be stopped: recorded so, whatever the fallback then reports.
                            if (error.code === "ESRCH")
                                alreadyEnded = true;
                            recordKill(plainKill());
                        }
                        result = new Promise((resolve) => {
                            if (!running()) {
                                signerEnded = true;
                                resolve();
                                return;
                            }
                            const wait = setTimeout(resolve, SIGNER_END_BOUND_MS);
                            child.once("exit", () => { clearTimeout(wait); signerEnded = true; resolve(); });
                        });
                    }
                }
                for (const stream of [child.stdin, child.stdout, child.stderr]) {
                    try {
                        stream?.destroy();
                    }
                    catch { /* closed */ }
                }
                return result;
            };
            const refuse = () => {
                const note = treeNote();
                if (cause === "MALFORMED") {
                    finish(failed(`the command signer the key reference names wrote more than ${MAX_STDOUT} bytes${note === undefined ? "" : `; ${note}`}`, { reason: "MALFORMED", ...stopDetail() }));
                    return;
                }
                // An exited signer was not stopped (nothing was sent), so its refusal does not say so; nor does one whose tree taskkill
                // did not stop (MR-453), or whose end was not seen (MR-455); every other refusal is unchanged.
                const how = note !== undefined ? `; ${note}` : stop === "exited" ? "; it had exited without answering, so nothing was stopped (a process it started may still run)" : " and was stopped";
                finish(failed(`the command signer the key reference names did not answer in time (its timeoutMs)${how}${note !== undefined ? "" : "; nothing was signed"}`, { reason: "TIMEOUT", ...stopDetail() }));
            };
            /** MR-455: the one teardown. A second cause (the timeout during an overflow's teardown) starts nothing and changes nothing. */
            const teardown = (why) => {
                if (cause !== undefined)
                    return;
                cause = why;
                clearTimeout(timer);
                const result = killTree();
                if (result !== undefined) {
                    void result.then(refuse);
                    return;
                }
                // Known now (the signer had exited, nothing was sent): a timeout is refused at once; an overflow at the signer's close, as
                // before, or at the latest SIGNER_END_BOUND_MS later (finish clears this timer).
                if (why === "TIMEOUT")
                    refuse();
                else
                    timer = setTimeout(refuse, SIGNER_END_BOUND_MS);
            };
            timer = setTimeout(() => teardown("TIMEOUT"), timeoutMs);
            let stdout = Buffer.alloc(0), stderr = Buffer.alloc(0), stderrBytes = 0;
            child.stdout.on("data", (chunk) => {
                if (stdout.length + chunk.length > MAX_STDOUT) {
                    teardown("MALFORMED");
                    return;
                }
                stdout = Buffer.concat([stdout, chunk]);
            });
            child.stderr.on("data", (chunk) => { stderrBytes += chunk.length; if (stderr.length < MAX_STDERR)
                stderr = Buffer.concat([stderr, chunk]).subarray(0, MAX_STDERR); });
            child.on("error", (error) => {
                // MR-455: during the teardown an "error" is the direct kill failing (the signer was started): child.kill's result says so.
                if (cause !== undefined)
                    return;
                finish(failed(`the command signer the key reference names could not be started (${error.code ?? "an error"})`, { reason: "SPAWN", ...(error.code === undefined ? {} : { cause: error.code }) }));
            });
            child.stdin.on("error", () => { });
            child.stdin.end(request);
            child.on("close", (code, signal) => {
                // MR-493: the signer's own output (its stderr, its JSON error message, the key it answered for) can echo its arguments, so
                // a refusal carries none of it: only how much it wrote. The owner sees it with `irontrellis signer test` (ownerDiagnostic).
                const own = context.ownerDiagnostic === true;
                const tail = own ? stderrTail(stderr) : "";
                const wrote = ` (it wrote ${stderrBytes} byte${stderrBytes === 1 ? "" : "s"} of error output)`;
                // MR-455: during the teardown the refusal comes from it; only an overflow whose result was known at once waits for this close.
                if (cause !== undefined) {
                    if (cause === "MALFORMED" && stop === "exited")
                        refuse();
                    return;
                }
                let answer;
                try {
                    answer = JSON.parse(stdout.toString("utf8"));
                }
                catch {
                    answer = undefined;
                }
                const record = answer !== null && typeof answer === "object" && !Array.isArray(answer) ? answer : undefined;
                if (code !== 0) {
                    const error = record?.error;
                    if (error !== undefined && error !== null && error.code === "KEY_UNAVAILABLE") {
                        finish(new EngineError("KEY_UNAVAILABLE", `the command signer the key reference names does not hold the key the key reference names${own && typeof error.message === "string" ? signerMessage(error.message) : ""}`, { signer: "command", reason: "KEY_NOT_HELD", signerOutputBytes: stderrBytes }));
                        return;
                    }
                    const why = signal !== null ? `was killed by ${signal}` : `exited with status ${code}`;
                    // The signer's own message is redacted and bounded as its stderr is: it can carry a token or control characters too.
                    const said = !own ? wrote : error !== undefined && error !== null && typeof error.message === "string" ? signerMessage(error.message) : tail;
                    finish(failed(`the command signer the key reference names ${why}${said}; nothing was signed`, { reason: "EXIT", exitCode: code, ...(signal === null ? {} : { signal }), signerOutputBytes: stderrBytes }));
                    return;
                }
                const signature = typeof record?.signature === "string" ? decodeBase64(record.signature) : undefined;
                if (signature === undefined) {
                    finish(failed(`the command signer the key reference names did not print {"signature":"<base64>"} on stdout${own ? tail : wrote}`, { reason: "MALFORMED", signerOutputBytes: stderrBytes }));
                    return;
                }
                if (record.publicKey !== undefined && (typeof record.publicKey !== "string" || record.publicKey.toLowerCase() !== key.publicKey.toLowerCase())) {
                    finish(new EngineError("KEY_UNAVAILABLE", `the command signer the key reference names answered for another public key than the one the key reference names${own ? ` (${String(record.publicKey).slice(0, 200)})` : ""}`, { signer: "command", reason: "PUBLIC_KEY_MISMATCH" }));
                    return;
                }
                if (signature.length !== 64) {
                    finish(failed(`the command signer the key reference names returned ${signature.length} bytes; an Ed25519 signature has 64`, { reason: "MALFORMED" }));
                    return;
                }
                finish(undefined, new Uint8Array(signature));
            });
        });
    },
});
//# sourceMappingURL=command.js.map