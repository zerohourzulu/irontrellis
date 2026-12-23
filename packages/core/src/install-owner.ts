/** Metadata shared by install and the independent CLI doctor. The
 * directory becomes visible with one complete, uniquely named record.
 * There is no age threshold. Only a known local ESRCH proves absence. */
import { INSTALL_HOME } from "#test-seams";
import { createHash, randomBytes } from "node:crypto";
import { lstatSync, readdirSync, readlinkSync, realpathSync } from "node:fs";
import { hostname, userInfo } from "node:os";
import { dirname, join } from "node:path";

function localDomain(): string | undefined {
  try {
    const ns = process.platform === "linux" ? readlinkSync("/proc/self/ns/pid") :
      process.platform === "darwin" ? "darwin" : undefined;
    if (!ns || (ns !== "darwin" && !/^pid:\[\d+\]$/.test(ns))) return;
    return createHash("sha256").update(JSON.stringify([hostname(), ns])).digest("hex");
  } catch { return; }
}

export function newInstallOwner(): string {
  const time = Math.floor(performance.timeOrigin);
  return ["owner-v1", process.pid, time, localDomain() ?? "unknown", randomBytes(16).toString("hex")].join(".");
}

export type InstallOwner = Readonly<{ state: "live" | "stale" | "unknown"; pid: number; started: string; name: string }>;
type Status = InstallOwner | Readonly<{ state: "free" | "unverified" }>;

function inspect(name: string): Status {
  const match = /^owner-v1\.([1-9]\d{0,9})\.([1-9]\d{0,14})\.([0-9a-f]{64}|unknown)\.[0-9a-f]{32}$/.exec(name);
  if (!match) return { state: "unverified" };
  const pid = Number(match[1]);
  if (!Number.isSafeInteger(pid) || pid > 0x7fff_ffff) return { state: "unverified" };
  const started = new Date(Number(match[2])).toISOString();
  let state: InstallOwner["state"] = "unknown";
  if (match[3] === localDomain()) {
    try { process.kill(pid, 0); state = "live"; }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ESRCH") state = "stale";
    }
  }
  return { state, pid, started, name };
}

export function installOwner(): Status {
  if (process.platform !== "darwin" && process.platform !== "linux") return { state: "free" };
  try {
    const account = userInfo();
    const { uid } = account;
    if (uid !== process.getuid?.() || uid !== process.geteuid?.()) return { state: "unverified" };
    const homedir = INSTALL_HOME ? INSTALL_HOME() : account.homedir;
    const lock = join(homedir, ".irontrellis", "guard", "install.lock");
    const found = lstatSync(lock, { bigint: true, throwIfNoEntry: false });
    if (!found) return { state: "free" };
    const guard = lstatSync(dirname(lock), { bigint: true });
    for (const st of [guard, found]) {
      if (!st.isDirectory() || st.uid !== BigInt(uid) || (st.mode & 0o7777n) !== 0o700n) return { state: "unverified" };
    }
    if (realpathSync.native(lock) !== lock) return { state: "unverified" };
    const names = readdirSync(lock);
    const name = names[0];
    if (!name || names.length !== 1) return { state: "unverified" };
    const owner = lstatSync(join(lock, name), { bigint: true });
    if (!owner.isFile() || owner.size !== 0n || owner.nlink !== 1n || owner.uid !== BigInt(uid) ||
        (owner.mode & 0o7777n) !== 0o600n) return { state: "unverified" };
    const current = lstatSync(lock, { bigint: true });
    if (current.dev !== found.dev || current.ino !== found.ino || current.ctimeNs !== found.ctimeNs) return { state: "unverified" };
    return inspect(name);
  } catch { return { state: "unverified" }; }
}
