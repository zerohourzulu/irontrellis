/**
 * Where a process runs and which process it is, read without starting a program: the gateway host lease's model (mcp-gateway
 * operations.ts hostPlace, placeMatches, procIsOwn, processIdentity; MR-217, MR-221, MR-224), copied here because Core cannot
 * import the gateway. The witness side file's lock (witness-state-lock.ts) judges a recorded holder with it. Conservative: a
 * field that cannot be read never matches, and nothing here ever reads a file time.
 */
import { readlinkSync, statSync } from "node:fs";
// Never a blocking path read (a FIFO at /etc/machine-id or a /proc name must not hang the lock): the non-blocking,
// regular-file-only read (side-files-non-regular.test.mjs).
import { readRegularFileSync } from "./platform.ts";

export const PLACE_KEYS = ["platform", "machine", "boot", "pidNamespace", "timeNamespace"] as const;
export type Place = Readonly<Record<(typeof PLACE_KEYS)[number], string>>;
export const PLACE_NONE = "none";
export const PLACE_UNREADABLE = "unreadable";

/** /proc describes this process's PID namespace only when /proc/self names this process (MR-224 N5). */
export function procIsOwn(): boolean {
  try { return readlinkSync("/proc/self") === String(process.pid); } catch { return false; }
}
/** The kernel's boot id (Linux); undefined when it cannot be read. */
export function bootId(): string | undefined {
  try { const boot = readRegularFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim(); return /^[0-9a-f-]{36}$/.test(boot) ? boot : undefined; } catch { return undefined; }
}

/**
 * Linux: /etc/machine-id (or /var/lib/dbus/machine-id), the boot id, and the links /proc/self/ns/pid and /proc/self/ns/time.
 * Windows: the serial number of the volume that holds the Windows folder. macOS and others: the platform only. "none" marks a
 * field this platform does not have, "unreadable" one that it has but that could not be read.
 */
export function hostPlace(): Place {
  const read = (fn: () => string, shape: RegExp): string => { try { const v = fn().trim(); return shape.test(v) ? v : PLACE_UNREADABLE; } catch { return PLACE_UNREADABLE; } };
  if (process.platform === "linux") {
    const own = procIsOwn();
    const proc = (fn: () => string, shape: RegExp): string => (own ? read(fn, shape) : PLACE_UNREADABLE);
    let timeNamespace: string;
    try { timeNamespace = own ? readlinkSync("/proc/self/ns/time") : PLACE_UNREADABLE; if (timeNamespace !== PLACE_UNREADABLE && !/^time:\[\d+\]$/.test(timeNamespace)) timeNamespace = PLACE_UNREADABLE; }
    catch (error) { timeNamespace = (error as { code?: unknown } | null)?.code === "ENOENT" ? PLACE_NONE : PLACE_UNREADABLE; }
    return Object.freeze({
      platform: "linux",
      machine: read(() => { try { return readRegularFileSync("/etc/machine-id", "utf8"); } catch { return readRegularFileSync("/var/lib/dbus/machine-id", "utf8"); } }, /^[0-9a-f]{32}$/),
      boot: bootId() ?? PLACE_UNREADABLE,
      pidNamespace: proc(() => readlinkSync("/proc/self/ns/pid"), /^pid:\[\d+\]$/),
      timeNamespace,
    });
  }
  if (process.platform === "win32") return Object.freeze({ platform: "win32", machine: read(() => `volume:${statSync(process.env.SystemRoot ?? "C:\\Windows", { bigint: true }).dev}`, /^volume:[1-9]\d*$/), boot: PLACE_NONE, pidNamespace: PLACE_NONE, timeNamespace: PLACE_NONE });
  return Object.freeze({ platform: process.platform, machine: PLACE_NONE, boot: PLACE_NONE, pidNamespace: PLACE_NONE, timeNamespace: PLACE_NONE });
}

const PLATFORM_NONE: Readonly<Record<string, readonly string[]>> = Object.freeze({ linux: ["timeNamespace"], win32: ["boot", "pidNamespace", "timeNamespace"] });
/** The recorded place is this process's own, field by field. An unreadable field never matches; "none" only where the platform has no such field. */
export function placeMatches(recorded: unknown, own: Place): boolean {
  if (recorded === null || typeof recorded !== "object" || Array.isArray(recorded)) return false;
  const r = recorded as Record<string, unknown>;
  if (Object.keys(r).length !== PLACE_KEYS.length || !PLACE_KEYS.every((k) => r[k] === own[k])) return false;
  const mayBeNone = PLATFORM_NONE[own.platform] ?? PLACE_KEYS.filter((k) => k !== "platform");
  return PLACE_KEYS.every((k) => own[k] !== PLACE_UNREADABLE && (own[k] !== PLACE_NONE || mayBeNone.includes(k)));
}

/**
 * A process's exact identity where the system gives it without starting a program: on Linux, the boot id and the process's start
 * time in clock ticks since boot (/proc/<pid>/stat field 22), when /proc is this process's own. Undefined elsewhere, and when it
 * cannot be read.
 */
export function processIdentity(pid: number): string | undefined {
  if (process.platform !== "linux" || !procIsOwn()) return undefined;
  try {
    const boot = bootId(), stat = readRegularFileSync(`/proc/${pid}/stat`, "utf8");
    const start = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19];
    return boot !== undefined && /^\d+$/.test(start ?? "") ? `linux:${boot}:${start}` : undefined;
  } catch { return undefined; }
}
export const IDENTITY_SHAPE = /^linux:[0-9a-f-]{36}:\d+$/;
