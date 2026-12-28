/**
 * The operations command's argument syntax, one pure function for both the command (ops-main.ts) and its start module's heap
 * plan (ops-cli-young-generation.ts), so the plan accepts exactly what the command accepts (Astra-Review F1). It reads no file
 * and throws nothing: a failure is the USAGE detail, worded as the command words it.
 */
export type OpsOptions = { historyFile?: string; storage?: string; directory?: string; authority?: string; config?: string; operation?: string;
  after?: string; commandId?: string; reason?: string; expiresAt?: string; operatorSession?: string; operatorKey?: string; lock?: string };
export const OPS_FLAGS: Readonly<Record<string, keyof OpsOptions>> = { "--history": "historyFile", "--storage": "storage", "--directory": "directory", "--authority": "authority", "--config": "config", "--operation": "operation",
  "--after": "after", "--command-id": "commandId", "--reason": "reason", "--expires-at": "expiresAt", "--operator-session": "operatorSession", "--operator-key": "operatorKey", "--lock": "lock" };
/** recover-storage's two switches, relay-queue's one and recover-dead-host's one (no value), taken only at an option position so a value is never mistaken for one. */
export const OPS_SWITCHES: ReadonlySet<string> = new Set(["--new", "--rebind", "--recovered", "--confirm-all-stopped", "--allow-possible-second-send", "--provider-shows-no-call"]);
/** The one command each switch belongs to. */
const SWITCH_COMMAND: Readonly<Record<string, string>> = { "--new": "recover-storage", "--rebind": "recover-storage", "--recovered": "relay-queue", "--confirm-all-stopped": "recover-dead-host",
  "--allow-possible-second-send": "reconcile-fenced", "--provider-shows-no-call": "reconcile-fenced" };
type Failed = Readonly<{ ok: false; detail: string }>;
/** The switches out of the arguments, and the valued rest in order. */
export function splitOpsSwitches(command: string, args: readonly string[]): Readonly<{ ok: true; valued: string[]; switches: ReadonlySet<string> }> | Failed {
  const valued: string[] = [], switches = new Set<string>();
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (OPS_SWITCHES.has(arg)) {
      if (command !== SWITCH_COMMAND[arg]) return { ok: false, detail: `${arg} is a ${SWITCH_COMMAND[arg]} option` };
      if (switches.has(arg)) return { ok: false, detail: `${arg} is given twice` };
      switches.add(arg);
      continue;
    }
    valued.push(arg);
    if (args[i + 1] !== undefined) { valued.push(args[i + 1]!); i += 1; }
  }
  if (switches.has("--rebind") && !switches.has("--new")) return { ok: false, detail: "--rebind needs --new" };
  if (switches.has("--allow-possible-second-send") && switches.has("--provider-shows-no-call")) return { ok: false, detail: "--allow-possible-second-send permits one more send and --provider-shows-no-call closes the job; give one of them" };
  return { ok: true, valued, switches };
}
/** The valued options: each a known flag, given once, with a value. */
export function parseOpsValued(args: readonly string[]): Readonly<{ ok: true; options: OpsOptions }> | Failed {
  const options: OpsOptions = {};
  for (let i = 0; i < args.length; i += 2) {
    const flag = args[i]!, key = Object.hasOwn(OPS_FLAGS, flag) ? OPS_FLAGS[flag] : undefined; // own keys only: no inherited __proto__/toString
    if (key === undefined) return { ok: false, detail: `unknown option ${JSON.stringify(flag.slice(0, 64))}` };
    if (options[key] !== undefined) return { ok: false, detail: `${flag} is given twice` };
    if (args[i + 1] === undefined) return { ok: false, detail: `${flag} needs a value` };
    options[key] = args[i + 1]!;
  }
  return { ok: true, options };
}
