import { resolve } from "node:path";
import { flag, need, parseArgs, str } from "./args.ts";
import { CliError } from "./cli-error.ts";
import { doctor, type DoctorReport } from "./doctor.ts";
import { adjacentHooksVersion } from "./hook-load.ts";
import { VERSION } from "./output.ts";

const phases = ["start", "tool", "end", "unknown"];
// Every code of a hook reply (HOOK_REPLY_CODES in packages/hooks/src/failure-text.ts) and the two session codes beside it. A
// fixed list: the note repeats one of these words and never a text from the command line. The row in doctor-support.test.mjs
// compares it with the hook's list.
const refusals = ["SESSION_NOT_FOUND", "SESSION_FENCED", "SESSION_EXPIRED", "CONFIG_CHANGED", "UNCHECKABLE_INPUT",
  "PROTECTED_PATH", "PROTECTED_COMMAND", "PROTECTION_FAILED", "UNMAPPED", "BRIEFING_ACK_BY_AGENT",
  "NO_AUTHORITY", "ACTION_NOT_ALLOWED", "RESOURCE_NOT_ALLOWED", "PROHIBITED", "REVOKED", "EXPIRED", "NOT_YET_VALID", "MISSING_INTERSECTION",
  "AMOUNT_REQUIRED", "AMOUNT_EXCEEDED", "CUMULATIVE_AMOUNT_EXCEEDED", "TRANSACTION_COUNT_EXCEEDED", "AMOUNT_OVERFLOW",
  "BUDGET_PER_OPERATION_EXCEEDED", "BUDGET_COUNT_EXCEEDED", "BUDGET_AMOUNT_EXCEEDED", "BUDGET_PERIOD_UNDEFINED", "BUDGET_SET_TOO_LARGE",
  "CLOCK_AHEAD_OF_READER", "CAUSAL_TIME_INVALID", "FORMAT_READ_ONLY", "UNSUPPORTED_VERSION", "INVALID_INPUT",
  "STATE_NOT_AUTHORITATIVE", "HISTORY_RELATION_UNVERIFIED", "OUTPUT_LIMIT", "OUTPUT_LIMIT_EXCEEDED", "EVIDENCE_UNAVAILABLE", "EVIDENCE_DISPUTED",
  "ROTATION_PENDING", "ROTATION_BATCH_INCOMPLETE", "HELPER_NOT_APPROVED", "REQUEST_REFUSED",
  "INTENT_MISMATCH", "INTENT_REPLAY", "NONCE_ALREADY_ADMITTED", "UNKNOWN"];
const labels = [
  "HISTORY_NOT_FOUND", "HISTORY_UNREADABLE", "HOOKS_FAIL_OPEN", "HOOKS_INSTALL_BUSY",
  "HOOKS_LOAD_UNVERIFIED", "HOOKS_LOAD_FAILED", "HOOKS_NOT_FOUND", "HOOKS_NOT_INSTALLED",
  "HOOKS_OTHER_HISTORY", "HOOKS_CONFIG_INVALID", "HOOKS_CONFIG_STALE", "HOOKS_LAUNCHER_UNSUPPORTED",
  "SIGNER_NOT_CHECKED", "WITNESS_POLICY_MISSING",
];
const levels = ["OK", "WARN", "FAIL"] as const;
type Choice = Readonly<{ phase: string; code: string }>;
type Versions = Readonly<{ cli: string; hooks: string | null; node: string }>;

/** The codes as help lines of at most 100 characters. */
const codeLines = refusals.reduce<string[]>((lines, code, i) => {
  const word = code + (i === refusals.length - 1 ? "." : ","), last = lines[lines.length - 1];
  if (last === undefined || last.length + 1 + word.length > 100) lines.push("    " + word); else lines[lines.length - 1] = last + " " + word;
  return lines;
}, []);

export const supportHelp = [
  "  irontrellis doctor HISTORY --offline --support --phase PHASE --refusal CODE",
  "  Prints one local JSON note. Review before sharing. Nothing is sent.",
  "  Hooks identifies the verified adjacent package. The host may run another version.",
  "  Choose --phase from " + phases.join(", ") + ".",
  "  Choose --refusal from:", ...codeLines,
];

export function supportIntent(args: readonly string[]): boolean {
  // parseArgs accepts a literal "--" as the value of a string option.
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (args[i + 1] === "--" && ["--history", "--owner", "--controller", "--at", "--cosign-dir",
      "--cosign-timeout", "--hook-config", "--phase", "--refusal"].includes(arg)) { i++; continue; }
    if (arg === "--") return false;
    if (/^--(?:no-)?support(?:=|$)/.test(arg)) return true;
  }
  return false;
}

function selection(phase: string, code: string): Choice {
  if (!phases.includes(phase) || !refusals.includes(code)) throw new CliError("USAGE", "Invalid support selection");
  return { phase, code };
}

function release(value: string | null): string | null {
  return typeof value === "string" && /^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(?:-rc\.[0-9]{1,9})?$/.test(value) ? value : null;
}

// Construct an independent value. No report, error or option object is serialized.
export function supportNote(report: DoctorReport, choice: Choice, versions: Versions) {
  const { ok, warn, fail } = report.summary;
  const totals = { OK: 0, WARN: 0, FAIL: 0 };
  const counts = new Map<string, number>();
  const other = { OK: 0, WARN: 0, FAIL: 0 };
  for (const { code, level } of report.findings) {
    if (level === "NOT_CHECKED") continue; // the summary does not count it either
    if (!levels.includes(level)) throw new CliError("FAILED", "Invalid finding level");
    totals[level]++;
    if (!labels.includes(code)) { other[level]++; continue; }
    const key = code + "/" + level;
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  if (typeof report.ok !== "boolean" || ok !== totals.OK || warn !== totals.WARN || fail !== totals.FAIL)
    throw new CliError("FAILED", "Inconsistent doctor summary");
  const findings = [];
  for (const code of labels) for (const level of levels) {
    const count = counts.get(code + "/" + level);
    if (count) findings.push({ code, level, count });
  }
  const otherByLevel = { ok: other.OK, warn: other.WARN, fail: other.FAIL };
  const platform = report.platform === "darwin" ? "macos" : report.platform === "linux" ? "linux" : report.platform === "win32" ? "windows" : "unknown";
  return { schema: 1, platform, cli: release(versions.cli), hooks: release(versions.hooks), node: release(versions.node),
    doctor: { scope: "history", offline: true, ok: report.ok, summary: { ok, warn, fail }, findings, otherByLevel },
    refusal: selection(choice.phase, choice.code) };
}

function request(args: readonly string[]) {
  const p = parseArgs(args, [
    { name: "support", kind: "boolean", help: "" }, { name: "offline", kind: "boolean", help: "" },
    { name: "history", kind: "string", help: "" }, { name: "phase", kind: "string", help: "" },
    { name: "refusal", kind: "string", help: "" },
  ]);
  const named = str(p, "history");
  const history = named ?? p.positionals[0];
  if (!flag(p, "support") || !flag(p, "offline") || !history || p.positionals.length !== (named === undefined ? 1 : 0))
    throw new CliError("USAGE", "Invalid offline request");
  return { history, choice: selection(need(p, "phase"), need(p, "refusal")) };
}

export async function runSupport(args: readonly string[], io: { stdout: (text: string) => void; stderr: (text: string) => void }): Promise<number> {
  let input;
  try { input = request(args); }
  catch {
    io.stderr("Use doctor HISTORY --offline --support --phase PHASE --refusal CODE. See doctor --help.\n");
    return 2;
  }
  try {
    const report = await doctor(resolve(input.history), { offline: true });
    const verified = report.findings.some(f => f.level === "OK" && f.code === "HOOKS_LOAD_OK");
    const note = supportNote(report, input.choice, { cli: VERSION, hooks: verified ? adjacentHooksVersion() : null, node: process.versions.node });
    io.stdout(JSON.stringify(note) + "\n");
    return report.ok ? 0 : 1;
  } catch {
    io.stderr("Could not prepare a support note. Check the history locally with doctor --offline.\n");
    return 1;
  }
}
