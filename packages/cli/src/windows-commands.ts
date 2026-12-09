/**
 * f24 (SPEC-F24-06 A7, A16): irontrellis windows approve-helper, revoke-helper and helper-status. Windows only: off Windows
 * the list is empty, so the help text and the command list there are unchanged and typing one is the unknown-command refusal.
 *
 * The approval is a record that an administrator knew about and allowed the Windows publication helper, not a security
 * control: the helper runs with the user's own rights and does only what that user could do. In this release the approval is
 * written only from a terminal opened as administrator (IronTrellis's own prompt is off, A17).
 */
import { AUDIT_SETTING, windowsApproveHelper, windowsHelperStatus, type HelperStatus } from "@ramex-labs/irontrellis";
import { UsageError, flag, str, type OptionSpec, type Parsed } from "./args.ts";
import { CliError, historyPath, type Global } from "./history.ts";
import type { Command, Outcome } from "./commands.ts";
import type { Lines, Style } from "./output.ts";

const ACCOUNT: readonly OptionSpec[] = [
  { name: "account", kind: "string", help: "the Windows account the approval is for (default: this account)", value: "<name>" },
  { name: "any-account", kind: "boolean", help: "the approval is for every account on this computer" },
];
const accountOf = (p: Parsed): Readonly<{ account?: string; anyAccount?: boolean }> => {
  const account = str(p, "account"), any = flag(p, "any-account");
  if (account !== undefined && any) throw new UsageError("give --account or --any-account, not both");
  return { ...(account === undefined ? {} : { account }), ...(any ? { anyAccount: true } : {}) };
};
const approve = (kind: "once" | "always" | "revoke", g: Global, p: Parsed): Outcome => {
  const history = historyPath(g);
  const result = windowsApproveHelper(history, { kind, ...accountOf(p) });
  if (!result.ok) throw new CliError("HELPER_APPROVAL_FAILED", undefined, { reason: result.failure, ...(result.storeKey === undefined ? {} : { storeKey: result.storeKey }) });
  return approvalOutcome(kind, history, result);
};
/** The approval as the command prints it (text and --json). MR-462 (b): whether its echo line reached this account's operator-record
 * file is told (approval.recorded; the line that says why when it did not), and the exit stays 0: the approval itself stands. */
export const approvalOutcome = (kind: "once" | "always" | "revoke", history: string, result: Extract<ReturnType<typeof windowsApproveHelper>, { ok: true }>): Outcome => {
  const r = result.record;
  const what = kind === "revoke" ? "revoked" : kind === "once" ? "approved once" : "approved";
  return {
    json: { history, approval: { id: r.id, kind: r.kind, account: r.account, accountName: r.accountName, approver: r.approver, method: kind === "revoke" ? r.tombMethod : r.method, revoked: kind === "revoke", audit: r.audit,
      recorded: result.recorded, ...(!result.recorded && result.recordsFolderMissing === true ? { recordsFolderMissing: true } : {}) } },
    render: (_s: Style, out: Lines) => {
      out.add(`The Windows publication helper is ${what} for ${history} (${r.account === "*" ? "any account" : r.accountName ?? r.account}).`);
      out.add(`Recorded under HKLM\\SOFTWARE\\IronTrellis\\WindowsHelper\\Approvals by ${kind === "revoke" ? r.tombBy ?? "" : r.approver ?? ""} (${kind === "revoke" ? r.tombMethod ?? "" : r.method ?? ""}).`);
      if (!result.recorded) out.add(result.notRecorded);
      if (kind === "revoke") out.add("A key rotation already prepared under it still publishes; the next key rotation asks again or is refused.");
      out.add("The approval is a record that an administrator knew about and allowed the helper, not a security control.");
    },
  };
};
const command = (name: string, usage: string, summary: string, options: readonly OptionSpec[], run: (p: Parsed, g: Global) => Outcome): Command =>
  Object.freeze({ name, usage, summary, positionals: [], options, run: async (p: Parsed, g: Global) => run(p, g) });
const status = (g: Global): Outcome => {
  const history = historyPath(g);
  const s: HelperStatus = windowsHelperStatus(history);
  return {
    json: s,
    render: (_style: Style, out: Lines) => {
      out.add(`WINDOWS HELPER  ${s.history} · as ${s.account.name}`);
      if (s.store === "untrusted") out.add(`  The stored approval could not be read as written by an administrator (HKLM\\${s.storeKey}).`);
      if (s.approvals.length === 0) out.add("  No approval covers this account for this history.");
      for (const a of s.approvals) out.add(`  ${a.valid ? "valid" : a.revoked ? "revoked" : "not valid"}  ${a.kind} · ${a.account === "*" ? "any account" : a.account} · by ${a.approver} (${a.method}) at ${a.at}`);
      if (s.refusal !== undefined) out.add(`  ${s.refusal}`);
      if (s.folderCreatedBy !== undefined) out.add(`  The record folder was created by ${s.folderCreatedBy}, who can change or delete these records, so they are not trusted. An administrator can move the whole folder %ProgramData%\\IronTrellis aside; the next approval step creates it again.`);
      if (s.recordsUnlisted) out.add("  This account could not list the record folder, so refusals on record there cannot be shown. An administrator can move the whole folder %ProgramData%\\IronTrellis aside; the next approval step creates it again.");
      for (const r of s.records) out.add(`  record  ${r.kind} · ${r.at} · written by ${r.writtenBy}`);
      if (s.malformed > 0) out.add(`  ${s.malformed} record line(s) could not be read.`);
      out.add(`  ${s.audit} The setting: ${AUDIT_SETTING}.`);
      out.add(`  IronTrellis's own approval prompt is ${s.promptPath ? "on" : "off in this release"}.`);
      out.add("  The records are advisory and not tamper-evident; the approval itself is kept under HKLM.");
    },
  };
};

/** The three commands, on Windows only (A16). */
export const WINDOWS_COMMANDS: readonly Command[] = process.platform !== "win32" ? Object.freeze([]) : Object.freeze([
  command("windows approve-helper", "windows approve-helper --history <path> [--account <name> | --any-account] [--once]",
    "approve the Windows publication helper for one history on this computer, from a terminal opened as administrator",
    [...ACCOUNT, { name: "once", kind: "boolean", help: "approve it for the next key rotation only (it ends after 7 days unused)" }],
    (p, g) => approve(flag(p, "once") ? "once" : "always", g, p)),
  command("windows revoke-helper", "windows revoke-helper --history <path> [--account <name> | --any-account]",
    "withdraw the approval of the Windows publication helper (a dated tombstone; a rotation already prepared still publishes)", ACCOUNT, (p, g) => approve("revoke", g, p)),
  command("windows helper-status", "windows helper-status [--history <path>]",
    "show the approvals of the Windows publication helper that cover this account, and the latest operator records", [], (_p, g) => status(g)),
]);
/** The help group of the three commands (Windows only). */
export const WINDOWS_GROUP: readonly (readonly [string, readonly string[]])[] = process.platform !== "win32" ? [] :
  [["windows key rotation", ["windows approve-helper", "windows revoke-helper", "windows helper-status"]]];
