/** What the command files share: the shape of a command and of its outcome, the common options and help texts, and small helpers. */
import { type ReplayState, checkpointDue, type WriteResult } from "@ramex-labs/irontrellis";
import { UsageError, type OptionSpec, type Parsed } from "./args.ts";
import { type Global } from "./history.ts";
import { askOnTerminal } from "./upgrade-notice.ts";
import { type Lines, type Style } from "./output.ts";
import { headLine } from "./render.ts";

export type Outcome = Readonly<{ json: unknown; render: (s: Style, out: Lines) => void; exit?: number; raw?: string }>;
export type Command = Readonly<{
  name: string;
  usage: string;
  summary: string;
  positionals: readonly string[];
  options: readonly OptionSpec[];
  run(p: Parsed, g: Global): Promise<Outcome>;
}>;

/** `CODE` of a `CODE: explanation` failure or note. */
export const failureCode = (line: string): string => line.split(":")[0]!;

// ---------------------------------------------------------------- shared option groups

export const o = (name: string, kind: OptionSpec["kind"], help: string, extra: Partial<OptionSpec> = {}): OptionSpec => ({ name, kind, help, ...extra });
/** An option whose value(s) the owner API checks as identifiers (≤ 128 characters; lists ≤ 32 distinct values). */
export const id = (name: string, kind: "string" | "list", help: string, extra: Partial<OptionSpec> = {}): OptionSpec => o(name, kind, help, { ...extra, identifier: true });
export const TIME = "<ms|ISO|+30m>";

export const written = (what: string, result: WriteResult): Outcome => ({
  json: { recorded: what, eventId: result.eventId, head: result.head },
  render: (s, out) => { out.add(`RECORDED  ${what}`); out.add(`  ${s.paint("event", "secondary")}  ${result.eventId}`); out.add(`  ${s.paint("head ", "secondary")}  ${headLine(result.head)}`); },
});

export const command = (name: string, usage: string, summary: string, pos: readonly string[], options: readonly OptionSpec[], run: Command["run"]): Command =>
  Object.freeze({ name, usage, summary, positionals: pos, options, run });

// Reserve generated hook names on creation. Existing records must remain addressable, including for revocation.
export function checkNewId(value: string): void {
  if (value.startsWith("grant-sha256:") || value.startsWith("tenure-sha256:")) {
    throw new UsageError("reserved identifier prefix for a generated hook grant or tenure");
  }
}

/** ROADMAP-RC3 1.1(b): a due checkpoint that needs more than one owner signature (one signature is written automatically). */
export const cosignedCheckpointDue = (state: ReplayState): ReturnType<typeof checkpointDue> => {
  const due = checkpointDue(state);
  return due !== undefined && due.requiredSignatures > 1 ? due : undefined;
};
export const checkpointDueLine = (due: NonNullable<ReturnType<typeof checkpointDue>>): string =>
  `  checkpoint due: needs co-signers (${due.eventsSinceCheckpoint} events since the last checkpoint; every ${due.everyEvents}; ${due.requiredSignatures} owner signatures). Run: irontrellis checkpoint create --cosign-dir <dir>`;

// verify opens the file for inspection: a missing or malformed pin is part of its report instead of failing the open.
// Rekor help shared by verify, anchor and anchor verify (defined before the first command that reads them).
export const LOG_KEY_HELP = "the Rekor log's public key, pinned: a PEM file, or the key as base64 or a note verifier key (<origin>+<hash>+<key>)";
export const LOG_ORIGIN_HELP = "the log's checkpoint origin (rekor-tiles --hostname); a note verifier key names it already";
export const WITNESS_HELP = "a witness to look for, by its C2SP verifier key (<name>+<keyID>+<key>); repeatable. With --log sigstore or sigstore-staging the default is the four staging witnesses this release names (Sigstore publishes no witness set yet)";
export const TSA_HELP = "an RFC 3161 timestamp authority's chain, a PEM file with its leaf certificate first and its root last";
// MR-268 (1): the one terminal reader of the CLI (resolves the answer before it closes; end of input is "", never a hang).
export const readAnswer = (prompt: string): Promise<string> => askOnTerminal(prompt);
