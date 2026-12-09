/**
 * MR-467: a file the operator names that this command TRUSTS (a TSA chain, a Rekor log key, the owner keys to expect, a
 * publisher key): read under core's trusted-input rule (trusted-input.ts: no link on its path, the file and its folder owned by
 * this user or root and not writable by group or other on POSIX, the profile rule on Windows; one open, decided on the opened
 * object, read from that handle, decided again). A refusal is USAGE with the reason TRUSTED_FILE_UNSAFE and the rule's closed
 * cause; a file that cannot be opened at all keeps the caller's own refusal. /dev/stdin, where the caller accepts it, is the
 * operator's own pipe, not a file anyone else can change: it is read as before (readInputFileSync, descriptor 0).
 */
import { readTrustedInputSync } from "@ramex-labs/irontrellis";
import { readInputFileSync, resolveInputPath, STDIN_INPUT } from "@ramex-labs/irontrellis/platform";
import { INPUT_ROWS } from "./input-rows.ts";
import { UsageError } from "./args.ts";
import { withFields } from "./refusal-text.ts";

/** The largest trusted file read (a key, a certificate chain, a list of keys): 1 MiB. */
export const TRUSTED_FILE_LIMIT = 1024 * 1024;

/**
 * The bytes of the trusted file `given` (`subject` names the flag in a refusal). `unreadable(errno)` builds the caller's own
 * refusal for a file that cannot be opened; `stdin`: whether /dev/stdin is accepted.
 */
export function readTrustedFile(subject: string, given: string, unreadable: (errno: string | undefined) => Error, options: Readonly<{ stdin?: boolean; secret?: boolean }> = {}): Buffer {
  if (options.stdin === true && given === STDIN_INPUT) return readInputFileSync(STDIN_INPUT);
  const path = resolveInputPath(given);
  const read = readTrustedInputSync(path, TRUSTED_FILE_LIMIT, { secret: options.secret === true });
  if ("bytes" in read) return read.bytes;
  if (read.refused.reason === "UNREADABLE") throw unreadable(read.errno);
  // The rule's cause is a field of the one refusal (USAGE, reason TRUSTED_FILE_UNSAFE), never an error code of its own.
  const cause = read.refused.changed === true ? "UNKNOWN" : read.refused.reason;
  // MR-472: when a folder on its path failed the rule, the refusal names it (the field "folder", and the sentence).
  const folder = read.refused.at;
  if (folder === undefined) throw withFields(new UsageError(`${subject}: ${INPUT_ROWS.TRUSTED_FILE_UNSAFE}`, Object.freeze({ reason: "TRUSTED_FILE_UNSAFE" })), { file: path, cause });
  throw withFields(new UsageError(`${subject}: ${INPUT_ROWS.TRUSTED_FILE_UNSAFE} (the folder: ${folder})`, Object.freeze({ reason: "TRUSTED_FILE_UNSAFE" })), { file: path, cause, folder });
}
