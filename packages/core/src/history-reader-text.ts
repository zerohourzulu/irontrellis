/** MR-317/318 (AT-M15, fin-g1a round 02): the one allow-list (gateway and CLI import it) of the INVALID_HISTORY reader texts that may leave the gateway. Core's history readers
 * (store.ts, s1/foundation.ts, replay-held-combined-owner.ts, mem-internal/loaded-session-owner.ts, errors.ts) throw a fixed
 * text, optionally behind "record N: ", or a rejection "history rejected[ at position N]: CODE (reason)". Only those leave:
 * an exact member of FIXED (with its record number), or a rejection whose reason is in REJECT_REASONS (otherwise the
 * rejection is cut to its position and code). Any other text (a parser's message, which can quote the file, or anything a
 * crafted history could put there) is not printed, and the caller gives the generic sentence. Replaces the H2 G5 shape
 * check (lower-case words), which let a crafted lower-case value through. */
/**
 * F1C: the plain-language refusals for a legacy or format-1 line (founder decision 3: the file is left as written; the
 * refusal says what is wrong, that nothing was changed, what it means for the events, and what to do). Each starts with the
 * short reason scripts match ("duplicate key", "not in canonical form", "line ending differs from record 0").
 */
export const LINE_REFUSALS = Object.freeze({
  duplicateKey: "duplicate key. A field appears twice in this line, so other JSON readers may see a different value from the one IronTrellis checks. IronTrellis has not changed the file. Run `irontrellis verify --report-lines` to list every affected line, then restore the original file from a backup or snapshot.",
  notCanonical: "not in canonical form. The record hash still matches, so the content is what was recorded, but the line was rewritten (for example by an editor or another tool), and IronTrellis reads a history only as it was written. IronTrellis has not changed the file. Run `irontrellis verify --report-lines` to list every affected line, then restore the original file from a backup or snapshot.",
  lineEnding: "line ending differs from record 0. Part of this file has CRLF line endings and part LF, as after a partial conversion by an editor or a tool; a history uses one line ending throughout. IronTrellis has not changed the file. Run `irontrellis verify --report-lines` to list every affected line, then convert the whole file back to one line ending or restore it from a backup or snapshot.",
});
/** MR-341 (P2), MR-342: the closed set of INVALID_HISTORY reasons (detail.reason) Core gives, each with its one-line meaning: the public
 * errorReason set for INVALID_HISTORY on every surface. docs/reference/REFUSALS.md lists every one (generated from this table); a
 * repo guard checks that every throw site carries one (test/invalid-history-closed-codes.test.mjs). */
export const INVALID_HISTORY_REASON_MEANINGS: Readonly<Record<string, string>> = Object.freeze({
  INCOMPLETE_RECORD: "The last line of the file is cut off.",
  LINE_TOO_LONG: "A line is longer than the history's format allows.",
  LINE_ENDING: "Part of the file has CRLF line endings and part LF.",
  DUPLICATE_KEY: "A field appears twice in one line.",
  NOT_CANONICAL: "A line was rewritten by another tool; its content still matches its record hash.",
  RECORD_INTEGRITY: "A record does not match its record hash: its content was changed.",
  HASH_CHAIN: "A record does not follow the record before it: records were removed, reordered or replaced.",
  INVALID_UTF8: "A line is not valid UTF-8 text.",
  BYTE_ORDER_MARK: "The file starts with a UTF-8 byte order mark, as some editors add.",
  // A member named twice is refused as DUPLICATE_KEY on every line of every format (store.ts), never as UNPARSABLE, so the
  // strict parser's DUPLICATE_KEY is not one of the parserCode values listed here.
  UNPARSABLE: "A line cannot be read as its format's JSON; parserCode, when given, is the strict parser's code: BOM, LONE_SURROGATE, INVALID_NUMBER, INVALID_JSON or DEPTH_EXCEEDED.",
  UNKNOWN_FORMAT: "The first record names a history format this release does not know.",
  UNEXPECTED_VERSION: "A record's version is not the one its file's format uses.",
  RECORD_SHAPE: "A record does not have exactly the fields version, previousHash, event and recordHash.",
  STORED_ENCODING: "A record's stored value encoding is invalid or not in its canonical form.",
  EVENT_NOT_HASHABLE: "A record's event cannot be put in the canonical form its hash is computed over.",
  WRONG_READER: "A format-2 line reached the reader of an older format (an internal check).",
  READER_FAILURE: "Reading the history failed with an unexpected error; its text is not shown.",
  INVALID_ESCAPE: "A string in a line has an invalid escape sequence.",
  UNPAIRED_SURROGATE: "A string in a line has an unpaired surrogate escape.",
  CONTROL_CHARACTER: "A string in a line holds an unescaped control character.",
  UNTERMINATED_STRING: "A string in a line is not closed.",
  SNAPSHOT_MISMATCH: "A record does not match the snapshot the read resumed from.",
  FILE_SHRANK: "The history file became shorter while it was read.",
  CHANGED_DURING_READ: "The history file changed while it was read.",
  FILE_TOO_LARGE: "The history file is larger than its format's size limit.",
  STORE_INVARIANT: "A store's saved state is missing a field it must have.",
  // MR-352: a check callers guarantee (session-writes.ts receipt's event type, observation.ts's pinned head): a bug, not damage.
  INTERNAL_INVARIANT: "An internal check that callers guarantee failed: this is a bug in IronTrellis, not damage to the history.",
  // MR-352: replayHistory's input (observation.ts) is not events at all.
  EVENTS_NOT_DATA: "The events given are not a non-empty array of plain data.",
  EXPORT_NOT_REPLAYABLE: "The events of an export view do not replay.",
  EXPORT_NOT_CONVERGED: "The referenced events of an export view do not rebuild the requested state.",
  // The Continuity 0.3 reference reader's own codes, for a Continuity 0.3 directory history (continuity-directory.ts).
  ENCODED_EVENT_LIMIT: "Continuity 0.3 directory history: an encoded event is over its size limit.",
  ENCODING_INVALID: "Continuity 0.3 directory history: a value is not validly encoded.",
  FILE_INVALID: "Continuity 0.3 directory history: a file is a link or not a regular file.",
  FORMAT_INVALID: "Continuity 0.3 directory history: a file is not in the expected format.",
  HEAD_MISMATCH: "Continuity 0.3 directory history: its head does not match its records.",
  // MR-346: HISTORY_REJECTED is widened from the Continuity 0.3 reader to every history (the Coordinator's ruling).
  HISTORY_REJECTED: "Any history whose events do not replay; detail.code names the rejection.",
  MANIFEST_INVALID: "Continuity 0.3 directory history: its manifest is not valid.",
  MANIFEST_LIMIT: "Continuity 0.3 directory history: its manifest is over its size limit.",
  MIGRATION_MARKER_MISMATCH: "Continuity 0.3 directory history: its migration marker does not match the source.",
  NOT_A_DIRECTORY_HISTORY: "The path is not a Continuity 0.3 directory history.",
  READ_UNAVAILABLE: "Continuity 0.3 directory history: one of its files cannot be read.",
  SEGMENT_CORRUPT: "Continuity 0.3 directory history: a segment file is damaged.",
  SEGMENT_LIMIT: "Continuity 0.3 directory history: a segment file is over its size limit.",
  SOURCE_PREFIX_MISMATCH: "Continuity 0.3 directory history: its migrated prefix does not match the source.",
  STORE_NOT_FOUND: "Continuity 0.3 directory history: the directory does not exist.",
  // MR-346 (b): the irontrellis command's own reason when it cannot read or check a Continuity 0.3 directory history (cli history.ts).
  CONTINUITY_DIRECTORY_INVALID: "Continuity 0.3 directory history: the irontrellis command could not read it or it failed the reference reader's checks.",
});
export const INVALID_HISTORY_REASONS: readonly string[] = Object.freeze(Object.keys(INVALID_HISTORY_REASON_MEANINGS));
const REASON_SET: ReadonlySet<string> = new Set(INVALID_HISTORY_REASONS);
/** MR-352: the operator's next step for INTERNAL_INVARIANT (the CLI, error-output.ts; the ops commands, refusal-complete.ts). The MCP
 * client keeps the generic step. */
export const INTERNAL_INVARIANT_STEP = "Report this as a bug in IronTrellis, giving the code INTERNAL_INVARIANT; keep the history file unchanged.";
/** The next step for INVALID_HISTORY {HISTORY_REJECTED}: a library that can't check Ed25519 signatures gives this refusal for a true
 * history, and other causes give it too, so a copy is verified on another computer before anything is put in its place. */
export const HISTORY_REJECTED_STEP = "Stop writers. Keep the original and its side files. Verify a private copy on another trusted computer with the same release. If results differ, check the software and signature support. Compare the history ID and latest head with independent records before restoring or restarting. If uncertain, stay stopped and ask the maintainers.";
/** MR-346: the one helper a passed-on reason goes through (an inner refusal's reason, a parameter): the value when it is a
 * code of the closed set, else READER_FAILURE. The repo guard (test/invalid-history-closed-codes.test.mjs) accepts a reason
 * that is not a literal of the set only through this function. */
export function closedReason(value: unknown): string {
  return typeof value === "string" && REASON_SET.has(value) ? value : "READER_FAILURE";
}
/** MR-341 (P1): the public template for each line refusal's closed reason: the finding (the content is intact, IronTrellis has not
 * changed the file) and the code-specific next step, which names the command that lists every affected line. Split from
 * LINE_REFUSALS at its "Run" sentence, so the texts cannot drift apart. */
const splitRefusal = (text: string): Readonly<{ finding: string; nextStep: string }> => {
  const at = text.indexOf(" Run `irontrellis verify --report-lines`");
  // Every LINE_REFUSALS text has its "Run" sentence (the P1 test asserts the next step); without one, the whole text is the finding.
  return at < 0 ? Object.freeze({ finding: text, nextStep: "" }) : Object.freeze({ finding: text.slice(0, at), nextStep: text.slice(at + 1) });
};
export const LINE_REFUSAL_TEMPLATES: Readonly<Record<"DUPLICATE_KEY" | "NOT_CANONICAL" | "LINE_ENDING", Readonly<{ finding: string; nextStep: string }>>> = Object.freeze({
  DUPLICATE_KEY: splitRefusal(LINE_REFUSALS.duplicateKey), NOT_CANONICAL: splitRefusal(LINE_REFUSALS.notCanonical), LINE_ENDING: splitRefusal(LINE_REFUSALS.lineEnding),
});
const FIXED: ReadonlySet<string> = new Set([
  'history file has an incomplete record',
  'record must carry exactly version, previousHash, event and recordHash',
  'record hash chain mismatch',
  'noncanonical store encoding',
  'record integrity check failed',
  'format-2 lines are read with the strict parser',
  'not valid UTF-8',
  'unknown history format',
  'history file shrank during read',
  'history file shrank during prefix hash',
  'history changed during prefix hash',
  'invalid stored encoding',
  'invalid stored object',
  'unsupported stored value',
  'invalid Unicode escape',
  'unpaired surrogate',
  'invalid string escape',
  'unescaped control character',
  'unterminated string',
  "history file exceeds the format's size limit",
  'first record is unparsable: the file starts with a UTF-8 byte order mark (added by an editor?); a history is UTF-8 without one',
]);
/** MR-318: Core's strict JSON parser (strict-json.ts) messages: a fixed phrase, most with " at offset N". Shown behind the
 * wrappers Core puts them in (store.ts). "duplicate key <key>" quotes the file and is not here. */
const STRICT_AT: ReadonlySet<string> = new Set(['invalid string', 'an unescaped control character in a string', 'invalid \\u escape', 'invalid escape',
  'unterminated string', 'unexpected token', 'expected a key', "expected ':'", "expected ',' or '}'", "expected ',' or ']'", 'trailing text',
  'a lone surrogate in a string', 'a number with a fraction, an exponent or a leading zero', '-0', 'a number outside ±(2^53−1)']);
const STRICT_WRAP = /^(?:unparsable record|first record is unparsable|record is not canonical): ([^\n]{1,120})$/;
const strictMessage = (text: string): boolean => {
  if (text === 'a byte order mark is not allowed' || /^nesting deeper than \d{1,6}$/.test(text)) return true;
  const at = /^([^\n]{1,80}) at offset \d{1,15}$/.exec(text);
  return at !== null && STRICT_AT.has(at[1]!);
};
/** replay.ts's fixed rejection reasons that may be shown with their code. */
const REJECT_REASONS: ReadonlySet<string> = new Set(['migrated prefix incomplete']);
const RECORD = /^record (\d{1,15}): ([^\n]{1,200})$/;
const REJECTED = /^history rejected(?: at position (\d{1,15}))?: ([A-Z][A-Z_]{0,39}) \(([^()\n]{1,120})\)$/;
/** L3 (FABLE-REVIEW-01): an absolute POSIX, drive, UNC or device path at the start or after a space, quote or "(". */
export const ABSOLUTE_PATH = /(^|[\s("'])(\/|[A-Za-z]:[\\/]|\\\\)/;
/** The reader text to print for this INVALID_HISTORY message, or undefined (print the generic sentence). A line refusal's text
 * (LINE_REFUSALS, longer than the bound) is not a reader text: every surface prints the line refusal from Core's closed reason
 * (detail.reason) and its LINE_REFUSAL_TEMPLATES entry, never from the message. */
export function historyReaderText(message: unknown): string | undefined {
  if (typeof message !== 'string' || message.length > 260) return undefined;
  let text: string | undefined;
  const rejected = REJECTED.exec(message);
  if (rejected !== null) {
    const head = rejected[1] === undefined ? 'history rejected' : 'history rejected at position ' + rejected[1];
    text = REJECT_REASONS.has(rejected[3]!) ? message : head + ': ' + rejected[2];
  } else {
    const record = RECORD.exec(message);
    const body = record === null ? message : record[2]!;
    const strict = STRICT_WRAP.exec(body);
    if (FIXED.has(body) || (strict !== null && strictMessage(strict[1]!))) text = message;
  }
  return text === undefined || ABSOLUTE_PATH.test(text) ? undefined : text;
}