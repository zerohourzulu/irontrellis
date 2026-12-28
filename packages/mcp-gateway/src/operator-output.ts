/**
 * Lines of a running gateway for its operator (standard error). They are best effort: writing one never throws, never waits and never
 * ends the process, whatever the client did with that stream. A start that is refused doesn't use this: there the process ends anyway
 * and the text has to arrive (start-refusal-output.ts, guard.ts, exit-after-tree-kills.ts).
 *
 * process.stderr.write, not a synchronous write to the descriptor: on Linux and macOS Node keeps what a full pipe doesn't take, where a
 * synchronous write can wait for the reader and stop every call. On Windows Node's own pipe write may wait too; that is not known yet.
 */
import type { Writable } from "node:stream";
import { setOperatorOutput } from "@ramex-labs/irontrellis";

/** At most this many bytes wait for a reader; a line past them is dropped and counted. */
export const OPERATOR_OUTPUT_LIMIT = 64 * 1024;
let watched: Writable | undefined, dropped = 0, askedForRoom = false;

function output(): Writable {
  const stream: Writable = process.stderr;
  if (watched !== stream) {
    // Without a listener, Node ends the process on the first write after the client closed the stream (EPIPE).
    stream.on("error", () => {});
    watched = stream;
  }
  return stream;
}
function tellDropped(): void {
  try {
    if (dropped === 0 || watched === undefined || watched.writableLength >= OPERATOR_OUTPUT_LIMIT) return;
    const lines = dropped;
    dropped = 0;
    watched.write(JSON.stringify({ notice: "OPERATOR_LINES_DROPPED", lines }) + "\n");
  } catch { /* best effort */ }
}
/** Calls back when the lines that wait now are written. Not the stream's "drain": that comes only when its own mark was reached. */
function tellWhenThereIsRoom(stream: Writable): void {
  if (askedForRoom) return;
  askedForRoom = true;
  stream.write("", (error) => {
    askedForRoom = false;
    if (error !== undefined && error !== null) return;
    tellDropped();
    if (dropped > 0) tellWhenThereIsRoom(stream);
  });
}
/** Writes one line (with its line break) for the operator, or drops it. */
export function operatorLine(line: string): void {
  try {
    const stream = output();
    if (stream.writableLength > 0 && stream.writableLength + Buffer.byteLength(line) > OPERATOR_OUTPUT_LIMIT) { dropped++; tellWhenThereIsRoom(stream); return; }
    tellDropped();
    stream.write(line);
  } catch { /* best effort */ }
}
/** Once, when a gateway starts: a closed error output can't end the process from here on, and Core's lines go the same way,
 * unless the program that runs the gateway already gave Core a function of its own. */
export function startOperatorOutput(): void {
  try { output(); } catch { /* best effort */ }
  setOperatorOutput(operatorLine, { onlyIfNone: true });
}
