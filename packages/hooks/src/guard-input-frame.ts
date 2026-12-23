/** Private tool input between the timed front and its worker. No guard I/O.
 * The caller owns the deadline, the worker pipe and the sole host reply. */
import { HookError } from "./hook-error.ts";
import type { Readable, Writable } from "node:stream";
import type { SavedInput } from "./guard-input.ts";

const max = 65_536;
export type WorkerInput = Readonly<{
  send: (dest: Writable, live: () => boolean) => Promise<void>;
  discard: () => void;
}>;

function unavailable(): never { throw new HookError("input incomplete"); }

/** Native input is already framed. Decode it as a byte stream without
 * interpreting the event. Hold the worker terminator until the native
 * terminal passes the same bounded observation as the worker's.
 * There is no need to observe the feeder process's exit status. */
export function nativeWorkerInput(): WorkerInput {
  let source: Readable | undefined;
  return workerInput({
    take: () => payload(source = process.stdin),
    discard: () => { source?.destroy(); },
  });
}

/** Each completed write permits the next pull. Never end the pipe in a finally. */
export function workerInput(saved: Pick<SavedInput, "take" | "discard">): WorkerInput {
  let claimed = false, cancelled = false;
  function discard(): void {
    if (cancelled) return;
    cancelled = true;
    saved.discard();
  }
  async function send(dest: Writable, live: () => boolean): Promise<void> {
    if (claimed || cancelled || !live()) unavailable();
    claimed = true;
    for await (const data of saved.take()) {
      if (!Buffer.isBuffer(data)) unavailable();
      for (let pos = 0; pos < data.length; pos += max) {
        const n = Math.min(max, data.length - pos);
        const piece = Buffer.allocUnsafe(4 + n);
        piece.writeUInt32BE(n);
        data.copy(piece, 4, pos, pos + n);
        if (cancelled || !live()) unavailable();
        await new Promise<void>((ok, fail) => {
          dest.write(piece, err => err ? fail(err) : ok());
        });
      }
    }
    if (cancelled || !live()) unavailable();
    // Only clean completion may release the zero and EOF to the worker.
    await new Promise<void>((ok, fail) => {
      dest.end(Buffer.alloc(4), (err?: Error | null) => err ? fail(err) : ok());
    });
  }
  return { send, discard };
}

/** The writer can issue the zero only after the original input reaches EOF.
 * Observe the framed pipe for at most another 100 ms. Never leave a pending
 * iterator pull or start a second wait on a readable event. */
function observeEnd(source: Readable): Promise<boolean> {
  const until = process.hrtime.bigint() + 100_000_000n;
  return new Promise(resolve => {
    let done = false, timer: NodeJS.Timeout | undefined;
    function finish(ok: boolean): void {
      if (done) return;
      done = true;
      clearTimeout(timer);
      source.off("readable", check);
      source.off("end", check);
      source.off("close", check);
      source.off("error", fail);
      resolve(ok);
    }
    function fail(): void { finish(false); }
    function check(): void {
      if (done) return;
      if (source.errored || source.readableLength !== 0) return fail();
      if (source.readableEnded) return finish(true);
      if (source.destroyed || source.closed) return fail();
      // A paused reader may need a pull to observe EOF.
      try { if (source.read(1) !== null) fail(); } catch { fail(); }
    }
    function wake(): void {
      check();
      if (done) return;
      const left = until - process.hrtime.bigint();
      if (left <= 0n) return finish(true);
      timer = setTimeout(wake, Math.ceil(Number(left) / 1e6));
    }
    source.on("readable", check);
    source.on("end", check);
    source.on("close", check);
    source.on("error", fail);
    wake();
  });
}

/** Consume arbitrary stream boundaries. Keep a single header and at most
 * one piece in progress. EOF alone can never complete a framed input. */
async function* payload(source: Readable): AsyncGenerator<Buffer> {
  const header = Buffer.alloc(4);
  let have = 0, piece: Buffer | undefined;
  for await (const data of source.iterator({ destroyOnReturn: false })) {
    if (!Buffer.isBuffer(data)) unavailable();
    let pos = 0;
    while (pos < data.length) {
      const target = piece ?? header;
      const n = data.copy(target, have, pos, pos + target.length - have);
      pos += n;
      have += n;
      if (have < target.length) continue;
      have = 0;
      if (piece) {
        yield piece;
        piece = undefined;
      } else {
        const length = header.readUInt32BE();
        if (length > max) unavailable();
        if (length === 0) {
          if (pos !== data.length || !await observeEnd(source)) unavailable();
          if (!source.readableEnded) source.destroy();
          return;
        }
        piece = Buffer.allocUnsafe(length);
      }
    }
  }
  unavailable();
}

/** Worker only. No interpreting, hashing or publishing partial input. Pack
 * short pieces together so even tiny writes use one list entry per 64 KiB. */
export async function receiveWorkerInput(source: Readable): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let block = Buffer.allocUnsafe(max), used = 0;
  for await (const data of payload(source)) {
    let pos = 0;
    while (pos < data.length) {
      const n = data.copy(block, used, pos);
      pos += n;
      used += n;
      if (used === max) {
        chunks.push(block);
        block = Buffer.allocUnsafe(max);
        used = 0;
      }
    }
  }
  if (used > 0) chunks.push(block.subarray(0, used));
  return Buffer.concat(chunks);
}
