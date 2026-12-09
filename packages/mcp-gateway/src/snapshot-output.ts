/** One snapshot CLI write. Never end/destroy the process-owned stream. */
import type {Writable} from 'node:stream';

export function writeSnapshotOutput(output: Writable, text: string): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    let settled = false;
    const release = (): void => { output.removeListener('error', onError); };
    const fail = (error: unknown): void => {
      if (!settled) { settled = true; reject(error); }
    };
    const onError = (error: unknown): void => { release(); fail(error); };
    output.on('error', onError);
    try {
      output.write(text, (error) => {
        if (error !== undefined && error !== null) {
          fail(error);
          // Node reports a failed write to its callback before emitting error.
          // Keep the guard through that event; also release if the stream was
          // already destroyed and emits no further error for this write.
          setImmediate(release);
        } else {
          release();
          if (!settled) { settled = true; resolve(); }
        }
      });
    } catch (error) { release(); fail(error); }
  });
}
