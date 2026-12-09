/** Private same-Core-module/main-isolate exclusion. Not a filesystem lock or authority token.
 * Other processes, workers and duplicate installations are outside this prototype.
 * Readers coexist. Covered writers exclude readers for their complete tenure.
 */
import {EngineError} from './errors.ts';
let writers = 0, readers = 0;
function release(which: 'writer' | 'reader'): () => void {
 let ended = false;
 return () => { if (!ended) { ended = true; if (which === 'writer') writers--; else readers--; } };
}
export function enterHistoryWriterTenure(): () => void {
 if (readers !== 0) throw new EngineError('READ_UNAVAILABLE', 'writer is unavailable during an ordinary reader tenure');
 writers++; return release('writer');
}
export function assertHistoryFactsMayOpen(): void {
 if (writers !== 0) throw new EngineError('READ_UNAVAILABLE', 'history pass is unavailable during an active writer tenure');
}
export function enterOrdinaryReaderTenure(): () => void {
 assertHistoryFactsMayOpen(); readers++; return release('reader');
}
