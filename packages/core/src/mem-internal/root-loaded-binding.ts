/** Fixed binding to the actual Core replay factory and its error/module graph. */
import { openSessionLoadedReplay } from '../session-loaded-replay.ts';
import { EngineError } from '../errors.ts';
import { openPrivateLoaded } from './session-loaded-adapter.ts';
import type { CombinedReplayOptions } from '../replay-held-combined-owner.ts';
import type { MutableReplayState } from '../state.ts';
import type { ScanResult } from '../s1/foundation.ts';
import type { LoadedSessionOwner, OriginalSnapshot } from './loaded-session-owner.ts';
import type { SourceSnapshot } from './session-loaded-adapter.ts';

type Format2Source = OriginalSnapshot & { readonly format: 'irontrellis-event/2' };
export type BoundRootOwner105 = {
    withOriginalSource<Result>(work: (fd: number, source: Format2Source) => Result): Result;
} & LoadedSessionOwner<MutableReplayState>;
type GenericResult = ReturnType<typeof openPrivateLoaded<MutableReplayState, ScanResult>>;
type OrdinaryResult = Extract<GenericResult, { kind: 'ORDINARY_HANDOFF' }>;
type BoundRootResult = Readonly<{
    kind: 'SESSION';
    owner: BoundRootOwner105;
    replaySource: SourceSnapshot & { readonly format: 'irontrellis-event/2' };
}> | OrdinaryResult;

export { openSessionLoadedReplay as rootCandidateFactory, EngineError as RootBoundaryError };
export const makeRootBoundaryError = (
    code: 'READ_UNAVAILABLE' | 'HISTORY_CONFLICT',
    message: string,
    detail: Readonly<Record<string, unknown>>,
): EngineError => new EngineError(code, message, detail);

export function openRoot09Loaded(fd: number, options: CombinedReplayOptions = {}): BoundRootResult {
    // Only the concrete replay factory is used here: its non-format-2 scan
    // returns ORDINARY_HANDOFF before constructing a session. The generic
    // adapter intentionally retains its broader format contract for other factories.
    return openPrivateLoaded(fd, sourceFd => openSessionLoadedReplay(sourceFd, options), makeRootBoundaryError) as BoundRootResult;
}
