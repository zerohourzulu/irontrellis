/** Private immutable Loaded/session seam. No public raw State until an explicit
 * ordinary materialization, and no append/tail/fork-as-commit operation.
 * The caller owns its ORIGINAL fd/size/running Hash/lastLine receipt separately.
 * This adapter never supplies those fields from the re-encoded event spool.
 */
import {EngineError} from './errors.ts';
import {openCombinedReplaySession, type CombinedReplaySession} from './combined-replay-session.ts';
import type {CombinedReplayOptions} from './replay-held-combined-owner.ts';
import {createOrdinaryReplayState} from './state.ts';
import type {MutableReplayState} from './state.ts';
import {applyEvent, incompleteMigration} from './replay.ts';
import type {Identity, ScanResult} from './s1/foundation.ts';
import {throwWithCleanup} from './mem-internal/cleanup-error.ts';

export type SessionSourceSnapshot = Readonly<{format: string; bytes: number; events: number; sha256: string; identity: Identity}>;
export interface SessionLoadedReplay {
  readonly source: SessionSourceSnapshot;
  readonly isClosed: boolean;
  /** Trusted synchronous borrow; no State/reference escapes or mutation. */
  withRead<T>(operation: (state: Readonly<MutableReplayState>) => T): T;
  /** PRIVATE native Store-only idle apply scope. No State/reference may escape. */
  withMutation<T>(operation: (state: MutableReplayState, preparedRead: <R>(projection: (state: Readonly<MutableReplayState>) => R) => R) => T): T;
  /** Scalar private logical index frontier; no authenticated body read. */
  mutationRows(): number;
  /** Terminal, intentionally whole-population ordinary replay for raw/async API. */
  materializeOrdinary(): MutableReplayState;
  close(): void;
}
export type SessionLoadedResult =
  | Readonly<{kind: 'SESSION'; replay: SessionLoadedReplay}>
  | Readonly<{kind: 'ORDINARY_HANDOFF'; scan: ScanResult}>;
type Port = {session: CombinedReplaySession; closed: boolean; promoting: boolean; depth: number; failed: boolean; primary: unknown};
const PORTS = new WeakMap<object, Port>();
const unavailable = (closed: boolean) => new EngineError('READ_UNAVAILABLE', closed ? 'session Loaded adapter is closed' : 'session Loaded adapter is unavailable', {reason: closed ? 'FACTS_CLOSED' : 'FACTS_UNAVAILABLE'});
const invalid = (field: string) => new EngineError('INVALID_INPUT', 'session Loaded operation requires an idle synchronous owner', {field});
function port(value: unknown): Port {
  if (value === null || typeof value !== 'object') throw unavailable(false);
  const found = PORTS.get(value); if (found === undefined) throw unavailable(false); return found;
}
function live(value: unknown): Port {
  const p = port(value); if (p.closed) throw unavailable(true); if (p.failed) throw p.primary;
  if (p.promoting) throw invalid('materializationInProgress'); return p;
}
function fail(p: Port, error: unknown): never {
  if (!p.failed) { p.failed = true; p.primary = error; } throw p.primary;
}

/** Actual replay factory, not an arbitrary dict/flag wrapper. Format handoffs
 * retain existing scanner semantics; the caller keeps its real ordinary path.
 */
export function openSessionLoadedReplay(fd: number, options: CombinedReplayOptions = {}): SessionLoadedResult {
  const opened = openCombinedReplaySession(fd, options);
  if (opened.kind !== 'FORMAT2') return Object.freeze({kind: 'ORDINARY_HANDOFF', scan: opened.scan});
  const session = opened.session;
  const source = Object.freeze({format: session.scan.format, bytes: session.scan.size, events: session.scan.lineCount,
    sha256: session.scan.digest, identity: session.scan.identity});
  const p: Port = {session, closed: false, promoting: false, depth: 0, failed: false, primary: undefined};
  const replay: SessionLoadedReplay = Object.freeze({
    source,
    get isClosed() { return port(this).closed; },
    withRead<T>(operation: (state: Readonly<MutableReplayState>) => T): T {
      const current = live(this); current.depth++;
      try { return current.session.withRead(state => operation(state)); }
      catch (error) { return fail(current, error); }
      finally { current.depth--; }
    },
    // Private Store-only mutation; no exported State result permitted by caller contract.
    withMutation<T>(operation: (state: MutableReplayState, preparedRead: <R>(projection: (state: Readonly<MutableReplayState>) => R) => R) => T): T {
      const current = live(this);
      if (current.depth !== 0) return fail(current, invalid('mutationDuringBorrow'));
      current.depth++;
      try { return current.session.withMutation(operation); }
      catch (error) { return fail(current, error); }
      finally { current.depth--; }
    },
    mutationRows() { return live(this).session.mutationRows(); },
    materializeOrdinary(): MutableReplayState {
      const current = live(this); if (current.depth !== 0) throw invalid('materializeDuringBorrow');
      current.promoting = true;
      let ordinary: MutableReplayState | undefined, failed = false, primary: unknown;
      try {
        const basis = current.session.withRead(state => Object.freeze({format: state.format, head: Object.freeze({...state.head}), events: state.events.length}));
        ordinary = createOrdinaryReplayState(basis.format); // Deliberately does NOT install another EntityRuntime.
        for (let position = 0; position < basis.events; position++) {
          const event = current.session.event(position);
          if (event === undefined) throw new EngineError('READ_UNAVAILABLE', 'authenticated event is unavailable', {reason: 'FACTS_UNAVAILABLE', position});
          const result = applyEvent(ordinary, event);
          if (!result.ok) throw new EngineError('INVALID_HISTORY', `ordinary materialization rejected at position ${position}: ${result.code} (${result.reason})`, {position, reason: 'HISTORY_REJECTED', code: result.code});
        }
        const incomplete = incompleteMigration(ordinary);
        if (incomplete !== undefined) throw new EngineError('INVALID_HISTORY', `ordinary materialization rejected: ${incomplete.code} (${incomplete.reason})`, {position: ordinary.events.length, reason: 'HISTORY_REJECTED', code: incomplete.code});
        const head = ordinary.head;
        if (ordinary.events.length !== basis.events || ordinary.format !== basis.format || head.hash !== basis.head.hash ||
          head.position !== basis.head.position || head.canonicalTime !== basis.head.canonicalTime)
          throw new EngineError('HISTORY_CONFLICT', 'ordinary materialization differs from completed replay', {reason: 'CHANGED_DURING_RUN'});
      } catch (error) { failed = true; primary = error; current.failed = true; current.primary = error; }
      finally {
        current.promoting = false; current.closed = true;
        try { current.session.close(); }
        catch (cleanup) { if (failed) throwWithCleanup(primary, [cleanup], 'MATERIALIZATION_AND_CLOSE_FAILED'); throw cleanup; }
      }
      if (failed) throw primary;
      return ordinary!;
    },
    close() {
      const current = port(this); if (current.closed) return;
      if (current.depth !== 0 || current.promoting) throw invalid('closeDuringBorrow');
      current.closed = true; current.session.close();
    },
  });
  PORTS.set(replay, p);
  return Object.freeze({kind: 'SESSION', replay});
}
