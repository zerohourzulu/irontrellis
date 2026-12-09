/** Read-only, point-in-time observation of which in-force owner keys can use the shared snapshot. */
import { ownerKeysAt } from './owner-keys.ts';
import { openHistoryStore, resumeRootOf } from './store.ts';
import { readReaderPins, readerPinsPathFor } from './reader-pins.ts';
import { readerPinQualified } from './reader-pins-cosign.ts';
import { readSnapshotFiles } from './snapshot.ts';
import type { Signer } from './signer.ts';

export type SnapshotReaderCoverage = Readonly<{
  head: Readonly<{ hash: string; position: number }>;
  readers: readonly Readonly<{ keyId: string; result: 'CHECKPOINT_RESUME' | 'FULL_REPLAY' | 'INDETERMINATE' }>[];
}>;

/**
 * Reopens the current shared snapshot for each current owner key, with inspect-only handles.
 * It uses public key identities only; no signer is invoked, no cache is rebuilt, and no witness
 * is contacted. Each result is a point-in-time observation, not a guarantee about later opens.
 * The diagnostic deliberately does a full replay plus one open per key and may be expensive.
 */
export function snapshotReaderCoverage(path: string): SnapshotReaderCoverage {
  const options = { inspect: true, validateLikeWriter: true, witness: false } as const;
  const full = openHistoryStore(path, { ...options, trust: 'FULL_REPLAY' });
  try {
    const state = full.state();
    const head = Object.freeze({ hash: state.head.hash, position: state.head.position });
    const readers = ownerKeysAt(state, state.head.position + 1).map((key) => {
      const signer: Signer = { keyId: key.keyId, scheme: key.scheme, credential: key.credential,
        signHash: async () => { throw new Error('snapshot coverage must never sign'); } };
      try {
        const reader = openHistoryStore(path, { ...options, trust: 'CHECKPOINT_RESUME', signer });
        try {
          const observed = reader.state().head;
          const result = observed.hash === head.hash && observed.position === head.position ? reader.loadedBy() : 'INDETERMINATE';
          return Object.freeze({ keyId: key.keyId, result });
        } finally { reader.close(); }
      } catch { return Object.freeze({ keyId: key.keyId, result: 'INDETERMINATE' as const }); }
    });
    return Object.freeze({ head, readers: Object.freeze(readers) });
  } finally { full.close(); }
}

/**
 * CHECKPOINT-READER-PINS per-key coverage (design 01 "coverage and privacy"; Astra-Sec condition 5): for each owner key in
 * force at the head, what an open holding that key resumes from NOW, through the same inspect-only opens as
 * `snapshotReaderCoverage`. `rootSource` and `rootPosition` name the owner-signed root that seeded it (the pin's
 * attestation, an in-file checkpoint, or a cache-held reader pin), `snapshotBase` is the current snapshot base, and
 * `baseUsable` says whether that key resumes now. A root elsewhere is not coverage of the present base. For the key's cache
 * entries (Astra-Sec 205237Z item 5): `presentPositions` are the positions of its well-formed entries (structural presence
 * only: nothing about them is checked), and `qualifiedPositions` those of the entries an open holding the key would accept
 * as a root, judged from the full replay (signature under the file-derived key, qualification, head, time, root and
 * projection head). An evicted or lost root shows as missing, never as covered. `refusal` is the reason the key replays
 * in full, when there is one. Public key ids only: no key material, no cache bytes.
 */
export type ReaderPinCoverage = Readonly<{
  head: Readonly<{ hash: string; position: number }>;
  snapshotBase: number | null;
  readers: readonly Readonly<{ keyId: string; result: 'CHECKPOINT_RESUME' | 'FULL_REPLAY' | 'INDETERMINATE'; baseUsable: boolean;
    rootSource: 'PIN' | 'CHECKPOINT' | 'READER_PIN' | null; rootPosition: number | null; presentPositions: readonly number[]; qualifiedPositions: readonly number[]; refusal?: string }>[];
}>;
export function readerPinCoverage(path: string): ReaderPinCoverage {
  const options = { inspect: true, validateLikeWriter: true, witness: false } as const;
  const full = openHistoryStore(path, { ...options, trust: 'FULL_REPLAY' });
  try {
    const state = full.state();
    const head = Object.freeze({ hash: state.head.hash, position: state.head.position });
    const snapshotBase = readSnapshotFiles(path)?.base.position ?? null;
    const cache = readReaderPins(readerPinsPathFor(path), state.eventHistoryHashes[0]!);
    const readers = ownerKeysAt(state, state.head.position + 1).map((key) => {
      const own = cache.entries.filter((e) => e.keyId === key.keyId);
      const presentPositions = Object.freeze(own.map((e) => e.head.position));
      const qualifiedPositions = Object.freeze(own.filter((e) => readerPinQualified(state, key, e)).map((e) => e.head.position));
      const signer: Signer = { keyId: key.keyId, scheme: key.scheme, credential: key.credential,
        signHash: async () => { throw new Error('reader-pin coverage must never sign'); } };
      try {
        const reader = openHistoryStore(path, { ...options, trust: 'CHECKPOINT_RESUME', signer });
        try {
          const observed = reader.state().head;
          const same = observed.hash === head.hash && observed.position === head.position;
          const result = same ? reader.loadedBy() : 'INDETERMINATE' as const;
          const root = result === 'CHECKPOINT_RESUME' ? resumeRootOf(reader) : undefined;
          const refusal = result === 'FULL_REPLAY' ? reader.verify().notes.find((n) => n.startsWith('FULL_REPLAY: '))?.slice('FULL_REPLAY: '.length) : undefined;
          return Object.freeze({ keyId: key.keyId, result, baseUsable: result === 'CHECKPOINT_RESUME',
            rootSource: root?.source ?? null, rootPosition: root?.position ?? null, presentPositions, qualifiedPositions, ...(refusal === undefined ? {} : { refusal }) });
        } finally { reader.close(); }
      } catch { return Object.freeze({ keyId: key.keyId, result: 'INDETERMINATE' as const, baseUsable: false, rootSource: null, rootPosition: null, presentPositions, qualifiedPositions }); }
    });
    return Object.freeze({ head, snapshotBase, readers: Object.freeze(readers) });
  } finally { full.close(); }
}
