// f17 (MR-106, MR-123): preload (node --import) before verification/mem52-f2-m29/anchors.mjs. Counts the work of every
// verified root of the bounded M29 owner's record store (each call to the real verifiedRoot is kept), sums the per-root
// bound suffix + log2(leaves), digests every root in order, and with MEM52_F17_PARITY=1 compares each verified root with
// the store's unverified fold (root(): the full refold, unchanged from the parent; MEM52_F17_PARITY_EVERY=k: every k-th
// root and every root at the last position). positionRootsSha256 digests the first
// root at each position (the pass's final full sweep repeats the last planned root). Works on the parent class too (its
// metrics lack the f17 counters; they count 0). Writes one JSON line to stderr at exit; exits 1 on a missing counter, a
// parity difference, or (MEM52_ROOT_POSITIONS set) fewer roots than positions.
import {writeSync} from 'node:fs';
import {createHash} from 'node:crypto';
import path from 'node:path';
import {pathToFileURL} from 'node:url';

const {LEDGER} = await import(pathToFileURL(path.resolve('packages/core/test/support/seams-live.mjs')).href);
const target = process.env.MEM52_ROOT_POSITIONS === undefined ? undefined : Number(process.env.MEM52_ROOT_POSITIONS);
const parity = process.env.MEM52_F17_PARITY === '1', parityEvery = Number(process.env.MEM52_F17_PARITY_EVERY ?? 1);
if (!Number.isSafeInteger(parityEvery) || parityEvery < 1) throw new Error('MEM52_F17_PARITY_EVERY must be a positive integer');
const attached = new WeakSet(), digest = createHash('sha256'), positionDigest = createHash('sha256');
let digestedPosition;
const totals = {scans: 0, eventLeaves: 0, authenticatedNonEventRows: 0, hashes: 0, leaves: 0, dirtyAuthenticated: 0, orderNeighbourReads: 0,
  fullSweeps: 0, fullSweepsBySignal: 0, positionRoots: 0, perRootBound: 0, maxAuthenticated: 0, maxEventLeaves: 0, maxHashes: 0, parityChecked: 0, parityDiffers: 0};
let lastPosition = -1, last, problem;
LEDGER.commit = (_ledger, runtime, position) => {
  lastPosition = position;
  const store = runtime.store;
  if (attached.has(store)) return;
  attached.add(store);
  const verified = store.verifiedRoot;
  store.verifiedRoot = function (...args) {
    const root = Reflect.apply(verified, this, args), m = this.rootMetrics();
    if (m.complete !== true || ![m.eventLeaves, m.authenticatedNonEventRows, m.hashes, m.leaves].every(Number.isSafeInteger)) problem ??= 'missing verified-root counters';
    totals.scans++; digest.update(root);
    if (digestedPosition !== lastPosition) { positionDigest.update(root); digestedPosition = lastPosition; totals.positionRoots++; }
    for (const k of ['eventLeaves', 'authenticatedNonEventRows', 'hashes', 'leaves', 'dirtyAuthenticated', 'orderNeighbourReads', 'fullSweeps', 'fullSweepsBySignal']) totals[k] += m[k] ?? 0;
    totals.maxAuthenticated = Math.max(totals.maxAuthenticated, m.authenticatedNonEventRows);
    totals.maxEventLeaves = Math.max(totals.maxEventLeaves, m.eventLeaves); totals.maxHashes = Math.max(totals.maxHashes, m.hashes);
    if (m.totalLeaves !== undefined) totals.perRootBound += m.suffixLeaves + Math.log2(Math.max(1, m.totalLeaves));
    last = {totalLeaves: m.totalLeaves, suffixLeaves: m.suffixLeaves, cachedBlocks: m.cachedBlocks, cacheBytes: m.cacheBytes, dirtyTableBytes: m.dirtyTableBytes, resumedAtLeaf: m.resumedAtLeaf, fullSweeps: m.fullSweeps};
    if (parity && (totals.scans % parityEvery === 0 || lastPosition === target - 1)) { totals.parityChecked++; if (this.root() !== root) { totals.parityDiffers++; problem ??= 'a verified root differs from the unverified fold at position ' + lastPosition; } }
    return root;
  };
};
process.on('exit', code => {
  const out = {target, lastPosition, ...totals, rootsSha256: digest.digest('hex'), positionRootsSha256: positionDigest.digest('hex'), last, problem};
  if (last?.totalLeaves !== undefined) out.finalBound = (lastPosition + 1) * (last.suffixLeaves + Math.log2(Math.max(1, last.totalLeaves)));
  writeSync(2, 'F17_ROOT_WORK ' + JSON.stringify(out) + '\n');
  if (code === 0 && (problem !== undefined || (target !== undefined && (lastPosition !== target - 1 || totals.scans < target)))) process.exitCode = 1;
});
