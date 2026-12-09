// UTF-8 encodes an unpaired UTF-16 surrogate as the replacement character.
const utf8Scalar = (point: number): number => point >= 0xd800 && point <= 0xdfff ? 0xfffd : point;

/** Filesystem names are decoded UTF-8. Scalar order compares their UTF-8 bytes
 * without allocating an encoded key for every name or comparison. */
export function comparePaths(left: string, right: string): number {
  const end = Math.min(left.length, right.length);
  for (let i = 0; i < end; i++) {
    const a = left.codePointAt(i)!, b = right.codePointAt(i)!;
    if (a !== b) {
      const difference = utf8Scalar(a) - utf8Scalar(b);
      if (difference !== 0) return difference;
    }
    if (a > 0xffff) i++;
  }
  if (left.length !== right.length) return left.length - right.length;
  // Synthetic census inputs can have distinct UTF-16 spellings of the same
  // UTF-8 bytes. Preserve both and give them a deterministic tie-breaker.
  return left < right ? -1 : left > right ? 1 : 0;
}

/** Sort the census's existing array in place. Iterative heapsort needs only
 * indexes and a held entry, independent of the number of paths. */
export function sortCensusPaths<T>(entries: T[], pathOf: (entry: T) => string): void {
  function siftDown(root: number, end: number, entry: T): void {
    const path = pathOf(entry);
    for (let child = 2 * root + 1; child < end; child = 2 * root + 1) {
      if (child + 1 < end && comparePaths(pathOf(entries[child]!), pathOf(entries[child + 1]!)) < 0) child++;
      if (comparePaths(path, pathOf(entries[child]!)) >= 0) break;
      entries[root] = entries[child]!;
      root = child;
    }
    entries[root] = entry;
  }

  for (let i = Math.floor(entries.length / 2) - 1; i >= 0; i--) siftDown(i, entries.length, entries[i]!);
  for (let end = entries.length - 1; end > 0; end--) {
    const last = entries[end]!;
    entries[end] = entries[0]!;
    siftDown(0, end, last);
  }
}
