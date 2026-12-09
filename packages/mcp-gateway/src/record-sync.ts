/**
 * The windowed record copy's two operations on descriptors snapshot2.ts already owns: submitting a copied record's fsync with
 * its completion, and reading a held descriptor's current metadata. They live here so that snapshot2.ts keeps its node:fs
 * import to closeSync and fsyncSync; neither reads nor writes a byte, and every byte a snapshot moves still goes through
 * anchored-walk.ts.
 */
import { fstatSync, fsync, type BigIntStats } from "node:fs";

/** Submit an fsync of `fd`; `completion` runs once, later, with its outcome. A throw here means it was not submitted. */
export function submitRecordSync(fd: number, completion: (error: NodeJS.ErrnoException | null) => void): void {
  fsync(fd, completion);
}
/** The current metadata of a descriptor the caller holds open. */
export function heldDescriptorStats(fd: number): BigIntStats {
  return fstatSync(fd, { bigint: true });
}
