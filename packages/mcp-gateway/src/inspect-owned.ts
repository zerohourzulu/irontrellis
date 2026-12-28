import {finishExperimentalInspectResult} from './experimental-inspect-memory.ts';
/** Private operator entry: actual facts inspection with one exclusively created scratch parent. */
import { throwWithCleanup } from '@ramex-labs/irontrellis/internal-memory/cleanup-error';
import { lstatSync, realpathSync, rmdirSync, type BigIntStats } from 'node:fs';
import { inspectCaseWithFacts } from './operations.facts.ts';
import type { CaseDiagnostic, CaseLocation } from "./operations-case.ts";
import { newWorkParent, releaseWorkParent, RecordStoreError } from '@ramex-labs/irontrellis/internal-memory/work-file';
import { removeWithRetrySync, windowsFileRules, windowsFinalPathIs, windowsWorkToken, type WindowsScratch } from '@ramex-labs/irontrellis/platform';
import { borrowCommandBuffers } from './command-buffer-accounting.ts';
/** f21 (MR-191 item 1): section 3A's read-back bytes, shown to the command's buffer accounting while they are read. */
const commandScratch: WindowsScratch = (buffers, use) => { const release = borrowCommandBuffers(buffers); try { return use(); } finally { release(); } };

const TOKENS = new Set(['EIO', 'ENOSPC', 'EDQUOT', 'EFBIG', 'EMFILE', 'ENFILE', 'EACCES', 'EROFS']);
function io(error: unknown, creation: boolean): RecordStoreError {
  if (error instanceof RecordStoreError) return error;
  // f21 section 5: a Windows cause from newWorkParent (EPERM, EBUSY) keeps its token.
  const windows = windowsWorkToken(error);
  if (windows !== undefined) {
    const value = new RecordStoreError('WORK_SPACE_UNAVAILABLE', windows);
    Object.defineProperty(value, 'cause', { value: error, configurable: true });
    return value;
  }
  const code = (error as { code?: unknown } | null)?.code;
  const token = typeof code === 'string' && TOKENS.has(code) ? code : 'OTHER';
  const value = new RecordStoreError(creation ? 'WORK_SPACE_UNAVAILABLE' : 'WORK_FILE_IO', token);
  Object.defineProperty(value, 'cause', { value: error, configurable: true });
  return value;
}
function withCleanup(primary: unknown, cleanup: unknown): never {
  return throwWithCleanup(primary, [cleanup], 'INSPECT_AND_SCRATCH_CLOSE_FAILED');
}
function removeOwned(path: string, identity: BigIntStats): void {
  try {
    releaseWorkParent(path);
    const now = lstatSync(path, { bigint: true });
    if (windowsFileRules()) {
      // f21 section 5: no owner or mode on Windows; the same folder, not a visible link, its final path unchanged.
      if (!now.isDirectory() || now.isSymbolicLink() || now.dev !== identity.dev || now.ino !== identity.ino || !windowsFinalPathIs(path))
        throw new RecordStoreError('WORK_FILE_MISMATCH');
      // Never recurse, unlink children or follow a replacement; a scanner's brief hold is retried (bounded).
      removeWithRetrySync(() => rmdirSync(path));
      return;
    }
    if (!now.isDirectory() || now.isSymbolicLink() || now.dev !== identity.dev || now.ino !== identity.ino ||
      now.uid !== identity.uid || now.mode !== identity.mode || now.uid !== BigInt(process.getuid!()) || realpathSync(path) !== path)
      throw new RecordStoreError('WORK_FILE_MISMATCH');
    // Never recurse, unlink children, follow a replacement, or retry a failed removal.
    rmdirSync(path);
  } catch (error) { throw io(error, false); }
}
export function openInspectScratch() {
  let path: string | undefined, identity: BigIntStats | undefined;
  try {
    path = newWorkParent('inspect', windowsFileRules() ? commandScratch : undefined);
    identity = lstatSync(path, { bigint: true });
    if (windowsFileRules()) {
      // f21 section 5: newWorkParent made the folder private (section 3A) or threw; here a folder, not a link, final path.
      if (!identity.isDirectory() || identity.isSymbolicLink() || !windowsFinalPathIs(path))
        throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', 'EACCES');
    } else if (typeof process.getuid !== 'function' || !identity.isDirectory() || identity.isSymbolicLink() ||
      identity.uid !== BigInt(process.getuid()) || (identity.mode & 0o777n) !== 0o700n || realpathSync(path) !== path)
      throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', 'EACCES');
    let closed = false;
    const ownedPath = path, ownedIdentity = identity;
    return Object.freeze({ path: ownedPath, close() { if (closed) return; closed = true; removeOwned(ownedPath, ownedIdentity); } });
  } catch (error) {
    if (path !== undefined) releaseWorkParent(path);
    const primary = io(error, true);
    // If identity was not observed, the returned name alone cannot authorize removal after an unknown failure.
    if (path !== undefined && identity !== undefined && identity.isDirectory() && !identity.isSymbolicLink() &&
      (windowsFileRules() || (typeof process.getuid === 'function' && identity.uid === BigInt(process.getuid())))) {
      try { removeOwned(path, identity); } catch (cleanup) { return withCleanup(primary, cleanup); }
    }
    throw primary;
  }
}

/** No new CLI/config fields or authority. The existing facts function performs all input/state judgments and handoff. */
export function inspectCaseWithOwnedFacts(location: CaseLocation & Readonly<{ configFile?: string }>): CaseDiagnostic {
  const { historyFile, storage, configFile } = location;
  const work = openInspectScratch(); let failed = false, primary: unknown;
  let result:CaseDiagnostic;
  try { result = inspectCaseWithFacts({ historyFile, storage, ...(configFile === undefined ? {} : { configFile }), workParent: work.path }); }
  catch (error) { failed = true; primary = error; throw error; }
  finally { try { work.close(); } catch (cleanup) { if (failed) withCleanup(primary, cleanup); else throw cleanup; } }
  return finishExperimentalInspectResult(result);
}
