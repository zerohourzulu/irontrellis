/** SPEC9.5 record-directory walk only. HistoryFacts/D10 command integration is external. */
import { InspectNamePages, FirstInspectDefect, type NameKind, type InspectDefectKey } from './inspect-page.ts';
import { check, codeOf, isPrivateMode, privateDirectory } from './data.ts';
import { openRoot, closeHeldChecked, inspectNames, inspectStat, inspectDirectory, walkMode, type HeldDirectory } from './anchored-walk.ts';
import { throwWithCleanup } from '@ramex-labs/irontrellis/internal-memory/cleanup-error';

// MR-229: the takeover guard (operations.ts GUARD_FILE) is a lease name too, never a record.
const LOCK_FILE = 'gateway-host.lock.json', GUARD_FILE = 'gateway-host.lock.json.guard', RECORD_LIMIT = 131072;
const BARRIERS = 'barriers', PACKED = 'packed';
const folderName = /^[0-9a-f]{64}$/;
const recordName = /^barrier-(0|[1-9][0-9]*)\.json$/;
const stoppingName = /^[0-9a-f]{64}\.stopping\.json$/;
function rootName(name: string): void {
  check(name.length <= 200 && !name.includes('/') && !name.startsWith('.'), 'RECORD_NAME_INVALID');
}
export type InspectRecordDirectory = Readonly<{
  recordFiles: number; recordBytes: number; stoppingFiles: number;
  limits: Readonly<{ recordEntries: null; recordBytes: 131072 }>;
  pointInTimeOnly: true; walk: ReturnType<typeof walkMode>;
}>;

const completedWalkEntries=new WeakMap<object,number>();
export function captureInspectWalkEntries(result:object):number{const count=completedWalkEntries.get(result);if(count===undefined)throw Error('INSPECT_WALK_COUNT_UNAVAILABLE');return count;}
const completedPageBytes = new WeakMap<object, number>();
/** Actual page backing sampled while live; only its scalar survives cleanup. */
export function captureInspectPageTableBytes(result: unknown): number {
  if (typeof result !== 'object' || result === null) throw Error('INSPECT_PAGE_BYTES_UNAVAILABLE');
  const bytes = completedPageBytes.get(result);
  if (bytes === undefined) throw Error('INSPECT_PAGE_BYTES_UNAVAILABLE');
  return bytes;
}

/** No whole-directory names or errors are collected. One table is shared by all passes. */
export function inspectRecordDirectory(storage: string): InspectRecordDirectory {
  const root = openRoot(privateDirectory(storage));
  let failed = false, primary: unknown;
  try { return inspectHeldRecordDirectory(root); }
  catch (error) { failed = true; primary = error; throw error; }
  finally { try { closeHeldChecked(root); } catch (cleanup) { if (failed) throwWithCleanup(primary, [cleanup], 'RECORD_WALK_AND_ROOT_CLOSE_FAILED'); throw cleanup; } }
}

/** Private genuine owner port. A missing port leaves standalone accounting unclaimed. */
export type InspectPageMemoryScope = <T>(provider: () => Iterable<{ readonly buffer: ArrayBufferLike }>, operation: () => T) => T;

/** Root ownership is external: inspectCase holds it from I1 through report assembly. */
export function inspectHeldRecordDirectory(root: HeldDirectory, memoryScope?: InspectPageMemoryScope): InspectRecordDirectory {
  const pages = new InspectNamePages();
  let active = true, calls = 0, result: InspectRecordDirectory | undefined;
  const walk = (): InspectRecordDirectory => {
    check(active && calls++ === 0, 'INSPECT_MEMORY_SCOPE_INVALID');
    return result = walkHeldRecordDirectory(root, pages);
  };
  try {
    const returned = memoryScope === undefined ? walk() : memoryScope(() => pages.privateMemoryBuffers(), walk);
    check(calls === 1 && result !== undefined && returned === result, 'INSPECT_MEMORY_SCOPE_INVALID');
    completedPageBytes.set(returned, pages.tableBytes);
    return returned;
  } finally { active = false; pages.close(); }
}

/** Unchanged ordered walk, with one externally owned page for the complete operation. */
function walkHeldRecordDirectory(root: HeldDirectory, pages: InspectNamePages): InspectRecordDirectory {
  let barriers: HeldDirectory | undefined;
  let walkedEntries=0;const countedName=()=>{walkedEntries++;check(Number.isSafeInteger(walkedEntries),'RECORD_CAPACITY');};
  let failed = false, primary: unknown;
  try {
    const first = new FirstInspectDefect();
    const usingFolder = (folder: HeldDirectory, operation: () => void): void => {
      let bodyFailed = false, bodyError: unknown;
      try { operation(); }
      catch (error) { bodyFailed = true; bodyError = error; throw error; }
      finally {
        try { closeHeldChecked(folder); } catch (cleanup) {
          if (bodyFailed) throwWithCleanup(bodyError, [cleanup], 'RECORD_WALK_AND_FOLDER_CLOSE_FAILED');
          const chosen = first.selected();
          if (chosen !== undefined) throwWithCleanup(chosen.error, [cleanup], 'RECORD_DEFECT_AND_FOLDER_CLOSE_FAILED');
          throw cleanup;
        }
      }
    };
    // An ancestry failure invalidates the entire held walk. Never continue I/O after it.
    const defect = (error: unknown, key: InspectDefectKey): void => {
      if (codeOf(error) === 'WALK_CHANGED') throw error;
      first.consider(error, key);
    };
    function* rootPass1(): Generator<NameKind> {
      for (const name of inspectNames(root)) {
        countedName();
        // Overlong values must be refused before packing them into a fixed slot.
        rootName(name);
        yield { name, kind: 0 };
      }
    }
    pages.consume(rootPass1(), () => undefined);
    // Pass2: barriers/ policy precedes every operation folder and every file.
    try { inspectStat(root, BARRIERS); barriers = inspectDirectory(root, BARRIERS); }
    catch (error) { if (codeOf(error) !== 'ENOENT') throw error; }
    if (barriers !== undefined) {
      const parent = barriers;
      function* folders(): Generator<NameKind> {
        for (const name of inspectNames(parent)) {
          countedName();
          try { check(folderName.test(name), 'RECORD_NAME_INVALID'); }
          catch (error) { defect(error, { pass: 2, folder: name, check: 'name' }); continue; }
          yield { name, kind: 1 };
        }
      }
      pages.consume(folders(), page => {
        for (let i = 0; i < page.length; i++) {
          const operation = page.nameAt(i);
          let folder: HeldDirectory;
          try { folder = inspectDirectory(parent, operation); }
          catch (error) { defect(error, { pass: 2, folder: operation, check: 'privacy' }); continue; }
          usingFolder(folder, () => { try {
            let count = 0;
            // Deliberately no second page or per-folder name array while the outer page is borrowed.
            for (const name of inspectNames(folder)) {
              countedName();
              count += 1;
              if (count > 1024) {
                try { check(false, 'RECORD_CAPACITY'); }
                catch (error) { defect(error, { pass: 2, folder: operation, check: 'count' }); }
                break;
              }
              try { check(recordName.test(name), 'RECORD_NAME_INVALID'); }
              catch (error) { defect(error, { pass: 2, folder: operation, check: 'entry', entry: name }); }
            }
          } catch (error) { defect(error, { pass: 2, folder: operation, check: 'entry', entry: '' }); }
          });
        }
      });
      first.throwIfAny();
    }
    // Pass3 root files: count the listed stopping pattern BEFORE a possible ENOENT.
    let recordBytes = 0, counted = 0, stoppingFiles = 0;
    const file = (parent: HeldDirectory, name: string, key: InspectDefectKey): void => {
      let stat;
      try { stat = inspectStat(parent, name); }
      catch (error) { if (codeOf(error) !== 'ENOENT') defect(error, key); return; }
      try {
        // Same original inspect file-policy predicate, using exact BigInt equivalents.
        check(stat.isFile() && !stat.isSymbolicLink() && stat.nlink === 1n &&
          isPrivateMode(Number(stat.mode)) && stat.size <= BigInt(RECORD_LIMIT), 'PRIVATE_FILE_INVALID');
        recordBytes += Number(stat.size); counted += 1;
      } catch (error) { defect(error, key); }
    };
    function* rootPass3(): Generator<NameKind> {
      for (const name of inspectNames(root)) {
        if (name === LOCK_FILE || name === GUARD_FILE || name === BARRIERS || name === PACKED) continue;
        try { rootName(name); }
        catch (error) { defect(error, { pass: 3, area: 'root', name }); continue; }
        yield { name, kind: 0 };
      }
    }
    pages.consume(rootPass3(), page => {
      for (let i = 0; i < page.length; i++) {
        const name = page.nameAt(i);
        if (stoppingName.test(name)) stoppingFiles += 1;
        file(root, name, { pass: 3, area: 'root', name });
      }
    });
    // A root-file error always precedes all barrier-file errors, so stop here if one exists.
    first.throwIfAny();
    if (barriers !== undefined) {
      const parent = barriers;
      function* fileFolders(): Generator<NameKind> {
        for (const name of inspectNames(parent)) {
          try { check(folderName.test(name), 'RECORD_NAME_INVALID'); }
          catch (error) { defect(error, { pass: 3, area: 'barrier', folder: name, name: '' }); continue; }
          yield { name, kind: 1 };
        }
      }
      pages.consume(fileFolders(), page => {
        for (let i = 0; i < page.length; i++) {
          const operation = page.nameAt(i), folderKey = { pass: 3, area: 'barrier', folder: operation, name: '' } as const;
          let folder: HeldDirectory;
          try { folder = inspectDirectory(parent, operation); }
          catch (error) { defect(error, folderKey); continue; }
          usingFolder(folder, () => { try {
            let count = 0;
            for (const name of inspectNames(folder)) {
              count += 1;
              if (count > 1024) {
                try { check(false, 'RECORD_CAPACITY'); } catch (error) { defect(error, folderKey); }
                break;
              }
              const key = { pass: 3, area: 'barrier', folder: operation, name } as const;
              try { check(recordName.test(name), 'RECORD_NAME_INVALID'); }
              catch (error) { defect(error, key); continue; }
              file(folder, name, key);
            }
          } catch (error) { defect(error, folderKey); }
          });
        }
      });
      first.throwIfAny();
    }
    const result=Object.freeze({ recordFiles: counted, recordBytes, stoppingFiles,
      limits: Object.freeze({ recordEntries: null, recordBytes: RECORD_LIMIT }), pointInTimeOnly: true as const, walk: walkMode() });
    completedWalkEntries.set(result,walkedEntries);return result;
  } catch (error) { failed = true; primary = error; throw error; }
  finally {
    if (barriers !== undefined) try { closeHeldChecked(barriers); } catch (cleanup) {
      if (failed) throwWithCleanup(primary, [cleanup], 'RECORD_WALK_AND_BARRIERS_CLOSE_FAILED');
      throw cleanup;
    }
  }
}
