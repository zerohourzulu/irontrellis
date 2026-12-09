import { sortCensusPaths } from './census-order.ts';
import {CensusAdmissions} from './census-admissions.ts';
/**
 * B2-PACKING-06 §7.2 with SNAPSHOT2-CHOICES-04 D1 and D2: one census of a record directory's live entries (the root and
 * barriers/, never packed/, which only the one loader lists). Snapshot /2 plans its copy from it; `pack` counts orphans.
 *
 * - Family files of an admitted call: <stem>.attempt.json, .report.json, .stopping.json, .recovery-permit.json,
 *   .recovery-used.json, .request-<the admitted terms>.json (at most 6 per call).
 * - An admitted call's barrier folder barriers/<stem>/ (one entry) and its barrier-<n>.json records (at most 1,024).
 * - Live orphans, kept and counted (each file and each directory is one entry, nested trees included): every other root
 *   entry, every other entry of an admitted barrier folder, and every stray or unadmitted barrier folder with all it holds.
 *   At most 4,096: RECORD_CAPACITY {LIVE_ORPHANS}, naming the first.
 * A name is never refused for being outside the family grammar. Safety is the tree's: the snapshot's anchored tree refuses
 * links, non-regular, non-private and hard-linked entries; pack's counting tree counts such an entry as an orphan.
 */
import { lstatSync, opendirSync } from "node:fs";
import { join } from "node:path";
import type { ReplayState } from "@ramex-labs/irontrellis";
import { GatewayError, check } from "./data.ts";
import { closeBudgetCheckpoint } from "./close-budget.ts";

/** The host lease names in a record directory (operations.ts LOCK_FILE and, MR-229, GUARD_FILE): never records, never copied. */
export const LEASE_NAMES: readonly string[] = Object.freeze(["gateway-host.lock.json", "gateway-host.lock.json.guard"]);
export const LIVE_ORPHAN_CAP = 4096;
export const FAMILY_FILES_PER_CALL = 6;
export const BARRIER_RECORDS_PER_CALL = 1024;
const HEX64 = /^[0-9a-f]{64}$/;
const BARRIER_RECORD = /^barrier-(0|[1-9][0-9]*)\.json$/;
const FAMILY_RESTS = new Set(["attempt.json", "report.json", "stopping.json", "recovery-permit.json", "recovery-used.json"]);

export type TreeKind = "directory" | "file" | "other";
/** A view of the record directory: the entries of the directory at `path` ("" is the root; "/"-separated). */
export type CensusTree = Readonly<{ children(path: string): Iterable<Readonly<{ name: string; kind: TreeKind }>>; other(path: string): void }>;
export type CensusFile = Readonly<{ path: string; kind: "family" | "barrier" | "orphan" }>;
/** Collected directories and files are each in UTF-8 path order (a parent precedes descendants). */
export type Census = Readonly<{
  files: readonly CensusFile[]; directories: readonly string[]; barrierNames?: Map<string, string[]>;
  orphans: number; familyFiles: number; barrierRecords: number; entries: number;
}>;
/** Snapshot collection groups admitted barrier leaves by parent until packing. */
export type CensusCollection = boolean | "snapshot";

const censusTableBytes=new WeakMap<object,number>();
const censusListPeaks=new WeakMap<object,number>();
/** Census-owned arrays grow monotonically; diagnostic orphan names are included. */
export function captureCensusListPeak(census:unknown):number{
 if(typeof census!=="object"||census===null)throw new GatewayError("READ_UNAVAILABLE",false,"census list measurement unavailable");
 const count=censusListPeaks.get(census);if(count===undefined)throw new GatewayError("READ_UNAVAILABLE",false,"census list measurement unavailable");return count;
}
/** Actual packed admission/counter table backing, detached from its completed census. */
export function captureCensusTableBytes(census:unknown):number{
 if(typeof census!=='object'||census===null)throw new GatewayError('READ_UNAVAILABLE',false,'census table measurement unavailable');
 const bytes=censusTableBytes.get(census);if(bytes===undefined)throw new GatewayError('READ_UNAVAILABLE',false,'census table measurement unavailable');return bytes;
}

/** The stems of the admitted calls of `state`, each with its request file name (for its admitted terms) when it has one. */
function admitted(state: ReplayState): CensusAdmissions {
  const out = new CensusAdmissions(state.intentAdmissions.size);
  for (const operationId of state.intentAdmissions.keys()) {
    const stem = operationId.slice(operationId.indexOf(":") + 1);
    const terms = (state.intentDeclarations.get(operationId)?.data as Readonly<Record<string, unknown>> | undefined)?.termsCommitment;
    if(HEX64.test(stem))out.set(stem, typeof terms === "string" && /^0x[0-9a-f]{64}$/.test(terms) ? terms.slice(2) : undefined);
  }
  return out;
}

/**
 * Walk `tree` once. `skip` names root entries that are not records (the lease names); packed/ is skipped (the loader's).
 * With `collect`, the files and directories are returned as well as the counts.
 */
export function storageCensus(tree: CensusTree, state: ReplayState, skip: readonly string[], collect: CensusCollection): Census {
  closeBudgetCheckpoint("census");
  return storageCensusFromAdmissions(tree,admitted(state),skip,collect);
}
export function storageCensusFromAdmissions(tree:CensusTree,calls:CensusAdmissions,skip:readonly string[],collect:CensusCollection):Census {
  // PCQ-200-01 structural (Astra-Review S1-S3, Astra-Sec E2): under pack at close's budget, the admitted-call map, the root
  // stream and the barriers/ stream each start only before the deadline; elsewhere the checkpoints do nothing. An orphan
  // tree and one admitted folder stop at their fixed caps (4,097 and 1,025).
  const files: CensusFile[] = [], directories: string[] = [], firstOrphans: string[] = [];
  const barrierNames = collect === "snapshot" ? new Map<string, string[]>() : undefined;
  let orphans = 0, familyFiles = 0, barrierRecords = 0, entries = 0;
  const orphan = (path: string): void => {
    orphans += 1;
    if (firstOrphans.length < 5) firstOrphans.push(path);
    if (orphans > LIVE_ORPHAN_CAP) {
      throw new GatewayError("RECORD_CAPACITY", false, `the record directory holds more than ${LIVE_ORPHAN_CAP} entries that belong to no admitted call (the first: ${firstOrphans.join(", ")}); nothing was copied or packed. Review them and move them out of the record directory.`, "LIVE_ORPHANS");
    }
  };
  const file = (path: string, kind: CensusFile["kind"]): void => { entries += 1; if (kind === "orphan") orphan(path); if (collect) files.push({ path, kind }); };
  const directory = (path: string, isOrphan: boolean): void => { entries += 1; if (isOrphan) orphan(path); if (collect) directories.push(path); };
  /** A whole orphan tree: the directory and everything in it. */
  const orphanTree = (path: string): void => {
    directory(path, true);
    for (const c of tree.children(path)) {
      const p = `${path}/${c.name}`;
      if (c.kind === "directory") orphanTree(p); else if (c.kind === "file") file(p, "orphan"); else { tree.other(p); orphan(p); }
    }
  };
  closeBudgetCheckpoint("census.root");
  for (const c of tree.children("")) {
    if (skip.includes(c.name) || c.name === "packed") continue;
    if (c.kind === "other") { tree.other(c.name); orphan(c.name); continue; }
    if (c.name === "barriers" && c.kind === "directory") {
      directory("barriers", false);
      closeBudgetCheckpoint("census.barriers");
      for (const b of tree.children("barriers")) {
        const folder = `barriers/${b.name}`;
        if (b.kind === "other") { tree.other(folder); orphan(folder); continue; }
        if (b.kind === "file") { file(folder, "orphan"); continue; }
        if (!(HEX64.test(b.name) && calls.has(b.name))) { orphanTree(folder); continue; }
        directory(folder, false);
        let records = 0;
        const leaves: string[] | undefined = barrierNames === undefined ? undefined : [];
        for (const r of tree.children(folder)) {
          if (r.kind === "file" && BARRIER_RECORD.test(r.name)) {
            records += 1;
            check(records <= BARRIER_RECORDS_PER_CALL, "RECORD_CAPACITY", `${folder} holds more than ${BARRIER_RECORDS_PER_CALL} barrier records`, "OPERATION_FILES");
            barrierRecords += 1;
            if (leaves === undefined) file(`${folder}/${r.name}`, "barrier");
            else { entries += 1; leaves.push(r.name); }
          } else {
            const p = `${folder}/${r.name}`;
            if (r.kind === "directory") orphanTree(p);
            else if (r.kind === "file") file(p, "orphan");
            else { tree.other(p); orphan(p); }
          }
        }
        if (barrierNames && leaves?.length) {
          // Barrier leaves have an ASCII grammar, so code unit and UTF-8 byte order agree.
          leaves.sort();
          barrierNames.set(folder, leaves);
        }
      }
      continue;
    }
    if (c.kind === "directory") { orphanTree(c.name); continue; }
    const m = /^([0-9a-f]{64})\.(.+)$/.exec(c.name), stem = m?.[1], rest = m?.[2];
    const family = stem !== undefined && calls.has(stem) && (FAMILY_RESTS.has(rest!) || rest === calls.get(stem));
    if (family) {
      const n = calls.familyCount(stem!) + 1;
      check(n <= FAMILY_FILES_PER_CALL, "RECORD_CAPACITY", `call ${stem} has more than ${FAMILY_FILES_PER_CALL} root files`, "OPERATION_FILES");
      calls.setFamilyCount(stem!, n);
      familyFiles += 1;
    }
    file(c.name, family ? "family" : "orphan");
  }
  if (collect) {
    sortCensusPaths(directories, path => path);
    sortCensusPaths(files, file => file.path);
  }
  const result=Object.freeze({ files, directories, orphans, familyFiles, barrierRecords, entries,
    ...(barrierNames === undefined ? {} : { barrierNames }) });
  censusTableBytes.set(result,calls.allocatedBytes);
  censusListPeaks.set(result,files.length+directories.length+firstOrphans.length+(barrierNames === undefined ? 0 : barrierRecords));return result;
}

/** pack's view (S9): a plain no-follow listing; a link or other odd entry is only counted (pack checks what it packs itself). */
export function countingTree(storage: string): CensusTree {
  return Object.freeze({
    *children(path: string) {
      const dir = path === "" ? storage : join(storage, path), handle = opendirSync(dir, { bufferSize: 64 });
      try {
        for (let e = handle.readSync(); e !== null; e = handle.readSync()) {
          const s = lstatSync(join(dir, e.name));
          yield Object.freeze({ name: e.name, kind: s.isSymbolicLink() ? "other" as const : s.isDirectory() ? "directory" as const : s.isFile() ? "file" as const : "other" as const });
        }
      } finally { handle.closeSync(); }
    },
    other() { /* counted as an orphan by the census */ },
  });
}

/** Bounded page-fed admission census. Later admission wins even when byte-ID page order differs. */
export function storageCensusFromFacts(tree:CensusTree,facts:Readonly<{identity():Readonly<{admissions:number}>;admittedCalls(input:Readonly<{after:string|null;limit:number}>):import("@ramex-labs/irontrellis/internal-memory/gateway").AdmittedCallsPage}>,ledger:import("@ramex-labs/irontrellis/internal-memory/gateway").OwnerMemoryLedger,skip:readonly string[],collect:CensusCollection):Census {
 closeBudgetCheckpoint("census");
 const calls=new CensusAdmissions(facts.identity().admissions,true);
 return ledger.withProvider(()=>calls.memoryBuffers(),()=>{
  let after:string|null=null;
  do{const page=facts.admittedCalls({after,limit:4096});
   for(const row of page.rows){const stem=row.operationId.slice(row.operationId.indexOf(':')+1);if(HEX64.test(stem))calls.setAtAdmission(stem,row.termsCommitment===null?undefined:row.termsCommitment.slice(2),row.admissionPosition);}
   if(page.next!==null&&page.next===after)throw new GatewayError('READ_UNAVAILABLE',false,'admission page did not advance');after=page.next;
  }while(after!==null);
  return storageCensusFromAdmissions(tree,calls,skip,collect);
 },'commandTables');
}
