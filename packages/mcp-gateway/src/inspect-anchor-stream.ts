/** Gateway retains held-directory checks; Core owns the shared parser and scratch tables. */
import {snapshotAnchorChunks} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {streamHeldFile,type OpenedFile} from './anchored-walk.ts';
import type {OwnerMemoryLedger} from "@ramex-labs/irontrellis/internal-memory/gateway";
import type {WorkHooks} from '@ramex-labs/irontrellis/internal-memory/work-file';
export {openInspectAnchorBacking,type InspectAnchorSnapshot} from "@ramex-labs/irontrellis/internal-memory/gateway";
export function snapshotInspectAnchors(file:OpenedFile,label:string,tempParent:string,hooks:WorkHooks={},memoryLedger?:OwnerMemoryLedger){
 return snapshotAnchorChunks((consume,chunkBytes)=>streamHeldFile(file,consume,chunkBytes),label,tempParent,hooks,memoryLedger);
}
