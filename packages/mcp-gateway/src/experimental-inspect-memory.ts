import {captureCommandMemoryCoverage} from './command-memory-coverage.ts';
import {finishCommandMemoryReport} from './command-memory-report.ts';
import {GatewayError} from './data.ts';
import {oldGenerationGrowth,youngGenerationBound} from './young-generation.ts';
/** Private command-local detached DATA handoff. No owner, State, fd, completion
 * flag or post-close capability is stored. Not normative Facts authenticity. */
import {assembleExperimentalOrdinaryCommandMemory,type ExperimentalOrdinaryMemoryReport} from "@ramex-labs/irontrellis/internal-memory/gateway";
import type { CaseDiagnostic } from "./operations-case.ts";
const reports=new WeakMap<object,ExperimentalOrdinaryMemoryReport>();
export function rememberExperimentalInspectMemory(result:CaseDiagnostic,report:ExperimentalOrdinaryMemoryReport):void{reports.set(result,report);}
export function finishExperimentalInspectResult(result:CaseDiagnostic):CaseDiagnostic{
 const before=reports.get(result);
 if(before===undefined){
  const coverage=captureCommandMemoryCoverage('inspect',result);
  if(coverage.missing.length||coverage.unclassifiedBytes!==0)throw new GatewayError('READ_UNAVAILABLE',false,'inspect memory accounting unavailable');
  const {maxRss:priorRss,...values}=coverage.values;
  // Called after the owned scratch directory has closed. A diagnostic ledger,
  // not a claim that the formal large-workload qualification has passed.
  const memory=finishCommandMemoryReport('inspect','BOUNDED',values);
  return Object.freeze({...result,memory,youngGenerationBound:youngGenerationBound(),oldGenerationGrowth:oldGenerationGrowth()}); // 3A item 10; RSS-GAP-02 ruling: always present
 }
 const memory=assembleExperimentalOrdinaryCommandMemory(before);
 return Object.freeze({...result,memory,youngGenerationBound:youngGenerationBound(),oldGenerationGrowth:oldGenerationGrowth()});
}
