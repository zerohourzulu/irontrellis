/** The ops CLI's start module, the only static import of its entry ops-cli.ts, whose startOps() runs before the command is
 * loaded (D15(c); Astra-Sec finding 2): it re-executes snapshot, verify and inspect with the young-generation bound before any
 * other module of the command is evaluated and before any input is read. See young-generation.ts.
 * SPEC-HEAP-SELF-RAISE-05 (table 2.1 rows 4 to 6, 4.3): then the heap step for revoke, recover-storage and reconcile-fenced. Its
 * plan takes the arguments through the command's own syntax (ops-argv.ts, so it accepts exactly what the command accepts),
 * applies the command's checks that need no file, and only then, for a --config, reads gateway.json (a regular file, by stat
 * first) through the gateway's own reader, imported here only for those three commands, so snapshot, verify and inspect load
 * nothing extra. Arguments the command would refuse give no plan: no file is read and nothing restarts. */
import {statSync} from 'node:fs';
import {resolve} from 'node:path';
import {HEAP_RAISE_MARKER,LITE_MODE_REFUSAL,liteModeUnsupported,nodeTooOld,raiseHeapAtStart,type HeapRaisePlan} from '@ramex-labs/irontrellis/internal-memory/heap-start';
import {parseOpsValued,splitOpsSwitches,type OpsOptions} from './ops-argv.ts';
import {reexecWithYoungGenerationBound} from './young-generation.ts';
/** The three ops writes and the route names their heap need is read for (revoke is measured; the other two are not). */
const HEAP_ROUTES:ReadonlyMap<string,string>=new Map([['revoke','irontrellis-mcp-ops revoke'],['recover-storage','irontrellis-mcp-ops recover-storage'],['reconcile-fenced','irontrellis-mcp-ops reconcile-fenced']]);
/** The options each of the three accepts (ops-main.ts: only() for every non-relay command) and needs (need()). */
const ALLOWED:ReadonlySet<keyof OpsOptions>=new Set(['historyFile','storage','directory','authority','config','operation']);
const NEEDS:Readonly<Record<string,readonly (keyof OpsOptions)[]>>={'revoke':['authority'],'recover-storage':['config'],'reconcile-fenced':['config','operation']};
async function opsHeapPlan(argv:readonly string[]):Promise<HeapRaisePlan|undefined>{
 const name=argv[2]??'',command=HEAP_ROUTES.get(name);if(command===undefined)return undefined;
 const rest=argv.slice(3);
 if(rest.some((a)=>a==='--help'||a==='-h'))return undefined;
 const split=splitOpsSwitches(name,rest);if(!split.ok)return undefined;
 const parsed=parseOpsValued(split.valued);if(!parsed.ok)return undefined;
 const o=parsed.options;
 if(Object.keys(o).some((k)=>!ALLOWED.has(k as keyof OpsOptions)))return undefined;
 if(NEEDS[name]!.some((k)=>o[k]===undefined))return undefined;
 if(name!=='revoke'&&(rest.includes('--history')||rest.includes('--storage')))return undefined;
 if(name==='revoke'&&o.historyFile!==undefined)return {historyPath:resolve(o.historyFile),command};
 if(o.config===undefined||!statSync(o.config).isFile())return undefined;
 const {readGatewayConfig}=await import('./config.ts');
 const historyFile=readGatewayConfig(o.config).historyFile;
 return typeof historyFile==='string'&&historyFile!==''?{historyPath:resolve(historyFile),command}:undefined;
}
/** The start: the young-generation re-exec, then the heap step. In the image the step restarted, the step settles on its own
 * marker and never asks for a plan, so the plan (which, for a --config, loads the gateway's config reader) is made only when no
 * marker is set: no module beyond this start set evaluates while the marker is in the environment (Astra-Sec finding 2). */
export async function startOps(argv:readonly string[]):Promise<void>{
 // Before anything else loads: core uses functions an older Node does not have, so the command's own refusal output (which loads
 // core) cannot be used here. One plain sentence, as the hook's.
 const old=nodeTooOld();
 if(old!==undefined){process.stderr.write(old+'\n');process.exit(2);}
 // MR-513: refused before any input is read or anything is written (and before the young-generation re-exec).
 if(liteModeUnsupported()){
  // Through the command's own refusal output (exit 2), loaded only on this path so the start set stays as it is otherwise.
  // writeOpsStartRefusal: the command's refusal output with no operator record (nothing ran; Astra 20261210T093011Z finding 2).
  const [{GatewayError},{writeOpsStartRefusal}]=await Promise.all([import('./data.ts'),import('./ops-refusal-output.ts')]);
  writeOpsStartRefusal(new GatewayError('NODE_LITE_MODE_UNSUPPORTED',false,LITE_MODE_REFUSAL),{command:argv[2],stdout:process.stdout,stderr:process.stderr,setExitCode:(code)=>{process.exitCode=code;}});
  process.exit(process.exitCode??2);
 }
 reexecWithYoungGenerationBound(argv);
 let heapPlan:HeapRaisePlan|undefined;
 if(process.env[HEAP_RAISE_MARKER]===undefined){try{heapPlan=await opsHeapPlan(argv);}catch{heapPlan=undefined;/* the command reports the problem itself */}}
 raiseHeapAtStart(argv,()=>heapPlan);
}
