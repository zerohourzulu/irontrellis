/** MEM-01 D15(c) (Coordinator rulings 20261118T051837Z item 2; MEASURE-05 ruling 3): snapshot, verify and inspect run with
 * a bounded young generation (--max-semi-space-size=8) and a libuv pool of 16 threads. The ops CLI entry applies both by
 * re-executing its own process image with process.execve before the command reads any input: same pid, arguments,
 * environment and standard streams; nothing stays resident. The operator's own --max-semi-space-size (node options or
 * NODE_OPTIONS) and UV_THREADPOOL_SIZE win. A private marker stops a second re-exec; a marker set by the environment without
 * the flag leaves the bound off. Where process.execve is missing or unusable (Windows, older Node), or an operator preload is
 * present, the command runs in-process without the bound. The result's "youngGenerationBound" says which (below).
 * Coordinator ruling on RSS-GAP-02: the same re-exec also gives V8 --heap-growing-percent=30, a fixed old-generation growing
 * factor of 1.3, unless the operator gave the flag on the node command line (Node refuses it in NODE_OPTIONS) or a probe of
 * the re-exec target shows that it refuses the flag. It is not an operator setting. The result's "oldGenerationGrowth" says
 * which. */
import {spawnSync} from 'node:child_process';
// SPEC-HEAP-SELF-RAISE-05 R30: the generic restart-in-place helpers live in core, shared with the heap step; moved, not copied.
import {execPathExecutable,execveHidingWarning,isV8Option,nodeOptionsTokens,processExecve,startupHook,startupSnapshot,stopsOnContradictoryFlags as stopsOnContradictoryFlagsOf,v8BoolStates,v8SizeFlag} from '@ramex-labs/irontrellis/internal-memory/start-reexec';
export const YOUNG_GENERATION_MARKER='IRONTRELLIS_OPS_YOUNG_GENERATION';
/** The private marker for the old-generation growth decision of a re-exec, "<kind>:<pid>" (below). */
export const OLD_GENERATION_GROWTH_MARKER='IRONTRELLIS_OPS_OLD_GENERATION_GROWTH';
const isFlag=(t:string)=>isV8Option(t,'max-semi-space-size');
/** Review 3A-02 finding 8: the startup settings, read once when this module is evaluated (the ops CLI's first module), so a
 * later edit of the environment never changes the readout. A hook that ran before this module (below) may already have
 * edited NODE_OPTIONS; then only the command line is read. execNodeOptions: NODE_OPTIONS as the image was started with
 * (above), undefined where that cannot be read. */
const startup=Object.freeze({...startupSnapshot(),marker:process.env[YOUNG_GENERATION_MARKER],growthMarker:process.env[OLD_GENERATION_GROWTH_MARKER]});
/** 3A item 9 and review 3A-02 finding 7: an operator preload or loader (-r/--require, --import, --loader/--experimental-loader,
 * in any spelling Node accepts) or a startup configuration that can carry them (--experimental-config-file,
 * --experimental-default-config-file, --env-file, --env-file-if-exists), in execArgv or NODE_OPTIONS, has already run in
 * this image; a re-exec would run it twice, so the command then runs in-process and the bound is reported as not applied.
 * A --require preload recorded by Node at startup counts even when NODE_OPTIONS no longer names it, and on Linux so does any
 * preload in NODE_OPTIONS as the image was started with (an --import that rewrote it before this module ran). */
const hooks=():'preload'|'config'|undefined=>startupHook(startup);
/** 3A item 10 public readout (Coordinator ruling, 18 Nov 2026): the "youngGenerationBound" key of the snapshot, verify and
 * inspect results, always present, one of exactly three forms:
 *   "applied:<n>"          the ops CLI re-executed this image with --max-semi-space-size=<n> (n is 8);
 *   "operator:<value>"     the operator gave --max-semi-space-size; <value> is the number V8 uses, as V8 reads it
 *                          (v8SizeFlag: "0016" is 16, a refused value keeps the earlier one or V8's default 0; an explicit
 *                          0 keeps V8's default young generation, measured on Node 24.19.0). A value given only in
 *                          NODE_OPTIONS counts only where its origin is verified: read from the exec-time environment
 *                          (Linux), or this image is the ops CLI's own re-exec (it passed NODE_OPTIONS itself);
 *                          otherwise the readout is "not applied:" with the unverifiable reason, never a guessed value;
 *   "not applied:<reason>" the CLI applied no bound and no operator value is confirmed, with one of the reasons in
 *                          YOUNG_GENERATION_NOT_APPLIED, or an option that overrides both is on (gcScheduleOverride:
 *                          "<option> overrides it; V8 uses <n>").
 * Deterministic for a given invocation (same argv, execArgv and environment give the same value; D42). Documented in
 * packages/mcp-gateway/docs/OPERATIONS.md ("Young-generation bound"). */
export const YOUNG_GENERATION_NOT_APPLIED=Object.freeze({
 preload:'operator preload present; set --max-semi-space-size=8 on the node command line',
 config:'operator startup configuration present; set --max-semi-space-size=8 on the node command line',
 reexec:'re-exec unavailable; set --max-semi-space-size=8',
 contradictory:'the operator asked V8 to stop on contradictory flags, so IronTrellis adds none of its own',
 marker:'marker set without the flag; set --max-semi-space-size=8',
 unverifiable:'original NODE_OPTIONS unverifiable; set --max-semi-space-size=8 on the node command line',
 direct:'not started by the ops CLI',
} as const);
export type YoungGenerationBound=`applied:${string}`|`operator:${string}`|`not applied:${string}`;
/** V8 options that fix the young generation or the old-generation growth through an implication. V8 applies an implication
 * after it has read every option, over any value given on the command line, the CLI's own included: with
 * --predictable-gc-schedule, "--max-semi-space-size=8 --heap-growing-percent=45" still leaves V8 at 4 and 30. Measured with
 * V8's --print-flag-values on Node 24.19.0, every V8 option tried alone, before and after explicit values; these are the only
 * ones that change either value:
 *   --predictable-gc-schedule  max_semi_space_size 4, heap_growing_percent 30;
 *   --optimize-for-size, --lite-mode (which implies it) and --stress-compaction  max_semi_space_size 1.
 * Two of them that imply different values end V8 at startup ("Cycle in flag implications") before any script runs. Node
 * refuses all four in NODE_OPTIONS (exit 9), so only the command line counts. ops-gc-schedule-override.test.mjs compares the
 * readouts with V8's own values in the command's process image on every run. */
const GC_SCHEDULE_OVERRIDES=Object.freeze([
 {name:'predictable-gc-schedule',semiSpace:'4',growth:'30'},
 {name:'optimize-for-size',semiSpace:'1'},
 {name:'lite-mode',semiSpace:'1'},
 {name:'stress-compaction',semiSpace:'1'},
] as const);
/** When an option above is on, the readout names it and the value V8 uses: "not applied:<option> overrides it; V8 uses <n>"
 * (neither the CLI's value nor the operator's is in effect). Two that imply different values cannot reach this module (V8
 * stops first); should they, the value is reported as unverifiable rather than guessed. */
const gcScheduleOverride=(value:'semiSpace'|'growth'):string|undefined=>{
 const on=v8BoolStates(startup.execArgv,GC_SCHEDULE_OVERRIDES.map(o=>o.name));
 const active=GC_SCHEDULE_OVERRIDES.flatMap(o=>{const v=(o as {semiSpace:string,growth?:string})[value];return on.get(o.name)===true&&v!==undefined?[{name:'--'+o.name,v}]:[];});
 if(active.length===0)return undefined;
 const names=active.map(o=>o.name).join(', '),values=new Set(active.map(o=>o.v));
 return values.size===1?`${names} ${active.length===1?'overrides':'override'} it; V8 uses ${active[0]!.v}`:`${names} override it with different values; the value V8 uses is unverifiable`;
};
/** Why this image runs without the bound, when the re-exec step returned without replacing it. */
let notApplied:string|undefined;
/** Coordinator ruling on RSS-GAP-02: the fixed value the re-exec gives V8 as --heap-growing-percent (factor 1.3). Fixed, not
 * an operator setting. */
export const OLD_GENERATION_GROWTH_PERCENT=30;
/** Slice-A review High 2 (Coordinator ruling: an exec-time probe of the exact re-exec target). Node refuses a V8 flag it does
 * not know with exit 9 before any script runs, and a re-exec cannot be taken back; a version check could not tell the
 * executable's own answer (a target that refuses the flag can report an accepted version). So, on the re-exec route only,
 * just before execve, the CLI runs the target once with the V8 flags it is about to add and "-e 0": stdio ignored (no byte
 * reaches the command's stdout or stderr), NODE_OPTIONS removed from the probe's environment (no operator preload or
 * --require runs twice), killed after OLD_GENERATION_GROWTH_PROBE_TIMEOUT_MS. Exit 0: the flag is added ("applied:30").
 * Any other exit, a signal or the timeout: the re-exec goes ahead without it ("not applied:unsupported by this Node (<the
 * target's version>)"). A probe that cannot start the target at all means the execve would fail too (a failed execve ends
 * the process), so the command then runs in-process ("re-exec unavailable"). The target could change between probe and
 * execve; that window is accepted (ruling). Cost: one start of the target, measured in OPERATIONS.md. */
export const OLD_GENERATION_GROWTH_PROBE_TIMEOUT_MS=2000;
type GrowthProbe='accepted'|'refused'|'timeout'|'spawn-error';
function probeGrowthFlag(flags:readonly string[]):GrowthProbe{
 const env:Record<string,string|undefined>={...process.env};delete env.NODE_OPTIONS;
 let r;
 try{r=spawnSync(process.execPath,[...flags,'-e','0'],{stdio:'ignore',env,timeout:OLD_GENERATION_GROWTH_PROBE_TIMEOUT_MS,killSignal:'SIGKILL',windowsHide:true});}
 catch{return 'spawn-error';}
 if(r.error!==undefined)return (r.error as NodeJS.ErrnoException).code==='ETIMEDOUT'?'timeout':'spawn-error';
 return r.status===0&&r.signal===null?'accepted':'refused';
}
/** The public readout "oldGenerationGrowth" (Coordinator ruling on RSS-GAP-02) of the snapshot, verify and inspect results,
 * always present, next to youngGenerationBound and in the same three forms:
 *   "applied:<n>"          the ops CLI re-executed this image with --heap-growing-percent=<n> (n is 30);
 *   "operator:<value>"     the operator put --heap-growing-percent on the node command line, in any spelling V8 accepts
 *                          (NODE_OPTIONS cannot carry it: Node refuses it there with exit 9); <value> is the integer V8
 *                          uses (v8IntFlag), and the CLI never adds its own;
 *   "not applied:<reason>" neither, with one of the reasons in OLD_GENERATION_GROWTH_NOT_APPLIED, or an option that
 *                          overrides both is on (gcScheduleOverride: "--predictable-gc-schedule overrides it; V8 uses 30").
 * Deterministic for a given invocation on a given Node (D42). Documented in packages/mcp-gateway/docs/OPERATIONS.md
 * ("Old-generation growth"). */
export const OLD_GENERATION_GROWTH_NOT_APPLIED=Object.freeze({
 preload:'operator preload present; set --heap-growing-percent=30 on the node command line',
 config:'operator startup configuration present; set --heap-growing-percent=30 on the node command line',
 reexec:'re-exec unavailable; set --heap-growing-percent=30 on the node command line',
 contradictory:'the operator asked V8 to stop on contradictory flags, so IronTrellis adds none of its own',
 marker:'marker set without the flag; set --heap-growing-percent=30 on the node command line',
 operator:'operator route does not add it (--max-semi-space-size and UV_THREADPOOL_SIZE given); set --heap-growing-percent=30 on the node command line',
 unsupported:'unsupported by this Node', // followed by " (<version>)" in the readout
 direct:'not started by the ops CLI',
} as const);
export type OldGenerationGrowth=`applied:${string}`|`operator:${string}`|`not applied:${string}`;
/** Why this image runs without the CLI's growth flag, when the re-exec step returned without replacing it. */
let growthNotApplied:string|undefined;
/** The integer V8 stores for an int flag given as text (slice-A review High 1): V8 parses it with strtol (base 10, leading
 * C whitespace and one sign allowed, nothing after the digits; an empty value is 0), which saturates at the 64-bit long
 * range, then keeps the low 32 bits as a signed int. So "" is 0, "4294967326" is 30 and "99999999999999999999" is -1 (checked
 * against V8's own --print-flag-values; ops-growth-operator-spellings.test.mjs compares them on every run). Undefined for text V8 refuses (Node then exits 9 before
 * any script runs, so the CLI never sees it). */
const v8IntFlag=(text:string):number|undefined=>{
 if(text==='')return 0;
 const m=/^[ \t\n\v\f\r]*([+-]?\d+)$/.exec(text);if(m===null)return undefined;
 const min=-(2n**63n),max=2n**63n-1n;let v=BigInt(m[1]!);if(v<min)v=min;if(v>max)v=max;return Number(BigInt.asIntN(32,v));
};
/** The operator's --heap-growing-percent on the node command line, in any spelling V8 accepts (isV8Option): present when any
 * is given (the CLI then never adds its own), with the value V8 uses, the last one given, as V8 reads it. Node refuses the
 * flag in NODE_OPTIONS, so only the command line is read. */
const growthFlag=():string|undefined=>{let found:string|undefined;const a=startup.execArgv;
 for(let i=0;i<a.length;i++){const t=a[i]!;if(!isV8Option(t,'heap-growing-percent'))continue;const at=t.indexOf('=');const text=at>=0?t.slice(at+1):(a[++i]??'');
  const value=v8IntFlag(text);found=value===undefined?text:String(value);}
 return found;};
/** The growth decision of the re-exec that produced this image, in OLD_GENERATION_GROWTH_MARKER as "<kind>:<pid>": "applied"
 * (the CLI added the flag), "operator" (the operator's flag was kept) or "unsupported" (the probe of the target did not
 * accept it). */
type GrowthKind='applied'|'operator'|'unsupported';
const ownGrowthMarker=(kind:GrowthKind)=>kind+':'+process.pid;
/** The old-generation growth in effect in this image. */
export function oldGenerationGrowth():OldGenerationGrowth{
 const g=growthFlag(),own=startup.marker===ownMarker('1')||startup.marker===ownMarker('pool'),override=gcScheduleOverride('growth');
 if(own&&startup.growthMarker===ownGrowthMarker('applied')&&g!==undefined)return override===undefined?`applied:${g}`:`not applied:${override}`;
 if(own&&startup.growthMarker===ownGrowthMarker('unsupported'))return `not applied:${OLD_GENERATION_GROWTH_NOT_APPLIED.unsupported} (${process.version})`;
 if(g!==undefined)return override===undefined?`operator:${g}`:`not applied:${override}`;
 if(own)return `not applied:${OLD_GENERATION_GROWTH_NOT_APPLIED.marker}`; // the CLI's own image without its growth marker
 return `not applied:${growthNotApplied??OLD_GENERATION_GROWTH_NOT_APPLIED.direct}`;
}
/** The --max-semi-space-size value V8 uses: the last one V8 accepts (v8SizeFlag), NODE_OPTIONS first, then the command line,
 * V8's default 0 when every one given was refused; fromNodeOptions when the value in effect came from NODE_OPTIONS.
 * NODE_OPTIONS is the exec-time value where it can be read (Linux), else the value seen when this module ran. With a hook
 * present, NODE_OPTIONS is not read (the hook may have edited it before this module ran). */
const semiSpace=():{value:string,fromNodeOptions:boolean}|undefined=>{let found:{value:string,fromNodeOptions:boolean}|undefined;
 const sources:[readonly string[],boolean][]=hooks()===undefined?[[nodeOptionsTokens(startup.execNodeOptions??startup.nodeOptions),true],[startup.execArgv,false]]:[[startup.execArgv,false]];
 for(const [tokens,fromNodeOptions] of sources)for(let i=0;i<tokens.length;i++){const t=tokens[i]!;if(!isFlag(t))continue;const at=t.indexOf('=');const text=at>=0?t.slice(at+1):tokens[++i];
  if(text===undefined){found=undefined;continue;}
  const value=v8SizeFlag(text);found=value==='kept'?found??{value:'0',fromNodeOptions}:{value:value??text,fromNodeOptions};}
 return found;};
/** The private marker the ops CLI sets for the image it re-executes: "<kind>:<pid>" (the image keeps the pid), kind "1"
 * when it added its own flag and "pool" when it re-executed for the libuv pool alone. An inherited marker never matches. */
const ownMarker=(kind:'1'|'pool')=>kind+':'+process.pid;
/** The bound in effect in this image (3A items 9 and 10; review 3A-02 findings 7 and 8). */
export function youngGenerationBound():YoungGenerationBound{
 const s=semiSpace();
 if(s!==undefined){
  const override=gcScheduleOverride('semiSpace');
  if(startup.marker===ownMarker('1'))return override===undefined?`applied:${s.value}`:`not applied:${override}`;
  // A value from NODE_OPTIONS alone is the operator's only where its origin is verified (VERIFY-3A-03 finding 8, --import
  // variant): read at exec (Linux), or this image is the CLI's own re-exec, which passed the NODE_OPTIONS it had read.
  if(s.fromNodeOptions&&startup.execNodeOptions===undefined&&startup.marker!==ownMarker('pool'))return `not applied:${YOUNG_GENERATION_NOT_APPLIED.unverifiable}`;
  return override===undefined?`operator:${s.value}`:`not applied:${override}`;
 }
 return `not applied:${notApplied??YOUNG_GENERATION_NOT_APPLIED.direct}`;
}
/** Coordinator item (11), the narrow fix: V8's --exit-on-contradictory-flags and --abort-on-contradictory-flags end a process
 * whose flags contradict one another, including through an implication the CLI does not model (for example
 * --predictable-gc-schedule implies a 4 MiB semi-space, against the CLI's 8; with --exit-on-contradictory-flags the
 * restarted process then exits 0 with no output). When the operator's own flags turn either on, the CLI adds no V8 flag of its
 * own: it does not restart, and both readouts give the reason. Every spelling V8 accepts counts (one or two dashes, '_' or '-'),
 * and so do its negations ("no" or "no-" before the name), the last one given winning, as in V8. Read from the command line
 * and from NODE_OPTIONS where readable (Node refuses both options there, exit 9, so only the command line matters today). */
const stopsOnContradictoryFlags=():boolean=>stopsOnContradictoryFlagsOf(startup);
/** Called by the ops CLI entry before anything else runs. Returns only when no re-exec happens. */
export function reexecWithYoungGenerationBound(argv:readonly string[]):void{
 const command=argv[2];if(command!=='snapshot'&&command!=='verify'&&command!=='inspect')return;
 if(startup.marker!==undefined){if(startup.marker!==ownMarker('1')&&startup.marker!==ownMarker('pool')){notApplied=YOUNG_GENERATION_NOT_APPLIED.marker;growthNotApplied=OLD_GENERATION_GROWTH_NOT_APPLIED.marker;}return;}
 if(stopsOnContradictoryFlags()){notApplied=YOUNG_GENERATION_NOT_APPLIED.contradictory;growthNotApplied=OLD_GENERATION_GROWTH_NOT_APPLIED.contradictory;return;}
 const flag=semiSpace()!==undefined,pool=process.env.UV_THREADPOOL_SIZE!==undefined;if(flag&&pool){growthNotApplied=OLD_GENERATION_GROWTH_NOT_APPLIED.operator;return;}
 const hook=hooks();if(hook!==undefined){notApplied=YOUNG_GENERATION_NOT_APPLIED[hook];growthNotApplied=OLD_GENERATION_GROWTH_NOT_APPLIED[hook];return;}
 const execve=processExecve();if(execve===undefined){notApplied=YOUNG_GENERATION_NOT_APPLIED.reexec;growthNotApplied=OLD_GENERATION_GROWTH_NOT_APPLIED.reexec;return;}
 // A failed execve system call ends the process (Node prints and aborts), so the runtime image is checked first.
 if(!execPathExecutable()){notApplied=YOUNG_GENERATION_NOT_APPLIED.reexec;growthNotApplied=OLD_GENERATION_GROWTH_NOT_APPLIED.reexec;return;}
 // The growth flag: the operator's is kept as given; otherwise the CLI adds its own only when the probe of the target with
 // the flags it is about to add exits 0 (a refused flag would end the new image with exit 9).
 const added=flag?[]:['--max-semi-space-size=8'],growthArg='--heap-growing-percent='+OLD_GENERATION_GROWTH_PERCENT;
 let growth:GrowthKind='operator';
 if(growthFlag()===undefined){const probe=probeGrowthFlag([...added,growthArg]);
  // Coordinator item (9): a plain reason naming the executable the probe could not start.
  if(probe==='spawn-error'){const why=`re-exec unavailable: the probe could not start ${process.execPath}`;notApplied=why+'; set --max-semi-space-size=8';growthNotApplied=why+'; set --heap-growing-percent=30 on the node command line';return;}
  growth=probe==='accepted'?'applied':'unsupported';}
 const args=[process.execPath,...process.execArgv,...added,...(growth==='applied'?[growthArg]:[]),...argv.slice(1)];
 const env={...process.env,[YOUNG_GENERATION_MARKER]:ownMarker(flag?'pool':'1'),[OLD_GENERATION_GROWTH_MARKER]:ownGrowthMarker(growth),...(pool?{}:{UV_THREADPOOL_SIZE:'16'})};
 // process.execve is experimental on Node 24: its ExperimentalWarning never reaches stderr (execveHidingWarning). It returns
 // only when execve threw (unavailable here, for example Windows): in-process, without the bound.
 execveHidingWarning(execve,process.execPath,args,env);notApplied=YOUNG_GENERATION_NOT_APPLIED.reexec;growthNotApplied=OLD_GENERATION_GROWTH_NOT_APPLIED.reexec;
}
