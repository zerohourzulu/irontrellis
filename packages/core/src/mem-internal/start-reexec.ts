/** MEM-01 D15(c) and SPEC-HEAP-SELF-RAISE-05 (R30, 4.1): the generic parts of a restart in place with process.execve, shared by
 * the gateway's operations command (mcp-gateway/src/young-generation.ts, which keeps its own markers, readouts, probe and
 * decision) and the heap step (heap-start.ts). Moved, not copied, from young-generation.ts; the behavior is unchanged. This
 * module imports only Node built-ins, so an entry that imports it first still runs it before any other module of the
 * command is evaluated. */
import {accessSync,closeSync,constants,openSync,readSync} from 'node:fs';
/** Node accepts '_' for '-' inside a long option name (--experimental_loader is --experimental-loader). */
export const optionName=(t:string):string=>{if(!t.startsWith('-'))return t;const at=t.indexOf('='),name=at<0?t:t.slice(0,at);return name.startsWith('--')?'--'+name.slice(2).replace(/_/g,'-'):name;};
/** Slice-A review High 1: a V8 option in every spelling V8 accepts. Node hands an option it does not know to V8, and V8 takes
 * one or two leading dashes and '_' or '-' anywhere in the name: -heap-growing-percent=45, -heap_growing_percent=45 and
 * --heap_growing-percent=45 all set heap_growing_percent (V8's --print-flag-values, Node 24.19.0). name is in '-' form. */
export const isV8Option=(t:string,name:string):boolean=>{const m=/^--?([^=-][^=]*)(?:=|$)/s.exec(t);return m!==null&&m[1]!.replace(/_/g,'-')===name;};
/** NODE_OPTIONS split into whole tokens as Node splits it (src/node_options.cc, ParseNodeOptionsEnvVar; Astra 20261118T111439Z):
 * tokens are separated by spaces only; a double quote toggles quoting anywhere in a token and is dropped; inside quotes a
 * backslash takes the next character literally. So '"--max-semi-space-size=16"' is the operator's flag, as Node applies it. */
export const nodeOptionsTokens=(s:string):string[]=>{const out:string[]=[];let quoted=false,start=true;for(let i=0;i<s.length;i++){let c=s[i]!;
 if(c==='\\'&&quoted){if(i+1===s.length)break;c=s[++i]!;}else if(c===' '&&!quoted){start=true;continue;}else if(c==='"'){quoted=!quoted;continue;}
 if(start){out.push(c);start=false;}else out[out.length-1]+=c;}return out;};
/** Node's own record of the --require preloads it loaded at startup (command line and NODE_OPTIONS): the read-only alias
 * process._preload_modules, which Node sets from its parsed options before any preload runs. A preload that then rewrites
 * NODE_OPTIONS (for example for its children) does not change it, so the preload is still seen. Absent: none recorded. */
export const startupPreloads=():readonly string[]=>{const v=(process as unknown as {_preload_modules?:unknown})._preload_modules;return Object.freeze(Array.isArray(v)?v.map(String):[]);};
/** VERIFY-3A-03 finding 8, --import variant (Coordinator ruling): NODE_OPTIONS as this process image was started with, the
 * value Node parsed, from the environment the kernel recorded at exec (Linux: /proc/self/environ). An --import preload given
 * only in NODE_OPTIONS leaves no in-process record (Node 24.19.0), so when it rewrites process.env.NODE_OPTIONS before this
 * module runs, only this read still sees it. Only the NODE_OPTIONS entry is decoded; no other entry is decoded, kept, logged
 * or reported. Slice-A review Medium 6: the file is read with readSync into buffers this function allocates (Buffer.alloc:
 * each its own backing store, never the shared pool; doubled up to ENVIRON_READ_LIMIT as needed), not readFileSync, whose
 * unknown-size path (proc files report size 0) left copies of every entry in pooled scratch. Entries are matched as bytes
 * (no string is made from any other entry), every buffer is zeroed and the descriptor closed on every return and failure.
 * '' when the image started without NODE_OPTIONS; undefined where it cannot be read (not Linux, unreadable, a read failure,
 * empty, or over the limit): the origin of NODE_OPTIONS is then unverifiable. */
const ENVIRON_READ_LIMIT=16*1024*1024;
export const execNodeOptions=():string|undefined=>{
 if(process.platform!=='linux')return undefined;
 let fd:number;try{fd=openSync('/proc/self/environ',constants.O_RDONLY|(constants.O_NONBLOCK??0));}catch{return undefined;} // never waits on a FIFO
 const buffers:Buffer[]=[];
 try{
  let block=Buffer.alloc(64*1024),length=0;buffers.push(block);
  for(;;){
   if(length===block.length){if(block.length>=ENVIRON_READ_LIMIT)return undefined;const next=Buffer.alloc(block.length*2);buffers.push(next);block.copy(next,0,0,length);block.fill(0);block=next;}
   const n=readSync(fd,block,length,block.length-length,null);if(n===0)break;length+=n;
  }
  if(length===0)return undefined;
  const key=Buffer.from('NODE_OPTIONS=');
  for(let at=0;at<length;){let end=block.indexOf(0,at);if(end<0||end>length)end=length;
   if(end-at>=key.length&&block.compare(key,0,key.length,at,at+key.length)===0)return block.toString('utf8',at+key.length,end);at=end+1;}
  return '';
 }catch{return undefined;}
 finally{for(const b of buffers)b.fill(0);try{closeSync(fd);}catch{/* already closed */}}
};
/** The start-up settings of this process image. */
export type StartupSnapshot=Readonly<{execArgv:readonly string[];nodeOptions:string;execNodeOptions:string|undefined;preloads:readonly string[]}>;
let snapshot:StartupSnapshot|undefined;
/** Review 3A-02 finding 8: the startup settings, read once in this process and frozen, so a later edit of the environment never
 * changes a readout. The gateway's start module takes it when it is evaluated (its first module); the heap step takes it only
 * when it gets past its cheap path (heap-start.ts S4), so an ordinary run reads nothing. A hook that ran before may already
 * have edited NODE_OPTIONS; then only the command line is read. execNodeOptions: NODE_OPTIONS as the image was started with
 * (above), undefined where that cannot be read. */
export const startupSnapshot=():StartupSnapshot=>snapshot??=Object.freeze({execArgv:Object.freeze([...process.execArgv]),nodeOptions:process.env.NODE_OPTIONS??'',execNodeOptions:execNodeOptions(),preloads:startupPreloads()});
/** 3A item 9 and review 3A-02 finding 7: an operator preload or loader (-r/--require, --import, --loader/--experimental-loader,
 * in any spelling Node accepts) or a startup configuration that can carry them (--experimental-config-file,
 * --experimental-default-config-file, --env-file, --env-file-if-exists), in execArgv or NODE_OPTIONS, has already run in
 * this image; a re-exec would run it twice, so the command then runs in-process. A --require preload recorded by Node at
 * startup counts even when NODE_OPTIONS no longer names it, and on Linux so does any preload in NODE_OPTIONS as the image was
 * started with (an --import that rewrote it before this module ran). */
const PRELOADS=new Set(['-r','--require','--import','--loader','--experimental-loader']);
const CONFIGS=new Set(['--experimental-config-file','--experimental-default-config-file','--env-file','--env-file-if-exists']);
export const startupHook=(startup:StartupSnapshot):'preload'|'config'|undefined=>{let found:'preload'|'config'|undefined;for(const t of [...startup.execArgv,...nodeOptionsTokens(startup.nodeOptions),...nodeOptionsTokens(startup.execNodeOptions??'')]){const n=optionName(t);if(PRELOADS.has(n))return 'preload';if(CONFIGS.has(n))found='config';}return found??(startup.preloads.length>0?'preload':undefined);};
/** A V8 boolean option in every spelling V8 accepts (one or two dashes, '_' or '-'), and its negations ("no" or "no-" before
 * the name): the state of each named option, the last one given winning, as in V8. Absent: not given. */
export const v8BoolStates=(tokens:readonly string[],names:readonly string[]):Map<string,boolean>=>{const state=new Map<string,boolean>();
 for(const t of tokens){const m=/^--?([^=-][^=]*)$/s.exec(t);if(m===null)continue;const name=m[1]!.replace(/_/g,'-');
  for(const f of names){if(name===f)state.set(f,true);else if(name==='no'+f||name==='no-'+f)state.set(f,false);}}
 return state;};
/** Whether an empty size_t flag value is refused here. V8 sets errno to 0, parses the text with strtoll and refuses the value
 * when errno is then set. For an empty text strtoll reads no digits: the BSD libcs (macOS, FreeBSD, OpenBSD) set errno to EINVAL
 * then, so V8 refuses the value, while glibc and musl leave errno at 0, so V8 stores 0 (gate1, Linux glibc, Node 24.19.0: after
 * --max-semi-space-size=16, an empty --max-semi-space-size= makes V8 use 0). */
const EMPTY_SIZE_REFUSED=process.platform==='darwin'||process.platform==='freebsd'||process.platform==='openbsd';
/** What V8 does with a size_t flag given as text, such as --max-semi-space-size: it parses the text with strtoll (base 10,
 * leading C whitespace and one sign allowed, nothing after the digits) and stores the number, written here in V8's own form
 * ("0016", " 16" and "+16" are 16). A negative value or one past the signed 64-bit range is refused with "out of bounds" on
 * stderr while the process goes on, and the flag keeps its earlier value ("kept"; V8's default 0 when there is none). An empty
 * value follows the platform's libc (EMPTY_SIZE_REFUSED): refused and kept on macOS and the BSDs, 0 on Linux. Undefined for
 * other text, which Node refuses with exit 9 before any script runs. Checked against V8's own --print-flag-values (Node
 * 24.19.0, on Linux and macOS); ops-semi-space-spellings.test.mjs compares them on every run. */
export const v8SizeFlag=(text:string):string|'kept'|undefined=>{
 if(text==='')return EMPTY_SIZE_REFUSED?'kept':'0';
 const m=/^[ \t\n\v\f\r]*([+-]?\d+)$/.exec(text);if(m===null)return undefined;
 const v=BigInt(m[1]!);return v<0n||v>2n**63n-1n?'kept':String(v);
};
/** Coordinator item (11), the narrow fix: V8's --exit-on-contradictory-flags and --abort-on-contradictory-flags end a process
 * whose flags contradict one another, including through an implication a restart does not model. When the operator's own
 * flags turn either on, no V8 flag is added and there is no restart. Every spelling V8 accepts counts (one or two dashes, '_'
 * or '-'), and so do its negations ("no" or "no-" before the name), the last one given winning, as in V8. Read from the
 * command line and from NODE_OPTIONS where readable (Node refuses both options there, exit 9, so only the command line matters
 * today). */
const STOP_ON_CONTRADICTION=Object.freeze(['exit-on-contradictory-flags','abort-on-contradictory-flags']);
export const stopsOnContradictoryFlags=(startup:StartupSnapshot):boolean=>[...v8BoolStates([...nodeOptionsTokens(startup.execNodeOptions??startup.nodeOptions),...startup.execArgv],STOP_ON_CONTRADICTION).values()].some(on=>on);
export type Execve=(file:string,args:readonly string[],env:Record<string,string|undefined>)=>never;
/** process.execve when this Node has it (Node 24: experimental; missing on Windows), else undefined. */
export const processExecve=():Execve|undefined=>{const execve=(process as unknown as {execve?:Execve}).execve;return typeof execve==='function'?execve:undefined;};
/** A failed execve system call ends the process (Node prints and aborts), so the runtime image is checked first. */
export const execPathExecutable=():boolean=>{try{accessSync(process.execPath,constants.X_OK);return true;}catch{return false;}};
/** Replaces this process image (process.execve) with the experimental warning hidden: process.execve is experimental on Node
 * 24, and its ExperimentalWarning must never reach stderr (public output unchanged). Returns only when execve threw, with
 * "unavailable" (for example on a platform where it exists but cannot run); the warning hook is restored either way. */
export function execveHidingWarning(execve:Execve,file:string,args:readonly string[],env:Record<string,string|undefined>):'unavailable'{
 const emitWarning=process.emitWarning;
 process.emitWarning=function(this:unknown,warning:string|Error,...rest:unknown[]){const type=typeof rest[0]==='string'?rest[0]:(rest[0] as {type?:unknown}|undefined)?.type;
  if(type==='ExperimentalWarning'&&String(typeof warning==='string'?warning:warning.message).startsWith('process.execve'))return;
  return (emitWarning as (...a:unknown[])=>void).call(process,warning,...rest);} as typeof process.emitWarning;
 try{execve.call(process,file,args,env);}catch{/* unavailable here: the caller runs on in-process */}
 finally{process.emitWarning=emitWarning;}
 return 'unavailable';
}
