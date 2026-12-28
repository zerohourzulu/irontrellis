import {assertSynchronous} from './access-http-guard.mjs';
import {createHash} from 'node:crypto';
import {check} from './data.js';
import {countStrangerRefusal} from './operator-refusals.js';
export const MAX_BODY=32768,MAX_RESPONSE=262144;
export const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
export const json=(status,value,headers={})=>new Response(JSON.stringify(value),{status,headers:{'content-type':'application/json','cache-control':'no-store',...headers}});
export const challenge=(metadata,code='invalid_token')=>json(code==='insufficient_scope'?403:401,{error:code},{'www-authenticate':`Bearer resource_metadata="${metadata}", scope="mcp:access", error="${code}"`});
export function resource(value,{test=false}={}){
 const url=new URL(value);check(url.href===value&&!url.username&&!url.password&&!url.search&&!url.hash&&url.pathname==='/mcp');
 check(url.protocol==='https:'||(test&&url.protocol==='http:'&&url.hostname==='127.0.0.1'));return url;
}
/** The request went out, but its answer was lost or must be withheld. It may have been carried out, so the answer never reads as a plain refusal. */
export class AnswerLost extends Error{constructor(late=false){super('ANSWER_LOST');this.late=late;}}
const ANSWER_LOST_TEXT='The request was sent on, but its answer was lost or cannot be shown. It is unknown whether it was carried out. Look it up before you send it again: with irontrellis_status for an exactly-once job, otherwise at the provider.';
/** On the private hop only: the backend says that nothing was sent on, or that the gateway recognises the same job when it comes again
 * (exactly-once). The router believes exactly this value, from its backend alone, and never passes it on. */
export const RESEND_HEADER='irontrellis-resend',RESEND_RECOGNISED='recognised';
export const metadataUrl=value=>new URL('/.well-known/oauth-protected-resource/mcp',value).href;
export function boundary(req,canonical,{privateHop=false}={}){
 const seen=new Set();
 for(let i=0;i<req.rawHeaders.length;i+=2){const key=req.rawHeaders[i].toLowerCase();check(!seen.has(key),'INVALID_HEADERS');seen.add(key);}
 check(req.headers.host===canonical.host,'INVALID_HOST');
 check(req.headers.origin===undefined||req.headers.origin===canonical.origin,'INVALID_ORIGIN');
 check(req.headers['transfer-encoding']===undefined,'INVALID_HEADERS');
 check(typeof req.url==='string'&&req.url.startsWith('/')&&!req.url.startsWith('//')&&!req.url.includes('?')&&!req.url.includes('#')&&!req.url.includes('%'),'INVALID_PATH');
 if(req.socket.encrypted&&req.socket.servername)check(req.socket.servername===canonical.hostname||privateHop,'INVALID_HOST');
 // Ingress forwarding and identity headers are stripped: none survives selectedHeaders.
 if(!privateHop)check(req.headers['irontrellis-request-assertion']===undefined,'INVALID_HEADERS');
}
export const selectedHeaders=req=>Object.fromEntries(['accept','content-type','mcp-protocol-version','mcp-method','mcp-name','origin'].filter(k=>typeof req.headers[k]==='string').map(k=>[k,req.headers[k]]));
export function bodyHeaders(req){
 check(req.method==='POST','METHOD_NOT_ALLOWED');
 check(/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(req.headers['content-type']??''),'CONTENT_TYPE');
 check(req.headers['content-encoding']===undefined,'CONTENT_TYPE');
 check(req.headers['content-length']===undefined||/^\d+$/.test(req.headers['content-length']),'INVALID_HEADERS');
 check(Number(req.headers['content-length']??0)<=MAX_BODY,'REQUEST_LIMIT');
}
export async function body(req,guard=()=>{}){
 assertSynchronous(guard);const chunks=[];let size=0;
 const timer=setTimeout(()=>req.destroy(),3000);timer.unref();
 try{for await(const chunk of req){assertSynchronous(guard);size+=chunk.length;check(size<=MAX_BODY,'REQUEST_LIMIT');chunks.push(chunk);}assertSynchronous(guard);return Buffer.concat(chunks);}
 finally{clearTimeout(timer);}
}
export async function send(res,response,guard=()=>{}){
 const reader=response.body?.getReader(),chunks=[];let size=0;
 assertSynchronous(guard);if(reader)try{while(true){const {value,done}=await reader.read().catch(()=>{throw new AnswerLost();});assertSynchronous(guard);if(done)break;size+=value.length;if(size>MAX_RESPONSE)throw new AnswerLost();chunks.push(value);}}
 catch(error){await reader.cancel().catch(()=>{});throw error;}
 assertSynchronous(guard);if(res.destroyed)return;
 res.writeHead(response.status,{...Object.fromEntries(response.headers),'cache-control':'no-store','x-content-type-options':'nosniff'});res.end(Buffer.concat(chunks));
}
export const failure=(error,metadata)=>{
 if(error instanceof AnswerLost)return json(error.late?504:502,{error:'outcome_unknown',message:ANSWER_LOST_TEXT});
 const code=error?.code;
 if(code==='ACCESS_NOT_CURRENT'||code==='INSUFFICIENT_SCOPE')return challenge(metadata,code==='INSUFFICIENT_SCOPE'?'insufficient_scope':'invalid_token');
 if(code==='INVALID_HOST'||code==='INVALID_ORIGIN')return json(403,{error:'invalid_request'});
 if(code==='METHOD_NOT_ALLOWED')return json(405,{error:'method_not_allowed'},{allow:'POST'});
 if(code==='CONTENT_TYPE')return json(415,{error:'content_type'});
 if(code==='REQUEST_LIMIT')return json(413,{error:'request_limit'});
 if(code==='RATE_LIMIT')return json(429,{error:'rate_limit'},{'retry-after':'12'});
 return json(400,{error:'invalid_request'});
};
/** f25 P7: the closed code a transport refusal is counted under (its status, and the challenge's own error). */
export const transportCode=(status,authenticate='')=>status===401?'ACCESS_NOT_CURRENT':status===403?(/insufficient_scope/.test(authenticate)?'INSUFFICIENT_SCOPE':'INVALID_REQUEST'):status===404?'NOT_FOUND':
 status===405?'METHOD_NOT_ALLOWED':status===413?'REQUEST_LIMIT':status===415?'CONTENT_TYPE':status===429?'RATE_LIMIT':status===503?'BUSY':status===502||status===504?'OUTCOME_UNKNOWN':'INVALID_REQUEST';
/** `counter` (f25 P7): the transport's refusals are counted only, never written one by one, after each reply is sent.
 * With `mark` (the backend of the private hop) an answer carries the mark only where the handler, or a refusal before the call, says so. */
export function listener(handle,metadata,counter,{mark=false}={}){
 const marked=(response,resend)=>{if(mark&&resend===true)response.headers.set(RESEND_HEADER,RESEND_RECOGNISED);return response;};
 let active=0,closing=false;
 return {async request(req,res){
  if(closing||active>=8){res.writeHead(503,{'connection':'close'});res.end();countStrangerRefusal(counter,'BUSY');return;}
  active++;
  try{const {response,guard,resend}=await handle(req);await send(res,marked(response,resend),guard);if(response.status>=400)countStrangerRefusal(counter,transportCode(response.status,response.headers.get('www-authenticate')??''));}
  catch(error){if(!res.headersSent&&!res.destroyed){const refused=marked(failure(error,metadata()),!(error instanceof AnswerLost));await send(res,refused).catch(()=>res.destroy());countStrangerRefusal(counter,transportCode(refused.status,refused.headers.get('www-authenticate')??''));}else res.destroy();}
  finally{active--;}
 },close(){closing=true;}};
}
export const serverOptions={maxHeaderSize:16384,requestTimeout:10000,headersTimeout:10000,keepAliveTimeout:1000};
export async function listen(server,{port=0,host='127.0.0.1',counter}={}){
 check(Number.isInteger(port)&&port>=0&&port<=65535);server.maxConnections=32;
 server.on('clientError',(_error,socket)=>{socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');countStrangerRefusal(counter,'INVALID_REQUEST');});
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(port,host,()=>{server.removeListener('error',reject);resolve();});});
}
export async function stop(server){server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
export function limiter(now){
 const buckets=new Map();let last=0;
 return (binding,parsed)=>{const at=now();check(Number.isSafeInteger(at)&&at>=last,'ACCESS_NOT_CURRENT');last=at;
  const mutation=parsed.method==='tools/call'&&!['irontrellis_status','irontrellis_why','irontrellis_recover'].includes(parsed.params?.name)||parsed.method==='tasks/cancel';
  for(const kind of mutation?['request','mutation']:['request']){
   const key=binding.id+':'+kind,capacity=kind==='request'?5:1,period=kind==='request'?2000:12000;
   const previous=buckets.get(key)??{tokens:capacity,at};const tokens=Math.min(capacity,previous.tokens+(at-previous.at)/period);
   check(tokens>=1,'RATE_LIMIT');buckets.set(key,{tokens:tokens-1,at});
  }
 };
}
