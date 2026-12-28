import {assertSynchronous} from './access-http-guard.mjs';
import {sign,verify,randomBytes} from 'node:crypto';
import {readdirSync,lstatSync,renameSync,unlinkSync} from 'node:fs';
import {join} from 'node:path';
import {check,data,exact,privateDirectory,durableCreate,readPrivate,syncDirectory} from './data.js';
import { acquireHostLease, LOCK_FILE, GUARD_FILE } from "./operations-lease.js";
import {parseStrictJson} from './strict-json.js';
import {digest,selectedHeaders} from './http-common.mjs';
import {operatorLine} from './operator-output.js';
const VERSION='irontrellis-private-request/1';
const channel=socket=>{check(socket.encrypted&&socket.authorized,'PRIVATE_CHANNEL_REQUIRED');return socket.exportKeyingMaterial(32,'EXPORTER-IronTrellis-Gateway-v1').toString('base64url');};
export const fingerprint=socket=>digest(socket.getPeerCertificate(true).raw);
function material({resource,method,path,headers,bytes,access,socket,now}){
 const at=now();check(Number.isSafeInteger(at)&&at>=0,'ACCESS_NOT_CURRENT');
 return {version:VERSION,resource,method,path,headers,bodyDigest:digest(bytes),identity:access.identity,expiresAt:access.expiresAt,
  tenant:access.binding.tenant,revision:access.binding.revision,at,nonce:randomBytes(32).toString('base64url'),channel:channel(socket)};
}
export function createRequestAssertion(input,key){
 check(key?.type==='private'&&key.asymmetricKeyType==='ed25519');assertSynchronous(input.access.assertCurrent);
 const bytes=Buffer.from(JSON.stringify(material(input))),signature=sign(null,bytes,key);
 assertSynchronous(input.access.assertCurrent);return bytes.toString('base64url')+'.'+signature.toString('base64url');
}
export function createAssertionVerifier({peerFingerprint,assertionPublicKey,nonceDirectory,resource,now=Date.now,servername}){
 check(/^[a-f0-9]{64}$/.test(peerFingerprint)&&assertionPublicKey?.type==='public'&&assertionPublicKey.asymmetricKeyType==='ed25519');
 const directory=privateDirectory(nonceDirectory),lease=acquireHostLease(directory),floorPath=join(directory,'nonce-clock-floor.json');
 let floor=null,closed=false;
 try{
  let present=true;try{lstatSync(floorPath);}catch(error){if(error?.code==='ENOENT')present=false;else throw error;}
  if(present){const row=exact(readPrivate(floorPath,512),['version','floor']);check(row.version==='irontrellis-nonce-clock-floor/1'&&Number.isSafeInteger(row.floor)&&row.floor>=0,'PRIVATE_NONCE_STATE');floor=row.floor;}
 }catch(error){lease.release();throw error;}
 const assertPeer=socket=>{check(!closed,'PRIVATE_NONCE_STATE');channel(socket);check(fingerprint(socket)===peerFingerprint,'PRIVATE_CHANNEL_REQUIRED');if(servername!==undefined)check(socket.servername===servername,'PRIVATE_CHANNEL_REQUIRED');};
 let last=0,told=false;
 function room(at){
  lease.assertOwned();privateDirectory(directory);
  // MR-229: the takeover guard is a lease name, not a nonce record.
  const names=readdirSync(directory).filter(name=>name!==LOCK_FILE&&name!==GUARD_FILE&&name!=='nonce-clock-floor.json');
  // A stop before the rename below leaves the new floor under its temporary name. It is no nonce record: it stays, and doesn't count.
  const files=names.filter(name=>!/^\.nonce-floor-[0-9a-f]{32}\.tmp$/.test(name));
  if(files.length<names.length&&!told){told=true;operatorLine(`irontrellis-mcp: ${names.length-files.length} unfinished clock-floor file(s) (.nonce-floor-*.tmp) in the nonce directory are ignored; an earlier process stopped while it wrote them.\n`);}
  check(files.length<=100000,'PRIVATE_NONCE_CAPACITY');
  if(files.length<4096)return;
  // Validate every candidate before advancing the floor or deleting anything.
  const expired=[];
  for(const name of files){
   check(/^[A-Za-z0-9_-]{43}\.json$/.test(name),'PRIVATE_NONCE_STATE');
   const row=exact(readPrivate(join(directory,name),512),['version','at','expiresAt']);
   check(row.version==='irontrellis-private-request/1'&&Number.isSafeInteger(row.at)&&row.at>=0&&Number.isSafeInteger(row.expiresAt)&&row.expiresAt>=0,'PRIVATE_NONCE_STATE');
   if(row.at<at-5000)expired.push(name);
  }
  check(expired.length>files.length-4096,'PRIVATE_NONCE_CAPACITY');
  // Persist a rollback floor before pruning: after restart, a clock below it fails closed.
  const temp=join(directory,'.nonce-floor-'+randomBytes(16).toString('hex')+'.tmp');
  durableCreate(temp,{version:'irontrellis-nonce-clock-floor/1',floor:at});
  lease.assertOwned();renameSync(temp,floorPath);syncDirectory(directory);floor=at;
  for(const name of expired){lease.assertOwned();unlinkSync(join(directory,name));}
  syncDirectory(directory);
 }
 return Object.freeze({assertPeer,close(){if(closed)return;lease.release();closed=true;},verify(req,bytes,access){
  assertPeer(req.socket);assertSynchronous(access.assertCurrent);
  const header=req.headers['irontrellis-request-assertion'];check(typeof header==='string'&&header.length<=8192,'PRIVATE_ASSERTION_INVALID');
  const parts=header.split('.');check(parts.length===2&&parts.every(p=>/^[A-Za-z0-9_-]+$/.test(p)),'PRIVATE_ASSERTION_INVALID');
  const decoded=parts.map(p=>{const b=Buffer.from(p,'base64url');check(b.toString('base64url')===p,'PRIVATE_ASSERTION_INVALID');return b;});
  check(verify(null,decoded[0],assertionPublicKey,decoded[1]),'PRIVATE_ASSERTION_INVALID');
  const row=exact(parseStrictJson(decoded[0],{maxBytes:6144,maxDepth:8,maxNodes:128}),['version','resource','method','path','headers','bodyDigest','identity','expiresAt','tenant','revision','at','nonce','channel']);
  const at=now();check(Number.isSafeInteger(at)&&at>=last&&(floor===null||at>=floor),'ACCESS_NOT_CURRENT');last=at;
  check(row.version===VERSION&&row.resource===resource&&row.method===req.method&&row.path===req.url&&row.bodyDigest===digest(bytes)&&row.channel===channel(req.socket),'PRIVATE_ASSERTION_INVALID');
  check(JSON.stringify(data(row.identity))===JSON.stringify(data(access.identity))&&row.expiresAt===access.expiresAt&&row.tenant===access.binding.tenant&&row.revision===access.binding.revision,'PRIVATE_ASSERTION_INVALID');
  check(JSON.stringify(data(row.headers))===JSON.stringify(data(selectedHeaders(req))),'PRIVATE_ASSERTION_INVALID');
  check(Number.isSafeInteger(row.at)&&row.at<=at&&at-row.at<=5000&&at<row.expiresAt*1000&&/^[A-Za-z0-9_-]{43}$/.test(row.nonce),'PRIVATE_ASSERTION_INVALID');
  room(at);
  // Create-exclusive replay custody survives restart; room() removes only expired assertions.
  durableCreate(join(directory,row.nonce+'.json'),{version:VERSION,at:row.at,expiresAt:row.expiresAt});assertSynchronous(access.assertCurrent);
 }});
}
