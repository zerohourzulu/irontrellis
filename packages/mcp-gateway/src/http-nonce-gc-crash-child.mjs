// Synthetic crash injection: terminate after the floor is durable, just before first nonce unlink.
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {createPublicKey,createPrivateKey,createHash} from 'node:crypto';
import {dirname,basename} from 'node:path';
const o=JSON.parse(process.env.CL205_TEST_OPTIONS),oldUnlink=fs.unlinkSync;
fs.unlinkSync=(path,...args)=>{if(dirname(String(path))===o.directory&&/^[A-Za-z0-9_-]{43}\.json$/.test(basename(String(path))))process.kill(process.pid,'SIGKILL');return oldUnlink(path,...args)};
syncBuiltinESMExports();
const {createAssertionVerifier,createRequestAssertion}=await import('../dist/http-private.mjs');
const peer=Buffer.from('synthetic peer'),socket={encrypted:true,authorized:true,exportKeyingMaterial:()=>Buffer.alloc(32,1),getPeerCertificate:()=>({raw:peer}),servername:'localhost'};
const access={identity:{issuer:'https://issuer.test/',subject:'alice',clientId:'client',bindingId:'agent-a',tokenId:'token'},binding:{tenant:'tenant-a',revision:'mapping-1'},expiresAt:Math.floor(o.at/1000)+86400,assertCurrent:()=>{}};
const resource='https://gateway.test/mcp',bytes=Buffer.from('{}'),headers={'content-type':'application/json'},now=()=>o.at;
const v=createAssertionVerifier({peerFingerprint:createHash('sha256').update(peer).digest('hex'),assertionPublicKey:createPublicKey(o.publicKey),nonceDirectory:o.directory,resource,now,servername:'localhost'});
const header=createRequestAssertion({resource,method:'POST',path:'/mcp',headers,bytes,access,socket,now},createPrivateKey(o.privateKey));
v.verify({socket,method:'POST',url:'/mcp',headers:{...headers,'irontrellis-request-assertion':header}},bytes,access);
throw new Error('expected injected SIGKILL before unlink');
