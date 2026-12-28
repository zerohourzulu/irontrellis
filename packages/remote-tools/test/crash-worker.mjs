import {createPrivateKey,createPublicKey} from 'node:crypto';
import {createCooperativeDestination,createProtectedEvidenceDestination,createToolRegistry} from '../index.mjs';
process.once('disconnect',()=>process.exit());
process.once('message',async({options,registry,point})=>{
  try{
    const destination=await (options.evidence?createProtectedEvidenceDestination:createCooperativeDestination)({...options,coordinatorPublicKey:createPublicKey(options.coordinatorPublicKey),servicePrivateKey:createPrivateKey(options.servicePrivateKey),
      now:()=>100,validateOperation:createToolRegistry(registry).validateOperation,checkpointHooks:{point(name){if(name===point)process.exit(75)}}});
    process.on('message',async message=>{if(message==='close'){await destination.close();process.exit(0);}});
    process.send({url:destination.url});
  }catch(e){process.send({error:e.stack});process.exit(76)}
});
