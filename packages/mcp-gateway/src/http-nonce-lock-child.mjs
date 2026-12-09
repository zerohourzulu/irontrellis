// Synthetic worker for cross-process nonce-directory ownership tests.
import {createPublicKey} from 'node:crypto';
import {createAssertionVerifier} from '../dist/http-private.mjs';
const options=JSON.parse(process.env.CL205_TEST_OPTIONS);
const verifier=createAssertionVerifier({...options,assertionPublicKey:createPublicKey(options.assertionPublicKey)});
process.send({ready:true,pid:process.pid});
process.on('message',message=>{if(message==='close'){verifier.close();process.send({closed:true});process.disconnect();}});
