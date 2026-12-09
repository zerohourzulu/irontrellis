// f25 (tests 22 and 23): runs one hook event in this process, with a seam Core's tests use, and prints the reply as JSON.
//   node [--import support/f25-mutant-hook.mjs] support/f25-hook-driver.mjs '<json>'
// The JSON: {scenario, agent, event, payload, cwd, owner?}. Scenarios:
//   "spool": the first signature of the refusal waits 600 ms, so the recording passes its 250 ms budget and is spooled;
//   "conflict": every signature of the refusal loses to a head another writer moves, until the budget is spent (the refusal
//               is lost: HISTORY_CONFLICT);
//   "protection-failed": the environment the protective rules read cannot be read (the guard answers PROTECTION_FAILED).
import {readFileSync} from 'node:fs';
import {openLocalOwner} from '@ramex-labs/irontrellis';
import {resetRefusalRateLimitsForTests, setH2AwaitHook} from '@ramex-labs/irontrellis/test-seams';
import {PROTOCOLS, runHook} from '../../dist/index.js';

const input = JSON.parse(process.argv[2]);
const SIGN = 'execution/guardedSigner/signHash:1';
let owner;
if (input.scenario === 'spool') {
  let delayed = false;
  setH2AwaitHook((name) => {
    if (name !== SIGN || delayed) return undefined;
    delayed = true;
    return new Promise((resolve) => setTimeout(resolve, 600));
  });
} else if (input.scenario === 'conflict') {
  const config = JSON.parse(readFileSync(input.owner.config, 'utf8'));
  owner = openLocalOwner({historyFile: input.owner.history, domain: config.domain, owner: config.owner, controller: config.controller, now: () => Date.now()});
  let n = 0;
  setH2AwaitHook((name) => {
    if (name !== SIGN) return undefined;
    n += 1;
    // The head moves while this writer signs; then the budget is spent before the append finds it (no timer can run first).
    return owner.createAgent({id: 'bystander-' + n}).then(() => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 300); });
  });
}
resetRefusalRateLimitsForTests();
const io = {env: process.env, cwd: input.cwd, now: () => Date.now(),
  ...(input.scenario === 'protection-failed' ? {protectEnv: new Proxy({}, {ownKeys() { throw new Error('the environment cannot be read'); }})} : {})};
const reply = await runHook(PROTOCOLS[input.agent], input.event, input.payload, io);
setH2AwaitHook(undefined);
owner?.close?.();
process.stdout.write(JSON.stringify(reply));
