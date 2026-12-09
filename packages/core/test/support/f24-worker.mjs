// f24: one scenario in a fresh process, so that a source mutant (support/f24-mutants.mjs, IT_F24_MUTANT) can be loaded in place
// of this tree. Prints one JSON line: what the scenario observed, and which mutant entries were applied.
//   node --conditions=irontrellis-test f24-worker.mjs <scenario> '<json args>'
import {applyF24Mutants} from './f24-mutants.mjs';

const [scenario, json] = process.argv.slice(2);
const mutants = process.env.IT_F24_MUTANT ? applyF24Mutants(process.env.IT_F24_MUTANT.split(',')) : undefined;
const {SCENARIOS, errorView} = await import('./f24-scenarios.mjs');
let out;
try { out = await SCENARIOS[scenario](JSON.parse(json ?? '{}')); } catch (e) { out = {thrown: errorView(e), stack: String(e?.stack ?? '').slice(0, 2000)}; }
const line = JSON.stringify({...out, mutants: mutants === undefined ? undefined : {applied: [...mutants.applied], expected: mutants.expected}});
(await import('./f24-scenarios.mjs')).cleanup();
process.stdout.write(line + '\n');
process.exit(0);
