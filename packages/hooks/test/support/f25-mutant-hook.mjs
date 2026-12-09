// f25: --import this file to run the hook (or the test driver) under the mutants IT_F25_MUTANT names; at exit the child
// writes which fragments were applied to IT_F25_MUTANT_REPORT, and the test checks that every one was.
import {writeFileSync} from 'node:fs';
import {applyF25Mutants} from './f25-mutants.mjs';
if (process.env.IT_F25_MUTANT) {
  const result = applyF25Mutants(process.env.IT_F25_MUTANT.split(','));
  process.on('exit', () => {
    if (process.env.IT_F25_MUTANT_REPORT) writeFileSync(process.env.IT_F25_MUTANT_REPORT, JSON.stringify({applied: [...result.applied], expected: result.expected}));
  });
}
