// f25: --import this file to run the hook (or the test driver) under the mutants IT_F25_MUTANT names; at exit the child
// writes which fragments were applied to IT_F25_MUTANT_REPORT, and the test checks that every one was.
// Item 17 step 1 (1.0.0-rc.4): on Linux and macOS a hook call is several processes (the front, its worker and, after a refusal of
// the front, its helper), each started with this file in its execArgv and the same environment. Each process writes its own
// report, <IT_F25_MUTANT_REPORT>.<pid>, so that none overwrites another's; the test reads them all (f25-hook.test.mjs run()).
import {writeFileSync} from 'node:fs';
import {applyF25Mutants} from './f25-mutants.mjs';
if (process.env.IT_F25_MUTANT) {
  const result = applyF25Mutants(process.env.IT_F25_MUTANT.split(','));
  process.on('exit', () => {
    if (process.env.IT_F25_MUTANT_REPORT) writeFileSync(process.env.IT_F25_MUTANT_REPORT + '.' + process.pid, JSON.stringify({pid: process.pid, argv: process.argv.slice(2), applied: [...result.applied], expected: result.expected}));
  });
}
