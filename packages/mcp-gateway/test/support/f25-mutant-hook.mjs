// f25: --import this file to run a child under the mutants IT_F25_MUTANT names (comma-separated). At exit it writes
// {applied, expected, all} to IT_F25_APPLIED, so the parent asserts that every entry was applied (never a vacuous contrast).
import {writeFileSync} from 'node:fs';
import {applyF25Mutants} from './f25-mutants.mjs';
if (process.env.IT_F25_MUTANT) {
  const state = applyF25Mutants(process.env.IT_F25_MUTANT.split(','));
  process.on('exit', () => {
    if (process.env.IT_F25_APPLIED) writeFileSync(process.env.IT_F25_APPLIED, JSON.stringify({applied: [...state.applied].sort(), expected: state.expected.sort(), all: state.all.sort()}));
  });
}
