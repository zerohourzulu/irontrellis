// f24: --import this file to run any test file under the mutants IT_F24_MUTANT names (tests 28 and 35's base contrasts).
import {applyF24Mutants} from './f24-mutants.mjs';
if (process.env.IT_F24_MUTANT) applyF24Mutants(process.env.IT_F24_MUTANT.split(','));
