// B2 step 3 crash worker: runs one pack of `storage` and exits with code 77 right after the named durable step (through the
// live PACK_STEPS seam), leaving exactly that crash state on disk for the next pack. Args: storage, digest, step, and "early" for the state before LAPSED lapsed.
import { PACK_STEPS } from '#test-seams';
import { packStorage } from '../dist/pack.js';
import { contextFor, stateFor } from './support/pack-fixture.mjs';

const [storage, digest, step, when] = process.argv.slice(2);
PACK_STEPS.after = (name) => { if (name === step) process.exit(77); };
packStorage(contextFor(storage, stateFor(digest, { lapseLater: when === 'early' })));
process.exit(0);
