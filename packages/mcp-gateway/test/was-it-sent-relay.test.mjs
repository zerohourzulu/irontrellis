// Was this job already sent? Today's answers of a host with live anchoring and relay, for every set of facts, against vectors/was-it-sent.txt.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import { hostRows } from './support/was-it-sent-rows.mjs';

hostRows(test, 'live anchoring and relay');
