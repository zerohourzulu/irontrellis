// Preload for T-LED-00d child runs: installs the process-wide C11 guard and appends {pid, entered, violations} to the
// file named by IRONTRELLIS_TEST_C11_REPORT at exit. NODE_OPTIONS also reaches the with-test-seams wrapper process, which
// lacks the test-seams condition and cannot load the ledger; there the import fails and nothing is installed.
import fs from 'node:fs';
let c;try{c=(await import('./c11-guard.mjs')).installC11Guard();}catch{c=undefined;}
if(c)process.on('exit',()=>{const f=process.env.IRONTRELLIS_TEST_C11_REPORT;if(f)fs.appendFileSync(f,JSON.stringify({pid:process.pid,entered:c.entered,violations:c.violations.slice(0,50),violationCount:c.violations.length})+'\n');});
