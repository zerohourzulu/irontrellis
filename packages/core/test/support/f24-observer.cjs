'use strict';
// f24 test 4: reads the history by name, with no pause, until the stop file appears; records each distinct content (sha256,
// length) and the reads that found no file or a partial line.
const fs = require('fs'), crypto = require('crypto');
const [, , target, out, stop] = process.argv;
const seen = new Map();
let reads = 0, missing = 0, partial = 0, errors = 0;
while (!fs.existsSync(stop)) {
  let b;
  try { b = fs.readFileSync(target); } catch (e) { if (e.code === 'ENOENT') missing += 1; else errors += 1; continue; }
  reads += 1;
  if (b.length > 0 && b[b.length - 1] !== 0x0a) partial += 1;
  const h = crypto.createHash('sha256').update(b).digest('hex');
  seen.set(h, b.length);
}
fs.writeFileSync(out, JSON.stringify({reads, missing, partial, errors, distinct: [...seen.entries()].map(([sha, bytes]) => ({sha, bytes}))}));
