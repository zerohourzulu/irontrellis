'use strict';
// f24: a Node holder of a file (libuv opens share read, write and delete): r or r+; writes the ready file once open, and keeps
// the file open until its standard input ends.
const fs = require('fs');
const [, , target, mode, ready] = process.argv;
const fd = fs.openSync(target, mode === 'r+' ? 'r+' : 'r');
fs.writeFileSync(ready, String(process.pid));
process.stdin.resume();
process.stdin.on('end', () => { try { fs.closeSync(fd); } catch { /* closed */ } process.exit(0); });
