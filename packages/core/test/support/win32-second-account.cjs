'use strict';
// f21 test 31: the helper of the second standard account. Run as that account (for example through its own ssh session), with
// the rendezvous folder that IRONTRELLIS_TEST_SECOND_ACCOUNT names in the test: for each request-<id>.json it tries to list
// the run folder and to open the body for reading, and answers response-<id>.json; with "keep" it keeps an opened handle and
// answers a later readreq-<id>.json with what it reads through it. MR-212 H1: for each plant-<id>.json it tries to put the
// given line in place of the note it names (first by overwriting it, then by renaming it away and writing a new file), and
// answers plantresp-<id>.json with each attempt's outcome. It never writes anywhere else.
//   node win32-second-account.cjs <rendezvous folder> <seconds>
const fs = require('fs'), os = require('os'), path = require('path');
const [dir, seconds] = process.argv.slice(2);
const end = Date.now() + Number(seconds) * 1000, done = new Set(), kept = new Map();
const code = (fn) => { try { fn(); return 'OK'; } catch (e) { return e.code || String(e); } };
function step() {
  for (const name of fs.readdirSync(dir)) {
    if (done.has(name)) continue;
    const m = /^(request|readreq|plant)-(\d+)\.json$/.exec(name);
    if (!m) continue;
    done.add(name);
    const id = m[2];
    if (m[1] === 'plant') {
      const req = JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'));
      const res = {user: os.userInfo().username};
      res.overwrite = code(() => fs.writeFileSync(req.note, req.line + '\r\n'));
      if (res.overwrite !== 'OK') res.rename = code(() => { fs.renameSync(req.note, req.note + '-away'); fs.writeFileSync(req.note, req.line + '\r\n'); });
      fs.writeFileSync(path.join(dir, 'plantresp-' + id + '.json'), JSON.stringify(res));
    } else if (m[1] === 'request') {
      const req = JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'));
      const res = {user: os.userInfo().username};
      res.readdir = code(() => fs.readdirSync(req.run));
      try { const fd = fs.openSync(req.body, 'r'); res.open = 'OPENED'; if (req.keep) kept.set(id, fd); else fs.closeSync(fd); } catch (e) { res.open = e.code; }
      fs.writeFileSync(path.join(dir, 'response-' + id + '.json'), JSON.stringify(res));
    } else {
      const fd = kept.get(id), res = {};
      if (fd === undefined) res.text = 'NO HANDLE';
      else { const b = Buffer.alloc(256); const n = fs.readSync(fd, b, 0, 256, 0); res.text = b.toString('latin1', 0, n); fs.closeSync(fd); kept.delete(id); }
      fs.writeFileSync(path.join(dir, 'readresp-' + id + '.json'), JSON.stringify(res));
    }
  }
}
(function loop() { try { step(); } catch (e) { console.error(String(e)); } if (Date.now() < end) setTimeout(loop, 20); else console.log('helper done, handled ' + done.size); })();
