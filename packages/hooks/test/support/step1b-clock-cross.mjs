// Pass the absolute path to a compiled step1b-clock-start.c. Ordinary calls only.
import assert from "node:assert/strict";
import { spawn, withTestCondition } from "./spawn-guard.mjs";
import { once } from "node:events";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { GUARD_EVENTS, frontIsOn, frontLimitMs } from "../../bin/guard-events.mjs";

const binary = resolve(process.argv[2]);
const script = fileURLToPath(new URL("./step1b-clock-after.mjs", import.meta.url));
const results = [];
for (const [host,events] of Object.entries(GUARD_EVENTS)) {
  for (const event of events) {
    if (!frontIsOn([host,event])) continue;
    // MR-586 addendum 18 (S1): the child becomes Node on a script that imports dist/: a checked start (the test condition, a scratch HOME).
    const child = spawn(binary,[process.execPath,script,host,event],{env:withTestCondition({HOME:process.env.HOME}),stdio:["ignore","pipe","inherit"]});
    const chunks = [];
    child.stdout.on("data", c => chunks.push(c));
    const [status,signal] = await once(child,"close");
    assert.deepEqual([status,signal],[0,null]);
    const data = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    const limit = frontLimitMs(host,event);
    assert.deepEqual(data,{pid:child.pid,host,event,limit});
    results.push({host,event,limit,samePid:true});
  }
}
assert.ok(results.length);
console.log(JSON.stringify({node:process.version,uv:process.versions.uv,platform:process.platform,arch:process.arch,results},null,2));
