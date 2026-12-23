// Compare the static C templates with the installed Node reply formatters.
import assert from "node:assert/strict";
import { plain } from "./spawn-guard.mjs";
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { frontReasonText, frontRefusal } from "../../dist/front.js";
import { frontLimitMs, GUARD_EVENTS } from "../../bin/guard-events.mjs";
import { PROTOCOLS } from "../../dist/protocols/index.js";

const data = plain.execFileSync(resolve(process.argv[2]),[],{env:{}});
const fields = data.toString("utf8").split("\0");
const rows = [];
for (const [host,events] of Object.entries(GUARD_EVENTS)) {
  const limits = new Set(events.map(event => frontLimitMs(host,event)));
  assert.equal(limits.size,1);
  const [limit] = limits;
  const cases = [frontRefusal("HOOK_TIME_LIMIT"),frontRefusal("HOOK_TIME_LIMIT",{limitSeconds:limit/1000}),
    frontRefusal("HOOK_NO_ANSWER",{cause:{kind:"not-started"}}),frontRefusal("HOOK_NO_ANSWER",{cause:{kind:"guard"}})];
  for (const [i,item] of cases.entries()) {
    const r = PROTOCOLS[host].replyError(frontReasonText(item),true);
    const stderr = r.stderr.endsWith("\n") ? r.stderr : r.stderr + "\n";
    assert.deepEqual(fields.splice(0,6),[host,String(i),String(r.exitCode),r.stdout,stderr,
      i===0 ? "time budget could not be established" : ""]);
    rows.push({host,code:item.code,exit:r.exitCode,stdoutBytes:Buffer.byteLength(r.stdout),stderrBytes:Buffer.byteLength(stderr)});
  }
}
assert.deepEqual(fields,[""]);
console.log(JSON.stringify({node:process.version,sha256:createHash("sha256").update(data).digest("hex"),rows},null,2));
