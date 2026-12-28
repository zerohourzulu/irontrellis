// A real gateway in a process of its own, and one call that Core itself refuses: the step before the gateway's own checks fails, and Core
// writes its line about it. With "own" the program gave Core a function before it started the gateway. The line of standard output that
// starts with {"reason": holds the answer and what that function got; standard error is the operator's.
import "../../../../scripts/test-runner-only.mjs";
import { setOperatorOutput } from "@ramex-labs/irontrellis";
import { setH2AwaitHook } from "../../../core/test/support/seams-live.mjs";
import { relayStorageFixture, relayTitle } from "./relay-storage-fixture.mjs";

const own = [];
if (process.argv[2] === "own") setOperatorOutput((line) => own.push(line));
const after = [], f = await relayStorageFixture({ after: (work) => after.push(work) }, { label: "core-line" });
try {
  const gateway = await f.open();
  setH2AwaitHook((name) => { if (name === "before-invoke") throw Object.assign(new Error("the clock"), { code: "CLOCK_INVALID" }); });
  let answer;
  try { answer = await gateway.run("create_incident_ticket", relayTitle); } finally { setH2AwaitHook(undefined); }
  process.stdout.write(JSON.stringify({ reason: answer.reason, own }) + "\n");
} finally { for (const work of after.reverse()) await work(); }
