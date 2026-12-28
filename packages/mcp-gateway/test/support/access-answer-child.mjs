// One refused call of a real gateway in a process of its own: the job is admitted and waits for its anchor, then the worker's access is
// withdrawn, and the same call is made again. The one line of standard output that starts with {"first": holds what the client is
// answered (the test runner adds lines of its own); standard error is the operator's.
import { relayStorageFixture, relayTitle } from "./relay-storage-fixture.mjs";

const after = [], f = await relayStorageFixture({ after: (work) => after.push(work) }, { label: "access-answer" });
try {
  const gateway = await f.open();
  const first = await gateway.run("create_incident_ticket", relayTitle);
  f.persist();
  await f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 });
  const answer = await gateway.run("create_incident_ticket", relayTitle);
  process.stdout.write(JSON.stringify({ first: first.status, operationId: f.operationId, answer: JSON.stringify(answer) }) + "\n");
} finally { for (const work of after.reverse()) await work(); }
