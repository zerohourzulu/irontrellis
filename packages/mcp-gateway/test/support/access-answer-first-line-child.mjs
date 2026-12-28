// As access-answer-child.mjs, but nothing in this process has touched its real process.stderr before the call that is refused: a
// stand-in takes its place until then. In such a process a synchronous write to a full pipe waits for the reader.
import "../../../../scripts/test-runner-only.mjs";
const real = Object.getOwnPropertyDescriptor(process, "stderr");
const standIn = { writableLength: 0, on: () => standIn, once: () => standIn, write: (_line, done) => { if (typeof done === "function") done(); return true; } };
Object.defineProperty(process, "stderr", { configurable: true, get: () => standIn });
const { relayStorageFixture, relayTitle } = await import("./relay-storage-fixture.mjs");

const after = [], f = await relayStorageFixture({ after: (work) => after.push(work) }, { label: "access-answer" });
try {
  const gateway = await f.open();
  const first = await gateway.run("create_incident_ticket", relayTitle);
  f.persist();
  await f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 });
  Object.defineProperty(process, "stderr", real);
  const answer = await gateway.run("create_incident_ticket", relayTitle);
  process.stdout.write(JSON.stringify({ first: first.status, operationId: f.operationId, answer: JSON.stringify(answer) }) + "\n");
} finally { for (const work of after.reverse()) await work(); }
