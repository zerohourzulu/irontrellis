// A gateway in this process whose relay sweep closes another job's overdue relay and gets a finding after that record: the
// sweep then writes one line for the operator (outbox-relay.ts). The facts go to the file named first; the test holds the
// other end of the error output.
import "../../../../scripts/test-runner-only.mjs";
import { appendFileSync, existsSync } from "node:fs";
import { IronTrellisError } from "@ramex-labs/irontrellis";
import { POST_APPEND } from "../../../core/test/support/seams-live.mjs";
import { relayStorageFixture, relayTitle } from "./relay-storage-fixture.mjs";

// With a second file named, the sweep begins only when that file is there (the test changes the error output meanwhile).
const [facts, go] = process.argv.slice(2), say = (value) => appendFileSync(facts, JSON.stringify(value) + "\n");
const cleanup = [], f = await relayStorageFixture({ after: (work) => cleanup.push(work), diagnostic() {} }, { label: "operator-output" });
await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: "operator output" });
let tick = Math.max(Date.now(), f.state().head.canonicalTime);
const gateway = await f.open({ local: { ...f.local, now: () => tick }, relay: { expiresAfterMs: 60_000 } });
const other = await gateway.run("create_incident_ticket", relayTitle);
tick += 40_000;
const waiting = await gateway.run("read_incident", { document: "incident" });
say({ step: "both wait for a report", other: other.reason, waiting: waiting.reason });
while (go !== undefined && !existsSync(go)) await new Promise((done) => setTimeout(done, 10));
f.persist();
tick = f.state().relays.get(f.operationId).expiresAt + 1;
POST_APPEND.witness = (committed) => {
  const row = f.state().events.find((event) => event.id === committed.eventId);
  if (row?.type !== "RELAY_COMPENSATION_RECORDED") return;
  delete POST_APPEND.witness;
  say({ step: "the overdue relay is recorded as expired", recorded: true });
  throw new IronTrellisError("WITNESS_SPLIT_VIEW", false, "a finding after the record");
};
const answer = await gateway.run("read_incident", { document: "incident" });
say({ step: "answered", status: answer.status, reason: answer.reason, dispatchPerformed: answer.dispatchPerformed, otherRelay: f.state().relays.get(f.operationId).status });
await new Promise((done) => setTimeout(done, 200));
for (const work of cleanup.reverse()) await work();
say({ step: "ended by itself" });
process.exit(0); // as the gateway's own stop does: a line still waiting in a full pipe holds nothing up
