// One step of connector-renewal-interrupted.test.mjs in a process of its own: "renew" with the renewal's target, or "refusal" with the hook
// configuration. The rate limit of refusals counts per process, and the renewal is killed in the middle, so neither can run in the test itself.
import { renewConnector } from "../../dist/connector-renewal.js";
import { recordToolRefusal } from "../../dist/refusals.js";

const [step, given] = process.argv.slice(2), value = JSON.parse(given), now = () => Date.now();
if (step === "renew") {
  try { console.log(JSON.stringify(await renewConnector(value, now, () => {}))); } catch (error) { console.error(error.message); process.exitCode = 1; }
} else if (step === "refusal") {
  console.log(JSON.stringify(await recordToolRefusal(value, "host-1", { action: "write-file", resource: "file:/outside/1", code: "NO_AUTHORITY", withoutSession: true }, now, 20_000) ?? null));
} else throw new Error("renew or refusal");
