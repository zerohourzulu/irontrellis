import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { cliFor, diskHead, scratch, startProxy, startWitnessServer } from "./e2e-harness.mjs";

/**
 * A witness refused a head statement, the side file remembers it, and witnesses are checked before reads (the default of
 * `init --witness`). The witness answers every question, but it is left out of the count, so every command is refused
 * WITNESS_UNAVAILABLE {UNREACHABLE}. These rows fix the TEXT of that refusal: it no longer says that the witness could not be
 * reached, and its next step no longer says to bring the witness back. Code, reason, exit status and what is written are as
 * before; a witness that really does not answer keeps the old text. Real command line, real witness server behind a proxy.
 */
const T = { timeout: 300_000 };
const ASK = ["authorize", "--actor", "agent:1", "--action", "pay", "--resource", "invoice"];

async function witnessed(t) {
  const space = scratch();
  t.after(() => space.cleanup());
  const server = await startWitnessServer(space, { name: "text.witness" }), proxy = await startProxy(space, server);
  const history = space.path("history.jsonl"), cli = cliFor(history);
  await cli.ok(["init", "--owner", "ops", "--witness", proxy.url, "--verifier-key", server.verifierKey, "--token", server.token]);
  await cli.ok(["agent", "create", "agent:1"]);
  await cli.ok(["grant", "grant:1", "--to", "agent:1", "--actions", "pay", "--resources", "invoice", "--expires", "2030-01-01T00:00:00Z"]);
  await cli.ok(["witness", "sync"]);
  return { history, cli, proxy };
}
/** The same for both rows: refused with this code and reason, exit status 1, no decision, nothing appended. */
async function refused(h, args) {
  const before = diskHead(h.history).position;
  const r = await h.cli(args, { json: true });
  assert.deepEqual([r.code, r.json?.error?.code, r.json?.error?.context?.reason, r.json?.decision, diskHead(h.history).position], [1, "WITNESS_UNAVAILABLE", "UNREACHABLE", undefined, before], r.stdout);
  return r.json.error;
}
const NOT_REACHED = /could not be reached/, BRING_BACK = /^Bring the remote witness back/;

test("the witness answers but is left out for a remembered head refusal: the refusal says so and points at witness status, with the same code, reason and exit status", T, async (t) => {
  const h = await witnessed(t);
  // The witness refuses every head statement of one command; then it is healthy again.
  h.proxy.before = (request) => (request.method === "POST" && request.path.endsWith("/heads") ? { status: 400, body: JSON.stringify({ error: { code: "INVALID_REQUEST", message: "refused" } }) } : undefined);
  await h.cli(["agent", "create", "agent:2"]);
  h.proxy.before = undefined;
  assert.equal(Object.values(JSON.parse(readFileSync(`${h.history}.witness.json`, "utf8")).witnesses).filter((entry) => entry.headRefused !== undefined).length, 1, "guard: the refusal is remembered");
  for (const args of [ASK, ["status"], ["witness", "sync"]]) {
    const error = await refused(h, args);
    assert.match(error.message, /^The remote witnesses answered, but too few of them count \(0 of the 1 the policy needs\): a witness that refused an earlier head statement is left out until it accepts one\./, args.join(" "));
    assert.doesNotMatch(error.message, NOT_REACHED, args.join(" "));
    assert.match(error.nextStep, /^Run irontrellis witness status: its line "remembered" names the witness/, args.join(" "));
  }
  // The same sentence without --json.
  const plain = await h.cli(ASK);
  assert.equal(plain.code, 1);
  assert.match(plain.stderr, /^error: WITNESS_UNAVAILABLE \[UNREACHABLE\] — The remote witnesses answered, but too few of them count/m);
  assert.match(plain.stderr, /^  Next: Run irontrellis witness status/m);
});

test("contrast: a witness that does not answer keeps the text it had", T, async (t) => {
  const h = await witnessed(t);
  // Without the owner-sealed answer of a moment ago, a reader must ask the witness.
  const side = `${h.history}.witness.json`, doc = JSON.parse(readFileSync(side, "utf8"));
  for (const entry of Object.values(doc.witnesses)) delete entry.latest;
  writeFileSync(side, JSON.stringify(doc), { mode: 0o600 });
  h.proxy.down = true;
  for (const args of [ASK, ["status"]]) {
    const error = await refused(h, args);
    assert.match(error.message, NOT_REACHED, args.join(" "));
    assert.match(error.nextStep, BRING_BACK, args.join(" "));
    assert.match(error.nextStep, /Any other command may already have written records: the owner should run irontrellis witness status .* check the original result before deciding whether anything remains to do\.$/, args.join(" "));
  }
});
