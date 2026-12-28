import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { cliFor, core, diskHead, freshProcess, ownerOn, scratch, startProxy, startWitnessServer } from "./e2e-harness.mjs";

const witnessState = await import(new URL("../../core/dist/witness-state.js", import.meta.url).href);

/**
 * A bound witness that moved to another address the supported way (`witness add <new address> --verifier-key <same key>`,
 * docs/reference/witness-policy.md §5.1). The side file keeps one entry per witness, and it kept the old address: every
 * later answer was skipped there for good, so nothing was stored or sealed, the queue never emptied, and once the witness
 * was gone the owner's revoke was refused although its answer was fresh (walk w2, finding W2-4). Now the entry's address is
 * replaced when the signed binding in force names the new address for the same key at the same origin. Real command line,
 * real witness server; the witness "moves" from one proxy in front of it to another.
 */
const T = { timeout: 300_000 };
const FAR = "2030-01-01T00:00:00Z";
const ASK = ["authorize", "--actor", "agent:1", "--action", "pay", "--resource", "invoice"];

async function witnessed(t, name) {
  const space = scratch();
  t.after(() => space.cleanup());
  const server = await startWitnessServer(space, { name: `${name}.witness` });
  const old = await startProxy(space, server), moved = await startProxy(space, server);
  const history = space.path("history.jsonl"), cli = cliFor(history);
  const bind = (proxy) => [proxy.url, "--verifier-key", server.verifierKey, "--token", server.token];
  await cli.ok(["init", "--owner", "ops", "--witness", ...bind(old)]);
  await cli.ok(["agent", "create", "agent:1"]);
  await cli.ok(["grant", "grant:1", "--to", "agent:1", "--actions", "pay", "--resources", "invoice", "--expires", FAR]);
  await cli.ok(["witness", "sync"]);
  return { space, server, old, moved, history, cli, bind, side: `${history}.witness.json` };
}
const side = (h) => JSON.parse(readFileSync(h.side, "utf8"));
const put = (h, change) => { const doc = side(h); change(doc, Object.values(doc.witnesses)[0]); writeFileSync(h.side, JSON.stringify(doc), { mode: 0o600 }); };
const entry = (h) => { const all = Object.values(side(h).witnesses); assert.equal(all.length, 1, "one entry for the one witness"); return all[0]; };
const status = async (h) => (await h.cli.ok(["witness", "status", "--no-remote"])).stdout;
const said = async (h, args) => { const r = await h.cli(args, { json: true }); return r.json?.decision ?? (r.code === 0 ? "done" : `${r.json?.error?.code} ${r.json?.error?.context?.reason ?? ""}`.trim()); };
/** The supported move: the new binding is written while the old address still answers; then the old address is gone. */
async function move(h) {
  await h.cli.ok(["witness", "add", ...h.bind(h.moved)]);
  h.old.down = true;
}

test("moved, then witness sync: the entry has the new address, the new answer is stored and sealed with a new time, the queue is empty; then the witness dies and revoke works within cacheMs", T, async (t) => {
  const h = await witnessed(t, "moved");
  const before = entry(h);
  assert.deepEqual([before.url, before.latest?.seal !== undefined], [h.old.url, true], "guard: a sealed answer at the old address");
  await move(h);
  await h.cli.ok(["agent", "create", "agent:2"]);
  assert.match((await h.cli.ok(["witness", "sync"])).stdout, /SYNCED/);
  const after = entry(h), head = diskHead(h.history);
  assert.equal(after.url, h.moved.url, "the entry's address is the bound one");
  assert.equal(after.verifierKey, before.verifierKey);
  assert.deepEqual([after.latest?.head?.position, after.latest?.seal !== undefined, after.latest.fetchedAt > before.latest.fetchedAt], [head.position, true, true], "the new answer, sealed, with a new time");
  assert.notEqual(after.latest.seal.signature, before.latest.seal.signature, "sealed afresh (the old seal covers the old address)");
  assert.ok(after.checkpoint.size >= before.checkpoint.size, "the remembered checkpoint stays");
  assert.equal(after.registered, true);
  assert.deepEqual(side(h).pending, [], "the queue is empty");
  const text = await status(h);
  assert.match(text, / SEALED-CACHE /);
  assert.match(text, /queue +empty/);
  assert.doesNotMatch(text, /ANSWER NOT STORED/);
  // The witness dies at both addresses. Within cacheMs the owner's revoke goes by the sealed answer.
  h.moved.down = true;
  assert.equal(await said(h, ["revoke", "grant:1"]), "done");
  assert.equal(diskHead(h.history).position, head.position + 1);
});

/** As a program of before this repair left the side file after a move: the entry still at the old address, without an answer. */
const backToOld = (h, more = () => {}) => put(h, (doc, e) => { e.url = h.old.url; delete e.latest; more(e, doc); });
const fingerprintOf = (h, proxy) => witnessState.witnessConfigFingerprint({ url: proxy.url, verifierKey: h.server.verifierKey, token: h.server.token });

test("a split view recorded before the move still refuses every command after it, and is still recorded", T, async (t) => {
  const h = await witnessed(t, "split");
  await move(h);
  const alarm = { detectedAt: Date.now() - 1000, message: "found before the move" };
  backToOld(h, (e) => { e.splitView = alarm; });
  for (const args of [["witness", "sync"], ASK, ["revoke", "grant:1"]]) assert.equal(await said(h, args), "WITNESS_SPLIT_VIEW", args.join(" "));
  assert.deepEqual(entry(h).splitView, alarm, "the alarm is still recorded");
});

test("an old answer that is not in the file is looked at before it is dropped: ROLLBACK_DETECTED, and the entry stays as it is", T, async (t) => {
  const h = await witnessed(t, "ahead");
  await move(h);
  const head = diskHead(h.history);
  const ahead = { head: { hash: `0x${"ab".repeat(32)}`, position: head.position + 5, canonicalTime: head.canonicalTime + 5 }, fetchedAt: Date.now() - 1000 };
  put(h, (doc, e) => { e.url = h.old.url; e.latest = ahead; });
  const planted = entry(h);
  for (const args of [["witness", "sync"], ASK, ["revoke", "grant:1"]]) assert.match(await said(h, args), /^ROLLBACK_DETECTED/, args.join(" "));
  assert.deepEqual([entry(h).url, entry(h).latest], [planted.url, planted.latest], "the old answer and the old address are still there");
});

test("a refused head before the move: at the first count after it the witness is still left out; the ordinary clearance then lets it count, at the new address", T, async (t) => {
  const h = await witnessed(t, "refused");
  // A second witness, and both needed for "witnessed": then one answer opens the history, and the first one's refusal can be seen.
  const other = await startWitnessServer(h.space, { name: "refused-2.witness" }), otherProxy = await startProxy(h.space, other);
  await h.cli.ok(["witness", "add", otherProxy.url, "--verifier-key", other.verifierKey, "--token", other.token, "--quorum", "2"]);
  await h.cli.ok(["witness", "sync"]);
  await move(h);
  await h.cli.ok(["witness", "sync"]);
  const mine = (doc) => Object.values(doc.witnesses).find((e) => e.verifierKey === h.server.verifierKey);
  const refusal = { code: "INVALID_REQUEST", message: "refused before the move", detectedAt: Date.now() - 1000, position: diskHead(h.history).position, config: fingerprintOf(h, h.old) };
  // No saved answers, so every program asks; the first witness's entry as it was before the move, with its refused head.
  const plant = () => { const doc = side(h); for (const e of Object.values(doc.witnesses)) delete e.latest; const e = mine(doc); e.url = h.old.url; e.headRefused = refusal; writeFileSync(h.side, JSON.stringify(doc), { mode: 0o600 }); };
  plant();
  assert.equal(await said(h, ASK), "ALLOW", "guard: with the second witness the history opens");
  plant();
  otherProxy.down = true;
  assert.equal(await said(h, ASK), "WITNESS_UNAVAILABLE UNREACHABLE", "the moved witness answers at its new address, and is still left out for its refused head");
  otherProxy.down = false;
  // The ordinary clearance: a head statement that the witness accepts in a submission round.
  await h.cli(["revoke", "grant:1"]);
  await h.cli(["witness", "sync"]);
  const after = mine(side(h));
  assert.deepEqual([after.url, after.headRefused], [h.moved.url, undefined], "cleared by the round, and the entry is at the new address");
  for (const e of Object.values(side(h).witnesses)) assert.ok(e.latest !== undefined);
  put(h, (doc) => { for (const e of Object.values(doc.witnesses)) delete e.latest; });
  otherProxy.down = true;
  assert.equal(await said(h, ASK), "DENY", "now the moved witness counts again (the grant is revoked)");
});

test("the refused head moves with the entry: the same record, position and time, named for the new address", T, async (t) => {
  const h = await witnessed(t, "carried");
  const other = await startWitnessServer(h.space, { name: "carried-2.witness" }), otherProxy = await startProxy(h.space, other);
  await h.cli.ok(["witness", "add", otherProxy.url, "--verifier-key", other.verifierKey, "--token", other.token, "--quorum", "2"]);
  await move(h);
  await h.cli.ok(["witness", "sync"]);
  const refusal = { code: "INVALID_REQUEST", message: "refused before the move", detectedAt: Date.now() - 1000, position: diskHead(h.history).position + 3, config: fingerprintOf(h, h.old) };
  const doc = side(h), e = Object.values(doc.witnesses).find((w) => w.verifierKey === h.server.verifierKey);
  for (const w of Object.values(doc.witnesses)) delete w.latest; // no saved answers: the program asks
  e.url = h.old.url; e.headRefused = refusal;
  writeFileSync(h.side, JSON.stringify(doc), { mode: 0o600 });
  // A reader's check stores its answer: the address is replaced, and the record goes with it.
  assert.equal(await said(h, ASK), "ALLOW");
  const after = Object.values(side(h).witnesses).find((w) => w.verifierKey === h.server.verifierKey);
  assert.equal(after.url, h.moved.url);
  assert.deepEqual(after.headRefused, { ...refusal, config: fingerprintOf(h, h.moved) });
  otherProxy.down = true;
  put(h, (d) => { for (const w of Object.values(d.witnesses)) delete w.latest; });
  assert.equal(await said(h, ASK), "WITNESS_UNAVAILABLE UNREACHABLE", "and it still leaves the witness out");
});

test("a refused registration recorded for the old address is not carried over (the new binding has the new address's own registration); its record goes at the next accepted registration, as always", T, async (t) => {
  const h = await witnessed(t, "registration");
  await move(h);
  const rejected = { code: "UNAUTHORIZED", message: "refused before the move", detectedAt: Date.now() - 1000, config: fingerprintOf(h, h.old) };
  backToOld(h, (e) => { e.rejected = rejected; });
  assert.equal(await said(h, ASK), "ALLOW");
  await h.cli.ok(["witness", "sync"]);
  assert.deepEqual([entry(h).url, entry(h).rejected], [h.moved.url, undefined]);
  assert.doesNotMatch(await status(h), /rejected/);
});

test("bound offline at the new address after a refused registration at the old one: nothing counts and the entry keeps its address until the new address has answered for itself", T, async (t) => {
  const h = await witnessed(t, "offline");
  const rejected = { code: "UNAUTHORIZED", message: "refused before the move", detectedAt: Date.now() - 1000, config: fingerprintOf(h, h.old) };
  put(h, (doc, e) => { e.rejected = rejected; });
  h.moved.down = true;
  const add = await h.cli(["witness", "add", ...h.bind(h.moved), "--allow-offline", "--reason", "row: the new address is not up yet"], { json: true });
  t.diagnostic(`offline add: ${add.code} ${JSON.stringify(add.json?.error ?? add.json?.witness ?? null).slice(0, 300)}`);
  h.old.down = true;
  put(h, (doc, e) => { delete e.latest; });
  const before = entry(h);
  assert.notEqual(await said(h, ASK), "ALLOW", "the new address has not answered: nothing counts");
  assert.notEqual(await said(h, ["revoke", "grant:1"]), "done");
  assert.deepEqual([entry(h).url, entry(h).latest], [before.url, undefined], "no answer was stored, and the address was not replaced");
  const view = JSON.parse((await h.cli.ok(["witness", "status", "--no-remote", "--json"])).stdout);
  t.diagnostic(`status while the new address is silent: ${JSON.stringify(view).slice(0, 900)}`);
});

test("added while away, then moved before it was ever registered: the move is refused while its first address is silent, and says where the key is still bound", T, async (t) => {
  const h = await witnessed(t, "away");
  const second = await startWitnessServer(h.space, { name: "away-2.witness" }), first = await startProxy(h.space, second), later = await startProxy(h.space, second);
  const bind2 = (proxy) => [proxy.url, "--verifier-key", second.verifierKey, "--token", second.token];
  first.down = true;
  const away = await h.cli(["witness", "add", ...bind2(first), "--allow-offline", "--reason", "row: the witness is away"], { json: true });
  t.diagnostic(`added while away: ${away.code} ${JSON.stringify(away.json?.error ?? null).slice(0, 300)}`);
  assert.equal(away.code, 0, "guard: bound while away");
  const mine = () => Object.values(side(h).witnesses).filter((e) => e.verifierKey === second.verifierKey);
  t.diagnostic(`entries of the witness that is away: ${JSON.stringify(mine()).slice(0, 400)}`);
  assert.ok(mine().every((e) => e.registered !== true && e.latest === undefined), "not registered, no answer");
  // Moved before it was ever registered; the new address answers.
  const moved = await h.cli(["witness", "add", ...bind2(later)], { json: true });
  t.diagnostic(`moved: ${moved.code} ${JSON.stringify(moved.json?.error ?? null).slice(0, 300)}`);
  // As it is (the limit of W2-2): every bound witness is asked before the new binding is written, and this one is away.
  assert.deepEqual([moved.code, moved.json?.error?.code, moved.json?.error?.context?.movedFrom], [1, "WITNESS_UNAVAILABLE", first.url]);
  assert.ok(moved.json.error.message.startsWith(`This key is still bound at ${first.url}. The required witness check failed.`), moved.json.error.message);
  assert.deepEqual(mine(), [], "nothing was stored for it");
  // And it still counts for nothing: with the first witness silent too, nothing opens.
  put(h, (doc) => { for (const e of Object.values(doc.witnesses)) delete e.latest; });
  h.old.down = true;
  assert.notEqual(await said(h, ASK), "ALLOW");
});

test("the new address answers for itself: a program that learned the head at the old address does not count it for the new one", T, async (t) => {
  const h = await witnessed(t, "fresh");
  freshProcess();
  const early = ownerOn(h.history);
  t.after(() => early.close());
  await early.checkWitnesses({ force: true });
  await move(h);
  put(h, (doc, e) => { delete e.latest; });
  h.moved.down = true;
  // The same process (it learned the head at the old address a moment ago), a new handle, the witness bound at the new address.
  const late = ownerOn(h.history);
  t.after(() => late.close());
  assert.throws(() => late.observe(), (error) => error.code === "WITNESS_UNAVAILABLE", "nothing learned at the old address opens it");
  await assert.rejects(late.checkWitnesses(), (error) => error.code === "WITNESS_UNAVAILABLE" && error.detail?.reason === "UNREACHABLE");
  assert.equal(entry(h).latest, undefined, "and no old answer was stored under the new address");
  h.moved.down = false;
  await late.checkWitnesses({ force: true });
  assert.equal(entry(h).url, h.moved.url);
});

test("another key at that origin is not overwritten", T, async (t) => {
  const h = await witnessed(t, "other");
  const stranger = h.server.verifierKey.replace(/.$/, (c) => (c === "A" ? "B" : "A"));
  put(h, (doc, e) => { e.verifierKey = stranger; });
  const planted = entry(h);
  await h.cli(["witness", "sync"]);
  await h.cli(ASK);
  assert.deepEqual(entry(h), planted, "the entry of the other key is untouched");
});

test("an address that no signed binding names is not taken: skipped as before, and the status says that the answer was not stored, and why", T, async (t) => {
  const h = await witnessed(t, "unbound");
  // A history without any binding; the witness comes from the caller's options only.
  const plain = h.space.path("plain.jsonl");
  await cliFor(plain).ok(["init", "--owner", "ops"]);
  const signer = core.loadOwnerKeyFile(core.ownerKeyPathFor(plain));
  const open = (proxy) => { const s = core.openHistoryStore(plain, { signer, witness: { witnesses: [{ url: proxy.url, verifierKey: h.server.verifierKey, token: h.server.token }] } }); t.after(() => s.close()); return s; };
  freshProcess();
  const first = open(h.old);
  await first.checkWitnesses({ force: true });
  const stored = Object.values(JSON.parse(readFileSync(`${plain}.witness.json`, "utf8")).witnesses)[0];
  assert.equal(stored.url, h.old.url, "guard: stored at the first address");
  first.close();
  freshProcess();
  const second = open(h.moved);
  await second.checkWitnesses({ force: true });
  assert.deepEqual(second.witnessStatus().witnesses[0].answerNotStored, { reason: "ADDRESS_NOT_BOUND", storedUrl: h.old.url });
  assert.deepEqual(Object.values(JSON.parse(readFileSync(`${plain}.witness.json`, "utf8")).witnesses)[0], stored, "the entry is untouched");
});

test("moved with --allow-offline while the new address is silent: once it answers, witness sync stores its answer at the new address", T, async (t) => {
  const h = await witnessed(t, "awaymove");
  h.moved.down = true;
  const add = await h.cli(["witness", "add", ...h.bind(h.moved), "--allow-offline", "--reason", "row: the new address is not up yet"], { json: true });
  assert.equal(add.code, 0, "guard: bound at the new address without a receipt");
  h.old.down = true;
  h.moved.down = false;
  await h.cli.ok(["agent", "create", "agent:2"]);
  const sync = await h.cli(["witness", "sync"], { json: true });
  t.diagnostic(`sync: ${sync.code} ${JSON.stringify(sync.json?.error ?? null).slice(0, 300)}`);
  await h.cli(["witness", "sync"]);
  const after = entry(h), head = diskHead(h.history);
  t.diagnostic(`entry: ${JSON.stringify({ url: after.url, registered: after.registered, latest: after.latest?.head?.position ?? null, sealed: after.latest?.seal !== undefined, pending: side(h).pending?.length })}`);
  assert.deepEqual([after.url, after.latest?.head?.position], [h.moved.url, head.position], "the entry is at the new address with the new answer");
  assert.deepEqual(side(h).pending, [], "the queue is empty");
  assert.doesNotMatch(await status(h), /ANSWER NOT STORED/);
  // Not asserted: the seal. A binding without a receipt is never sealed (as on the base, moved or not), so this answer is
  // asked again each time.
});

test("a program that opened before the move and still reaches the old address: its status never tells it to bind the old address", T, async (t) => {
  const h = await witnessed(t, "behind");
  freshProcess();
  const early = ownerOn(h.history);
  t.after(() => early.close());
  await early.checkWitnesses({ force: true });
  await h.cli.ok(["witness", "add", ...h.bind(h.moved)]); // the old address keeps answering
  await h.cli.ok(["witness", "sync"]);
  assert.equal(entry(h).url, h.moved.url, "guard: moved");
  await early.checkWitnesses({ force: true }).catch(() => undefined);
  await early.flush().catch(() => undefined);
  const view = early.witnessStatus().witnesses.map((w) => ({ url: w.url, not: w.answerNotStored ?? null }));
  t.diagnostic(`the early program's view: ${JSON.stringify(view)}`);
  for (const w of view) if (w.not !== null) assert.deepEqual(w.not, { reason: "PROGRAM_BEHIND", storedUrl: h.moved.url });
  assert.equal(entry(h).url, h.moved.url, "the address stays the bound one");
});

test("a second program that opened before the move does not turn the address back", T, async (t) => {
  const h = await witnessed(t, "second");
  freshProcess();
  const early = ownerOn(h.history);
  t.after(() => early.close());
  await early.checkWitnesses({ force: true });
  await move(h);
  await h.cli.ok(["witness", "sync"]);
  assert.equal(entry(h).url, h.moved.url, "guard: moved");
  const moved = entry(h);
  await early.checkWitnesses({ force: true }).catch(() => undefined);
  await early.flush().catch(() => undefined);
  const after = entry(h);
  assert.equal(after.url, h.moved.url, "the address stays the bound one");
  assert.ok(after.latest.fetchedAt >= moved.latest.fetchedAt && after.latest.seal !== undefined, "and its answer stays sealed");
  assert.equal(await said(h, ASK), "ALLOW");
});

test("W2-2, words only: moving while the old address does not answer is refused as before, and the refusal says that the old address must answer first", T, async (t) => {
  const h = await witnessed(t, "late");
  // Without the sealed answer of a moment ago the command has to ask the bound address.
  put(h, (doc, e) => { delete e.latest; });
  h.old.down = true;
  const before = diskHead(h.history).position, r = await h.cli(["witness", "add", ...h.bind(h.moved)], { json: true });
  assert.deepEqual([r.code, r.json?.error?.code, r.json?.error?.context?.reason, diskHead(h.history).position], [1, "WITNESS_UNAVAILABLE", "UNREACHABLE", before], r.stdout);
  // The command line adds its usual closing sentence about files after it.
  assert.ok(r.json.error.message.startsWith(`This key is still bound at ${h.old.url}. The required witness check failed. Check which witnesses did not answer. Restore the necessary access before retrying the move. (The history is confirmed with its bound witnesses before a new address is bound, so a witness can be moved only while its old address still answers, or its port is forwarded to the new one.)`), r.json.error.message);
  assert.equal(r.json.error.context.movedFrom, h.old.url);
  assert.equal(entry(h).url, h.old.url, "nothing moved");
  // The same words when the command carries an override.
  const over = await h.cli(["witness", "add", ...h.bind(h.moved), "--allow-insecure-http", "--reason", "row: a move with an override"], { json: true });
  assert.deepEqual([over.code, over.json?.error?.code, over.json?.error?.context?.movedFrom, diskHead(h.history).position], [1, "WITNESS_UNAVAILABLE", h.old.url, before], over.stdout);
  assert.ok(over.json.error.message.startsWith(`This key is still bound at ${h.old.url}. The required witness check failed.`), over.json.error.message);
});
