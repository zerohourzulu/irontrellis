import test from "node:test";
import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { createServer } from "node:http";
import { copyFileSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import * as core from "@ramex-labs/irontrellis";
import { fakeRekorV2 } from "../../core/test/helpers/fake-rekor.mjs";
import { fakeTsa } from "../../core/test/helpers/fake-tsa.mjs";
import { twoOfTwo, start, events, nthPrepared } from "./support/cosign-fixture.mjs";
import { serve, pemOf } from "./support/rekor-fixture.mjs";
import { printedAnchorCompletion } from "./support/anchor-advice.mjs";

for (const earlyMove of [false, true]) test(earlyMove ? "head change before TSA leaves timestamps unavailable and completion uses the original paths" :
  "compound anchor with TSA, missing final signer and a new head completes offline with fresh signatures", async t => {
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: { threshold: 1, byType: { ANCHOR_RECORDED: 2 } } });
  const trusted = join(h.dir, "trusted");
  copyFileSync(h.history, trusted);
  const before = readFileSync(h.history);
  const log = fakeRekorV2(), logFile = join(h.dir, "log.pem"), tsa = fakeTsa({ now: Date.parse("2026-11-04T10:00:00Z") });
  writeFileSync(logFile, pemOf(log));
  const journal = h.history + ".dispositions.jsonl";
  const jobs = [];
  const spawn = args => { const job = start(args); jobs.push(job); return job; };
  t.after(async () => {
    for (const j of jobs) if (!j.finished()) j.child.kill();
    await Promise.all(jobs.map(j => j.done));
  });
  const moveHead = async () => {
    const owner = core.openLocalOwner({ historyFile: h.history, domain: h.domain, owner: "operations", controller: "operator", signer: h.o1, now: Date.now });
    try { await owner.createAgent({ id: "intervening-agent" }); await owner.flush(); } finally { owner.close(); }
  };
  let peer, armedAtHandoff;
  const url = await serve(t, { fetch: async (...args) => {
    armedAtHandoff = core.readDispositionLog(journal).lines.filter(l => l.kind === "anchor-disclosure-armed");
    peer.child.kill();
    const reply = await log.fetch(...args);
    if (earlyMove) await moveHead();
    return reply;
  } });
  let tsaCalls = 0;
  const server = createServer(async (req, res) => {
    tsaCalls++;
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const reply = await tsa.fetch("http://x" + req.url, { method: req.method, body: Buffer.concat(chunks) });
    res.writeHead(reply.status);
    res.end(Buffer.from(await reply.arrayBuffer()));
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const tsaUrl = "http://127.0.0.1:" + server.address().port + "/timestamp";
  const chain = join(h.dir, "tsa.pem");
  writeFileSync(chain, tsa.chain.map(c => new X509Certificate(c).toString()).join(""));
  const writer = spawn(["anchor", "--kind", "rekor", "--url", url, "--log-origin", log.log.origin, "--log-key", logFile,
    "--tsa-url", tsaUrl, "--tsa-chain", chain, "--allow-remote", "--allow-public-log", "--reason", "fixture disclosure",
    "--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", "6s"]);
  const file = await nthPrepared(h.cosignDir, 1, writer);
  const refused = await spawn(["cosign", file, "--yes", "--key", h.o2File, "--trusted-evidence", h.history + ".head", "--replay-history", trusted]).done;
  assert.equal(refused.value?.error?.code, "COSIGN_BASE_EVIDENCE_NOT_INDEPENDENT", refused.stdout);
  assert.equal(armedAtHandoff, undefined);
  assert.equal(tsaCalls, 0);
  assert.equal(log.requests.length, 0);
  assert.equal(tsaCalls, 0);
  const { request } = JSON.parse(readFileSync(file));
  assert.equal(request.input.target.tsa.url, tsaUrl);
  assert.deepEqual(request.input.target.tsa.authorities[0].chain, tsa.chain.map(core.sha256Hex));
  peer = spawn(["cosign", file, "--key", h.o2File, "--trusted-history", trusted, "--yes"]);
  const failed = await writer.done;
  assert.equal(failed.value?.error.code, "ANCHOR_RECORD_PENDING", failed.stdout + failed.stderr);
  assert.equal(armedAtHandoff.length, 1);
  assert.equal(armedAtHandoff[0].approvals.length, 2);
  assert.equal(armedAtHandoff[0].intentIds.length, 2);
  assert.equal(log.requests.length, 1);
  assert.equal(tsaCalls, earlyMove ? 0 : 2);
  if (!earlyMove) assert.deepEqual(readFileSync(h.history), before);
  assert.equal(core.openIntents(core.readDispositionLog(journal)).length, 2);
  if (!earlyMove) await moveHead();
  copyFileSync(h.history, trusted);
  const dir = join(h.dir, "completion"); mkdirSync(dir, { mode: 0o700 });
  const args = ["anchor", "--complete", request.input.attemptId, "--history", h.history, "--cosign-dir", dir, "--cosign-timeout", "15s"];
  const missingDirectory = await spawn(["anchor", "--complete", request.input.attemptId, "--history", h.history]).done;
  assert.equal(missingDirectory.value.error.context.reason, "ANCHOR_SIGNATURES_REQUIRED", missingDirectory.stdout);
  // The printed command, each word quoted by this platform's rule, with the two placeholders filled. It is run below. It names
  // the journal by its resolved path (on macOS the temporary folder is behind a link).
  const printed = printedAnchorCompletion(missingDirectory.value.error.message, { attempt: request.input.attemptId, history: h.history, journal: realpathSync(journal), directory: dir });
  assert.equal(log.requests.length, 1);
  assert.equal(tsaCalls, earlyMove ? 0 : 2);
  assert.deepEqual(readFileSync(h.history), readFileSync(trusted));
  const guide = readFileSync(new URL("../../../docs/reference/anchoring-rekor.md", import.meta.url), "utf8");
  assert.match(guide, /resolved path of any disposition journal/);
  assert.match(guide, /timestamps still to be requested as unavailable/);
  const movedHistory = join(h.dir, "copy.jsonl");
  for (const suffix of ["", ".head", ".anchor-receipt." + request.input.attemptId + ".json"]) copyFileSync(h.history + suffix, movedHistory + suffix);
  copyFileSync(core.ownerKeyPathFor(h.history), core.ownerKeyPathFor(movedHistory));
  const movedJournal = join(h.dir, "copy.dispositions.jsonl");
  copyFileSync(journal, movedJournal);
  for (const [history, dispositionLog] of [[movedHistory, journal], [h.history, movedJournal]]) {
    const rejected = await spawn(["anchor", "--complete", request.input.attemptId, "--history", history, "--disposition-log", dispositionLog, "--cosign-dir", dir]).done;
    assert.equal(rejected.value?.error?.code, "ANCHOR_RECEIPT_INVALID", rejected.stdout);
    assert.match(rejected.stdout, /another attempt, history file or disposition journal/);
  }
  // The printed command as it stands; the time limit is the test's own.
  const completion = spawn([...printed.argv, "--cosign-timeout", "15s"]);
  const consent = await nthPrepared(dir, 1, completion);
  const second = await spawn(["cosign", consent, "--key", h.o2File, "--trusted-history", trusted, "--yes"]).done;
  assert.equal(second.code, 0, second.stdout + second.stderr);
  assert.equal(second.value.signedRounds.length, 1, "only the actual anchor requires both signatures");
  const done = await completion.done;
  assert.equal(done.code, 0, done.stdout + done.stderr);
  assert.deepEqual(done.value.anchoredHead, request.head);
  const final = events(h.history).slice(-3);
  assert.deepEqual(final.map(e => e.type), ["ANCHOR_RECORDED", "OVERRIDE_DISPOSITION_RECORDED", "OVERRIDE_DISPOSITION_RECORDED"]);
  if (earlyMove) for (const field of ["attestationTimestamp", "checkpointTimestamp"]) {
    const stamp = final[0].data.receipt[field];
    assert.ok(stamp.unavailable, field);
    assert.equal(stamp.token, undefined);
  }
  assert.equal(final[0].data.additionalControlAuthorizations.length, 1);
  assert.deepEqual(final.slice(1).map(e => e.data.intentId), armedAtHandoff[0].intentIds);
  assert.equal(core.openIntents(core.readDispositionLog(journal)).length, 0);
  const saved = readFileSync(h.history);
  assert.equal((await spawn(args).done).code, 0);
  assert.deepEqual(readFileSync(h.history), saved);
  assert.equal(log.requests.length, 1);
  assert.equal(tsaCalls, earlyMove ? 0 : 2);
});

test("two approved anchor commands that passed preflight cannot both submit", async t => {
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: { threshold: 1, byType: { OVERRIDE_DISPOSITION_RECORDED: 2 } } });
  const target = fakeRekorV2(), trusted = join(h.dir, "trusted"), key = join(h.dir, "log.pem");
  const server = createServer(async (req, res) => {
    let body = ""; for await (const chunk of req) body += chunk;
    await target.fetch("http://x" + req.url, { method: req.method, body });
    res.destroy();
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  copyFileSync(h.history, trusted);
  writeFileSync(key, pemOf(target));
  const jobs = [];
  const launch = args => { const job = start(args); jobs.push(job); return job; };
  try {
    const attempts = [];
    for (const name of ["first", "second"]) {
      const dir = join(h.dir, name), journal = join(h.dir, name + ".jsonl");
      mkdirSync(dir, { mode: 0o700 });
      const writer = launch(["anchor", "--kind", "rekor", "--url", `http://127.0.0.1:${server.address().port}`,
        "--log-origin", target.log.origin, "--log-key", key, "--allow-remote", "--reason", name,
        "--disposition-log", journal, "--history", h.history, "--cosign-dir", dir, "--cosign-timeout", "15s"]);
      const file = await nthPrepared(dir, 1, writer);
      attempts.push({ writer, file, journal });
    }
    for (const [index, { writer, file }] of attempts.entries()) {
      launch(["cosign", file, "--key", h.o2File, "--trusted-history", trusted, "--yes"]);
      const result = await writer.done;
      assert.notEqual(result.code, 0);
      if (index === 1) {
        assert.equal(result.value?.error?.code, "ANCHOR_ATTEMPT_PENDING", result.stdout);
        assert.equal(result.value.error.context.journal, realpathSync(attempts[0].journal)); // the pending reference names it canonically (macOS: /var -> /private/var)
        assert.match(result.value.error.message, /--archived-entry/);
      }
      assert.equal(target.requests.length, 1);
    }
  } finally {
    for (const job of jobs) if (!job.finished()) job.child.kill();
    await Promise.all(jobs.map(job => job.done));
  }
});

for (const change of ["head", "target"]) {
  test("anchor disclosure refuses a changed " + change + " before contacting the target", async t => {
    const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: { threshold: 1, byType: { OVERRIDE_DISPOSITION_RECORDED: 2 } } });
    const target = fakeRekorV2(), url = await serve(t, target);
    const trusted = join(h.dir, "trusted"), key = join(h.dir, "log.pem");
    copyFileSync(h.history, trusted);
    writeFileSync(key, pemOf(target));
    const writer = start(["anchor", "--kind", "rekor", "--url", url, "--log-origin", target.log.origin, "--log-key", key,
      "--allow-remote", "--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", "8s", "--reason", "check authorization at dispatch"]);
    let peer;
    try {
      const file = await nthPrepared(h.cosignDir, 1, writer);
      if (change === "head") {
        const owner = core.openLocalOwner({ historyFile: h.history, domain: h.domain, owner: "operations", controller: "operator", signer: h.o1, now: Date.now });
        try { await owner.createAgent({ id: "competing-head" }); await owner.flush(); } finally { owner.close(); }
        peer = start(["cosign", file, "--key", h.o2File, "--trusted-history", trusted, "--yes"]);
      } else {
        const proposal = JSON.parse(readFileSync(file));
        proposal.request.input.target.url = url + "/changed";
        writeFileSync(file, JSON.stringify(proposal));
        peer = start(["cosign", file, "--key", h.o2File, "--trusted-history", trusted, "--yes"]);
        assert.notEqual((await peer.done).code, 0);
      }
      const done = await writer.done;
      assert.notEqual(done.code, 0);
      const lines = core.readDispositionLog(h.history + ".dispositions.jsonl").lines;
      assert.ok(lines.some(l => l.kind === "outcome" && l.result === "not-applied"));
      assert.ok(!lines.some(l => l.kind === "anchor-disclosure-armed"));
      assert.equal(target.requests.length, 0);
    } finally {
      if (peer && !peer.finished()) peer.child.kill();
      if (!writer.finished()) writer.child.kill();
      await Promise.all([writer.done, peer?.done]);
    }
  });
}

for (const ownerPolicy of [{ threshold: 2 }, { threshold: 1, byType: { OVERRIDE_DISPOSITION_RECORDED: 2 } }]) {
  test("anchor approvals bind the attempt, destinations, notices and credential under " + JSON.stringify(ownerPolicy), async t => {
    const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy });
    const reader = core.openHistoryStore(h.history, { inspect: true, witness: false });
    t.after(() => reader.close());
    const state = reader.state(), target = fakeRekorV2();
    const at = Date.now(), notice = core.noticeForPath("anchor --allow-remote");
    const attestation = await core.attestHead(h.o1, state.genesis.domain, state.head, state.hashAlgorithm);
    const attemptId = "de".repeat(16);
    const input = { attemptId, operationId: "720ac12f-ee00-4093-885d-94020d44dee6", requestedAt: at, deadline: at + 60000,
      requesterKeyId: h.o1.keyId, journalId: state.head.hash, attestation, intentLineHashes: [state.head.hash],
      dispositions: [{ path: "anchor --allow-remote", noticeId: notice.noticeId, noticeSha256: core.noticeSha256(notice.text),
        intentId: attemptId, intentAt: at, reason: "fixture", operator: { osUser: null, uid: null, host: null } }],
      target: { url: "http://127.0.0.1:18001", origin: target.log.origin, logKey: target.publicKey.export({ type: "spki", format: "der" }).toString("base64"),
        publisherKey: core.publisherSpkiOf(core.freshRekorPublisherKey()), witnesses: [], tsa: null } };
    const request = core.prepareAnchorDisclosure(state, input);
    const [first, second] = await Promise.all([h.o1, h.o2].map(k => core.approveAnchorDisclosure(state, request, k)));
    const quorum = (q, approvals) => core.anchorApprovalQuorum(state, q, approvals);
    assert.equal(quorum(request, [first]), false);
    assert.equal(quorum(request, [first, second]), true);
    for (const repeated of [first, { ...second, keyId: first.keyId }]) assert.throws(() => quorum(request, [first, repeated]),
      { name: "EngineError", code: "CONTROL_AUTHORIZATION_INVALID", message: /^Invalid or repeated anchor disclosure approval\.$/ });
    assert.throws(() => quorum(request, [{ ...first, keyId: second.keyId }]),
      { name: "EngineError", code: "CONTROL_AUTHORIZATION_INVALID", message: /^Invalid or repeated anchor disclosure approval\.$/ });
    assert.throws(() => core.prepareAnchorDisclosure(state, { ...input, undeclared: true }),
      { name: "EngineError", code: "CONTROL_AUTHORIZATION_INVALID", message: /^The disclosure contains unsupported fields\.$/ });
    for (const edit of [
      q => { q.operationId = "52a7d518-2fb6-452e-a4e7-88694b4cecb0"; },
      q => { q.deadline++; }, q => { q.journalId = state.eventHistoryHashes[0]; },
      q => { q.intentLineHashes[0] = state.eventHistoryHashes[0]; }, q => { q.dispositions[0].reason += " changed"; },
      q => { q.dispositions[0].noticeId += " changed"; }, q => { q.target.url += "/changed"; },
      q => { q.target.origin += "-changed"; }, q => { q.target.publisherKey = core.publisherSpkiOf(core.freshRekorPublisherKey()); },
      q => { q.target.tsa = { url: "http://127.0.0.1:18002", authorities: [{ chain: [state.head.hash], validFrom: null, validUntil: null }] }; },
    ]) {
      const changed = structuredClone(input);
      edit(changed);
      // The changed notice id is refused while preparing; every other change prepares, and the approvals no longer verify.
      assert.throws(() => quorum(core.prepareAnchorDisclosure(state, changed), [first, second]),
        { name: "EngineError", code: "CONTROL_AUTHORIZATION_INVALID", message: /^(Invalid or repeated anchor disclosure approval|An anchor intent or installed notice differs)\.$/ });
    }
    const wall = t.mock.method(Date, "now", () => input.deadline - 1);
    assert.equal(quorum(request, [first, second]), true);
    wall.mock.mockImplementation(() => input.deadline);
    assert.throws(() => quorum(request, [first, second]), /deadline/);
    await assert.rejects(core.approveAnchorDisclosure(state, request, h.o2), /deadline/);
    assert.equal(target.requests.length, 0);
  });
}
