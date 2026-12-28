// NEXT-RELEASE item 13, DESIGN-COMPARE-01 rule K5 (CT17): a sealed rotation prepared by the release build and published by
// the compare build, and the reverse. The rotation's sealed source digest is the whole-file SHA-256 (store.ts preparation),
// checked at publication against hashHistoryPrefix and the replay's running digest; the compare prototype changes none of
// them, so both directions must publish the same bytes. Each side runs with keeping forced (IRONTRELLIS_TEST_KEPT_HISTORY, read
// only by the compare build's live seams) and the kept-history setting on. Not a *.test.mjs file: it needs both builds and runs only where both exist:
//   IRONTRELLIS_ITEM13_RELEASE_CORE=<release packages/core>  (rc.3, 3c5973d9; its test/support/seams-live.mjs must be there)
//   IRONTRELLIS_ITEM13_RELEASE_ENTRY=dist|src  (default dist)   IRONTRELLIS_ITEM13_CHANGED_ENTRY=dist|src  (default src)
//   node scripts/with-test-seams.mjs --test --experimental-strip-types packages/core/test/item13cmp-cross-version.cross.mjs
// Without IRONTRELLIS_ITEM13_RELEASE_CORE it FAILS (a skip is not a pass).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";
import { baseHistory, bindWitness, MiB, OWNER } from "./support/f5-fixture.mjs";

const { openHistoryStore } = await import("../src/store.ts");
const { pendingRotationPathFor, readPendingRotation } = await import("../src/rotation-pending.ts");
const SIDE = fileURLToPath(new URL("./support/item13cmp-rotation-side.mjs", import.meta.url));
const CHANGED = { coreDir: fileURLToPath(new URL("..", import.meta.url)), entry: process.env.IRONTRELLIS_ITEM13_CHANGED_ENTRY ?? "src", label: "changed" };
const RELEASE = { coreDir: process.env.IRONTRELLIS_ITEM13_RELEASE_CORE, entry: process.env.IRONTRELLIS_ITEM13_RELEASE_ENTRY ?? "dist", label: "release" };
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");

function side(build, mode, options) {
  return new Promise((resolve, reject) => {
    const env = { ...process.env, IRONTRELLIS_TEST_KEPT_HISTORY: "512:0:67108864", IRONTRELLIS_KEPT_HISTORY_MIB: "128" };
    const child = spawn(process.execPath, [SIDE, build.coreDir, build.entry, mode, JSON.stringify(options)], { stdio: ["ignore", "pipe", "pipe"], env });
    let output = "";
    child.stdout.on("data", (chunk) => { output += chunk; });
    child.stderr.on("data", (chunk) => { output += chunk; });
    const timer = setTimeout(() => child.kill("SIGKILL"), 120_000);
    child.on("error", reject);
    child.on("close", (status, signal) => { clearTimeout(timer); resolve({ status, signal, output }); });
  });
}

test("item 13 compare CT17/K5 the release build names the second build", () => {
  assert.ok(RELEASE.coreDir, "IRONTRELLIS_ITEM13_RELEASE_CORE names the release packages/core (rc.3 at 3c5973d9)");
  assert.ok(existsSync(join(RELEASE.coreDir, RELEASE.entry === "dist" ? "dist/owner.js" : "src/owner.ts")), "the release build is there");
  assert.ok(existsSync(join(RELEASE.coreDir, "test/support/seams-live.mjs")), "the release's test seams are there");
  assert.notEqual(realpathSync(RELEASE.coreDir), realpathSync(CHANGED.coreDir), "two different builds");
});

for (const [prepare, publish] of [[RELEASE, CHANGED], [CHANGED, RELEASE]]) {
  test("item 13 compare CT17/K5 a sealed rotation prepared by the " + prepare.label + " build is published by the " + publish.label + " build", async (t) => {
    assert.ok(RELEASE.coreDir, "IRONTRELLIS_ITEM13_RELEASE_CORE is set");
    let clock = Date.now();
    const now = () => (clock += 1);
    const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), "irontrellis-item13cmp-cross-")));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    // Two 1 MiB blocks and a partial third: the base ends inside a partial block, at the product block size.
    const { historyFile, domain } = await baseHistory(join(root, "base"), 2.5 * MiB, { now });
    const witness = await startFakeWitness({ name: "item13cmp-cross", seed: 1313 });
    t.after(() => witness.close());
    const policy = await bindWitness({ historyFile, domain, now, witness });
    const options = { historyFile, domain, ...OWNER, witness: policy };
    const original = readFileSync(historyFile);
    const prepared = await side(prepare, "prepare", options);
    assert.match(prepared.output, /CUT rotation-publication-verified/, prepared.output);
    assert.equal(prepared.signal, "SIGKILL", JSON.stringify(prepared));
    const record = readPendingRotation(pendingRotationPathFor(historyFile));
    assert.ok(record, "the sealed record is on disk");
    assert.equal(record.source.bytes, original.length);
    assert.equal(record.source.sha256, "0x" + sha(original), "the sealed source digest is the whole-file SHA-256");
    assert.deepEqual(readFileSync(historyFile), original, "nothing published yet");
    const posts = () => witness.state.requests.filter((r) => r.startsWith("POST ") && r.endsWith("/key-events")).length;
    const before = posts();
    const published = await side(publish, "resume", options);
    assert.equal(published.status, 0, published.output);
    assert.match(published.output, /RESUMED/, published.output);
    assert.equal(posts(), before, "no second witness submission");
    assert.equal(existsSync(pendingRotationPathFor(historyFile)), false, "the pending record is cleared");
    const after = readFileSync(historyFile);
    assert.deepEqual(after.subarray(0, original.length), original, "published over the unchanged original");
    const reader = openHistoryStore(historyFile, { inspect: true, witness: false });
    try {
      assert.deepEqual(reader.state().events.slice(record.head.position, record.finalHead.position + 1), [record.event, ...record.dispositions]);
    } finally { reader.close(); }
  });
}
