// The override notice catalog (4ge/4gf; spec 2.3 "The notice text"; catalog rulings 5 Nov 2026): append-only, exact
// bytes, one notice per path id, every history-writing path covered, and how an auditor resolves a recorded notice.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const { OVERRIDE_NOTICES, noticeSha256, noticeForPath, resolveNotice } = await import("../src/notices.ts");
const { OVERRIDE_HISTORY_PATHS } = await import("../src/events.ts");
const pins = JSON.parse(readFileSync(fileURLToPath(new URL("./fixtures/notice-catalog-pins.json", import.meta.url)), "utf8")).pins;

test("append-only: every pinned notice is still in the catalog with the same sha256 (never changed, never removed)", () => {
  const byId = new Map(OVERRIDE_NOTICES.map((n) => [n.noticeId, n]));
  for (const pin of pins) {
    const n = byId.get(pin.noticeId);
    assert.ok(n, `${pin.noticeId} was removed: a retired notice stays in the catalog`);
    assert.equal(noticeSha256(n.text), pin.sha256, `${pin.noticeId} changed: a new wording needs a new edition`);
  }
  assert.equal(OVERRIDE_NOTICES.length, pins.length, "a new notice needs its pin");
});

test("exact bytes: UTF-8, LF only, exactly one trailing LF; a CRLF copy hashes differently", () => {
  for (const n of OVERRIDE_NOTICES) {
    assert.ok(!n.text.includes("\r"), `${n.noticeId}: CR`);
    assert.ok(n.text.endsWith("\n") && !n.text.endsWith("\n\n"), `${n.noticeId}: exactly one trailing LF`);
    assert.notEqual(noticeSha256(n.text.replace(/\n/g, "\r\n")), noticeSha256(n.text));
  }
});

test("ids: <slug>/<edition>, unique; each path id has at most one notice; every history-writing path has one", () => {
  const ids = OVERRIDE_NOTICES.map((n) => n.noticeId);
  assert.equal(new Set(ids).size, ids.length);
  for (const id of ids) assert.match(id, /^[a-z0-9][a-z0-9.-]*\/[1-9][0-9]*$/);
  const paths = OVERRIDE_NOTICES.flatMap((n) => n.pathIds);
  assert.equal(new Set(paths).size, paths.length, "a path id appears in two notices");
  const { reserved } = JSON.parse(readFileSync(new URL("./fixtures/reserved-notice-ids.json", import.meta.url)));
  for (const path of Object.keys(OVERRIDE_HISTORY_PATHS)) assert.ok(noticeForPath(path), path);
  for (const entry of reserved) {
    assert.ok(!ids.includes(entry.noticeId), entry.noticeId);
    for (const path of entry.pathIds) {
      assert.ok(!Object.hasOwn(OVERRIDE_HISTORY_PATHS, path), path);
      assert.equal(noticeForPath(path), undefined, path);
    }
  }
});

test("resolution: found with a matching hash; a mismatch is reported; an unknown id says what the hash still proves", () => {
  const n = OVERRIDE_NOTICES[0];
  assert.equal(resolveNotice(n.noticeId, noticeSha256(n.text)).status, "FOUND");
  const mismatch = resolveNotice(n.noticeId, "0x" + "0".repeat(64));
  assert.equal(mismatch.status, "HASH_MISMATCH");
  const unknown = resolveNotice("future.notice/9", "0x" + "1".repeat(64));
  assert.deepEqual(unknown, { status: "UNKNOWN", message: "notice text not in this release's catalog; the signed hash identifies which text was shown, but not what it said" });
});

test("docs/reference/override-notices.md is the catalog, generated (node scripts/generate-override-notices.mjs)", async () => {
  const { render, PAGE } = await import("../../../scripts/generate-override-notices.mjs");
  const m = await import("../src/notices.ts");
  assert.equal(readFileSync(PAGE, "utf8"), render(m), "the page differs from the catalog: run node scripts/generate-override-notices.mjs");
});

test("the public override and API references describe the released surfaces", () => {
  const docs = new URL("../../../docs/", import.meta.url);
  const api = readFileSync(new URL("API.md", docs), "utf8");
  const notices = readFileSync(new URL("reference/override-notices.md", docs), "utf8");
  const dispositions = readFileSync(new URL("reference/history-override-dispositions.md", docs), "utf8");
  assert.doesNotMatch(api, /Shared-owner staged admission candidate|\bV[12]\b/);
  assert.doesNotMatch(dispositions, /spec draft 04|failOpen.{0,12}true/);
  assert.match(dispositions, /hook init --allow run-shell.*reserved.*AUTHORITY_GRANTED/);
  assert.match(dispositions, /export verify --allow-unauthenticated-start.*~\/\.irontrellis\/dispositions\.jsonl/);
  const readCli = name => readFileSync(new URL("../../../packages/cli/src/" + name, import.meta.url), "utf8");
  const cliFiles = readdirSync(new URL("../../../packages/cli/src/", import.meta.url)).filter(f => f.endsWith(".ts"));
  const commandFiles = cliFiles.filter(f => f === "commands.ts" || /-(?:commands?|parts|report)\.ts$/.test(f));
  // Every file that registers an override is read: a command file under another name must be added above.
  const registering = cliFiles.filter(f => f !== "overrides.ts" && /\bwith(?:Log)?Overrides\(/.test(readCli(f)));
  assert.ok(registering.includes("commands.ts"), "the search finds them");
  assert.deepEqual(registering.filter(f => f !== "format2.ts" && !commandFiles.includes(f)), []);
  const commands = commandFiles.map(readCli).join("\n");
  const format2 = readCli("format2.ts");
  const registrations = commands + "\n" + format2;
  // Direct path objects, override flag pairs, and the two named counterparty constants.
  const cliPaths = new Set([...registrations.matchAll(/(?:path: |\[|REBIND = )"([a-z][a-z -]* --[a-z-]+|owner recover)"/g)].map(m => m[1]));
  const questionFlags = [...commands.matchAll(/\x60\$\{c\.name\} (--[a-z-]+)\x60/g)].map(m => m[1]);
  const questions = [...commands.matchAll(/questionOverrides\((status|authorize|why|survives|handover)\)/g)].map(m => m[1]);
  if (/c\.name === "export" \? questionOverrides\(c\)/.test(commands)) questions.push("export");
  for (const command of questions) for (const flag of questionFlags) cliPaths.add(command + " " + flag);
  const documented = notices.split("\n").filter(line => line.startsWith("| `"))
    .flatMap(line => [...line.split("|")[2].matchAll(/`([^`]+)`/g)].map(m => m[1]));
  const expectedPaths = new Set([...cliPaths, ...Object.keys(OVERRIDE_HISTORY_PATHS)]);
  assert.deepEqual(documented.sort(), [...expectedPaths].sort());
  const { reserved } = JSON.parse(readFileSync(new URL("./fixtures/reserved-notice-ids.json", import.meta.url)));
  for (const entry of reserved) for (const path of entry.pathIds) assert.ok(!notices.includes("`" + path + "`"), path);
});
