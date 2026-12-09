// The override notice catalog's first retirement (batch 12): hook.init.allow-run-shell/1 advised running the hook as a
// separate OS user, which 1.0.0-rc.3 refuses for the hook (HOOK_ACCOUNT_UNSUPPORTED). The catalog rule (notices.ts): "an
// entry is never changed or removed, a wording change gets a new edition, and a retired notice stays". So /2 takes the path,
// and /1 stays with its text and pin, shown for no path, resolvable by id.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const { OVERRIDE_NOTICES, noticeSha256, noticeForPath, resolveNotice } = await import("../src/notices.ts");
const pins = JSON.parse(readFileSync(fileURLToPath(new URL("./fixtures/notice-catalog-pins.json", import.meta.url)), "utf8")).pins;

test("retirement: hook.init.allow-run-shell/1 keeps its pinned text and resolves by id; the path shows /2 only", () => {
  // The catalog rule: an entry is never changed or removed, a wording change gets a new edition, and a retired notice stays.
  const pin = (id) => pins.find((p) => p.noticeId === id);
  const retired = OVERRIDE_NOTICES.find((n) => n.noticeId === "hook.init.allow-run-shell/1");
  assert.ok(retired, "the retired edition stays in the catalog");
  assert.deepEqual(retired.pathIds, [], "a retired edition is shown for no path");
  assert.equal(noticeSha256(retired.text), pin("hook.init.allow-run-shell/1").sha256);
  assert.equal(resolveNotice(retired.noticeId, pin("hook.init.allow-run-shell/1").sha256).status, "FOUND");
  const shown = noticeForPath("hook init --allow run-shell");
  assert.equal(shown?.noticeId, "hook.init.allow-run-shell/2");
  assert.equal(noticeSha256(shown.text), pin("hook.init.allow-run-shell/2").sha256);
  assert.match(shown.text, /asks a person to approve each signature/);
  assert.doesNotMatch(shown.text, /separate OS user/);
  assert.equal(OVERRIDE_NOTICES.filter((n) => n.pathIds.includes("hook init --allow run-shell")).length, 1);
});
