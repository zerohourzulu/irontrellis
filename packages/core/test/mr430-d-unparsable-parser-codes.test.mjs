// MR-430 L-8 (second Fable review of 1183d385): since MR-428 a member named twice is refused as DUPLICATE_KEY on every line of
// every format, never as UNPARSABLE, so UNPARSABLE's meaning (history-reader-text.ts, the public INVALID_HISTORY reference) must
// not offer DUPLICATE_KEY as one of its parserCode values. Red at e26674cd: the meaning listed every strict-parser code,
// DUPLICATE_KEY included.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";

const { INVALID_HISTORY_REASON_MEANINGS } = await import("../src/history-reader-text.ts");
const { STRICT_JSON_CODES } = await import("../src/strict-json.ts");
const { parseLine } = await import("../src/store.ts");

const listedParserCodes = () => INVALID_HISTORY_REASON_MEANINGS.UNPARSABLE.split(": ")[1].replace(/\.$/, "").split(/, | or /);

test("MR-430 L-8: UNPARSABLE's meaning lists the strict parser's codes except DUPLICATE_KEY, which is its own closed reason", () => {
  assert.ok(!listedParserCodes().includes("DUPLICATE_KEY"), "DUPLICATE_KEY is refused with reason DUPLICATE_KEY on every line, so no UNPARSABLE refusal carries it as parserCode");
  assert.deepEqual(listedParserCodes(), STRICT_JSON_CODES.filter((code) => code !== "DUPLICATE_KEY"));
  assert.equal(typeof INVALID_HISTORY_REASON_MEANINGS.DUPLICATE_KEY, "string", "DUPLICATE_KEY stays a closed INVALID_HISTORY reason with its own meaning");
});

// A guard (already right at e26674cd, MR-428): the reason the meaning may drop DUPLICATE_KEY. A member named twice, nested in the
// event (not only at the top level, which mr428-line-reasons.test.mjs covers), is DUPLICATE_KEY in every format, with no parserCode.
test("MR-430 L-8: a nested duplicate member is refused as DUPLICATE_KEY, never UNPARSABLE with parserCode DUPLICATE_KEY, in every format", () => {
  const line = '{"version":"v","previousHash":null,"event":{"data":{"a":1,"a":2}},"recordHash":"h"}';
  for (const format of ["continuity-event/0.2", "irontrellis-event/1", "irontrellis-event/2"]) {
    assert.throws(() => parseLine(line, format, null, 5), (error) => {
      assert.equal(error.code, "INVALID_HISTORY", format);
      assert.equal(error.detail?.reason, "DUPLICATE_KEY", format + ": the duplicate-key refusal, not UNPARSABLE");
      assert.equal(error.detail?.parserCode, undefined, format + ": no parserCode beside the closed reason DUPLICATE_KEY");
      assert.equal(error.detail?.position, 5, format);
      return true;
    });
  }
});
