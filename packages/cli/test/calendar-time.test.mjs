import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { test } from "node:test";
import { parseTime } from "../dist/history.js";

test("the CLI refuses an ISO day that would roll into the next month", () => {
  for (const value of ["2027-02-29", "2028-02-30T01:30:00-07:00", "2030-04-31", "2100-02-29T00:00:00Z"]) {
    assert.throws(() => parseTime(value, "expires"), /--expires needs a valid calendar date/);
    assert.throws(() => parseTime(value, "notBefore"), /--not-before needs a valid calendar date/);
    assert.throws(() => parseTime(value, "at"), /--at needs a valid calendar date/);
  }
});

test("CLI dates use the written day before applying the clock and offset", () => {
  assert.equal(parseTime("2000-02-29", "at"), Date.UTC(2000, 1, 29));
  assert.equal(parseTime("2030-04-30T23:30:00-07:00", "expires"), Date.UTC(2030, 4, 1, 6, 30));
  assert.equal(parseTime("2030-01-01T00:30:00+09:00", "at"), Date.UTC(2029, 11, 31, 15, 30));
  assert.equal(parseTime("2032-02-29T24:00:00Z", "notBefore"), Date.UTC(2032, 2, 1));
  assert.equal(parseTime("1936483200000", "expires"), 1936483200000);
});
