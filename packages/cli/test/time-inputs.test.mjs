import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { test } from "node:test";
import { parseTime } from "../dist/history.js";

test("CLI time options do not guess dates from local and incomplete spellings", () => {
  for (const input of ["2027-2-29", "2027/02/29", "02/29/2027", "29 Feb 2027", "Feb 29, 2027",
    "2030-4-31", "2030/04/31 12:00:00", "01/02/2028", "03-04-2030", "2028-2-29", "1.5", "2028-02-29 "]) {
    for (const [name, option] of [["expires", "expires"], ["expiresAt", "expires"], ["notBefore", "not-before"], ["at", "at"]]) {
      assert.throws(() => parseTime(input, name), (error) =>
        error.message.startsWith("--" + option + " needs milliseconds") && error.message.includes("YYYY-MM-DD"));
    }
  }
});

test("CLI dates retain ISO precision, offsets, end-of-day and epoch milliseconds", () => {
  for (const [input, expected] of [
    ["2028-02", Date.UTC(2028, 1, 1)],
    ["2028-02-29", Date.UTC(2028, 1, 29)],
    ["+002028-02-29", Date.UTC(2028, 1, 29)],
    ["2030-04-30 12:00:00Z", Date.UTC(2030, 3, 30, 12)],
    ["2030-04-30T23:30-0400", Date.UTC(2030, 4, 1, 3, 30)],
    ["2030-01-01T00:30:00.125+09:00", Date.UTC(2029, 11, 31, 15, 30, 0, 125)],
    ["2032-02-29T24:00:00Z", Date.UTC(2032, 2, 1)],
    ["1936483200000", 1936483200000],
  ]) assert.equal(parseTime(input, "notBefore"), expected);
  const start = Date.now();
  const future = parseTime("+7d", "expires");
  assert.ok(future >= start + 604800000 && future <= Date.now() + 604800000);
});
