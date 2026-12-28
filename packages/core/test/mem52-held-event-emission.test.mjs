import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { eventHash, heldEventHash } from "../src/hash.ts";
import { OwnerMemoryLedger } from "../src/owner-memory-ledger.ts";

test("held event hashing emits signed safe integers without converting them to BigInt", t => {
  const event = {
    data: {
      values: [
        0, 9, 10, -9, -10, 99, 100, -999, 1000, 999_999_999_999_999,
        -1_000_000_000_000_000, Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER,
        -(2n ** 255n), 2n ** 255n
      ],
      text: 'quoted " and escaped \\ / é / 😀 / \n'
    },
    type: "TEST",
    timestamp: 1_799_000_000_000,
    version: "2"
  };
  const expected = eventHash(event);
  const ledger = new OwnerMemoryLedger({ stage3A: true });
  const toBigInt = BigInt;
  const convert = t.mock.method(globalThis, "BigInt", value => toBigInt(value));

  try {
    assert.equal(heldEventHash(event, ledger), expected);
    assert.equal(convert.mock.callCount(), 0, "the numeric event scalars require no BigInt conversion");
  } finally {
    convert.mock.restore();
  }
});

test("held event hashing copies unescaped ASCII in chunks and keeps canonical escapes", t => {
  const ascii = "ascii-with-several-buffer-boundaries".repeat(8);
  const escaped = 'quote" backslash\\ tab\t newline\n é 😀'.repeat(8);
  const event = { [ascii]: [ascii, escaped, { "κλειδί": "値" }] };
  const expected = eventHash(event);
  const ledger = new OwnerMemoryLedger({ stage3A: true });
  const codePointAt = String.prototype.codePointAt;
  let asciiVisits = 0;
  let escapedVisits = 0;
  const visitor = t.mock.method(String.prototype, "codePointAt", function(index) {
    if (this === ascii) asciiVisits++;
    if (this === escaped) escapedVisits++;
    return codePointAt.call(this, index);
  });

  try {
    assert.equal(heldEventHash(event, ledger), expected);
    assert.equal(asciiVisits, 0, "ASCII keys and values bypass the escaped code-point emitter");
    assert.ok(escapedVisits > 0, "mixed Unicode text still uses the escaped code-point emitter");
  } finally {
    visitor.mock.restore();
  }
});
