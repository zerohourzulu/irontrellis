// Checkout-only reader in a fresh Node process. The test explicitly
// supplies its own temporary paths after the module graph loads.
import assert from "node:assert/strict";
import { bindAccountHomeForTests } from "#test-seams";
import { readAccount } from "../../dist/guard-account-reader.js";
import { once } from "node:events";

const [{ directory, home, project }] = await once(process, "message");
bindAccountHomeForTests(directory, home);
const saved = readAccount();
assert.equal(saved.home, home);
assert.equal(saved.entries.length, 1);
assert.equal(saved.entries[0].project.path, project);
process.disconnect();
