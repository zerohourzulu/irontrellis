import assert from "node:assert/strict";
import test from "node:test";
import { releaseNotes } from "./release-notes.mjs";

const heading = "## [1.2.3] — Release";
const notes = (text) => releaseNotes(text, "1.2.3");

test("extracts just the newest body and preserves Markdown spacing", () => {
  const body = "\n### Changes\n\n- One  \n- Two\n\n";
  assert.equal(notes(`# Changelog\n\n${heading}\n${body}## [1.2.2]\n⟦older⟧`), body);
  assert.equal(notes(`${heading}\r\nFirst release`), "First release\n");
});

test("requires a single top entry for the exact version with a nonempty body", () => {
  assert.throws(() => notes("# Changelog"), /must start/);
  assert.throws(() => notes(`## [1.2.30]\nOther\n${heading}\nText`), /must start/);
  assert.throws(() => notes(`${heading}\nText\n${heading}\nMore`), /repeats/);
  assert.throws(() => notes(`${heading}\n  \n## [1.2.2]\nOlder`), /no release notes/);
});

test("reports draft lines in both the heading and the body before printing", () => {
  assert.throws(() => notes(`# Changelog\n${heading} ⟦date⟧\n\n⟦count⟧\nMore ⟧`), /lines 2, 4, 5$/);
  assert.throws(() => notes(`${heading}\n⟦\nText`), /lines 2$/);
});
