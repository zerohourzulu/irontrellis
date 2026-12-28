// Test support for ordinary printed advice. Accept only the two complete
// lines below. Never evaluate the surrounding diagnostic or guess a path.
import assert from "node:assert/strict";
import { expectedWord } from "./printed-command.mjs";

export function printedAnchorCompletion(message, { attempt, history, journal, directory, archive }) {
  const signing = directory !== undefined;
  assert.notEqual(signing, archive !== undefined, "supply either a signing directory or an archive");
  for (const word of [attempt, history, journal, signing ? directory : archive]) {
    assert.equal(typeof word, "string");
    assert.ok(word.length > 0 && !/[\p{Cc}\p{Zl}\p{Zp}]/u.test(word), "one printable line required");
  }
  const lines = message.split(/\r?\n/).filter(line => line.startsWith("irontrellis anchor --complete "));
  assert.equal(lines.length, 1, "expected one complete command line");
  const [line] = lines;
  let rest = line;
  let runnable = "";
  const argv = [];
  function take(literal, value, replacement = false) {
    const space = runnable ? " " : "";
    assert.ok(rest.startsWith(space + literal), "unexpected printed word at position " + (argv.length + 1));
    rest = rest.slice(space.length + literal.length);
    runnable += space + (replacement ? expectedWord(value) : literal);
    if (value !== undefined) argv.push(value);
  }
  function option(name, value, placeholder) {
    take(name, name);
    take(placeholder ?? expectedWord(value), value, placeholder !== undefined);
  }
  take("irontrellis");
  take("anchor", "anchor");
  option("--complete", attempt);
  if (signing) {
    option("--disposition-log", journal);
    option("--history", history, "<history>");
    option("--cosign-dir", directory, "<private-directory>");
  } else {
    option("--archived-entry", archive, "'<file>'");
    option("--history", history);
    option("--disposition-log", journal);
  }
  assert.equal(rest.length, 0, "unexpected trailing command text");
  return { line, runnable, argv };
}
