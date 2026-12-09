// F1C cross-implementation helper (python/tests/test_history_line_form.py): reads [{line, format, previousHash, position}]
// on stdin and prints the TypeScript store reader's verdict for each: "accept", "duplicate key", "not in canonical form" or
// "refuse" (any other refusal). Uses the built core (packages/core/dist/store.js), as differential_node.mjs does.
const store = await import(new URL("../../packages/core/dist/store.js", import.meta.url).href);
let input = "";
for await (const chunk of process.stdin) input += chunk; // not readFileSync(0): a non-blocking pipe can answer EAGAIN
const cases = JSON.parse(input);
const verdicts = cases.map((c) => {
  try {
    store.parseLine(c.line, c.format, c.previousHash, c.position);
    return "accept";
  } catch (error) {
    if (error?.code !== "INVALID_HISTORY") throw error;
    // The refusals start with their short reason and go on in plain words (store.ts LINE_REFUSALS).
    for (const reason of ["duplicate key", "not in canonical form"]) if (error.message.startsWith(reason + ". ")) return reason;
    return "refuse";
  }
});
process.stdout.write(JSON.stringify(verdicts));
