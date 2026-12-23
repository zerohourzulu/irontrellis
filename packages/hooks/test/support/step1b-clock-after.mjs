// First reading before imports, then an ordinary C word from step1b-clock-start.c.
const first = process.hrtime.bigint();
const { cGuardBudget } = await import("../../dist/guard-clock.js");
const { default: assert } = await import("node:assert/strict");
const args = process.argv.slice(3);
const { budget } = cGuardBudget(args, first);
assert.ok(budget);
assert.equal(budget.limitMs, Number(process.argv[2]));
const [mono,wall] = args[2].slice("--client-clock=".length).split(".").map(BigInt);
assert.ok(budget.origin.monoStart <= Number(mono / 1_000_000n));
assert.ok(budget.origin.wallStart <= Number(wall));
const r = budget.read();
assert.ok(r.elapsedMs >= r.perfMs + budget.origin.leadMs);
assert.ok(r.elapsedMs >= r.wallMs - budget.origin.wallStart);
assert.ok(r.elapsedMs >= Number(first - mono) / 1_000_000);
assert.ok(budget.elapsedAtPairMs >= Number(first - mono) / 1_000_000);
assert.ok(budget.elapsed() < budget.limitMs);
console.log(JSON.stringify({pid:process.pid,host:budget.host,event:budget.event,limit:budget.limitMs}));
