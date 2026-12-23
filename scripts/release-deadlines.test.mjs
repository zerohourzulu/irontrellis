import assert from "node:assert/strict";
import test from "node:test";
import * as events from "../packages/hooks/bin/guard-events.mjs";
import { checkDeadlineTable } from "./release-notes.mjs";

const heading = "### When a tool check takes too long";
const count = "all " + events.WORKERS_PER_ROUTE + " places for the same host";
const table = [
  "| Host | Host version | System | Installation | Tool events | Hook target | Host timeout |",
  "| --- | --- | --- | --- | --- | --- | --- |",
];
const entry = "| Claude Code | example-1 | Linux | Direct | `PreToolUse` | 24 s | 30 s |";
const plugin = "| Claude Code | example-1 | Linux | Plugin | `PreToolUse` | 24 s | 30 s |";
const routes = ["claude-code/linux/entry", "claude-code/linux/plugin"];
const check = (rows, selected = routes, source = "") =>
  checkDeadlineTable([heading, ...table, ...rows, "", count].join("\n"), source, { ...events, FRONT_COMBINATIONS: selected });

test("the deadline table keeps direct and plugin installations distinct", () => {
  check([plugin, entry]);
  check([entry], [routes[0]]);
  checkDeadlineTable("", "", { ...events, FRONT_COMBINATIONS: [] });
  assert.throws(() => check([entry, plugin], routes, "TODO(item 17, S36)"), /Finish selecting/);
  assert.throws(() => check([entry]), /Missing Hooks rows/);
  assert.throws(() => check([entry, entry]), /repeated Hooks row/);
  assert.throws(() => check([entry, plugin], [routes[0]]), /Unexpected/);
});

test("the deadline table includes the version, events, target and timeout", () => {
  assert.throws(() => check([entry.replace("example-1", ""), plugin]), /host version/);
  assert.throws(() => check([entry.replace("PreToolUse", "Stop"), plugin]), /tool events/);
  assert.throws(() => check([entry.replace("24 s", "30 s"), plugin]), /target and timeout/);
  assert.throws(() => check([entry.replace("30 s", "24 s"), plugin]), /target and timeout/);
});

test("the linked deadline section gives the selected route limit once", () => {
  const view = { ...events, FRONT_COMBINATIONS: routes };
  const body = [heading, ...table, entry, plugin, ""].join("\n");
  const read = text => checkDeadlineTable(text, "", view);
  read(body + count);
  assert.throws(() => read(body), /worker count/);
  assert.throws(() => read(body + count + "\n" + count), /worker count/);
  assert.throws(() => read(body + count + "\nall 99999 places for the same host"), /worker count/);
  assert.throws(() => read(body + "### Other\n" + count), /worker count/);
  assert.throws(() => read(body.slice(heading.length) + count), /deadline heading/);
  assert.throws(() => read(body + count + "\n" + heading), /deadline heading/);
  assert.throws(() => read(body.replace(heading, heading + "\n### Other") + count), /under its heading/);
});
