#!/usr/bin/env node
// The `irontrellis-evidence` command (also installed as `irontrellis-mcp`). Everything lives in dist/server.js (built with tsc), which is loaded only on a Node that can
// load it: its modules are linked before any of them runs, so a check inside them would come too late and an older Node would end
// in a stack trace. No static import here, for the same reason.
const [major, minor] = process.versions.node.split(".").map(Number);
if (major < 22 || (major === 22 && minor < 18)) {
  process.stderr.write("IronTrellis requires Node 22.18.0 or later. This is Node " + process.versions.node + ".\n");
  process.exit(2);
}
const { cli } = await import("../dist/server.js");
await cli(process.argv.slice(2));
