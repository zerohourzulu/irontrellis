// Assemble the Witness runtime from pnpm's production deployment. Keep its
// relative links and dependency metadata, and apply the npm release policy
// to both package manifests. Only the build stage needs the packing hook.
"use strict";

const assert = require("node:assert/strict");
const { cpSync, mkdirSync, readFileSync, realpathSync, writeFileSync } = require("node:fs");
const { isAbsolute, join, relative, resolve, sep } = require("node:path");
const { hooks } = require("../../../scripts/pack-hooks.cjs");

const [stage, output] = process.argv.slice(2);
const root = realpathSync(stage);
const dest = resolve(output);
const core = "@ramex-labs/irontrellis";
const packages = [
  [core, realpathSync(join(root, "node_modules", core)), "core"],
  [core + "-witness", root, "witness"],
];

const manifests = new Map();
for (const [name, dir, unit] of packages) {
  const file = join(dir, "package.json");
  const path = relative(root, file);
  assert(!isAbsolute(path) && !path.startsWith(".." + sep));
  const deployed = JSON.parse(readFileSync(file, "utf8"));
  assert.equal(deployed.name, name);
  const release = hooks.beforePacking(deployed, join(__dirname, "../..", unit));
  if (name === core) {
    assert.deepEqual(release.imports?.["#test-seams"], {
      types: "./dist/seams-inert.d.ts",
      default: "./dist/seams-inert.js",
    });
  }
  manifests.set(file, JSON.stringify(release, null, 2) + "\n");
}

// pnpm may use hard links. Write only new files in a fresh output tree.
mkdirSync(dest);
cpSync(root, dest, {
  recursive: true,
  verbatimSymlinks: true,
  filter: (file) => !manifests.has(file),
});
for (const [file, contents] of manifests) {
  writeFileSync(join(dest, relative(root, file)), contents, { flag: "wx" });
}
