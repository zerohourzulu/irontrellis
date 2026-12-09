// pnpm hooks for release packing only: `pnpm pack --config.pnpmfile=<this file>` (release.yml).
//
// pnpm 11 rewrites dependency specs concurrently (p-map-values) and inserts each key into the packed map when its
// lookup finishes. Plain specs finish at once; each `workspace:*` spec waits for a read of that package's
// package.json, and those reads finish in any order. So two packs of one package can list its workspace
// dependencies in a different order: a different package.json, tarball and sha512.
//
// `beforePacking` runs after that rewrite and fixes the order: the specs that were plain in the source first, then
// the ones that were `workspace:`, each group in source order. That is the order pnpm writes when the reads finish in
// source order, so the published layout is kept; only the run-to-run variation goes.
//
// It is passed with --config.pnpmfile instead of living in a root .pnpmfile.cjs, so installs, and the lockfile's
// pnpmfileChecksum, are unaffected.
"use strict";
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const FIELDS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];

/** `manifest` with each dependency map in a fixed order derived from `source` (keys `source` lacks go last, sorted). */
function restoreDependencyOrder(manifest, source) {
  for (const field of FIELDS) {
    const deps = manifest[field];
    if (!deps || typeof deps !== "object") continue;
    const sourceDeps = source?.[field] ?? {};
    const order = Object.keys(sourceDeps);
    const rank = (key) => {
      if (!order.includes(key)) return [2, 0];
      return [String(sourceDeps[key]).startsWith("workspace:") ? 1 : 0, order.indexOf(key)];
    };
    const keys = Object.keys(deps).sort((a, b) => {
      const [ga, ia] = rank(a);
      const [gb, ib] = rank(b);
      return ga - gb || ia - ib || (a < b ? -1 : a > b ? 1 : 0);
    });
    manifest[field] = Object.fromEntries(keys.map((key) => [key, deps[key]]));
  }
  return manifest;
}

module.exports = {
  hooks: {
    beforePacking(manifest, dir) {
      return restoreDependencyOrder(manifest, JSON.parse(readFileSync(join(dir, "package.json"), "utf8")));
    },
  },
  restoreDependencyOrder,
};
