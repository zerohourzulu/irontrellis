// Checkout packages have no verified release archive. The release job publishes
// only the checked .tgz files, which do not run directory publish lifecycles.
// Keep ordinary pack (including the pnpm release pack) available.
"use strict";
const event = process.env.npm_lifecycle_event;
if (event !== "prepack" || process.env.npm_command === "publish") {
  console.error("IronTrellis refuses directory publishing. Use a verified release archive.");
  process.exitCode = 1;
}
