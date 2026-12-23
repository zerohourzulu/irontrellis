// Checkout only. Every Node process validates the same private home before
// loading the entry point. A missing condition must never select a real home.
import { dirname, join } from "node:path";
import * as seams from "#test-seams";

const home = new URL(import.meta.url).searchParams.get("home");
if (process.platform !== "darwin" || !seams.SEAMS_LIVE ||
    import.meta.resolve("#test-seams") !== new URL("./seams-live.mjs", import.meta.url).href ||
    process.env.IRONTRELLIS_TEST_RUN !== "with-test-seams-v1" ||
    !home || home !== process.env.HOME || home !== process.env.USERPROFILE ||
    join(home, ".irontrellis") !== process.env.IRONTRELLIS_HOME) {
  throw new Error("Expected the checkout runner and its temporary project home.");
}
seams.bindAccountHomeForTests(dirname(home), home);
