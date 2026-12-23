// A separate setup process, outside the timed calls. The preload has already
// bound this project's checkout home. Only the fresh fixture publisher writes.
import { publishAccountForTests } from "#test-seams";

await publishAccountForTests(process.cwd(), process.argv[2]);
