// TEST ONLY (MR-586 addendum 9 (a), Coordinator ruling 20 Dec 2026). A separate setup process: the preload has bound a
// private checkout account home of this project (the second, or a later one), and the existing fixture publisher approves the
// project there AS IT IS NOW. Options (JSON, argv[3]): failOpen, hostFolder, stateHome, captured (support/account-home.mjs publish).
import { ACCOUNT_START } from "#test-seams";
import { dirname } from "node:path";
import { publish } from "./account-home.mjs";

const home = ACCOUNT_START.home();
publish({ directory: dirname(home), home }, process.cwd(), process.argv[2], JSON.parse(process.argv[3] ?? "{}"));
