import { heapRefusal } from "@ramex-labs/irontrellis/internal-memory/heap-start";
import { GatewayError } from "./data.ts";

/** SPEC-HEAP-SELF-RAISE-05 (A, table 2.1 rows 4 to 6): the early refusal before an ops write's first whole-history open and
 * before anything is written or locked, with core's one message, word for word; printed as {"status":"REFUSED","reason":
 * "OWNER_WRITE_HEAP_TOO_SMALL","detail":...} on stderr, exit 2 (ops-main.ts). */
const refuseOpsHeap = (historyFile: string, route: string): void => {
  const refusal = heapRefusal(historyFile, route);
  if (refusal !== undefined) throw new GatewayError(refusal.code, false, refusal.message, refusal.code);
};

export { refuseOpsHeap };
