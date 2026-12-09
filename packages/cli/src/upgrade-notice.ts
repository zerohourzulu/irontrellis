import { acceptsOverrideDispositions, TRELLIS2_FORMAT, type HistoryUpgradePlan, type ReplayState } from "@ramex-labs/irontrellis";

export function recoveryWarning(state: ReplayState): string | undefined {
  if (state.format === TRELLIS2_FORMAT && !acceptsOverrideDispositions(state)) {
    return "Key recovery is impossible on this history until it is upgraded (irontrellis upgrade --to 2.4). Upgrade while you still hold your owner keys.";
  }
  return undefined;
}

/** A one-line answer from the terminal (the prompt goes to stderr). */
export const askOnTerminal = async (prompt: string): Promise<string> => {
  const { createInterface } = await import("node:readline");
  return new Promise((done) => {
    const rl = createInterface({ input: process.stdin, output: process.stderr });
    rl.once("close", () => done(""));
    rl.question(prompt, (answer) => { done(answer); rl.close(); });
  });
};

/** The dry-run / confirmation text of `irontrellis upgrade` (what changes, who signs, the reader impact). */
export const upgradeLines = (plan: HistoryUpgradePlan): string[] => [
  `  version set now   ${plan.current}${plan.upgradedAt === null ? "" : ` (upgraded at position ${plan.upgradedAt})`}`,
  `  upgrade to        ${plan.to}: ${plan.changes}`,
  `  signatures        ${plan.requiredSignatures} owner signature${plan.requiredSignatures === 1 ? "" : "s"} under the owner approval policy in force${plan.requiredSignatures > 1 ? " (collect them with --cosign-dir)" : ""}`,
  `  older releases    ${plan.readerImpact}`,
  `  one-way           there is no downgrade; running it again does nothing`,
  ...(plan.blockedBy === null ? [] : [`  blocked           a succession is in progress (handover ${plan.blockedBy.handoverId}, step ${plan.blockedBy.step} of ${plan.blockedBy.steps}); finish it (irontrellis succeed) or abandon it first`]),
];
