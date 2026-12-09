<picture>
  <source srcset="brand/social/irontrellis-readme-banner.png 1x, brand/social/irontrellis-readme-banner@2x.png 2x">
  <img src="brand/social/irontrellis-readme-banner.png" width="1280" alt="IronTrellis: Agents change. The structure holds.">
</picture>

# IronTrellis™

**Agents change. The structure holds.**

Authority, duties and succession for AI agents.

IronTrellis (formerly Continuity) is open-source software that keeps a checkable, append-only record of authority for AI agents. It records grants, revocations and duties; answers whether an action is allowed, denied or cannot be decided, and why; and shows which duties survive when an agent is replaced. It works alongside policy engines such as Cedar and OpenFGA rather than replacing them.

This is **1.0.0-rc.3, history format 2**, a release candidate: owner key recovery, co-signing by several owners, signed counts of rate-limited refusals (version set 2.2 of the format-2 rules) and witness fixes ([CHANGELOG](CHANGELOG.md)).

Its first worked example is anchored on Etherlink mainnet: [chapter 1](docs/examples/chapter-1-record.md), an agent-authority scenario told as a storyboard, ten working days of an AI assistant at an invented company, including a refused attempt to copy files out. Finality for that record is reported by nodes we chose. A stronger mode, consensus-verified anchoring, is defined, with some conformance vectors, but is not in this release: the code that confirms finality against independently run Tezos nodes isn't finished yet. Installation checks and passing tests do not establish production readiness, public deployment or certification.

## Start here

| If you want to | Go to |
|---|---|
| Try it with your own coding agent | [The agent hook](packages/hooks/README.md) runs Claude Code, OpenAI Codex CLI or Cursor under IronTrellis. To see it first, run the demo in [See it work](#see-it-work). |
| Read the model and the format | [The specification](docs/spec/SPEC-IRONTRELLIS-CORE-v2-EFFECTIVE-r5.2.md) and the [conformance suites](docs/CONFORMANCE.md) |
| Check the claims | [How IronTrellis was tested](docs/TESTING.md), the [published Lean proofs](verification/SelectLeanProofs/) and [why we check IronTrellis with Lean](docs/FORMAL-VERIFICATION.md) |
| Read our IETF proposal | [Replayable Authority Histories for Auditing Automated Agents](https://datatracker.ietf.org/doc/draft-rampertab-audit-agent-authority-history/), the model written up as an Internet-Draft: a public proposal to the Internet Engineering Task Force (IETF), offered for discussion in its AUDIT effort (Agent Use of Delegation and Interaction Traceability). See [docs/ietf](docs/ietf/) |
| Understand how it was built | [How this is built](docs/HOW-THIS-IS-BUILT.md) and the [historical reviews](docs/history/README.md) |
| Set it up for an organization | The [Commissioning Disclosure](docs/COMMISSIONING-DISCLOSURE.md), read and signed before commissioning, and the [Install Checklist](docs/INSTALL-CHECKLIST.md) |
| Know why it exists | [Why IronTrellis, why now](docs/WHY-IRONTRELLIS.md) and [the origin of IronTrellis](docs/ORIGIN.md) |
| Look up a word | The [glossary](docs/GLOSSARY.md): grants, tenures, duties, heads, anchors and the other terms used here, each with its limits |

## Why record authority

An AI agent acts on authority that changes while it runs. Later, someone asks about one of its actions: was it allowed, at that moment, and on whose authority? Logs record what a system says it did, but rarely the authority the answer depends on. IronTrellis records the authority itself, in a signed, replayable history:

| The difficulty | What the history records |
|---|---|
| Authority changes while agents run | Each grant and revocation, owner-signed, in order |
| A session, an agent and its role can each be replaced | Sessions, agents and roles as separate records |
| Refusals and unfinished work matter too | Refusals, and duties that survive a replacement |

## See it work

**Prerequisites**

- **Node.js 22.18 or later** (`node --version`). Both paths below need only Node and the npm that comes with it.
- **For a source build, also pnpm 11.19.0**, the version pinned in `package.json`. You don't install it yourself: `corepack enable` (corepack ships with Node 22; on a Node without it, `npm install -g corepack` first) makes `pnpm` fetch and run the pinned version inside this repository.
- **For `pnpm verify:install`**, also `python3` 3.11 or later, with its `venv` module (see [Evidence](#evidence)).

The quickest way to see it is from npm:

```sh
npx irontrellis@next demo
```

To build it from source instead, get the code and let Node's corepack fetch the pinned pnpm version:

```sh
git clone https://github.com/zerohourzulu/irontrellis.git
cd irontrellis
corepack enable
pnpm install
pnpm -r build
node packages/cli/bin/irontrellis.mjs demo
```

On a fresh clone, `pnpm install` prints warnings like this one before the first build:

```text
[WARN] Failed to create bin at …/packages/anchor-outbox/node_modules/.bin/irontrellis-mcp-gateway. ENOENT: no such file or directory, open '…/dist/cli.js'
```

They are harmless: pnpm links workspace command files that live in `dist/`, which `pnpm -r build` has not created yet. Nothing in the build, the demo or the tests uses those links; a second `pnpm install` after the build creates them.

The demo ends by printing follow-up commands to ask the history questions yourself. They start as you started the demo (`node packages/cli/bin/irontrellis.mjs …` for a source build, `npx irontrellis@<version> …` from npm), with the history path quoted for the shell, ready to paste.

The demo plays this story:

```mermaid
flowchart LR
    G["Owner grants bea<br/>read and collect<br/>on incident:42"] --> R["bea reads incident:42<br/>ALLOW, recorded"]
    R --> D["bea records duty:42:<br/>review the material"]
    D --> H["bea is replaced<br/>by alex"]
    H --> S["duty:42 passes<br/>to alex"]
    H --> N["bea's grant<br/>does not follow"]
    linkStyle 2,3 stroke:#E8692A,stroke-width:2px
```

It then asks three questions, and prints commands to ask them yourself:

| Question | Command: what it answers |
|---|---|
| **WHY** was bea allowed to read `incident:42`? | `why`: the recorded grants behind a decision |
| Who is **RESPONSIBLE** for that action now? | `responsible`: who is attributed for an action, then and now |
| What **SURVIVES** bea? | `survives`: what outlives an agent (tenures, duties, intents) |

Asked again now, WHY answers DENY: bea's termination ended her authority; the record of what was allowed then is unchanged. An answer describes a captured history. An ALLOW answer is not a credential for a later dispatch.

## Before a real deployment

The demo creates synthetic state. For a real integration, read [the operator guide](docs/OPERATOR.md), [API](docs/API.md) and [security boundaries](docs/SECURITY.md) before choosing identities, signers and dispatch handlers. In every deployment:

- Keep owner handles, keys, history paths, trusted clocks and signer callbacks outside agent control.
- The execution path requires an admitted runtime session, current authority and a fixed adapter. Bind business identity and idempotency at the trusted host.
- When an effect's outcome is unknown, investigate the original operation; creating a new operation identifier is not recovery.

## What is in this release

**History format 2** includes signed runtime sessions, authority and budgets, checkpoints and export views, refusals, counterparty records, reconciliation observations, and duties with handover and disposition.

**Owner approval policies** set how many owner signatures a change needs: M-of-N thresholds per type of change, power reduction by effect (`PR_eff`), separation of credentials and recovery using committed next keys. The CLI collects co-signatures (`--cosign-dir`), and `irontrellis owner recover` writes a recovery rotation, with limits under remote witnesses ([owner policies](docs/reference/owner-policy.md)).

**The attestation policy for PHL, Proof of Human Lineage, shipped in 1.0.0-rc.2.** The `ATTESTED` profile includes lapse, restoration and T1/T2 time bounds. It establishes the specified relationship to accepted attestation evidence; a key's declared class alone does not prove a physical human or a person's legal identity. See [the format guide](docs/HISTORY-FORMAT.md) and [owner-policy reference](docs/reference/owner-policy.md).

**Format 2 was released with 1.0.0-rc.2.** A history 1.0.0-rc.2 writes keeps its verdicts: later versions must read it exactly as 1.0.0-rc.2 does, or refuse it; rule fixes after 1.0.0-rc.2 come as a new format. Format 2 as released means the session challenge profile `g3` (`challengeProfile` in each format-2 suite's MANIFEST.json); the `frozen-r2.3` profile only verifies the frozen conformance vectors. Existing histories retain their own profile; [migration](docs/MIGRATION.md) is explicit.

| Surface | Purpose |
|---|---|
| Core and CLI | Signed history, replay, authority, queries, storage and explicit control operations |
| Hooks | Host integration; the same OS account is not an isolation boundary |
| MCP gateway | Fixed upstream tools, retained attempts, cooperative execution, HTTP and Tasks subpaths |
| Witness | Separately operated retention and comparison of authenticated heads |
| [Remote SDK](packages/remote/README.md) / [remote tools](packages/remote-tools/README.md) | Format-2 cooperative destination, transfer, recovery and tools |
| [Managed agents](packages/managed-agents/README.md) / [agent shims](packages/agent-shims/README.md) | Trusted execution adapters and framework approval/resume bindings |
| [Policy composition](integrations/policy-composition/README.md) | Cedar/OpenFGA examples alongside native authority |
| [Evidence integrations](integrations/protected-evidence-mcp/README.md) | Protected evidence MCP and [LangChain tools](integrations/langchain-evidence/README.md) |

The Python package answers legacy and format-1 histories, and a pinned subset of format-2 test vectors, identically to TypeScript (see `conformance/python-format2-support`); for everything else in format 2 it reports `UNIMPLEMENTED`. It cannot open format-2 store files. The separate spec-only format-2 checker is advisory. Do not infer whole-format parity from a finite set of passing examples.

## Evidence

- **Tests.** At this commit, on Linux, every package and integration test suite passes, and `scripts/verify-install.mjs` reports 0 failed, 0 skipped. The install check also needs `python3` 3.11 or later and its `venv` module (on Ubuntu: `apt install python3 python3-venv`); see [platforms](docs/PLATFORMS.md). These are build checks, not production qualification. [Conformance](docs/CONFORMANCE.md) identifies the suites and their limits; [benchmarks](docs/BENCHMARKS.md) separates historical format-1 measurements from current format-2 claims.
- **Lean.** Selected Lean model properties have been checked; they do not prove the entire implementation, cryptography, host or external effects. [Why we check IronTrellis with Lean](docs/FORMAL-VERIFICATION.md) says what was checked and what was not; a selection of the proof sources is in [verification/SelectLeanProofs](verification/SelectLeanProofs/), with the commands to rebuild them.
- **Review.** [How this is built](docs/HOW-THIS-IS-BUILT.md) explains the evidence and human review process. [Historical reviews](docs/history/README.md) are preserved as dated evidence.

## Limits

- **The host.** IronTrellis does not confine a hostile host, undo a dispatched effect, or turn a service report into proof of business success.
- **Anchoring on a public chain** isn't verified by this release: `verify` checks Rekor and local anchors only, the outbox's anchor check produces no report, and the MCP gateway takes a supplied report's mode on its producer's word ([known issues 54 and 71](docs/records/KNOWN-ISSUES-r3.md)).
- **Session-signed records** from the hook and the gateway stay unattested and unwitnessed until the owner's next write. The coding-agent hook needs the single owner key beside the history (no multi-signature or offline owner keys yet) and does not record protective-rule refusals ([SECURITY.md](SECURITY.md)).

Read the threat model for the chosen deployment and keep its trust assumptions explicit.

## See for yourself

Run the demo, then check its history with the `verify` command it prints. To report a vulnerability, see [SECURITY.md](SECURITY.md); to contribute, [CONTRIBUTING.md](CONTRIBUTING.md); to build your own checker from the text, [conformance/IMPLEMENTERS.md](conformance/IMPLEMENTERS.md).

*Last reviewed: 09 December 2026. This page is revisited at each release.*