<picture>
  <source srcset="brand/social/irontrellis-readme-banner.png 1x, brand/social/irontrellis-readme-banner@2x.png 2x">
  <img src="brand/social/irontrellis-readme-banner.png" width="1280" alt="IronTrellis: Agents change. The structure holds.">
</picture>

# IronTrellis™

**Agents change. The structure holds.**

Authority, duties and succession for AI agents.

IronTrellis (formerly Continuity) records grants, revocations and duties for AI agents in a verifiable, append-only history. It explains decisions, tracks duties across agent changes and works alongside Cedar and OpenFGA.

**1.0.0-rc.5, history format 2.** This release candidate changes how the gateway recovers interrupted calls, how a witness accepts an owner key change and what the hooks check. Read [Before you upgrade](CHANGELOG.md#before-you-upgrade) first. [Specific installations](CHANGELOG.md#when-a-tool-check-takes-too-long) keep the tool deadline of 1.0.0-rc.4.

**Upgrading means reinstalling.** On macOS and Linux, reinstall your [hook](packages/hooks/README.md#upgrade) or [Claude Code plugin](plugins/irontrellis/README.md#upgrade). Use one handler per host and physical project. If you install the hook for your whole account, single projects cannot have their own rules for that host. The one exception is the Claude Code plugin, installed the same way in both places (one runtime pin, identical launch command). See [Windows limits](docs/records/KNOWN-ISSUES-r4.md).

[Chapter 1](docs/examples/chapter-1-record.md) follows an AI assistant at a fictional company through ten working days, including a refused attempt to copy files out. The example is anchored on Etherlink mainnet. Nodes we chose report finality. Consensus-verified anchoring has a specification and some conformance vectors. Verification against independently run Tezos nodes remains unfinished and outside this release. Installation checks and passing tests do not establish production readiness, public deployment or certification.

## Start here

| If you want to | Go to |
|---|---|
| Try it with your own coding agent | [The agent hook](packages/hooks/README.md) runs Claude Code, OpenAI Codex CLI or Cursor under IronTrellis. To see it first, run the demo in [See it work](#see-it-work). |
| Read the model and the format | [The specification](docs/spec/SPEC-IRONTRELLIS-CORE-v2-EFFECTIVE-r5.2.md) and the [conformance suites](docs/CONFORMANCE.md) |
| Check the claims | [Test results by version](docs/TESTING.md), the [published Lean proofs](verification/SelectLeanProofs/) and [why we check IronTrellis with Lean](docs/FORMAL-VERIFICATION.md) |
| Read our IETF proposal | [Replayable Authority Histories for Auditing Automated Agents](https://datatracker.ietf.org/doc/draft-rampertab-audit-agent-authority-history/), the model written up as an Internet-Draft: a public proposal to the Internet Engineering Task Force (IETF), offered for discussion in its AUDIT effort (Agent Use of Delegation and Interaction Traceability). See [docs/ietf](docs/ietf/) |
| Understand how it was built | [How this is built](docs/HOW-THIS-IS-BUILT.md) and the [historical reviews](docs/history/README.md) |
| Set it up for an organization | Start with the [operator guide](docs/OPERATOR.md). Before commissioning, check that the [Commissioning Disclosure](docs/COMMISSIONING-DISCLOSURE.md) and [Install Checklist](docs/INSTALL-CHECKLIST.md) both name your release. Read and sign only the matching disclosure. |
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

Continue with the build and demo. [Contributing](CONTRIBUTING.md#build-and-test) says how to link these commands.

The demo ends by printing follow-up commands to ask the history questions yourself. They start as you started the demo (`node packages/cli/bin/irontrellis.mjs …` for a source build, `npx irontrellis@<version> …` from npm), with the history path quoted for the shell, ready to paste.

The last command, `authorize`, returns `DENY` and exits 2. Alex inherited the duty but did not receive permission to read `incident:42`.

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

It then asks three questions:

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

**For a first trial,** choose this setup:

| Choice | For the trial |
|---|---|
| Computer | macOS or Linux, used for nothing else |
| Agent | Claude Code with the [direct hook](packages/hooks/README.md) |
| Grants | No shell commands |
| Owner key | In a [signer](docs/CUSTODY.md#2-choose-a-holder) that asks a person for each signature |
| Witness | One that [someone else runs](docs/WITNESS.md) |
| Stopping agents | Also a way that doesn't need IronTrellis |
| Not for the trial | The hook's default setup. It keeps the owner key on disk and is for experiments only |

## What is in this release

**History format 2** includes signed runtime sessions, authority and [budgets](packages/cli/README.md#budgets), checkpoints and export views, refusals, counterparty records, reconciliation observations, and duties with handover and disposition.

**Owner approval policies** set how many owner signatures a change needs: M-of-N thresholds per type of change, power reduction by effect (`PR_eff`), separation of credentials and recovery using committed next keys. The CLI collects co-signatures (`--cosign-dir`), and `irontrellis owner recover` writes a recovery rotation, with limits under remote witnesses ([owner policies](docs/reference/owner-policy.md)).

**The attestation policy for PHL, Proof of Human Lineage, shipped in 1.0.0-rc.2.** The `ATTESTED` profile includes lapse, restoration and T1/T2 time bounds. It establishes the specified relationship to accepted attestation evidence; a key's declared class alone does not prove a physical human or a person's legal identity. See [the format guide](docs/HISTORY-FORMAT.md) and [owner-policy reference](docs/reference/owner-policy.md).

**Format 2 was released with 1.0.0-rc.2.** A history 1.0.0-rc.2 writes keeps its verdicts: later versions must read it exactly as 1.0.0-rc.2 does, or refuse it; rule fixes after 1.0.0-rc.2 come as a new format. Format 2 as released means the session challenge profile `g3` (`challengeProfile` in each format-2 suite's MANIFEST.json); the `frozen-r2.3` profile only verifies the frozen conformance vectors. Existing histories retain their own profile; [migration](docs/MIGRATION.md) is explicit.

| Surface | Purpose |
|---|---|
| Core and CLI | Signed history, replay, authority, queries, storage and explicit control operations |
| [Hooks](packages/hooks/README.md) and [TypeScript adapter example](docs/examples/hooks-typescript.md) | Host integration; the same OS account is not an isolation boundary |
| MCP gateway | Fixed upstream tools, retained attempts, cooperative execution, HTTP and Tasks subpaths |
| [Witness](docs/WITNESS.md) · [Docker guide](docs/reference/WITNESS-IMAGE.md) | Separately operated retention and comparison of authenticated heads |
| [Remote SDK](packages/remote/README.md) / [remote tools](packages/remote-tools/README.md) | Format-2 cooperative destination, transfer, recovery and tools |
| [Managed agents](packages/managed-agents/README.md) / [agent shims](packages/agent-shims/README.md) | Trusted execution adapters and framework approval/resume bindings |
| [Policy composition](integrations/policy-composition/README.md) | Cedar/OpenFGA examples alongside native authority |
| [Evidence integrations](integrations/protected-evidence-mcp/README.md) | Protected evidence MCP and [LangChain tools](integrations/langchain-evidence/README.md) |

The Python package reads legacy and format-1 histories and supports a subset of format-2 event arrays (see `conformance/python-format2-support`). It cannot open format-2 store files. Claude’s separate format-2 checker used cited engine code. Its results are advisory. See [Testing](docs/TESTING.md). Do not infer whole-format parity from a finite set of passing examples.

## Evidence

- **Tests.** Check the [CI results](https://github.com/zerohourzulu/irontrellis/actions/workflows/ci.yml) and the macOS workflows listed beside it for the commit and platform you use. The package tests and the fresh-install check run separately. The [local install check](docs/TESTING.md#run-it-yourself) also needs [Python 3.11 or later and `venv`](docs/PLATFORMS.md#1-where-it-runs). See [conformance](docs/CONFORMANCE.md) and [benchmarks](docs/BENCHMARKS.md) for the scope of each result.
- **Lean.** Selected Lean model properties have been checked; they do not prove the entire implementation, cryptography, host or external effects. [Why we check IronTrellis with Lean](docs/FORMAL-VERIFICATION.md) says what was checked and what was not, and where the published proofs are.
## Limits

- **The host.** IronTrellis does not confine a hostile host, undo a dispatched effect, or turn a service report into proof of business success.
- **Anchoring on a public chain** isn't verified by this release: `verify` checks Rekor and local anchors only, the outbox's anchor check produces no report, and the MCP gateway takes a supplied report's mode on its producer's word ([known issues 54 and 71](docs/records/KNOWN-ISSUES-r4.md)).
- **Session-signed records** from the hook and the gateway stay unattested and unwitnessed until the owner's next write. The coding-agent hook needs one owner key or signer reference beside the history (no offline or multisignature admission) and records neither allowed calls nor protective-rule refusals ([SECURITY.md](SECURITY.md)).

Read the threat model for the chosen deployment and keep its trust assumptions explicit.

## See for yourself

Run the demo, then check its history with the `verify` command it prints. To report a vulnerability, see [SECURITY.md](SECURITY.md); to contribute, [CONTRIBUTING.md](CONTRIBUTING.md); to build your own checker from the text, [conformance/IMPLEMENTERS.md](conformance/IMPLEMENTERS.md).

*Last reviewed: 09 December 2026. This page is revisited at each release.*