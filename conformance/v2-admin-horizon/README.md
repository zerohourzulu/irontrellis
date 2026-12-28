# Administrative events at the session time limit

This format-2 supplement covers the administrative (▲) example in [Core specification §P.8](../../docs/spec/SPEC-IRONTRELLIS-CORE-v2-EFFECTIVE-r5.2.md), A-179.6. Its identifiers continue the `replay/v2r/session-time-horizon/` group. The original `v2-regenerated` files stay frozen.

The owner last advanced time at 100 ms. A simulated operation runs at 102 and receives its receipt at 103. Each history ends with a session-authorized `OBLIGATION_CREATED` event at position 15.

| Horizon | Event time | Expected replay |
| --- | --- | --- |
| 3 ms | 103 | Accepted at the inclusive bound |
| 3 ms | 104 | Rejected by T3 with `TRANSITION_INVALID` |
| 4 ms | 104 | Accepted at the wider bound |

The first two histories have identical prefixes. The third uses a different genesis. Each obligation refers to the consumption and receipt in its own history. The generator uses the published test identities and checks that its event construction reproduces both accepted writer outputs. It builds the late case in memory. The writer's separate refusal before signing is covered in `packages/core/test/session-time-horizon.test.mjs`.

## Run from the repository root

After building the core package, run the supplement explicitly.

```sh
node conformance/v2-admin-horizon/generate.mjs --check
node conformance/v2-admin-horizon/check.mjs
node scripts/with-test-seams.mjs conformance/run.mjs --suite v2-admin-horizon --adapter conformance/adapters/node.mjs
```

The adapter compares the protocol result. The local check also verifies each prefix, administrative authorization, time, causal links and exact refusal position and reason. The generator compares the committed vectors and manifest byte for byte with fresh output. Running it without `--check` writes the two generated files.

This suite uses engine-derived heads, roots and projections under profile `g3`. The expected boundary and refusal are fixed from the specification. The suite supplies no independent root computation. Keep its three cases separate from the historical counts and from the default CI suites.
