#!/usr/bin/env python3
"""Packs Core, remote-tools, remote and this package as they are, installs the four archives in an empty project, checks the public
declarations strictly and runs the transport tests (src/*-test.test.mjs) against the installed Gateway. Run "pnpm -r build" first.
--offline forbids the registry.
"""
import argparse
import json
import sys
import tempfile
from pathlib import Path

package = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(package.parents[1] / "scripts"))
sys.dont_write_bytecode = True  # nothing is left in the checkout
from packed_consumer import Check, copy_test, installed, manifest, nothing_missing  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--output", required=True)
p.add_argument("--node", default="node")
p.add_argument("--pnpm", default="pnpm")
p.add_argument("--store-dir")
p.add_argument("--offline", action="store_true")
a = p.parse_args()

NAME, tools = "@ramex-labs/irontrellis-mcp-gateway", package.parent / "remote-tools"
check = Check(a.output, a.node, a.pnpm, a.store_dir, a.offline)
consumer = Path(tempfile.mkdtemp(prefix="consumer-", dir=check.output))
own = manifest(package)["dependencies"]
check.install(consumer, "isolated-gateway-consumer", check.pack(package.parent / "core", tools, package.parent / "remote", package),
    {"@modelcontextprotocol/client": own["@modelcontextprotocol/client"], "jose": own["jose"], "typescript": installed(package, "typescript"), "@types/node": installed(package, "@types/node")})

# The copies keep the repository's folders, so that the two packages' support files stay apart; only the products are the installed ones.
gateway, remote = consumer / "packages/mcp-gateway", consumer / "packages/remote-tools/test"
for source in sorted({*(package / "src").glob("*-test*.mjs"), *(package / "src").glob("*-child.mjs"), package / "test/support/tmp.mjs"}):
    copy_test(source, gateway / source.relative_to(package), [("../dist/", "../../../node_modules/" + NAME + "/dist/")])
for source in (tools / "test/helpers.mjs", tools / "test/support/tmp.mjs"):
    copy_test(source, remote / source.relative_to(tools / "test"), [("../index.mjs'", "@ramex-labs/irontrellis-remote'")])
copy_test(package / "src/http-test-consumer.mts", consumer / "consumer.mts")
nothing_missing(consumer)
check.types(consumer, "ES2023", known=("five-entity-adapters.d.ts TS2420", "fork-shadow.d.ts TS2420"))  # Core: two Set-like classes without the newer Set methods
count = check.tests("gateway-tests", (gateway / "src").glob("*-test.test.mjs"), consumer)
check.run("installed-dependencies", [a.pnpm, "list", "--depth", "2", "--json"], consumer)
print("PASS " + json.dumps({"packages": 4, "tests": count, "declarations": "strict; two known gaps with the library ESNext"}))
