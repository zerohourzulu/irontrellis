#!/usr/bin/env python3
"""Packs Core, remote-tools and this SDK, installs the three archives in an empty project, runs the SDK's tests there and checks
the declarations of all five imports strictly. Run "pnpm -r build" first. --offline forbids the registry.
"""
import argparse
import json
import sys
import tempfile
from pathlib import Path

package = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(package.parents[1] / "scripts"))
sys.dont_write_bytecode = True  # nothing is left in the checkout
from packed_consumer import Check, copy_test, installed, nothing_missing  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--output", required=True)
p.add_argument("--node", default="node")
p.add_argument("--pnpm", default="pnpm")
p.add_argument("--store-dir")
p.add_argument("--offline", action="store_true")
a = p.parse_args()

core, tools = package.parent / "core", package.parent / "remote-tools"
check = Check(a.output, a.node, a.pnpm, a.store_dir, a.offline)
consumer = Path(tempfile.mkdtemp(prefix="consumer-", dir=check.output))
check.install(consumer, "irontrellis-remote-packed-verification", check.pack(core, tools, package),
    {"@langchain/core": installed(package, "@langchain/core"), "zod": installed(package, "zod"), "typescript": installed(core, "typescript"), "@types/node": installed(core, "@types/node")})

for source in [package / "test/sdk.test.mjs", package / "test/consumer.mts", *(package / "test/support").glob("*.mjs")]:
    copy_test(source, consumer / source.relative_to(package / "test"))
nothing_missing(consumer)
count = check.tests("sdk-tests", [consumer / "sdk.test.mjs"], consumer)
check.types(consumer, "ES2023")
print("PASS " + json.dumps({"packages": 3, "tests": count, "declarations": "strict, five imports"}))
