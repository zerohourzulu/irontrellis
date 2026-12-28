#!/usr/bin/env python3
"""Packs Core and this package, installs both archives in an empty project and runs this package's tests and a strict type check
there. Synthetic keys, local listeners only. Run "pnpm -r build" first. --offline forbids the registry; --checker names an
independent history checker that then reads every history the tests left.
"""
import argparse
import json
import sys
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
p.add_argument("--checker")
a = p.parse_args()

NAME, core = "@ramex-labs/irontrellis-remote-tools", package.parent / "core"
check = Check(a.output, a.node, a.pnpm, a.store_dir, a.offline)
consumer = check.output / "consumer"
check.install(consumer, "irontrellis-remote-tools-packed-consumer", check.pack(core, package),
    {"@langchain/core": installed(package, "@langchain/core"), "zod": installed(package, "zod"), "typescript": installed(core, "typescript"), "@types/node": installed(core, "@types/node")})

names = [("../index.mjs'", NAME + "'")] + [("../" + sub + ".mjs'", NAME + "/" + sub + "'") for sub in ("wire", "langchain", "protected-evidence")]
for source in [f for kind in ("*.mjs", "*.json", "support/*.mjs") for f in (package / "test").glob(kind)]:
    copy_test(source, consumer / "test" / source.relative_to(package / "test"), names)
nothing_missing(consumer)
count = check.tests("tests", (consumer / "test").glob("*.test.mjs"), consumer)
(consumer / "consumer.mts").write_text(f"import * as r from '{NAME}';\nimport * as l from '{NAME}/langchain';\nconst p:r.HeadAuthenticationPolicy='REQUIRE_OWNER';void p;void r;void l;\n")
check.types(consumer, "ES2022")

if a.checker:
    results = []
    for history in sorted((check.output / "histories").glob("*.jsonl")):
        value = json.loads(check.run("checker-" + history.stem, [sys.executable, "-I", a.checker, "history", history], check.output))
        results.append({"file": str(history), "result": value})
        if value.get("failures"):
            raise SystemExit(f"the checker found a failure in {history}")
    if not results:
        raise SystemExit("the tests left no history for the checker")
    (check.output / "checker-results.json").write_text(json.dumps(results, indent=2) + "\n")
print("PASS " + json.dumps({"packages": 2, "tests": count, "declarations": "strict"}))
