"""Check the three offline C readers, request encoder, client receipt and client decision on macOS or Linux after building Hooks.
Use --c-only for the two original Python-driven suites without Node or a Hooks build. Both options compile the selected C fixtures.
"""

from argparse import ArgumentParser
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
import sys


def main():
    if sys.platform not in ("darwin", "linux"):
        raise SystemExit("Use macOS or Linux with a C11 compiler and the platform digest headers")
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--c-only", action="store_true", help="only the reply and verdict readers")
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    flags = ["-std=c11", "-O2", "-Wall", "-Wextra", "-Wconversion", "-Wsign-conversion", "-Werror", "-pedantic"]
    with TemporaryDirectory(prefix="step1b-") as tmp:
        suites = ("reply", "verdict") if args.c_only else ("reply", "verdict", "wait", "request", "receipt", "client")
        for name in suites:
            exe = Path(tmp) / name
            libs = ["-lcrypto"] if name in ("verdict", "wait", "client") and sys.platform == "linux" else []
            source = here / f"step1b-{name}-reference.c"
            run(["cc", *flags, source, "-o", exe, *libs], check=True, timeout=60)
            if name in ("wait", "request", "receipt", "client"):
                command = ["node", here / f"step1b-{name}-cross.mjs", exe]
            else:
                command = [sys.executable, "-I", "-B", here / f"step1b-{name}-cross.py", exe]
            run(command, check=True, timeout=120)


if __name__ == "__main__":
    main()
