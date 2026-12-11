#!/usr/bin/env python3
"""Reproduce the Store.State benchmark recorded in docs/performance-baseline.md.

The baseline run overlays internal/store/store.go with the version from
--ref; the current run uses the working tree. Both runs share the same
benchmark file, domain types, and test flags.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_REF = "c1f5bcfc37a72c6ce3df9b36bf3374e4bf9695dd"
SOURCE = Path("internal/store/store.go")


def run(command, env):
    print("$ " + " ".join(command), flush=True)
    subprocess.run(command, check=True, env=env)


def benchmark_env():
    env = os.environ.copy()
    env["GOTOOLCHAIN"] = "local"
    env["GOPROXY"] = "off"
    env["GOSUMDB"] = "off"
    env["GOMAXPROCS"] = "10"
    env["TZ"] = "UTC"
    return env


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", default=DEFAULT_REF, help="git revision holding the baseline store.go")
    parser.add_argument("--count", type=int, default=3, help="benchmark samples per run (default: 3)")
    parser.add_argument("--bench", default="^BenchmarkStoreState$", help="benchmark regex (default: ^BenchmarkStoreState$)")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[2]
    os.chdir(root)
    env = benchmark_env()
    source = (root / SOURCE).resolve()

    try:
        baseline_bytes = subprocess.check_output(
            ["git", "show", f"{args.ref}:{SOURCE.as_posix()}"]
        )
    except subprocess.CalledProcessError:
        sys.exit(f"cannot read {SOURCE} from git revision {args.ref}")

    with tempfile.TemporaryDirectory(prefix="oma-state-baseline-") as tmp:
        baseline = Path(tmp) / "store.go"
        baseline.write_bytes(baseline_bytes)
        overlay = Path(tmp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {str(source): str(baseline.resolve())}}))
        run(
            [
                "go", "test", f"-overlay={overlay}", "-run", "^$", "-bench", args.bench,
                "-benchmem", f"-count={args.count}", "./internal/store",
            ],
            env,
        )

    run(
        [
            "go", "test", "-run", "^$", "-bench", args.bench, "-benchmem",
            f"-count={args.count}", "./internal/store",
        ],
        env,
    )


if __name__ == "__main__":
    main()
