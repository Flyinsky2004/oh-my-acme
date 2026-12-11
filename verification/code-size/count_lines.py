#!/usr/bin/env python3
"""Count text lines by the groups used in docs/code-reduction.md.

Groups:
  go_prod    counted .go files except *_test.go
  go_test    Go test files
  shell      all .sh files
  templates  internal/server/web/templates/*.html
  js_native  internal/server/web/static/*.js except htmx.min.js
  js_test    internal/server/web/tests/*.cjs
  css_hand   internal/server/web/styles/*.css
  css_gen    generated internal/server/web/static/app.css
  vendor     vendored htmx.min.js
  lock       package-lock.json and go.sum
  docs       all .md files
  other      everything else

The primary metric is go_prod + shell + templates + js_native + css_hand.
Line counts use awk's END{print NR} convention: a final line without a newline
still counts as one line.
"""

import argparse
import subprocess
import sys
from pathlib import Path

PRODUCTION = ("go_prod", "shell", "templates", "js_native", "css_hand")


def classify(path):
    if path.endswith("_test.go"):
        return "go_test"
    if path.endswith(".go"):
        return "go_prod"
    if path.endswith(".sh"):
        return "shell"
    if path.startswith("internal/server/web/templates/") and path.endswith(".html"):
        return "templates"
    if path == "internal/server/web/static/htmx.min.js":
        return "vendor"
    if path.startswith("internal/server/web/static/") and path.endswith(".js"):
        return "js_native"
    if path.startswith("internal/server/web/tests/") and path.endswith(".cjs"):
        return "js_test"
    if path.startswith("internal/server/web/styles/") and path.endswith(".css"):
        return "css_hand"
    if path == "internal/server/web/static/app.css":
        return "css_gen"
    if path in ("package-lock.json", "go.sum"):
        return "lock"
    if path.endswith(".md"):
        return "docs"
    return "other"


def count_lines(data):
    if not data:
        return 0
    return data.count(b"\n") + (0 if data.endswith(b"\n") else 1)


def git_names(root, *args):
    output = subprocess.check_output(["git", "-C", str(root), *args], text=True)
    return output.splitlines()


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--rev", help="count a git revision instead of the working tree")
    mode.add_argument("--worktree", action="store_true", help="count the working tree (default)")
    parser.add_argument("--by-dir", action="store_true", help="print go_prod lines by top-level package directory")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[2]
    if args.rev:
        try:
            names = sorted(set(git_names(root, "ls-tree", "-r", "--name-only", args.rev)))
        except subprocess.CalledProcessError:
            sys.exit(f"cannot list git revision {args.rev}")

        def read(name):
            return subprocess.check_output(["git", "-C", str(root), "show", f"{args.rev}:{name}"])
    else:
        tracked = [name for name in git_names(root, "ls-files") if (root / name).is_file()]
        untracked = git_names(root, "ls-files", "--others", "--exclude-standard")
        names = sorted(set(tracked) | set(untracked))

        def read(name):
            return (root / name).read_bytes()

    totals = {}
    counts = {}
    for name in names:
        group = classify(name)
        totals[group] = totals.get(group, 0) + count_lines(read(name))
        counts[group] = counts.get(group, 0) + 1

    for group in sorted(totals):
        print(f"{group:<9} {totals[group]:>6} lines {counts[group]:>3} files")
    print(f"production {sum(totals.get(group, 0) for group in PRODUCTION)}")
    print(f"all_text {sum(totals.values())}")

    if args.by_dir:
        directories = {}
        for name in names:
            if classify(name) != "go_prod":
                continue
            parts = name.split("/")
            directory = "/".join(parts[:2]) if len(parts) > 1 else parts[0]
            directories[directory] = directories.get(directory, 0) + count_lines(read(name))
        for directory, lines in sorted(directories.items(), key=lambda item: item[1], reverse=True):
            print(f"{directory} {lines}")


if __name__ == "__main__":
    main()
