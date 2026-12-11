#!/usr/bin/env bash
# Check whitespace for tracked changes and untracked files.
#
# Usage: verification/whitespace/check.sh [base]
#
# Exits 0 when clean, 1 on whitespace diagnostics, 2 on usage or git errors.
set -u

base=${1:-HEAD}
root=$(git rev-parse --show-toplevel) || exit 2
cd "$root" || exit 2

if ! git rev-parse --verify --quiet "$base^{commit}" >/dev/null; then
	echo "unknown revision: $base" >&2
	exit 2
fi

failed=0

# Tracked changes: git diff --check exits non-zero on whitespace diagnostics.
if ! git diff --check "$base"; then
	failed=1
fi

# Untracked files: git diff --no-index exits 1 for an ordinary difference and
# 3 for whitespace diagnostics. Accept 0 and 1; fail on anything higher so a
# clean untracked file is not mistaken for a whitespace failure.
list=$(mktemp)
trap 'rm -f "$list"' EXIT
git ls-files --others --exclude-standard -z >"$list"

while IFS= read -r -d '' file; do
	git diff --no-index --check -- /dev/null "$file" >/dev/null 2>&1
	status=$?
	if [ "$status" -gt 1 ]; then
		echo "whitespace error in untracked file: $file" >&2
		git diff --no-index --check -- /dev/null "$file" >&2 || true
		failed=1
	fi
done <"$list"

exit "$failed"
