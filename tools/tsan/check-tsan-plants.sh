#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io TLS.
#
# Ghoti.io TLS is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
#
# check-tsan-plants.sh PREFIX
#
# Show that the ThreadSanitizer gate reports a race in the library. The tree
# is copied into a scratch directory; the unplanted copy runs testThreads
# under ThreadSanitizer and has to pass (the control). Then each plant in
# tools/tsan/tsan-plants.txt, a write to state the thread contract says is
# read-only (a shared context, a shared session), is applied alone, built,
# and run, and the run has to fail with a ThreadSanitizer report. Same-value
# writes, so nothing but the race itself can fail the run. PREFIX holds the
# dependencies built with ThreadSanitizer (tools/tsan/require-tsan-deps.sh).
#
# Each plant is one line, tab-separated: name, file, text removed, text put
# in its place (\n in either is a newline).
set -u
prefix=${1:?usage: check-tsan-plants.sh PREFIX}
root=$(cd "$(dirname "$0")/../.." && pwd)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/gtls-tsan-plants.XXXXXX") || exit 2
trap 'rm -rf "$scratch"' EXIT
tar -C "$root" --exclude=./build -cf - . | tar -C "$scratch" -xf - || exit 2
cd "$scratch" || exit 2
run() {
	make -s PREFIX="$prefix" test-tsan-threads > "$scratch/run.log" 2>&1
}
if ! run; then
	echo "check-tsan-plants: the unplanted tree fails, so no plant can be measured:" >&2
	tail -30 "$scratch/run.log" >&2
	exit 1
fi
echo "check-tsan-plants: control: the unplanted tree runs testThreads clean"
status=0
caught=0
total=0
tab=$(printf '\t')
while IFS="$tab" read -r name file find replace; do
	case "$name" in ''|'#'*) continue ;; esac
	total=$((total + 1))
	cp "$file" "$scratch/pristine"
	if ! python3 - "$file" "$find" "$replace" <<'PY'
import sys
path, find, rep = sys.argv[1], sys.argv[2].replace('\\n', '\n'), sys.argv[3].replace('\\n', '\n')
s = open(path).read()
if s.count(find) != 1:
    sys.exit(1)
open(path, 'w').write(s.replace(find, rep))
PY
	then
		echo "check-tsan-plants: $name: ERROR: the text does not apply exactly once in $file"
		status=1
		continue
	fi
	if run; then
		echo "check-tsan-plants: $name: SURVIVED: testThreads passes with the write planted"
		status=1
	elif grep -q 'WARNING: ThreadSanitizer: data race' "$scratch/run.log"; then
		echo "check-tsan-plants: $name: caught: $(grep -m1 -A3 'WARNING: ThreadSanitizer' "$scratch/run.log" | sed -n 's/^ *\(#0 [^ ]* [^ ]*\).*/\1/p' | head -1)"
		caught=$((caught + 1))
	else
		echo "check-tsan-plants: $name: ERROR: the run failed without a ThreadSanitizer report:"
		tail -15 "$scratch/run.log"
		status=1
	fi
	cp "$scratch/pristine" "$file"
done < "$root/tools/tsan/tsan-plants.txt"
echo "check-tsan-plants: $total plants, $caught caught"
[ "$total" -gt 0 ] || status=1
exit $status
