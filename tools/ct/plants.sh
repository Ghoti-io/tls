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
# check-ct's own control is a separate program that branches on a byte it
# marked undefined; it shows memcheck reports such a branch, not that the
# library's checks are watched. Each plant here makes one of the three checks
# check-ct watches (the TLS 1.3 Finished, the PSK binder, the TLS 1.2
# Finished) compare its expected value with an early-exit loop before the
# door where tracking stops, in a scratch copy of the tree, and requires
# check-ct to report it. A copy that does not build, or a check-ct that fails
# for another reason, is an error, not a catch.
#
#   PREFIX=/path/to/prefix tools/ct/plants.sh [name...]
#   tools/ct/plants.sh --anchors     each plant's text occurs exactly once

set -u

root=$(cd "$(dirname "$0")/../.." && pwd)

# name, file, text removed, text put in its place; tab-separated, \n for a newline.
plants() {
  cat <<'PLANTS'
ct-finished13	src/schedule/schedule.c	     * the answer and is public. */\n    VALGRIND_MAKE_MEM_DEFINED(m->want, hlen);\n#endif\n    same = gsec_equal(m->want, got, hlen);	     * the answer and is public. */\n#endif\n    {\n      size_t q;\n      same = GSEC_OK;\n      for (q = 0; q < hlen; q++) {\n        if (m->want[q] != ((const unsigned char *)got)[q]) {\n          same = GSEC_ERR_MISMATCH;\n          break;\n        }\n      }\n    }
ct-binder	src/schedule/schedule.c	    /* As for Finished: tracking stops at the door of gsec_equal. */\n    VALGRIND_MAKE_MEM_DEFINED(m->want, hlen);\n#endif\n    same = gsec_equal(m->want, got, hlen);	    /* As for Finished: tracking stops at the door of gsec_equal. */\n#endif\n    {\n      size_t q;\n      same = GSEC_OK;\n      for (q = 0; q < hlen; q++) {\n        if (m->want[q] != ((const unsigned char *)got)[q]) {\n          same = GSEC_ERR_MISMATCH;\n          break;\n        }\n      }\n    }
ct-finished12	src/schedule/schedule12.c	    VALGRIND_MAKE_MEM_DEFINED(w->want, sizeof w->want);\n#endif\n    same = gsec_equal(w->want, got, sizeof w->want);	#endif\n    {\n      size_t q;\n      same = GSEC_OK;\n      for (q = 0; q < sizeof w->want; q++) {\n        if (w->want[q] != ((const unsigned char *)got)[q]) {\n          same = GSEC_ERR_MISMATCH;\n          break;\n        }\n      }\n    }
PLANTS
}

# apply FILE OLD NEW [check]: replace the one occurrence; with "check", only count.
apply() {
  python3 - "$@" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2].replace("\\n", "\n"), sys.argv[3].replace("\\n", "\n")
s = open(path).read()
n = s.count(old)
if len(sys.argv) > 4:
    sys.exit(0 if n == 1 else 1)
if n != 1:
    sys.stderr.write("occurs %d times\n" % n)
    sys.exit(1)
open(path, "w").write(s.replace(old, new))
PY
}

tab=$(printf '\t')

if [ "${1:-}" = "--anchors" ]; then
  status=0
  count=0
  while IFS="$tab" read -r name file old new; do
    count=$((count + 1))
    if ! apply "$root/$file" "$old" "$new" check; then
      echo "ct-plants: $name: its text does not occur exactly once in $file (stale plant)" >&2
      status=1
    fi
  done <<EOF2
$(plants)
EOF2
  [ $status -eq 0 ] && echo "ct-plants: $count plants, each applying exactly once"
  exit $status
fi

if [ -z "${PREFIX:-}" ]; then
  echo "ct-plants: PREFIX must be given, as for check-ct" >&2
  exit 2
fi

scratch=$(mktemp -d "${TMPDIR:-/tmp}/gtls-ct-plants.XXXXXX") || exit 2
trap 'rm -rf "$scratch"' EXIT INT TERM
status=0
caught=0
total=0
while IFS="$tab" read -r name file old new; do
  if [ $# -gt 0 ]; then
    case " $* " in *" $name "*) ;; *) continue ;; esac
  fi
  total=$((total + 1))
  tree="$scratch/$name"
  mkdir -p "$tree"
  (cd "$root" && tar -cf - --exclude=./build --exclude=./.git .) | (cd "$tree" && tar -xf -) || exit 2
  if ! apply "$tree/$file" "$old" "$new"; then
    echo "ct-plants: $name: ERROR, the text does not apply exactly once" >&2
    status=1
    continue
  fi
  out=$(make -C "$tree" PREFIX="$PREFIX" check-ct 2>&1)
  rc=$?
  if [ $rc -ne 0 ] && printf '%s' "$out" | grep -q 'check-ct: the check of a Finished (TLS 1.3 or 1.2) or of a binder was reported' &&
      printf '%s' "$out" | grep -q 'depends on uninitialised value'; then
    echo "ct-plants: $name: caught (memcheck reports a branch on the secret)"
    caught=$((caught + 1))
  elif [ $rc -eq 0 ]; then
    echo "ct-plants: $name: SURVIVED, check-ct passed with a variable-time compare" >&2
    status=1
  else
    echo "ct-plants: $name: ERROR, check-ct failed for another reason:" >&2
    printf '%s\n' "$out" | tail -20 >&2
    status=1
  fi
  rm -rf "$tree"
done <<EOF2
$(plants)
EOF2
echo "ct-plants: $total plants: $caught caught"
[ $total -gt 0 ] || status=1
exit $status
