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
# Download the known-answer sources once, check each against its pinned
# SHA-256, and extract the vectors from them:
#
#   - RFC 8448 (Example Handshake Traces for TLS 1.3), for tests/data/rfc8448,
#     read by tools/extract-rfc8448.py;
#   - NIST CAVP's SP 800-135 TLS KDF vectors (tls.zip, and the tls.rsp inside
#     it) and NIST ACVP-Server's TLS-v1.2-KDF-RFC7627 internalProjection.json
#     at a pinned commit, for tests/data/nist12, read by
#     tools/extract-nist12.py. Both are US government work.
#
# Nothing in the vector files was typed: the extractors read the sources and
# write them, and `make check-foundation` re-runs them offline against the
# committed sources and fails if a committed vector differs. This script is
# the only step that needs the network, and it is only needed to re-verify
# the pins.
#
#   tools/fetch.sh            download, verify, extract
#   tools/fetch.sh --offline  verify and extract the committed sources
#
# The RFC 8448 SHA-256 is of https://www.rfc-editor.org/rfc/rfc8448.txt as
# downloaded on 2026-10-06; the NIST ones are of the files as downloaded on
# 2026-12-04.

set -eu

PIN=6564d1376d1ec744fc7a9993da15ebc1b9be361908b166091f47ef605c537fba
URL=https://www.rfc-editor.org/rfc/rfc8448.txt

root=$(cd "$(dirname "$0")/.." && pwd)
dir="$root/tests/data/rfc8448"
text="$dir/rfc8448.txt"

mkdir -p "$dir"

if [ "${1:-}" != "--offline" ]; then
  tmp=$(mktemp)
  trap 'rm -f "$tmp"' EXIT
  curl -fsSL -o "$tmp" "$URL"
  got=$(sha256sum "$tmp" | awk '{print $1}')
  if [ "$got" != "$PIN" ]; then
    echo "fetch.sh: $URL has sha256 $got, the pin says $PIN" >&2
    echo "fetch.sh: not replacing the committed text" >&2
    exit 1
  fi
  cp "$tmp" "$text"
fi

got=$(sha256sum "$text" | awk '{print $1}')
if [ "$got" != "$PIN" ]; then
  echo "fetch.sh: $text has sha256 $got, the pin says $PIN" >&2
  exit 1
fi

python3 "$root/tools/extract-rfc8448.py"
echo "fetch.sh: RFC 8448 matches its pin and the vectors are regenerated"

# NIST: the CAVP archive is pinned whole, and the tls.rsp taken from it is
# pinned again, because only the member is committed.
CAVP_ZIP_PIN=5944b3affa6bfccd1fc4b2876ab273526910447aa754effae0db9fe7c8412793
CAVP_RSP_PIN=006e47616f4dd6a783d549f917a48cf16eabf873973f2e2ad747ad866239154e
CAVP_URL=https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/components/800-135testvectors/tls.zip
ACVP_COMMIT=c719d09ba78c58c8a2083f0967c23fafb2e088bc
ACVP_PIN=1e07e391505f5ffd8ae3a2f533f56ba516e5a73ee39f8fcc51b7b408fe88a016
ACVP_URL=https://raw.githubusercontent.com/usnistgov/ACVP-Server/$ACVP_COMMIT/gen-val/json-files/TLS-v1.2-KDF-RFC7627/internalProjection.json

nist="$root/tests/data/nist12"
mkdir -p "$nist"

pin_of() {
  sha256sum "$1" | awk '{print $1}'
}

if [ "${1:-}" != "--offline" ]; then
  ntmp=$(mktemp -d)
  trap 'rm -f "$tmp"; rm -rf "$ntmp"' EXIT
  curl -fsSL -o "$ntmp/tls.zip" "$CAVP_URL"
  got=$(pin_of "$ntmp/tls.zip")
  if [ "$got" != "$CAVP_ZIP_PIN" ]; then
    echo "fetch.sh: $CAVP_URL has sha256 $got, the pin says $CAVP_ZIP_PIN" >&2
    exit 1
  fi
  python3 -c 'import sys, zipfile; sys.stdout.buffer.write(zipfile.ZipFile(sys.argv[1]).read("tls.rsp"))' \
    "$ntmp/tls.zip" > "$ntmp/tls.rsp"
  got=$(pin_of "$ntmp/tls.rsp")
  if [ "$got" != "$CAVP_RSP_PIN" ]; then
    echo "fetch.sh: tls.rsp in $CAVP_URL has sha256 $got, the pin says $CAVP_RSP_PIN" >&2
    exit 1
  fi
  curl -fsSL -o "$ntmp/rfc7627.json" "$ACVP_URL"
  got=$(pin_of "$ntmp/rfc7627.json")
  if [ "$got" != "$ACVP_PIN" ]; then
    echo "fetch.sh: $ACVP_URL has sha256 $got, the pin says $ACVP_PIN" >&2
    exit 1
  fi
  cp "$ntmp/tls.rsp" "$nist/tls.rsp"
  cp "$ntmp/rfc7627.json" "$nist/rfc7627.json"
fi

check_pin() {
  got=$(pin_of "$1")
  if [ "$got" != "$2" ]; then
    echo "fetch.sh: $1 has sha256 $got, the pin says $2" >&2
    exit 1
  fi
}
check_pin "$nist/tls.rsp" "$CAVP_RSP_PIN"
check_pin "$nist/rfc7627.json" "$ACVP_PIN"

python3 "$root/tools/extract-nist12.py"
echo "fetch.sh: the NIST sources match their pins and the vectors are regenerated"
