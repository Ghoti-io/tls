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
#   tools/fetch.sh                  download, verify, extract
#   tools/fetch.sh --offline        verify and extract the committed sources
#   tools/fetch.sh --bogo           fetch BoringSSL's test runner (below)
#   tools/fetch.sh --bogo --offline check that the fetched runner is the pin
#
# --bogo fetches what `make check-bogo` runs, and nothing else: BoringSSL's
# source at a pinned commit, as GitHub's archive of that commit, refused
# unless its SHA-256 is the pin; from it only go.mod, go.sum and the runner's
# Go packages (ssl/test/runner and util/testresult) are unpacked, so no
# BoringSSL C source, its shim included, is ever on disk here; then the Go
# modules the runner imports, downloaded in the pinned Go image with
# GOFLAGS=-mod=readonly and GOSUMDB=off, so that go.sum is the hash check and
# a module it does not name is refused. Nothing of it is committed: it goes to
# .cache/bogo (or $GHOTI_TLS_BOGO_CACHE), which `make check-bogo` then reads
# with the network off. A SHA-256 manifest of everything unpacked and
# downloaded is written beside it (MANIFEST); --bogo --offline checks the
# tree against it, and so does `make check-bogo` before it builds anything,
# so a cache changed after the fetch is refused. The engine is podman, or
# $GHOTI_CONTAINER_ENGINE (the container runs as the calling user, which
# needs podman's --userns=keep-id; with docker, `--user` stands in).
#
# The RFC 8448 SHA-256 is of https://www.rfc-editor.org/rfc/rfc8448.txt as
# downloaded on 2026-10-06; the NIST ones are of the files as downloaded on
# 2026-12-04.

set -eu

# BoringSSL's runner: the commit, the archive's SHA-256, and the Go image by
# digest (the version its go.mod asks for). tools/oracle/bogo_gate.py carries
# the same three, and its --anchors check holds them equal.
BOGO_COMMIT=28b35f3b3e55ea27a855a513bfe68bace2d56d66
BOGO_PIN=de7ee70acb96e5fb2c6beacdfcf94ad0ee285614f6a3e1b03084c598216a56a8
BOGO_GO_IMAGE=docker.io/library/golang:1.27.4-trixie@sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee

# The manifest of a fetched runner: the SHA-256 of every file under src/ and
# gomod/ (gocache/ is the compiler's scratch, rebuilt at will), by path
# relative to the cache, sorted, so that the same tree always gives the same
# file.
bogo_manifest() {
  (cd "$1" && find src gomod -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum)
}

if [ "${1:-}" = "--bogo" ]; then
  root=$(cd "$(dirname "$0")/.." && pwd)
  cache=$(realpath -m "${GHOTI_TLS_BOGO_CACHE:-$root/.cache/bogo}")
  stamp="$BOGO_COMMIT $BOGO_PIN"
  if [ "${2:-}" = "--offline" ]; then
    if [ "$(cat "$cache/PIN" 2>/dev/null)" != "$stamp" ]; then
      echo "fetch.sh: $cache does not hold the pinned runner; run tools/fetch.sh --bogo" >&2
      exit 1
    fi
    if [ ! -f "$cache/MANIFEST" ] ||
       [ "$(bogo_manifest "$cache" | sha256sum)" != "$(sha256sum < "$cache/MANIFEST")" ]; then
      echo "fetch.sh: $cache is not the tree that was fetched (its files differ from MANIFEST); run tools/fetch.sh --bogo" >&2
      exit 1
    fi
    echo "fetch.sh: $cache holds BoringSSL's runner at $BOGO_COMMIT, as fetched"
    exit 0
  fi
  engine=${GHOTI_CONTAINER_ENGINE:-podman}
  case "$(basename "$engine")" in
    podman*) as_user=--userns=keep-id ;;
    *) as_user="--user=$(id -u):$(id -g)" ;;
  esac
  btmp=$(mktemp -d)
  # Go makes its module cache read-only; -modcacherw below keeps it
  # writable, and chmod covers a cache left by an earlier fetch without it.
  remove_tree() {
    if [ -e "$1" ]; then
      chmod -R u+w "$1" 2>/dev/null || true
      rm -rf "$1"
    fi
  }
  # The engine's container outlives a killed script, so it has a name, which
  # the traps remove, and a bound inside it for when they cannot run.
  cname=gtls-bogo-fetch-$$-$(date +%s)
  trap '"$engine" rm -f "$cname" >/dev/null 2>&1 || true; rm -rf "$btmp"; remove_tree "$cache.new"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  url=https://github.com/google/boringssl/archive/$BOGO_COMMIT.tar.gz
  curl -fsSL -o "$btmp/src.tar.gz" "$url"
  got=$(sha256sum "$btmp/src.tar.gz" | awk '{print $1}')
  if [ "$got" != "$BOGO_PIN" ]; then
    echo "fetch.sh: $url has sha256 $got, the pin says $BOGO_PIN" >&2
    echo "fetch.sh: not replacing $cache" >&2
    exit 1
  fi
  top=boringssl-$BOGO_COMMIT
  mkdir -p "$btmp/src"
  tar -xzf "$btmp/src.tar.gz" -C "$btmp/src" --strip-components=1 \
    "$top/go.mod" "$top/go.sum" "$top/ssl/test/runner" "$top/util/testresult"
  remove_tree "$cache.new"
  mkdir -p "$cache.new/gomod" "$cache.new/gocache"
  mv "$btmp/src" "$cache.new/src"
  # The modules the runner's build and tests import, and no others.
  # lifetime: bounded. In the background and waited for, so that a signal's
  # trap runs at once.
  "$engine" run --rm --init --name "$cname" $as_user -v "$cache.new:$cache.new:z" -w "$cache.new/src" \
    -e HOME=/tmp -e "GOFLAGS=-mod=readonly -modcacherw" -e GOSUMDB=off -e GOTOOLCHAIN=local \
    -e GOMODCACHE="$cache.new/gomod" -e GOCACHE="$cache.new/gocache" \
    "$BOGO_GO_IMAGE" timeout --signal=KILL 3600 go list -deps -test ./ssl/test/runner/ >/dev/null &
  wait $!
  printf '%s\n' "$stamp" > "$cache.new/PIN"
  bogo_manifest "$cache.new" > "$cache.new/MANIFEST.tmp"
  mv "$cache.new/MANIFEST.tmp" "$cache.new/MANIFEST"
  remove_tree "$cache"
  mv "$cache.new" "$cache"
  echo "fetch.sh: BoringSSL's runner at $BOGO_COMMIT matches its pin, with its modules, in $cache"
  exit 0
fi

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
