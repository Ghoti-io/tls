#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-only
# Copyright (C) 2026 Corey Pennycuff
#
# Make the leaves with SLH-DSA keys that test_slhdsa.cpp signs handshakes
# with, one for each of the twelve pure sets, with OpenSSL 3.5 or later:
#
#   slhdsa-sig-ca.der            root, SLH-DSA-SHA2-128s: its signatures are
#                                7856 bytes, within every default limit
#   slhdsa-sig-<set>.der         a leaf with a key of <set>, usable by a
#                                server (www.example.com) and by a client
#   slhdsa-sig-<set>.pkcs8       its key
#
# Not deterministic: every run makes new keys.
#
# Usage: tools/make-slhdsa-leaves.sh [outdir]   (default tests/data/pki)
set -eu

OUT="${1:-tests/data/pki}"
OUT="$(cd "$OUT" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"

q() { "$@" >log 2>&1 || { cat log >&2; echo "failed: $*" >&2; exit 1; }; }
dates=(-not_before 20200101000000Z -not_after 20300101000000Z)

cat > ext.cnf <<CNF
[leaf]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth,clientAuth
subjectAltName = DNS:www.example.com
authorityKeyIdentifier = keyid
CNF

q openssl genpkey -algorithm SLH-DSA-SHA2-128s -out ca.key
q openssl req -x509 -new -key ca.key -out ca.pem -subj "/CN=SLH-DSA signing test root" \
  "${dates[@]}" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
q openssl x509 -in ca.pem -outform der -out "$OUT/slhdsa-sig-ca.der"

serial=2
for set in sha2-128s sha2-128f sha2-192s sha2-192f sha2-256s sha2-256f \
    shake-128s shake-128f shake-192s shake-192f shake-256s shake-256f; do
  q openssl genpkey -algorithm "SLH-DSA-${set^^}" -out leaf.key
  q openssl req -new -key leaf.key -subj "/CN=www.example.com" -out leaf.csr
  q openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -set_serial "$serial" "${dates[@]}" \
    -extfile ext.cnf -extensions leaf -out leaf.pem
  q openssl x509 -in leaf.pem -outform der -out "$OUT/slhdsa-sig-$set.der"
  q openssl pkcs8 -topk8 -nocrypt -in leaf.key -outform der -out "$OUT/slhdsa-sig-$set.pkcs8"
  serial=$((serial + 1))
done
ls -l "$OUT"/slhdsa-sig-*
