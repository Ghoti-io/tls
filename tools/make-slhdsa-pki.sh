#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-only
# Copyright (C) 2026 Corey Pennycuff
#
#
# Make the chains with SLH-DSA CA signatures that test_slhdsa.cpp uses, with
# OpenSSL 3.5 or later. The end-entity keys are P-256, because TLS has no
# adopted SignatureScheme for SLH-DSA:
#
#   slhdsa-ca.der        root, SLH-DSA-SHA2-256f: its signatures are 49856 bytes
#   slhdsa-inter.der     intermediate, SLH-DSA-SHA2-128f (17088 bytes), signed
#                        by the root, so about 50 KB
#   slhdsa-leaf.der      a P-256 server leaf for www.example.com, about 18 KB
#   slhdsa-client-leaf.der  a P-256 client leaf
#   slhdsa-key.der       a leaf whose own key is SLH-DSA-SHA2-128f
# with the leaf keys as .pkcs8 files.
#
# Not deterministic: every run makes new keys.
#
# Usage: tools/make-slhdsa-pki.sh [outdir]   (default tests/data/pki)
set -eu

OUT="${1:-tests/data/pki}"
OUT="$(cd "$OUT" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"

q() { "$@" >log 2>&1 || { cat log >&2; echo "failed: $*" >&2; exit 1; }; }
dates=(-not_before 20200101000000Z -not_after 20300101000000Z)

cat > ext.cnf <<CNF
[inter]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[server]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:www.example.com
authorityKeyIdentifier = keyid
[client]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = DNS:client.example.com
authorityKeyIdentifier = keyid
CNF

q openssl genpkey -algorithm SLH-DSA-SHA2-256f -out ca.key
q openssl req -x509 -new -key ca.key -out ca.pem -subj "/CN=SLH-DSA test root" "${dates[@]}" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
q openssl genpkey -algorithm SLH-DSA-SHA2-128f -out inter.key
q openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out leaf.key
q openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out client.key
q openssl genpkey -algorithm SLH-DSA-SHA2-128f -out key.key

issue() { # name keyfile subject section ca cakey serial
  q openssl req -new -key "$2" -subj "/CN=$3" -out "$1.csr"
  q openssl x509 -req -in "$1.csr" -CA "$5" -CAkey "$6" -set_serial "$7" "${dates[@]}" \
    -extfile ext.cnf -extensions "$4" -out "$1.pem"
}
issue inter inter.key "SLH-DSA test intermediate" inter ca.pem ca.key 2
issue leaf leaf.key www.example.com server inter.pem inter.key 3
issue client client.key client.example.com client inter.pem inter.key 4
issue key key.key www.example.com server inter.pem inter.key 5

for c in ca inter leaf key; do
  q openssl x509 -in $c.pem -outform der -out "$OUT/slhdsa-$c.der"
done
q openssl x509 -in client.pem -outform der -out "$OUT/slhdsa-client-leaf.der"
for k in leaf key; do
  q openssl pkcs8 -topk8 -nocrypt -in $k.key -outform der -out "$OUT/slhdsa-$k.pkcs8"
done
q openssl pkcs8 -topk8 -nocrypt -in client.key -outform der -out "$OUT/slhdsa-client-leaf.pkcs8"
ls -l "$OUT"/slhdsa-*
