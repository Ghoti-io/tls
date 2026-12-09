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
# Make tests/data/revocation: a P-256 PKI and the revocation evidence for it,
# all made by OpenSSL, so that the client's revocation check is tested on
# OCSP responses and CRLs from a producer other than this suite's own test
# builders. The tests read every time they use out of the files, so the
# fixtures may be made again at any date.
#
#   tools/make-revocation-fixtures.sh [output directory]
#
# Needs OpenSSL 3. What it makes is described in tests/data/revocation/SOURCE.

set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-"$root/tests/data/revocation"}
openssl=${OPENSSL:-openssl}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

nb=20200101000000Z
na=20491231000000Z
# OCSP responses and CRLs are fresh for this many days from when they are made.
days=10950

key() {
  "$openssl" ecparam -name prime256v1 -genkey -noout -out "$1.key"
}

# A CA: $1 name, $2 issuer name (itself for a root), $3 serial.
ca() {
  key "$1"
  cat >"$1.ext" <<EOF
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
EOF
  if [ "$1" = "$2" ]; then
    "$openssl" req -x509 -new -key "$1.key" -sha256 -subj "/CN=revocation test $1" \
      -set_serial "$3" -not_before $nb -not_after $na \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$1.pem"
  else
    echo "authorityKeyIdentifier=keyid" >>"$1.ext"
    "$openssl" req -new -key "$1.key" -subj "/CN=revocation test $1" -out "$1.csr"
    "$openssl" x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -sha256 \
      -set_serial "$3" -not_before $nb -not_after $na -extfile "$1.ext" -out "$1.pem"
  fi
}

# A server leaf for example.test: $1 name, $2 issuer, $3 serial, $4 extra
# extension lines (the TLS feature extension for must-staple).
leaf() {
  key "$1"
  cat >"$1.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:example.test
authorityKeyIdentifier=keyid
$4
EOF
  "$openssl" req -new -key "$1.key" -subj "/CN=example.test" -out "$1.csr"
  "$openssl" x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -sha256 \
    -set_serial "$3" -not_before $nb -not_after $na -extfile "$1.ext" -out "$1.pem"
}

ca root root 1
ca inter root 2
leaf leaf inter 16 ""
leaf staple-leaf inter 17 "tlsfeature=status_request"

# The issuer's database for `openssl ocsp` and `openssl ca`: $1 issuer, then
# "V serial" or "R serial" lines.
index() {
  db=$1.index
  shift
  : >"$db"
  for e in "$@"; do
    s=${e#? }
    case $e in
      V*) printf 'V\t%s\t\t%s\tunknown\t/CN=s%s\n' 491231000000Z "$s" "$s" >>"$db" ;;
      R*) printf 'R\t%s\t%s,keyCompromise\t%s\tunknown\t/CN=s%s\n' 491231000000Z 230101000000Z "$s" "$s" >>"$db" ;;
    esac
  done
}

# An OCSP response from issuer $1 (signing it itself) for certificate $2,
# into $3.
ocsp() {
  "$openssl" ocsp -issuer "$1.pem" -cert "$2.pem" -no_nonce -reqout "$2.req"
  "$openssl" ocsp -index "$1.index" -rsigner "$1.pem" -rkey "$1.key" -CA "$1.pem" \
    -reqin "$2.req" -respout "$3" -ndays $days -resp_no_certs >/dev/null
}

index inter "V 10" "V 11"
ocsp inter leaf leaf-good.ocsp
ocsp inter staple-leaf staple-leaf-good.ocsp
index inter "R 10"
ocsp inter leaf leaf-revoked.ocsp
index root "V 02"
ocsp root inter inter-good.ocsp

# CRLs: the root's, empty, and one revoking the intermediate.
crl() {
  cat >ca.cnf <<EOF
[ca]
default_ca = d
[d]
database = $1.index
crlnumber = $1.crlnumber
default_md = sha256
default_crl_days = $days
EOF
  echo 01 >"$1.crlnumber"
  "$openssl" ca -batch -config ca.cnf -gencrl -keyfile "$1.key" -cert "$1.pem" -out "$2.pem"
  "$openssl" crl -in "$2.pem" -outform DER -out "$2"
}
index root
crl root root-empty.crl
index root "R 02"
crl root root-revokes-inter.crl

mkdir -p "$out"
for c in root inter leaf staple-leaf; do
  "$openssl" x509 -in "$c.pem" -outform DER -out "$out/$c.der"
done
for k in leaf staple-leaf; do
  "$openssl" pkcs8 -topk8 -nocrypt -in "$k.key" -outform DER -out "$out/$k.pkcs8"
done
cp leaf-good.ocsp leaf-revoked.ocsp staple-leaf-good.ocsp inter-good.ocsp \
  root-empty.crl root-revokes-inter.crl "$out/"
