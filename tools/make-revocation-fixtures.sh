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
# builders, and so that the status store a server or client staples from is
# set with them. The tests read every time they use out of the files, so the
# fixtures may be made again at any date.
#
#   tools/make-revocation-fixtures.sh [output directory]
#
# Needs OpenSSL 3.4 or later: the certificates' fixed validity is set with
# the -not_before and -not_after options of `openssl req` and `openssl x509`,
# which 3.4 added. The script asks the tool for them rather than reading its
# version. What it makes is described in tests/data/revocation/SOURCE.

set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-"$root/tests/data/revocation"}
openssl=${OPENSSL:-openssl}
for cmd in req x509; do
  if ! "$openssl" "$cmd" -help 2>&1 | grep -q -- '-not_before'; then
    echo "make-revocation-fixtures: $openssl $cmd has no -not_before option;" \
      "this needs OpenSSL 3.4 or later ($("$openssl" version 2>/dev/null || echo "no version"))" >&2
    exit 1
  fi
done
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

# A client leaf: $1 name, $2 issuer, $3 serial, $4 extra extension lines.
client() {
  key "$1"
  cat >"$1.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
authorityKeyIdentifier=keyid
$4
EOF
  "$openssl" req -new -key "$1.key" -subj "/CN=revocation test client" -out "$1.csr"
  "$openssl" x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -sha256 \
    -set_serial "$3" -not_before $nb -not_after $na -extfile "$1.ext" -out "$1.pem"
}

ca root root 1
ca inter root 2
leaf leaf inter 16 ""
leaf staple-leaf inter 17 "tlsfeature=status_request"
client client-leaf inter 19 ""
client staple-client inter 20 "tlsfeature=status_request"

# A delegated OCSP responder the intermediate certified (RFC 6960 section
# 4.2.2.2): extendedKeyUsage OCSPSigning, and id-pkix-ocsp-nocheck, so that
# a client needs no status for the responder itself.
key responder
cat >responder.ext <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=OCSPSigning
noCheck=ignored
authorityKeyIdentifier=keyid
EXT
"$openssl" req -new -key responder.key -subj "/CN=revocation test responder" -out responder.csr
"$openssl" x509 -req -in responder.csr -CA inter.pem -CAkey inter.key -sha256 \
  -set_serial 18 -not_before $nb -not_after $na -extfile responder.ext -out responder.pem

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
# into $3. $4 is how long it is fresh: "-ndays N", "-nmin N", or "none" for
# a response without nextUpdate.
ocsp() {
  fresh=${4:-"-ndays $days"}
  [ "$fresh" = none ] && fresh=
  "$openssl" ocsp -issuer "$1.pem" -cert "$2.pem" -no_nonce -reqout "$2.req"
  # shellcheck disable=SC2086
  "$openssl" ocsp -index "$1.index" -rsigner "$1.pem" -rkey "$1.key" -CA "$1.pem" \
    -reqin "$2.req" -respout "$3" $fresh -resp_no_certs >/dev/null
}
# The same from the delegated responder, its certificate in the response's
# certs.
delegated() {
  "$openssl" ocsp -issuer "$1.pem" -cert "$2.pem" -no_nonce -reqout "$2.req"
  "$openssl" ocsp -index "$1.index" -rsigner responder.pem -rkey responder.key -CA "$1.pem" \
    -reqin "$2.req" -respout "$3" -ndays $days >/dev/null
}

index inter "V 10" "V 11" "V 13" "V 14"
ocsp inter leaf leaf-good.ocsp
ocsp inter staple-leaf staple-leaf-good.ocsp
ocsp inter client-leaf client-leaf-good.ocsp
ocsp inter staple-client staple-client-good.ocsp
ocsp inter leaf leaf-no-next-update.ocsp none
# Fresh for a minute: stale an hour later, past any default clock skew.
ocsp inter staple-leaf staple-leaf-stale.ocsp "-nmin 1"
delegated inter staple-leaf staple-leaf-delegated.ocsp
index inter "R 10" "R 11" "R 13"
ocsp inter leaf leaf-revoked.ocsp
ocsp inter staple-leaf staple-leaf-revoked.ocsp
ocsp inter client-leaf client-leaf-revoked.ocsp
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
index inter
crl inter inter-empty.crl
index inter "R 10"
crl inter inter-revokes-leaf.crl

mkdir -p "$out"
for c in root inter leaf staple-leaf client-leaf staple-client responder; do
  "$openssl" x509 -in "$c.pem" -outform DER -out "$out/$c.der"
done
for k in leaf staple-leaf client-leaf staple-client; do
  "$openssl" pkcs8 -topk8 -nocrypt -in "$k.key" -outform DER -out "$out/$k.pkcs8"
done
cp leaf-good.ocsp leaf-revoked.ocsp leaf-no-next-update.ocsp staple-leaf-good.ocsp \
  staple-leaf-revoked.ocsp staple-leaf-stale.ocsp staple-leaf-delegated.ocsp inter-good.ocsp \
  client-leaf-good.ocsp client-leaf-revoked.ocsp staple-client-good.ocsp \
  root-empty.crl root-revokes-inter.crl inter-empty.crl inter-revokes-leaf.crl "$out/"
