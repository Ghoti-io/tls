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
# Make tests/data/revocation-oracle: the PKI and the revocation evidence the
# interop harnesses (tools/oracle/interop.py, interop_gnutls.py) give OpenSSL,
# GnuTLS and examples/echo for the revocation and stapling cases. Every
# certificate, response and list is made by `openssl req`, `openssl x509`,
# `openssl ca -revoke`/`-gencrl` and `openssl ocsp`, from nothing fetched.
# What it makes is described in tests/data/revocation-oracle/SOURCE.
#
#   tools/oracle/make-revocation-pki.sh [output directory]
#
# Run it with the OpenSSL the interop gate uses, so that the fixtures and the
# reference come from one OpenSSL (any 3.4 or later works: the certificates'
# fixed validity needs `-not_before` and `-not_after`):
#
#   podman run --rm --init --userns=keep-id -v "$PWD:$PWD:z" -w "$PWD" \
#     localhost/ghoti-certificate-oracle-openssl:3.5.7 \
#     sh tools/oracle/make-revocation-pki.sh
#
# The keys are drawn fresh each time, so the bytes differ from run to run;
# the harnesses read every time and every name they need out of the files.

set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
out=${1:-"$root/tests/data/revocation-oracle"}
openssl=${OPENSSL:-openssl}
for cmd in req x509; do
  if ! "$openssl" "$cmd" -help 2>&1 | grep -q -- '-not_before'; then
    echo "make-revocation-pki: $openssl $cmd has no -not_before option;" \
      "this needs OpenSSL 3.4 or later ($("$openssl" version 2>/dev/null || echo "no version"))" >&2
    exit 1
  fi
done
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

nb=20200101000000Z
na=20491231000000Z
# What OpenSSL's `ca` database calls the same dates, and the one revocation
# time every response and list gives (2023-01-01).
db_na=491231000000Z
db_revoked=230101000000Z
# OCSP responses and CRLs are fresh for this many days from when they are made.
days=10950
server_name=server.revocation.test

# A key: P-256, or RSA-2048 for a name ending in -rsa.
key() {
  case $1 in
    *-rsa) "$openssl" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1.key" 2>/dev/null ;;
    *) "$openssl" ecparam -name prime256v1 -genkey -noout -out "$1.key" ;;
  esac
}

# A CA: $1 name, $2 issuer name (itself for a root), $3 serial.
ca() {
  key "$1"
  if [ "$1" = "$2" ]; then
    "$openssl" req -x509 -new -key "$1.key" -sha256 -subj "/CN=revocation oracle $1" \
      -set_serial "$3" -not_before $nb -not_after $na \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -addext "subjectKeyIdentifier=hash" -out "$1.pem"
  else
    cat >"$1.ext" <<EOF
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF
    "$openssl" req -new -key "$1.key" -subj "/CN=revocation oracle $1" -out "$1.csr"
    "$openssl" x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -sha256 \
      -set_serial "$3" -not_before $nb -not_after $na -extfile "$1.ext" -out "$1.pem"
  fi
}

# A leaf: $1 name, $2 issuer, $3 serial, $4 serverAuth or clientAuth, $5 an
# extra extension line (the TLS feature extension for must-staple) or "".
leaf() {
  key "$1"
  if [ "$4" = serverAuth ]; then
    subject="/CN=$server_name"
    san="subjectAltName=DNS:$server_name"
  else
    subject="/CN=revocation oracle $1"
    san=""
  fi
  cat >"$1.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=$4
authorityKeyIdentifier=keyid
$san
$5
EOF
  "$openssl" req -new -key "$1.key" -subj "$subject" -out "$1.csr"
  "$openssl" x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -sha256 \
    -set_serial "$3" -not_before $nb -not_after $na -extfile "$1.ext" -out "$1.pem"
}

ca root root 1
ca inter root 2
ca inter-revoked root 3
leaf server-good inter 0x10 serverAuth ""
leaf server-revoked inter 0x11 serverAuth ""
leaf server-must-staple inter 0x12 serverAuth "tlsfeature=status_request"
leaf server-under-revoked inter-revoked 0x13 serverAuth ""
leaf server-rsa inter 0x14 serverAuth ""
leaf client-good inter 0x20 clientAuth ""
leaf client-revoked inter 0x21 clientAuth ""

# An issuer's database for `openssl ocsp` and `openssl ca`: $1 issuer, then
# "V serial" or "R serial" lines (serials in hex, as `ca` writes them).
index() {
  db=$1.index
  shift
  : >"$db"
  for e in "$@"; do
    s=${e#? }
    case $e in
      V*) printf 'V\t%s\t\t%s\tunknown\t/CN=s%s\n' $db_na "$s" "$s" >>"$db" ;;
      R*) printf 'R\t%s\t%s,keyCompromise\t%s\tunknown\t/CN=s%s\n' $db_na $db_revoked "$s" "$s" >>"$db" ;;
    esac
  done
}

# An OCSP response from issuer $1, which signs it itself (ResponderID by name,
# no certs), for certificate $2, into $3. $4 is how long it is fresh:
# "-ndays N" (the default) or "-nmin N".
ocsp() {
  fresh=${4:-"-ndays $days"}
  "$openssl" ocsp -issuer "$1.pem" -cert "$2.pem" -no_nonce -reqout "$2.req"
  # shellcheck disable=SC2086
  "$openssl" ocsp -index "$1.index" -rsigner "$1.pem" -rkey "$1.key" -CA "$1.pem" \
    -reqin "$2.req" -respout "$3" $fresh -resp_no_certs >/dev/null
}

# The intermediate's database: the good and must-staple servers and the good
# client valid, the revoked server and client revoked.
index inter "V 10" "R 11" "V 12" "V 14" "V 20" "R 21"
ocsp inter server-good server-good.ocsp
ocsp inter server-revoked server-revoked.ocsp
ocsp inter server-must-staple server-must-staple.ocsp
ocsp inter server-rsa server-rsa.ocsp
ocsp inter client-good client-good.ocsp
ocsp inter client-revoked client-revoked.ocsp
# Fresh for ten minutes: stale once they and any clock skew (five minutes by
# default) have passed. Ten, not one, so that a status store can still take it
# at its thisUpdate: with the default skew a response fresh for less than the
# skew is never sendable, and the store refuses it.
ocsp inter server-good server-good-stale.ocsp "-nmin 10"
# A database that does not list the good server: the responder says unknown.
index inter "R 11" "V 12" "V 14" "V 20" "R 21"
ocsp inter server-good server-good-unknown.ocsp

# CRLs, made by `openssl ca -revoke` from an empty database: $1 issuer, $2
# the list, then the certificates to revoke (keyCompromise).
crl() {
  issuer=$1
  list=$2
  shift 2
  cat >ca.cnf <<EOF
[ca]
default_ca = d
[d]
database = $issuer.crl-index
crlnumber = $issuer.crlnumber
default_md = sha256
default_crl_days = $days
EOF
  : >"$issuer.crl-index"
  echo 01 >"$issuer.crlnumber"
  for c in "$@"; do
    "$openssl" ca -batch -config ca.cnf -keyfile "$issuer.key" -cert "$issuer.pem" \
      -revoke "$c.pem" -crl_reason keyCompromise 2>/dev/null
  done
  # `ca -revoke` records the moment it ran; the OCSP responses say 2023-01-01,
  # so the list says so too.
  awk -F '\t' -v OFS='\t' -v t="$db_revoked,keyCompromise" '$1 == "R" { $3 = t } { print }' \
    "$issuer.crl-index" >"$issuer.crl-index.new"
  mv "$issuer.crl-index.new" "$issuer.crl-index"
  "$openssl" ca -batch -config ca.cnf -gencrl -keyfile "$issuer.key" -cert "$issuer.pem" \
    -out "$list.pem" 2>/dev/null
  "$openssl" crl -in "$list.pem" -outform DER -out "$list"
}
crl root root.crl inter-revoked
crl inter inter.crl server-revoked client-revoked
crl inter-revoked inter-revoked.crl

mkdir -p "$out"
for c in root inter inter-revoked server-good server-revoked server-must-staple \
    server-under-revoked server-rsa client-good client-revoked; do
  "$openssl" x509 -in "$c.pem" -outform DER -out "$out/$c.der"
done
for k in server-good server-revoked server-must-staple server-under-revoked server-rsa client-good \
    client-revoked; do
  "$openssl" pkcs8 -topk8 -nocrypt -in "$k.key" -outform DER -out "$out/$k.pkcs8"
done
cp server-good.ocsp server-revoked.ocsp server-must-staple.ocsp server-rsa.ocsp client-good.ocsp \
  client-revoked.ocsp server-good-stale.ocsp server-good-unknown.ocsp \
  root.crl inter.crl inter-revoked.crl "$out/"
