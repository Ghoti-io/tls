/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io TLS.
 *
 * Ghoti.io TLS is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io TLS is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file fetch_pki.h
 *
 * An Ed25519 PKI whose certificates name where their status is published,
 * as a public PKI's do, and the fixtures a Fetcher serves for it: what the
 * revocation tests of the handshake, of resumption and of post-handshake
 * authentication check against.
 */

#ifndef GHOTI_IO_GTLS_TEST_FETCH_PKI_H
#define GHOTI_IO_GTLS_TEST_FETCH_PKI_H

#include "fetcher.h"
#include "loop.h"
#include "revocation_build.h"

#include <memory>
#include <string>
#include <vector>

namespace gtlstest {

inline const std::string kOcspUrl = "http://ocsp.test/inter";
inline const std::string kInterCrl = "http://crl.test/inter.crl";
inline const std::string kRootCrl = "http://crl.test/root.crl";

/**
 * sim.h's keys and names (root, tag 1; inter, tag 2), with the URLs a
 * public PKI's certificates carry: the intermediate names the root's CRL,
 * and each leaf its issuer's OCSP responder and CRL. The server's leaf is
 * tag 3, the client's tag 4.
 */
struct FetchPki {
  Bytes root;
  Bytes inter;
  Bytes leaf;
  Bytes client;
  std::unique_ptr<Cred> server_cred;
  std::unique_ptr<Cred> client_cred;

  explicit FetchPki(std::vector<Bytes> leaf_exts = {revb::aia_ext({kOcspUrl}), revb::cdp_ext({kInterCrl})},
      int64_t server_not_after = kNow + 30 * kDay) {
    Pki k;
    root = k.root;
    CertSpec i;
    i.subject = "inter";
    i.issuer = "root";
    i.key_tag = 2;
    i.signer_tag = 1;
    i.ca = true;
    i.extra_exts = {revb::cdp_ext({kRootCrl})};
    inter = make_cert(i);
    CertSpec l;
    l.subject = "leaf";
    l.issuer = "inter";
    l.key_tag = 3;
    l.signer_tag = 2;
    l.dns = "example.test";
    l.has_eku = true;
    l.eku_server = true;
    l.serial = 3;
    l.extra_exts = leaf_exts;
    l.not_after = server_not_after;
    leaf = make_cert(l);
    CertSpec c = l;
    c.subject = "client";
    c.key_tag = 4;
    c.dns.clear();
    c.eku_server = false;
    c.eku_client = true;
    c.serial = 4;
    c.not_after = kNow + 30 * kDay;
    client = make_cert(c);
    server_cred = cred(leaf, 3, "example.test");
    client_cred = cred(client, 4, "client");
  }

  std::unique_ptr<Cred> cred(const Bytes & cert, unsigned char tag, const std::string & name) const {
    std::unique_ptr<Cred> c(new Cred);
    c->root = root;
    c->chain = {cert, inter};
    c->pkcs8 = ed_pkcs8(tag);
    c->name = name;
    c->load_key();
    return c;
  }
};

/**
 * @p k with a server leaf that may also sign OCSP responses, with
 * id-pkix-ocsp-nocheck (RFC 6960 section 4.2.2.2.1), and whatever @p more
 * adds: a certificate that could be set to answer for itself.
 */
inline FetchPki self_answering(std::vector<Bytes> more = {}) {
  FetchPki k;
  const Bytes eku = seq({oid(Bytes{0x55, 0x1d, 0x25}),
      tlv(0x04, seq({oid(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01}),
                     oid(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09})}))});
  const Bytes nocheck = seq({oid(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x05}),
      tlv(0x04, Bytes{0x05, 0x00})});
  CertSpec l;
  l.subject = "leaf";
  l.issuer = "inter";
  l.key_tag = 3;
  l.signer_tag = 2;
  l.dns = "example.test";
  l.serial = 3;
  l.extra_exts = {eku, nocheck, revb::aia_ext({kOcspUrl}), revb::cdp_ext({kInterCrl})};
  l.extra_exts.insert(l.extra_exts.end(), more.begin(), more.end());
  k.leaf = make_cert(l);
  k.server_cred = k.cred(k.leaf, 3, "example.test");
  return k;
}

/** The answer @p leaf of self_answering gives about itself. */
inline Bytes own_answer(const Bytes & inter, const Bytes & leaf, unsigned status = GCERT_OCSP_GOOD,
    const Bytes & nonce = Bytes()) {
  revb::Response r;
  r.responder_name = "leaf";
  r.signer_tag = 3;
  r.nonce = nonce;
  r.certs = {leaf};
  revb::Single s = revb::single_for(inter, leaf);
  s.status = status;
  s.this_update = kNow - 3600;
  s.next_update = kNow + kDay;
  s.has_next = true;
  if (status == GCERT_OCSP_REVOKED) {
    s.reason = 1;
  }
  r.singles.push_back(s);
  r.produced_at = kNow - 3500;
  return revb::build(r);
}

/**
 * The fetcher's fixtures: the intermediate's OCSP responder answers for any
 * certificate it issued with @p status, echoing the request's nonce, and
 * both CRLs list nothing (or the intermediate, when @p inter_revoked).
 */
inline void serve(Fetcher & f, const FetchPki & k, unsigned status = GCERT_OCSP_GOOD,
    bool inter_revoked = false) {
  Bytes inter = k.inter;
  f.ocsp[kOcspUrl] = [inter, status](const GTLS_RevocationWant & w) {
    Bytes nonce = w.nonce != nullptr ? Bytes(w.nonce, w.nonce + w.nonce_len) : Bytes();
    return revb::ocsp(inter, "inter", 2, Bytes(w.cert, w.cert + w.cert_len), status, kNow - 3600,
        kNow + kDay, nonce);
  };
  f.crl[kInterCrl] = revb::crl("inter", 2, {});
  f.crl[kRootCrl] = revb::crl("root", 1, inter_revoked ? std::vector<Bytes>{revb::serial_of(k.inter)}
                                                      : std::vector<Bytes>{});
}

}  // namespace gtlstest

#endif /* GHOTI_IO_GTLS_TEST_FETCH_PKI_H */
