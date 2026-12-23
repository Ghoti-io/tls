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
 * @file revocation_build.h
 *
 * Revocation evidence for the tests' Ed25519 PKIs (sim.h's tag keys): OCSP
 * responses (RFC 6960) and CRLs (RFC 5280), built by hand so that each can be
 * made wrong in one way: stale, about another certificate, from the wrong
 * signer, revoked. These are certificate's own test builders, ported to
 * sim.h's encoders; the evidence from another producer is OpenSSL's, in
 * tests/data/revocation.
 */

#ifndef GHOTI_IO_GTLS_TEST_REVOCATION_BUILD_H
#define GHOTI_IO_GTLS_TEST_REVOCATION_BUILD_H

#include "sim.h"

#include <ghoti.io/security/sha1.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

namespace gtlstest {
namespace revb {

/** RFC 5280 GeneralizedTime, which OCSP uses throughout. */
inline Bytes gen_time(int64_t t) {
  std::time_t tt = static_cast<std::time_t>(t);
  struct tm g;
#ifdef _WIN32
  gmtime_s(&g, &tt);
#else
  gmtime_r(&tt, &g);
#endif
  char buf[32];
  std::snprintf(buf, sizeof buf, "%04d%02d%02d%02d%02d%02dZ", g.tm_year + 1900, g.tm_mon + 1,
      g.tm_mday, g.tm_hour, g.tm_min, g.tm_sec);
  return tlv(0x18, Bytes(buf, buf + std::strlen(buf)));
}

inline Bytes cat(const std::vector<Bytes> & parts) {
  Bytes out;
  for (const Bytes & p : parts) {
    out.insert(out.end(), p.begin(), p.end());
  }
  return out;
}

inline Bytes integer(const Bytes & magnitude) {
  Bytes v = magnitude;
  if (v.empty() || (v[0] & 0x80u) != 0) {
    v.insert(v.begin(), 0x00);
  }
  return tlv(0x02, v);
}

inline Bytes sha1(const unsigned char * p, size_t n) {
  unsigned char out[20];
  EXPECT_EQ(gsec_sha1(p, n, out), GSEC_OK);
  return Bytes(out, out + 20);
}

/** A parsed certificate that owns its bytes. */
struct Cert {
  Bytes der;
  GCERT_X509 x;
  explicit Cert(const Bytes & d) : der(d) {
    EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &x), GCERT_OK);
  }
  Cert(const Cert &) = delete;
  Cert & operator=(const Cert &) = delete;
};

/** One SingleResponse. */
struct Single {
  Bytes name_hash;              /* SHA-1 of the issuer's subject */
  Bytes key_hash;               /* SHA-1 of the issuer's key bits */
  Bytes serial;                 /* magnitude */
  unsigned status = GCERT_OCSP_GOOD;
  int64_t this_update = kNow - 3600;
  bool has_next = true;
  int64_t next_update = kNow + kDay;
  int64_t revoked_at = kNow - kDay;
  int reason = -1;              /* -1: no revocationReason */
};

/** An entry for @p cert, its CertID over @p issuer. */
inline Single single_for(const Bytes & issuer_der, const Bytes & cert_der) {
  Cert issuer(issuer_der);
  Cert cert(cert_der);
  Single s;
  s.name_hash = sha1(issuer.x.subject, issuer.x.subject_len);
  s.key_hash = sha1(issuer.x.key_bits, issuer.x.key_bits_len);
  s.serial = Bytes(cert.x.serial, cert.x.serial + cert.x.serial_len);
  return s;
}

inline Bytes single(const Single & s) {
  const Bytes sha1_alg = seq({oid(Bytes{0x2b, 0x0e, 0x03, 0x02, 0x1a}), Bytes{0x05, 0x00}});
  Bytes cert_id = seq({sha1_alg, tlv(0x04, s.name_hash), tlv(0x04, s.key_hash), integer(s.serial)});
  Bytes status;
  if (s.status == GCERT_OCSP_GOOD) {
    status = Bytes{0x80, 0x00};
  } else if (s.status == GCERT_OCSP_UNKNOWN) {
    status = Bytes{0x82, 0x00};
  } else {
    Bytes info = gen_time(s.revoked_at);
    if (s.reason >= 0) {
      Bytes r = tlv(0xa0, tlv(0x0a, Bytes{static_cast<unsigned char>(s.reason)}));
      info.insert(info.end(), r.begin(), r.end());
    }
    status = tlv(0xa1, info);
  }
  Bytes body = cat({cert_id, status, gen_time(s.this_update)});
  if (s.has_next) {
    Bytes n = tlv(0xa0, gen_time(s.next_update));
    body.insert(body.end(), n.begin(), n.end());
  }
  return tlv(0x30, body);
}

/** An OCSPResponse, signed by @p signer_tag's key, ResponderID by @p responder_name. */
struct Response {
  std::string responder_name = "inter";  /* byName: CN=<this> */
  int64_t produced_at = kNow - 60;
  std::vector<Single> singles;
  unsigned char signer_tag = 2;
  std::vector<Bytes> certs;    /* the response's `certs`: a delegated responder's certificate */
  Bytes nonce;                 /* a nonce extension (RFC 8954) carrying this; empty for none */
};

/** responseExtensions [1] with the nonce extension carrying @p nonce (RFC 8954). */
inline Bytes nonce_ext(const Bytes & nonce) {
  Bytes ext = seq({oid(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02}),
      tlv(0x04, tlv(0x04, nonce))});
  return tlv(0xa1, seq({ext}));
}

inline Bytes build(const Response & r) {
  Bytes singles;
  for (const Single & s : r.singles) {
    Bytes one = single(s);
    singles.insert(singles.end(), one.begin(), one.end());
  }
  Bytes tbs = r.nonce.empty()
      ? seq({tlv(0xa1, cn_name(r.responder_name)), gen_time(r.produced_at), tlv(0x30, singles)})
      : seq({tlv(0xa1, cn_name(r.responder_name)), gen_time(r.produced_at), tlv(0x30, singles),
            nonce_ext(r.nonce)});
  Bytes sig(64);
  EXPECT_EQ(gsec_ed25519_sign(seed_of(r.signer_tag).data(), tbs.data(), tbs.size(), sig.data()),
      GSEC_OK);
  Bytes bits{0x00};
  bits.insert(bits.end(), sig.begin(), sig.end());
  const Bytes alg = seq({oid(Bytes{0x2b, 0x65, 0x70})});
  Bytes basic_body = cat({tbs, alg, tlv(0x03, bits)});
  if (!r.certs.empty()) {
    Bytes f = tlv(0xa0, tlv(0x30, cat(r.certs)));
    basic_body.insert(basic_body.end(), f.begin(), f.end());
  }
  Bytes basic = tlv(0x30, basic_body);
  Bytes response_bytes = seq({oid(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01}),
      tlv(0x04, basic)});
  return seq({Bytes{0x0a, 0x01, 0x00}, tlv(0xa0, response_bytes)});
}

/**
 * The common case: @p issuer (named @p issuer_name, key @p issuer_tag) says
 * @p cert has @p status, fresh at kNow.
 */
inline Bytes ocsp(const Bytes & issuer, const std::string & issuer_name, unsigned char issuer_tag,
    const Bytes & cert, unsigned status = GCERT_OCSP_GOOD, int64_t this_update = kNow - 3600,
    int64_t next_update = kNow + kDay, const Bytes & nonce = Bytes(), int reason = 1) {
  Response r;
  r.nonce = nonce;
  r.responder_name = issuer_name;
  r.signer_tag = issuer_tag;
  Single s = single_for(issuer, cert);
  s.status = status;
  s.this_update = this_update;
  s.has_next = next_update != 0; /* 0: none */
  s.next_update = next_update;
  if (status == GCERT_OCSP_REVOKED) {
    s.reason = reason; /* keyCompromise unless asked; -1 for none */
  }
  r.singles.push_back(s);
  r.produced_at = this_update + 60;
  return build(r);
}

/** A CRL from @p issuer_name, signed by @p signer_tag's key, listing @p serials, each with @p reason (-1: no reasonCode). */
inline Bytes crl(const std::string & issuer_name, unsigned char signer_tag,
    const std::vector<Bytes> & serials, int64_t this_update = kNow - 3600,
    int64_t next_update = kNow + kDay, int reason = -1, unsigned char number = 0,
    unsigned char delta_base = 0) {
  const Bytes alg = seq({oid(Bytes{0x2b, 0x65, 0x70})});
  Bytes body = cat({Bytes{0x02, 0x01, 0x01}, alg, cn_name(issuer_name), der_time(this_update),
      der_time(next_update)});
  if (!serials.empty()) {
    Bytes list;
    for (const Bytes & serial : serials) {
      Bytes entry = seq({integer(serial), der_time(kNow - kDay)});
      if (reason >= 0) {
        entry = seq({integer(serial), der_time(kNow - kDay),
            seq({seq({oid(Bytes{0x55, 0x1d, 0x15}),
                tlv(0x04, tlv(0x0a, Bytes{static_cast<unsigned char>(reason)}))})})});
      }
      list.insert(list.end(), entry.begin(), entry.end());
    }
    Bytes l = tlv(0x30, list);
    body.insert(body.end(), l.begin(), l.end());
  }
  if (number != 0) {
    std::vector<Bytes> exts = {
        seq({oid(Bytes{0x55, 0x1d, 0x14}), tlv(0x04, integer(Bytes{number}))})};
    if (delta_base != 0) {
      exts.push_back(seq({oid(Bytes{0x55, 0x1d, 0x1b}), Bytes{0x01, 0x01, 0xff},
          tlv(0x04, integer(Bytes{delta_base}))}));
    }
    Bytes e = tlv(0xa0, seq(exts));
    body.insert(body.end(), e.begin(), e.end());
  }
  Bytes tbs = tlv(0x30, body);
  Bytes sig(64);
  EXPECT_EQ(gsec_ed25519_sign(seed_of(signer_tag).data(), tbs.data(), tbs.size(), sig.data()),
      GSEC_OK);
  Bytes bits{0x00};
  bits.insert(bits.end(), sig.begin(), sig.end());
  return seq({tbs, alg, tlv(0x03, bits)});
}

/** A CRL as crl()'s, its issuingDistributionPoint naming @p url, each serial for keyCompromise. */
inline Bytes point_crl(const std::string & url, const std::string & issuer_name, unsigned char signer_tag,
    const std::vector<Bytes> & serials, int64_t this_update, int64_t next_update) {
  const Bytes alg = seq({oid(Bytes{0x2b, 0x65, 0x70})});
  const Bytes critical{0x01, 0x01, 0xff};
  Bytes list;
  for (const Bytes & serial : serials) {
    list = cat({list, seq({integer(serial), der_time(kNow - kDay),
        seq({seq({oid(Bytes{0x55, 0x1d, 0x15}), tlv(0x04, tlv(0x0a, Bytes{0x01}))})})})});
  }
  const Bytes name = tlv(0xa0, tlv(0xa0, tlv(0x86, Bytes(url.begin(), url.end()))));
  const Bytes idp = seq({oid(Bytes{0x55, 0x1d, 0x1c}), critical, tlv(0x04, seq({name}))});
  const Bytes tbs = seq({Bytes{0x02, 0x01, 0x01}, alg, cn_name(issuer_name), der_time(this_update),
      der_time(next_update), serials.empty() ? Bytes() : tlv(0x30, list), tlv(0xa0, seq({idp}))});
  Bytes sig(64);
  EXPECT_EQ(gsec_ed25519_sign(seed_of(signer_tag).data(), tbs.data(), tbs.size(), sig.data()), GSEC_OK);
  Bytes bits{0x00};
  bits.insert(bits.end(), sig.begin(), sig.end());
  return seq({tbs, alg, tlv(0x03, bits)});
}

/** The serial of @p cert, as its magnitude. */
inline Bytes serial_of(const Bytes & cert_der) {
  Cert c(cert_der);
  return Bytes(c.x.serial, c.x.serial + c.x.serial_len);
}

/** The TLS feature extension (RFC 7633) listing status_request: must-staple. */
inline Bytes must_staple_ext() {
  return seq({oid(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18}),
      tlv(0x04, seq({Bytes{0x02, 0x01, 0x05}}))});
}

/** extendedKeyUsage id-kp-OCSPSigning: a delegated OCSP responder (RFC 6960 section 4.2.2.2). */
inline Bytes ocsp_signing_ext() {
  return seq({oid(Bytes{0x55, 0x1d, 0x25}),
      tlv(0x04, seq({oid(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09})}))});
}

/** authorityInfoAccess with an id-ad-ocsp URL for each of @p urls (RFC 5280 section 4.2.2.1). */
inline Bytes aia_ext(const std::vector<std::string> & urls) {
  std::vector<Bytes> ads;
  for (const std::string & u : urls) {
    ads.push_back(seq({oid(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01}),
        tlv(0x86, Bytes(u.begin(), u.end()))}));
  }
  return seq({oid(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01}), tlv(0x04, seq(ads))});
}

/** cRLDistributionPoints, one DistributionPoint with a fullName URI for each of @p urls (RFC 5280 section 4.2.1.13). */
inline Bytes cdp_ext(const std::vector<std::string> & urls) {
  std::vector<Bytes> dps;
  for (const std::string & u : urls) {
    dps.push_back(seq({tlv(0xa0, tlv(0xa0, tlv(0x86, Bytes(u.begin(), u.end()))))}));
  }
  return seq({oid(Bytes{0x55, 0x1d, 0x1f}), tlv(0x04, seq(dps))});
}

/** cRLDistributionPoints: one point, its list at @p url and issued by CN=@p crl_issuer (cRLIssuer). */
inline Bytes indirect_cdp_ext(const std::string & url, const std::string & crl_issuer) {
  const Bytes name = tlv(0xa0, tlv(0xa0, tlv(0x86, Bytes(url.begin(), url.end()))));
  return seq({oid(Bytes{0x55, 0x1d, 0x1f}),
      tlv(0x04, seq({seq({name, tlv(0xa2, tlv(0xa4, cn_name(crl_issuer)))})}))});
}

/** The indirect CRL of that point: @p crl_issuer's, by @p signer_tag's key, revoking CN=@p ca's @p serial for @p reason. */
inline Bytes indirect_crl(const std::string & url, const std::string & crl_issuer, unsigned char signer_tag,
    const std::string & ca, const Bytes & serial, unsigned char reason, int64_t this_update, int64_t next_update) {
  const Bytes alg = seq({oid(Bytes{0x2b, 0x65, 0x70})});
  const Bytes critical{0x01, 0x01, 0xff};
  const Bytes entry = seq({integer(serial), der_time(kNow - kDay),
      seq({seq({oid(Bytes{0x55, 0x1d, 0x15}), tlv(0x04, tlv(0x0a, Bytes{reason}))}),
          seq({oid(Bytes{0x55, 0x1d, 0x1d}), critical, tlv(0x04, seq({tlv(0xa4, cn_name(ca))}))})})});
  const Bytes idp = seq({oid(Bytes{0x55, 0x1d, 0x1c}), critical,
      tlv(0x04, seq({tlv(0xa0, tlv(0xa0, tlv(0x86, Bytes(url.begin(), url.end())))), tlv(0x84, Bytes{0xff})}))});
  const Bytes tbs = seq({Bytes{0x02, 0x01, 0x01}, alg, cn_name(crl_issuer), der_time(this_update),
      der_time(next_update), seq({entry}), tlv(0xa0, seq({idp}))});
  Bytes sig(64);
  EXPECT_EQ(gsec_ed25519_sign(seed_of(signer_tag).data(), tbs.data(), tbs.size(), sig.data()), GSEC_OK);
  Bytes bits{0x00};
  bits.insert(bits.end(), sig.begin(), sig.end());
  return seq({tbs, alg, tlv(0x03, bits)});
}

/** A revocation store that frees itself. */
struct Store {
  GCERT_RevocationStore * store = nullptr;
  explicit Store(const GCERT_Limits * limits = nullptr) {
    EXPECT_EQ(gcert_revstore_new(limits, nullptr, &store), GCERT_OK);
  }
  ~Store() { gcert_revstore_free(store); }
  Store(const Store &) = delete;
  Store & operator=(const Store &) = delete;
  void crl(const Bytes & der, int64_t now = kNow) {
    int stored = 0;
    EXPECT_EQ(gcert_revstore_add_crl(store, der.data(), der.size(), GCERT_STORE_LOADED, now,
        &stored), GCERT_OK);
    EXPECT_EQ(stored, 1);
  }
  void ocsp(const Bytes & der, int64_t now = kNow) {
    int stored = 0;
    EXPECT_EQ(gcert_revstore_add_ocsp(store, der.data(), der.size(), GCERT_STORE_LOADED, now,
        &stored), GCERT_OK);
    EXPECT_EQ(stored, 1);
  }
};

}  // namespace revb
}  // namespace gtlstest

#endif /* GHOTI_IO_GTLS_TEST_REVOCATION_BUILD_H */
