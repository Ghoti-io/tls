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

/*
 * OCSP stapling from this end, and a server's revocation check of its
 * client's path:
 *
 * - the status store: what set accepts and refuses, the times it reports,
 *   its bounds, and a reader's reference through a replacement;
 * - a server stapling from it, this library's client on the other end, in
 *   TLS 1.3 over the record stream and over the message interface and in
 *   TLS 1.2: sent while fresh, withheld (and why) otherwise, never on a
 *   resumption, and must-staple reported and counted;
 * - a server checking its client's path for revocation, and the client
 *   stapling its own identity when the request asks.
 *
 * The evidence is revocation_build.h's for sim.h's Ed25519 PKI at kNow, and
 * OpenSSL's from tests/data/revocation for the client identities.
 */

#include "clientauth.h"

#include "loop.h"
#include "revocation_build.h"

extern "C" {
#include "../src/status/status_internal.h"
}

#include <ghoti.io/certificate/ocsp.h>

#include <memory>
#include <set>

using namespace gtlstest;

namespace {

/* ------------------------------------------------------------ helpers */

/** sim.h's PKI, its leaf as ed_cred has it, and OCSP responses about it. */
struct Ed {
  std::unique_ptr<Cred> cred;
  explicit Ed(bool must_staple = false) : cred(ed_cred()) {
    if (must_staple) {
      CertSpec l;
      l.subject = "leaf";
      l.issuer = "inter";
      l.key_tag = 3;
      l.signer_tag = 2;
      l.dns = "example.test";
      l.has_eku = true;
      l.eku_server = true;
      l.serial = 7;
      l.extra_exts = {revb::must_staple_ext()};
      cred->chain[0] = make_cert(l);
    }
  }
  const Bytes & leaf() const { return cred->chain[0]; }
  const Bytes & inter() const { return cred->chain[1]; }
  Bytes leaf_ocsp(unsigned status = GCERT_OCSP_GOOD, int64_t this_update = kNow - 3600,
      int64_t next_update = kNow + kDay) const {
    return revb::ocsp(inter(), "inter", 2, leaf(), status, this_update, next_update);
  }
  Bytes inter_ocsp(unsigned status = GCERT_OCSP_GOOD) const {
    return revb::ocsp(cred->root, "root", 1, inter(), status);
  }
};

/** A status store that frees itself. */
struct Store {
  GTLS_StatusStore * s = nullptr;
  explicit Store(const GTLS_Allocator * a = nullptr) { EXPECT_EQ(gtls_status_store_new(a, &s), GTLS_OK); }
  ~Store() { gtls_status_store_free(s); }
  Store(const Store &) = delete;
  Store & operator=(const Store &) = delete;
  GTLS_Result set(const Bytes & cert, const Bytes & issuer, const Bytes & response,
      int64_t now = kNow, GTLS_StatusSetReport * out = nullptr,
      const GTLS_StatusPolicy * policy = nullptr) {
    return gtls_status_store_set(s, cert.data(), cert.size(), issuer.data(), issuer.size(),
        response.data(), response.size(), policy, now, out);
  }
  GTLS_StatusSetReport report(const Bytes & cert, int64_t now = kNow) {
    GTLS_StatusSetReport r;
    std::memset(&r, 0x5a, sizeof r);
    EXPECT_EQ(gtls_status_store_get_report(s, cert.data(), cert.size(), now, &r), GTLS_OK);
    return r;
  }
  GTLS_StatusStoreStats stats() {
    GTLS_StatusStoreStats st;
    std::memset(&st, 0x5a, sizeof st);
    EXPECT_EQ(gtls_status_store_stats(s, &st), GTLS_OK);
    return st;
  }
};

GTLS_StapleReport staples_of(const GTLS_Conn * c) {
  GTLS_StapleReport r;
  std::memset(&r, 0x5a, sizeof r);
  EXPECT_EQ(gtls_conn_staple_report(c, &r), GTLS_OK);
  return r;
}

GTLS_RevocationReport report_of(const GTLS_Conn * conn) {
  GTLS_RevocationReport r;
  std::memset(&r, 0x5a, sizeof r);
  EXPECT_EQ(gtls_conn_revocation(conn, &r), GTLS_OK);
  return r;
}

void expect_failed(const GTLS_Conn * conn, GTLS_Result result, unsigned alert) {
  EXPECT_EQ(gtls_conn_failure(conn), result) << result_name(gtls_conn_failure(conn));
  EXPECT_EQ(gtls_conn_alert(conn), alert);
}

/* ===================================================== the status store */

TEST(StatusStore, NewFreeAndArgumentsThatAreRefused) {
  GTLS_StatusStore * s = nullptr;
  EXPECT_EQ(gtls_status_store_new(nullptr, nullptr), GTLS_ERR_INVALID);
  ASSERT_EQ(gtls_status_store_new(nullptr, &s), GTLS_OK);
  gtls_status_store_free(s);
  gtls_status_store_free(nullptr);

  Ed k;
  Store st;
  const Bytes r = k.leaf_ocsp();
  GTLS_StatusSetReport rep;
  const Bytes none;
  EXPECT_EQ(gtls_status_store_set(nullptr, k.leaf().data(), k.leaf().size(), k.inter().data(),
      k.inter().size(), r.data(), r.size(), nullptr, kNow, &rep), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_status_store_set(st.s, nullptr, 0, k.inter().data(), k.inter().size(), r.data(),
      r.size(), nullptr, kNow, &rep), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_status_store_set(st.s, k.leaf().data(), k.leaf().size(), nullptr, 0, r.data(),
      r.size(), nullptr, kNow, &rep), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_status_store_set(st.s, k.leaf().data(), k.leaf().size(), k.inter().data(),
      k.inter().size(), r.data(), 0, nullptr, kNow, &rep), GTLS_ERR_INVALID);
  const Bytes junk{0x30, 0x00};
  EXPECT_EQ(st.set(junk, k.inter(), r), GTLS_ERR_INVALID) << "a certificate that does not parse";
  EXPECT_EQ(st.set(k.leaf(), junk, r), GTLS_ERR_INVALID) << "an issuer that does not parse";
  EXPECT_EQ(gtls_status_store_remove(nullptr, k.leaf().data(), k.leaf().size()), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_status_store_remove(st.s, nullptr, 0), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_status_store_get_report(st.s, k.leaf().data(), k.leaf().size(), kNow, nullptr),
      GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_status_store_get_report(nullptr, k.leaf().data(), k.leaf().size(), kNow, &rep),
      GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_status_store_stats(st.s, nullptr), GTLS_ERR_INVALID);
  EXPECT_EQ(st.stats().entries, 0u) << "nothing refused was stored";
}

TEST(StatusStore, AGoodResponseIsStoredWithWhenItIsSentAndWhenItIsDue) {
  Ed k(true);
  Store st;
  const int64_t tu = kNow - 3600;
  const int64_t nu = kNow + kDay;
  const Bytes r = k.leaf_ocsp(GCERT_OCSP_GOOD, tu, nu);
  GTLS_StatusSetReport rep;
  ASSERT_EQ(st.set(k.leaf(), k.inter(), r, kNow, &rep), GTLS_OK);
  EXPECT_EQ(rep.held, 1);
  EXPECT_EQ(rep.status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(rep.reason, GCERT_REVOCATION_NONE);
  EXPECT_EQ(rep.this_update, tu);
  EXPECT_EQ(rep.next_update, nu);
  EXPECT_EQ(rep.send_from, tu - GCERT_REVOCATION_SKEW_DEFAULT);
  EXPECT_EQ(rep.send_until, nu - GCERT_REVOCATION_SKEW_DEFAULT) << "a skew before nextUpdate";
  EXPECT_EQ(rep.refresh_at, tu + (nu - tu) / 2) << "the midpoint";
  EXPECT_EQ(rep.must_staple, 1);
  EXPECT_EQ(rep.fresh, 1);
  EXPECT_EQ(rep.due, 0);
  EXPECT_EQ(rep.must_staple_missed, 0u);
  GTLS_StatusStoreStats s = st.stats();
  EXPECT_EQ(s.entries, 1u);
  EXPECT_EQ(s.bytes, r.size());
  GTLS_StatusSetReport later = st.report(k.leaf(), kNow + 60);
  EXPECT_EQ(later.held, 1);
  EXPECT_EQ(later.send_until, rep.send_until);
  EXPECT_EQ(st.report(k.inter()).held, 0) << "keyed by the certificate";
}

/* Without nextUpdate, a response is sent for the age limit after its
 * thisUpdate and refreshed at half of it; a policy's skew and age move both. */
TEST(StatusStore, WithoutNextUpdateTheAgeLimitDecidesAndThePolicyMovesTheTimes) {
  Ed k;
  revb::Response resp;
  resp.responder_name = "inter";
  resp.signer_tag = 2;
  revb::Single one = revb::single_for(k.inter(), k.leaf());
  one.has_next = false;
  one.this_update = kNow - 3600;
  resp.singles.push_back(one);
  resp.produced_at = kNow - 3500;
  const Bytes r = revb::build(resp);
  Store st;
  GTLS_StatusSetReport rep;
  ASSERT_EQ(st.set(k.leaf(), k.inter(), r, kNow, &rep), GTLS_OK);
  EXPECT_EQ(rep.next_update, 0);
  EXPECT_EQ(rep.send_until, one.this_update + GCERT_REVOCATION_MAX_AGE_DEFAULT);
  EXPECT_EQ(rep.refresh_at, one.this_update + GCERT_REVOCATION_MAX_AGE_DEFAULT / 2);

  GCERT_RevocationPolicy pol;
  std::memset(&pol, 0, sizeof pol);
  pol.max_age = 7200;
  pol.clock_skew = 10;
  GTLS_StatusPolicy p;
  std::memset(&p, 0, sizeof p);
  p.revocation = &pol;
  ASSERT_EQ(st.set(k.leaf(), k.inter(), r, kNow, &rep, &p), GTLS_OK);
  EXPECT_EQ(rep.send_from, one.this_update - 10);
  EXPECT_EQ(rep.send_until, one.this_update + 7200);
  EXPECT_EQ(rep.refresh_at, one.this_update + 3600);
  pol.require_next_update = 1;
  EXPECT_EQ(st.set(k.leaf(), k.inter(), r, kNow, &rep, &p), GTLS_ERR_MISMATCH);
  EXPECT_EQ(rep.reason, GCERT_REVOCATION_STALE) << "a policy that requires nextUpdate refuses it";
  pol.require_next_update = 0;
  pol.max_age = 600;
  EXPECT_EQ(st.set(k.leaf(), k.inter(), r, kNow, &rep, &p), GTLS_ERR_MISMATCH)
      << "older than the age limit";
  EXPECT_EQ(rep.reason, GCERT_REVOCATION_STALE);
  EXPECT_EQ(st.report(k.leaf()).send_until, one.this_update + 7200) << "what it held stays";
}

TEST(StatusStore, ARevokedResponseIsStoredReportedAndReplacesAGoodOne) {
  Ed k;
  Store st;
  ASSERT_EQ(st.set(k.leaf(), k.inter(), k.leaf_ocsp()), GTLS_OK);
  GTLS_StatusSetReport rep;
  ASSERT_EQ(st.set(k.leaf(), k.inter(), k.leaf_ocsp(GCERT_OCSP_REVOKED), kNow, &rep), GTLS_OK);
  EXPECT_EQ(rep.held, 1);
  EXPECT_EQ(rep.status, GCERT_REVOCATION_REVOKED);
  EXPECT_EQ(rep.revoked_at, kNow - kDay);
  EXPECT_EQ(rep.reason_code, 1) << "keyCompromise";
  GTLS_StatusSetReport held = st.report(k.leaf());
  EXPECT_EQ(held.status, GCERT_REVOCATION_REVOKED);
  EXPECT_EQ(st.stats().entries, 1u) << "replaced, not added";
}

/* A response that cannot be used is refused with GTLS_ERR_MISMATCH and the
 * reason, and what the store held for the certificate stays. */
TEST(StatusStore, AnUnusableResponseIsRefusedAndWhatWasHeldStays) {
  Ed k;
  Pki other;
  Store st;
  const Bytes good = k.leaf_ocsp();
  ASSERT_EQ(st.set(k.leaf(), k.inter(), good), GTLS_OK);
  Bytes bad_sig = good;
  bad_sig[bad_sig.size() - 1] ^= 1;
  revb::Response foreign;
  foreign.responder_name = "nobody"; /* a signer the issuer never delegated to */
  foreign.signer_tag = 9;
  foreign.singles.push_back(revb::single_for(k.inter(), k.leaf()));
  CertSpec sib;
  sib.subject = "sibling";
  sib.serial = 99;
  const Bytes sibling = make_cert(sib);
  struct Case {
    const char * what;
    Bytes issuer;
    Bytes response;
    GCERT_RevocationReason reason;
  } cases[] = {
      {"from another issuer", k.cred->root, good, GCERT_REVOCATION_WRONG_ISSUER},
      {"about another certificate", k.inter(), revb::ocsp(k.inter(), "inter", 2, sibling),
          GCERT_REVOCATION_UNKNOWN_CERT},
      {"from the issuer's issuer", k.inter(), k.inter_ocsp(), GCERT_REVOCATION_RESPONDER},
      {"a signature that does not verify", k.inter(), bad_sig, GCERT_REVOCATION_BAD_SIGNATURE},
      {"signed by nobody the issuer delegated to", k.inter(), revb::build(foreign),
          GCERT_REVOCATION_RESPONDER},
      {"stale", k.inter(), k.leaf_ocsp(GCERT_OCSP_GOOD, kNow - 3 * kDay, kNow - 2 * kDay),
          GCERT_REVOCATION_STALE},
      {"not yet valid", k.inter(), k.leaf_ocsp(GCERT_OCSP_GOOD, kNow + kDay, kNow + 2 * kDay),
          GCERT_REVOCATION_NOT_YET_VALID},
      {"unknown", k.inter(), k.leaf_ocsp(GCERT_OCSP_UNKNOWN), GCERT_REVOCATION_UNKNOWN_CERT},
      {"not an OCSPResponse", k.inter(), Bytes{0x30, 0x03, 0x0a, 0x01, 0x01},
          GCERT_REVOCATION_MALFORMED},
  };
  for (const Case & c : cases) {
    SCOPED_TRACE(c.what);
    GTLS_StatusSetReport rep;
    EXPECT_EQ(st.set(k.leaf(), c.issuer, c.response, kNow, &rep), GTLS_ERR_MISMATCH);
    EXPECT_EQ(rep.held, 0);
    EXPECT_EQ(rep.status, GCERT_REVOCATION_UNUSABLE);
    EXPECT_EQ(rep.reason, c.reason);
    GTLS_StatusSetReport held = st.report(k.leaf());
    EXPECT_EQ(held.held, 1);
    EXPECT_EQ(held.status, GCERT_REVOCATION_GOOD);
    EXPECT_EQ(st.stats().bytes, good.size()) << "the good one is still the one held";
  }
  /* None of them, set for a certificate with nothing held, is stored. */
  Store empty;
  for (const Case & c : cases) {
    EXPECT_EQ(empty.set(k.leaf(), c.issuer, c.response), GTLS_ERR_MISMATCH) << c.what;
  }
  EXPECT_EQ(empty.stats().entries, 0u);
  EXPECT_EQ(empty.report(k.leaf()).held, 0);
}

/* A responder the caller trusts locally for the CA (RFC 6960 section
 * 4.2.2.2) makes a response usable that is otherwise not. */
TEST(StatusStore, ALocalResponderComesThroughThePolicy) {
  Ed k;
  CertSpec rs;
  rs.subject = "local";
  rs.issuer = "inter";
  rs.key_tag = 9;
  rs.signer_tag = 2;
  revb::Cert responder(make_cert(rs));
  revb::Response resp;
  resp.responder_name = "local";
  resp.signer_tag = 9;
  resp.singles.push_back(revb::single_for(k.inter(), k.leaf()));
  const Bytes r = revb::build(resp);
  Store st;
  GTLS_StatusSetReport rep;
  EXPECT_EQ(st.set(k.leaf(), k.inter(), r, kNow, &rep), GTLS_ERR_MISMATCH);
  GCERT_OcspLocalResponder local = {&responder.x, nullptr};
  GTLS_StatusPolicy p;
  std::memset(&p, 0, sizeof p);
  p.local_responders = &local;
  p.local_count = 1;
  EXPECT_EQ(st.set(k.leaf(), k.inter(), r, kNow, &rep, &p), GTLS_OK);
  EXPECT_EQ(rep.status, GCERT_REVOCATION_GOOD);

  p.local_count = 0;
  EXPECT_EQ(st.set(k.leaf(), k.inter(), r, kNow, &rep, &p), GTLS_ERR_INVALID) << "a list without a count";
  p.local_responders = nullptr;
  p.local_count = 1;
  EXPECT_EQ(st.set(k.leaf(), k.inter(), r, kNow, &rep, &p), GTLS_ERR_INVALID) << "a count without a list";
  GCERT_OcspLocalResponder many[GTLS_REVOCATION_RESPONDERS_MAX + 1];
  for (auto & l : many) {
    l = local;
  }
  p.local_responders = many;
  p.local_count = GTLS_REVOCATION_RESPONDERS_MAX + 1;
  EXPECT_EQ(st.set(k.leaf(), k.inter(), r, kNow, &rep, &p), GTLS_ERR_INVALID);
  p.local_count = 2;
  many[1].responder = nullptr;
  EXPECT_EQ(st.set(k.leaf(), k.inter(), r, kNow, &rep, &p), GTLS_ERR_INVALID);
  GCERT_RevocationPolicy pol;
  std::memset(&pol, 0, sizeof pol);
  pol.clock_skew = -1;
  std::memset(&p, 0, sizeof p);
  p.revocation = &pol;
  EXPECT_EQ(st.set(k.leaf(), k.inter(), k.leaf_ocsp(), kNow, &rep, &p), GTLS_ERR_INVALID);
  pol.clock_skew = 0;
  pol.max_age = -1;
  EXPECT_EQ(st.set(k.leaf(), k.inter(), k.leaf_ocsp(), kNow, &rep, &p), GTLS_ERR_INVALID);
}

/* The edges of when a response is sent, and when it is due, by the query. */
TEST(StatusStore, FreshnessAndRefreshEdges) {
  Ed k;
  Store st;
  GTLS_StatusSetReport rep;
  ASSERT_EQ(st.set(k.leaf(), k.inter(), k.leaf_ocsp(), kNow, &rep), GTLS_OK);
  struct Edge {
    int64_t at;
    int fresh;
    int due;
  } edges[] = {
      {rep.send_from - 1, 0, 1},
      {rep.send_from, 1, 0},
      {rep.refresh_at - 1, 1, 0},
      {rep.refresh_at, 1, 1},
      {rep.send_until - 1, 1, 1},
      {rep.send_until, 0, 1},
  };
  for (const Edge & e : edges) {
    GTLS_StatusSetReport r = st.report(k.leaf(), e.at);
    EXPECT_EQ(r.fresh, e.fresh) << e.at - kNow;
    EXPECT_EQ(r.due, e.due) << e.at - kNow;
  }
}

TEST(StatusStore, RemoveDropsWhatIsHeldAndAbsentIsNoError) {
  Ed k;
  Store st;
  ASSERT_EQ(st.set(k.leaf(), k.inter(), k.leaf_ocsp()), GTLS_OK);
  ASSERT_EQ(st.set(k.inter(), k.cred->root, k.inter_ocsp()), GTLS_OK);
  EXPECT_EQ(st.stats().entries, 2u);
  EXPECT_EQ(gtls_status_store_remove(st.s, k.leaf().data(), k.leaf().size()), GTLS_OK);
  EXPECT_EQ(st.report(k.leaf()).held, 0);
  EXPECT_EQ(st.report(k.inter()).held, 1);
  EXPECT_EQ(gtls_status_store_remove(st.s, k.leaf().data(), k.leaf().size()), GTLS_OK);
  GTLS_StatusStoreStats s = st.stats();
  EXPECT_EQ(s.entries, 1u);
  EXPECT_EQ(s.bytes, k.inter_ocsp().size());
}

TEST(StatusStore, AResponsePastTheSizeBoundIsLimitAndNotStored) {
  Ed k;
  Store st;
  const Bytes r = k.leaf_ocsp();
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  lim.max_status_response_bytes = static_cast<uint32_t>(r.size() - 1);
  GTLS_StatusPolicy p;
  std::memset(&p, 0, sizeof p);
  p.limits = &lim;
  EXPECT_EQ(st.set(k.leaf(), k.inter(), r, kNow, nullptr, &p), GTLS_ERR_LIMIT);
  EXPECT_EQ(st.stats().entries, 0u);
  lim.max_status_response_bytes = static_cast<uint32_t>(r.size());
  EXPECT_EQ(st.set(k.leaf(), k.inter(), r, kNow, nullptr, &p), GTLS_OK) << "the bound itself is allowed";
}

/* GTLS_STATUS_STORE_ENTRIES_MAX certificates fit; one more is a limit, and
 * replacing one already held is not. */
TEST(StatusStore, TheEntryCountBound) {
  Ed k;
  Store st;
  /* make_cert's serial is one byte, so the certificates are one template's
   * with a two-byte serial written in place: the store parses a
   * certificate and never verifies its signature, and each response is
   * about its own serial. */
  CertSpec l;
  l.serial = 0x5a;
  const Bytes templ = make_cert(l);
  const Bytes mark{0x02, 0x02, 0x01, 0x5a};
  auto at = std::search(templ.begin(), templ.end(), mark.begin(), mark.end());
  ASSERT_NE(at, templ.end());
  const size_t off = static_cast<size_t>(at - templ.begin()) + 2u;
  std::vector<Bytes> certs;
  for (unsigned i = 0; i <= GTLS_STATUS_STORE_ENTRIES_MAX; i++) {
    Bytes c = templ;
    c[off] = static_cast<unsigned char>(0x01u + (i >> 8));
    c[off + 1u] = static_cast<unsigned char>(i);
    certs.push_back(c);
  }
  /* One response answers for 32 of them, which spares most of the signing;
   * each set still verifies its response. */
  std::vector<Bytes> responses;
  for (unsigned i = 0; i < certs.size(); i += 32u) {
    revb::Response r;
    for (unsigned j = i; j < certs.size() && j < i + 32u; j++) {
      r.singles.push_back(revb::single_for(k.inter(), certs[j]));
    }
    responses.push_back(revb::build(r));
  }
  for (unsigned i = 0; i < GTLS_STATUS_STORE_ENTRIES_MAX; i++) {
    ASSERT_EQ(st.set(certs[i], k.inter(), responses[i / 32u]), GTLS_OK) << i;
  }
  EXPECT_EQ(st.stats().entries, static_cast<size_t>(GTLS_STATUS_STORE_ENTRIES_MAX));
  const Bytes & last = certs[GTLS_STATUS_STORE_ENTRIES_MAX];
  GTLS_StatusSetReport rep;
  EXPECT_EQ(st.set(last, k.inter(), responses.back(), kNow, &rep), GTLS_ERR_LIMIT);
  EXPECT_EQ(rep.status, GCERT_REVOCATION_GOOD) << "the response was good; there was no room";
  EXPECT_EQ(rep.held, 0);
  EXPECT_EQ(st.report(last).held, 0);
  EXPECT_EQ(st.set(certs[7], k.inter(), revb::ocsp(k.inter(), "inter", 2, certs[7], GCERT_OCSP_REVOKED)),
      GTLS_OK) << "a replacement";
  EXPECT_EQ(st.report(certs[7]).status, GCERT_REVOCATION_REVOKED);
  ASSERT_EQ(gtls_status_store_remove(st.s, certs[0].data(), certs[0].size()), GTLS_OK);
  EXPECT_EQ(st.set(last, k.inter(), responses.back()), GTLS_OK) << "room again";
}

/**
 * An allocator that never frees until it is destroyed: a freed block stays
 * readable, and is listed, so a test can tell an entry freed under a reader
 * without reading freed memory.
 */
struct KeepAlloc {
  GTLS_Allocator a;
  std::set<void *> freed;
  std::vector<void *> all;
  KeepAlloc() {
    a.ctx = this;
    a.malloc_fn = [](void * c, size_t n) -> void * { return static_cast<KeepAlloc *>(c)->get(n); };
    a.calloc_fn = [](void * c, size_t n, size_t m) -> void * {
      return m != 0 && n > SIZE_MAX / m ? nullptr : static_cast<KeepAlloc *>(c)->get(n * m);
    };
    a.realloc_fn = [](void *, void *, size_t) -> void * { return nullptr; };
    a.free_fn = [](void * c, void * p) {
      if (p != nullptr) static_cast<KeepAlloc *>(c)->freed.insert(p);
    };
  }
  void * get(size_t n) {
    void * p = std::calloc(1, n == 0 ? 1 : n);
    all.push_back(p);
    return p;
  }
  ~KeepAlloc() {
    for (void * p : all) std::free(p);
  }
  KeepAlloc(const KeepAlloc &) = delete;
  KeepAlloc & operator=(const KeepAlloc &) = delete;
};

/* What a handshake reads it reads under a reference: a replacement and a
 * removal while it is held free nothing, and the last release frees the
 * entry, wiped. */
TEST(StatusStore, AReadersEntrySurvivesAReplacementAndARemovalUntilItIsReleased) {
  Ed k;
  KeepAlloc alloc;
  Store st(&alloc.a);
  const Bytes first = k.leaf_ocsp();
  ASSERT_EQ(st.set(k.leaf(), k.inter(), first), GTLS_OK);
  GTLS_StatusEntry * e = gtls_status_acquire(st.s, k.leaf().data(), k.leaf().size());
  ASSERT_NE(e, nullptr);
  unsigned char * der = e->der;
  ASSERT_EQ(st.set(k.leaf(), k.inter(), k.leaf_ocsp(GCERT_OCSP_REVOKED)), GTLS_OK);
  EXPECT_EQ(alloc.freed.count(e), 0u) << "freed under a reader by a replacement";
  EXPECT_EQ(Bytes(e->der, e->der + e->len), first);
  ASSERT_EQ(gtls_status_store_remove(st.s, k.leaf().data(), k.leaf().size()), GTLS_OK);
  EXPECT_EQ(alloc.freed.count(e), 0u) << "freed under a reader by a removal";
  EXPECT_EQ(Bytes(e->der, e->der + e->len), first);
  const size_t len = e->len;
  gtls_status_release(st.s, e);
  EXPECT_EQ(alloc.freed.count(e), 1u) << "the last reference frees it";
  EXPECT_EQ(alloc.freed.count(der), 1u);
  EXPECT_EQ(Bytes(der, der + len), Bytes(len, 0)) << "wiped before it was freed";
  EXPECT_EQ(gtls_status_acquire(st.s, k.leaf().data(), k.leaf().size()), nullptr);
}

/* ================================================= a server's staples */

enum class Way { Tls13, Message, Tls12 };

std::string way_name(const ::testing::TestParamInfo<Way> & i) {
  return i.param == Way::Tls13 ? "Tls13" : i.param == Way::Message ? "Message" : "Tls12";
}

/** This library on both ends, the server with a status store, in one of the three ways. */
struct Staple {
  Way way;
  Ed k;
  Store store;
  std::unique_ptr<Pair> p;
  explicit Staple(Way w, bool must_staple = false) : way(w), k(must_staple) {
    p.reset(way == Way::Message ? new MessagePair(*k.cred) : new Pair(*k.cred));
    if (way == Way::Tls12) {
      p->ccfg.versions = GTLS_VERSION_TLS12;
      p->scfg.versions = GTLS_VERSION_TLS12;
    }
    p->scfg.status_store = store.s;
  }
  bool tls12() const { return way == Way::Tls12; }
  void run() {
    if (way == Way::Message) {
      static_cast<MessagePair *>(p.get())->run();
    } else {
      p->run();
    }
  }
  GTLS_Result go() {
    GTLS_Result r = p->build();
    if (r == GTLS_OK) run();
    return r;
  }
  GTLS_Conn * C() const { return p->c.conn; }
  GTLS_Conn * S() const { return p->s.conn; }
  std::string why() const {
    return std::string("client: ") + result_name(gtls_conn_failure(C())) + ", server: " +
        result_name(gtls_conn_failure(S()));
  }
};

class Stapling : public ::testing::TestWithParam<Way> {};

/* Fresh staples for the leaf and the intermediate: under TLS 1.3 each rides
 * on its own CertificateEntry and the client uses both (it files a staple
 * by the certificate it came with, so one on the wrong entry would be about
 * another certificate, and refused); under TLS 1.2 the leaf's goes in a
 * CertificateStatus after the echo, and the intermediate's is withheld for
 * the version. */
TEST_P(Stapling, FreshStaplesAreSentAndTheClientUsesThem) {
  Staple t(GetParam());
  ASSERT_EQ(t.store.set(t.k.leaf(), t.k.inter(), t.k.leaf_ocsp()), GTLS_OK);
  ASSERT_EQ(t.store.set(t.k.inter(), t.k.cred->root, t.k.inter_ocsp()), GTLS_OK);
  t.p->ccfg.revocation_mode = GTLS_REVOCATION_HARD;
  if (t.tls12()) {
    /* Nothing else vouches for the intermediate under TLS 1.2. */
    t.p->ccfg.revocation_scope = GTLS_REVOCATION_SCOPE_LEAF;
  }
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_TRUE(t.p->connected()) << t.why();
  GTLS_RevocationReport r = report_of(t.C());
  ASSERT_GE(r.count, 2u);
  EXPECT_EQ(r.outcome[0].stapled, 1);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STAPLE);
  EXPECT_EQ(r.outcome[1].stapled, t.tls12() ? 0 : 1);
  GTLS_StapleReport s = staples_of(t.S());
  ASSERT_EQ(s.count, 2u);
  EXPECT_EQ(s.asked, 1);
  EXPECT_EQ(s.must_staple, 0);
  EXPECT_EQ(s.must_staple_missed, 0);
  EXPECT_EQ(s.entry[0].outcome, GTLS_STAPLE_SENT);
  EXPECT_EQ(s.entry[0].status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(s.entry[0].send_until, t.store.report(t.k.leaf()).send_until);
  EXPECT_EQ(s.entry[1].outcome, t.tls12() ? GTLS_STAPLE_WITHHELD_VERSION : GTLS_STAPLE_SENT);
  if (t.tls12()) {
    EXPECT_EQ(t.C()->status_echoed, 1);
    EXPECT_EQ(t.C()->status_seen, 1);
  }
}

/* Only the intermediate's staple: it goes on the intermediate's entry, and
 * the leaf's entry carries none (TLS 1.3); TLS 1.2 sends nothing and does
 * not echo. */
TEST_P(Stapling, AnIntermediatesStapleAloneGoesOnItsOwnEntry) {
  Staple t(GetParam());
  ASSERT_EQ(t.store.set(t.k.inter(), t.k.cred->root, t.k.inter_ocsp()), GTLS_OK);
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_TRUE(t.p->connected()) << t.why();
  GTLS_RevocationReport r = report_of(t.C());
  ASSERT_GE(r.count, 2u);
  EXPECT_EQ(r.outcome[0].stapled, 0);
  EXPECT_EQ(r.outcome[1].stapled, t.tls12() ? 0 : 1);
  EXPECT_EQ(r.outcome[1].status, t.tls12() ? GCERT_OUTCOME_UNCHECKED : GCERT_OUTCOME_GOOD);
  GTLS_StapleReport s = staples_of(t.S());
  EXPECT_EQ(s.entry[0].outcome, GTLS_STAPLE_NONE_HELD);
  if (t.tls12()) {
    EXPECT_EQ(t.C()->status_echoed, 0) << "no echo without a staple";
  }
}

/* The freshness edges at the handshake: a staple is sent from its
 * thisUpdate less the skew to just before its nextUpdate less the skew, and
 * withheld, saying why, on either side. A withheld one is as if none were
 * held: no echo under TLS 1.2. */
TEST_P(Stapling, AStapleIsSentOnlyWhileFresh) {
  Ed k;
  Store probe;
  GTLS_StatusSetReport rep;
  ASSERT_EQ(probe.set(k.leaf(), k.inter(), k.leaf_ocsp(), kNow, &rep), GTLS_OK);
  struct Edge {
    int64_t at;
    GTLS_StapleOutcome outcome;
  } edges[] = {
      {rep.send_from - 1, GTLS_STAPLE_WITHHELD_NOT_YET_VALID},
      {rep.send_from, GTLS_STAPLE_SENT},
      {rep.send_until - 1, GTLS_STAPLE_SENT},
      {rep.send_until, GTLS_STAPLE_WITHHELD_STALE},
      {rep.send_until + kDay, GTLS_STAPLE_WITHHELD_STALE},
  };
  for (const Edge & e : edges) {
    SCOPED_TRACE(e.at - kNow);
    Staple t(GetParam());
    ASSERT_EQ(t.store.set(t.k.leaf(), t.k.inter(), t.k.leaf_ocsp()), GTLS_OK);
    t.p->now = e.at;
    ASSERT_EQ(t.go(), GTLS_OK);
    ASSERT_TRUE(t.p->connected()) << t.why();
    GTLS_StapleReport s = staples_of(t.S());
    EXPECT_EQ(s.entry[0].outcome, e.outcome);
    const int sent = e.outcome == GTLS_STAPLE_SENT;
    EXPECT_EQ(report_of(t.C()).outcome[0].stapled, sent);
    if (t.tls12()) {
      EXPECT_EQ(t.C()->status_echoed, sent);
      EXPECT_EQ(t.C()->status_seen, sent);
    }
  }
}

/* A revoked staple is sent, and the client refuses: withholding it would
 * let a client that accepts a missing status connect. */
TEST_P(Stapling, ARevokedStapleIsSentAndTheClientRefuses) {
  Staple t(GetParam());
  ASSERT_EQ(t.store.set(t.k.leaf(), t.k.inter(), t.k.leaf_ocsp(GCERT_OCSP_REVOKED)), GTLS_OK);
  ASSERT_EQ(t.go(), GTLS_OK);
  expect_failed(t.C(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
  EXPECT_EQ(report_of(t.C()).outcome[0].source, GCERT_SOURCE_STAPLE);
  GTLS_StapleReport s = staples_of(t.S());
  EXPECT_EQ(s.entry[0].outcome, GTLS_STAPLE_SENT);
  EXPECT_EQ(s.entry[0].status, GCERT_REVOCATION_REVOKED);
}

TEST_P(Stapling, NoStoreAndNothingHeldAreReported) {
  {
    Staple t(GetParam());
    t.p->scfg.status_store = nullptr;
    ASSERT_EQ(t.go(), GTLS_OK);
    ASSERT_TRUE(t.p->connected()) << t.why();
    GTLS_StapleReport s = staples_of(t.S());
    ASSERT_EQ(s.count, 2u);
    EXPECT_EQ(s.entry[0].outcome, GTLS_STAPLE_WITHHELD_NO_STORE);
    EXPECT_EQ(s.entry[1].outcome, GTLS_STAPLE_WITHHELD_NO_STORE);
  }
  {
    Staple t(GetParam());
    ASSERT_EQ(t.go(), GTLS_OK);
    ASSERT_TRUE(t.p->connected()) << t.why();
    GTLS_StapleReport s = staples_of(t.S());
    EXPECT_EQ(s.entry[0].outcome, GTLS_STAPLE_NONE_HELD);
    EXPECT_EQ(s.entry[1].outcome, GTLS_STAPLE_NONE_HELD);
    EXPECT_EQ(s.asked, 1);
  }
  GTLS_StapleReport none;
  EXPECT_EQ(gtls_conn_staple_report(nullptr, &none), GTLS_ERR_INVALID);
}

/* A client that offers no status_request is sent no staple, and under TLS
 * 1.2 no echo. */
TEST_P(Stapling, AClientThatDidNotAskIsSentNone) {
  Staple t(GetParam());
  ASSERT_EQ(t.store.set(t.k.leaf(), t.k.inter(), t.k.leaf_ocsp()), GTLS_OK);
  if (t.tls12()) {
    Hello12 h;
    t.p->raw_hello = h.build12();
  } else {
    HelloSpec h;
    t.p->raw_hello = h.build();
  }
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_TRUE(t.p->connected()) << t.why();
  GTLS_StapleReport s = staples_of(t.S());
  EXPECT_EQ(s.asked, 0);
  EXPECT_EQ(s.entry[0].outcome, GTLS_STAPLE_WITHHELD_NOT_ASKED);
  EXPECT_EQ(s.entry[0].status, GCERT_REVOCATION_GOOD) << "what is held is still reported";
  EXPECT_EQ(report_of(t.C()).outcome[0].stapled, 0);
  if (t.tls12()) {
    EXPECT_EQ(t.C()->status_echoed, 0);
  }
}

/* A resumed handshake sends no certificate, so no staple, and under TLS 1.2
 * no echo. */
TEST_P(Stapling, AResumedHandshakeStaplesNothing) {
  Staple t(GetParam());
  ASSERT_EQ(t.store.set(t.k.leaf(), t.k.inter(), t.k.leaf_ocsp()), GTLS_OK);
  t.p->keys = {tkey(1)};
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_TRUE(t.p->connected()) << t.why();
  EXPECT_EQ(staples_of(t.S()).entry[0].outcome, GTLS_STAPLE_SENT);
  ASSERT_GE(gtls_conn_session_count(t.C()), 1u);
  GTLS_Session * s = nullptr;
  ASSERT_EQ(gtls_conn_session(t.C(), 0, &s), GTLS_OK);
  ASSERT_EQ(t.p->again(s), GTLS_OK);
  t.run();
  gtls_session_free(s);
  ASSERT_TRUE(t.p->connected()) << t.why();
  ASSERT_EQ(gtls_conn_resumed(t.S()), 1);
  GTLS_StapleReport r = staples_of(t.S());
  EXPECT_EQ(r.count, 0u);
  EXPECT_EQ(r.must_staple_missed, 0);
  if (t.tls12()) {
    EXPECT_EQ(t.C()->status_echoed, 0);
    EXPECT_EQ(t.C()->status_seen, 0);
  }
}

/* A must-staple identity without a fresh staple still handshakes (the
 * client here lets a test's verdict stand in for its own check, which would
 * refuse); the server reports it and its store counts it. With a fresh one
 * nothing is missed. */
TEST_P(Stapling, AMustStapleIdentityWithoutAFreshStapleHandshakesReportedAndCounted) {
  for (int held = 0; held < 3; held++) {
    SCOPED_TRACE(held);
    Staple t(GetParam(), true);
    if (held == 1) {
      ASSERT_EQ(t.store.set(t.k.leaf(), t.k.inter(), t.k.leaf_ocsp()), GTLS_OK);
    } else if (held == 2) {
      ASSERT_EQ(t.store.set(t.k.leaf(), t.k.inter(), t.k.leaf_ocsp()), GTLS_OK);
      t.p->now = kNow + 2 * kDay; /* stale by then */
    }
    ASSERT_EQ(t.p->build(), GTLS_OK);
    FixedVerdict v;
    gtls_conn_set_hooks(t.C(), nullptr, nullptr, FixedVerdict::fn, &v);
    t.run();
    ASSERT_TRUE(t.p->connected()) << t.why();
    GTLS_StapleReport s = staples_of(t.S());
    EXPECT_EQ(s.must_staple, 1);
    EXPECT_EQ(s.must_staple_missed, held == 1 ? 0 : 1);
    EXPECT_EQ(t.store.stats().must_staple_missed, held == 1 ? 0u : 1u);
    EXPECT_EQ(t.store.report(t.k.leaf()).must_staple_missed, held == 1 ? 0u : 1u)
        << "the query reads the counter too";
  }
  /* Without a store it is reported; there is nothing to count in. */
  Staple t(GetParam(), true);
  t.p->scfg.status_store = nullptr;
  ASSERT_EQ(t.p->build(), GTLS_OK);
  FixedVerdict v;
  gtls_conn_set_hooks(t.C(), nullptr, nullptr, FixedVerdict::fn, &v);
  t.run();
  ASSERT_TRUE(t.p->connected()) << t.why();
  EXPECT_EQ(staples_of(t.S()).must_staple_missed, 1);
}

/* A staple that would not fit the output beside the flight is withheld for
 * the limit, and the handshake goes on. */
TEST_P(Stapling, AStapleThatDoesNotFitTheOutputIsWithheld) {
  Staple t(GetParam());
  ASSERT_EQ(t.store.set(t.k.leaf(), t.k.inter(), t.k.leaf_ocsp()), GTLS_OK);
  size_t chain = 0;
  for (const Bytes & c : t.k.cred->chain) {
    chain += c.size();
  }
  t.p->slimits.max_output_bytes = static_cast<uint32_t>(8u + 5u * 2u + chain + 1024u + 64u);
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_TRUE(t.p->connected()) << t.why();
  EXPECT_EQ(staples_of(t.S()).entry[0].outcome, GTLS_STAPLE_WITHHELD_LIMIT);
  EXPECT_EQ(report_of(t.C()).outcome[0].stapled, 0);
}

INSTANTIATE_TEST_SUITE_P(ThreeWays, Stapling,
    ::testing::Values(Way::Tls13, Way::Message, Way::Tls12), way_name);

/* ======================================= a server checks its client's path */

/** OpenSSL's fixtures: a P-256 PKI with a client leaf, and its evidence. */
struct ClientFx {
  std::string dir = data_dir() + "/revocation/";
  Bytes root = read_file(dir + "root.der");
  Bytes inter = read_file(dir + "inter.der");
  Bytes client_good = read_file(dir + "client-leaf-good.ocsp");
  Bytes client_revoked = read_file(dir + "client-leaf-revoked.ocsp");
  Bytes staple_client_good = read_file(dir + "staple-client-good.ocsp");
  Bytes inter_good = read_file(dir + "inter-good.ocsp");

  std::unique_ptr<Cred> cred(const std::string & leaf = "client-leaf") const {
    std::unique_ptr<Cred> c(new Cred);
    c->root = root;
    c->chain = {read_file(dir + leaf + ".der"), inter};
    c->pkcs8 = read_file(dir + leaf + ".pkcs8");
    c->name = "example.test";
    c->load_key();
    return c;
  }
  /** A second when every response here is fresh: an hour after the latest (OpenSSL's producedAt is its thisUpdate). */
  int64_t now() const {
    int64_t latest = 0;
    for (const Bytes * b : {&client_good, &client_revoked, &staple_client_good, &inter_good}) {
      GCERT_Ocsp o;
      EXPECT_EQ(gcert_ocsp_parse(b->data(), b->size(), &o), GCERT_OK);
      latest = std::max(latest, o.produced_at);
    }
    return latest + 3600;
  }
};

/**
 * A server asking for a client certificate, the client presenting one of
 * OpenSSL's client leaves; the server's own identity is OpenSSL's leaf too,
 * so that every certificate is valid at the fixtures' time.
 */
template <class P>
struct ClientCheck {
  ClientFx fx;
  std::unique_ptr<Cred> server;
  std::unique_ptr<Cred> id;
  Trust trust;
  P p;
  ClientIds cids;
  revb::Store evidence;
  Store client_store;
  ClientCheck(GTLS_ClientAuthMode mode, bool tls12, const std::string & leaf)
      : server(fx.cred("leaf")), id(fx.cred(leaf)), trust({fx.root}), p(*server) {
    p.scfg.client_auth = mode;
    p.scfg.trust = trust.store;
    cids.list(p.ccfg, {id.get()});
    p.now = fx.now();
    if (tls12) {
      p.ccfg.versions = GTLS_VERSION_TLS12;
      p.scfg.versions = GTLS_VERSION_TLS12;
    }
  }
  GTLS_Result go() {
    GTLS_Result r = p.build();
    if (r == GTLS_OK) p.run();
    return r;
  }
};

class ServerChecksClient : public ::testing::TestWithParam<Way> {};

/** Run @p t over the parameter's way. */
template <class F>
void each_way(Way way, GTLS_ClientAuthMode mode, const std::string & leaf, F body) {
  if (way == Way::Message) {
    ClientCheck<MessagePair> t(mode, false, leaf);
    body(t.p, t.fx, t.evidence, t.client_store, [&t]() { return t.go(); }, t.id->chain);
  } else {
    ClientCheck<Pair> t(mode, way == Way::Tls12, leaf);
    body(t.p, t.fx, t.evidence, t.client_store, [&t]() { return t.go(); }, t.id->chain);
  }
}

/* Revoked in the server's store: refused under request as under require,
 * with certificate_revoked; never taken for no certificate. */
TEST_P(ServerChecksClient, ARevokedClientIsRefusedUnderRequestAndRequire) {
  for (GTLS_ClientAuthMode mode : {GTLS_CLIENT_AUTH_REQUEST, GTLS_CLIENT_AUTH_REQUIRE}) {
    SCOPED_TRACE(mode);
    each_way(GetParam(), mode, "client-leaf",
        [way = GetParam()](Pair & p, ClientFx & fx, revb::Store & ev, Store &,
            std::function<GTLS_Result()> go, const std::vector<Bytes> &) {
          ev.ocsp(fx.client_revoked, p.now);
          p.scfg.revocation_store = ev.store;
          ASSERT_EQ(go(), GTLS_OK);
          expect_failed(p.s.conn, GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
          if (way != Way::Message) {
            /* The message interface hands alerts to the caller, not the peer. */
            EXPECT_EQ(gtls_conn_peer_alert(p.c.conn), GTLS_ALERT_CERTIFICATE_REVOKED) << "the client was told";
          }
          EXPECT_EQ(status_of(p.s.conn), GTLS_CLIENT_AUTH_REFUSED);
          GTLS_RevocationReport r = report_of(p.s.conn);
          ASSERT_EQ(r.count, 3u);
          EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_REVOKED);
          EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STORE);
          EXPECT_EQ(r.result, GTLS_ERR_CERT_REVOKED);
        });
  }
}

/* Hard mode and nothing that says anything about the client's leaf:
 * certificate_unknown. Soft mode lets it through, reported partly checked,
 * and the policy callback sees that report. */
TEST_P(ServerChecksClient, NoEvidenceIsUncheckedUnderHardAndPartlyUnderSoft) {
  for (int hard = 0; hard < 2; hard++) {
    SCOPED_TRACE(hard);
    each_way(GetParam(), GTLS_CLIENT_AUTH_REQUIRE, "client-leaf",
        [hard](Pair & p, ClientFx &, revb::Store &, Store &, std::function<GTLS_Result()> go,
            const std::vector<Bytes> &) {
          p.scfg.revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
          static int seen;
          seen = -1;
          p.scfg.peer_policy = [](void *, const GTLS_Conn *, const GTLS_PeerChain * c) -> int {
            seen = c->revocation != nullptr ? static_cast<int>(c->revocation->summary) : -2;
            return 1;
          };
          ASSERT_EQ(go(), GTLS_OK);
          if (hard) {
            expect_failed(p.s.conn, GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
            EXPECT_EQ(seen, -1) << "refused before the policy is asked";
            return;
          }
          ASSERT_TRUE(p.connected());
          EXPECT_EQ(seen, static_cast<int>(GTLS_REVOCATION_PARTLY));
          GTLS_RevocationReport r = report_of(p.s.conn);
          EXPECT_EQ(r.summary, GTLS_REVOCATION_PARTLY);
          EXPECT_EQ(r.count, 3u);
          GTLS_PeerChain chain;
          ASSERT_EQ(gtls_conn_peer_chain(p.s.conn, &chain), GTLS_OK);
          ASSERT_NE(chain.revocation, nullptr);
          EXPECT_EQ(chain.revocation->summary, GTLS_REVOCATION_PARTLY);
        });
  }
}

/* The client staples its own identity from its store when the TLS 1.3
 * request asks (it always does, in the handshake); under TLS 1.2 it has no
 * way to, and the server needs its store. */
TEST_P(ServerChecksClient, TheClientStaplesItsIdentityAndTheServerUsesIt) {
  each_way(GetParam(), GTLS_CLIENT_AUTH_REQUIRE, "client-leaf",
      [](Pair & p, ClientFx & fx, revb::Store &, Store & cs, std::function<GTLS_Result()> go,
          const std::vector<Bytes> & chain) {
        ASSERT_EQ(cs.set(chain[0], chain[1], fx.client_good, p.now), GTLS_OK);
        ASSERT_EQ(cs.set(chain[1], fx.root, fx.inter_good, p.now), GTLS_OK);
        p.ccfg.status_store = cs.s;
        p.scfg.revocation_mode = GTLS_REVOCATION_HARD;
        const bool v12 = p.ccfg.versions == GTLS_VERSION_TLS12;
        ASSERT_EQ(go(), GTLS_OK);
        if (v12) {
          expect_failed(p.s.conn, GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
          EXPECT_EQ(staples_of(p.c.conn).count, 0u) << "a TLS 1.2 client staples nothing";
          return;
        }
        ASSERT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.s.conn));
        GTLS_RevocationReport r = report_of(p.s.conn);
        EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
        EXPECT_EQ(r.outcome[0].stapled, 1);
        EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STAPLE);
        EXPECT_EQ(r.outcome[1].stapled, 1);
        GTLS_StapleReport s = staples_of(p.c.conn);
        ASSERT_EQ(s.count, 2u);
        EXPECT_EQ(s.asked, 1);
        EXPECT_EQ(s.entry[0].outcome, GTLS_STAPLE_SENT);
        EXPECT_EQ(s.entry[1].outcome, GTLS_STAPLE_SENT);
      });
}

/* A client leaf that is must-staple is reported, not enforced (RFC 7633
 * section 4.2.3 is about a server's): the server connects without its
 * staple; the client reports and counts the missing staple. */
TEST_P(ServerChecksClient, AClientsMustStapleIsReportedNotEnforced) {
  each_way(GetParam(), GTLS_CLIENT_AUTH_REQUIRE, "staple-client",
      [](Pair & p, ClientFx &, revb::Store &, Store & cs, std::function<GTLS_Result()> go,
          const std::vector<Bytes> &) {
        p.ccfg.status_store = cs.s;
        const bool v12 = p.ccfg.versions == GTLS_VERSION_TLS12;
        ASSERT_EQ(go(), GTLS_OK);
        ASSERT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.s.conn));
        EXPECT_EQ(report_of(p.s.conn).must_staple, 1);
        GTLS_StapleReport s = staples_of(p.c.conn);
        EXPECT_EQ(s.must_staple_missed, v12 ? 0 : 1) << "asked only under TLS 1.3";
        EXPECT_EQ(cs.stats().must_staple_missed, v12 ? 0u : 1u);
      });
}

INSTANTIATE_TEST_SUITE_P(ThreeWays, ServerChecksClient,
    ::testing::Values(Way::Tls13, Way::Message, Way::Tls12), way_name);

/* An unsatisfactory client staple fails the handshake with bad_certificate
 * (RFC 8446 section 6.2 defines bad_certificate_status_response as sent by
 * clients): here one the client's local responder signed, which the server
 * does not trust. */
TEST(ServerChecksClient13, ABadClientStapleIsBadCertificate) {
  for (int message = 0; message < 2; message++) {
    SCOPED_TRACE(message);
    ClientCa ca("cc", 0x40);
    std::unique_ptr<Cred> id = ca.leaf();
    CertSpec rs;
    rs.subject = "local";
    rs.issuer = "cc inter";
    rs.key_tag = 0x4a;
    rs.signer_tag = 0x41;
    revb::Cert responder(make_cert(rs));
    revb::Response resp;
    resp.responder_name = "local";
    resp.signer_tag = 0x4a;
    resp.singles.push_back(revb::single_for(ca.inter, id->chain[0]));
    const Bytes staple = revb::build(resp);
    Store cs;
    GCERT_OcspLocalResponder local = {&responder.x, nullptr};
    GTLS_StatusPolicy pol;
    std::memset(&pol, 0, sizeof pol);
    pol.local_responders = &local;
    pol.local_count = 1;
    ASSERT_EQ(cs.set(id->chain[0], ca.inter, staple, kNow, nullptr, &pol), GTLS_OK);
    std::unique_ptr<Pair> p;
    Mtls<Pair> ms(GTLS_CLIENT_AUTH_REQUEST, {ca.root});
    Mtls<MessagePair> mm(GTLS_CLIENT_AUTH_REQUEST, {ca.root});
    Pair & pp = message ? static_cast<Pair &>(mm.p) : ms.p;
    if (message) {
      mm.identities({id.get()});
    } else {
      ms.identities({id.get()});
    }
    pp.ccfg.status_store = cs.s;
    ASSERT_EQ(message ? mm.go() : ms.go(), GTLS_OK);
    expect_failed(pp.s.conn, GTLS_ERR_CERT_STATUS, GTLS_ALERT_BAD_CERTIFICATE);
    EXPECT_EQ(status_of(pp.s.conn), GTLS_CLIENT_AUTH_REFUSED);
    GTLS_RevocationReport r = report_of(pp.s.conn);
    EXPECT_EQ(r.summary, GTLS_REVOCATION_BAD_STAPLE);
    EXPECT_EQ(r.outcome[0].bad_staple, 1);
  }
}

/* Every handshake CertificateRequest asks for staples (an empty
 * status_request); test_pha has the request after the handshake, which
 * does not. */
TEST(ServerChecksClient13, TheHandshakeRequestCarriesStatusRequest) {
  std::unique_ptr<Cred> id = ClientCa("cr", 0x50).leaf();
  Mtls<MessagePair> m(GTLS_CLIENT_AUTH_REQUEST, {id->root});
  m.identities({id.get()});
  ASSERT_EQ(m.p.build(), GTLS_OK);
  const Bytes ch = MessagePair::pending(m.p.c, GTLS_EPOCH_INITIAL);
  ASSERT_EQ(gtls_conn_feed(m.p.s.conn, GTLS_EPOCH_INITIAL, ch.data(), ch.size(), m.p.now), GTLS_OK);
  (void)MessagePair::pending(m.p.s, GTLS_EPOCH_INITIAL);
  const Bytes flight = MessagePair::pending(m.p.s, GTLS_EPOCH_HANDSHAKE);
  bool found = false;
  for (const Bytes & msg : split_msgs(flight)) {
    if (msg[0] != GTLS_HS_CERTIFICATE_REQUEST) continue;
    found = true;
    GTLS_Limits lim;
    gtls_limits_default(&lim);
    GTLS_CertRequest cr;
    unsigned alert = 0;
    ASSERT_EQ(gtls_msg_parse_certificate_request(msg.data() + 4, msg.size() - 4, &lim, &cr, &alert), GTLS_OK);
    EXPECT_EQ(cr.has_status_request, 1);
  }
  EXPECT_TRUE(found);
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
