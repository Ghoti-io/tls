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
  EXPECT_EQ(rep.refresh_at, tu + (nu - tu) / 2 - GCERT_REVOCATION_SKEW_DEFAULT)
      << "the middle of the window it is sent in";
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

/* Without nextUpdate, a response is sent until the age limit after its
 * thisUpdate less the skew, as a peer whose clock is a skew ahead would
 * refuse it there, and refreshed in the middle of that; a policy's skew and
 * age move both. */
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
  EXPECT_EQ(rep.send_until,
      one.this_update + GCERT_REVOCATION_MAX_AGE_DEFAULT - GCERT_REVOCATION_SKEW_DEFAULT);
  EXPECT_EQ(rep.refresh_at,
      one.this_update + GCERT_REVOCATION_MAX_AGE_DEFAULT / 2 - GCERT_REVOCATION_SKEW_DEFAULT);

  GCERT_RevocationPolicy pol;
  std::memset(&pol, 0, sizeof pol);
  pol.max_age = 7200;
  pol.clock_skew = 10;
  GTLS_StatusPolicy p;
  std::memset(&p, 0, sizeof p);
  p.revocation = &pol;
  ASSERT_EQ(st.set(k.leaf(), k.inter(), r, kNow, &rep, &p), GTLS_OK);
  EXPECT_EQ(rep.send_from, one.this_update - 10);
  EXPECT_EQ(rep.send_until, one.this_update + 7200 - 10);
  EXPECT_EQ(rep.refresh_at, one.this_update + 3600 - 10);
  pol.require_next_update = 1;
  EXPECT_EQ(st.set(k.leaf(), k.inter(), r, kNow, &rep, &p), GTLS_ERR_MISMATCH);
  EXPECT_EQ(rep.reason, GCERT_REVOCATION_STALE) << "a policy that requires nextUpdate refuses it";
  pol.require_next_update = 0;
  pol.max_age = 600;
  EXPECT_EQ(st.set(k.leaf(), k.inter(), r, kNow, &rep, &p), GTLS_ERR_MISMATCH)
      << "older than the age limit";
  EXPECT_EQ(rep.reason, GCERT_REVOCATION_STALE);
  EXPECT_EQ(st.report(k.leaf()).send_until, one.this_update + 7200 - 10) << "what it held stays";
}

/* A stale response is refused whatever it says. One that states a permanent
 * revocation still revokes the certificate in a check, but a peer refuses it
 * as a staple, also when only the policy calls it stale. */
TEST(StatusStore, AStaleRevocationIsNotOneToSend) {
  Ed k;
  Store st;
  GCERT_RevocationPolicy pol;
  std::memset(&pol, 0, sizeof pol);
  pol.require_next_update = 1;
  GTLS_StatusPolicy p;
  std::memset(&p, 0, sizeof p);
  p.revocation = &pol;
  revb::Response no_next;
  no_next.singles.push_back(revb::single_for(k.inter(), k.leaf()));
  no_next.singles[0].status = GCERT_OCSP_REVOKED;
  no_next.singles[0].reason = 1;
  no_next.singles[0].has_next = false;
  for (const Bytes & r : {k.leaf_ocsp(GCERT_OCSP_REVOKED, kNow - 9 * kDay, kNow - 2 * kDay), revb::build(no_next)}) {
    GTLS_StatusSetReport rep;
    EXPECT_EQ(st.set(k.leaf(), k.inter(), r, kNow, &rep, &p), GTLS_ERR_MISMATCH);
    EXPECT_EQ(rep.status, GCERT_REVOCATION_UNUSABLE);
    EXPECT_EQ(rep.reason, GCERT_REVOCATION_STALE);
    EXPECT_EQ(rep.held, 0);
  }
  /* The control: the same response is taken where nextUpdate may be absent. */
  EXPECT_EQ(st.set(k.leaf(), k.inter(), revb::build(no_next)), GTLS_OK);
}

/** A policy of the given skew, for the store tests that move it. */
struct SkewPolicy {
  GCERT_RevocationPolicy pol;
  GTLS_StatusPolicy p;
  explicit SkewPolicy(int64_t skew) {
    std::memset(&pol, 0, sizeof pol);
    pol.clock_skew = skew;
    std::memset(&p, 0, sizeof p);
    p.revocation = &pol;
  }
};

/* A validity shorter than twice the skew: the refresh time is still inside
 * the window the response is sent in (the midpoint of thisUpdate and
 * nextUpdate would be past its end). */
TEST(StatusStore, AShortValidityIsRefreshedInsideTheWindowItIsSentIn) {
  Ed k;
  Store st;
  SkewPolicy sp(300);
  const int64_t tu = kNow - 100;
  const int64_t nu = kNow + 400;
  GTLS_StatusSetReport rep;
  ASSERT_EQ(st.set(k.leaf(), k.inter(), k.leaf_ocsp(GCERT_OCSP_GOOD, tu, nu), kNow, &rep, &sp.p),
      GTLS_OK);
  EXPECT_EQ(rep.send_from, tu - 300);
  EXPECT_EQ(rep.send_until, nu - 300);
  EXPECT_LT(rep.refresh_at, rep.send_until) << "the old midpoint, kNow + 150, was past the end";
  EXPECT_GE(rep.refresh_at, rep.send_from);
  EXPECT_EQ(rep.refresh_at, rep.send_from + (rep.send_until - rep.send_from) / 2);
  EXPECT_EQ(st.report(k.leaf(), rep.send_until - 1).due, 1) << "due before it stops being sent";
}

/* A response the check finds usable, but that this end would never send or
 * no longer sends at the set's time, is refused, and what was held stays. */
TEST(StatusStore, AResponseThatCannotBeSentIsRefusedAndWhatWasHeldStays) {
  Ed k;
  Store st;
  SkewPolicy sp(300);
  const Bytes held = k.leaf_ocsp();
  ASSERT_EQ(st.set(k.leaf(), k.inter(), held, kNow, nullptr, &sp.p), GTLS_OK);
  const GTLS_StatusSetReport before = st.report(k.leaf());
  struct Case {
    const char * name;
    int64_t tu, nu;
  } cases[] = {
      /* A peer still takes it (nextUpdate plus the skew is ahead), but this
       * end stopped sending it a skew before nextUpdate. */
      {"past its send-until time", kNow - 3600, kNow + 100},
      {"at its send-until time", kNow - 3600, kNow + 300},
  };
  for (const Case & c : cases) {
    GTLS_StatusSetReport rep;
    std::memset(&rep, 0x5a, sizeof rep);
    EXPECT_EQ(st.set(k.leaf(), k.inter(), k.leaf_ocsp(GCERT_OCSP_GOOD, c.tu, c.nu), kNow, &rep,
                  &sp.p), GTLS_ERR_MISMATCH) << c.name;
    EXPECT_EQ(rep.status, GCERT_REVOCATION_GOOD) << c.name << ": the check took it";
    EXPECT_EQ(rep.reason, GCERT_REVOCATION_STALE) << c.name;
    EXPECT_EQ(rep.held, 0) << c.name;
    EXPECT_EQ(rep.older, 0) << c.name;
    EXPECT_EQ(rep.send_until, c.nu - 300) << c.name << ": the times say why";
    const GTLS_StatusSetReport after = st.report(k.leaf());
    EXPECT_EQ(after.this_update, before.this_update) << c.name << ": the held one stays";
    EXPECT_EQ(after.send_until, before.send_until) << c.name;
  }
  /* One that could never be sent (nextUpdate not after thisUpdate) the
   * check refuses first; it is refused all the same. */
  EXPECT_EQ(st.set(k.leaf(), k.inter(), k.leaf_ocsp(GCERT_OCSP_GOOD, kNow - 60, kNow - 60), kNow,
                nullptr, &sp.p), GTLS_ERR_MISMATCH);
  EXPECT_EQ(st.report(k.leaf()).this_update, before.this_update);
  EXPECT_EQ(st.stats().bytes, held.size());
}

/* A response older than the one held (an earlier thisUpdate) never takes
 * its place, whatever it says; one as new or newer does. */
TEST(StatusStore, AnOlderResponseDoesNotReplaceANewerOne) {
  Ed k;
  Store st;
  const Bytes newer = k.leaf_ocsp(GCERT_OCSP_GOOD, kNow - 600);
  ASSERT_EQ(st.set(k.leaf(), k.inter(), newer), GTLS_OK);
  for (unsigned status : {GCERT_OCSP_GOOD, GCERT_OCSP_REVOKED}) {
    GTLS_StatusSetReport rep;
    std::memset(&rep, 0x5a, sizeof rep);
    EXPECT_EQ(st.set(k.leaf(), k.inter(), k.leaf_ocsp(status, kNow - 3600), kNow, &rep),
        GTLS_ERR_MISMATCH) << status;
    EXPECT_EQ(rep.older, 1) << status;
    EXPECT_EQ(rep.held, 0) << status;
    EXPECT_EQ(rep.this_update, kNow - 3600) << status << ": the refused one's";
    const GTLS_StatusSetReport now = st.report(k.leaf());
    EXPECT_EQ(now.this_update, kNow - 600) << status;
    EXPECT_EQ(now.status, GCERT_REVOCATION_GOOD) << status;
  }
  EXPECT_EQ(st.stats().bytes, newer.size());
  GTLS_StatusSetReport rep;
  EXPECT_EQ(st.set(k.leaf(), k.inter(), k.leaf_ocsp(GCERT_OCSP_REVOKED, kNow - 600), kNow, &rep),
      GTLS_OK) << "as new is taken";
  EXPECT_EQ(rep.older, 0);
  EXPECT_EQ(st.set(k.leaf(), k.inter(), k.leaf_ocsp(GCERT_OCSP_GOOD, kNow - 60), kNow, &rep),
      GTLS_OK) << "newer is taken";
  EXPECT_EQ(st.report(k.leaf()).this_update, kNow - 60);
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

/* Under a raised bound, a response past what certificate's parser reads is
 * its LIMIT, passed through, not a verdict that the response is unusable. */
TEST(StatusStore, TheParsersLimitIsPassedThrough) {
  Ed k;
  Store st;
  ASSERT_EQ(st.set(k.leaf(), k.inter(), k.leaf_ocsp()), GTLS_OK);
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  lim.max_status_response_bytes = 1u << 20;
  GTLS_StatusPolicy p;
  std::memset(&p, 0, sizeof p);
  p.limits = &lim;
  /* A SEQUENCE whose long-form length says what follows: well formed as far
   * as it goes, and longer than the parser's bound. */
  const size_t body = GCERT_X509_DER_MAX + 16;
  Bytes big = {0x30, 0x83, static_cast<unsigned char>(body >> 16),
      static_cast<unsigned char>(body >> 8), static_cast<unsigned char>(body)};
  big.resize(big.size() + body, 0);
  GTLS_StatusSetReport rep;
  EXPECT_EQ(st.set(k.leaf(), k.inter(), big, kNow, &rep, &p), GTLS_ERR_LIMIT);
  EXPECT_EQ(rep.reason, GCERT_REVOCATION_LIMIT);
  EXPECT_EQ(st.report(k.leaf()).held, 1) << "what was held stays";
}

/* A response the parser reads but the check does not, for more entries
 * than certificate's bound on them (GCERT_OCSP_SINGLES_DEFAULT, as the store
 * passes no limits): that LIMIT is passed through too, the report saying
 * the response could not be used, and what was held stays. */
TEST(StatusStore, TheChecksLimitIsPassedThrough) {
  Ed k(true);
  Store st;
  const Bytes held = k.leaf_ocsp();
  ASSERT_EQ(st.set(k.leaf(), k.inter(), held), GTLS_OK);
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  lim.max_status_response_bytes = 1u << 20;
  GTLS_StatusPolicy p;
  std::memset(&p, 0, sizeof p);
  p.limits = &lim;
  revb::Response r;
  r.responder_name = "inter";
  r.signer_tag = 2;
  r.singles.push_back(revb::single_for(k.inter(), k.leaf()));
  for (unsigned i = 0; i < GCERT_OCSP_SINGLES_DEFAULT; i++) {
    revb::Single other = r.singles[0];
    other.serial = Bytes{0x40, static_cast<unsigned char>(i >> 8), static_cast<unsigned char>(i)};
    r.singles.push_back(other);
  }
  const Bytes big = revb::build(r);
  GTLS_StatusSetReport rep;
  EXPECT_EQ(st.set(k.leaf(), k.inter(), big, kNow, &rep, &p), GTLS_ERR_LIMIT);
  EXPECT_EQ(rep.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(rep.reason, GCERT_REVOCATION_MALFORMED);
  EXPECT_EQ(rep.must_staple, 1);
  EXPECT_EQ(st.report(k.leaf()).held, 1) << "what was held stays";
  EXPECT_EQ(st.stats().bytes, held.size());
  r.singles.pop_back();
  EXPECT_EQ(st.set(k.leaf(), k.inter(), revb::build(r), kNow, &rep, &p), GTLS_OK)
      << "the bound itself is allowed";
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
  /* NOT_ASKED says nothing of freshness; the times do. */
  const GTLS_StatusSetReport held = t.store.report(t.k.leaf());
  EXPECT_EQ(s.entry[0].this_update, held.this_update);
  EXPECT_EQ(s.entry[0].send_from, held.send_from);
  EXPECT_EQ(s.entry[0].send_until, held.send_until);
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

/** A ClientHello status_request body (RFC 6066 section 8) of @p type, @p responders and @p exts. */
Bytes status_request_ext(unsigned type, const std::vector<Bytes> & responders, const Bytes & exts) {
  Bytes list;
  for (const Bytes & r : responders) {
    put16(list, static_cast<unsigned>(r.size()));
    list.insert(list.end(), r.begin(), r.end());
  }
  Bytes body{static_cast<unsigned char>(type)};
  put16(body, static_cast<unsigned>(list.size()));
  body.insert(body.end(), list.begin(), list.end());
  put16(body, static_cast<unsigned>(exts.size()));
  body.insert(body.end(), exts.begin(), exts.end());
  return ext_of(GTLS_EXT_STATUS_REQUEST, body);
}

/* The server reads a ClientHello's status_request whole: more responders
 * than the parser keeps still asks (the list is not used), a status_type
 * other than ocsp does not ask, and bytes that do not parse are
 * decode_error. status_request_v2 (RFC 6961) alone does not ask either,
 * under TLS 1.2 as under 1.3: a server holding a staple sends none. */
TEST_P(Stapling, AClientHellosStatusRequestIsReadWhole) {
  const std::vector<Bytes> seventeen(GTLS_CH_STATUS_RESPONDERS_MAX + 1, Bytes{0xa2, 0x00});
  const Bytes truncated = ext_of(GTLS_EXT_STATUS_REQUEST, Bytes{1, 0x00});
  struct Case {
    const char * name;
    Bytes ext;
    int asked;     /* -1: refused */
  } cases[] = {
      {"seventeen responders", status_request_ext(1, seventeen, Bytes()), 1},
      {"a status_type that is not ocsp", status_request_ext(2, {}, Bytes()), 0},
      {"truncated", truncated, -1},
      {"status_request_v2 alone", ext_of(GTLS_EXT_STATUS_REQUEST_V2, Bytes{0, 7, 2, 0, 4, 0, 0, 0, 0}), 0},
  };
  for (const Case & c : cases) {
    SCOPED_TRACE(c.name);
    Staple t(GetParam());
    ASSERT_EQ(t.store.set(t.k.leaf(), t.k.inter(), t.k.leaf_ocsp()), GTLS_OK);
    if (t.tls12()) {
      Hello12 h;
      h.extra.push_back(c.ext);
      t.p->raw_hello = h.build12();
    } else {
      HelloSpec h;
      h.extra.push_back(c.ext);
      t.p->raw_hello = h.build();
    }
    ASSERT_EQ(t.go(), GTLS_OK);
    if (c.asked < 0) {
      expect_failed(t.S(), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
      continue;
    }
    ASSERT_TRUE(t.p->connected()) << t.why();
    GTLS_StapleReport s = staples_of(t.S());
    EXPECT_EQ(s.asked, c.asked);
    EXPECT_EQ(s.entry[0].outcome, c.asked ? GTLS_STAPLE_SENT : GTLS_STAPLE_WITHHELD_NOT_ASKED);
    EXPECT_EQ(report_of(t.C()).outcome[0].stapled, c.asked);
    if (t.tls12()) {
      EXPECT_EQ(t.C()->status_echoed, c.asked) << "the echo goes with the asking";
    }
  }
}

/**
 * A TestAlloc that notes the state of one connection when the allocation it
 * fails is asked for, so a sweep can tell a failure inside a flight from
 * one after it.
 */
struct StateAlloc {
  TestAlloc inner;
  GTLS_Allocator a;
  GTLS_Conn * const * watched = nullptr;
  int state_at_fail = -1;
  StateAlloc() {
    a.ctx = this;
    a.malloc_fn = [](void * c, size_t n) -> void * {
      StateAlloc * s = static_cast<StateAlloc *>(c);
      s->look();
      return s->inner.a.malloc_fn(&s->inner, n);
    };
    a.calloc_fn = [](void * c, size_t n, size_t m) -> void * {
      StateAlloc * s = static_cast<StateAlloc *>(c);
      s->look();
      return s->inner.a.calloc_fn(&s->inner, n, m);
    };
    a.realloc_fn = [](void * c, void * p, size_t n) -> void * {
      StateAlloc * s = static_cast<StateAlloc *>(c);
      s->look();
      return s->inner.a.realloc_fn(&s->inner, p, n);
    };
    a.free_fn = [](void * c, void * p) {
      StateAlloc * s = static_cast<StateAlloc *>(c);
      s->inner.a.free_fn(&s->inner, p);
    };
  }
  void look() {
    if (inner.fail_at >= 0 && inner.count == inner.fail_at) {
      state_at_fail = watched != nullptr && *watched != nullptr ? static_cast<int>((*watched)->state) : -1;
    }
  }
};

/* Every allocation of a stapled handshake, and of a must-staple one without
 * a staple, failed in turn: a server whose flight failed (it had not left
 * the state that wants the ClientHello when the allocation failed) reports
 * nothing sent and counts nothing; the report and the count are for a
 * flight that went out. */
TEST_P(Stapling, AFlightThatFailsReportsNothingSentAndCountsNothing) {
  for (int must = 0; must < 2; must++) {
    SCOPED_TRACE(must);
    bool completed = false;
    int in_flight = 0;
    for (long n = 0; !completed && n < 4000; n++) {
      StateAlloc sa;
      {
        Staple t(GetParam(), must != 0);
        if (!must) {
          ASSERT_EQ(t.store.set(t.k.leaf(), t.k.inter(), t.k.leaf_ocsp()), GTLS_OK);
        }
        t.p->allocator = &sa.a;
        sa.watched = &t.p->s.conn;
        sa.inner.fail_at = n;
        FixedVerdict v;
        if (t.p->build() != GTLS_OK) {
          continue;
        }
        if (must) {
          gtls_conn_set_hooks(t.C(), nullptr, nullptr, FixedVerdict::fn, &v);
        }
        t.run();
        if (t.p->connected()) {
          completed = true;
          GTLS_StapleReport s = staples_of(t.S());
          EXPECT_EQ(s.entry[0].outcome, must ? GTLS_STAPLE_NONE_HELD : GTLS_STAPLE_SENT);
          EXPECT_EQ(s.must_staple_missed, must);
          EXPECT_EQ(t.store.stats().must_staple_missed, must ? 1u : 0u);
        } else if (sa.state_at_fail == GTLS_STATE_S_WAIT_CH && gtls_conn_is_failed(t.S())) {
          in_flight++;
          GTLS_StapleReport s = staples_of(t.S());
          EXPECT_EQ(s.count, 0u) << "allocation " << n;
          EXPECT_EQ(s.must_staple_missed, 0) << "allocation " << n;
          EXPECT_EQ(t.store.stats().must_staple_missed, 0u) << "allocation " << n;
        }
      }
      EXPECT_EQ(sa.inner.live, 0) << "allocation " << n;
    }
    EXPECT_TRUE(completed);
    EXPECT_GT(in_flight, 0) << "the sweep failed the server's flight";
  }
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

/* A server that cannot read its client path's notAfter (which only tickets
 * need) still checks that path for revocation: a revoked client is refused
 * under hard mode, in both versions. */
TEST(ServerChecksClientPath, ThePathIsCheckedWhenItsNotAfterCannotBeRead) {
  for (int v12 = 0; v12 < 2; v12++) {
    SCOPED_TRACE(v12);
    ClientCheck<Pair> t(GTLS_CLIENT_AUTH_REQUIRE, v12 != 0, "client-leaf");
    t.evidence.ocsp(t.fx.client_revoked, t.p.now);
    t.p.scfg.revocation_store = t.evidence.store;
    t.p.scfg.revocation_mode = GTLS_REVOCATION_HARD;
    ASSERT_EQ(t.p.build(), GTLS_OK);
    t.p.s.conn->seam_no_not_after = 1;
    t.p.run();
    EXPECT_EQ(t.p.s.conn->peer_not_after_known, 0) << "the seam took";
    expect_failed(t.p.s.conn, GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
    EXPECT_EQ(report_of(t.p.s.conn).outcome[0].status, GCERT_OUTCOME_REVOKED);
  }
}

/* --------------------------------------- a TLS 1.3 client's own staples */

/** A handshake CertificateRequest: Ed25519, and status_request when @p asks. */
Bytes cert_request(bool asks) {
  Bytes sigs;
  put16(sigs, 0x0807);
  std::vector<Bytes> exts = {ext_of(GTLS_EXT_SIGNATURE_ALGORITHMS, lp16(sigs))};
  if (asks) {
    exts.push_back(ext_of(GTLS_EXT_STATUS_REQUEST, Bytes()));
  }
  Bytes body = lp8(Bytes());
  Bytes blk = SimServer::ext_block(exts);
  body.insert(body.end(), blk.begin(), blk.end());
  return SimServer::wrap(GTLS_HS_CERTIFICATE_REQUEST, body);
}

/** A client with an identity whose leaf has a fresh response in its store, answering a scripted server. */
struct ClientAnswers {
  World w;
  ClientCa ca{"cs", 0x50};
  std::unique_ptr<Cred> cred = ca.leaf();
  ClientIds ids;
  Store cs;
  Bytes response = revb::ocsp(ca.inter, "cs inter", 0x51, cred->chain[0]);
  std::vector<Bytes> answer;
  ClientAnswers() {
    EXPECT_EQ(cs.set(cred->chain[0], ca.inter, response), GTLS_OK);
    ids.list(w.cfg, {cred.get()});
    w.cfg.status_store = cs.s;
  }
  GTLS_Result go(bool asks) {
    w.build();
    SimOptions o = w.server_options();
    o.cert_request = cert_request(asks);
    SimServer s(o);
    GTLS_Result r = w.run(s);
    if (r == GTLS_OK) {
      answer = split_msgs(w.out(GTLS_EPOCH_HANDSHAKE));
    }
    return r;
  }
  GTLS_CertificateMsg certificate() const {
    GTLS_Limits lim;
    gtls_limits_default(&lim);
    GTLS_CertificateMsg cert;
    std::memset(&cert, 0, sizeof cert);
    EXPECT_FALSE(answer.empty());
    if (!answer.empty()) {
      EXPECT_EQ(answer[0][0], GTLS_HS_CERTIFICATE);
      EXPECT_EQ(gtls_msg_parse_certificate(answer[0].data() + 4, answer[0].size() - 4, &lim, &cert),
          GTLS_OK);
    }
    return cert;
  }
};

/* A handshake CertificateRequest without status_request asks for no
 * staple: the client's entries carry no extensions, and its report says it
 * was not asked. The same request with status_request is the control. */
TEST(ClientStaples13, ARequestWithoutStatusRequestIsAnsweredWithoutStaples) {
  for (int asks = 0; asks < 2; asks++) {
    SCOPED_TRACE(asks);
    ClientAnswers t;
    ASSERT_EQ(t.go(asks != 0), GTLS_OK) << result_name(gtls_conn_failure(t.w.conn));
    GTLS_CertificateMsg cert = t.certificate();
    ASSERT_EQ(cert.count, 2u);
    EXPECT_EQ(cert.has_entry_extensions, asks);
    EXPECT_EQ(cert.staple_count, asks ? 1u : 0u);
    GTLS_StapleReport s = staples_of(t.w.conn);
    EXPECT_EQ(s.asked, asks);
    EXPECT_EQ(s.entry[0].outcome, asks ? GTLS_STAPLE_SENT : GTLS_STAPLE_WITHHELD_NOT_ASKED);
    EXPECT_EQ(s.entry[0].status, GCERT_REVOCATION_GOOD) << "what is held is still reported";
  }
}

/* A staple that would not fit the client's output beside its answer is
 * withheld for the limit, and the handshake goes on. */
TEST(ClientStaples13, AStapleThatDoesNotFitTheClientsOutputIsWithheld) {
  ClientAnswers t;
  size_t chain = 0;
  for (const Bytes & c : t.cred->chain) {
    chain += c.size();
  }
  t.w.limits.max_output_bytes = static_cast<uint32_t>(8u + 5u * 2u + chain + 1024u + 64u);
  ASSERT_EQ(t.go(true), GTLS_OK) << result_name(gtls_conn_failure(t.w.conn));
  GTLS_CertificateMsg cert = t.certificate();
  EXPECT_EQ(cert.staple_count, 0u);
  GTLS_StapleReport s = staples_of(t.w.conn);
  EXPECT_EQ(s.asked, 1);
  EXPECT_EQ(s.entry[0].outcome, GTLS_STAPLE_WITHHELD_LIMIT);
}

/* The client side of the sweep: every allocation of a handshake whose
 * client staples its identity, and of one whose must-staple client has none
 * held, failed in turn. A client that failed while answering (it had not
 * left the state that wants the server's Finished) reports nothing sent and
 * counts nothing. */
TEST(ClientStaples13, AnAnswerThatFailsReportsNothingSentAndCountsNothing) {
  for (int must = 0; must < 2; must++) {
    SCOPED_TRACE(must);
    bool completed = false;
    int in_answer = 0;
    for (long n = 0; !completed && n < 4000; n++) {
      StateAlloc sa;
      {
        ClientCheck<Pair> t(GTLS_CLIENT_AUTH_REQUIRE, false, must ? "staple-client" : "client-leaf");
        if (!must) {
          ASSERT_EQ(t.client_store.set(t.id->chain[0], t.id->chain[1], t.fx.client_good, t.p.now),
              GTLS_OK);
        }
        t.p.ccfg.status_store = t.client_store.s;
        t.p.allocator = &sa.a;
        sa.watched = &t.p.c.conn;
        sa.inner.fail_at = n;
        if (t.p.build() != GTLS_OK) {
          continue;
        }
        t.p.run();
        if (t.p.connected()) {
          completed = true;
          GTLS_StapleReport s = staples_of(t.p.c.conn);
          EXPECT_EQ(s.entry[0].outcome, must ? GTLS_STAPLE_NONE_HELD : GTLS_STAPLE_SENT);
          EXPECT_EQ(s.must_staple_missed, must);
          EXPECT_EQ(t.client_store.stats().must_staple_missed, must ? 1u : 0u);
        } else if (sa.state_at_fail == GTLS_STATE_WAIT_FIN && gtls_conn_is_failed(t.p.c.conn)) {
          in_answer++;
          GTLS_StapleReport s = staples_of(t.p.c.conn);
          EXPECT_EQ(s.count, 0u) << "allocation " << n;
          EXPECT_EQ(s.must_staple_missed, 0) << "allocation " << n;
          EXPECT_EQ(t.client_store.stats().must_staple_missed, 0u) << "allocation " << n;
        }
      }
      EXPECT_EQ(sa.inner.live, 0) << "allocation " << n;
    }
    EXPECT_TRUE(completed);
    EXPECT_GT(in_answer, 0) << "the sweep failed the client's answer";
  }
}

/* --------------------------------------------------------- the chooser */

/* A TLS 1.3 CertificateEntry carries at most 65527 bytes of response (its
 * extensions are at most 65535 bytes); TLS 1.2's CertificateStatus has no
 * such bound. An entry is made to claim a length past it, through the
 * store's own entry, and the chooser is asked for each version. */
TEST(StapleChooser, AResponsePastWhatACertificateEntryCarriesIsWithheldUnderTls13Only) {
  Staple t(Way::Tls13);
  ASSERT_EQ(t.store.set(t.k.leaf(), t.k.inter(), t.k.leaf_ocsp()), GTLS_OK);
  ASSERT_EQ(t.p->build(), GTLS_OK);
  t.S()->status_asked = 1;
  GTLS_StatusEntry * e = gtls_status_acquire(t.store.s, t.k.leaf().data(), t.k.leaf().size());
  ASSERT_NE(e, nullptr);
  const size_t real = e->len;
  const unsigned char * chain[] = {t.k.leaf().data(), t.k.inter().data()};
  const size_t lens[] = {t.k.leaf().size(), t.k.inter().size()};
  struct Case {
    size_t len;
    int leaf_only;
    GTLS_StapleOutcome outcome;
  } cases[] = {
      {65527u, 0, GTLS_STAPLE_SENT},
      {65528u, 0, GTLS_STAPLE_WITHHELD_LIMIT},
      {65528u, 1, GTLS_STAPLE_SENT},
  };
  for (const Case & c : cases) {
    e->len = c.len; /* only counted: the bytes are never read here */
    GTLS_StapleSet set;
    gtls_staples_choose(t.S(), chain, lens, 2, 0, c.leaf_only, SIZE_MAX / 2, kNow, &set);
    EXPECT_EQ(set.report.entry[0].outcome, c.outcome) << c.len << " " << c.leaf_only;
    EXPECT_EQ(set.der[0] != nullptr, c.outcome == GTLS_STAPLE_SENT) << c.len << " " << c.leaf_only;
    e->len = real;
    gtls_staples_release(t.S(), &set);
  }
  gtls_status_release(t.store.s, e);
}

/* A chain is never longer than GTLS_CERT_MAX certificates: an identity
 * longer is refused when its context is made, and the Certificate builders
 * refuse one. The chooser holds to the bound for a longer one all the same
 * (the server's test seam passes its chain's count as given), and answers
 * for the first GTLS_CERT_MAX. */
TEST(StapleChooser, AChainPastTheBoundIsAnsweredForTheBoundOnly) {
  Staple t(Way::Tls13);
  ASSERT_EQ(t.store.set(t.k.leaf(), t.k.inter(), t.k.leaf_ocsp()), GTLS_OK);
  ASSERT_EQ(t.p->build(), GTLS_OK);
  t.S()->status_asked = 1;
  std::vector<const unsigned char *> chain(GTLS_CERT_MAX + 1u, t.k.leaf().data());
  std::vector<size_t> lens(GTLS_CERT_MAX + 1u, t.k.leaf().size());
  GTLS_StapleSet set;
  gtls_staples_choose(t.S(), chain.data(), lens.data(), chain.size(), 0, 0, SIZE_MAX / 2, kNow, &set);
  EXPECT_EQ(set.count, static_cast<size_t>(GTLS_CERT_MAX));
  EXPECT_EQ(set.report.count, static_cast<size_t>(GTLS_CERT_MAX));
  for (size_t i = 0; i < GTLS_CERT_MAX; i++) {
    EXPECT_EQ(set.report.entry[i].outcome, GTLS_STAPLE_SENT) << i;
  }
  gtls_staples_release(t.S(), &set);
}

/* The room the 1.2 chooser keeps for the ServerHello is the bound the
 * ServerHello is built under, and the largest one this server builds (a
 * 32-byte session id, a 255-byte protocol, every acknowledgement) fits it. */
TEST(StapleChooser, TheLargestTls12ServerHelloFitsTheRoomKeptForIt) {
  GTLS_ServerHello12Params p;
  std::memset(&p, 0, sizeof p);
  const Bytes sid(32, 0x44);
  const Bytes proto(255, 'p');
  p.suite = 0xcca9;
  p.session_id = sid.data();
  p.session_id_len = sid.size();
  p.point_formats = 1;
  p.alpn = proto.data();
  p.alpn_len = proto.size();
  p.ack_server_name = 1;
  p.ack_session_ticket = 1;
  p.ack_status_request = 1;
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, GTLS_SERVER_HELLO12_MAX);
  EXPECT_EQ(gtls_msg_build_server_hello12(&p, &b), GTLS_OK);
  EXPECT_EQ(b.err, GTLS_OK);
  EXPECT_LE(b.len, static_cast<size_t>(GTLS_SERVER_HELLO12_MAX));
  gtls_buf_free(&b);
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
