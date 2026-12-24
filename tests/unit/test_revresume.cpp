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
 * Revocation across resumption, and the revocation check of a chain sent
 * after the handshake. A server's identity ticket and a client's session
 * seal the bound of the check that let the peer's path through and the
 * identifier of each certificate of the path but the anchor; a resumption
 * past the bound, or with an identifier the evidence store now shows
 * revoked, or under another revocation configuration, is passed over and a
 * full handshake checks the path anew. A client also offers no session past
 * the server path's earliest notAfter. Both roles, both versions, over the
 * record stream and the message interface. Then post-handshake client
 * authentication: the request asks for staples, the client staples, and
 * the server checks the chain (store, staple, fetching) before it reports
 * the identity, with application data flowing while it waits for a fetch.
 */

#include "clientauth.h"

#include "fetch_pki.h"
#include "fetcher.h"
#include "loop.h"
#include "revocation_build.h"

#include <memory>

using namespace gtlstest;

namespace {

/* ------------------------------------------------------------ the setup */

enum class Way { Tls13, Message, Tls12 };

/** Which end checks the other: the server its client's chain, or the client the server's. */
struct RevCase {
  const char * name;
  Way way;
  bool server_checks;
};

const RevCase kCases[] = {
    {"Tls13ClientChecks", Way::Tls13, false},
    {"MessageClientChecks", Way::Message, false},
    {"Tls12ClientChecks", Way::Tls12, false},
    {"Tls13ServerChecks", Way::Tls13, true},
    {"MessageServerChecks", Way::Message, true},
    {"Tls12ServerChecks", Way::Tls12, true},
};

/** The intermediate's CRL's nextUpdate. */
const int64_t kInterNext = kNow + 7200;
/** The clock skew a check allows past a nextUpdate by default: evidence expires that much later. */
const int64_t kSkew = 300;
/** When the intermediate's CRL stops being usable: the earliest evidence, so the bound. */
const int64_t kBound = kInterNext + kSkew;

/** The CRLs that find every certificate of either path good: the intermediate's, and the root's. */
void load_good(revb::Store & store) {
  store.crl(revb::crl("inter", 2, {}, kNow - 3600, kInterNext));
  store.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
}

/**
 * This library on both ends, FetchPki's server and (when the server checks)
 * its client, ticket keys that live a week, and on the checking end a
 * revocation store holding load_good's CRLs (unless @p configured is false:
 * then no revocation setting at all) and a counting peer policy.
 */
struct Rx {
  RevCase k;
  FetchPki pki;
  revb::Store store;
  Policy policy;
  std::unique_ptr<Pair> p;
  std::unique_ptr<Trust> strust;
  ClientIds cids;

  explicit Rx(const RevCase & c, bool configured = true, FetchPki x = FetchPki()) : k(c), pki(std::move(x)) {
    p.reset(k.way == Way::Message ? new MessagePair(*pki.server_cred) : new Pair(*pki.server_cred));
    if (k.way == Way::Tls12) {
      p->ccfg.versions = GTLS_VERSION_TLS12;
      p->scfg.versions = GTLS_VERSION_TLS12;
    }
    p->keys = {tkey(1)};
    p->keys[0].not_after = kNow + 30 * kDay;
    p->scfg.ticket_lifetime = GTLS_TICKET_LIFETIME_MAX;
    if (k.server_checks) {
      p->scfg.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
      strust.reset(new Trust({pki.root}));
      p->scfg.trust = strust->store;
      cids.list(p->ccfg, {pki.client_cred.get()});
    }
    load_good(store);
    if (configured) {
      checker().revocation_store = store.store;
    }
    checker().peer_policy = Policy::fn;
    checker().peer_policy_user = &policy;
  }

  GTLS_ContextConfig & checker() { return k.server_checks ? p->scfg : p->ccfg; }
  GTLS_Limits & checker_limits() { return k.server_checks ? p->slimits : p->climits; }
  GTLS_Conn * C() const { return p->c.conn; }
  GTLS_Conn * S() const { return p->s.conn; }
  GTLS_Conn * checking() const { return k.server_checks ? S() : C(); }
  /** The checked end's leaf: the client's, or the server's. */
  const Bytes & checked_leaf() const { return k.server_checks ? pki.client : pki.leaf; }

  void run() {
    if (k.way == Way::Message) {
      static_cast<MessagePair *>(p.get())->run();
    } else {
      p->run();
    }
  }
  GTLS_Result go() {
    GTLS_Result r = p->build();
    was_offered = r == GTLS_OK && C()->offer != nullptr;
    if (r == GTLS_OK) run();
    return r;
  }
  /** New connections from the same contexts at @p at, the client offering @p s, and run. */
  GTLS_Result resume(const GTLS_Session * s, int64_t at) {
    p->now = at;
    GTLS_Result r = p->again(s, at);
    was_offered = r == GTLS_OK && C()->offer != nullptr;
    if (r == GTLS_OK) run();
    return r;
  }
  /** The client's latest session; the caller frees it. */
  GTLS_Session * session() const {
    const size_t n = gtls_conn_session_count(C());
    EXPECT_GE(n, 1u);
    GTLS_Session * s = nullptr;
    if (n != 0) {
      EXPECT_EQ(gtls_conn_session(C(), n - 1, &s), GTLS_OK);
    }
    return s;
  }
  /** Whether the client took the session it was handed as its offer (the last go or resume). */
  bool offered() const { return was_offered; }
  bool was_offered = false;
  std::string why() const {
    return std::string("client: ") + result_name(gtls_conn_failure(C())) + "/" +
        std::to_string(gtls_conn_alert(C())) + ", server: " + result_name(gtls_conn_failure(S())) + "/" +
        std::to_string(gtls_conn_alert(S()));
  }
};

struct SessionPtr {
  GTLS_Session * s = nullptr;
  explicit SessionPtr(GTLS_Session * x) : s(x) {}
  ~SessionPtr() { gtls_session_free(s); }
  SessionPtr(const SessionPtr &) = delete;
  SessionPtr & operator=(const SessionPtr &) = delete;
};

GTLS_SessionInfo info_of(const GTLS_Session * s) {
  GTLS_SessionInfo i;
  std::memset(&i, 0x5a, sizeof i);
  EXPECT_EQ(gtls_session_info(s, &i), GTLS_OK);
  return i;
}

GTLS_RevocationReport report_of(const GTLS_Conn * conn) {
  GTLS_RevocationReport r;
  std::memset(&r, 0x5a, sizeof r);
  EXPECT_EQ(gtls_conn_revocation(conn, &r), GTLS_OK);
  return r;
}

void expect_failed(const GTLS_Conn * conn, GTLS_Result result, unsigned alert) {
  EXPECT_TRUE(gtls_conn_is_failed(conn));
  EXPECT_EQ(gtls_conn_failure(conn), result) << result_name(gtls_conn_failure(conn));
  EXPECT_EQ(gtls_conn_alert(conn), alert);
}

class RevResume : public ::testing::TestWithParam<RevCase> {};

}  // namespace

/* ===================================================== within the bound */

/* A full handshake seals the bound (the earliest expiry of the evidence that
 * found the path good: here the intermediate's CRL) and the identifiers of
 * the leaf and the intermediate. A resumption up to the bound, the bound
 * itself included, resumes, checks nothing and reports RESUMED; a ticket or
 * session issued on a resumed connection carries the same bound. */
TEST_P(RevResume, UpToTheBoundItResumesAndReportsResumed) {
  const RevCase & k = GetParam();
  Rx x(k);
  ASSERT_EQ(x.go(), GTLS_OK);
  ASSERT_TRUE(x.p->connected()) << x.why();
  GTLS_RevocationReport first = report_of(x.checking());
  EXPECT_EQ(first.summary, GTLS_REVOCATION_CHECKED);
  EXPECT_EQ(first.outcome[0].expires, kBound) << "the leaf's evidence, the intermediate's CRL";
  EXPECT_EQ(first.outcome[1].expires, kNow + kDay + kSkew);
  SessionPtr s(x.session());
  ASSERT_NE(s.s, nullptr);
  EXPECT_EQ(info_of(s.s).server_not_after, kNow + 30 * kDay) << "the server path's earliest notAfter";
  if (!k.server_checks) {
    EXPECT_EQ(info_of(s.s).revocation_sealed, 1);
    EXPECT_EQ(info_of(s.s).revocation_bound, kBound);
    ASSERT_EQ(s.s->rev_id_count, 2u) << "the leaf and the intermediate; never the anchor";
    GCERT_RevocationId want;
    revb::Cert leaf(x.pki.leaf), inter(x.pki.inter);
    ASSERT_EQ(gcert_revocation_id(&leaf.x, &inter.x, &want), GCERT_OK);
    EXPECT_EQ(std::memcmp(&s.s->rev_ids[0], &want, sizeof want), 0);
  } else {
    EXPECT_EQ(info_of(s.s).revocation_sealed, 0) << "a client that checks nothing seals nothing";
    EXPECT_EQ(info_of(s.s).revocation_bound, INT64_MAX);
  }
  for (int64_t at : {kNow + 60, kBound}) {
    SCOPED_TRACE(at);
    const int calls = x.policy.calls;
    ASSERT_EQ(x.resume(s.s, at), GTLS_OK);
    ASSERT_TRUE(x.p->connected()) << x.why();
    EXPECT_EQ(gtls_conn_resumed(x.C()), 1);
    EXPECT_EQ(gtls_conn_resumed(x.S()), 1);
    EXPECT_EQ(report_of(x.checking()).summary, GTLS_REVOCATION_RESUMED);
    EXPECT_EQ(report_of(x.checking()).count, 0u);
    if (k.server_checks) {
      EXPECT_EQ(status_of(x.S()), GTLS_CLIENT_AUTH_AUTHENTICATED);
      EXPECT_EQ(x.policy.calls, calls + 1) << "the policy sees the identity again";
      EXPECT_EQ(x.policy.seen.resumed, 1);
    }
  }
  /* A session from the resumed connection: TLS 1.3 sends new tickets after
   * a resumption, which seal what the resumed one did (1.2 keeps none). */
  if (k.way != Way::Tls12) {
    ASSERT_EQ(x.resume(s.s, kNow + 60), GTLS_OK);
    SessionPtr again(x.session());
    ASSERT_NE(again.s, nullptr);
    EXPECT_EQ(info_of(again.s).server_not_after, kNow + 30 * kDay) << "the resumed session's notAfter carried on";
    if (!k.server_checks) {
      EXPECT_EQ(info_of(again.s).revocation_bound, kBound) << "the bound is the check's, not the resumption's";
      EXPECT_EQ(again.s->rev_id_count, 2u);
      EXPECT_EQ(std::memcmp(again.s->rev_ids, s.s->rev_ids, 2 * GTLS_REV_ID_LEN), 0);
    }
    ASSERT_EQ(x.resume(again.s, kBound), GTLS_OK);
    EXPECT_EQ(gtls_conn_resumed(x.S()), 1);
    ASSERT_EQ(x.resume(again.s, kBound + 1), GTLS_OK);
    EXPECT_EQ(gtls_conn_resumed(x.S()), 0) << "and ends where the first one did";
  }
}

/* ==================================================== past the bound */

/* One second past the bound the session is passed over: the client does not
 * offer it (when it checks), the server does not accept it (when it does),
 * and the full handshake that follows checks the path again, which with the
 * intermediate's CRL now stale leaves the leaf unchecked (soft fail lets it
 * through; hard fail refuses it). */
TEST_P(RevResume, PastTheBoundAFullHandshakeChecksAgain) {
  const RevCase & k = GetParam();
  for (int hard = 0; hard < 2; hard++) {
    SCOPED_TRACE(hard ? "hard" : "soft");
    Rx x(k);
    if (hard) {
      x.checker().revocation_mode = GTLS_REVOCATION_HARD;
    }
    ASSERT_EQ(x.go(), GTLS_OK);
    ASSERT_TRUE(x.p->connected()) << x.why();
    SessionPtr s(x.session());
    const int calls = x.policy.calls;
    ASSERT_EQ(x.resume(s.s, kBound + 1), GTLS_OK);
    EXPECT_EQ(x.offered(), k.server_checks) << "a client that checks does not offer it";
    EXPECT_EQ(gtls_conn_resumed(x.S()), 0);
    EXPECT_EQ(gtls_conn_resumed(x.C()), 0);
    if (hard) {
      expect_failed(x.checking(), GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
    } else {
      ASSERT_TRUE(x.p->connected()) << x.why();
      GTLS_RevocationReport r = report_of(x.checking());
      EXPECT_EQ(r.summary, GTLS_REVOCATION_PARTLY);
      EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
      EXPECT_EQ(x.policy.calls, calls + 1);
      EXPECT_EQ(x.policy.seen.resumed, 0) << "the full handshake's chain";
    }
  }
}

/* Under soft fail with a certificate left unchecked, the bound is the
 * handshake's time plus revocation_recheck (3600 by default, 0 meaning the
 * default); a certificate found good still bounds it by its evidence when
 * that comes sooner. */
TEST_P(RevResume, AnUncheckedCertificateBoundsItByTheRecheckInterval) {
  const RevCase & k = GetParam();
  for (uint32_t recheck : {0u, 600u, 100000u}) {
    SCOPED_TRACE(recheck);
    revb::Store only_root;
    only_root.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
    Rx x(k, true);
    x.checker().revocation_store = only_root.store;   /* the leaf goes unchecked */
    x.checker().revocation_recheck = recheck;
    ASSERT_EQ(x.go(), GTLS_OK);
    ASSERT_TRUE(x.p->connected()) << x.why();
    EXPECT_EQ(report_of(x.checking()).summary, GTLS_REVOCATION_PARTLY);
    const int64_t bound = kNow + (recheck == 0 ? GTLS_REVOCATION_RECHECK_DEFAULT : std::min<int64_t>(recheck, kDay + kSkew));
    SessionPtr s(x.session());
    if (!k.server_checks) {
      EXPECT_EQ(info_of(s.s).revocation_bound, bound);
    }
    ASSERT_EQ(x.resume(s.s, bound), GTLS_OK);
    EXPECT_EQ(gtls_conn_resumed(x.S()), 1) << x.why();
    ASSERT_EQ(x.resume(s.s, bound + 1), GTLS_OK);
    EXPECT_EQ(gtls_conn_resumed(x.S()), 0);
  }
}

/* Evidence with no nextUpdate (an OCSP response for the leaf that names
 * none) stays fresh for the policy's max_age from its thisUpdate, which is
 * then the leaf's expiry and, sooner than the intermediate's, the bound. */
TEST_P(RevResume, EvidenceWithNoNextUpdateBoundsItByThePolicysMaxAge) {
  const RevCase & k = GetParam();
  revb::Store ev;
  ev.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
  Rx x(k);
  revb::Response resp;
  resp.responder_name = "inter";
  resp.signer_tag = 2;
  resp.singles.push_back(revb::single_for(x.pki.inter, x.checked_leaf()));
  resp.singles.back().this_update = kNow - 60;
  resp.singles.back().has_next = false;
  resp.produced_at = kNow - 50;
  ev.ocsp(revb::build(resp));
  GCERT_RevocationPolicy pol;
  std::memset(&pol, 0, sizeof pol);
  pol.max_age = 1000;
  x.checker().revocation_store = ev.store;
  x.checker().revocation_policy = &pol;
  ASSERT_EQ(x.go(), GTLS_OK);
  ASSERT_TRUE(x.p->connected()) << x.why();
  GTLS_RevocationReport r = report_of(x.checking());
  EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
  const int64_t bound = kNow - 60 + 1000;
  EXPECT_EQ(r.outcome[0].expires, bound) << "thisUpdate plus max_age";
  EXPECT_EQ(x.checking()->rev_bound, bound);
  SessionPtr s(x.session());
  ASSERT_EQ(x.resume(s.s, bound), GTLS_OK);
  EXPECT_EQ(gtls_conn_resumed(x.S()), 1) << x.why();
  ASSERT_EQ(x.resume(s.s, bound + 1), GTLS_OK);
  EXPECT_EQ(gtls_conn_resumed(x.S()), 0);
}

/* ============================================ revoked after the session */

/* A CRL listing the checked leaf, or the intermediate, taken into the store
 * after the session was made: the session is passed over within its bound,
 * and the full handshake that follows refuses the path (44). The
 * intermediate is sealed and looked up even under leaf scope, where the
 * full handshake does not check it and so goes on. An unrelated revocation
 * passes nothing over (the control). */
TEST_P(RevResume, ARevocationTheStoreTookAfterTheSessionPassesItOver) {
  const RevCase & k = GetParam();
  for (int what = 0; what < 4; what++) {
    SCOPED_TRACE(what == 0 ? "the leaf" : what == 1 ? "the intermediate" : what == 2 ? "the intermediate, leaf scope"
                                                                                       : "another certificate");
    Rx x(k);
    if (what == 2) {
      x.checker().revocation_scope = GTLS_REVOCATION_SCOPE_LEAF;
    }
    ASSERT_EQ(x.go(), GTLS_OK);
    ASSERT_TRUE(x.p->connected()) << x.why();
    SessionPtr s(x.session());
    if (what == 0) {
      x.store.crl(revb::crl("inter", 2, {revb::serial_of(x.checked_leaf())}, kNow - 60, kInterNext));
    } else if (what == 3) {
      x.store.crl(revb::crl("inter", 2, {Bytes{0x77}}, kNow - 60, kInterNext));
    } else {
      x.store.crl(revb::crl("root", 1, {revb::serial_of(x.pki.inter)}, kNow - 60, kNow + kDay));
    }
    ASSERT_EQ(x.resume(s.s, kNow + 60), GTLS_OK);
    EXPECT_EQ(gtls_conn_resumed(x.S()), what == 3 ? 1 : 0);
    EXPECT_EQ(gtls_conn_resumed(x.C()), what == 3 ? 1 : 0);
    if (what == 3) {
      EXPECT_TRUE(x.p->connected()) << x.why();
      continue;
    }
    EXPECT_EQ(x.offered(), k.server_checks) << "a client whose store shows it revoked does not offer it";
    if (what == 2) {
      EXPECT_TRUE(x.p->connected()) << "leaf scope does not check the intermediate: " << x.why();
      continue;
    }
    expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
    EXPECT_EQ(report_of(x.checking()).summary, GTLS_REVOCATION_CHECKED);
  }
}

/* The same with a CRL that had expired: added late, or gone stale in the
 * store. The one that revokes the leaf for good passes the session over, and
 * the full handshake refuses, saying the list was stale; a hold on it is no
 * evidence any more, and the session resumes. */
TEST_P(RevResume, AStaleListThatRevokesPassesItOverAndRefuses) {
  const RevCase & k = GetParam();
  for (int hard = 0; hard < 2; hard++) {
    for (int reason : {-1, 1, 6}) {
      for (int aged = 0; aged < 2; aged++) {
        SCOPED_TRACE(::testing::Message() << (hard ? "hard" : "soft") << " reason " << reason
                                          << (aged ? " gone stale" : " added late"));
        Rx x(k);
        x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
        ASSERT_EQ(x.go(), GTLS_OK);
        ASSERT_TRUE(x.p->connected()) << x.why();
        SessionPtr s(x.session());
        /* Issued after the list in the store, which it does not replace. */
        const int64_t next = aged ? kNow + 600 : kNow - 600;
        x.store.crl(revb::crl("inter", 2, {revb::serial_of(x.checked_leaf())}, next - 1200, next, reason),
            next - 60);
        ASSERT_EQ(x.resume(s.s, kNow + 2000), GTLS_OK);
        EXPECT_EQ(gtls_conn_resumed(x.S()), reason == 6 ? 1 : 0);
        if (reason == 6) {
          EXPECT_TRUE(x.p->connected()) << x.why();
          continue;
        }
        EXPECT_EQ(x.offered(), k.server_checks) << "a client whose store shows it revoked does not offer it";
        expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
        const GTLS_RevocationReport r = report_of(x.checking());
        EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_REVOKED);
        EXPECT_EQ(r.outcome[0].stale, 1);
        EXPECT_EQ(r.outcome[0].expires, next + kSkew);
      }
    }
  }
}

/* In a full handshake, either role: the client of a server whose CRL has
 * expired, and the server of such a client, refuse the leaf it revokes for
 * good under soft fail as under hard. */
TEST_P(RevResume, AStaleListThatRevokesRefusesInEitherRole) {
  const RevCase & k = GetParam();
  for (int hard = 0; hard < 2; hard++) {
    for (int reason : {-1, 1, 6}) {
      SCOPED_TRACE(::testing::Message() << (hard ? "hard" : "soft") << " reason " << reason);
      revb::Store old;
      Rx x(k);
      old.crl(revb::crl("inter", 2, {revb::serial_of(x.checked_leaf())}, kNow - 9 * kDay, kNow - 2 * kDay, reason),
          kNow - 5 * kDay);
      old.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
      x.checker().revocation_store = old.store;
      x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
      ASSERT_EQ(x.go(), GTLS_OK);
      if (reason != 6) {
        expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
        EXPECT_EQ(report_of(x.checking()).outcome[0].stale, 1);
      } else if (hard) {
        expect_failed(x.checking(), GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
      } else {
        EXPECT_TRUE(x.p->connected()) << x.why();
        EXPECT_EQ(report_of(x.checking()).outcome[0].status, GCERT_OUTCOME_UNCHECKED);
      }
    }
  }
}

/* A delta CRL that arrives without its complete list: a permanent revocation
 * on it passes the session over, and the full handshake refuses. */
TEST_P(RevResume, ADeltaThatRevokesPassesItOverAndRefuses) {
  const RevCase & k = GetParam();
  for (int hard = 0; hard < 2; hard++) {
    for (int reason : {-1, 1}) {
      SCOPED_TRACE(::testing::Message() << (hard ? "hard" : "soft") << " reason " << reason);
      Rx x(k);
      x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
      ASSERT_EQ(x.go(), GTLS_OK);
      ASSERT_TRUE(x.p->connected()) << x.why();
      SessionPtr s(x.session());
      x.store.crl(revb::crl("inter", 2, {revb::serial_of(x.checked_leaf())}, kNow - 60, kNow + kDay,
                      reason, 7, 6),
          kNow);
      ASSERT_EQ(x.resume(s.s, kNow + 2000), GTLS_OK);
      EXPECT_EQ(gtls_conn_resumed(x.S()), 0);
      expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
      const GTLS_RevocationReport r = report_of(x.checking());
      EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_REVOKED);
      EXPECT_EQ(r.outcome[0].delta_only, 1);
      EXPECT_EQ(r.outcome[0].stale, 0);
    }
  }
}

/* ================================== what is read, and what is left unread */

namespace {

/** The wants a refused connection reports for refreshing old evidence. */
std::vector<GTLS_RevocationWant> refresh_of(const GTLS_Conn * conn) {
  const GTLS_RevocationWant * wants = nullptr;
  size_t count = 99;
  EXPECT_EQ(gtls_conn_revocation_refresh(conn, &wants, &count), GTLS_OK);
  EXPECT_EQ(wants == nullptr, count == 0);
  EXPECT_EQ(Fetcher::wanted(conn), 0u) << "never suspended";
  return std::vector<GTLS_RevocationWant>(wants, wants + count);
}

/** Hand @p der to want @p index of a refused connection: 1 when it was kept, 0 when not, -1 on an error. */
int keep(GTLS_Conn * conn, size_t index, unsigned kind, const Bytes & der, int64_t now = kNow) {
  int kept = 9;
  const GTLS_Result r = gtls_conn_revocation_keep(conn, index, kind, der.data(), der.size(), now, &kept);
  EXPECT_EQ(r, GTLS_OK) << result_name(r);
  return r == GTLS_OK ? kept : -1;
}

GCERT_RevocationStoreStats stats_of(const revb::Store & s) {
  GCERT_RevocationStoreStats st;
  EXPECT_EQ(gcert_revstore_stats(s.store, &st), GCERT_OK);
  return st;
}

}  // namespace

/* However many expired lists the store holds, each of which would cost a
 * signature check, the list in force is read: it revokes, and it finds good.
 * In the default mode, in a full handshake and in the one that follows a
 * session passed over. */
TEST_P(RevResume, ExpiredListsNeverHideTheListInForce) {
  const RevCase & k = GetParam();
  for (int revoked = 0; revoked < 2; revoked++) {
    for (int resumes = 0; resumes < 2; resumes++) {
      SCOPED_TRACE(::testing::Message() << (revoked ? "revoked" : "good") << (resumes ? " resuming" : ""));
      Rx x(k);
      const Bytes serial = revb::serial_of(x.checked_leaf());
      std::unique_ptr<SessionPtr> s;
      if (resumes) {
        ASSERT_EQ(x.go(), GTLS_OK);
        ASSERT_TRUE(x.p->connected()) << x.why();
        s.reset(new SessionPtr(x.session()));
      }
      for (int i = 0; i < 100; i++) {
        const int64_t day = kNow - (200 - i) * kDay;
        x.store.crl(revb::crl("inter", 2, {serial}, day, day + kDay, 1, static_cast<unsigned char>(1 + i)), day);
      }
      x.store.crl(revb::crl("inter", 2, revoked ? std::vector<Bytes>{serial} : std::vector<Bytes>{}, kNow - 60,
          kNow + kDay, 4, 200));
      ASSERT_EQ(resumes ? x.resume(s->s, kNow + 60) : x.go(), GTLS_OK);
      EXPECT_EQ(gtls_conn_resumed(x.S()), 0);
      const GTLS_RevocationReport r = report_of(x.checking());
      if (revoked) {
        expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
        EXPECT_EQ(r.outcome[0].reason_code, 4);
        EXPECT_EQ(r.outcome[0].stale, 0);
        EXPECT_TRUE(refresh_of(x.checking()).empty()) << "there is nothing to replace";
      } else {
        EXPECT_TRUE(x.p->connected()) << x.why();
        EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
      }
      EXPECT_EQ(r.outcome[0].unread, GCERT_UNREAD_NONE);
      EXPECT_EQ(r.outcome[1].status, GCERT_OUTCOME_GOOD);
      EXPECT_LE(r.checks, 4u);
    }
  }
}

/* A budget that runs out with evidence unread that says the leaf is revoked
 * refuses in the default mode, and is not called a revocation. When nothing
 * left unread names the leaf, that mode goes on, and says so. */
TEST_P(RevResume, ARevocationTheBudgetLeftUnreadRefusesUnderSoft) {
  const RevCase & k = GetParam();
  for (int names = 0; names < 2; names++) {
    for (int resumes = 0; resumes < 2; resumes++) {
      SCOPED_TRACE(::testing::Message() << (names ? "naming the leaf" : "naming another")
                                        << (resumes ? " resuming" : ""));
      Rx x(k);
      const Bytes serial = revb::serial_of(x.checked_leaf());
      revb::Store only;
      only.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
      if (!resumes) {
        x.checker().revocation_store = only.store;
      }
      std::unique_ptr<SessionPtr> s;
      if (resumes) {
        ASSERT_EQ(x.go(), GTLS_OK);
        ASSERT_TRUE(x.p->connected()) << x.why();
        s.reset(new SessionPtr(x.session()));
      }
      /* Signed by another key: each costs a check that fails. */
      for (int i = 0; i < 100; i++) {
        (resumes ? x.store : only).crl(revb::crl("inter", 9, {names ? serial : Bytes{0x66}}, kNow - 60, kNow + kDay,
            1, static_cast<unsigned char>(100 + i)));
      }
      ASSERT_EQ(resumes ? x.resume(s->s, kNow + 60) : x.go(), GTLS_OK);
      if (resumes && !names) {
        EXPECT_EQ(gtls_conn_resumed(x.S()), 1) << "nothing says the peer is revoked";
        continue;
      }
      const GTLS_RevocationReport r = report_of(x.checking());
      if (names) {
        expect_failed(x.checking(), GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
        EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
        EXPECT_EQ(r.outcome[0].reason, GCERT_REVOCATION_LIMIT);
        EXPECT_EQ(r.outcome[0].unread, GCERT_UNREAD_REVOCATION);
        EXPECT_EQ(r.result, GTLS_ERR_CERT_UNCHECKED);
        EXPECT_TRUE(refresh_of(x.checking()).empty());
      } else {
        EXPECT_TRUE(x.p->connected()) << x.why();
        EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
        EXPECT_EQ(r.outcome[0].unread, GCERT_UNREAD_OTHER);
      }
    }
  }
}

/* A later list that cannot decide (it lists one certificate twice, which makes
 * it useless about that one) does not take the place of the list that revokes
 * the leaf, however often the two are read. */
TEST_P(RevResume, AListThatCannotDecideNeverHidesTheOneThatRevokes) {
  const RevCase & k = GetParam();
  for (int old = 0; old < 2; old++) {
    SCOPED_TRACE(old ? "expired" : "in force");
    Rx x(k);
    const Bytes serial = revb::serial_of(x.checked_leaf());
    revb::Store st;
    st.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
    st.crl(revb::crl("inter", 2, {serial}, kNow - 3 * kDay, old ? kNow - 2 * kDay : kNow + kDay, 1, 7),
        kNow - 3 * kDay);
    st.crl(revb::crl("inter", 2, {serial, serial}, kNow - 60, kNow + kDay, 1, 8));
    x.checker().revocation_store = st.store;
    ASSERT_EQ(x.go(), GTLS_OK);
    for (int again = 0; again < 3; again++) {
      expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
      EXPECT_EQ(report_of(x.checking()).outcome[0].stale, old);
      ASSERT_EQ(x.resume(nullptr, kNow + 1 + again), GTLS_OK);
    }
    expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
  }
}

/* A revocation on evidence that ought to be replaced refuses at once, with
 * fetching on as with it off, and the connection says what to fetch. What it
 * names, kept in the store, lets the next handshake through when it no longer
 * lists the leaf. In a full handshake, after a session passed over, and after
 * the wait for a fetch that brought such evidence. */
TEST_P(RevResume, ARefusalOnOldEvidenceSaysWhatToFetch) {
  const RevCase & k = GetParam();
  enum { kFull, kResuming, kFetched };
  for (int how : {kFull, kResuming, kFetched}) {
    for (int delta = 0; delta < 2; delta++) {
      for (GTLS_RevocationFetch fetch : {GTLS_REVOCATION_FETCH_OFF, GTLS_REVOCATION_FETCH_ON}) {
        if (how == kFetched && fetch == GTLS_REVOCATION_FETCH_OFF) {
          continue;
        }
        SCOPED_TRACE(::testing::Message() << "how " << how << (delta ? " delta" : " expired list") << " fetch "
                                          << fetch);
        Rx x(k);
        const Bytes serial = revb::serial_of(x.checked_leaf());
        const Bytes old = delta ? revb::crl("inter", 2, {serial}, kNow - 60, kNow + kDay, 1, 7, 6)
                                : revb::crl("inter", 2, {serial}, kNow - 1200, kNow - 600, 1, 7);
        const int64_t when = delta ? kNow : kNow - 700;
        x.checker().revocation_fetch = fetch;
        std::unique_ptr<SessionPtr> s;
        revb::Store st;
        st.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
        if (how == kResuming) {
          ASSERT_EQ(x.go(), GTLS_OK);
          ASSERT_TRUE(x.p->connected()) << x.why();
          s.reset(new SessionPtr(x.session()));
          x.store.crl(old, when);
          ASSERT_EQ(x.resume(s->s, kNow + 60), GTLS_OK);
        } else {
          x.checker().revocation_store = st.store;
          if (how == kFull) {
            st.crl(old, when);
          }
          ASSERT_EQ(x.go(), GTLS_OK);
        }
        if (how == kFetched) {
          Fetcher f;
          f.crl[kInterCrl] = old;
          ASSERT_EQ(f.fetch(x.checking()), 1u);
          EXPECT_EQ(gtls_conn_revocation_resume(x.checking(), kNow), GTLS_ERR_CERT_REVOKED);
        }
        expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
        const GTLS_RevocationReport r = report_of(x.checking());
        EXPECT_EQ(r.outcome[0].stale, delta ? 0 : 1);
        EXPECT_EQ(r.outcome[0].delta_only, delta);
        const std::vector<GTLS_RevocationWant> wants = refresh_of(x.checking());
        ASSERT_EQ(wants.size(), 1u);
        EXPECT_EQ(wants[0].position, 0u);
        EXPECT_EQ(wants[0].depth, 0);
        EXPECT_EQ(Bytes(wants[0].cert, wants[0].cert + wants[0].cert_len), x.checked_leaf());
        EXPECT_EQ(Bytes(wants[0].issuer, wants[0].issuer + wants[0].issuer_len), x.pki.inter);
        EXPECT_NE(wants[0].request, nullptr);
        ASSERT_EQ(wants[0].url_count, 2u);
        EXPECT_EQ(std::string(wants[0].urls[1].url, wants[0].urls[1].len), kInterCrl);
        EXPECT_EQ(wants[0].state, GTLS_FETCH_NONE);
        /* A failed connection takes no answer. */
        EXPECT_EQ(gtls_conn_revocation_answer(x.checking(), 0, GCERT_EVIDENCE_CRL, old.data(), old.size()),
            GTLS_ERR_FAILED);
        /* The unchecked end has nothing to say. */
        EXPECT_TRUE(refresh_of(k.server_checks ? x.C() : x.S()).empty());
        EXPECT_EQ(keep(x.checking(), 0, GCERT_EVIDENCE_CRL, revb::crl("inter", 2, {}, kNow - 30, kNow + kDay, -1, 9)),
            1);
        ASSERT_EQ(x.resume(nullptr, kNow + 61), GTLS_OK);
        EXPECT_TRUE(x.p->connected()) << x.why();
        EXPECT_TRUE(refresh_of(x.checking()).empty());
      }
    }
  }
  const GTLS_RevocationWant * wants = nullptr;
  size_t count = 0;
  Rx x(k);
  ASSERT_EQ(x.p->build(), GTLS_OK);
  EXPECT_EQ(gtls_conn_revocation_refresh(nullptr, &wants, &count), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_revocation_refresh(x.C(), nullptr, &count), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_revocation_refresh(x.C(), &wants, nullptr), GTLS_ERR_INVALID);
}

/* Two expired lists that revoke the peer, a good answer issued between them and
 * still in force, and a forged delta that could bring only the earlier list
 * forward: refused in every mode, whatever is read first. */
TEST_P(RevResume, NoOrderOfTheEvidenceLetsARevokedPeerThrough) {
  const RevCase & k = GetParam();
  for (int hard = 0; hard < 2; hard++) {
    for (int delta = 0; delta < 3; delta++) {
      SCOPED_TRACE(::testing::Message() << (hard ? "hard" : "soft") << " delta " << delta);
      Rx x(k);
      const Bytes serial = revb::serial_of(x.checked_leaf());
      revb::Store st;
      st.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
      st.crl(revb::crl("inter", 2, {serial}, kNow - 30 * kDay, kNow - 29 * kDay, 1, 7), kNow - 30 * kDay);
      st.crl(revb::crl("inter", 2, {serial}, kNow - 10 * kDay, kNow - 9 * kDay, 1, 9), kNow - 10 * kDay);
      st.ocsp(revb::ocsp(x.pki.inter, "inter", 2, x.checked_leaf(), GCERT_OCSP_GOOD, kNow - 20 * kDay,
          kNow + 20 * kDay));
      if (delta != 0) {   /* forged, then genuine */
        st.crl(revb::crl("inter", delta == 1 ? 9 : 2, {}, kNow - 60, kNow + kDay, -1, 8, 7));
      }
      x.checker().revocation_store = st.store;
      x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
      ASSERT_EQ(x.go(), GTLS_OK);
      expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
      EXPECT_EQ(report_of(x.checking()).outcome[0].stale, 1);
    }
  }
}

/* The same evidence in a store with little room, and an attacker who answers
 * every fetch: forged lists, large ones among them, and the forged delta. Handed
 * to the connection that was refused, none is kept; added to the store as they
 * came, they push out nothing that has verified. Either way the peer stays
 * refused, until the issuer's own current list is kept. */
TEST_P(RevResume, ForgedAnswersToARefreshLetNobodyThrough) {
  const RevCase & k = GetParam();
  for (int hard = 0; hard < 2; hard++) {
    for (int raw = 0; raw < 2; raw++) {
      SCOPED_TRACE(::testing::Message() << (hard ? "hard" : "soft") << (raw ? " added as they came" : " kept"));
      GCERT_Limits small;
      gcert_limits_default(&small);
      small.max_store_bytes = 80000;
      revb::Store st(&small);
      Rx x(k);
      const Bytes serial = revb::serial_of(x.checked_leaf());
      st.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
      st.crl(revb::crl("inter", 2, {serial}, kNow - 30 * kDay, kNow - 29 * kDay, 1, 7), kNow - 30 * kDay);
      st.crl(revb::crl("inter", 2, {serial}, kNow - 10 * kDay, kNow - 9 * kDay, 1, 9), kNow - 10 * kDay);
      st.ocsp(revb::ocsp(x.pki.inter, "inter", 2, x.checked_leaf(), GCERT_OCSP_GOOD, kNow - 20 * kDay,
          kNow + 20 * kDay));
      x.checker().revocation_store = st.store;
      x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
      ASSERT_EQ(x.go(), GTLS_OK);
      expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
      std::vector<Bytes> many;
      for (int i = 0; i < 800; i++) {
        many.push_back(Bytes{0x55, static_cast<unsigned char>(i >> 8), static_cast<unsigned char>(i)});
      }
      std::vector<Bytes> forged = {revb::crl("inter", 9, {}, kNow - 60, kNow + kDay, -1, 8, 7)};
      for (int i = 0; i < 4; i++) {
        forged.push_back(revb::crl("inter", 9, many, kNow - 60 - i, kNow + kDay, 1, static_cast<unsigned char>(20 + i)));
        forged.push_back(revb::crl("inter", 9, {}, kNow - 60 - i, kNow + kDay, 1, static_cast<unsigned char>(30 + i)));
      }
      const size_t before = stats_of(st).entries;
      for (int round = 0; round < 3; round++) {
        ASSERT_EQ(refresh_of(x.checking()).size(), 1u);
        for (const Bytes & der : forged) {
          if (raw) {
            (void)gcert_revstore_add_crl(st.store, der.data(), der.size(), GCERT_STORE_FETCHED, kNow, nullptr);
          } else {
            EXPECT_EQ(keep(x.checking(), 0, GCERT_EVIDENCE_CRL, der), 0);
          }
        }
        if (!raw) {
          EXPECT_EQ(stats_of(st).entries, before);
        }
        EXPECT_EQ(stats_of(st).lost, 0u);
        ASSERT_EQ(x.resume(nullptr, kNow + 1 + round), GTLS_OK);
        expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
        EXPECT_EQ(report_of(x.checking()).outcome[0].stale, 1);
        EXPECT_EQ(report_of(x.checking()).outcome[1].status, GCERT_OUTCOME_GOOD);
      }
      EXPECT_EQ(keep(x.checking(), 0, GCERT_EVIDENCE_CRL, revb::crl("inter", 2, {}, kNow - 30, kNow + kDay, -1, 11)),
          1);
      ASSERT_EQ(x.resume(nullptr, kNow + 60), GTLS_OK);
      EXPECT_TRUE(x.p->connected()) << x.why();
    }
  }
}

/* A store with room for the issuers' two lists and no more, one of which it may
 * not forget: the next list of that issuer takes its place, larger or not. */
TEST_P(RevResume, AFullStoreTakesTheNextListOfItsIssuer) {
  const RevCase & k = GetParam();
  std::vector<Bytes> many = {Bytes{0x55}};
  for (int i = 0; i < 200; i++) {
    many.push_back(Bytes{0x55, 0x01, static_cast<unsigned char>(i)});
  }
  for (int hard = 0; hard < 2; hard++) {
    for (int larger = 0; larger < 2; larger++) {
      SCOPED_TRACE(::testing::Message() << (hard ? "hard" : "soft") << " larger " << larger);
      Rx x(k);
      const Bytes serial = revb::serial_of(x.checked_leaf());
      GCERT_Limits two;
      gcert_limits_default(&two);
      two.max_store_entries = 2;
      revb::Store st(&two);
      st.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
      st.crl(revb::crl("inter", 2, {serial}, kNow - 1200, kNow - 600, 1, 7), kNow - 700);
      x.checker().revocation_store = st.store;
      x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
      ASSERT_EQ(x.go(), GTLS_OK);
      expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
      ASSERT_EQ(refresh_of(x.checking()).size(), 1u);
      EXPECT_EQ(keep(x.checking(), 0, GCERT_EVIDENCE_CRL,
                    revb::crl("inter", 2, larger ? many : std::vector<Bytes>{Bytes{0x55}}, kNow - 30, kNow + kDay, 1, 8)),
          1);
      EXPECT_EQ(stats_of(st).entries, 2u);
      EXPECT_EQ(stats_of(st).lost, 0u);
      ASSERT_EQ(x.resume(nullptr, kNow + 60), GTLS_OK);
      EXPECT_TRUE(x.p->connected()) << x.why();
      EXPECT_EQ(report_of(x.checking()).outcome[0].status, GCERT_OUTCOME_GOOD);
    }
  }
}

/* A list in force and loaded, and the issuer's next one, fetched ahead of time
 * for the same path, that revokes the peer and finds no room: the older list
 * lets nobody through as good. With fetching on, the handshake that fetches the
 * next list refuses, and says that the store did not take it. */
TEST_P(RevResume, AListKnownToBeOutdatedLetsNobodyThroughAsGood) {
  const RevCase & k = GetParam();
  for (int hard = 0; hard < 2; hard++) {
    SCOPED_TRACE(hard ? "hard" : "soft");
    Rx x(k);
    const Bytes serial = revb::serial_of(x.checked_leaf());
    const Bytes next = revb::crl("inter", 2, {serial}, kNow - 30, kNow + kDay, 6, 8);
    GCERT_Limits two;
    gcert_limits_default(&two);
    two.max_store_entries = 2;
    revb::Store st(&two);
    st.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
    st.crl(revb::crl("inter", 2, {}, kNow - 3600, kNow + kDay, 1, 7));
    x.checker().revocation_store = st.store;
    x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
    ASSERT_EQ(x.go(), GTLS_OK);
    ASSERT_TRUE(x.p->connected()) << x.why();
    EXPECT_EQ(report_of(x.checking()).outcome[0].status, GCERT_OUTCOME_GOOD);
    revb::Cert leaf(x.checked_leaf());
    revb::Cert inter(x.pki.inter);
    const GCERT_X509 path[2] = {leaf.x, inter.x};
    GCERT_RevocationAnswer a;
    std::memset(&a, 0, sizeof a);
    a.kind = GCERT_EVIDENCE_CRL;
    a.der = next.data();
    a.len = next.size();
    GCERT_RevocationCheck in;
    std::memset(&in, 0, sizeof in);
    in.path = path;
    in.path_len = 2;
    in.fetched = &a;
    in.fetched_count = 1;
    in.store = st.store;
    EXPECT_EQ(gcert_revstore_add_fetched(&in, kNow, nullptr), GCERT_ERR_LIMIT);
    EXPECT_EQ(stats_of(st).lost, 1u);
    ASSERT_EQ(x.resume(nullptr, kNow + 60), GTLS_OK);
    EXPECT_EQ(report_of(x.checking()).outcome[0].status, GCERT_OUTCOME_UNCHECKED);
    if (hard) {
      expect_failed(x.checking(), GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
    } else {
      EXPECT_TRUE(x.p->connected()) << x.why();
    }
    Rx y(k);
    y.checker().revocation_store = st.store;
    y.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
    y.checker().revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    ASSERT_EQ(y.go(), GTLS_OK);
    Fetcher f;
    f.crl[kInterCrl] = next;
    ASSERT_EQ(f.fetch(y.checking()), 1u);
    EXPECT_EQ(gtls_conn_revocation_resume(y.checking(), kNow), GTLS_ERR_CERT_REVOKED);
    const GTLS_RevocationReport r = report_of(y.checking());
    EXPECT_EQ(r.outcome[0].fetched, GTLS_FETCH_ANSWERED);
    EXPECT_EQ(r.not_stored, 1u);
    EXPECT_EQ(stats_of(st).lost, 2u);
  }
}

namespace {

/* What the holder of key 8 signs as "responder", a delegate of @p issuer whose
 * certificate ended two days ago: @p leaf revoked for keyCompromise, @p days
 * days ago, for a week. */
Bytes expired_responders_answer(const Bytes & issuer, const Bytes & leaf, int days) {
  CertSpec s;
  s.subject = "responder";
  s.key_tag = 8;
  s.serial = 9;
  s.not_after = kNow - 2 * kDay;
  s.extra_exts = {revb::ocsp_signing_ext()};
  revb::Response a;
  a.responder_name = "responder";
  a.signer_tag = 8;
  a.certs = {make_cert(s)};
  revb::Single one = revb::single_for(issuer, leaf);
  one.status = GCERT_OCSP_REVOKED;
  one.reason = 1;
  one.this_update = kNow - days * kDay;
  one.has_next = true;
  one.next_update = one.this_update + 7 * kDay;
  a.singles.push_back(one);
  a.produced_at = one.this_update + 60;
  return revb::build(a);
}

/* gcert_revstore_add_fetched of one answer about @p leaf at @p now: how many the store holds. */
size_t add_fetched(revb::Store & st, const Bytes & leaf, const Bytes & issuer, unsigned kind, const Bytes & der,
    int64_t now) {
  revb::Cert l(leaf);
  revb::Cert i(issuer);
  const GCERT_X509 path[2] = {l.x, i.x};
  GCERT_RevocationAnswer a;
  std::memset(&a, 0, sizeof a);
  a.kind = kind;
  a.der = der.data();
  a.len = der.size();
  GCERT_RevocationCheck in;
  std::memset(&in, 0, sizeof in);
  in.path = path;
  in.path_len = 2;
  in.fetched = &a;
  in.fetched_count = 1;
  in.store = st.store;
  size_t held = 9;
  EXPECT_EQ(gcert_revstore_add_fetched(&in, now, &held), GCERT_OK);
  return held;
}

}  // namespace

/* An answer that revokes for good, signed by a delegated responder whose own
 * certificate has expired since: the peer stays refused when the answer was
 * accepted before that, or the application loads it. */
TEST_P(RevResume, ARevocationOutlivesItsRespondersCertificate) {
  const RevCase & k = GetParam();
  for (int hard = 0; hard < 2; hard++) {
    for (int loaded = 0; loaded < 2; loaded++) {
      SCOPED_TRACE(::testing::Message() << (hard ? "hard" : "soft") << (loaded ? " loaded" : " accepted in time"));
      Rx x(k);
      const Bytes a = expired_responders_answer(x.pki.inter, x.checked_leaf(), 3);
      revb::Store st;
      st.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
      if (loaded) {
        st.ocsp(a);
      } else {
        EXPECT_EQ(add_fetched(st, x.checked_leaf(), x.pki.inter, GCERT_EVIDENCE_OCSP, a, kNow - 5 * kDay / 2), 1u);
      }
      x.checker().revocation_store = st.store;
      x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
      ASSERT_EQ(x.go(), GTLS_OK);
      expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
      EXPECT_EQ(report_of(x.checking()).outcome[0].stale, 1);
    }
  }
}

/* The key of a responder whose certificate has ended, in the wrong hands, and
 * an answer dated back to when it was in force: a good peer is not refused. */
TEST_P(RevResume, TheKeyOfAnExpiredResponderRefusesNobody) {
  const RevCase & k = GetParam();
  for (int hard = 0; hard < 2; hard++) {
    SCOPED_TRACE(hard ? "hard" : "soft");
    Rx x(k);
    x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
    ASSERT_EQ(x.go(), GTLS_OK);
    EXPECT_TRUE(x.p->connected()) << x.why();
    const Bytes forged = expired_responders_answer(x.pki.inter, x.checked_leaf(), 5);
    EXPECT_EQ(add_fetched(x.store, x.checked_leaf(), x.pki.inter, GCERT_EVIDENCE_OCSP, forged, kNow), 0u);
    ASSERT_EQ(x.resume(nullptr, kNow + 60), GTLS_OK);
    EXPECT_TRUE(x.p->connected()) << x.why();
    /* Also as an answer in the store that nothing verified. */
    EXPECT_EQ(gcert_revstore_add_ocsp(x.store.store, forged.data(), forged.size(), GCERT_STORE_FETCHED, kNow,
                  nullptr),
        GCERT_OK);
    ASSERT_EQ(x.resume(nullptr, kNow + 120), GTLS_OK);
    EXPECT_TRUE(x.p->connected()) << x.why();
    EXPECT_EQ(report_of(x.checking()).outcome[0].status, GCERT_OUTCOME_GOOD);
  }
}

/* The same for the key of a CRL issuer. The path's own certificates
 * are the ones a separate CRL issuer is looked for among, and they were in
 * force when the path was validated, so the certificate ends while the
 * handshake waits for the list: leaf <- inter <- upper <- root, the leaf's
 * point naming upper as its cRLIssuer. The list came too late to count. */
TEST_P(RevResume, AListFetchedAfterItsCrlIssuersCertificateEndedRevokesNothing) {
  const RevCase & k = GetParam();
  const int64_t ends = kNow + 600;
  const int64_t later = kNow + 700;
  for (int64_t next : {kNow + 300, kNow + kDay}) {   /* the list expired by then, or still in force */
    for (int hard = 0; hard < 2; hard++) {
      for (unsigned char reason : {1, 6}) {
        SCOPED_TRACE(::testing::Message() << (next < later ? "expired " : "fresh ") << (hard ? "hard" : "soft")
                                          << " reason " << int(reason));
        FetchPki f({revb::indirect_cdp_ext(kInterCrl, "upper")});
        CertSpec u;
        u.subject = "upper";
        u.issuer = "root";
        u.key_tag = 6;
        u.signer_tag = 1;
        u.ca = true;
        u.serial = 21;
        u.not_after = ends;
        const Bytes upper = make_cert(u);
        CertSpec i;
        i.subject = "inter";
        i.issuer = "upper";
        i.key_tag = 2;
        i.signer_tag = 6;
        i.ca = true;
        i.serial = 22;
        f.inter = make_cert(i);
        f.server_cred->chain = {f.leaf, f.inter, upper};
        f.client_cred->chain = {f.client, f.inter, upper};
        Rx x(k, true, std::move(f));
        revb::Store st;
        st.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
        st.crl(revb::crl("upper", 6, {}, kNow - 3600, kNow + kDay));
        x.checker().revocation_store = st.store;
        x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
        x.checker().revocation_fetch = GTLS_REVOCATION_FETCH_ON;
        ASSERT_EQ(x.go(), GTLS_OK);
        Fetcher get;
        get.crl[kInterCrl] = revb::indirect_crl(kInterCrl, "upper", 6, "inter",
            revb::serial_of(x.checked_leaf()), reason, kNow - 60, next);
        ASSERT_EQ(get.fetch(x.checking()), 1u) << x.why();
        ASSERT_EQ(get.answered, 1u);
        const GTLS_Result r = gtls_conn_revocation_resume(x.checking(), later);
        EXPECT_EQ(r == GTLS_OK, !hard) << result_name(r);
        EXPECT_NE(r, GTLS_ERR_CERT_REVOKED);
        EXPECT_EQ(report_of(x.checking()).outcome[0].status, GCERT_OUTCOME_UNCHECKED);
        EXPECT_EQ(stats_of(st).entries, 2u);
      }
    }
  }
}

/* What gtls_conn_revocation_keep takes and refuses, and that an answer is held
 * to the nonce of the request it answers. */
TEST_P(RevResume, WhatARefusedConnectionKeeps) {
  const RevCase & k = GetParam();
  Rx x(k);
  const Bytes serial = revb::serial_of(x.checked_leaf());
  revb::Store st;
  st.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
  st.crl(revb::crl("inter", 2, {serial}, kNow - 1200, kNow - 600, 1, 7), kNow - 700);
  x.checker().revocation_store = st.store;
  x.checker().revocation_fetch = GTLS_REVOCATION_FETCH_NONCE;
  ASSERT_EQ(x.go(), GTLS_OK);
  expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
  const std::vector<GTLS_RevocationWant> wants = refresh_of(x.checking());
  ASSERT_EQ(wants.size(), 1u);
  ASSERT_NE(wants[0].nonce, nullptr);
  const Bytes nonce(wants[0].nonce, wants[0].nonce + wants[0].nonce_len);
  auto answer = [&](const Bytes & n) {
    return revb::ocsp(x.pki.inter, "inter", 2, x.checked_leaf(), GCERT_OCSP_REVOKED, kNow - 60, kNow + kDay, n, 4);
  };
  GTLS_Conn * c = x.checking();
  const Bytes list = revb::crl("inter", 2, {serial}, kNow - 30, kNow + kDay, 1, 9);
  int kept = 9;
  EXPECT_EQ(gtls_conn_revocation_keep(nullptr, 0, GCERT_EVIDENCE_CRL, list.data(), list.size(), kNow, &kept),
      GTLS_ERR_INVALID);
  EXPECT_EQ(kept, 0);
  EXPECT_EQ(gtls_conn_revocation_keep(c, 1, GCERT_EVIDENCE_CRL, list.data(), list.size(), kNow, &kept),
      GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_revocation_keep(c, 0, 99, list.data(), list.size(), kNow, &kept), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_revocation_keep(c, 0, GCERT_EVIDENCE_CRL, nullptr, 0, kNow, &kept), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_revocation_keep(c, 0, GCERT_EVIDENCE_CRL, list.data(), 0, kNow, &kept), GTLS_ERR_INVALID);
  /* The other end was not refused for old evidence of its own. */
  EXPECT_EQ(gtls_conn_revocation_keep(k.server_checks ? x.C() : x.S(), 0, GCERT_EVIDENCE_CRL, list.data(),
                list.size(), kNow, &kept),
      GTLS_ERR_INVALID);
  const Bytes huge(wants[0].max_ocsp_bytes + 1, 0x30);
  EXPECT_EQ(gtls_conn_revocation_keep(c, 0, GCERT_EVIDENCE_OCSP, huge.data(), huge.size(), kNow, &kept),
      GTLS_ERR_LIMIT);
  const size_t before = stats_of(st).entries;
  EXPECT_EQ(keep(c, 0, GCERT_EVIDENCE_OCSP, answer(Bytes(nonce.size(), 0x11))), 0) << "another nonce";
  EXPECT_EQ(stats_of(st).entries, before);
  EXPECT_EQ(keep(c, 0, GCERT_EVIDENCE_OCSP, answer(nonce)), 1);
  EXPECT_EQ(keep(c, 0, GCERT_EVIDENCE_OCSP, answer(nonce)), 1) << "held already";
  EXPECT_EQ(stats_of(st).entries, before + 1);
  EXPECT_EQ(keep(c, 0, GCERT_EVIDENCE_OCSP, answer(Bytes())), 1) << "none, which require_nonce would refuse";
  EXPECT_EQ(gtls_conn_revocation_keep(c, 0, GCERT_EVIDENCE_CRL, list.data(), list.size(), kNow, nullptr), GTLS_OK);
  /* It is evidence in force now. */
  ASSERT_EQ(x.resume(nullptr, kNow + 1), GTLS_OK);
  expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
  EXPECT_EQ(report_of(x.checking()).outcome[0].stale, 0);
  EXPECT_TRUE(refresh_of(x.checking()).empty());
  EXPECT_EQ(gtls_conn_revocation_keep(x.checking(), 0, GCERT_EVIDENCE_CRL, list.data(), list.size(), kNow, &kept),
      GTLS_ERR_INVALID)
      << "no want";
}

/* A policy that takes evidence for longer than the default does gets it from the
 * store too, added before the context was made or after. */
TEST_P(RevResume, TheStoreKeepsWhatTheContextsPolicyTakes) {
  const RevCase & k = GetParam();
  for (int after = 0; after < 2; after++) {
    for (int aged = 0; aged < 2; aged++) {
      for (int longer = 0; longer < 2; longer++) {
        SCOPED_TRACE(::testing::Message() << (after ? "after" : "before") << (aged ? " no nextUpdate" : " skew")
                                          << (longer ? " longer" : " default"));
        Rx x(k);
        revb::Store st;
        st.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
        GCERT_RevocationPolicy policy;
        gcert_revocation_policy_default(&policy);
        if (longer) {
          policy.clock_skew = 2 * kDay;
          policy.max_age = 30 * kDay;
        }
        x.checker().revocation_policy = &policy;
        x.checker().revocation_store = st.store;
        auto add = [&] {
          const int64_t next = aged ? 0 : kNow - 3600;
          const Bytes der = revb::ocsp(x.pki.inter, "inter", 2, x.checked_leaf(), GCERT_OCSP_REVOKED,
              kNow - (aged ? 20 : 2) * kDay, next, Bytes(), 6);
          EXPECT_EQ(gcert_revstore_add_ocsp(st.store, der.data(), der.size(), GCERT_STORE_LOADED, kNow, nullptr),
              GCERT_OK);
        };
        if (!after) {
          add();
        }
        ASSERT_EQ(x.p->build(), GTLS_OK);
        if (after) {
          add();
          (void)gcert_revstore_expire(st.store, kNow);
        }
        x.run();
        if (longer) {
          expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
          EXPECT_EQ(report_of(x.checking()).outcome[0].stale, 0);
        } else {
          EXPECT_TRUE(x.p->connected()) << x.why();
          EXPECT_EQ(report_of(x.checking()).outcome[0].status, GCERT_OUTCOME_UNCHECKED);
        }
      }
    }
  }
}

/* ================================ a CRL issuer that is not on the path */

namespace {

const std::string kSignerCrl = "http://crl.test/signer.crl";

/** One OCSP staple store of the client's, freed with it. */
struct Staples {
  GTLS_StatusStore * s = nullptr;
  Staples() { EXPECT_EQ(gtls_status_store_new(nullptr, &s), GTLS_OK); }
  ~Staples() { gtls_status_store_free(s); }
  Staples(const Staples &) = delete;
  Staples & operator=(const Staples &) = delete;
};

/** Certificates for GTLS_ContextConfig::revocation_crl_issuers. */
struct CrlIssuers {
  std::vector<Bytes> der;
  std::vector<const void *> ptr;
  std::vector<size_t> len;
  explicit CrlIssuers(std::vector<Bytes> d) : der(std::move(d)) {
    for (const Bytes & b : der) {
      ptr.push_back(b.data());
      len.push_back(b.size());
    }
  }
  void give(GTLS_ContextConfig & cfg) const {
    cfg.revocation_crl_issuers = ptr.empty() ? nullptr : ptr.data();
    cfg.revocation_crl_issuer_lens = len.empty() ? nullptr : len.data();
    cfg.revocation_crl_issuer_count = ptr.size();
  }
};

/**
 * Who signs the lists about the leaves "inter" issued: another key of the same
 * CA (a certificate "inter" issued to itself, for a key of its own), or the
 * issuer of an indirect CRL, "crls", which the root issued. Neither certificate
 * is on the path.
 */
struct Separate {
  bool indirect;
  bool ca = false;   /* cRLSign is enough */

  std::string name() const { return indirect ? "crls" : "inter"; }
  FetchPki pki() const {
    return FetchPki({indirect ? revb::indirect_cdp_ext(kInterCrl, "crls") : revb::cdp_ext({kInterCrl})});
  }
  CertSpec spec() const {
    CertSpec c;
    c.subject = name();
    c.issuer = indirect ? "root" : "inter";
    c.key_tag = 0x51;
    c.signer_tag = indirect ? 1 : 2;
    c.serial = 31;
    c.ca = ca;
    c.key_usage = Bytes{0x01, 0x02};   /* cRLSign */
    c.extra_exts = {revb::cdp_ext({kSignerCrl})};
    return c;
  }
  Bytes cert() const { return make_cert(spec()); }
  /** Its list, naming @p serial for keyCompromise. */
  Bytes list(const Bytes & serial, int64_t from = kNow - 3600, int64_t to = kNow + kDay) const {
    return indirect ? revb::indirect_crl(kInterCrl, "crls", 0x51, "inter", serial, 1, from, to)
                    : revb::crl("inter", 0x51, {serial}, from, to, 1);
  }
  /**
   * The list that says how that signer stands, naming @p serials: the root's, or
   * the one "inter" signs with its own key for the signer's distribution point,
   * which says nothing of the leaves.
   */
  Bytes status(const std::vector<Bytes> & serials, int64_t from = kNow - 7200, int64_t to = kNow + kDay) const {
    return indirect ? revb::crl("root", 1, serials, from, to, 1) : revb::point_crl(kSignerCrl, "inter", 2, serials, from, to);
  }
};

const Bytes kOtherSerial{0x7f};   /* no certificate's here */

Bytes root_list(const std::vector<Bytes> & serials, int64_t from = kNow - 7200, int64_t to = kNow + kDay) {
  return revb::crl("root", 1, serials, from, to, 1);
}

/** Load both lists the path and the signer need: the root's, and the signer's own. */
void load_status(revb::Store & st, const Separate & off, const std::vector<Bytes> & serials) {
  st.crl(off.status(serials));
  if (!off.indirect) {
    st.crl(root_list({}));
  }
}

Bytes copied(const unsigned char * p, size_t n) { return p != nullptr ? Bytes(p, p + n) : Bytes(); }

}  // namespace

/* The list decides, in either role, when the context has its signer's
 * certificate, which it copied; without it the leaf is unchecked. A session
 * made on it resumes until the store holds a list that revokes the leaf. */
TEST_P(RevResume, AListOfACrlIssuerOffThePathDecides) {
  const RevCase & k = GetParam();
  for (int which = 0; which < 32; which++) {
    const Separate off{(which & 1) != 0, (which & 16) != 0};
    const bool hard = (which & 2) != 0;
    const bool revoked = (which & 4) != 0;
    const bool given = (which & 8) != 0;
    SCOPED_TRACE(::testing::Message() << off.name() << (off.ca ? " a CA" : "") << (hard ? " hard" : " soft") << (revoked ? " revoked" : " good")
                                      << (given ? " given" : " not given"));
    Rx x(k, true, off.pki());
    revb::Store st;
    load_status(st, off, {});
    st.crl(off.list(revoked ? revb::serial_of(x.checked_leaf()) : kOtherSerial));
    x.checker().revocation_store = st.store;
    x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
    {
      CrlIssuers issuers({off.cert()});
      if (given) {
        issuers.give(x.checker());
      }
      ASSERT_EQ(x.p->build(), GTLS_OK);
      std::fill(issuers.der[0].begin(), issuers.der[0].end(), static_cast<unsigned char>(0xff));
    }
    x.run();
    const GTLS_RevocationReport r = report_of(x.checking());
    if (!given) {
      EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
      if (hard) {
        expect_failed(x.checking(), GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
      } else {
        EXPECT_TRUE(x.p->connected()) << x.why();
      }
      continue;
    }
    if (revoked) {
      EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_REVOKED);
      expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
      continue;
    }
    ASSERT_TRUE(x.p->connected()) << x.why();
    EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
    EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
    SessionPtr s(x.session());
    ASSERT_EQ(x.resume(s.s, kNow + 60), GTLS_OK);
    EXPECT_TRUE(x.p->connected()) << x.why();
    EXPECT_EQ(gtls_conn_resumed(x.S()), 1);
    st.crl(off.list(revb::serial_of(x.checked_leaf()), kNow - 60));
    ASSERT_EQ(x.resume(s.s, kNow + 61), GTLS_OK);
    EXPECT_EQ(gtls_conn_resumed(x.S()), 0);
    expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
  }
}

/* A separate key of the leaf's CA that the CA above it certified: how that one
 * stands is on the upper CA's list, which the store holds. */
TEST_P(RevResume, ACrlKeyCertifiedAboveTheLeafsIssuerIsAskedAboutFromTheStore) {
  const RevCase & k = GetParam();
  for (int which = 0; which < 8; which++) {
    const bool hard = (which & 1) != 0;
    const bool listed = (which & 2) != 0;
    const bool key_revoked = (which & 4) != 0;
    SCOPED_TRACE(::testing::Message() << (hard ? "hard" : "soft") << (listed ? " leaf listed" : "")
                                      << (key_revoked ? " key revoked" : ""));
    const Separate off{false};
    Rx x(k, true, off.pki());
    CertSpec s = off.spec();
    s.issuer = "root";
    s.signer_tag = 1;
    const Bytes signer = make_cert(s);
    const CrlIssuers issuers({signer});
    issuers.give(x.checker());
    revb::Store st;
    st.crl(root_list(key_revoked ? std::vector<Bytes>{revb::serial_of(signer)} : std::vector<Bytes>{}));
    st.crl(off.list(listed ? revb::serial_of(x.checked_leaf()) : kOtherSerial));
    x.checker().revocation_store = st.store;
    x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
    ASSERT_EQ(x.go(), GTLS_OK);
    EXPECT_EQ(report_of(x.checking()).outcome[0].status, key_revoked ? GCERT_OUTCOME_UNCHECKED
                                                         : listed ? GCERT_OUTCOME_REVOKED : GCERT_OUTCOME_GOOD);
    if (key_revoked && hard) {
      expect_failed(x.checking(), GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
    } else if (!key_revoked && listed) {
      expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
    } else {
      EXPECT_TRUE(x.p->connected()) << x.why();
    }
  }
}

/* A list says nothing, neither good nor revoked, when its signer is revoked, or
 * has no path to the anchor the peer's path ends at, whatever else is among the
 * candidates: they are not anchors, and another anchor of the store's is not
 * this peer's. Nor when its signer may not sign lists: a keyUsage without
 * cRLSign, even a CA's, or no keyUsage and no CA. */
TEST_P(RevResume, AListOfACrlIssuerThatDoesNotStandSaysNothing) {
  const RevCase & k = GetParam();
  CertSpec o;
  o.key_tag = 0x52;
  o.signer_tag = 0x52;
  o.ca = true;
  o.serial = 41;
  for (int indirect = 0; indirect < 2; indirect++) {
    const Separate off{indirect != 0};
    /* revoked; no path; "root" with another key; another anchor; no cRLSign; the same of a CA; no keyUsage */
    for (int why = 0; why < 7; why++) {
      for (int revoked = 0; revoked < 2; revoked++) {
        SCOPED_TRACE(::testing::Message() << off.name() << " why " << why << (revoked ? " revoked" : " good"));
        Rx x(k, true, off.pki());
        o.subject = o.issuer = why == 2 ? "root" : "other";
        const Bytes other = make_cert(o);
        CertSpec s = off.spec();
        std::vector<Bytes> give;
        if (why > 3) {
          s.key_usage = why == 6 ? Bytes{} : Bytes{0x07, 0x80};   /* digitalSignature */
          s.ca = why == 5;
        } else if (why != 0) {
          s.issuer = o.subject;
          s.signer_tag = o.key_tag;
        }
        give.push_back(make_cert(s));
        if (why == 2 || why == 3) {
          give.push_back(other);
        }
        if (why == 3) {
          std::unique_ptr<Trust> both(new Trust({x.pki.root, other}));
          (k.server_checks ? x.strust : x.p->trust) = std::move(both);
          if (k.server_checks) {
            x.p->scfg.trust = x.strust->store;
          }
        }
        const CrlIssuers issuers(give);
        issuers.give(x.checker());
        revb::Store st;
        load_status(st, off, why == 0 ? std::vector<Bytes>{revb::serial_of(off.cert())} : std::vector<Bytes>{});
        st.crl(revb::crl("other", 0x52, {}));
        st.crl(off.list(revoked ? revb::serial_of(x.checked_leaf()) : kOtherSerial));
        x.checker().revocation_store = st.store;
        x.checker().revocation_mode = GTLS_REVOCATION_HARD;
        ASSERT_EQ(x.go(), GTLS_OK);
        expect_failed(x.checking(), GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
        EXPECT_EQ(report_of(x.checking()).outcome[0].status, GCERT_OUTCOME_UNCHECKED);
        EXPECT_EQ(report_of(x.checking()).outcome[1].status, GCERT_OUTCOME_GOOD);
      }
    }
  }
}

/* A peer whose certificate may sign lists, and names itself as the issuer of its
 * own, is not good by the one it signs; one that names it has a revoked signer,
 * and is no evidence either. Where the intermediate's distribution point names
 * it, its list may revoke the intermediate, which issued it, and does not call it
 * good. */
TEST_P(RevResume, APeersOwnListDoesNotMakeItGood) {
  const RevCase & k = GetParam();
  const std::string name = k.server_checks ? "client" : "leaf";
  const unsigned char tag = k.server_checks ? 4 : 3;
  const Bytes usage = seq({oid(Bytes{0x55, 0x1d, 0x0f}), Bytes{0x01, 0x01, 0xff},
      tlv(0x04, tlv(0x03, Bytes{0x01, 0x82}))});   /* digitalSignature, cRLSign */
  for (int which = 0; which < 8; which++) {
    const bool hard = (which & 1) != 0;
    const bool revokes = (which & 2) != 0;
    const bool about_inter = (which & 4) != 0;
    SCOPED_TRACE(::testing::Message() << (hard ? "hard" : "soft") << (revokes ? " revokes" : "")
                                      << (about_inter ? " the intermediate" : " itself"));
    FetchPki f(about_inter ? std::vector<Bytes>{revb::cdp_ext({kInterCrl}), usage}
                           : std::vector<Bytes>{revb::indirect_cdp_ext(kInterCrl, name), usage});
    if (about_inter) {
      CertSpec i;
      i.subject = "inter";
      i.issuer = "root";
      i.key_tag = 2;
      i.signer_tag = 1;
      i.ca = true;
      i.serial = 21;
      i.extra_exts = {revb::indirect_cdp_ext(kRootCrl, name)};
      f.inter = make_cert(i);
      f.server_cred->chain[1] = f.client_cred->chain[1] = f.inter;
    }
    const Bytes about = about_inter ? f.inter : k.server_checks ? f.client : f.leaf;
    Rx x(k, true, std::move(f));
    revb::Store st;
    st.crl(about_inter ? revb::crl("inter", 2, {}) : root_list({}));
    st.crl(revb::indirect_crl(about_inter ? kRootCrl : kInterCrl, name, tag, about_inter ? "root" : "inter",
        revokes ? revb::serial_of(about) : kOtherSerial, 1, kNow - 3600, kNow + kDay));
    x.checker().revocation_store = st.store;
    x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
    ASSERT_EQ(x.go(), GTLS_OK);
    const GTLS_RevocationReport r = report_of(x.checking());
    EXPECT_EQ(r.outcome[about_inter ? 0 : 1].status, GCERT_OUTCOME_GOOD);
    EXPECT_EQ(r.outcome[about_inter ? 1 : 0].status, about_inter && revokes ? GCERT_OUTCOME_REVOKED
                                                                              : GCERT_OUTCOME_UNCHECKED);
    if (revokes && about_inter) {
      expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
    } else if (hard) {
      expect_failed(x.checking(), GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
    } else {
      EXPECT_TRUE(x.p->connected()) << x.why();
    }
  }
}

/* A revoked CA, "x", certifies a key under the name of the leaf's CA, or of its CRL
 * issuer, whose list calls the leaf good; the peer puts that certificate on its path
 * by having the CA's public key certified again below it. The whole path is in
 * scope, so "x" is checked itself, and its revocation in the store refuses the peer. */
TEST_P(RevResume, ARevokedCaOnThePathIsRefusedThoughItsRogueCrlIssuerCallsTheLeafGood) {
  const RevCase & k = GetParam();
  for (int which = 0; which < 4; which++) {
    const bool hard = (which & 1) != 0;
    const bool indirect = (which & 2) != 0;
    SCOPED_TRACE(::testing::Message() << (hard ? "hard" : "soft") << (indirect ? " indirect" : " direct"));
    const std::string name = indirect ? "crl-issuer" : "inter";
    const unsigned char rogue_tag = 0x52, x_tag = 0x53;
    FetchPki f(std::vector<Bytes>{indirect ? revb::indirect_cdp_ext(kInterCrl, name) : revb::cdp_ext({kInterCrl})});
    CertSpec c;
    c.ca = true;
    c.subject = "x";
    c.issuer = "root";
    c.key_tag = x_tag;
    c.signer_tag = 1;
    c.serial = 33;
    const Bytes x_cert = make_cert(c);
    c.subject = name;
    c.issuer = "x";
    c.key_tag = rogue_tag;
    c.signer_tag = x_tag;
    c.serial = 32;
    const Bytes rogue = make_cert(c);
    c.subject = "inter";
    c.issuer = name;
    c.key_tag = 2;   /* the CA's own */
    c.signer_tag = rogue_tag;
    c.serial = 31;
    f.inter = make_cert(c);
    for (Cred * cred : {f.server_cred.get(), f.client_cred.get()}) {
      cred->chain = {cred->chain[0], f.inter, rogue, x_cert};
    }
    Rx x(k, true, std::move(f));
    revb::Store st;
    st.crl(root_list({revb::serial_of(x_cert)}));
    st.crl(revb::crl("x", x_tag, {}));
    st.crl(revb::crl(name, rogue_tag, {}));
    if (indirect) {
      st.crl(revb::indirect_crl(kInterCrl, name, rogue_tag, "inter", kOtherSerial, 1, kNow - 3600, kNow + kDay));
    }
    x.checker().revocation_store = st.store;
    x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
    ASSERT_EQ(x.go(), GTLS_OK);
    const GTLS_RevocationReport r = report_of(x.checking());
    ASSERT_EQ(r.count, 5u);
    EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
    EXPECT_EQ(r.outcome[3].status, GCERT_OUTCOME_REVOKED);
    expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
  }
}

/* A revoked CA certifies the public key of the CA above it, under its name, and
 * puts that on its path, so that the path of the CRL issuer that revokes it can be
 * drawn through it. It is refused all the same, with an older answer that calls it
 * good in the store too, and so is a session made before it was revoked. */
TEST_P(RevResume, ACaCannotPutItselfOnThePathOfTheListThatRevokesIt) {
  const RevCase & k = GetParam();
  for (int which = 0; which < 16; which++) {
    const bool hard = (which & 1) != 0;
    const bool older_good = (which & 2) != 0;
    const bool loop = (which & 4) != 0;        /* on its path; otherwise among the candidates */
    const bool resumed = (which & 8) != 0;
    SCOPED_TRACE(::testing::Message() << (hard ? "hard" : "soft") << (older_good ? " answer" : "")
                                      << (loop ? " loop" : " candidate") << (resumed ? " resumed" : ""));
    const unsigned char pol_tag = 0x54, t_tag = 0x51;
    FetchPki f(std::vector<Bytes>{revb::cdp_ext({kInterCrl})});
    CertSpec c;
    c.ca = true;
    c.subject = "pol";
    c.issuer = "root";
    c.key_tag = pol_tag;
    c.signer_tag = 1;
    c.serial = 41;
    const Bytes pol = make_cert(c);
    c.issuer = "inter";
    c.signer_tag = 2;
    c.serial = 42;
    const Bytes back = make_cert(c);
    c.subject = "inter";
    c.issuer = "pol";
    c.key_tag = 2;
    c.signer_tag = pol_tag;
    c.serial = 43;
    f.inter = make_cert(c);
    const Bytes inter = f.inter;
    CertSpec s;
    s.subject = "pol";
    s.issuer = "pol";
    s.key_tag = t_tag;
    s.signer_tag = pol_tag;
    s.serial = 44;
    s.key_usage = Bytes{0x01, 0x02};   /* cRLSign */
    s.extra_exts = {revb::cdp_ext({kSignerCrl})};
    const Bytes t = make_cert(s);
    for (Cred * cred : {f.server_cred.get(), f.client_cred.get()}) {
      cred->chain = loop ? std::vector<Bytes>{cred->chain[0], inter, back, inter, pol}
                         : std::vector<Bytes>{cred->chain[0], inter, pol};
    }
    Rx x(k, true, std::move(f));
    const CrlIssuers issuers(loop ? std::vector<Bytes>{t} : std::vector<Bytes>{back, t});
    issuers.give(x.checker());
    revb::Store st;
    st.crl(root_list({}));
    st.crl(revb::crl("inter", 2, {}));
    st.crl(revb::point_crl(kSignerCrl, "pol", pol_tag, {}, kNow - 7200, kNow + kDay));
    if (older_good) {
      st.ocsp(revb::ocsp(pol, "pol", pol_tag, inter));
    }
    x.checker().revocation_store = st.store;
    x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
    const Bytes revoking = revb::crl("pol", t_tag, {revb::serial_of(inter)}, kNow - 60, kNow + kDay, 1);
    if (!resumed) {
      st.crl(revoking);
      ASSERT_EQ(x.go(), GTLS_OK);
    } else {
      st.crl(revb::crl("pol", t_tag, {}, kNow - 3600));
      ASSERT_EQ(x.go(), GTLS_OK);
      ASSERT_TRUE(x.p->connected()) << x.why();
      EXPECT_EQ(report_of(x.checking()).summary, GTLS_REVOCATION_CHECKED);
      SessionPtr held(x.session());
      st.crl(revoking);
      ASSERT_EQ(x.resume(held.s, kNow + 60), GTLS_OK);
      EXPECT_EQ(gtls_conn_resumed(x.S()), 0);
    }
    expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
    EXPECT_EQ(report_of(x.checking()).outcome[1].status, GCERT_OUTCOME_REVOKED);
  }
}

/* A revoked CA whose point names a CRL issuer certifies a key under that name and
 * answers the fetch with a list by it. The leaf below is good by that list, and the
 * CA is not. */
TEST_P(RevResume, ACaIsNotGoodByTheListOfACrlIssuerItCertified) {
  const RevCase & k = GetParam();
  for (int which = 0; which < 12; which++) {
    const bool hard = (which & 1) != 0;
    const bool fetched = (which & 2) != 0;
    const int genuine = which / 4;             /* no list; its signer unknown; a candidate */
    SCOPED_TRACE(::testing::Message() << (hard ? "hard" : "soft") << (fetched ? " fetched" : "") << " genuine " << genuine);
    const unsigned char rogue_tag = 0x52, x_tag = 0x53;
    const Separate off{true};
    FetchPki f(std::vector<Bytes>{revb::indirect_cdp_ext(kInterCrl, "crls")});
    CertSpec c;
    c.ca = true;
    c.subject = "x";
    c.issuer = "root";
    c.key_tag = x_tag;
    c.signer_tag = 1;
    c.serial = 33;
    c.extra_exts = {revb::indirect_cdp_ext(kInterCrl, "crls")};
    const Bytes x_cert = make_cert(c);
    c.extra_exts.clear();
    c.subject = "crls";
    c.issuer = "x";
    c.key_tag = rogue_tag;
    c.signer_tag = x_tag;
    c.serial = 32;
    const Bytes rogue = make_cert(c);
    c.subject = "inter";
    c.issuer = "crls";
    c.key_tag = 2;
    c.signer_tag = rogue_tag;
    c.serial = 35;
    f.inter = make_cert(c);
    for (Cred * cred : {f.server_cred.get(), f.client_cred.get()}) {
      cred->chain = {cred->chain[0], f.inter, rogue, x_cert};
    }
    Rx x(k, true, std::move(f));
    const CrlIssuers issuers({off.cert()});
    if (genuine == 2) {
      issuers.give(x.checker());
    }
    revb::Store st;
    st.crl(root_list({}));
    st.crl(revb::crl("x", x_tag, {}));
    st.crl(revb::crl("crls", rogue_tag, {}));
    if (genuine != 0) {
      st.crl(revb::indirect_crl(kInterCrl, "crls", 0x51, "root", revb::serial_of(x_cert), 1, kNow - 3600, kNow + kDay));
    }
    const Bytes own = revb::indirect_crl(kInterCrl, "crls", rogue_tag, "root", kOtherSerial, 1, kNow - 60, kNow + kDay);
    if (!fetched) {
      st.crl(own);
    }
    x.checker().revocation_store = st.store;
    x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
    x.checker().revocation_fetch = fetched && genuine != 2 ? GTLS_REVOCATION_FETCH_ON : GTLS_REVOCATION_FETCH_OFF;
    ASSERT_EQ(x.go(), GTLS_OK);
    if (genuine == 2) {
      expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
      EXPECT_EQ(report_of(x.checking()).outcome[3].status, GCERT_OUTCOME_REVOKED);
      continue;
    }
    if (fetched) {
      Fetcher get;
      get.crl[kInterCrl] = own;
      EXPECT_GE(get.fetch(x.checking()), 1u) << x.why();
      EXPECT_EQ(gtls_conn_revocation_resume(x.checking(), kNow), hard ? GTLS_ERR_CERT_UNCHECKED : GTLS_OK);
      x.run();
    }
    for (int again = 0; again < 2; again++) {
      const GTLS_RevocationReport r = report_of(x.checking());
      ASSERT_EQ(r.count, 5u);
      EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
      EXPECT_EQ(r.outcome[3].status, GCERT_OUTCOME_UNCHECKED);
      if (hard) {
        expect_failed(x.checking(), GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
      } else {
        EXPECT_TRUE(x.p->connected()) << x.why();
      }
      if (again || x.checker().revocation_fetch == GTLS_REVOCATION_FETCH_ON) {
        break;
      }
      ASSERT_EQ(x.resume(nullptr, kNow + 1), GTLS_OK);
    }
  }
}

/* The candidates take no part in the peer's own path: a chain sent without its
 * intermediate, and one whose root is not trusted, are refused with those very
 * certificates among them, as they are without. */
TEST_P(RevResume, CrlIssuersAreNeitherAnchorsNorLinksOfThePeersPath) {
  const RevCase & k = GetParam();
  CertSpec o;
  o.subject = o.issuer = "other";
  o.key_tag = o.signer_tag = 0x52;
  o.ca = true;
  const Bytes other = make_cert(o);
  for (int untrusted = 0; untrusted < 2; untrusted++) {
    for (int given = 0; given < 2; given++) {
      SCOPED_TRACE(::testing::Message() << (untrusted ? "root" : "intermediate") << (given ? " given" : ""));
      FetchPki f;
      if (!untrusted) {
        (k.server_checks ? f.client_cred : f.server_cred)->chain = {k.server_checks ? f.client : f.leaf};
      }
      Rx x(k, true, std::move(f));
      if (k.server_checks) {
        x.p->scfg.ca_hints = GTLS_CA_HINTS_NONE;   /* so that the client sends it anyway */
      }
      if (untrusted) {
        std::unique_ptr<Trust> t(new Trust({other}));
        (k.server_checks ? x.strust : x.p->trust) = std::move(t);
        if (k.server_checks) {
          x.p->scfg.trust = x.strust->store;
        }
      }
      const CrlIssuers issuers({x.pki.inter, x.pki.root});
      if (given) {
        issuers.give(x.checker());
      }
      ASSERT_EQ(x.go(), GTLS_OK);
      ASSERT_TRUE(gtls_conn_is_failed(x.checking())) << x.why();
      EXPECT_FALSE(x.p->connected());
      EXPECT_EQ(gtls_conn_failure(x.checking()), GTLS_ERR_CERT_ISSUER) << x.why();
    }
  }
}

/* Two certificates for the CRL issuer's one key, one of them expired or
 * revoked: the other's standing is the list's, in either order. */
TEST_P(RevResume, ACrlIssuersOtherCertificateDoesNotSpoilItsList) {
  const RevCase & k = GetParam();
  for (int which = 0; which < 16; which++) {
    const Separate off{(which & 1) != 0};
    const bool first = (which & 2) != 0;
    const bool expired = (which & 4) != 0;
    const bool revoked = (which & 8) != 0;
    SCOPED_TRACE(::testing::Message() << off.name() << (expired ? " expired" : " revoked") << (first ? " first" : " last")
                                      << (revoked ? ": revoked" : ": good"));
    Rx x(k, true, off.pki());
    CertSpec bad = off.spec();
    bad.serial = 32;
    if (expired) {
      bad.not_after = kNow - kDay;
    }
    const Bytes other = make_cert(bad);
    const CrlIssuers issuers(first ? std::vector<Bytes>{other, off.cert()}
                                   : std::vector<Bytes>{off.cert(), other});
    issuers.give(x.checker());
    revb::Store st;
    load_status(st, off, expired ? std::vector<Bytes>{} : std::vector<Bytes>{revb::serial_of(other)});
    st.crl(off.list(revoked ? revb::serial_of(x.checked_leaf()) : kOtherSerial));
    x.checker().revocation_store = st.store;
    x.checker().revocation_mode = GTLS_REVOCATION_HARD;
    ASSERT_EQ(x.go(), GTLS_OK);
    if (revoked) {
      expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
    } else {
      EXPECT_TRUE(x.p->connected()) << x.why();
      EXPECT_EQ(report_of(x.checking()).outcome[0].status, GCERT_OUTCOME_GOOD);
    }
  }
}

/* The revoked key of a CRL issuer does not remove what that issuer had revoked:
 * a later list it signs, loaded or fetched, takes no place in the store, and the
 * older one still refuses the leaf when the issuer's certificate has ended. */
TEST_P(RevResume, ARevokedCrlIssuersLaterListRemovesNoRevocation) {
  const RevCase & k = GetParam();
  for (int which = 0; which < 4; which++) {
    const Separate off{(which & 1) != 0};
    const bool fetched = (which & 2) != 0;
    SCOPED_TRACE(::testing::Message() << off.name() << (fetched ? " fetched" : " in the store"));
    Rx x(k, true, off.pki());
    CertSpec s = off.spec();
    s.not_after = kNow + 2 * kDay;
    const CrlIssuers issuers({make_cert(s)});
    issuers.give(x.checker());
    revb::Store st;
    load_status(st, off, {});
    const Bytes older = off.list(revb::serial_of(x.checked_leaf()), kNow - 7200);
    ASSERT_EQ(gcert_revstore_add_crl(st.store, older.data(), older.size(), GCERT_STORE_FETCHED, kNow, nullptr),
        GCERT_OK);
    x.checker().revocation_store = st.store;
    x.checker().revocation_fetch = fetched ? GTLS_REVOCATION_FETCH_ON : GTLS_REVOCATION_FETCH_OFF;
    ASSERT_EQ(x.go(), GTLS_OK);
    expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
    /* Its CA revokes the CRL issuer, whose key then signs a list without the leaf. */
    st.crl(off.status({revb::serial_of(make_cert(s))}, kNow - 3600));
    const Bytes later = off.list(kOtherSerial, kNow - 60, kNow + 5 * kDay);
    if (!fetched) {
      ASSERT_EQ(gcert_revstore_add_crl(st.store, later.data(), later.size(), GCERT_STORE_FETCHED, kNow, nullptr),
          GCERT_OK);
    }
    ASSERT_EQ(x.resume(nullptr, kNow + 1), GTLS_OK);
    if (fetched) {
      Fetcher get;
      get.crl[kInterCrl] = later;
      EXPECT_GE(get.fetch(x.checking()), 1u) << x.why();
      EXPECT_EQ(get.answered, 1u);
      EXPECT_EQ(gtls_conn_revocation_resume(x.checking(), kNow + 1), GTLS_OK);
      x.run();
    }
    EXPECT_EQ(report_of(x.checking()).outcome[0].status, GCERT_OUTCOME_UNCHECKED);
    st.crl(off.status({}, kNow + 5 * kDay / 2, kNow + 4 * kDay), kNow + 3 * kDay);
    for (int again = 0; again < 2; again++) {
      ASSERT_EQ(x.resume(nullptr, kNow + 3 * kDay + again), GTLS_OK);
      expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
      EXPECT_EQ(report_of(x.checking()).outcome[0].stale, 1);
    }
  }
}

/* The CRL issuer's own status is a depth-1 want, with the certificate that
 * issued it: the root, the leaf's own CA, or a candidate, and of candidates with
 * one name the one whose key signed it, in force first. The list fetched for it
 * settles the leaf. */
TEST_P(RevResume, ACrlIssuerOffThePathIsAWantWithItsIssuer) {
  const RevCase & k = GetParam();
  auto ca = [](unsigned char tag, unsigned serial, int64_t not_after) {
    CertSpec c;
    c.subject = "mid";
    c.issuer = "root";
    c.key_tag = tag;
    c.signer_tag = 1;
    c.ca = true;
    c.serial = serial;
    c.not_after = not_after;
    return make_cert(c);
  };
  const Bytes mid = ca(0x53, 51, kNow + 30 * kDay);
  const Bytes mid_other_key = ca(0x54, 52, kNow + 30 * kDay);
  const Bytes mid_ended = ca(0x53, 53, kNow - kDay);
  enum { kRoot, kLeafsCa, kMid, kMids };
  for (int by = kRoot; by <= kMids; by++) {
    for (int answer = 0; answer < 3; answer++) {   /* all good; the leaf revoked; the CRL issuer revoked */
      SCOPED_TRACE(::testing::Message() << "by " << by << " answer " << answer);
      const Separate off{by != kRoot};   /* and, by the root, "inter" with another key */
      Rx x(k, true, off.pki());
      CertSpec s = off.spec();
      std::vector<Bytes> give;
      Bytes issuer = x.pki.root;
      unsigned char tag = 1;
      if (by == kLeafsCa) {
        issuer = x.pki.inter;
        tag = 2;
      } else if (by != kRoot) {
        issuer = mid;
        tag = 0x53;
        give = by == kMid ? std::vector<Bytes>{mid} : std::vector<Bytes>{mid_ended, mid_other_key, mid};
      }
      s.issuer = by == kRoot ? "root" : by == kLeafsCa ? "inter" : "mid";
      s.signer_tag = tag;
      const Bytes signer = make_cert(s);
      give.insert(give.begin(), signer);
      const CrlIssuers issuers(give);
      issuers.give(x.checker());
      revb::Store st;
      if (by != kRoot) {
        st.crl(root_list({}));
      }
      st.crl(off.list(answer == 1 ? revb::serial_of(x.checked_leaf()) : kOtherSerial));
      x.checker().revocation_store = st.store;
      x.checker().revocation_mode = GTLS_REVOCATION_HARD;
      x.checker().revocation_fetch = GTLS_REVOCATION_FETCH_ON;
      if (by == kRoot) {
        x.checker().revocation_scope = GTLS_REVOCATION_SCOPE_LEAF;
      }
      ASSERT_EQ(x.go(), GTLS_OK);
      size_t ones = 0;
      for (const GTLS_RevocationWant & w : Fetcher::wants_of(x.checking())) {
        if (w.depth != 1) {
          continue;
        }
        ones++;
        EXPECT_EQ(w.position, 0u);
        EXPECT_EQ(copied(w.cert, w.cert_len), signer);
        EXPECT_EQ(copied(w.issuer, w.issuer_len), issuer);
        ASSERT_EQ(w.url_count, 1u);
        EXPECT_EQ(std::string(w.urls[0].url, w.urls[0].len), kSignerCrl);
      }
      ASSERT_EQ(ones, 1u) << x.why();
      Fetcher get;
      get.crl[kSignerCrl] = revb::crl(s.issuer, tag, answer == 2 ? std::vector<Bytes>{revb::serial_of(signer)} : std::vector<Bytes>{});
      get.fetch(x.checking());
      EXPECT_EQ(get.answered, 1u);
      const GTLS_Result r = gtls_conn_revocation_resume(x.checking(), kNow);
      EXPECT_EQ(r, answer == 0 ? GTLS_OK : answer == 1 ? GTLS_ERR_CERT_REVOKED : GTLS_ERR_CERT_UNCHECKED)
          << result_name(r);
      x.run();   /* TLS 1.2 has the server's Finished to come */
      const GTLS_RevocationReport rep = report_of(x.checking());
      EXPECT_EQ(rep.outcome[0].status, answer == 0 ? GCERT_OUTCOME_GOOD
                                           : answer == 1 ? GCERT_OUTCOME_REVOKED : GCERT_OUTCOME_UNCHECKED);
      EXPECT_EQ(rep.outcome[0].fetched_signer, GTLS_FETCH_ANSWERED);
    }
  }
}

/* A list of a CRL issuer off the path that comes by fetch decides, and is kept;
 * so is one handed in after a refusal on its older list. Without its certificate
 * neither is. */
TEST_P(RevResume, AFetchedListOfACrlIssuerOffThePathIsKept) {
  const RevCase & k = GetParam();
  for (int which = 0; which < 8; which++) {
    const Separate off{(which & 1) != 0};
    const bool given = (which & 2) != 0;
    const bool after = (which & 4) != 0;
    SCOPED_TRACE(::testing::Message() << off.name() << (given ? " given" : "") << (after ? " after a refusal" : ""));
    Rx x(k, true, off.pki());
    const CrlIssuers issuers({off.cert()});
    if (given) {
      issuers.give(x.checker());
    }
    revb::Store st;
    load_status(st, off, {});
    const size_t before = stats_of(st).entries;
    x.checker().revocation_store = st.store;
    x.checker().revocation_mode = GTLS_REVOCATION_HARD;
    const Bytes list = off.list(kOtherSerial, kNow - 60);
    if (!after) {
      x.checker().revocation_fetch = GTLS_REVOCATION_FETCH_ON;
      ASSERT_EQ(x.go(), GTLS_OK);
      Fetcher get;
      get.crl[kInterCrl] = list;
      EXPECT_EQ(get.fetch(x.checking()), 1u) << x.why();
      EXPECT_EQ(gtls_conn_revocation_resume(x.checking(), kNow), given ? GTLS_OK : GTLS_ERR_CERT_UNCHECKED);
      EXPECT_EQ(stats_of(st).entries, before + (given ? 1 : 0));
      continue;
    }
    st.crl(off.list(revb::serial_of(x.checked_leaf()), kNow - 1200, kNow - 600), kNow - 700);
    ASSERT_EQ(x.go(), GTLS_OK);
    if (!given) {
      expect_failed(x.checking(), GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
      EXPECT_TRUE(refresh_of(x.checking()).empty());
      continue;
    }
    expect_failed(x.checking(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
    ASSERT_EQ(refresh_of(x.checking()).size(), 1u);
    EXPECT_EQ(keep(x.checking(), 0, GCERT_EVIDENCE_CRL, list), 1);
    ASSERT_EQ(x.resume(nullptr, kNow + 1), GTLS_OK);
    EXPECT_TRUE(x.p->connected()) << x.why();
    EXPECT_EQ(report_of(x.checking()).outcome[0].status, GCERT_OUTCOME_GOOD);
  }
}

/* As many candidates as a context takes, beside the longest path a peer can
 * have: the check has room for both. */
TEST_P(RevResume, TheMostCrlIssuersFitBesideTheLongestPath) {
  const RevCase & k = GetParam();
  const Separate off{true};
  FetchPki f = off.pki();
  std::vector<Bytes> cas;   /* the leaf's issuer first */
  for (unsigned i = GCERT_X509_CHAIN_MAX; i > 0; i--) {
    CertSpec c;
    c.subject = i == GCERT_X509_CHAIN_MAX ? "inter" : "ca" + std::to_string(i);
    c.issuer = i == 1 ? "root" : "ca" + std::to_string(i - 1);
    c.key_tag = i == GCERT_X509_CHAIN_MAX ? 2 : static_cast<unsigned char>(0x60 + i);
    c.signer_tag = i == 1 ? 1 : static_cast<unsigned char>(0x60 + i - 1);
    c.ca = true;
    c.serial = 60 + i;
    cas.push_back(make_cert(c));
  }
  f.server_cred->chain = {f.leaf};
  f.client_cred->chain = {f.client};
  for (const Bytes & c : cas) {
    f.server_cred->chain.push_back(c);
    f.client_cred->chain.push_back(c);
  }
  Rx x(k, true, std::move(f));
  std::vector<Bytes> give;
  for (unsigned i = 0; i < 14; i++) {
    CertSpec c = off.spec();
    c.subject = "unused" + std::to_string(i);
    c.serial = 90 + i;
    give.push_back(make_cert(c));
  }
  give.push_back(off.cert());
  revb::Store st;
  st.crl(root_list({}));
  st.crl(off.list(kOtherSerial));
  x.checker().revocation_store = st.store;
  x.checker().revocation_mode = GTLS_REVOCATION_HARD;
  x.checker().revocation_scope = GTLS_REVOCATION_SCOPE_LEAF;
  const CrlIssuers most(give);
  most.give(x.checker());
  x.p->climits.max_certificates = x.p->slimits.max_certificates = GTLS_PEER_CHAIN_MAX;
  ASSERT_EQ(x.go(), GTLS_OK);
  EXPECT_TRUE(x.p->connected()) << x.why();
  EXPECT_EQ(report_of(x.checking()).count, GCERT_X509_CHAIN_MAX + 2u);
  EXPECT_EQ(report_of(x.checking()).outcome[0].status, GCERT_OUTCOME_GOOD);
}

/* ========================================== another configuration */

/* A session made under one revocation configuration is passed over under
 * any other: soft to hard, the scope, the recheck interval, fetching, a
 * policy field, no check to a check and back. The same configuration in a
 * new context resumes (the control). */
TEST_P(RevResume, ASessionMadeUnderOneRevocationConfigurationDoesNotResumeUnderAnother) {
  const RevCase & k = GetParam();
  GCERT_RevocationPolicy pol;
  std::memset(&pol, 0, sizeof pol);
  pol.max_age = 86400;
  /* Two local responders (they need answer nothing here: the store decides). */
  CertSpec rs;
  rs.subject = "local";
  rs.issuer = "inter";
  rs.key_tag = 0x4a;
  rs.signer_tag = 2;
  revb::Cert local_a(make_cert(rs));
  rs.key_tag = 0x4c;
  revb::Cert local_b(make_cert(rs));
  const GCERT_OcspLocalResponder resp_a[] = {{&local_a.x, nullptr}};
  const GCERT_OcspLocalResponder resp_b[] = {{&local_b.x, nullptr}};
  const CrlIssuers list_a({local_a.der});
  const CrlIssuers list_b({local_b.der});
  GCERT_Limits glim;
  std::memset(&glim, 0, sizeof glim);
  using Edit = std::function<void(Rx &)>;
  struct Change {
    const char * what;
    bool before_configured;
    Edit edit;
    bool resumes;
    Edit before = nullptr;
  };
  const std::vector<Change> changes = {
      {"the same", true, [](Rx &) {}, true},
      {"soft to hard", true, [](Rx & x) { x.checker().revocation_mode = GTLS_REVOCATION_HARD; }, false},
      {"path to leaf scope", true, [](Rx & x) { x.checker().revocation_scope = GTLS_REVOCATION_SCOPE_LEAF; }, false},
      {"another recheck", true, [](Rx & x) { x.checker().revocation_recheck = 1800; }, false},
      {"the default recheck spelled out", true,
          [](Rx & x) { x.checker().revocation_recheck = GTLS_REVOCATION_RECHECK_DEFAULT; }, true},
      {"fetching", true, [](Rx & x) { x.checker().revocation_fetch = GTLS_REVOCATION_FETCH_ON; }, false},
      {"fetching with a nonce", true, [](Rx & x) { x.checker().revocation_fetch = GTLS_REVOCATION_FETCH_NONCE; }, false,
          [](Rx & x) { x.checker().revocation_fetch = GTLS_REVOCATION_FETCH_ON; }},
      {"a policy field", true, [&pol](Rx & x) { x.checker().revocation_policy = &pol; }, false},
      {"a local responder added", true,
          [&resp_a](Rx & x) {
            x.checker().revocation_responders = resp_a;
            x.checker().revocation_responder_count = 1;
          },
          false},
      {"a local responder swapped", true,
          [&resp_b](Rx & x) {
            x.checker().revocation_responders = resp_b;
            x.checker().revocation_responder_count = 1;
          },
          false,
          [&resp_a](Rx & x) {
            x.checker().revocation_responders = resp_a;
            x.checker().revocation_responder_count = 1;
          }},
      {"a CRL issuer certificate added", true, [&list_a](Rx & x) { list_a.give(x.checker()); }, false},
      {"a CRL issuer certificate swapped", true, [&list_b](Rx & x) { list_b.give(x.checker()); }, false,
          [&list_a](Rx & x) { list_a.give(x.checker()); }},
      {"the same CRL issuer certificate", true, [](Rx &) {}, true,
          [&list_a](Rx & x) { list_a.give(x.checker()); }},
      {"certificate limits given", true, [&glim](Rx & x) { x.checker().revocation_limits = &glim; }, false},
      {"another check budget", true,
          [](Rx & x) { x.checker_limits().max_revocation_checks = x.checker_limits().max_revocation_checks - 1; }, false},
      {"another largest staple", true,
          [](Rx & x) { x.checker_limits().max_status_response_bytes = x.checker_limits().max_status_response_bytes / 2; },
          false},
      {"another bound on fetched answers", true,
          [](Rx & x) {
            x.checker_limits().max_revocation_answer_bytes = x.checker_limits().max_revocation_answer_bytes / 2;
          },
          false},
      {"no check before", false, [](Rx &) {}, false},
      {"no check after", true, [](Rx & x) { x.checker().revocation_store = nullptr; }, false},
      {"no check either time", false, [](Rx & x) { x.checker().revocation_store = nullptr; }, true},
  };
  for (const Change & ch : changes) {
    SCOPED_TRACE(ch.what);
    GTLS_Session * made = nullptr;
    {
      Rx first(k, ch.before_configured);
      if (ch.before) {
        ch.before(first);
      }
      ASSERT_EQ(first.go(), GTLS_OK);
      ASSERT_TRUE(first.p->connected()) << first.why();
      made = first.session();
    }
    SessionPtr s(made);
    ASSERT_NE(s.s, nullptr);
    Rx second(k);
    if (ch.before) {
      ch.before(second);
    }
    ch.edit(second);
    second.p->offer = s.s;
    second.p->now = kNow + 60;
    ASSERT_EQ(second.go(), GTLS_OK);
    EXPECT_TRUE(second.p->connected()) << second.why();
    EXPECT_EQ(gtls_conn_resumed(second.S()), ch.resumes ? 1 : 0);
    if (!k.server_checks) {
      EXPECT_EQ(second.offered(), ch.resumes) << "the client passes it over itself";
    }
  }
}

/* ================================================ the server's notAfter */

/* A client offers no session past the earliest notAfter of the server's
 * path (the notAfter itself is inside), whether or not it checks
 * revocation; the full handshake that follows refuses the expired leaf. */
TEST_P(RevResume, AClientDoesNotOfferASessionPastTheServersNotAfter) {
  const RevCase & k = GetParam();
  const int64_t end = kNow + 3 * 3600;
  for (int configured = 0; configured < 2; configured++) {
    SCOPED_TRACE(configured);
    revb::Store late;
    late.crl(revb::crl("inter", 2, {}, kNow - 3600, kNow + kDay));
    late.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
    Rx x(k, configured != 0, FetchPki({revb::aia_ext({kOcspUrl}), revb::cdp_ext({kInterCrl})}, end));
    if (configured) {
      /* Evidence fresh past the notAfter, so that only the notAfter ends the session. */
      x.checker().revocation_store = late.store;
    }
    ASSERT_EQ(x.go(), GTLS_OK);
    ASSERT_TRUE(x.p->connected()) << x.why();
    SessionPtr s(x.session());
    EXPECT_EQ(info_of(s.s).server_not_after, end);
    ASSERT_EQ(x.resume(s.s, end), GTLS_OK);
    EXPECT_TRUE(x.offered());
    EXPECT_EQ(gtls_conn_resumed(x.C()), 1) << x.why();
    ASSERT_EQ(x.resume(s.s, end + 1), GTLS_OK);
    EXPECT_FALSE(x.offered()) << "one second past it";
    EXPECT_EQ(gtls_conn_resumed(x.C()), 0);
    expect_failed(x.C(), GTLS_ERR_CERT_EXPIRED, GTLS_ALERT_CERTIFICATE_EXPIRED);
  }
}

/* A client that has validated the server's path but cannot read its earliest
 * notAfter (as when a certificate on it no longer parses) keeps no session,
 * which would otherwise be offered past it, with a revocation check or
 * without, and says so; the handshake itself is not failed. */
TEST_P(RevResume, AClientThatCannotReadTheServersNotAfterKeepsNoSession) {
  const RevCase & k = GetParam();
  if (k.server_checks) {
    GTEST_SKIP() << "the client's own sessions";
  }
  for (int configured = 0; configured < 2; configured++) {
    for (int seam = 0; seam < 2; seam++) {
      SCOPED_TRACE(::testing::Message() << "configured " << configured << ", notAfter unread " << seam);
      Rx x(k, configured != 0);
      ASSERT_EQ(x.p->build(), GTLS_OK);
      x.C()->seam_no_not_after = seam;
      x.run();
      ASSERT_TRUE(x.p->connected()) << x.why();
      EXPECT_EQ(x.C()->peer_has_path, 1) << "a real path";
      EXPECT_EQ(x.C()->peer_not_after_known, seam ? 0 : 1) << "the seam took";
      EXPECT_EQ(gtls_conn_session_count(x.C()) != 0, seam == 0);
      EXPECT_EQ(gtls_conn_ticket_withheld(x.C()), seam);
    }
  }
}

/* A client with no revocation setting still judges the server's staple. When
 * the staple decided the leaf, the session is held to it: the bound is the
 * earliest of the staple's expiry (its nextUpdate and the clock skew) and the
 * check's time plus the default recheck (the intermediate went unchecked),
 * the leaf and intermediate are identified, and past the bound the session
 * is not offered. Without a staple nothing is sealed and the session resumes
 * as before, later than any bound would have allowed (the control). */
TEST_P(RevResume, AStapleHoldsTheSessionOfAClientWithNoRevocationSetting) {
  const RevCase & k = GetParam();
  if (k.server_checks) {
    GTEST_SKIP() << "the client checks the server's staple";
  }
  const int64_t next = kNow + 1800;
  for (int stapled = 0; stapled < 2; stapled++) {
    SCOPED_TRACE(stapled ? "a staple" : "no staple");
    GTLS_StatusStore * ss = nullptr;
    ASSERT_EQ(gtls_status_store_new(nullptr, &ss), GTLS_OK);
    std::unique_ptr<GTLS_StatusStore, void (*)(GTLS_StatusStore *)> hold(ss, gtls_status_store_free);
    Rx x(k, false);
    if (stapled) {
      const Bytes staple = revb::ocsp(x.pki.inter, "inter", 2, x.pki.leaf, GCERT_OCSP_GOOD, kNow - 3600, next);
      ASSERT_EQ(gtls_status_store_set(ss, x.pki.leaf.data(), x.pki.leaf.size(), x.pki.inter.data(),
                    x.pki.inter.size(), staple.data(), staple.size(), nullptr, kNow, nullptr),
          GTLS_OK);
      x.p->scfg.status_store = ss;
    }
    ASSERT_EQ(x.go(), GTLS_OK);
    ASSERT_TRUE(x.p->connected()) << x.why();
    GTLS_RevocationReport r = report_of(x.C());
    EXPECT_EQ(r.outcome[0].source, stapled ? GCERT_SOURCE_STAPLE : GCERT_SOURCE_NONE);
    SessionPtr s(x.session());
    ASSERT_NE(s.s, nullptr);
    const GTLS_SessionInfo i = info_of(s.s);
    EXPECT_EQ(i.revocation_sealed, stapled);
    if (!stapled) {
      EXPECT_EQ(i.revocation_bound, INT64_MAX);
      ASSERT_EQ(x.resume(s.s, kNow + 3 * 3600), GTLS_OK);
      EXPECT_TRUE(x.offered()) << "nothing to hold it to";
      EXPECT_EQ(gtls_conn_resumed(x.C()), 1) << x.why();
      continue;
    }
    const int64_t bound = next + kSkew;
    EXPECT_EQ(i.revocation_bound, bound) << "the staple's expiry, before the recheck's";
    EXPECT_EQ(s.s->rev_id_count, 2u);
    ASSERT_EQ(x.resume(s.s, bound), GTLS_OK);
    EXPECT_TRUE(x.offered());
    EXPECT_EQ(gtls_conn_resumed(x.C()), 1) << x.why();
    ASSERT_EQ(x.resume(s.s, bound + 1), GTLS_OK);
    EXPECT_FALSE(x.offered()) << "past the staple's expiry";
    EXPECT_EQ(gtls_conn_resumed(x.C()), 0);
    EXPECT_TRUE(x.p->connected()) << x.why();
  }
}

/* A server holds the recheck interval to its ticket lifetime (an unchecked
 * leaf bounds the ticket at the check's time plus the lifetime when that is
 * shorter); and its fingerprint covers the interval as configured, so a
 * ticket made under one ticket lifetime resumes under another that clamps
 * the same interval differently. */
TEST_P(RevResume, TheRecheckIsHeldToTheTicketLifetimeAndTheClampIsNotFingerprinted) {
  const RevCase & k = GetParam();
  if (!k.server_checks) {
    GTEST_SKIP() << "a server's ticket lifetime";
  }
  {
    revb::Store only_root;
    only_root.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
    Rx x(k);
    x.checker().revocation_store = only_root.store;
    x.p->scfg.ticket_lifetime = 1200;
    ASSERT_EQ(x.go(), GTLS_OK);
    ASSERT_TRUE(x.p->connected()) << x.why();
    EXPECT_EQ(x.S()->rev_bound, kNow + 1200) << "the default hour, clamped to the lifetime";
  }
  GTLS_Session * made = nullptr;
  {
    Rx first(k);
    first.p->scfg.revocation_recheck = 100000;
    ASSERT_EQ(first.go(), GTLS_OK);
    ASSERT_TRUE(first.p->connected()) << first.why();
    made = first.session();
  }
  SessionPtr s(made);
  ASSERT_NE(s.s, nullptr);
  for (uint32_t lifetime : {static_cast<uint32_t>(GTLS_TICKET_LIFETIME_MAX), 50000u}) {
    SCOPED_TRACE(lifetime);
    Rx second(k);
    second.p->scfg.revocation_recheck = 100000;
    second.p->scfg.ticket_lifetime = lifetime;
    second.p->offer = s.s;
    second.p->now = kNow + 60;
    ASSERT_EQ(second.go(), GTLS_OK);
    EXPECT_TRUE(second.p->connected()) << second.why();
    EXPECT_EQ(gtls_conn_resumed(second.S()), 1) << "the same configuration, clamped or not";
  }
}

/* ============================================ what cannot be sealed */

/* The identifiers count against the ticket bound: under a configured check
 * an identity ticket is longer by the bound, the count and 105 octets per
 * identifier, and one that does not fit is withheld whole (1.3: none sent;
 * 1.2: the empty ticket the acknowledgement promised). */
TEST_P(RevResume, IdentifiersThatDoNotFitWithholdTheTicketWhole) {
  const RevCase & k = GetParam();
  if (!k.server_checks) {
    GTEST_SKIP() << "a client's session has no bound to fit";
  }
  size_t plain = 0, sealed = 0;
  for (int configured = 0; configured < 2; configured++) {
    Rx probe(k, configured != 0);
    ASSERT_EQ(probe.go(), GTLS_OK);
    ASSERT_TRUE(probe.p->connected()) << probe.why();
    SessionPtr s(probe.session());
    (configured ? sealed : plain) = s.s->ticket_len;
  }
  EXPECT_EQ(sealed - plain, 8u + 1u + 2u * GTLS_REV_ID_LEN) << "the bound, the count, two identifiers";
  for (size_t cap : {sealed, sealed - 1}) {
    SCOPED_TRACE(cap);
    Rx x(k);
    ASSERT_EQ(x.p->build(), GTLS_OK);
    x.S()->limits.max_ticket_bytes = static_cast<uint32_t>(cap);
    x.run();
    ASSERT_TRUE(x.p->connected()) << x.why() << ": withholding fails nothing";
    EXPECT_EQ(gtls_conn_ticket_withheld(x.S()), cap == sealed ? 0 : 1);
    EXPECT_EQ(gtls_conn_session_count(x.C()) != 0, cap == sealed);
    if (cap != sealed && k.way == Way::Tls12) {
      EXPECT_EQ(x.S()->ticket12_acked, 1) << "the acknowledgement's promise kept with an empty ticket";
    }
  }
}

/* A path with a certificate that cannot be identified (no certificate this
 * library parses can be one, since a serial past 20 octets is refused
 * before it, so the flag is set by hand) leaves nothing resumable: a
 * server issues no ticket, a client keeps no session, and each says so. */
TEST(RevResumeUnidentified, NothingResumableIsMadeAndEachEndSaysSo) {
  /* The server: TLS 1.3 tickets are issued after the client's Finished, so they are asked for again. */
  {
    Rx x(kCases[3]);
    ASSERT_EQ(x.go(), GTLS_OK);
    ASSERT_TRUE(x.p->connected()) << x.why();
    const size_t had = gtls_conn_session_count(x.C());
    ASSERT_GE(had, 1u);
    ASSERT_EQ(gtls_server_issue_tickets(x.S(), x.p->now), GTLS_OK);
    x.run();
    EXPECT_GT(gtls_conn_session_count(x.C()), had) << "the control";
    x.S()->rev_unidentified = 1;
    const size_t now_had = gtls_conn_session_count(x.C());
    ASSERT_EQ(gtls_server_issue_tickets(x.S(), x.p->now), GTLS_OK);
    x.run();
    EXPECT_EQ(gtls_conn_session_count(x.C()), now_had);
    EXPECT_EQ(gtls_conn_ticket_withheld(x.S()), 1);
    EXPECT_FALSE(gtls_conn_is_failed(x.S()));
  }
  /* The client, both versions: the flag set once its check has run, before the session comes. */
  for (const RevCase & k : {kCases[0], kCases[2]}) {
    for (int flag = 0; flag < 2; flag++) {
      SCOPED_TRACE(::testing::Message() << k.name << " " << flag);
      Rx x(k);
      ASSERT_EQ(x.p->build(), GTLS_OK);
      x.p->carry(x.p->c, x.p->s, 0);
      x.p->carry(x.p->s, x.p->c, 0);
      ASSERT_TRUE(x.C()->rev_ready) << "the client's check has run";
      if (flag) {
        x.C()->rev_unidentified = 1;
      }
      x.run();
      ASSERT_TRUE(x.p->connected()) << x.why();
      EXPECT_EQ(gtls_conn_session_count(x.C()) != 0, flag == 0);
      EXPECT_EQ(gtls_conn_ticket_withheld(x.C()), flag);
    }
  }
}

/* A context whose check is configured resumes only what sealed a revocation
 * under it. A session that carries this context's fingerprint but no
 * revocation (put together by hand: every session such a context makes seals
 * one) is not offered; the same session as made is (the control). The
 * fingerprint alone cannot tell them apart. */
TEST(RevResumeUnsealed, AConfiguredClientDoesNotOfferASessionThatSealedNoRevocation) {
  for (int strip = 0; strip < 2; strip++) {
    SCOPED_TRACE(strip ? "the revocation taken out" : "as made");
    Rx x(kCases[0]);
    ASSERT_EQ(x.go(), GTLS_OK);
    ASSERT_TRUE(x.p->connected()) << x.why();
    SessionPtr s(x.session());
    ASSERT_NE(s.s, nullptr);
    ASSERT_EQ(s.s->rev, 1);
    if (strip) {
      s.s->rev = 0;
      s.s->rev_bound = 0;
      s.s->rev_id_count = 0;
      std::memset(s.s->rev_ids, 0, sizeof s.s->rev_ids);
    }
    ASSERT_EQ(x.resume(s.s, kNow + 60), GTLS_OK);
    EXPECT_EQ(x.offered(), strip == 0);
    EXPECT_EQ(gtls_conn_resumed(x.C()), strip == 0 ? 1 : 0);
  }
}

/* A CRL issuer that a list fetched for another certificate revokes says good of
 * nothing through the list the store already had of it, in that handshake. */
TEST_P(RevResume, AFetchedRevocationOfACrlIssuerUndoesTheStoresGoodAtOnce) {
  const RevCase & k = GetParam();
  for (int hard = 0; hard < 2; hard++) {
    for (int revoked = 0; revoked < 2; revoked++) {
      SCOPED_TRACE(::testing::Message() << "hard " << hard << " revoked " << revoked);
      const Separate off{true};
      const CrlIssuers issuers({off.cert()});
      revb::Store st;   /* the CRL issuer's list and status; nothing of the intermediate */
      st.crl(off.list(kOtherSerial));
      st.crl(revb::point_crl(kSignerCrl, "root", 1, {}, kNow - 7200, kNow + kDay));
      Rx first(k, true, off.pki());
      issuers.give(first.checker());
      first.checker().revocation_store = st.store;
      ASSERT_EQ(first.go(), GTLS_OK);
      ASSERT_TRUE(first.p->connected()) << first.why();
      ASSERT_EQ(report_of(first.checking()).outcome[0].status, GCERT_OUTCOME_GOOD);
      ASSERT_EQ(report_of(first.checking()).outcome[1].status, GCERT_OUTCOME_UNCHECKED);

      Rx x(k, true, off.pki());
      issuers.give(x.checker());
      x.checker().revocation_store = st.store;
      x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
      x.checker().revocation_fetch = GTLS_REVOCATION_FETCH_ON;
      ASSERT_EQ(x.go(), GTLS_OK);
      std::vector<GTLS_RevocationWant> w = Fetcher::wants_of(x.checking());
      ASSERT_EQ(w.size(), 1u) << x.why();
      ASSERT_EQ(w[0].position, 1u);
      Fetcher get;
      get.crl[kRootCrl] = root_list(revoked ? std::vector<Bytes>{revb::serial_of(off.cert())}
                                            : std::vector<Bytes>{});
      get.fetch(x.checking());
      EXPECT_EQ(get.answered, 1u);
      const GTLS_Result r = gtls_conn_revocation_resume(x.checking(), kNow);
      x.run();
      const GTLS_RevocationReport rep = report_of(x.checking());
      EXPECT_EQ(rep.outcome[0].status, revoked ? GCERT_OUTCOME_UNCHECKED : GCERT_OUTCOME_GOOD);
      EXPECT_EQ(rep.outcome[1].status, GCERT_OUTCOME_GOOD);
      if (revoked && hard) {
        EXPECT_EQ(r, GTLS_ERR_CERT_UNCHECKED) << result_name(r);
      } else {
        EXPECT_EQ(r, GTLS_OK) << result_name(r);
        EXPECT_TRUE(x.p->connected()) << x.why();
      }
    }
  }
}

/* A server that staples an answer its leaf's own key signed has stapled
 * nothing: the CRL still decides, stored or fetched, and a must-staple leaf is
 * one without a staple. A revocation so signed refuses. */
TEST_P(RevResume, AStapleThatAnswersForItsOwnKeyIsNoStaple) {
  const RevCase & k = GetParam();
  if (k.server_checks) {
    return;   /* a client staples only after the handshake; the check is one */
  }
  enum Crl { kNothing, kStoredRevoked, kFetchedRevoked, kFetchedClean };
  for (int must = 0; must < 2; must++) {
    for (unsigned status : {GCERT_OCSP_GOOD, GCERT_OCSP_REVOKED}) {
      for (int hard = 0; hard < 2; hard++) {
        for (Crl crl : {kNothing, kStoredRevoked, kFetchedRevoked, kFetchedClean}) {
          SCOPED_TRACE(::testing::Message() << "must " << must << " status " << status << " hard "
              << hard << " crl " << crl);
          Rx x(k, true, self_answering(must ? std::vector<Bytes>{revb::must_staple_ext()}
                                            : std::vector<Bytes>{}));
          const Bytes staple = own_answer(x.pki.inter, x.pki.leaf, status);
          /* The server's store takes it, told that its leaf is a responder. */
          Staples ss;
          const revb::Cert leaf(x.pki.leaf);
          GCERT_OcspLocalResponder local = {&leaf.x, nullptr};
          GTLS_StatusPolicy pol;
          std::memset(&pol, 0, sizeof pol);
          pol.local_responders = &local;
          pol.local_count = 1;
          ASSERT_EQ(gtls_status_store_set(ss.s, x.pki.leaf.data(), x.pki.leaf.size(), x.pki.inter.data(),
                        x.pki.inter.size(), staple.data(), staple.size(), &pol, kNow, nullptr),
              GTLS_OK);
          x.p->scfg.status_store = ss.s;
          revb::Store st;
          st.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
          const Bytes revoking = revb::crl("inter", 2, {revb::serial_of(x.pki.leaf)});
          if (crl == kStoredRevoked) {
            st.crl(revoking);
          }
          x.checker().revocation_store = st.store;
          x.checker().revocation_mode = hard ? GTLS_REVOCATION_HARD : GTLS_REVOCATION_SOFT;
          const bool fetching = crl == kFetchedRevoked || crl == kFetchedClean;
          x.checker().revocation_fetch = fetching ? GTLS_REVOCATION_FETCH_ON : GTLS_REVOCATION_FETCH_OFF;
          ASSERT_EQ(x.go(), GTLS_OK);
          GTLS_Result want = GTLS_OK;
          if (status == GCERT_OCSP_REVOKED || crl == kStoredRevoked) {
            want = GTLS_ERR_CERT_REVOKED;
          } else if (must) {
            want = GTLS_ERR_CERT_STATUS;
          } else if (crl == kFetchedRevoked) {
            want = GTLS_ERR_CERT_REVOKED;
          } else if (crl == kNothing && hard) {
            want = GTLS_ERR_CERT_UNCHECKED;
          }
          if (fetching && status == GCERT_OCSP_GOOD && !must) {
            ASSERT_EQ(Fetcher::wanted(x.C()), 1u) << x.why();
            Fetcher get;
            get.crl[kInterCrl] = crl == kFetchedRevoked ? revoking : revb::crl("inter", 2, {});
            get.fetch(x.C());
            EXPECT_EQ(get.answered, 1u);
            EXPECT_EQ(gtls_conn_revocation_resume(x.C(), kNow), want);
            x.run();
          }
          EXPECT_EQ(Fetcher::wanted(x.C()), 0u);
          const GTLS_RevocationReport rep = report_of(x.C());
          EXPECT_EQ(rep.outcome[0].stapled, 1);
          EXPECT_EQ(rep.outcome[0].bad_staple, 0);
          if (want == GTLS_OK) {
            ASSERT_TRUE(x.p->connected()) << x.why();
            EXPECT_EQ(rep.outcome[0].status,
                crl == kFetchedClean ? GCERT_OUTCOME_GOOD : GCERT_OUTCOME_UNCHECKED);
          } else {
            EXPECT_EQ(gtls_conn_failure(x.C()), want) << x.why();
          }
        }
      }
    }
  }
}

INSTANTIATE_TEST_SUITE_P(Both, RevResume, ::testing::ValuesIn(kCases),
    [](const ::testing::TestParamInfo<RevCase> & i) { return std::string(i.param.name); });

/* ==================================== post-handshake authentication */

namespace {

/**
 * A TLS 1.3 stream pair, both ends configured for post-handshake
 * authentication; the server asks for nothing in the handshake, anchors the
 * client at FetchPki's root, holds ticket keys and a revocation store (empty
 * unless the test loads it) and counts its policy's calls.
 */
struct PhaRx {
  FetchPki pki;
  revb::Store store;
  Fetcher f;
  Policy policy;
  Trust strust{{pki.root}};
  ClientIds cids;
  Pair p{*pki.server_cred};

  PhaRx() {
    p.ccfg.post_handshake_auth = 1;
    p.scfg.post_handshake_auth = 1;
    p.scfg.trust = strust.store;
    p.scfg.revocation_store = store.store;
    p.scfg.peer_policy = Policy::fn;
    p.scfg.peer_policy_user = &policy;
    p.scfg.ticket_count = 1;
    p.scfg.ticket_lifetime = GTLS_TICKET_LIFETIME_MAX;
    p.keys = {tkey(1)};
    p.keys[0].not_after = kNow + 30 * kDay;
    cids.list(p.ccfg, {pki.client_cred.get()});
    serve(f, pki);
  }
  GTLS_Conn * C() const { return p.c.conn; }
  GTLS_Conn * S() const { return p.s.conn; }
  void connect() {
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    ASSERT_TRUE(p.connected()) << why();
  }
  /** Ask, and carry the request and the answer. */
  void ask(GTLS_ClientAuthMode mode = GTLS_CLIENT_AUTH_REQUIRE) {
    ASSERT_EQ(gtls_conn_request_client_auth(S(), mode), GTLS_OK);
    p.run();
  }
  std::string why() const {
    return std::string("client: ") + result_name(gtls_conn_failure(C())) + "/" +
        std::to_string(gtls_conn_alert(C())) + ", server: " + result_name(gtls_conn_failure(S())) + "/" +
        std::to_string(gtls_conn_alert(S()));
  }
};

}  // namespace

/* The request carries status_request, as the handshake's does; a chain the
 * store finds good is reported with its outcomes once its check and the
 * policy have passed, and a ticket issued after it seals its bound and
 * identifiers, so that it resumes as the client up to the bound and not
 * past it. */
TEST(PhaRevocation, AChainTheStoreFindsGoodIsReportedAndItsTicketsCarryTheBound) {
  PhaRx x;
  load_good(x.store);
  x.connect();
  EXPECT_EQ(report_of(x.S()).summary, GTLS_REVOCATION_NOT_RUN) << "no chain in the handshake";
  const size_t had = gtls_conn_session_count(x.C());
  x.ask();
  ASSERT_TRUE(x.p.connected()) << x.why();
  EXPECT_EQ(status_of(x.S()), GTLS_CLIENT_AUTH_AUTHENTICATED);
  EXPECT_EQ(x.policy.calls, 1);
  EXPECT_EQ(x.policy.seen.post_handshake, 1);
  EXPECT_EQ(x.policy.revocation_summary, GTLS_REVOCATION_CHECKED) << "the policy sees the verdict";
  GTLS_RevocationReport r = report_of(x.S());
  EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
  ASSERT_EQ(r.count, 3u);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STORE);
  EXPECT_EQ(peer_leaf(x.S()), x.pki.client);
  ASSERT_GT(gtls_conn_session_count(x.C()), had) << "a ticket after the authentication";
  GTLS_Session * s = nullptr;
  ASSERT_EQ(gtls_conn_session(x.C(), gtls_conn_session_count(x.C()) - 1, &s), GTLS_OK);
  SessionPtr held(s);
  for (int64_t at : {kBound, kBound + 1}) {
    SCOPED_TRACE(at);
    x.p.now = at;
    ASSERT_EQ(x.p.again(s, at), GTLS_OK);
    x.p.run();
    ASSERT_TRUE(x.p.connected()) << x.why();
    EXPECT_EQ(gtls_conn_resumed(x.S()), at == kBound ? 1 : 0);
    EXPECT_EQ(status_of(x.S()), at == kBound ? GTLS_CLIENT_AUTH_AUTHENTICATED : GTLS_CLIENT_AUTH_NOT_REQUESTED);
  }
}

/* A revoked chain fails the connection with certificate_revoked; one under
 * hard fail with no evidence (fetching off), with certificate_unknown. The
 * identity is never reported. */
TEST(PhaRevocation, ARevokedOrHardUncheckedChainFailsTheConnection) {
  for (int hard = 0; hard < 2; hard++) {
    SCOPED_TRACE(hard ? "hard, no evidence" : "revoked");
    PhaRx x;
    if (hard) {
      x.p.scfg.revocation_mode = GTLS_REVOCATION_HARD;
    } else {
      x.store.crl(revb::crl("inter", 2, {revb::serial_of(x.pki.client)}));
      x.store.crl(revb::crl("root", 1, {}));
    }
    x.connect();
    x.ask();
    if (hard) {
      expect_failed(x.S(), GTLS_ERR_CERT_UNCHECKED, GTLS_ALERT_CERTIFICATE_UNKNOWN);
    } else {
      expect_failed(x.S(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
    }
    EXPECT_EQ(gtls_conn_peer_alert(x.C()), hard ? GTLS_ALERT_CERTIFICATE_UNKNOWN : GTLS_ALERT_CERTIFICATE_REVOKED);
    EXPECT_EQ(status_of(x.S()), GTLS_CLIENT_AUTH_REFUSED);
    EXPECT_EQ(x.policy.calls, 0) << "the policy runs after the check";
    EXPECT_EQ(report_of(x.S()).summary, hard ? GTLS_REVOCATION_PARTLY : GTLS_REVOCATION_CHECKED);
  }
}

/* The client staples its leaf's response from its status store when the
 * request asks: a good one decides the leaf under hard fail with nothing in
 * the server's store for it; an unsatisfactory one (signed by a responder
 * the server does not trust) fails the connection with bad_certificate. */
TEST(PhaRevocation, TheClientStaplesAndTheServerJudgesTheStaple) {
  for (int bad = 0; bad < 2; bad++) {
    SCOPED_TRACE(bad ? "an unsatisfactory staple" : "a good staple");
    PhaRx x;
    x.p.scfg.revocation_mode = GTLS_REVOCATION_HARD;
    x.store.crl(revb::crl("root", 1, {}));   /* the intermediate; the leaf has only its staple */
    Staples cs;
    Bytes staple;
    std::unique_ptr<revb::Cert> responder;
    GCERT_OcspLocalResponder local;
    GTLS_StatusPolicy pol;
    std::memset(&pol, 0, sizeof pol);
    if (bad) {
      CertSpec rs;
      rs.subject = "local";
      rs.issuer = "inter";
      rs.key_tag = 0x4a;
      rs.signer_tag = 0x4b;   /* not the intermediate's key: the server cannot verify it */
      responder.reset(new revb::Cert(make_cert(rs)));
      local = {&responder->x, nullptr};
      pol.local_responders = &local;
      pol.local_count = 1;
      revb::Response resp;
      resp.responder_name = "local";
      resp.signer_tag = 0x4a;
      resp.singles.push_back(revb::single_for(x.pki.inter, x.pki.client));
      resp.singles.back().this_update = kNow - 3600;
      resp.singles.back().next_update = kNow + kDay;
      resp.singles.back().has_next = true;
      resp.produced_at = kNow - 3500;
      staple = revb::build(resp);
    } else {
      staple = revb::ocsp(x.pki.inter, "inter", 2, x.pki.client);
    }
    ASSERT_EQ(gtls_status_store_set(cs.s, x.pki.client.data(), x.pki.client.size(), x.pki.inter.data(),
                  x.pki.inter.size(), staple.data(), staple.size(), bad ? &pol : nullptr, kNow, nullptr),
        GTLS_OK);
    x.p.ccfg.status_store = cs.s;
    x.connect();
    GTLS_StapleReport before;
    ASSERT_EQ(gtls_conn_staple_report(x.C(), &before), GTLS_OK);
    EXPECT_EQ(before.count, 0u) << "the handshake asked for no certificate";
    x.ask();
    if (bad) {
      expect_failed(x.S(), GTLS_ERR_CERT_STATUS, GTLS_ALERT_BAD_CERTIFICATE);
      EXPECT_EQ(report_of(x.S()).summary, GTLS_REVOCATION_BAD_STAPLE);
      EXPECT_EQ(status_of(x.S()), GTLS_CLIENT_AUTH_REFUSED);
      continue;
    }
    ASSERT_TRUE(x.p.connected()) << x.why();
    EXPECT_EQ(status_of(x.S()), GTLS_CLIENT_AUTH_AUTHENTICATED);
    GTLS_RevocationReport r = report_of(x.S());
    EXPECT_EQ(r.summary, GTLS_REVOCATION_CHECKED);
    EXPECT_EQ(r.outcome[0].stapled, 1);
    EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STAPLE);
    /* The client's report is its answer's now. */
    GTLS_StapleReport after;
    ASSERT_EQ(gtls_conn_staple_report(x.C(), &after), GTLS_OK);
    EXPECT_EQ(after.count, 2u);
    EXPECT_EQ(after.asked, 1);
    EXPECT_EQ(after.entry[0].outcome, GTLS_STAPLE_SENT);
    EXPECT_EQ(after.entry[1].outcome, GTLS_STAPLE_NONE_HELD);
  }
}

namespace {

/** @p msg, a handshake CertificateRequest with an empty context, without its extension of @p type. */
Bytes without_extension(const Bytes & msg, unsigned type) {
  EXPECT_GE(msg.size(), 7u);
  EXPECT_EQ(msg[4], 0u) << "an empty context";
  Bytes exts;
  size_t at = 7;
  while (at + 4 <= msg.size()) {
    const unsigned t = (static_cast<unsigned>(msg[at]) << 8) | msg[at + 1];
    const size_t n = (static_cast<size_t>(msg[at + 2]) << 8) | msg[at + 3];
    if (t != type) {
      exts.insert(exts.end(), msg.begin() + static_cast<long>(at), msg.begin() + static_cast<long>(at + 4 + n));
    }
    at += 4 + n;
  }
  Bytes body{0, static_cast<unsigned char>(exts.size() >> 8), static_cast<unsigned char>(exts.size())};
  body.insert(body.end(), exts.begin(), exts.end());
  Bytes out{msg[0], static_cast<unsigned char>(body.size() >> 16), static_cast<unsigned char>(body.size() >> 8),
      static_cast<unsigned char>(body.size())};
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

}  // namespace

/* A request without status_request (put together by hand: every request
 * this library makes asks) gets no staple from a client that holds one: the
 * answer carries none, and the client's report says the response was
 * withheld because nobody asked. The server's store decides the chain. */
TEST(PhaRevocation, ARequestThatDoesNotAskGetsNoStaple) {
  PhaRx x;
  load_good(x.store);
  Staples cs;
  const Bytes staple = revb::ocsp(x.pki.inter, "inter", 2, x.pki.client);
  ASSERT_EQ(gtls_status_store_set(cs.s, x.pki.client.data(), x.pki.client.size(), x.pki.inter.data(),
                x.pki.inter.size(), staple.data(), staple.size(), nullptr, kNow, nullptr),
      GTLS_OK);
  x.p.ccfg.status_store = cs.s;
  x.connect();
  GTLS_Context * sx = const_cast<GTLS_Context *>(x.S()->context);
  Bytes plain = without_extension(Bytes(sx->pha_cr_msg, sx->pha_cr_msg + sx->pha_cr_len), GTLS_EXT_STATUS_REQUEST);
  ASSERT_LT(plain.size(), sx->pha_cr_len) << "the server's own request asks";
  struct Restore {
    GTLS_Context * x;
    unsigned char * msg;
    size_t len;
    ~Restore() {
      x->pha_cr_msg = msg;
      x->pha_cr_len = len;
    }
  } restore{sx, sx->pha_cr_msg, sx->pha_cr_len};
  sx->pha_cr_msg = plain.data();
  sx->pha_cr_len = plain.size();
  x.ask();
  ASSERT_TRUE(x.p.connected()) << x.why();
  EXPECT_EQ(status_of(x.S()), GTLS_CLIENT_AUTH_AUTHENTICATED);
  GTLS_StapleReport rep;
  ASSERT_EQ(gtls_conn_staple_report(x.C(), &rep), GTLS_OK);
  EXPECT_EQ(rep.count, 2u);
  EXPECT_EQ(rep.asked, 0);
  EXPECT_EQ(rep.entry[0].outcome, GTLS_STAPLE_WITHHELD_NOT_ASKED);
  GTLS_RevocationReport r = report_of(x.S());
  EXPECT_EQ(r.outcome[0].stapled, 0);
  EXPECT_EQ(r.outcome[0].source, GCERT_SOURCE_STORE);
}

/* Under soft fail with the client's leaf left unchecked (the store holds the
 * root's CRL only), the identity is reported, and the tickets issued after it
 * are bounded at the check's time plus the recheck interval: they resume as
 * the client up to it and not past it. */
TEST(PhaRevocation, ASoftCheckThatLeftTheLeafUncheckedBoundsTheTicketsByTheRecheck) {
  PhaRx x;
  x.store.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
  x.p.scfg.revocation_recheck = 900;
  x.connect();
  x.p.now = kNow + 100;
  x.ask();
  ASSERT_TRUE(x.p.connected()) << x.why();
  EXPECT_EQ(status_of(x.S()), GTLS_CLIENT_AUTH_AUTHENTICATED);
  GTLS_RevocationReport r = report_of(x.S());
  EXPECT_EQ(r.summary, GTLS_REVOCATION_PARTLY);
  EXPECT_EQ(r.outcome[0].status, GCERT_OUTCOME_UNCHECKED);
  const int64_t bound = kNow + 100 + 900;
  EXPECT_EQ(x.S()->rev_bound, bound) << "the post-handshake check's time, not the handshake's";
  GTLS_Session * s = nullptr;
  ASSERT_EQ(gtls_conn_session(x.C(), gtls_conn_session_count(x.C()) - 1, &s), GTLS_OK);
  SessionPtr held(s);
  for (int64_t at : {bound, bound + 1}) {
    SCOPED_TRACE(at);
    x.p.now = at;
    ASSERT_EQ(x.p.again(s, at), GTLS_OK);
    x.p.run();
    ASSERT_TRUE(x.p.connected()) << x.why();
    EXPECT_EQ(status_of(x.S()), at == bound ? GTLS_CLIENT_AUTH_AUTHENTICATED : GTLS_CLIENT_AUTH_NOT_REQUESTED);
  }
}

/* A client that answers under request mode with no certificate declines;
 * there is no chain to check, nothing is reported, and the policy does not
 * run. */
TEST(PhaRevocation, ADeclineUnderRequestChecksNothing) {
  PhaRx x;
  load_good(x.store);
  x.p.ccfg.identities = nullptr;
  x.p.ccfg.identity_count = 0;
  x.connect();
  const size_t had = gtls_conn_session_count(x.C());
  x.ask(GTLS_CLIENT_AUTH_REQUEST);
  ASSERT_TRUE(x.p.connected()) << x.why();
  EXPECT_EQ(status_of(x.S()), GTLS_CLIENT_AUTH_DECLINED);
  EXPECT_EQ(report_of(x.S()).summary, GTLS_REVOCATION_NOT_RUN);
  EXPECT_EQ(x.policy.calls, 0);
  EXPECT_EQ(Fetcher::wanted(x.S()), 0u);
  EXPECT_EQ(gtls_conn_session_count(x.C()), had) << "no identity, so no ticket carries one";
}

/* What the wait's calls say once the connection has moved on without it: a
 * local close leaves the wait to finish (the verdict is reported, and no
 * ticket follows a close_notify); the peer's close_notify likewise; a failure
 * drops it, after which nothing is wanted and the resume is FAILED. */
TEST(PhaRevocation, TheWaitAfterACloseOrAFailure) {
  for (int how = 0; how < 3; how++) {
    SCOPED_TRACE(how == 0 ? "closed here" : how == 1 ? "closed by the peer" : "failed");
    PhaRx x;
    x.p.scfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    x.connect();
    const size_t had = gtls_conn_session_count(x.C());
    x.ask();
    ASSERT_GE(Fetcher::wanted(x.S()), 1u);
    if (how == 0) {
      ASSERT_EQ(gtls_conn_close(x.S()), GTLS_OK);
    } else if (how == 1) {
      ASSERT_EQ(gtls_conn_close(x.C()), GTLS_OK);
    } else {
      const unsigned char junk[] = {0x17, 0x03, 0x03, 0x00, 0x20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
          16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
      size_t used = 0;
      EXPECT_NE(gtls_conn_stream_feed(x.S(), junk, sizeof junk, x.p.now, &used), GTLS_OK);
    }
    x.p.run();
    if (how == 2) {
      ASSERT_TRUE(gtls_conn_is_failed(x.S()));
      EXPECT_EQ(Fetcher::wanted(x.S()), 0u) << "the failure dropped the wait";
      EXPECT_EQ(gtls_conn_revocation_resume(x.S(), x.p.now), GTLS_ERR_FAILED);
      EXPECT_EQ(status_of(x.S()), GTLS_CLIENT_AUTH_PENDING);
      continue;
    }
    if (how == 1) {
      EXPECT_TRUE(gtls_conn_peer_closed(x.S()));
    }
    ASSERT_GE(Fetcher::wanted(x.S()), 1u) << "the wait outlives the close";
    x.f.fetch(x.S());
    EXPECT_EQ(gtls_conn_revocation_resume(x.S(), x.p.now + x.f.delay), GTLS_OK);
    x.p.run();
    EXPECT_FALSE(gtls_conn_is_failed(x.S())) << x.why();
    EXPECT_EQ(Fetcher::wanted(x.S()), 0u);
    EXPECT_EQ(status_of(x.S()), GTLS_CLIENT_AUTH_AUTHENTICATED);
    EXPECT_EQ(report_of(x.S()).summary, GTLS_REVOCATION_CHECKED);
    if (how == 0) {
      EXPECT_EQ(gtls_conn_session_count(x.C()), had) << "no ticket after this end's close_notify";
    }
    EXPECT_EQ(gtls_conn_revocation_resume(x.S(), x.p.now), GTLS_ERR_INVALID) << "nothing waits now";
  }
}

/* With fetching on and nothing local, the check waits for the caller's
 * fetch while the connection carries on: application data flows both ways,
 * a KeyUpdate is handled, a second request is refused as while any request
 * is outstanding, and the new identity, its chain and its outcome stay
 * unreported. The resume judges the answers; then the identity is reported
 * and tickets follow, or a revoked answer fails the connection. */
TEST(PhaRevocation, FetchingWaitsWhileApplicationDataFlows) {
  for (int revoked = 0; revoked < 2; revoked++) {
    SCOPED_TRACE(revoked ? "the responder says revoked" : "the responder says good");
    PhaRx x;
    x.p.scfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    if (revoked) {
      serve(x.f, x.pki, GCERT_OCSP_REVOKED);
    }
    x.connect();
    const size_t had = gtls_conn_session_count(x.C());
    x.ask();
    ASSERT_TRUE(x.p.connected()) << x.why();
    const GTLS_RevocationWant * wants = nullptr;
    size_t count = 0;
    ASSERT_EQ(gtls_conn_revocation_wanted(x.S(), &wants, &count), GTLS_OK);
    ASSERT_GE(count, 1u) << "the server waits for evidence";
    EXPECT_EQ(status_of(x.C()), GTLS_CLIENT_AUTH_AUTHENTICATED) << "the client's answer is whole";
    EXPECT_EQ(status_of(x.S()), GTLS_CLIENT_AUTH_PENDING);
    EXPECT_EQ(peer_leaf(x.S()), Bytes()) << "nothing reported before the verdict";
    GTLS_PeerChain chain;
    ASSERT_EQ(gtls_conn_peer_chain(x.S(), &chain), GTLS_OK);
    EXPECT_EQ(chain.count, 0u);
    EXPECT_EQ(report_of(x.S()).summary, GTLS_REVOCATION_NOT_RUN);
    EXPECT_EQ(x.policy.calls, 0);

    /* Application data both ways, and a KeyUpdate from the client asking for one back. */
    const Bytes up = pattern(5000, 3), down = pattern(700, 4);
    x.p.send_all(x.p.c, x.p.s, up);
    x.p.run();
    EXPECT_EQ(x.p.s.got, up) << "the server reads while it waits";
    x.p.send_all(x.p.s, x.p.c, down);
    x.p.run();
    EXPECT_EQ(x.p.c.got, down) << "and writes";
    ASSERT_EQ(gtls_conn_key_update(x.C(), 1), GTLS_OK);
    x.p.run();
    ASSERT_TRUE(x.p.connected()) << x.why();
    x.p.s.got.clear();
    x.p.send_all(x.p.c, x.p.s, up);
    EXPECT_EQ(x.p.s.got, up) << "under the new keys";
    EXPECT_EQ(gtls_conn_request_client_auth(x.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_ERR_INVALID)
        << "a request is outstanding";
    EXPECT_EQ(status_of(x.S()), GTLS_CLIENT_AUTH_PENDING);

    x.f.fetch(x.S());
    const GTLS_Result r = gtls_conn_revocation_resume(x.S(), x.p.now + x.f.delay);
    x.p.run();
    if (revoked) {
      EXPECT_EQ(r, GTLS_ERR_CERT_REVOKED);
      expect_failed(x.S(), GTLS_ERR_CERT_REVOKED, GTLS_ALERT_CERTIFICATE_REVOKED);
      EXPECT_EQ(status_of(x.S()), GTLS_CLIENT_AUTH_REFUSED);
      continue;
    }
    ASSERT_EQ(r, GTLS_OK);
    ASSERT_TRUE(x.p.connected()) << x.why();
    EXPECT_EQ(status_of(x.S()), GTLS_CLIENT_AUTH_AUTHENTICATED);
    EXPECT_EQ(peer_leaf(x.S()), x.pki.client);
    EXPECT_EQ(x.policy.calls, 1);
    GTLS_RevocationReport rep = report_of(x.S());
    EXPECT_EQ(rep.summary, GTLS_REVOCATION_CHECKED);
    EXPECT_GT(gtls_conn_session_count(x.C()), had) << "tickets follow the verdict";
    EXPECT_EQ(gtls_conn_revocation_wanted(x.S(), &wants, &count), GTLS_OK);
    EXPECT_EQ(count, 0u);
  }
}

/* While the check waits the connection may be closed, and freed with the
 * wait outstanding; neither leaks. */
TEST(PhaRevocation, AConnectionWaitingForAFetchClosesAndFrees) {
  TestAlloc alloc;
  {
    PhaRx x;
    x.p.allocator = &alloc.a;
    x.p.scfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    x.connect();
    x.ask();
    const GTLS_RevocationWant * wants = nullptr;
    size_t count = 0;
    ASSERT_EQ(gtls_conn_revocation_wanted(x.S(), &wants, &count), GTLS_OK);
    ASSERT_GE(count, 1u);
    EXPECT_EQ(gtls_conn_close(x.S()), GTLS_OK);
    x.p.run();
    EXPECT_TRUE(gtls_conn_peer_closed(x.C()));
  }
  EXPECT_EQ(alloc.live, 0);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
