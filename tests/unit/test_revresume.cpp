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
  EXPECT_EQ(s.s->server_not_after, kNow + 30 * kDay) << "the server path's earliest notAfter";
  if (!k.server_checks) {
    EXPECT_EQ(s.s->rev, 1);
    EXPECT_EQ(s.s->rev_bound, kBound);
    ASSERT_EQ(s.s->rev_id_count, 2u) << "the leaf and the intermediate; never the anchor";
    GCERT_RevocationId want;
    revb::Cert leaf(x.pki.leaf), inter(x.pki.inter);
    ASSERT_EQ(gcert_revocation_id(&leaf.x, &inter.x, &want), GCERT_OK);
    EXPECT_EQ(std::memcmp(&s.s->rev_ids[0], &want, sizeof want), 0);
  } else {
    EXPECT_EQ(s.s->rev, 0) << "a client that checks nothing seals nothing";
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
    if (!k.server_checks) {
      EXPECT_EQ(again.s->rev_bound, kBound) << "the bound is the check's, not the resumption's";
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
      EXPECT_EQ(s.s->rev_bound, bound);
    }
    ASSERT_EQ(x.resume(s.s, bound), GTLS_OK);
    EXPECT_EQ(gtls_conn_resumed(x.S()), 1) << x.why();
    ASSERT_EQ(x.resume(s.s, bound + 1), GTLS_OK);
    EXPECT_EQ(gtls_conn_resumed(x.S()), 0);
  }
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
  struct Change {
    const char * what;
    bool before_configured;
    std::function<void(GTLS_ContextConfig &)> edit;
    bool resumes;
  };
  const std::vector<Change> changes = {
      {"the same", true, [](GTLS_ContextConfig &) {}, true},
      {"soft to hard", true, [](GTLS_ContextConfig & c) { c.revocation_mode = GTLS_REVOCATION_HARD; }, false},
      {"path to leaf scope", true, [](GTLS_ContextConfig & c) { c.revocation_scope = GTLS_REVOCATION_SCOPE_LEAF; }, false},
      {"another recheck", true, [](GTLS_ContextConfig & c) { c.revocation_recheck = 1800; }, false},
      {"the default recheck spelled out", true,
          [](GTLS_ContextConfig & c) { c.revocation_recheck = GTLS_REVOCATION_RECHECK_DEFAULT; }, true},
      {"fetching", true, [](GTLS_ContextConfig & c) { c.revocation_fetch = GTLS_REVOCATION_FETCH_ON; }, false},
      {"a policy field", true, [&pol](GTLS_ContextConfig & c) { c.revocation_policy = &pol; }, false},
      {"no check before", false, [](GTLS_ContextConfig &) {}, false},
      {"no check after", true, [](GTLS_ContextConfig & c) { c.revocation_store = nullptr; }, false},
      {"no check either time", false, [](GTLS_ContextConfig & c) { c.revocation_store = nullptr; }, true},
  };
  for (const Change & ch : changes) {
    SCOPED_TRACE(ch.what);
    GTLS_Session * made = nullptr;
    {
      Rx first(k, ch.before_configured);
      ASSERT_EQ(first.go(), GTLS_OK);
      ASSERT_TRUE(first.p->connected()) << first.why();
      made = first.session();
    }
    SessionPtr s(made);
    ASSERT_NE(s.s, nullptr);
    Rx second(k);
    ch.edit(second.checker());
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
    EXPECT_EQ(s.s->server_not_after, end);
    ASSERT_EQ(x.resume(s.s, end), GTLS_OK);
    EXPECT_TRUE(x.offered());
    EXPECT_EQ(gtls_conn_resumed(x.C()), 1) << x.why();
    ASSERT_EQ(x.resume(s.s, end + 1), GTLS_OK);
    EXPECT_FALSE(x.offered()) << "one second past it";
    EXPECT_EQ(gtls_conn_resumed(x.C()), 0);
    expect_failed(x.C(), GTLS_ERR_CERT_EXPIRED, GTLS_ALERT_CERTIFICATE_EXPIRED);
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

INSTANTIATE_TEST_SUITE_P(Both, RevResume, ::testing::ValuesIn(kCases),
    [](const ::testing::TestParamInfo<RevCase> & i) { return std::string(i.param.name); });

/* ==================================== post-handshake authentication */

namespace {

/** One OCSP staple store of the client's, freed with it. */
struct Staples {
  GTLS_StatusStore * s = nullptr;
  Staples() { EXPECT_EQ(gtls_status_store_new(nullptr, &s), GTLS_OK); }
  ~Staples() { gtls_status_store_free(s); }
  Staples(const Staples &) = delete;
  Staples & operator=(const Staples &) = delete;
};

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
