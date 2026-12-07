/**
 * @file
 *
 * Resumption and early data with a client identity, in both versions and
 * both roles (RFC 8446 sections 4.2.11, 4.3.2 and 4.6.1; RFC 5077 sections
 * 3.3 and 4; RFC 5280 section 4.1.2.5): a ticket issued to an authenticated
 * client carries its certificate, the earliest notAfter on the path that
 * validated it, the policies the path was valid for and a fingerprint of the
 * server's client-authentication configuration; a resumption re-checks them,
 * installs the identity and runs the peer policy again; early data is
 * attributed to it; a ticket too long for the connection's bound is withheld;
 * and a client offers an authenticated session only as the identity it
 * authenticated with. Over the record stream and the message interface.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "clientauth.h"

#include <memory>

using namespace gtlstest;

namespace {

/** One way to run a pair: TLS 1.3 over the stream or the message interface, or TLS 1.2. */
struct Case {
  const char * name;
  bool v12;
  bool message;
};

const Case kCases[] = {{"Tls13Stream", false, false}, {"Tls13Message", false, true}, {"Tls12", true, false}};

/** What a policy set says, copied out of the connection that holds it. */
struct PolicyView {
  int any = -1;
  int explicit_policy = -1;
  std::vector<Bytes> oids;
  explicit PolicyView(const GCERT_PolicySet & s) : any(s.any_policy), explicit_policy(s.explicit_policy) {
    for (size_t i = 0; i < s.count; i++) {
      oids.emplace_back(s.oid[i], s.oid[i] + s.oid_len[i]);
    }
  }
  PolicyView() = default;
  bool operator==(const PolicyView & o) const {
    return any == o.any && explicit_policy == o.explicit_policy && oids == o.oids;
  }
};

/**
 * A real pair whose server asks for a client certificate in @p mode, holds
 * ticket keys and a peer policy that counts its calls; its client holds the
 * identities given. One case of kCases decides the version and interface.
 */
struct Env {
  Case k;
  Mtls<MessagePair> m;
  Policy pol;

  Env(const Case & c, GTLS_ClientAuthMode mode, const std::vector<Bytes> & anchors,
      const std::vector<const Cred *> & ids)
      : k(c), m(mode, anchors) {
    m.p.keys = {tkey(1)};
    if (c.v12) {
      m.p.ccfg.versions = GTLS_VERSION_TLS12;
      m.p.scfg.versions = GTLS_VERSION_TLS12;
    }
    if (!ids.empty()) {
      m.identities(ids);
    }
    if (mode != GTLS_CLIENT_AUTH_NONE) {
      m.p.scfg.peer_policy = &Policy::fn;
      m.p.scfg.peer_policy_user = &pol;
    }
  }

  void run() {
    if (k.message) {
      m.p.run();
    } else {
      m.p.Pair::run();
    }
  }

  /** Build, offering @p offer if given, and run. */
  GTLS_Result go(const GTLS_Session * offer = nullptr) {
    m.p.offer = offer;
    GTLS_Result r = m.p.build();
    if (r == GTLS_OK) {
      run();
    }
    return r;
  }

  /** New connections from the same contexts, offering @p s at @p at (0: now), and run. */
  GTLS_Result resume(const GTLS_Session * s, int64_t at = 0) {
    if (at != 0) {
      m.p.now = at;
    }
    GTLS_Result r = m.p.again(s, at);
    if (r == GTLS_OK) {
      run();
    }
    return r;
  }

  /** The client's session @p i; the caller frees it. */
  GTLS_Session * session(size_t i = 0) {
    GTLS_Session * s = nullptr;
    EXPECT_GT(gtls_conn_session_count(m.p.c.conn), i);
    EXPECT_EQ(gtls_conn_session(m.p.c.conn, i, &s), GTLS_OK);
    return s;
  }

  GTLS_Conn * server() const { return m.p.s.conn; }
  GTLS_Conn * client() const { return m.p.c.conn; }
  std::string why() const { return m.why(); }
};

int authenticated(const GTLS_Session * s) {
  GTLS_SessionInfo info;
  EXPECT_EQ(gtls_session_info(s, &info), GTLS_OK);
  return info.client_authenticated;
}

struct SessionPtr {
  GTLS_Session * s = nullptr;
  explicit SessionPtr(GTLS_Session * p) : s(p) {}
  ~SessionPtr() { gtls_session_free(s); }
  SessionPtr(const SessionPtr &) = delete;
  SessionPtr & operator=(const SessionPtr &) = delete;
};

/**
 * A client CA whose root, intermediate and leaf each end at the time given
 * (Ed25519 keys from @p base), so that any one of them can be the earliest.
 */
struct DatedCa {
  Bytes root;
  Bytes inter;
  std::unique_ptr<Cred> cred;
  DatedCa(unsigned char base, int64_t root_end, int64_t inter_end, int64_t leaf_end) {
    CertSpec r;
    r.subject = "dated root";
    r.issuer = "dated root";
    r.key_tag = base;
    r.signer_tag = base;
    r.ca = true;
    r.not_after = root_end;
    root = make_cert(r);
    CertSpec i;
    i.subject = "dated inter";
    i.issuer = "dated root";
    i.key_tag = static_cast<unsigned char>(base + 1);
    i.signer_tag = base;
    i.ca = true;
    i.not_after = inter_end;
    inter = make_cert(i);
    CertSpec l;
    l.subject = "dated client";
    l.issuer = "dated inter";
    l.key_tag = static_cast<unsigned char>(base + 2);
    l.signer_tag = static_cast<unsigned char>(base + 1);
    l.has_eku = true;
    l.eku_client = true;
    l.not_after = leaf_end;
    cred.reset(new Cred);
    cred->root = root;
    cred->chain = {make_cert(l), inter};
    cred->pkcs8 = ed_pkcs8(l.key_tag);
    cred->name = "client";
    cred->load_key();
  }
};

/** The handshake-message types @p from sends at the handshake epoch while a message pair runs. */
std::vector<unsigned> run_watching(MessagePair & p, Endpoint & from) {
  std::vector<unsigned> types;
  for (int round = 0; round < 50; round++) {
    size_t moved = 0;
    for (int dir = 0; dir < 2; dir++) {
      Endpoint & src = dir == 0 ? p.c : p.s;
      Endpoint & dst = dir == 0 ? p.s : p.c;
      for (int e = 0; e < GTLS_EPOCH_COUNT; e++) {
        Bytes b = MessagePair::pending(src, static_cast<GTLS_Epoch>(e));
        moved += b.size();
        if (b.empty()) {
          continue;
        }
        if (&src == &from && e == GTLS_EPOCH_HANDSHAKE) {
          for (const Bytes & msg : split_msgs(b)) {
            types.push_back(msg[0]);
          }
        }
        GTLS_Result r = gtls_conn_feed(dst.conn, static_cast<GTLS_Epoch>(e), b.data(), b.size(), p.now);
        EXPECT_SCRATCH_WIPED(dst.conn);
        if (r != GTLS_OK && dst.feed_result == GTLS_OK) {
          dst.feed_result = r;
        }
      }
    }
    if (moved == 0) {
      return types;
    }
  }
  ADD_FAILURE() << "the message pair did not settle";
  return types;
}

class ResumeAuth : public ::testing::TestWithParam<Case> {};

}  // namespace

/* ---------------------------------------------------- the identity resumes */

TEST_P(ResumeAuth, AnAuthenticatedSessionResumesAsTheSameIdentityAndThePolicyRunsAgain) {
  const Case & k = GetParam();
  ClientCa ca("client", 11, {kPolicy});
  std::unique_ptr<Cred> cred = ca.leaf();
  for (GTLS_ClientAuthMode mode : {GTLS_CLIENT_AUTH_REQUEST, GTLS_CLIENT_AUTH_REQUIRE}) {
    for (int required = 0; required < 2; required++) {
      SCOPED_TRACE(::testing::Message() << "mode " << mode << " required " << required);
      Env e(k, mode, {ca.root}, {cred.get()});
      if (required) {
        e.m.require_policies(e.m.p.scfg, {&kPolicy});
      }
      ASSERT_EQ(e.go(), GTLS_OK);
      ASSERT_TRUE(e.m.p.connected()) << e.why();
      ASSERT_EQ(status_of(e.server()), GTLS_CLIENT_AUTH_AUTHENTICATED);
      ASSERT_EQ(e.pol.calls, 1);
      EXPECT_EQ(e.pol.seen.resumed, 0);
      const PolicyView full(e.pol.seen.policies);
      EXPECT_EQ(full.explicit_policy, required) << "the control: the two runs differ in what they seal";
      SessionPtr s(e.session());
      ASSERT_EQ(authenticated(s.s), 1);

      ASSERT_EQ(e.resume(s.s), GTLS_OK);
      ASSERT_TRUE(e.m.p.connected()) << e.why();
      EXPECT_EQ(gtls_conn_resumed(e.server()), 1);
      EXPECT_EQ(gtls_conn_resumed(e.client()), 1);
      EXPECT_EQ(e.server()->cert_requested, 0) << "no CertificateRequest under a PSK";
      EXPECT_EQ(e.client()->cert_requested, 0);
      size_t index = 99;
      EXPECT_EQ(status_of(e.server()), GTLS_CLIENT_AUTH_AUTHENTICATED) << "authenticated (resumed)";
      EXPECT_EQ(status_of(e.client(), &index), GTLS_CLIENT_AUTH_AUTHENTICATED);
      EXPECT_EQ(index, 0u);
      EXPECT_EQ(peer_leaf(e.server()), cred->chain[0]);
      /* The policy ran again, shown the leaf alone and the sealed policies. */
      ASSERT_EQ(e.pol.calls, 2);
      EXPECT_EQ(e.pol.seen.resumed, 1);
      EXPECT_EQ(e.pol.chain, std::vector<Bytes>{cred->chain[0]});
      EXPECT_EQ(e.pol.seen.path_count, 0u);
      EXPECT_EQ(PolicyView(e.pol.seen.policies), full);
      GTLS_PeerChain pc;
      ASSERT_EQ(gtls_conn_peer_chain(e.server(), &pc), GTLS_OK);
      EXPECT_EQ(pc.count, 1u);
      EXPECT_EQ(pc.resumed, 1);
      EXPECT_EQ(pc.path_count, 0u);
      EXPECT_EQ(PolicyView(pc.policies), full);
      if (!k.v12) {
        /* A ticket issued on the resumed connection carries the identity on. */
        SessionPtr again(e.session());
        EXPECT_EQ(authenticated(again.s), 1);
        ASSERT_EQ(e.resume(again.s), GTLS_OK);
        ASSERT_TRUE(e.m.p.connected()) << e.why();
        EXPECT_EQ(gtls_conn_resumed(e.server()), 1);
        EXPECT_EQ(status_of(e.server()), GTLS_CLIENT_AUTH_AUTHENTICATED);
        EXPECT_EQ(peer_leaf(e.server()), cred->chain[0]);
        EXPECT_EQ(PolicyView(e.pol.seen.policies), full);
        EXPECT_EQ(e.pol.calls, 3);
      }
    }
  }
}

TEST_P(ResumeAuth, ATicketWithoutAnIdentityIsPassedOverUnderRequireAndResumedUnderRequest) {
  const Case & k = GetParam();
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  Env e(k, GTLS_CLIENT_AUTH_REQUEST, {ca.root}, {});
  ASSERT_EQ(e.go(), GTLS_OK);
  ASSERT_TRUE(e.m.p.connected()) << e.why();
  EXPECT_EQ(status_of(e.server()), GTLS_CLIENT_AUTH_DECLINED);
  SessionPtr s(e.session());
  EXPECT_EQ(authenticated(s.s), 0);
  ASSERT_EQ(e.resume(s.s), GTLS_OK);
  ASSERT_TRUE(e.m.p.connected()) << e.why();
  EXPECT_EQ(gtls_conn_resumed(e.server()), 1);
  EXPECT_EQ(status_of(e.server()), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  EXPECT_EQ(e.pol.calls, 0) << "no chain, no policy";

  Env n(k, GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, {cred.get()});
  ASSERT_EQ(n.go(s.s), GTLS_OK);
  ASSERT_TRUE(n.m.p.connected()) << n.why();
  EXPECT_EQ(gtls_conn_resumed(n.server()), 0);
  EXPECT_EQ(status_of(n.server()), GTLS_CLIENT_AUTH_AUTHENTICATED);
  EXPECT_EQ(n.pol.calls, 1);
  EXPECT_EQ(n.pol.seen.resumed, 0);
}

TEST_P(ResumeAuth, NoCertificateRequestIsSentOnAResumedHandshake) {
  const Case & k = GetParam();
  if (!k.message) {
    GTEST_SKIP() << "the messages are read off the message interface";
  }
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  Env e(k, GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, {cred.get()});
  ASSERT_EQ(e.m.p.build(), GTLS_OK);
  std::vector<unsigned> full = run_watching(e.m.p, e.m.p.s);
  ASSERT_TRUE(e.m.p.connected()) << e.why();
  EXPECT_NE(std::find(full.begin(), full.end(), GTLS_HS_CERTIFICATE_REQUEST), full.end())
      << "the control: the full handshake asks";
  SessionPtr s(e.session());
  ASSERT_EQ(e.m.p.again(s.s), GTLS_OK);
  std::vector<unsigned> resumed = run_watching(e.m.p, e.m.p.s);
  ASSERT_TRUE(e.m.p.connected()) << e.why();
  EXPECT_EQ(gtls_conn_resumed(e.server()), 1);
  EXPECT_EQ(std::find(resumed.begin(), resumed.end(), GTLS_HS_CERTIFICATE_REQUEST), resumed.end());
  EXPECT_EQ(std::find(resumed.begin(), resumed.end(), GTLS_HS_CERTIFICATE), resumed.end());
  EXPECT_EQ(status_of(e.server()), GTLS_CLIENT_AUTH_AUTHENTICATED);
}

/* ------------------------------------------------- what refuses a resumption */

TEST_P(ResumeAuth, ResumptionEndsAtTheEarliestNotAfterOnThePathWhicheverCertificateItIs) {
  const Case & k = GetParam();
  const int64_t end = kNow + 3600;
  const int64_t later = kNow + 30 * kDay;
  for (int which = 0; which < 3; which++) {
    SCOPED_TRACE(which == 0 ? "leaf" : which == 1 ? "intermediate" : "anchor");
    DatedCa ca(static_cast<unsigned char>(41 + which * 3), which == 2 ? end : later, which == 1 ? end : later,
        which == 0 ? end : later);
    Env e(k, GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, {ca.cred.get()});
    ASSERT_EQ(e.go(), GTLS_OK);
    ASSERT_TRUE(e.m.p.connected()) << e.why();
    SessionPtr s(e.session());
    /* At the notAfter itself the certificate is still valid (RFC 5280 section 4.1.2.5). */
    ASSERT_EQ(e.resume(s.s, end), GTLS_OK);
    ASSERT_TRUE(e.m.p.connected()) << e.why();
    EXPECT_EQ(gtls_conn_resumed(e.server()), 1) << "the control: up to and at the end";
    EXPECT_EQ(status_of(e.server()), GTLS_CLIENT_AUTH_AUTHENTICATED);
    /* A second later the ticket is passed over, and the full handshake finds the path expired. */
    ASSERT_EQ(e.resume(s.s, end + 1), GTLS_OK);
    EXPECT_EQ(gtls_conn_resumed(e.server()), 0);
    EXPECT_TRUE(gtls_conn_is_failed(e.server()));
    EXPECT_EQ(gtls_conn_failure(e.server()), GTLS_ERR_CERT_EXPIRED);
    EXPECT_EQ(gtls_conn_alert(e.server()), GTLS_ALERT_CERTIFICATE_EXPIRED);
  }
}

TEST_P(ResumeAuth, AChangedClientAuthenticationConfigurationPassesTheTicketOver) {
  const Case & k = GetParam();
  ClientCa ca("client", 11, {kPolicy, kOtherPolicy});
  ClientCa other("other", 21);
  /* The same name and key as the client CA's root, issued again: it validates the same chains. */
  CertSpec rs;
  rs.subject = "client root";
  rs.issuer = "client root";
  rs.key_tag = 11;
  rs.signer_tag = 11;
  rs.ca = true;
  rs.serial = 2;
  const Bytes reissued = make_cert(rs);
  ASSERT_NE(reissued, ca.root);
  std::unique_ptr<Cred> cred = ca.leaf();
  /* signature_algorithms_cert is set apart from signature_algorithms (it defaults to it), so
   * that each list can change alone. */
  const GCERT_SigScheme base_cert_algs[] = {static_cast<GCERT_SigScheme>(0x0807),
      static_cast<GCERT_SigScheme>(0x0403)};
  Env first(k, GTLS_CLIENT_AUTH_REQUEST, {ca.root}, {cred.get()});
  first.m.require_policies(first.m.p.scfg, {&kPolicy});
  first.m.p.scfg.sig_algs_cert = base_cert_algs;
  first.m.p.scfg.sig_alg_cert_count = 2;
  ASSERT_EQ(first.go(), GTLS_OK);
  ASSERT_TRUE(first.m.p.connected()) << first.why();
  SessionPtr s(first.session());
  ASSERT_EQ(authenticated(s.s), 1);

  const GCERT_SigScheme algs[] = {static_cast<GCERT_SigScheme>(0x0807), static_cast<GCERT_SigScheme>(0x0403)};
  const GCERT_SigScheme cert_algs[] = {static_cast<GCERT_SigScheme>(0x0807)};
  const char * names[] = {"the same", "another anchor beside it", "the anchor issued again", "sig_algs",
      "sig_algs_cert", "another required policy", "no required policy", "no client authentication",
      "require in place of request"};
  const int count = static_cast<int>(sizeof names / sizeof names[0]);
  for (int change = 0; change < count; change++) {
    SCOPED_TRACE(names[change]);
    const GTLS_ClientAuthMode mode = change == 7 ? GTLS_CLIENT_AUTH_NONE
        : change == 8 ? GTLS_CLIENT_AUTH_REQUIRE : GTLS_CLIENT_AUTH_REQUEST;
    std::vector<Bytes> anchors;
    if (change == 1) {
      anchors = {ca.root, other.root};
    } else if (change == 2) {
      anchors = {reissued};
    } else if (change != 7) {
      anchors = {ca.root};
    }
    Env n(k, mode, anchors, {cred.get()});
    n.m.p.keys = first.m.p.keys;
    if (change != 7) {
      n.m.p.scfg.sig_algs_cert = base_cert_algs;
      n.m.p.scfg.sig_alg_cert_count = 2;
    }
    if (change == 3) {
      n.m.p.scfg.sig_algs = algs;
      n.m.p.scfg.sig_alg_count = 2;
    } else if (change == 4) {
      n.m.p.scfg.sig_algs_cert = cert_algs;
      n.m.p.scfg.sig_alg_cert_count = 1;
    }
    if (change == 5) {
      n.m.require_policies(n.m.p.scfg, {&kOtherPolicy});
    } else if (change != 6 && change != 7) {
      n.m.require_policies(n.m.p.scfg, {&kPolicy});
    }
    ASSERT_EQ(n.go(s.s), GTLS_OK);
    ASSERT_TRUE(n.m.p.connected()) << n.why();
    const bool resumes = change == 0 || change == 8;
    EXPECT_EQ(gtls_conn_resumed(n.server()), resumes ? 1 : 0);
    EXPECT_EQ(status_of(n.server()), change == 7 ? GTLS_CLIENT_AUTH_NOT_REQUESTED : GTLS_CLIENT_AUTH_AUTHENTICATED);
    if (change != 7) {
      EXPECT_EQ(n.pol.calls, 1);
      EXPECT_EQ(n.pol.seen.resumed, resumes ? 1 : 0);
    }
  }
}

TEST_P(ResumeAuth, AnIdentityWithoutAPathToBoundItIsNeverSealedAsAnUnauthenticatedOne) {
  /* The test seam's verdict stands in for the chain check and reports no path, so there is no
   * date to end a resumption at: the ticket is withheld rather than sealed without the identity. */
  const Case & k = GetParam();
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  for (int seam = 0; seam < 2; seam++) {
    SCOPED_TRACE(seam);
    Env e(k, GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, {cred.get()});
    FixedVerdict v;
    ASSERT_EQ(e.m.p.build(), GTLS_OK);
    if (seam) {
      gtls_conn_set_hooks(e.server(), nullptr, nullptr, FixedVerdict::fn, &v);
    }
    e.run();
    ASSERT_TRUE(e.m.p.connected()) << e.why();
    EXPECT_EQ(v.calls, seam);
    EXPECT_EQ(status_of(e.server()), GTLS_CLIENT_AUTH_AUTHENTICATED);
    EXPECT_EQ(gtls_conn_ticket_withheld(e.server()), seam) << "the control has a path";
    EXPECT_EQ(gtls_conn_session_count(e.client()) == 0, seam == 1);
  }
}

TEST_P(ResumeAuth, APolicyThatRefusesTheResumedIdentityEndsTheHandshakeWithAccessDenied) {
  const Case & k = GetParam();
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  Env e(k, GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, {cred.get()});
  ASSERT_EQ(e.go(), GTLS_OK);
  ASSERT_TRUE(e.m.p.connected()) << e.why();
  SessionPtr s(e.session());
  e.pol.verdict = 0;
  ASSERT_EQ(e.resume(s.s), GTLS_OK);
  EXPECT_FALSE(e.m.p.connected());
  EXPECT_EQ(e.pol.calls, 2);
  EXPECT_EQ(e.pol.seen.resumed, 1);
  EXPECT_TRUE(gtls_conn_is_failed(e.server()));
  EXPECT_EQ(gtls_conn_failure(e.server()), GTLS_ERR_POLICY);
  EXPECT_EQ(gtls_conn_alert(e.server()), GTLS_ALERT_ACCESS_DENIED);
  EXPECT_TRUE(gtls_conn_secrets_are_wiped(e.server()));
  EXPECT_EQ(status_of(e.server()), GTLS_CLIENT_AUTH_REFUSED);
  if (!k.message) {
    /* The message interface hands an alert to the caller rather than to the peer. */
    EXPECT_TRUE(gtls_conn_is_failed(e.client()));
  }
  EXPECT_FALSE(gtls_conn_is_connected(e.client()));
}

/* ------------------------------------------------------------------ issuing */

TEST_P(ResumeAuth, AnIdentityTicketOverTheConnectionsBoundIsWithheldAndTheBoundIsExact) {
  const Case & k = GetParam();
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  size_t len = 0;
  {
    Env probe(k, GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, {cred.get()});
    ASSERT_EQ(probe.go(), GTLS_OK);
    ASSERT_TRUE(probe.m.p.connected()) << probe.why();
    SessionPtr s(probe.session());
    len = s.s->ticket_len;
    EXPECT_GT(len, cred->chain[0].size()) << "the ticket holds the leaf";
  }
  for (size_t cap : {len, len - 1}) {
    SCOPED_TRACE(cap);
    Env e(k, GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, {cred.get()});
    ASSERT_EQ(e.m.p.build(), GTLS_OK);
    e.server()->limits.max_ticket_bytes = static_cast<uint32_t>(cap);
    e.run();
    ASSERT_TRUE(e.m.p.connected()) << e.why() << ": withholding a ticket fails nothing";
    EXPECT_EQ(status_of(e.server()), GTLS_CLIENT_AUTH_AUTHENTICATED);
    if (cap == len) {
      EXPECT_GE(gtls_conn_session_count(e.client()), 1u);
      EXPECT_EQ(gtls_conn_ticket_withheld(e.server()), 0);
    } else {
      EXPECT_EQ(gtls_conn_session_count(e.client()), 0u) << "none sent (1.3), an empty one (1.2)";
      EXPECT_EQ(gtls_conn_ticket_withheld(e.server()), 1);
      if (k.v12) {
        EXPECT_EQ(e.server()->ticket12_acked, 1) << "the acknowledgement's promise is kept with an empty ticket";
      }
    }
    EXPECT_EQ(gtls_conn_ticket_withheld(e.client()), 0);
  }
  EXPECT_EQ(gtls_conn_ticket_withheld(nullptr), 0);
}

TEST(ResumeAuthIssue, ATicketPastWhatANewSessionTicketCarriesIsWithheldAndItsBlockFreed) {
  /* No certificate a handshake carries makes a ticket this long, so the connection's leaf is
   * swapped for a longer one and more tickets are asked of it, with a limit above the wire's. */
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  for (size_t leaf_len : {static_cast<size_t>(60000), static_cast<size_t>(70000)}) {
    SCOPED_TRACE(leaf_len);
    TestAlloc alloc;
    size_t largest_freed = 0;
    alloc.on_free = [&](const unsigned char *, size_t n) { largest_freed = std::max(largest_freed, n); };
    {
      Env e(kCases[1], GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, {cred.get()});
      e.m.p.allocator = &alloc.a;
      ASSERT_EQ(e.go(), GTLS_OK);
      ASSERT_TRUE(e.m.p.connected()) << e.why();
      GTLS_Conn * s = e.server();
      const GTLS_Allocator * a = s->allocator;
      unsigned char * leaf = static_cast<unsigned char *>(a->malloc_fn(a->ctx, leaf_len));
      ASSERT_NE(leaf, nullptr);
      std::memset(leaf, 0x5a, leaf_len);
      a->free_fn(a->ctx, s->leaf);
      s->leaf = leaf;
      s->leaf_len = leaf_len;
      s->limits.max_ticket_bytes = 200000;
      /* The message interface: tickets queue at the application epoch, plaintext. */
      auto pending = [s] {
        const unsigned char * p = nullptr;
        size_t n = 0;
        EXPECT_EQ(gtls_conn_pending_output(s, GTLS_EPOCH_APPLICATION, &p, &n), GTLS_OK);
        return n;
      };
      const size_t before = pending();
      largest_freed = 0;
      ASSERT_EQ(gtls_server_issue_tickets(s, e.m.p.now), GTLS_OK);
      EXPECT_SCRATCH_WIPED(s);
      EXPECT_FALSE(gtls_conn_is_failed(s));
      const bool fits = leaf_len < 65000;
      EXPECT_EQ(gtls_conn_ticket_withheld(s), fits ? 0 : 1);
      const size_t after = pending();
      EXPECT_EQ(after > before + leaf_len, fits) << "the ticket was sent only when it fits: " << before << " -> " << after;
      EXPECT_GE(largest_freed, fits ? leaf_len : static_cast<size_t>(65536))
          << "the block the ticket was sealed into was freed";
    }
    EXPECT_EQ(alloc.live, 0);
  }
}

TEST(ResumeAuthIssue, TheBlockALongTicketIsSealedIntoCanFailToBeHad) {
  /* As above, the connection's leaf is swapped for a longer one, here long
   * enough that its ticket does not fit the connection's own work area and
   * is sealed into a block of its own, but well inside what a
   * NewSessionTicket carries. The next allocation the server makes, which is
   * that block, fails: the server fails for want of memory, queues nothing,
   * and leaks nothing. */
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  const size_t leaf_len = 2000;
  ASSERT_GT(leaf_len, static_cast<size_t>(GTLS_TICKET_MAX));
  TestAlloc alloc;
  {
    Env e(kCases[1], GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, {cred.get()});
    e.m.p.allocator = &alloc.a;
    ASSERT_EQ(e.go(), GTLS_OK);
    ASSERT_TRUE(e.m.p.connected()) << e.why();
    GTLS_Conn * s = e.server();
    const GTLS_Allocator * a = s->allocator;
    unsigned char * leaf = static_cast<unsigned char *>(a->malloc_fn(a->ctx, leaf_len));
    ASSERT_NE(leaf, nullptr);
    std::memset(leaf, 0x5a, leaf_len);
    a->free_fn(a->ctx, s->leaf);
    s->leaf = leaf;
    s->leaf_len = leaf_len;
    const size_t queued = s->out[GTLS_EPOCH_APPLICATION].len;
    alloc.fail_at = alloc.count;
    EXPECT_EQ(gtls_server_issue_tickets(s, e.m.p.now), GTLS_ERR_OOM);
    EXPECT_TRUE(gtls_conn_is_failed(s));
    EXPECT_EQ(gtls_conn_failure(s), GTLS_ERR_OOM);
    EXPECT_EQ(gtls_conn_alert(s), GTLS_ALERT_INTERNAL_ERROR);
    EXPECT_EQ(gtls_conn_ticket_withheld(s), 0) << "a failure, not a ticket too long to send";
    EXPECT_EQ(s->out[GTLS_EPOCH_APPLICATION].len, queued) << "no ticket was queued";
    EXPECT_SCRATCH_WIPED(s);
    EXPECT_TRUE(gtls_conn_secrets_are_wiped(s));
  }
  EXPECT_EQ(alloc.live, 0);
}

/* --------------------------------------------------------------- the client */

TEST_P(ResumeAuth, AClientOffersAnAuthenticatedSessionOnlyFromAContextThatHoldsThatCertificate) {
  const Case & k = GetParam();
  ClientCa ca("client", 11);
  ClientCa other_ca("other", 21);
  std::unique_ptr<Cred> cred = ca.leaf();
  std::unique_ptr<Cred> other = other_ca.leaf();
  Env e(k, GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, {cred.get()});
  ASSERT_EQ(e.go(), GTLS_OK);
  ASSERT_TRUE(e.m.p.connected()) << e.why();
  SessionPtr s(e.session());
  ASSERT_EQ(authenticated(s.s), 1);

  /* No identity, or only another one: refused before anything is sent. */
  for (int ids = 0; ids < 2; ids++) {
    Env n(k, GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, ids == 0 ? std::vector<const Cred *>{}
                                                          : std::vector<const Cred *>{other.get()});
    n.m.p.keys = e.m.p.keys;
    EXPECT_EQ(n.go(s.s), GTLS_ERR_INVALID) << ids;
  }
  /* The same certificate second in the list: offered, resumed, and reported as that identity. */
  Env n(k, GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, {other.get(), cred.get()});
  n.m.p.keys = e.m.p.keys;
  ASSERT_EQ(n.go(s.s), GTLS_OK);
  ASSERT_TRUE(n.m.p.connected()) << n.why();
  EXPECT_EQ(gtls_conn_resumed(n.client()), 1);
  size_t index = 99;
  EXPECT_EQ(status_of(n.client(), &index), GTLS_CLIENT_AUTH_AUTHENTICATED);
  EXPECT_EQ(index, 1u);
  EXPECT_EQ(peer_leaf(n.server()), cred->chain[0]);
  /* An unauthenticated session is offered from any context. */
  Env plain(k, GTLS_CLIENT_AUTH_REQUEST, {ca.root}, {});
  ASSERT_EQ(plain.go(), GTLS_OK);
  SessionPtr none(plain.session());
  ASSERT_EQ(authenticated(none.s), 0);
  Env any(k, GTLS_CLIENT_AUTH_REQUEST, {ca.root}, {other.get()});
  any.m.p.keys = plain.m.p.keys;
  ASSERT_EQ(any.go(none.s), GTLS_OK);
  ASSERT_TRUE(any.m.p.connected()) << any.why();
  EXPECT_EQ(gtls_conn_resumed(any.client()), 1);
  EXPECT_EQ(status_of(any.client()), GTLS_CLIENT_AUTH_NOT_REQUESTED);
}

TEST_P(ResumeAuth, ASessionBlobKeepsWhetherItAuthenticatedAndWhichCertificate) {
  const Case & k = GetParam();
  ClientCa ca("client", 11);
  ClientCa other_ca("other", 21);
  std::unique_ptr<Cred> cred = ca.leaf();
  std::unique_ptr<Cred> other = other_ca.leaf();
  Env e(k, GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, {cred.get()});
  ASSERT_EQ(e.go(), GTLS_OK);
  ASSERT_TRUE(e.m.p.connected()) << e.why();
  SessionPtr s(e.session());
  size_t n = 0;
  EXPECT_EQ(gtls_session_serialize(s.s, nullptr, 0, &n), GTLS_ERR_LIMIT);
  Bytes blob(n);
  ASSERT_EQ(gtls_session_serialize(s.s, blob.data(), blob.size(), &n), GTLS_OK);
  GTLS_Session * back = nullptr;
  ASSERT_EQ(gtls_session_parse(nullptr, nullptr, blob.data(), blob.size(), &back), GTLS_OK);
  SessionPtr b(back);
  EXPECT_EQ(authenticated(b.s), 1);
  Env wrong(k, GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, {other.get()});
  wrong.m.p.keys = e.m.p.keys;
  EXPECT_EQ(wrong.go(b.s), GTLS_ERR_INVALID) << "the certificate came through the blob";
  ASSERT_EQ(e.resume(b.s), GTLS_OK);
  ASSERT_TRUE(e.m.p.connected()) << e.why();
  EXPECT_EQ(gtls_conn_resumed(e.server()), 1);
  EXPECT_EQ(status_of(e.client()), GTLS_CLIENT_AUTH_AUTHENTICATED);
}

INSTANTIATE_TEST_SUITE_P(Both, ResumeAuth, ::testing::ValuesIn(kCases),
    [](const ::testing::TestParamInfo<Case> & info) { return std::string(info.param.name); });

/* ----------------------------------------------------- TLS 1.3 early data */

namespace {

struct Replay {
  int calls = 0;
  static int fn(void * user, const unsigned char id[32], int64_t issued, uint32_t age) {
    (void)id;
    (void)issued;
    (void)age;
    static_cast<Replay *>(user)->calls++;
    return 1;
  }
};

Bytes read_early(GTLS_Conn * c) {
  Bytes out;
  unsigned char buf[4096];
  for (;;) {
    size_t n = 0;
    EXPECT_EQ(gtls_conn_read_early(c, buf, sizeof buf, &n), GTLS_OK);
    if (n == 0) {
      return out;
    }
    out.insert(out.end(), buf, buf + n);
  }
}

}  // namespace

TEST(ResumeAuthEarly, EarlyDataIsAttributedToTheResumedIdentityBeforeTheHandshakeEnds) {
  for (int message = 0; message < 2; message++) {
    for (int declined = 0; declined < 2; declined++) {
      SCOPED_TRACE(::testing::Message() << "message " << message << " declined " << declined);
      ClientCa ca("client", 11);
      std::unique_ptr<Cred> cred = ca.leaf();
      Replay rp;
      Env e(kCases[message], GTLS_CLIENT_AUTH_REQUEST, {ca.root},
          declined ? std::vector<const Cred *>{} : std::vector<const Cred *>{cred.get()});
      e.m.p.scfg.max_early_data = 4096;
      e.m.p.scfg.anti_replay = &Replay::fn;
      e.m.p.scfg.anti_replay_user = &rp;
      e.m.p.ccfg.max_early_data = 4096;
      if (message) {
        e.m.p.ccfg.omit_end_of_early_data = 1;
        e.m.p.scfg.omit_end_of_early_data = 1;
      }
      ASSERT_EQ(e.go(), GTLS_OK);
      ASSERT_TRUE(e.m.p.connected()) << e.why();
      SessionPtr s(e.session());
      ASSERT_EQ(e.m.p.again(s.s), GTLS_OK);
      const Bytes data = pattern(300, 4);
      if (message) {
        Bytes hello = MessagePair::pending(e.m.p.c, GTLS_EPOCH_INITIAL);
        ASSERT_EQ(gtls_conn_feed(e.server(), GTLS_EPOCH_INITIAL, hello.data(), hello.size(), e.m.p.now), GTLS_OK);
      } else {
        size_t w = 0;
        ASSERT_EQ(gtls_conn_write_early(e.client(), data.data(), data.size(), &w), GTLS_OK);
        ASSERT_EQ(w, data.size());
        e.m.p.carry(e.m.p.c, e.m.p.s, 0);
      }
      /* The server has accepted the early data and has not finished the handshake. */
      ASSERT_FALSE(gtls_conn_is_connected(e.server()));
      GTLS_EarlyStatus st = GTLS_EARLY_NONE;
      EXPECT_EQ(gtls_conn_early_status(e.server(), &st), GTLS_OK);
      EXPECT_EQ(st, GTLS_EARLY_ACCEPTED);
      EXPECT_EQ(rp.calls, 1);
      GTLS_PeerChain pc;
      ASSERT_EQ(gtls_conn_peer_chain(e.server(), &pc), GTLS_OK);
      EXPECT_EQ(pc.resumed, 1);
      if (declined) {
        EXPECT_EQ(status_of(e.server()), GTLS_CLIENT_AUTH_NOT_REQUESTED);
        EXPECT_EQ(pc.count, 0u);
        EXPECT_EQ(e.pol.calls, 0);
      } else {
        EXPECT_EQ(status_of(e.server()), GTLS_CLIENT_AUTH_AUTHENTICATED) << "the early data's sender is known";
        EXPECT_EQ(peer_leaf(e.server()), cred->chain[0]);
        EXPECT_EQ(pc.count, 1u);
        EXPECT_EQ(e.pol.calls, 2) << "the policy ran before the early data was accepted";
        EXPECT_EQ(e.pol.seen.resumed, 1);
      }
      if (!message) {
        EXPECT_EQ(read_early(e.server()), data);
      }
      e.run();
      ASSERT_TRUE(e.m.p.connected()) << e.why();
      EXPECT_EQ(status_of(e.server()), declined ? GTLS_CLIENT_AUTH_NOT_REQUESTED : GTLS_CLIENT_AUTH_AUTHENTICATED);
      EXPECT_EQ(e.pol.calls, declined ? 0 : 2) << "and only once";
    }
  }
}

TEST(ResumeAuthEarly, AResumedIdentityThePolicyRefusesReadsNoEarlyData) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  Replay rp;
  Env e(kCases[0], GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, {cred.get()});
  e.m.p.scfg.max_early_data = 4096;
  e.m.p.scfg.anti_replay = &Replay::fn;
  e.m.p.scfg.anti_replay_user = &rp;
  e.m.p.ccfg.max_early_data = 4096;
  ASSERT_EQ(e.go(), GTLS_OK);
  ASSERT_TRUE(e.m.p.connected()) << e.why();
  SessionPtr s(e.session());
  e.pol.verdict = 0;
  ASSERT_EQ(e.m.p.again(s.s), GTLS_OK);
  const Bytes data = pattern(300, 4);
  size_t w = 0;
  ASSERT_EQ(gtls_conn_write_early(e.client(), data.data(), data.size(), &w), GTLS_OK);
  e.m.p.carry(e.m.p.c, e.m.p.s, 0);
  EXPECT_TRUE(gtls_conn_is_failed(e.server()));
  EXPECT_EQ(gtls_conn_failure(e.server()), GTLS_ERR_POLICY);
  EXPECT_EQ(gtls_conn_alert(e.server()), GTLS_ALERT_ACCESS_DENIED);
  EXPECT_EQ(rp.calls, 0) << "the replay decision is not reached";
  unsigned char buf[16];
  size_t n = 0;
  (void)gtls_conn_read_early(e.server(), buf, sizeof buf, &n);
  EXPECT_EQ(n, 0u) << "nothing of the early data reaches the caller";
}

/* ------------------------------------------------------------- allocations */

namespace {

/** A full handshake that authenticates the client, or a resumption of @p session, the Nth allocation failing. */
struct SweepResult {
  GTLS_Result create = GTLS_OK;
  bool clean = false;
  bool any_oom = false;
};

SweepResult resume_at(long n, TestAlloc & alloc, const Case & k, const Bytes & root, const Cred & cred,
    const GTLS_TicketKey & key, const GTLS_Session * session) {
  SweepResult out;
  alloc.count = 0;
  alloc.fail_at = -1;
  Env e(k, GTLS_CLIENT_AUTH_REQUIRE, {root}, {&cred});
  e.m.p.keys = {key};
  e.m.require_policies(e.m.p.scfg, {&kPolicy});   /* as the server that issued it, or it would not resume */
  e.m.p.offer = session;
  e.m.p.allocator = &alloc.a;
  alloc.fail_at = n;
  out.create = e.m.p.build();
  if (out.create != GTLS_OK) {
    out.any_oom = out.create == GTLS_ERR_OOM;
    return out;
  }
  e.run();
  GTLS_ClientAuthStatus st = GTLS_CLIENT_AUTH_REFUSED;
  (void)gtls_conn_client_auth(e.server(), &st, nullptr);
  out.clean = e.m.p.connected() && gtls_conn_resumed(e.server()) == 1 && st == GTLS_CLIENT_AUTH_AUTHENTICATED &&
      e.pol.calls == 1 && (k.v12 || gtls_conn_session_count(e.client()) >= 1);
  for (GTLS_Conn * c : {e.client(), e.server()}) {
    if (gtls_conn_is_failed(c)) {
      out.any_oom |= gtls_conn_failure(c) == GTLS_ERR_OOM;
      EXPECT_TRUE(gtls_conn_secrets_are_wiped(c)) << "failure at allocation " << n;
    }
  }
  return out;
}

}  // namespace

TEST(ResumeAuthAlloc, FailingEachAllocationOfAnIdentityResumptionIsReportedAndLeaksNothing) {
  for (int which : {0, 2}) {
    const Case & k = kCases[which];
    SCOPED_TRACE(k.name);
    ClientCa ca("client", 11, {kPolicy});
    std::unique_ptr<Cred> cred = ca.leaf();
    const GTLS_TicketKey key = tkey(3);
    GTLS_Session * session = nullptr;
    {
      Env e(k, GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, {cred.get()});
      e.m.p.keys = {key};
      e.m.require_policies(e.m.p.scfg, {&kPolicy});
      ASSERT_EQ(e.go(), GTLS_OK);
      ASSERT_TRUE(e.m.p.connected()) << e.why();
      session = e.session();
    }
    SessionPtr held(session);
    TestAlloc probe;
    SweepResult clean = resume_at(-1, probe, k, ca.root, *cred, key, session);
    ASSERT_EQ(clean.create, GTLS_OK);
    ASSERT_TRUE(clean.clean) << "the control: with every allocation, it resumes as the identity";
    EXPECT_EQ(probe.live, 0);
    const long total = probe.count;
    ASSERT_GT(total, 10);
    ASSERT_LT(total, 2000);
    for (long n = 0; n < total; n++) {
      TestAlloc alloc;
      SweepResult r = resume_at(n, alloc, k, ca.root, *cred, key, session);
      EXPECT_EQ(alloc.live, 0) << "allocation " << n << " of " << total << " leaked";
      EXPECT_FALSE(r.clean) << "allocation " << n << " of " << total << " failed and nothing noticed";
      if (r.create != GTLS_OK) {
        EXPECT_EQ(r.create, GTLS_ERR_OOM) << n;
      } else {
        EXPECT_TRUE(r.any_oom) << "allocation " << n << " failed and no one reported out-of-memory";
      }
    }
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
