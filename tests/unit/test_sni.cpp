/**
 * @file
 *
 * A server's two settings for the client's server_name, under both versions:
 * strict_server_name, which refuses a name no identity's names serve with a
 * fatal unrecognized_name (RFC 9325 section 3.7) and never answers a
 * recognized name with the default identity's certificate for another; and
 * require_server_name, which refuses a ClientHello that names nothing
 * (missing_extension under TLS 1.3, RFC 8446 section 9.2; handshake_failure
 * under TLS 1.2). Each is off by default, and they are independent: an IP
 * literal client sends no name (RFC 6066 section 3), and strictness about
 * names does not refuse it. tools/controls.sh plants the absence of each
 * check against the test that names it.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "hello.h"
#include "rfc_run.h"

#include <cstring>

using namespace gtlstest;

namespace {

const unsigned kBoth[] = {GTLS_VERSION_TLS13, GTLS_VERSION_TLS12};

const char * vname(unsigned v) {
  return v == GTLS_VERSION_TLS13 ? "TLS 1.3" : "TLS 1.2";
}

/**
 * A ClientHello of version @p v (1.3's own, or the one a 1.2 client sends),
 * naming @p sni (none when NULL), offering @p sigs when not empty and the
 * TLS 1.2 suites @p suites12 when not empty.
 */
Bytes hello_for(unsigned v, const char * sni, std::vector<unsigned> sigs = {},
    std::vector<unsigned> suites12 = {}) {
  if (v == GTLS_VERSION_TLS12) {
    Hello12 h;
    if (sni != nullptr) {
      h.has_sni = true;
      h.sni = sni;
    }
    if (!sigs.empty()) h.sigs = sigs;
    if (!suites12.empty()) h.suites = suites12;
    return h.build12();
  }
  HelloSpec h;
  if (sni != nullptr) {
    h.has_sni = true;
    h.sni = sni;
  }
  if (!sigs.empty()) h.sigs = sigs;
  return h.build();
}

/**
 * Two identities on the record stream, the RSA one first (the default unless
 * a test says otherwise) and the P-256 one second, each answering to its own
 * name; either version.
 */
struct Two {
  std::unique_ptr<Cred> rsa = file_cred("rsa");      /* rsa.example.com */
  std::unique_ptr<Cred> p256 = file_cred("p256");    /* www.example.com */
  StreamSrv s;
  explicit Two(unsigned v) : s(std::vector<Cred *>{rsa.get(), p256.get()}, v) {}
  size_t index() {
    size_t i = 99;
    EXPECT_EQ(gtls_conn_identity(s.conn, &i), GTLS_OK);
    return i;
  }
  int acknowledged() {
    int ack = -1;
    EXPECT_EQ(gtls_conn_server_name_acknowledged(s.conn, &ack), GTLS_OK);
    return ack;
  }
  /** The refusal, on the wire as well: one plaintext alert record, fatal. */
  void expect_refused(GTLS_Result want, unsigned alert) {
    EXPECT_EQ(s.result, want);
    EXPECT_TRUE(gtls_conn_is_failed(s.conn));
    EXPECT_EQ(gtls_conn_failure(s.conn), want);
    EXPECT_EQ(s.alert(), alert);
    ASSERT_EQ(s.records.size(), 1u);
    EXPECT_EQ(s.records[0].type, GTLS_CT_ALERT);
    EXPECT_EQ(s.records[0].body, (Bytes{2, static_cast<unsigned char>(alert)}))
        << "a fatal-level alert";
  }
};

}  // namespace

/* ------------------------------------------------------------- strict_server_name */

TEST(StrictServerName, IsOffByDefaultAndAnUnknownNameGetsTheDefaultIdentity) {
  for (unsigned v : kBoth) {
    SCOPED_TRACE(vname(v));
    Two t(v);
    t.s.cfg.default_identity = 1;
    ASSERT_EQ(t.s.build(), GTLS_OK);
    ASSERT_EQ(t.s.hello(hello_for(v, "nobody.example")), GTLS_OK);
    EXPECT_EQ(t.index(), 1u) << "RFC 6066 section 3 allows carrying on, and the default carries on";
    EXPECT_EQ(t.acknowledged(), 0) << "the name chose nothing";
  }
}

TEST(StrictServerName, RefusesANameNoIdentityServesWithAFatalUnrecognizedName) {
  for (unsigned v : kBoth) {
    SCOPED_TRACE(vname(v));
    Two t(v);
    t.s.cfg.strict_server_name = 1;
    ASSERT_EQ(t.s.build(), GTLS_OK);
    t.s.hello(hello_for(v, "nobody.example"));
    t.expect_refused(GTLS_ERR_SERVER_NAME, GTLS_ALERT_UNRECOGNIZED_NAME);
    size_t i = 0;
    EXPECT_EQ(gtls_conn_identity(t.s.conn, &i), GTLS_ERR_FAILED) << "no identity was chosen";
  }
}

TEST(StrictServerName, ServesEveryNameAnIdentityAnswersToExactlyOrByAWildcard) {
  for (unsigned v : kBoth) {
    SCOPED_TRACE(vname(v));
    struct Case {
      const char * name;
      GTLS_Result result;
      size_t index;
    };
    const Case cases[] = {
        {"rsa.example.com", GTLS_OK, 0},
        {"WWW.Example.COM", GTLS_OK, 1},           /* names compare without ASCII case */
        {"a.wild.example", GTLS_OK, 1},            /* the wildcard's one label */
        {"a.b.wild.example", GTLS_ERR_SERVER_NAME, 0}, /* ... and not two */
        {"wild.example", GTLS_ERR_SERVER_NAME, 0},  /* ... nor none */
    };
    for (const Case & k : cases) {
      SCOPED_TRACE(k.name);
      Two t(v);
      t.s.names[1] = {"www.example.com", "*.wild.example"};
      t.s.cfg.strict_server_name = 1;
      ASSERT_EQ(t.s.build(), GTLS_OK);
      GTLS_Result r = t.s.hello(hello_for(v, k.name));
      if (k.result != GTLS_OK) {
        t.expect_refused(k.result, GTLS_ALERT_UNRECOGNIZED_NAME);
        continue;
      }
      ASSERT_EQ(r, GTLS_OK);
      EXPECT_EQ(t.index(), k.index);
      EXPECT_EQ(t.acknowledged(), 1);
    }
  }
}

TEST(StrictServerName, NeverAnswersARecognizedNameWithTheDefaultIdentity) {
  /* The name is the P-256 identity's, and the hello leaves it nothing to
   * serve with: under 1.3 no ECDSA scheme, under 1.2 only an RSA suite. The
   * default (the RSA identity) could serve, with a certificate for another
   * name; without the setting it does, and under it the handshake fails. */
  for (unsigned v : kBoth) {
    SCOPED_TRACE(vname(v));
    const std::vector<unsigned> sigs = {0x0804, 0x0401};
    const std::vector<unsigned> suites = {0xC02F};
    {
      Two t(v);
      ASSERT_EQ(t.s.build(), GTLS_OK);
      ASSERT_EQ(t.s.hello(hello_for(v, "www.example.com", sigs, suites)), GTLS_OK);
      EXPECT_EQ(t.index(), 0u) << "without the setting, the default";
      EXPECT_EQ(t.acknowledged(), 0);
    }
    {
      Two t(v);
      t.s.cfg.strict_server_name = 1;
      ASSERT_EQ(t.s.build(), GTLS_OK);
      t.s.hello(hello_for(v, "www.example.com", sigs, suites));
      t.expect_refused(GTLS_ERR_NO_COMMON, GTLS_ALERT_HANDSHAKE_FAILURE);
    }
    {
      /* A second identity for the name that can serve is still taken. */
      Two t(v);
      t.s.names[0] = {"rsa.example.com", "www.example.com"};
      t.s.cfg.strict_server_name = 1;
      ASSERT_EQ(t.s.build(), GTLS_OK);
      ASSERT_EQ(t.s.hello(hello_for(v, "www.example.com", sigs, suites)), GTLS_OK);
      EXPECT_EQ(t.index(), 0u);
      EXPECT_EQ(t.acknowledged(), 1) << "chosen by the name this time";
    }
  }
}

TEST(StrictServerName, AnIdentityWithNoNamesServesOnlyAHelloWithoutOne) {
  for (unsigned v : kBoth) {
    SCOPED_TRACE(vname(v));
    {
      Two t(v);
      t.s.names[0].clear();
      t.s.names[1].clear();
      t.s.cfg.strict_server_name = 1;
      ASSERT_EQ(t.s.build(), GTLS_OK) << "a context of nameless identities is not refused";
      t.s.hello(hello_for(v, "rsa.example.com"));
      t.expect_refused(GTLS_ERR_SERVER_NAME, GTLS_ALERT_UNRECOGNIZED_NAME);
    }
    {
      Two t(v);
      t.s.names[0].clear();
      t.s.names[1].clear();
      t.s.cfg.strict_server_name = 1;
      ASSERT_EQ(t.s.build(), GTLS_OK);
      ASSERT_EQ(t.s.hello(hello_for(v, nullptr)), GTLS_OK);
      EXPECT_EQ(t.index(), 0u);
    }
  }
}

namespace {

GTLS_TicketKey ticket_key() {
  GTLS_TicketKey k;
  std::memset(&k, 0, sizeof k);
  for (unsigned i = 0; i < GTLS_TICKET_KEY_NAME_LEN; i++) k.name[i] = static_cast<unsigned char>(0x40 + i);
  for (unsigned i = 0; i < GTLS_TICKET_KEY_LEN; i++) k.key[i] = static_cast<unsigned char>(7 * i + 1);
  k.not_before = kNow - 1000;
  k.not_after = kNow + 1000000;
  return k;
}

/**
 * Two identities over TLS 1.3 with a keyring: the Ed25519 one for x.test,
 * first, and the RSA one, the default. The client dials x.test.
 */
struct Resuming {
  std::unique_ptr<Cred> ed = ed_cred("x.test");
  std::unique_ptr<Cred> rsa = file_cred("rsa");
  Pair p;
  Resuming() : p(std::vector<Cred *>{ed.get(), rsa.get()}) {
    p.keys = {ticket_key()};
    p.scfg.default_identity = 1;
  }
};

struct Held {
  GTLS_Session * s = nullptr;
  ~Held() { gtls_session_free(s); }
};

/** A session for x.test, from a full handshake under no setting. */
void issue(Held & h) {
  Resuming first;
  ASSERT_EQ(first.p.build(), GTLS_OK);
  first.p.run();
  ASSERT_TRUE(first.p.connected());
  size_t i = 9;
  ASSERT_EQ(gtls_conn_identity(first.p.s.conn, &i), GTLS_OK);
  ASSERT_EQ(i, 0u);
  ASSERT_GT(gtls_conn_session_count(first.p.c.conn), 0u);
  ASSERT_EQ(gtls_conn_session(first.p.c.conn, 0, &h.s), GTLS_OK);
}

}  // namespace

TEST(StrictServerName, AResumptionIsCreditedToAnIdentityTheNameMatches) {
  /* The resuming client lists only RSA-PSS, which the Ed25519 identity x.test
   * names cannot make. A resumption signs nothing, so it goes ahead either
   * way; without the setting the default is credited with it, and under it
   * the identity the name matches. */
  Held h;
  issue(h);
  ASSERT_NE(h.s, nullptr);
  const GCERT_SigScheme pss[] = {GCERT_SIG_RSA_PSS_SHA256};
  for (int strict = 0; strict < 2; strict++) {
    SCOPED_TRACE(strict);
    Resuming n;
    n.p.scfg.strict_server_name = strict;
    n.p.ccfg.sig_algs = pss;
    n.p.ccfg.sig_alg_count = 1;
    n.p.offer = h.s;
    ASSERT_EQ(n.p.build(), GTLS_OK);
    n.p.run();
    ASSERT_TRUE(n.p.connected());
    EXPECT_EQ(gtls_conn_resumed(n.p.s.conn), 1);
    size_t i = 9;
    ASSERT_EQ(gtls_conn_identity(n.p.s.conn, &i), GTLS_OK);
    EXPECT_EQ(i, strict ? 0u : 1u);
  }
}

TEST(StrictServerName, AValidTicketDoesNotGetAnUnrecognizedNamePast) {
  /* The same ticket, at a server whose identities no longer answer to x.test:
   * refused at the name, before the ticket is opened. */
  Held h;
  issue(h);
  ASSERT_NE(h.s, nullptr);
  Resuming n;
  n.p.names[0] = {"y.test"};
  n.p.scfg.strict_server_name = 1;
  n.p.offer = h.s;
  ASSERT_EQ(n.p.build(), GTLS_OK);
  n.p.run();
  EXPECT_FALSE(n.p.connected());
  EXPECT_EQ(gtls_conn_failure(n.p.s.conn), GTLS_ERR_SERVER_NAME);
  EXPECT_EQ(gtls_conn_alert(n.p.s.conn), GTLS_ALERT_UNRECOGNIZED_NAME);
  EXPECT_EQ(gtls_conn_failure(n.p.c.conn), GTLS_ERR_ALERT);
  EXPECT_EQ(gtls_conn_peer_alert(n.p.c.conn), GTLS_ALERT_UNRECOGNIZED_NAME);
}

/* ------------------------------------------------------------ require_server_name */

TEST(RequireServerName, IsOffByDefaultAndAHelloWithoutANameGetsTheDefaultIdentity) {
  /* An IP-literal client names nothing (RFC 6066 section 3), and strictness
   * about names does not refuse it. */
  for (unsigned v : kBoth) {
    for (int strict = 0; strict < 2; strict++) {
      SCOPED_TRACE(vname(v));
      SCOPED_TRACE(strict);
      Two t(v);
      t.s.cfg.default_identity = 1;
      t.s.cfg.strict_server_name = strict;
      ASSERT_EQ(t.s.build(), GTLS_OK);
      ASSERT_EQ(t.s.hello(hello_for(v, nullptr)), GTLS_OK);
      EXPECT_EQ(t.index(), 1u);
      EXPECT_EQ(t.acknowledged(), 0) << "nothing was sent to acknowledge";
    }
  }
}

TEST(RequireServerName, RefusesAHelloWithoutANameWithTheVersionsAlert) {
  for (unsigned v : kBoth) {
    SCOPED_TRACE(vname(v));
    Two t(v);
    t.s.cfg.require_server_name = 1;
    ASSERT_EQ(t.s.build(), GTLS_OK);
    t.s.hello(hello_for(v, nullptr));
    t.expect_refused(GTLS_ERR_SERVER_NAME, v == GTLS_VERSION_TLS13
        ? GTLS_ALERT_MISSING_EXTENSION : GTLS_ALERT_HANDSHAKE_FAILURE);
  }
}

TEST(RequireServerName, AloneLeavesAnUnknownNameToTheDefaultIdentity) {
  for (unsigned v : kBoth) {
    SCOPED_TRACE(vname(v));
    Two t(v);
    t.s.cfg.require_server_name = 1;
    t.s.cfg.default_identity = 1;
    ASSERT_EQ(t.s.build(), GTLS_OK);
    ASSERT_EQ(t.s.hello(hello_for(v, "nobody.example")), GTLS_OK);
    EXPECT_EQ(t.index(), 1u);
  }
}

/* ------------------------------------------------------------------- both ends */

TEST(ServerNameSettings, AClientContextRefusesEither) {
  std::unique_ptr<Cred> cred = ed_cred();
  for (int which = 0; which < 2; which++) {
    SCOPED_TRACE(which);
    Pair p(*cred);
    (which == 0 ? p.ccfg.strict_server_name : p.ccfg.require_server_name) = 1;
    EXPECT_EQ(p.build(), GTLS_ERR_INVALID);
  }
}

TEST(ServerNameSettings, AClientDialingANameTheServerServesConnectsUnderBoth) {
  for (unsigned v : kBoth) {
    SCOPED_TRACE(vname(v));
    std::unique_ptr<Cred> cred = file_cred("p256");
    Pair p(*cred);
    p.ccfg.versions = v;
    p.scfg.versions = v;
    p.scfg.strict_server_name = 1;
    p.scfg.require_server_name = 1;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    ASSERT_TRUE(p.connected());
    int ack = 0;
    ASSERT_EQ(gtls_conn_server_name_acknowledged(p.c.conn, &ack), GTLS_OK);
    EXPECT_EQ(ack, 1);
  }
}

TEST(ServerNameSettings, AClientDialingAnotherNameIsToldUnrecognizedName) {
  for (unsigned v : kBoth) {
    SCOPED_TRACE(vname(v));
    std::unique_ptr<Cred> cred = file_cred("p256");
    Pair p(*cred);
    p.ccfg.versions = v;
    p.scfg.versions = v;
    p.scfg.strict_server_name = 1;
    p.host = "elsewhere.example";
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    EXPECT_FALSE(p.connected());
    EXPECT_EQ(gtls_conn_failure(p.s.conn), GTLS_ERR_SERVER_NAME);
    EXPECT_EQ(gtls_conn_failure(p.c.conn), GTLS_ERR_ALERT);
    EXPECT_EQ(gtls_conn_peer_alert(p.c.conn), GTLS_ALERT_UNRECOGNIZED_NAME);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
