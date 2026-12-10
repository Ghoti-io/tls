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

/* ------------------------------------------------- what the server takes as the name */

namespace {

/** The name gtls_conn_server_name reports, as a string. */
std::string reported(GTLS_Conn * conn) {
  const unsigned char * n = nullptr;
  size_t len = 99;
  EXPECT_EQ(gtls_conn_server_name(conn, &n, &len), GTLS_OK);
  return len == 0 ? std::string() : std::string(reinterpret_cast<const char *>(n), len);
}

/** A server_name extension whose entries are @p entries, each a type and a name. */
Bytes server_name_ext(const std::vector<std::pair<unsigned, std::string>> & entries) {
  Bytes list;
  for (const auto & e : entries) {
    list.push_back(static_cast<unsigned char>(e.first));
    put16(list, e.second.size());
    list.insert(list.end(), e.second.begin(), e.second.end());
  }
  Bytes body;
  put16(body, list.size());
  body.insert(body.end(), list.begin(), list.end());
  return ext_of(GTLS_EXT_SERVER_NAME, body);
}

/** A hello of version @p v carrying @p ext as its server_name. */
Bytes hello_with_ext(unsigned v, const Bytes & ext) {
  if (v == GTLS_VERSION_TLS12) {
    Hello12 h;
    h.extra.push_back(ext);
    return h.build12();
  }
  HelloSpec h;
  h.extra.push_back(ext);
  return h.build();
}

}  // namespace

TEST(ServerNameForm, OneTrailingDotIsDroppedBeforeTheNameIsUsed) {
  /* RFC 6066 section 3 sends the name without a trailing dot; a client that
   * keeps the dot of an absolute name means the same host. The name is
   * matched, acknowledged and reported without it. Only one is dropped: a
   * second leaves a name that ends in a dot, which no identity answers to. */
  for (unsigned v : kBoth) {
    SCOPED_TRACE(vname(v));
    {
      Two t(v);
      t.s.cfg.strict_server_name = 1;
      ASSERT_EQ(t.s.build(), GTLS_OK);
      ASSERT_EQ(t.s.hello(hello_for(v, "www.example.com.")), GTLS_OK);
      EXPECT_EQ(t.index(), 1u);
      EXPECT_EQ(t.acknowledged(), 1);
      EXPECT_EQ(reported(t.s.conn), "www.example.com");
    }
    {
      Two t(v);
      t.s.cfg.strict_server_name = 1;
      ASSERT_EQ(t.s.build(), GTLS_OK);
      t.s.hello(hello_for(v, "www.example.com.."));
      t.expect_refused(GTLS_ERR_SERVER_NAME, GTLS_ALERT_UNRECOGNIZED_NAME);
    }
  }
}

TEST(ServerNameForm, AnIpLiteralIsTakenAsNoName) {
  /* RFC 6066 section 3: "Literal IPv4 and IPv6 addresses are not permitted
   * in HostName." One sent anyway names nothing: never acknowledged nor
   * reported, served by the default under strict_server_name, refused under
   * require_server_name as a hello without a name is. With a trailing dot,
   * and IPv6 in brackets or not. */
  const char * const literals[] = {"192.0.2.1", "192.0.2.1.", "2001:db8::1", "[2001:db8::1]", "::ffff:192.0.2.1"};
  for (unsigned v : kBoth) {
    for (const char * lit : literals) {
      SCOPED_TRACE(vname(v));
      SCOPED_TRACE(lit);
      for (int strict = 0; strict < 2; strict++) {
        SCOPED_TRACE(strict);
        Two t(v);
        t.s.cfg.strict_server_name = strict;
        t.s.cfg.default_identity = 1;
        ASSERT_EQ(t.s.build(), GTLS_OK);
        ASSERT_EQ(t.s.hello(hello_for(v, lit)), GTLS_OK);
        EXPECT_EQ(t.index(), 1u);
        EXPECT_EQ(t.acknowledged(), 0);
        EXPECT_EQ(reported(t.s.conn), "");
      }
      Two t(v);
      t.s.cfg.require_server_name = 1;
      ASSERT_EQ(t.s.build(), GTLS_OK);
      t.s.hello(hello_for(v, lit));
      t.expect_refused(GTLS_ERR_SERVER_NAME, v == GTLS_VERSION_TLS13
          ? GTLS_ALERT_MISSING_EXTENSION : GTLS_ALERT_HANDSHAKE_FAILURE);
    }
  }
  /* The control: a name shaped nearly like one is still a name. */
  Two t(GTLS_VERSION_TLS13);
  t.s.cfg.strict_server_name = 1;
  ASSERT_EQ(t.s.build(), GTLS_OK);
  t.s.hello(hello_for(GTLS_VERSION_TLS13, "192.0.2.1.example"));
  t.expect_refused(GTLS_ERR_SERVER_NAME, GTLS_ALERT_UNRECOGNIZED_NAME);
}

TEST(ServerNameForm, AnExtensionThatNamesNoHostIsUnusable) {
  /* server_name sent with no host_name entry in it (only an entry of another
   * type), or with a host_name that is only a dot. Under require_server_name
   * it is there and of no use: illegal_parameter in either version. Under
   * strict_server_name alone it is a hello without a name. */
  const Bytes kinds[] = {server_name_ext({{1, "x"}}), server_name_ext({{0, "."}})};
  for (unsigned v : kBoth) {
    for (size_t k = 0; k < 2; k++) {
      SCOPED_TRACE(vname(v));
      SCOPED_TRACE(k);
      {
        Two t(v);
        t.s.cfg.require_server_name = 1;
        ASSERT_EQ(t.s.build(), GTLS_OK);
        t.s.hello(hello_with_ext(v, kinds[k]));
        t.expect_refused(GTLS_ERR_SERVER_NAME, GTLS_ALERT_ILLEGAL_PARAMETER);
      }
      {
        Two t(v);
        t.s.cfg.strict_server_name = 1;
        t.s.cfg.default_identity = 1;
        ASSERT_EQ(t.s.build(), GTLS_OK);
        ASSERT_EQ(t.s.hello(hello_with_ext(v, kinds[k])), GTLS_OK);
        EXPECT_EQ(t.index(), 1u);
        EXPECT_EQ(t.acknowledged(), 0);
      }
    }
  }
}

TEST(ServerNameForm, AnIdentityNameThatEndsInADotOrIsAnAddressIsRefused) {
  /* Neither could ever be matched: a received name loses its trailing dot,
   * and an address is never a name. */
  const char * const bad[] = {"www.example.com.", "192.0.2.1", "2001:db8::1", "[2001:db8::1]"};
  for (const char * name : bad) {
    SCOPED_TRACE(name);
    Two t(GTLS_VERSION_TLS13);
    t.s.names[1] = {"www.example.com", name};
    EXPECT_EQ(t.s.build(), GTLS_ERR_INVALID);
  }
  Two t(GTLS_VERSION_TLS13);
  t.s.names[1] = {"www.example.com", "192.0.2.1.example"};
  EXPECT_EQ(t.s.build(), GTLS_OK) << "the control";
}

TEST(ServerNameForm, ARefusedNameStaysReadable) {
  /* To log what was refused. Another failure still reads as failed. */
  for (unsigned v : kBoth) {
    SCOPED_TRACE(vname(v));
    {
      Two t(v);
      t.s.cfg.strict_server_name = 1;
      ASSERT_EQ(t.s.build(), GTLS_OK);
      t.s.hello(hello_for(v, "Nobody.Example."));
      t.expect_refused(GTLS_ERR_SERVER_NAME, GTLS_ALERT_UNRECOGNIZED_NAME);
      EXPECT_EQ(reported(t.s.conn), "Nobody.Example");
    }
    {
      Two t(v);
      t.s.cfg.require_server_name = 1;
      ASSERT_EQ(t.s.build(), GTLS_OK);
      t.s.hello(hello_for(v, nullptr));
      ASSERT_EQ(gtls_conn_failure(t.s.conn), GTLS_ERR_SERVER_NAME);
      EXPECT_EQ(reported(t.s.conn), "");
    }
    {
      Two t(v);
      t.s.cfg.strict_server_name = 1;
      ASSERT_EQ(t.s.build(), GTLS_OK);
      t.s.hello(hello_for(v, "www.example.com", {0x0804, 0x0401}, {0xC02F}));
      ASSERT_EQ(gtls_conn_failure(t.s.conn), GTLS_ERR_NO_COMMON);
      const unsigned char * n = nullptr;
      size_t len = 0;
      EXPECT_EQ(gtls_conn_server_name(t.s.conn, &n, &len), GTLS_ERR_FAILED);
    }
  }
}

TEST(ServerNameSettings, BothTogetherWithNoNamedIdentityAreRefused) {
  /* They would refuse every hello: one without a name by the one, any name
   * by the other. Either alone, or both with a named identity, is a server. */
  for (int strict = 0; strict < 2; strict++) {
    for (int require = 0; require < 2; require++) {
      SCOPED_TRACE(strict);
      SCOPED_TRACE(require);
      Two t(GTLS_VERSION_TLS13);
      t.s.names[0].clear();
      t.s.names[1].clear();
      t.s.cfg.strict_server_name = strict;
      t.s.cfg.require_server_name = require;
      EXPECT_EQ(t.s.build(), strict && require ? GTLS_ERR_INVALID : GTLS_OK);
    }
  }
  Two t(GTLS_VERSION_TLS13);
  t.s.names[0].clear();
  t.s.cfg.strict_server_name = 1;
  t.s.cfg.require_server_name = 1;
  EXPECT_EQ(t.s.build(), GTLS_OK) << "one named identity is enough";
}

TEST(ServerNameSettings, BothOnRefuseAHelloWithoutANameWithTheVersionsAlert) {
  for (unsigned v : kBoth) {
    SCOPED_TRACE(vname(v));
    Two t(v);
    t.s.cfg.strict_server_name = 1;
    t.s.cfg.require_server_name = 1;
    ASSERT_EQ(t.s.build(), GTLS_OK);
    t.s.hello(hello_for(v, nullptr));
    t.expect_refused(GTLS_ERR_SERVER_NAME, v == GTLS_VERSION_TLS13
        ? GTLS_ALERT_MISSING_EXTENSION : GTLS_ALERT_HANDSHAKE_FAILURE);
  }
}

TEST(ServerNameSettings, AClientDialingAnAddressIsServedByTheDefaultUnderStrict) {
  /* The library's own client sends no server_name for an IP literal (RFC
   * 6066 section 3), so a strict server serves it with the default: here a
   * nameless identity whose certificate carries the address, which the
   * client checks. */
  for (unsigned v : kBoth) {
    SCOPED_TRACE(vname(v));
    std::unique_ptr<Cred> addr(new Cred);
    {
      Pki pki;
      CertSpec l;
      l.ip = Bytes{192, 0, 2, 1};
      l.has_eku = true;
      l.eku_server = true;
      addr->root = pki.root;
      addr->chain = {make_cert(l), pki.inter};
      addr->pkcs8 = ed_pkcs8(3);
      addr->name = "192.0.2.1";
      addr->load_key();
    }
    std::unique_ptr<Cred> named = ed_cred("x.test");
    Pair p(std::vector<Cred *>{addr.get(), named.get()});
    p.names[0].clear();
    p.host = "192.0.2.1";
    p.ccfg.versions = v;
    p.scfg.versions = v;
    p.scfg.strict_server_name = 1;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    ASSERT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.c.conn)) << " / "
                               << result_name(gtls_conn_failure(p.s.conn));
    size_t i = 9;
    ASSERT_EQ(gtls_conn_identity(p.s.conn, &i), GTLS_OK);
    EXPECT_EQ(i, 0u);
    EXPECT_EQ(reported(p.s.conn), "");
  }
}

/* ------------------------------------------------------------- after a retry */

TEST(ServerNameRetry, ASecondHelloThatChangesOrDropsTheNameIsIllegalUnderEverySetting) {
  /* RFC 8446 section 4.1.2: the second ClientHello is the first, changed
   * only where it allows, and server_name is not among those. The comparison
   * comes before the settings look at the name, so the answer is
   * illegal_parameter whatever they are: never unrecognized_name for a name
   * that should not have changed, nor missing_extension for one dropped. */
  struct Case {
    const char * what;
    const char * second;   /* NULL: dropped */
    bool ok;
  };
  const Case cases[] = {
      {"kept (the control)", "www.example.com", true},
      {"changed to another the server serves", "rsa.example.com", false},
      {"changed to one it does not", "nobody.example", false},
      {"dropped", nullptr, false},
  };
  GTLS_Group order[1] = {GTLS_GROUP_SECP256R1};
  for (int setting = 0; setting < 3; setting++) {
    for (const Case & k : cases) {
      SCOPED_TRACE(setting == 0 ? "no setting" : setting == 1 ? "strict" : "require");
      SCOPED_TRACE(k.what);
      Two t(GTLS_VERSION_TLS13);
      t.s.cfg.groups = order;
      t.s.cfg.group_count = 1;
      t.s.cfg.strict_server_name = setting == 1;
      t.s.cfg.require_server_name = setting == 2;
      ASSERT_EQ(t.s.build(), GTLS_OK);
      HelloSpec h1;
      h1.has_sni = true;
      h1.sni = "www.example.com";
      ASSERT_EQ(t.s.hello(h1.build()), GTLS_OK);
      ASSERT_EQ(t.s.state(), GTLS_STATE_S_WAIT_CH2) << "a HelloRetryRequest";
      HelloSpec h2 = h1;
      h2.shares = {{GTLS_GROUP_SECP256R1, client_share(GTLS_GROUP_SECP256R1)}};
      h2.has_sni = k.second != nullptr;
      h2.sni = k.second != nullptr ? k.second : "";
      const GTLS_Result got = t.s.hello(h2.build());
      if (k.ok) {
        EXPECT_EQ(got, GTLS_OK) << result_name(got);
        EXPECT_EQ(t.index(), 1u);
        continue;
      }
      EXPECT_EQ(got, GTLS_ERR_PROTOCOL) << result_name(got);
      EXPECT_EQ(t.s.alert(), GTLS_ALERT_ILLEGAL_PARAMETER);
    }
  }
}

/* ------------------------------------------- before a ticket is opened */

namespace {

/** The leaf a ticket's client identity carries; opening the ticket copies it into a block of its own. */
const Bytes kTicketLeaf(333, 0x5a);

/** A ticket for version @p version, sealed under @p key, that carries a client identity. */
Bytes identity_ticket(const GTLS_TicketKey & key, uint16_t version) {
  GTLS_TicketPlain p;
  std::memset(&p, 0, sizeof p);
  p.version = version;
  if (version == 0x0304) {
    p.suite = GTLS_SUITE_AES_128_GCM_SHA256;
    p.psk_len = 32;
    std::memset(p.psk, 2, p.psk_len);
  } else {
    p.suite = 0xC02F;
    std::memset(p.master, 3, sizeof p.master);
    p.ems = 1;
  }
  p.issued = kNow - 10;
  p.lifetime = 3600;
  std::memcpy(p.sni, "www.example.com", 15);
  p.sni_len = 15;
  p.identity = 1;
  p.not_after = kNow + 1000;
  p.leaf = kTicketLeaf.data();
  p.leaf_len = kTicketLeaf.size();
  const Bytes nonce(12, 2);
  Bytes out(4096);
  size_t n = 0;
  EXPECT_EQ(t_ticket_seal(&key, 1, kNow, nonce.data(), &p, out.data(), out.size(), &n), GTLS_OK);
  out.resize(n);
  return out;
}

}  // namespace

TEST(StrictServerName, AnUnrecognizedNameIsRefusedBeforeAnyTicketIsOpened) {
  /* Opening a ticket that carries a client's identity allocates a block of
   * the leaf's size, and the allocator here fails that one allocation and
   * counts it. Refused at the name, the ticket is never opened (no such
   * request); the control, a recognized name, opens it and so meets the
   * failure. Both versions: a pre_shared_key under 1.3, a session_ticket
   * under 1.2. */
  for (unsigned v : kBoth) {
    for (int recognized = 0; recognized < 2; recognized++) {
      SCOPED_TRACE(vname(v));
      SCOPED_TRACE(recognized);
      TestAlloc alloc;
      Two t(v);
      t.s.allocator = &alloc.a;
      t.s.keys = {ticket_key()};
      t.s.cfg.strict_server_name = 1;
      ASSERT_EQ(t.s.build(), GTLS_OK);
      const char * name = recognized ? "www.example.com" : "nobody.example";
      Bytes hello;
      if (v == GTLS_VERSION_TLS13) {
        HelloSpec h;
        h.has_sni = true;
        h.sni = name;
        h.psk_ids = {identity_ticket(t.s.keys[0], 0x0304)};
        h.psk_binders = 1;
        hello = h.build();
      } else {
        Hello12 h;
        h.has_sni = true;
        h.sni = name;
        h.extra.push_back(ext_of(GTLS_EXT_SESSION_TICKET, identity_ticket(t.s.keys[0], 0x0303)));
        hello = h.build12();
      }
      alloc.fail_size = kTicketLeaf.size();
      alloc.fail_size_hits = 0;
      t.s.hello(hello);
      if (recognized) {
        EXPECT_EQ(alloc.fail_size_hits, 1) << "the control: the ticket was opened";
        EXPECT_EQ(t.s.result, GTLS_ERR_OOM) << result_name(t.s.result);
        continue;
      }
      EXPECT_EQ(alloc.fail_size_hits, 0) << "the ticket was not opened";
      t.expect_refused(GTLS_ERR_SERVER_NAME, GTLS_ALERT_UNRECOGNIZED_NAME);
    }
  }
}

namespace {

/** The replay decision, counted. */
struct Replay {
  int calls = 0;
  static int fn(void * user, const unsigned char *, int64_t, uint32_t) {
    static_cast<Replay *>(user)->calls++;
    return 1;
  }
};

}  // namespace

TEST(StrictServerName, EarlyDataUnderAnUnrecognizedNameIsNeverAccepted) {
  /* A session for x.test, with early data allowed; then the same ticket,
   * with early data written, at a server whose identities no longer answer
   * to x.test. Refused at the name: the anti-replay decision, which comes
   * only once a ticket has been opened and could be used, is never asked,
   * and the server has no early data to give. */
  Held h;
  Replay issued;
  {
    Resuming first;
    first.p.scfg.max_early_data = 1000;
    first.p.scfg.anti_replay = &Replay::fn;   /* a server that allows early data decides on replays */
    first.p.scfg.anti_replay_user = &issued;
    first.p.ccfg.max_early_data = 1000;
    ASSERT_EQ(first.p.build(), GTLS_OK);
    first.p.run();
    ASSERT_TRUE(first.p.connected());
    ASSERT_GT(gtls_conn_session_count(first.p.c.conn), 0u);
    ASSERT_EQ(gtls_conn_session(first.p.c.conn, 0, &h.s), GTLS_OK);
  }
  for (int recognized = 0; recognized < 2; recognized++) {
    SCOPED_TRACE(recognized);
    Replay rp;
    Resuming n;
    if (!recognized) {
      n.p.names[0] = {"y.test"};
    }
    n.p.scfg.strict_server_name = 1;
    n.p.scfg.max_early_data = 1000;
    n.p.scfg.anti_replay = &Replay::fn;
    n.p.scfg.anti_replay_user = &rp;
    n.p.ccfg.max_early_data = 1000;
    n.p.offer = h.s;
    ASSERT_EQ(n.p.build(), GTLS_OK);
    const Bytes data(20, 'e');
    size_t w = 0;
    ASSERT_EQ(gtls_conn_write_early(n.p.c.conn, data.data(), data.size(), &w), GTLS_OK);
    ASSERT_EQ(w, data.size());
    n.p.run();
    if (recognized) {
      ASSERT_TRUE(n.p.connected()) << "the control";
      EXPECT_EQ(rp.calls, 1) << "the control: asked once the ticket was opened";
      continue;
    }
    EXPECT_FALSE(n.p.connected());
    EXPECT_EQ(gtls_conn_failure(n.p.s.conn), GTLS_ERR_SERVER_NAME);
    EXPECT_EQ(rp.calls, 0) << "never asked";
    unsigned char buf[64];
    size_t got = 0;
    EXPECT_NE(gtls_conn_read_early(n.p.s.conn, buf, sizeof buf, &got), GTLS_OK);
    EXPECT_EQ(got, 0u) << "no early data accepted";
  }
}

TEST(StrictServerName, ATls12TicketIsCreditedByNameOrRefusedWithTheName) {
  /* A TLS 1.2 session for www.example.com, the P-256 identity's name, the
   * RSA one the default. Resumed under strict_server_name it is credited to
   * the identity the name matches; at a server whose identities no longer
   * answer to the name, refused with unrecognized_name and not resumed. */
  std::unique_ptr<Cred> p256 = file_cred("p256");
  std::unique_ptr<Cred> rsa = file_cred("rsa");
  Held h;
  {
    Pair p(std::vector<Cred *>{p256.get(), rsa.get()});
    p.ccfg.versions = GTLS_VERSION_TLS12;
    p.scfg.versions = GTLS_VERSION_TLS12;
    p.keys = {ticket_key()};
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    ASSERT_TRUE(p.connected());
    ASSERT_GT(gtls_conn_session_count(p.c.conn), 0u);
    ASSERT_EQ(gtls_conn_session(p.c.conn, 0, &h.s), GTLS_OK);
  }
  for (int recognized = 0; recognized < 2; recognized++) {
    SCOPED_TRACE(recognized);
    Pair p(std::vector<Cred *>{p256.get(), rsa.get()});
    p.ccfg.versions = GTLS_VERSION_TLS12;
    p.scfg.versions = GTLS_VERSION_TLS12;
    p.keys = {ticket_key()};
    p.scfg.default_identity = 1;
    p.scfg.strict_server_name = 1;
    if (!recognized) {
      p.names[0] = {"other.example.com"};
    }
    p.offer = h.s;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    if (recognized) {
      ASSERT_TRUE(p.connected());
      EXPECT_EQ(gtls_conn_resumed(p.s.conn), 1);
      size_t i = 9;
      ASSERT_EQ(gtls_conn_identity(p.s.conn, &i), GTLS_OK);
      EXPECT_EQ(i, 0u) << "credited to the identity the name matches, not the default";
      continue;
    }
    EXPECT_FALSE(p.connected());
    EXPECT_EQ(gtls_conn_failure(p.s.conn), GTLS_ERR_SERVER_NAME);
    EXPECT_EQ(gtls_conn_alert(p.s.conn), GTLS_ALERT_UNRECOGNIZED_NAME);
    EXPECT_EQ(gtls_conn_resumed(p.s.conn), 0);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
