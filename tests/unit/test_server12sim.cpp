/**
 * @file
 *
 * The TLS 1.2 server against a scripted TLS 1.2 client (sim.h), row by row
 * of what a 1.2 server must accept and refuse: the whole handshake with
 * keys and Finished checked independently, the version and the sentinel,
 * the ClientHello's requirements, the client's flight with each way it can
 * go wrong, and renegotiation.
 *
 * Rows tested elsewhere, by the same names in spirit: the loopback matrix,
 * the joint choice, signature_algorithms_cert, tickets and the key-usage
 * limit in test_server12.cpp (Server12Loopback, Server12Choice,
 * Server12After); the message interface and the HTTP/2 defaults in
 * test_client.cpp (Context12).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "hello.h"

using namespace gtlstest;

namespace {

/** A scripted client and a stream server, and how far the handshake got. */
struct Drive {
  std::unique_ptr<Cred> cred;
  StreamSrv srv;
  Sim12Client cl;
  GTLS_Result result = GTLS_OK;   /* the server's first refusal, or OK */

  explicit Drive(const char * kind = "p256", unsigned versions = GTLS_VERSION_TLS12,
      const Sim12ClientOptions & o = Sim12ClientOptions())
      : cred(file_cred(kind)), srv(*cred, versions), cl(o) {}

  /** The handshake to its end: true when both Finished messages verified. */
  bool go(const Bytes & ch) {
    if (srv.ctx == nullptr) {
      result = srv.build();   /* srv.cfg may be adjusted until here */
      EXPECT_EQ(result, GTLS_OK);
      if (result != GTLS_OK) return false;
    }
    result = srv.feed(cl.hello(ch));
    if (result != GTLS_OK) return false;
    Bytes reply = cl.answer(srv.wire());
    if (!cl.flight_ok) return false;
    result = srv.feed(reply);
    if (result != GTLS_OK) return false;
    EXPECT_TRUE(gtls_conn_is_connected(srv.conn));
    return cl.finish(srv.wire());
  }

  /** Application data both ways, then close_notify both ways. */
  void exchange_and_close() {
    Bytes up = pattern(5000, 4);
    ASSERT_EQ(srv.feed(cl.seal(GTLS_CT_APPLICATION_DATA, up)), GTLS_OK);
    Bytes got(up.size() + 10);
    size_t n = 0;
    ASSERT_EQ(gtls_conn_read(srv.conn, got.data(), got.size(), &n), GTLS_OK);
    got.resize(n);
    EXPECT_EQ(got, up);
    size_t w = 0;
    Bytes down = pattern(3000, 5);
    ASSERT_EQ(gtls_conn_write(srv.conn, down.data(), down.size(), &w), GTLS_OK);
    ASSERT_EQ(w, down.size());
    std::vector<Record12> recs;
    Bytes out = stream_out(srv.conn);
    ASSERT_TRUE(cl.open(out, &recs));
    ASSERT_EQ(gtls_conn_stream_consume(srv.conn, out.size()), GTLS_OK);
    ASSERT_EQ(recs.size(), 1u);
    EXPECT_EQ(recs[0].body, down);
    ASSERT_EQ(srv.feed(cl.seal(GTLS_CT_ALERT, Bytes{1, 0})), GTLS_OK);
    EXPECT_TRUE(gtls_conn_peer_closed(srv.conn));
    ASSERT_EQ(gtls_conn_close(srv.conn), GTLS_OK);
    recs.clear();
    ASSERT_TRUE(cl.open(stream_out(srv.conn), &recs));
    ASSERT_EQ(recs.size(), 1u);
    EXPECT_EQ(recs[0].body, (Bytes{1, 0}));
  }
};

}  // namespace

TEST(Matrix12Server, FullHandshakeAgainstAnIndependentClient) {
  /* The keys, both Finished messages and the record protection, checked by
   * a client made of the library's pinned primitives rather than its state
   * machine. */
  const unsigned suites_ecdsa[] = {0xC02B, 0xC02C, 0xCCA9};
  const unsigned suites_rsa[] = {0xC02F, 0xC030, 0xCCA8};
  const unsigned groups[] = {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1};
  for (const char * kind : {"rsa", "p256", "p384", "ed"}) {
    const bool rsa = std::string(kind) == "rsa";
    for (unsigned suite : rsa ? suites_rsa : suites_ecdsa) {
      for (unsigned group : groups) {
        for (unsigned versions : {static_cast<unsigned>(GTLS_VERSION_TLS12),
                 static_cast<unsigned>(GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13)}) {
          SCOPED_TRACE(std::string(kind) + " " + std::to_string(suite) + " " + std::to_string(group) +
                       " " + std::to_string(versions));
          Drive d(kind, versions);
          /* The server has the one group; the client offers it, and the
           * ECDSA key's own curve, which the key needs (RFC 8422 section
           * 5.1.3). */
          GTLS_Group only = static_cast<GTLS_Group>(group);
          d.srv.cfg.groups = &only;
          d.srv.cfg.group_count = 1;
          Hello12 h;
          h.suites = {suite};
          h.groups = {group};
          if (std::string(kind) == "p256") h.groups.push_back(GTLS_GROUP_SECP256R1);
          if (std::string(kind) == "p384") h.groups.push_back(GTLS_GROUP_SECP384R1);
          ASSERT_TRUE(d.go(h.build12())) << d.result;
          EXPECT_EQ(d.cl.group, group);
          EXPECT_EQ(d.cl.suite, suite);
          EXPECT_EQ(gtls_conn_suite(d.srv.conn), suite);
          d.exchange_and_close();
        }
      }
    }
  }
}

TEST(Matrix12Server, SentinelADualServerWritesItAndADualClientRefusesIt) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  {
    /* A 1.2-only client: connects, and the random ends with the sentinel. */
    Drive d("p256", GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13);
    ASSERT_TRUE(d.go(Hello12().build12()));
    EXPECT_EQ(gtls_msg_downgrade_sentinel(d.cl.server_random.data()), 2);
  }
  {
    /* This library's dual client, with 1.3 struck from its hello on the way
     * (an attacker's downgrade): the server answers 1.2 with the sentinel,
     * and the client refuses it. */
    Pair p(*cred);
    p.ccfg.versions = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;
    p.scfg.versions = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;
    ASSERT_EQ(p.build(), GTLS_OK);
    Bytes ch = stream_out(p.c.conn);
    ASSERT_EQ(gtls_conn_stream_consume(p.c.conn, ch.size()), GTLS_OK);
    const Bytes versions{0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03};
    auto at = std::search(ch.begin(), ch.end(), versions.begin(), versions.end());
    ASSERT_NE(at, ch.end()) << "supported_versions {1.3, 1.2}";
    at[5] = 0x7a;   /* 1.3 becomes a code nobody knows */
    at[6] = 0x7a;
    size_t used = 0;
    ASSERT_EQ(gtls_conn_stream_feed(p.s.conn, ch.data(), ch.size(), p.now, &used), GTLS_OK);
    EXPECT_EQ(gtls_conn_version(p.s.conn), 0x0303u);
    p.carry(p.s, p.c, 0);
    EXPECT_EQ(p.c.feed_result, GTLS_ERR_DOWNGRADE);
    EXPECT_EQ(gtls_conn_alert(p.c.conn), GTLS_ALERT_ILLEGAL_PARAMETER);
  }
}

TEST(Matrix12Server, NoSentinelFromA12OnlyServer) {
  Drive d;
  ASSERT_TRUE(d.go(Hello12().build12()));
  EXPECT_EQ(gtls_msg_downgrade_sentinel(d.cl.server_random.data()), 0);
}

TEST(Matrix12Server, VersionsThatCannotSettleAreProtocolVersion) {
  struct Case {
    const char * what;
    unsigned server;
    unsigned legacy;
    bool has_versions;
    std::vector<unsigned> versions;
  };
  const Case cases[] = {
      {"legacy 1.1, no supported_versions", GTLS_VERSION_TLS12, 0x0302, false, {}},
      {"supported_versions {1.1}", GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13, 0x0303, true, {0x0302}},
      {"a 1.3-only server, a 1.2-only client", GTLS_VERSION_TLS13, 0x0303, false, {}},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    Drive d("p256", k.server);
    Hello12 h;
    h.legacy_version = k.legacy;
    h.has_versions = k.has_versions;
    h.versions = k.versions;
    EXPECT_FALSE(d.go(h.build12()));
    EXPECT_EQ(d.result, GTLS_ERR_UNSUPPORTED);
    EXPECT_EQ(d.srv.alert(), GTLS_ALERT_PROTOCOL_VERSION);
  }
}

TEST(Matrix12Server, FallbackScsvIsAnUnknownSuiteAndConnects) {
  Drive d;
  Hello12 h;
  h.suites.insert(h.suites.begin(), 0x5600);
  ASSERT_TRUE(d.go(h.build12()));
}

TEST(Matrix12Server, TheRenegotiationScsvAloneConnectsAndIsAnsweredWithTheExtension) {
  Drive d;
  Hello12 h;
  h.reneg = 0;
  h.suites.push_back(0x00FF);
  ASSERT_TRUE(d.go(h.build12()));
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  GTLS_ServerHello sh;
  ASSERT_EQ(gtls_msg_parse_server_hello(d.cl.sh_msg.data() + 4, d.cl.sh_msg.size() - 4, &lim, &sh),
      GTLS_OK);
  ASSERT_NE(sh.flags & GTLS_SH_FLAG_RENEGOTIATION, 0u);
  EXPECT_EQ(Bytes(sh.renegotiation, sh.renegotiation + sh.renegotiation_len), Bytes{0});
}

TEST(Matrix12Server, OnlyMd5AndSha1SchemesFindNothing) {
  Drive d;
  Hello12 h;
  h.sigs = {0x0101, 0x0201, 0x0103, 0x0203};
  EXPECT_FALSE(d.go(h.build12()));
  EXPECT_EQ(d.result, GTLS_ERR_NO_COMMON);
  EXPECT_EQ(d.srv.alert(), GTLS_ALERT_HANDSHAKE_FAILURE);
}

TEST(Matrix12Server, ABadClientKeyExchangePointIsIllegal) {
  struct Case {
    const char * what;
    std::function<void(Bytes &)> mut;
    unsigned group;
  };
  const Case cases[] = {
      {"X25519, one byte short", [](Bytes & p) { p.pop_back(); }, GTLS_GROUP_X25519},
      {"X25519, all zero", [](Bytes & p) { std::fill(p.begin(), p.end(), 0); }, GTLS_GROUP_X25519},
      {"P-256, off the curve", [](Bytes & p) { p[40] ^= 1; }, GTLS_GROUP_SECP256R1},
      {"P-384, compressed", [](Bytes & p) { p.resize(49); p[0] = 2; }, GTLS_GROUP_SECP384R1},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    Sim12ClientOptions o;
    o.mut_point = k.mut;
    Drive d("rsa", GTLS_VERSION_TLS12, o);
    Hello12 h;
    h.groups = {k.group};
    EXPECT_FALSE(d.go(h.build12()));
    EXPECT_EQ(d.result, GTLS_ERR_PROTOCOL);
    EXPECT_EQ(d.srv.alert(), GTLS_ALERT_ILLEGAL_PARAMETER);
    EXPECT_SCRATCH_WIPED(d.srv.conn);
    EXPECT_TRUE(all_zero(&d.srv.conn->sec, sizeof d.srv.conn->sec));
  }
}

TEST(Matrix12Server, AnEarlyOrSecondChangeCipherSpecIsUnexpected) {
  for (int which = 0; which < 2; which++) {
    SCOPED_TRACE(which == 0 ? "before ClientKeyExchange" : "two");
    Sim12ClientOptions o;
    if (which == 0) o.ccs_first = true;
    else o.ccs_count = 2;
    Drive d("p256", GTLS_VERSION_TLS12, o);
    EXPECT_FALSE(d.go(Hello12().build12()));
    EXPECT_EQ(d.srv.alert(), GTLS_ALERT_UNEXPECTED_MESSAGE);
    EXPECT_TRUE(all_zero(&d.srv.conn->sec, sizeof d.srv.conn->sec));
  }
}

TEST(Matrix12Server, ABadClientFinishedIsRefused) {
  struct Case {
    const char * what;
    bool flip;
    int len;
    GTLS_Result result;
    unsigned alert;
  };
  const Case cases[] = {
      {"one byte flipped", true, 12, GTLS_ERR_FINISHED, GTLS_ALERT_DECRYPT_ERROR},
      {"11 bytes", false, 11, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
      {"13 bytes", false, 13, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    Sim12ClientOptions o;
    o.flip_finished = k.flip;
    o.finished_len = k.len;
    Drive d("rsa", GTLS_VERSION_TLS12, o);
    EXPECT_FALSE(d.go(Hello12().build12()));
    EXPECT_EQ(d.result, k.result);
    EXPECT_EQ(d.srv.alert(), k.alert);
    /* The server has sent no ChangeCipherSpec, so its alert is in the clear. */
    ASSERT_EQ(d.srv.records.size(), 1u);
    EXPECT_EQ(d.srv.records[0].type, GTLS_CT_ALERT);
    EXPECT_EQ(d.srv.records[0].body, (Bytes{2, static_cast<unsigned char>(k.alert)}));
    EXPECT_TRUE(all_zero(&d.srv.conn->sec, sizeof d.srv.conn->sec));
  }
}

TEST(Matrix12Server, ACertificateFromTheClientIsUnexpected) {
  Sim12ClientOptions o;
  o.certificate_first = true;
  Drive d("p256", GTLS_VERSION_TLS12, o);
  EXPECT_FALSE(d.go(Hello12().build12()));
  EXPECT_EQ(d.srv.alert(), GTLS_ALERT_UNEXPECTED_MESSAGE);
}

TEST(Matrix12Server, RenegotiationFourRefusalsThenTheFifthIsALimit) {
  Drive d;
  ASSERT_TRUE(d.go(Hello12().build12()));
  for (int i = 0; i < 4; i++) {
    SCOPED_TRACE(i);
    ASSERT_EQ(d.srv.feed(d.cl.seal(GTLS_CT_HANDSHAKE, Hello12().build12())), GTLS_OK);
    std::vector<Record12> recs;
    ASSERT_TRUE(d.cl.open(d.srv.wire(), &recs));
    ASSERT_EQ(recs.size(), 1u);
    EXPECT_EQ(recs[0].body, (Bytes{1, GTLS_ALERT_NO_RENEGOTIATION}));
    /* And data still flows both ways. */
    Bytes up{'u', static_cast<unsigned char>('0' + i)};
    ASSERT_EQ(d.srv.feed(d.cl.seal(GTLS_CT_APPLICATION_DATA, up)), GTLS_OK);
    Bytes got(8);
    size_t n = 0;
    ASSERT_EQ(gtls_conn_read(d.srv.conn, got.data(), got.size(), &n), GTLS_OK);
    EXPECT_EQ(Bytes(got.begin(), got.begin() + n), up);
  }
  EXPECT_EQ(d.srv.feed(d.cl.seal(GTLS_CT_HANDSHAKE, Hello12().build12())), GTLS_ERR_LIMIT);
  EXPECT_EQ(d.srv.alert(), GTLS_ALERT_UNEXPECTED_MESSAGE);
  std::vector<Record12> recs;
  ASSERT_TRUE(d.cl.open(d.srv.wire(), &recs)) << "the fatal alert goes under the keys";
  ASSERT_EQ(recs.size(), 1u);
  EXPECT_EQ(recs[0].body, (Bytes{2, GTLS_ALERT_UNEXPECTED_MESSAGE}));
}

TEST(Matrix12Server, TheClientHellosRequirementsAgainstTheScriptedClient) {
  struct Case {
    const char * what;
    std::function<void(Hello12 &)> edit;
    unsigned alert;
  };
  const Case cases[] = {
      {"no extended_master_secret", [](Hello12 & h) { h.ems = 0; }, GTLS_ALERT_HANDSHAKE_FAILURE},
      {"no renegotiation signal", [](Hello12 & h) { h.reneg = 0; }, GTLS_ALERT_HANDSHAKE_FAILURE},
      {"a renegotiated_connection", [](Hello12 & h) { h.reneg = 2; }, GTLS_ALERT_HANDSHAKE_FAILURE},
      {"no signature_algorithms", [](Hello12 & h) { h.has_sigs = false; }, GTLS_ALERT_HANDSHAKE_FAILURE},
      {"no supported_groups", [](Hello12 & h) { h.has_groups = false; }, GTLS_ALERT_HANDSHAKE_FAILURE},
      {"no shared group", [](Hello12 & h) { h.groups = {0x0019, 0x001e}; }, GTLS_ALERT_HANDSHAKE_FAILURE},
      {"no fitting pair", [](Hello12 & h) { h.suites = {0xC02F, 0xC030}; }, GTLS_ALERT_HANDSHAKE_FAILURE},
      {"no null compression", [](Hello12 & h) { h.compression = {1}; }, GTLS_ALERT_ILLEGAL_PARAMETER},
      {"point formats without 0", [](Hello12 & h) { h.point_formats = {1, 2}; },
          GTLS_ALERT_ILLEGAL_PARAMETER},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    Drive d;
    Hello12 h;
    k.edit(h);
    EXPECT_FALSE(d.go(h.build12()));
    EXPECT_EQ(d.srv.alert(), k.alert);
    EXPECT_EQ(d.srv.state(), GTLS_STATE_FAILED);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
