/**
 * @file
 *
 * The TLS 1.2 server: which version a ClientHello settles on, what a 1.2
 * ClientHello must carry, the joint choice of identity, suite and scheme
 * (with signature_algorithms_cert, under both versions), and the server's
 * first flight, message by message, against scripted ClientHellos and
 * against this library's own 1.2 client.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "hello.h"

using namespace gtlstest;

namespace {

/** The 1.2 ServerHello of a flight, parsed. */
GTLS_ServerHello server_hello(const StreamSrv & s) {
  GTLS_ServerHello sh;
  std::memset(&sh, 0, sizeof sh);
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  EXPECT_FALSE(s.msgs.empty());
  if (s.msgs.empty()) return sh;
  EXPECT_EQ(s.msgs[0].type, GTLS_HS_SERVER_HELLO);
  EXPECT_EQ(gtls_msg_parse_server_hello(s.msgs[0].whole.data() + 4, s.msgs[0].whole.size() - 4,
                &lim, &sh), GTLS_OK);
  return sh;
}

/**
 * Check the whole of a 1.2 flight: four messages in plaintext records that
 * say 1.2, a Certificate that is @p cred's chain, and a ServerKeyExchange
 * whose signature verifies under the leaf over @p client_random, the
 * server's random and the params. The scheme comes back.
 */
unsigned check_flight(const StreamSrv & s, const Cred & cred, const Bytes & client_random) {
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  EXPECT_EQ(s.msgs.size(), 4u);
  if (s.msgs.size() != 4u) return 0;
  EXPECT_EQ(s.msgs[0].type, GTLS_HS_SERVER_HELLO);
  EXPECT_EQ(s.msgs[1].type, GTLS_HS_CERTIFICATE);
  EXPECT_EQ(s.msgs[2].type, GTLS_HS_SERVER_KEY_EXCHANGE);
  EXPECT_EQ(s.msgs[3].type, GTLS_HS_SERVER_HELLO_DONE);
  for (const Record12 & r : s.records) {
    EXPECT_EQ(r.type, GTLS_CT_HANDSHAKE);
    EXPECT_EQ(r.version, 0x0303u);
  }
  GTLS_ServerHello sh = server_hello(s);
  GTLS_CertificateMsg cm;
  Bytes cbody = s.msgs[1].body();
  EXPECT_EQ(gtls_msg_parse_certificate12(cbody.data(), cbody.size(), &lim, &cm), GTLS_OK);
  EXPECT_EQ(cm.count, cred.chain.size());
  for (size_t i = 0; i < cm.count && i < cred.chain.size(); i++) {
    EXPECT_EQ(Bytes(cm.der[i], cm.der[i] + cm.der_len[i]), cred.chain[i]) << i;
  }
  GTLS_ServerKeyExchange ske;
  Bytes kbody = s.msgs[2].body();
  EXPECT_EQ(gtls_msg_parse_server_key_exchange(kbody.data(), kbody.size(), &lim, &ske), GTLS_OK);
  EXPECT_EQ(ske.group, static_cast<unsigned>(gtls_conn_group(s.conn)));
  Bytes content = client_random;
  content.insert(content.end(), sh.random, sh.random + 32);
  content.insert(content.end(), ske.params, ske.params + ske.params_len);
  GCERT_X509 leaf;
  EXPECT_EQ(gcert_x509_parse(cred.chain[0].data(), cred.chain[0].size(), &leaf), GCERT_OK);
  EXPECT_EQ(gcert_x509_verify_signature_tls12(&leaf, static_cast<GCERT_SigScheme>(ske.scheme),
                content.data(), content.size(), ske.signature, ske.signature_len), GCERT_OK);
  EXPECT_EQ(s.msgs[3].whole.size(), 4u) << "ServerHelloDone is empty";
  return ske.scheme;
}

bool is_ecdsa_suite(unsigned s) { return s == 0xC02B || s == 0xC02C || s == 0xCCA9; }

}  // namespace

/* ------------------------------------------------------------- the flight */

TEST(Server12Flight, AnRsaServerAnswersWithTheWholeFirstFlight) {
  std::unique_ptr<Cred> cred = file_cred("rsa");
  StreamSrv s(*cred);
  ASSERT_EQ(s.build(), GTLS_OK);
  Hello12 h;
  h.has_sni = true;
  h.sni = cred->name;
  ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
  EXPECT_SCRATCH_WIPED(s.conn);
  EXPECT_EQ(s.state(), GTLS_STATE_S_WAIT_CKE);
  EXPECT_EQ(gtls_conn_version(s.conn), 0x0303u);
  EXPECT_EQ(gtls_conn_suite(s.conn), 0xC02Fu) << "the server's first RSA suite";
  EXPECT_EQ(gtls_conn_group(s.conn), GTLS_GROUP_X25519);
  unsigned scheme = check_flight(s, *cred, h.random);
  EXPECT_EQ(scheme, 0x0804u) << "the server's first scheme that fits under 1.2";
  GTLS_ServerHello sh = server_hello(s);
  EXPECT_EQ(sh.legacy_version, 0x0303u);
  EXPECT_EQ(sh.session_id_len, 0u) << "no session cache, so no session id";
  EXPECT_EQ(sh.suite, 0xC02Fu);
  EXPECT_EQ(sh.compression, 0u);
  EXPECT_EQ(sh.flags & (GTLS_SH_FLAG_VERSION | GTLS_SH_FLAG_KEY_SHARE), 0u);
  EXPECT_NE(sh.flags & GTLS_SH_FLAG_EMS, 0u);
  EXPECT_EQ(sh.ems_len, 0u);
  EXPECT_NE(sh.flags & GTLS_SH_FLAG_RENEGOTIATION, 0u);
  EXPECT_EQ(Bytes(sh.renegotiation, sh.renegotiation + sh.renegotiation_len), Bytes{0});
  EXPECT_NE(sh.flags & GTLS_SH_FLAG_POINT_FORMATS, 0u);
  EXPECT_EQ(Bytes(sh.point_formats, sh.point_formats + sh.point_formats_len), (Bytes{1, 0}));
  EXPECT_NE(sh.flags & GTLS_SH_FLAG_SERVER_NAME, 0u) << "the client's name chose the identity";
  EXPECT_EQ(sh.flags & GTLS_SH_FLAG_ALPN, 0u);
  EXPECT_EQ(gtls_msg_downgrade_sentinel(sh.random), 0) << "a 1.2-only server writes no sentinel";
  size_t index = 9;
  EXPECT_EQ(gtls_conn_identity(s.conn, &index), GTLS_OK);
  EXPECT_EQ(index, 0u);
}

TEST(Server12Flight, EachKeyKindSignsItsSuitesKeyExchange) {
  for (const char * kind : {"rsa", "p256", "p384", "ed"}) {
    SCOPED_TRACE(kind);
    std::unique_ptr<Cred> cred = file_cred(kind);
    StreamSrv s(*cred);
    ASSERT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
    unsigned scheme = check_flight(s, *cred, h.random);
    EXPECT_EQ(is_ecdsa_suite(gtls_conn_suite(s.conn)), std::string(kind) != "rsa");
    EXPECT_EQ(server_hello(s).flags & GTLS_SH_FLAG_SERVER_NAME, 0u) << "no name was sent";
    /* Under 1.2 a code names the hash alone, not the curve, so a P-384 key
     * signs with the server's first ECDSA code, SHA-256's. */
    const std::map<std::string, unsigned> want = {
        {"rsa", 0x0804u}, {"p256", 0x0403u}, {"p384", 0x0403u}, {"ed", 0x0807u}};
    EXPECT_EQ(scheme, want.at(kind));
  }
}

TEST(Server12Flight, EverySuiteAndGroupTheClientNamesAlone) {
  const unsigned suites[] = {0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8};
  const unsigned groups[] = {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1};
  std::unique_ptr<Cred> rsa = file_cred("rsa");
  std::unique_ptr<Cred> ed = file_cred("ed");
  for (unsigned suite : suites) {
    for (unsigned group : groups) {
      SCOPED_TRACE(suite * 0x10000u + group);
      Cred & cred = is_ecdsa_suite(suite) ? *ed : *rsa;
      StreamSrv s(cred);
      ASSERT_EQ(s.build(), GTLS_OK);
      Hello12 h;
      h.suites = {suite};
      h.groups = {group};
      ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
      check_flight(s, cred, h.random);
      EXPECT_EQ(gtls_conn_suite(s.conn), suite);
      EXPECT_EQ(static_cast<unsigned>(gtls_conn_group(s.conn)), group);
    }
  }
}

TEST(Server12Flight, AServerThatCanDoTls13WritesTheDowngradeSentinel) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  StreamSrv s(*cred, GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13);
  ASSERT_EQ(s.build(), GTLS_OK);
  Hello12 h;
  ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
  check_flight(s, *cred, h.random);
  GTLS_ServerHello sh = server_hello(s);
  EXPECT_EQ(gtls_msg_downgrade_sentinel(sh.random), 2);
  EXPECT_EQ(Bytes(sh.random + 24, sh.random + 32),
      (Bytes{0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01}));
}

TEST(Server12Flight, PointFormatsAreAnsweredOnlyWhenAsked) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  StreamSrv s(*cred);
  ASSERT_EQ(s.build(), GTLS_OK);
  Hello12 h;
  h.point_formats.clear();
  ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
  check_flight(s, *cred, h.random);
  EXPECT_EQ(server_hello(s).flags & GTLS_SH_FLAG_POINT_FORMATS, 0u);
}

TEST(Server12Flight, AlpnIsChosenAsUnderTls13) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  {
    StreamSrv s(*cred);
    s.alpn = {"h2", "http/1.1"};
    ASSERT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    h.alpn = {"http/1.1", "h2"};
    ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
    GTLS_ServerHello sh = server_hello(s);
    ASSERT_NE(sh.flags & GTLS_SH_FLAG_ALPN, 0u);
    Bytes want{0, 3, 2, 'h', '2'};
    EXPECT_EQ(Bytes(sh.alpn, sh.alpn + sh.alpn_len), want);
  }
  {
    StreamSrv s(*cred);
    s.alpn = {"h2"};
    ASSERT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    h.alpn = {"http/1.1"};
    EXPECT_EQ(s.hello(h.build12()), GTLS_ERR_ALPN);
    EXPECT_EQ(s.alert(), GTLS_ALERT_NO_APPLICATION_PROTOCOL);
    EXPECT_SCRATCH_WIPED(s.conn);
  }
}

TEST(Server12Flight, ThisLibrarysClientAcceptsTheFlight) {
  /* The client checks every message of the flight, the signature included,
   * and answers with its own flight; then it waits for the server's
   * ChangeCipherSpec. */
  for (const char * kind : {"rsa", "p256", "p384", "ed"}) {
    SCOPED_TRACE(kind);
    std::unique_ptr<Cred> cred = file_cred(kind);
    for (unsigned sv : {static_cast<unsigned>(GTLS_VERSION_TLS12),
             static_cast<unsigned>(GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13)}) {
      Pair p(*cred);
      p.ccfg.versions = GTLS_VERSION_TLS12;
      p.scfg.versions = sv;
      ASSERT_EQ(p.build(), GTLS_OK);
      p.carry(p.c, p.s, 0);
      EXPECT_EQ(p.s.feed_result, GTLS_OK);
      EXPECT_EQ(gtls_conn_state(p.s.conn), GTLS_STATE_S_WAIT_CKE);
      p.carry(p.s, p.c, 0);
      EXPECT_EQ(p.c.feed_result, GTLS_OK);
      EXPECT_EQ(gtls_conn_state(p.c.conn), GTLS_STATE_WAIT_CCS12);
      EXPECT_EQ(gtls_conn_suite(p.c.conn), gtls_conn_suite(p.s.conn));
      EXPECT_EQ(gtls_conn_group(p.c.conn), gtls_conn_group(p.s.conn));
    }
  }
}

TEST(Server12Version, Tls13IsStillPreferredWhenBothEndsCanDoIt) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  {
    /* Both ends can do 1.3: they do. */
    Pair p(*cred);
    p.ccfg.versions = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;
    p.scfg.versions = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    ASSERT_TRUE(p.connected());
    EXPECT_EQ(gtls_conn_version(p.s.conn), 0x0304u);
    EXPECT_EQ(gtls_conn_version(p.c.conn), 0x0304u);
  }
  {
    /* A hello that offers both, to a server that does 1.2 alone, settles on 1.2. */
    StreamSrv s(*cred);
    ASSERT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    h.has_versions = true;
    h.versions = {0x0304, 0x0303};
    h.legacy_version = 0x0303;
    ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
    check_flight(s, *cred, h.random);
  }
}

TEST(Server12Seam, TheSignerSignsTheKeyExchangeAsTls12ReadsIt) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  struct Signer {
    const GCERT_Key * key;
    uint16_t seen = 0;
    int calls = 0;
    static GTLS_Result fn(void * user, const GTLS_Conn * conn, unsigned scheme,
        const unsigned char * content, size_t n, unsigned char * out, size_t cap, size_t * len) {
      Signer * self = static_cast<Signer *>(user);
      self->seen = gtls_conn_version(conn);
      self->calls++;
      return gcert_key_sign_tls12(self->key, static_cast<GCERT_SigScheme>(scheme), content, n, out,
                 cap, len) == GCERT_OK ? GTLS_OK : GTLS_ERR_INTERNAL;
    }
  };
  StreamSrv s(*cred);
  ASSERT_EQ(s.build(), GTLS_OK);
  Signer signer;
  signer.key = cred->key;
  gtls_conn_set_server_hooks(s.conn, Signer::fn, &signer, nullptr, nullptr, 0, 0, nullptr, 0);
  Hello12 h;
  ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
  EXPECT_EQ(signer.calls, 1);
  EXPECT_EQ(signer.seen, 0x0303u);
  check_flight(s, *cred, h.random);
}

/* ---------------------------------------------------------------- version */

TEST(Server12Version, WhatCannotSettleIsProtocolVersion) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  struct Case {
    const char * what;
    unsigned server;
    unsigned legacy;
    bool has_versions;
    std::vector<unsigned> versions;
  };
  const Case cases[] = {
      {"legacy 1.1, no supported_versions", GTLS_VERSION_TLS12, 0x0302, false, {}},
      {"legacy 1.1 to a dual server", GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13, 0x0302, false, {}},
      {"supported_versions {1.1}", GTLS_VERSION_TLS12, 0x0303, true, {0x0302}},
      {"supported_versions {1.3} to a 1.2 server", GTLS_VERSION_TLS12, 0x0303, true, {0x0304}},
      {"a 1.2 client to a 1.3-only server", GTLS_VERSION_TLS13, 0x0303, false, {}},
      {"supported_versions {1.2} to a 1.3-only server", GTLS_VERSION_TLS13, 0x0303, true, {0x0303}},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    StreamSrv s(*cred, k.server);
    ASSERT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    h.legacy_version = k.legacy;
    h.has_versions = k.has_versions;
    h.versions = k.versions;
    EXPECT_NE(s.hello(h.build12()), GTLS_OK);
    EXPECT_EQ(s.alert(), GTLS_ALERT_PROTOCOL_VERSION);
    EXPECT_EQ(s.state(), GTLS_STATE_FAILED);
    EXPECT_SCRATCH_WIPED(s.conn);
  }
}

TEST(Server12Version, SupportedVersionsOutranksLegacyVersion) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  StreamSrv s(*cred);
  ASSERT_EQ(s.build(), GTLS_OK);
  Hello12 h;
  h.legacy_version = 0x0301;
  h.has_versions = true;
  h.versions = {0x0303};
  ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
  check_flight(s, *cred, h.random);
  /* And legacy_version above 1.2 with no list is a 1.2 client too. */
  StreamSrv t(*cred);
  ASSERT_EQ(t.build(), GTLS_OK);
  Hello12 g;
  g.legacy_version = 0x0304;
  ASSERT_EQ(t.hello(g.build12()), GTLS_OK);
  EXPECT_EQ(gtls_conn_version(t.conn), 0x0303u);
}

TEST(Server12Version, ASecondHelloAfterARetryCannotSettleOnTls12) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  StreamSrv s(*cred, GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13);
  ASSERT_EQ(s.build(), GTLS_OK);
  HelloSpec first;
  first.versions = {0x0304, 0x0303};
  first.shares.clear();   /* no share: a HelloRetryRequest */
  ASSERT_EQ(s.hello(first.build()), GTLS_OK);
  ASSERT_EQ(s.state(), GTLS_STATE_S_WAIT_CH2);
  Hello12 second;
  second.has_versions = true;
  second.versions = {0x0303};
  EXPECT_NE(s.hello(second.build12()), GTLS_OK);
  EXPECT_EQ(s.alert(), GTLS_ALERT_ILLEGAL_PARAMETER);
  EXPECT_SCRATCH_WIPED(s.conn);
}

/* ------------------------------------------------------------ the hello */

TEST(Server12Hello, WhatA12HelloMustCarry) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  struct Case {
    const char * what;
    std::function<void(Hello12 &)> edit;
    GTLS_Result result;   /* GTLS_OK: the flight goes out */
    unsigned alert;
  };
  const Case cases[] = {
      {"no extended_master_secret", [](Hello12 & h) { h.ems = 0; }, GTLS_ERR_UNSUPPORTED,
          GTLS_ALERT_HANDSHAKE_FAILURE},
      {"a non-empty extended_master_secret", [](Hello12 & h) { h.ems = 2; }, GTLS_ERR_CORRUPT,
          GTLS_ALERT_DECODE_ERROR},
      {"neither renegotiation signal", [](Hello12 & h) { h.reneg = 0; }, GTLS_ERR_UNSUPPORTED,
          GTLS_ALERT_HANDSHAKE_FAILURE},
      {"a renegotiated_connection in renegotiation_info", [](Hello12 & h) { h.reneg = 2; },
          GTLS_ERR_PROTOCOL, GTLS_ALERT_HANDSHAKE_FAILURE},
      {"the renegotiation SCSV alone",
          [](Hello12 & h) { h.reneg = 0; h.suites.push_back(0x00FF); }, GTLS_OK, 0},
      {"both renegotiation signals", [](Hello12 & h) { h.suites.push_back(0x00FF); }, GTLS_OK, 0},
      {"TLS_FALLBACK_SCSV, ignored", [](Hello12 & h) { h.suites.push_back(0x5600); }, GTLS_OK, 0},
      {"compression without null", [](Hello12 & h) { h.compression = {1}; },
          GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
      {"compression with null among others", [](Hello12 & h) { h.compression = {1, 0}; },
          GTLS_OK, 0},
      {"point formats without uncompressed", [](Hello12 & h) { h.point_formats = {1, 1}; },
          GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
      {"point formats with uncompressed among others",
          [](Hello12 & h) { h.point_formats = {2, 1, 0}; }, GTLS_OK, 0},
      {"no signature_algorithms", [](Hello12 & h) { h.has_sigs = false; }, GTLS_ERR_UNSUPPORTED,
          GTLS_ALERT_HANDSHAKE_FAILURE},
      {"no supported_groups", [](Hello12 & h) { h.has_groups = false; }, GTLS_ERR_UNSUPPORTED,
          GTLS_ALERT_HANDSHAKE_FAILURE},
      {"no group in common", [](Hello12 & h) { h.groups = {0x0019}; }, GTLS_ERR_NO_COMMON,
          GTLS_ALERT_HANDSHAKE_FAILURE},
      {"no suite in common", [](Hello12 & h) { h.suites = {0x009C, 0x1301}; },
          GTLS_ERR_NO_COMMON, GTLS_ALERT_HANDSHAKE_FAILURE},
      {"only SHA-1 and SHA-224 schemes",
          [](Hello12 & h) { h.sigs = {0x0203, 0x0303, 0x0201, 0x0301}; }, GTLS_ERR_NO_COMMON,
          GTLS_ALERT_HANDSHAKE_FAILURE},
      {"the key's curve not among the groups",
          [](Hello12 & h) { h.groups = {GTLS_GROUP_X25519, GTLS_GROUP_SECP384R1}; },
          GTLS_ERR_NO_COMMON, GTLS_ALERT_HANDSHAKE_FAILURE},
      {"1.3's extensions, ignored",
          [](Hello12 & h) {
            h.has_key_share = true;
            h.psk_modes = true;
            h.early_data = true;
            h.extra.push_back(ext_of(GTLS_EXT_COOKIE, Bytes{0, 2, 7, 7}));
            h.extra.push_back(ext_of(49 /* post_handshake_auth */, Bytes()));
            h.psk_identities = 1;
            h.psk_binders = 1;
          },
          GTLS_OK, 0},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    StreamSrv s(*cred);
    ASSERT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    k.edit(h);
    EXPECT_EQ(s.hello(h.build12()), k.result);
    EXPECT_SCRATCH_WIPED(s.conn);
    if (k.result == GTLS_OK) {
      check_flight(s, *cred, h.random);
      GTLS_EarlyStatus early = GTLS_EARLY_ACCEPTED;
      EXPECT_EQ(gtls_conn_early_status(s.conn, &early), GTLS_OK);
      EXPECT_EQ(early, GTLS_EARLY_NONE);
    } else {
      EXPECT_EQ(s.alert(), k.alert);
      EXPECT_EQ(s.state(), GTLS_STATE_FAILED);
    }
  }
}

/* -------------------------------------------------------- the joint choice */

TEST(Server12Choice, TheSuiteChoosesAmongIdentitiesForOneName) {
  std::unique_ptr<Cred> rsa = file_cred("rsa");
  std::unique_ptr<Cred> p256 = file_cred("p256");
  struct Case {
    const char * what;
    std::vector<unsigned> suites;
    std::vector<unsigned> groups;
    GTLS_Result result;
    size_t identity;
    unsigned suite;
  };
  const Case cases[] = {
      {"both kinds offered: the server's first suite", {0xC02F, 0xC02B},
          {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1}, GTLS_OK, 1, 0xC02B},
      {"RSA suites alone", {0xC030, 0xC02F}, {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1}, GTLS_OK, 0,
          0xC02F},
      {"ECDSA suites alone", {0xCCA9}, {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1}, GTLS_OK, 1,
          0xCCA9},
      {"both offered, but not the ECDSA key's curve", {0xC02B, 0xC02F}, {GTLS_GROUP_X25519},
          GTLS_OK, 0, 0xC02F},
      {"ECDSA suites alone, not the key's curve", {0xC02B}, {GTLS_GROUP_X25519},
          GTLS_ERR_NO_COMMON, 0, 0},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    StreamSrv s(std::vector<Cred *>{rsa.get(), p256.get()});
    s.names[0] = {"both.example"};
    s.names[1] = {"both.example"};
    ASSERT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    h.has_sni = true;
    h.sni = "both.example";
    h.suites = k.suites;
    h.groups = k.groups;
    EXPECT_EQ(s.hello(h.build12()), k.result);
    if (k.result != GTLS_OK) {
      EXPECT_EQ(s.alert(), GTLS_ALERT_HANDSHAKE_FAILURE);
      continue;
    }
    size_t index = 9;
    EXPECT_EQ(gtls_conn_identity(s.conn, &index), GTLS_OK);
    EXPECT_EQ(index, k.identity);
    EXPECT_EQ(gtls_conn_suite(s.conn), k.suite);
    check_flight(s, k.identity == 0 ? *rsa : *p256, h.random);
    EXPECT_NE(server_hello(s).flags & GTLS_SH_FLAG_SERVER_NAME, 0u);
  }
}

TEST(Server12Choice, ANameNoIdentityServesFallsToTheDefault) {
  std::unique_ptr<Cred> rsa = file_cred("rsa");
  std::unique_ptr<Cred> p256 = file_cred("p256");
  {
    /* The best match cannot serve the suites offered: the default can. */
    StreamSrv s(std::vector<Cred *>{rsa.get(), p256.get()});
    ASSERT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    h.has_sni = true;
    h.sni = p256->name;
    h.suites = {0xC02F};
    ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
    size_t index = 9;
    EXPECT_EQ(gtls_conn_identity(s.conn, &index), GTLS_OK);
    EXPECT_EQ(index, 0u);
    EXPECT_EQ(server_hello(s).flags & GTLS_SH_FLAG_SERVER_NAME, 0u)
        << "the name did not choose the identity";
  }
  {
    StreamSrv s(std::vector<Cred *>{rsa.get(), p256.get()});
    ASSERT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    h.has_sni = true;
    h.sni = "nobody.example";
    ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
    size_t index = 9;
    EXPECT_EQ(gtls_conn_identity(s.conn, &index), GTLS_OK);
    EXPECT_EQ(index, 0u);
    EXPECT_EQ(gtls_conn_suite(s.conn), 0xC02Fu);
  }
}

TEST(Server12Choice, SignatureAlgorithmsCertPrefersAChainTheClientCanCheck) {
  /* Two identities for one name, both able to serve the ECDSA suites: the
   * Ed25519 one (its chain signed with Ed25519) first, the P-256 one (signed
   * with ECDSA and SHA-256) second. */
  std::unique_ptr<Cred> ed = ed_cred("x.example");
  std::unique_ptr<Cred> p256 = file_cred("p256");
  struct Case {
    const char * what;
    std::vector<unsigned> sigs_cert;
    size_t identity;
  };
  const Case cases[] = {
      {"none sent: signature_algorithms lists both", {}, 0},
      {"ECDSA chains only", {0x0403}, 1},
      {"Ed25519 chains only", {0x0807}, 0},
      {"neither: the choice without the preference", {0x0601}, 0},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    {
      StreamSrv s(std::vector<Cred *>{ed.get(), p256.get()});
      s.names[1] = {"x.example"};
      ASSERT_EQ(s.build(), GTLS_OK);
      Hello12 h;
      h.has_sni = true;
      h.sni = "x.example";
      h.sigs_cert = k.sigs_cert;
      ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
      size_t index = 9;
      EXPECT_EQ(gtls_conn_identity(s.conn, &index), GTLS_OK);
      EXPECT_EQ(index, k.identity) << "TLS 1.2";
    }
    {
      Srv s(std::vector<Cred *>{ed.get(), p256.get()});
      s.names[1] = {"x.example"};
      ASSERT_EQ(s.build(), GTLS_OK);
      HelloSpec h;
      h.has_sni = true;
      h.sni = "x.example";
      if (!k.sigs_cert.empty()) {
        Bytes l;
        for (unsigned v : k.sigs_cert) put16(l, v);
        h.extra.push_back(ext_of(GTLS_EXT_SIGNATURE_ALGORITHMS_CERT, lp16(l)));
      }
      ASSERT_EQ(s.hello(h.build()), GTLS_OK);
      size_t index = 9;
      EXPECT_EQ(gtls_conn_identity(s.conn, &index), GTLS_OK);
      EXPECT_EQ(index, k.identity) << "TLS 1.3";
    }
  }
}

TEST(Server12Choice, WithOneIdentitySignatureAlgorithmsCertDecidesNothing) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  StreamSrv s(*cred);
  ASSERT_EQ(s.build(), GTLS_OK);
  Hello12 h;
  h.sigs_cert = {0x0807};
  ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
  check_flight(s, *cred, h.random);
}

TEST(Server12Flight, NothingButAClientKeyExchangeMayFollowTheFlight) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  for (unsigned type : {static_cast<unsigned>(GTLS_HS_CERTIFICATE),
           static_cast<unsigned>(GTLS_HS_CERTIFICATE_VERIFY), static_cast<unsigned>(GTLS_HS_FINISHED),
           static_cast<unsigned>(GTLS_HS_CLIENT_HELLO)}) {
    SCOPED_TRACE(type);
    StreamSrv s(*cred);
    ASSERT_EQ(s.build(), GTLS_OK);
    ASSERT_EQ(s.hello(Hello12().build12()), GTLS_OK);
    Bytes m = SimServer::wrap(type, Bytes(12, 1));
    EXPECT_NE(s.feed(plain_record(GTLS_CT_HANDSHAKE, 0x0303, m)), GTLS_OK);
    EXPECT_EQ(s.alert(), GTLS_ALERT_UNEXPECTED_MESSAGE);
    EXPECT_SCRATCH_WIPED(s.conn);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
