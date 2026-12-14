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

TEST(Server12Flight, ATls13OnlyProtocolIsNotSelected) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  auto answer = [&](std::vector<std::string> offered, std::string * chosen) {
    StreamSrv s(*cred, GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13);
    s.alpn = {"h2", "http/1.1"};
    s.alpn_tls13_only = {"h2"};
    EXPECT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    h.alpn = offered;
    GTLS_Result result = s.hello(h.build12());
    const unsigned char * p = nullptr;
    size_t n = 0;
    chosen->clear();
    if (result == GTLS_OK && gtls_conn_alpn(s.conn, &p, &n) == GTLS_OK && n != 0) {
      chosen->assign(reinterpret_cast<const char *>(p), n);
    }
    return result;
  };
  std::string chosen;
  EXPECT_EQ(answer({"h2", "http/1.1"}, &chosen), GTLS_OK);
  EXPECT_EQ(chosen, "http/1.1") << "h2 is selected only under TLS 1.3 [check: alpn13-under-12]";
  EXPECT_EQ(answer({"h2"}, &chosen), GTLS_ERR_ALPN) << "nothing else was offered";
  EXPECT_EQ(answer({}, &chosen), GTLS_OK);
  EXPECT_EQ(chosen, "");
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

/* RFC 7627: a TLS 1.2 connection reports the extended master secret once it
 * is connected, at both ends, as a TLS 1.3 one does; neither end does before. */
TEST(Server12Version, BothEndsReportTheirExtendedMasterSecretOnceConnected) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  for (unsigned v : {static_cast<unsigned>(GTLS_VERSION_TLS12), static_cast<unsigned>(GTLS_VERSION_TLS13)}) {
    SCOPED_TRACE(v);
    Pair p(*cred);
    p.ccfg.versions = v;
    p.scfg.versions = v;
    ASSERT_EQ(p.build(), GTLS_OK);
    EXPECT_FALSE(gtls_conn_extended_master_secret(p.c.conn));
    EXPECT_FALSE(gtls_conn_extended_master_secret(p.s.conn));
    p.run();
    ASSERT_TRUE(p.connected());
    EXPECT_TRUE(gtls_conn_extended_master_secret(p.c.conn));
    EXPECT_TRUE(gtls_conn_extended_master_secret(p.s.conn));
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

TEST(Server12Seam, TheSeamsChainAndSchemeAreWhatTheFlightCarries) {
  /* The test seam's chain and scheme stand in for the identity's, under 1.2
   * as under 1.3; a signer that fails fails the handshake with its own
   * result and internal_error. P-256 under SHA-384 is a scheme this key can
   * make as 1.2 reads it, and not the one the server would choose. */
  std::unique_ptr<Cred> cred = file_cred("p256");
  std::unique_ptr<Cred> other = ed_cred();
  struct Signer {
    const GCERT_Key * key;
    GTLS_Result fail = GTLS_OK;
    unsigned seen = 0;
    static GTLS_Result fn(void * user, const GTLS_Conn *, unsigned scheme,
        const unsigned char * content, size_t n, unsigned char * out, size_t cap, size_t * len) {
      Signer * self = static_cast<Signer *>(user);
      self->seen = scheme;
      if (self->fail != GTLS_OK) {
        return self->fail;
      }
      return gcert_key_sign_tls12(self->key, static_cast<GCERT_SigScheme>(scheme), content, n, out,
                 cap, len) == GCERT_OK ? GTLS_OK : GTLS_ERR_INTERNAL;
    }
  };
  const unsigned char * chain[1] = {other->chain[1].data()};
  const size_t lens[1] = {other->chain[1].size()};
  for (bool fail : {false, true}) {
    SCOPED_TRACE(fail ? "a signer that fails" : "a signer that signs");
    StreamSrv s(*cred);
    ASSERT_EQ(s.build(), GTLS_OK);
    Signer signer;
    signer.key = cred->key;
    signer.fail = fail ? GTLS_ERR_IO : GTLS_OK;
    gtls_conn_set_server_hooks(s.conn, Signer::fn, &signer, chain, lens, 1, 0x0503, nullptr, 0);
    Hello12 h;
    if (fail) {
      EXPECT_EQ(s.hello(h.build12()), GTLS_ERR_IO);
      EXPECT_EQ(s.alert(), GTLS_ALERT_INTERNAL_ERROR);
      EXPECT_EQ(s.state(), GTLS_STATE_FAILED);
      EXPECT_SCRATCH_WIPED(s.conn);
      continue;
    }
    ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
    EXPECT_EQ(signer.seen, 0x0503u);
    ASSERT_EQ(s.msgs.size(), 4u);
    GTLS_Limits lim;
    gtls_limits_default(&lim);
    GTLS_CertificateMsg cm;
    Bytes cbody = s.msgs[1].body();
    ASSERT_EQ(gtls_msg_parse_certificate12(cbody.data(), cbody.size(), &lim, &cm), GTLS_OK);
    ASSERT_EQ(cm.count, 1u);
    EXPECT_EQ(Bytes(cm.der[0], cm.der[0] + cm.der_len[0]), other->chain[1]);
    GTLS_ServerKeyExchange ske;
    Bytes kbody = s.msgs[2].body();
    ASSERT_EQ(gtls_msg_parse_server_key_exchange(kbody.data(), kbody.size(), &lim, &ske), GTLS_OK);
    EXPECT_EQ(ske.scheme, 0x0503u);
  }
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
    bool no_extensions_field = false;
  };
  const Case cases[] = {
      {"legacy 1.1, no supported_versions", GTLS_VERSION_TLS12, 0x0302, false, {}},
      {"a 1.2 hello without the extensions field to a 1.3-only server", GTLS_VERSION_TLS13, 0x0303, false, {},
          true},
      {"legacy 1.1 without the extensions field", GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13, 0x0302, false, {},
          true},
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
    h.no_extensions_field = k.no_extensions_field;
    EXPECT_NE(s.hello(h.build12()), GTLS_OK);
    EXPECT_EQ(s.alert(), GTLS_ALERT_PROTOCOL_VERSION);
    EXPECT_EQ(s.state(), GTLS_STATE_FAILED);
    EXPECT_SCRATCH_WIPED(s.conn);
  }
}

TEST(Server12Version, ADualServerHoldsATls13HelloToExactlyNullCompression) {
  /* Null among others is TLS 1.2's rule; a hello that settles on 1.3 at a
   * server that also does 1.2 is still held to 1.3's (RFC 8446 section
   * 4.1.2), and a 1.2 hello without null at all to 1.2's. */
  std::unique_ptr<Cred> cred = file_cred("p256");
  {
    StreamSrv s(*cred, GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13);
    ASSERT_EQ(s.build(), GTLS_OK);
    HelloSpec h;
    h.compression = {1, 0};
    EXPECT_EQ(s.hello(h.build()), GTLS_ERR_PROTOCOL);
    EXPECT_EQ(s.alert(), GTLS_ALERT_ILLEGAL_PARAMETER);
  }
  {
    StreamSrv s(*cred, GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13);
    ASSERT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    h.compression = {1, 0};
    ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
    EXPECT_EQ(gtls_conn_version(s.conn), 0x0303u);
  }
  {
    StreamSrv s(*cred, GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13);
    ASSERT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    h.compression = {1};
    EXPECT_EQ(s.hello(h.build12()), GTLS_ERR_PROTOCOL);
    EXPECT_EQ(s.alert(), GTLS_ALERT_ILLEGAL_PARAMETER);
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
      {"a signature_algorithms that does not parse",
          [](Hello12 & h) {
            h.has_sigs = false;
            h.extra.push_back(ext_of(GTLS_EXT_SIGNATURE_ALGORITHMS, Bytes{0, 3, 4, 3, 5}));
          },
          GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
      /* RFC 5246 section 7.4.1.2: the field is optional, so a hello without
       * it parses and is refused for what it lacks, not as a truncation. */
      {"no extensions field at all", [](Hello12 & h) { h.no_extensions_field = true; },
          GTLS_ERR_UNSUPPORTED, GTLS_ALERT_HANDSHAKE_FAILURE},
      {"no group in common", [](Hello12 & h) { h.groups = {0x0019}; }, GTLS_ERR_NO_COMMON,
          GTLS_ALERT_HANDSHAKE_FAILURE},
      {"no suite in common", [](Hello12 & h) { h.suites = {0x009C, 0x1301}; },
          GTLS_ERR_NO_COMMON, GTLS_ALERT_HANDSHAKE_FAILURE},
      /* CBC (with ECDHE and with RSA key transport) and RSA key transport
       * with AES-GCM: none is built, so a hello that offers only those finds
       * nothing to pick. */
      {"only CBC and RSA key transport suites",
          [](Hello12 & h) { h.suites = {0xC013, 0xC027, 0xC009, 0x002F, 0x003C, 0x009C, 0x009D}; },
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

TEST(Server12Choice, ASignatureAlgorithmsCertThatDoesNotParseIsADecodeError) {
  /* Read only when there is more than one identity to choose among; read,
   * it is held to its shape under either version. */
  std::unique_ptr<Cred> ed = ed_cred("x.example");
  std::unique_ptr<Cred> p256 = file_cred("p256");
  const Bytes odd = ext_of(GTLS_EXT_SIGNATURE_ALGORITHMS_CERT, Bytes{0, 3, 8, 7, 4});
  {
    StreamSrv s(std::vector<Cred *>{ed.get(), p256.get()});
    ASSERT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    h.extra.push_back(odd);
    EXPECT_EQ(s.hello(h.build12()), GTLS_ERR_CORRUPT) << "TLS 1.2";
    EXPECT_EQ(s.alert(), GTLS_ALERT_DECODE_ERROR);
  }
  {
    Srv s(std::vector<Cred *>{ed.get(), p256.get()});
    ASSERT_EQ(s.build(), GTLS_OK);
    HelloSpec h;
    h.extra.push_back(odd);
    EXPECT_EQ(s.hello(h.build()), GTLS_ERR_CORRUPT) << "TLS 1.3";
    EXPECT_EQ(s.alert(), GTLS_ALERT_DECODE_ERROR);
  }
}

TEST(Server12Choice, AChainWithACertificateThatDoesNotParseIsListedByNothing) {
  /* The context keeps a chain it cannot read past the leaf (it is the
   * caller's to send), but it cannot say which schemes the client would need
   * to check it, so signature_algorithms_cert admits it under no list. */
  for (bool garbage : {false, true}) {
    SCOPED_TRACE(garbage ? "a certificate in the first chain that does not parse" : "the control");
    std::unique_ptr<Cred> ed = ed_cred("x.example");
    if (garbage) {
      ed->chain.push_back(Bytes{0x30, 0x03, 0x02, 0x01, 0x00});
    }
    std::unique_ptr<Cred> p256 = file_cred("p256");
    StreamSrv s(std::vector<Cred *>{ed.get(), p256.get()});
    s.names[1] = {"x.example"};
    ASSERT_EQ(s.build(), GTLS_OK);
    EXPECT_EQ(s.ctx->identities[0].schemes_known, garbage ? 0 : 1);
    Hello12 h;
    h.has_sni = true;
    h.sni = "x.example";
    h.sigs_cert = {0x0807, 0x0403};
    ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
    size_t index = 9;
    EXPECT_EQ(gtls_conn_identity(s.conn, &index), GTLS_OK);
    EXPECT_EQ(index, garbage ? 1u : 0u);
  }
}

TEST(Server12Choice, AChainIsMappedAsTheVersionReadsIt) {
  /* The second identity's leaf is signed by a P-256 root under SHA-384, and
   * the root is in the chain, so its curve is known. Under 1.2 that is 0x0503,
   * which names the hash alone; under 1.3 it is no scheme at all. So a client
   * that lists 0x0503 alone can check the second chain under 1.2 and neither
   * under 1.3, where the choice falls back to the first. */
  std::unique_ptr<Cred> ed = ed_cred("example.test");
  std::unique_ptr<Cred> mixed = ecdsa_root_cred(false, true);
  mixed->chain.push_back(mixed->root);
  {
    StreamSrv s(std::vector<Cred *>{ed.get(), mixed.get()});
    ASSERT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    h.has_sni = true;
    h.sni = "example.test";
    h.sigs_cert = {0x0503};
    ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
    size_t index = 9;
    EXPECT_EQ(gtls_conn_identity(s.conn, &index), GTLS_OK);
    EXPECT_EQ(index, 1u) << "TLS 1.2";
  }
  {
    Srv s(std::vector<Cred *>{ed.get(), mixed.get()});
    ASSERT_EQ(s.build(), GTLS_OK);
    HelloSpec h;
    h.has_sni = true;
    h.sni = "example.test";
    Bytes l;
    put16(l, 0x0503);
    h.extra.push_back(ext_of(GTLS_EXT_SIGNATURE_ALGORITHMS_CERT, lp16(l)));
    ASSERT_EQ(s.hello(h.build()), GTLS_OK);
    size_t index = 9;
    EXPECT_EQ(gtls_conn_identity(s.conn, &index), GTLS_OK);
    EXPECT_EQ(index, 0u) << "TLS 1.3";
  }
}

namespace {

/** The identity the chain preference picks between ed and @p other, under each version. */
void expect_preferred(const Cred & ed, const Cred & other, const std::vector<unsigned> & listed,
    size_t want12, size_t want13) {
  {
    StreamSrv s(std::vector<Cred *>{const_cast<Cred *>(&ed), const_cast<Cred *>(&other)});
    ASSERT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    h.has_sni = true;
    h.sni = "example.test";
    h.sigs_cert = listed;
    ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
    size_t index = 9;
    EXPECT_EQ(gtls_conn_identity(s.conn, &index), GTLS_OK);
    EXPECT_EQ(index, want12) << "TLS 1.2";
  }
  {
    Srv s(std::vector<Cred *>{const_cast<Cred *>(&ed), const_cast<Cred *>(&other)});
    ASSERT_EQ(s.build(), GTLS_OK);
    HelloSpec h;
    h.has_sni = true;
    h.sni = "example.test";
    Bytes l;
    for (unsigned v : listed) put16(l, v);
    h.extra.push_back(ext_of(GTLS_EXT_SIGNATURE_ALGORITHMS_CERT, lp16(l)));
    ASSERT_EQ(s.hello(h.build()), GTLS_OK);
    size_t index = 9;
    EXPECT_EQ(gtls_conn_identity(s.conn, &index), GTLS_OK);
    EXPECT_EQ(index, want13) << "TLS 1.3";
  }
}

}  // namespace

TEST(Server12Choice, OnlyTheTopOfAChainIsTakenForTheAnchor) {
  /* The second identity's leaf is signed by a P-256 key under SHA-256
   * (0x0403 either way). Above it, self-issued certificates of that key
   * signed under SHA-384, which a client listing 0x0403 alone cannot check. */
  std::unique_ptr<Cred> ed = ed_cred("example.test");
  const Bytes self384 = ecdsa_signed_cert("ecdsa root", "ecdsa root", true, 9, 9, false, true);
  {
    SCOPED_TRACE("at the top, it is the anchor and goes unchecked");
    std::unique_ptr<Cred> c = ecdsa_root_cred(false, false);
    c->chain.push_back(self384);
    expect_preferred(*ed, *c, {0x0403}, 1, 1);
  }
  {
    SCOPED_TRACE("below the top, a key rollover, it is checked like any link");
    std::unique_ptr<Cred> c = ecdsa_root_cred(false, false);
    c->chain.push_back(self384);
    c->chain.push_back(self384);
    expect_preferred(*ed, *c, {0x0403}, 0, 0);
    expect_preferred(*ed, *c, {0x0403, 0x0503}, 1, 0);
  }
}

TEST(Server12Choice, ASignatureNoSchemeNamesIsListedByNothing) {
  /* Under 1.3 a P-256 key signing with SHA-384 is no scheme at all; a client
   * that lists the code 0x0000 has not listed it. */
  std::unique_ptr<Cred> ed = ed_cred("example.test");
  std::unique_ptr<Cred> mixed = ecdsa_root_cred(false, true);
  mixed->chain.push_back(mixed->root);
  expect_preferred(*ed, *mixed, {0x0000}, 0, 0);
  expect_preferred(*ed, *mixed, {0x0000, 0x0503}, 1, 0);
}

TEST(Server12Choice, WithOneIdentitySignatureAlgorithmsCertDecidesNothing) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  StreamSrv s(*cred);
  ASSERT_EQ(s.build(), GTLS_OK);
  Hello12 h;
  h.sigs_cert = {0x0807};
  ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
  check_flight(s, *cred, h.random);

  /* Nor is it read: a list in the wrong shape is left alone, as it always was. */
  StreamSrv t(*cred);
  ASSERT_EQ(t.build(), GTLS_OK);
  Hello12 odd;
  odd.extra.push_back(ext_of(GTLS_EXT_SIGNATURE_ALGORITHMS_CERT, Bytes{0, 3, 8, 7, 8}));
  ASSERT_EQ(t.hello(odd.build12()), GTLS_OK);
  check_flight(t, *cred, odd.random);
}

TEST(Server12Choice, AP384KeyNeedsP384AmongTheClientsGroups) {
  /* RFC 8422 section 5.1.3: the ECDSA key's curve must be one the client
   * offered, whichever group the key exchange is on. */
  std::unique_ptr<Cred> cred = file_cred("p384");
  {
    StreamSrv s(*cred);
    ASSERT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    h.groups = {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1};
    EXPECT_EQ(s.hello(h.build12()), GTLS_ERR_NO_COMMON);
    EXPECT_EQ(s.alert(), GTLS_ALERT_HANDSHAKE_FAILURE);
  }
  {
    StreamSrv s(*cred);
    ASSERT_EQ(s.build(), GTLS_OK);
    Hello12 h;
    h.groups = {GTLS_GROUP_X25519, GTLS_GROUP_SECP384R1};
    ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
    check_flight(s, *cred, h.random);
    EXPECT_EQ(static_cast<unsigned>(gtls_conn_group(s.conn)), static_cast<unsigned>(GTLS_GROUP_X25519));
  }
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

/* ----------------------------------------------- loopback: the whole handshake */

namespace {

/** A record under @p conn's own write keys, as if that end had sent it. */
Bytes seal_as(GTLS_Conn * conn, unsigned type, const Bytes & pt) {
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1u << 20);
  EXPECT_EQ(gtls_record12_seal(&conn->sec.wr, type, pt.data(), pt.size(), &b), GTLS_OK);
  Bytes out(b.data, b.data + b.len);
  gtls_buf_free(&b);
  return out;
}

/** Feed @p wire to @p e whole; the result. */
GTLS_Result give(Pair & p, Endpoint & e, const Bytes & wire) {
  size_t used = 0;
  GTLS_Result r = GTLS_OK;
  size_t at = 0;
  while (at < wire.size()) {
    r = gtls_conn_stream_feed(e.conn, wire.data() + at, wire.size() - at, p.now, &used);
    EXPECT_SCRATCH_WIPED(e.conn);
    if (r != GTLS_OK || used == 0) break;
    at += used;
  }
  return r;
}

/** Data both ways, close_notify both ways, on a connected pair. */
void exchange_and_close(Pair & p, size_t len, size_t chunk) {
  Bytes up = pattern(len, 1);
  Bytes down = pattern(len + 7, 2);
  p.send_all(p.c, p.s, up, chunk);
  p.send_all(p.s, p.c, down, chunk);
  p.run(chunk);
  EXPECT_EQ(p.s.got, up);
  EXPECT_EQ(p.c.got, down);
  ASSERT_EQ(gtls_conn_close(p.c.conn), GTLS_OK);
  p.run(chunk);
  EXPECT_TRUE(gtls_conn_peer_closed(p.s.conn));
  drain_reads(p.s);
  EXPECT_EQ(p.s.read_end, GTLS_ERR_CLOSED);
  ASSERT_EQ(gtls_conn_close(p.s.conn), GTLS_OK);
  p.run(chunk);
  drain_reads(p.c);
  EXPECT_EQ(p.c.read_end, GTLS_ERR_CLOSED);
  EXPECT_EQ(gtls_conn_stream_eof(p.c.conn), GTLS_OK);
  EXPECT_EQ(gtls_conn_stream_eof(p.s.conn), GTLS_OK);
}

const unsigned kBoth = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;

}  // namespace

TEST(Server12Loopback, EverySuiteGroupSchemeAndKeyKind) {
  /* Our client against our server, 1.2-only and dual at either end except
   * both dual (which is 1.3): each suite of the key's kind, each group, and
   * each scheme the key can make under 1.2. */
  struct Kind {
    const char * kind;
    std::vector<unsigned> suites;
    std::vector<unsigned> schemes;
  };
  const Kind kinds[] = {
      {"rsa", {0xC02F, 0xC030, 0xCCA8}, {0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601}},
      {"p256", {0xC02B, 0xC02C, 0xCCA9}, {0x0403, 0x0503, 0x0603}},
      {"p384", {0xC02B, 0xC02C, 0xCCA9}, {0x0403, 0x0503, 0x0603}},
      {"ed", {0xC02B, 0xC02C, 0xCCA9}, {0x0807}},
  };
  const GTLS_Group groups[] = {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1};
  const std::pair<unsigned, unsigned> ends[] = {
      {GTLS_VERSION_TLS12, GTLS_VERSION_TLS12}, {GTLS_VERSION_TLS12, kBoth}, {kBoth, GTLS_VERSION_TLS12}};
  int runs = 0;
  for (const Kind & k : kinds) {
    std::unique_ptr<Cred> cred = file_cred(k.kind);
    for (unsigned suite : k.suites) {
      for (GTLS_Group group : groups) {
        for (unsigned scheme : k.schemes) {
          for (const auto & e : ends) {
            /* ecdsa_sha512 is for a 1.2-only context alone. */
            if (scheme == 0x0603 && (e.first != GTLS_VERSION_TLS12 || e.second != GTLS_VERSION_TLS12)) {
              continue;
            }
            SCOPED_TRACE(std::string(k.kind) + " suite " + std::to_string(suite) + " group " +
                         std::to_string(group) + " scheme " + std::to_string(scheme) + " ends " +
                         std::to_string(e.first) + "/" + std::to_string(e.second));
            GTLS_Tls12Suite s12 = static_cast<GTLS_Tls12Suite>(suite);
            GCERT_SigScheme sig = static_cast<GCERT_SigScheme>(scheme);
            Pair p(*cred);
            p.ccfg.versions = e.first;
            p.scfg.versions = e.second;
            p.ccfg.tls12_suites = &s12;
            p.ccfg.tls12_suite_count = 1;
            p.scfg.groups = &group;
            p.scfg.group_count = 1;
            p.scfg.sig_algs = &sig;
            p.scfg.sig_alg_count = 1;
            /* The client's defaults leave ecdsa_sha512 out; it adds it, and keeps
             * the rest for the chain's own signature. */
            const GCERT_SigScheme with512[] = {GCERT_SIG_ECDSA_SHA512, GCERT_SIG_ECDSA_P256_SHA256,
                GCERT_SIG_ECDSA_P384_SHA384, GCERT_SIG_RSA_PKCS1_SHA256};
            if (scheme == 0x0603) {
              p.ccfg.sig_algs = with512;
              p.ccfg.sig_alg_count = 4;
            }
            ASSERT_EQ(p.build(), GTLS_OK);
            p.run();
            ASSERT_TRUE(p.connected()) << p.c.feed_result << " " << p.s.feed_result;
            EXPECT_EQ(gtls_conn_version(p.c.conn), 0x0303u);
            EXPECT_EQ(gtls_conn_version(p.s.conn), 0x0303u);
            EXPECT_EQ(gtls_conn_suite(p.c.conn), suite);
            EXPECT_EQ(gtls_conn_suite(p.s.conn), suite);
            EXPECT_EQ(gtls_conn_group(p.c.conn), group);
            EXPECT_EQ(gtls_conn_group(p.s.conn), group);
            EXPECT_TRUE(all_zero(p.s.conn->sec.master12, sizeof p.s.conn->sec.master12));
            EXPECT_TRUE(all_zero(p.s.conn->sec.pms12, sizeof p.s.conn->sec.pms12));
            exchange_and_close(p, 300, 0);
            runs++;
          }
        }
      }
    }
  }
  EXPECT_EQ(runs, 3 * 3 * (6 * 3 + 2 * (2 * 3 + 1) + 1 * 3));
}

TEST(Server12Loopback, DataInPiecesAndRecordsOfEverySize) {
  std::unique_ptr<Cred> cred = file_cred("rsa");
  for (size_t chunk : {static_cast<size_t>(0), static_cast<size_t>(1), static_cast<size_t>(7),
           static_cast<size_t>(4096)}) {
    SCOPED_TRACE(chunk);
    Pair p(*cred);
    p.ccfg.versions = GTLS_VERSION_TLS12;
    p.scfg.versions = kBoth;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run(chunk);
    ASSERT_TRUE(p.connected());
    exchange_and_close(p, chunk == 1 ? 3000 : 70000, chunk);
  }
}

TEST(Server12Loopback, TheAccessorsReportTheTls12Choice) {
  std::unique_ptr<Cred> rsa = file_cred("rsa");
  std::unique_ptr<Cred> p256 = file_cred("p256");
  Pair p(std::vector<Cred *>{rsa.get(), p256.get()});
  p.host = p256->name;
  p.ccfg.versions = GTLS_VERSION_TLS12;
  p.scfg.versions = GTLS_VERSION_TLS12;
  p.calpn = {"h2", "http/1.1"};
  p.salpn = {"http/1.1"};
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  size_t index = 9;
  EXPECT_EQ(gtls_conn_identity(p.s.conn, &index), GTLS_OK);
  EXPECT_EQ(index, 1u);
  const unsigned char * name = nullptr;
  size_t len = 0;
  ASSERT_EQ(gtls_conn_server_name(p.s.conn, &name, &len), GTLS_OK);
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(name), len), p256->name);
  for (GTLS_Conn * conn : {p.c.conn, p.s.conn}) {
    const unsigned char * proto = nullptr;
    size_t plen = 0;
    ASSERT_EQ(gtls_conn_alpn(conn, &proto, &plen), GTLS_OK);
    EXPECT_EQ(std::string(reinterpret_cast<const char *>(proto), plen), "http/1.1");
    EXPECT_EQ(gtls_conn_suite(conn), 0xC02Bu);
  }
  EXPECT_EQ(sni_ack(p.c.conn), 1);
  EXPECT_EQ(gtls_server_issue_tickets(p.s.conn, p.now), GTLS_ERR_INVALID)
      << "no ticket on a 1.2 connection";
  EXPECT_TRUE(gtls_conn_is_connected(p.s.conn)) << "and the refusal costs the connection nothing";
  exchange_and_close(p, 1000, 0);
}

TEST(Server12Loopback, TicketKeysWithATicketCountOfZeroSendNoTicketOnTls12) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  Pair p(*cred);
  p.ccfg.versions = GTLS_VERSION_TLS12;
  p.scfg.versions = kBoth;
  p.scfg.ticket_count = 0;
  GTLS_TicketKey key;
  std::memset(&key, 0, sizeof key);
  std::memset(key.name, 0x11, sizeof key.name);
  std::memset(key.key, 0x22, sizeof key.key);
  key.not_before = p.now - 10;
  key.not_after = p.now + 1000;
  p.keys.push_back(key);
  ASSERT_EQ(p.build(), GTLS_OK);
  p.carry(p.c, p.s, 0);
  p.carry(p.s, p.c, 0);
  p.carry(p.c, p.s, 0);
  ASSERT_TRUE(gtls_conn_is_connected(p.s.conn));
  std::vector<Record12> recs = split_records(stream_out(p.s.conn));
  ASSERT_EQ(recs.size(), 2u) << "ChangeCipherSpec and Finished, and nothing after";
  EXPECT_EQ(recs[0].type, GTLS_CT_CHANGE_CIPHER_SPEC);
  EXPECT_EQ(recs[1].type, GTLS_CT_HANDSHAKE);
  EXPECT_EQ(recs[1].body.size(), 8u + 16u + 16u) << "explicit nonce or none, the Finished, the tag";
  p.run();
  EXPECT_TRUE(p.connected());
  EXPECT_EQ(gtls_conn_session_count(p.c.conn), 0u);
}

/* ------------------------------------------------------- the client's flight */

namespace {

/** A pair whose server has sent its flight and whose client has answered it, unsent. */
struct Answered {
  std::unique_ptr<Cred> cred;
  Pair p;
  std::vector<Record12> client;   /* the client's flight: CKE, CCS, Finished */
  explicit Answered(const char * kind = "p256", GTLS_Group group = GTLS_GROUP_X25519)
      : cred(file_cred(kind)), p(*cred) {
    p.ccfg.versions = GTLS_VERSION_TLS12;
    p.scfg.versions = GTLS_VERSION_TLS12;
    static GTLS_Group g;
    g = group;
    p.scfg.groups = &g;
    p.scfg.group_count = 1;
    EXPECT_EQ(p.build(), GTLS_OK);
    p.carry(p.c, p.s, 0);
    p.carry(p.s, p.c, 0);
    Bytes out = stream_out(p.c.conn);
    EXPECT_EQ(gtls_conn_stream_consume(p.c.conn, out.size()), GTLS_OK);
    client = split_records(out);
    EXPECT_EQ(client.size(), 3u);
  }
  Bytes rec(size_t i) const { return plain_record(client[i].type, client[i].version, client[i].body); }
  Bytes cke() const { return rec(0); }
  Bytes ccs() const { return rec(1); }
  Bytes fin() const { return rec(2); }
};

}  // namespace

TEST(Server12ClientFlight, TheClientsFlightRecordByRecord) {
  Answered a;
  ASSERT_EQ(a.client.size(), 3u);
  EXPECT_EQ(a.client[0].type, GTLS_CT_HANDSHAKE);
  EXPECT_EQ(a.client[1].type, GTLS_CT_CHANGE_CIPHER_SPEC);
  EXPECT_EQ(give(a.p, a.p.s, a.cke()), GTLS_OK);
  EXPECT_EQ(gtls_conn_state(a.p.s.conn), GTLS_STATE_S_WAIT_CCS12);
  EXPECT_TRUE(all_zero(a.p.s.conn->sec.pms12, sizeof a.p.s.conn->sec.pms12));
  EXPECT_TRUE(all_zero(a.p.s.conn->sec.x25519, sizeof a.p.s.conn->sec.x25519))
      << "the ephemeral scalar is gone once used";
  EXPECT_FALSE(all_zero(a.p.s.conn->sec.master12, sizeof a.p.s.conn->sec.master12));
  EXPECT_TRUE(stream_out(a.p.s.conn).empty()) << "nothing is said until the client's Finished";
  EXPECT_EQ(give(a.p, a.p.s, a.ccs()), GTLS_OK);
  EXPECT_EQ(gtls_conn_state(a.p.s.conn), GTLS_STATE_S_WAIT_FIN12);
  EXPECT_EQ(give(a.p, a.p.s, a.fin()), GTLS_OK);
  EXPECT_TRUE(gtls_conn_is_connected(a.p.s.conn));
  EXPECT_TRUE(all_zero(a.p.s.conn->sec.master12, sizeof a.p.s.conn->sec.master12))
      << "nothing resumes, so the master secret is not kept";
  a.p.run();
  EXPECT_TRUE(a.p.connected());
}

TEST(Server12ClientFlight, AChangeCipherSpecOutOfPlaceIsUnexpected) {
  const Bytes ccs = plain_record(GTLS_CT_CHANGE_CIPHER_SPEC, 0x0303, Bytes{1});
  {
    Answered a;
    EXPECT_NE(give(a.p, a.p.s, ccs), GTLS_OK) << "before ClientKeyExchange";
    EXPECT_EQ(gtls_conn_alert(a.p.s.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
    EXPECT_TRUE(all_zero(&a.p.s.conn->sec, sizeof a.p.s.conn->sec));
  }
  {
    Answered a;
    ASSERT_EQ(give(a.p, a.p.s, a.cke()), GTLS_OK);
    ASSERT_EQ(give(a.p, a.p.s, a.ccs()), GTLS_OK);
    EXPECT_NE(give(a.p, a.p.s, ccs), GTLS_OK) << "a second one";
    EXPECT_EQ(gtls_conn_alert(a.p.s.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  {
    Answered a;
    ASSERT_EQ(give(a.p, a.p.s, a.cke()), GTLS_OK);
    EXPECT_NE(give(a.p, a.p.s, plain_record(GTLS_CT_CHANGE_CIPHER_SPEC, 0x0303, Bytes{2})), GTLS_OK)
        << "a body other than {1}";
    EXPECT_EQ(gtls_conn_alert(a.p.s.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  {
    Answered a;
    ASSERT_EQ(give(a.p, a.p.s, a.cke()), GTLS_OK);
    EXPECT_NE(give(a.p, a.p.s, a.fin()), GTLS_OK) << "the Finished without the ChangeCipherSpec";
    EXPECT_EQ(gtls_conn_state(a.p.s.conn), GTLS_STATE_FAILED);
  }
  {
    /* A well-formed message in the clear where the ChangeCipherSpec belongs. */
    Answered a;
    ASSERT_EQ(give(a.p, a.p.s, a.cke()), GTLS_OK);
    Bytes fin = SimServer::wrap(GTLS_HS_FINISHED, Bytes(12, 0x5a));
    EXPECT_NE(give(a.p, a.p.s, plain_record(GTLS_CT_HANDSHAKE, 0x0303, fin)), GTLS_OK);
    EXPECT_EQ(gtls_conn_alert(a.p.s.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  {
    /* Half a ClientKeyExchange, then the ChangeCipherSpec: no message crosses it. */
    Answered a;
    const Bytes & body = a.client[0].body;
    Bytes half(body.begin(), body.begin() + 10);
    ASSERT_EQ(give(a.p, a.p.s, plain_record(GTLS_CT_HANDSHAKE, 0x0303, half)), GTLS_OK);
    EXPECT_NE(give(a.p, a.p.s, a.ccs()), GTLS_OK);
    EXPECT_EQ(gtls_conn_alert(a.p.s.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  {
    /* More handshake bytes after ClientKeyExchange, in its record. */
    Answered a;
    Bytes body = a.client[0].body;
    body.push_back(GTLS_HS_FINISHED);
    EXPECT_NE(give(a.p, a.p.s, plain_record(GTLS_CT_HANDSHAKE, 0x0303, body)), GTLS_OK);
    EXPECT_EQ(gtls_conn_alert(a.p.s.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
}

TEST(Server12ClientFlight, APointOfTheWrongShapeIsIllegal) {
  struct Case {
    const char * what;
    GTLS_Group group;
    Bytes point;
  };
  Bytes p256_bad(65, 0x01);
  p256_bad[0] = 4;
  const Case cases[] = {
      {"X25519, 31 bytes", GTLS_GROUP_X25519, Bytes(31, 9)},
      {"X25519, 33 bytes", GTLS_GROUP_X25519, Bytes(33, 9)},
      {"X25519, a point of small order", GTLS_GROUP_X25519, Bytes(32, 0)},
      {"P-256, compressed", GTLS_GROUP_SECP256R1, Bytes(33, 2)},
      {"P-256, the P-384 length", GTLS_GROUP_SECP256R1, Bytes(97, 4)},
      {"P-256, not on the curve", GTLS_GROUP_SECP256R1, p256_bad},
      {"P-384, a prefix other than 4", GTLS_GROUP_SECP384R1, Bytes(97, 6)},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    Answered a("p256", k.group);
    Bytes body(1u + k.point.size());
    body[0] = static_cast<unsigned char>(k.point.size());
    std::copy(k.point.begin(), k.point.end(), body.begin() + 1);
    Bytes m = SimServer::wrap(GTLS_HS_CLIENT_KEY_EXCHANGE, body);
    EXPECT_NE(give(a.p, a.p.s, plain_record(GTLS_CT_HANDSHAKE, 0x0303, m)), GTLS_OK);
    EXPECT_EQ(gtls_conn_alert(a.p.s.conn), GTLS_ALERT_ILLEGAL_PARAMETER);
    EXPECT_TRUE(all_zero(&a.p.s.conn->sec, sizeof a.p.s.conn->sec));
  }
  {
    Answered a;
    Bytes m = SimServer::wrap(GTLS_HS_CLIENT_KEY_EXCHANGE, Bytes{40, 1, 2});
    EXPECT_NE(give(a.p, a.p.s, plain_record(GTLS_CT_HANDSHAKE, 0x0303, m)), GTLS_OK);
    EXPECT_EQ(gtls_conn_alert(a.p.s.conn), GTLS_ALERT_DECODE_ERROR) << "a length that overruns";
  }
}

TEST(Server12ClientFlight, AWarningTheServerCanIgnoreIsIgnored) {
  /* Alert levels mean something under 1.2 at the server too: a warning
   * user_canceled is counted and passed over, a warning of an always-fatal
   * type ends the handshake. */
  {
    Answered a;
    EXPECT_EQ(give(a.p, a.p.s, plain_record(GTLS_CT_ALERT, 0x0303, Bytes{1, 90})), GTLS_OK);
    EXPECT_EQ(gtls_conn_state(a.p.s.conn), GTLS_STATE_S_WAIT_CKE);
  }
  {
    Answered a;
    EXPECT_NE(give(a.p, a.p.s, plain_record(GTLS_CT_ALERT, 0x0303, Bytes{1, 10})), GTLS_OK);
    EXPECT_EQ(gtls_conn_state(a.p.s.conn), GTLS_STATE_FAILED);
  }
  {
    /* A warning no_renegotiation answers a HelloRequest, which this server
     * never sends: it is an answer to nothing, and fatal. */
    Answered a;
    EXPECT_EQ(give(a.p, a.p.s, plain_record(GTLS_CT_ALERT, 0x0303, Bytes{1, 100})), GTLS_ERR_ALERT);
    EXPECT_EQ(gtls_conn_state(a.p.s.conn), GTLS_STATE_FAILED);
    EXPECT_EQ(gtls_conn_peer_alert(a.p.s.conn), 100u);
  }
}

/* Every handshake message type, offered in each state of the server's full
 * handshake that reads messages: only the one the state waits for is read
 * (connected, a ClientHello, refused with a warning); any other is
 * unexpected_message, and the connection fails rather than moving on. The
 * Finished's state has its own matrix below, which seals each type under the
 * client's keys. A skipped message (SKIP, FREAK) is one of these. */
TEST(Server12State, EveryMessageTypeInEveryStateOfTheFullHandshake) {
  for (unsigned type : {0u, 1u, 2u, 3u, 4u, 5u, 8u, 11u, 12u, 13u, 14u, 15u, 16u, 20u, 24u, 254u, 255u}) {
    SCOPED_TRACE(type);
    const Bytes m = SimServer::wrap(type, type == 0u ? Bytes() : Bytes(12, 1));
    if (type != GTLS_HS_CLIENT_KEY_EXCHANGE) {
      Answered a;
      ASSERT_EQ(gtls_conn_state(a.p.s.conn), GTLS_STATE_S_WAIT_CKE);
      EXPECT_EQ(give(a.p, a.p.s, plain_record(GTLS_CT_HANDSHAKE, 0x0303, m)), GTLS_ERR_PROTOCOL);
      EXPECT_EQ(gtls_conn_alert(a.p.s.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
      EXPECT_EQ(gtls_conn_state(a.p.s.conn), GTLS_STATE_FAILED);
    }
    {
      Answered a;
      ASSERT_EQ(give(a.p, a.p.s, a.cke()), GTLS_OK);
      ASSERT_EQ(gtls_conn_state(a.p.s.conn), GTLS_STATE_S_WAIT_CCS12);
      EXPECT_EQ(give(a.p, a.p.s, plain_record(GTLS_CT_HANDSHAKE, 0x0303, m)), GTLS_ERR_PROTOCOL);
      EXPECT_EQ(gtls_conn_alert(a.p.s.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
      EXPECT_EQ(gtls_conn_state(a.p.s.conn), GTLS_STATE_FAILED);
    }
    if (type != GTLS_HS_CLIENT_HELLO) {
      Answered a;
      ASSERT_EQ(give(a.p, a.p.s, a.cke()), GTLS_OK);
      ASSERT_EQ(give(a.p, a.p.s, a.ccs()), GTLS_OK);
      ASSERT_EQ(give(a.p, a.p.s, a.fin()), GTLS_OK);
      ASSERT_TRUE(gtls_conn_is_connected(a.p.s.conn));
      EXPECT_EQ(give(a.p, a.p.s, seal_as(a.p.c.conn, GTLS_CT_HANDSHAKE, m)), GTLS_ERR_PROTOCOL);
      EXPECT_EQ(gtls_conn_alert(a.p.s.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
      EXPECT_EQ(gtls_conn_state(a.p.s.conn), GTLS_STATE_FAILED);
    }
  }
}

TEST(Server12State, TheClientsFinishedAloneMayComeUnderItsKeys) {
  const unsigned types[] = {0, GTLS_HS_CLIENT_HELLO, GTLS_HS_SERVER_HELLO, 4, GTLS_HS_CERTIFICATE,
      GTLS_HS_SERVER_KEY_EXCHANGE, GTLS_HS_CERTIFICATE_REQUEST, GTLS_HS_SERVER_HELLO_DONE,
      GTLS_HS_CERTIFICATE_VERIFY, GTLS_HS_CLIENT_KEY_EXCHANGE, GTLS_HS_KEY_UPDATE, 255};
  for (unsigned type : types) {
    SCOPED_TRACE(type);
    Answered a;
    ASSERT_EQ(give(a.p, a.p.s, a.cke()), GTLS_OK);
    ASSERT_EQ(give(a.p, a.p.s, a.ccs()), GTLS_OK);
    a.p.c.conn->sec.wr.seq = 0;   /* in place of the Finished the client sealed and we kept */
    Bytes m = SimServer::wrap(type, Bytes(12, 5));
    EXPECT_NE(give(a.p, a.p.s, seal_as(a.p.c.conn, GTLS_CT_HANDSHAKE, m)), GTLS_OK);
    EXPECT_EQ(gtls_conn_alert(a.p.s.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
    EXPECT_TRUE(all_zero(&a.p.s.conn->sec, sizeof a.p.s.conn->sec));
  }
  {
    /* Application data ahead of the client's Finished. */
    Answered a;
    ASSERT_EQ(give(a.p, a.p.s, a.cke()), GTLS_OK);
    ASSERT_EQ(give(a.p, a.p.s, a.ccs()), GTLS_OK);
    a.p.c.conn->sec.wr.seq = 0;
    EXPECT_NE(give(a.p, a.p.s, seal_as(a.p.c.conn, GTLS_CT_APPLICATION_DATA, Bytes{'x'})), GTLS_OK);
    EXPECT_EQ(gtls_conn_alert(a.p.s.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
}

/* ------------------------------------------------------ after the handshake */

TEST(Server12After, AClientHelloIsRefusedWithAWarningAndCountedUpToTheCap) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  Pair p(*cred);
  p.ccfg.versions = GTLS_VERSION_TLS12;
  p.scfg.versions = GTLS_VERSION_TLS12;
  p.slimits.max_renegotiations = 2;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  Bytes before(64);
  size_t tlen = 0;
  ASSERT_EQ(gtls_conn_debug_transcript(p.s.conn, before.data(), before.size(), &tlen), GTLS_OK);
  Bytes ch = Hello12().build12();
  for (int i = 0; i < 2; i++) {
    SCOPED_TRACE(i);
    ASSERT_EQ(give(p, p.s, seal_as(p.c.conn, GTLS_CT_HANDSHAKE, ch)), GTLS_OK);
    EXPECT_TRUE(gtls_conn_is_connected(p.s.conn));
    Bytes out = stream_out(p.s.conn);
    EXPECT_EQ(gtls_conn_stream_consume(p.s.conn, out.size()), GTLS_OK);
    std::vector<Record12> recs = split_records(out);
    ASSERT_EQ(recs.size(), 1u);
    EXPECT_EQ(recs[0].type, GTLS_CT_ALERT);
    Bytes pt(recs[0].body.size());
    size_t n = 0;
    Bytes header{GTLS_CT_ALERT, 3, 3, static_cast<unsigned char>(recs[0].body.size() >> 8),
        static_cast<unsigned char>(recs[0].body.size())};
    ASSERT_EQ(gtls_record12_open(&p.c.conn->sec.rd, header.data(), recs[0].body.data(),
                  recs[0].body.size(), pt.data(), &n), GTLS_OK);
    EXPECT_EQ(Bytes(pt.begin(), pt.begin() + n), (Bytes{1, GTLS_ALERT_NO_RENEGOTIATION}));
  }
  Bytes after(64);
  ASSERT_EQ(gtls_conn_debug_transcript(p.s.conn, after.data(), after.size(), &tlen), GTLS_OK);
  EXPECT_EQ(before, after) << "a refused hello is in no transcript";
  EXPECT_EQ(give(p, p.s, seal_as(p.c.conn, GTLS_CT_HANDSHAKE, ch)), GTLS_ERR_LIMIT);
  EXPECT_EQ(gtls_conn_alert(p.s.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
}

TEST(Server12After, DataAndAlertsMayComeBetweenThePiecesOfARenegotiatingHello) {
  /* RFC 5246 section 6.2.1: "Data of different TLS record layer content
   * types MAY be interleaved." TLS 1.3 forbids it (RFC 8446 section 5.1);
   * TLS 1.2 does not, so application data and an ignored warning between
   * the two halves of a renegotiating ClientHello are taken, and the hello
   * is refused, with the warning, once it is whole. */
  std::unique_ptr<Cred> cred = file_cred("p256");
  Pair p(*cred);
  p.ccfg.versions = GTLS_VERSION_TLS12;
  p.scfg.versions = GTLS_VERSION_TLS12;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  Bytes ch = Hello12().build12();
  size_t half = ch.size() / 2;
  ASSERT_EQ(give(p, p.s, seal_as(p.c.conn, GTLS_CT_HANDSHAKE, Bytes(ch.begin(), ch.begin() + half))), GTLS_OK);
  ASSERT_EQ(give(p, p.s, seal_as(p.c.conn, GTLS_CT_APPLICATION_DATA, Bytes{'h', 'i'})), GTLS_OK);
  ASSERT_EQ(give(p, p.s, seal_as(p.c.conn, GTLS_CT_ALERT, Bytes{1, 90})), GTLS_OK);
  ASSERT_EQ(give(p, p.s, seal_as(p.c.conn, GTLS_CT_HANDSHAKE, Bytes(ch.begin() + half, ch.end()))), GTLS_OK);
  EXPECT_TRUE(gtls_conn_is_connected(p.s.conn));
  Bytes out = stream_out(p.s.conn);
  EXPECT_EQ(gtls_conn_stream_consume(p.s.conn, out.size()), GTLS_OK);
  std::vector<Record12> recs = split_records(out);
  ASSERT_EQ(recs.size(), 1u);
  EXPECT_EQ(recs[0].type, GTLS_CT_ALERT);
  unsigned char buf[8];
  size_t n = 0;
  ASSERT_EQ(gtls_conn_read(p.s.conn, buf, sizeof buf, &n), GTLS_OK);
  EXPECT_EQ(Bytes(buf, buf + n), (Bytes{'h', 'i'}));
}

TEST(Server12After, ARenegotiationInTheFeedThatFinishesWaitsForTheServersFlight) {
  /* The client's Finished and a renegotiating ClientHello in one feed: the
   * server's ChangeCipherSpec and Finished go out first, and the warning
   * after them, sealed under the server's keys, never in the clear ahead. */
  Answered a;
  ASSERT_EQ(give(a.p, a.p.s, a.cke()), GTLS_OK);
  ASSERT_EQ(give(a.p, a.p.s, a.ccs()), GTLS_OK);
  Bytes both = a.fin();
  Bytes ch = seal_as(a.p.c.conn, GTLS_CT_HANDSHAKE, Hello12().build12());
  both.insert(both.end(), ch.begin(), ch.end());
  size_t used = 0;
  ASSERT_EQ(gtls_conn_stream_feed(a.p.s.conn, both.data(), both.size(), a.p.now, &used), GTLS_OK);
  EXPECT_EQ(used, both.size()) << "both records in the one call";
  ASSERT_TRUE(gtls_conn_is_connected(a.p.s.conn));
  std::vector<Record12> recs = split_records(stream_out(a.p.s.conn));
  ASSERT_EQ(recs.size(), 3u);
  EXPECT_EQ(recs[0].type, GTLS_CT_CHANGE_CIPHER_SPEC);
  EXPECT_EQ(recs[0].body, Bytes{1});
  const unsigned types[2] = {GTLS_CT_HANDSHAKE, GTLS_CT_ALERT};
  Bytes pts[2];
  for (int i = 0; i < 2; i++) {
    const Record12 & r = recs[1 + i];
    ASSERT_EQ(r.type, types[i]);
    Bytes header{static_cast<unsigned char>(r.type), 3, 3, static_cast<unsigned char>(r.body.size() >> 8),
        static_cast<unsigned char>(r.body.size())};
    Bytes pt(r.body.size());
    size_t n = 0;
    ASSERT_EQ(gtls_record12_open(&a.p.c.conn->sec.rd, header.data(), r.body.data(), r.body.size(),
                  pt.data(), &n), GTLS_OK)
        << "sealed under the server's keys, in order";
    pts[i].assign(pt.begin(), pt.begin() + n);
  }
  ASSERT_FALSE(pts[0].empty());
  EXPECT_EQ(pts[0][0], GTLS_HS_FINISHED);
  EXPECT_EQ(pts[1], (Bytes{1, GTLS_ALERT_NO_RENEGOTIATION}));
}

TEST(Server12After, AnyOtherHandshakeMessageIsUnexpected) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  for (unsigned type : {0u, 4u, 11u, 15u, 16u, 20u, 24u}) {
    SCOPED_TRACE(type);
    Pair p(*cred);
    p.ccfg.versions = GTLS_VERSION_TLS12;
    p.scfg.versions = GTLS_VERSION_TLS12;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    ASSERT_TRUE(p.connected());
    Bytes m = SimServer::wrap(type, Bytes(type == 0 ? 0 : 12, 3));
    EXPECT_NE(give(p, p.s, seal_as(p.c.conn, GTLS_CT_HANDSHAKE, m)), GTLS_OK);
    EXPECT_EQ(gtls_conn_alert(p.s.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
}

TEST(Server12After, AnEmptyAlertIsUnexpectedAndOneOfTheWrongSizeMalformed) {
  /* Under the client's keys: an empty alert record is unexpected_message, as
   * an empty handshake record is (RFC 8446 section 5.4's rule, which serves
   * TLS 1.2 too, where neither may be sent: RFC 5246 section 6.2.1); one of
   * one or three bytes is decode_error. */
  std::unique_ptr<Cred> cred = file_cred("p256");
  struct Case {
    Bytes alert;
    GTLS_Result result;
    unsigned sent;
  };
  const Case cases[] = {
      {Bytes{}, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
      {Bytes{1}, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
      {Bytes{1, 0, 0}, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.alert.size());
    Pair p(*cred);
    p.ccfg.versions = GTLS_VERSION_TLS12;
    p.scfg.versions = GTLS_VERSION_TLS12;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    ASSERT_TRUE(p.connected());
    EXPECT_EQ(give(p, p.s, seal_as(p.c.conn, GTLS_CT_ALERT, k.alert)), k.result);
    EXPECT_EQ(gtls_conn_alert(p.s.conn), k.sent);
  }
}

TEST(Server12After, TheKeyUsageLimitClosesTheServersSide) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  Pair p(*cred);
  p.ccfg.versions = GTLS_VERSION_TLS12;
  p.scfg.versions = GTLS_VERSION_TLS12;
  p.slimits.max_records_per_key = 4;   /* the Finished, two of data, then close_notify */
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  size_t w = 0;
  EXPECT_EQ(gtls_conn_write(p.s.conn, "a", 1, &w), GTLS_OK);
  EXPECT_EQ(gtls_conn_write(p.s.conn, "b", 1, &w), GTLS_OK);
  EXPECT_EQ(gtls_conn_write(p.s.conn, "c", 1, &w), GTLS_ERR_LIMIT);
  p.run();
  EXPECT_EQ(p.c.got, (Bytes{'a', 'b'}));
  EXPECT_TRUE(gtls_conn_peer_closed(p.c.conn)) << "the last record number is close_notify's";
}

/* ------------------------------------------------- status_request_v2 (RFC 6961) */

namespace {

struct FixedRandom12 {
  unsigned char next = 0x10;
  static GTLS_Result fn(void * user, void * out, size_t n) {
    FixedRandom12 * self = static_cast<FixedRandom12 *>(user);
    unsigned char * p = static_cast<unsigned char *>(out);
    for (size_t i = 0; i < n; i++) p[i] = self->next++;
    return GTLS_OK;
  }
};

/** A whole TLS 1.2 handshake with a scripted client whose hello carries status_request_v2 or not: the server's first flight as sent. */
struct V2Run12 {
  Bytes hello, flight;
  bool connected = false;
  bool finished_ok = false;
  explicit V2Run12(bool v2) {
    std::unique_ptr<Cred> cred = file_cred("ed");
    StreamSrv s(*cred);
    EXPECT_EQ(s.build(), GTLS_OK);
    FixedRandom12 rnd;
    gtls_conn_set_hooks(s.conn, FixedRandom12::fn, &rnd, nullptr, nullptr);
    Hello12 h;
    if (v2) h.extra.push_back(ext_of(GTLS_EXT_STATUS_REQUEST_V2, Bytes{0, 7, 2, 0, 4, 0, 0, 0, 0}));
    Sim12Client k;
    hello = h.build12();
    EXPECT_EQ(s.feed(k.hello(hello)), GTLS_OK);
    flight = s.wire();
    EXPECT_EQ(s.feed(k.answer(flight)), GTLS_OK);
    finished_ok = k.finish(s.wire());
    connected = gtls_conn_is_connected(s.conn);
  }
};

}  // namespace

/* D15: a TLS 1.2 server passes status_request_v2 over, as RFC 8446 requires
 * of a 1.3 one: under the same random draws its first flight is the same
 * bytes, with or without it, and the handshake completes. */
TEST(Server12StatusRequestV2, TheFirstFlightIsByteIdenticalWithItAndWithout) {
  V2Run12 without(false), with(true);
  EXPECT_TRUE(without.connected);
  EXPECT_TRUE(without.finished_ok);
  EXPECT_TRUE(with.connected);
  EXPECT_TRUE(with.finished_ok);
  ASSERT_FALSE(with.flight.empty());
  EXPECT_EQ(with.hello.size(), without.hello.size() + 4 + 9) << "the hello carried it";
  EXPECT_EQ(to_hex(with.flight), to_hex(without.flight))
      << "ServerHello, Certificate, ServerKeyExchange and ServerHelloDone; no CertificateStatus";
}

TEST(Server12After, TheCountOfAttemptsIsReadableFromTheFirst) {
  /* RFC 9113 section 9.2.1: HTTP/2 over TLS 1.2 must treat a renegotiation
   * as a connection error, so a caller has to see the first attempt, which
   * the library itself tolerates up to its cap. The count is the cap's: one
   * per refused ClientHello, and the one past the cap counted too, on a
   * connection that has failed. */
  std::unique_ptr<Cred> cred = file_cred("p256");
  Pair p(*cred);
  p.ccfg.versions = GTLS_VERSION_TLS12;
  p.scfg.versions = GTLS_VERSION_TLS12;
  p.slimits.max_renegotiations = 2;
  ASSERT_EQ(p.build(), GTLS_OK);
  EXPECT_EQ(gtls_conn_renegotiation_attempts(p.s.conn), 0u) << "before the handshake";
  p.run();
  ASSERT_TRUE(p.connected());
  EXPECT_EQ(gtls_conn_renegotiation_attempts(p.s.conn), 0u);
  Bytes ch = Hello12().build12();
  for (uint32_t i = 1; i <= 2; i++) {
    SCOPED_TRACE(i);
    ASSERT_EQ(give(p, p.s, seal_as(p.c.conn, GTLS_CT_HANDSHAKE, ch)), GTLS_OK);
    EXPECT_TRUE(gtls_conn_is_connected(p.s.conn)) << "the library carries on";
    EXPECT_EQ(gtls_conn_renegotiation_attempts(p.s.conn), i) << "and the caller can see it";
    EXPECT_EQ(gtls_conn_stream_consume(p.s.conn, stream_out(p.s.conn).size()), GTLS_OK);
  }
  EXPECT_EQ(give(p, p.s, seal_as(p.c.conn, GTLS_CT_HANDSHAKE, ch)), GTLS_ERR_LIMIT);
  EXPECT_EQ(gtls_conn_renegotiation_attempts(p.s.conn), 3u) << "the one that failed it, read after the failure";
  EXPECT_EQ(gtls_conn_renegotiation_attempts(p.c.conn), 0u) << "the client was asked nothing";
}

TEST(Server12After, FeedingAFailedConnectionCountsNothingMore) {
  /* The one past the cap failed the connection and was counted: cap plus
   * one. Whatever comes after is refused unread and leaves the count there. */
  std::unique_ptr<Cred> cred = file_cred("p256");
  Pair p(*cred);
  p.ccfg.versions = GTLS_VERSION_TLS12;
  p.scfg.versions = GTLS_VERSION_TLS12;
  p.slimits.max_renegotiations = 1;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  Bytes ch = Hello12().build12();
  ASSERT_EQ(give(p, p.s, seal_as(p.c.conn, GTLS_CT_HANDSHAKE, ch)), GTLS_OK);
  ASSERT_EQ(give(p, p.s, seal_as(p.c.conn, GTLS_CT_HANDSHAKE, ch)), GTLS_ERR_LIMIT);
  ASSERT_EQ(gtls_conn_renegotiation_attempts(p.s.conn), 2u);
  for (int i = 0; i < 3; i++) {
    EXPECT_EQ(give(p, p.s, seal_as(p.c.conn, GTLS_CT_HANDSHAKE, ch)), GTLS_ERR_FAILED);
  }
  EXPECT_EQ(gtls_conn_renegotiation_attempts(p.s.conn), 2u) << "still the cap plus one";
}

TEST(Server12After, AClientHelloInPiecesIsCountedOnceOnItsLastByte) {
  /* Fed a byte at a time, the record is whole, and the attempt counted,
   * only at its last byte; then once. */
  std::unique_ptr<Cred> cred = file_cred("p256");
  Pair p(*cred);
  p.ccfg.versions = GTLS_VERSION_TLS12;
  p.scfg.versions = GTLS_VERSION_TLS12;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  const Bytes wire = seal_as(p.c.conn, GTLS_CT_HANDSHAKE, Hello12().build12());
  ASSERT_GT(wire.size(), 5u);
  for (size_t at = 0; at < wire.size(); at++) {
    size_t used = 0;
    ASSERT_EQ(gtls_conn_stream_feed(p.s.conn, wire.data() + at, 1, p.now, &used), GTLS_OK) << at;
    ASSERT_EQ(used, 1u) << at;
    EXPECT_EQ(gtls_conn_renegotiation_attempts(p.s.conn), at + 1 == wire.size() ? 1u : 0u) << at;
  }
  EXPECT_TRUE(gtls_conn_is_connected(p.s.conn));
}

TEST(Server12After, AnAttemptAfterTheServerHasClosedIsCountedAndNotAnswered) {
  /* Once the server has sent close_notify it sends nothing more, the
   * warning included; the attempt is still one, and still counted. */
  std::unique_ptr<Cred> cred = file_cred("p256");
  Pair p(*cred);
  p.ccfg.versions = GTLS_VERSION_TLS12;
  p.scfg.versions = GTLS_VERSION_TLS12;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  ASSERT_EQ(gtls_conn_close(p.s.conn), GTLS_OK);
  ASSERT_FALSE(stream_out(p.s.conn).empty()) << "the close_notify";
  ASSERT_EQ(gtls_conn_stream_consume(p.s.conn, stream_out(p.s.conn).size()), GTLS_OK);
  ASSERT_EQ(give(p, p.s, seal_as(p.c.conn, GTLS_CT_HANDSHAKE, Hello12().build12())), GTLS_OK);
  EXPECT_EQ(gtls_conn_renegotiation_attempts(p.s.conn), 1u);
  EXPECT_TRUE(stream_out(p.s.conn).empty()) << "no warning after close_notify";
}

TEST(Server12After, TheCountStaysZeroUnderTls13WhereAnAttemptIsUnexpected) {
  /* TLS 1.3 has no renegotiation: a ClientHello after its handshake (to a
   * server) and a HelloRequest (to a client), each sent under the
   * application keys, is unexpected_message, and neither is counted. */
  for (int to_server = 0; to_server < 2; to_server++) {
    SCOPED_TRACE(to_server ? "a ClientHello to the server" : "a HelloRequest to the client");
    std::unique_ptr<Cred> cred = file_cred("p256");
    Pair p(*cred);
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    ASSERT_TRUE(p.connected());
    ASSERT_EQ(gtls_conn_version(p.s.conn), 0x0304u);
    Endpoint & from = to_server ? p.c : p.s;
    Endpoint & to = to_server ? p.s : p.c;
    const Bytes msg = to_server ? HelloSpec().build() : Bytes{GTLS_HS_HELLO_REQUEST, 0, 0, 0};
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1u << 20);
    ASSERT_EQ(gtls_record_seal(&from.conn->sec.wr, GTLS_CT_HANDSHAKE, msg.data(), msg.size(), 0, &b), GTLS_OK);
    const Bytes wire(b.data, b.data + b.len);
    gtls_buf_free(&b);
    EXPECT_EQ(give(p, to, wire), GTLS_ERR_PROTOCOL);
    EXPECT_EQ(gtls_conn_alert(to.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
    EXPECT_EQ(gtls_conn_renegotiation_attempts(to.conn), 0u);
    EXPECT_EQ(gtls_conn_renegotiation_attempts(from.conn), 0u);
  }
  EXPECT_EQ(gtls_conn_renegotiation_attempts(nullptr), 0u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
