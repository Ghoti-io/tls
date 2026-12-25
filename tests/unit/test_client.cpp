/**
 * @file
 *
 * The context and connection API, and a whole handshake with real
 * certificates: a chain built in memory, checked by `certificate` against a
 * trust store, a CertificateVerify signed by the leaf's key, and a Finished
 * the simulated server checks in the other direction.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "loop.h"

#include <algorithm>

using namespace gtlstest;

/* ---------------------------------------------------------------- context */

TEST(Context, DefaultConfigAsksForTls13ClientOnly) {
  GTLS_ContextConfig c;
  std::memset(&c, 0xff, sizeof c);
  gtls_context_config_default(&c);
  EXPECT_EQ(c.role, GTLS_ROLE_CLIENT);
  EXPECT_EQ(c.versions, GTLS_VERSION_TLS13);
  EXPECT_EQ(c.trust, nullptr);
  EXPECT_EQ(c.alpn_count, 0u);
  EXPECT_EQ(c.chain_count, 0u);
  EXPECT_EQ(c.key, nullptr);
  EXPECT_EQ(c.psk, nullptr);
  EXPECT_EQ(c.middlebox_compat, 0);
  gtls_context_config_default(nullptr);
}

TEST(Context, NeedsATrustStore) {
  GTLS_ContextConfig c;
  GTLS_Context * ctx = nullptr;
  gtls_context_config_default(&c);
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_ERR_INVALID)
      << "there is no mode that skips the chain check";
  EXPECT_EQ(ctx, nullptr);
  EXPECT_EQ(gtls_context_new(nullptr, nullptr, &ctx), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_context_new(nullptr, &c, nullptr), GTLS_ERR_INVALID);
}

TEST(Context, WhatIsNotBuiltIsRefusedNotIgnored) {
  EmptyTrust trust;
  GTLS_Context * ctx = nullptr;
  GTLS_ContextConfig c;
  gtls_context_config_default(&c);
  c.trust = trust.store;
  c.role = GTLS_ROLE_SERVER;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_ERR_INVALID)
      << "the server role is built; one with no identity has nothing to present";
  gtls_context_config_default(&c);
  c.trust = trust.store;
  /* TLS 1.2 is built for a client (see Context12 below) and not for a server. */
  c.versions = 0;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_ERR_INVALID);
  c.versions = 0x80;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_ERR_INVALID);

  gtls_context_config_default(&c);
  c.trust = trust.store;
  unsigned char der[1] = {0};
  const void * chain[1] = {der};
  size_t lens[1] = {1};
  c.chain = chain;
  c.chain_lens = lens;
  c.chain_count = 1;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_ERR_INVALID)
      << "a client's identity is checked as a server's is: one byte is no certificate";
  gtls_context_config_default(&c);
  c.trust = trust.store;
  unsigned char psk[4] = {1, 2, 3, 4};
  c.psk = psk;
  c.psk_len = 4;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_ERR_UNSUPPORTED) << "a pre-shared key";
  EXPECT_EQ(ctx, nullptr);
}

/* ------------------------------------------------------- TLS 1.2 context */

namespace {

GTLS_Result make_ctx(GTLS_ContextConfig & c, GTLS_Context ** ctx) {
  *ctx = nullptr;
  GTLS_Result r = gtls_context_new(nullptr, &c, ctx);
  gtls_context_free(*ctx);
  *ctx = nullptr;
  return r;
}

}  // namespace

TEST(Context12, AClientMayEnableTls12AloneOrBesideTls13) {
  EmptyTrust trust;
  GTLS_Context * ctx = nullptr;
  GTLS_ContextConfig c;
  gtls_context_config_default(&c);
  c.trust = trust.store;
  c.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK);
  c.versions = GTLS_VERSION_TLS12;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK);
}

TEST(Context12, AServerWithoutAClientAuthModeRefusesSignatureAlgorithmsCert) {
  World w;
  GTLS_Context * ctx = nullptr;
  GTLS_ContextConfig c;
  gtls_context_config_default(&c);
  std::unique_ptr<Cred> cred = ed_cred();
  const void * chain[2] = {cred->chain[0].data(), cred->chain[1].data()};
  size_t lens[2] = {cred->chain[0].size(), cred->chain[1].size()};
  c.role = GTLS_ROLE_SERVER;
  c.chain = chain;
  c.chain_lens = lens;
  c.chain_count = 2;
  c.key = cred->key;
  ASSERT_EQ(make_ctx(c, &ctx), GTLS_OK) << "the control: this server is otherwise good";
  /* Flipped from the client stage, which refused TLS 1.2 on a server. */
  c.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK);
  c.versions = GTLS_VERSION_TLS12;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK);
  /* signature_algorithms_cert names what a client certificate may be signed
   * with: a server that asks for none would set it and have it do nothing,
   * so it is refused under every version. */
  const GCERT_SigScheme cert[1] = {GCERT_SIG_ED25519};
  for (unsigned v : {GTLS_VERSION_TLS13, GTLS_VERSION_TLS12, GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12}) {
    c.versions = v;
    c.sig_algs_cert = cert;
    c.sig_alg_cert_count = 1;
    EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID) << v;
  }
  /* The control: with a mode and a store it is taken, under either version
   * or both. */
  c.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
  c.trust = w.trust->store;
  for (unsigned v : {GTLS_VERSION_TLS13, GTLS_VERSION_TLS12, GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12}) {
    c.versions = v;
    EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK) << v;
  }
  c.client_auth = GTLS_CLIENT_AUTH_NONE;
  c.trust = nullptr;
  c.sig_algs_cert = nullptr;
  c.sig_alg_cert_count = 0;
  c.versions = GTLS_VERSION_TLS13;
  const GTLS_Tls12Suite one[1] = {GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256};
  c.tls12_suites = one;
  c.tls12_suite_count = 1;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID) << "TLS 1.2 suites on a 1.3 server are refused, not ignored";
  c.versions = GTLS_VERSION_TLS12;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK) << "and taken by a 1.2 one";
}

namespace {

/** A server context of one identity for @p cred, with @p versions and the lists given (NULL: defaults). */
GTLS_Result server_ctx(Cred & cred, unsigned versions, const GTLS_Tls12Suite * suites, size_t n,
    const GCERT_SigScheme * schemes, size_t m, Cred * second = nullptr) {
  std::vector<const void *> chain1, chain2;
  std::vector<size_t> lens1, lens2;
  for (const Bytes & d : cred.chain) {
    chain1.push_back(d.data());
    lens1.push_back(d.size());
  }
  GTLS_Identity ids[2];
  std::memset(ids, 0, sizeof ids);
  ids[0].chain = chain1.data();
  ids[0].chain_lens = lens1.data();
  ids[0].chain_count = chain1.size();
  ids[0].key = cred.key;
  if (second != nullptr) {
    for (const Bytes & d : second->chain) {
      chain2.push_back(d.data());
      lens2.push_back(d.size());
    }
    ids[1].chain = chain2.data();
    ids[1].chain_lens = lens2.data();
    ids[1].chain_count = chain2.size();
    ids[1].key = second->key;
  }
  GTLS_ContextConfig c;
  gtls_context_config_default(&c);
  c.role = GTLS_ROLE_SERVER;
  c.versions = versions;
  c.identities = ids;
  c.identity_count = second != nullptr ? 2 : 1;
  c.tls12_suites = suites;
  c.tls12_suite_count = n;
  c.sig_algs = schemes;
  c.sig_alg_count = m;
  GTLS_Context * ctx = nullptr;
  return make_ctx(c, &ctx);
}

}  // namespace

TEST(Context12, ATls12OnlyServerNeedsASuiteThatOneOfItsIdentitiesCanServe) {
  std::unique_ptr<Cred> ed = ed_cred();
  std::unique_ptr<Cred> rsa = file_cred("rsa");
  const GTLS_Tls12Suite ecdsa[1] = {GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256};
  const GTLS_Tls12Suite rsa_suites[1] = {GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256};
  const GCERT_SigScheme both[2] = {GCERT_SIG_RSA_PSS_SHA256, GCERT_SIG_ED25519};
  const GCERT_SigScheme pss[1] = {GCERT_SIG_RSA_PSS_SHA256};
  /* The suites and the schemes pair for some key kind (the client's check),
   * but not for this server's key. */
  EXPECT_EQ(server_ctx(*ed, GTLS_VERSION_TLS12, rsa_suites, 1, both, 2), GTLS_ERR_INVALID)
      << "an Ed25519 identity and only ECDHE_RSA suites";
  EXPECT_EQ(server_ctx(*rsa, GTLS_VERSION_TLS12, ecdsa, 1, both, 2), GTLS_ERR_INVALID)
      << "an RSA identity and only ECDHE_ECDSA suites";
  EXPECT_EQ(server_ctx(*ed, GTLS_VERSION_TLS12, nullptr, 0, pss, 1), GTLS_ERR_INVALID)
      << "an Ed25519 identity and only RSA schemes, whatever the suites";
  /* Controls: the same lists with a key they serve. */
  EXPECT_EQ(server_ctx(*ed, GTLS_VERSION_TLS12, ecdsa, 1, both, 2), GTLS_OK);
  EXPECT_EQ(server_ctx(*rsa, GTLS_VERSION_TLS12, rsa_suites, 1, both, 2), GTLS_OK);
  EXPECT_EQ(server_ctx(*rsa, GTLS_VERSION_TLS12, nullptr, 0, pss, 1), GTLS_OK);
  /* One identity that can serve is enough, whichever it is. */
  EXPECT_EQ(server_ctx(*ed, GTLS_VERSION_TLS12, rsa_suites, 1, both, 2, rsa.get()), GTLS_OK);
  EXPECT_EQ(server_ctx(*rsa, GTLS_VERSION_TLS12, ecdsa, 1, both, 2, ed.get()), GTLS_OK);
  /* With 1.3 as well, 1.3 can still complete. */
  EXPECT_EQ(server_ctx(*ed, GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12, rsa_suites, 1, both, 2), GTLS_OK);
}

TEST(Context12, EcdsaWithSha512OnAServerFollowsTheClientsRule) {
  std::unique_ptr<Cred> p256 = file_cred("p256");
  const GCERT_SigScheme e512[2] = {GCERT_SIG_ECDSA_SHA512, GCERT_SIG_ECDSA_P256_SHA256};
  EXPECT_EQ(server_ctx(*p256, GTLS_VERSION_TLS12, nullptr, 0, e512, 2), GTLS_OK);
  EXPECT_EQ(server_ctx(*p256, GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12, nullptr, 0, e512, 2),
      GTLS_ERR_INVALID);
  EXPECT_EQ(server_ctx(*p256, GTLS_VERSION_TLS13, nullptr, 0, e512, 2), GTLS_ERR_INVALID);
}

TEST(Context12, ATls12ServerRefusesTheMessageInterface) {
  std::unique_ptr<Cred> cred = ed_cred();
  for (unsigned v : {GTLS_VERSION_TLS12, GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12}) {
    Pair p(*cred);
    p.scfg.versions = v;
    ASSERT_EQ(p.build(), GTLS_OK);
    const unsigned char * data = nullptr;
    size_t len = 0;
    unsigned char out[64];
    unsigned char byte = 1;
    EXPECT_EQ(gtls_conn_feed(p.s.conn, GTLS_EPOCH_INITIAL, &byte, 1, kNow), GTLS_ERR_INVALID) << v;
    EXPECT_EQ(gtls_conn_pending_output(p.s.conn, GTLS_EPOCH_INITIAL, &data, &len), GTLS_ERR_INVALID);
    EXPECT_EQ(gtls_conn_consume_output(p.s.conn, GTLS_EPOCH_INITIAL, 0), GTLS_ERR_INVALID);
    EXPECT_EQ(gtls_conn_secret(p.s.conn, GTLS_EPOCH_HANDSHAKE, GTLS_DIR_WRITE, out, sizeof out, &len),
        GTLS_ERR_INVALID);
    EXPECT_FALSE(gtls_conn_is_failed(p.s.conn)) << "refused, and the connection is untouched";
  }
}

TEST(Context12, Http2NeedsAndHasC02fAndP256AmongTheDefaults) {
  /* RFC 9113 section 9.2.2: an HTTP/2 deployment must support
   * TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 with P-256. */
  std::unique_ptr<Cred> cred = ed_cred();
  Pair p(*cred);
  p.scfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  ASSERT_EQ(p.build(), GTLS_OK);
  const GTLS_Context * x = p.s.ctx;
  bool c02f = false;
  bool p256 = false;
  for (size_t i = 0; i < x->tls12_suite_count; i++) {
    c02f = c02f || x->tls12_suites[i] == GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
  }
  for (size_t i = 0; i < x->group_count; i++) {
    p256 = p256 || x->groups[i] == GTLS_GROUP_SECP256R1;
  }
  EXPECT_TRUE(c02f);
  EXPECT_TRUE(p256);
}

TEST(Context12, ATls13SuiteListBelongsOnlyToAContextWithTls13) {
  /* As a 1.2 list on a context without 1.2: a list for a version the context
   * does not enable would be ignored, so it is refused. */
  EmptyTrust trust;
  GTLS_Context * ctx = nullptr;
  GTLS_ContextConfig c;
  gtls_context_config_default(&c);
  c.trust = trust.store;
  const GTLS_Suite one[1] = {GTLS_SUITE_AES_256_GCM_SHA384};
  c.suites = one;
  c.suite_count = 1;
  c.versions = GTLS_VERSION_TLS12;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID) << "a client with 1.2 alone";
  c.versions = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK) << "the control: both versions";
  c.versions = GTLS_VERSION_TLS13;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK) << "the control: 1.3 alone";
  c.versions = GTLS_VERSION_TLS12;
  c.suites = nullptr;
  c.suite_count = 0;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK) << "the control: 1.2 alone with no 1.3 list";

  /* The same for a server, whose check is the same one. */
  std::unique_ptr<Cred> cred = ed_cred();
  const void * chain[2] = {cred->chain[0].data(), cred->chain[1].data()};
  size_t lens[2] = {cred->chain[0].size(), cred->chain[1].size()};
  gtls_context_config_default(&c);
  c.role = GTLS_ROLE_SERVER;
  c.chain = chain;
  c.chain_lens = lens;
  c.chain_count = 2;
  c.key = cred->key;
  c.suites = one;
  c.suite_count = 1;
  c.versions = GTLS_VERSION_TLS12;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID) << "a server with 1.2 alone";
  c.versions = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK) << "the control: a server with both versions";
  c.versions = GTLS_VERSION_TLS12;
  c.suites = nullptr;
  c.suite_count = 0;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK) << "the control: a server with 1.2 alone and no 1.3 list";
}

TEST(Context12, TheTls12SuiteListIsCheckedAndBelongsOnlyToATls12Context) {
  EmptyTrust trust;
  GTLS_Context * ctx = nullptr;
  GTLS_ContextConfig c;
  gtls_context_config_default(&c);
  c.trust = trust.store;
  c.versions = GTLS_VERSION_TLS12;
  const GTLS_Tls12Suite all[7] = {GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
      GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
      GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
      GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
      GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
      GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
      GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256};
  c.tls12_suites = all;
  c.tls12_suite_count = 6;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK);
  c.tls12_suite_count = 7;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID) << "seven, the last a repeat";
  const GTLS_Tls12Suite dup[2] = {GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
      GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256};
  c.tls12_suites = dup;
  c.tls12_suite_count = 2;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID);
  for (unsigned bad : {0x009cu, 0xc027u, 0xc023u, 0x1301u, 0x00ffu, 0x5600u, 0xc0adu}) {
    GTLS_Tls12Suite one[1] = {static_cast<GTLS_Tls12Suite>(bad)};
    c.tls12_suites = one;
    c.tls12_suite_count = 1;
    EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID) << std::hex << bad
        << ": RSA key transport, CBC, a 1.3 suite, a signalling value, CCM";
  }
  c.tls12_suites = nullptr;
  c.tls12_suite_count = 1;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID) << "a count with no list";
  c.versions = GTLS_VERSION_TLS13;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID) << "a count with no list, without TLS 1.2 too";
  c.tls12_suites = all;
  c.tls12_suite_count = 6;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID) << "refused, not ignored, without TLS 1.2";
  c.tls12_suite_count = 0;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK) << "none: the control";
}

TEST(Context12, ATls12OnlyContextNeedsASuiteAndASchemeThatPair) {
  EmptyTrust trust;
  GTLS_Context * ctx = nullptr;
  GTLS_ContextConfig c;
  gtls_context_config_default(&c);
  c.trust = trust.store;
  const GTLS_Tls12Suite ecdsa[2] = {GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
      GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256};
  const GTLS_Tls12Suite rsa[1] = {GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384};
  const GCERT_SigScheme rsa_schemes[2] = {GCERT_SIG_RSA_PSS_SHA256, GCERT_SIG_RSA_PKCS1_SHA256};
  const GCERT_SigScheme ec_schemes[2] = {GCERT_SIG_ECDSA_P384_SHA384, GCERT_SIG_ED25519};
  struct Case {
    const GTLS_Tls12Suite * suites;
    size_t n;
    const GCERT_SigScheme * schemes;
    GTLS_Result want;
  };
  for (const Case & k : {Case{ecdsa, 2, rsa_schemes, GTLS_ERR_INVALID}, Case{rsa, 1, ec_schemes, GTLS_ERR_INVALID},
           Case{ecdsa, 2, ec_schemes, GTLS_OK}, Case{rsa, 1, rsa_schemes, GTLS_OK}}) {
    c.tls12_suites = k.suites;
    c.tls12_suite_count = k.n;
    c.sig_algs = k.schemes;
    c.sig_alg_count = 2;
    c.versions = GTLS_VERSION_TLS12;
    EXPECT_EQ(make_ctx(c, &ctx), k.want) << k.n;
    c.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
    EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK) << k.n << ": with 1.3 as well, 1.3 can complete";
  }
  /* The pairing reads each suite: one fitting suite among several is enough. */
  const GTLS_Tls12Suite mixed[2] = {GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
      GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256};
  c.versions = GTLS_VERSION_TLS12;
  c.tls12_suites = mixed;
  c.tls12_suite_count = 2;
  c.sig_algs = rsa_schemes;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK);
}

TEST(Context12, TheDefaultTls12SuitesAreTheSixInTheirOrder) {
  World w;
  w.cfg.versions = GTLS_VERSION_TLS12;
  w.build();
  ASSERT_EQ(w.ctx->tls12_suite_count, 6u);
  const unsigned want[6] = {0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030};
  for (size_t i = 0; i < 6; i++) {
    EXPECT_EQ(static_cast<unsigned>(w.ctx->tls12_suites[i]), want[i]) << i;
  }
}

TEST(Context12, AHandshakeSchemeMustBeUsableUnderAnEnabledVersion) {
  EmptyTrust trust;
  GTLS_Context * ctx = nullptr;
  GTLS_ContextConfig c;
  gtls_context_config_default(&c);
  c.trust = trust.store;
  const GCERT_SigScheme pkcs1[2] = {GCERT_SIG_RSA_PKCS1_SHA256, GCERT_SIG_RSA_PKCS1_SHA384};
  c.sig_algs = pkcs1;
  c.sig_alg_count = 2;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID) << "TLS 1.3 signs no handshake with PKCS#1";
  c.versions = GTLS_VERSION_TLS12;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK) << "TLS 1.2 does";
  c.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK);
}

TEST(Context12, EcdsaWithSha512NeedsATls12OnlyContextAndLegacyHashesAreNeverAccepted) {
  EmptyTrust trust;
  GTLS_Context * ctx = nullptr;
  GTLS_ContextConfig c;
  gtls_context_config_default(&c);
  c.trust = trust.store;
  const GCERT_SigScheme e512[2] = {GCERT_SIG_ECDSA_SHA512, GCERT_SIG_ED25519};
  for (int cert = 0; cert < 2; cert++) {
    gtls_context_config_default(&c);
    c.trust = trust.store;
    if (cert) {
      c.sig_algs_cert = e512;
      c.sig_alg_cert_count = 2;
    } else {
      c.sig_algs = e512;
      c.sig_alg_count = 2;
    }
    EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID) << cert << ": 0x0603 is P-521 under 1.3";
    c.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
    EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID)
        << cert << ": one hello carries the list for both versions, and 1.3 reads it as P-521";
    c.versions = GTLS_VERSION_TLS12;
    EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK) << cert;
    for (unsigned legacy : {0x0101u, 0x0201u, 0x0203u, 0x0301u, 0x0303u, 0x0402u, 0x0808u}) {
      GCERT_SigScheme one[2] = {GCERT_SIG_ED25519, static_cast<GCERT_SigScheme>(legacy)};
      for (unsigned v : {GTLS_VERSION_TLS13, GTLS_VERSION_TLS12}) {
        c.versions = v;
        if (cert) {
          c.sig_algs_cert = one;
        } else {
          c.sig_algs = one;
        }
        EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID) << cert << " " << std::hex << legacy;
      }
      if (cert) {
        c.sig_algs_cert = e512;
      } else {
        c.sig_algs = e512;
      }
      c.versions = GTLS_VERSION_TLS12;
    }
  }
  gtls_context_config_default(&c);
  c.trust = trust.store;
  c.sig_alg_cert_count = 1;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID) << "a count with no list";
  GCERT_SigScheme dup[2] = {GCERT_SIG_ED25519, GCERT_SIG_ED25519};
  c.sig_algs_cert = dup;
  c.sig_alg_cert_count = 2;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID) << "a repeat";
  GCERT_SigScheme many[17];
  for (auto & m : many) m = GCERT_SIG_ED25519;
  c.sig_algs_cert = many;
  c.sig_alg_cert_count = 17;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID) << "more than 16";
}

TEST(Context12, QuicWithTls12IsRefused) {
  EmptyTrust trust;
  GTLS_Context * ctx = nullptr;
  GTLS_ContextConfig c;
  gtls_context_config_default(&c);
  c.trust = trust.store;
  c.omit_end_of_early_data = 1;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_OK);
  c.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  EXPECT_EQ(make_ctx(c, &ctx), GTLS_ERR_INVALID);
}

TEST(Context12, WithTls12TheMessageInterfaceIsRefusedAndTheStreamWorks) {
  for (unsigned v : {GTLS_VERSION_TLS12, GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12}) {
    World w;
    w.cfg.versions = v;
    w.build();
    unsigned char b[1] = {0};
    const unsigned char * p = nullptr;
    size_t n = 0;
    EXPECT_EQ(gtls_conn_feed(w.conn, GTLS_EPOCH_INITIAL, b, 1, kNow), GTLS_ERR_INVALID);
    EXPECT_EQ(gtls_conn_pending_output(w.conn, GTLS_EPOCH_INITIAL, &p, &n), GTLS_ERR_INVALID);
    EXPECT_EQ(gtls_conn_consume_output(w.conn, GTLS_EPOCH_INITIAL, 0), GTLS_ERR_INVALID);
    unsigned char sec[GTLS_HASH_MAX];
    EXPECT_EQ(gtls_conn_secret(w.conn, GTLS_EPOCH_HANDSHAKE, GTLS_DIR_READ, sec, sizeof sec, &n),
        GTLS_ERR_INVALID);
    ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
    EXPECT_EQ(gtls_conn_stream_output(w.conn, &p, &n), GTLS_OK);
    ASSERT_GT(n, 9u);
    EXPECT_EQ(p[0], 22) << "a handshake record";
    EXPECT_EQ(p[5], 1) << "holding the ClientHello";
    EXPECT_EQ(gtls_conn_feed(w.conn, GTLS_EPOCH_INITIAL, b, 1, kNow), GTLS_ERR_INVALID)
        << "and still refused once started";
  }
}

TEST(Context12, AOneTwoOnlyConnectionTakesNoSession) {
  World w;
  w.cfg.versions = GTLS_VERSION_TLS12;
  w.build();
  GTLS_Session * s = gtls_session_alloc(nullptr, 16);
  ASSERT_NE(s, nullptr);
  s->version = 0x0304;
  s->suite = GTLS_SUITE_AES_128_GCM_SHA256;
  s->psk_len = 32;
  s->lifetime = 3600;
  s->received = kNow;
  std::memcpy(s->host, "example.test", 12);
  s->host_len = 12;
  EXPECT_EQ(gtls_conn_set_session(w.conn, s, kNow), GTLS_ERR_INVALID);
  World w13;
  w13.cfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  w13.build();
  EXPECT_EQ(gtls_conn_set_session(w13.conn, s, kNow), GTLS_OK)
      << "the control: the same session on a context that offers 1.3";
  gtls_session_free(s);
}

TEST(Context12, TheHelloOfEachShapeComesFromTheContext) {
  struct Shape {
    unsigned versions;
    size_t suites_len;
    bool supported_versions;
    bool key_share;
  } shapes[] = {{GTLS_VERSION_TLS13, 6, true, true},
      {GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12, 18, true, true},
      {GTLS_VERSION_TLS12, 12, false, false}};
  for (const Shape & sh : shapes) {
    World w;
    w.cfg.versions = sh.versions;
    w.build();
    ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
    const unsigned char * p = nullptr;
    size_t n = 0;
    ASSERT_EQ(gtls_conn_stream_output(w.conn, &p, &n), GTLS_OK);
    ASSERT_GT(n, 9u);
    Bytes ch(p + 5, p + n);
    GTLS_Limits lim;
    gtls_limits_default(&lim);
    GTLS_ClientHello h;
    ASSERT_EQ(gtls_msg_parse_client_hello(ch.data() + 4, ch.size() - 4, &lim, &h), GTLS_OK);
    EXPECT_EQ(h.suites_len, sh.suites_len) << sh.versions;
    EXPECT_EQ(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_SUPPORTED_VERSIONS) != nullptr,
        sh.supported_versions);
    EXPECT_EQ(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_KEY_SHARE) != nullptr, sh.key_share);
    EXPECT_EQ(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_EXTENDED_MASTER_SECRET) != nullptr,
        (sh.versions & GTLS_VERSION_TLS12) != 0);
    EXPECT_EQ(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_SIGNATURE_ALGORITHMS_CERT), nullptr);
  }
}

TEST(Context12, SignatureAlgorithmsCertIsSentWhenConfigured) {
  const GCERT_SigScheme cert[2] = {GCERT_SIG_ED25519, GCERT_SIG_RSA_PKCS1_SHA256};
  World w;
  w.cfg.sig_algs_cert = cert;
  w.cfg.sig_alg_cert_count = 2;
  w.build();
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  Bytes ch = w.out(GTLS_EPOCH_INITIAL);
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  GTLS_ClientHello h;
  ASSERT_EQ(gtls_msg_parse_client_hello(ch.data() + 4, ch.size() - 4, &lim, &h), GTLS_OK);
  const GTLS_Ext * e = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_SIGNATURE_ALGORITHMS_CERT);
  ASSERT_NE(e, nullptr);
  EXPECT_EQ(Bytes(e->data, e->data + e->len), (Bytes{0, 4, 0x08, 0x07, 0x04, 0x01}));
}

TEST(Context, ValidatesLists) {
  EmptyTrust trust;
  GTLS_Context * ctx = nullptr;
  GTLS_ContextConfig c;
  gtls_context_config_default(&c);
  c.trust = trust.store;

  GTLS_Suite bad_suite[1] = {static_cast<GTLS_Suite>(0x1304)};
  c.suites = bad_suite;
  c.suite_count = 1;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_ERR_INVALID) << "CCM is never offered";
  GTLS_Suite dup[2] = {GTLS_SUITE_AES_128_GCM_SHA256, GTLS_SUITE_AES_128_GCM_SHA256};
  c.suites = dup;
  c.suite_count = 2;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_ERR_INVALID);
  c.suites = nullptr;
  c.suite_count = 1;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_ERR_INVALID) << "a count with no list";
  c.suite_count = 0;

  GTLS_Group bad_group[1] = {static_cast<GTLS_Group>(0x0100)};
  c.groups = bad_group;
  c.group_count = 1;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_ERR_INVALID) << "no FFDHE";
  c.groups = nullptr;
  c.group_count = 0;

  GCERT_SigScheme bad_sig[1] = {static_cast<GCERT_SigScheme>(0x0201)};
  c.sig_algs = bad_sig;
  c.sig_alg_count = 1;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_ERR_INVALID) << "no SHA-1";
  c.sig_algs = nullptr;
  c.sig_alg_count = 0;

  const char * empty_name[1] = {""};
  c.alpn = empty_name;
  c.alpn_count = 1;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_ERR_INVALID);
  std::string long_name(256, 'x');
  const char * too_long[1] = {long_name.c_str()};
  c.alpn = too_long;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_ERR_INVALID);
  std::string name255(255, 'x');
  const char * ok[5] = {name255.c_str(), name255.c_str(), name255.c_str(), name255.c_str(),
      name255.c_str()};
  c.alpn = ok;
  c.alpn_count = 3;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_OK) << "3 * 256 fits in 1024";
  gtls_context_free(ctx);
  ctx = nullptr;
  c.alpn_count = 4;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_OK) << "4 * 256 is exactly 1024";
  gtls_context_free(ctx);
  ctx = nullptr;
  c.alpn_count = 5;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_ERR_LIMIT) << "5 * 256 does not";
  EXPECT_EQ(ctx, nullptr);
}

TEST(Context, CopiesItsListsSoTheCallersMayGo) {
  EmptyTrust trust;
  GTLS_Context * ctx = nullptr;
  GTLS_ContextConfig c;
  gtls_context_config_default(&c);
  c.trust = trust.store;
  char name[3] = {'h', '2', 0};
  const char * alpn[1] = {name};
  c.alpn = alpn;
  c.alpn_count = 1;
  ASSERT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_OK);
  name[0] = 'x';
  GTLS_Conn * conn = nullptr;
  ASSERT_EQ(gtls_conn_new(ctx, "example.test", 12, &conn), GTLS_OK);
  ASSERT_EQ(gtls_conn_start(conn), GTLS_OK);
  const unsigned char * p;
  size_t n;
  ASSERT_EQ(gtls_conn_pending_output(conn, GTLS_EPOCH_INITIAL, &p, &n), GTLS_OK);
  Bytes hello(p, p + n);
  const Bytes needle = {0, 16, 0, 5, 0, 3, 2, 'h', '2'};
  EXPECT_NE(std::search(hello.begin(), hello.end(), needle.begin(), needle.end()), hello.end());
  gtls_conn_free(conn);
  gtls_context_free(ctx);
}

/* ------------------------------------------------------------- connection */

TEST(Conn, NewRejectsBadArguments) {
  EmptyTrust trust;
  GTLS_Context * ctx = nullptr;
  GTLS_ContextConfig c;
  gtls_context_config_default(&c);
  c.trust = trust.store;
  ASSERT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_OK);
  GTLS_Conn * conn = nullptr;
  EXPECT_EQ(gtls_conn_new(nullptr, "a", 1, &conn), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_new(ctx, nullptr, 1, &conn), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_new(ctx, "a", 0, &conn), GTLS_ERR_INVALID);
  std::string long_host(256, 'a');
  EXPECT_EQ(gtls_conn_new(ctx, long_host.data(), 256, &conn), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_new(ctx, "a", 1, nullptr), GTLS_ERR_INVALID);
  EXPECT_EQ(conn, nullptr);
  ASSERT_EQ(gtls_conn_new(ctx, long_host.data(), 255, &conn), GTLS_OK);
  gtls_conn_free(conn);
  gtls_context_free(ctx);
  gtls_conn_free(nullptr);
  gtls_context_free(nullptr);
}

TEST(Conn, CallsOutOfOrderAreInvalidAndChangeNothing) {
  World w;
  w.build();
  const Bytes b = {1, 2, 3};
  EXPECT_EQ(gtls_conn_feed(w.conn, GTLS_EPOCH_INITIAL, b.data(), b.size(), kNow), GTLS_ERR_INVALID)
      << "before start";
  EXPECT_FALSE(gtls_conn_is_failed(w.conn));
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  EXPECT_EQ(gtls_conn_start(w.conn), GTLS_ERR_INVALID) << "twice";
  EXPECT_FALSE(gtls_conn_is_failed(w.conn));
  EXPECT_EQ(gtls_conn_feed(w.conn, static_cast<GTLS_Epoch>(9), b.data(), 1, kNow), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_feed(w.conn, GTLS_EPOCH_INITIAL, nullptr, 1, kNow), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_feed(w.conn, GTLS_EPOCH_INITIAL, nullptr, 0, kNow), GTLS_OK);
  const unsigned char * p;
  size_t n;
  EXPECT_EQ(gtls_conn_pending_output(w.conn, static_cast<GTLS_Epoch>(4), &p, &n), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_consume_output(w.conn, GTLS_EPOCH_INITIAL, 1u << 20), GTLS_ERR_INVALID);
  EXPECT_FALSE(gtls_conn_is_failed(w.conn));
}

TEST(Conn, NullConnectionIsSafeToAskAbout) {
  EXPECT_FALSE(gtls_conn_is_connected(nullptr));
  EXPECT_FALSE(gtls_conn_is_failed(nullptr));
  EXPECT_EQ(gtls_conn_failure(nullptr), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_alert(nullptr), GTLS_ALERT_NONE);
  EXPECT_EQ(gtls_conn_suite(nullptr), static_cast<uint16_t>(GTLS_SUITE_NONE));
  EXPECT_EQ(gtls_conn_group(nullptr), GTLS_GROUP_NONE);
  EXPECT_EQ(gtls_conn_version(nullptr), 0u);
  int ack = 0;
  EXPECT_EQ(gtls_conn_server_name_acknowledged(nullptr, &ack), GTLS_ERR_INVALID);
  EXPECT_FALSE(gtls_conn_retried(nullptr));
  EXPECT_FALSE(gtls_conn_extended_master_secret(nullptr));
  size_t n;
  const unsigned char * p;
  EXPECT_EQ(gtls_conn_alpn(nullptr, &p, &n), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_peer_certificate(nullptr, &p, &n), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_secret(nullptr, GTLS_EPOCH_HANDSHAKE, GTLS_DIR_READ, nullptr, 0, &n),
      GTLS_ERR_INVALID);
}

TEST(Conn, TheClientHelloAsTheLibraryBuildsIt) {
  World w;
  w.alpn = {"h2", "http/1.1"};
  w.build();
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  Bytes ch = w.out(GTLS_EPOCH_INITIAL);
  ASSERT_GT(ch.size(), 4u);
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  GTLS_ClientHello h;
  ASSERT_EQ(gtls_msg_parse_client_hello(ch.data() + 4, ch.size() - 4, &lim, &h), GTLS_OK);
  EXPECT_EQ(h.session_id_len, 0u);
  EXPECT_EQ(h.suites_len, 6u);
  const GTLS_Ext * sn = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_SERVER_NAME);
  ASSERT_NE(sn, nullptr);
  EXPECT_EQ(sn->len, 2u + 3u + 12u);
  EXPECT_NE(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_ALPN), nullptr);
  /* Two key shares in a list of 1256 bytes: X25519MLKEM768 first, 1216
   * bytes (then X25519, 32). */
  const GTLS_Ext * ks = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_KEY_SHARE);
  ASSERT_NE(ks, nullptr);
  EXPECT_EQ(Bytes(ks->data, ks->data + 6), (Bytes{0x04, 0xe8, 0x11, 0xec, 0x04, 0xc0}));
  /* The random differs between two connections. */
  World w2;
  w2.build();
  ASSERT_EQ(gtls_conn_start(w2.conn), GTLS_OK);
  Bytes ch2 = w2.out(GTLS_EPOCH_INITIAL);
  EXPECT_NE(Bytes(ch.begin() + 6, ch.begin() + 38), Bytes(ch2.begin() + 6, ch2.begin() + 38));
  EXPECT_EQ(gtls_conn_state(w.conn), GTLS_STATE_WAIT_SH);
}

/* The TLS 1.3-only ClientHello, byte for byte, as the library built it before
 * TLS 1.2 was added beside it: the default configuration, the host
 * example.test, a random of 0x61 bytes and an X25519 scalar of 0x62 bytes.
 * Enabling 1.2 elsewhere must not change one byte of what a 1.3-only client
 * sends. Two changes since: the psk_key_exchange_modes at the end
 * (002d00020101), which every 1.3 hello carries so that a server may send
 * it tickets, and status_request after server_name (000500050100000000:
 * ocsp, no responders, no extensions), which every hello carries so that a
 * server may staple. Since the ML-KEM hybrids lead the default list, the
 * three ECDH groups are set explicitly to keep this pin; the default hello is
 * pinned below, less its ML-KEM key. */
static const char kTls13HelloPin[] =
    "010000ae03036161616161616161616161616161616161616161616161616161"
    "6161616161610000061301130313020100007f00000011000f00000c6578616d"
    "706c652e74657374000500050100000000000a00080006001d00170018000d00"
    "1a00180905090609040804080508060403050308070401050106010" "02b000302030400330026"
    "0024001d00204a4f8ccde198d66e99b4c014418a3223ce256c98900ae4a6811f"
    "d10f7eb84c2c002d00020101";

TEST(Conn, TheTls13OnlyClientHelloIsPinnedByteForByte) {
  World w;
  const GTLS_Group ecdh[3] = {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1};
  w.cfg.groups = ecdh;
  w.cfg.group_count = 3;
  w.build();
  ScriptedRandom rnd;
  rnd.chunks = {Bytes(32, 0x61), Bytes(32, 0x62)};
  gtls_conn_set_hooks(w.conn, ScriptedRandom::fn, &rnd, nullptr, nullptr);
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  EXPECT_EQ(rnd.draws, 2);
  EXPECT_EQ(to_hex(w.out(GTLS_EPOCH_INITIAL)), std::string(kTls13HelloPin));
}

/* The default ClientHello, with the same random and X25519 scalar: both
 * hybrids, then the ECDH groups, in supported_groups (000a000c000a 11ec 11eb
 * 001d 0017 0018), and two key shares, X25519MLKEM768 (11ec, 04c0 = 1216
 * bytes: the ML-KEM-768 encapsulation key, then the X25519 public key) and
 * X25519 with the same public key. The 1184-byte encapsulation key is drawn
 * from the kernel generator and is not pinned. No padding: the hello is past
 * 511 bytes. */
static const char kDefaultHelloHead[] =
    "0100057603036161616161616161616161616161616161616161616161616161"
    "6161616161610000061301130313020100054700000011000f00000c6578616d"
    "706c652e74657374000500050100000000000a000c000a11ec11eb001d001700"
    "18000d001a001809050906090408040805080604030503080704010501060100" "2b0003020304"
    "003304ea04e811ec04c0";
static const char kDefaultHelloTail[] =
    "4a4f8ccde198d66e99b4c014418a3223ce256c98900ae4a6811fd10f7eb84c2c"
    "001d00204a4f8ccde198d66e99b4c014418a3223ce256c98900ae4a6811fd10f"
    "7eb84c2c002d00020101";

TEST(Conn, TheDefaultClientHelloIsPinnedButForItsMlKemKey) {
  World w;
  w.build();
  ScriptedRandom rnd;
  rnd.chunks = {Bytes(32, 0x61), Bytes(32, 0x62)};
  gtls_conn_set_hooks(w.conn, ScriptedRandom::fn, &rnd, nullptr, nullptr);
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  EXPECT_EQ(rnd.draws, 2) << "the random and one X25519 scalar, for both shares";
  const std::string hex = to_hex(w.out(GTLS_EPOCH_INITIAL));
  const std::string head(kDefaultHelloHead), tail(kDefaultHelloTail);
  ASSERT_EQ(hex.size(), head.size() + 2 * GSEC_MLKEM768_EK_LEN + tail.size());
  EXPECT_EQ(hex.substr(0, head.size()), head);
  EXPECT_EQ(hex.substr(hex.size() - tail.size()), tail);
}

TEST(Conn, AnIpLiteralIsNeverSentAsServerName) {
  for (const char * host : {"192.0.2.7", "2001:db8::1"}) {
    World w;
    w.host = host;
    w.build();
    ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
    Bytes ch = w.out(GTLS_EPOCH_INITIAL);
    GTLS_Limits lim;
    gtls_limits_default(&lim);
    GTLS_ClientHello h;
    ASSERT_EQ(gtls_msg_parse_client_hello(ch.data() + 4, ch.size() - 4, &lim, &h), GTLS_OK);
    EXPECT_EQ(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_SERVER_NAME), nullptr) << host;
  }
}

TEST(Conn, MiddleboxCompatibilitySendsAThirtyTwoByteSessionId) {
  World w;
  w.cfg.middlebox_compat = 1;
  w.build();
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  Bytes ch = w.out(GTLS_EPOCH_INITIAL);
  EXPECT_EQ(ch[4 + 2 + 32], 32);
  /* ...and the server must echo it. A server that does not is refused. */
  SimOptions o = w.server_options();
  o.mut_sh = [](Bytes & m) {
    /* the session id echo sits after the 4-byte header, version and random */
    m[4 + 2 + 32] = 0;
    m.erase(m.begin() + 4 + 2 + 32 + 1, m.begin() + 4 + 2 + 32 + 1 + 32);
    m[1] = 0;
    m[2] = (m.size() - 4) >> 8;
    m[3] = (m.size() - 4) & 255;
  };
  SimServer s(o);
  World w2;
  w2.cfg.middlebox_compat = 1;
  w2.build();
  EXPECT_EQ(w2.run(s), GTLS_ERR_PROTOCOL);
  EXPECT_EQ(gtls_conn_alert(w2.conn), GTLS_ALERT_ILLEGAL_PARAMETER);
}

/* ------------------------------------------------- a whole real handshake */

class RealHandshake : public ::testing::TestWithParam<std::tuple<GTLS_Suite, GTLS_Group, size_t>> {};

TEST_P(RealHandshake, CompletesAndBothSidesAgreeOnEverySecret) {
  World w;
  w.build();
  SimOptions o = w.server_options();
  o.suite = std::get<0>(GetParam());
  o.group = std::get<1>(GetParam());
  /* The client sends a share for its first group only; any other is a retry. */
  o.hrr = o.group != GTLS_GROUP_X25519;
  o.hrr_group = o.group;
  SimServer s(o);
  ASSERT_EQ(w.run(s, std::get<2>(GetParam())), GTLS_OK);
  EXPECT_TRUE(gtls_conn_is_connected(w.conn));
  EXPECT_EQ(gtls_conn_suite(w.conn), static_cast<uint16_t>(o.suite));
  EXPECT_EQ(gtls_conn_group(w.conn), o.group);
  EXPECT_EQ(gtls_conn_version(w.conn), 0x0304u);
  EXPECT_EQ(gtls_conn_retried(w.conn), o.hrr ? 1 : 0);

  /* The client's Finished is the one the server computed independently. */
  EXPECT_EQ(w.out(GTLS_EPOCH_HANDSHAKE), s.expected_client_finished);
  size_t hlen = gtls_hash_len(gtls_suite_hash(o.suite));
  Bytes buf(GTLS_HASH_MAX);
  size_t n = 0;
  ASSERT_EQ(gtls_conn_secret(w.conn, GTLS_EPOCH_APPLICATION, GTLS_DIR_WRITE, buf.data(), buf.size(), &n),
      GTLS_OK);
  ASSERT_EQ(n, hlen);
  EXPECT_EQ(Bytes(buf.begin(), buf.begin() + n), Bytes(s.sched.c_ap, s.sched.c_ap + hlen));
  ASSERT_EQ(gtls_conn_secret(w.conn, GTLS_EPOCH_APPLICATION, GTLS_DIR_READ, buf.data(), buf.size(), &n),
      GTLS_OK);
  EXPECT_EQ(Bytes(buf.begin(), buf.begin() + n), Bytes(s.sched.s_ap, s.sched.s_ap + hlen));
  ASSERT_EQ(gtls_conn_secret(w.conn, GTLS_EPOCH_HANDSHAKE, GTLS_DIR_READ, buf.data(), buf.size(), &n),
      GTLS_OK);
  EXPECT_EQ(Bytes(buf.begin(), buf.begin() + n), Bytes(s.sched.s_hs, s.sched.s_hs + hlen));
  /* A cap too small is a limit, not a truncation. */
  EXPECT_EQ(gtls_conn_secret(w.conn, GTLS_EPOCH_APPLICATION, GTLS_DIR_READ, buf.data(), hlen - 1, &n),
      GTLS_ERR_LIMIT);

  const unsigned char * der = nullptr;
  size_t der_len = 0;
  ASSERT_EQ(gtls_conn_peer_certificate(w.conn, &der, &der_len), GTLS_OK);
  EXPECT_EQ(Bytes(der, der + der_len), w.pki.leaf);
}

INSTANTIATE_TEST_SUITE_P(Suites, RealHandshake,
    ::testing::Combine(
        ::testing::Values(GTLS_SUITE_AES_128_GCM_SHA256, GTLS_SUITE_AES_256_GCM_SHA384,
            GTLS_SUITE_CHACHA20_POLY1305_SHA256),
        ::testing::Values(GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1),
        ::testing::Values<size_t>(0, 1)),
    [](const ::testing::TestParamInfo<std::tuple<GTLS_Suite, GTLS_Group, size_t>> & info) {
      return std::to_string(static_cast<int>(std::get<0>(info.param))) + "_" +
          std::to_string(static_cast<int>(std::get<1>(info.param))) + "_chunk" +
          std::to_string(std::get<2>(info.param));
    });

TEST(RealHandshakeVariants, ChainInAnyOrderWithExtrasStillVerifies) {
  World w;
  w.build();
  SimOptions o = w.server_options();
  CertSpec stray;
  stray.subject = "stray";
  stray.issuer = "nobody";
  stray.key_tag = 9;
  stray.signer_tag = 9;
  o.chain = {w.pki.leaf, make_cert(stray), w.pki.inter, w.pki.root};
  SimServer s(o);
  EXPECT_EQ(w.run(s), GTLS_OK);
  EXPECT_TRUE(gtls_conn_is_connected(w.conn));
}

TEST(RealHandshakeVariants, AlpnAndServerNameAreReported) {
  World w;
  w.alpn = {"h2", "http/1.1"};
  w.build();
  SimOptions o = w.server_options();
  o.alpn = Bytes{'h', '2'};
  SimServer s(o);
  ASSERT_EQ(w.run(s), GTLS_OK);
  const unsigned char * p = nullptr;
  size_t n = 0;
  ASSERT_EQ(gtls_conn_alpn(w.conn, &p, &n), GTLS_OK);
  EXPECT_EQ(Bytes(p, p + n), (Bytes{'h', '2'}));
  EXPECT_TRUE(sni_ack(w.conn));
}

TEST(RealHandshakeVariants, AServerThatAnswersNeitherIsStillAccepted) {
  World w;
  w.alpn = {"h2"};
  w.build();
  SimOptions o = w.server_options();
  o.ack_sni = false;
  SimServer s(o);
  ASSERT_EQ(w.run(s), GTLS_OK);
  const unsigned char * p = nullptr;
  size_t n = 99;
  ASSERT_EQ(gtls_conn_alpn(w.conn, &p, &n), GTLS_OK);
  EXPECT_EQ(n, 0u);
  EXPECT_FALSE(sni_ack(w.conn));
}

TEST(RealHandshakeVariants, CertificateVerifyByEcdsaAndEd25519SchemesBothWorkOrAreRefusedByFit) {
  /* The leaf in the test PKI is Ed25519, so 0x0807 verifies; ECDSA schemes do
   * not fit its key and are refused rather than tried. */
  World w;
  w.build();
  SimOptions o = w.server_options();
  o.cv_scheme = 0x0403;
  SimServer s(o);
  EXPECT_EQ(w.run(s), GTLS_ERR_PROTOCOL);
  EXPECT_EQ(gtls_conn_alert(w.conn), GTLS_ALERT_ILLEGAL_PARAMETER);
}

/* ---------------------------------------------- what is readable, and when */

TEST(Accessors, PeerCertificateWaitsForTheEndOfTheHandshake) {
  World w;
  w.build();
  SimServer s(w.server_options());
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  Bytes ch = w.out(GTLS_EPOCH_INITIAL);
  w.drain(GTLS_EPOCH_INITIAL);
  s.accept_hello(ch);
  ASSERT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.sh_msg), GTLS_OK);
  const unsigned char * der = reinterpret_cast<const unsigned char *>("x");
  size_t n = 7;
  for (const Bytes * m : {&s.ee_wire, &s.cert_msg, &s.cv_msg}) {
    ASSERT_EQ(w.feed(GTLS_EPOCH_HANDSHAKE, *m), GTLS_OK);
    der = reinterpret_cast<const unsigned char *>("x");
    n = 7;
    ASSERT_EQ(gtls_conn_peer_certificate(w.conn, &der, &n), GTLS_OK);
    EXPECT_EQ(der, nullptr) << "chain accepted is not yet trusted";
    EXPECT_EQ(n, 0u);
  }
  ASSERT_EQ(w.feed(GTLS_EPOCH_HANDSHAKE, s.fin_msg), GTLS_OK);
  ASSERT_EQ(gtls_conn_peer_certificate(w.conn, &der, &n), GTLS_OK);
  EXPECT_EQ(Bytes(der, der + n), w.pki.leaf);
}

TEST(Accessors, CertificateAlpnAndServerNameAreRefusedAfterAFailure) {
  World w;
  w.alpn = {"h2"};
  w.build();
  SimOptions o = w.server_options();
  o.alpn = Bytes{'h', '2'};
  o.bad_finished = true;
  SimServer s(o);
  ASSERT_EQ(w.run(s), GTLS_ERR_FINISHED);
  const unsigned char * p = nullptr;
  size_t n = 0;
  int ack = 5;
  EXPECT_EQ(gtls_conn_alpn(w.conn, &p, &n), GTLS_ERR_FAILED);
  EXPECT_EQ(gtls_conn_server_name_acknowledged(w.conn, &ack), GTLS_ERR_FAILED);
  EXPECT_EQ(gtls_conn_peer_certificate(w.conn, &p, &n), GTLS_ERR_FAILED);
}

TEST(Accessors, InternalAccessorsCheckTheirArguments) {
  unsigned char buf[GTLS_HASH_MAX];
  size_t n = 0;
  EXPECT_EQ(gtls_conn_state(nullptr), GTLS_STATE_FAILED);
  EXPECT_EQ(gtls_conn_debug_secret(nullptr, GTLS_SECRET_EARLY, buf, sizeof buf, &n), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_debug_transcript(nullptr, buf, sizeof buf, &n), GTLS_ERR_INVALID);
  EXPECT_TRUE(gtls_conn_secrets_are_wiped(nullptr));
  World w;
  w.build();
  EXPECT_EQ(gtls_conn_debug_secret(w.conn, GTLS_SECRET_EARLY, nullptr, 0, &n), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_debug_secret(w.conn, GTLS_SECRET_EARLY, buf, sizeof buf, nullptr), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_debug_transcript(w.conn, nullptr, 0, &n), GTLS_ERR_INVALID);
}

TEST(Conn, StartRawOnAFailedConnectionIsFailedLikeStart) {
  World w;
  w.limits.max_output_bytes = 16;
  w.build();
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_ERR_LIMIT);
  const Bytes hello(40, 1);
  const Bytes key(32, 2);
  EXPECT_EQ(gtls_conn_start_raw(w.conn, hello.data(), hello.size(), key.data()), GTLS_ERR_FAILED);
}

TEST(Conn, HostsThatCannotBeSentOrCheckedAreInvalid) {
  EmptyTrust trust;
  GTLS_Context * ctx = nullptr;
  GTLS_ContextConfig c;
  gtls_context_config_default(&c);
  c.trust = trust.store;
  ASSERT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_OK);
  const std::string bad[] = {std::string("exa\0mple.test", 13), "caf\xc3\xa9.test", "example.test.",
      "a.\x80", "."};
  for (const std::string & h : bad) {
    GTLS_Conn * conn = nullptr;
    EXPECT_EQ(gtls_conn_new(ctx, h.data(), h.size(), &conn), GTLS_ERR_INVALID) << h;
    EXPECT_EQ(conn, nullptr);
  }
  GTLS_Conn * conn = nullptr;
  EXPECT_EQ(gtls_conn_new(ctx, "example.test", 12, &conn), GTLS_OK);
  gtls_conn_free(conn);
  gtls_context_free(ctx);
}

TEST(Context, SignatureSchemesNoServerCouldUseAreRefusedUpFront) {
  EmptyTrust trust;
  GTLS_Context * ctx = nullptr;
  GTLS_ContextConfig c;
  gtls_context_config_default(&c);
  c.trust = trust.store;
  static const GCERT_SigScheme pkcs1[2] = {GCERT_SIG_RSA_PKCS1_SHA256, GCERT_SIG_RSA_PKCS1_SHA384};
  c.sig_algs = pkcs1;
  c.sig_alg_count = 2;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_ERR_INVALID)
      << "TLS 1.3 forbids PKCS#1 in CertificateVerify";
  static const GCERT_SigScheme mixed[2] = {GCERT_SIG_RSA_PKCS1_SHA256, GCERT_SIG_ED25519};
  c.sig_algs = mixed;
  EXPECT_EQ(gtls_context_new(nullptr, &c, &ctx), GTLS_OK);
  gtls_context_free(ctx);
}

/* ------------------------------------------ ephemeral scalar rejection */

namespace {

const Bytes kP256Order = from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
const Bytes kP384Order = from_hex(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");

/** The 04||x||y a P-256 or P-384 scalar yields. */
Bytes point_for(GTLS_Group g, const Bytes & scalar) {
  Bytes raw(g == GTLS_GROUP_SECP256R1 ? 64 : 96);
  GSEC_Result r = g == GTLS_GROUP_SECP256R1 ? gsec_ecdh_p256_public(scalar.data(), raw.data())
                                             : gsec_ecdh_p384_public(scalar.data(), raw.data());
  EXPECT_EQ(r, GSEC_OK);
  Bytes out{4};
  out.insert(out.end(), raw.begin(), raw.end());
  return out;
}

bool has(const Bytes & hay, const Bytes & needle) {
  return std::search(hay.begin(), hay.end(), needle.begin(), needle.end()) != hay.end();
}

}  // namespace

class ScalarRejection : public ::testing::TestWithParam<GTLS_Group> {};

TEST_P(ScalarRejection, ZeroTheOrderAndAllOnesAreSkippedAndTheValidOneIsUsedOnStart) {
  const GTLS_Group g = GetParam();
  const size_t len = g == GTLS_GROUP_SECP256R1 ? 32 : 48;
  const Bytes & order = g == GTLS_GROUP_SECP256R1 ? kP256Order : kP384Order;
  const Bytes good(len, 0x22);
  Bytes order_plus_one = order;
  order_plus_one.back() += 1;
  World w;
  GTLS_Group groups[1] = {g};
  w.cfg.groups = groups;
  w.cfg.group_count = 1;
  w.build();
  ScriptedRandom rnd;
  rnd.chunks = {Bytes(32, 0x61), Bytes(len, 0), order, order_plus_one, Bytes(len, 0xff), good};
  gtls_conn_set_hooks(w.conn, ScriptedRandom::fn, &rnd, nullptr, nullptr);
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  EXPECT_EQ(rnd.draws, 6);
  EXPECT_TRUE(rnd.chunks.empty());
  EXPECT_TRUE(has(w.out(GTLS_EPOCH_INITIAL), point_for(g, good))) << "the valid scalar's share";
  EXPECT_TRUE(has(Bytes(w.conn->sec.p256, w.conn->sec.p256 + 32), Bytes(32, 0x22)) ||
              has(Bytes(w.conn->sec.p384, w.conn->sec.p384 + 48), Bytes(48, 0x22)));
}

TEST_P(ScalarRejection, TheSameOnAHelloRetryRequestRetry) {
  const GTLS_Group g = GetParam();
  const size_t len = g == GTLS_GROUP_SECP256R1 ? 32 : 48;
  const Bytes & order = g == GTLS_GROUP_SECP256R1 ? kP256Order : kP384Order;
  const Bytes good(len, 0x23);
  World w;
  w.build();
  ScriptedRandom rnd;
  rnd.chunks = {Bytes(32, 0x61), Bytes(32, 0x66), Bytes(len, 0), order, Bytes(len, 0xff), good};
  gtls_conn_set_hooks(w.conn, ScriptedRandom::fn, &rnd, nullptr, nullptr);
  SimOptions o = w.server_options();
  o.hrr = true;
  o.hrr_group = g;
  SimServer s(o);
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  Bytes ch = w.out(GTLS_EPOCH_INITIAL);
  w.drain(GTLS_EPOCH_INITIAL);
  s.accept_hello(ch);
  ASSERT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.hrr_msg), GTLS_OK);
  EXPECT_EQ(rnd.draws, 6);
  EXPECT_TRUE(has(w.out(GTLS_EPOCH_INITIAL), point_for(g, good)));
}

TEST_P(ScalarRejection, EightBadDrawsInARowIsAnInternalErrorAndAWipedConnection) {
  const GTLS_Group g = GetParam();
  const size_t len = g == GTLS_GROUP_SECP256R1 ? 32 : 48;
  World w;
  GTLS_Group groups[1] = {g};
  w.cfg.groups = groups;
  w.cfg.group_count = 1;
  w.build();
  ScriptedRandom rnd;
  rnd.chunks.push_back(Bytes(32, 0x61));
  for (int i = 0; i < 8; i++) {
    rnd.chunks.push_back(Bytes(len, 0));
  }
  gtls_conn_set_hooks(w.conn, ScriptedRandom::fn, &rnd, nullptr, nullptr);
  EXPECT_EQ(gtls_conn_start(w.conn), GTLS_ERR_INTERNAL);
  EXPECT_EQ(rnd.draws, 9) << "eight attempts, no more";
  EXPECT_TRUE(gtls_conn_is_failed(w.conn));
  EXPECT_TRUE(gtls_conn_secrets_are_wiped(w.conn));
  EXPECT_EQ(w.out(GTLS_EPOCH_INITIAL), Bytes()) << "no ClientHello was queued";
}

INSTANTIATE_TEST_SUITE_P(Curves, ScalarRejection,
    ::testing::Values(GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1),
    [](const ::testing::TestParamInfo<GTLS_Group> & info) {
      return info.param == GTLS_GROUP_SECP256R1 ? std::string("P256") : std::string("P384");
    });

/* --------------------------------------------- IP literals as hosts */

TEST(IpHost, AnIpSanIsAcceptedForAnAddressAndNoServerNameIsSent) {
  const struct {
    const char * host;
    Bytes ip;
  } cases[] = {{"192.0.2.7", Bytes{192, 0, 2, 7}},
      {"2001:db8::1", Bytes{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}};
  for (const auto & c : cases) {
    World w;
    w.host = c.host;
    CertSpec l;
    l.ip = c.ip;
    l.has_eku = true;
    l.eku_server = true;
    SimOptions o = w.server_options();
    o.chain = {make_cert(l), w.pki.inter};
    o.ack_sni = false;
    w.build();
    SimServer s(o);
    ASSERT_EQ(w.run(s), GTLS_OK) << c.host;
    EXPECT_TRUE(gtls_conn_is_connected(w.conn));
    EXPECT_EQ(sni_ack(w.conn), 0);
  }
}

TEST(IpHost, TheClientHelloForAnAddressHasNoServerNameAndAMismatchedSanIsRefused) {
  World w;
  w.host = "192.0.2.7";
  CertSpec l;
  l.ip = Bytes{192, 0, 2, 8};
  l.has_eku = true;
  l.eku_server = true;
  SimOptions o = w.server_options();
  o.chain = {make_cert(l), w.pki.inter};
  o.ack_sni = false;
  w.build();
  SimServer s(o);
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  Bytes ch = w.out(GTLS_EPOCH_INITIAL);
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  GTLS_ClientHello h;
  ASSERT_EQ(gtls_msg_parse_client_hello(ch.data() + 4, ch.size() - 4, &lim, &h), GTLS_OK);
  EXPECT_EQ(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_SERVER_NAME), nullptr);
  w.drain(GTLS_EPOCH_INITIAL);
  s.accept_hello(ch);
  ASSERT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.sh_msg), GTLS_OK);
  GTLS_Result r = GTLS_OK;
  for (const Bytes * m : {&s.ee_wire, &s.cert_msg}) {
    r = w.feed(GTLS_EPOCH_HANDSHAKE, *m);
  }
  EXPECT_EQ(r, GTLS_ERR_CERT_HOST);
}

/* ------------------------------------------------- the path, directly */

namespace {

/**
 * A Certificate message holding @p ders, leaf first, as the parser would
 * leave it: it points into @p ders, which must outlive it.
 */
GTLS_CertificateMsg certificate_of(const std::vector<Bytes> & ders) {
  GTLS_CertificateMsg m;
  std::memset(&m, 0, sizeof m);
  for (const Bytes & d : ders) {
    m.der[m.count] = d.data();
    m.der_len[m.count] = d.size();
    m.count++;
  }
  return m;
}
GTLS_CertificateMsg certificate_of(std::vector<Bytes> && ders) = delete;

}  // namespace

TEST(ChainPath, ALeafLargerThanTheParserTakesIsALimitNotAnInvalidCertificate) {
  World w;
  w.build();
  Bytes big{0x30, 0x83, 0x01, 0x11, 0x70};   /* a SEQUENCE of 70000 bytes */
  big.resize(5 + 70000, 0);
  const std::vector<Bytes> one{big};
  GTLS_CertificateMsg m = certificate_of(one);
  GCERT_Chain chain;
  GCERT_PolicySet policies;
  EXPECT_EQ(gtls_verify_chain_path(w.conn, &m, kNow, &chain, &policies), GTLS_ERR_LIMIT);
  /* the control: the leaf the world's server sends */
  const std::vector<Bytes> sent{w.pki.leaf, w.pki.inter};
  GTLS_CertificateMsg ok = certificate_of(sent);
  EXPECT_EQ(gtls_verify_chain_path(w.conn, &ok, kNow, &chain, &policies), GTLS_OK);
}

TEST(ChainPath, APoolThatExhaustsThePathSearchIsALimit) {
  /* Thirty-one interchangeable CAs, each issuing itself and every other one
   * (one name, one key), none an anchor: every order of them is a path to
   * try, and the search stops at its budget rather than walking them all.
   * That is a limit, not a certificate with no issuer. */
  World w;
  w.build();
  std::vector<Bytes> ders;
  CertSpec l;
  l.subject = "leaf";
  l.issuer = "loop";
  l.key_tag = 3;
  l.signer_tag = 7;
  l.dns = "example.test";
  l.has_eku = true;
  l.eku_server = true;
  ders.push_back(make_cert(l));
  for (unsigned i = 0; i < 31; i++) {
    CertSpec c;
    c.subject = "loop";
    c.issuer = "loop";
    c.key_tag = 7;
    c.signer_tag = 7;
    c.ca = true;
    c.serial = 10 + i;
    ders.push_back(make_cert(c));
  }
  GTLS_CertificateMsg m = certificate_of(ders);
  GCERT_Chain chain;
  GCERT_PolicySet policies;
  EXPECT_EQ(gtls_verify_chain_path(w.conn, &m, kNow, &chain, &policies), GTLS_ERR_LIMIT);
  /* the control: one of them alone is a path to no anchor */
  const std::vector<Bytes> two{ders[0], ders[1]};
  GTLS_CertificateMsg one = certificate_of(two);
  EXPECT_EQ(gtls_verify_chain_path(w.conn, &one, kNow, &chain, &policies), GTLS_ERR_CERT_ISSUER);
}

TEST(ChainPath, EachSignatureMapsToTheSchemeEachVersionNamesIt) {
  struct Case {
    uint32_t key;
    uint32_t hash;
    uint32_t issuer_key;
    unsigned tls12;
    unsigned tls13;
  };
  const Case cases[] = {
      {GCERT_X509_RSA, GSEC_RSA_SHA256, 0, 0x0401, 0x0401},
      {GCERT_X509_RSA, GSEC_RSA_SHA384, 0, 0x0501, 0x0501},
      {GCERT_X509_RSA, GSEC_RSA_SHA512, 0, 0x0601, 0x0601},
      {GCERT_X509_RSA, GSEC_RSA_SHA1, 0, 0, 0},
      {GCERT_X509_ED25519, 0, 0, 0x0807, 0x0807},
      {GCERT_X509_ECDSA, GSEC_RSA_SHA256, GCERT_X509_P256, 0x0403, 0x0403},
      {GCERT_X509_ECDSA, GSEC_RSA_SHA384, GCERT_X509_P384, 0x0503, 0x0503},
      {GCERT_X509_ECDSA, GSEC_RSA_SHA384, GCERT_X509_P256, 0x0503, 0},
      {GCERT_X509_ECDSA, GSEC_RSA_SHA256, GCERT_X509_P384, 0x0403, 0},
      {GCERT_X509_ECDSA, GSEC_RSA_SHA512, 0, 0x0603, 0},
      {GCERT_X509_ECDSA, GSEC_RSA_SHA1, 0, 0, 0},
      {GCERT_X509_ECDSA, GSEC_RSA_SHA256, 0, 0x0403, 0x0403},
      {GCERT_X509_ECDSA, GSEC_RSA_SHA384, 0, 0x0503, 0x0503},
      {GCERT_X509_P256, GSEC_RSA_SHA256, 0, 0, 0},   /* a key kind, not a signature kind */
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(testing::Message() << "key " << k.key << " hash " << k.hash << " issuer " << k.issuer_key);
    GCERT_X509 cert;
    std::memset(&cert, 0, sizeof cert);
    cert.sig_key = k.key;
    cert.sig_hash = k.hash;
    EXPECT_EQ(gtls_cert_signature_scheme(&cert, k.issuer_key, 1), k.tls12);
    EXPECT_EQ(gtls_cert_signature_scheme(&cert, k.issuer_key, 0), k.tls13);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
