/**
 * @file
 *
 * SLH-DSA (FIPS 205, RFC 9909) in TLS. With the defaults: a server's chain
 * signed with it is verified, a client's refused, a leaf key of it refused,
 * and none of its schemes is offered, requested or accepted. With them listed
 * (draft-reddy-tls-slhdsa, TLS 1.3 alone): every one of the twelve signs a
 * server's and a client's CertificateVerify, client chains under an SLH-DSA CA
 * authenticate, and the limits their sizes meet.
 *
 * The chains are OpenSSL's: tools/make-slhdsa-pki.sh makes an
 * SLH-DSA-SHA2-256f root, a SHA2-128f intermediate it signed (about 50 KB),
 * and leaves the intermediate signed (about 17 KB); tools/make-slhdsa-leaves.sh
 * a SHA2-128s root and a leaf with a key of each set. The signatures on the
 * wire are checked by this library's peer alone: the primitive is compared
 * with OpenSSL in `certificate`, and no independent TLS implementation was
 * found that negotiates these schemes.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "clientauth.h"

using namespace gtlstest;

namespace {

/** The chain of @p leaf ("leaf", "client-leaf" or "key"), for the name it carries. */
std::unique_ptr<Cred> slh_cred(const std::string & leaf = "leaf") {
  std::unique_ptr<Cred> c(new Cred);
  const std::string dir = data_dir() + "/pki/slhdsa-";
  c->root = read_file(dir + "ca.der");
  c->chain = {read_file(dir + leaf + ".der"), read_file(dir + "inter.der")};
  c->pkcs8 = read_file(dir + leaf + ".pkcs8");
  c->name = leaf == "client-leaf" ? "client.example.com" : "www.example.com";
  c->load_key();
  return c;
}

/** Room for one of the largest certificates, coming and going. */
void take_large(GTLS_Limits & receive, GTLS_Limits & send) {
  receive.max_certificate_bytes = 65536;
  send.max_output_bytes = 262144;
}

const unsigned kVersions[] = {GTLS_VERSION_TLS13, GTLS_VERSION_TLS12};

template <class P>
void server_chain(unsigned version, size_t chunk) {
  std::unique_ptr<Cred> cred = slh_cred();
  ASSERT_GT(cred->chain[0].size(), 16384u);
  ASSERT_GT(cred->chain[1].size(), 49856u);
  P p(*cred);
  p.ccfg.versions = version;
  p.scfg.versions = version;
  take_large(p.climits, p.slimits);
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run(chunk);
  ASSERT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.c.conn)) << "/"
                             << result_name(gtls_conn_failure(p.s.conn));
  EXPECT_EQ(peer_leaf(p.c.conn), cred->chain[0]);
  GTLS_PeerChain pc;
  ASSERT_EQ(gtls_conn_peer_chain(p.c.conn, &pc), GTLS_OK);
  EXPECT_EQ(pc.count, 2u);
}

struct Set {
  const char * name;
  unsigned scheme;
  size_t sig_len;
};

const Set kSets[] = {
    {"sha2-128s", 0x0911, 7856},
    {"sha2-128f", 0x0912, 17088},
    {"sha2-192s", 0x0913, 16224},
    {"sha2-192f", 0x0914, 35664},
    {"sha2-256s", 0x0915, 29792},
    {"sha2-256f", 0x0916, 49856},
    {"shake-128s", 0x0917, 7856},
    {"shake-128f", 0x0918, 17088},
    {"shake-192s", 0x0919, 16224},
    {"shake-192f", 0x091a, 35664},
    {"shake-256s", 0x091b, 29792},
    {"shake-256f", 0x091c, 49856},
};

GCERT_SigScheme sch(unsigned code) {
  return static_cast<GCERT_SigScheme>(code);
}

/** A leaf with a key of @p set, for a server or a client. */
std::unique_ptr<Cred> sig_cred(const std::string & set) {
  std::unique_ptr<Cred> c(new Cred);
  const std::string dir = data_dir() + "/pki/slhdsa-sig-";
  c->root = read_file(dir + "ca.der");
  c->chain = {read_file(dir + set + ".der")};
  c->pkcs8 = read_file(dir + set + ".pkcs8");
  c->name = "www.example.com";
  c->load_key();
  return c;
}

/** A server with a key of @p k and a client, both listing its scheme. */
struct SchemeRun {
  std::unique_ptr<Cred> cred;
  GCERT_SigScheme list[1];
  /* The chain's signature, the CA's: the client is held to it too. */
  GCERT_SigScheme certs[1] = {GCERT_SIG_SLHDSA_SHA2_128S};

  explicit SchemeRun(const Set & k) : cred(sig_cred(k.name)), list{sch(k.scheme)} {}

  void configure(Pair & p, const Set & k) const {
    p.ccfg.sig_algs = list;
    p.ccfg.sig_alg_count = 1;
    p.ccfg.sig_algs_cert = certs;
    p.ccfg.sig_alg_cert_count = 1;
    p.scfg.sig_algs = list;
    p.scfg.sig_alg_count = 1;
    p.climits.max_signature_bytes = static_cast<uint32_t>(k.sig_len);
  }
};

template <class P>
void server_scheme(const Set & k, size_t chunk) {
  SCOPED_TRACE(k.name);
  SchemeRun r(k);
  /* The signature is made in a block of its own, of its own length. */
  TestAlloc alloc;
  alloc.zero_size = k.sig_len;
  P p(*r.cred);
  r.configure(p, k);
  p.allocator = &alloc.a;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run(chunk);
  ASSERT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.c.conn)) << "/"
                             << result_name(gtls_conn_failure(p.s.conn));
  EXPECT_EQ(p.s.conn->scheme, k.scheme);
  EXPECT_EQ(peer_leaf(p.c.conn), r.cred->chain[0]);
  EXPECT_EQ(alloc.zero_size_seen, 1);
  EXPECT_EQ(alloc.zero_dirty, 0) << "part of the signature was in its block when it was freed";
}

bool names_slhdsa(const GCERT_SigScheme * list, size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (static_cast<unsigned>(list[i]) >= 0x0911 && static_cast<unsigned>(list[i]) <= 0x091c) {
      return true;
    }
  }
  return false;
}

/** A signer standing in for the key: signs with @p key, then spoils the result. */
struct Signer {
  const GCERT_Key * key = nullptr;
  int flip = -1; /* a byte of the signature to invert, -1 for none */
  int resize = 0;
  size_t cap = 0; /* the room it was given */

  static GTLS_Result sign(void * user, const GTLS_Conn *, unsigned scheme,
      const unsigned char * content, size_t n, unsigned char * out, size_t cap,
      size_t * out_len) {
    Signer * s = static_cast<Signer *>(user);
    s->cap = cap;
    if (gcert_key_sign(s->key, sch(scheme), content, n, out, cap, out_len) != GCERT_OK) {
      return GTLS_ERR_INTERNAL;
    }
    if (s->flip >= 0) {
      out[s->flip] ^= 1;
    }
    if (s->resize > 0) {
      std::memset(out + *out_len, 0, static_cast<size_t>(s->resize));
    }
    *out_len = static_cast<size_t>(static_cast<int>(*out_len) + s->resize);
    return GTLS_OK;
  }
};

}  // namespace

/* Nothing names a scheme of SLH-DSA unless the application does. */
TEST(SlhDsaSchemes, TheDefaultsNameNone) {
  std::unique_ptr<Cred> ec = file_cred("p256");
  Trust trust({ec->root});
  Pair p(*ec);
  p.scfg.client_auth = GTLS_CLIENT_AUTH_REQUEST;
  p.scfg.trust = trust.store;
  p.scfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  p.ccfg.versions = p.scfg.versions;
  ASSERT_EQ(p.build(), GTLS_OK);
  for (const GTLS_Context * x : {p.c.ctx, p.s.ctx}) {
    EXPECT_FALSE(names_slhdsa(x->sig_algs, x->sig_alg_count));
    EXPECT_FALSE(names_slhdsa(x->accept_algs, x->accept_alg_count));
    EXPECT_FALSE(names_slhdsa(x->sig_algs_cert, x->sig_alg_cert_count));
  }
}

/* A client that did not ask for one: the server has no scheme it may use, and
 * one that answers with it all the same is refused. */
TEST(SlhDsaSchemes, AClientThatDidNotListOneNeverTakesOne) {
  const Set & k = kSets[0];
  std::unique_ptr<Cred> cred = sig_cred(k.name);
  const GCERT_SigScheme list[] = {sch(k.scheme), GCERT_SIG_ECDSA_P256_SHA256};
  {
    Pair p(*cred);
    p.scfg.sig_algs = list;
    p.scfg.sig_alg_count = 1;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    EXPECT_FALSE(p.connected());
    EXPECT_EQ(gtls_conn_alert(p.s.conn), GTLS_ALERT_HANDSHAKE_FAILURE);
  }
  Pair p(*cred);
  p.scfg.sig_algs = list;
  p.scfg.sig_alg_count = 1;
  ASSERT_EQ(p.build(), GTLS_OK);
  Signer s;
  s.key = cred->key;
  gtls_conn_set_server_hooks(p.s.conn, Signer::sign, &s, nullptr, nullptr, 0, k.scheme,
      nullptr, 0);
  p.run();
  EXPECT_FALSE(p.connected());
  EXPECT_EQ(gtls_conn_alert(p.c.conn), GTLS_ALERT_ILLEGAL_PARAMETER);
}

/* A server's default request names none, so a client with such an identity
 * has nothing to sign with. */
TEST(SlhDsaSchemes, AServersDefaultRequestTakesNone) {
  const Set & k = kSets[0];
  std::unique_ptr<Cred> cred = sig_cred(k.name);
  const GCERT_SigScheme list[] = {GCERT_SIG_ED25519, sch(k.scheme)};
  Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {cred->root});
  m.p.ccfg.sig_algs = list;
  m.p.ccfg.sig_alg_count = 2;
  m.identities({cred.get()});
  ASSERT_EQ(m.go(), GTLS_OK) << m.why();
  EXPECT_EQ(status_of(m.p.c.conn), GTLS_CLIENT_AUTH_DECLINED_NONE_FITTED);
  EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_REFUSED);
}

/* An identity needs its scheme in sig_algs: not in sig_algs_cert alone, and
 * not another set's; a HashSLH-DSA key has no scheme at all. */
TEST(SlhDsaSchemes, AnIdentityNeedsItsOwnSchemeInSigAlgs) {
  std::unique_ptr<Cred> cred = sig_cred("sha2-128f");
  const GCERT_SigScheme others[] = {GCERT_SIG_SLHDSA_SHA2_128S, GCERT_SIG_SLHDSA_SHAKE_128F,
      GCERT_SIG_ED25519};
  const GCERT_SigScheme own[] = {GCERT_SIG_SLHDSA_SHA2_128F, GCERT_SIG_ED25519};
  {
    Pair p(*cred);
    p.scfg.sig_algs = others;
    p.scfg.sig_alg_count = 3;
    EXPECT_EQ(p.build(), GTLS_ERR_UNSUPPORTED);
  }
  {
    Pair p(*cred);
    p.scfg.sig_algs_cert = own;
    p.scfg.sig_alg_cert_count = 2;
    p.scfg.client_auth = GTLS_CLIENT_AUTH_REQUEST;
    Trust trust({cred->root});
    p.scfg.trust = trust.store;
    EXPECT_EQ(p.build(), GTLS_ERR_UNSUPPORTED);
  }
  {
    Pair p(*cred);
    p.scfg.sig_algs = own;
    p.scfg.sig_alg_count = 1;
    EXPECT_EQ(p.build(), GTLS_OK);
  }
  /* The same key bytes under HashSLH-DSA's identifier, in the key and in the
   * certificate's public key (sigAlgs 21 is 36 there). */
  const Bytes pure = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x15};
  auto hashed = [&pure](Bytes & b) {
    auto at = std::search(b.begin(), b.end(), pure.begin(), pure.end());
    ASSERT_NE(at, b.end());
    *(at + 8) = 0x24;
  };
  std::unique_ptr<Cred> h = sig_cred("sha2-128f");
  hashed(h->chain[0]);
  hashed(h->pkcs8);
  gcert_key_free(h->key);
  h->key = nullptr;
  h->load_key();
  GCERT_SigScheme all[13];
  for (size_t i = 0; i < 12; i++) {
    all[i] = sch(kSets[i].scheme);
  }
  all[12] = GCERT_SIG_ED25519;
  Pair p(*h);
  p.scfg.sig_algs = all;
  p.scfg.sig_alg_count = 13;
  EXPECT_EQ(p.build(), GTLS_ERR_UNSUPPORTED);
}

TEST(SlhDsaSchemes, EachSignsAServersCertificateVerify) {
  for (const Set & k : kSets) {
    server_scheme<Pair>(k, 0);
  }
  server_scheme<Pair>(kSets[0], 7);
  server_scheme<Pair>(kSets[5], 1000);
  server_scheme<MessagePair>(kSets[1], 0);
}

TEST(SlhDsaSchemes, EachSignsAClientsCertificateVerify) {
  for (const Set & k : kSets) {
    SCOPED_TRACE(k.name);
    std::unique_ptr<Cred> cred = sig_cred(k.name);
    const GCERT_SigScheme list[] = {GCERT_SIG_ED25519, sch(k.scheme)};
    const GCERT_SigScheme certs[] = {GCERT_SIG_ED25519, GCERT_SIG_SLHDSA_SHA2_128S};
    TestAlloc alloc;
    alloc.zero_size = k.sig_len;
    Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {cred->root});
    m.p.allocator = &alloc.a;
    m.p.scfg.sig_algs = list;
    m.p.scfg.sig_alg_count = 2;
    m.p.scfg.sig_algs_cert = certs;
    m.p.scfg.sig_alg_cert_count = 2;
    m.p.slimits.max_signature_bytes = static_cast<uint32_t>(k.sig_len);
    m.p.ccfg.sig_algs = list;
    m.p.ccfg.sig_alg_count = 2;
    m.identities({cred.get()});
    ASSERT_EQ(m.go(), GTLS_OK) << m.why();
    ASSERT_TRUE(m.p.connected()) << m.why();
    EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_AUTHENTICATED) << m.why();
    EXPECT_EQ(peer_leaf(m.p.s.conn), cred->chain[0]);
    EXPECT_EQ(alloc.zero_size_seen, 1);
    EXPECT_EQ(alloc.zero_dirty, 0) << "part of the client's signature was in its block when it was freed";
  }
}

TEST(SlhDsaSchemes, AClientSignsAfterTheHandshake) {
  const Set & k = kSets[3];
  std::unique_ptr<Cred> cred = sig_cred(k.name);
  const GCERT_SigScheme list[] = {GCERT_SIG_ED25519, sch(k.scheme)};
  const GCERT_SigScheme certs[] = {GCERT_SIG_ED25519, GCERT_SIG_SLHDSA_SHA2_128S};
  Mtls<Pair> m(GTLS_CLIENT_AUTH_NONE, {cred->root});
  m.p.scfg.post_handshake_auth = 1;
  m.p.ccfg.post_handshake_auth = 1;
  m.p.scfg.sig_algs = list;
  m.p.scfg.sig_alg_count = 2;
  m.p.scfg.sig_algs_cert = certs;
  m.p.scfg.sig_alg_cert_count = 2;
  m.p.slimits.max_signature_bytes = static_cast<uint32_t>(k.sig_len);
  m.p.ccfg.sig_algs = list;
  m.p.ccfg.sig_alg_count = 2;
  m.identities({cred.get()});
  ASSERT_EQ(m.go(), GTLS_OK) << m.why();
  ASSERT_TRUE(m.p.connected()) << m.why();
  ASSERT_EQ(gtls_conn_request_client_auth(m.p.s.conn, GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
  m.p.run();
  ASSERT_TRUE(m.p.connected()) << m.why();
  EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_AUTHENTICATED) << m.why();
  EXPECT_EQ(peer_leaf(m.p.s.conn), cred->chain[0]);
}

/* A client's chain under an SLH-DSA CA authenticates when the server names
 * every signature of it: the leaf's is SHA2-128f's and the intermediate's
 * SHA2-256f's. TLS 1.2 has no name for either. */
TEST(SlhDsaSchemes, AClientChainUnderAnSlhDsaCaAuthenticatesWhenNamed) {
  struct Case {
    const char * what;
    size_t count;
    GCERT_SigScheme certs[3];
    unsigned client;
    bool taken;
  };
  const Case cases[] = {
      {"both", 3, {GCERT_SIG_ED25519, GCERT_SIG_SLHDSA_SHA2_128F, GCERT_SIG_SLHDSA_SHA2_256F},
       GTLS_VERSION_TLS13, true},
      {"the leaf's alone", 2, {GCERT_SIG_ED25519, GCERT_SIG_SLHDSA_SHA2_128F},
       GTLS_VERSION_TLS13, false},
      {"the intermediate's alone", 2, {GCERT_SIG_ED25519, GCERT_SIG_SLHDSA_SHA2_256F},
       GTLS_VERSION_TLS13, false},
      {"both, under TLS 1.2", 3,
       {GCERT_SIG_ED25519, GCERT_SIG_SLHDSA_SHA2_128F, GCERT_SIG_SLHDSA_SHA2_256F},
       GTLS_VERSION_TLS12, false},
  };
  for (const Case & c : cases) {
    SCOPED_TRACE(c.what);
    std::unique_ptr<Cred> cred = slh_cred("client-leaf");
    Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {cred->root});
    m.p.scfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
    m.p.ccfg.versions = c.client;
    m.p.scfg.sig_algs_cert = c.certs;
    m.p.scfg.sig_alg_cert_count = c.count;
    take_large(m.p.slimits, m.p.climits);
    m.identities({cred.get()});
    ASSERT_EQ(m.go(), GTLS_OK) << m.why();
    EXPECT_EQ(status_of(m.p.s.conn),
        c.taken ? GTLS_CLIENT_AUTH_AUTHENTICATED : GTLS_CLIENT_AUTH_REFUSED) << m.why();
    EXPECT_EQ(m.p.connected(), c.taken) << m.why();
  }
}

/* A client that lists the server's chain signatures takes it under TLS 1.3 and
 * no longer under 1.2; and a whole SLH-DSA path, leaf key included, works. */
TEST(SlhDsaSchemes, AServersChainIsCheckedAgainstAListThatNamesIt) {
  const GCERT_SigScheme certs[] = {GCERT_SIG_SLHDSA_SHA2_128F, GCERT_SIG_SLHDSA_SHA2_256F};
  for (unsigned server : {static_cast<unsigned>(GTLS_VERSION_TLS13),
           static_cast<unsigned>(GTLS_VERSION_TLS12)}) {
    SCOPED_TRACE(server);
    std::unique_ptr<Cred> cred = slh_cred();
    Pair p(*cred);
    p.ccfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
    p.scfg.versions = server;
    p.ccfg.sig_algs_cert = certs;
    p.ccfg.sig_alg_cert_count = 2;
    take_large(p.climits, p.slimits);
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    EXPECT_EQ(p.connected(), server == GTLS_VERSION_TLS13)
        << result_name(gtls_conn_failure(p.c.conn));
  }
  std::unique_ptr<Cred> cred = slh_cred("key");
  const GCERT_SigScheme list[] = {GCERT_SIG_SLHDSA_SHA2_128F};
  Pair p(*cred);
  p.scfg.sig_algs = list;
  p.scfg.sig_alg_count = 1;
  p.ccfg.sig_algs = list;
  p.ccfg.sig_alg_count = 1;
  p.ccfg.sig_algs_cert = certs;
  p.ccfg.sig_alg_cert_count = 2;
  take_large(p.climits, p.slimits);
  p.climits.max_signature_bytes = 17088;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.c.conn)) << "/"
                             << result_name(gtls_conn_failure(p.s.conn));
  EXPECT_EQ(p.s.conn->scheme, 0x0912);
}

/* Under the default limits only the two 128s schemes can be asked for. */
TEST(SlhDsaSchemes, TheSignatureLimitKeepsASchemeAtItsLength) {
  std::unique_ptr<Cred> ec = file_cred("p256");
  Trust trust({ec->root});
  for (const Set & k : kSets) {
    SCOPED_TRACE(k.name);
    const GCERT_SigScheme list[] = {sch(k.scheme)};
    struct Case {
      uint32_t limit; /* 0: the default */
      GTLS_Result result;
    };
    const Case cases[] = {
        {0, k.sig_len <= 8192 ? GTLS_OK : GTLS_ERR_LIMIT},
        {static_cast<uint32_t>(k.sig_len), GTLS_OK},
        {static_cast<uint32_t>(k.sig_len - 1), GTLS_ERR_LIMIT},
    };
    for (const Case & c : cases) {
      SCOPED_TRACE(c.limit);
      GTLS_Limits lim;
      gtls_limits_default(&lim);
      if (c.limit != 0) {
        lim.max_signature_bytes = c.limit;
      }
      GTLS_ContextConfig cfg;
      gtls_context_config_default(&cfg);
      cfg.trust = trust.store;
      cfg.sig_algs = list;
      cfg.sig_alg_count = 1;
      cfg.limits = &lim;
      GTLS_Context * x = nullptr;
      EXPECT_EQ(gtls_context_new(nullptr, &cfg, &x), c.result);
      gtls_context_free(x);
    }
  }
}

/* A 128s leaf under a 128s CA is inside every default limit. */
TEST(SlhDsaSchemes, A128sHandshakeFitsTheDefaultLimits) {
  for (const char * name : {"sha2-128s", "shake-128s"}) {
    SCOPED_TRACE(name);
    std::unique_ptr<Cred> cred = sig_cred(name);
    const GCERT_SigScheme list[] = {
        sch(std::string(name) == "sha2-128s" ? 0x0911 : 0x0917)};
    Pair p(*cred);
    p.scfg.sig_algs = list;
    p.scfg.sig_alg_count = 1;
    p.ccfg.sig_algs = list;
    p.ccfg.sig_alg_count = 1;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    EXPECT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.c.conn)) << "/"
                               << result_name(gtls_conn_failure(p.s.conn));
  }
}

/* Every scheme this library knows fits in one list. */
TEST(SlhDsaSchemes, AListHoldsThemAllWithTheOthers) {
  std::unique_ptr<Cred> ec = file_cred("p256");
  std::vector<GCERT_SigScheme> all = {GCERT_SIG_RSA_PSS_SHA256, GCERT_SIG_RSA_PSS_SHA384,
      GCERT_SIG_RSA_PSS_SHA512, GCERT_SIG_ECDSA_P256_SHA256, GCERT_SIG_ECDSA_P384_SHA384,
      GCERT_SIG_ED25519, GCERT_SIG_RSA_PKCS1_SHA256, GCERT_SIG_RSA_PKCS1_SHA384,
      GCERT_SIG_RSA_PKCS1_SHA512, GCERT_SIG_MLDSA44, GCERT_SIG_MLDSA65, GCERT_SIG_MLDSA87};
  for (const Set & k : kSets) {
    all.push_back(sch(k.scheme));
  }
  Pair p(*ec);
  p.ccfg.sig_algs = all.data();
  p.ccfg.sig_alg_count = all.size();
  p.ccfg.sig_algs_cert = all.data();
  p.ccfg.sig_alg_cert_count = all.size();
  p.climits.max_signature_bytes = 65536;
  ASSERT_EQ(p.build(), GTLS_OK);
  EXPECT_EQ(p.c.ctx->accept_alg_count, all.size());
  p.run();
  EXPECT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.c.conn));
}

/* The room an identity needs beside its Certificate grows with its signature. */
TEST(SlhDsaSchemes, AnIdentityNeedsTheRoomItsSignatureTakes) {
  for (const Set & k : kSets) {
    SCOPED_TRACE(k.name);
    std::unique_ptr<Cred> cred = sig_cred(k.name);
    const GCERT_SigScheme list[] = {sch(k.scheme)};
    const size_t need = 8 + 5 + cred->chain[0].size() + 1024 + (k.sig_len - 512);
    for (size_t short_by : {static_cast<size_t>(1), static_cast<size_t>(0)}) {
      Pair p(*cred);
      p.scfg.sig_algs = list;
      p.scfg.sig_alg_count = 1;
      p.slimits.max_output_bytes = static_cast<uint32_t>(need - short_by);
      EXPECT_EQ(p.build(), short_by != 0 ? GTLS_ERR_LIMIT : GTLS_OK);
    }
  }
}

TEST(SlhDsaSchemes, ASpoiledCertificateVerifyIsRefused) {
  for (const Set * k : {&kSets[0], &kSets[5]}) {
    struct Case {
      const char * what;
      int flip;
      int resize;
    };
    const Case cases[] = {
        {"first byte", 0, 0},
        {"last byte", static_cast<int>(k->sig_len) - 1, 0},
        {"one byte short", -1, -1},
    };
    for (const Case & c : cases) {
      SCOPED_TRACE(std::string(k->name) + " " + c.what);
      SchemeRun r(*k);
      Pair p(*r.cred);
      r.configure(p, *k);
      p.climits.max_signature_bytes = 65536;
      ASSERT_EQ(p.build(), GTLS_OK);
      Signer s;
      s.key = r.cred->key;
      s.flip = c.flip;
      s.resize = c.resize;
      gtls_conn_set_server_hooks(p.s.conn, Signer::sign, &s, nullptr, nullptr, 0, 0, nullptr, 0);
      p.run();
      EXPECT_FALSE(p.connected());
      EXPECT_EQ(gtls_conn_failure(p.c.conn), GTLS_ERR_SIGNATURE);
      EXPECT_EQ(gtls_conn_alert(p.c.conn), GTLS_ALERT_DECRYPT_ERROR);
      /* A signer is given the key's room, never less than the classical. */
      EXPECT_EQ(s.cap, std::max<size_t>(k->sig_len, GCERT_SIG_MAX));
    }
  }
}

/* A signature with a byte after it. No signer of this library has the room to
 * send one, so the scripted server does; the right length is the control. */
TEST(SlhDsaSchemes, AnOverLongCertificateVerifyIsRefused) {
  for (const Set * k : {&kSets[0], &kSets[5]}) {
    for (size_t extra : {static_cast<size_t>(0), static_cast<size_t>(1)}) {
      SCOPED_TRACE(std::string(k->name) + " +" + std::to_string(extra));
      SchemeRun r(*k);
      World w;
      w.host = r.cred->name;
      w.trust.reset(new Trust({r.cred->root}));
      w.cfg.sig_algs = r.list;
      w.cfg.sig_alg_count = 1;
      w.cfg.sig_algs_cert = r.certs;
      w.cfg.sig_alg_cert_count = 1;
      w.limits.max_signature_bytes = 65536;
      w.build();
      SimOptions o;
      o.chain = r.cred->chain;
      o.cv_scheme = k->scheme;
      o.cv_sign = [&r, k, extra](const Bytes & content) {
        Bytes sig(k->sig_len);
        size_t n = 0;
        EXPECT_EQ(gcert_key_sign(r.cred->key, sch(k->scheme), content.data(), content.size(),
                      sig.data(), sig.size(), &n), GCERT_OK);
        EXPECT_EQ(n, k->sig_len);
        sig.resize(k->sig_len + extra, 0);
        return sig;
      };
      SimServer s(o);
      const GTLS_Result got = w.run(s);
      if (extra == 0) {
        EXPECT_EQ(got, GTLS_OK) << result_name(got);
        EXPECT_TRUE(gtls_conn_is_connected(w.conn));
        continue;
      }
      EXPECT_EQ(got, GTLS_ERR_SIGNATURE) << result_name(got);
      EXPECT_EQ(gtls_conn_alert(w.conn), GTLS_ALERT_DECRYPT_ERROR);
    }
  }
}

/* A server of both versions that asks for client certificates needs a scheme
 * a TLS 1.2 request can list; one of TLS 1.3 alone does not. */
TEST(SlhDsaSchemes, ATls12RequestNeedsASchemeTls12Has) {
  std::unique_ptr<Cred> cred = sig_cred("sha2-128s");
  const GCERT_SigScheme only[] = {GCERT_SIG_SLHDSA_SHA2_128S};
  for (GTLS_ClientAuthMode mode : {GTLS_CLIENT_AUTH_REQUEST, GTLS_CLIENT_AUTH_REQUIRE}) {
    for (unsigned versions : {static_cast<unsigned>(GTLS_VERSION_TLS13),
             static_cast<unsigned>(GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12)}) {
      SCOPED_TRACE(std::to_string(mode) + " " + std::to_string(versions));
      Trust trust({cred->root});
      Pair p(*cred);
      p.scfg.versions = versions;
      p.scfg.client_auth = mode;
      p.scfg.trust = trust.store;
      p.scfg.sig_algs = only;
      p.scfg.sig_alg_count = 1;
      EXPECT_EQ(p.build(), versions == GTLS_VERSION_TLS13 ? GTLS_OK : GTLS_ERR_INVALID);
    }
  }
}

/* TLS 1.2 has no code point: a context without 1.3 refuses the schemes and
 * the identities, and a ServerKeyExchange that names one is illegal. */
TEST(SlhDsaSchemes, Tls12RefusesThem) {
  std::unique_ptr<Cred> ec = file_cred("p256");
  Trust trust({ec->root});
  for (const Set & k : kSets) {
    SCOPED_TRACE(k.name);
    const GCERT_SigScheme list[] = {GCERT_SIG_ECDSA_P256_SHA256, sch(k.scheme)};
    for (int in_cert_list = 0; in_cert_list < 2; in_cert_list++) {
      GTLS_ContextConfig cfg;
      gtls_context_config_default(&cfg);
      cfg.trust = trust.store;
      cfg.versions = GTLS_VERSION_TLS12;
      if (in_cert_list != 0) {
        cfg.sig_algs_cert = list;
        cfg.sig_alg_cert_count = 2;
      }
      else {
        cfg.sig_algs = list;
        cfg.sig_alg_count = 2;
      }
      GTLS_Context * x = nullptr;
      EXPECT_EQ(gtls_context_new(nullptr, &cfg, &x), GTLS_ERR_INVALID);
      gtls_context_free(x);
    }

    Pair p(*ec);
    p.ccfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
    p.scfg.versions = GTLS_VERSION_TLS12;
    p.ccfg.sig_algs = list;
    p.ccfg.sig_alg_count = 2;
    p.climits.max_signature_bytes = 65536;
    ASSERT_EQ(p.build(), GTLS_OK);
    gtls_conn_set_server_hooks(p.s.conn,
        [](void *, const GTLS_Conn *, unsigned, const unsigned char *, size_t,
            unsigned char * out, size_t, size_t * out_len) -> GTLS_Result {
          std::memset(out, 0x5a, 64);
          *out_len = 64;
          return GTLS_OK;
        },
        nullptr, nullptr, nullptr, 0, k.scheme, nullptr, 0);
    p.run();
    EXPECT_FALSE(p.connected());
    EXPECT_EQ(gtls_conn_alert(p.c.conn), GTLS_ALERT_ILLEGAL_PARAMETER);
  }

  /* A server of both versions lists them in its 1.3 request and not in 1.2's,
   * and a 1.2 client of an SLH-DSA identity alone gets nothing. */
  const GCERT_SigScheme both[] = {GCERT_SIG_SLHDSA_SHA2_128S, GCERT_SIG_ECDSA_P256_SHA256};
  Pair p(*ec);
  p.scfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  p.scfg.client_auth = GTLS_CLIENT_AUTH_REQUEST;
  p.scfg.trust = trust.store;
  p.scfg.sig_algs = both;
  p.scfg.sig_alg_count = 2;
  ASSERT_EQ(p.build(), GTLS_OK);
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  GTLS_CertRequest cr;
  unsigned alert = 0;
  ASSERT_GT(p.s.ctx->cr12_len, 4u);
  ASSERT_EQ(gtls_msg_parse_certificate_request12(p.s.ctx->cr12_msg + 4, p.s.ctx->cr12_len - 4,
      &lim, &cr, &alert), GTLS_OK);
  ASSERT_EQ(cr.sig_alg_count, 1u);
  EXPECT_EQ(cr.sig_algs[0], GCERT_SIG_ECDSA_P256_SHA256);

  std::unique_ptr<Cred> cred = sig_cred("sha2-128s");
  Pair q(*cred);
  q.scfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  q.ccfg.versions = GTLS_VERSION_TLS12;
  q.scfg.sig_algs = both;
  q.scfg.sig_alg_count = 1;
  ASSERT_EQ(q.build(), GTLS_OK);
  q.run();
  EXPECT_FALSE(q.connected());
  EXPECT_EQ(gtls_conn_alert(q.s.conn), GTLS_ALERT_HANDSHAKE_FAILURE);
}

TEST(SlhDsa, AServersChainVerifiesUnderBothVersions) {
  for (unsigned version : kVersions) {
    SCOPED_TRACE(version);
    server_chain<Pair>(version, 0);
    server_chain<Pair>(version, 1000);
  }
  server_chain<MessagePair>(GTLS_VERSION_TLS13, 0);
}

/* The chain is checked: a damaged signature in it is refused. */
TEST(SlhDsa, ADamagedSignatureInTheChainIsRefused) {
  for (unsigned version : kVersions) {
    for (size_t which : {0u, 1u}) {
      SCOPED_TRACE(std::to_string(version) + " " + std::to_string(which));
      std::unique_ptr<Cred> cred = slh_cred();
      cred->chain[which].back() ^= 1;
      Pair p(*cred);
      p.ccfg.versions = version;
      p.scfg.versions = version;
      take_large(p.climits, p.slimits);
      ASSERT_EQ(p.build(), GTLS_OK);
      p.run();
      EXPECT_FALSE(p.connected());
      EXPECT_EQ(gtls_conn_failure(p.c.conn), GTLS_ERR_CERT_INVALID);
    }
  }
}

TEST(SlhDsa, TheDefaultLimitsRefuseWhatIsPastThem) {
  for (unsigned version : kVersions) {
    SCOPED_TRACE(version);
    std::unique_ptr<Cred> cred = slh_cred();
    {
      /* The server's queue does not hold the Certificate message. */
      Pair p(*cred);
      p.scfg.versions = version;
      EXPECT_EQ(p.build(), GTLS_ERR_LIMIT);
    }
    struct Case {
      uint32_t certificate;
      uint32_t message;
    };
    /* The default largest certificate, then the largest message. */
    for (const Case & c : {Case{0, 0}, Case{65536, 60000}}) {
      SCOPED_TRACE(c.message);
      Pair p(*cred);
      p.ccfg.versions = version;
      p.scfg.versions = version;
      p.slimits.max_output_bytes = 262144;
      if (c.certificate != 0) {
        p.climits.max_certificate_bytes = c.certificate;
        p.climits.max_handshake_message = c.message;
      }
      ASSERT_EQ(p.build(), GTLS_OK);
      p.run();
      EXPECT_FALSE(p.connected());
      EXPECT_EQ(gtls_conn_failure(p.c.conn), GTLS_ERR_LIMIT)
          << result_name(gtls_conn_failure(p.c.conn));
    }
  }
}

TEST(SlhDsa, AnSlhDsaLeafKeyIsRefusedWhenTheContextIsMade) {
  std::unique_ptr<Cred> cred = slh_cred("key");
  std::unique_ptr<Cred> ec = file_cred("p256");
  Trust trust({ec->root});
  for (unsigned versions : {static_cast<unsigned>(GTLS_VERSION_TLS13),
           static_cast<unsigned>(GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12),
           static_cast<unsigned>(GTLS_VERSION_TLS12)}) {
    SCOPED_TRACE(versions);
    Pair p(*cred);
    p.scfg.versions = versions;
    take_large(p.climits, p.slimits);
    EXPECT_EQ(p.build(), GTLS_ERR_UNSUPPORTED);

    Pair q(*ec);
    q.scfg.versions = versions;
    q.ccfg.versions = versions;
    take_large(q.slimits, q.climits);
    ClientIds ids;
    ids.shorthand(q.ccfg, *cred);
    EXPECT_EQ(q.build(), GTLS_ERR_UNSUPPORTED);
  }
}

/* RFC 8446 section 4.4.2.2: a chain the client did not list the signatures of
 * is served all the same, and one it did is preferred. */
TEST(SlhDsa, AServerPrefersAChainTheClientListed) {
  for (unsigned version : kVersions) {
    SCOPED_TRACE(version);
    std::unique_ptr<Cred> slh = slh_cred();
    std::unique_ptr<Cred> ec = file_cred("p256");
    Pair p(std::vector<Cred *>{slh.get(), ec.get()});
    p.names[0] = {"www.example.com"};
    p.names[1] = p.names[0];
    p.ccfg.versions = version;
    p.scfg.versions = version;
    take_large(p.climits, p.slimits);
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    ASSERT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.c.conn));
    EXPECT_EQ(peer_leaf(p.c.conn), ec->chain[0]);
  }
}

TEST(SlhDsa, ASignatureAlgorithmsCertListRefusesThePath) {
  const GCERT_SigScheme listed[] = {GCERT_SIG_ECDSA_P256_SHA256, GCERT_SIG_ED25519,
      GCERT_SIG_RSA_PSS_SHA256, GCERT_SIG_MLDSA65};
  for (unsigned version : kVersions) {
    SCOPED_TRACE(version);
    std::unique_ptr<Cred> cred = slh_cred();
    Pair p(*cred);
    p.ccfg.versions = version;
    p.scfg.versions = version;
    p.ccfg.sig_algs_cert = listed;
    /* ML-DSA is not TLS 1.2's to name. */
    p.ccfg.sig_alg_cert_count = version == GTLS_VERSION_TLS12 ? 3 : 4;
    take_large(p.climits, p.slimits);
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    EXPECT_FALSE(p.connected());
    EXPECT_EQ(gtls_conn_alert(p.c.conn), GTLS_ALERT_UNSUPPORTED_CERTIFICATE);
  }
}

/* A client's chain is held to the server's list, its handshake list when it
 * gave no other, and the default list names no SLH-DSA signature: RFC 8446
 * section 4.4.2.3 and RFC 5246 section 7.4.6 require every signature of a client's
 * chain to be listed. So the client's own choice declines it, and a server
 * refuses it from a client whose callback sends it all the same. */
TEST(SlhDsa, AClientsChainIsNotAcceptable) {
  for (unsigned version : kVersions) {
    for (int callback : {0, 1}) {
      SCOPED_TRACE(std::to_string(version) + " " + std::to_string(callback));
      std::unique_ptr<Cred> cred = slh_cred("client-leaf");
      Chooser ch;
      Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {cred->root});
      m.p.ccfg.versions = version;
      m.p.scfg.versions = version;
      take_large(m.p.slimits, m.p.climits);
      m.identities({cred.get()});
      if (callback != 0) {
        m.p.ccfg.select_identity = &Chooser::fn;
        m.p.ccfg.select_identity_user = &ch;
      }
      ASSERT_EQ(m.go(), GTLS_OK) << m.why();
      EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_REFUSED) << m.why();
      if (callback == 0) {
        EXPECT_EQ(status_of(m.p.c.conn), GTLS_CLIENT_AUTH_DECLINED_NONE_FITTED);
        continue;
      }
      ASSERT_EQ(ch.fit.size(), 1u);
      EXPECT_NE(ch.fit[0] & GTLS_FIT_KEY, 0u);
      EXPECT_EQ(ch.fit[0] & GTLS_FIT_CHAIN, 0u);
      EXPECT_EQ(gtls_conn_failure(m.p.s.conn), GTLS_ERR_CERT_INVALID) << m.why();
      EXPECT_EQ(gtls_conn_alert(m.p.s.conn), GTLS_ALERT_UNSUPPORTED_CERTIFICATE);
    }
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
