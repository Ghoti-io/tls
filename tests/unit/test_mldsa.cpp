/**
 * @file
 *
 * ML-DSA authentication (draft-ietf-tls-mldsa): the three schemes in TLS 1.3,
 * both roles, their place in the default preference, their absence from TLS
 * 1.2, and the room their sizes need. Client authentication with each is in
 * test_clientauth.cpp.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "clientauth.h"

using namespace gtlstest;

namespace {

struct Kind {
  const char * name;
  unsigned scheme;
  size_t sig_len;
};

const Kind kKinds[] = {
    {"mldsa44", 0x0904, 2420},
    {"mldsa65", 0x0905, 3309},
    {"mldsa87", 0x0906, 4627},
};

/** Each kind's handshake, over @p P, with what arrives cut into @p chunk. */
template <class P>
void handshake(size_t chunk) {
  for (const Kind & k : kKinds) {
    SCOPED_TRACE(k.name);
    std::unique_ptr<Cred> cred = file_cred(k.name);
    P p(*cred);
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run(chunk);
    ASSERT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.c.conn)) << "/"
                               << result_name(gtls_conn_failure(p.s.conn));
    EXPECT_EQ(p.s.conn->scheme, k.scheme);
    EXPECT_EQ(peer_leaf(p.c.conn), cred->chain[0]);
  }
}

/** A signer standing in for the key: signs with @p key, then spoils the result. */
struct Signer {
  const GCERT_Key * key = nullptr;
  int flip = -1;           /* a byte of the signature to invert, -1 for none */
  int resize = 0;          /* bytes added to (or taken from) the length */
  static GTLS_Result sign(void * user, const GTLS_Conn *, unsigned scheme,
      const unsigned char * content, size_t n, unsigned char * out, size_t cap,
      size_t * out_len) {
    Signer * s = static_cast<Signer *>(user);
    if (gcert_key_sign(s->key, static_cast<GCERT_SigScheme>(scheme),
            content, n, out, cap, out_len) != GCERT_OK) {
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
  void attach(GTLS_Conn * conn) {
    gtls_conn_set_server_hooks(conn, sign, this, nullptr, nullptr, 0, 0, nullptr, 0);
  }
};

}  // namespace

TEST(MlDsa, EachKindAuthenticatesAServerOverTheStream) { handshake<Pair>(0); }
TEST(MlDsa, EachKindAuthenticatesAServerOverTheMessageInterface) { handshake<MessagePair>(0); }
TEST(MlDsa, AFlightInSmallPiecesArrivesWhole) { handshake<Pair>(3); }

TEST(MlDsa, TheDefaultsPreferMlDsaAndOnlyWhereTls13Is) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  Trust trust({cred->root});
  for (unsigned versions : {static_cast<unsigned>(GTLS_VERSION_TLS13),
           static_cast<unsigned>(GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12),
           static_cast<unsigned>(GTLS_VERSION_TLS12)}) {
    SCOPED_TRACE(versions);
    GTLS_ContextConfig cfg;
    gtls_context_config_default(&cfg);
    cfg.trust = trust.store;
    cfg.versions = versions;
    GTLS_Context * x = nullptr;
    ASSERT_EQ(gtls_context_new(nullptr, &cfg, &x), GTLS_OK);
    if (versions == GTLS_VERSION_TLS12) {
      ASSERT_EQ(x->sig_alg_count, 9u);
      EXPECT_EQ(x->sig_algs[0], GCERT_SIG_RSA_PSS_SHA256);
    }
    else {
      ASSERT_EQ(x->sig_alg_count, 12u);
      EXPECT_EQ(x->sig_algs[0], GCERT_SIG_MLDSA65);
      EXPECT_EQ(x->sig_algs[1], GCERT_SIG_MLDSA87);
      EXPECT_EQ(x->sig_algs[2], GCERT_SIG_MLDSA44);
    }
    gtls_context_free(x);
  }
}

TEST(MlDsa, ATls12OnlyContextRefusesTheSchemesAndTheIdentities) {
  std::unique_ptr<Cred> classical = file_cred("p256");
  Trust trust({classical->root});
  for (const Kind & k : kKinds) {
    SCOPED_TRACE(k.name);
    const GCERT_SigScheme list[] = {GCERT_SIG_ECDSA_P256_SHA256,
        static_cast<GCERT_SigScheme>(k.scheme)};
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
    std::unique_ptr<Cred> cred = file_cred(k.name);
    Pair p(*cred);
    p.scfg.versions = GTLS_VERSION_TLS12;
    EXPECT_EQ(p.build(), GTLS_ERR_INVALID);

    /* A client's identity: nothing else in its context would refuse it. */
    Pair q(*classical);
    q.scfg.versions = GTLS_VERSION_TLS12;
    q.ccfg.versions = GTLS_VERSION_TLS12;
    ClientIds ids;
    ids.shorthand(q.ccfg, *cred);
    EXPECT_EQ(q.build(), GTLS_ERR_INVALID);
  }
}

TEST(MlDsa, ATls12ClientGetsTheClassicalIdentityAndATls13ClientTheMlDsaOne) {
  for (unsigned client : {static_cast<unsigned>(GTLS_VERSION_TLS12),
           static_cast<unsigned>(GTLS_VERSION_TLS13)}) {
    SCOPED_TRACE(client);
    std::unique_ptr<Cred> pq = file_cred("mldsa65");
    std::unique_ptr<Cred> ec = file_cred("p256");
    Pair p(std::vector<Cred *>{pq.get(), ec.get()});
    /* Both identities under both names, as a server that serves the two
     * kinds for one host configures them: the key, not the name, decides. */
    p.names[0] = {"mldsa65.example.com", "www.example.com"};
    p.names[1] = p.names[0];
    p.scfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
    p.ccfg.versions = client;
    /* The name check is the certificate's: ask for the one each names. */
    p.host = client == GTLS_VERSION_TLS12 ? "www.example.com" : "mldsa65.example.com";
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    ASSERT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.c.conn)) << "/"
                               << result_name(gtls_conn_failure(p.s.conn));
    EXPECT_EQ(peer_leaf(p.c.conn), client == GTLS_VERSION_TLS12 ? ec->chain[0] : pq->chain[0]);
  }
}

TEST(MlDsa, ATls12ClientHasNothingToTakeFromAnMlDsaServer) {
  std::unique_ptr<Cred> cred = file_cred("mldsa65");
  Pair p(*cred);
  p.scfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  p.ccfg.versions = GTLS_VERSION_TLS12;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  EXPECT_FALSE(p.connected());
  EXPECT_EQ(gtls_conn_alert(p.s.conn), GTLS_ALERT_HANDSHAKE_FAILURE);
}

TEST(MlDsa, AClientRefusesAnMlDsaSchemeInATls12ServerKeyExchange) {
  for (const Kind & k : kKinds) {
    SCOPED_TRACE(k.name);
    std::unique_ptr<Cred> cred = file_cred("p256");
    Pair p(*cred);
    /* The client offers both versions, so the scheme was offered. */
    p.ccfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
    p.scfg.versions = GTLS_VERSION_TLS12;
    ASSERT_EQ(p.build(), GTLS_OK);
    gtls_conn_set_server_hooks(p.s.conn,
        [](void * user, const GTLS_Conn *, unsigned, const unsigned char *, size_t,
            unsigned char * out, size_t cap, size_t * out_len) -> GTLS_Result {
          const size_t n = *static_cast<const size_t *>(user);
          if (n > cap) {
            return GTLS_ERR_INTERNAL;
          }
          std::memset(out, 0x5a, n);
          *out_len = n;
          return GTLS_OK;
        },
        const_cast<size_t *>(&k.sig_len), nullptr, nullptr, 0, k.scheme, nullptr, 0);
    p.run();
    EXPECT_FALSE(p.connected());
    EXPECT_EQ(gtls_conn_alert(p.c.conn), GTLS_ALERT_ILLEGAL_PARAMETER);
  }
}

TEST(MlDsa, ASpoiledCertificateVerifyIsRefused) {
  for (const Kind & k : kKinds) {
    SCOPED_TRACE(k.name);
    struct Case {
      const char * name;
      int flip;
      int resize;
    };
    const Case cases[] = {
        {"first byte", 0, 0},
        {"last byte", static_cast<int>(k.sig_len) - 1, 0},
        {"one byte short", -1, -1},
        {"one byte long", -1, k.scheme == 0x0906 ? 0 : 1},
    };
    for (const Case & c : cases) {
      SCOPED_TRACE(c.name);
      std::unique_ptr<Cred> cred = file_cred(k.name);
      Pair p(*cred);
      ASSERT_EQ(p.build(), GTLS_OK);
      Signer s;
      s.key = cred->key;
      s.flip = c.flip;
      s.resize = c.resize;
      s.attach(p.s.conn);
      p.run();
      if (c.flip < 0 && c.resize == 0) {
        /* 4627 is the longest a signer may answer: the case is the control. */
        EXPECT_TRUE(p.connected());
        continue;
      }
      EXPECT_FALSE(p.connected());
      EXPECT_EQ(gtls_conn_failure(p.c.conn), GTLS_ERR_SIGNATURE);
      EXPECT_EQ(gtls_conn_alert(p.c.conn), GTLS_ALERT_DECRYPT_ERROR);
    }
  }
}

TEST(MlDsa, AChainOutsideSignatureAlgorithmsCertIsRefused) {
  std::unique_ptr<Cred> cred = file_cred("mldsa44");
  const GCERT_SigScheme listed[] = {GCERT_SIG_MLDSA44};
  const GCERT_SigScheme unlisted[] = {GCERT_SIG_MLDSA65, GCERT_SIG_ECDSA_P256_SHA256};
  for (int ok = 0; ok < 2; ok++) {
    SCOPED_TRACE(ok);
    Pair p(*cred);
    p.ccfg.sig_algs_cert = ok != 0 ? listed : unlisted;
    p.ccfg.sig_alg_cert_count = ok != 0 ? 1 : 2;
    /* The chain is checked below its anchor, so the leaf's signature is. */
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    EXPECT_EQ(p.connected(), ok != 0);
    if (ok == 0) {
      EXPECT_EQ(gtls_conn_alert(p.c.conn), GTLS_ALERT_UNSUPPORTED_CERTIFICATE);
    }
  }
}

TEST(MlDsa, AChainLongerThanARecordIsSentAndTaken) {
  std::unique_ptr<Cred> cred = file_cred("mldsa87");
  cred->chain.push_back(cred->root);
  cred->chain.push_back(cred->root);
  ASSERT_GT(cred->chain[0].size() + 2 * cred->root.size(), 16384u);
  Pair p(*cred);
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.c.conn)) << "/"
                             << result_name(gtls_conn_failure(p.s.conn));
  GTLS_PeerChain pc;
  ASSERT_EQ(gtls_conn_peer_chain(p.c.conn, &pc), GTLS_OK);
  EXPECT_EQ(pc.count, 3u);
}

TEST(MlDsa, AnIdentityNeedsTheRoomItsSignatureTakes) {
  for (const Kind & k : kKinds) {
    SCOPED_TRACE(k.name);
    std::unique_ptr<Cred> cred = file_cred(k.name);
    /* The Certificate message, the reserve of a classical signature, and the
     * difference this kind's signature makes. */
    const size_t need = 8 + 5 + cred->chain[0].size() + 1024 + (k.sig_len - 512);
    for (size_t short_by : {static_cast<size_t>(1), static_cast<size_t>(0)}) {
      Pair p(*cred);
      p.slimits.max_output_bytes = static_cast<uint32_t>(need - short_by);
      if (short_by != 0) {
        EXPECT_EQ(p.build(), GTLS_ERR_LIMIT);
        continue;
      }
      ASSERT_EQ(p.build(), GTLS_OK);
      p.run();
      EXPECT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.s.conn));
    }
  }
}

TEST(MlDsa, AServersRequestUnderTls12ListsNoMlDsaScheme) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  Trust trust({cred->root});
  const GCERT_SigScheme only_pq[] = {GCERT_SIG_MLDSA65};
  /* An ML-DSA identity, so that only the request is at fault. */
  std::unique_ptr<Cred> pq = file_cred("mldsa65");
  Pair p(*pq);
  p.scfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  p.scfg.client_auth = GTLS_CLIENT_AUTH_REQUEST;
  p.scfg.trust = trust.store;
  p.scfg.sig_algs = only_pq;
  p.scfg.sig_alg_count = 1;
  EXPECT_EQ(p.build(), GTLS_ERR_INVALID) << "a TLS 1.2 request would list nothing";

  /* Beside a classical scheme, what the 1.2 request lists is that one only. */
  const GCERT_SigScheme both[] = {GCERT_SIG_MLDSA65, GCERT_SIG_ECDSA_P256_SHA256};
  Pair q(*cred);
  q.scfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  q.scfg.client_auth = GTLS_CLIENT_AUTH_REQUEST;
  q.scfg.trust = trust.store;
  q.scfg.sig_algs = both;
  q.scfg.sig_alg_count = 2;
  q.ccfg.versions = GTLS_VERSION_TLS12;
  std::unique_ptr<Cred> client = file_cred("p256");
  ClientIds ids;
  ids.shorthand(q.ccfg, *client);
  ASSERT_EQ(q.build(), GTLS_OK);
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  GTLS_CertRequest cr;
  unsigned alert = 0;
  ASSERT_GT(q.s.ctx->cr12_len, 4u);
  ASSERT_EQ(gtls_msg_parse_certificate_request12(q.s.ctx->cr12_msg + 4, q.s.ctx->cr12_len - 4,
      &lim, &cr, &alert), GTLS_OK);
  ASSERT_EQ(cr.sig_alg_count, 1u);
  EXPECT_EQ(cr.sig_algs[0], GCERT_SIG_ECDSA_P256_SHA256);
  q.run();
  ASSERT_TRUE(q.connected()) << result_name(gtls_conn_failure(q.c.conn)) << "/"
                             << result_name(gtls_conn_failure(q.s.conn));
}

/* A limit no ML-DSA signature fits: the client does not ask for one, so the
 * server signs with its classical identity instead of being refused. */
TEST(MlDsa, ASignatureLimitTakesWhatItRefusesOutOfTheOffer) {
  for (unsigned versions : {static_cast<unsigned>(GTLS_VERSION_TLS13),
           static_cast<unsigned>(GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12)}) {
    SCOPED_TRACE(versions);
    std::unique_ptr<Cred> pq = file_cred("mldsa65");
    std::unique_ptr<Cred> ec = file_cred("p256");
    Pair p(std::vector<Cred *>{pq.get(), ec.get()});
    p.names[0] = {"www.example.com"};
    p.names[1] = p.names[0];
    p.host = "www.example.com";
    p.ccfg.versions = versions;
    p.scfg.versions = versions;
    p.climits.max_signature_bytes = 2419;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    ASSERT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.c.conn)) << "/"
                               << result_name(gtls_conn_failure(p.s.conn));
    EXPECT_EQ(peer_leaf(p.c.conn), ec->chain[0]);
  }
}

/* The limit is each scheme's own: at a length, that set and the shorter. */
TEST(MlDsa, ASignatureLimitAtEachLengthKeepsThatScheme) {
  for (const Kind & k : kKinds) {
    for (size_t short_by : {static_cast<size_t>(1), static_cast<size_t>(0)}) {
      SCOPED_TRACE(k.name + std::to_string(short_by));
      std::unique_ptr<Cred> cred = file_cred(k.name);
      Pair p(*cred);
      p.climits.max_signature_bytes = static_cast<uint32_t>(k.sig_len - short_by);
      ASSERT_EQ(p.build(), GTLS_OK);
      p.run();
      EXPECT_EQ(p.connected(), short_by == 0);
      if (short_by != 0) {
        EXPECT_EQ(gtls_conn_alert(p.s.conn), GTLS_ALERT_HANDSHAKE_FAILURE);
      }
    }
  }
}

/* The limit is on what comes in: a server still signs with ML-DSA under one. */
TEST(MlDsa, ASignatureLimitDoesNotStopAnEndSigning) {
  std::unique_ptr<Cred> cred = file_cred("mldsa65");
  Pair p(*cred);
  p.slimits.max_signature_bytes = 64;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  EXPECT_TRUE(p.connected()) << result_name(gtls_conn_failure(p.s.conn));
}

TEST(MlDsa, ASignatureLimitThatLeavesNothingToAskForIsRefused) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  Trust trust({cred->root});
  const GCERT_SigScheme only_pq[] = {GCERT_SIG_MLDSA65};
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  lim.max_signature_bytes = 3308;

  GTLS_ContextConfig cfg;
  gtls_context_config_default(&cfg);
  cfg.trust = trust.store;
  cfg.sig_algs = only_pq;
  cfg.sig_alg_count = 1;
  cfg.limits = &lim;
  GTLS_Context * x = nullptr;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &x), GTLS_ERR_LIMIT);
  gtls_context_free(x);

  for (GTLS_ClientAuthMode mode : {GTLS_CLIENT_AUTH_NONE, GTLS_CLIENT_AUTH_REQUEST}) {
    SCOPED_TRACE(static_cast<int>(mode));
    std::unique_ptr<Cred> pq = file_cred("mldsa65");
    Pair p(*pq);
    p.scfg.client_auth = mode;
    p.scfg.trust = mode == GTLS_CLIENT_AUTH_NONE ? nullptr : trust.store;
    p.scfg.sig_algs = only_pq;
    p.scfg.sig_alg_count = 1;
    p.slimits.max_signature_bytes = 3308;
    EXPECT_EQ(p.build(), mode == GTLS_CLIENT_AUTH_NONE ? GTLS_OK : GTLS_ERR_LIMIT);
  }
}

/* A server's request leaves out what its own limit would refuse, in either
 * version, and still lists it for certificates under TLS 1.3. */
TEST(MlDsa, ASignatureLimitNarrowsAServersRequest) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  Trust trust({cred->root});
  Pair p(*cred);
  p.scfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  p.scfg.client_auth = GTLS_CLIENT_AUTH_REQUEST;
  p.scfg.trust = trust.store;
  p.slimits.max_signature_bytes = 100;
  ASSERT_EQ(p.build(), GTLS_OK);
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  GTLS_CertRequest cr;
  unsigned alert = 0;
  ASSERT_GT(p.s.ctx->cr_len, 4u);
  ASSERT_EQ(gtls_msg_parse_certificate_request(p.s.ctx->cr_msg + 4, p.s.ctx->cr_len - 4,
                &lim, &cr, &alert),
      GTLS_OK);
  auto has = [](const uint16_t * list, size_t n, unsigned v) {
    return std::find(list, list + n, v) != list + n;
  };
  for (unsigned s : {0x0904u, 0x0905u, 0x0906u, 0x0806u}) {
    EXPECT_FALSE(has(cr.sig_algs, cr.sig_alg_count, s)) << s;
    EXPECT_TRUE(has(cr.sig_algs_cert, cr.sig_alg_cert_count, s)) << s;
  }
  EXPECT_TRUE(has(cr.sig_algs, cr.sig_alg_count, GCERT_SIG_ED25519));
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
