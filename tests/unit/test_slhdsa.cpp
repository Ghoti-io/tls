/**
 * @file
 *
 * Chains whose CAs signed with SLH-DSA (FIPS 205, RFC 9909), under TLS 1.3 and
 * 1.2: a server's verified, a client's refused; the limits their size meets; and the refusal of a leaf
 * whose own key is SLH-DSA, for which no SignatureScheme is adopted.
 *
 * The chains are OpenSSL's (tools/make-slhdsa-pki.sh): an SLH-DSA-SHA2-256f
 * root, a SHA2-128f intermediate it signed (about 50 KB), and P-256 leaves the
 * intermediate signed (about 17 KB).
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

}  // namespace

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
 * gave no other, and no list can name an SLH-DSA signature: RFC 8446 section
 * 4.4.2.3 and RFC 5246 section 7.4.6 require every signature of a client's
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
