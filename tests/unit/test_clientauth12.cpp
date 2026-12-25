/**
 * @file
 *
 * TLS 1.2 client authentication in the full handshake, both roles (RFC 5246
 * sections 7.4.4, 7.4.6 and 7.4.8, RFC 7627 section 3, RFC 9155 section 5):
 * a real client and server for each kind of client key; the server's checks
 * of a client's flight against a scripted client that signs on its own; the
 * client's choice and signature against a scripted server that verifies on
 * its own and keeps its own session hash; the bytes both ends keep for the
 * CertificateVerify, when they hold them and that they are wiped; the
 * tickets around an authenticated client; the request a server builds; and a
 * refused chain read after the failure, in both versions and both roles.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "clientauth.h"

using namespace gtlstest;

namespace {

const unsigned kRsaSign = GTLS_CERT_TYPE_RSA_SIGN;
const unsigned kEcdsaSign = GTLS_CERT_TYPE_ECDSA_SIGN;

/** A TLS 1.2 CertificateRequest's body (RFC 5246 section 7.4.4), by hand. */
Bytes cr12(const std::vector<unsigned> & types, const std::vector<unsigned> & schemes,
    const std::vector<Bytes> & names = {}) {
  Bytes b{static_cast<unsigned char>(types.size())};
  for (unsigned t : types) {
    b.push_back(static_cast<unsigned char>(t));
  }
  Bytes l;
  for (unsigned s : schemes) {
    put16(l, s);
  }
  Bytes ll = lp16(l);
  b.insert(b.end(), ll.begin(), ll.end());
  Bytes n;
  for (const Bytes & name : names) {
    Bytes e = lp16(name);
    n.insert(n.end(), e.begin(), e.end());
  }
  Bytes nl = lp16(n);
  b.insert(b.end(), nl.begin(), nl.end());
  return b;
}

bool holds(const unsigned char * p, size_t n, const Bytes & needle) {
  return p != nullptr && n >= needle.size() &&
      std::search(p, p + n, needle.begin(), needle.end()) != p + n;
}

unsigned scheme_of_cv(const Bytes & cv) {
  return cv.size() < 6 ? 0u : (static_cast<unsigned>(cv[4]) << 8) | cv[5];
}

/** The certificates of a TLS 1.2 Certificate message (an empty one included). */
std::vector<Bytes> chain_of(const Bytes & m) {
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  GTLS_CertificateMsg cert;
  std::memset(&cert, 0, sizeof cert);
  std::vector<Bytes> out;
  EXPECT_FALSE(m.empty());
  if (m.empty()) {
    return out;
  }
  EXPECT_EQ(m[0], GTLS_HS_CERTIFICATE);
  EXPECT_EQ(gtls_msg_parse_client_certificate12(m.data() + 4, m.size() - 4, &lim, &cert), GTLS_OK);
  for (size_t i = 0; i < cert.count; i++) {
    out.emplace_back(cert.der[i], cert.der[i] + cert.der_len[i]);
  }
  return out;
}

/** A real pair over the stream whose two ends settle on TLS 1.2. */
struct Mtls12 : Mtls<Pair> {
  Mtls12(GTLS_ClientAuthMode mode, const std::vector<Bytes> & anchors,
      unsigned client_versions = GTLS_VERSION_TLS12, unsigned server_versions = GTLS_VERSION_TLS12)
      : Mtls<Pair>(mode, anchors) {
    p.ccfg.versions = client_versions;
    p.scfg.versions = server_versions;
  }
};

/** A real 1.2 client against a scripted server that asks for a certificate. */
struct ClientRun12 {
  std::unique_ptr<Cred> server = ed_cred();
  Client12 c{server->root, server->name};
  Sim12Options o;
  ClientIds ids;
  std::vector<GCERT_SigScheme> sigs;
  std::unique_ptr<Sim12Server> s;
  GTLS_Result result = GTLS_OK;

  ClientRun12() {
    o.chain = server->chain;
    o.key = server->key;
    o.scheme = 0x0807;
    o.suite = 0xC02B;
    o.cert_request = true;
  }
  void identities(const std::vector<const Cred *> & creds) { ids.list(c.cfg, creds); }
  /** The client's signature_algorithms, in its order of preference. */
  void sig_algs(const std::vector<unsigned> & list) {
    sigs.clear();
    for (unsigned v : list) {
      sigs.push_back(static_cast<GCERT_SigScheme>(v));
    }
    c.cfg.sig_algs = sigs.data();
    c.cfg.sig_alg_count = sigs.size();
  }
  /** Build, and run the handshake with @p cr as the request's body. */
  GTLS_Result go(const Bytes & cr) {
    o.cr_body = cr;
    GTLS_Result r = c.build();
    if (r != GTLS_OK) {
      return r;
    }
    s.reset(new Sim12Server(o));
    result = c.handshake(*s);
    return result;
  }
  /** Build and start, and hand the server's first flight in, one record at a time. */
  std::vector<Record12> start_separate(const Bytes & cr) {
    o.cr_body = cr;
    o.separate_records = true;
    EXPECT_EQ(c.build(), GTLS_OK);
    s.reset(new Sim12Server(o));
    EXPECT_EQ(gtls_conn_start(c.conn), GTLS_OK);
    s->accept_hello(c.take());
    return split_records(s->flight1);
  }
};

/** A real 1.2 server that asks for a certificate, against a scripted client. */
struct ServerRun12 {
  std::unique_ptr<Cred> cred = file_cred("p256");
  StreamSrv srv{*cred};
  std::unique_ptr<Trust> trust;
  std::vector<GCERT_SigScheme> sigs;
  Sim12ClientOptions opts;
  std::unique_ptr<Sim12Client> cl;
  Hello12 hello;
  GTLS_Result result = GTLS_OK;

  ServerRun12(GTLS_ClientAuthMode mode, const std::vector<Bytes> & anchors) {
    srv.cfg.client_auth = mode;
    trust.reset(new Trust(anchors));
    srv.cfg.trust = trust->store;
  }
  void sig_algs(const std::vector<unsigned> & list) {
    sigs.clear();
    for (unsigned v : list) {
      sigs.push_back(static_cast<GCERT_SigScheme>(v));
    }
    srv.cfg.sig_algs = sigs.data();
    srv.cfg.sig_alg_count = sigs.size();
  }
  /** The client's answer to the server's first flight, not yet fed. */
  Bytes reply() {
    result = srv.build();
    EXPECT_EQ(result, GTLS_OK);
    if (result != GTLS_OK) return Bytes();
    cl.reset(new Sim12Client(opts));
    result = srv.feed(cl->hello(hello.build12()));
    if (result != GTLS_OK) return Bytes();
    Bytes r = cl->answer(srv.wire());
    return cl->flight_ok ? r : Bytes();
  }
  /** The handshake to its end: true when both Finished messages verified. */
  bool go() {
    Bytes r = reply();
    if (r.empty()) return false;
    result = srv.feed(r);
    if (result != GTLS_OK) return false;
    EXPECT_TRUE(gtls_conn_is_connected(srv.conn));
    return cl->finish(cl->take_ticket(srv.wire()));
  }
};

}  // namespace

/* ------------------------------------------------------------ real pairs */

TEST(ClientAuth12, EachKindOfClientKeyAuthenticatesWhicheverEndAlsoOffers13) {
  const char * kinds[] = {"rsa", "p256", "p384", "ed", "mem"};
  const unsigned both = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;
  const unsigned pairs[][2] = {{GTLS_VERSION_TLS12, GTLS_VERSION_TLS12}, {both, GTLS_VERSION_TLS12},
      {GTLS_VERSION_TLS12, both}};
  ClientCa ca("client", 11);
  for (const char * kind : kinds) {
    for (const auto & v : pairs) {
      SCOPED_TRACE(std::string(kind) + " client " + std::to_string(v[0]) + " server " + std::to_string(v[1]));
      std::unique_ptr<Cred> cred = std::string(kind) == "mem" ? ca.leaf() : file_cred(kind);
      Mtls12 m(GTLS_CLIENT_AUTH_REQUIRE, {cred->root}, v[0], v[1]);
      m.identities({cred.get()});
      ASSERT_EQ(m.go(), GTLS_OK);
      ASSERT_TRUE(m.p.connected()) << m.why();
      EXPECT_EQ(gtls_conn_version(m.p.c.conn), 0x0303);
      size_t id = 99;
      EXPECT_EQ(status_of(m.p.s.conn, &id), GTLS_CLIENT_AUTH_AUTHENTICATED);
      EXPECT_EQ(id, GTLS_NO_IDENTITY);
      EXPECT_EQ(status_of(m.p.c.conn, &id), GTLS_CLIENT_AUTH_AUTHENTICATED);
      EXPECT_EQ(id, 0u);
      EXPECT_EQ(peer_leaf(m.p.s.conn), cred->chain[0]);
      GTLS_PeerChain pc;
      ASSERT_EQ(gtls_conn_peer_chain(m.p.s.conn, &pc), GTLS_OK);
      ASSERT_EQ(pc.count, cred->chain.size());
      for (size_t i = 0; i < pc.count; i++) {
        EXPECT_EQ(Bytes(pc.der[i], pc.der[i] + pc.der_len[i]), cred->chain[i]);
      }
      EXPECT_EQ(pc.path_count, cred->chain.size());
      EXPECT_EQ(pc.resumed, 0);
      EXPECT_EQ(m.p.c.conn->raw.held, 0) << "the client's bytes are gone once it has signed";
      EXPECT_EQ(m.p.s.conn->raw.held, 0) << "the server's once it has checked";
      const Bytes up = pattern(3000, 3);
      const Bytes down = pattern(2000, 4);
      m.p.send_all(m.p.c, m.p.s, up);
      m.p.send_all(m.p.s, m.p.c, down);
      m.p.run();
      EXPECT_EQ(m.p.s.got, up);
      EXPECT_EQ(m.p.c.got, down);
    }
  }
}

TEST(ClientAuth12, RequestModeGoesOnWithoutACertificate) {
  ClientCa ca("client", 11);
  Mtls12 m(GTLS_CLIENT_AUTH_REQUEST, {ca.root});
  ASSERT_EQ(m.go(), GTLS_OK);
  ASSERT_TRUE(m.p.connected()) << m.why();
  EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_DECLINED);
  size_t id = 0;
  EXPECT_EQ(status_of(m.p.c.conn, &id), GTLS_CLIENT_AUTH_DECLINED_NONE_CONFIGURED);
  EXPECT_EQ(id, GTLS_NO_IDENTITY);
  EXPECT_TRUE(peer_leaf(m.p.s.conn).empty());
  GTLS_PeerChain pc;
  ASSERT_EQ(gtls_conn_peer_chain(m.p.s.conn, &pc), GTLS_OK);
  EXPECT_EQ(pc.count, 0u);
}

TEST(ClientAuth12, RequireModeRefusesAnEmptyCertificateWithHandshakeFailure) {
  ClientCa ca("client", 11);
  Mtls12 m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
  ASSERT_EQ(m.go(), GTLS_OK);
  EXPECT_EQ(gtls_conn_failure(m.p.s.conn), GTLS_ERR_CERT_REQUIRED) << m.why();
  EXPECT_EQ(gtls_conn_alert(m.p.s.conn), GTLS_ALERT_HANDSHAKE_FAILURE);
  EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_REFUSED);
  /* Under 1.2 the client's Finished goes first, but the server's never
   * comes: the client learns of the refusal before it is connected. */
  EXPECT_FALSE(gtls_conn_is_connected(m.p.c.conn));
  EXPECT_EQ(gtls_conn_peer_alert(m.p.c.conn), GTLS_ALERT_HANDSHAKE_FAILURE);
  EXPECT_EQ(status_of(m.p.c.conn), GTLS_CLIENT_AUTH_DECLINED_NONE_CONFIGURED);
  EXPECT_EQ(m.p.s.conn->raw.held, 0);
}

TEST(ClientAuth12, AKeyWhoseTypeTheRequestDoesNotListDeclines) {
  /* The server's schemes fit ECDSA and Ed25519 keys only, so its request
   * lists ecdsa_sign alone; the client's key is RSA. */
  std::unique_ptr<Cred> cred = file_cred("rsa");
  const GCERT_SigScheme narrow[] = {GCERT_SIG_ED25519, GCERT_SIG_ECDSA_P256_SHA256};
  const GCERT_SigScheme wide[] = {GCERT_SIG_ED25519, GCERT_SIG_RSA_PKCS1_SHA256};
  for (GTLS_ClientAuthMode mode : {GTLS_CLIENT_AUTH_REQUEST, GTLS_CLIENT_AUTH_REQUIRE}) {
    SCOPED_TRACE(mode);
    Mtls12 m(mode, {cred->root});
    m.p.scfg.sig_algs = narrow;
    m.p.scfg.sig_alg_count = 2;
    m.p.scfg.sig_algs_cert = wide;
    m.p.scfg.sig_alg_cert_count = 2;
    m.identities({cred.get()});
    ASSERT_EQ(m.go(), GTLS_OK);
    EXPECT_EQ(status_of(m.p.c.conn), GTLS_CLIENT_AUTH_DECLINED_NONE_FITTED);
    if (mode == GTLS_CLIENT_AUTH_REQUEST) {
      EXPECT_TRUE(m.p.connected()) << m.why();
      EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_DECLINED);
    } else {
      EXPECT_EQ(gtls_conn_failure(m.p.s.conn), GTLS_ERR_CERT_REQUIRED);
      EXPECT_EQ(gtls_conn_peer_alert(m.p.c.conn), GTLS_ALERT_HANDSHAKE_FAILURE);
    }
  }
}

TEST(ClientAuth12, ModeNoneSendsNoRequestAndAClientWithAnIdentitySendsNothing) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  Mtls12 m(GTLS_CLIENT_AUTH_NONE, {});
  m.identities({cred.get()});
  ASSERT_EQ(m.go(), GTLS_OK);
  ASSERT_TRUE(m.p.connected()) << m.why();
  EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  EXPECT_EQ(status_of(m.p.c.conn), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  EXPECT_EQ(m.p.c.conn->cert_requested, 0);
  EXPECT_TRUE(peer_leaf(m.p.s.conn).empty());
}

/* ------------------------------------------- the server refuses a chain */

TEST(ClientAuth12Refused, EachChainCheckHasItsResultAndAlertAndTheChainCanStillBeRead) {
  ClientCa ca("client", 11);
  ClientCa other("other", 21);
  struct Case {
    const char * what;
    std::function<std::unique_ptr<Cred>()> make;
    GTLS_Result result;
    unsigned alert;
  };
  const std::vector<Case> cases = {
      {"a serverAuth-only leaf", [&ca] {
         return ca.leaf([](CertSpec & l) { l.eku_client = false; l.eku_server = true; });
       }, GTLS_ERR_CERT_PURPOSE, GTLS_ALERT_UNSUPPORTED_CERTIFICATE},
      {"a keyUsage without digitalSignature", [&ca] {
         return ca.leaf([](CertSpec & l) { l.key_usage = Bytes{0x02, 0x04}; });
       }, GTLS_ERR_CERT_PURPOSE, GTLS_ALERT_UNSUPPORTED_CERTIFICATE},
      {"expired", [&ca] {
         return ca.leaf([](CertSpec & l) { l.not_before = kNow - 60 * kDay; l.not_after = kNow - kDay; });
       }, GTLS_ERR_CERT_EXPIRED, GTLS_ALERT_CERTIFICATE_EXPIRED},
      {"not yet valid", [&ca] {
         return ca.leaf([](CertSpec & l) { l.not_before = kNow + kDay; l.not_after = kNow + 60 * kDay; });
       }, GTLS_ERR_CERT_NOT_YET_VALID, GTLS_ALERT_CERTIFICATE_EXPIRED},
      {"an unknown CA", [&other] { return other.leaf(); }, GTLS_ERR_CERT_ISSUER, GTLS_ALERT_UNKNOWN_CA},
      {"a bad signature on the leaf", [&ca] {
         return ca.leaf([](CertSpec & l) { l.corrupt_signature = true; });
       }, GTLS_ERR_CERT_INVALID, GTLS_ALERT_BAD_CERTIFICATE},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    std::unique_ptr<Cred> cred = k.make();
    Mtls12 m(GTLS_CLIENT_AUTH_REQUEST, {ca.root});
    m.identities({cred.get()});
    ASSERT_EQ(m.go(), GTLS_OK);
    EXPECT_EQ(gtls_conn_failure(m.p.s.conn), k.result) << m.why();
    EXPECT_EQ(gtls_conn_alert(m.p.s.conn), k.alert);
    EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_REFUSED);
    EXPECT_EQ(status_of(m.p.c.conn), GTLS_CLIENT_AUTH_AUTHENTICATED) << "it sent and signed";
    EXPECT_EQ(gtls_conn_peer_alert(m.p.c.conn), k.alert);
    EXPECT_EQ(m.p.s.conn->raw.held, 0) << "dropped on the failure";
    GTLS_PeerChain pc;
    ASSERT_EQ(gtls_conn_peer_chain(m.p.s.conn, &pc), GTLS_OK);
    ASSERT_EQ(pc.count, cred->chain.size());
    for (size_t i = 0; i < pc.count; i++) {
      EXPECT_EQ(Bytes(pc.der[i], pc.der[i] + pc.der_len[i]), cred->chain[i]);
    }
    EXPECT_EQ(pc.path_count, 0u) << "no path for a refused chain";
  }
}

TEST(ClientAuth12Refused, AChainSignedOutsideTheServersSignatureAlgorithmsCertIsUnsupported) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  const GCERT_SigScheme ecdsa[] = {GCERT_SIG_ECDSA_P256_SHA256};
  Chooser ch;
  Mtls12 m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
  m.p.scfg.sig_algs_cert = ecdsa;
  m.p.scfg.sig_alg_cert_count = 1;
  m.identities({cred.get()});
  m.p.ccfg.select_identity = &Chooser::fn;
  m.p.ccfg.select_identity_user = &ch;
  ASSERT_EQ(m.go(), GTLS_OK);
  ASSERT_EQ(ch.calls, 1);
  EXPECT_NE(ch.fit[0] & GTLS_FIT_CHAIN, 0u)
      << "1.2 sends one list, signature_algorithms, which names Ed25519";
  EXPECT_EQ(gtls_conn_failure(m.p.s.conn), GTLS_ERR_CERT_INVALID) << m.why();
  EXPECT_EQ(gtls_conn_alert(m.p.s.conn), GTLS_ALERT_UNSUPPORTED_CERTIFICATE);
  EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_REFUSED);
}

TEST(ClientAuth12Refused, AKeyOfAKindTheServerCannotVerifyIsRefusedWithNoPath) {
  /* An RSA chain the server's trust store validates and whose signatures its
   * signature_algorithms_cert lists, from a client the request did not ask
   * for RSA (the server's signature_algorithms name no RSA scheme). */
  std::unique_ptr<Cred> rsa = file_cred("rsa");
  ServerRun12 r(GTLS_CLIENT_AUTH_REQUIRE, {rsa->root});
  r.sig_algs({0x0403, 0x0807});
  const GCERT_SigScheme certs[] = {GCERT_SIG_RSA_PKCS1_SHA256, GCERT_SIG_ECDSA_P256_SHA256,
      GCERT_SIG_ED25519};
  r.srv.cfg.sig_algs_cert = certs;
  r.srv.cfg.sig_alg_cert_count = 3;
  r.opts.chain = rsa->chain;
  r.opts.key = rsa->key;
  r.opts.cv_scheme = 0x0401;
  EXPECT_FALSE(r.go());
  EXPECT_EQ(r.result, GTLS_ERR_CERT_PURPOSE) << result_name(r.result);
  EXPECT_EQ(r.srv.alert(), GTLS_ALERT_UNSUPPORTED_CERTIFICATE);
  EXPECT_EQ(status_of(r.srv.conn), GTLS_CLIENT_AUTH_REFUSED);
  GTLS_PeerChain pc;
  ASSERT_EQ(gtls_conn_peer_chain(r.srv.conn, &pc), GTLS_OK);
  EXPECT_EQ(pc.count, rsa->chain.size());
  EXPECT_EQ(pc.path_count, 0u) << "its path validated, and the chain was still refused";
}

namespace {

struct StatePolicy {
  int calls = 0;
  int verdict = 1;
  GTLS_State state = GTLS_STATE_FAILED;
  size_t queued = 99;   /* plaintext handshake bytes waiting to go out when it ran */
  GTLS_PeerChain seen;
  static int fn(void * user, const GTLS_Conn * conn, const GTLS_PeerChain * peer) {
    StatePolicy * self = static_cast<StatePolicy *>(user);
    self->calls++;
    self->state = gtls_conn_state(conn);
    self->queued = conn->out[GTLS_EPOCH_INITIAL].len;
    self->seen = *peer;
    return self->verdict;
  }
};

}  // namespace

TEST(ClientAuth12Refused, TheServersPolicyRunsAfterTheClientsFinishedAndARefusedChainKeepsItsPath) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  for (int verdict : {1, 0}) {
    SCOPED_TRACE(verdict);
    StatePolicy pol;
    pol.verdict = verdict;
    Mtls12 m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
    m.p.scfg.peer_policy = &StatePolicy::fn;
    m.p.scfg.peer_policy_user = &pol;
    m.identities({cred.get()});
    ASSERT_EQ(m.go(), GTLS_OK);
    ASSERT_EQ(pol.calls, 1);
    EXPECT_EQ(pol.state, GTLS_STATE_S_WAIT_FIN12) << "the client's Finished is being taken";
    EXPECT_EQ(pol.seen.count, 2u);
    EXPECT_EQ(pol.seen.path_count, 2u);
    if (verdict == 1) {
      EXPECT_TRUE(m.p.connected()) << m.why();
      continue;
    }
    EXPECT_EQ(gtls_conn_failure(m.p.s.conn), GTLS_ERR_POLICY);
    EXPECT_EQ(gtls_conn_alert(m.p.s.conn), GTLS_ALERT_ACCESS_DENIED);
    EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_REFUSED);
    EXPECT_FALSE(gtls_conn_is_connected(m.p.c.conn)) << "the server's Finished never went";
    /* A chain every check passed, refused later: it keeps its path. */
    GTLS_PeerChain pc;
    ASSERT_EQ(gtls_conn_peer_chain(m.p.s.conn, &pc), GTLS_OK);
    EXPECT_EQ(pc.count, 2u);
    EXPECT_EQ(pc.path_count, 2u);
  }
}

TEST(ClientAuth12Refused, TheClientsPolicyRefusesBeforeItsCertificateGoesOut) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  StatePolicy pol;
  pol.verdict = 0;
  Mtls12 m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
  m.p.ccfg.peer_policy = &StatePolicy::fn;
  m.p.ccfg.peer_policy_user = &pol;
  m.identities({cred.get()});
  ASSERT_EQ(m.go(), GTLS_OK);
  ASSERT_EQ(pol.calls, 1);
  EXPECT_EQ(pol.state, GTLS_STATE_WAIT_SHD) << "at the ServerHelloDone, before the flight";
  EXPECT_EQ(pol.queued, 0u) << "nothing of the client's flight, its Certificate included, is queued yet";
  EXPECT_EQ(gtls_conn_failure(m.p.c.conn), GTLS_ERR_POLICY);
  EXPECT_EQ(gtls_conn_alert(m.p.c.conn), GTLS_ALERT_ACCESS_DENIED);
  EXPECT_EQ(gtls_conn_peer_alert(m.p.s.conn), GTLS_ALERT_ACCESS_DENIED);
  EXPECT_EQ(gtls_conn_state(m.p.s.conn), GTLS_STATE_FAILED);
  GTLS_PeerChain pc;
  ASSERT_EQ(gtls_conn_peer_chain(m.p.s.conn, &pc), GTLS_OK);
  EXPECT_EQ(pc.count, 0u) << "the client's certificate never reached the server";
  EXPECT_EQ(status_of(m.p.c.conn), GTLS_CLIENT_AUTH_NOT_REQUESTED) << "it sent nothing";
}

TEST(ClientAuth12Refused, AServerChainTheClientRefusedCanBeReadAfterTheFailureInEitherVersion) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> server = ed_cred();
  ClientCa stranger("stranger", 31);
  for (unsigned v : {static_cast<unsigned>(GTLS_VERSION_TLS13), static_cast<unsigned>(GTLS_VERSION_TLS12)}) {
    SCOPED_TRACE(v);
    Pair p(*server);
    p.ccfg.versions = v;
    p.scfg.versions = v;
    p.trust.reset(new Trust({stranger.root}));
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    EXPECT_EQ(gtls_conn_failure(p.c.conn), GTLS_ERR_CERT_ISSUER);
    GTLS_PeerChain pc;
    ASSERT_EQ(gtls_conn_peer_chain(p.c.conn, &pc), GTLS_OK);
    ASSERT_EQ(pc.count, server->chain.size());
    for (size_t i = 0; i < pc.count; i++) {
      EXPECT_EQ(Bytes(pc.der[i], pc.der[i] + pc.der_len[i]), server->chain[i]);
    }
    EXPECT_EQ(pc.path_count, 0u);
    const unsigned char * der = nullptr;
    size_t n = 0;
    EXPECT_EQ(gtls_conn_peer_certificate(p.c.conn, &der, &n), GTLS_ERR_FAILED)
        << "the identity accessor still answers nothing for a failed connection";
  }
}

/* -------------------------------------- the server's checks of the flight */

TEST(ClientAuth12Flight, EachCheckOfTheClientsFlightHasItsResultAndAlert) {
  ClientCa ca("client", 11);
  ClientCa other("other", 21);
  std::unique_ptr<Cred> mem = ca.leaf();
  std::unique_ptr<Cred> stranger = other.leaf();
  std::unique_ptr<Cred> rsa = file_cred("rsa");
  struct Case {
    const char * what;
    bool use_rsa;
    GTLS_ClientAuthMode mode;
    std::function<void(Sim12ClientOptions &)> set;
    std::vector<unsigned> server_sigs;   /* empty: the default */
    GTLS_Result result;
    unsigned alert;
    GTLS_ClientAuthStatus status;
    unsigned versions = GTLS_VERSION_TLS12;  /* what the server enables */
  };
  const GCERT_Key * stranger_key = stranger->key;
  const std::vector<Case> cases = {
      {"nothing changed", false, GTLS_CLIENT_AUTH_REQUIRE, [](Sim12ClientOptions &) {}, {},
       GTLS_OK, GTLS_ALERT_NONE, GTLS_CLIENT_AUTH_AUTHENTICATED},
      {"an empty Certificate under request", false, GTLS_CLIENT_AUTH_REQUEST,
       [](Sim12ClientOptions & o) { o.chain.clear(); }, {},
       GTLS_OK, GTLS_ALERT_NONE, GTLS_CLIENT_AUTH_DECLINED},
      {"an empty Certificate under require", false, GTLS_CLIENT_AUTH_REQUIRE,
       [](Sim12ClientOptions & o) { o.chain.clear(); }, {},
       GTLS_ERR_CERT_REQUIRED, GTLS_ALERT_HANDSHAKE_FAILURE, GTLS_CLIENT_AUTH_REFUSED},
      {"no Certificate before the ClientKeyExchange", false, GTLS_CLIENT_AUTH_REQUEST,
       [](Sim12ClientOptions & o) { o.omit_certificate = true; }, {},
       GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE, GTLS_CLIENT_AUTH_NOT_REQUESTED},
      {"the ChangeCipherSpec where the CertificateVerify is due", false, GTLS_CLIENT_AUTH_REQUIRE,
       [](Sim12ClientOptions & o) { o.omit_cv = true; }, {},
       GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE, GTLS_CLIENT_AUTH_NOT_REQUESTED},
      {"a CertificateVerify after an empty Certificate", false, GTLS_CLIENT_AUTH_REQUEST,
       [](Sim12ClientOptions & o) { o.chain.clear(); o.cv_anyway = true; }, {},
       GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE, GTLS_CLIENT_AUTH_NOT_REQUESTED},
      {"ECDSA with SHA-1 named", false, GTLS_CLIENT_AUTH_REQUIRE,
       [](Sim12ClientOptions & o) { o.cv_scheme_on_wire = 0x0203; }, {},
       GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER, GTLS_CLIENT_AUTH_REFUSED},
      {"ECDSA with MD5 named", false, GTLS_CLIENT_AUTH_REQUIRE,
       [](Sim12ClientOptions & o) { o.cv_scheme_on_wire = 0x0103; }, {},
       GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER, GTLS_CLIENT_AUTH_REFUSED},
      {"RSA with SHA-1 named", true, GTLS_CLIENT_AUTH_REQUIRE,
       [](Sim12ClientOptions & o) { o.cv_scheme_on_wire = 0x0201; }, {},
       GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER, GTLS_CLIENT_AUTH_REFUSED},
      /* The server must list it, or the listed check answers for the version
       * rule; only a context with TLS 1.3 too can. */
      {"an SLH-DSA scheme named, which TLS 1.2 does not have", false, GTLS_CLIENT_AUTH_REQUIRE,
       [](Sim12ClientOptions & o) { o.cv_scheme_on_wire = 0x0911; }, {0x0807, 0x0403, 0x0911},
       GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER, GTLS_CLIENT_AUTH_REFUSED,
       GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13},
      {"a scheme the server did not list, which the key makes", true, GTLS_CLIENT_AUTH_REQUIRE,
       [](Sim12ClientOptions & o) { o.cv_scheme = 0x0804; },
       {0x0403, 0x0401, 0x0807},
       GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER, GTLS_CLIENT_AUTH_REFUSED},
      {"the same scheme listed (the control of the row above)", true, GTLS_CLIENT_AUTH_REQUIRE,
       [](Sim12ClientOptions & o) { o.cv_scheme = 0x0804; },
       {0x0403, 0x0401, 0x0807, 0x0804},
       GTLS_OK, GTLS_ALERT_NONE, GTLS_CLIENT_AUTH_AUTHENTICATED},
      {"a listed scheme the leaf's key does not make", false, GTLS_CLIENT_AUTH_REQUIRE,
       [](Sim12ClientOptions & o) { o.cv_scheme_on_wire = 0x0403; }, {},
       GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER, GTLS_CLIENT_AUTH_REFUSED},
      {"signed by another key", false, GTLS_CLIENT_AUTH_REQUIRE,
       [stranger_key](Sim12ClientOptions & o) { o.key = stranger_key; }, {},
       GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR, GTLS_CLIENT_AUTH_REFUSED},
      {"signed over the messages without the CertificateRequest", false, GTLS_CLIENT_AUTH_REQUIRE,
       [](Sim12ClientOptions & o) { o.cv_skip = 4; }, {},
       GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR, GTLS_CLIENT_AUTH_REFUSED},
      {"signed over the messages without the client's Certificate", false, GTLS_CLIENT_AUTH_REQUIRE,
       [](Sim12ClientOptions & o) { o.cv_skip = 6; }, {},
       GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR, GTLS_CLIENT_AUTH_REFUSED},
      {"one byte of the signature flipped", false, GTLS_CLIENT_AUTH_REQUIRE,
       [](Sim12ClientOptions & o) { o.flip_cv = true; }, {},
       GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR, GTLS_CLIENT_AUTH_REFUSED},
      {"an empty signature, which is well formed and does not verify", false, GTLS_CLIENT_AUTH_REQUIRE,
       [](Sim12ClientOptions & o) { o.empty_cv = true; }, {},
       GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR, GTLS_CLIENT_AUTH_REFUSED},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    const Cred & cred = k.use_rsa ? *rsa : *mem;
    ServerRun12 r(k.mode, {cred.root});
    r.srv.cfg.versions = k.versions;
    if (!k.server_sigs.empty()) {
      r.sig_algs(k.server_sigs);
    }
    r.opts.chain = cred.chain;
    r.opts.key = cred.key;
    r.opts.cv_scheme = k.use_rsa ? 0x0401 : 0x0807;
    k.set(r.opts);
    const bool done = r.go();
    if (k.result == GTLS_OK) {
      EXPECT_TRUE(done) << result_name(r.result) << "/" << r.srv.alert();
      EXPECT_EQ(status_of(r.srv.conn), k.status);
      continue;
    }
    EXPECT_FALSE(done);
    EXPECT_EQ(r.result, k.result) << result_name(r.result);
    EXPECT_EQ(r.srv.alert(), k.alert);
    EXPECT_EQ(status_of(r.srv.conn), k.status);
    EXPECT_EQ(r.srv.conn->raw.held, 0);
  }
}

TEST(ClientAuth12Flight, AMessageOfTheFlightThatDoesNotParseOrIsOutOfPlaceHasItsResultAndAlert) {
  /* The scripted client's answer goes one message a record, in the clear
   * until its ChangeCipherSpec: Certificate, ClientKeyExchange,
   * CertificateVerify. One record's message is replaced, and the server
   * stops there. Unedited, the same records are accepted (the control). */
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> mem = ca.leaf();
  struct Case {
    const char * what;
    size_t index;                      /* the record replaced; past the end: none */
    std::function<Bytes(const std::vector<Record12> &)> body;
    GTLS_Result result;
    unsigned alert;
    GTLS_ClientAuthStatus status;
  };
  const std::vector<Case> cases = {
      {"nothing replaced", 99, nullptr, GTLS_OK, GTLS_ALERT_NONE, GTLS_CLIENT_AUTH_AUTHENTICATED},
      {"a Certificate whose list runs past its end", 0,
       [](const std::vector<Record12> &) { return SimServer::wrap(GTLS_HS_CERTIFICATE, Bytes{0x00, 0x00, 0x05}); },
       GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR, GTLS_CLIENT_AUTH_REFUSED},
      {"a CertificateVerify of one byte", 2,
       [](const std::vector<Record12> &) { return SimServer::wrap(GTLS_HS_CERTIFICATE_VERIFY, Bytes{0x08}); },
       GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR, GTLS_CLIENT_AUTH_REFUSED},
      {"a second ClientKeyExchange where the CertificateVerify is due", 2,
       [](const std::vector<Record12> & recs) { return recs[1].body; },
       GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE, GTLS_CLIENT_AUTH_NOT_REQUESTED},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    ServerRun12 r(GTLS_CLIENT_AUTH_REQUIRE, {mem->root});
    r.opts.chain = mem->chain;
    r.opts.key = mem->key;
    r.opts.cv_scheme = 0x0807;
    const Bytes reply = r.reply();
    ASSERT_FALSE(reply.empty());
    std::vector<Record12> recs = split_records(reply);
    ASSERT_GE(recs.size(), 5u);
    ASSERT_EQ(recs[0].body[0], GTLS_HS_CERTIFICATE);
    ASSERT_EQ(recs[1].body[0], GTLS_HS_CLIENT_KEY_EXCHANGE);
    ASSERT_EQ(recs[2].body[0], GTLS_HS_CERTIFICATE_VERIFY);
    if (k.index < recs.size()) {
      recs[k.index].body = k.body(recs);
    }
    Bytes wire;
    for (const Record12 & rec : recs) {
      wire = cat(wire, plain_record(rec.type, rec.version, rec.body));
    }
    const GTLS_Result got = r.srv.feed(wire);
    EXPECT_EQ(got, k.result) << result_name(got);
    EXPECT_EQ(r.srv.alert(), k.alert);
    EXPECT_EQ(status_of(r.srv.conn), k.status);
    if (k.result == GTLS_OK) {
      EXPECT_TRUE(gtls_conn_is_connected(r.srv.conn));
    }
  }
}

TEST(ClientAuth12Flight, EveryKeyKindAndSchemeIsCheckedAgainstAnIndependentSigner) {
  /* The scripted client signs with the scheme and keeps its own session
   * hash, through its Certificate; the server agreeing on both Finished
   * messages is that hash agreeing (RFC 7627 section 3). */
  ClientCa ca("client", 11);
  struct Case {
    const char * kind;
    unsigned scheme;
    unsigned versions;
  };
  const Case cases[] = {
      {"rsa", 0x0804, GTLS_VERSION_TLS12}, {"rsa", 0x0401, GTLS_VERSION_TLS12},
      {"rsa", 0x0601, GTLS_VERSION_TLS12},
      {"p256", 0x0403, GTLS_VERSION_TLS12}, {"p256", 0x0503, GTLS_VERSION_TLS12},
      {"p384", 0x0403, GTLS_VERSION_TLS12}, {"p384", 0x0503, GTLS_VERSION_TLS12},
      {"p384", 0x0603, GTLS_VERSION_TLS12},
      {"ed", 0x0807, GTLS_VERSION_TLS12}, {"mem", 0x0807, GTLS_VERSION_TLS12},
      {"p384", 0x0403, GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(std::string(k.kind) + " " + std::to_string(k.scheme) + " " + std::to_string(k.versions));
    std::unique_ptr<Cred> cred = std::string(k.kind) == "mem" ? ca.leaf() : file_cred(k.kind);
    ServerRun12 r(GTLS_CLIENT_AUTH_REQUIRE, {cred->root});
    r.srv.cfg.versions = k.versions;
    if (k.scheme == 0x0603) {
      /* SHA-512 under ECDSA is a 1.2-only code (context.h). */
      r.sig_algs({0x0603, 0x0503, 0x0403, 0x0807});
    } else if (k.scheme == 0x0601) {
      r.sig_algs({0x0601, 0x0401, 0x0403, 0x0807});
    }
    r.opts.chain = cred->chain;
    r.opts.key = cred->key;
    r.opts.cv_scheme = k.scheme;
    ASSERT_TRUE(r.go()) << result_name(r.result) << "/" << r.srv.alert();
    EXPECT_EQ(status_of(r.srv.conn), GTLS_CLIENT_AUTH_AUTHENTICATED);
    EXPECT_EQ(peer_leaf(r.srv.conn), cred->chain[0]);
    EXPECT_TRUE(r.cl->server_finished_ok);
  }
}

TEST(ClientAuth12Flight, TheRequestListsTheSchemesAndTheTypesTheyFit) {
  ClientCa ca("client", 11);
  struct Case {
    std::vector<unsigned> sigs;
    std::vector<unsigned> types;
  };
  const Case cases[] = {
      {{0x0807}, {kEcdsaSign}},
      {{0x0804, 0x0401}, {kRsaSign}},
      {{0x0403}, {kEcdsaSign}},
      {{0x0503, 0x0804}, {kRsaSign, kEcdsaSign}},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.sigs.size());
    ServerRun12 r(GTLS_CLIENT_AUTH_REQUEST, {ca.root});
    std::vector<unsigned> sigs = k.sigs;
    if (std::find(sigs.begin(), sigs.end(), 0x0403u) == sigs.end()) {
      sigs.push_back(0x0403);   /* the server's own P-256 key, and its chain */
    }
    r.sig_algs(sigs);
    ASSERT_FALSE(r.reply().empty());
    ASSERT_FALSE(r.cl->cr_msg.empty());
    GTLS_Limits lim;
    gtls_limits_default(&lim);
    GTLS_CertRequest cr;
    unsigned alert = 0;
    ASSERT_EQ(gtls_msg_parse_certificate_request12(r.cl->cr_msg.data() + 4, r.cl->cr_msg.size() - 4, &lim,
                  &cr, &alert), GTLS_OK);
    std::vector<unsigned> types(cr.cert_types, cr.cert_types + cr.cert_type_count);
    std::vector<unsigned> want_types = k.types;
    if (std::find(want_types.begin(), want_types.end(), kEcdsaSign) == want_types.end()) {
      want_types.push_back(kEcdsaSign);   /* 0x0403, added above */
    }
    EXPECT_EQ(types, want_types);
    EXPECT_EQ(std::vector<unsigned>(cr.sig_algs, cr.sig_algs + cr.sig_alg_count), sigs);
    /* The anchors' names, as under 1.3. */
    size_t off = 0;
    const unsigned char * dn = nullptr;
    size_t dn_len = 0;
    ASSERT_TRUE(gtls_msg_cr_authority_next(&cr, &off, &dn, &dn_len));
    EXPECT_EQ(Bytes(dn, dn + dn_len), ca.root_name());
    EXPECT_FALSE(gtls_msg_cr_authority_next(&cr, &off, &dn, &dn_len));
    /* It comes after the ServerKeyExchange and before ServerHelloDone. */
    EXPECT_EQ(r.srv.state(), GTLS_STATE_S_WAIT_CERT12);
  }
}

TEST(ClientAuth12Flight, WithNoHintsTheRequestCarriesAnEmptyListAndAResumptionAsksForNothing) {
  ClientCa ca("client", 11);
  ServerRun12 r(GTLS_CLIENT_AUTH_REQUEST, {ca.root});
  r.srv.cfg.ca_hints = GTLS_CA_HINTS_NONE;
  ASSERT_FALSE(r.reply().empty());
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  GTLS_CertRequest cr;
  unsigned alert = 0;
  ASSERT_EQ(gtls_msg_parse_certificate_request12(r.cl->cr_msg.data() + 4, r.cl->cr_msg.size() - 4, &lim, &cr,
                &alert), GTLS_OK);
  EXPECT_EQ(cr.authorities_len, 0u) << "RFC 5246 section 7.4.4 allows the list to be empty";
}

/* ----------------------------------------------------- the client's answer */

TEST(ClientAuth12Client, EveryKeyKindSignsWhatAnIndependentServerChecks) {
  ClientCa ca("client", 11);
  struct Case {
    const char * kind;
    std::vector<unsigned> client_sigs;
    std::vector<unsigned> types;
    std::vector<unsigned> listed;
    unsigned want;
  };
  const std::vector<Case> cases = {
      {"rsa", {0x0804, 0x0807}, {kRsaSign}, {0x0804, 0x0401}, 0x0804},
      {"rsa", {0x0401, 0x0807}, {kRsaSign}, {0x0401}, 0x0401},
      /* The client's first choice is not listed: the first that is. */
      {"rsa", {0x0804, 0x0401, 0x0807}, {kRsaSign}, {0x0401}, 0x0401},
      {"p256", {0x0403, 0x0807}, {kEcdsaSign}, {0x0403}, 0x0403},
      {"p384", {0x0403, 0x0807}, {kEcdsaSign}, {0x0403, 0x0503}, 0x0403},
      {"p384", {0x0603, 0x0807}, {kEcdsaSign}, {0x0603, 0x0503}, 0x0603},
      {"ed", {0x0807}, {kEcdsaSign}, {0x0807}, 0x0807},
      {"mem", {0x0807}, {kRsaSign, kEcdsaSign}, {0x0401, 0x0807}, 0x0807},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(std::string(k.kind) + " " + std::to_string(k.want));
    std::unique_ptr<Cred> cred = std::string(k.kind) == "mem" ? ca.leaf() : file_cred(k.kind);
    ClientRun12 r;
    r.identities({cred.get()});
    r.sig_algs(k.client_sigs);
    ASSERT_EQ(r.go(cr12(k.types, k.listed)), GTLS_OK) << result_name(r.result);
    EXPECT_EQ(chain_of(r.s->client_cert_msg), cred->chain);
    EXPECT_EQ(scheme_of_cv(r.s->client_cv_msg), k.want);
    EXPECT_TRUE(r.s->client_cv_ok) << "over every message from the ClientHello to the ClientKeyExchange";
    EXPECT_TRUE(r.s->client_finished_ok) << "the session hash covers the client's Certificate";
    size_t id = 99;
    EXPECT_EQ(status_of(r.c.conn, &id), GTLS_CLIENT_AUTH_AUTHENTICATED);
    EXPECT_EQ(id, 0u);
    EXPECT_EQ(r.c.conn->raw.held, 0);
  }
}

TEST(ClientAuth12Client, WithoutAnIdentityAnEmptyCertificateAndNoCertificateVerify) {
  ClientRun12 r;
  ASSERT_EQ(r.go(cr12({kEcdsaSign}, {0x0807})), GTLS_OK) << result_name(r.result);
  EXPECT_TRUE(chain_of(r.s->client_cert_msg).empty());
  EXPECT_TRUE(r.s->client_cv_msg.empty());
  EXPECT_TRUE(r.s->client_finished_ok);
  EXPECT_EQ(status_of(r.c.conn), GTLS_CLIENT_AUTH_DECLINED_NONE_CONFIGURED);
}

TEST(ClientAuth12Client, AKeyWhoseTypeIsNotInCertificateTypesIsNotSent) {
  std::unique_ptr<Cred> cred = file_cred("rsa");
  for (int listed = 0; listed < 2; listed++) {
    SCOPED_TRACE(listed);
    ClientRun12 r;
    r.identities({cred.get()});
    r.sig_algs({0x0804, 0x0401, 0x0807});
    ASSERT_EQ(r.go(cr12({listed ? kRsaSign : kEcdsaSign}, {0x0804, 0x0401, 0x0403})), GTLS_OK)
        << result_name(r.result);
    if (listed) {
      EXPECT_EQ(chain_of(r.s->client_cert_msg), cred->chain);
      EXPECT_TRUE(r.s->client_cv_ok);
      EXPECT_EQ(status_of(r.c.conn), GTLS_CLIENT_AUTH_AUTHENTICATED);
    } else {
      EXPECT_TRUE(chain_of(r.s->client_cert_msg).empty()) << "its schemes are listed, its type is not";
      EXPECT_EQ(status_of(r.c.conn), GTLS_CLIENT_AUTH_DECLINED_NONE_FITTED);
    }
  }
}

TEST(ClientAuth12Client, AChainSignedOutsideTheListIsNotSent) {
  /* The RSA leaf is signed with PKCS#1 SHA-256 (0x0401). */
  std::unique_ptr<Cred> cred = file_cred("rsa");
  for (int listed = 0; listed < 2; listed++) {
    SCOPED_TRACE(listed);
    ClientRun12 r;
    r.identities({cred.get()});
    r.sig_algs({0x0804, 0x0401, 0x0807});
    std::vector<unsigned> schemes = {0x0804};
    if (listed) schemes.push_back(0x0401);
    ASSERT_EQ(r.go(cr12({kRsaSign}, schemes)), GTLS_OK) << result_name(r.result);
    if (listed) {
      EXPECT_EQ(scheme_of_cv(r.s->client_cv_msg), 0x0804u);
      EXPECT_TRUE(r.s->client_cv_ok);
    } else {
      EXPECT_TRUE(chain_of(r.s->client_cert_msg).empty());
      EXPECT_EQ(status_of(r.c.conn), GTLS_CLIENT_AUTH_DECLINED_NONE_FITTED);
    }
  }
}

TEST(ClientAuth12Client, AChainSignatureIsReadAsTls12NamesIt) {
  /* A P-256 leaf a P-384 CA signed with ecdsa-with-SHA256: TLS 1.2 names
   * that signature by its hash (ecdsa_secp256r1_sha256), and TLS 1.3 has no
   * scheme for it. The chain carries the CA, so that the issuer's curve is
   * known and TLS 1.3's reading cannot guess it from the hash. */
  std::unique_ptr<Cred> cred = file_cred("p384sha256");
  cred->chain.push_back(cred->root);
  {
    SCOPED_TRACE("a client answering a request that lists the hash");
    Chooser ch;
    ClientRun12 r;
    r.identities({cred.get()});
    r.sig_algs({0x0403, 0x0807});
    r.c.cfg.select_identity = &Chooser::fn;
    r.c.cfg.select_identity_user = &ch;
    ASSERT_EQ(r.go(cr12({kEcdsaSign}, {0x0403})), GTLS_OK) << result_name(r.result);
    ASSERT_EQ(ch.fit.size(), 1u);
    EXPECT_NE(ch.fit[0] & GTLS_FIT_CHAIN, 0u);
    EXPECT_EQ(chain_of(r.s->client_cert_msg), cred->chain);
    EXPECT_EQ(scheme_of_cv(r.s->client_cv_msg), 0x0403u);
    EXPECT_TRUE(r.s->client_cv_ok);
    EXPECT_EQ(status_of(r.c.conn), GTLS_CLIENT_AUTH_AUTHENTICATED);
  }
  {
    SCOPED_TRACE("a server whose signature_algorithms_cert lists it");
    ServerRun12 r(GTLS_CLIENT_AUTH_REQUIRE, {cred->root});
    const GCERT_SigScheme certs[] = {GCERT_SIG_ECDSA_P256_SHA256};
    r.srv.cfg.sig_algs_cert = certs;
    r.srv.cfg.sig_alg_cert_count = 1;
    r.opts.chain = cred->chain;
    r.opts.key = cred->key;
    r.opts.cv_scheme = 0x0403;
    ASSERT_TRUE(r.go()) << result_name(r.result) << "/" << r.srv.alert();
    EXPECT_EQ(status_of(r.srv.conn), GTLS_CLIENT_AUTH_AUTHENTICATED);
  }
}

TEST(ClientAuth12Client, TheCallbackSeesTheTypesAndNoListOrFiltersOf13) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  Chooser ch;
  ClientRun12 r;
  r.identities({cred.get()});
  r.c.cfg.select_identity = &Chooser::fn;
  r.c.cfg.select_identity_user = &ch;
  ASSERT_EQ(r.go(cr12({kRsaSign, kEcdsaSign}, {0x0807, 0x0403}, {ca.root_name()})), GTLS_OK)
      << result_name(r.result);
  ASSERT_EQ(ch.calls, 1);
  EXPECT_TRUE(ch.had_cert_types);
  EXPECT_EQ(ch.cert_types, (std::vector<unsigned>{kRsaSign, kEcdsaSign}));
  EXPECT_EQ(ch.sig_algs, (std::vector<unsigned>{0x0807, 0x0403}));
  EXPECT_FALSE(ch.had_sig_algs_cert);
  EXPECT_FALSE(ch.had_filters);
  EXPECT_TRUE(ch.had_authorities);
  ASSERT_EQ(ch.fit.size(), 1u);
  EXPECT_EQ(ch.fit[0], GTLS_FIT_KEY | GTLS_FIT_CHAIN | GTLS_FIT_FILTERS | GTLS_FIT_HINTED)
      << "filters always fit under 1.2, which has none";
  EXPECT_EQ(ch.suggested, 0u);
  EXPECT_TRUE(r.s->client_cv_ok);
  /* An empty list names no CA, and is reported as no list. */
  Chooser none;
  ClientRun12 e;
  e.identities({cred.get()});
  e.c.cfg.select_identity = &Chooser::fn;
  e.c.cfg.select_identity_user = &none;
  ASSERT_EQ(e.go(cr12({kEcdsaSign}, {0x0807})), GTLS_OK) << result_name(e.result);
  ASSERT_EQ(none.calls, 1);
  EXPECT_FALSE(none.had_authorities);
  EXPECT_EQ(none.fit[0] & GTLS_FIT_HINTED, 0u);
}

TEST(ClientAuth12Client, TheIdentityAHintedCaIssuedIsPreferred) {
  ClientCa first("first", 11);
  ClientCa second("second", 21);
  std::unique_ptr<Cred> a = first.leaf();
  std::unique_ptr<Cred> b = second.leaf();
  for (int hint = 0; hint < 2; hint++) {
    SCOPED_TRACE(hint);
    ClientRun12 r;
    r.identities({a.get(), b.get()});
    std::vector<Bytes> names;
    if (hint) names.push_back(second.root_name());
    ASSERT_EQ(r.go(cr12({kEcdsaSign}, {0x0807}, names)), GTLS_OK) << result_name(r.result);
    size_t id = 99;
    EXPECT_EQ(status_of(r.c.conn, &id), GTLS_CLIENT_AUTH_AUTHENTICATED);
    EXPECT_EQ(id, hint ? 1u : 0u);
    EXPECT_EQ(chain_of(r.s->client_cert_msg), hint ? b->chain : a->chain);
  }
}

TEST(ClientAuth12Client, ARequestSharesTheServerHelloDonesRecordOrHasItsOwn) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  for (bool separate : {false, true}) {
    SCOPED_TRACE(separate);
    ClientRun12 r;
    r.o.separate_records = separate;
    r.identities({cred.get()});
    ASSERT_EQ(r.go(cr12({kEcdsaSign}, {0x0807})), GTLS_OK) << result_name(r.result);
    EXPECT_TRUE(r.s->client_cv_ok);
  }
}

TEST(ClientAuth12Client, ASecondRequestOrOneBeforeTheServerKeyExchangeIsUnexpected) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  for (int which = 0; which < 2; which++) {
    SCOPED_TRACE(which == 0 ? "twice" : "in place of the ServerKeyExchange");
    ClientRun12 r;
    r.identities({cred.get()});
    const Bytes body = cr12({kEcdsaSign}, {0x0807});
    if (which == 0) {
      r.o.cert_request_twice = true;
    } else {
      r.o.cert_request = false;
      r.o.mut_ske = [body](Bytes & m) { m = SimServer::wrap(GTLS_HS_CERTIFICATE_REQUEST, body); };
    }
    EXPECT_EQ(r.go(body), GTLS_ERR_PROTOCOL);
    EXPECT_EQ(gtls_conn_alert(r.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
    EXPECT_EQ(r.c.conn->raw.held, 0);
  }
}

/* -------------------------------------- the bytes kept for the signature */

TEST(ClientAuth12Buffer, TheClientHoldsTheBytesOnlyWhileItMayStillSign) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  std::unique_ptr<Cred> rsa = file_cred("rsa");
  {
    SCOPED_TRACE("held from the hello, kept through a request it answers, gone at the ServerHelloDone");
    ClientRun12 r;
    r.identities({cred.get()});
    std::vector<Record12> recs = r.start_separate(cr12({kEcdsaSign}, {0x0807}));
    EXPECT_EQ(r.c.conn->raw.held, 1);
    EXPECT_EQ(r.c.conn->raw.buf.max,
        r.c.limits.max_handshake_total + 2u * r.c.limits.max_output_bytes) << "the cap";
    ASSERT_EQ(recs.size(), 5u);
    for (size_t i = 0; i < recs.size(); i++) {
      ASSERT_EQ(r.c.feed(plain_record(recs[i].type, recs[i].version, recs[i].body)), GTLS_OK);
      EXPECT_EQ(r.c.conn->raw.held, i + 1 < recs.size() ? 1 : 0) << i;
    }
  }
  {
    SCOPED_TRACE("dropped at a request it will not answer with a chain");
    ClientRun12 r;
    r.identities({rsa.get()});
    std::vector<Record12> recs = r.start_separate(cr12({kEcdsaSign}, {0x0807}));
    ASSERT_EQ(recs.size(), 5u);
    for (size_t i = 0; i < 4; i++) {
      ASSERT_EQ(r.c.feed(plain_record(recs[i].type, recs[i].version, recs[i].body)), GTLS_OK);
    }
    EXPECT_EQ(gtls_conn_state(r.c.conn), GTLS_STATE_WAIT_SHD);
    EXPECT_EQ(r.c.conn->raw.held, 0);
  }
  {
    SCOPED_TRACE("dropped at a ServerHelloDone with no request");
    ClientRun12 r;
    r.o.cert_request = false;
    r.identities({cred.get()});
    std::vector<Record12> recs = r.start_separate(Bytes());
    ASSERT_EQ(recs.size(), 4u);
    for (size_t i = 0; i < 3; i++) {
      ASSERT_EQ(r.c.feed(plain_record(recs[i].type, recs[i].version, recs[i].body)), GTLS_OK);
    }
    EXPECT_EQ(r.c.conn->raw.held, 1);
    ASSERT_EQ(r.c.feed(plain_record(recs[3].type, recs[3].version, recs[3].body)), GTLS_OK);
    EXPECT_EQ(r.c.conn->raw.held, 0);
  }
  {
    SCOPED_TRACE("never held without an identity, or without 1.2");
    ClientRun12 r;
    EXPECT_EQ(r.c.build(), GTLS_OK);
    EXPECT_EQ(gtls_conn_start(r.c.conn), GTLS_OK);
    EXPECT_EQ(r.c.conn->raw.held, 0);
    std::unique_ptr<Cred> server = ed_cred();
    Mtls<Pair> m(GTLS_CLIENT_AUTH_NONE, {});
    m.identities({cred.get()});
    ASSERT_EQ(m.p.build(), GTLS_OK);
    EXPECT_EQ(m.p.c.conn->raw.held, 0) << "a 1.3-only client signs no 1.2 CertificateVerify";
  }
  {
    SCOPED_TRACE("dropped at a 1.3 ServerHello");
    Mtls12 m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13,
        GTLS_VERSION_TLS13);
    m.identities({cred.get()});
    ASSERT_EQ(m.p.build(), GTLS_OK);
    EXPECT_EQ(m.p.c.conn->raw.held, 1);
    m.p.carry(m.p.c, m.p.s, 0);
    m.p.carry(m.p.s, m.p.c, 0);
    EXPECT_EQ(gtls_conn_version(m.p.c.conn), 0x0304);
    EXPECT_EQ(m.p.c.conn->raw.held, 0);
    m.p.run();
    EXPECT_TRUE(m.p.connected()) << m.why();
  }
  {
    SCOPED_TRACE("dropped at a 1.3 HelloRetryRequest");
    Mtls12 m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13,
        GTLS_VERSION_TLS13);
    const GTLS_Group p256 = GTLS_GROUP_SECP256R1;
    m.p.scfg.groups = &p256;
    m.p.scfg.group_count = 1;
    m.identities({cred.get()});
    ASSERT_EQ(m.p.build(), GTLS_OK);
    m.p.carry(m.p.c, m.p.s, 0);
    m.p.carry(m.p.s, m.p.c, 0);
    EXPECT_EQ(gtls_conn_state(m.p.c.conn), GTLS_STATE_WAIT_SH2);
    EXPECT_EQ(m.p.c.conn->raw.held, 0);
    m.p.run();
    EXPECT_TRUE(m.p.connected()) << m.why();
  }
}

TEST(ClientAuth12Buffer, AResumedHandshakeDropsTheBytesAtTheServerHello) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  /* A session from a declined handshake under request, resumed by a client
   * that now has an identity. */
  Mtls12 m(GTLS_CLIENT_AUTH_REQUEST, {ca.root});
  m.p.keys = {tkey(1)};
  ASSERT_EQ(m.go(), GTLS_OK);
  ASSERT_TRUE(m.p.connected()) << m.why();
  GTLS_Session * session = nullptr;
  ASSERT_EQ(gtls_conn_session(m.p.c.conn, 0, &session), GTLS_OK);
  Mtls12 n(GTLS_CLIENT_AUTH_REQUEST, {ca.root});
  n.p.keys = m.p.keys;
  n.identities({cred.get()});
  n.p.offer = session;
  ASSERT_EQ(n.p.build(), GTLS_OK);
  EXPECT_EQ(n.p.c.conn->raw.held, 1);
  EXPECT_EQ(n.p.s.conn->raw.held, 0);
  n.p.carry(n.p.c, n.p.s, 0);
  EXPECT_EQ(n.p.s.conn->raw.held, 0) << "a server resuming asks for nothing";
  n.p.carry(n.p.s, n.p.c, 0);
  EXPECT_EQ(n.p.c.conn->raw.held, 0);
  n.p.run();
  ASSERT_TRUE(n.p.connected()) << n.why();
  EXPECT_EQ(gtls_conn_resumed(n.p.c.conn), 1);
  EXPECT_EQ(status_of(n.p.s.conn), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  EXPECT_EQ(status_of(n.p.c.conn), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  gtls_session_free(session);
}

TEST(ClientAuth12Buffer, TheServerHoldsTheBytesOnlyWhileItMayStillCheck) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  for (int which = 0; which < 3; which++) {
    SCOPED_TRACE(which == 0 ? "a chain" : (which == 1 ? "an empty Certificate" : "mode none"));
    ServerRun12 r(which == 2 ? GTLS_CLIENT_AUTH_NONE : GTLS_CLIENT_AUTH_REQUEST, {ca.root});
    if (which == 2) {
      r.srv.cfg.trust = nullptr;
    }
    r.opts.chain = which == 0 ? cred->chain : std::vector<Bytes>();
    r.opts.key = cred->key;
    Bytes reply = r.reply();
    ASSERT_FALSE(reply.empty());
    if (which == 2) {
      EXPECT_EQ(r.srv.conn->raw.held, 0) << "it asks for nothing";
      continue;
    }
    EXPECT_EQ(r.srv.conn->raw.held, 1);
    EXPECT_EQ(r.srv.conn->raw.buf.max, r.srv.limits.max_handshake_total + 2u * r.srv.limits.max_output_bytes);
    /* What was negotiated reads as it does in any other state after the
     * ServerHello, while it waits for the client's Certificate and (below)
     * its CertificateVerify. */
    auto negotiated = [&r](GTLS_State want) {
      EXPECT_EQ(gtls_conn_state(r.srv.conn), want);
      EXPECT_EQ(gtls_conn_suite(r.srv.conn), 0xC02Bu);
      EXPECT_NE(gtls_conn_group(r.srv.conn), GTLS_GROUP_NONE);
      size_t index = 99;
      EXPECT_EQ(gtls_conn_identity(r.srv.conn, &index), GTLS_OK);
      EXPECT_EQ(index, 0u);
    };
    negotiated(GTLS_STATE_S_WAIT_CERT12);
    std::vector<Record12> recs = split_records(reply);
    /* Certificate, ClientKeyExchange, [CertificateVerify,] ChangeCipherSpec, Finished */
    ASSERT_EQ(r.srv.feed(plain_record(recs[0].type, recs[0].version, recs[0].body)), GTLS_OK);
    EXPECT_EQ(r.srv.conn->raw.held, which == 0 ? 1 : 0) << "after the Certificate";
    ASSERT_EQ(r.srv.feed(plain_record(recs[1].type, recs[1].version, recs[1].body)), GTLS_OK);
    EXPECT_EQ(r.srv.conn->raw.held, which == 0 ? 1 : 0) << "after the ClientKeyExchange";
    if (which == 0) {
      negotiated(GTLS_STATE_S_WAIT_CV12);
    }
    if (which == 0) {
      ASSERT_EQ(r.srv.feed(plain_record(recs[2].type, recs[2].version, recs[2].body)), GTLS_OK);
      EXPECT_EQ(r.srv.conn->raw.held, 0) << "after the CertificateVerify";
    }
  }
  {
    SCOPED_TRACE("a dual server that settles on 1.3");
    Mtls12 m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root}, GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13,
        GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13);
    m.identities({cred.get()});
    ASSERT_EQ(m.go(), GTLS_OK);
    ASSERT_TRUE(m.p.connected()) << m.why();
    EXPECT_EQ(gtls_conn_version(m.p.s.conn), 0x0304);
    EXPECT_EQ(m.p.s.conn->raw.held, 0);
    EXPECT_EQ(m.p.c.conn->raw.held, 0);
  }
}

namespace {

/** The smallest capacity the held bytes grow to that holds @p n of them (256, then doubled). */
size_t held_cap(size_t n) {
  size_t cap = 256;
  while (cap < n) {
    cap *= 2;
  }
  return cap;
}

Bytes take_out(GTLS_Conn * c) {
  Bytes b = stream_out(c);
  EXPECT_EQ(gtls_conn_stream_consume(c, b.size()), GTLS_OK);
  return b;
}

GTLS_Result give_in(GTLS_Conn * c, const Bytes & b, int64_t now) {
  size_t used = 0;
  return gtls_conn_stream_feed(c, b.data(), b.size(), now, &used);
}

/** The handshake messages of plaintext records. */
std::vector<Bytes> msgs_of(const Bytes & wire) {
  Bytes hs;
  for (const Record12 & r : split_records(wire)) {
    EXPECT_EQ(r.type, GTLS_CT_HANDSHAKE);
    hs.insert(hs.end(), r.body.begin(), r.body.end());
  }
  return split_msgs(hs);
}

/** The handshake messages of the plaintext records that open @p wire, up to its first other record. */
std::vector<Bytes> handshake_msgs_of(const Bytes & wire) {
  Bytes hs;
  for (const Record12 & r : split_records(wire)) {
    if (r.type != GTLS_CT_HANDSHAKE) {
      break;
    }
    hs.insert(hs.end(), r.body.begin(), r.body.end());
  }
  return split_msgs(hs);
}

/** The one ALPN name the server of Raw12 takes, of the longest length a name has. */
const std::string kRawProtocol(255, 'z');

/**
 * A real TLS 1.2 pair whose client offers ALPN names that add @p extra
 * bytes to its ClientHello: kRawProtocol, which the server takes and so
 * names in its ServerHello, then names the server does not take, which
 * lengthen only the ClientHello (@p extra is at least 262, the extension
 * and kRawProtocol, and not 263, which no name fills). The client has an
 * identity when @p id.
 */
struct Raw12 {
  std::vector<std::string> names;
  Mtls12 m;
  Raw12(GTLS_ClientAuthMode mode, const ClientCa & ca, const Cred * id, size_t extra,
      const GTLS_Allocator * allocator = nullptr)
      : m(mode, {ca.root}) {
    if (id != nullptr) {
      m.identities({id});
    }
    EXPECT_GE(extra, 262u);
    EXPECT_NE(extra, 263u);
    names.push_back(kRawProtocol);
    /* The rest of the list: the extension's type and length, the list's length, and kRawProtocol. */
    size_t list = extra - 6u - 256u;
    while (list > 256u) {
      size_t take = list - 256u >= 2u ? 255u : 254u;
      names.push_back(std::string(take, 'a'));
      list -= take + 1u;
    }
    if (list != 0) {
      names.push_back(std::string(list - 1u, 'a'));
    }
    for (const std::string & n : names) {
      m.p.calpn.push_back(n.c_str());
    }
    m.p.salpn = {kRawProtocol.c_str()};
    m.p.allocator = allocator;
  }
};

}  // namespace

TEST(ClientAuth12Buffer, AGrowthOfTheHeldBytesThatFailsAtEachMessageFailsThatEnd) {
  /* Each end appends every handshake message to the bytes it holds for the
   * CertificateVerify, and the block grows (256 bytes, then doubled) where
   * the messages happen to cross it. ALPN names the server does not take
   * lengthen only the ClientHello, which is held first, so they move where
   * the crossings fall; the one it takes, the longest a name can be, moves
   * the ServerHello along, which puts every crossing in reach. For each
   * message that can be the one to grow it, the held bytes are brought to
   * within that message of a capacity, and the one allocation of the next
   * capacity fails. That end fails for want of
   * memory with internal_error. The coverage run shows that each growth's
   * failure arm is executed by these cases. */
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> id = ca.leaf();
  struct Case {
    const char * what;
    bool server;      /* whose held bytes */
    unsigned type;    /* the message that grows them */
  };
  const Case cases[] = {
      {"the client's, at the ServerHello", false, GTLS_HS_SERVER_HELLO},
      {"the client's, at the ServerKeyExchange", false, GTLS_HS_SERVER_KEY_EXCHANGE},
      {"the client's, at the CertificateRequest", false, GTLS_HS_CERTIFICATE_REQUEST},
      {"the client's, at the ServerHelloDone", false, GTLS_HS_SERVER_HELLO_DONE},
      {"the server's, at its CertificateRequest", true, GTLS_HS_CERTIFICATE_REQUEST},
      {"the server's, at the client's empty Certificate", true, GTLS_HS_CERTIFICATE},
      {"the server's, at the client's ClientKeyExchange", true, GTLS_HS_CLIENT_KEY_EXCHANGE},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    /* The server's client's empty Certificate needs a client without an identity, under request. */
    const bool empty = k.server && k.type == GTLS_HS_CERTIFICATE;
    /* A message of the client's reply, which the server reads after its own flight. */
    const bool reply = k.server && k.type != GTLS_HS_CERTIFICATE_REQUEST;
    const GTLS_ClientAuthMode mode = empty ? GTLS_CLIENT_AUTH_REQUEST : GTLS_CLIENT_AUTH_REQUIRE;
    const Cred * who = empty ? nullptr : id.get();
    /* Where the message falls with an ALPN extension of @p extra bytes: the
     * ClientHello's length, the bytes held before the message, and its length. */
    auto measure = [&](size_t extra, size_t * hello_len, size_t * before, size_t * len) {
      Raw12 r(mode, ca, who, extra);
      ASSERT_EQ(r.m.p.build(), GTLS_OK);
      GTLS_Conn * c = r.m.p.c.conn;
      ASSERT_EQ(c->raw.held, who != nullptr ? 1 : 0);
      const Bytes hello = take_out(c);
      const std::vector<Bytes> ch = msgs_of(hello);
      ASSERT_EQ(ch.size(), 1u);
      ASSERT_EQ(give_in(r.m.p.s.conn, hello, r.m.p.now), GTLS_OK);
      const Bytes flight_wire = take_out(r.m.p.s.conn);
      const std::vector<Bytes> flight = msgs_of(flight_wire);
      ASSERT_EQ(flight.size(), 5u) << "ServerHello, Certificate, ServerKeyExchange, CertificateRequest, ServerHelloDone";
      size_t at = ch[0].size();
      *hello_len = at;
      *before = 0;
      *len = 0;
      std::vector<Bytes> msgs = flight;
      if (reply) {
        for (const Bytes & msg : flight) {
          at += msg.size();
        }
        EXPECT_EQ(r.m.p.s.conn->raw.buf.len, at) << "the server holds what it received and sent";
        ASSERT_EQ(give_in(c, flight_wire, r.m.p.now), GTLS_OK);
        msgs = handshake_msgs_of(take_out(c));
        ASSERT_GE(msgs.size(), 2u) << "Certificate, ClientKeyExchange";
      }
      for (const Bytes & msg : msgs) {
        if (msg[0] == k.type) {
          *before = at;
          *len = msg.size();
          return;
        }
        at += msg.size();
      }
      FAIL() << "the message is not in the flight";
    };
    /* A ClientHello of 256 to 511 bytes is padded to 512 (RFC 7685), so the
     * length an extension adds is read where there is no padding: past 512
     * the ClientHello is its unpadded length plus the extension. */
    const size_t probe = 600;
    size_t ch_probe = 0, before_probe = 0, len = 0;
    measure(probe, &ch_probe, &before_probe, &len);
    ASSERT_GT(len, 0u);
    ASSERT_GT(ch_probe, 516u) << "past the padding";
    const size_t unpadded = ch_probe - probe;          /* the ClientHello without the extension, unpadded */
    const size_t after_hello = before_probe - ch_probe; /* what is held between the hello and the message */
    /* The bytes before the message at cap - j, j < len, from a ClientHello past the padding. */
    size_t extra = 0, cap = 0, before = 0;
    for (size_t c = 512; extra == 0 && c <= 8192u; c *= 2) {
      for (size_t j = 0; j < len && extra == 0; j++) {
        const size_t want = c - j;
        if (want < after_hello + 513u || want - after_hello < unpadded + 262u ||
            want - after_hello - unpadded > 1030u || want - after_hello - unpadded == 263u) {
          continue;
        }
        const size_t e = want - after_hello - unpadded;
        size_t ch = 0, got = 0, l = 0;
        measure(e, &ch, &got, &l);
        if (got == want && l == len) {
          extra = e;
          cap = c;
          before = got;
        }
      }
    }
    ASSERT_NE(extra, 0u) << "no ALPN extension brings the held bytes to a capacity before the message (hello " << unpadded << ", then " << after_hello << ", message " << len << ")";
    ASSERT_LE(before, cap);
    ASSERT_GT(before + len, cap);
    TestAlloc alloc;
    {
      Raw12 r(mode, ca, who, extra, &alloc.a);
      ASSERT_EQ(r.m.p.build(), GTLS_OK);
      GTLS_Conn * c = r.m.p.c.conn;
      GTLS_Conn * s = r.m.p.s.conn;
      const Bytes hello = take_out(c);
      GTLS_Conn * failing = k.server ? s : c;
      if (k.server && !reply) {
        alloc.fail_size = held_cap(before + len);
        ASSERT_EQ(give_in(s, hello, r.m.p.now), GTLS_ERR_OOM);
        /* The flight was queued up to the ServerKeyExchange, and not the request. */
        const std::vector<Bytes> queued = split_msgs(Bytes(s->out[GTLS_EPOCH_INITIAL].data,
            s->out[GTLS_EPOCH_INITIAL].data + s->out[GTLS_EPOCH_INITIAL].len));
        ASSERT_FALSE(queued.empty());
        EXPECT_EQ(queued.back()[0], GTLS_HS_SERVER_KEY_EXCHANGE);
      } else {
        ASSERT_EQ(give_in(s, hello, r.m.p.now), GTLS_OK);
        const Bytes flight = take_out(s);
        if (reply) {
          ASSERT_EQ(give_in(c, flight, r.m.p.now), GTLS_OK);
          const Bytes answer = take_out(c);
          if (empty) {
            ASSERT_EQ(s->raw.buf.len, before);
            ASSERT_EQ(s->raw.buf.cap, cap) << "the server's held bytes are at the capacity computed";
          }
          alloc.fail_size = held_cap(before + len);
          EXPECT_EQ(give_in(s, answer, r.m.p.now), GTLS_ERR_OOM);
          EXPECT_EQ(status_of(s), GTLS_CLIENT_AUTH_NOT_REQUESTED) << "out of memory is no verdict on the client";
        } else {
          alloc.fail_size = held_cap(before + len);
          EXPECT_EQ(give_in(c, flight, r.m.p.now), GTLS_ERR_OOM);
          /* How far the client got: the server's chain is read after the ServerHello, the request
           * is recorded after its bytes are held. */
          EXPECT_EQ(c->peer != nullptr, k.type != GTLS_HS_SERVER_HELLO);
          EXPECT_EQ(c->cert_requested, k.type == GTLS_HS_SERVER_HELLO_DONE ? 1 : 0);
        }
      }
      EXPECT_EQ(alloc.fail_size_hits, 1) << "the growth was asked for";
      EXPECT_TRUE(gtls_conn_is_failed(failing));
      EXPECT_EQ(gtls_conn_failure(failing), GTLS_ERR_OOM);
      EXPECT_EQ(gtls_conn_alert(failing), GTLS_ALERT_INTERNAL_ERROR);
      EXPECT_EQ(failing->raw.held, 0) << "the held bytes are let go of";
      EXPECT_SCRATCH_WIPED(failing);
      EXPECT_TRUE(gtls_conn_secrets_are_wiped(failing));
    }
    EXPECT_EQ(alloc.live, 0);
  }
}

TEST(ClientAuth12Buffer, TheSignedBytesAreWipedWhenDropped) {
  /* Markers in the bytes both ends keep: an ALPN name in the ClientHello and
   * the middle of the client's leaf, in its Certificate. No block freed
   * while the connections live, or when they are freed, may hold either. */
  static const char kName[] = "ghoti-wipe-mtls12-marker-alpn-0123456789";
  const Bytes name(kName, kName + sizeof kName - 1u);
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  const Bytes & leaf = cred->chain[0];
  const Bytes leaf_mid(leaf.begin() + static_cast<std::ptrdiff_t>(leaf.size() / 2 - 24),
      leaf.begin() + static_cast<std::ptrdiff_t>(leaf.size() / 2 + 24));
  TestAlloc alloc;
  std::vector<Bytes> freed;
  {
    Mtls12 m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
    m.identities({cred.get()});
    m.p.calpn = {kName};
    m.p.salpn = {kName};
    m.p.allocator = &alloc.a;
    alloc.on_free = [&freed](const unsigned char * p, size_t n) { freed.emplace_back(p, p + n); };
    ASSERT_EQ(m.p.build(), GTLS_OK);
    /* The control: both ends hold the marker in the bytes they keep. */
    EXPECT_TRUE(holds(m.p.c.conn->raw.buf.data, m.p.c.conn->raw.buf.len, name));
    m.p.carry(m.p.c, m.p.s, 0);
    EXPECT_TRUE(holds(m.p.s.conn->raw.buf.data, m.p.s.conn->raw.buf.len, name));
    m.p.run();
    ASSERT_TRUE(m.p.connected()) << m.why();
    gtls_conn_free(m.p.c.conn);
    m.p.c.conn = nullptr;
    gtls_conn_free(m.p.s.conn);
    m.p.s.conn = nullptr;
    alloc.on_free = nullptr;
  }
  int found = 0;
  for (const Bytes & b : freed) {
    found += holds(b.data(), b.size(), name) ? 1 : 0;
    found += holds(b.data(), b.size(), leaf_mid) ? 1 : 0;
  }
  EXPECT_EQ(found, 0) << "a block was freed holding bytes the CertificateVerify signs";
  EXPECT_GT(freed.size(), 0u);
}

/* ----------------------------------------------------------------- tickets */

TEST(ClientAuth12Tickets, AnAuthenticatedClientGetsATicketThatCarriesItsIdentity) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  for (GTLS_ClientAuthMode mode : {GTLS_CLIENT_AUTH_REQUEST, GTLS_CLIENT_AUTH_REQUIRE}) {
    SCOPED_TRACE(mode);
    ServerRun12 r(mode, {ca.root});
    r.srv.keys = {tkey(1)};
    r.hello.extra.push_back(ext_of(GTLS_EXT_SESSION_TICKET, Bytes()));
    r.opts.chain = cred->chain;
    r.opts.key = cred->key;
    ASSERT_TRUE(r.go()) << result_name(r.result);
    EXPECT_EQ(status_of(r.srv.conn), GTLS_CLIENT_AUTH_AUTHENTICATED);
    EXPECT_EQ(r.srv.conn->ticket12_acked, 1) << "require acknowledges a ticket too";
    ASSERT_GT(r.cl->ticket_msg.size(), 10u + cred->chain[0].size())
        << "lifetime hint, length, and a ticket that holds the leaf";
    EXPECT_EQ(gtls_conn_ticket_withheld(r.srv.conn), 0);
    /* And a real client keeps a session that records it authenticated. */
    Mtls12 m(mode, {ca.root});
    m.p.keys = {tkey(1)};
    m.identities({cred.get()});
    ASSERT_EQ(m.go(), GTLS_OK);
    ASSERT_TRUE(m.p.connected()) << m.why();
    ASSERT_EQ(gtls_conn_session_count(m.p.c.conn), 1u);
    GTLS_Session * session = nullptr;
    ASSERT_EQ(gtls_conn_session(m.p.c.conn, 0, &session), GTLS_OK);
    GTLS_SessionInfo info;
    ASSERT_EQ(gtls_session_info(session, &info), GTLS_OK);
    EXPECT_EQ(info.client_authenticated, 1);
    gtls_session_free(session);
  }
}

TEST(ClientAuth12Tickets, RequirePassesOverATicketWithNoIdentityAndRequestResumesIt) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  /* A session a request-mode server issued to a client that declined. */
  Mtls12 m(GTLS_CLIENT_AUTH_REQUEST, {ca.root});
  m.p.keys = {tkey(1)};
  ASSERT_EQ(m.go(), GTLS_OK);
  ASSERT_TRUE(m.p.connected()) << m.why();
  ASSERT_EQ(gtls_conn_session_count(m.p.c.conn), 1u) << "declined: a ticket as ever";
  GTLS_Session * session = nullptr;
  ASSERT_EQ(gtls_conn_session(m.p.c.conn, 0, &session), GTLS_OK);
  GTLS_SessionInfo info;
  ASSERT_EQ(gtls_session_info(session, &info), GTLS_OK);
  EXPECT_EQ(info.client_authenticated, 0);

  /* Request: it resumes, with no request in the abbreviated handshake. */
  ASSERT_EQ(m.p.again(session), GTLS_OK);
  m.p.run();
  ASSERT_TRUE(m.p.connected()) << m.why();
  EXPECT_EQ(gtls_conn_resumed(m.p.s.conn), 1);
  EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  GTLS_PeerChain pc;
  ASSERT_EQ(gtls_conn_peer_chain(m.p.s.conn, &pc), GTLS_OK);
  EXPECT_EQ(pc.resumed, 1);
  EXPECT_EQ(pc.count, 0u);

  /* Require, the same keys: the ticket is passed over and the client
   * authenticates in a full handshake, which ends with a ticket that carries
   * its identity. */
  Mtls12 n(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
  n.p.keys = m.p.keys;
  n.identities({cred.get()});
  n.p.offer = session;
  ASSERT_EQ(n.go(), GTLS_OK);
  ASSERT_TRUE(n.p.connected()) << n.why();
  EXPECT_EQ(gtls_conn_resumed(n.p.s.conn), 0);
  EXPECT_EQ(n.p.s.conn->ticket12_acked, 1);
  EXPECT_EQ(status_of(n.p.s.conn), GTLS_CLIENT_AUTH_AUTHENTICATED);
  EXPECT_EQ(gtls_conn_session_count(n.p.c.conn), 1u);
  gtls_session_free(session);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
