/**
 * @file
 *
 * TLS 1.3 client authentication in the handshake, both roles (RFC 8446
 * sections 4.3.2, 4.4.2 and 4.4.3): a real client and a real server over the
 * record stream and over the message interface, for each kind of client key;
 * the server's checks of a client's flight, each with its result and alert;
 * the client's choice of identity against a scripted server's
 * CertificateRequest; the context's refusals; the tickets around an
 * authenticated client; and what the accessors report.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "clientauth.h"

#include <functional>
#include <memory>

using namespace gtlstest;

namespace {

/**
 * Carry a message pair as MessagePair::run does, but hand each of the
 * client's handshake-epoch messages to @p edit just before the server is fed
 * it (an emptied message is dropped). @p server is the server's connection,
 * whose transcript at that moment holds everything before the message. With
 * @p client_side false, the server's messages are edited instead, and the
 * connection passed is the client's.
 */
using Edit = std::function<void(size_t index, Bytes & msg, GTLS_Conn * server)>;

void run_edited(MessagePair & p, const Edit & edit, bool client_side = true) {
  for (int round = 0; round < 50; round++) {
    size_t moved = 0;
    for (int dir = 0; dir < 2; dir++) {
      Endpoint & from = dir == 0 ? p.c : p.s;
      Endpoint & to = dir == 0 ? p.s : p.c;
      for (int e = 0; e < GTLS_EPOCH_COUNT; e++) {
        const GTLS_Epoch ep = static_cast<GTLS_Epoch>(e);
        Bytes b = MessagePair::pending(from, ep);
        moved += b.size();
        if (b.empty()) {
          continue;
        }
        const bool edited = dir == (client_side ? 0 : 1) && ep == GTLS_EPOCH_HANDSHAKE;
        std::vector<Bytes> msgs = edited ? split_msgs(b) : std::vector<Bytes>{b};
        for (size_t i = 0; i < msgs.size(); i++) {
          if (edited) {
            edit(i, msgs[i], to.conn);
          }
          if (msgs[i].empty()) {
            continue;
          }
          GTLS_Result r = gtls_conn_feed(to.conn, ep, msgs[i].data(), msgs[i].size(), p.now);
          EXPECT_SCRATCH_WIPED(to.conn);
          if (r != GTLS_OK) {
            if (to.feed_result == GTLS_OK) {
              to.feed_result = r;
            }
            break;
          }
        }
      }
    }
    if (moved == 0) {
      return;
    }
  }
  ADD_FAILURE() << "the message pair did not settle";
}

/**
 * A CertificateVerify signed by @p key under @p scheme over the server's
 * transcript as it stands, under the client's context string (or, with
 * @p server_label, the server's), the hash's first byte flipped when
 * @p flip.
 */
Bytes resign(GTLS_Conn * server, const GCERT_Key * key, unsigned scheme, bool server_label = false,
    bool flip = false) {
  const GTLS_Hash hash = gtls_suite_hash(static_cast<uint32_t>(server->suite));
  const size_t hlen = gtls_hash_len(hash);
  unsigned char th[GTLS_HASH_MAX];
  EXPECT_EQ(gtls_transcript_snapshot(&server->sec.transcript, hash, th), GTLS_OK);
  if (flip) {
    th[0] ^= 1;
  }
  unsigned char content[GTLS_CV_CONTENT_MAX];
  size_t n = gtls_cv_content(server_label ? 1 : 0, th, hlen, content);
  unsigned char sig[GCERT_SIG_MAX];
  size_t sig_len = 0;
  EXPECT_EQ(gcert_key_sign(key, static_cast<GCERT_SigScheme>(scheme), content, n, sig,
                sizeof sig, &sig_len), GCERT_OK);
  Bytes body;
  put16(body, scheme);
  put16(body, static_cast<unsigned>(sig_len));
  body.insert(body.end(), sig, sig + sig_len);
  return SimServer::wrap(GTLS_HS_CERTIFICATE_VERIFY, body);
}

/** A TLS 1.3 Certificate: @p context, the chain, each entry with @p entry_ext as its extensions. */
Bytes certificate_msg(const Bytes & context, const std::vector<Bytes> & chain,
    const Bytes & entry_ext = Bytes()) {
  Bytes entries;
  for (const Bytes & c : chain) {
    SimServer::put24(entries, static_cast<unsigned>(c.size()));
    entries.insert(entries.end(), c.begin(), c.end());
    put16(entries, static_cast<unsigned>(entry_ext.size()));
    entries.insert(entries.end(), entry_ext.begin(), entry_ext.end());
  }
  Bytes body = lp8(context);
  SimServer::put24(body, static_cast<unsigned>(entries.size()));
  body.insert(body.end(), entries.begin(), entries.end());
  return SimServer::wrap(GTLS_HS_CERTIFICATE, body);
}

/* ------------------------------------------------- CertificateRequest bytes */

Bytes cr_msg(const std::vector<Bytes> & exts, const Bytes & context = Bytes()) {
  Bytes body = lp8(context);
  Bytes blk = SimServer::ext_block(exts);
  body.insert(body.end(), blk.begin(), blk.end());
  return SimServer::wrap(GTLS_HS_CERTIFICATE_REQUEST, body);
}

Bytes schemes_ext(unsigned type, const std::vector<unsigned> & schemes) {
  Bytes l;
  for (unsigned s : schemes) {
    put16(l, s);
  }
  return ext_of(type, lp16(l));
}

Bytes sigs(const std::vector<unsigned> & s) { return schemes_ext(GTLS_EXT_SIGNATURE_ALGORITHMS, s); }
Bytes sigs_cert(const std::vector<unsigned> & s) { return schemes_ext(GTLS_EXT_SIGNATURE_ALGORITHMS_CERT, s); }

Bytes authorities(const std::vector<Bytes> & names) {
  Bytes l;
  for (const Bytes & n : names) {
    Bytes e = lp16(n);
    l.insert(l.end(), e.begin(), e.end());
  }
  return ext_of(GTLS_EXT_CERTIFICATE_AUTHORITIES, lp16(l));
}

/** oid_filters: each OID as sent (a DER OID, tag and length included), and its values. */
Bytes filters(const std::vector<std::pair<Bytes, Bytes>> & f) {
  Bytes l;
  for (const auto & e : f) {
    Bytes a = lp8(e.first);
    Bytes b = lp16(e.second);
    l.insert(l.end(), a.begin(), a.end());
    l.insert(l.end(), b.begin(), b.end());
  }
  return ext_of(GTLS_EXT_OID_FILTERS, lp16(l));
}

const Bytes kKuOid = {0x06, 0x03, 0x55, 0x1d, 0x0f};
const Bytes kEkuOid = {0x06, 0x03, 0x55, 0x1d, 0x25};
const Bytes kClientAuthOid = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02};
const Bytes kServerAuthOid = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01};

/** A real client (with the identities @p ids give it) against a scripted server sending @p cr. */
struct ClientRun {
  World w;
  ClientCa ca{"client", 11};
  std::unique_ptr<Cred> cred = ca.leaf();
  ClientIds ids;
  SimOptions o;
  std::unique_ptr<SimServer> s;
  GTLS_Result result = GTLS_OK;
  std::vector<Bytes> answer;   /* what the client sent after the server's Finished */

  ClientRun() { o = w.server_options(); }

  void go(const Bytes & cr) {
    w.build();
    o.cert_request = cr;
    s.reset(new SimServer(o));
    result = w.run(*s);
    if (result == GTLS_OK) {
      answer = split_msgs(w.out(GTLS_EPOCH_HANDSHAKE));
    }
  }
};

/** The certificates and context of a TLS 1.3 Certificate message. */
GTLS_CertificateMsg parse_cert(const Bytes & m) {
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  GTLS_CertificateMsg cert;
  std::memset(&cert, 0, sizeof cert);
  EXPECT_EQ(m[0], GTLS_HS_CERTIFICATE);
  EXPECT_EQ(gtls_msg_parse_certificate(m.data() + 4, m.size() - 4, &lim, &cert), GTLS_OK);
  return cert;
}

}  // namespace

/* ------------------------------------------------------------ real pairs */

template <class P>
void each_key_kind() {
  const char * kinds[] = {"rsa", "p256", "p384", "ed", "mldsa44", "mldsa65", "mldsa87", "mem"};
  ClientCa ca("client", 11);
  for (const char * kind : kinds) {
    SCOPED_TRACE(kind);
    std::unique_ptr<Cred> cred = std::string(kind) == "mem" ? ca.leaf() : file_cred(kind);
    Mtls<P> m(GTLS_CLIENT_AUTH_REQUIRE, {cred->root});
    /* The shorthand for the files' one-certificate chains, the list for the other. */
    if (std::string(kind) == "mem") {
      m.identities({cred.get()});
    } else {
      m.shorthand(*cred);
    }
    ASSERT_EQ(m.go(), GTLS_OK);
    ASSERT_TRUE(m.p.connected()) << m.why();
    size_t id = 99;
    EXPECT_EQ(status_of(m.p.s.conn, &id), GTLS_CLIENT_AUTH_AUTHENTICATED);
    EXPECT_EQ(id, GTLS_NO_IDENTITY) << "a server reports no index of its own";
    EXPECT_EQ(status_of(m.p.c.conn, &id), GTLS_CLIENT_AUTH_AUTHENTICATED);
    EXPECT_EQ(id, 0u);
    EXPECT_EQ(peer_leaf(m.p.s.conn), cred->chain[0]) << "the server reports the client's leaf";
    GTLS_PeerChain pc;
    ASSERT_EQ(gtls_conn_peer_chain(m.p.s.conn, &pc), GTLS_OK);
    ASSERT_EQ(pc.count, cred->chain.size());
    for (size_t i = 0; i < pc.count; i++) {
      EXPECT_EQ(Bytes(pc.der[i], pc.der[i] + pc.der_len[i]), cred->chain[i]);
    }
    EXPECT_EQ(pc.path_count, cred->chain.size());
    for (size_t i = 0; i < pc.path_count; i++) {
      EXPECT_EQ(pc.path[i], i);
    }
    EXPECT_EQ(pc.anchor, 0u);
    EXPECT_EQ(pc.resumed, 0);
    /* And the client's view of the server's chain, through the same call. */
    ASSERT_EQ(gtls_conn_peer_chain(m.p.c.conn, &pc), GTLS_OK);
    EXPECT_EQ(pc.count, 2u);
    EXPECT_EQ(pc.path_count, 2u);
    /* Both ends derived the same resumption secret, which runs through the
     * client's Certificate and CertificateVerify. */
    EXPECT_EQ(Bytes(m.p.c.conn->sec.schedule.res, m.p.c.conn->sec.schedule.res + m.p.c.conn->sec.schedule.hlen),
        Bytes(m.p.s.conn->sec.schedule.res, m.p.s.conn->sec.schedule.res + m.p.s.conn->sec.schedule.hlen));
  }
}

TEST(ClientAuth, EachKindOfClientKeyAuthenticatesOverTheStream) { each_key_kind<Pair>(); }
TEST(ClientAuth, EachKindOfClientKeyAuthenticatesOverTheMessageInterface) { each_key_kind<MessagePair>(); }

TEST(ClientAuth, DataFlowsBothWaysAfterAuthenticationInPiecesOfAnySize) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  for (size_t chunk : {static_cast<size_t>(0), static_cast<size_t>(1), static_cast<size_t>(7)}) {
    Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
    m.identities({cred.get()});
    ASSERT_EQ(m.go(chunk), GTLS_OK);
    ASSERT_TRUE(m.p.connected()) << m.why();
    const Bytes up = pattern(3000, 3);
    const Bytes down = pattern(5000, 4);
    m.p.send_all(m.p.c, m.p.s, up, chunk);
    m.p.send_all(m.p.s, m.p.c, down, chunk);
    m.p.run(chunk);
    EXPECT_EQ(m.p.s.got, up);
    EXPECT_EQ(m.p.c.got, down);
  }
}

template <class P>
void request_declined() {
  /* No identity: an empty Certificate, and request mode goes on. */
  ClientCa ca("client", 11);
  Mtls<P> m(GTLS_CLIENT_AUTH_REQUEST, {ca.root});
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
  EXPECT_EQ(pc.path_count, 0u);
}

TEST(ClientAuth, RequestModeGoesOnWithoutACertificateOverTheStream) { request_declined<Pair>(); }
TEST(ClientAuth, RequestModeGoesOnWithoutACertificateOverTheMessageInterface) { request_declined<MessagePair>(); }

TEST(ClientAuth, ModeNoneSendsNoRequestAndAClientWithAnIdentitySendsNothing) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  std::unique_ptr<Cred> server = ed_cred();
  Pair p(*server);
  ClientIds ids;
  ids.list(p.ccfg, {cred.get()});
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  EXPECT_EQ(status_of(p.s.conn), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  EXPECT_EQ(status_of(p.c.conn), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  EXPECT_TRUE(peer_leaf(p.s.conn).empty());
  EXPECT_EQ(p.c.conn->cert_requested, 0);
}

TEST(ClientAuth, RequireModeRefusesAnEmptyCertificateAndTheClientLearnsItLate) {
  ClientCa ca("client", 11);
  Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
  ASSERT_EQ(m.p.build(), GTLS_OK);
  /* Carried a flight at a time, so the client can be seen connected before
   * the server's verdict arrives (RFC 8446 section 4.4.2.4). */
  for (int i = 0; i < 10 && !gtls_conn_is_failed(m.p.s.conn); i++) {
    m.p.carry(m.p.c, m.p.s, 0);
    if (!gtls_conn_is_failed(m.p.s.conn)) {
      m.p.carry(m.p.s, m.p.c, 0);
    }
  }
  ASSERT_TRUE(gtls_conn_is_failed(m.p.s.conn));
  EXPECT_EQ(gtls_conn_failure(m.p.s.conn), GTLS_ERR_CERT_REQUIRED);
  EXPECT_EQ(gtls_conn_alert(m.p.s.conn), GTLS_ALERT_CERTIFICATE_REQUIRED);
  EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_REFUSED);
  EXPECT_TRUE(gtls_conn_is_connected(m.p.c.conn)) << "connected once its Finished is sent";
  EXPECT_EQ(status_of(m.p.c.conn), GTLS_CLIENT_AUTH_DECLINED_NONE_CONFIGURED);
  m.p.carry(m.p.s, m.p.c, 0);
  EXPECT_TRUE(gtls_conn_is_failed(m.p.c.conn));
  EXPECT_EQ(gtls_conn_failure(m.p.c.conn), GTLS_ERR_ALERT);
  EXPECT_EQ(gtls_conn_peer_alert(m.p.c.conn), GTLS_ALERT_CERTIFICATE_REQUIRED);
}

TEST(ClientAuth, RequireModeRefusesAnEmptyCertificateOverTheMessageInterface) {
  ClientCa ca("client", 11);
  Mtls<MessagePair> m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
  ASSERT_EQ(m.go(), GTLS_OK);
  EXPECT_EQ(gtls_conn_failure(m.p.s.conn), GTLS_ERR_CERT_REQUIRED);
  EXPECT_EQ(gtls_conn_alert(m.p.s.conn), GTLS_ALERT_CERTIFICATE_REQUIRED);
  /* The message interface carries no alert: QUIC reports it in its own frame. */
  EXPECT_TRUE(gtls_conn_is_connected(m.p.c.conn));
}

TEST(ClientAuth, AClientWhoseKeyFitsNoSchemeDeclinesAndIsNotAborted) {
  /* The server takes Ed25519 only; the client's key is P-256. */
  std::unique_ptr<Cred> cred = file_cred("p256");
  const GCERT_SigScheme ed[] = {GCERT_SIG_ED25519};
  for (GTLS_ClientAuthMode mode : {GTLS_CLIENT_AUTH_REQUEST, GTLS_CLIENT_AUTH_REQUIRE}) {
    Mtls<Pair> m(mode, {cred->root});
    m.p.scfg.sig_algs = ed;
    m.p.scfg.sig_alg_count = 1;
    m.shorthand(*cred);
    ASSERT_EQ(m.go(), GTLS_OK);
    EXPECT_EQ(status_of(m.p.c.conn), GTLS_CLIENT_AUTH_DECLINED_NONE_FITTED);
    if (mode == GTLS_CLIENT_AUTH_REQUEST) {
      EXPECT_TRUE(m.p.connected()) << m.why();
      EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_DECLINED);
    } else {
      EXPECT_EQ(gtls_conn_failure(m.p.s.conn), GTLS_ERR_CERT_REQUIRED);
      EXPECT_EQ(gtls_conn_peer_alert(m.p.c.conn), GTLS_ALERT_CERTIFICATE_REQUIRED);
    }
  }
}

TEST(ClientAuth, AClientWhoseChainIsSignedOutsideSignatureAlgorithmsCertDeclines) {
  /* signature_algorithms_cert names ECDSA only; the chain is Ed25519-signed. */
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  const GCERT_SigScheme ecdsa[] = {GCERT_SIG_ECDSA_P256_SHA256};
  Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUEST, {ca.root});
  m.p.scfg.sig_algs_cert = ecdsa;
  m.p.scfg.sig_alg_cert_count = 1;
  m.identities({cred.get()});
  ASSERT_EQ(m.go(), GTLS_OK);
  ASSERT_TRUE(m.p.connected()) << m.why();
  EXPECT_EQ(status_of(m.p.c.conn), GTLS_CLIENT_AUTH_DECLINED_NONE_FITTED);
  EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_DECLINED);
}

/* ------------------------------------------- the server refuses a chain */

struct Refusal {
  const char * what;
  std::function<std::unique_ptr<Cred>(const ClientCa &)> make;
  GTLS_Result result;
  unsigned alert;
};

TEST(ClientAuthRefused, EachChainCheckHasItsResultAndAlertInEitherInterface) {
  ClientCa ca("client", 11);
  ClientCa other("other", 21);
  const std::vector<Refusal> cases = {
      {"a serverAuth-only leaf", [](const ClientCa & c) {
         return c.leaf([](CertSpec & l) { l.eku_client = false; l.eku_server = true; });
       }, GTLS_ERR_CERT_PURPOSE, GTLS_ALERT_UNSUPPORTED_CERTIFICATE},
      {"a keyUsage without digitalSignature", [](const ClientCa & c) {
         return c.leaf([](CertSpec & l) { l.key_usage = Bytes{0x02, 0x04}; });
       }, GTLS_ERR_CERT_PURPOSE, GTLS_ALERT_UNSUPPORTED_CERTIFICATE},
      {"expired", [](const ClientCa & c) {
         return c.leaf([](CertSpec & l) { l.not_before = kNow - 60 * kDay; l.not_after = kNow - kDay; });
       }, GTLS_ERR_CERT_EXPIRED, GTLS_ALERT_CERTIFICATE_EXPIRED},
      {"not yet valid", [](const ClientCa & c) {
         return c.leaf([](CertSpec & l) { l.not_before = kNow + kDay; l.not_after = kNow + 60 * kDay; });
       }, GTLS_ERR_CERT_NOT_YET_VALID, GTLS_ALERT_CERTIFICATE_EXPIRED},
      {"an unknown CA", [&other](const ClientCa &) { return other.leaf(); },
       GTLS_ERR_CERT_ISSUER, GTLS_ALERT_UNKNOWN_CA},
      {"a bad signature on the leaf", [](const ClientCa & c) {
         return c.leaf([](CertSpec & l) { l.corrupt_signature = true; });
       }, GTLS_ERR_CERT_INVALID, GTLS_ALERT_BAD_CERTIFICATE},
  };
  for (int iface = 0; iface < 2; iface++) {
    for (const Refusal & k : cases) {
      SCOPED_TRACE(std::string(k.what) + (iface == 0 ? " (stream)" : " (messages)"));
      std::unique_ptr<Cred> cred = k.make(ca);
      GTLS_Conn * server = nullptr;
      GTLS_Conn * client = nullptr;
      std::unique_ptr<Mtls<Pair>> sp;
      std::unique_ptr<Mtls<MessagePair>> mp;
      if (iface == 0) {
        sp.reset(new Mtls<Pair>(GTLS_CLIENT_AUTH_REQUEST, {ca.root}));
        sp->identities({cred.get()});
        ASSERT_EQ(sp->go(), GTLS_OK);
        server = sp->p.s.conn;
        client = sp->p.c.conn;
      } else {
        mp.reset(new Mtls<MessagePair>(GTLS_CLIENT_AUTH_REQUEST, {ca.root}));
        mp->identities({cred.get()});
        ASSERT_EQ(mp->go(), GTLS_OK);
        server = mp->p.s.conn;
        client = mp->p.c.conn;
      }
      EXPECT_EQ(gtls_conn_failure(server), k.result);
      EXPECT_EQ(gtls_conn_alert(server), k.alert);
      EXPECT_EQ(status_of(server), GTLS_CLIENT_AUTH_REFUSED);
      EXPECT_EQ(status_of(client), GTLS_CLIENT_AUTH_AUTHENTICATED) << "it sent and signed";
      if (iface == 0) {
        EXPECT_EQ(gtls_conn_peer_alert(client), k.alert);
      }
      /* The refused chain can still be read, to log why, with no path. */
      GTLS_PeerChain pc;
      ASSERT_EQ(gtls_conn_peer_chain(server, &pc), GTLS_OK);
      ASSERT_EQ(pc.count, cred->chain.size());
      for (size_t i = 0; i < pc.count; i++) {
        EXPECT_EQ(Bytes(pc.der[i], pc.der[i] + pc.der_len[i]), cred->chain[i]);
      }
      EXPECT_EQ(pc.path_count, 0u) << "no path for a chain that was refused";
    }
  }
}

TEST(ClientAuthRefused, ARsaKeyOf1024BitsIsRefused) {
  std::unique_ptr<Cred> cred = file_cred("rsa1024");
  Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {cred->root});
  m.shorthand(*cred);
  ASSERT_EQ(m.go(), GTLS_OK);
  EXPECT_FALSE(gtls_conn_is_connected(m.p.s.conn));
  EXPECT_EQ(gtls_conn_failure(m.p.s.conn), GTLS_ERR_CERT_INVALID) << m.why();
  EXPECT_EQ(gtls_conn_alert(m.p.s.conn), GTLS_ALERT_BAD_CERTIFICATE);
  EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_REFUSED);
}

TEST(ClientAuthRefused, AChainSignedOutsideTheServersSignatureAlgorithmsCertIsUnsupported) {
  /* The client is made to send it anyway, through its callback. */
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  const GCERT_SigScheme ecdsa[] = {GCERT_SIG_ECDSA_P256_SHA256};
  Chooser ch;
  Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
  m.p.scfg.sig_algs_cert = ecdsa;
  m.p.scfg.sig_alg_cert_count = 1;
  m.identities({cred.get()});
  m.p.ccfg.select_identity = &Chooser::fn;
  m.p.ccfg.select_identity_user = &ch;
  ASSERT_EQ(m.go(), GTLS_OK);
  ASSERT_EQ(ch.calls, 1);
  ASSERT_EQ(ch.fit.size(), 1u);
  EXPECT_EQ(ch.fit[0] & GTLS_FIT_CHAIN, 0u);
  EXPECT_NE(ch.fit[0] & GTLS_FIT_KEY, 0u);
  EXPECT_EQ(ch.suggested, GTLS_NO_IDENTITY);
  EXPECT_EQ(gtls_conn_failure(m.p.s.conn), GTLS_ERR_CERT_INVALID);
  EXPECT_EQ(gtls_conn_alert(m.p.s.conn), GTLS_ALERT_UNSUPPORTED_CERTIFICATE);
  EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_REFUSED);
}

TEST(ClientAuthRefused, TheServersRequiredPolicyIsHeldToTheClientsPath) {
  ClientCa with("client", 11, {kPolicy});
  ClientCa without("plain", 31);
  ClientCa wrong("wrong", 41, {kOtherPolicy});
  for (int k = 0; k < 3; k++) {
    const ClientCa & ca = k == 0 ? with : (k == 1 ? without : wrong);
    SCOPED_TRACE(ca.name);
    std::unique_ptr<Cred> cred = ca.leaf();
    Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
    m.require_policies(m.p.scfg, {&kPolicy});
    m.identities({cred.get()});
    ASSERT_EQ(m.go(), GTLS_OK);
    if (k == 0) {
      ASSERT_TRUE(m.p.connected()) << m.why();
      GTLS_PeerChain pc;
      ASSERT_EQ(gtls_conn_peer_chain(m.p.s.conn, &pc), GTLS_OK);
      size_t cursor = 0;
      const unsigned char * oid = nullptr;
      size_t len = 0;
      ASSERT_EQ(gcert_policy_set_next(&pc.policies, &cursor, &oid, &len), GCERT_OK);
      EXPECT_EQ(Bytes(oid, oid + len), kPolicy);
      EXPECT_NE(gcert_policy_set_next(&pc.policies, &cursor, &oid, &len), GCERT_OK);
    } else {
      EXPECT_EQ(gtls_conn_failure(m.p.s.conn), GTLS_ERR_CERT_INVALID) << m.why();
      EXPECT_EQ(gtls_conn_alert(m.p.s.conn), GTLS_ALERT_BAD_CERTIFICATE);
      EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_REFUSED);
    }
  }
}

TEST(ClientAuthRefused, TheServersPolicyCallbackRefusesAfterTheChecksAndSeesTheChain) {
  ClientCa other("other", 21);
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  for (int verdict : {1, 0, 2}) {
    SCOPED_TRACE(verdict);
    Policy pol;
    pol.verdict = verdict;
    /* Two anchors, the client's second: the anchor index is 1. */
    Mtls<MessagePair> m(GTLS_CLIENT_AUTH_REQUIRE, {other.root, ca.root});
    m.p.scfg.peer_policy = &Policy::fn;
    m.p.scfg.peer_policy_user = &pol;
    m.identities({cred.get()});
    ASSERT_EQ(m.go(), GTLS_OK);
    ASSERT_EQ(pol.calls, 1);
    EXPECT_EQ(pol.chain, cred->chain);
    EXPECT_EQ(pol.seen.path_count, 2u);
    EXPECT_EQ(pol.seen.path[0], 0u);
    EXPECT_EQ(pol.seen.path[1], 1u);
    EXPECT_EQ(pol.seen.anchor, 1u);
    EXPECT_EQ(pol.seen.resumed, 0);
    if (verdict == 1) {
      EXPECT_TRUE(m.p.connected()) << m.why();
      EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_AUTHENTICATED);
      GTLS_PeerChain pc;
      ASSERT_EQ(gtls_conn_peer_chain(m.p.s.conn, &pc), GTLS_OK);
      EXPECT_EQ(pc.anchor, 1u);
    } else {
      EXPECT_EQ(gtls_conn_failure(m.p.s.conn), GTLS_ERR_POLICY);
      EXPECT_EQ(gtls_conn_alert(m.p.s.conn), GTLS_ALERT_ACCESS_DENIED);
      EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_REFUSED);
    }
  }
}

TEST(ClientAuthRefused, ThePolicyCallbackIsNotCalledWhenTheClientSentNoCertificate) {
  ClientCa ca("client", 11);
  Policy pol;
  pol.verdict = 0;
  Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUEST, {ca.root});
  m.p.scfg.peer_policy = &Policy::fn;
  m.p.scfg.peer_policy_user = &pol;
  ASSERT_EQ(m.go(), GTLS_OK);
  EXPECT_TRUE(m.p.connected()) << m.why();
  EXPECT_EQ(pol.calls, 0);
  EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_DECLINED);
}

TEST(ClientAuthRefused, TheClientsPolicyCallbackRefusesTheServersChain) {
  for (int verdict : {1, 0}) {
    Policy pol;
    pol.verdict = verdict;
    std::unique_ptr<Cred> server = ed_cred();
    Pair p(*server);
    p.ccfg.peer_policy = &Policy::fn;
    p.ccfg.peer_policy_user = &pol;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    ASSERT_EQ(pol.calls, 1);
    EXPECT_EQ(pol.chain, server->chain);
    EXPECT_EQ(pol.seen.path_count, 2u);
    if (verdict == 1) {
      EXPECT_TRUE(p.connected());
    } else {
      EXPECT_EQ(gtls_conn_failure(p.c.conn), GTLS_ERR_POLICY);
      EXPECT_EQ(gtls_conn_alert(p.c.conn), GTLS_ALERT_ACCESS_DENIED);
      EXPECT_EQ(gtls_conn_peer_alert(p.s.conn), GTLS_ALERT_ACCESS_DENIED);
      EXPECT_FALSE(gtls_conn_is_connected(p.s.conn)) << "the client's Finished never went out";
    }
  }
}

TEST(ClientAuthRefused, TheClientsPolicyCallbackRefusesATls12ServersChainToo) {
  for (int verdict : {1, 0}) {
    Policy pol;
    pol.verdict = verdict;
    std::unique_ptr<Cred> server = ed_cred();
    Pair p(*server);
    p.ccfg.versions = GTLS_VERSION_TLS12;
    p.scfg.versions = GTLS_VERSION_TLS12;
    p.ccfg.peer_policy = &Policy::fn;
    p.ccfg.peer_policy_user = &pol;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    ASSERT_EQ(pol.calls, 1);
    EXPECT_EQ(pol.chain, server->chain);
    if (verdict == 1) {
      EXPECT_TRUE(p.connected());
      EXPECT_EQ(gtls_conn_version(p.c.conn), 0x0303);
    } else {
      EXPECT_EQ(gtls_conn_failure(p.c.conn), GTLS_ERR_POLICY);
      EXPECT_EQ(gtls_conn_alert(p.c.conn), GTLS_ALERT_ACCESS_DENIED);
    }
  }
}

/* -------------------------------------- the server's checks of the flight */

struct FlightCase {
  const char * what;
  const char * kind;                 /* the client's key: a file_cred kind, or "mem" */
  GTLS_ClientAuthMode mode;
  Edit edit;
  GTLS_Result result;
  unsigned alert;
  bool refused;                      /* GTLS_CLIENT_AUTH_REFUSED afterwards */
};

/** A CertificateStatus of type ocsp around a five-byte OCSPResponse (malformedRequest): well formed, never read inside. */
const Bytes kStaple{1, 0, 0, 5, 0x30, 0x03, 0x0a, 0x01, 0x01};

TEST(ClientAuthFlight, EachCheckOfTheClientsFlightHasItsResultAndAlert) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> mem = ca.leaf();
  std::unique_ptr<Cred> rsa = file_cred("rsa");
  std::unique_ptr<Cred> p256 = file_cred("p256");
  const GCERT_Key * mem_key = mem->key;
  const GCERT_Key * rsa_key = rsa->key;
  const std::vector<Bytes> p256_chain = p256->chain;
  const std::vector<Bytes> mem_chain = mem->chain;
  const std::vector<FlightCase> cases = {
      {"nothing edited", "mem", GTLS_CLIENT_AUTH_REQUIRE, [](size_t, Bytes &, GTLS_Conn *) {},
       GTLS_OK, GTLS_ALERT_NONE, false},
      {"a request context echoed that was not sent", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [mem_chain](size_t i, Bytes & m, GTLS_Conn *) {
         if (i == 0) m = certificate_msg(Bytes{7}, mem_chain);
       }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER, true},
      {"an entry extension the request did not ask for", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [mem_chain](size_t i, Bytes & m, GTLS_Conn *) {
         if (i == 0) m = certificate_msg(Bytes(), mem_chain, ext_of(18, Bytes()));
       }, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNSUPPORTED_EXTENSION, true},
      /* A staple (RFC 8446 section 4.4.2.1) is read before it is judged: a
       * well-formed one answers the handshake request's status_request, so
       * it passes the extension check and is kept (what fails then is the
       * CertificateVerify, over the message as the client sent it; a staple
       * the request did not ask for is test_pha's); one that is not a whole
       * CertificateStatus, or more of them than max_status_responses (set to
       * 1 for that case below), is malformed; an extension a Certificate may
       * not carry is illegal. */
      {"a well-formed staple, which the handshake request asked for", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [mem_chain](size_t i, Bytes & m, GTLS_Conn *) {
         if (i == 0) m = certificate_msg(Bytes(), mem_chain, ext_of(GTLS_EXT_STATUS_REQUEST, kStaple));
       }, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR, true},
      {"a malformed staple", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [mem_chain](size_t i, Bytes & m, GTLS_Conn *) {
         if (i == 0) m = certificate_msg(Bytes(), mem_chain, ext_of(GTLS_EXT_STATUS_REQUEST, Bytes{1, 0, 0}));
       }, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR, true},
      {"staples past max_status_responses", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [mem_chain](size_t i, Bytes & m, GTLS_Conn *) {
         if (i == 0) {
           m = certificate_msg(Bytes(), {mem_chain[0], mem_chain[0]}, ext_of(GTLS_EXT_STATUS_REQUEST, kStaple));
         }
       }, GTLS_ERR_LIMIT, GTLS_ALERT_DECODE_ERROR, true},
      {"an entry extension a Certificate may not carry", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [mem_chain](size_t i, Bytes & m, GTLS_Conn *) {
         if (i == 0) m = certificate_msg(Bytes(), mem_chain, ext_of(GTLS_EXT_KEY_SHARE, Bytes()));
       }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER, true},
      {"a CertificateVerify under a scheme the request did not offer", "rsa", GTLS_CLIENT_AUTH_REQUIRE,
       [rsa_key](size_t i, Bytes & m, GTLS_Conn * s) {
         if (i == 1) m = resign(s, rsa_key, GCERT_SIG_RSA_PSS_SHA384);
       }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER, true},
      {"a PKCS#1 CertificateVerify", "rsa", GTLS_CLIENT_AUTH_REQUIRE,
       [rsa_key](size_t i, Bytes & m, GTLS_Conn * s) {
         if (i == 1) m = resign(s, rsa_key, GCERT_SIG_RSA_PKCS1_SHA256);
       }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER, true},
      {"a scheme the leaf's key does not make", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [](size_t i, Bytes & m, GTLS_Conn *) {
         if (i == 1) { m[4] = 0x08; m[5] = 0x04; }
       }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER, true},
      {"a signature that does not verify", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [](size_t i, Bytes & m, GTLS_Conn *) {
         if (i == 1) m[m.size() - 1] ^= 1;
       }, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR, true},
      {"an empty signature, which is well formed and does not verify", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [](size_t i, Bytes & m, GTLS_Conn *) {
         if (i == 1) {
           m.resize(8);
           m[1] = 0;
           m[2] = 0;
           m[3] = 4;
           m[6] = 0;
           m[7] = 0;
         }
       }, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR, true},
      {"signed under the server's context string", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [mem_key](size_t i, Bytes & m, GTLS_Conn * s) {
         if (i == 1) m = resign(s, mem_key, GCERT_SIG_ED25519, true);
       }, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR, true},
      {"signed over another transcript", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [mem_key](size_t i, Bytes & m, GTLS_Conn * s) {
         if (i == 1) m = resign(s, mem_key, GCERT_SIG_ED25519, false, true);
       }, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR, true},
      {"re-signed correctly (the control of the three above)", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [mem_key](size_t i, Bytes & m, GTLS_Conn * s) {
         if (i == 1) m = resign(s, mem_key, GCERT_SIG_ED25519);
       }, GTLS_OK, GTLS_ALERT_NONE, false},
      {"a Certificate that does not parse", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [](size_t i, Bytes & m, GTLS_Conn *) {
         if (i == 0) m = SimServer::wrap(GTLS_HS_CERTIFICATE, Bytes{0x00, 0x00, 0x00, 0x05});
       }, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR, true},
      {"a CertificateVerify that does not parse", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [](size_t i, Bytes & m, GTLS_Conn *) {
         if (i == 1) m = SimServer::wrap(GTLS_HS_CERTIFICATE_VERIFY, Bytes{0x08});
       }, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR, true},
      {"no Certificate: the CertificateVerify where it is due", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [](size_t i, Bytes & m, GTLS_Conn *) {
         if (i == 0) m.clear();
       }, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE, false},
      {"no CertificateVerify after a chain", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [](size_t i, Bytes & m, GTLS_Conn *) {
         if (i == 1) m.clear();
       }, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE, false},
      {"a CertificateVerify after an empty Certificate", "mem", GTLS_CLIENT_AUTH_REQUEST,
       [](size_t i, Bytes & m, GTLS_Conn *) {
         if (i == 0) m = certificate_msg(Bytes(), {});
       }, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE, false},
      {"a P-256 chain the server's Ed25519-only schemes cannot verify", "mem", GTLS_CLIENT_AUTH_REQUIRE,
       [p256_chain](size_t i, Bytes & m, GTLS_Conn *) {
         if (i == 0) m = certificate_msg(Bytes(), p256_chain);
       }, GTLS_ERR_CERT_PURPOSE, GTLS_ALERT_UNSUPPORTED_CERTIFICATE, true},
  };
  const GCERT_SigScheme narrow[] = {GCERT_SIG_ED25519, GCERT_SIG_RSA_PSS_SHA256};
  const GCERT_SigScheme narrow_ed[] = {GCERT_SIG_ED25519};
  const GCERT_SigScheme wide[] = {GCERT_SIG_RSA_PSS_SHA256, GCERT_SIG_RSA_PSS_SHA384,
      GCERT_SIG_ECDSA_P256_SHA256, GCERT_SIG_ED25519, GCERT_SIG_RSA_PKCS1_SHA256};
  for (const FlightCase & k : cases) {
    SCOPED_TRACE(k.what);
    const bool is_rsa = std::string(k.kind) == "rsa";
    const Cred & cred = is_rsa ? *rsa : *mem;
    Mtls<MessagePair> m(k.mode, {cred.root, p256->root});
    m.identities({&cred});
    if (is_rsa) {
      /* The request offers PSS-SHA256 and Ed25519 only; certificates may be PKCS#1. */
      m.p.scfg.sig_algs = narrow;
      m.p.scfg.sig_alg_count = 2;
      m.p.scfg.sig_algs_cert = wide;
      m.p.scfg.sig_alg_cert_count = 5;
      if (std::string(k.what).find("PKCS#1") != std::string::npos) {
        m.p.scfg.sig_algs = wide;
        m.p.scfg.sig_alg_count = 5;
      }
    } else if (std::string(k.what).find("max_status_responses") != std::string::npos) {
      m.p.slimits.max_status_responses = 1;
    } else if (std::string(k.what).find("P-256") != std::string::npos) {
      m.p.scfg.sig_algs = narrow_ed;
      m.p.scfg.sig_alg_count = 1;
      m.p.scfg.sig_algs_cert = wide;
      m.p.scfg.sig_alg_cert_count = 5;
    }
    ASSERT_EQ(m.p.build(), GTLS_OK);
    run_edited(m.p, k.edit);
    if (k.result == GTLS_OK) {
      EXPECT_TRUE(m.p.connected()) << m.why();
      EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_AUTHENTICATED);
      continue;
    }
    EXPECT_EQ(gtls_conn_failure(m.p.s.conn), k.result) << m.why();
    EXPECT_EQ(gtls_conn_alert(m.p.s.conn), k.alert);
    EXPECT_EQ(status_of(m.p.s.conn), k.refused ? GTLS_CLIENT_AUTH_REFUSED : GTLS_CLIENT_AUTH_NOT_REQUESTED);
  }
}

namespace {

GTLS_Result accept_any_chain(void *, const GTLS_Conn *, const GTLS_CertificateMsg *, int64_t) {
  return GTLS_OK;
}

}  // namespace

TEST(ClientAuthFlight, UnderTheChainSeamALeafThatDoesNotParseIsStillRefused) {
  /* The test seam's verdict stands in for the chain check (it exists for
   * RFC 8448's chains); the server still has to read the leaf's key to know
   * whether a CertificateVerify can be checked, so a leaf it cannot read is
   * refused as invalid, with bad_certificate. The real chain under the same
   * seam is accepted (the control), with no path reported. */
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> mem = ca.leaf();
  const std::vector<Bytes> chain = mem->chain;
  for (int broken : {0, 1}) {
    SCOPED_TRACE(broken);
    Mtls<MessagePair> m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
    m.identities({mem.get()});
    ASSERT_EQ(m.p.build(), GTLS_OK);
    gtls_conn_set_hooks(m.p.s.conn, nullptr, nullptr, &accept_any_chain, nullptr);
    run_edited(m.p, [&](size_t i, Bytes & msg, GTLS_Conn *) {
      if (broken != 0 && i == 0) msg = certificate_msg(Bytes(), {Bytes{0x30, 0x03, 0x02, 0x01, 0x00}, chain[1]});
    });
    if (broken == 0) {
      EXPECT_TRUE(m.p.connected()) << m.why();
      EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_AUTHENTICATED);
      GTLS_PeerChain pc;
      ASSERT_EQ(gtls_conn_peer_chain(m.p.s.conn, &pc), GTLS_OK);
      EXPECT_EQ(pc.count, 2u);
      EXPECT_EQ(pc.path_count, 0u) << "the seam reports no path";
      continue;
    }
    EXPECT_EQ(gtls_conn_failure(m.p.s.conn), GTLS_ERR_CERT_INVALID) << m.why();
    EXPECT_EQ(gtls_conn_alert(m.p.s.conn), GTLS_ALERT_BAD_CERTIFICATE);
    EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_REFUSED);
  }
}

/* ------------------------------------------- the server's request */

namespace {

/** The CertificateRequest a server sent, from its handshake-epoch output. */
Bytes request_of(MessagePair & p) {
  EXPECT_EQ(p.build(), GTLS_OK);
  Bytes hello = MessagePair::pending(p.c, GTLS_EPOCH_INITIAL);
  EXPECT_EQ(gtls_conn_feed(p.s.conn, GTLS_EPOCH_INITIAL, hello.data(), hello.size(), p.now), GTLS_OK);
  MessagePair::pending(p.s, GTLS_EPOCH_INITIAL);
  for (const Bytes & m : split_msgs(MessagePair::pending(p.s, GTLS_EPOCH_HANDSHAKE))) {
    if (m[0] == GTLS_HS_CERTIFICATE_REQUEST) {
      return m;
    }
  }
  return Bytes();
}

std::vector<Bytes> names_in(const GTLS_CertRequest & cr) {
  std::vector<Bytes> out;
  size_t off = 0;
  const unsigned char * dn = nullptr;
  size_t n = 0;
  while (gtls_msg_cr_authority_next(&cr, &off, &dn, &n)) {
    out.emplace_back(dn, dn + n);
  }
  return out;
}

}  // namespace

TEST(ClientAuthRequest, TheRequestFollowsEncryptedExtensionsWithAnEmptyContextAndTheAnchorsNames) {
  ClientCa a("client", 11);
  ClientCa b("other", 21);
  std::unique_ptr<Cred> server = ed_cred();
  MessagePair p(*server);
  Trust t({a.root, b.root});
  p.scfg.client_auth = GTLS_CLIENT_AUTH_REQUEST;
  p.scfg.trust = t.store;
  ASSERT_EQ(p.build(), GTLS_OK);
  Bytes hello = MessagePair::pending(p.c, GTLS_EPOCH_INITIAL);
  ASSERT_EQ(gtls_conn_feed(p.s.conn, GTLS_EPOCH_INITIAL, hello.data(), hello.size(), p.now), GTLS_OK);
  MessagePair::pending(p.s, GTLS_EPOCH_INITIAL);
  std::vector<Bytes> flight = split_msgs(MessagePair::pending(p.s, GTLS_EPOCH_HANDSHAKE));
  ASSERT_EQ(flight.size(), 5u);
  EXPECT_EQ(flight[0][0], GTLS_HS_ENCRYPTED_EXTENSIONS);
  EXPECT_EQ(flight[1][0], GTLS_HS_CERTIFICATE_REQUEST);
  EXPECT_EQ(flight[2][0], GTLS_HS_CERTIFICATE);
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  GTLS_CertRequest cr;
  unsigned alert = 0;
  ASSERT_EQ(gtls_msg_parse_certificate_request(flight[1].data() + 4, flight[1].size() - 4, &lim, &cr, &alert), GTLS_OK);
  EXPECT_EQ(cr.context_len, 0u);
  EXPECT_FALSE(cr.has_filters);
  /* signature_algorithms_cert is sent, and by default is signature_algorithms. */
  ASSERT_TRUE(cr.has_sig_algs_cert);
  ASSERT_EQ(cr.sig_alg_cert_count, cr.sig_alg_count);
  for (size_t i = 0; i < cr.sig_alg_count; i++) {
    EXPECT_EQ(cr.sig_algs_cert[i], cr.sig_algs[i]);
  }
  ASSERT_TRUE(cr.has_authorities);
  EXPECT_EQ(names_in(cr), (std::vector<Bytes>{a.root_name(), b.root_name()}));
}

TEST(ClientAuthRequest, HintsCanBeAListOrNone) {
  ClientCa a("client", 11);
  ClientCa b("other", 21);
  const Bytes listed = cn_name("a cross-certified CA");
  for (GTLS_CaHints h : {GTLS_CA_HINTS_LIST, GTLS_CA_HINTS_NONE}) {
    std::unique_ptr<Cred> server = ed_cred();
    MessagePair p(*server);
    Trust t({a.root, b.root});
    p.scfg.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
    p.scfg.trust = t.store;
    p.scfg.ca_hints = h;
    const void * names[] = {listed.data()};
    const size_t lens[] = {listed.size()};
    if (h == GTLS_CA_HINTS_LIST) {
      p.scfg.ca_hint_names = names;
      p.scfg.ca_hint_name_lens = lens;
      p.scfg.ca_hint_count = 1;
    }
    Bytes m = request_of(p);
    ASSERT_FALSE(m.empty());
    GTLS_Limits lim;
    gtls_limits_default(&lim);
    GTLS_CertRequest cr;
    unsigned alert = 0;
    ASSERT_EQ(gtls_msg_parse_certificate_request(m.data() + 4, m.size() - 4, &lim, &cr, &alert), GTLS_OK);
    if (h == GTLS_CA_HINTS_LIST) {
      ASSERT_TRUE(cr.has_authorities);
      EXPECT_EQ(names_in(cr), std::vector<Bytes>{listed});
    } else {
      EXPECT_FALSE(cr.has_authorities);
    }
  }
}

TEST(ClientAuthRequest, TheClientPrefersTheIdentityAHintedCaIssued) {
  /* Two identities from two CAs, both trusted; the server names only the
   * second CA, and the client sends the second though the first fits too. */
  ClientCa a("other", 21);
  ClientCa b("client", 11);
  std::unique_ptr<Cred> ca = a.leaf();
  std::unique_ptr<Cred> cb = b.leaf();
  for (int hinted : {0, 1}) {
    SCOPED_TRACE(hinted);
    Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {a.root, b.root});
    const Bytes name = b.root_name();
    const void * names[] = {name.data()};
    const size_t lens[] = {name.size()};
    m.p.scfg.ca_hints = hinted != 0 ? GTLS_CA_HINTS_LIST : GTLS_CA_HINTS_NONE;
    if (hinted != 0) {
      m.p.scfg.ca_hint_names = names;
      m.p.scfg.ca_hint_name_lens = lens;
      m.p.scfg.ca_hint_count = 1;
    }
    m.identities({ca.get(), cb.get()});
    ASSERT_EQ(m.go(), GTLS_OK);
    ASSERT_TRUE(m.p.connected()) << m.why();
    size_t id = 99;
    EXPECT_EQ(status_of(m.p.c.conn, &id), GTLS_CLIENT_AUTH_AUTHENTICATED);
    EXPECT_EQ(id, hinted != 0 ? 1u : 0u);
    EXPECT_EQ(peer_leaf(m.p.s.conn), hinted != 0 ? cb->chain[0] : ca->chain[0]);
  }
}

/* -------------------------------------------------- the client's answer */

TEST(ClientAnswer, TheChainAndACertificateVerifyUnderTheClientLabelThenTheFinished) {
  ClientRun r;
  r.ids.list(r.w.cfg, {r.cred.get()});
  r.go(cr_msg({sigs({0x0807})}));
  ASSERT_EQ(r.result, GTLS_OK) << result_name(gtls_conn_failure(r.w.conn));
  ASSERT_EQ(r.answer.size(), 3u);
  GTLS_CertificateMsg cert = parse_cert(r.answer[0]);
  EXPECT_EQ(cert.context_len, 0u);
  ASSERT_EQ(cert.count, 2u);
  EXPECT_EQ(Bytes(cert.der[0], cert.der[0] + cert.der_len[0]), r.cred->chain[0]);
  EXPECT_EQ(Bytes(cert.der[1], cert.der[1] + cert.der_len[1]), r.cred->chain[1]);
  /* The CertificateVerify, checked here: Ed25519, under the client's
   * context string, over the transcript through the Certificate. */
  ASSERT_EQ(r.answer[1][0], GTLS_HS_CERTIFICATE_VERIFY);
  EXPECT_EQ(r.answer[1][4], 0x08);
  EXPECT_EQ(r.answer[1][5], 0x07);
  r.s->absorb(r.answer[0]);
  Bytes th = r.s->th();
  static const char label[] = "TLS 1.3, client CertificateVerify";
  /* Built in one piece, as sim.h's: GCC 16.2 reports an insert into a
   * 64-byte vector as writing past it. */
  Bytes content(64 + sizeof label + th.size(), 0x20);
  std::memcpy(content.data() + 64, label, sizeof label);
  std::memcpy(content.data() + 64 + sizeof label, th.data(), th.size());
  GCERT_X509 leaf;
  ASSERT_EQ(gcert_x509_parse(r.cred->chain[0].data(), r.cred->chain[0].size(), &leaf), GCERT_OK);
  const Bytes sig(r.answer[1].begin() + 8, r.answer[1].end());
  EXPECT_EQ(gcert_x509_verify_signature(&leaf, GCERT_SIG_ED25519, content.data(), content.size(),
                sig.data(), sig.size()), GCERT_OK);
  EXPECT_EQ(r.answer[2], r.s->client_finished_after({r.answer[1]})) << "the Finished covers both";
  /* And the resumption secret is over the transcript through that Finished. */
  r.s->absorb(r.answer[2]);
  Bytes t2 = r.s->th();
  Bytes res(GTLS_HASH_MAX);
  ASSERT_EQ(gtls_schedule_resumption(&r.s->sched, t2.data(), res.data()), GTLS_OK);
  res.resize(r.s->sched.hlen);
  EXPECT_EQ(Bytes(r.w.conn->sec.schedule.res, r.w.conn->sec.schedule.res + r.w.conn->sec.schedule.hlen), res);
  size_t id = 99;
  EXPECT_EQ(status_of(r.w.conn, &id), GTLS_CLIENT_AUTH_AUTHENTICATED);
  EXPECT_EQ(id, 0u);
}

TEST(ClientAnswer, WithoutAnIdentityAnEmptyCertificateAndTheFinished) {
  ClientRun r;
  r.go(cr_msg({sigs({0x0807})}));
  ASSERT_EQ(r.result, GTLS_OK);
  ASSERT_EQ(r.answer.size(), 2u);
  GTLS_CertificateMsg cert = parse_cert(r.answer[0]);
  EXPECT_EQ(cert.context_len, 0u);
  EXPECT_EQ(cert.count, 0u);
  EXPECT_EQ(r.answer[1], r.s->client_finished_after({r.answer[0]}));
  size_t id = 0;
  EXPECT_EQ(status_of(r.w.conn, &id), GTLS_CLIENT_AUTH_DECLINED_NONE_CONFIGURED);
  EXPECT_EQ(id, GTLS_NO_IDENTITY);
  EXPECT_TRUE(gtls_conn_is_connected(r.w.conn));
}

TEST(ClientAnswer, TheShorthandIsTheOneIdentity) {
  ClientRun r;
  r.ids.shorthand(r.w.cfg, *r.cred);
  r.go(cr_msg({sigs({0x0807})}));
  ASSERT_EQ(r.result, GTLS_OK);
  ASSERT_EQ(r.answer.size(), 3u);
  EXPECT_EQ(parse_cert(r.answer[0]).count, 2u);
}

struct Fitting {
  const char * what;
  std::function<void(CertSpec &)> leaf;
  std::vector<Bytes> exts;
  bool fits;
};

TEST(ClientAnswer, AnIdentityIsSentOnlyWhenItFitsTheRequest) {
  const Bytes ku_digital = tlv(0x03, Bytes{0x07, 0x80});
  const Bytes ku_both = tlv(0x03, Bytes{0x05, 0xa0});
  const Bytes eku_client = seq({oid(kClientAuthOid)});
  const Bytes eku_server = seq({oid(kServerAuthOid)});
  const std::vector<Fitting> cases = {
      {"the plain request", nullptr, {sigs({0x0807})}, true},
      {"no scheme the key makes", nullptr, {sigs({0x0403, 0x0804}), sigs_cert({0x0807})}, false},

      {"chain signatures outside signature_algorithms_cert", nullptr,
       {sigs({0x0807}), sigs_cert({0x0403})}, false},
      {"chain signatures inside signature_algorithms_cert", nullptr,
       {sigs({0x0807}), sigs_cert({0x0403, 0x0807})}, true},
      {"a keyUsage filter and a leaf without keyUsage", nullptr,
       {sigs({0x0807}), filters({{kKuOid, ku_digital}})}, false},
      {"a keyUsage filter the leaf meets", [](CertSpec & l) { l.key_usage = Bytes{0x07, 0x80}; },
       {sigs({0x0807}), filters({{kKuOid, ku_digital}})}, true},
      {"a keyUsage filter asking for a bit the leaf lacks", [](CertSpec & l) { l.key_usage = Bytes{0x07, 0x80}; },
       {sigs({0x0807}), filters({{kKuOid, ku_both}})}, false},
      {"an extendedKeyUsage filter for clientAuth", nullptr,
       {sigs({0x0807}), filters({{kEkuOid, eku_client}})}, true},
      {"an extendedKeyUsage filter for serverAuth", nullptr,
       {sigs({0x0807}), filters({{kEkuOid, eku_server}})}, false},
      {"an extendedKeyUsage filter and a leaf without one", [](CertSpec & l) { l.has_eku = false; },
       {sigs({0x0807}), filters({{kEkuOid, eku_client}})}, false},
      {"an extendedKeyUsage filter of no purposes and a leaf without the extension",
       [](CertSpec & l) { l.has_eku = false; }, {sigs({0x0807}), filters({{kEkuOid, seq({})}})}, false},
      {"an extendedKeyUsage filter of no purposes and a leaf with the extension", nullptr,
       {sigs({0x0807}), filters({{kEkuOid, seq({})}})}, true},
      {"a keyUsage filter of no bits and a leaf without keyUsage", nullptr,
       {sigs({0x0807}), filters({{kKuOid, tlv(0x03, Bytes{0x00})}})}, false},
      {"a keyUsage filter of no bits and a leaf with keyUsage", [](CertSpec & l) { l.key_usage = Bytes{0x07, 0x80}; },
       {sigs({0x0807}), filters({{kKuOid, tlv(0x03, Bytes{0x00})}})}, true},
      {"a filter for an OID this library does not know, ignored", nullptr,
       {sigs({0x0807}), filters({{Bytes{0x06, 0x03, 0x55, 0x1d, 0x11}, Bytes{0x05, 0x00}}})}, true},
      {"keyUsage's OID without its tag and length, which is not keyUsage", nullptr,
       {sigs({0x0807}), filters({{Bytes{0x55, 0x1d, 0x0f}, ku_digital}})}, true},
      {"a malformed keyUsage value", [](CertSpec & l) { l.key_usage = Bytes{0x07, 0x80}; },
       {sigs({0x0807}), filters({{kKuOid, Bytes{0x04, 0x01, 0x80}}})}, false},
      /* The DER the filters are read as: each length form, and each way a value is not DER. */
      {"a keyUsage value of one byte, shorter than any TLV", [](CertSpec & l) { l.key_usage = Bytes{0x07, 0x80}; },
       {sigs({0x0807}), filters({{kKuOid, Bytes{0x03}}})}, false},
      {"a keyUsage value whose length runs past its end", [](CertSpec & l) { l.key_usage = Bytes{0x07, 0x80}; },
       {sigs({0x0807}), filters({{kKuOid, Bytes{0x03, 0x03, 0x07, 0x80}}})}, false},
      {"a keyUsage value whose unused-bit count is over 7", [](CertSpec & l) { l.key_usage = Bytes{0x07, 0x80}; },
       {sigs({0x0807}), filters({{kKuOid, tlv(0x03, Bytes{0x08, 0x80})}})}, false},
      {"a keyUsage value with an unused bit set", [](CertSpec & l) { l.key_usage = Bytes{0x07, 0x80}; },
       {sigs({0x0807}), filters({{kKuOid, tlv(0x03, Bytes{0x07, 0x81})}})}, false},
      {"a keyUsage value of no bits that claims unused bits", [](CertSpec & l) { l.key_usage = Bytes{0x07, 0x80}; },
       {sigs({0x0807}), filters({{kKuOid, tlv(0x03, Bytes{0x01})}})}, false},
      {"an extendedKeyUsage value of 130 bytes, its length in the 0x81 form", nullptr,
       {sigs({0x0807}), filters({{kEkuOid, seq(std::vector<Bytes>(13, oid(kClientAuthOid)))}})}, true},
      {"an extendedKeyUsage value of 260 bytes, its length in the 0x82 form", nullptr,
       {sigs({0x0807}), filters({{kEkuOid, seq(std::vector<Bytes>(26, oid(kClientAuthOid)))}})}, true},
      {"an extendedKeyUsage length in the 0x81 form that fits the short form", nullptr,
       {sigs({0x0807}), filters({{kEkuOid, cat(Bytes{0x30, 0x81, 0x0a}, oid(kClientAuthOid))}})}, false},
      {"an extendedKeyUsage length in the 0x82 form that fits the 0x81 form", nullptr,
       {sigs({0x0807}), filters({{kEkuOid, cat(Bytes{0x30, 0x82, 0x00, 0x0a}, oid(kClientAuthOid))}})}, false},
      {"an extendedKeyUsage length of three bytes", nullptr,
       {sigs({0x0807}), filters({{kEkuOid, cat(Bytes{0x30, 0x83, 0x00, 0x00, 0x0a}, oid(kClientAuthOid))}})}, false},
  };
  for (const Fitting & k : cases) {
    SCOPED_TRACE(k.what);
    ClientRun r;
    r.cred = r.ca.leaf(k.leaf);
    r.ids.list(r.w.cfg, {r.cred.get()});
    r.go(cr_msg(k.exts));
    ASSERT_EQ(r.result, GTLS_OK) << result_name(gtls_conn_failure(r.w.conn));
    ASSERT_FALSE(r.answer.empty());
    EXPECT_EQ(parse_cert(r.answer[0]).count, k.fits ? 2u : 0u);
    EXPECT_EQ(status_of(r.w.conn), k.fits ? GTLS_CLIENT_AUTH_AUTHENTICATED : GTLS_CLIENT_AUTH_DECLINED_NONE_FITTED);
    EXPECT_EQ(r.answer.back(), r.s->client_finished_after(
                  std::vector<Bytes>(r.answer.begin(), r.answer.end() - 1)));
  }
}

TEST(ClientAnswer, AnRsaKeyOfferedOnlyPkcs1HasNoSchemeForACertificateVerify) {
  /* The chain is PKCS#1-signed, which signature_algorithms admits for
   * certificates; a TLS 1.3 CertificateVerify may not be (section 4.2.3). */
  for (int pss : {0, 1}) {
    SCOPED_TRACE(pss);
    ClientRun r;
    r.cred = file_cred("rsa");
    r.ids.list(r.w.cfg, {r.cred.get()});
    r.go(cr_msg({pss != 0 ? sigs({0x0401, 0x0804}) : sigs({0x0401})}));
    ASSERT_EQ(r.result, GTLS_OK);
    EXPECT_EQ(parse_cert(r.answer[0]).count, pss != 0 ? 1u : 0u);
    EXPECT_EQ(status_of(r.w.conn), pss != 0 ? GTLS_CLIENT_AUTH_AUTHENTICATED : GTLS_CLIENT_AUTH_DECLINED_NONE_FITTED);
    if (pss != 0) {
      EXPECT_EQ(r.answer[1][4], 0x08);
      EXPECT_EQ(r.answer[1][5], 0x04);
    }
  }
}

TEST(ClientAnswer, TheFirstThatFitsAndAHintedOneBeforeIt) {
  ClientCa a("other", 21);
  ClientCa b("client", 11);
  for (int k = 0; k < 3; k++) {
    SCOPED_TRACE(k);
    ClientRun r;
    std::unique_ptr<Cred> ca = a.leaf();
    std::unique_ptr<Cred> cb = b.leaf();
    std::unique_ptr<Cred> cnone = a.leaf([](CertSpec & l) { l.has_eku = false; });
    std::vector<Bytes> exts = {sigs({0x0807})};
    if (k == 0) {
      /* The first does not fit the filter; the second is sent. */
      exts.push_back(filters({{kEkuOid, seq({oid(kClientAuthOid)})}}));
      r.ids.list(r.w.cfg, {cnone.get(), ca.get()});
    } else if (k == 1) {
      /* Both fit, no hints: the first. */
      r.ids.list(r.w.cfg, {ca.get(), cb.get()});
    } else {
      /* Both fit, the second's CA is named: the second. */
      exts.push_back(authorities({cn_name("someone else"), b.root_name()}));
      r.ids.list(r.w.cfg, {ca.get(), cb.get()});
    }
    r.go(cr_msg(exts));
    ASSERT_EQ(r.result, GTLS_OK);
    size_t id = 99;
    EXPECT_EQ(status_of(r.w.conn, &id), GTLS_CLIENT_AUTH_AUTHENTICATED);
    EXPECT_EQ(id, k == 1 ? 0u : 1u);
    GTLS_CertificateMsg cert = parse_cert(r.answer[0]);
    const Cred & sent = k == 0 ? *ca : (k == 1 ? *ca : *cb);
    ASSERT_EQ(cert.count, 2u);
    EXPECT_EQ(Bytes(cert.der[0], cert.der[0] + cert.der_len[0]), sent.chain[0]);
  }
}

TEST(ClientAnswer, ACertificateOfTheChainThatDoesNotParseIsPassedOverForTheHint) {
  /* The identity's chain is the leaf, a certificate that does not parse,
   * then the intermediate. A context takes such a chain (only the leaf has
   * to parse), and it fits no signature_algorithms_cert list. Looking for a
   * named issuer, the client passes over the one it cannot read and still
   * finds the intermediate's issuer, the root, when the request names it;
   * a request naming someone else hints nothing (the control). */
  const Bytes garbage = {0x30, 0x03, 0x02, 0x01, 0x00};
  for (int named : {0, 1}) {
    SCOPED_TRACE(named);
    ClientRun r;
    r.cred->chain = {r.cred->chain[0], garbage, r.cred->chain[1]};
    r.ids.list(r.w.cfg, {r.cred.get()});
    Chooser ch;
    r.w.cfg.select_identity = &Chooser::fn;
    r.w.cfg.select_identity_user = &ch;
    ch.choice = 0;
    r.go(cr_msg({sigs({0x0807}), authorities({named != 0 ? r.ca.root_name() : cn_name("someone else")})}));
    ASSERT_EQ(ch.calls, 1);
    ASSERT_EQ(ch.fit.size(), 1u);
    EXPECT_EQ(ch.fit[0], GTLS_FIT_KEY | GTLS_FIT_FILTERS | (named != 0 ? GTLS_FIT_HINTED : 0u))
        << "no chain fit (a certificate does not parse), and the hint from the certificate after it";
    ASSERT_EQ(r.result, GTLS_OK) << result_name(gtls_conn_failure(r.w.conn));
    EXPECT_EQ(parse_cert(r.answer[0]).count, 3u) << "the chain the callback chose, as configured";
  }
}

TEST(ClientAnswer, TheCallbackSeesTheRequestAndCanChooseOrDecline) {
  ClientCa a("other", 21);
  std::unique_ptr<Cred> second = a.leaf();
  const Bytes eku_client = seq({oid(kClientAuthOid)});
  const Bytes fl = filters({{kEkuOid, eku_client}});
  const Bytes au = authorities({cn_name("client root")});
  for (int k = 0; k < 5; k++) {
    SCOPED_TRACE(k);
    ClientRun r;
    Chooser ch;
    r.ids.list(r.w.cfg, {r.cred.get(), second.get()});
    r.w.cfg.select_identity = &Chooser::fn;
    r.w.cfg.select_identity_user = &ch;
    ch.ret = k == 1 ? 0 : 1;
    ch.choice = k == 0 ? 1 : (k == 2 ? 2 : (k == 3 ? GTLS_NO_IDENTITY : 0));
    std::vector<Bytes> exts = {sigs({0x0807, 0x0403}), sigs_cert({0x0807}), au, fl};
    if (k == 4) {
      exts = {sigs({0x0403})};   /* no identity's key fits: a choice of 0 is a mistake */
    }
    r.go(cr_msg(exts));
    ASSERT_EQ(ch.calls, 1);
    ASSERT_EQ(ch.fit.size(), 2u);
    if (k == 4) {
      EXPECT_EQ(ch.fit[0] & GTLS_FIT_KEY, 0u);
      EXPECT_EQ(ch.suggested, GTLS_NO_IDENTITY);
      EXPECT_FALSE(ch.had_sig_algs_cert);
      EXPECT_FALSE(ch.had_authorities);
      EXPECT_FALSE(ch.had_filters);
    } else {
      EXPECT_EQ(ch.fit[0], GTLS_FIT_KEY | GTLS_FIT_CHAIN | GTLS_FIT_FILTERS | GTLS_FIT_HINTED);
      EXPECT_EQ(ch.fit[1], GTLS_FIT_KEY | GTLS_FIT_CHAIN | GTLS_FIT_FILTERS);
      EXPECT_EQ(ch.suggested, 0u);
      EXPECT_EQ(ch.sig_algs, (std::vector<unsigned>{0x0807, 0x0403}));
      EXPECT_TRUE(ch.had_sig_algs_cert);
      EXPECT_EQ(ch.sig_algs_cert, std::vector<unsigned>{0x0807});
      EXPECT_TRUE(ch.had_authorities);
      EXPECT_EQ(ch.authorities, Bytes(au.begin() + 6, au.end()));
      EXPECT_TRUE(ch.had_filters);
      EXPECT_EQ(ch.oid_filters, Bytes(fl.begin() + 6, fl.end()));
    }
    if (k == 0 || k == 1) {
      ASSERT_EQ(r.result, GTLS_OK);
      size_t id = 99;
      EXPECT_EQ(status_of(r.w.conn, &id), k == 0 ? GTLS_CLIENT_AUTH_AUTHENTICATED : GTLS_CLIENT_AUTH_DECLINED_BY_CALLBACK);
      EXPECT_EQ(id, k == 0 ? 1u : GTLS_NO_IDENTITY);
      EXPECT_EQ(parse_cert(r.answer[0]).count, k == 0 ? 2u : 0u);
    } else {
      EXPECT_EQ(r.result, GTLS_ERR_INVALID);
      EXPECT_EQ(gtls_conn_alert(r.w.conn), GTLS_ALERT_INTERNAL_ERROR);
    }
  }
}

struct BadRequest {
  const char * what;
  Bytes cr;
  GTLS_Result result;
  unsigned alert;
};

TEST(ClientAnswer, ARequestTheClientRefusesHasItsResultAndAlert) {
  const std::vector<BadRequest> cases = {
      {"a non-empty context in the handshake", cr_msg({sigs({0x0807})}, Bytes{1}),
       GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
      {"no signature_algorithms", cr_msg({sigs_cert({0x0807})}),
       GTLS_ERR_PROTOCOL, GTLS_ALERT_MISSING_EXTENSION},
      {"an extension not allowed in a request", cr_msg({sigs({0x0807}), ext_of(GTLS_EXT_SERVER_NAME, Bytes())}),
       GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
      {"no extensions at all", cr_msg({}), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
  };
  for (const BadRequest & k : cases) {
    SCOPED_TRACE(k.what);
    ClientRun r;
    r.ids.list(r.w.cfg, {r.cred.get()});
    r.go(k.cr);
    EXPECT_EQ(r.result, k.result);
    EXPECT_EQ(gtls_conn_alert(r.w.conn), k.alert);
  }
}

TEST(ClientAnswer, ASecondRequestInTheHandshakeIsUnexpected) {
  ClientRun r;
  r.ids.list(r.w.cfg, {r.cred.get()});
  r.w.build();
  const Bytes cr = cr_msg({sigs({0x0807})});
  r.o.cert_request = cr;
  SimServer s(r.o);
  ASSERT_EQ(gtls_conn_start(r.w.conn), GTLS_OK);
  Bytes ch = r.w.out(GTLS_EPOCH_INITIAL);
  r.w.drain(GTLS_EPOCH_INITIAL);
  s.accept_hello(ch);
  ASSERT_EQ(r.w.feed(GTLS_EPOCH_INITIAL, s.sh_msg), GTLS_OK);
  ASSERT_EQ(r.w.feed(GTLS_EPOCH_HANDSHAKE, s.ee_wire), GTLS_OK);
  ASSERT_EQ(r.w.feed(GTLS_EPOCH_HANDSHAKE, cr), GTLS_OK);
  EXPECT_EQ(r.w.feed(GTLS_EPOCH_HANDSHAKE, cr), GTLS_ERR_PROTOCOL);
  EXPECT_EQ(gtls_conn_alert(r.w.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
}

TEST(ClientAnswer, ARequestAfterTheServersCertificateIsUnexpected) {
  ClientRun r;
  r.ids.list(r.w.cfg, {r.cred.get()});
  r.w.build();
  SimServer s(r.o);
  ASSERT_EQ(gtls_conn_start(r.w.conn), GTLS_OK);
  Bytes ch = r.w.out(GTLS_EPOCH_INITIAL);
  r.w.drain(GTLS_EPOCH_INITIAL);
  s.accept_hello(ch);
  ASSERT_EQ(r.w.feed(GTLS_EPOCH_INITIAL, s.sh_msg), GTLS_OK);
  ASSERT_EQ(r.w.feed(GTLS_EPOCH_HANDSHAKE, s.ee_wire), GTLS_OK);
  ASSERT_EQ(r.w.feed(GTLS_EPOCH_HANDSHAKE, s.cert_msg), GTLS_OK);
  EXPECT_EQ(r.w.feed(GTLS_EPOCH_HANDSHAKE, cr_msg({sigs({0x0807})})), GTLS_ERR_PROTOCOL);
  EXPECT_EQ(gtls_conn_alert(r.w.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
}

TEST(ClientAnswer, TheClientsRequiredPolicyIsHeldToTheServersPath) {
  /* A server chain asserting the policy, and the default one asserting none. */
  for (int with : {1, 0}) {
    SCOPED_TRACE(with);
    World w;
    const unsigned char * pp[] = {kPolicy.data()};
    const size_t pl[] = {kPolicy.size()};
    w.cfg.required_policies = pp;
    w.cfg.required_policy_lens = pl;
    w.cfg.required_policy_count = 1;
    w.build();
    SimOptions o = w.server_options();
    if (with != 0) {
      CertSpec i;
      i.subject = "inter";
      i.issuer = "root";
      i.key_tag = 2;
      i.signer_tag = 1;
      i.ca = true;
      i.policies = {kPolicy};
      CertSpec l;
      l.dns = "example.test";
      l.has_eku = true;
      l.eku_server = true;
      l.policies = {kPolicy};
      o.chain = {make_cert(l), make_cert(i)};
    }
    SimServer s(o);
    GTLS_Result r = w.run(s);
    if (with != 0) {
      ASSERT_EQ(r, GTLS_OK) << result_name(gtls_conn_failure(w.conn));
      GTLS_PeerChain pc;
      ASSERT_EQ(gtls_conn_peer_chain(w.conn, &pc), GTLS_OK);
      size_t cursor = 0;
      const unsigned char * oidp = nullptr;
      size_t len = 0;
      ASSERT_EQ(gcert_policy_set_next(&pc.policies, &cursor, &oidp, &len), GCERT_OK);
      EXPECT_EQ(Bytes(oidp, oidp + len), kPolicy);
    } else {
      EXPECT_EQ(r, GTLS_ERR_CERT_INVALID);
      EXPECT_EQ(gtls_conn_alert(w.conn), GTLS_ALERT_BAD_CERTIFICATE);
    }
  }
}

/* ----------------------------------------------------------------- tickets */

TEST(ClientAuthTickets, AServerThatAuthenticatedTheClientIssuesATicketThatCarriesItsIdentity) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  for (GTLS_ClientAuthMode mode : {GTLS_CLIENT_AUTH_REQUEST, GTLS_CLIENT_AUTH_REQUIRE}) {
    SCOPED_TRACE(mode);
    Mtls<Pair> m(mode, {ca.root});
    m.p.keys = {tkey(1)};
    m.identities({cred.get()});
    ASSERT_EQ(m.go(), GTLS_OK);
    ASSERT_TRUE(m.p.connected()) << m.why();
    ASSERT_GE(gtls_conn_session_count(m.p.c.conn), 1u);
    EXPECT_EQ(gtls_conn_ticket_withheld(m.p.s.conn), 0);
    GTLS_Session * session = nullptr;
    ASSERT_EQ(gtls_conn_session(m.p.c.conn, 0, &session), GTLS_OK);
    GTLS_SessionInfo info;
    ASSERT_EQ(gtls_session_info(session, &info), GTLS_OK);
    EXPECT_EQ(info.client_authenticated, 1);
    gtls_session_free(session);
  }
}

TEST(ClientAuthTickets, ADeclinedSessionResumesUnderRequestAndNotUnderRequire) {
  ClientCa ca("client", 11);
  Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUEST, {ca.root});
  m.p.keys = {tkey(1)};
  ASSERT_EQ(m.go(), GTLS_OK);
  ASSERT_TRUE(m.p.connected()) << m.why();
  ASSERT_EQ(gtls_conn_session_count(m.p.c.conn), 1u) << "unauthenticated: a ticket as ever";
  GTLS_Session * session = nullptr;
  ASSERT_EQ(gtls_conn_session(m.p.c.conn, 0, &session), GTLS_OK);

  /* Request: resumed, with no request in the PSK handshake. */
  ASSERT_EQ(m.p.again(session), GTLS_OK);
  m.p.run();
  ASSERT_TRUE(m.p.connected()) << m.why();
  EXPECT_EQ(gtls_conn_resumed(m.p.s.conn), 1);
  EXPECT_EQ(m.p.s.conn->cert_requested, 0);
  EXPECT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  EXPECT_EQ(status_of(m.p.c.conn), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  GTLS_PeerChain pc;
  ASSERT_EQ(gtls_conn_peer_chain(m.p.s.conn, &pc), GTLS_OK);
  EXPECT_EQ(pc.resumed, 1);
  EXPECT_EQ(pc.count, 0u);

  /* Require, same keys: the ticket is passed over and the client must
   * authenticate in a full handshake. */
  std::unique_ptr<Cred> cred = ca.leaf();
  Mtls<Pair> n(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
  n.p.keys = m.p.keys;
  n.identities({cred.get()});
  n.p.offer = session;
  ASSERT_EQ(n.go(), GTLS_OK);
  ASSERT_TRUE(n.p.connected()) << n.why();
  EXPECT_EQ(gtls_conn_resumed(n.p.s.conn), 0);
  EXPECT_EQ(status_of(n.p.s.conn), GTLS_CLIENT_AUTH_AUTHENTICATED);
  gtls_session_free(session);
}

TEST(ClientAuthTickets, APeerChainBeforeTheEndOfAResumedHandshakeSaysResumed) {
  ClientCa ca("client", 11);
  Mtls<MessagePair> m(GTLS_CLIENT_AUTH_REQUEST, {ca.root});
  m.p.keys = {tkey(1)};
  ASSERT_EQ(m.go(), GTLS_OK);
  ASSERT_TRUE(m.p.connected()) << m.why();
  GTLS_Session * session = nullptr;
  ASSERT_EQ(gtls_conn_session(m.p.c.conn, 0, &session), GTLS_OK);
  ASSERT_EQ(m.p.again(session), GTLS_OK);
  /* The ClientHello to the server, and the ServerHello back: both ends know
   * the handshake resumes, and neither has completed it. */
  Bytes hello = MessagePair::pending(m.p.c, GTLS_EPOCH_INITIAL);
  ASSERT_EQ(gtls_conn_feed(m.p.s.conn, GTLS_EPOCH_INITIAL, hello.data(), hello.size(), m.p.now), GTLS_OK);
  Bytes sh = MessagePair::pending(m.p.s, GTLS_EPOCH_INITIAL);
  ASSERT_EQ(gtls_conn_feed(m.p.c.conn, GTLS_EPOCH_INITIAL, sh.data(), sh.size(), m.p.now), GTLS_OK);
  for (GTLS_Conn * c : {m.p.c.conn, m.p.s.conn}) {
    ASSERT_FALSE(gtls_conn_is_connected(c));
    GTLS_PeerChain pc;
    std::memset(&pc, 0x55, sizeof pc);
    ASSERT_EQ(gtls_conn_peer_chain(c, &pc), GTLS_OK);
    EXPECT_EQ(pc.count, 0u);
    EXPECT_EQ(pc.resumed, 1);
  }
  gtls_session_free(session);
}

/* --------------------------------------------- the context's refusals */

namespace {

/** A context configuration with an identity and a trust store at hand. */
struct Cfg {
  std::unique_ptr<Cred> cred = ed_cred();
  std::unique_ptr<Trust> trust;
  ChainArrays arrays{*cred};
  GTLS_ContextConfig cfg;
  GTLS_Limits lim;
  explicit Cfg(GTLS_Role role) {
    gtls_context_config_default(&cfg);
    gtls_limits_default(&lim);
    cfg.limits = &lim;
    cfg.role = role;
    trust.reset(new Trust({cred->root}));
    if (role == GTLS_ROLE_CLIENT) {
      cfg.trust = trust->store;
    } else {
      cfg.chain = arrays.ptr.data();
      cfg.chain_lens = arrays.len.data();
      cfg.chain_count = arrays.ptr.size();
      cfg.key = cred->key;
    }
  }
  GTLS_Result make() {
    GTLS_Context * x = nullptr;
    GTLS_Result r = gtls_context_new(nullptr, &cfg, &x);
    gtls_context_free(x);
    return r;
  }
};

int deny(void *, const GTLS_Conn *, const GTLS_PeerChain *) { return 0; }
int pick(void *, const GTLS_Conn *, const GTLS_CertRequestInfo *, size_t * c) { *c = 0; return 1; }

}  // namespace

TEST(ClientAuthContext, AServerWithoutAModeRefusesEverySettingThatWouldDoNothing) {
  const GCERT_SigScheme ed[] = {GCERT_SIG_ED25519};
  const Bytes name = cn_name("x");
  const void * names[] = {name.data()};
  const size_t lens[] = {name.size()};
  const unsigned char * pols[] = {kPolicy.data()};
  const size_t pol_lens[] = {kPolicy.size()};
  const std::vector<std::pair<const char *, std::function<void(Cfg &)>>> cases = {
      {"trust", [](Cfg & c) { c.cfg.trust = c.trust->store; }},
      {"sig_algs_cert", [&ed](Cfg & c) { c.cfg.sig_algs_cert = ed; c.cfg.sig_alg_cert_count = 1; }},
      {"ca_hints none", [](Cfg & c) { c.cfg.ca_hints = GTLS_CA_HINTS_NONE; }},
      {"ca_hints list", [&](Cfg & c) {
         c.cfg.ca_hints = GTLS_CA_HINTS_LIST;
         c.cfg.ca_hint_names = names;
         c.cfg.ca_hint_name_lens = lens;
         c.cfg.ca_hint_count = 1;
       }},
      {"required_policies", [&](Cfg & c) {
         c.cfg.required_policies = pols;
         c.cfg.required_policy_lens = pol_lens;
         c.cfg.required_policy_count = 1;
       }},
      {"peer_policy", [](Cfg & c) { c.cfg.peer_policy = &deny; }},
  };
  for (const auto & k : cases) {
    SCOPED_TRACE(k.first);
    Cfg c(GTLS_ROLE_SERVER);
    k.second(c);
    EXPECT_EQ(c.make(), GTLS_ERR_INVALID);
    /* The same with a mode and its trust store is taken. */
    c.cfg.client_auth = GTLS_CLIENT_AUTH_REQUEST;
    c.cfg.trust = c.trust->store;
    EXPECT_EQ(c.make(), GTLS_OK);
  }
}

TEST(ClientAuthContext, AModeNeedsTrustAndValuesInRangeUnderEitherVersion) {
  Cfg c(GTLS_ROLE_SERVER);
  c.cfg.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
  EXPECT_EQ(c.make(), GTLS_ERR_INVALID) << "no trust store";
  c.cfg.trust = c.trust->store;
  EXPECT_EQ(c.make(), GTLS_OK);
  c.cfg.client_auth = static_cast<GTLS_ClientAuthMode>(3);
  EXPECT_EQ(c.make(), GTLS_ERR_INVALID);
  c.cfg.client_auth = GTLS_CLIENT_AUTH_REQUEST;
  c.cfg.ca_hints = static_cast<GTLS_CaHints>(3);
  EXPECT_EQ(c.make(), GTLS_ERR_INVALID);
  c.cfg.ca_hints = GTLS_CA_HINTS_ANCHORS;
  c.cfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  EXPECT_EQ(c.make(), GTLS_OK) << "TLS 1.2 beside 1.3";
  c.cfg.versions = GTLS_VERSION_TLS12;
  EXPECT_EQ(c.make(), GTLS_OK) << "and alone";
  c.cfg.trust = nullptr;
  EXPECT_EQ(c.make(), GTLS_ERR_INVALID) << "no trust store, under 1.2 too";
  c.cfg.trust = c.trust->store;
  c.cfg.versions = GTLS_VERSION_TLS13;
  c.cfg.select_identity = &pick;
  EXPECT_EQ(c.make(), GTLS_ERR_INVALID) << "a server does not choose a client identity";
}

TEST(ClientAuthContext, TheHintListMustBeConsistentAndNamesWellFormed) {
  const Bytes good = cn_name("a CA");
  const Bytes bad = {0x04, 0x01, 0x00};
  Cfg c(GTLS_ROLE_SERVER);
  c.cfg.client_auth = GTLS_CLIENT_AUTH_REQUEST;
  c.cfg.trust = c.trust->store;
  const void * names[] = {good.data()};
  const size_t lens[] = {good.size()};
  c.cfg.ca_hints = GTLS_CA_HINTS_LIST;
  EXPECT_EQ(c.make(), GTLS_ERR_INVALID) << "a list with no names";
  c.cfg.ca_hint_names = names;
  c.cfg.ca_hint_name_lens = lens;
  c.cfg.ca_hint_count = 1;
  EXPECT_EQ(c.make(), GTLS_OK);
  c.cfg.ca_hint_name_lens = nullptr;
  EXPECT_EQ(c.make(), GTLS_ERR_INVALID);
  c.cfg.ca_hint_name_lens = lens;
  c.cfg.ca_hints = GTLS_CA_HINTS_ANCHORS;
  EXPECT_EQ(c.make(), GTLS_ERR_INVALID) << "names without the list setting";
  c.cfg.ca_hints = GTLS_CA_HINTS_LIST;
  const void * bad_names[] = {bad.data()};
  const size_t bad_lens[] = {bad.size()};
  c.cfg.ca_hint_names = bad_names;
  c.cfg.ca_hint_name_lens = bad_lens;
  EXPECT_EQ(c.make(), GTLS_ERR_INVALID) << "not a DER Name";
  /* A name in the list that is not there: a null pointer, or no bytes. */
  const void * null_names[] = {good.data(), nullptr};
  const size_t two_lens[] = {good.size(), good.size()};
  c.cfg.ca_hint_names = null_names;
  c.cfg.ca_hint_name_lens = two_lens;
  c.cfg.ca_hint_count = 2;
  EXPECT_EQ(c.make(), GTLS_ERR_INVALID) << "a null name";
  const void * two_names[] = {good.data(), good.data()};
  const size_t zero_lens[] = {good.size(), 0};
  c.cfg.ca_hint_names = two_names;
  c.cfg.ca_hint_name_lens = zero_lens;
  EXPECT_EQ(c.make(), GTLS_ERR_INVALID) << "a name of no bytes";
  c.cfg.ca_hint_name_lens = two_lens;
  EXPECT_EQ(c.make(), GTLS_OK) << "the same two names, whole";
}

TEST(ClientAuthContext, HintsPastWhatTheMessageCarriesAreALimitNeverCutShort) {
  const Bytes big(0x10000, 0x30);
  const Bytes name = cn_name(std::string(4000, 'n'));
  std::vector<const void *> names;
  std::vector<size_t> lens;
  for (int i = 0; i < 17; i++) {
    names.push_back(name.data());
    lens.push_back(name.size());
  }
  Cfg c(GTLS_ROLE_SERVER);
  c.cfg.client_auth = GTLS_CLIENT_AUTH_REQUEST;
  c.cfg.trust = c.trust->store;
  c.cfg.ca_hints = GTLS_CA_HINTS_LIST;
  /* One name over 65535 bytes. */
  const void * one[] = {big.data()};
  const size_t one_len[] = {big.size()};
  c.cfg.ca_hint_names = one;
  c.cfg.ca_hint_name_lens = one_len;
  c.cfg.ca_hint_count = 1;
  EXPECT_EQ(c.make(), GTLS_ERR_LIMIT);
  /* Seventeen of 4000-odd bytes: past the extension's 65535. */
  c.cfg.ca_hint_names = names.data();
  c.cfg.ca_hint_name_lens = lens.data();
  c.cfg.ca_hint_count = names.size();
  EXPECT_EQ(c.make(), GTLS_ERR_LIMIT);
  /* Fifteen fit the extension... */
  c.cfg.ca_hint_count = 15;
  c.lim.max_output_bytes = 1u << 20;
  EXPECT_EQ(c.make(), GTLS_OK);
  /* ...but not beside the Certificate in a smaller output queue. */
  c.lim.max_output_bytes = 60000;
  EXPECT_EQ(c.make(), GTLS_ERR_LIMIT);
  /* And the request built from the anchors' names, or none, is held to the
   * same: an output queue just big enough for the Certificate and the room
   * beside it (which the identity alone is held to) has none for it. */
  c.cfg.ca_hints = GTLS_CA_HINTS_ANCHORS;
  c.cfg.ca_hint_names = nullptr;
  c.cfg.ca_hint_name_lens = nullptr;
  c.cfg.ca_hint_count = 0;
  size_t chain = 8u + 5u * c.cred->chain.size();
  for (const Bytes & d : c.cred->chain) {
    chain += d.size();
  }
  c.lim.max_output_bytes = static_cast<uint32_t>(chain + 1024u);
  EXPECT_EQ(c.make(), GTLS_ERR_LIMIT);
  c.cfg.ca_hints = GTLS_CA_HINTS_NONE;
  EXPECT_EQ(c.make(), GTLS_ERR_LIMIT);
  c.cfg.client_auth = GTLS_CLIENT_AUTH_NONE;
  c.cfg.trust = nullptr;
  c.cfg.ca_hints = GTLS_CA_HINTS_ANCHORS;
  EXPECT_EQ(c.make(), GTLS_OK) << "without a request the identity fits";
}

TEST(ClientAuthContext, RequiredPoliciesAreWellFormedOidsAndAtMostSixteen) {
  Cfg c(GTLS_ROLE_CLIENT);
  const std::vector<std::pair<Bytes, GTLS_Result>> oids = {
      {kPolicy, GTLS_OK},
      {Bytes{0x2a}, GTLS_OK},
      {Bytes(), GTLS_ERR_INVALID},
      {Bytes{0x2a, 0x81, 0x01}, GTLS_OK},
      {Bytes{0x80, 0x01}, GTLS_ERR_INVALID},          /* a subidentifier led by 0x80 (X.690 8.19.2) */
      {Bytes{0x2a, 0x80, 0x01}, GTLS_ERR_INVALID},    /* ... in any position */
      {Bytes{0x2a, 0x83}, GTLS_ERR_INVALID},          /* the last byte continues */
      {Bytes(255, 0x01), GTLS_OK},
      {Bytes(256, 0x01), GTLS_ERR_INVALID},
  };
  for (const auto & k : oids) {
    const unsigned char * p[] = {k.first.data()};
    const size_t l[] = {k.first.size()};
    c.cfg.required_policies = p;
    c.cfg.required_policy_lens = l;
    c.cfg.required_policy_count = 1;
    EXPECT_EQ(c.make(), k.second) << to_hex(k.first);
  }
  std::vector<const unsigned char *> many(17, kPolicy.data());
  std::vector<size_t> many_len(17, kPolicy.size());
  c.cfg.required_policies = many.data();
  c.cfg.required_policy_lens = many_len.data();
  c.cfg.required_policy_count = 16;
  EXPECT_EQ(c.make(), GTLS_OK);
  c.cfg.required_policy_count = 17;
  EXPECT_EQ(c.make(), GTLS_ERR_INVALID);
  c.cfg.required_policy_lens = nullptr;
  c.cfg.required_policy_count = 1;
  EXPECT_EQ(c.make(), GTLS_ERR_INVALID);
}

TEST(ClientAuthContext, AClientRefusesTheServersSettingsAndItsIdentitiesAreBounded) {
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  {
    Cfg c(GTLS_ROLE_CLIENT);
    c.cfg.client_auth = GTLS_CLIENT_AUTH_REQUEST;
    EXPECT_EQ(c.make(), GTLS_ERR_INVALID);
  }
  {
    Cfg c(GTLS_ROLE_CLIENT);
    c.cfg.ca_hints = GTLS_CA_HINTS_NONE;
    EXPECT_EQ(c.make(), GTLS_ERR_INVALID);
  }
  {
    Cfg c(GTLS_ROLE_CLIENT);
    c.cfg.select_identity = &pick;
    EXPECT_EQ(c.make(), GTLS_ERR_INVALID) << "a callback with nothing to choose from";
    ClientIds ids;
    ids.list(c.cfg, {cred.get()});
    EXPECT_EQ(c.make(), GTLS_OK);
  }
  {
    Cfg c(GTLS_ROLE_CLIENT);
    c.cfg.peer_policy = &deny;
    EXPECT_EQ(c.make(), GTLS_OK) << "a client may refuse a server's chain";
  }
  {
    Cfg c(GTLS_ROLE_CLIENT);
    std::vector<const Cred *> creds(GTLS_CLIENT_IDENTITIES_MAX, cred.get());
    ClientIds ids;
    ids.list(c.cfg, creds);
    EXPECT_EQ(c.make(), GTLS_OK);
    creds.push_back(cred.get());
    ids.list(c.cfg, creds);
    EXPECT_EQ(c.make(), GTLS_ERR_INVALID);
  }
  {
    Cfg c(GTLS_ROLE_CLIENT);
    ClientIds ids;
    ids.list(c.cfg, {cred.get(), cred.get()});
    c.cfg.default_identity = 1;
    EXPECT_EQ(c.make(), GTLS_ERR_INVALID) << "a client has no default to choose";
    c.cfg.default_identity = 0;
    const char * name[] = {"client.test"};
    ids.ids[0].names = name;
    ids.ids[0].name_count = 1;
    EXPECT_EQ(c.make(), GTLS_ERR_INVALID) << "a client's identity is not chosen by name";
  }
}

TEST(ClientAuth, ACompatibilityModeClientsChangeCipherSpecIsSkippedWhileTheServerWaits) {
  /* The client's dummy ChangeCipherSpec arrives just before its Certificate
   * (RFC 8446 appendix D.4), while the server waits for that Certificate. */
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> cred = ca.leaf();
  for (GTLS_ClientAuthMode mode : {GTLS_CLIENT_AUTH_REQUIRE, GTLS_CLIENT_AUTH_REQUEST}) {
    Mtls<Pair> m(mode, {ca.root});
    m.p.ccfg.middlebox_compat = 1;
    if (mode == GTLS_CLIENT_AUTH_REQUIRE) {
      m.identities({cred.get()});
    }
    ASSERT_EQ(m.go(), GTLS_OK);
    ASSERT_TRUE(m.p.connected()) << m.why();
    EXPECT_EQ(status_of(m.p.s.conn), mode == GTLS_CLIENT_AUTH_REQUIRE ? GTLS_CLIENT_AUTH_AUTHENTICATED
                                                                      : GTLS_CLIENT_AUTH_DECLINED);
  }
}

TEST(ClientAuth, ThePathListsTheIssuersFromTheLeafWhateverOrderTheyWereSentIn) {
  /* root -> a -> b -> leaf, sent as leaf, an unrelated certificate, a, b:
   * the path is the leaf, b (index 3), a (index 2). */
  CertSpec r;
  r.subject = r.issuer = "deep root";
  r.key_tag = r.signer_tag = 51;
  r.ca = true;
  CertSpec a;
  a.subject = "deep a";
  a.issuer = "deep root";
  a.key_tag = 52;
  a.signer_tag = 51;
  a.ca = true;
  CertSpec b = a;
  b.subject = "deep b";
  b.issuer = "deep a";
  b.key_tag = 53;
  b.signer_tag = 52;
  CertSpec l;
  l.subject = "deep client";
  l.issuer = "deep b";
  l.key_tag = 54;
  l.signer_tag = 53;
  l.has_eku = true;
  l.eku_client = true;
  ClientCa other("other", 21);
  Cred cred;
  cred.root = make_cert(r);
  cred.chain = {make_cert(l), other.inter, make_cert(a), make_cert(b)};
  cred.pkcs8 = ed_pkcs8(54);
  cred.load_key();
  Policy pol;
  Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {other.root, cred.root});
  m.p.scfg.peer_policy = &Policy::fn;
  m.p.scfg.peer_policy_user = &pol;
  m.identities({&cred});
  ASSERT_EQ(m.go(), GTLS_OK);
  ASSERT_TRUE(m.p.connected()) << m.why();
  GTLS_PeerChain pc;
  ASSERT_EQ(gtls_conn_peer_chain(m.p.s.conn, &pc), GTLS_OK);
  EXPECT_EQ(pc.count, 4u);
  ASSERT_EQ(pc.path_count, 3u);
  EXPECT_EQ(pc.path[0], 0u);
  EXPECT_EQ(pc.path[1], 3u);
  EXPECT_EQ(pc.path[2], 2u);
  EXPECT_EQ(pc.anchor, 1u);
  ASSERT_EQ(pol.calls, 1);
  ASSERT_EQ(pol.seen.path_count, 3u);
  EXPECT_EQ(pol.seen.path[1], 3u);
  EXPECT_EQ(pol.seen.path[2], 2u);
}

TEST(ClientAnswer, ACertificateRequestInAHandshakeAPskAuthenticatesIsUnexpected) {
  /* RFC 8446 section 4.3.2: a server authenticating with a PSK sends none. */
  ClientCa ca("client", 11);
  for (int insert : {0, 1}) {
    SCOPED_TRACE(insert);
    Mtls<MessagePair> m(GTLS_CLIENT_AUTH_REQUEST, {ca.root});
    m.p.keys = {tkey(1)};
    ASSERT_EQ(m.go(), GTLS_OK);
    ASSERT_TRUE(m.p.connected()) << m.why();
    GTLS_Session * session = nullptr;
    ASSERT_EQ(gtls_conn_session(m.p.c.conn, 0, &session), GTLS_OK);
    ASSERT_EQ(m.p.again(session), GTLS_OK);
    const Bytes cr = cr_msg({sigs({0x0807})});
    run_edited(m.p, [insert, &cr](size_t i, Bytes & msg, GTLS_Conn *) {
      if (insert != 0 && i == 0) {
        EXPECT_EQ(msg[0], GTLS_HS_ENCRYPTED_EXTENSIONS);
        msg.insert(msg.end(), cr.begin(), cr.end());
      }
    }, false);
    if (insert == 0) {
      EXPECT_TRUE(m.p.connected()) << m.why();
      EXPECT_EQ(gtls_conn_resumed(m.p.c.conn), 1);
    } else {
      EXPECT_EQ(gtls_conn_failure(m.p.c.conn), GTLS_ERR_PROTOCOL);
      EXPECT_EQ(gtls_conn_alert(m.p.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
    }
    gtls_session_free(session);
  }
}

TEST(ClientAuthContext, TheLargestRequestTheExtensionsCanCarryIsBuilt) {
  /* The extensions of a CertificateRequest are at most 65535 bytes; a list
   * of names that brings them to exactly that is built, one byte more is a
   * limit. */
  Cfg c(GTLS_ROLE_SERVER);
  c.cfg.client_auth = GTLS_CLIENT_AUTH_REQUEST;
  c.cfg.trust = c.trust->store;
  c.cfg.ca_hints = GTLS_CA_HINTS_LIST;
  c.lim.max_output_bytes = 1u << 20;
  std::vector<Bytes> names(16, cn_name(std::string(4000, 'n')));
  names.push_back(Bytes());
  std::vector<const void *> ptr(names.size());
  std::vector<size_t> len(names.size());
  size_t best = 0;
  bool limited = false;
  for (size_t k = 1; k < 2000 && !limited; k++) {
    names.back() = cn_name(std::string(k, 'm'));
    for (size_t i = 0; i < names.size(); i++) {
      ptr[i] = names[i].data();
      len[i] = names[i].size();
    }
    c.cfg.ca_hint_names = ptr.data();
    c.cfg.ca_hint_name_lens = len.data();
    c.cfg.ca_hint_count = names.size();
    GTLS_Context * x = nullptr;
    GTLS_Result r = gtls_context_new(nullptr, &c.cfg, &x);
    if (r == GTLS_OK) {
      best = x->cr_len;
    } else {
      EXPECT_EQ(r, GTLS_ERR_LIMIT) << k;
      limited = true;
    }
    gtls_context_free(x);
  }
  EXPECT_TRUE(limited);
  EXPECT_EQ(best, 4u + 1u + 2u + 0xffffu) << "the largest built is the largest there is";
}

/* ------------------------------------------------------ the accessors */

TEST(ClientAuthAccessors, ArgumentsAndStatesBeforeTheHandshake) {
  ClientCa ca("client", 11);
  Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
  ASSERT_EQ(m.p.build(), GTLS_OK);
  GTLS_ClientAuthStatus st;
  GTLS_PeerChain pc;
  EXPECT_EQ(gtls_conn_client_auth(nullptr, &st, nullptr), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_client_auth(m.p.s.conn, nullptr, nullptr), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_client_auth(m.p.s.conn, &st, nullptr), GTLS_OK);
  EXPECT_EQ(st, GTLS_CLIENT_AUTH_NOT_REQUESTED);
  EXPECT_EQ(gtls_conn_peer_chain(nullptr, &pc), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_conn_peer_chain(m.p.s.conn, nullptr), GTLS_ERR_INVALID);
  std::memset(&pc, 0x55, sizeof pc);
  EXPECT_EQ(gtls_conn_peer_chain(m.p.s.conn, &pc), GTLS_OK);
  EXPECT_EQ(pc.count, 0u) << "nothing before the handshake ends";
  EXPECT_EQ(pc.path_count, 0u);
  EXPECT_EQ(pc.resumed, 0);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
