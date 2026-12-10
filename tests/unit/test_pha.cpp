/**
 * @file
 *
 * TLS 1.3 post-handshake client authentication, both roles (RFC 8446
 * sections 4.2.6, 4.3.2, 4.4, 4.4.2.4 and 4.6.2; RFC 8740 section 3; RFC
 * 9001 section 4.4): a real client and server over the record stream; the
 * client's answer and the server's check of it each against a Finished the
 * test computes on its own (the base key from the application traffic
 * secret of the generation that protects it, the transcript through the
 * client's Finished plus the request), so that a defect both ends share
 * cannot pass; KeyUpdates and application data before the answer, and
 * nothing between its messages; each refusal of either end, with its result
 * and alert; what the accessors report while the answer is half-read; and
 * the tickets issued after it, which carry the identity and whose nonces
 * are unique.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "clientauth.h"

#include <memory>
#include <set>

using namespace gtlstest;

namespace {

const GTLS_Suite kSuite = GTLS_SUITE_AES_128_GCM_SHA256;

/* ------------------------------------------------- the test's own key schedule */

/**
 * HKDF-Expand-Label for SHA-256 (RFC 8446 section 7.1; RFC 5869 section
 * 2.3), made from HMAC alone so that nothing of the library's schedule is in
 * it: one block, so at most 32 bytes.
 */
Bytes expand_label(const Bytes & secret, const std::string & label, const Bytes & context,
    size_t len = 32) {
  EXPECT_LE(len, 32u);
  const std::string full = "tls13 " + label;
  Bytes info;
  put16(info, static_cast<unsigned>(len));
  info.push_back(static_cast<unsigned char>(full.size()));
  info.insert(info.end(), full.begin(), full.end());
  info.push_back(static_cast<unsigned char>(context.size()));
  info.insert(info.end(), context.begin(), context.end());
  info.push_back(0x01);
  Bytes out(32);
  EXPECT_EQ(gsec_hmac(GSEC_HMAC_SHA256, secret.data(), secret.size(), info.data(), info.size(),
                out.data()),
      GSEC_OK);
  out.resize(len);
  return out;
}

/** application_traffic_secret_N from secret_0 (section 7.2). */
Bytes generation(const unsigned char * secret0, unsigned n) {
  Bytes s(secret0, secret0 + 32);
  for (unsigned i = 0; i < n; i++) {
    s = expand_label(s, "traffic upd", Bytes());
  }
  return s;
}

/** verify_data = HMAC(finished_key, th), finished_key from @p base (section 4.4.4). */
Bytes finished_mac(const Bytes & base, const Bytes & th) {
  const Bytes fk = expand_label(base, "finished", Bytes());
  Bytes out(32);
  EXPECT_EQ(gsec_hmac(GSEC_HMAC_SHA256, fk.data(), fk.size(), th.data(), th.size(), out.data()),
      GSEC_OK);
  return out;
}

/** The hash of @p base (a copy is extended, not it) and then @p msgs. */
Bytes hash_after(const GTLS_Transcript & base, const std::vector<Bytes> & msgs) {
  GTLS_Transcript t = base;
  for (const Bytes & m : msgs) {
    EXPECT_EQ(gtls_transcript_update(&t, m.data(), m.size()), GTLS_OK);
  }
  Bytes th(32);
  EXPECT_EQ(gtls_transcript_snapshot(&t, GTLS_HASH_SHA256, th.data()), GTLS_OK);
  gtls_transcript_wipe(&t);
  return th;
}

/**
 * That @p conn's kept transcript ends at the client's Finished: the
 * resumption_master_secret it holds is Derive-Secret(master, "res master",
 * that hash) (section 7.1), and nothing else in the schedule is. The
 * handshake's own tests pin resumption_master_secret to RFC 8448.
 */
void expect_base_is_through_client_finished(const GTLS_Conn * conn) {
  ASSERT_TRUE(conn->sec.schedule.has_res);
  Bytes th(32);
  ASSERT_EQ(gtls_transcript_snapshot(&conn->sec.transcript, GTLS_HASH_SHA256, th.data()), GTLS_OK);
  const Bytes master(conn->sec.schedule.master, conn->sec.schedule.master + 32);
  EXPECT_EQ(expand_label(master, "res master", th),
      Bytes(conn->sec.schedule.res, conn->sec.schedule.res + 32))
      << "the transcript a post-handshake answer starts from is the one through the client's Finished";
}

/** A handshake message: type, 24-bit length, body. */
Bytes hs(unsigned type, const Bytes & body) { return SimServer::wrap(type, body); }

/** An empty Certificate echoing @p context. */
Bytes empty_certificate(const Bytes & context) {
  Bytes body = lp8(context);
  SimServer::put24(body, 0);
  return hs(GTLS_HS_CERTIFICATE, body);
}

const Bytes kKeyUpdate = {GTLS_HS_KEY_UPDATE, 0, 0, 1, 0};

/* --------------------------------------------- one direction's records */

/** A record's content type and plaintext. */
struct Rec {
  unsigned type;
  Bytes pt;
};

/**
 * One direction of the record layer as the test keeps it: the traffic
 * secret of the current generation (derived by the test), its keys, and
 * their sequence number. Opening a record that carries a KeyUpdate moves on
 * to the next generation, as a reader does; so does sealing one.
 */
struct Dir {
  Bytes secret;
  unsigned gen;
  GTLS_RecordKeys k;

  Dir(const unsigned char * secret0, unsigned generation_n, uint64_t seq)
      : secret(generation(secret0, generation_n)), gen(generation_n) {
    std::memset(&k, 0, sizeof k);
    EXPECT_EQ(gtls_record_keys_from_secret(&k, kSuite, secret.data(), 0), GTLS_OK);
    k.seq = seq;
  }
  ~Dir() { gtls_record_keys_wipe(&k); }
  Dir(const Dir &) = delete;
  Dir & operator=(const Dir &) = delete;

  void next() {
    secret = expand_label(secret, "traffic upd", Bytes());
    gen++;
    gtls_record_keys_wipe(&k);
    EXPECT_EQ(gtls_record_keys_from_secret(&k, kSuite, secret.data(), 0), GTLS_OK);
  }

  /** That @p installed (a connection's keys of the same direction) are these. */
  void expect_same_as(const GTLS_RecordKeys & installed) const {
    EXPECT_EQ(Bytes(installed.key, installed.key + installed.key_len), Bytes(k.key, k.key + k.key_len))
        << "the test's generation " << gen << " is the connection's";
    EXPECT_EQ(installed.seq, k.seq);
  }

  static bool has_key_update(const Rec & r) {
    if (r.type != GTLS_CT_HANDSHAKE) {
      return false;
    }
    for (const Bytes & m : split_msgs(r.pt)) {
      if (m[0] == GTLS_HS_KEY_UPDATE) {
        return true;
      }
    }
    return false;
  }

  std::vector<Rec> open(const Bytes & wire, std::vector<unsigned> * gens = nullptr) {
    std::vector<Rec> out;
    size_t at = 0;
    while (at + 5 <= wire.size()) {
      const size_t n = (static_cast<size_t>(wire[at + 3]) << 8) | wire[at + 4];
      EXPECT_LE(at + 5 + n, wire.size());
      if (at + 5 + n > wire.size()) {
        break;
      }
      Bytes pt(GTLS_RECORD_CIPHER_MAX);
      size_t pt_len = 0;
      unsigned type = 0;
      EXPECT_EQ(gtls_record_open(&k, wire.data() + at, wire.data() + at + 5, n, 16384, pt.data(),
                    &pt_len, &type),
          GTLS_OK)
          << "record at " << at << " under generation " << gen;
      pt.resize(pt_len);
      if (gens != nullptr) {
        gens->push_back(gen);
      }
      out.push_back({type, pt});
      if (has_key_update(out.back())) {
        next();
      }
      at += 5 + n;
    }
    EXPECT_EQ(at, wire.size());
    return out;
  }

  Bytes seal(unsigned type, const Bytes & pt) {
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1 << 17);
    EXPECT_EQ(gtls_record_seal(&k, type, pt.data(), pt.size(), 0, &b), GTLS_OK);
    Bytes out(b.data, b.data + b.len);
    gtls_buf_free(&b);
    if (has_key_update({type, pt})) {
      next();
    }
    return out;
  }
};

/** The handshake messages of @p recs, in order, and (if asked) the generation of each one's record. */
std::vector<Bytes> handshake_msgs(const std::vector<Rec> & recs, const std::vector<unsigned> * gens = nullptr,
    std::vector<unsigned> * msg_gens = nullptr) {
  std::vector<Bytes> out;
  for (size_t i = 0; i < recs.size(); i++) {
    if (recs[i].type != GTLS_CT_HANDSHAKE) {
      continue;
    }
    for (Bytes & m : split_msgs(recs[i].pt)) {
      out.push_back(m);
      if (msg_gens != nullptr && gens != nullptr) {
        msg_gens->push_back((*gens)[i]);
      }
    }
  }
  return out;
}

const Bytes * find_msg(const std::vector<Bytes> & msgs, unsigned type) {
  for (const Bytes & m : msgs) {
    if (m[0] == type) {
      return &m;
    }
  }
  return nullptr;
}

/** The sequence number of the application keys an end has for one direction (0 before they are installed). */
uint64_t app_seq(const GTLS_Conn * c, bool write) {
  if (write) {
    return c->wr_epoch == GTLS_EPOCH_APPLICATION ? c->sec.wr.seq : 0u;
  }
  return c->rd_epoch == GTLS_EPOCH_APPLICATION ? c->sec.rd.seq : 0u;
}

Bytes take(GTLS_Conn * c) {
  Bytes out = stream_out(c);
  EXPECT_SCRATCH_WIPED(c);
  EXPECT_EQ(gtls_conn_stream_consume(c, out.size()), GTLS_OK);
  return out;
}

GTLS_Result give(GTLS_Conn * c, const Bytes & b) {
  size_t used = 0;
  GTLS_Result r = gtls_conn_stream_feed(c, b.data(), b.size(), kNow, &used);
  EXPECT_SCRATCH_WIPED(c);
  return r;
}

GTLS_PeerChain chain_of(const GTLS_Conn * c) {
  GTLS_PeerChain pc;
  EXPECT_EQ(gtls_conn_peer_chain(c, &pc), GTLS_OK);
  return pc;
}

/* ------------------------------------------------------------- the pair */

/**
 * A real stream pair, TLS 1.3 with one SHA-256 suite, both ends configured
 * for post-handshake authentication; the server in client-auth mode none
 * with the client CA as its trust, ticket keys, two tickets a handshake and
 * a counting peer policy; the client with one identity from that CA.
 */
struct Pha {
  ClientCa ca{"pha", 0x60};
  std::unique_ptr<Cred> id = ca.leaf();
  Mtls<Pair> m{GTLS_CLIENT_AUTH_NONE, {ca.root}};
  Policy pol;
  Chooser chooser;
  GTLS_Suite suite = kSuite;

  explicit Pha(bool with_identity = true) {
    m.p.ccfg.post_handshake_auth = 1;
    m.p.scfg.post_handshake_auth = 1;
    m.p.scfg.suites = &suite;
    m.p.scfg.suite_count = 1;
    m.p.scfg.ticket_count = 2;
    m.p.scfg.peer_policy = &Policy::fn;
    m.p.scfg.peer_policy_user = &pol;
    m.p.keys = {tkey(1)};
    if (with_identity) {
      m.identities({id.get()});
    }
  }

  void use_chooser() {
    m.p.ccfg.select_identity = &Chooser::fn;
    m.p.ccfg.select_identity_user = &chooser;
  }

  void connect() {
    ASSERT_EQ(m.go(), GTLS_OK);
    ASSERT_TRUE(m.p.connected()) << m.why();
  }

  GTLS_Conn * S() const { return m.p.s.conn; }
  GTLS_Conn * C() const { return m.p.c.conn; }
  void run() { m.p.run(); }
  std::string why() const { return m.why(); }

  /** The server's write direction, as the test derives it: generation @p n of s_ap. */
  std::unique_ptr<Dir> server_writes(unsigned n) {
    std::unique_ptr<Dir> d(new Dir(S()->sec.schedule.s_ap, n, app_seq(S(), true)));
    if (S()->wr_epoch == GTLS_EPOCH_APPLICATION) {
      d->expect_same_as(S()->sec.wr);
    }
    return d;
  }

  /** The client's write direction: generation @p n of c_ap, at the server's read position. */
  std::unique_ptr<Dir> client_writes(unsigned n) {
    std::unique_ptr<Dir> d(new Dir(C()->sec.schedule.c_ap, n, app_seq(C(), true)));
    if (C()->wr_epoch == GTLS_EPOCH_APPLICATION) {
      d->expect_same_as(C()->sec.wr);
    }
    if (S()->rd_epoch == GTLS_EPOCH_APPLICATION) {
      d->expect_same_as(S()->sec.rd);
    }
    return d;
  }

  /** The request the server sent (opened by the test), its records consumed but not delivered. */
  Bytes intercept_request(Dir & sdir) {
    std::vector<Rec> recs = sdir.open(take(S()));
    std::vector<Bytes> msgs = handshake_msgs(recs);
    const Bytes * cr = find_msg(msgs, GTLS_HS_CERTIFICATE_REQUEST);
    EXPECT_NE(cr, nullptr);
    return cr == nullptr ? Bytes() : *cr;
  }

  size_t sessions() const { return gtls_conn_session_count(C()); }
};

/** The 32-byte context of a CertificateRequest. */
Bytes context_of(const Bytes & cr) {
  EXPECT_GE(cr.size(), 5u + 32u);
  EXPECT_EQ(cr[4], 32u) << "a post-handshake request's context is 32 bytes";
  return Bytes(cr.begin() + 5, cr.begin() + 5 + cr[4]);
}

void expect_failed(const GTLS_Conn * c, GTLS_Result r, unsigned alert) {
  EXPECT_EQ(gtls_conn_failure(c), r) << result_name(gtls_conn_failure(c));
  EXPECT_EQ(gtls_conn_alert(c), alert);
}

}  // namespace

/* ======================================================== configuration */

TEST(PhaConfig, TheFlagNeedsTls13AndIsRefusedUnderQuic) {
  ClientCa ca("pha", 0x60);
  Trust trust({ca.root});
  for (int server = 0; server < 2; server++) {
    GTLS_ContextConfig cfg;
    gtls_context_config_default(&cfg);
    std::unique_ptr<Cred> cred = ed_cred();
    ClientIds sid;
    if (server) {
      cfg.role = GTLS_ROLE_SERVER;
      sid.shorthand(cfg, *cred);
      cfg.trust = trust.store;
    } else {
      cfg.trust = trust.store;
    }
    cfg.post_handshake_auth = 1;
    GTLS_Context * x = nullptr;
    EXPECT_EQ(gtls_context_new(nullptr, &cfg, &x), GTLS_OK) << "server " << server;
    gtls_context_free(x);
    x = nullptr;

    cfg.versions = GTLS_VERSION_TLS12;
    EXPECT_EQ(gtls_context_new(nullptr, &cfg, &x), GTLS_ERR_INVALID) << "TLS 1.2 only, server " << server;
    cfg.versions = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;
    EXPECT_EQ(gtls_context_new(nullptr, &cfg, &x), GTLS_OK) << "both versions, server " << server;
    gtls_context_free(x);
    x = nullptr;
    cfg.versions = GTLS_VERSION_TLS13;

    cfg.omit_end_of_early_data = 1;
    EXPECT_EQ(gtls_context_new(nullptr, &cfg, &x), GTLS_ERR_INVALID) << "QUIC, server " << server;
    cfg.omit_end_of_early_data = 0;
  }
}

TEST(PhaConfig, AServerFlagIsAClientAuthSetting) {
  ClientCa ca("pha", 0x60);
  Trust trust({ca.root});
  std::unique_ptr<Cred> cred = ed_cred();
  GTLS_ContextConfig cfg;
  gtls_context_config_default(&cfg);
  ClientIds sid;
  cfg.role = GTLS_ROLE_SERVER;
  sid.shorthand(cfg, *cred);
  const Bytes oid = kPolicy;
  const unsigned char * pol = oid.data();
  size_t pol_len = oid.size();
  cfg.required_policies = &pol;
  cfg.required_policy_lens = &pol_len;
  cfg.required_policy_count = 1;
  GTLS_Context * x = nullptr;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &x), GTLS_ERR_INVALID)
      << "mode none, no flag: a client-auth setting with nothing to apply it to";
  cfg.post_handshake_auth = 1;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &x), GTLS_ERR_INVALID) << "the flag needs a trust store";
  cfg.trust = trust.store;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &x), GTLS_OK) << "the flag makes them meaningful";
  gtls_context_free(x);
}

/** The server reads the extension from a raw ClientHello: empty, an offer; with a body, decode_error. */
TEST(PhaConfig, TheServerReadsTheOffer) {
  for (int body = 0; body < 3; body++) {
    SCOPED_TRACE(body);
    Pha t;
    HelloSpec h;
    if (body < 2) {
      h.extra.push_back(ext_of(GTLS_EXT_POST_HANDSHAKE_AUTH, body == 0 ? Bytes() : Bytes{0}));
    }
    t.m.p.raw_hello = h.build();
    ASSERT_EQ(t.m.p.build(), GTLS_OK);
    t.m.p.carry(t.m.p.c, t.m.p.s, 0);
    if (body == 1) {
      EXPECT_NE(gtls_conn_failure(t.S()), GTLS_OK);
      EXPECT_EQ(gtls_conn_alert(t.S()), GTLS_ALERT_DECODE_ERROR);
    } else {
      EXPECT_EQ(gtls_conn_failure(t.S()), GTLS_OK) << t.why();
      EXPECT_EQ(t.S()->pha_offered, body == 0 ? 1 : 0);
    }
  }
}

/* ======================================================== the answer */

TEST(Pha, AClientAnswersWithItsIdentity) {
  Pha t;
  t.connect();
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  EXPECT_EQ(status_of(t.C()), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  const size_t before = t.sessions();
  EXPECT_EQ(before, 2u);

  ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_PENDING);
  EXPECT_TRUE(peer_leaf(t.S()).empty());
  EXPECT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_ERR_INVALID)
      << "one request outstanding at a time";
  t.run();
  ASSERT_TRUE(t.m.p.connected()) << t.why();

  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_AUTHENTICATED);
  size_t idx = 99;
  EXPECT_EQ(status_of(t.C(), &idx), GTLS_CLIENT_AUTH_AUTHENTICATED);
  EXPECT_EQ(idx, 0u);
  EXPECT_EQ(peer_leaf(t.S()), t.id->chain[0]);
  GTLS_PeerChain pc = chain_of(t.S());
  EXPECT_EQ(pc.count, 2u);
  EXPECT_EQ(pc.post_handshake, 1);
  EXPECT_EQ(pc.resumed, 0);
  EXPECT_GT(pc.path_count, 0u);
  EXPECT_EQ(t.pol.calls, 1);
  EXPECT_EQ(t.pol.seen.post_handshake, 1);
  EXPECT_EQ(t.pol.chain, t.id->chain);
  EXPECT_EQ(chain_of(t.C()).post_handshake, 0) << "a client's view of the server's chain";
  EXPECT_TRUE(all_zero(&t.S()->sec.pha_transcript, sizeof t.S()->sec.pha_transcript))
      << "the answer's transcript is wiped once it is done with";
  EXPECT_TRUE(all_zero(&t.C()->sec.pha_transcript, sizeof t.C()->sec.pha_transcript));

  EXPECT_EQ(t.sessions(), before + 2) << "two more tickets, after the answer";
  EXPECT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUEST), GTLS_ERR_INVALID)
      << "one identity a connection";

  const Bytes up = pattern(3000, 4), down = pattern(2000, 5);
  t.m.p.send_all(t.m.p.c, t.m.p.s, up);
  t.m.p.send_all(t.m.p.s, t.m.p.c, down);
  EXPECT_EQ(t.m.p.s.got, up);
  EXPECT_EQ(t.m.p.c.got, down);
}

/**
 * The client's answer, opened by the test, against the Finished the test
 * computes: before any KeyUpdate; after one the client sent and the server
 * read; with one the client queued and has not sent when the request comes
 * (so the answer goes out under the generation after it); and with the
 * server's KeyUpdate asking for one in the same flight as the request.
 */
TEST(Pha, TheClientsFinishedIsTheRfcs) {
  for (int k = 0; k < 5; k++) {
    SCOPED_TRACE(k);
    Pha t;
    t.connect();
    expect_base_is_through_client_finished(t.C());
    unsigned cgen = 0, sgen = 0;
    if (k == 1 || k == 4) {
      /* sent and read before the request */
      ASSERT_EQ(gtls_conn_key_update(t.C(), 0), GTLS_OK);
      t.run();
      cgen = 1;
    }
    if (k == 4) {
      const Bytes d = pattern(100);
      t.m.p.send_all(t.m.p.c, t.m.p.s, d);
      ASSERT_EQ(gtls_conn_key_update(t.C(), 0), GTLS_OK);
      t.run();
      cgen = 2;
    }
    std::unique_ptr<Dir> sdir = t.server_writes(sgen);
    if (k == 3) {
      ASSERT_EQ(gtls_conn_key_update(t.S(), 1), GTLS_OK);
    }
    ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
    const Bytes to_client = take(t.S());
    std::vector<Rec> srecs = sdir->open(to_client);
    const std::vector<Bytes> smsgs = handshake_msgs(srecs);
    const Bytes * cr = find_msg(smsgs, GTLS_HS_CERTIFICATE_REQUEST);
    ASSERT_NE(cr, nullptr);
    EXPECT_EQ(cr->size() > 4 + 1 + 32 && (*cr)[4] == 32, true);

    std::unique_ptr<Dir> cdir = t.client_writes(cgen);
    if (k == 2) {
      ASSERT_EQ(gtls_conn_key_update(t.C(), 0), GTLS_OK);   /* queued, not sealed yet */
      EXPECT_EQ(t.C()->ku_queued, 1u);
    }
    GTLS_Transcript base = t.C()->sec.transcript;
    ASSERT_EQ(give(t.C(), to_client), GTLS_OK) << t.why();
    const Bytes answer = take(t.C());
    std::vector<unsigned> gens, msg_gens;
    std::vector<Rec> crecs = cdir->open(answer, &gens);
    const std::vector<Bytes> cmsgs = handshake_msgs(crecs, &gens, &msg_gens);
    std::vector<Bytes> ans;
    unsigned fin_gen = 0;
    for (size_t i = 0; i < cmsgs.size(); i++) {
      if (cmsgs[i][0] != GTLS_HS_KEY_UPDATE) {
        ans.push_back(cmsgs[i]);
        fin_gen = msg_gens[i];
      }
    }
    ASSERT_EQ(ans.size(), 3u);
    EXPECT_EQ(ans[0][0], GTLS_HS_CERTIFICATE);
    EXPECT_EQ(ans[1][0], GTLS_HS_CERTIFICATE_VERIFY);
    ASSERT_EQ(ans[2][0], GTLS_HS_FINISHED);
    EXPECT_EQ(Bytes(ans[0].begin() + 4, ans[0].begin() + 5 + 32), Bytes(cr->begin() + 4, cr->begin() + 5 + 32))
        << "the context echoed";
    const unsigned want_gen = (k == 2 || k == 3) ? cgen + 1 : cgen;
    EXPECT_EQ(fin_gen, want_gen) << "the Finished goes out under the generation after any KeyUpdate queued ahead";
    const Bytes th = hash_after(base, {*cr, ans[0], ans[1]});
    const Bytes want = finished_mac(generation(t.C()->sec.schedule.c_ap, fin_gen), th);
    EXPECT_EQ(Bytes(ans[2].begin() + 4, ans[2].end()), want)
        << "HMAC(finished_key(client_application_traffic_secret_N), Hash(handshake through client Finished, request, Certificate, CertificateVerify))";
    gtls_transcript_wipe(&base);

    ASSERT_EQ(give(t.S(), answer), GTLS_OK) << t.why();
    t.run();
    EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_AUTHENTICATED) << t.why();
    EXPECT_TRUE(t.m.p.connected());
  }
}

/**
 * The server's check against an answer the test makes: an empty
 * Certificate and a Finished computed on the test's own key schedule,
 * sealed under the client's keys of the right generation, after none, one
 * or two KeyUpdates; and refused when the Finished is keyed from the wrong
 * generation, or omits the request from its transcript.
 */
TEST(Pha, TheServerChecksTheFinishedTheRfcsWay) {
  for (unsigned kus = 0; kus < 3; kus++) {
    for (int wrong = 0; wrong < 3; wrong++) {
      SCOPED_TRACE(std::to_string(kus) + "/" + std::to_string(wrong));
      if (wrong == 1 && kus == 0) {
        continue;
      }
      Pha t;
      t.connect();
      expect_base_is_through_client_finished(t.S());
      for (unsigned i = 0; i < kus; i++) {
        ASSERT_EQ(gtls_conn_key_update(t.C(), 0), GTLS_OK);
        t.run();
      }
      std::unique_ptr<Dir> sdir = t.server_writes(0);
      ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUEST), GTLS_OK);
      const Bytes cr = t.intercept_request(*sdir);
      const Bytes cert = empty_certificate(context_of(cr));
      const Bytes th = wrong == 2 ? hash_after(t.S()->sec.transcript, {cert})
                                  : hash_after(t.S()->sec.transcript, {cr, cert});
      const unsigned key_gen = wrong == 1 ? kus - 1 : kus;
      const Bytes fin = hs(GTLS_HS_FINISHED, finished_mac(generation(t.C()->sec.schedule.c_ap, key_gen), th));
      std::unique_ptr<Dir> cdir = t.client_writes(kus);
      const GTLS_Result r = give(t.S(), cdir->seal(GTLS_CT_HANDSHAKE, cat(cert, fin)));
      if (wrong == 0) {
        EXPECT_EQ(r, GTLS_OK) << t.why();
        EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_DECLINED);
        EXPECT_TRUE(gtls_conn_is_connected(t.S()));
        EXPECT_EQ(t.pol.calls, 0);
      } else {
        EXPECT_EQ(r, GTLS_ERR_FINISHED);
        expect_failed(t.S(), GTLS_ERR_FINISHED, GTLS_ALERT_DECRYPT_ERROR);
        EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_PENDING) << "a bad Finished is no verdict on a certificate";
      }
    }
  }
}

/** Two requests in turn: each answer's transcript starts again from the client's Finished. */
TEST(Pha, ADeclineThenAnIdentity) {
  Pha t;
  t.use_chooser();
  t.chooser.ret = 0;
  t.connect();
  const size_t before = t.sessions();
  ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUEST), GTLS_OK);
  t.run();
  ASSERT_TRUE(t.m.p.connected()) << t.why();
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_DECLINED);
  EXPECT_EQ(status_of(t.C()), GTLS_CLIENT_AUTH_DECLINED_BY_CALLBACK);
  EXPECT_EQ(t.chooser.calls, 1);
  EXPECT_EQ(t.sessions(), before) << "no tickets for a client that declined";
  EXPECT_TRUE(all_zero(&t.S()->sec.pha_transcript, sizeof t.S()->sec.pha_transcript));
  EXPECT_TRUE(all_zero(&t.C()->sec.pha_transcript, sizeof t.C()->sec.pha_transcript));
  EXPECT_TRUE(peer_leaf(t.S()).empty());

  t.chooser.ret = 1;
  ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_PENDING);
  t.run();
  ASSERT_TRUE(t.m.p.connected()) << t.why();
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_AUTHENTICATED);
  EXPECT_EQ(status_of(t.C()), GTLS_CLIENT_AUTH_AUTHENTICATED);
  EXPECT_EQ(t.chooser.calls, 2);
  EXPECT_EQ(peer_leaf(t.S()), t.id->chain[0]);
  EXPECT_EQ(t.sessions(), before + 2);
}

TEST(Pha, AClientWithNoIdentityDeclines) {
  Pha t(false);
  t.connect();
  ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUEST), GTLS_OK);
  t.run();
  ASSERT_TRUE(t.m.p.connected()) << t.why();
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_DECLINED);
  EXPECT_EQ(status_of(t.C()), GTLS_CLIENT_AUTH_DECLINED_NONE_CONFIGURED);
  const Bytes d = pattern(500);
  t.m.p.send_all(t.m.p.c, t.m.p.s, d);
  EXPECT_EQ(t.m.p.s.got, d) << "the connection goes on";

  /* Under require, the same answer is refused. */
  ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
  t.run();
  expect_failed(t.S(), GTLS_ERR_CERT_REQUIRED, GTLS_ALERT_CERTIFICATE_REQUIRED);
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_REFUSED);
  EXPECT_EQ(gtls_conn_peer_alert(t.C()), GTLS_ALERT_CERTIFICATE_REQUIRED);
}

/* ================================================ interleaving (4.6.2) */

/**
 * Between the request and the client's Certificate the client may go on:
 * its application data is delivered, and its KeyUpdates (asking for one
 * back, too) are read; the answer then verifies under the generation it
 * came under.
 */
TEST(Pha, DataAndKeyUpdatesBeforeTheAnswer) {
  for (int k = 0; k < 3; k++) {
    SCOPED_TRACE(k);
    Pha t;
    t.connect();
    ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
    const Bytes held = take(t.S());
    const Bytes d = pattern(5000, 9);
    t.m.p.send_all(t.m.p.c, t.m.p.s, d);
    if (k >= 1) {
      ASSERT_EQ(gtls_conn_key_update(t.C(), k == 2 ? 1 : 0), GTLS_OK);
      t.m.p.carry(t.m.p.c, t.m.p.s, 0);
    }
    EXPECT_EQ(t.m.p.s.got, d) << "delivered while the request was outstanding";
    EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_PENDING);
    ASSERT_TRUE(gtls_conn_is_connected(t.S())) << t.why();
    ASSERT_EQ(give(t.C(), held), GTLS_OK);
    t.run();
    ASSERT_TRUE(t.m.p.connected()) << t.why();
    EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_AUTHENTICATED);
    const Bytes back = pattern(700, 3);
    t.m.p.send_all(t.m.p.s, t.m.p.c, back);
    EXPECT_EQ(t.m.p.c.got, back);
  }
}

/**
 * The client's real answer, opened and sealed again one message a record,
 * with something else between two of its messages: refused with
 * unexpected_message wherever it falls. Without the intruder the same
 * records are accepted, which is what shows the re-sealing is faithful.
 */
TEST(Pha, NothingBetweenTheAnswersMessages) {
  struct Intruder {
    const char * name;
    unsigned type;
    Bytes pt;
  };
  const Intruder intruders[] = {
      {"none", 0, Bytes()},
      {"application data", GTLS_CT_APPLICATION_DATA, Bytes{'h', 'i'}},
      {"KeyUpdate", GTLS_CT_HANDSHAKE, kKeyUpdate},
      {"a second Certificate", GTLS_CT_HANDSHAKE, empty_certificate(Bytes(32, 0))},
      {"a NewSessionTicket", GTLS_CT_HANDSHAKE, hs(GTLS_HS_NEW_SESSION_TICKET, Bytes(13, 0))},
  };
  for (const Intruder & in : intruders) {
    for (size_t after = 1; after <= 2; after++) {
      SCOPED_TRACE(std::string(in.name) + " after message " + std::to_string(after));
      if (in.type == 0 && after == 2) {
        continue;
      }
      Pha t;
      t.connect();
      ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
      std::unique_ptr<Dir> opener = t.client_writes(0);
      std::unique_ptr<Dir> sealer = t.client_writes(0);
      ASSERT_EQ(give(t.C(), take(t.S())), GTLS_OK);
      const std::vector<Bytes> ans = handshake_msgs(opener->open(take(t.C())));
      ASSERT_EQ(ans.size(), 3u);
      Bytes wire;
      for (size_t i = 0; i < ans.size(); i++) {
        wire = cat(wire, sealer->seal(GTLS_CT_HANDSHAKE, ans[i]));
        if (in.type != 0 && i + 1 == after) {
          wire = cat(wire, sealer->seal(in.type, in.pt));
        }
      }
      const GTLS_Result r = give(t.S(), wire);
      if (in.type == 0) {
        EXPECT_EQ(r, GTLS_OK) << t.why();
        EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_AUTHENTICATED);
      } else {
        EXPECT_EQ(r, GTLS_ERR_PROTOCOL);
        expect_failed(t.S(), GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE);
        EXPECT_TRUE(t.m.p.s.got.empty()) << "nothing delivered";
        const unsigned char * der = nullptr;
        size_t n = 0;
        EXPECT_EQ(gtls_conn_peer_certificate(t.S(), &der, &n), GTLS_ERR_FAILED);
      }
    }
  }
}

/** An answer's message with no request outstanding, or out of its order: unexpected_message. */
TEST(Pha, AnAnswerNobodyAskedFor) {
  const unsigned types[] = {GTLS_HS_CERTIFICATE, GTLS_HS_CERTIFICATE_VERIFY, GTLS_HS_FINISHED};
  for (int requested = 0; requested < 2; requested++) {
    for (unsigned type : types) {
      SCOPED_TRACE(std::to_string(requested) + "/" + std::to_string(type));
      if (requested && type == GTLS_HS_CERTIFICATE) {
        continue; /* that is the answer */
      }
      Pha t;
      t.connect();
      if (requested) {
        ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUEST), GTLS_OK);
        (void)take(t.S());
      }
      Bytes msg = type == GTLS_HS_CERTIFICATE ? empty_certificate(Bytes())
                                              : hs(type, Bytes(type == GTLS_HS_FINISHED ? 32 : 8, 1));
      std::unique_ptr<Dir> cdir = t.client_writes(0);
      EXPECT_EQ(give(t.S(), cdir->seal(GTLS_CT_HANDSHAKE, msg)), GTLS_ERR_PROTOCOL);
      expect_failed(t.S(), GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE);
    }
  }
}

/* ======================================================= the server's checks */

TEST(Pha, AContextThatIsNotTheRequests) {
  for (int k = 0; k < 3; k++) {
    SCOPED_TRACE(k);
    Pha t;
    t.connect();
    std::unique_ptr<Dir> sdir = t.server_writes(0);
    ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUEST), GTLS_OK);
    const Bytes cr = t.intercept_request(*sdir);
    Bytes ctx = context_of(cr);
    if (k == 0) {
      ctx[31] ^= 1;
    } else if (k == 1) {
      ctx.clear();   /* the handshake's */
    } else {
      ctx.pop_back();
    }
    const Bytes cert = empty_certificate(ctx);
    std::unique_ptr<Dir> cdir = t.client_writes(0);
    EXPECT_EQ(give(t.S(), cdir->seal(GTLS_CT_HANDSHAKE, cert)), GTLS_ERR_PROTOCOL);
    expect_failed(t.S(), GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER);
    EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_REFUSED);
  }
}

/* The request asks for staples (status_request, empty), as the handshake's
 * does: a staple with the chain is taken with it, and judged once the
 * answer's Finished is in; here a CertificateVerify is due next either way. */
TEST(Pha, TheRequestAsksForStaplesAndTheAnswerMayCarryThem) {
  const Bytes staple{1, 0, 0, 5, 0x30, 0x03, 0x0a, 0x01, 0x01};
  for (int with_staple = 0; with_staple < 2; with_staple++) {
    SCOPED_TRACE(with_staple);
    Pha t;
    t.connect();
    std::unique_ptr<Dir> sdir = t.server_writes(0);
    ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUEST), GTLS_OK);
    const Bytes cr = t.intercept_request(*sdir);
    {
      GTLS_Limits lim;
      gtls_limits_default(&lim);
      GTLS_CertRequest parsed;
      unsigned alert = 0;
      ASSERT_EQ(gtls_msg_parse_certificate_request(cr.data() + 4, cr.size() - 4, &lim, &parsed, &alert),
          GTLS_OK);
      EXPECT_EQ(parsed.has_status_request, 1) << "the request asks for staples";
    }
    Bytes entries;
    for (const Bytes & c : t.id->chain) {
      SimServer::put24(entries, static_cast<unsigned>(c.size()));
      entries.insert(entries.end(), c.begin(), c.end());
      const Bytes ext = with_staple ? ext_of(GTLS_EXT_STATUS_REQUEST, staple) : Bytes();
      put16(entries, static_cast<unsigned>(ext.size()));
      entries.insert(entries.end(), ext.begin(), ext.end());
    }
    Bytes body = lp8(context_of(cr));
    SimServer::put24(body, static_cast<unsigned>(entries.size()));
    body.insert(body.end(), entries.begin(), entries.end());
    std::unique_ptr<Dir> cdir = t.client_writes(0);
    const GTLS_Result r = give(t.S(), cdir->seal(GTLS_CT_HANDSHAKE, hs(GTLS_HS_CERTIFICATE, body)));
    EXPECT_EQ(r, GTLS_OK) << t.why();
    EXPECT_EQ(gtls_conn_failure(t.S()), GTLS_OK) << "the chain was taken; a CertificateVerify is due";
    EXPECT_EQ(t.S()->staples != nullptr, with_staple != 0) << "the staple is kept for the check";
  }
}

/* Every request this library sends asks for staples, so the refusal of a
 * staple the request did not ask for (RFC 8446 section 4.4.2:
 * unsupported_extension, before the chain is judged) is kept for a request
 * that stopped asking. Here the request's record of having asked is cleared
 * after it is sent, which no public call can do: the staple is then refused,
 * and the same answer without one, the control, is taken. */
TEST(Pha, AStapleARequestThatDidNotAskForIsRefused) {
  const Bytes staple{1, 0, 0, 5, 0x30, 0x03, 0x0a, 0x01, 0x01};
  for (int with_staple = 0; with_staple < 2; with_staple++) {
    SCOPED_TRACE(with_staple);
    Pha t;
    t.connect();
    std::unique_ptr<Dir> sdir = t.server_writes(0);
    ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUEST), GTLS_OK);
    const Bytes cr = t.intercept_request(*sdir);
    ASSERT_EQ(t.S()->cr_status_asked, 1);
    t.S()->cr_status_asked = 0;
    Bytes entries;
    for (const Bytes & c : t.id->chain) {
      SimServer::put24(entries, static_cast<unsigned>(c.size()));
      entries.insert(entries.end(), c.begin(), c.end());
      const Bytes ext = with_staple ? ext_of(GTLS_EXT_STATUS_REQUEST, staple) : Bytes();
      put16(entries, static_cast<unsigned>(ext.size()));
      entries.insert(entries.end(), ext.begin(), ext.end());
    }
    Bytes body = lp8(context_of(cr));
    SimServer::put24(body, static_cast<unsigned>(entries.size()));
    body.insert(body.end(), entries.begin(), entries.end());
    std::unique_ptr<Dir> cdir = t.client_writes(0);
    const GTLS_Result r = give(t.S(), cdir->seal(GTLS_CT_HANDSHAKE, hs(GTLS_HS_CERTIFICATE, body)));
    if (with_staple) {
      EXPECT_EQ(r, GTLS_ERR_PROTOCOL);
      expect_failed(t.S(), GTLS_ERR_PROTOCOL, GTLS_ALERT_UNSUPPORTED_EXTENSION);
      EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_REFUSED);
    } else {
      EXPECT_EQ(r, GTLS_OK) << t.why();
      EXPECT_EQ(gtls_conn_failure(t.S()), GTLS_OK) << "the chain was taken; a CertificateVerify is due";
    }
  }
}

/* A post-handshake message longer than one record goes in as many records
 * as it needs (RFC 8446 section 5.1), as the handshake's messages do: a
 * request carrying five CA names of nearly 4,000 bytes each (more than
 * 2^14 bytes in all, which the context allows) is sent and answered, and so
 * is an answer whose Certificate passes 2^14 bytes, its leaf within the
 * peer's 16,384-byte bound for one certificate. Each was refused with
 * internal_error when the queue was flushed. */
TEST(Pha, AMessageLongerThanARecordIsSentInSeveralRecords) {
  for (int long_answer = 0; long_answer < 2; long_answer++) {
    SCOPED_TRACE(long_answer);
    Pha t;
    std::vector<Bytes> hints;
    std::vector<const void *> names;
    std::vector<size_t> lens;
    size_t answer = 0;
    if (long_answer) {
      /* The leaf's subject is lengthened until the Certificate message (its
       * header, an empty context, the list's length, and each entry's length
       * and empty extensions) passes a record, the leaf staying within 16 KiB. */
      for (size_t pad = 15000; pad < 16384 && answer <= GTLS_RECORD_PLAIN_MAX; pad += 64) {
        t.id = t.ca.leaf([pad](CertSpec & l) { l.subject += std::string(pad, 's'); });
        answer = 4u + 1u + 3u;
        for (const Bytes & d : t.id->chain) {
          answer += 3u + d.size() + 2u;
        }
        if (t.id->chain[0].size() > 16384u) {
          answer = 0;
          break;
        }
      }
      ASSERT_GT(answer, static_cast<size_t>(GTLS_RECORD_PLAIN_MAX));
      t.m.identities({t.id.get()});
    } else {
      for (int i = 0; i < 5; i++) {
        hints.push_back(cn_name(std::string(3980, static_cast<char>('a' + i))));
      }
      hints.push_back(cn_name(t.ca.name + " inter"));
      for (const Bytes & h : hints) {
        names.push_back(h.data());
        lens.push_back(h.size());
      }
      t.m.p.scfg.ca_hints = GTLS_CA_HINTS_LIST;
      t.m.p.scfg.ca_hint_names = names.data();
      t.m.p.scfg.ca_hint_name_lens = lens.data();
      t.m.p.scfg.ca_hint_count = names.size();
    }
    t.connect();
    ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
    const size_t queued = t.S()->out[GTLS_EPOCH_APPLICATION].len;
    if (!long_answer) {
      ASSERT_GT(queued, static_cast<size_t>(GTLS_RECORD_PLAIN_MAX)) << "the request is longer than a record";
    }
    t.run();
    ASSERT_TRUE(t.m.p.connected()) << t.why();
    EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_AUTHENTICATED);
    EXPECT_EQ(peer_leaf(t.S()), t.id->chain[0]);
  }
}

TEST(Pha, AChainTheServerDoesNotTrust) {
  Pha t;
  ClientCa other("other", 0x70);
  std::unique_ptr<Cred> stranger = other.leaf();
  t.m.identities({stranger.get()});
  t.connect();
  ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUEST), GTLS_OK);
  t.run();
  expect_failed(t.S(), GTLS_ERR_CERT_ISSUER, GTLS_ALERT_UNKNOWN_CA);
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_REFUSED);
  EXPECT_EQ(t.pol.calls, 0);
  GTLS_PeerChain pc = chain_of(t.S());
  EXPECT_EQ(pc.count, 2u) << "a failed connection reports what it was sent, for the log";
  EXPECT_EQ(pc.path_count, 0u);
  EXPECT_EQ(pc.post_handshake, 1);
}

/** The real answer with one byte of its CertificateVerify's signature, or of its Finished, changed. */
TEST(Pha, ABadSignatureOrFinished) {
  for (int which = 1; which <= 2; which++) {
    SCOPED_TRACE(which);
    Pha t;
    t.connect();
    ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
    std::unique_ptr<Dir> opener = t.client_writes(0);
    std::unique_ptr<Dir> sealer = t.client_writes(0);
    ASSERT_EQ(give(t.C(), take(t.S())), GTLS_OK);
    std::vector<Bytes> ans = handshake_msgs(opener->open(take(t.C())));
    ASSERT_EQ(ans.size(), 3u);
    ans[static_cast<size_t>(which)].back() ^= 1;
    Bytes wire;
    for (const Bytes & m : ans) {
      wire = cat(wire, m);
    }
    EXPECT_NE(give(t.S(), sealer->seal(GTLS_CT_HANDSHAKE, wire)), GTLS_OK);
    if (which == 1) {
      expect_failed(t.S(), GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR);
      EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_REFUSED);
    } else {
      expect_failed(t.S(), GTLS_ERR_FINISHED, GTLS_ALERT_DECRYPT_ERROR);
      EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_PENDING);
    }
    EXPECT_EQ(t.pol.calls, 0);
  }
}

/** The answer's Finished one byte short: it does not parse, decode_error, and no verdict on the certificate. */
TEST(Pha, AFinishedOfTheWrongLength) {
  Pha t;
  t.connect();
  std::unique_ptr<Dir> sdir = t.server_writes(0);
  ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUEST), GTLS_OK);
  const Bytes cr = t.intercept_request(*sdir);
  const Bytes cert = empty_certificate(context_of(cr));
  const Bytes fin = hs(GTLS_HS_FINISHED, Bytes(31, 1));
  std::unique_ptr<Dir> cdir = t.client_writes(0);
  EXPECT_EQ(give(t.S(), cdir->seal(GTLS_CT_HANDSHAKE, cat(cert, fin))), GTLS_ERR_CORRUPT);
  expect_failed(t.S(), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_PENDING);
  EXPECT_EQ(t.pol.calls, 0);
}

TEST(Pha, ThePolicyRefuses) {
  Pha t;
  t.pol.verdict = 0;
  t.connect();
  const unsigned before = t.S()->tickets_issued;
  EXPECT_EQ(before, 2u);
  ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUEST), GTLS_OK);
  t.run();
  expect_failed(t.S(), GTLS_ERR_POLICY, GTLS_ALERT_ACCESS_DENIED);
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_REFUSED);
  EXPECT_EQ(t.pol.calls, 1);
  EXPECT_EQ(t.pol.seen.post_handshake, 1);
  EXPECT_EQ(t.pol.seen.resumed, 0);
  EXPECT_EQ(t.pol.chain, t.id->chain);
  EXPECT_EQ(t.S()->tickets_issued, before) << "no ticket for a refused identity";
}

/**
 * While the answer is half-read the accessors report what they did before
 * the request; the chain only once its CertificateVerify, Finished and the
 * policy have passed.
 */
TEST(Pha, TheAccessorsWaitForTheWholeAnswer) {
  Pha t;
  t.connect();
  ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
  std::unique_ptr<Dir> opener = t.client_writes(0);
  std::unique_ptr<Dir> sealer = t.client_writes(0);
  ASSERT_EQ(give(t.C(), take(t.S())), GTLS_OK);
  const std::vector<Bytes> ans = handshake_msgs(opener->open(take(t.C())));
  ASSERT_EQ(ans.size(), 3u);
  for (size_t i = 0; i < ans.size(); i++) {
    SCOPED_TRACE(i);
    ASSERT_EQ(give(t.S(), sealer->seal(GTLS_CT_HANDSHAKE, ans[i])), GTLS_OK) << t.why();
    const bool done = i + 1 == ans.size();
    EXPECT_EQ(status_of(t.S()), done ? GTLS_CLIENT_AUTH_AUTHENTICATED : GTLS_CLIENT_AUTH_PENDING);
    EXPECT_EQ(peer_leaf(t.S()).empty(), !done);
    GTLS_PeerChain pc = chain_of(t.S());
    EXPECT_EQ(pc.count, done ? 2u : 0u);
    EXPECT_EQ(pc.post_handshake, done ? 1 : 0);
    EXPECT_EQ(t.pol.calls, done ? 1 : 0);
  }
}

/* ======================================================= the server's refusals */

TEST(Pha, WhenAServerMayNotAsk) {
  {
    /* misuse */
    EXPECT_EQ(gtls_conn_request_client_auth(nullptr, GTLS_CLIENT_AUTH_REQUIRE), GTLS_ERR_INVALID);
    Pha t;
    ASSERT_EQ(t.m.p.build(), GTLS_OK);
    EXPECT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_ERR_INVALID)
        << "not connected";
    t.run();
    ASSERT_TRUE(t.m.p.connected());
    EXPECT_EQ(gtls_conn_request_client_auth(t.C(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_ERR_INVALID)
        << "a client";
    EXPECT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_NONE), GTLS_ERR_INVALID);
    EXPECT_EQ(gtls_conn_request_client_auth(t.S(), static_cast<GTLS_ClientAuthMode>(9)), GTLS_ERR_INVALID);
    EXPECT_TRUE(stream_out(t.S()).empty()) << "nothing sent for a refused call";
    EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  }
  {
    /* a server context without the flag (asking in the handshake, which the client declines) */
    Pha t(false);
    t.m.p.scfg.post_handshake_auth = 0;
    t.m.p.scfg.client_auth = GTLS_CLIENT_AUTH_REQUEST;
    t.connect();
    ASSERT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_DECLINED);
    ASSERT_TRUE(t.S()->pha_offered);
    EXPECT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_ERR_INVALID);
  }
  {
    /* the client did not offer it */
    Pha t;
    t.m.p.ccfg.post_handshake_auth = 0;
    t.connect();
    EXPECT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_ERR_UNSUPPORTED);
    EXPECT_TRUE(stream_out(t.S()).empty());
    EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  }
  for (const char * proto : {"h2", "http/1.1", "h2c"}) {
    /* HTTP/2 forbids it, even of a client that offered it (RFC 8740 section 3) */
    SCOPED_TRACE(proto);
    Pha t;
    t.m.p.calpn = {proto};
    t.m.p.salpn = {proto};
    t.connect();
    const bool h2 = std::string(proto) == "h2";
    EXPECT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE),
        h2 ? GTLS_ERR_UNSUPPORTED : GTLS_OK);
  }
  {
    /* TLS 1.2 */
    Pha t;
    t.m.p.ccfg.post_handshake_auth = 0;
    t.m.p.ccfg.versions = GTLS_VERSION_TLS12;
    t.m.p.scfg.versions = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;
    t.connect();
    EXPECT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_ERR_INVALID);
  }
  {
    /* the message interface: QUIC forbids it (RFC 9001 section 4.4) */
    ClientCa ca("pha", 0x60);
    std::unique_ptr<Cred> id = ca.leaf();
    Mtls<MessagePair> mm(GTLS_CLIENT_AUTH_NONE, {ca.root});
    mm.p.ccfg.post_handshake_auth = 1;
    mm.p.scfg.post_handshake_auth = 1;
    mm.identities({id.get()});
    ASSERT_EQ(mm.go(), GTLS_OK);
    ASSERT_TRUE(mm.p.connected()) << mm.why();
    EXPECT_EQ(gtls_conn_request_client_auth(mm.p.s.conn, GTLS_CLIENT_AUTH_REQUIRE), GTLS_ERR_INVALID);
  }
  for (int who = 0; who < 2; who++) {
    /* either end has closed */
    SCOPED_TRACE(who);
    Pha t;
    t.connect();
    if (who == 0) {
      ASSERT_EQ(gtls_conn_close(t.S()), GTLS_OK);
    } else {
      ASSERT_EQ(gtls_conn_close(t.C()), GTLS_OK);
      t.m.p.carry(t.m.p.c, t.m.p.s, 0);
      ASSERT_TRUE(gtls_conn_peer_closed(t.S()));
    }
    EXPECT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_ERR_CLOSED);
  }
  {
    /* failed */
    Pha t;
    t.connect();
    std::unique_ptr<Dir> cdir = t.client_writes(0);
    EXPECT_EQ(give(t.S(), cdir->seal(GTLS_CT_HANDSHAKE, empty_certificate(Bytes()))), GTLS_ERR_PROTOCOL);
    EXPECT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_ERR_FAILED);
  }
}

/**
 * At most GTLS_Limits::max_post_handshake_auth requests a connection, each
 * answered, each with a context of its own (section 4.3.2: unique within
 * the connection, and unpredictable).
 */
TEST(Pha, TheServersLimit) {
  Pha t(false);
  t.m.p.slimits.max_post_handshake_auth = 3;
  t.connect();
  std::set<Bytes> contexts;
  for (int i = 0; i < 3; i++) {
    std::unique_ptr<Dir> sdir = t.server_writes(0);
    ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUEST), GTLS_OK) << i;
    const Bytes to_client = stream_out(t.S());
    const Bytes ctx = context_of(*find_msg(handshake_msgs(sdir->open(to_client)), GTLS_HS_CERTIFICATE_REQUEST));
    EXPECT_NE(ctx, Bytes(32, 0));
    contexts.insert(ctx);
    t.run();
    ASSERT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_DECLINED) << i;
  }
  EXPECT_EQ(contexts.size(), 3u);
  EXPECT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUEST), GTLS_ERR_LIMIT);
  EXPECT_TRUE(gtls_conn_is_connected(t.S())) << "a refused call, not a failed connection";
}

/**
 * A request is queued for the output like any handshake message, and one
 * that does not fit in what may be queued is refused before anything
 * changes. (A full record output is no reason: the request waits there.)
 */
TEST(Pha, NoRoomInTheOutput) {
  Pha t;
  t.connect();
  GTLS_Buf & q = t.S()->out[GTLS_EPOCH_APPLICATION];
  const size_t max = q.max;
  q.max = q.len + 40u;   /* less than a request needs */
  const Bytes before = output_of(t.S());
  EXPECT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_ERR_LIMIT);
  EXPECT_EQ(output_of(t.S()), before);
  EXPECT_EQ(q.len, 0u);
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  EXPECT_EQ(t.S()->pha_state, GTLS_PHA_NONE);
  EXPECT_EQ(t.S()->pha_count, 0u);
  EXPECT_TRUE(gtls_conn_is_connected(t.S()));
  q.max = max;

  /* with the record output full, the request waits for it */
  fill_output(t.S());
  ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
  t.run();
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_AUTHENTICATED) << t.why();
}

/**
 * The allocation that grows the server's application-epoch queue for the
 * request fails. The server issues no tickets, so nothing was queued there
 * before and the request is what grows it: the last allocation the request
 * makes, counted in a run where none fails. The server fails for want of
 * memory, and nothing of the request is left queued.
 */
TEST(Pha, TheQueueCannotGrowForTheRequest) {
  long made = 0;
  for (int failing = 0; failing < 2; failing++) {
    SCOPED_TRACE(failing);
    TestAlloc alloc;
    Pha t;
    t.m.p.scfg.ticket_count = 0;
    t.m.p.allocator = &alloc.a;
    t.connect();
    ASSERT_EQ(t.S()->out[GTLS_EPOCH_APPLICATION].cap, 0u) << "nothing was queued at the application epoch";
    const long base = alloc.count;
    if (failing != 0) {
      ASSERT_GT(made, 0);
      alloc.fail_at = base + made - 1;
    }
    const GTLS_Result r = gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE);
    if (failing == 0) {
      ASSERT_EQ(r, GTLS_OK);
      EXPECT_GT(t.S()->out[GTLS_EPOCH_APPLICATION].cap, 0u) << "the request grew the queue";
      made = alloc.count - base;
      t.run();
      EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_AUTHENTICATED) << t.why();
      continue;
    }
    EXPECT_EQ(r, GTLS_ERR_OOM);
    expect_failed(t.S(), GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);
    EXPECT_EQ(t.S()->out[GTLS_EPOCH_APPLICATION].len, 0u);
    EXPECT_EQ(t.S()->out[GTLS_EPOCH_APPLICATION].cap, 0u) << "the queue's growth was the allocation refused";
    EXPECT_SCRATCH_WIPED(t.S());
    EXPECT_TRUE(gtls_conn_secrets_are_wiped(t.S()));
  }
}

namespace {
GTLS_Result no_entropy(void * user, void * out, size_t n) {
  (void)user;
  std::memset(out, 0, n);
  return GTLS_ERR_IO;
}
}  // namespace

/** The context comes from the random source; when it fails, nothing is sent and nothing changes. */
TEST(Pha, TheRandomSourceFails) {
  Pha t;
  t.connect();
  gtls_conn_set_hooks(t.S(), &no_entropy, nullptr, nullptr, nullptr);
  EXPECT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_ERR_IO);
  EXPECT_TRUE(stream_out(t.S()).empty());
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  EXPECT_EQ(t.S()->pha_state, GTLS_PHA_NONE);
  EXPECT_EQ(t.S()->pha_count, 0u);
  EXPECT_TRUE(gtls_conn_is_connected(t.S()));
  gtls_conn_set_hooks(t.S(), nullptr, nullptr, nullptr, nullptr);
  ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
  t.run();
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_AUTHENTICATED) << t.why();
}

/* ======================================================= the client's refusals */

/**
 * A request the client may not answer, sealed under the server's keys as if
 * the server had sent it: without having offered, or under h2, it is
 * unexpected_message.
 */
TEST(Pha, WhenAClientMayNotAnswer) {
  for (int k = 0; k < 2; k++) {
    SCOPED_TRACE(k);
    Pha t;
    if (k == 0) {
      t.m.p.ccfg.post_handshake_auth = 0;
    } else {
      t.m.p.calpn = {"h2"};
      t.m.p.salpn = {"h2"};
    }
    t.connect();
    /* the request a server that would send one makes */
    const GTLS_Context * x = t.S()->context;
    ASSERT_NE(x->pha_cr_msg, nullptr);
    Bytes body = lp8(Bytes(32, 7));
    body.insert(body.end(), x->pha_cr_msg + 5, x->pha_cr_msg + x->pha_cr_len);
    const Bytes cr = hs(GTLS_HS_CERTIFICATE_REQUEST, body);
    std::unique_ptr<Dir> sdir = t.server_writes(0);
    EXPECT_EQ(give(t.C(), sdir->seal(GTLS_CT_HANDSHAKE, cr)), GTLS_ERR_PROTOCOL);
    expect_failed(t.C(), GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE);
    EXPECT_EQ(status_of(t.C()), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  }
}

/** A request that does not parse (an empty extension block), sealed as the server would: decode_error. */
TEST(Pha, ARequestThatDoesNotParse) {
  Pha t;
  t.connect();
  Bytes body = lp8(Bytes(32, 7));
  body.push_back(0);
  body.push_back(0);
  const Bytes cr = hs(GTLS_HS_CERTIFICATE_REQUEST, body);
  std::unique_ptr<Dir> sdir = t.server_writes(0);
  EXPECT_EQ(give(t.C(), sdir->seal(GTLS_CT_HANDSHAKE, cr)), GTLS_ERR_CORRUPT);
  expect_failed(t.C(), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  EXPECT_EQ(status_of(t.C()), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  EXPECT_EQ(t.C()->pha_count, 0u) << "a request that does not parse is not counted";
}

/** The selection callback's mistake in answering a request (an identity it does not have) fails the client. */
TEST(Pha, TheCallbackChoosesAnIdentityThatIsNotThere) {
  Pha t;
  t.use_chooser();
  t.chooser.choice = 5;
  t.connect();
  ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
  t.run();
  EXPECT_EQ(t.chooser.calls, 1);
  expect_failed(t.C(), GTLS_ERR_INVALID, GTLS_ALERT_INTERNAL_ERROR);
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_PENDING) << "no answer came";
}

TEST(Pha, AMessageInterfaceClientRefusesARequest) {
  ClientCa ca("pha", 0x60);
  std::unique_ptr<Cred> id = ca.leaf();
  Mtls<MessagePair> mm(GTLS_CLIENT_AUTH_NONE, {ca.root});
  mm.p.ccfg.post_handshake_auth = 1;
  mm.p.scfg.post_handshake_auth = 1;
  mm.identities({id.get()});
  ASSERT_EQ(mm.go(), GTLS_OK);
  ASSERT_TRUE(mm.p.connected()) << mm.why();
  const GTLS_Context * x = mm.p.s.conn->context;
  Bytes body = lp8(Bytes(32, 7));
  body.insert(body.end(), x->pha_cr_msg + 5, x->pha_cr_msg + x->pha_cr_len);
  const Bytes cr = hs(GTLS_HS_CERTIFICATE_REQUEST, body);
  EXPECT_EQ(gtls_conn_feed(mm.p.c.conn, GTLS_EPOCH_APPLICATION, cr.data(), cr.size(), kNow),
      GTLS_ERR_PROTOCOL);
  expect_failed(mm.p.c.conn, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE);
}

/** The client's own limit: past it, LIMIT and unexpected_message. */
TEST(Pha, TheClientsLimit) {
  Pha t(false);
  t.m.p.climits.max_post_handshake_auth = 2;
  t.connect();
  for (int i = 0; i < 2; i++) {
    ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUEST), GTLS_OK);
    t.run();
    ASSERT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_DECLINED) << i;
  }
  ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUEST), GTLS_OK);
  t.run();
  expect_failed(t.C(), GTLS_ERR_LIMIT, GTLS_ALERT_UNEXPECTED_MESSAGE);
  EXPECT_EQ(gtls_conn_peer_alert(t.S()), GTLS_ALERT_UNEXPECTED_MESSAGE);
}

/** A request that crosses the client's close_notify goes unanswered, and nothing fails. */
TEST(Pha, ARequestAfterTheClientClosed) {
  Pha t;
  t.connect();
  ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
  const Bytes cr = take(t.S());
  ASSERT_EQ(gtls_conn_close(t.C()), GTLS_OK);
  const Bytes close_notify = take(t.C());
  EXPECT_EQ(give(t.C(), cr), GTLS_OK);
  EXPECT_TRUE(stream_out(t.C()).empty()) << "nothing after a close_notify";
  EXPECT_NE(gtls_conn_failure(t.C()), GTLS_ERR_PROTOCOL);
  EXPECT_EQ(status_of(t.C()), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  (void)close_notify;
}

/* ============================================= resumption and tickets */

/** A resumed connection whose ticket carried no identity, then a request: the chain is the answer's. */
TEST(Pha, AResumedConnectionAuthenticatesAfterwards) {
  Pha t;
  t.connect();
  GTLS_Session * s = nullptr;
  ASSERT_EQ(gtls_conn_session(t.C(), 0, &s), GTLS_OK);
  ASSERT_EQ(t.m.p.again(s), GTLS_OK);
  t.run();
  gtls_session_free(s);
  ASSERT_TRUE(t.m.p.connected()) << t.why();
  ASSERT_TRUE(gtls_conn_resumed(t.S()));
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_NOT_REQUESTED);
  EXPECT_EQ(chain_of(t.S()).resumed, 1);
  expect_base_is_through_client_finished(t.S());
  expect_base_is_through_client_finished(t.C());

  ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
  t.run();
  ASSERT_TRUE(t.m.p.connected()) << t.why();
  EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_AUTHENTICATED);
  GTLS_PeerChain pc = chain_of(t.S());
  EXPECT_EQ(pc.count, 2u);
  EXPECT_EQ(pc.resumed, 0) << "the chain was sent, on a resumed connection";
  EXPECT_EQ(pc.post_handshake, 1);
  EXPECT_EQ(t.pol.seen.resumed, 0);
  EXPECT_EQ(t.pol.seen.post_handshake, 1);
}

/**
 * The tickets issued after the answer carry the identity, and resume as
 * it: a resumption with one reports a resumed chain, not a post-handshake
 * one. Every ticket of a connection has a nonce of its own: the PSK of each
 * is HKDF-Expand-Label(resumption_master_secret, "resumption", nonce), the
 * nonce a counter, one byte below 256 and two from there.
 */
TEST(Pha, TicketsAfterTheAnswerCarryTheIdentity) {
  for (unsigned start : {0u, 254u}) {
    SCOPED_TRACE(start);
    Pha t;
    t.connect();
    ASSERT_EQ(t.sessions(), 2u);
    t.S()->tickets_issued = start == 0 ? 2u : start;
    ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
    t.run();
    ASSERT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_AUTHENTICATED) << t.why();
    ASSERT_EQ(t.sessions(), 4u);

    const Bytes res(t.C()->sec.schedule.res, t.C()->sec.schedule.res + 32);
    const std::vector<Bytes> nonces = start == 0
        ? std::vector<Bytes>{{0}, {1}, {2}, {3}}
        : std::vector<Bytes>{{0}, {1}, {0xfe}, {0xff}};
    std::set<Bytes> psks;
    for (size_t i = 0; i < 4; i++) {
      GTLS_Session * s = nullptr;
      ASSERT_EQ(gtls_conn_session(t.C(), i, &s), GTLS_OK);
      const Bytes psk(s->psk, s->psk + s->psk_len);
      EXPECT_EQ(psk, expand_label(res, "resumption", nonces[i])) << "ticket " << i;
      psks.insert(psk);
      GTLS_SessionInfo info;
      ASSERT_EQ(gtls_session_info(s, &info), GTLS_OK);
      EXPECT_EQ(info.client_authenticated != 0, i >= 2) << "ticket " << i;
      gtls_session_free(s);
    }
    EXPECT_EQ(psks.size(), 4u);
  }
  {
    /* and past 255, two bytes */
    Pha t;
    t.connect();
    t.S()->tickets_issued = 255;
    ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
    t.run();
    ASSERT_EQ(t.sessions(), 4u) << t.why();
    const Bytes res(t.C()->sec.schedule.res, t.C()->sec.schedule.res + 32);
    const std::vector<Bytes> nonces = {{0xff}, {0x01, 0x00}};
    for (size_t i = 2; i < 4; i++) {
      GTLS_Session * s = nullptr;
      ASSERT_EQ(gtls_conn_session(t.C(), i, &s), GTLS_OK);
      EXPECT_EQ(Bytes(s->psk, s->psk + s->psk_len), expand_label(res, "resumption", nonces[i - 2]));
      gtls_session_free(s);
    }
  }
  {
    /* resumed as the identity */
    Pha t;
    t.connect();
    ASSERT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
    t.run();
    ASSERT_EQ(t.sessions(), 4u);
    GTLS_Session * s = nullptr;
    ASSERT_EQ(gtls_conn_session(t.C(), 3, &s), GTLS_OK);
    ASSERT_EQ(t.m.p.again(s), GTLS_OK);
    t.run();
    gtls_session_free(s);
    ASSERT_TRUE(t.m.p.connected()) << t.why();
    ASSERT_TRUE(gtls_conn_resumed(t.S()));
    EXPECT_EQ(status_of(t.S()), GTLS_CLIENT_AUTH_AUTHENTICATED);
    EXPECT_EQ(peer_leaf(t.S()), t.id->chain[0]);
    GTLS_PeerChain pc = chain_of(t.S());
    EXPECT_EQ(pc.resumed, 1);
    EXPECT_EQ(pc.post_handshake, 0);
    EXPECT_EQ(t.pol.calls, 2) << "the policy runs again on the resumption";
    EXPECT_EQ(gtls_conn_request_client_auth(t.S(), GTLS_CLIENT_AUTH_REQUEST), GTLS_ERR_INVALID)
        << "it already has an identity";
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
