/**
 * @file
 *
 * Allocation failure at every allocation of a TLS 1.2 connection, in both
 * roles, and what is left behind.
 *
 * The allocator counts, and fails the Nth call; everything else runs as it
 * would. One run is a whole conversation between a client and a server that
 * share the allocator (both contexts, both connections, the chain check
 * through the trust store's allocator): the full handshake with a ticket
 * issued and kept, data both ways, a renegotiation refused by each end (a
 * HelloRequest the client answers with a warning, a ClientHello the server
 * answers with one), and close_notify. A second kind of run resumes the
 * ticket: the session is made with an allocator that never fails, and the
 * abbreviated handshake, its data and its close are swept. A third asks for
 * the client's certificate, under each mode, and the client presents one: the
 * request, the client's chain and CertificateVerify, and the bytes both ends
 * keep for that signature allocate too.
 *
 * At every N, once everything is freed, no block is live; the failure was
 * reported (a creation call or a connection said out-of-memory, never another
 * result and never nothing); a failed connection holds no secret; and every
 * call leaves the connection's scratch zero (Pair checks that on each one).
 * One past the last allocation, the run is clean.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "hello.h"
#include "loop.h"

using namespace gtlstest;

/* Named, not anonymous: see test_negative.cpp. */
namespace alloc12test {

/** One TLS 1.2 conversation: the server's identity, the suite, the group, the versions the server enables. */
struct Flow {
  const char * name;
  const char * cred;
  GTLS_Tls12Suite suite;
  GTLS_Group groups[2];       /* the group the key exchange is in, and the leaf's curve if it has one */
  GTLS_Group leaf_curve;
  unsigned server_versions;
};

const Flow kFlows[] = {
    {"EcdsaP256Aes128X25519", "p256", GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1}, GTLS_GROUP_SECP256R1, GTLS_VERSION_TLS12},
    /* A server that also speaks 1.3 settles on 1.2 for a 1.2-only client, with the sentinel. */
    {"RsaAes256P384BothVersions", "rsa", GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        {GTLS_GROUP_SECP384R1, GTLS_GROUP_NONE}, GTLS_GROUP_NONE, GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13},
    {"Ed25519ChaChaP256", "ed", GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        {GTLS_GROUP_SECP256R1, GTLS_GROUP_NONE}, GTLS_GROUP_NONE, GTLS_VERSION_TLS12},
};

GTLS_TicketKey key() {
  GTLS_TicketKey k;
  std::memset(&k, 0, sizeof k);
  std::memset(k.name, 0x41, sizeof k.name);
  std::memset(k.key, 0x42, sizeof k.key);
  k.not_before = kNow - 100;
  k.not_after = kNow + 100000;
  return k;
}

struct SweepRun {
  GTLS_Result create = GTLS_OK;   /* what a creation call returned, if one failed */
  bool clean = false;             /* everything that was asked for happened */
  bool any_oom = false;           /* a call or a connection reported out-of-memory */
};

/**
 * Seal @p pt as one record under @p conn's write keys, with an allocator that
 * never fails; empty when @p conn has no keys to seal with (it failed).
 */
Bytes seal_as(GTLS_Conn * conn, unsigned type, const Bytes & pt) {
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1u << 20);
  Bytes out;
  if (gtls_record12_seal(&conn->sec.wr, type, pt.data(), pt.size(), &b) == GTLS_OK) {
    out.assign(b.data, b.data + b.len);
  }
  gtls_buf_free(&b);
  return out;
}

/** Feed @p wire to @p e whole; the first result that is not OK, or OK. */
GTLS_Result give(Pair & p, Endpoint & e, const Bytes & wire) {
  size_t at = 0;
  while (at < wire.size()) {
    size_t used = 0;
    GTLS_Result r = gtls_conn_stream_feed(e.conn, wire.data() + at, wire.size() - at, p.now, &used);
    EXPECT_SCRATCH_WIPED(e.conn);
    if (r != GTLS_OK) {
      return r;
    }
    if (used == 0) {
      break;
    }
    at += used;
  }
  return GTLS_OK;
}

/**
 * Take what @p from has to send and open it under @p reader's read keys,
 * without giving it to @p reader (which would fail at a warning it never
 * asked for): 1 when it is exactly one warning no_renegotiation. The
 * reader's read counter moves past it, so the conversation goes on.
 */
bool takes_warning(Endpoint & from, Endpoint & reader) {
  Bytes out = stream_out(from.conn);
  EXPECT_EQ(gtls_conn_stream_consume(from.conn, out.size()), GTLS_OK);
  if (out.size() < 5 || out[0] != GTLS_CT_ALERT) {
    return false;
  }
  const size_t body = static_cast<size_t>(out[3]) << 8 | out[4];
  if (out.size() != 5 + body) {
    return false;
  }
  Bytes pt(body);
  size_t n = 0;
  if (gtls_record12_open(&reader.conn->sec.rd, out.data(), out.data() + 5, body, pt.data(), &n) != GTLS_OK) {
    return false;
  }
  return n == 2 && pt[0] == 1 /* warning */ && pt[1] == GTLS_ALERT_NO_RENEGOTIATION;
}

void configure(Pair & p, const Flow & f, const GTLS_Tls12Suite * suite, const GTLS_Group * groups) {
  p.ccfg.versions = GTLS_VERSION_TLS12;
  p.scfg.versions = f.server_versions;
  p.ccfg.tls12_suites = suite;
  p.ccfg.tls12_suite_count = 1;
  /* The server's share is in its one group; the client also offers the
   * curve of an ECDSA leaf, which RFC 8422 section 5.1 requires it to
   * support. */
  p.ccfg.groups = groups;
  p.ccfg.group_count = f.leaf_curve == GTLS_GROUP_NONE ? 1 : 2;
  p.scfg.groups = groups;
  p.scfg.group_count = 1;
  p.calpn = {"h2"};
  p.salpn = {"h2", "http/1.1"};
  p.keys = {key()};
}

/** Note what each failed connection reports, and that it holds no secret. */
void look_at_failures(Pair & p, long n, SweepRun & out) {
  for (GTLS_Conn * c : {p.c.conn, p.s.conn}) {
    if (c != nullptr && gtls_conn_is_failed(c)) {
      out.any_oom |= gtls_conn_failure(c) == GTLS_ERR_OOM;
      EXPECT_TRUE(gtls_conn_secrets_are_wiped(c)) << "failure at allocation " << n;
      EXPECT_EQ(gtls_conn_session_count(c), 0u) << "a failed connection holds no sessions";
    }
  }
}

/**
 * After the handshake: data both ways, a renegotiation refused by each end,
 * more data, and close_notify. True when every step did what it should; a
 * result that is not OK is noted in @p out.
 */
bool converse(Pair & p, SweepRun & out) {
  auto ok = [&](GTLS_Result r) {
    out.any_oom |= r == GTLS_ERR_OOM;
    return r == GTLS_OK;
  };
  const Bytes data = pattern(20000, 5);
  size_t w = 0;
  if (!ok(gtls_conn_write(p.c.conn, data.data(), data.size(), &w)) || w != data.size()) {
    return false;
  }
  p.run();
  if (!ok(gtls_conn_write(p.s.conn, data.data(), 700, &w))) {
    return false;
  }
  p.run();
  if (!p.connected()) {
    return false;
  }
  /* The server asks to renegotiate (this library never does, so the test
   * seals the HelloRequest under the server's keys); the client says no. */
  Bytes hr = seal_as(p.s.conn, GTLS_CT_HANDSHAKE, Bytes{GTLS_HS_HELLO_REQUEST, 0, 0, 0});
  if (hr.empty() || !ok(give(p, p.c, hr)) || !gtls_conn_is_connected(p.c.conn) || !takes_warning(p.c, p.s)) {
    return false;
  }
  /* The client asks; the server says no. */
  Bytes ch = seal_as(p.c.conn, GTLS_CT_HANDSHAKE, Hello12().build12());
  if (ch.empty() || !ok(give(p, p.s, ch)) || !gtls_conn_is_connected(p.s.conn) || !takes_warning(p.s, p.c)) {
    return false;
  }
  if (!ok(gtls_conn_write(p.s.conn, data.data(), 300, &w))) {
    return false;
  }
  p.run();
  if (!ok(gtls_conn_close(p.c.conn))) {
    return false;
  }
  p.run();
  return p.s.got.size() == data.size() && p.c.got.size() == 1000 && gtls_conn_peer_closed(p.s.conn) &&
      !gtls_conn_is_failed(p.c.conn) && !gtls_conn_is_failed(p.s.conn);
}

/** The full handshake and the conversation after it, the Nth allocation failing. */
SweepRun full_with_failure_at(long n, TestAlloc & alloc, Cred & cred, const Flow & f) {
  SweepRun out;
  alloc.count = 0;
  alloc.fail_at = -1;   /* the test's own setup is counted but never fails */
  Pair p(cred);
  p.trust.reset(new Trust({cred.root}, &alloc.a));
  configure(p, f, &f.suite, f.groups);
  alloc.count = 0;
  alloc.fail_at = n;
  p.allocator = &alloc.a;
  out.create = p.build();
  if (out.create != GTLS_OK) {
    out.any_oom = out.create == GTLS_ERR_OOM;
    return out;
  }
  p.run();
  bool good = p.connected() && gtls_conn_version(p.c.conn) == 0x0303 && gtls_conn_version(p.s.conn) == 0x0303 &&
      static_cast<unsigned>(gtls_conn_suite(p.c.conn)) == static_cast<unsigned>(f.suite) &&
      gtls_conn_group(p.c.conn) == f.groups[0];
  if (good) {
    /* The ticket the server issued became a session the client can hand out. */
    GTLS_Session * s = nullptr;
    GTLS_Result r = gtls_conn_session_count(p.c.conn) == 1 ? gtls_conn_session(p.c.conn, 0, &s) : GTLS_ERR_INVALID;
    out.any_oom |= r == GTLS_ERR_OOM;
    good = r == GTLS_OK;
    gtls_session_free(s);
  }
  out.clean = good && converse(p, out);
  look_at_failures(p, n, out);
  return out;
}

/**
 * A full handshake in which the server asks for the client's certificate
 * (@p mode) and the client presents @p client's chain, then the conversation,
 * the Nth allocation failing. The server's trust store for the client's chain
 * allocates from the swept allocator too.
 */
SweepRun mtls_with_failure_at(long n, TestAlloc & alloc, Cred & cred, Cred & client, const Flow & f,
    GTLS_ClientAuthMode mode) {
  SweepRun out;
  alloc.count = 0;
  alloc.fail_at = -1;
  Pair p(cred);
  p.trust.reset(new Trust({cred.root}, &alloc.a));
  Trust strust({client.root}, &alloc.a);
  configure(p, f, &f.suite, f.groups);
  const void * chain[1] = {client.chain[0].data()};
  size_t lens[1] = {client.chain[0].size()};
  p.ccfg.chain = chain;
  p.ccfg.chain_lens = lens;
  p.ccfg.chain_count = 1;
  p.ccfg.key = client.key;
  p.scfg.client_auth = mode;
  p.scfg.trust = strust.store;
  alloc.count = 0;
  alloc.fail_at = n;
  p.allocator = &alloc.a;
  out.create = p.build();
  if (out.create != GTLS_OK) {
    out.any_oom = out.create == GTLS_ERR_OOM;
    return out;
  }
  p.run();
  GTLS_ClientAuthStatus cs = GTLS_CLIENT_AUTH_REFUSED;
  GTLS_ClientAuthStatus ss = GTLS_CLIENT_AUTH_REFUSED;
  (void)gtls_conn_client_auth(p.c.conn, &cs, nullptr);
  (void)gtls_conn_client_auth(p.s.conn, &ss, nullptr);
  /* No ticket carries the client's identity yet: none under require, an
   * empty one under request, and so no session either way. */
  const bool good = p.connected() && gtls_conn_version(p.s.conn) == 0x0303 &&
      cs == GTLS_CLIENT_AUTH_AUTHENTICATED && ss == GTLS_CLIENT_AUTH_AUTHENTICATED &&
      gtls_conn_session_count(p.c.conn) == 0 && p.c.conn->raw.held == 0 && p.s.conn->raw.held == 0;
  out.clean = good && converse(p, out);
  look_at_failures(p, n, out);
  return out;
}

/** A session from a clean full handshake, with the default allocator. */
GTLS_Session * make_session(Cred & cred, const Flow & f) {
  Pair p(cred);
  configure(p, f, &f.suite, f.groups);
  EXPECT_EQ(p.build(), GTLS_OK);
  p.run();
  EXPECT_TRUE(p.connected());
  GTLS_Session * s = nullptr;
  EXPECT_EQ(gtls_conn_session(p.c.conn, 0, &s), GTLS_OK);
  return s;
}

/** The ticket resumed and the conversation after it, the Nth allocation failing. */
SweepRun resume_with_failure_at(long n, TestAlloc & alloc, Cred & cred, const Flow & f, const GTLS_Session * session) {
  SweepRun out;
  alloc.count = 0;
  alloc.fail_at = -1;
  Pair p(cred);
  p.trust.reset(new Trust({cred.root}, &alloc.a));
  configure(p, f, &f.suite, f.groups);
  p.offer = session;
  alloc.count = 0;
  alloc.fail_at = n;
  p.allocator = &alloc.a;
  out.create = p.build();
  if (out.create != GTLS_OK) {
    out.any_oom = out.create == GTLS_ERR_OOM;
    return out;
  }
  p.run();
  bool good = p.connected() && gtls_conn_resumed(p.c.conn) == 1 && gtls_conn_resumed(p.s.conn) == 1 &&
      gtls_conn_version(p.c.conn) == 0x0303;
  out.clean = good && converse(p, out);
  look_at_failures(p, n, out);
  return out;
}

/** The sweep: N from the first allocation to one past the last. */
template <typename F>
void sweep(F run_at, long floor, long ceiling) {
  TestAlloc probe;
  SweepRun clean = run_at(-1, probe);
  ASSERT_EQ(clean.create, GTLS_OK);
  ASSERT_TRUE(clean.clean) << "the run with no failure did not do everything it asks for";
  EXPECT_EQ(probe.live, 0) << "even the clean run frees everything";
  const long total = probe.count;
  /* The sweep's indices mean the same allocation in every run only if a run
   * makes the same allocations each time: a second clean run must count the
   * same. (The randoms differ from run to run; the sizes they lead to do
   * not change the number of allocations.) */
  TestAlloc again;
  ASSERT_TRUE(run_at(-1, again).clean);
  ASSERT_EQ(again.count, total) << "the clean run's allocations are not the same from run to run";
  /* The denominator: a sweep over too few allocations measures nothing. */
  ASSERT_GT(total, floor);
  ASSERT_LT(total, ceiling);
  ::testing::Test::RecordProperty("allocations", static_cast<int>(total));
  std::printf("  %ld allocations, each failed in turn\n", total);
  for (long n = 0; n < total; n++) {
    TestAlloc alloc;
    SweepRun r = run_at(n, alloc);
    EXPECT_EQ(alloc.live, 0) << "allocation " << n << " of " << total << " leaked";
    EXPECT_FALSE(r.clean) << "allocation " << n << " of " << total << " failed and nothing noticed";
    if (r.create != GTLS_OK) {
      EXPECT_EQ(r.create, GTLS_ERR_OOM) << "allocation " << n;
    }
    EXPECT_TRUE(r.any_oom) << "allocation " << n << " of " << total
                           << " failed and nothing reported out-of-memory";
  }
  TestAlloc past;
  SweepRun after = run_at(total, past);
  EXPECT_TRUE(after.clean) << "one past the last allocation fails nothing";
  EXPECT_EQ(past.live, 0);
}

/**
 * The client against a scripted server that gives a session id and no
 * ticket, the Nth allocation failing: the id becomes the client's session
 * once the server's Finished is checked, an allocation of its own. This
 * library's server never gives an id, so only the scripted one reaches it.
 */
SweepRun session_id_with_failure_at(long n, TestAlloc & alloc) {
  SweepRun out;
  alloc.count = 0;
  alloc.fail_at = -1;
  Run12 t("ed");
  t.c.trust.reset(new Trust({t.cred->root}, &alloc.a));
  t.c.allocator = &alloc.a;
  alloc.count = 0;
  alloc.fail_at = n;
  GTLS_Result r = t.go();
  if (t.c.conn == nullptr) {
    out.create = r;
    out.any_oom = r == GTLS_ERR_OOM;
    return out;
  }
  GTLS_Session * s = nullptr;
  bool good = r == GTLS_OK && gtls_conn_is_connected(t.c.conn) && gtls_conn_session_count(t.c.conn) == 1;
  if (good) {
    GTLS_Result got = gtls_conn_session(t.c.conn, 0, &s);
    out.any_oom |= got == GTLS_ERR_OOM;
    good = got == GTLS_OK && s->sid_len == 32 && s->ticket_len == 0;
    gtls_session_free(s);
  }
  out.clean = good;
  out.any_oom |= r == GTLS_ERR_OOM;
  if (gtls_conn_is_failed(t.c.conn)) {
    out.any_oom |= gtls_conn_failure(t.c.conn) == GTLS_ERR_OOM;
    EXPECT_TRUE(gtls_conn_secrets_are_wiped(t.c.conn)) << "failure at allocation " << n;
    EXPECT_EQ(gtls_conn_session_count(t.c.conn), 0u) << "a failed connection holds no sessions";
  }
  return out;
}

/** A random source whose draw number fail_on fails; the others are the system's. */
struct DrawFails {
  int calls = 0;
  int fail_on = -1;
  bool hit = false;
  static GTLS_Result fn(void * user, void * out, size_t n) {
    DrawFails * self = static_cast<DrawFails *>(user);
    if (self->calls++ == self->fail_on) {
      self->hit = true;
      return GTLS_ERR_IO;
    }
    return gsec_random_bytes(out, n, nullptr) == GSEC_OK ? GTLS_OK : GTLS_ERR_INTERNAL;
  }
};

/**
 * Every draw one end makes from its random source, failed in turn: each
 * failure fails that end with the source's error, holding no secret, and
 * nothing connects; one past the last draw, the handshake completes. Returns
 * the number of draws. Not among them: the draws `certificate` makes inside
 * an RSA signature (the PSS salt and the blinding), which come from the
 * kernel and not from this hook, so their failure is not swept here (it is
 * sign_cv's GCERT_ERR_IO, classified in design.md's Coverage section).
 */
int sweep_draws(Pair & proto, bool server, const std::function<void(Pair &)> & setup) {
  int k = 0;
  for (;; k++) {
    std::unique_ptr<Pair> p(new Pair(proto.creds));
    setup(*p);
    DrawFails d;
    d.fail_on = k;
    (server ? p->srandom : p->crandom) = DrawFails::fn;
    (server ? p->srandom_user : p->crandom_user) = &d;
    GTLS_Result r = p->build();
    if (r == GTLS_OK) {
      p->run();
    }
    if (!d.hit) {
      EXPECT_EQ(r, GTLS_OK);
      EXPECT_TRUE(p->connected()) << "no draw failed, and the handshake did not complete";
      break;
    }
    GTLS_Conn * mine = server ? p->s.conn : p->c.conn;
    SCOPED_TRACE(::testing::Message() << (server ? "server" : "client") << " draw " << k);
    EXPECT_FALSE(p->connected());
    EXPECT_TRUE(gtls_conn_is_failed(mine));
    EXPECT_TRUE(r == GTLS_ERR_IO || gtls_conn_failure(mine) == GTLS_ERR_IO) << result_name(r);
    EXPECT_TRUE(gtls_conn_secrets_are_wiped(mine));
    EXPECT_SCRATCH_WIPED(mine);
    if (k > 64) {
      ADD_FAILURE() << "more draws than a handshake makes";
      break;
    }
  }
  return k;
}

}  // namespace alloc12test

using namespace alloc12test;

class Alloc12Sweep : public ::testing::TestWithParam<Flow> {};

TEST_P(Alloc12Sweep, FailingEachAllocationOfAFullHandshakeAndItsConversationIsReportedAndLeaksNothing) {
  const Flow & f = GetParam();
  std::unique_ptr<Cred> cred = file_cred(f.cred);
  sweep([&](long n, TestAlloc & a) { return full_with_failure_at(n, a, *cred, f); }, 30, 1500);
}

TEST_P(Alloc12Sweep, FailingEachAllocationOfAResumptionAndItsConversationIsReportedAndLeaksNothing) {
  const Flow & f = GetParam();
  std::unique_ptr<Cred> cred = file_cred(f.cred);
  GTLS_Session * session = make_session(*cred, f);
  ASSERT_NE(session, nullptr);
  sweep([&](long n, TestAlloc & a) { return resume_with_failure_at(n, a, *cred, f, session); }, 20, 1500);
  gtls_session_free(session);
}

INSTANTIATE_TEST_SUITE_P(Flows, Alloc12Sweep, ::testing::ValuesIn(kFlows),
    [](const ::testing::TestParamInfo<Flow> & info) { return std::string(info.param.name); });

TEST(Alloc12ClientAuth, FailingEachAllocationOfAHandshakeThatAuthenticatesTheClientIsReportedAndLeaksNothing) {
  const Flow & f = kFlows[0];
  std::unique_ptr<Cred> cred = file_cred(f.cred);
  std::unique_ptr<Cred> client = file_cred("ed");
  for (GTLS_ClientAuthMode mode : {GTLS_CLIENT_AUTH_REQUIRE, GTLS_CLIENT_AUTH_REQUEST}) {
    SCOPED_TRACE(mode == GTLS_CLIENT_AUTH_REQUIRE ? "require" : "request");
    sweep([&](long n, TestAlloc & a) { return mtls_with_failure_at(n, a, *cred, *client, f, mode); }, 40, 2000);
  }
}

TEST(Alloc12SessionId, FailingEachAllocationOfAClientKeepingASessionIdIsReportedAndLeaksNothing) {
  /* One end only, against the scripted server: 19 allocations when this was written. */
  sweep([&](long n, TestAlloc & a) { return session_id_with_failure_at(n, a); }, 12, 200);
}

class Random12Sweep : public ::testing::TestWithParam<Flow> {};

TEST_P(Random12Sweep, EachDrawOfEitherEndFailedInTurnFailsThatEndCleanly) {
  const Flow & f = GetParam();
  std::unique_ptr<Cred> cred = file_cred(f.cred);
  Pair proto(*cred);
  auto setup = [&](Pair & p) { configure(p, f, &f.suite, f.groups); };
  /* The client draws its random and a key; the server its random and a key. */
  EXPECT_GE(sweep_draws(proto, false, setup), 2);
  EXPECT_GE(sweep_draws(proto, true, setup), 2);
}

TEST_P(Random12Sweep, EachDrawOfAResumptionFailedInTurnFailsThatEndCleanly) {
  const Flow & f = GetParam();
  std::unique_ptr<Cred> cred = file_cred(f.cred);
  GTLS_Session * session = make_session(*cred, f);
  ASSERT_NE(session, nullptr);
  Pair proto(*cred);
  auto setup = [&](Pair & p) {
    configure(p, f, &f.suite, f.groups);
    p.offer = session;
  };
  EXPECT_GE(sweep_draws(proto, false, setup), 1);
  EXPECT_GE(sweep_draws(proto, true, setup), 1);
  gtls_session_free(session);
}

INSTANTIATE_TEST_SUITE_P(Flows, Random12Sweep, ::testing::ValuesIn(kFlows),
    [](const ::testing::TestParamInfo<Flow> & info) { return std::string(info.param.name); });

TEST(Random13Sweep, EachDrawOfARetriedHandshakeFailedInTurnFailsThatEndCleanly) {
  std::unique_ptr<Cred> cred = ed_cred();
  Pair proto(*cred);
  static const GTLS_Group kBoth[2] = {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1};
  static const GTLS_Group kP256 = GTLS_GROUP_SECP256R1;
  auto setup = [&](Pair & p) {
    /* The client's first share is X25519's; the server takes only P-256, so it
     * asks again and the client draws a second key. */
    p.ccfg.groups = kBoth;
    p.ccfg.group_count = 2;
    p.scfg.groups = &kP256;
    p.scfg.group_count = 1;
  };
  EXPECT_GE(sweep_draws(proto, false, setup), 3);
  EXPECT_GE(sweep_draws(proto, true, setup), 1);
}

/* The sweep's own control: a run whose failure nothing reports is seen. A
 * conversation that goes on as if a failed allocation had succeeded is what
 * the sweep exists to find, so the check that finds it is checked on a run
 * whose "failure" is past the end. */
TEST(Alloc12SweepControl, ACleanRunIsNotMistakenForAReportedFailure) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  TestAlloc probe;
  SweepRun clean = full_with_failure_at(-1, probe, *cred, kFlows[0]);
  ASSERT_TRUE(clean.clean);
  EXPECT_FALSE(clean.any_oom) << "nothing reported out-of-memory on a run where nothing failed";
  TestAlloc past;
  SweepRun after = full_with_failure_at(probe.count, past, *cred, kFlows[0]);
  EXPECT_TRUE(after.clean);
  EXPECT_FALSE(after.any_oom);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
