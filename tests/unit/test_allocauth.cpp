/**
 * @file
 *
 * Every allocation of a TLS 1.3 conversation that authenticates the client
 * failed in turn: the handshake on the record stream and on the message
 * interface, under require and request, with an identity ticket issued or
 * withheld; and a post-handshake authentication, from the server's request
 * through the client's answer, the tickets issued after it and data both
 * ways, with and without a KeyUpdate before the answer. Each failure is
 * reported as out-of-memory by the call that met it or by the end that
 * failed, the end that failed holds no secret, nothing leaks, and one past
 * the last allocation the run completes. (TLS 1.2 client authentication and
 * the resumption of an identity are swept in testAlloc12 and testResumeauth.)
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "clientauth.h"

#include <cstdio>
#include <memory>

using namespace gtlstest;

namespace {

struct SweepRun {
  GTLS_Result create = GTLS_OK;
  bool clean = false;
  bool any_oom = false;
};

/** Each end that failed: out-of-memory is noted, and the end holds no secret and no session. */
void look_at_failures(GTLS_Conn * c, GTLS_Conn * s, long n, SweepRun & out) {
  for (GTLS_Conn * x : {c, s}) {
    if (x != nullptr && gtls_conn_is_failed(x)) {
      out.any_oom |= gtls_conn_failure(x) == GTLS_ERR_OOM;
      EXPECT_TRUE(gtls_conn_secrets_are_wiped(x)) << "failure at allocation " << n;
      EXPECT_SCRATCH_WIPED(x);
    }
  }
}

/** The sweep: N from the first allocation to one past the last, the count stable from run to run. */
template <class F>
void sweep(F run_at, long floor, long ceiling) {
  TestAlloc probe;
  SweepRun clean = run_at(-1, probe);
  ASSERT_EQ(clean.create, GTLS_OK);
  ASSERT_TRUE(clean.clean) << "the run with no failure did not do everything it asks for";
  EXPECT_EQ(probe.live, 0) << "even the clean run frees everything";
  const long total = probe.count;
  TestAlloc again;
  ASSERT_TRUE(run_at(-1, again).clean);
  ASSERT_EQ(again.count, total) << "the clean run's allocations are not the same from run to run";
  ASSERT_GT(total, floor) << "a sweep over too few allocations measures nothing";
  ASSERT_LT(total, ceiling);
  std::printf("  %ld allocations, each failed in turn\n", total);
  for (long n = 0; n < total; n++) {
    TestAlloc alloc;
    SweepRun r = run_at(n, alloc);
    EXPECT_EQ(alloc.live, 0) << "allocation " << n << " of " << total << " leaked";
    EXPECT_FALSE(r.clean) << "allocation " << n << " of " << total << " failed and nothing noticed";
    if (r.create != GTLS_OK) {
      EXPECT_EQ(r.create, GTLS_ERR_OOM) << "allocation " << n;
    }
    EXPECT_TRUE(r.any_oom) << "allocation " << n << " of " << total << " failed and nothing reported out-of-memory";
  }
  TestAlloc past;
  SweepRun after = run_at(total, past);
  EXPECT_TRUE(after.clean) << "one past the last allocation fails nothing";
  EXPECT_EQ(past.live, 0);
}

/** Write @p data from one end and run, noting out-of-memory; false if the write did not take it all. */
template <class P>
bool write_and_run(P & p, Endpoint & from, const Bytes & data, SweepRun & out) {
  size_t w = 0;
  GTLS_Result r = gtls_conn_write(from.conn, data.data(), data.size(), &w);
  out.any_oom |= r == GTLS_ERR_OOM;
  if (r != GTLS_OK || w != data.size()) {
    return false;
  }
  p.run();
  return true;
}

/* ------------------------------------------------------------ the handshake */

struct HandshakeCase {
  const char * name;
  bool message;                 /* the message interface, else the record stream */
  GTLS_ClientAuthMode mode;
  bool withhold;                /* the server's ticket bound is below the identity ticket */
};

const HandshakeCase kHandshakes[] = {
    {"StreamRequire", false, GTLS_CLIENT_AUTH_REQUIRE, false},
    {"StreamRequest", false, GTLS_CLIENT_AUTH_REQUEST, false},
    {"StreamWithheld", false, GTLS_CLIENT_AUTH_REQUIRE, true},
    {"MessageRequire", true, GTLS_CLIENT_AUTH_REQUIRE, false},
};

template <class P>
SweepRun handshake_at(long n, TestAlloc & alloc, const HandshakeCase & k, const ClientCa & ca, const Cred & id) {
  SweepRun out;
  alloc.count = 0;
  alloc.fail_at = -1;
  Mtls<P> m(k.mode, {ca.root});
  Policy pol;
  m.identities({&id});
  m.p.scfg.peer_policy = &Policy::fn;
  m.p.scfg.peer_policy_user = &pol;
  m.p.keys = {tkey(2)};
  m.p.allocator = &alloc.a;
  alloc.fail_at = n;
  out.create = m.p.build();
  if (out.create != GTLS_OK) {
    out.any_oom = out.create == GTLS_ERR_OOM;
    return out;
  }
  if (k.withhold) {
    m.p.s.conn->limits.max_ticket_bytes = 100;   /* below any ticket that carries a leaf */
  }
  m.p.run();
  GTLS_ClientAuthStatus cs = GTLS_CLIENT_AUTH_REFUSED, ss = GTLS_CLIENT_AUTH_REFUSED;
  (void)gtls_conn_client_auth(m.p.c.conn, &cs, nullptr);
  (void)gtls_conn_client_auth(m.p.s.conn, &ss, nullptr);
  bool good = m.p.connected() && cs == GTLS_CLIENT_AUTH_AUTHENTICATED && ss == GTLS_CLIENT_AUTH_AUTHENTICATED &&
      pol.calls == 1 && m.p.c.feed_result == GTLS_OK && m.p.s.feed_result == GTLS_OK;
  if (k.withhold) {
    good = good && gtls_conn_ticket_withheld(m.p.s.conn) == 1 && gtls_conn_session_count(m.p.c.conn) == 0;
  } else {
    good = good && gtls_conn_ticket_withheld(m.p.s.conn) == 0 && gtls_conn_session_count(m.p.c.conn) >= 1;
  }
  if (good && !k.message) {
    const Bytes up = pattern(3000, 6), down = pattern(900, 7);
    good = write_and_run(m.p, m.p.c, up, out) && write_and_run(m.p, m.p.s, down, out) && m.p.s.got == up &&
        m.p.c.got == down && m.p.connected();
  }
  out.clean = good;
  look_at_failures(m.p.c.conn, m.p.s.conn, n, out);
  return out;
}

class AllocAuthHandshake : public ::testing::TestWithParam<HandshakeCase> {};

TEST_P(AllocAuthHandshake, FailingEachAllocationOfATls13HandshakeThatAuthenticatesTheClientIsReportedAndLeaksNothing) {
  const HandshakeCase & k = GetParam();
  ClientCa ca("sweep", 0x40, {kPolicy});
  std::unique_ptr<Cred> id = ca.leaf();
  if (k.message) {
    sweep([&](long n, TestAlloc & a) { return handshake_at<MessagePair>(n, a, k, ca, *id); }, 40, 3000);
  } else {
    sweep([&](long n, TestAlloc & a) { return handshake_at<Pair>(n, a, k, ca, *id); }, 40, 3000);
  }
}

INSTANTIATE_TEST_SUITE_P(Cases, AllocAuthHandshake, ::testing::ValuesIn(kHandshakes),
    [](const ::testing::TestParamInfo<HandshakeCase> & info) { return std::string(info.param.name); });

/* ----------------------------------------------- post-handshake authentication */

/**
 * A stream pair whose server, in mode none, asks after the handshake (the
 * pair of testPha). The handshake runs with every allocation; the sweep
 * starts at the request. @p key_update: the client sends a KeyUpdate asking
 * for one back between the request and its answer.
 */
SweepRun pha_at(long n, TestAlloc & alloc, const ClientCa & ca, const Cred & id, bool key_update, long * base) {
  SweepRun out;
  alloc.count = 0;
  alloc.fail_at = -1;
  Mtls<Pair> m(GTLS_CLIENT_AUTH_NONE, {ca.root});
  Policy pol;
  m.identities({&id});
  m.p.ccfg.post_handshake_auth = 1;
  m.p.scfg.post_handshake_auth = 1;
  m.p.scfg.ticket_count = 2;
  m.p.scfg.peer_policy = &Policy::fn;
  m.p.scfg.peer_policy_user = &pol;
  m.p.keys = {tkey(3)};
  m.p.allocator = &alloc.a;
  out.create = m.p.build();
  EXPECT_EQ(out.create, GTLS_OK) << "the handshake runs with every allocation";
  if (out.create != GTLS_OK) {
    return out;
  }
  m.p.run();
  EXPECT_TRUE(m.p.connected()) << m.why();
  EXPECT_EQ(gtls_conn_session_count(m.p.c.conn), 2u);
  if (!m.p.connected()) {
    return out;
  }
  /* The sweep's indices count from here. */
  *base = alloc.count;
  alloc.fail_at = n < 0 ? -1 : *base + n;
  GTLS_Result r = gtls_conn_request_client_auth(m.p.s.conn, GTLS_CLIENT_AUTH_REQUIRE);
  out.any_oom |= r == GTLS_ERR_OOM;
  bool good = r == GTLS_OK;
  if (good && key_update) {
    /* The request is held back while the client updates its keys and asks for the server's. */
    Bytes held = stream_out(m.p.s.conn);
    r = gtls_conn_stream_consume(m.p.s.conn, held.size());
    good = r == GTLS_OK;
    r = gtls_conn_key_update(m.p.c.conn, 1);
    out.any_oom |= r == GTLS_ERR_OOM;
    good = good && r == GTLS_OK;
    if (good) {
      m.p.carry(m.p.c, m.p.s, 0);   /* the server reads it and queues its answer behind the request */
      size_t used = 0;
      r = gtls_conn_stream_feed(m.p.c.conn, held.data(), held.size(), m.p.now, &used);
      out.any_oom |= r == GTLS_ERR_OOM;
      good = r == GTLS_OK && used == held.size();
    }
  }
  if (good) {
    m.p.run();
  }
  GTLS_ClientAuthStatus cs = GTLS_CLIENT_AUTH_REFUSED, ss = GTLS_CLIENT_AUTH_REFUSED;
  (void)gtls_conn_client_auth(m.p.c.conn, &cs, nullptr);
  (void)gtls_conn_client_auth(m.p.s.conn, &ss, nullptr);
  good = good && m.p.connected() && cs == GTLS_CLIENT_AUTH_AUTHENTICATED && ss == GTLS_CLIENT_AUTH_AUTHENTICATED &&
      pol.calls == 1 && gtls_conn_session_count(m.p.c.conn) == 4u && m.p.c.feed_result == GTLS_OK &&
      m.p.s.feed_result == GTLS_OK;
  if (good) {
    const Bytes up = pattern(3000, 8), down = pattern(900, 9);
    good = write_and_run(m.p, m.p.c, up, out) && write_and_run(m.p, m.p.s, down, out) && m.p.s.got == up &&
        m.p.c.got == down && m.p.connected();
  }
  out.clean = good;
  look_at_failures(m.p.c.conn, m.p.s.conn, n, out);
  return out;
}

}  // namespace

TEST(AllocAuthPha, FailingEachAllocationOfAPostHandshakeAuthenticationIsReportedAndLeaksNothing) {
  ClientCa ca("pha-sweep", 0x48);
  std::unique_ptr<Cred> id = ca.leaf();
  for (bool key_update : {false, true}) {
    SCOPED_TRACE(key_update ? "a KeyUpdate before the answer" : "the answer at once");
    long base = 0;
    TestAlloc probe;
    SweepRun clean = pha_at(-1, probe, ca, *id, key_update, &base);
    ASSERT_TRUE(clean.clean) << "the control: with every allocation, the client is authenticated after the handshake";
    EXPECT_EQ(probe.live, 0);
    const long total = probe.count - base;
    TestAlloc again;
    long base2 = 0;
    ASSERT_TRUE(pha_at(-1, again, ca, *id, key_update, &base2).clean);
    ASSERT_EQ(again.count - base2, total) << "the allocations after the handshake are not the same from run to run";
    ASSERT_EQ(base2, base);
    ASSERT_GT(total, 20) << "a sweep over too few allocations measures nothing";
    ASSERT_LT(total, 2000);
    std::printf("  %ld allocations after the handshake, each failed in turn\n", total);
    for (long n = 0; n < total; n++) {
      TestAlloc alloc;
      long b = 0;
      SweepRun r = pha_at(n, alloc, ca, *id, key_update, &b);
      EXPECT_EQ(alloc.live, 0) << "allocation " << n << " of " << total << " leaked";
      EXPECT_FALSE(r.clean) << "allocation " << n << " of " << total << " failed and nothing noticed";
      EXPECT_TRUE(r.any_oom) << "allocation " << n << " of " << total << " failed and nothing reported out-of-memory";
    }
    TestAlloc past;
    long b = 0;
    EXPECT_TRUE(pha_at(total, past, ca, *id, key_update, &b).clean) << "one past the last allocation fails nothing";
    EXPECT_EQ(past.live, 0);
  }
}

/* The sweep's own control: a run whose failure nothing notices is not clean, and is caught. */
TEST(AllocAuthControl, AnAllocationFailedInTheConversationIsSeen) {
  ClientCa ca("sweep", 0x40, {kPolicy});
  std::unique_ptr<Cred> id = ca.leaf();
  TestAlloc probe;
  SweepRun clean = handshake_at<Pair>(-1, probe, kHandshakes[0], ca, *id);
  ASSERT_TRUE(clean.clean);
  TestAlloc last;
  SweepRun r = handshake_at<Pair>(probe.count - 1, last, kHandshakes[0], ca, *id);
  EXPECT_FALSE(r.clean) << "the last allocation, in the data after the handshake, fails the run";
  EXPECT_TRUE(r.any_oom);
  EXPECT_EQ(last.live, 0);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
