/**
 * @file
 *
 * Every allocation of a TLS 1.3 conversation that authenticates the client
 * failed in turn: the handshake on the record stream and on the message
 * interface, under require and request, with an identity ticket issued or
 * withheld; and a post-handshake authentication, from the server's request
 * through the client's answer, the tickets issued after it and data both
 * ways, with and without a KeyUpdate before the answer; and each again
 * with a revocation check whose store finds the client's path good, so
 * that the check runs, and its bound and identifiers are sealed into the
 * tickets (the handshake's and those after the answer); and a
 * post-handshake answer whose check waits for evidence the caller fetches,
 * through the fetch and the resume. Each failure is
 * reported as out-of-memory by the call that met it or by the end that
 * failed, the end that failed holds no secret, nothing leaks, and one past
 * the last allocation the run completes. (TLS 1.2 client authentication and
 * the resumption of an identity are swept in testAlloc12 and testResumeauth.)
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "clientauth.h"
#include "fetch_pki.h"
#include "revocation_build.h"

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

/** A store whose CRLs find every certificate of @p ca's chain good. */
std::unique_ptr<revb::Store> good_store(const ClientCa & ca) {
  std::unique_ptr<revb::Store> s(new revb::Store);
  s->crl(revb::crl(ca.name + " inter", static_cast<unsigned char>(ca.base + 1), {}));
  s->crl(revb::crl(ca.name + " root", ca.base, {}));
  return s;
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
  bool revocation = false;      /* the server checks the client's path against a store */
};

const HandshakeCase kHandshakes[] = {
    {"StreamRequire", false, GTLS_CLIENT_AUTH_REQUIRE, false},
    {"StreamRequest", false, GTLS_CLIENT_AUTH_REQUEST, false},
    {"StreamWithheld", false, GTLS_CLIENT_AUTH_REQUIRE, true},
    {"MessageRequire", true, GTLS_CLIENT_AUTH_REQUIRE, false},
    {"StreamRevocation", false, GTLS_CLIENT_AUTH_REQUIRE, false, true},
    {"StreamRevocationWithheld", false, GTLS_CLIENT_AUTH_REQUIRE, true, true},
    {"MessageRevocation", true, GTLS_CLIENT_AUTH_REQUIRE, false, true},
};

template <class P>
SweepRun handshake_at(long n, TestAlloc & alloc, const HandshakeCase & k, const ClientCa & ca, const Cred & id) {
  SweepRun out;
  alloc.count = 0;
  alloc.fail_at = -1;
  std::unique_ptr<revb::Store> store = good_store(ca);
  Mtls<P> m(k.mode, {ca.root});
  Policy pol;
  m.identities({&id});
  m.p.scfg.peer_policy = &Policy::fn;
  m.p.scfg.peer_policy_user = &pol;
  if (k.revocation) {
    m.p.scfg.revocation_store = store->store;
  }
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
  if (k.revocation) {
    GTLS_RevocationReport rep;
    good = good && gtls_conn_revocation(m.p.s.conn, &rep) == GTLS_OK && rep.summary == GTLS_REVOCATION_CHECKED &&
        m.p.s.conn->rev_id_count == 2u;
  }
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
SweepRun pha_at(long n, TestAlloc & alloc, const ClientCa & ca, const Cred & id, bool key_update, long * base,
    bool revocation = false) {
  SweepRun out;
  alloc.count = 0;
  alloc.fail_at = -1;
  std::unique_ptr<revb::Store> store = good_store(ca);
  Mtls<Pair> m(GTLS_CLIENT_AUTH_NONE, {ca.root});
  if (revocation) {
    m.p.scfg.revocation_store = store->store;
  }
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
  if (revocation) {
    GTLS_RevocationReport rep;
    good = good && gtls_conn_revocation(m.p.s.conn, &rep) == GTLS_OK && rep.summary == GTLS_REVOCATION_CHECKED &&
        m.p.s.conn->rev_id_count == 2u;
  }
  if (good) {
    const Bytes up = pattern(3000, 8), down = pattern(900, 9);
    good = write_and_run(m.p, m.p.c, up, out) && write_and_run(m.p, m.p.s, down, out) && m.p.s.got == up &&
        m.p.c.got == down && m.p.connected();
  }
  out.clean = good;
  look_at_failures(m.p.c.conn, m.p.s.conn, n, out);
  return out;
}

/**
 * A post-handshake authentication whose check waits for a fetch: FetchPki's
 * pair, the server's store empty and fetching on, so the answer's check
 * suspends; the test fetcher answers every want, the check resumes, and the
 * identity, its ticket and data both ways follow. The handshake runs with
 * every allocation; the sweep starts at the request.
 */
SweepRun pha_fetch_at(long n, TestAlloc & alloc, long * base) {
  SweepRun out;
  alloc.count = 0;
  alloc.fail_at = -1;
  FetchPki pki;
  revb::Store store;
  Fetcher f;
  serve(f, pki);
  Trust strust({pki.root});
  ClientIds cids;
  Policy pol;
  Pair p(*pki.server_cred);
  p.ccfg.post_handshake_auth = 1;
  p.scfg.post_handshake_auth = 1;
  p.scfg.trust = strust.store;
  p.scfg.revocation_store = store.store;
  p.scfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
  p.scfg.peer_policy = &Policy::fn;
  p.scfg.peer_policy_user = &pol;
  p.scfg.ticket_count = 1;
  p.keys = {tkey(3)};
  cids.list(p.ccfg, {pki.client_cred.get()});
  p.allocator = &alloc.a;
  out.create = p.build();
  EXPECT_EQ(out.create, GTLS_OK) << "the handshake runs with every allocation";
  if (out.create != GTLS_OK) {
    return out;
  }
  p.run();
  EXPECT_TRUE(p.connected());
  if (!p.connected()) {
    return out;
  }
  const size_t had = gtls_conn_session_count(p.c.conn);
  *base = alloc.count;
  alloc.fail_at = n < 0 ? -1 : *base + n;
  GTLS_Result r = gtls_conn_request_client_auth(p.s.conn, GTLS_CLIENT_AUTH_REQUIRE);
  out.any_oom |= r == GTLS_ERR_OOM;
  bool good = r == GTLS_OK;
  if (good) {
    p.run();
    good = p.connected() && Fetcher::wanted(p.s.conn) != 0;
  }
  if (good) {
    f.fetch(p.s.conn);
    for (GTLS_Result a : f.results) {
      out.any_oom |= a == GTLS_ERR_OOM;
      good = good && a == GTLS_OK;
    }
    r = gtls_conn_revocation_resume(p.s.conn, p.now + f.delay);
    out.any_oom |= r == GTLS_ERR_OOM;
    good = good && r == GTLS_OK;
    p.run();
  }
  GTLS_ClientAuthStatus ss = GTLS_CLIENT_AUTH_REFUSED;
  (void)gtls_conn_client_auth(p.s.conn, &ss, nullptr);
  GTLS_RevocationReport rep;
  good = good && p.connected() && ss == GTLS_CLIENT_AUTH_AUTHENTICATED && pol.calls == 1 &&
      gtls_conn_session_count(p.c.conn) == had + 1u && p.c.feed_result == GTLS_OK &&
      p.s.feed_result == GTLS_OK && gtls_conn_revocation(p.s.conn, &rep) == GTLS_OK &&
      rep.summary == GTLS_REVOCATION_CHECKED && p.s.conn->rev_id_count == 2u;
  if (good) {
    const Bytes up = pattern(3000, 8), down = pattern(900, 9);
    good = write_and_run(p, p.c, up, out) && write_and_run(p, p.s, down, out) && p.s.got == up &&
        p.c.got == down && p.connected();
  }
  out.clean = good;
  look_at_failures(p.c.conn, p.s.conn, n, out);
  return out;
}

}  // namespace

TEST(AllocAuthPha, FailingEachAllocationOfAPostHandshakeFetchIsReportedAndLeaksNothing) {
  long base = 0;
  TestAlloc probe;
  ASSERT_TRUE(pha_fetch_at(-1, probe, &base).clean) << "the control: the fetch, the resume and the identity";
  EXPECT_EQ(probe.live, 0);
  const long total = probe.count - base;
  TestAlloc again;
  long base2 = 0;
  ASSERT_TRUE(pha_fetch_at(-1, again, &base2).clean);
  ASSERT_EQ(again.count - base2, total) << "the allocations after the handshake are not the same from run to run";
  ASSERT_GT(total, 20);
  ASSERT_LT(total, 3000);
  std::printf("  %ld allocations after the handshake, each failed in turn\n", total);
  for (long n = 0; n < total; n++) {
    TestAlloc alloc;
    long b = 0;
    SweepRun r = pha_fetch_at(n, alloc, &b);
    EXPECT_EQ(alloc.live, 0) << "allocation " << n << " of " << total << " leaked";
    EXPECT_FALSE(r.clean) << "allocation " << n << " of " << total << " failed and nothing noticed";
    EXPECT_TRUE(r.any_oom) << "allocation " << n << " of " << total << " failed and nothing reported out-of-memory";
  }
  TestAlloc past;
  long b = 0;
  EXPECT_TRUE(pha_fetch_at(total, past, &b).clean) << "one past the last allocation fails nothing";
  EXPECT_EQ(past.live, 0);
}

TEST(AllocAuthPha, FailingEachAllocationOfAPostHandshakeAuthenticationIsReportedAndLeaksNothing) {
  ClientCa ca("pha-sweep", 0x48);
  std::unique_ptr<Cred> id = ca.leaf();
  for (int variant = 0; variant < 3; variant++) {
    const bool key_update = variant == 1;
    const bool revocation = variant == 2;
    SCOPED_TRACE(key_update ? "a KeyUpdate before the answer" : revocation ? "the answer checked for revocation"
                                                                           : "the answer at once");
    long base = 0;
    TestAlloc probe;
    SweepRun clean = pha_at(-1, probe, ca, *id, key_update, &base, revocation);
    ASSERT_TRUE(clean.clean) << "the control: with every allocation, the client is authenticated after the handshake";
    EXPECT_EQ(probe.live, 0);
    const long total = probe.count - base;
    TestAlloc again;
    long base2 = 0;
    ASSERT_TRUE(pha_at(-1, again, ca, *id, key_update, &base2, revocation).clean);
    ASSERT_EQ(again.count - base2, total) << "the allocations after the handshake are not the same from run to run";
    ASSERT_EQ(base2, base);
    ASSERT_GT(total, 20) << "a sweep over too few allocations measures nothing";
    ASSERT_LT(total, 2000);
    std::printf("  %ld allocations after the handshake, each failed in turn\n", total);
    for (long n = 0; n < total; n++) {
      TestAlloc alloc;
      long b = 0;
      SweepRun r = pha_at(n, alloc, ca, *id, key_update, &b, revocation);
      EXPECT_EQ(alloc.live, 0) << "allocation " << n << " of " << total << " leaked";
      EXPECT_FALSE(r.clean) << "allocation " << n << " of " << total << " failed and nothing noticed";
      EXPECT_TRUE(r.any_oom) << "allocation " << n << " of " << total << " failed and nothing reported out-of-memory";
    }
    TestAlloc past;
    long b = 0;
    EXPECT_TRUE(pha_at(total, past, ca, *id, key_update, &b, revocation).clean) << "one past the last allocation fails nothing";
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

/* --------------------------------------------- a queue's growth at a chosen message */

/*
 * The sweeps fail every allocation of their conversations, but a handshake
 * queue grows only where its messages happen to cross its capacity (256
 * bytes, then doubled). These tests size a message so that the queue grows
 * at it, and fail the one allocation of the size that growth asks for. That
 * the refused allocation was that growth is shown here by what the queue
 * holds afterwards (the messages before it, whole, and nothing of it), and
 * by the coverage run, where the growth's failure arm is executed by these
 * tests.
 */

namespace {

/** The smallest capacity a handshake queue grows to that holds @p n bytes. */
size_t queue_cap(size_t n) {
  size_t cap = 256;
  while (cap < n) {
    cap *= 2;
  }
  return cap;
}

/** The client's flight to the server, and the server's back to the client, each consumed. */
Bytes take_all(GTLS_Conn * c) {
  Bytes b = stream_out(c);
  EXPECT_EQ(gtls_conn_stream_consume(c, b.size()), GTLS_OK);
  return b;
}

GTLS_Result give_all(GTLS_Conn * c, const Bytes & b, int64_t now) {
  size_t used = 0;
  return gtls_conn_stream_feed(c, b.data(), b.size(), now, &used);
}

}  // namespace

TEST(AllocAuthGrowth, TheServersQueueCannotGrowForItsCertificateRequest) {
  /* A CA hint long enough that EncryptedExtensions and the request together
   * pass 512 bytes: the request grows the server's handshake queue from 512
   * to 1024. */
  ClientCa ca("client", 11);
  std::unique_ptr<Cred> id = ca.leaf();
  const Bytes hint = cn_name(std::string(560, 'n'));
  const void * names[] = {hint.data()};
  const size_t lens[] = {hint.size()};
  TestAlloc alloc;
  Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
  m.identities({id.get()});
  m.p.scfg.ca_hints = GTLS_CA_HINTS_LIST;
  m.p.scfg.ca_hint_names = names;
  m.p.scfg.ca_hint_name_lens = lens;
  m.p.scfg.ca_hint_count = 1;
  m.p.allocator = &alloc.a;
  ASSERT_EQ(m.p.build(), GTLS_OK);
  GTLS_Conn * s = m.p.s.conn;
  const size_t cr = s->context->cr_len;
  ASSERT_GT(cr, 512u);
  ASSERT_LE(cr + 64u, 1024u);
  alloc.fail_size = 1024;
  alloc.fail_size_hits = 0;
  EXPECT_EQ(give_all(s, take_all(m.p.c.conn), m.p.now), GTLS_ERR_OOM);
  EXPECT_EQ(alloc.fail_size_hits, 1);
  EXPECT_TRUE(gtls_conn_is_failed(s));
  EXPECT_EQ(gtls_conn_failure(s), GTLS_ERR_OOM);
  EXPECT_EQ(gtls_conn_alert(s), GTLS_ALERT_INTERNAL_ERROR);
  const GTLS_Buf & q = s->out[GTLS_EPOCH_HANDSHAKE];
  ASSERT_GE(q.len, 4u);
  EXPECT_EQ(q.data[0], GTLS_HS_ENCRYPTED_EXTENSIONS);
  EXPECT_EQ(q.len, 4u + ((static_cast<size_t>(q.data[1]) << 16) | (static_cast<size_t>(q.data[2]) << 8) | q.data[3]))
      << "EncryptedExtensions, whole, and nothing of the request";
  EXPECT_EQ(q.cap, 256u);
  EXPECT_SCRATCH_WIPED(s);
  EXPECT_TRUE(gtls_conn_secrets_are_wiped(s));
}

TEST(AllocAuthGrowth, TheClientsQueueCannotGrowForItsCertificateVerify) {
  /* The leaf's subject is lengthened until the client's Certificate comes
   * within an Ed25519 CertificateVerify (72 bytes) of the queue's capacity,
   * so the CertificateVerify grows the queue. */
  ClientCa ca("client", 11);
  const size_t cv = 4u + 2u + 2u + 64u;
  std::unique_ptr<Cred> id;
  size_t cert = 0;
  for (size_t pad = 0; pad < 2048 && id == nullptr; pad++) {
    std::unique_ptr<Cred> c = ca.leaf([pad](CertSpec & l) { l.subject += std::string(pad, 's'); });
    size_t n = 4u + 1u + 3u;
    for (const Bytes & d : c->chain) {
      n += 3u + d.size() + 2u;
    }
    if (n + cv > queue_cap(n)) {
      id = std::move(c);
      cert = n;
    }
  }
  ASSERT_NE(id, nullptr) << "no subject brings the Certificate to the queue's capacity";
  const size_t cap = queue_cap(cert);
  TestAlloc alloc;
  Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
  m.identities({id.get()});
  m.p.allocator = &alloc.a;
  /* An ECDH group: a hybrid ServerHello (1120 bytes of share) would grow the
   * client's input to the very size this refuses, ahead of the queue. */
  static const GTLS_Group x25519 = GTLS_GROUP_X25519;
  m.p.ccfg.groups = &x25519;
  m.p.ccfg.group_count = 1;
  ASSERT_EQ(m.p.build(), GTLS_OK);
  GTLS_Conn * c = m.p.c.conn;
  ASSERT_EQ(give_all(m.p.s.conn, take_all(c), m.p.now), GTLS_OK);
  const Bytes flight = take_all(m.p.s.conn);
  alloc.fail_size = 2u * cap;
  alloc.fail_size_hits = 0;
  EXPECT_EQ(give_all(c, flight, m.p.now), GTLS_ERR_OOM);
  EXPECT_EQ(alloc.fail_size_hits, 1);
  EXPECT_TRUE(gtls_conn_is_failed(c));
  EXPECT_EQ(gtls_conn_failure(c), GTLS_ERR_OOM);
  EXPECT_EQ(gtls_conn_alert(c), GTLS_ALERT_INTERNAL_ERROR);
  const GTLS_Buf & q = c->out[GTLS_EPOCH_HANDSHAKE];
  EXPECT_EQ(q.len, cert) << "the Certificate, whole, and nothing of the CertificateVerify";
  ASSERT_GE(q.len, 1u);
  EXPECT_EQ(q.data[0], GTLS_HS_CERTIFICATE);
  EXPECT_EQ(q.cap, cap);
  EXPECT_SCRATCH_WIPED(c);
  EXPECT_TRUE(gtls_conn_secrets_are_wiped(c));
}

namespace {

/**
 * A TestAlloc that lets @p pass allocations of exactly @p size bytes through
 * and refuses the next one, once (counted in @p hits).
 */
struct NthOfSize {
  TestAlloc inner;
  GTLS_Allocator a;
  size_t size = 0;
  int pass = 0;
  int hits = 0;

  NthOfSize() {
    a.ctx = this;
    a.malloc_fn = [](void * c, size_t n) -> void * {
      NthOfSize * self = static_cast<NthOfSize *>(c);
      return self->refuse(n) ? nullptr : self->inner.a.malloc_fn(self->inner.a.ctx, n);
    };
    a.calloc_fn = [](void * c, size_t n, size_t m) -> void * {
      NthOfSize * self = static_cast<NthOfSize *>(c);
      if (m != 0 && n > SIZE_MAX / m) {
        return nullptr;
      }
      return self->refuse(n * m) ? nullptr : self->inner.a.calloc_fn(self->inner.a.ctx, n, m);
    };
    a.realloc_fn = [](void * c, void * p, size_t n) -> void * {
      NthOfSize * self = static_cast<NthOfSize *>(c);
      return self->refuse(n) ? nullptr : self->inner.a.realloc_fn(self->inner.a.ctx, p, n);
    };
    a.free_fn = [](void * c, void * p) {
      NthOfSize * self = static_cast<NthOfSize *>(c);
      self->inner.a.free_fn(self->inner.a.ctx, p);
    };
  }
  bool refuse(size_t n) {
    if (size == 0 || n != size) {
      return false;
    }
    if (pass > 0) {
      pass--;
      return false;
    }
    size = 0;
    hits++;
    return true;
  }
};

}  // namespace

TEST(AllocAuthGrowth, TheTls12ClientsQueueCannotGrowForItsClientKeyExchange) {
  /* Under TLS 1.2 the client's Certificate and ClientKeyExchange share the
   * initial queue, which keeps the capacity the ClientHello gave it. The
   * leaf's subject is lengthened until the Certificate comes within the
   * smallest ClientKeyExchange (37 bytes, X25519) of the capacity the
   * Certificate leaves, so the ClientKeyExchange grows the queue to twice
   * that. The raw transcript the CertificateVerify is signed over holds the
   * ClientHello and the server's flight besides, and grows the same way, so
   * it asks for that size first, as it takes in the Certificate: that one is
   * let through and the queue's refused. The handshake fails with the queue
   * holding the Certificate alone, and nothing of the client's secrets. A
   * capacity of at least 2048 keeps the size clear of the buffers the
   * server's flight is read into. */
  ClientCa ca("client", 11);
  const size_t cke = 4u + 1u + 32u;
  size_t hello_cap = 0;
  {
    std::unique_ptr<Cred> probe = ca.leaf();
    Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
    m.p.ccfg.versions = GTLS_VERSION_TLS12;
    m.p.scfg.versions = GTLS_VERSION_TLS12;
    m.identities({probe.get()});
    ASSERT_EQ(m.p.build(), GTLS_OK);
    (void)take_all(m.p.c.conn);
    hello_cap = m.p.c.conn->out[GTLS_EPOCH_INITIAL].cap;
  }
  ASSERT_GE(hello_cap, 256u) << "the ClientHello went through the queue";
  auto grown = [hello_cap](size_t n) {
    size_t cap = hello_cap;
    while (cap < n) {
      cap *= 2;
    }
    return cap;
  };
  auto certificate = [](const Cred & c) {
    size_t n = 4u + 3u;
    for (const Bytes & d : c.chain) {
      n += 3u + d.size();
    }
    return n;
  };
  /* Each byte of subject is at least a byte of Certificate, so the search
   * starts a little short of the size wanted. */
  const size_t unpadded = certificate(*ca.leaf());
  const size_t start = unpadded + cke + 16u < 2048u ? 2048u - cke - 16u - unpadded : 0;
  std::unique_ptr<Cred> id;
  size_t cert = 0;
  for (size_t pad = start; pad < start + 4096 && id == nullptr; pad++) {
    std::unique_ptr<Cred> c = ca.leaf([pad](CertSpec & l) { l.subject += std::string(pad, 's'); });
    const size_t n = certificate(*c);
    if (n + cke > grown(n) && grown(n) >= 2048u) {
      id = std::move(c);
      cert = n;
    }
  }
  ASSERT_NE(id, nullptr) << "no subject brings the Certificate to the queue's capacity";
  const size_t cap = grown(cert);
  NthOfSize alloc;
  Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
  m.p.ccfg.versions = GTLS_VERSION_TLS12;
  m.p.scfg.versions = GTLS_VERSION_TLS12;
  m.identities({id.get()});
  m.p.allocator = &alloc.a;
  ASSERT_EQ(m.p.build(), GTLS_OK);
  GTLS_Conn * c = m.p.c.conn;
  ASSERT_EQ(give_all(m.p.s.conn, take_all(c), m.p.now), GTLS_OK);
  ASSERT_EQ(c->out[GTLS_EPOCH_INITIAL].cap, hello_cap);
  ASSERT_LT(c->raw.buf.cap, 2u * cap) << "the raw transcript has yet to grow to the size refused";
  const Bytes flight = take_all(m.p.s.conn);
  alloc.size = 2u * cap;
  alloc.pass = 1;
  EXPECT_EQ(give_all(c, flight, m.p.now), GTLS_ERR_OOM);
  EXPECT_EQ(alloc.pass, 0) << "the raw transcript's growth was let through";
  EXPECT_EQ(alloc.hits, 1);
  EXPECT_TRUE(gtls_conn_is_failed(c));
  EXPECT_EQ(gtls_conn_failure(c), GTLS_ERR_OOM);
  EXPECT_EQ(gtls_conn_alert(c), GTLS_ALERT_INTERNAL_ERROR);
  const GTLS_Buf & q = c->out[GTLS_EPOCH_INITIAL];
  EXPECT_EQ(q.len, cert) << "the Certificate, whole, and nothing of the ClientKeyExchange";
  ASSERT_GE(q.len, 1u);
  EXPECT_EQ(q.data[0], GTLS_HS_CERTIFICATE);
  EXPECT_EQ(q.cap, cap);
  EXPECT_SCRATCH_WIPED(c);
  EXPECT_TRUE(gtls_conn_secrets_are_wiped(c));
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
