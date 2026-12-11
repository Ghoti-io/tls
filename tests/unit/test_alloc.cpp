/**
 * @file
 *
 * Allocation failure at every allocation, and what is left behind.
 *
 * The allocator counts, and fails the Nth call. A whole handshake (with and
 * without a HelloRetryRequest) runs once per N, from the context's first
 * allocation to its last. At every N the result is out-of-memory and the
 * connection is failed, or the run finished because N was past the end;
 * and at every N, once everything is freed, no block is live.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "loop.h"

using namespace gtlstest;

namespace {

/** Run one whole handshake with the Nth allocation failing. Returns whether N was reached. */
bool run_with_failure_at(long n, bool hrr, bool alpn, TestAlloc & alloc, GTLS_Result * result) {
  alloc.count = 0;
  alloc.fail_at = -1;   /* setup is counted but never fails */
  World w;
  /* The trust store takes its allocator from here, and the chain check allocates
   * through the store's, so a failure of that sweep reaches inside `certificate`. */
  w.trust.reset(new Trust({w.pki.root}, &alloc.a));
  alloc.count = 0;
  alloc.fail_at = n;
  w.allocator = &alloc.a;
  if (alpn) {
    w.alpn = {"h2"};
  }
  /* World::build asserts on failure, and here failure is the point. */
  w.cfg.trust = w.trust->store;
  w.cfg.limits = &w.limits;
  if (alpn) {
    w.cfg.alpn = w.alpn.data();
    w.cfg.alpn_count = w.alpn.size();
  }
  GTLS_Result r = gtls_context_new(&alloc.a, &w.cfg, &w.ctx);
  if (r != GTLS_OK) {
    *result = r;
    EXPECT_EQ(w.ctx, nullptr) << "a failed context_new returns nothing to free";
    return true;
  }
  r = gtls_conn_new(w.ctx, w.host.data(), w.host.size(), &w.conn);
  if (r != GTLS_OK) {
    *result = r;
    EXPECT_EQ(w.conn, nullptr);
    return true;
  }
  SimOptions o = w.server_options();
  o.hrr = hrr;
  if (alpn) {
    o.alpn = Bytes{'h', '2'};
  }
  SimServer s(o);
  r = w.run(s);
  *result = r;
  if (r != GTLS_OK) {
    EXPECT_TRUE(gtls_conn_is_failed(w.conn));
    EXPECT_TRUE(gtls_conn_secrets_are_wiped(w.conn)) << "failure at allocation " << n;
  }
  return r != GTLS_OK || alloc.count > n;
}

}  // namespace

class AllocationSweep : public ::testing::TestWithParam<std::tuple<bool, bool>> {};

TEST_P(AllocationSweep, FailingEachAllocationLeaksNothingAndReportsOom) {
  const bool hrr = std::get<0>(GetParam());
  const bool alpn = std::get<1>(GetParam());
  /* The number of allocations on the clean run. */
  TestAlloc probe;
  GTLS_Result r = GTLS_ERR_INTERNAL;
  run_with_failure_at(-1, hrr, alpn, probe, &r);
  ASSERT_EQ(r, GTLS_OK);
  const long total = probe.count;
  EXPECT_EQ(probe.live, 0) << "even the clean run frees everything";
  ASSERT_GT(total, 5);
  ASSERT_LT(total, 200);

  long reached = 0;
  for (long n = 0; n < total; n++) {
    TestAlloc alloc;
    bool hit = run_with_failure_at(n, hrr, alpn, alloc, &r);
    EXPECT_TRUE(hit) << n;
    EXPECT_EQ(r, GTLS_ERR_OOM) << "allocation " << n << " of " << total
                               << " failed and the result was " << gtls_result_string(r);
    EXPECT_EQ(alloc.live, 0) << "allocation " << n << " leaked";
    reached++;
  }
  EXPECT_EQ(reached, total);
  /* One past the end: nothing fails, and it completes. */
  TestAlloc alloc;
  run_with_failure_at(total, hrr, alpn, alloc, &r);
  EXPECT_EQ(r, GTLS_OK);
  EXPECT_EQ(alloc.live, 0);
}

INSTANTIATE_TEST_SUITE_P(Flows, AllocationSweep,
    ::testing::Combine(::testing::Bool(), ::testing::Bool()),
    [](const ::testing::TestParamInfo<std::tuple<bool, bool>> & info) {
      return std::string(std::get<0>(info.param) ? "Retry" : "Plain") +
          (std::get<1>(info.param) ? "Alpn" : "NoAlpn");
    });

/* The chain check is `certificate`'s, and what it allocates it allocates from the
 * trust store's allocator (gcert_chain_build keeps nothing in the library's
 * default). That is the one door into its allocations from here, and these
 * tests go through it with an allocator of their own: first that there is
 * something to fail (a sweep over nothing passes), then that failing each
 * of them is reported as out-of-memory by a connection that is failed and
 * wiped, and that nothing is left in either allocator. */

namespace {

struct CertRun {
  long allocations = 0;     /* certificate's, during the run */
  GTLS_Result result = GTLS_OK;
  bool failed = false;
  bool wiped = false;
  unsigned alert = 0;
  long live_lib = 0;
  long live_cert = 0;
};

CertRun message_run_failing_cert_at(long n) {
  CertRun out;
  TestAlloc cert;
  TestAlloc lib;
  {
    World w;
    w.trust.reset(new Trust({w.pki.root}, &cert.a));
    cert.count = 0;
    cert.fail_at = n;
    w.allocator = &lib.a;
    w.build();
    SimServer s(w.server_options());
    out.result = w.run(s);
    out.failed = gtls_conn_is_failed(w.conn);
    out.wiped = gtls_conn_secrets_are_wiped(w.conn);
    out.alert = gtls_conn_alert(w.conn);
    out.allocations = cert.count;
  }
  out.live_lib = lib.live;
  out.live_cert = cert.live;
  return out;
}

}  // namespace

TEST(CertificateAllocation, TheChainCheckAllocatesAndFailingEachOfItsAllocationsIsOom) {
  CertRun clean = message_run_failing_cert_at(-1);
  ASSERT_EQ(clean.result, GTLS_OK);
  EXPECT_EQ(clean.live_cert, 0);
  EXPECT_EQ(clean.live_lib, 0);
  /* The denominator: with a chain of a leaf and an intermediate the check
   * makes at least the pool it builds paths from. */
  ASSERT_GE(clean.allocations, 1) << "no allocation of certificate's was reached, so the sweep below sweeps nothing";
  ASSERT_LT(clean.allocations, 50);
  for (long n = 0; n < clean.allocations; n++) {
    SCOPED_TRACE(n);
    CertRun r = message_run_failing_cert_at(n);
    EXPECT_EQ(r.result, GTLS_ERR_OOM) << gtls_result_string(r.result);
    EXPECT_TRUE(r.failed);
    EXPECT_TRUE(r.wiped);
    EXPECT_EQ(r.alert, GTLS_ALERT_INTERNAL_ERROR) << "a failure of memory is ours, not the certificate's";
    EXPECT_EQ(r.live_cert, 0) << "certificate's allocation leaked";
    EXPECT_EQ(r.live_lib, 0);
  }
  CertRun past = message_run_failing_cert_at(clean.allocations);
  EXPECT_EQ(past.result, GTLS_OK) << "one past the last allocation fails nothing";
}

TEST(CertificateAllocation, OverALoopbackTheClientsChainCheckFailsTheSameWay) {
  std::unique_ptr<Cred> cred = ed_cred();
  long total = 0;
  for (long n = -1; n <= total; n++) {
    SCOPED_TRACE(n);
    TestAlloc cert;
    TestAlloc lib;
    bool connected = false;
    GTLS_Result client_failure = GTLS_OK;
    {
      Pair p(*cred);
      p.trust.reset(new Trust({cred->root}, &cert.a));
      cert.count = 0;
      cert.fail_at = n;
      p.allocator = &lib.a;
      ASSERT_EQ(p.build(), GTLS_OK);
      p.run();
      connected = p.connected();
      client_failure = gtls_conn_failure(p.c.conn);
      if (n < 0) {
        total = cert.count;
        ASSERT_GE(total, 1);
      } else if (n < total) {
        EXPECT_TRUE(gtls_conn_is_failed(p.c.conn));
        EXPECT_TRUE(gtls_conn_secrets_are_wiped(p.c.conn));
      }
    }
    if (n >= 0 && n < total) {
      EXPECT_FALSE(connected);
      EXPECT_EQ(client_failure, GTLS_ERR_OOM);
    } else {
      EXPECT_TRUE(connected);
    }
    EXPECT_EQ(cert.live, 0);
    EXPECT_EQ(lib.live, 0);
  }
}

/* The same, for the server role, the record layer and everything the stream
 * interface allocates: both contexts (one with identities), both
 * connections, the handshake, data both ways, a key update, and a close. */

namespace {

struct StreamRun {
  GTLS_Result create = GTLS_OK;   /* what a creation call returned, if one failed */
  bool both_connected = false;
  bool any_oom = false;           /* a connection failed for lack of memory */
  bool clean = false;             /* everything that was asked for happened */
};

StreamRun stream_with_failure_at(long n, TestAlloc & alloc, Cred & cred, bool retry) {
  StreamRun out;
  alloc.count = 0;
  alloc.fail_at = -1;   /* setup is counted but never fails */
  Pair p(cred);
  /* As above: the chain check's allocations go through the sweep's allocator. */
  p.trust.reset(new Trust({cred.root}, &alloc.a));
  alloc.count = 0;
  alloc.fail_at = n;
  p.allocator = &alloc.a;
  p.calpn = {"h2"};
  p.salpn = {"h2", "http/1.1"};
  GTLS_Group want = GTLS_GROUP_SECP256R1;
  if (retry) {
    p.scfg.groups = &want;
    p.scfg.group_count = 1;
  }
  out.create = p.build();
  if (out.create != GTLS_OK) {
    return out;
  }
  p.run();
  out.both_connected = p.connected();
  size_t w = 0;
  if (out.both_connected) {
    Bytes data = pattern(40000, 3);
    GTLS_Result r1 = gtls_conn_write(p.c.conn, data.data(), data.size(), &w);
    p.run();
    GTLS_Result r2 = gtls_conn_write(p.s.conn, data.data(), 500, &w);
    GTLS_Result r3 = gtls_conn_key_update(p.s.conn, 1);
    p.run();
    GTLS_Result r4 = gtls_conn_close(p.c.conn);
    p.run();
    out.clean = r1 == GTLS_OK && r2 == GTLS_OK && r3 == GTLS_OK && r4 == GTLS_OK &&
        p.s.got.size() == data.size() && p.c.got.size() == 500 && gtls_conn_peer_closed(p.s.conn);
  }
  for (GTLS_Conn * c : {p.c.conn, p.s.conn}) {
    if (gtls_conn_is_failed(c)) {
      out.any_oom |= gtls_conn_failure(c) == GTLS_ERR_OOM;
      EXPECT_TRUE(gtls_conn_secrets_are_wiped(c)) << "failure at allocation " << n;
    }
  }
  return out;
}

}  // namespace

class StreamAllocationSweep : public ::testing::TestWithParam<bool> {};

TEST_P(StreamAllocationSweep, FailingEachAllocationLeaksNothingAndIsNeverSilent) {
  const bool retry = GetParam();
  std::unique_ptr<Cred> cred = ed_cred();
  TestAlloc probe;
  StreamRun clean = stream_with_failure_at(-1, probe, *cred, retry);
  ASSERT_EQ(clean.create, GTLS_OK);
  ASSERT_TRUE(clean.clean);
  EXPECT_EQ(probe.live, 0) << "the clean run frees everything";
  const long total = probe.count;
  ASSERT_GT(total, 20);
  ASSERT_LT(total, 600);
  for (long n = 0; n < total; n++) {
    TestAlloc alloc;
    StreamRun r = stream_with_failure_at(n, alloc, *cred, retry);
    EXPECT_EQ(alloc.live, 0) << "allocation " << n << " of " << total << " leaked";
    /* Either a call said out-of-memory, or a connection failed for it. The
     * one way to be silent is to have run clean over a failed allocation. */
    EXPECT_FALSE(r.clean) << "allocation " << n << " failed and nothing noticed";
    if (r.create != GTLS_OK) {
      EXPECT_EQ(r.create, GTLS_ERR_OOM) << n;
    } else {
      /* A connection said out-of-memory: not internal error, not a protocol
       * failure, not a handshake that went on without a block it asked for. */
      EXPECT_TRUE(r.any_oom) << "allocation " << n << " failed and no connection reported out-of-memory";
    }
  }
  TestAlloc past;
  StreamRun after = stream_with_failure_at(total, past, *cred, retry);
  EXPECT_TRUE(after.clean);
  EXPECT_EQ(past.live, 0);
}

INSTANTIATE_TEST_SUITE_P(Flows, StreamAllocationSweep, ::testing::Bool(),
    [](const ::testing::TestParamInfo<bool> & info) { return info.param ? "Retry" : "Plain"; });

/* The sweep above asks that some connection reports out-of-memory by the
 * end. A caller driving the stream needs more: the call whose allocation
 * failed says so itself. A caller that sees GTLS_OK and no bytes from
 * gtls_conn_stream_output waits for the peer, which waits for it, and the
 * connection ends at whatever deadline the caller keeps. Here every call is
 * checked as it returns: a call during which an allocation failed returns
 * GTLS_ERR_OOM, its connection failed with it and wiped, and the next call
 * on that connection is refused. A call never fails a connection and
 * returns GTLS_OK. */

namespace {

enum class StrictFlow { Plain13, Retry13, Tls12 };

struct StrictRun {
  bool clean = false;           /* the whole conversation happened */
  bool failed_here = false;     /* an allocation failed, and its call reported it */
  std::string where;            /* the call it failed in */
};

struct StrictDriver {
  TestAlloc & alloc;
  Pair & p;
  StrictRun & out;
  bool stop = false;

  /**
   * Check the call just made on @p e: @p before is the allocation count
   * before it, @p was_failed whether @p e had failed. Ends the run at the
   * first call that is not OK, after checking how it ended.
   */
  void check(Endpoint & e, const char * what, long before, bool was_failed, GTLS_Result r) {
    const bool hit = alloc.fail_at >= before && alloc.fail_at < alloc.count;
    if (!was_failed && gtls_conn_is_failed(e.conn)) {
      EXPECT_NE(r, GTLS_OK) << what << " failed its connection and returned GTLS_OK (allocation "
                            << alloc.fail_at << ")";
    }
    if (hit) {
      out.failed_here = true;
      out.where = what;
      EXPECT_EQ(r, GTLS_ERR_OOM) << "allocation " << alloc.fail_at << " failed inside " << what
                                 << ", which returned " << gtls_result_string(r);
    }
    if (r == GTLS_OK) {
      return;
    }
    stop = true;
    EXPECT_TRUE(hit) << what << " returned " << gtls_result_string(r) << " with no allocation failed in it";
    EXPECT_TRUE(gtls_conn_is_failed(e.conn)) << what << " (allocation " << alloc.fail_at << ")";
    EXPECT_EQ(gtls_conn_failure(e.conn), GTLS_ERR_OOM) << what << " (allocation " << alloc.fail_at << ")";
    EXPECT_TRUE(gtls_conn_secrets_are_wiped(e.conn)) << what << " (allocation " << alloc.fail_at << ")";
    /* And it stays failed: the next call is refused, and names nothing new. */
    size_t w = 0;
    EXPECT_EQ(gtls_conn_write(e.conn, "x", 1, &w), GTLS_ERR_FAILED) << what;
    EXPECT_EQ(gtls_conn_failure(e.conn), GTLS_ERR_OOM) << what;
  }

  /* Each call below is made only while nothing has stopped the run. */
  void output(Endpoint & e, Bytes & got) {
    const unsigned char * d = nullptr;
    size_t n = 0;
    long before = alloc.count;
    bool was = gtls_conn_is_failed(e.conn);
    GTLS_Result r = gtls_conn_stream_output(e.conn, &d, &n);
    check(e, "gtls_conn_stream_output", before, was, r);
    if (!stop) {
      got.assign(d, d + n);
    }
  }

  void feed(Endpoint & e, const Bytes & data) {
    size_t at = 0;
    while (!stop && at < data.size()) {
      size_t used = 0;
      long before = alloc.count;
      bool was = gtls_conn_is_failed(e.conn);
      GTLS_Result r = gtls_conn_stream_feed(e.conn, data.data() + at, data.size() - at, p.now, &used);
      check(e, "gtls_conn_stream_feed", before, was, r);
      if (used == 0) {
        break;
      }
      at += used;
    }
    while (!stop) {
      unsigned char buf[4096];
      size_t n = 0;
      long before = alloc.count;
      bool was = gtls_conn_is_failed(e.conn);
      GTLS_Result r = gtls_conn_read(e.conn, buf, sizeof buf, &n);
      if (r == GTLS_ERR_CLOSED) {
        EXPECT_FALSE(alloc.fail_at >= before && alloc.fail_at < alloc.count);
        return;
      }
      check(e, "gtls_conn_read", before, was, r);
      if (stop || n == 0) {
        return;
      }
      e.got.insert(e.got.end(), buf, buf + n);
    }
  }

  /** Carry bytes both ways until neither side has any. */
  void pump() {
    for (int i = 0; i < 400 && !stop; i++) {
      size_t moved = 0;
      for (int dir = 0; dir < 2 && !stop; dir++) {
        Endpoint & from = dir == 0 ? p.c : p.s;
        Endpoint & to = dir == 0 ? p.s : p.c;
        Bytes out_bytes;
        output(from, out_bytes);
        if (stop || out_bytes.empty()) {
          continue;
        }
        EXPECT_EQ(gtls_conn_stream_consume(from.conn, out_bytes.size()), GTLS_OK);
        moved += out_bytes.size();
        feed(to, out_bytes);
      }
      if (moved == 0) {
        return;
      }
    }
  }

  void write(Endpoint & e, const Bytes & data, size_t len) {
    size_t at = 0;
    for (int i = 0; i < 100000 && !stop && at < len; i++) {
      size_t w = 0;
      long before = alloc.count;
      bool was = gtls_conn_is_failed(e.conn);
      GTLS_Result r = gtls_conn_write(e.conn, data.data() + at, len - at, &w);
      check(e, "gtls_conn_write", before, was, r);
      at += w;
      pump();
    }
  }

  void close(Endpoint & e) {
    long before = alloc.count;
    bool was = gtls_conn_is_failed(e.conn);
    GTLS_Result r = gtls_conn_close(e.conn);
    check(e, "gtls_conn_close", before, was, r);
    pump();
  }
};

StrictRun strict_with_failure_at(long n, TestAlloc & alloc, Cred & cred, StrictFlow flow) {
  StrictRun out;
  alloc.count = 0;
  alloc.fail_at = -1;   /* setup is counted but never fails */
  Pair p(cred);
  p.trust.reset(new Trust({cred.root}, &alloc.a));
  alloc.count = 0;
  alloc.fail_at = n;
  p.allocator = &alloc.a;
  GTLS_Group want = GTLS_GROUP_SECP256R1;
  if (flow == StrictFlow::Retry13) {
    p.scfg.groups = &want;
    p.scfg.group_count = 1;
  } else if (flow == StrictFlow::Tls12) {
    p.ccfg.versions = GTLS_VERSION_TLS12;
    p.scfg.versions = GTLS_VERSION_TLS12;
  }
  GTLS_Result r = p.build();
  if (r != GTLS_OK) {
    /* Creating and starting: no connection to fail yet, or one that is. */
    EXPECT_EQ(r, GTLS_ERR_OOM) << "allocation " << n;
    EXPECT_TRUE(n >= 0 && n < alloc.count) << "build returned " << gtls_result_string(r);
    out.failed_here = true;
    out.where = "creation";
    return out;
  }
  StrictDriver d{alloc, p, out};
  d.pump();
  if (!d.stop) {
    EXPECT_TRUE(p.connected()) << "allocation " << n;
    Bytes data = pattern(40000, 3);
    d.write(p.c, data, data.size());
    d.write(p.s, data, 500);
    if (!d.stop) {
      d.close(p.c);
    }
    if (!d.stop) {
      d.close(p.s);
    }
    out.clean = !d.stop && p.s.got.size() == data.size() && p.c.got.size() == 500 &&
        gtls_conn_peer_closed(p.s.conn) && gtls_conn_peer_closed(p.c.conn);
  }
  return out;
}

}  // namespace

class StreamCallSweep : public ::testing::TestWithParam<StrictFlow> {};

TEST_P(StreamCallSweep, EachFailedAllocationIsTheErrorOfTheCallItFailedIn) {
  const StrictFlow flow = GetParam();
  std::unique_ptr<Cred> cred = ed_cred();
  TestAlloc probe;
  StrictRun clean = strict_with_failure_at(-1, probe, *cred, flow);
  ASSERT_TRUE(clean.clean);
  EXPECT_EQ(probe.live, 0);
  const long total = probe.count;
  ASSERT_GT(total, 20);
  ASSERT_LT(total, 600);
  std::map<std::string, int> seen;
  for (long n = 0; n < total; n++) {
    TestAlloc alloc;
    StrictRun r = strict_with_failure_at(n, alloc, *cred, flow);
    EXPECT_EQ(alloc.live, 0) << "allocation " << n << " of " << total << " leaked";
    EXPECT_FALSE(r.clean) << "allocation " << n << " failed and nothing noticed";
    EXPECT_TRUE(r.failed_here) << "allocation " << n << " of " << total << " was never made";
    seen[r.where]++;
  }
  /* The sweep reaches the call this is about: records written as the output
   * is taken. */
  EXPECT_GT(seen["gtls_conn_stream_output"], 0);
  EXPECT_GT(seen["gtls_conn_stream_feed"], 0);
  EXPECT_GT(seen["gtls_conn_write"], 0);
  TestAlloc past;
  StrictRun after = strict_with_failure_at(total, past, *cred, flow);
  EXPECT_TRUE(after.clean);
  EXPECT_EQ(past.live, 0);
}

INSTANTIATE_TEST_SUITE_P(Flows, StreamCallSweep,
    ::testing::Values(StrictFlow::Plain13, StrictFlow::Retry13, StrictFlow::Tls12),
    [](const ::testing::TestParamInfo<StrictFlow> & info) {
      return info.param == StrictFlow::Plain13 ? "Plain" : info.param == StrictFlow::Retry13 ? "Retry" : "Tls12";
    });

TEST(StreamAllocationSweepControl, AServerContextThatFailsPartwayLeavesNothing) {
  std::unique_ptr<Cred> a = ed_cred("a.test");
  std::unique_ptr<Cred> b = ed_cred("b.test");
  TestAlloc probe;
  Pair probe_pair(std::vector<Cred *>{a.get(), b.get()});
  probe_pair.allocator = &probe.a;
  ASSERT_EQ(probe_pair.build(), GTLS_OK);
  const long total = probe.count;
  for (long n = 0; n < total; n++) {
    TestAlloc alloc;
    {
      Pair p(std::vector<Cred *>{a.get(), b.get()});
      p.allocator = &alloc.a;
      alloc.fail_at = n;
      GTLS_Result r = p.build();
      EXPECT_EQ(r, GTLS_ERR_OOM) << n;
    }
    EXPECT_EQ(alloc.live, 0) << "allocation " << n << " of " << total;
  }
}

/* The sweep above counts allocations through the context's allocator. A
 * control for the sweep itself: an allocator that fails and a leak that the
 * counter would notice. */
TEST(AllocationSweepControl, TheAllocatorSeesALeakAndAFailure) {
  TestAlloc a;
  void * p = a.a.malloc_fn(a.a.ctx, 10);
  ASSERT_NE(p, nullptr);
  EXPECT_EQ(a.live, 1) << "a block not freed is visible";
  a.a.free_fn(a.a.ctx, p);
  EXPECT_EQ(a.live, 0);
  a.count = 0;
  a.fail_at = 1;
  EXPECT_NE(a.a.malloc_fn(a.a.ctx, 1), nullptr);
  EXPECT_EQ(a.a.malloc_fn(a.a.ctx, 1), nullptr) << "the second one fails";
  a.fail_at = -1;
}


/* Resumption: a ticket is issued, kept, handed out, offered and used. The
 * first handshake is swept in one run (the sealing of the ticket, the
 * session the client keeps and copies out) and the second in another (the
 * copy the connection makes of the session, the abbreviated flight). */

namespace {

struct ResumeRun {
  GTLS_Result create = GTLS_OK;
  bool clean = false;
  bool any_oom = false;
};

ResumeRun resume_with_failure_at(long n, TestAlloc & alloc, Cred & cred, int phase, bool retry) {
  ResumeRun out;
  const GTLS_TicketKey key = [] {
    GTLS_TicketKey k;
    std::memset(&k, 0, sizeof k);
    std::memset(k.name, 0x11, sizeof k.name);
    std::memset(k.key, 0x22, sizeof k.key);
    k.not_before = kNow - 100;
    k.not_after = kNow + 100000;
    return k;
  }();
  GTLS_Group want = GTLS_GROUP_SECP256R1;
  GTLS_Session * session = nullptr;

  alloc.count = 0;
  alloc.fail_at = -1;
  {
    /* First handshake: swept when phase is 0. */
    Pair p1(cred);
    p1.keys = {key};
    if (retry) {
      p1.scfg.groups = &want;
      p1.scfg.group_count = 1;
    }
    if (phase == 0) {
      p1.allocator = &alloc.a;
      alloc.fail_at = n;
    }
    out.create = p1.build();
    if (out.create != GTLS_OK) {
      return out;
    }
    p1.run();
    if (!p1.connected()) {
      for (GTLS_Conn * c : {p1.c.conn, p1.s.conn}) {
        if (gtls_conn_is_failed(c)) {
          out.any_oom |= gtls_conn_failure(c) == GTLS_ERR_OOM;
          EXPECT_TRUE(gtls_conn_secrets_are_wiped(c)) << "failure at allocation " << n;
          EXPECT_EQ(gtls_conn_session_count(c), 0u) << "a failed connection holds no sessions";
        }
      }
      return out;
    }
    GTLS_Result r = gtls_conn_session(p1.c.conn, 0, &session);
    if (r != GTLS_OK) {
      out.any_oom |= r == GTLS_ERR_OOM;
      return out;
    }
    if (phase == 0) {
      /* The session is the caller's: free it, and nothing remains. */
      gtls_session_free(session);
      out.clean = true;
      return out;
    }
  }
  /* Second handshake: swept when phase is 1. */
  alloc.count = 0;
  alloc.fail_at = n;
  {
    Pair p2(cred);
    p2.keys = {key};
    if (retry) {
      p2.scfg.groups = &want;
      p2.scfg.group_count = 1;
    }
    p2.allocator = &alloc.a;
    p2.offer = session;
    out.create = p2.build();
    if (out.create != GTLS_OK) {
      gtls_session_free(session);
      return out;
    }
    p2.run();
    bool resumed = p2.connected() && gtls_conn_resumed(p2.c.conn) && gtls_conn_resumed(p2.s.conn);
    GTLS_Session * again = nullptr;
    if (resumed) {
      GTLS_Result r = gtls_conn_session(p2.c.conn, 0, &again);
      if (r != GTLS_OK) {
        out.any_oom |= r == GTLS_ERR_OOM;
        resumed = false;
      }
      gtls_session_free(again);
    }
    out.clean = resumed;
    for (GTLS_Conn * c : {p2.c.conn, p2.s.conn}) {
      if (gtls_conn_is_failed(c)) {
        out.any_oom |= gtls_conn_failure(c) == GTLS_ERR_OOM;
        EXPECT_TRUE(gtls_conn_secrets_are_wiped(c)) << "failure at allocation " << n;
      }
    }
  }
  gtls_session_free(session);
  return out;
}

}  // namespace

class ResumeAllocationSweep : public ::testing::TestWithParam<std::tuple<int, bool>> {};

TEST_P(ResumeAllocationSweep, FailingEachAllocationLeaksNothingAndIsNeverSilent) {
  const int phase = std::get<0>(GetParam());
  const bool retry = std::get<1>(GetParam());
  std::unique_ptr<Cred> cred = ed_cred();
  TestAlloc probe;
  ResumeRun clean = resume_with_failure_at(-1, probe, *cred, phase, retry);
  ASSERT_EQ(clean.create, GTLS_OK);
  ASSERT_TRUE(clean.clean);
  EXPECT_EQ(probe.live, 0) << "the clean run frees everything";
  const long total = probe.count;
  ASSERT_GT(total, 10);
  ASSERT_LT(total, 600);
  for (long n = 0; n < total; n++) {
    TestAlloc alloc;
    ResumeRun r = resume_with_failure_at(n, alloc, *cred, phase, retry);
    EXPECT_EQ(alloc.live, 0) << "allocation " << n << " of " << total << " leaked";
    EXPECT_FALSE(r.clean) << "allocation " << n << " failed and nothing noticed";
    if (r.create != GTLS_OK) {
      EXPECT_EQ(r.create, GTLS_ERR_OOM) << n;
    } else {
      EXPECT_TRUE(r.any_oom) << "allocation " << n << " failed and no one reported out-of-memory";
    }
  }
  TestAlloc past;
  ResumeRun after = resume_with_failure_at(total, past, *cred, phase, retry);
  EXPECT_TRUE(after.clean);
  EXPECT_EQ(past.live, 0);
}

INSTANTIATE_TEST_SUITE_P(Flows, ResumeAllocationSweep,
    ::testing::Combine(::testing::Values(0, 1), ::testing::Bool()),
    [](const ::testing::TestParamInfo<std::tuple<int, bool>> & info) {
      return std::string(std::get<0>(info.param) == 0 ? "Issue" : "Resume") +
          (std::get<1>(info.param) ? "Retry" : "Plain");
    });


/* Early data: the offer (the secret and the room kept for the bytes sent), the
 * early write, the acceptance (the room for the bytes received, the early
 * key) or the refusal (the bytes handed back). Only the second handshake is
 * swept; the first, which makes the session, uses the default allocator. */

namespace {

int sweep_replay(void * user, const unsigned char[32], int64_t, uint32_t) {
  return *static_cast<int *>(user);
}

ResumeRun early_with_failure_at(long n, TestAlloc & alloc, Cred & cred, int verdict, GTLS_Session ** keep) {
  ResumeRun out;
  GTLS_TicketKey key;
  std::memset(&key, 0, sizeof key);
  std::memset(key.name, 0x11, sizeof key.name);
  std::memset(key.key, 0x22, sizeof key.key);
  key.not_before = kNow - 100;
  key.not_after = kNow + 100000;
  const Bytes data(700, 0x3c);

  alloc.count = 0;
  alloc.fail_at = -1;
  if (*keep == nullptr) {
    Pair p1(cred);
    p1.keys = {key};
    p1.scfg.max_early_data = 2000;
    p1.scfg.anti_replay = &sweep_replay;
    p1.scfg.anti_replay_user = &verdict;
    p1.ccfg.max_early_data = 2000;
    EXPECT_EQ(p1.build(), GTLS_OK);
    p1.run();
    EXPECT_TRUE(p1.connected());
    EXPECT_EQ(gtls_conn_session(p1.c.conn, 0, keep), GTLS_OK);
  }
  alloc.count = 0;
  alloc.fail_at = n;
  Pair p2(cred);
  p2.keys = {key};
  p2.scfg.max_early_data = 2000;
  p2.scfg.anti_replay = &sweep_replay;
  p2.scfg.anti_replay_user = &verdict;
  p2.ccfg.max_early_data = 2000;
  p2.allocator = &alloc.a;
  p2.offer = *keep;
  out.create = p2.build();
  if (out.create != GTLS_OK) {
    return out;
  }
  size_t w = 0;
  GTLS_Result wr = gtls_conn_write_early(p2.c.conn, data.data(), 400, &w);
  if (wr == GTLS_OK) {
    wr = gtls_conn_write_early(p2.c.conn, data.data() + 400, 300, &w);
  }
  if (wr != GTLS_OK) {
    out.any_oom |= wr == GTLS_ERR_OOM;
  }
  p2.run();
  bool good = wr == GTLS_OK && p2.connected() && gtls_conn_resumed(p2.s.conn) == 1;
  if (good && verdict == 1) {
    Bytes got;
    unsigned char b[256];
    size_t k = 0;
    while (gtls_conn_read_early(p2.s.conn, b, sizeof b, &k) == GTLS_OK && k != 0) {
      got.insert(got.end(), b, b + k);
    }
    good = got == data && p2.s.got.empty();
  } else if (good) {
    Bytes back;
    unsigned char b[256];
    size_t k = 0;
    while (gtls_conn_early_resend(p2.c.conn, b, sizeof b, &k) == GTLS_OK && k != 0) {
      back.insert(back.end(), b, b + k);
    }
    good = back == data;
  }
  out.clean = good;
  for (GTLS_Conn * c : {p2.c.conn, p2.s.conn}) {
    if (gtls_conn_is_failed(c)) {
      out.any_oom |= gtls_conn_failure(c) == GTLS_ERR_OOM;
      EXPECT_TRUE(gtls_conn_secrets_are_wiped(c)) << "failure at allocation " << n;
    }
  }
  return out;
}

}  // namespace

class EarlyAllocationSweep : public ::testing::TestWithParam<int> {};

TEST_P(EarlyAllocationSweep, FailingEachAllocationLeaksNothingAndIsNeverSilent) {
  const int verdict = GetParam();
  std::unique_ptr<Cred> cred = ed_cred();
  GTLS_Session * session = nullptr;
  TestAlloc probe;
  ResumeRun clean = early_with_failure_at(-1, probe, *cred, verdict, &session);
  ASSERT_EQ(clean.create, GTLS_OK);
  ASSERT_TRUE(clean.clean);
  EXPECT_EQ(probe.live, 0);
  const long total = probe.count;
  ASSERT_GT(total, 20);
  ASSERT_LT(total, 800);
  for (long n = 0; n < total; n++) {
    TestAlloc alloc;
    ResumeRun r = early_with_failure_at(n, alloc, *cred, verdict, &session);
    EXPECT_EQ(alloc.live, 0) << "allocation " << n << " of " << total << " leaked";
    EXPECT_FALSE(r.clean) << "allocation " << n << " failed and nothing noticed";
    if (r.create != GTLS_OK) {
      EXPECT_EQ(r.create, GTLS_ERR_OOM) << n;
    } else {
      EXPECT_TRUE(r.any_oom) << "allocation " << n << " failed and no one reported out-of-memory";
    }
  }
  TestAlloc past;
  ResumeRun after = early_with_failure_at(total, past, *cred, verdict, &session);
  EXPECT_TRUE(after.clean);
  EXPECT_EQ(past.live, 0);
  gtls_session_free(session);
}

INSTANTIATE_TEST_SUITE_P(Flows, EarlyAllocationSweep, ::testing::Values(1, 0),
    [](const ::testing::TestParamInfo<int> & info) { return info.param == 1 ? "Accepted" : "Refused"; });

/* The test allocator itself: a size-armed failure is counted as an
 * allocation like any other, and a calloc whose product does not fit is
 * refused rather than handed a block of the wrapped-around size. */
TEST(TestAllocSelf, ASizeFailureIsCountedAndAnOverflowingCallocIsRefused) {
  TestAlloc alloc;
  alloc.fail_size = 40;
  EXPECT_EQ(alloc.a.malloc_fn(alloc.a.ctx, 40), nullptr);
  EXPECT_EQ(alloc.fail_size_hits, 1);
  EXPECT_EQ(alloc.count, 1) << "the failed allocation is one of the count";
  void * p = alloc.a.malloc_fn(alloc.a.ctx, 40);
  ASSERT_NE(p, nullptr) << "armed once";
  EXPECT_EQ(alloc.count, 2);
  alloc.a.free_fn(alloc.a.ctx, p);
  const size_t half = SIZE_MAX / 2u + 1u;
  EXPECT_EQ(alloc.a.calloc_fn(alloc.a.ctx, half, 2), nullptr) << "2 * (SIZE_MAX / 2 + 1) wraps to 0";
  EXPECT_EQ(alloc.live, 0);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
