/**
 * @file
 *
 * When the output cannot grow. A connection's output buffer grows as records
 * are put in it, so the allocation that grows it can fail at any record an
 * end sends. The allocation sweeps fail every allocation of their
 * conversations, but a conversation grows its output only where its records
 * happen to cross the capacity. These tests put the output at exactly its
 * capacity ahead of a chosen record, by the data they write, by how much of
 * the output they consume, or by the length of an ALPN name that sizes the
 * ClientHello, and fail the one allocation of the size that growth asks for.
 * Each checks the consequences: the end failed for want of memory, and the
 * output holds what it held plus at most the failure's own alert, so the
 * record is not in it half-written. That an allocation of the size was
 * refused (fail_size_hits) does not by itself say which code asked for it;
 * the coverage run does, where each growth's failure arm is executed only
 * by these tests.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "hello.h"

#include <ghoti.io/tls/record.h>

using namespace gtlstest;

namespace {

GTLS_Result give(Pair & p, Endpoint & e, const Bytes & wire) {
  size_t at = 0;
  while (at < wire.size()) {
    size_t used = 0;
    GTLS_Result r = gtls_conn_stream_feed(e.conn, wire.data() + at, wire.size() - at, p.now, &used);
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

void drain(GTLS_Conn * c) {
  Bytes b = stream_out(c);
  ASSERT_EQ(gtls_conn_stream_consume(c, b.size()), GTLS_OK);
}

/** A connected pair whose connections allocate from @p alloc, with the client's output consumed. */
struct Connected {
  std::unique_ptr<Cred> cred = file_cred("p256");
  Pair p;
  Connected(TestAlloc & alloc, unsigned versions, uint32_t client_records_per_key = 0) : p(*cred) {
    p.allocator = &alloc.a;
    p.ccfg.versions = versions;
    p.scfg.versions = versions;   /* a 1.2 client refuses a server that could have done 1.3 */
    if (client_records_per_key != 0) {
      p.climits.max_records_per_key = client_records_per_key;
    }
  }
  bool go() {
    if (p.build() != GTLS_OK) {
      ADD_FAILURE() << "the pair does not build";
      return false;
    }
    p.run();
    EXPECT_TRUE(p.connected());
    drain(p.c.conn);
    drain(p.s.conn);
    return p.connected() && !::testing::Test::HasFatalFailure();
  }
};

const char * version_name(unsigned v) { return v == GTLS_VERSION_TLS13 ? "TLS 1.3" : "TLS 1.2"; }

}  // namespace

/* ------------------------------------------------------------ after the handshake */

TEST(WireGrowth, ACloseNotifyTheOutputCannotGrowForLeavesTheEndOpenToCloseAgain) {
  for (unsigned v : {GTLS_VERSION_TLS13, GTLS_VERSION_TLS12}) {
    SCOPED_TRACE(version_name(v));
    TestAlloc alloc;
    Connected t(alloc, v);
    ASSERT_TRUE(t.go());
    GTLS_Conn * c = t.p.c.conn;
    ASSERT_NO_FATAL_FAILURE(fill_output(c));
    const size_t len = c->wire.len;
    fail_output_growth(alloc, c->wire.cap);
    EXPECT_EQ(gtls_conn_close(c), GTLS_ERR_OOM);
    EXPECT_EQ(alloc.fail_size_hits, 1);
    EXPECT_EQ(c->wire.len, len) << "the output is as it was";
    EXPECT_FALSE(gtls_conn_is_failed(c)) << "a close that did not go is not a failure";
    EXPECT_EQ(c->local_closed, 0) << "and this end is not closed";
    /* With room, it goes, and the peer reads everything before it. */
    Bytes out = stream_out(c);
    ASSERT_EQ(gtls_conn_stream_consume(c, out.size()), GTLS_OK);
    EXPECT_EQ(gtls_conn_close(c), GTLS_OK);
    Bytes close = stream_out(c);
    out.insert(out.end(), close.begin(), close.end());
    EXPECT_EQ(give(t.p, t.p.s, out), GTLS_OK);
    Bytes got;
    unsigned char buf[4096];
    GTLS_Result r = GTLS_OK;
    for (;;) {
      size_t n = 0;
      r = gtls_conn_read(t.p.s.conn, buf, sizeof buf, &n);
      if (r != GTLS_OK || n == 0) {
        break;
      }
      got.insert(got.end(), buf, buf + n);
    }
    EXPECT_EQ(r, GTLS_ERR_CLOSED);
    ASSERT_FALSE(got.empty());
    EXPECT_EQ(got[0], 'm');
    EXPECT_EQ(got.back(), 'f');
  }
}

TEST(WireGrowth, AQueuedKeyUpdateTheOutputCannotGrowForFailsTheWriteThatFlushesIt) {
  TestAlloc alloc;
  Connected t(alloc, GTLS_VERSION_TLS13);
  ASSERT_TRUE(t.go());
  GTLS_Conn * c = t.p.c.conn;
  ASSERT_NO_FATAL_FAILURE(fill_output(c));
  ASSERT_EQ(gtls_conn_key_update(c, 0), GTLS_OK);
  const Bytes before = output_of(c);
  fail_output_growth(alloc, c->wire.cap);
  size_t w = 9;
  EXPECT_EQ(gtls_conn_write(c, "x", 1, &w), GTLS_ERR_OOM);
  EXPECT_EQ(w, 0u);
  failed_for_memory(c, alloc, before);
}

TEST(WireGrowth, AQueuedKeyUpdateTheOutputCannotGrowForFailsTheNextKeyUpdate) {
  TestAlloc alloc;
  Connected t(alloc, GTLS_VERSION_TLS13);
  ASSERT_TRUE(t.go());
  GTLS_Conn * c = t.p.c.conn;
  ASSERT_NO_FATAL_FAILURE(fill_output(c));
  ASSERT_EQ(gtls_conn_key_update(c, 1), GTLS_OK);
  const Bytes before = output_of(c);
  fail_output_growth(alloc, c->wire.cap);
  EXPECT_EQ(gtls_conn_key_update(c, 0), GTLS_ERR_OOM);
  failed_for_memory(c, alloc, before);
}

TEST(WireGrowth, AQueuedKeyUpdateTheOutputCannotGrowForFailsTheClose) {
  TestAlloc alloc;
  Connected t(alloc, GTLS_VERSION_TLS13);
  ASSERT_TRUE(t.go());
  GTLS_Conn * c = t.p.c.conn;
  ASSERT_NO_FATAL_FAILURE(fill_output(c));
  ASSERT_EQ(gtls_conn_key_update(c, 0), GTLS_OK);
  const Bytes before = output_of(c);
  fail_output_growth(alloc, c->wire.cap);
  EXPECT_EQ(gtls_conn_close(c), GTLS_ERR_OOM);
  failed_for_memory(c, alloc, before);
}

TEST(WireGrowth, AKeyUpdateAtTheKeysLastRecordThatCannotGrowTheOutputFailsTheWrite) {
  /* Three records per key: the two fill_output writes use numbers 0 and 1,
   * and 2, the last, is the KeyUpdate's. */
  TestAlloc alloc;
  Connected t(alloc, GTLS_VERSION_TLS13, 3);
  ASSERT_TRUE(t.go());
  GTLS_Conn * c = t.p.c.conn;
  ASSERT_EQ(c->sec.wr.seq, 0u);
  ASSERT_NO_FATAL_FAILURE(fill_output(c));
  ASSERT_EQ(c->sec.wr.seq + 1u, c->sec.wr.limit);
  const Bytes before = output_of(c);
  fail_output_growth(alloc, c->wire.cap);
  size_t w = 9;
  EXPECT_EQ(gtls_conn_write(c, "x", 1, &w), GTLS_ERR_OOM);
  EXPECT_EQ(w, 0u);
  failed_for_memory(c, alloc, before);
}

TEST(WireGrowth, ACloseAtATls12KeysLastRecordThatCannotGrowTheOutputFailsTheWrite) {
  /* Four records per key: the client's Finished is 0, the fill_output
   * writes 1 and 2, and 3, the last, is close_notify's. */
  TestAlloc alloc;
  Connected t(alloc, GTLS_VERSION_TLS12, 4);
  ASSERT_TRUE(t.go());
  GTLS_Conn * c = t.p.c.conn;
  ASSERT_EQ(c->sec.wr.seq, 1u);
  ASSERT_NO_FATAL_FAILURE(fill_output(c));
  ASSERT_EQ(c->sec.wr.seq + 1u, c->sec.wr.limit);
  const Bytes before = output_of(c);
  fail_output_growth(alloc, c->wire.cap);
  size_t w = 9;
  EXPECT_EQ(gtls_conn_write(c, "x", 1, &w), GTLS_ERR_OOM);
  failed_for_memory(c, alloc, before);
}

TEST(WireGrowth, AnOwedNoRenegotiationTheOutputCannotGrowForFailsTheTls12Server) {
  TestAlloc alloc;
  Connected t(alloc, GTLS_VERSION_TLS12);
  ASSERT_TRUE(t.go());
  GTLS_Conn * s = t.p.s.conn;
  ASSERT_NO_FATAL_FAILURE(fill_output(s));
  /* A renegotiating ClientHello, sealed as the client would seal it. */
  const Bytes ch = Hello12().build12();
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1u << 16);
  ASSERT_EQ(gtls_record12_seal(&t.p.c.conn->sec.wr, GTLS_CT_HANDSHAKE, ch.data(), ch.size(), &b), GTLS_OK);
  const Bytes rec(b.data, b.data + b.len);
  gtls_buf_free(&b);
  const Bytes before = output_of(s);
  fail_output_growth(alloc, s->wire.cap);
  EXPECT_EQ(give(t.p, t.p.s, rec), GTLS_ERR_OOM) << "the warning is sent as the hello is refused";
  failed_for_memory(s, alloc, before);
}

/* ------------------------------------------------------------ during the handshake */

namespace {

/* The three ECDH groups: the default list's ML-KEM hybrid share alone
 * passes the output's first capacity, so the hellos below that are sized to
 * it by their ALPN name leave the hybrids out. */
const GTLS_Group kEcdhGroups[3] = {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1};

/**
 * Build pairs through @p make, each with a client ALPN name one byte longer,
 * until the client's first flight exactly fills its output: its length is
 * its capacity. The pair it stops at comes back, its first flight in the
 * output and not consumed; null if no name up to 255 bytes does it.
 */
std::unique_ptr<Pair> hello_at_capacity(const std::function<std::unique_ptr<Pair>(const std::string &)> & make,
    Bytes * hello) {
  for (size_t n = 1; n <= 255; n++) {
    std::unique_ptr<Pair> p = make(std::string(n, 'a'));
    if (p == nullptr) {
      return nullptr;
    }
    *hello = stream_out(p->c.conn);
    if (p->c.conn->wire.len == p->c.conn->wire.cap) {
      return p;
    }
  }
  return nullptr;
}

/** The ALPN name each candidate pair carries, kept alive with it. */
struct Names {
  std::vector<std::unique_ptr<std::string>> kept;
  const char * keep(const std::string & s) {
    kept.emplace_back(new std::string(s));
    return kept.back()->c_str();
  }
};

}  // namespace

TEST(WireGrowth, ATls12ChangeCipherSpecTheOutputCannotGrowForFailsTheClient) {
  /* The client's first flight is consumed up to the length of a
   * ClientKeyExchange short of the capacity, so its ClientKeyExchange then
   * fills the output and its ChangeCipherSpec has to grow it. */
  std::unique_ptr<Cred> cred = file_cred("p256");
  TestAlloc alloc;
  Names names;
  Bytes hello;
  std::unique_ptr<Pair> pp = hello_at_capacity([&](const std::string & name) -> std::unique_ptr<Pair> {
    std::unique_ptr<Pair> q(new Pair(*cred));
    q->allocator = &alloc.a;
    q->ccfg.versions = GTLS_VERSION_TLS12;
    q->scfg.versions = GTLS_VERSION_TLS12;
    q->calpn = {names.keep(name)};
    if (q->build() != GTLS_OK) {
      ADD_FAILURE() << "the pair does not build";
      return nullptr;
    }
    return q;
  }, &hello);
  ASSERT_NE(pp, nullptr) << "no ALPN name brings the ClientHello to the output's capacity";
  Pair & p = *pp;
  GTLS_Conn * c = p.c.conn;
  const size_t cke = 5u + 4u + 1u + 32u;   /* an X25519 ClientKeyExchange, in its record */
  ASSERT_EQ(gtls_conn_stream_consume(c, cke), GTLS_OK);
  ASSERT_EQ(give(p, p.s, hello), GTLS_OK);
  ASSERT_EQ(give(p, p.c, stream_out(p.s.conn)), GTLS_OK);
  ASSERT_EQ(gtls_conn_group(c), GTLS_GROUP_X25519);
  const Bytes before = output_of(c);
  fail_output_growth(alloc, c->wire.cap);
  const unsigned char * out = nullptr;
  size_t n = 0;
  EXPECT_EQ(gtls_conn_stream_output(c, &out, &n), GTLS_ERR_OOM) << "the output call reports the growth that failed";
  failed_for_memory(c, alloc, before, cke);
  EXPECT_EQ(c->wire.data[before.size()], GTLS_CT_HANDSHAKE) << "the ClientKeyExchange went in";
  EXPECT_EQ(c->ccs_sent, 0);
}

TEST(WireGrowth, ACompatibilityRecordTheOutputCannotGrowForFailsTheClient) {
  /* Middlebox compatibility: the client's dummy record goes ahead of its
   * second flight, after the server's whole flight. */
  std::unique_ptr<Cred> cred = ed_cred();
  TestAlloc alloc;
  Names names;
  Bytes hello;
  std::unique_ptr<Pair> p = hello_at_capacity([&](const std::string & name) -> std::unique_ptr<Pair> {
    std::unique_ptr<Pair> q(new Pair(*cred));
    q->allocator = &alloc.a;
    q->ccfg.middlebox_compat = 1;
    q->ccfg.groups = kEcdhGroups; /* a hello small enough to size by its ALPN name */
    q->ccfg.group_count = 3;
    q->calpn = {names.keep(name)};
    if (q->build() != GTLS_OK) {
      ADD_FAILURE() << "the pair does not build";
      return nullptr;
    }
    return q;
  }, &hello);
  ASSERT_NE(p, nullptr) << "no ALPN name brings the ClientHello to the output's capacity";
  GTLS_Conn * c = p->c.conn;
  ASSERT_EQ(give(*p, p->s, hello), GTLS_OK);
  ASSERT_EQ(give(*p, p->c, stream_out(p->s.conn)), GTLS_OK);
  ASSERT_FALSE(gtls_conn_is_failed(c));
  const Bytes before = output_of(c);
  fail_output_growth(alloc, c->wire.cap);
  const unsigned char * out = nullptr;
  size_t n = 0;
  EXPECT_EQ(gtls_conn_stream_output(c, &out, &n), GTLS_ERR_OOM) << "the output call reports the growth that failed";
  failed_for_memory(c, alloc, before);
}

TEST(WireGrowth, ACompatibilityRecordAfterAHelloRetryRequestTheOutputCannotGrowForFailsTheClient) {
  /* The server takes P-256 only, so the client's X25519 share brings a
   * HelloRetryRequest, and the dummy record goes ahead of the second
   * ClientHello. */
  std::unique_ptr<Cred> cred = ed_cred();
  TestAlloc alloc;
  Names names;
  Bytes hello;
  static const GTLS_Group p256[] = {GTLS_GROUP_SECP256R1};
  std::unique_ptr<Pair> p = hello_at_capacity([&](const std::string & name) -> std::unique_ptr<Pair> {
    std::unique_ptr<Pair> q(new Pair(*cred));
    q->allocator = &alloc.a;
    q->ccfg.middlebox_compat = 1;
    q->ccfg.groups = kEcdhGroups; /* a hello small enough to size by its ALPN name */
    q->ccfg.group_count = 3;
    q->calpn = {names.keep(name)};
    q->scfg.groups = p256;
    q->scfg.group_count = 1;
    if (q->build() != GTLS_OK) {
      ADD_FAILURE() << "the pair does not build";
      return nullptr;
    }
    return q;
  }, &hello);
  ASSERT_NE(p, nullptr) << "no ALPN name brings the ClientHello to the output's capacity";
  GTLS_Conn * c = p->c.conn;
  ASSERT_EQ(give(*p, p->s, hello), GTLS_OK);
  ASSERT_EQ(give(*p, p->c, stream_out(p->s.conn)), GTLS_OK);
  ASSERT_EQ(gtls_conn_state(c), GTLS_STATE_WAIT_SH2) << "a retry was asked for";
  const Bytes before = output_of(c);
  fail_output_growth(alloc, c->wire.cap);
  const unsigned char * out = nullptr;
  size_t n = 0;
  EXPECT_EQ(gtls_conn_stream_output(c, &out, &n), GTLS_ERR_OOM) << "the output call reports the growth that failed";
  failed_for_memory(c, alloc, before);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
