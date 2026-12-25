/**
 * @file
 *
 * What client authentication leaves in the blocks it frees: nothing secret,
 * and nothing of the handshake or of the data. Every block the library frees
 * during a run is copied as it is freed and scanned at the end for:
 *
 * - the secrets both ends held (the TLS 1.3 schedule, traffic secrets and
 *   record keys of each generation, or the TLS 1.2 master secret and keys);
 * - the handshake bytes TLS 1.2 keeps for the client's CertificateVerify
 *   (the raw transcript), which start with the ClientHello and so hold its
 *   ALPN name;
 * - the client's certificate, which TLS 1.3 protects and the server keeps;
 * - a post-handshake authentication's Finished key, under the generation
 *   that protected the answer;
 * - the PSKs and the resumption secret of tickets issued with an identity,
 *   sealed into a block of their own or withheld (TLS 1.3), and the keys of
 *   a TLS 1.2 conversation whose identity ticket was withheld.
 *
 * The connections are freed with the scan on and the contexts after it is
 * off: a context keeps its configuration (the ALPN list, the client's
 * chain), which is not what a connection read.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "clientauth.h"

#include <algorithm>
#include <memory>

using namespace gtlstest;

namespace {

bool contains(const unsigned char * p, size_t n, const Bytes & needle) {
  if (needle.empty() || n < needle.size()) {
    return false;
  }
  return std::search(p, p + n, needle.begin(), needle.end()) != p + n;
}

struct FreedBlocks {
  std::vector<Bytes> blocks;
  size_t largest = 0;
  void install(TestAlloc & a) {
    a.on_free = [this](const unsigned char * p, size_t n) {
      blocks.emplace_back(p, p + n);
      largest = std::max(largest, n);
    };
  }
  /** The indices of the needles some freed block holds. */
  std::vector<size_t> holding(const std::vector<Bytes> & needles) const {
    std::vector<size_t> out;
    for (size_t i = 0; i < needles.size(); i++) {
      for (const Bytes & b : blocks) {
        if (contains(b.data(), b.size(), needles[i])) {
          out.push_back(i);
          break;
        }
      }
    }
    return out;
  }
};

/** Every TLS 1.3 secret a connection holds now: the schedule, the record keys and the traffic secrets. */
void secrets13_of(const GTLS_Conn * c, std::vector<Bytes> & out) {
  const GTLS_Schedule & k = c->sec.schedule;
  const size_t h = k.hlen;
  ASSERT_GT(h, 0u);
  for (const unsigned char * p : {k.handshake, k.master, k.c_hs, k.s_hs, k.c_ap, k.s_ap}) {
    out.push_back(Bytes(p, p + h));
  }
  if (k.has_res) {
    out.push_back(Bytes(k.res, k.res + h));
  }
  for (const GTLS_RecordKeys * r : {&c->sec.wr, &c->sec.rd}) {
    if (r->active) {
      out.push_back(Bytes(r->key, r->key + gtls_suite_key_len(r->suite)));
    }
  }
  out.push_back(Bytes(c->sec.wr_secret, c->sec.wr_secret + h));
  out.push_back(Bytes(c->sec.rd_secret, c->sec.rd_secret + h));
}

/** Both directions' TLS 1.2 write keys and IVs, as installed. */
void keys12_of(const GTLS_Conn * c, std::vector<Bytes> & out) {
  for (const GTLS_RecordKeys * k : {&c->sec.rd, &c->sec.wr}) {
    size_t key_len = 0, iv_len = 0;
    ASSERT_TRUE(gtls_tls12_suite_params(static_cast<uint32_t>(c->suite12), nullptr, nullptr, &key_len, &iv_len));
    ASSERT_TRUE(k->active);
    out.push_back(Bytes(k->key, k->key + key_len));
    out.push_back(Bytes(k->iv, k->iv + iv_len));
  }
}

/** 48 bytes from the middle of @p der: a marker for a certificate. */
Bytes middle(const Bytes & der) {
  return Bytes(der.begin() + static_cast<std::ptrdiff_t>(der.size() / 2),
      der.begin() + static_cast<std::ptrdiff_t>(der.size() / 2 + 48));
}

const char kName[] = "ghoti-wipe-client-auth-marker-alpn-0123456789";

/** Free both connections with the scan on, then turn it off for the contexts. */
template <class P>
void free_connections(P & p, TestAlloc & alloc) {
  gtls_conn_free(p.c.conn);
  p.c.conn = nullptr;
  gtls_conn_free(p.s.conn);
  p.s.conn = nullptr;
  alloc.on_free = nullptr;
}

}  // namespace

/**
 * A handshake that authenticates the client, and a conversation after it,
 * in both versions. Under TLS 1.2 both ends hold the raw transcript (the
 * server because it asks, the client because it has an identity and 1.2 is
 * on): the control shows the ALPN name in it once each has the ClientHello.
 */
TEST(WipeAuth, NothingOfAnAuthenticatedConversationReachesAFreedBlock) {
  const Bytes name(kName, kName + sizeof kName - 1u);
  for (bool v12 : {false, true}) {
    SCOPED_TRACE(v12 ? "TLS 1.2" : "TLS 1.3");
    ClientCa ca("wipe", 0x50);
    std::unique_ptr<Cred> id = ca.leaf();
    TestAlloc alloc;
    FreedBlocks freed;
    std::vector<Bytes> secrets;
    const Bytes up = pattern(5000, 3), down = pattern(5000, 4);
    {
      Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
      m.identities({id.get()});
      if (v12) {
        m.p.ccfg.versions = GTLS_VERSION_TLS12;
        m.p.scfg.versions = GTLS_VERSION_TLS12;
      }
      m.p.calpn = {kName};
      m.p.salpn = {kName};
      m.p.keys = {tkey(4)};
      m.p.allocator = &alloc.a;
      ASSERT_EQ(m.p.build(), GTLS_OK);
      freed.install(alloc);
      if (v12) {
        EXPECT_EQ(m.p.c.conn->raw.held, 1) << "the client holds the bytes it may have to sign";
        EXPECT_TRUE(contains(m.p.c.conn->raw.buf.data, m.p.c.conn->raw.buf.len, name));
        m.p.carry(m.p.c, m.p.s, 0);
        EXPECT_EQ(m.p.s.conn->raw.held, 1) << "the server holds the bytes it will check";
        EXPECT_TRUE(contains(m.p.s.conn->raw.buf.data, m.p.s.conn->raw.buf.len, name));
      }
      m.p.run();
      ASSERT_TRUE(m.p.connected()) << m.why();
      ASSERT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_AUTHENTICATED);
      EXPECT_EQ(m.p.c.conn->raw.held, 0);
      EXPECT_EQ(m.p.s.conn->raw.held, 0);
      m.p.auto_read = false;
      m.p.send_all(m.p.c, m.p.s, up);
      m.p.send_all(m.p.s, m.p.c, down);
      if (v12) {
        ASSERT_NO_FATAL_FAILURE(keys12_of(m.p.c.conn, secrets));
        ASSERT_NO_FATAL_FAILURE(keys12_of(m.p.s.conn, secrets));
        GTLS_Session * s = nullptr;
        ASSERT_EQ(gtls_conn_session(m.p.c.conn, 0, &s), GTLS_OK);
        secrets.push_back(Bytes(s->master12, s->master12 + sizeof s->master12));
        gtls_session_free(s);
      } else {
        ASSERT_NO_FATAL_FAILURE(secrets13_of(m.p.c.conn, secrets));
        ASSERT_NO_FATAL_FAILURE(secrets13_of(m.p.s.conn, secrets));
      }
      /* The control: the leaf is in a block of the server's when it is freed. */
      ASSERT_NE(m.p.s.conn->leaf, nullptr);
      EXPECT_TRUE(contains(m.p.s.conn->leaf, m.p.s.conn->leaf_len, id->chain[0]));
      /* Both ends' copies of the peer's certificates are of variable length:
       * their blocks must be zero from end to end. */
      for (GTLS_Conn * c : {m.p.c.conn, m.p.s.conn}) {
        ASSERT_NE(c->leaf, nullptr);
        ASSERT_NE(c->peer, nullptr);
        alloc.expect_zero(c->leaf);
        alloc.expect_zero(c->peer);
      }
      free_connections(m.p, alloc);
    }
    EXPECT_EQ(alloc.zero_seen, 4);
    EXPECT_EQ(alloc.zero_dirty, 0) << "part of a certificate was in its block when it was freed";
    std::vector<Bytes> needles = secrets;
    needles.push_back(name);
    needles.push_back(middle(id->chain[0]));
    needles.push_back(Bytes(up.begin(), up.begin() + 48));
    needles.push_back(Bytes(down.begin(), down.begin() + 48));
    EXPECT_EQ(freed.holding(needles), std::vector<size_t>()) << "of " << needles.size() << " needles";
    EXPECT_EQ(alloc.live, 0);
  }
}

/**
 * A post-handshake authentication whose answer goes out under the client's
 * second generation of keys (it updated them first, asking the server to do
 * the same): the secrets of every generation either end held, the Finished
 * key of the answer, and the client's certificate.
 */
TEST(WipeAuth, NothingOfAPostHandshakeAuthenticationReachesAFreedBlock) {
  ClientCa ca("wipe-pha", 0x58);
  std::unique_ptr<Cred> id = ca.leaf();
  TestAlloc alloc;
  FreedBlocks freed;
  std::vector<Bytes> secrets;
  {
    Mtls<Pair> m(GTLS_CLIENT_AUTH_NONE, {ca.root});
    m.identities({id.get()});
    m.p.ccfg.post_handshake_auth = 1;
    m.p.scfg.post_handshake_auth = 1;
    m.p.keys = {tkey(5)};
    m.p.allocator = &alloc.a;
    ASSERT_EQ(m.p.build(), GTLS_OK);
    freed.install(alloc);
    m.p.run();
    ASSERT_TRUE(m.p.connected()) << m.why();
    ASSERT_NO_FATAL_FAILURE(secrets13_of(m.p.c.conn, secrets));
    ASSERT_NO_FATAL_FAILURE(secrets13_of(m.p.s.conn, secrets));
    ASSERT_EQ(gtls_conn_key_update(m.p.c.conn, 1), GTLS_OK);
    m.p.run();
    ASSERT_EQ(m.p.c.conn->key_updates, 1u) << "the server's update came back";
    /* The client's write secret of the generation its answer goes out under, and that answer's Finished key. */
    const GTLS_Conn * cc = m.p.c.conn;
    const size_t h = cc->sec.schedule.hlen;
    const Bytes gen1(cc->sec.wr_secret, cc->sec.wr_secret + h);
    Bytes fk(h);
    ASSERT_EQ(gtls_hkdf_expand_label(gtls_suite_hash(static_cast<uint32_t>(cc->suite)), gen1.data(), h, "finished",
                  nullptr, 0, fk.data(), h),
        GTLS_OK);
    secrets.push_back(fk);
    ASSERT_EQ(gtls_conn_request_client_auth(m.p.s.conn, GTLS_CLIENT_AUTH_REQUIRE), GTLS_OK);
    m.p.run();
    ASSERT_TRUE(m.p.connected()) << m.why();
    ASSERT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_AUTHENTICATED);
    EXPECT_EQ(m.p.c.conn->sec.wr_secret[0], gen1[0]) << "the answer went out under the second generation";
    EXPECT_TRUE(std::equal(gen1.begin(), gen1.end(), m.p.s.conn->sec.rd_secret))
        << "the server read it under the same";
    m.p.send_all(m.p.c, m.p.s, pattern(2000, 6));
    ASSERT_NO_FATAL_FAILURE(secrets13_of(m.p.c.conn, secrets));
    ASSERT_NO_FATAL_FAILURE(secrets13_of(m.p.s.conn, secrets));
    EXPECT_TRUE(contains(m.p.s.conn->leaf, m.p.s.conn->leaf_len, id->chain[0])) << "the control: the server keeps it";
    free_connections(m.p, alloc);
  }
  std::vector<Bytes> needles = secrets;
  needles.push_back(middle(id->chain[0]));
  EXPECT_EQ(freed.holding(needles), std::vector<size_t>()) << "of " << needles.size() << " needles";
  EXPECT_EQ(alloc.live, 0);
}

/**
 * Tickets with the client's identity: under TLS 1.3, sealed into a block of
 * their own (a leaf with many policies makes the state longer than the
 * connection's ticket buffer) or withheld (a bound below the ticket); under
 * TLS 1.2, withheld. The PSKs of the first tickets, derived by the test
 * from the resumption secret, the resumption secret itself, every other
 * secret either end holds, and the leaf, are in no freed block.
 */
TEST(WipeAuth, NothingOfAnIdentityTicketReachesAFreedBlockWhetherIssuedOrWithheld) {
  std::vector<Bytes> policies;
  for (unsigned i = 0; i < 40; i++) {
    /* 1.2.3.4.5, fourteen arcs of one byte and a last one: built by size
     * rather than by insert, which GCC 16 at -O1 (the sanitizer trees) takes
     * for a write past the four-byte start (-Warray-bounds). */
    Bytes o(19, static_cast<unsigned char>(0x10 + (i % 7)));
    o[0] = 0x2a;
    o[1] = 0x03;
    o[2] = 0x04;
    o[3] = 0x05;
    o[18] = static_cast<unsigned char>(i);
    policies.push_back(o);
  }
  struct Case {
    const char * name;
    bool v12;
    bool withhold;
  };
  for (const Case & k : {Case{"1.3 issued", false, false}, Case{"1.3 withheld", false, true},
           Case{"1.2 withheld", true, true}}) {
    SCOPED_TRACE(k.name);
    ClientCa ca("wipe-ticket", 0x68, policies);
    std::unique_ptr<Cred> id = ca.leaf();
    TestAlloc alloc;
    FreedBlocks freed;
    std::vector<Bytes> secrets;
    size_t wire_size = 0;
    {
      Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
      m.identities({id.get()});
      if (k.v12) {
        m.p.ccfg.versions = GTLS_VERSION_TLS12;
        m.p.scfg.versions = GTLS_VERSION_TLS12;
      }
      m.p.scfg.ticket_count = 2;
      m.p.keys = {tkey(6)};
      m.p.allocator = &alloc.a;
      ASSERT_EQ(m.p.build(), GTLS_OK);
      wire_size = sizeof m.p.s.conn->scratch.ticket_wire;
      if (k.withhold) {
        m.p.s.conn->limits.max_ticket_bytes = static_cast<uint32_t>(id->chain[0].size());
      }
      freed.install(alloc);
      m.p.run();
      ASSERT_TRUE(m.p.connected()) << m.why();
      ASSERT_EQ(status_of(m.p.s.conn), GTLS_CLIENT_AUTH_AUTHENTICATED);
      EXPECT_EQ(gtls_conn_ticket_withheld(m.p.s.conn), k.withhold ? 1 : 0);
      EXPECT_EQ(gtls_conn_session_count(m.p.c.conn), k.withhold ? 0u : 2u);
      const GTLS_Conn * s = m.p.s.conn;
      if (k.v12) {
        /* The master secret is wiped at the end of the server's handshake; its keys outlive it. */
        ASSERT_NO_FATAL_FAILURE(keys12_of(s, secrets));
      } else {
        const size_t h = s->sec.schedule.hlen;
        ASSERT_TRUE(s->sec.schedule.has_res);
        const Bytes res(s->sec.schedule.res, s->sec.schedule.res + h);
        secrets.push_back(res);
        for (unsigned char nonce = 0; nonce < 4; nonce++) {
          Bytes psk(h);
          ASSERT_EQ(gtls_hkdf_expand_label(gtls_suite_hash(static_cast<uint32_t>(s->suite)), res.data(), h,
                        "resumption", &nonce, 1, psk.data(), h),
              GTLS_OK);
          secrets.push_back(psk);
        }
        ASSERT_NO_FATAL_FAILURE(secrets13_of(s, secrets));
      }
      free_connections(m.p, alloc);
    }
    if (!k.withhold) {
      EXPECT_GT(freed.largest, wire_size) << "the control: the ticket was sealed into a block of its own";
    }
    std::vector<Bytes> needles = secrets;
    needles.push_back(middle(id->chain[0]));
    EXPECT_EQ(freed.holding(needles), std::vector<size_t>()) << "of " << needles.size() << " needles";
    EXPECT_EQ(alloc.live, 0);
  }
}

/* The scan's own control: a freed block that holds a needle is reported, and only that needle. */
TEST(WipeAuth, TheScanSeesANeedleLeftInAFreedBlock) {
  TestAlloc alloc;
  FreedBlocks freed;
  freed.install(alloc);
  unsigned char * p = static_cast<unsigned char *>(alloc.a.malloc_fn(alloc.a.ctx, 64));
  std::memset(p, 0, 64);
  std::memset(p + 8, 0x4d, 48);
  alloc.a.free_fn(alloc.a.ctx, p);
  EXPECT_EQ(freed.holding({Bytes(49, 0x4d), Bytes(48, 0x4d)}), std::vector<size_t>{1});
  EXPECT_EQ(freed.largest, 64u);
}

/* The block a resumed server takes over from the ticket goes on past the
 * certificate, with the policies the path was valid for. */
TEST(WipeAuth, AResumedIdentitysBlockIsAllZeroFromEndToEnd) {
  const Bytes policy = {0x2a, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09};
  for (bool v12 : {false, true}) {
    SCOPED_TRACE(v12 ? "TLS 1.2" : "TLS 1.3");
    ClientCa ca("wipe-resumed", 0x60, {policy});
    std::unique_ptr<Cred> id = ca.leaf();
    TestAlloc alloc;
    {
      Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
      m.identities({id.get()});
      if (v12) {
        m.p.ccfg.versions = GTLS_VERSION_TLS12;
        m.p.scfg.versions = GTLS_VERSION_TLS12;
      }
      m.p.keys = {tkey(7)};
      m.p.allocator = &alloc.a;
      ASSERT_EQ(m.p.build(), GTLS_OK);
      m.p.run();
      ASSERT_TRUE(m.p.connected()) << m.why();
      GTLS_Session * s = nullptr;
      ASSERT_EQ(gtls_conn_session(m.p.c.conn, 0, &s), GTLS_OK);
      ASSERT_EQ(m.p.again(s), GTLS_OK);
      m.p.run();
      gtls_session_free(s);
      ASSERT_TRUE(m.p.connected()) << m.why();
      ASSERT_EQ(gtls_conn_resumed(m.p.s.conn), 1);
      const GTLS_Conn * c = m.p.s.conn;
      ASSERT_NE(c->peer, nullptr);
      /* The control: the policy is there, past the certificate. */
      ASSERT_EQ(alloc.blocks[c->peer], c->peer_len[0] + policy.size());
      EXPECT_EQ(Bytes(c->peer + c->peer_len[0], c->peer + c->peer_len[0] + policy.size()), policy);
      alloc.expect_zero(c->peer);
      alloc.expect_zero(c->leaf);
      free_connections(m.p, alloc);
    }
    EXPECT_EQ(alloc.zero_seen, 2);
    EXPECT_EQ(alloc.zero_dirty, 0) << "part of the identity was in its block when it was freed";
    EXPECT_EQ(alloc.live, 0);
  }
}

/* Who went where: the server name each end holds, and the certificate chain
 * and names each context holds for its own end. */
TEST(WipeAuth, TheNamesAndChainsThatIdentifyAnEndAreWiped) {
  ClientCa ca("wipe-names", 0x70);
  std::unique_ptr<Cred> id = ca.leaf();
  TestAlloc alloc;
  {
    Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
    m.identities({id.get()});
    m.p.allocator = &alloc.a;
    ASSERT_EQ(m.p.build(), GTLS_OK);
    m.p.run();
    ASSERT_TRUE(m.p.connected()) << m.why();
    const GTLS_ServerIdentity & mine = m.p.c.ctx->identities[0];
    const GTLS_ServerIdentity & theirs = m.p.s.ctx->identities[0];
    ASSERT_GT(theirs.names_bytes, 0u);
    for (const void * p : {static_cast<const void *>(m.p.c.conn->host),
             static_cast<const void *>(m.p.s.conn->client_sni), static_cast<const void *>(mine.chain),
             static_cast<const void *>(mine.chain_len), static_cast<const void *>(theirs.chain),
             static_cast<const void *>(theirs.chain_len), static_cast<const void *>(theirs.names),
             static_cast<const void *>(theirs.name_len)}) {
      alloc.expect_zero(p);
    }
    free_connections(m.p, alloc);
    gtls_context_free(m.p.c.ctx);
    m.p.c.ctx = nullptr;
    gtls_context_free(m.p.s.ctx);
    m.p.s.ctx = nullptr;
  }
  EXPECT_EQ(alloc.zero_seen, 8);
  EXPECT_EQ(alloc.zero_dirty, 0) << "a name or a chain was in its block when it was freed";
  EXPECT_EQ(alloc.live, 0);
}

/* A second ClientHello replaces the name the first left. */
TEST(WipeAuth, TheServerNameARetryReplacesIsWiped) {
  TestAlloc alloc;
  {
    const GTLS_Group only = GTLS_GROUP_SECP384R1;
    Mtls<Pair> m(GTLS_CLIENT_AUTH_NONE, {});
    m.p.scfg.groups = &only;
    m.p.scfg.group_count = 1;
    m.p.allocator = &alloc.a;
    ASSERT_EQ(m.p.build(), GTLS_OK);
    m.p.carry(m.p.c, m.p.s, 0);
    ASSERT_NE(m.p.s.conn->client_sni, nullptr);
    const unsigned char * first = m.p.s.conn->client_sni;
    alloc.expect_zero(first);
    m.p.run();
    ASSERT_TRUE(m.p.connected()) << m.why();
    EXPECT_EQ(alloc.zero_seen, 1) << "the second hello's copy took the first's place";
    free_connections(m.p, alloc);
  }
  EXPECT_EQ(alloc.zero_dirty, 0);
  EXPECT_EQ(alloc.live, 0);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
