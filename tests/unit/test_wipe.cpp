/**
 * @file
 *
 * After a connection is freed, the secrets it held are zero: not in the
 * connection, not in anything the library allocated. The allocator shows
 * every block to a scan just before it is freed, and the scan looks for the
 * secrets the test knows (it picked the client's private key, and the
 * simulated server derived the same schedule).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "loop.h"

#include <algorithm>

using namespace gtlstest;

namespace {

bool contains(const unsigned char * p, size_t n, const Bytes & needle) {
  if (needle.empty() || n < needle.size()) {
    return false;
  }
  return std::search(p, p + n, needle.begin(), needle.end()) != p + n;
}

struct Watch {
  std::vector<Bytes> secrets;
  int found = 0;
  void install(TestAlloc & a) {
    a.on_free = [this](const unsigned char * p, size_t n) {
      for (const Bytes & s : secrets) {
        if (contains(p, n, s)) {
          found++;
        }
      }
    };
  }
};

/** The client's private key and random, so that the test knows both. */
const Bytes kClientRandom(32, 0x61);
const Bytes kClientPrivate(32, 0x66);

}  // namespace

/* The scan has to be able to see what it looks for. */
TEST(WipeScanControl, FindsASecretThatWasLeftInAFreedBlock) {
  TestAlloc alloc;
  Watch watch;
  watch.secrets = {Bytes(32, 0x77)};
  watch.install(alloc);
  unsigned char * p = static_cast<unsigned char *>(alloc.a.malloc_fn(alloc.a.ctx, 100));
  std::memset(p + 10, 0x77, 32);
  alloc.a.free_fn(alloc.a.ctx, p);
  EXPECT_EQ(watch.found, 1);
  p = static_cast<unsigned char *>(alloc.a.malloc_fn(alloc.a.ctx, 100));
  std::memset(p, 0, 100);  /* the allocator may hand back the block just freed */
  std::memset(p + 10, 0x77, 31);  /* one short of the whole secret */
  alloc.a.free_fn(alloc.a.ctx, p);
  EXPECT_EQ(watch.found, 1);
}

/* And the whole-block check has to see a single byte, the last one. */
TEST(WipeScanControl, SeesOneByteLeftAtTheEndOfABlock) {
  TestAlloc alloc;
  for (int dirty = 0; dirty < 2; dirty++) {
    unsigned char * p = static_cast<unsigned char *>(alloc.a.malloc_fn(alloc.a.ctx, 100));
    p[99] = static_cast<unsigned char>(dirty);
    alloc.expect_zero(p);
    alloc.a.free_fn(alloc.a.ctx, p);
    EXPECT_EQ(alloc.zero_seen, dirty + 1);
    EXPECT_EQ(alloc.zero_dirty, dirty);
  }
}

/* A buffer lets go of a block at a growth, at a reserve and at its free, and
 * wipes all of it each time: the connection's handshake messages, records,
 * application data and early data are all held in these. */
TEST(WipeBuf, EveryBlockABufferLetsGoOfIsAllZero) {
  TestAlloc alloc;
  GTLS_Buf b;
  gtls_buf_init(&b, &alloc.a, 1u << 20);
  const Bytes some(200, 0xa5);
  ASSERT_EQ(gtls_buf_append(&b, some.data(), some.size()), GTLS_OK);
  const unsigned char * was = b.data;
  alloc.expect_zero(b.data);
  ASSERT_EQ(gtls_buf_append(&b, some.data(), some.size()), GTLS_OK);
  ASSERT_NE(b.data, was) << "the append grew the buffer";
  EXPECT_EQ(alloc.zero_seen, 1);
  alloc.expect_zero(b.data);
  ASSERT_EQ(gtls_buf_reserve(&b, 4096), GTLS_OK);
  EXPECT_EQ(alloc.zero_seen, 2);
  /* Filled to the end of its room, so that no part of it is zero by luck. */
  const Bytes rest(4096 - b.len, 0x5a);
  ASSERT_EQ(gtls_buf_append(&b, rest.data(), rest.size()), GTLS_OK);
  ASSERT_EQ(b.len, b.cap);
  alloc.expect_zero(b.data);
  gtls_buf_free(&b);
  EXPECT_EQ(alloc.zero_seen, 3);
  EXPECT_EQ(alloc.zero_dirty, 0);
  EXPECT_EQ(alloc.live, 0);
}

TEST(Wipe, NoSecretReachesAFreedBlockAfterASuccessfulHandshake) {
  TestAlloc alloc;
  Watch watch;
  {
    World w;
    w.allocator = &alloc.a;
    w.build();
    ScriptedRandom rnd;
    rnd.chunks = {kClientRandom, kClientPrivate};
    gtls_conn_set_hooks(w.conn, ScriptedRandom::fn, &rnd, nullptr, nullptr);
    SimServer s(w.server_options());
    ASSERT_EQ(w.run(s), GTLS_OK);
    const GTLS_Schedule & k = s.sched;
    watch.secrets = {kClientPrivate, Bytes(k.handshake, k.handshake + 32),
        Bytes(k.master, k.master + 32), Bytes(k.c_hs, k.c_hs + 32),
        Bytes(k.s_hs, k.s_hs + 32), Bytes(k.c_ap, k.c_ap + 32),
        Bytes(k.s_ap, k.s_ap + 32)};
    watch.install(alloc);
    EXPECT_FALSE(gtls_conn_secrets_are_wiped(w.conn));
    /* Before the free, the connection really does hold them. */
    const unsigned char * raw = reinterpret_cast<const unsigned char *>(w.conn);
    EXPECT_TRUE(contains(raw, sizeof(GTLS_Conn), Bytes(k.c_ap, k.c_ap + 32)))
        << "so the scan below is looking for something that was there";
  }
  EXPECT_EQ(watch.found, 0) << "a secret was in a block when it was freed";
  EXPECT_EQ(alloc.live, 0);
}

TEST(Wipe, NoSecretReachesAFreedBlockWhenTheHandshakeFailsAtAnyMessage) {
  /* Fail at each of: ServerHello is fine and the flight is refused at
   * EncryptedExtensions, at Certificate, at CertificateVerify, at Finished;
   * in X25519 and in each hybrid, whose two parts are watched as well. */
  for (GTLS_Group g : {GTLS_GROUP_X25519, GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_SECP256R1MLKEM768,
      GTLS_GROUP_SECP384R1MLKEM1024})
  for (int stage = 0; stage < 4; stage++) {
    TestAlloc alloc;
    Watch watch;
    {
      World w;
      w.allocator = &alloc.a;
      GTLS_Group groups[1] = {g};
      w.cfg.groups = groups;
      w.cfg.group_count = 1;
      w.build();
      ScriptedRandom rnd;
      /* A P-384 scalar is 48 bytes; its first 32 are kClientPrivate, still watched. */
      const Bytes priv(g == GTLS_GROUP_SECP384R1MLKEM1024 ? 48 : 32, 0x66);
      rnd.chunks = {kClientRandom, priv};
      gtls_conn_set_hooks(w.conn, ScriptedRandom::fn, &rnd, nullptr, nullptr);
      SimOptions o = w.server_options();
      o.group = g;
      switch (stage) {
        case 0: o.ee_extras = {SimServer::ext(0x7a7a, Bytes{1})}; break;
        case 1: o.chain = {}; break;
        case 2: o.cv_wrong_transcript = true; break;
        default: o.bad_finished = true; break;
      }
      SimServer s(o);
      EXPECT_NE(w.run(s), GTLS_OK) << g << " stage " << stage;
      EXPECT_TRUE(gtls_conn_secrets_are_wiped(w.conn)) << g << " stage " << stage;
      EXPECT_EQ(w.conn->mlkem_dk, nullptr);
      const GTLS_Schedule & k = s.sched;
      watch.secrets = {kClientPrivate, Bytes(k.handshake, k.handshake + 32),
          Bytes(k.c_hs, k.c_hs + 32), Bytes(k.s_hs, k.s_hs + 32)};
      if (g != GTLS_GROUP_X25519) {
        ASSERT_EQ(s.kem_ss.size(), 32u);
        ASSERT_EQ(s.ecdh_ss.size(), g == GTLS_GROUP_SECP384R1MLKEM1024 ? 48u : 32u);
        watch.secrets.push_back(s.kem_ss);
        watch.secrets.push_back(s.ecdh_ss);
        const unsigned char * raw = reinterpret_cast<const unsigned char *>(w.conn);
        EXPECT_FALSE(contains(raw, sizeof(GTLS_Conn), s.kem_ss)) << g << " stage " << stage;
        EXPECT_FALSE(contains(raw, sizeof(GTLS_Conn), s.ecdh_ss)) << g << " stage " << stage;
      }
      watch.install(alloc);
    }
    EXPECT_EQ(watch.found, 0) << g << " stage " << stage;
    EXPECT_EQ(alloc.live, 0) << g << " stage " << stage;
  }
}

TEST(Wipe, ThePrivateKeyIsGoneTheMomentServerHelloIsProcessed) {
  World w;
  w.build();
  ScriptedRandom rnd;
  rnd.chunks = {kClientRandom, kClientPrivate};
  gtls_conn_set_hooks(w.conn, ScriptedRandom::fn, &rnd, nullptr, nullptr);
  SimServer s(w.server_options());
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  const unsigned char * raw = reinterpret_cast<const unsigned char *>(w.conn);
  EXPECT_TRUE(contains(raw, sizeof(GTLS_Conn), kClientPrivate)) << "held while it is needed";
  Bytes ch = w.out(GTLS_EPOCH_INITIAL);
  w.drain(GTLS_EPOCH_INITIAL);
  s.accept_hello(ch);
  ASSERT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.sh_msg), GTLS_OK);
  EXPECT_FALSE(contains(raw, sizeof(GTLS_Conn), kClientPrivate)) << "and not a moment longer";
}

TEST(Wipe, ARetriedKeyShareReplacesAndWipesTheFirst) {
  World w;
  w.build();
  ScriptedRandom rnd;
  const Bytes second(32, 0x11);
  rnd.chunks = {kClientRandom, kClientPrivate, second};
  gtls_conn_set_hooks(w.conn, ScriptedRandom::fn, &rnd, nullptr, nullptr);
  SimOptions o = w.server_options();
  o.hrr = true;
  SimServer s(o);
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  Bytes ch = w.out(GTLS_EPOCH_INITIAL);
  w.drain(GTLS_EPOCH_INITIAL);
  s.accept_hello(ch);
  ASSERT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.hrr_msg), GTLS_OK);
  const unsigned char * raw = reinterpret_cast<const unsigned char *>(w.conn);
  EXPECT_FALSE(contains(raw, sizeof(GTLS_Conn), kClientPrivate))
      << "the X25519 key was for a group that was refused";
  EXPECT_TRUE(contains(raw, sizeof(GTLS_Conn), second));
}

TEST(Wipe, ASecretReadOutThroughTheApiIsTheCallersToWipe) {
  /* The API copies; it does not keep a second copy of its own for the
   * caller's buffer. What the caller holds is the caller's. */
  World w;
  w.build();
  SimServer s(w.server_options());
  ASSERT_EQ(w.run(s), GTLS_OK);
  Bytes buf(GTLS_HASH_MAX, 0);
  size_t n = 0;
  ASSERT_EQ(gtls_conn_secret(w.conn, GTLS_EPOCH_APPLICATION, GTLS_DIR_WRITE, buf.data(), buf.size(), &n),
      GTLS_OK);
  EXPECT_EQ(n, 32u);
  EXPECT_EQ(buf[n], 0) << "nothing written past the digest";
}

/* The other groups and the other hash: the P-256 and P-384 private keys, and
 * the 48-byte secrets of an AES-256-GCM-SHA384 handshake. */
TEST(Wipe, NoSecretReachesAFreedBlockForP256P384AndSha384) {
  struct Case {
    GTLS_Group group;
    GTLS_Suite suite;
    size_t priv_len;
  };
  const Case cases[] = {{GTLS_GROUP_SECP256R1, GTLS_SUITE_AES_128_GCM_SHA256, 32},
      {GTLS_GROUP_SECP384R1, GTLS_SUITE_AES_256_GCM_SHA384, 48},
      {GTLS_GROUP_SECP256R1, GTLS_SUITE_AES_256_GCM_SHA384, 32}};
  for (const Case & c : cases) {
    TestAlloc alloc;
    Watch watch;
    {
      World w;
      w.allocator = &alloc.a;
      GTLS_Group groups[1] = {c.group};
      w.cfg.groups = groups;
      w.cfg.group_count = 1;
      w.build();
      const Bytes priv(c.priv_len, 0x2d);
      ScriptedRandom rnd;
      rnd.chunks = {kClientRandom, priv};
      gtls_conn_set_hooks(w.conn, ScriptedRandom::fn, &rnd, nullptr, nullptr);
      SimOptions o = w.server_options();
      o.group = c.group;
      o.suite = c.suite;
      SimServer s(o);
      ASSERT_EQ(w.run(s), GTLS_OK);
      const GTLS_Schedule & k = s.sched;
      const size_t h = k.hlen;
      ASSERT_EQ(h, c.suite == GTLS_SUITE_AES_256_GCM_SHA384 ? 48u : 32u);
      watch.secrets = {priv, Bytes(k.handshake, k.handshake + h), Bytes(k.master, k.master + h),
          Bytes(k.c_hs, k.c_hs + h), Bytes(k.s_hs, k.s_hs + h), Bytes(k.c_ap, k.c_ap + h),
          Bytes(k.s_ap, k.s_ap + h)};
      watch.install(alloc);
      const unsigned char * raw = reinterpret_cast<const unsigned char *>(w.conn);
      EXPECT_TRUE(contains(raw, sizeof(GTLS_Conn), Bytes(k.c_ap, k.c_ap + h)))
          << "held until the free";
    }
    EXPECT_EQ(watch.found, 0) << "group " << c.group << " suite " << c.suite;
    EXPECT_EQ(alloc.live, 0);
  }
}

/* ------------------------------------------------- the server and the record layer */

namespace {

/** Every secret a connection holds that the test can name: the schedule, the record keys, and the traffic secrets. */
std::vector<Bytes> secrets_of(const GTLS_Conn * c) {
  std::vector<Bytes> out;
  const GTLS_Schedule & k = c->sec.schedule;
  const size_t h = k.hlen;
  if (h == 0) {
    return out;
  }
  for (const unsigned char * p : {k.handshake, k.master, k.c_hs, k.s_hs, k.c_ap, k.s_ap}) {
    out.push_back(Bytes(p, p + h));
  }
  if (c->sec.wr.active) {
    out.push_back(Bytes(c->sec.wr.key, c->sec.wr.key + gtls_suite_key_len(c->sec.wr.suite)));
    out.push_back(Bytes(c->sec.wr_secret, c->sec.wr_secret + h));
  }
  if (c->sec.rd.active) {
    out.push_back(Bytes(c->sec.rd.key, c->sec.rd.key + gtls_suite_key_len(c->sec.rd.suite)));
    out.push_back(Bytes(c->sec.rd_secret, c->sec.rd_secret + h));
  }
  return out;
}

}  // namespace

TEST(WipeStream, NoSecretOfEitherEndReachesAFreedBlock) {
  std::unique_ptr<Cred> cred = ed_cred();
  for (bool retry : {false, true}) {
    TestAlloc alloc;
    Watch watch;
    {
      Pair p(*cred);
      p.allocator = &alloc.a;
      GTLS_Group want = GTLS_GROUP_SECP256R1;
      if (retry) {
        p.scfg.groups = &want;
        p.scfg.group_count = 1;
      }
      ASSERT_EQ(p.build(), GTLS_OK);
      ScriptedRandom crnd, srnd;
      const Bytes cpriv(32, 0x71), spriv(32, 0x72);
      crnd.chunks = {Bytes(32, 0x61), cpriv, cpriv};
      srnd.chunks = {Bytes(32, 0x62), spriv, spriv};
      /* the connections were started by build(): redraw with scripted keys */
      gtls_conn_free(p.c.conn);
      gtls_conn_free(p.s.conn);
      p.c.conn = nullptr;
      p.s.conn = nullptr;
      ASSERT_EQ(gtls_conn_new(p.c.ctx, p.host.data(), p.host.size(), &p.c.conn), GTLS_OK);
      ASSERT_EQ(gtls_conn_new_server(p.s.ctx, &p.s.conn), GTLS_OK);
      gtls_conn_set_hooks(p.c.conn, ScriptedRandom::fn, &crnd, nullptr, nullptr);
      gtls_conn_set_hooks(p.s.conn, ScriptedRandom::fn, &srnd, nullptr, nullptr);
      ASSERT_EQ(gtls_conn_start(p.c.conn), GTLS_OK);
      ASSERT_EQ(gtls_conn_start(p.s.conn), GTLS_OK);
      p.run();
      ASSERT_TRUE(p.connected());
      p.send_all(p.c, p.s, pattern(3000, 1));
      ASSERT_EQ(gtls_conn_key_update(p.c.conn, 1), GTLS_OK);
      p.send_all(p.s, p.c, pattern(3000, 2));
      for (const Bytes & k : secrets_of(p.c.conn)) watch.secrets.push_back(k);
      for (const Bytes & k : secrets_of(p.s.conn)) watch.secrets.push_back(k);
      if (!retry) {
        watch.secrets.push_back(cpriv);
        watch.secrets.push_back(spriv);
      }
      watch.install(alloc);
      EXPECT_GE(watch.secrets.size(), 20u);
      const unsigned char * raw = reinterpret_cast<const unsigned char *>(p.s.conn);
      EXPECT_TRUE(contains(raw, sizeof(GTLS_Conn), Bytes(p.s.conn->sec.wr.key, p.s.conn->sec.wr.key + 16)))
          << "the scan looks for something that was there";
    }
    EXPECT_EQ(watch.found, 0) << (retry ? "retry" : "plain");
    EXPECT_EQ(alloc.live, 0);
  }
}

TEST(WipeStream, AServerThatFailsAtAnyStageHoldsNothingAfterwards) {
  std::unique_ptr<Cred> cred = ed_cred();
  /* stage 0: no ALPN overlap; 1: a refused ClientHello; 2: a tampered Finished;
   * 3: a truncated stream after the handshake; 4: a record that does not
   * authenticate. In X25519 and in each hybrid. */
  for (GTLS_Group g : {GTLS_GROUP_X25519, GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_SECP256R1MLKEM768,
      GTLS_GROUP_SECP384R1MLKEM1024})
  for (int stage = 0; stage < 5; stage++) {
    TestAlloc alloc;
    Watch watch;
    {
      Pair p(*cred);
      p.allocator = &alloc.a;
      GTLS_Group groups[1] = {g};
      p.ccfg.groups = groups;
      p.ccfg.group_count = 1;
      p.scfg.groups = groups;
      p.scfg.group_count = 1;
      if (stage == 0) {
        p.salpn = {"h2"};
        p.calpn = {"spdy"};
      }
      ASSERT_EQ(p.build(), GTLS_OK);
      p.auto_read = true;
      if (stage == 1) {
        Bytes bad = {22, 3, 3, 0, 4, 1, 0, 0, 0};
        size_t used = 0;
        EXPECT_NE(gtls_conn_stream_feed(p.s.conn, bad.data(), bad.size(), kNow, &used), GTLS_OK);
      } else if (stage == 2) {
        Bytes ch = stream_out(p.c.conn);
        gtls_conn_stream_consume(p.c.conn, ch.size());
        size_t used = 0;
        ASSERT_EQ(gtls_conn_stream_feed(p.s.conn, ch.data(), ch.size(), kNow, &used), GTLS_OK);
        for (const Bytes & s : secrets_of(p.s.conn)) watch.secrets.push_back(s);
        Bytes junk(5 + 53, 0x42);
        junk[0] = 23;
        junk[1] = 3;
        junk[2] = 3;
        junk[3] = 0;
        junk[4] = 53;
        EXPECT_EQ(gtls_conn_stream_feed(p.s.conn, junk.data(), junk.size(), kNow, &used), GTLS_ERR_MISMATCH);
      } else {
        p.run();
        if (stage == 0) {
          EXPECT_TRUE(gtls_conn_is_failed(p.s.conn));
        } else {
          ASSERT_TRUE(p.connected());
          EXPECT_EQ(gtls_conn_group(p.s.conn), g);
          for (const Bytes & s : secrets_of(p.s.conn)) watch.secrets.push_back(s);
          for (const Bytes & s : secrets_of(p.c.conn)) watch.secrets.push_back(s);
          if (stage == 3) {
            EXPECT_EQ(gtls_conn_stream_eof(p.s.conn), GTLS_ERR_TRUNCATED);
          } else {
            Bytes junk(5 + 30, 0x42);
            junk[0] = 23;
            junk[1] = 3;
            junk[2] = 3;
            junk[3] = 0;
            junk[4] = 30;
            size_t used = 0;
            EXPECT_EQ(gtls_conn_stream_feed(p.s.conn, junk.data(), junk.size(), kNow, &used), GTLS_ERR_MISMATCH);
            EXPECT_TRUE(gtls_conn_secrets_are_wiped(p.s.conn));
          }
        }
      }
      EXPECT_TRUE(gtls_conn_is_failed(p.s.conn)) << g << " stage " << stage;
      EXPECT_TRUE(gtls_conn_secrets_are_wiped(p.s.conn)) << g << " stage " << stage;
      watch.install(alloc);
    }
    EXPECT_EQ(watch.found, 0) << g << " stage " << stage;
    EXPECT_EQ(alloc.live, 0) << g << " stage " << stage;
  }
}

TEST(WipeStream, PlaintextNotYetReadIsGoneAfterAFailureToo) {
  std::unique_ptr<Cred> cred = ed_cred();
  TestAlloc alloc;
  Watch watch;
  watch.secrets = {Bytes(64, 0x5e)};
  {
    Pair p(*cred);
    p.allocator = &alloc.a;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    ASSERT_TRUE(p.connected());
    p.auto_read = false;
    size_t w = 0;
    ASSERT_EQ(gtls_conn_write(p.c.conn, watch.secrets[0].data(), 64, &w), GTLS_OK);
    p.run();
    ASSERT_GT(p.s.conn->app_in.len, 0u) << "it is waiting to be read";
    EXPECT_EQ(gtls_conn_stream_eof(p.s.conn), GTLS_ERR_TRUNCATED);
    unsigned char b[64];
    size_t n = 1;
    EXPECT_EQ(gtls_conn_read(p.s.conn, b, 64, &n), GTLS_ERR_FAILED) << "a failed connection discards what it held";
    ASSERT_NE(p.s.conn->app_in.data, nullptr);
    EXPECT_TRUE(all_zero(p.s.conn->app_in.data, p.s.conn->app_in.cap)) << "wiped at the failure, to its end";
    watch.install(alloc);
  }
  EXPECT_EQ(watch.found, 0);
}



/* A resumed handshake: the PSK, the early secret it seeds, every secret
 * after it and the resumption secret and PSKs of the new tickets are gone
 * from every block the library frees, on success and on a refused binder. */

namespace {

GTLS_TicketKey wipe_key() {
  GTLS_TicketKey k;
  std::memset(&k, 0, sizeof k);
  std::memset(k.name, 0x31, sizeof k.name);
  std::memset(k.key, 0x32, sizeof k.key);
  k.not_before = kNow - 100;
  k.not_after = kNow + 100000;
  return k;
}

}  // namespace

TEST(WipeResume, NoSecretOfAResumedHandshakeReachesAFreedBlock) {
  std::unique_ptr<Cred> cred = ed_cred();
  GTLS_Session * session = nullptr;
  {
    Pair p1(*cred);
    p1.keys = {wipe_key()};
    ASSERT_EQ(p1.build(), GTLS_OK);
    p1.run();
    ASSERT_TRUE(p1.connected());
    ASSERT_EQ(gtls_conn_session(p1.c.conn, 0, &session), GTLS_OK);
  }
  const Bytes psk(session->psk, session->psk + session->psk_len);
  TestAlloc alloc;
  Watch watch;
  {
    Pair p2(*cred);
    p2.keys = {wipe_key()};
    p2.allocator = &alloc.a;
    p2.offer = session;
    ASSERT_EQ(p2.build(), GTLS_OK);
    p2.run();
    ASSERT_TRUE(p2.connected());
    ASSERT_EQ(gtls_conn_resumed(p2.c.conn), 1);
    watch.secrets.push_back(psk);
    for (GTLS_Conn * c : {p2.c.conn, p2.s.conn}) {
      for (GTLS_SecretId id : {GTLS_SECRET_EARLY, GTLS_SECRET_HANDSHAKE, GTLS_SECRET_MASTER,
               GTLS_SECRET_CLIENT_HS, GTLS_SECRET_SERVER_HS, GTLS_SECRET_CLIENT_AP,
               GTLS_SECRET_SERVER_AP}) {
        Bytes out(GTLS_HASH_MAX);
        size_t n = 0;
        ASSERT_EQ(gtls_conn_debug_secret(c, id, out.data(), out.size(), &n), GTLS_OK);
        out.resize(n);
        watch.secrets.push_back(out);
      }
      watch.secrets.push_back(Bytes(c->sec.schedule.res, c->sec.schedule.res + c->sec.schedule.hlen));
    }
    GTLS_Session * fresh = nullptr;
    ASSERT_EQ(gtls_conn_session(p2.c.conn, 0, &fresh), GTLS_OK);
    watch.secrets.push_back(Bytes(fresh->psk, fresh->psk + fresh->psk_len));
    gtls_session_free(fresh);
    EXPECT_TRUE(contains(reinterpret_cast<const unsigned char *>(p2.c.conn), sizeof(GTLS_Conn),
        Bytes(p2.c.conn->sec.schedule.early, p2.c.conn->sec.schedule.early + 32)))
        << "so the scan is looking for something that was there";
    watch.install(alloc);
  }
  EXPECT_EQ(watch.found, 0) << "a secret was in a block when it was freed";
  EXPECT_EQ(alloc.live, 0);
  gtls_session_free(session);
}

TEST(WipeResume, ARefusedBinderLeavesNoSecretBehindEither) {
  std::unique_ptr<Cred> cred = ed_cred();
  GTLS_Session * session = nullptr;
  {
    Pair p1(*cred);
    p1.keys = {wipe_key()};
    ASSERT_EQ(p1.build(), GTLS_OK);
    p1.run();
    ASSERT_EQ(gtls_conn_session(p1.c.conn, 0, &session), GTLS_OK);
  }
  TestAlloc alloc;
  Watch watch;
  watch.secrets.push_back(Bytes(session->psk, session->psk + session->psk_len));
  watch.install(alloc);
  {
    Pair p2(*cred);
    p2.keys = {wipe_key()};
    p2.allocator = &alloc.a;
    p2.offer = session;
    ASSERT_EQ(p2.build(), GTLS_OK);
    Bytes hello = stream_out(p2.c.conn);
    hello[hello.size() - 1] ^= 1;
    size_t used = 0;
    EXPECT_EQ(gtls_conn_stream_feed(p2.s.conn, hello.data(), hello.size(), kNow, &used), GTLS_ERR_MISMATCH);
    EXPECT_TRUE(gtls_conn_secrets_are_wiped(p2.s.conn));
  }
  EXPECT_EQ(watch.found, 0);
  EXPECT_EQ(alloc.live, 0);
  gtls_session_free(session);
}

TEST(WipeResume, AFreedTls12SessionLeavesNeitherTheMasterSecretNorItsIdBehind) {
  TestAlloc alloc;
  Watch watch;
  for (size_t ticket_len : {static_cast<size_t>(0), static_cast<size_t>(64)}) {
    GTLS_Session * s = gtls_session_alloc(&alloc.a, ticket_len);
    ASSERT_NE(s, nullptr);
    s->version = 0x0303;
    s->suite = 0xc02f;
    s->ems = 1;
    std::memset(s->master12, 0x5c, sizeof s->master12);
    if (ticket_len == 0) {
      std::memset(s->sid, 0x4b, 32);
      s->sid_len = 32;
      watch.secrets = {Bytes(48, 0x5c), Bytes(32, 0x4b)};
    } else {
      std::memset(s->ticket, 0x6e, ticket_len);
      watch.secrets = {Bytes(48, 0x5c), Bytes(64, 0x6e)};
    }
    /* A copy, as gtls_conn_session hands out, is wiped as the original is. */
    GTLS_Session * copy = gtls_session_copy(&alloc.a, s);
    ASSERT_NE(copy, nullptr);
    watch.install(alloc);
    /* The ticket's block is the one of variable length: zero from end to end. */
    const int seen = alloc.zero_seen;
    alloc.expect_zero(copy->ticket);
    alloc.expect_zero(s->ticket);
    gtls_session_free(copy);
    gtls_session_free(s);
    EXPECT_EQ(watch.found, 0) << ticket_len;
    EXPECT_EQ(alloc.zero_seen, seen + 2) << ticket_len;
    EXPECT_EQ(alloc.zero_dirty, 0) << ticket_len;
    EXPECT_EQ(alloc.live, 0);
  }
}

TEST(WipeResume, AFreedSessionLeavesNeitherThePskNorTheTicketBehind) {
  TestAlloc alloc;
  Watch watch;
  GTLS_Session * s = gtls_session_alloc(&alloc.a, 64);
  ASSERT_NE(s, nullptr);
  s->version = 0x0304;
  s->suite = GTLS_SUITE_AES_128_GCM_SHA256;
  s->psk_len = 32;
  std::memset(s->psk, 0x5d, 32);
  std::memset(s->ticket, 0x6e, 64);
  watch.secrets = {Bytes(32, 0x5d), Bytes(64, 0x6e)};
  watch.install(alloc);
  alloc.expect_zero(s->ticket);
  gtls_session_free(s);
  EXPECT_EQ(watch.found, 0);
  EXPECT_EQ(alloc.zero_seen, 1);
  EXPECT_EQ(alloc.zero_dirty, 0) << "part of the ticket was in its block when it was freed";
  EXPECT_EQ(alloc.live, 0);
  GTLS_Session * c = gtls_session_alloc(&alloc.a, 64);
  std::memset(c->psk, 0x5d, 32);
  watch.install(alloc);
  /* Control: a block that is freed without a wipe is seen by the scan. */
  unsigned char * leak = static_cast<unsigned char *>(alloc.a.malloc_fn(alloc.a.ctx, 64));
  std::memset(leak, 0x5d, 32);
  alloc.a.free_fn(alloc.a.ctx, leak);
  EXPECT_EQ(watch.found, 1);
  gtls_session_free(c);
  EXPECT_EQ(watch.found, 1) << "and the session's own free adds nothing";
}

/* Early data: the early traffic secret, and the bytes themselves, on both
 * ends, when it is accepted and when it is refused (the client keeps the bytes
 * to hand back), and when the connection fails in the middle of it. */

namespace {

int wipe_replay(void * user, const GTLS_EarlyOffer *) {
  return *static_cast<int *>(user);
}

struct EarlyWorld {
  std::unique_ptr<Cred> cred = ed_cred();
  GTLS_Session * session = nullptr;
  int verdict = 1;
  Bytes data = Bytes(300, 0xe7);
  ~EarlyWorld() { gtls_session_free(session); }
  void configure(Pair & p) {
    p.keys = {wipe_key()};
    p.scfg.max_early_data = 1000;
    p.scfg.anti_replay = &wipe_replay;
    p.scfg.anti_replay_user = &verdict;
    p.ccfg.max_early_data = 1000;
  }
  void prime() {
    Pair p1(*cred);
    configure(p1);
    ASSERT_EQ(p1.build(), GTLS_OK);
    p1.run();
    ASSERT_TRUE(p1.connected());
    ASSERT_EQ(gtls_conn_session(p1.c.conn, 0, &session), GTLS_OK);
    ASSERT_EQ(session->max_early_data, 1000u);
  }
};

}  // namespace

TEST(WipeEarly, NeitherTheEarlySecretNorTheEarlyBytesReachAFreedBlock) {
  for (int verdict : {1, 0}) {
    EarlyWorld w;
    w.verdict = verdict;
    ASSERT_NO_FATAL_FAILURE(w.prime());
    TestAlloc alloc;
    Watch watch;
    {
      Pair p2(*w.cred);
      w.configure(p2);
      p2.allocator = &alloc.a;
      p2.offer = w.session;
      ASSERT_EQ(p2.build(), GTLS_OK);
      const Bytes c_e(p2.c.conn->sec.schedule.c_e, p2.c.conn->sec.schedule.c_e + 32);
      size_t n = 0;
      /* Watching from the start: a buffer that grows frees the block it leaves while the run goes on. */
      watch.secrets = {c_e, w.data, Bytes(w.data.begin(), w.data.begin() + 64)};
      watch.install(alloc);
      ASSERT_EQ(gtls_conn_write_early(p2.c.conn, w.data.data(), 150, &n), GTLS_OK);
      ASSERT_EQ(gtls_conn_write_early(p2.c.conn, w.data.data() + 150, 150, &n), GTLS_OK);
      p2.run();
      ASSERT_TRUE(p2.connected());
      if (verdict == 1) {
        EXPECT_TRUE(contains(reinterpret_cast<const unsigned char *>(p2.s.conn), sizeof(GTLS_Conn),
            Bytes(p2.s.conn->sec.schedule.c_e, p2.s.conn->sec.schedule.c_e + 32)))
            << "so the scan is looking for something that was there";
        EXPECT_EQ(p2.s.conn->early_in.len, 300u) << "and the server still holds the bytes unread";
        EXPECT_TRUE(contains(p2.s.conn->early_in.data, p2.s.conn->early_in.len, w.data));
        EXPECT_FALSE(contains(p2.c.conn->early_sent.data, p2.c.conn->early_sent.cap, w.data))
            << "the client let go of its copy at the acceptance";
      } else {
        EXPECT_TRUE(contains(p2.c.conn->early_sent.data, p2.c.conn->early_sent.len, w.data))
            << "a refused client holds the bytes to hand back";
        EXPECT_EQ(Bytes(p2.c.conn->sec.schedule.c_e, p2.c.conn->sec.schedule.c_e + 32), Bytes(32, 0))
            << "but not the key";
      }
    }
    EXPECT_EQ(watch.found, 0) << "verdict " << verdict;
    EXPECT_EQ(alloc.live, 0);
  }
}

TEST(WipeEarly, AConnectionThatFailsInTheEarlyPhaseKeepsNothing) {
  EarlyWorld w;
  ASSERT_NO_FATAL_FAILURE(w.prime());
  TestAlloc alloc;
  Watch watch;
  {
    Pair p2(*w.cred);
    w.configure(p2);
    p2.allocator = &alloc.a;
    p2.offer = w.session;
    ASSERT_EQ(p2.build(), GTLS_OK);
    const Bytes c_e(p2.c.conn->sec.schedule.c_e, p2.c.conn->sec.schedule.c_e + 32);
    size_t n = 0;
    ASSERT_EQ(gtls_conn_write_early(p2.c.conn, w.data.data(), 200, &n), GTLS_OK);
    ASSERT_EQ(gtls_conn_write_early(p2.c.conn, w.data.data() + 200, 100, &n), GTLS_OK);
    Bytes out = stream_out(p2.c.conn);
    ASSERT_GT(out.size(), 300u);
    size_t used = 0;
    /* The hello and the first early record go in, and are held; the last record is damaged. */
    const size_t hello_len = 5 + ((static_cast<size_t>(out[3]) << 8) | out[4]);
    const size_t first_len = 5 + ((static_cast<size_t>(out[hello_len + 3]) << 8) | out[hello_len + 4]);
    p2.auto_read = false;
    ASSERT_EQ(gtls_conn_stream_feed(p2.s.conn, out.data(), hello_len + first_len, kNow, &used), GTLS_OK);
    ASSERT_EQ(p2.s.conn->early_in.len, 200u);
    ASSERT_TRUE(contains(p2.s.conn->early_in.data, p2.s.conn->early_in.len, Bytes(w.data.begin(), w.data.begin() + 64)))
        << "so there is something to wipe";
    out[out.size() - 3] ^= 1;
    EXPECT_EQ(gtls_conn_stream_feed(p2.s.conn, out.data() + hello_len + first_len, out.size() - hello_len - first_len,
                  kNow, &used),
        GTLS_ERR_MISMATCH);
    EXPECT_TRUE(gtls_conn_secrets_are_wiped(p2.s.conn));
    EXPECT_EQ(p2.s.conn->early_in.len, 0u);
    EXPECT_FALSE(contains(p2.s.conn->early_in.data, p2.s.conn->early_in.cap, Bytes(w.data.begin(), w.data.begin() + 64)))
        << "what the server had read (the first record, 200 bytes) is wiped at the failure";
    EXPECT_TRUE(all_zero(p2.s.conn->early_in.data, p2.s.conn->early_in.cap)) << "all of it";
    EXPECT_FALSE(contains(reinterpret_cast<const unsigned char *>(p2.s.conn), sizeof(GTLS_Conn), c_e));
    watch.secrets = {c_e, Bytes(w.data.begin(), w.data.begin() + 64)};
    watch.install(alloc);
  }
  EXPECT_EQ(watch.found, 0);
  EXPECT_EQ(alloc.live, 0);
}

/* Each buffer of early bytes gets its whole allowance when the early phase
 * starts (the client's at its offer, the server's at its acceptance), so that
 * taking or keeping early bytes never allocates: running out of memory can
 * end a connection there, never half way through its early data. */
TEST(WipeEarly, EachEarlyBufferTakesItsWholeAllowanceOnce) {
  EarlyWorld w;
  ASSERT_NO_FATAL_FAILURE(w.prime());
  Pair p2(*w.cred);
  w.configure(p2);
  p2.offer = w.session;
  ASSERT_EQ(p2.build(), GTLS_OK);
  GTLS_Conn * c = p2.c.conn;
  EXPECT_GE(c->early_sent.cap, 1000u) << "the client's room for the bytes it may hand back, before the first";
  const unsigned char * sent = c->early_sent.data;
  size_t n = 0;
  ASSERT_EQ(gtls_conn_write_early(c, w.data.data(), 200, &n), GTLS_OK);
  ASSERT_EQ(gtls_conn_write_early(c, w.data.data() + 200, 100, &n), GTLS_OK);
  EXPECT_EQ(c->early_sent.len, 300u);
  EXPECT_EQ(c->early_sent.data, sent) << "and keeping them never moved the buffer";
  Bytes out = stream_out(c);
  const size_t hello_len = 5 + ((static_cast<size_t>(out[3]) << 8) | out[4]);
  ASSERT_GT(out.size(), hello_len + 300u);
  p2.auto_read = false;
  GTLS_Conn * s = p2.s.conn;
  size_t used = 0;
  ASSERT_EQ(gtls_conn_stream_feed(s, out.data(), hello_len, kNow, &used), GTLS_OK);
  ASSERT_EQ(s->early_status, GTLS_EARLY_ACCEPTED);
  EXPECT_GE(s->early_in.cap, 1000u) << "the server's room, at the acceptance and before the first early record";
  const unsigned char * in = s->early_in.data;
  ASSERT_EQ(gtls_conn_stream_feed(s, out.data() + hello_len, out.size() - hello_len, kNow, &used), GTLS_OK);
  EXPECT_EQ(s->early_in.len, 300u);
  EXPECT_EQ(s->early_in.data, in) << "and taking the early records never moved the buffer";
}

/* TLS 1.2: the master secret and both directions' keys, of a full and of a
 * resumed conversation in both roles, and of a server that fails once it holds
 * them. Every block the library frees during the run is copied as it is
 * freed and scanned at the end, so a block that held a secret and was freed
 * (or grown away from) in the middle of the run is seen as well as the
 * connection itself. The premaster secret, the session hash, the key block
 * and the PRF's temporaries never outlive the call that makes them; the
 * per-call scratch checks and Handshake12/Server12 tests see those. */

namespace {

struct FreedBlocks {
  std::vector<Bytes> blocks;
  void install(TestAlloc & a) {
    a.on_free = [this](const unsigned char * p, size_t n) { blocks.emplace_back(p, p + n); };
  }
  int count_holding(const std::vector<Bytes> & secrets) const {
    int found = 0;
    for (const Bytes & b : blocks) {
      for (const Bytes & s : secrets) {
        if (contains(b.data(), b.size(), s)) {
          found++;
        }
      }
    }
    return found;
  }
};

/** How many of the blocks @p a has given and not freed hold @p secret. */
int live_holding(const TestAlloc & a, const Bytes & secret) {
  int n = 0;
  for (const auto & b : a.blocks) {
    n += contains(static_cast<const unsigned char *>(b.first), b.second, secret) ? 1 : 0;
  }
  return n;
}

/** Both directions' write keys and IVs of a TLS 1.2 connection, as installed. */
void keys12_of(const GTLS_Conn * c, std::vector<Bytes> & out) {
  for (const GTLS_RecordKeys * k : {&c->sec.rd, &c->sec.wr}) {
    size_t key_len = 0, iv_len = 0;
    ASSERT_TRUE(gtls_tls12_suite_params(static_cast<uint32_t>(c->suite12), nullptr, nullptr, &key_len, &iv_len));
    ASSERT_TRUE(k->active);
    out.push_back(Bytes(k->key, k->key + key_len));
    /* The IV: 12 bytes for ChaCha20-Poly1305, the 4-byte implicit salt for
     * AES-GCM (short, but the run's blocks are known and a stray match of
     * four bytes has not occurred in them). */
    out.push_back(Bytes(k->iv, k->iv + iv_len));
  }
}

void tls12(Pair & p) {
  p.ccfg.versions = GTLS_VERSION_TLS12;
  p.scfg.versions = GTLS_VERSION_TLS12;
  p.keys = {wipe_key()};
}

}  // namespace

TEST(WipeTls12, NoSecretOfAFullOrAResumedConversationReachesAFreedBlock) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  GTLS_Session * session = nullptr;
  for (int resumed : {0, 1}) {
    SCOPED_TRACE(resumed);
    TestAlloc alloc;
    FreedBlocks freed;
    std::vector<Bytes> secrets;
    {
      /* A resumption offers a copy made by the watched allocator, so the
       * master secret it carries is in a block the scan sees freed. */
      freed.install(alloc);
      GTLS_Session * offered = resumed ? gtls_session_copy(&alloc.a, session) : nullptr;
      ASSERT_EQ(offered == nullptr, resumed == 0);
      Pair p(*cred);
      tls12(p);
      p.allocator = &alloc.a;
      p.offer = offered;
      ASSERT_EQ(p.build(), GTLS_OK);
      p.run();
      ASSERT_TRUE(p.connected());
      ASSERT_EQ(gtls_conn_resumed(p.c.conn), resumed);
      ASSERT_EQ(gtls_conn_version(p.c.conn), 0x0303);
      ASSERT_NO_FATAL_FAILURE(keys12_of(p.c.conn, secrets));
      ASSERT_NO_FATAL_FAILURE(keys12_of(p.s.conn, secrets));
      p.send_all(p.c, p.s, pattern(3000, 1));
      p.send_all(p.s, p.c, pattern(3000, 2));
      /* The master secret: the session the client keeps holds a copy (on a
       * resumption, the offered session's, which is the same secret). */
      if (!resumed) {
        GTLS_Session * fresh = nullptr;
        ASSERT_EQ(gtls_conn_session(p.c.conn, 0, &fresh), GTLS_OK);
        /* Kept outside the watched allocator, for the second round. */
        session = gtls_session_copy(nullptr, fresh);
        gtls_session_free(fresh);
        ASSERT_NE(session, nullptr);
      }
      secrets.push_back(Bytes(session->master12, session->master12 + sizeof session->master12));
      /* The control: each key, each IV and the master secret is in a block
       * the watched allocator gave and has not freed (the keys in the
       * connections, the master secret in the session the client keeps),
       * so each reaches a scanned block when it is freed. */
      for (size_t i = 0; i < secrets.size(); i++) {
        EXPECT_GT(live_holding(alloc, secrets[i]), 0) << "secret " << i << " is in no live block";
      }
      ASSERT_EQ(gtls_conn_close(p.c.conn), GTLS_OK);
      p.run();
      gtls_session_free(offered);
    }
    EXPECT_EQ(freed.count_holding(secrets), 0) << "a secret was in a block when it was freed";
    EXPECT_EQ(alloc.live, 0);
  }
  gtls_session_free(session);
}

TEST(WipeTls12, AServerThatFailsHoldingTheMasterSecretAndTheKeysLeavesNothing) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  TestAlloc alloc;
  FreedBlocks freed;
  std::vector<Bytes> secrets;
  {
    Pair p(*cred);
    tls12(p);
    p.allocator = &alloc.a;
    freed.install(alloc);
    ASSERT_EQ(p.build(), GTLS_OK);
    p.carry(p.c, p.s, 0);
    p.carry(p.s, p.c, 0);
    /* The client's flight: ClientKeyExchange, ChangeCipherSpec, Finished. */
    Bytes flight = stream_out(p.c.conn);
    ASSERT_EQ(gtls_conn_stream_consume(p.c.conn, flight.size()), GTLS_OK);
    std::vector<Record12> recs = split_records(flight);
    ASSERT_EQ(recs.size(), 3u);
    Bytes head, last;
    for (size_t i = 0; i < 2; i++) {
      Bytes r = plain_record(recs[i].type, recs[i].version, recs[i].body);
      head.insert(head.end(), r.begin(), r.end());
    }
    size_t used = 0;
    ASSERT_EQ(gtls_conn_stream_feed(p.s.conn, head.data(), head.size(), p.now, &used), GTLS_OK);
    EXPECT_SCRATCH_WIPED(p.s.conn);
    ASSERT_FALSE(all_zero(p.s.conn->sec.master12, sizeof p.s.conn->sec.master12)) << "held until the Finished";
    secrets.push_back(Bytes(p.s.conn->sec.master12, p.s.conn->sec.master12 + sizeof p.s.conn->sec.master12));
    ASSERT_NO_FATAL_FAILURE(keys12_of(p.s.conn, secrets));
    Bytes fin = plain_record(recs[2].type, recs[2].version, recs[2].body);
    fin.back() ^= 1;
    EXPECT_EQ(gtls_conn_stream_feed(p.s.conn, fin.data(), fin.size(), p.now, &used), GTLS_ERR_MISMATCH);
    EXPECT_TRUE(gtls_conn_is_failed(p.s.conn));
    EXPECT_TRUE(gtls_conn_secrets_are_wiped(p.s.conn));
  }
  EXPECT_EQ(freed.count_holding(secrets), 0);
  EXPECT_EQ(alloc.live, 0);
}

/* Plaintext: what a connection held of the handshake (its messages, the
 * protected ones among them, kept to be parsed and hashed, and the hello it
 * sent) and of the application data it read, in every block it frees, under
 * both versions. The markers are an ALPN name, carried in the ClientHello
 * and, under 1.3, in the protected EncryptedExtensions, and the first bytes
 * of messages long enough that the buffer reading them grows (a growth frees
 * the smaller block it left), and the middle of the server's certificate,
 * which the client keeps. The connections are freed with the scan on and
 * the contexts after it is off: a context keeps its configuration, the ALPN
 * list among it, which is not what the connection read. */
TEST(WipePlaintext, NoHandshakeOrApplicationPlaintextReachesAFreedBlock) {
  static const char kName[] = "ghoti-wipe-plaintext-marker-alpn-0123456789";
  const Bytes name(kName, kName + sizeof kName - 1u);
  for (unsigned version : {static_cast<unsigned>(GTLS_VERSION_TLS13), static_cast<unsigned>(GTLS_VERSION_TLS12)}) {
    SCOPED_TRACE(version);
    std::unique_ptr<Cred> cred = file_cred("p256");
    TestAlloc alloc;
    FreedBlocks freed;
    const Bytes c2s = pattern(5000, 3), s2c = pattern(5000, 4);
    {
      Pair p(*cred);
      p.ccfg.versions = version;
      p.scfg.versions = version;
      p.keys = {wipe_key()};
      p.calpn = {kName};
      p.salpn = {kName};
      p.allocator = &alloc.a;
      ASSERT_EQ(p.build(), GTLS_OK);
      freed.install(alloc);
      p.run();
      ASSERT_TRUE(p.connected());
      p.auto_read = false;
      p.send_all(p.c, p.s, c2s);
      p.send_all(p.s, p.c, s2c);
      EXPECT_GT(p.s.conn->app_in.len, 256u) << "so the buffer reading it grew";
      EXPECT_GT(p.c.conn->app_in.len, 256u);
      /* The control: each marker is in a block of the library's when the
       * connections are freed, so the scan looks for something there. */
      EXPECT_TRUE(contains(p.c.conn->hello.data, p.c.conn->hello.len, name)) << "the hello sent";
      EXPECT_TRUE(contains(p.c.conn->leaf, p.c.conn->leaf_len, cred->chain[0])) << "the leaf kept";
      EXPECT_TRUE(contains(p.s.conn->app_in.data, p.s.conn->app_in.len, Bytes(c2s.begin(), c2s.begin() + 48)));
      EXPECT_TRUE(contains(p.c.conn->app_in.data, p.c.conn->app_in.len, Bytes(s2c.begin(), s2c.begin() + 48)));
      gtls_conn_free(p.c.conn);
      p.c.conn = nullptr;
      gtls_conn_free(p.s.conn);
      p.s.conn = nullptr;
      alloc.on_free = nullptr;
    }
    /* And the server's certificate, which 1.3 protects and the client keeps. */
    const Bytes & leaf = cred->chain[0];
    const Bytes leaf_mid(leaf.begin() + static_cast<std::ptrdiff_t>(leaf.size() / 2),
        leaf.begin() + static_cast<std::ptrdiff_t>(leaf.size() / 2 + 48));
    const std::vector<Bytes> markers = {name, Bytes(c2s.begin(), c2s.begin() + 48),
        Bytes(s2c.begin(), s2c.begin() + 48), leaf_mid};
    EXPECT_EQ(freed.count_holding(markers), 0) << "plaintext was in a block when it was freed";
    EXPECT_EQ(alloc.live, 0);
  }
}

/* The scan's own control: a freed block that holds a secret is counted. */
TEST(WipeTls12, TheFreedBlockScanSeesASecretLeftInABlock) {
  TestAlloc alloc;
  FreedBlocks freed;
  freed.install(alloc);
  unsigned char * p = static_cast<unsigned char *>(alloc.a.malloc_fn(alloc.a.ctx, 64));
  std::memset(p, 0, 64);
  std::memset(p + 8, 0x4d, 48);
  alloc.a.free_fn(alloc.a.ctx, p);
  EXPECT_EQ(freed.count_holding({Bytes(48, 0x4d)}), 1);
  EXPECT_EQ(freed.count_holding({Bytes(49, 0x4d)}), 0);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
