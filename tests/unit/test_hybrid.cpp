/**
 * @file
 *
 * The hybrid groups of RFC 10024: X25519MLKEM768, SecP256r1MLKEM768 and
 * SecP384r1MLKEM1024. The share and secret layouts are pinned against peers
 * written here from the RFC's section 4, not from the library: the
 * simulated server (sim.h) for the client, and ClientHellos built byte by
 * byte (hello.h) with the secret recomputed here for the server. Then each
 * length and validity check with its alert, the key-share policy of each
 * role, HelloRetryRequest into and out of a hybrid, TLS 1.2's refusal of
 * them, and the wipes of the decapsulation key and both parts of the secret.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "hello.h"

#include <algorithm>

#include <ghoti.io/security/hkdf.h>
#include <ghoti.io/security/sha256.h>

using namespace gtlstest;

namespace {

const size_t kEk = GSEC_MLKEM768_EK_LEN;
const size_t kCt = GSEC_MLKEM768_CT_LEN;

/** What RFC 10024 section 4 gives each group, written from the RFC. */
struct Layout {
  GTLS_Group group;
  GTLS_Group curve;
  size_t ecdh_pub;     /* the ECDH share */
  size_t ecdh_secret;  /* its x-coordinate, or X25519's output */
  size_t ek, dk, ct;   /* the ML-KEM set */
  size_t client, server;  /* the whole shares */
};

const Layout kHybrids[] = {
    {GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_X25519, 32, 32, 1184, 2400, 1088, 1216, 1120},
    {GTLS_GROUP_SECP256R1MLKEM768, GTLS_GROUP_SECP256R1, 65, 32, 1184, 2400, 1088, 1249, 1153},
    {GTLS_GROUP_SECP384R1MLKEM1024, GTLS_GROUP_SECP384R1, 97, 48, 1568, 3168, 1568, 1665, 1665},
};

const Layout & layout(unsigned group) {
  for (const Layout & l : kHybrids) {
    if (static_cast<unsigned>(l.group) == group) return l;
  }
  ADD_FAILURE() << "not a hybrid: " << group;
  return kHybrids[0];
}

/** Where the ML-KEM key starts in a client share: first for X25519's group alone. */
size_t ek_at(unsigned group) {
  return group == GTLS_GROUP_X25519MLKEM768 ? 0 : layout(group).ecdh_pub;
}

/** A server's groups for @p group: its default list, or a list naming the group no default has. */
std::vector<GTLS_Group> server_groups(unsigned group) {
  if (group == GTLS_GROUP_SECP384R1MLKEM1024) {
    return {GTLS_GROUP_SECP384R1MLKEM1024, GTLS_GROUP_X25519};
  }
  return {};
}

bool contains(const unsigned char * p, size_t n, const Bytes & needle) {
  if (needle.empty() || n < needle.size()) {
    return false;
  }
  return std::search(p, p + n, needle.begin(), needle.end()) != p + n;
}

/**
 * RFC 8446 section 7.1's handshake secret for SHA-256 with no PSK, over
 * @p shared, computed here from HKDF alone rather than by the library's key
 * schedule: Extract(Derive-Secret(Extract(0, 0), "derived", ""), shared).
 */
Bytes handshake_secret_of(const Bytes & shared) {
  const unsigned char zero[32] = {0};
  unsigned char early[32], empty[32], derived[32], hs[32];
  EXPECT_EQ(gsec_hkdf_extract(GSEC_HKDF_SHA256, zero, 32, zero, 32, early), GSEC_OK);
  EXPECT_EQ(gsec_sha256(nullptr, 0, empty), GSEC_OK);
  /* HkdfLabel: length 32, "tls13 derived", the empty transcript's hash. */
  Bytes info = {0x00, 0x20, 13};
  const char * label = "tls13 derived";
  info.insert(info.end(), label, label + 13);
  info.push_back(32);
  info.insert(info.end(), empty, empty + 32);
  EXPECT_EQ(gsec_hkdf_expand(GSEC_HKDF_SHA256, early, 32, info.data(), info.size(), derived, 32), GSEC_OK);
  EXPECT_EQ(gsec_hkdf_extract(GSEC_HKDF_SHA256, derived, 32, shared.data(), shared.size(), hs), GSEC_OK);
  return Bytes(hs, hs + 32);
}

/** The connection, and the decapsulation key's own block while it has one, hold @p needle. */
bool conn_holds(const GTLS_Conn * c, const Bytes & needle) {
  return contains(reinterpret_cast<const unsigned char *>(c), sizeof(GTLS_Conn), needle) ||
         (c->mlkem_dk != nullptr && contains(c->mlkem_dk, c->mlkem_dk_len, needle));
}

/** The client's decapsulation key, which must be held. */
Bytes held_dk(const GTLS_Conn * c) {
  EXPECT_NE(c->mlkem_dk, nullptr);
  if (c->mlkem_dk == nullptr) return Bytes();
  return Bytes(c->mlkem_dk, c->mlkem_dk + c->mlkem_dk_len);
}

struct Share {
  unsigned group;
  Bytes kx;
};

/** The key_share entries and the supported_groups of a whole ClientHello. */
void read_hello(const Bytes & ch, std::vector<Share> * shares, std::vector<unsigned> * groups) {
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  GTLS_ClientHello h;
  ASSERT_EQ(gtls_msg_parse_client_hello(ch.data() + 4, ch.size() - 4, &lim, &h), GTLS_OK);
  const GTLS_Ext * ks = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_KEY_SHARE);
  ASSERT_NE(ks, nullptr);
  GTLS_ClientShare cs[GTLS_CH_SHARES_MAX];
  size_t n = 0;
  ASSERT_EQ(gtls_msg_parse_ch_key_shares(ks, cs, &n), GTLS_OK);
  shares->clear();
  for (size_t i = 0; i < n; i++) {
    shares->push_back(Share{cs[i].group, Bytes(cs[i].kx, cs[i].kx + cs[i].kx_len)});
  }
  const GTLS_Ext * sg = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_SUPPORTED_GROUPS);
  ASSERT_NE(sg, nullptr);
  uint16_t g[GTLS_CH_LIST_MAX];
  size_t gn = 0;
  ASSERT_EQ(gtls_msg_parse_ch_u16_list(sg, g, GTLS_CH_LIST_MAX, &gn), GTLS_OK);
  groups->assign(g, g + gn);
}

/** The first ClientHello a client with @p groups (none: the defaults) sends. */
Bytes first_hello(World & w, std::vector<GTLS_Group> groups = {}) {
  if (!groups.empty()) {
    w.cfg.groups = groups.data();
    w.cfg.group_count = groups.size();
  }
  w.build();
  EXPECT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  Bytes ch = w.out(GTLS_EPOCH_INITIAL);
  w.drain(GTLS_EPOCH_INITIAL);
  return ch;
}

std::vector<unsigned> groups_of(const std::vector<Share> & s) {
  std::vector<unsigned> out;
  for (const Share & e : s) out.push_back(e.group);
  return out;
}

/** A client's whole run against the simulated server in @p group, with @p tweak applied to its options. */
GTLS_Result run_against(GTLS_Group group, std::vector<GTLS_Group> client_groups,
    const std::function<void(SimOptions &)> & tweak, World * keep = nullptr,
    SimServer ** keep_server = nullptr, size_t chunk = 0) {
  World local;
  World & w = keep != nullptr ? *keep : local;
  if (!client_groups.empty()) {
    w.cfg.groups = client_groups.data();
    w.cfg.group_count = client_groups.size();
  }
  w.build();
  SimOptions o = w.server_options();
  o.group = group;
  if (tweak) tweak(o);
  SimServer * s = new SimServer(o);
  GTLS_Result r = w.run(*s, chunk);
  if (keep_server != nullptr) {
    *keep_server = s;
  } else {
    delete s;
  }
  return r;
}

/* ---- a client written here: its hybrid share, from a key pair it keeps */

struct HybridClient {
  unsigned group;
  Layout l;
  Bytes dk;
  Bytes ek;
  Bytes ecdh_priv;

  explicit HybridClient(unsigned g) : group(g), l(layout(g)), dk(l.dk), ek(l.ek) {
    EXPECT_EQ(g == GTLS_GROUP_SECP384R1MLKEM1024 ? gsec_mlkem1024_keygen(ek.data(), dk.data())
                                                 : gsec_mlkem768_keygen(ek.data(), dk.data()),
        GSEC_OK);
    /* client_share()'s private keys. */
    ecdh_priv = x() ? Bytes(32, 0x33) : Bytes(l.ecdh_secret, 0x21);
  }
  bool x() const { return group == GTLS_GROUP_X25519MLKEM768; }
  /** The client share, RFC 10024 section 4.1: ek || X25519, or point || ek. */
  Bytes share() const {
    Bytes e = client_share(l.curve);
    Bytes out = x() ? ek : e;
    const Bytes & tail = x() ? e : ek;
    out.insert(out.end(), tail.begin(), tail.end());
    return out;
  }
  /** The secret from the server's share, sections 4.2 and 4.3, in the RFC's order. */
  Bytes secret(const Bytes & server_share) const {
    EXPECT_EQ(server_share.size(), l.server);
    if (server_share.size() != l.server) return Bytes();
    Bytes ct = x() ? Bytes(server_share.begin(), server_share.begin() + l.ct)
                   : Bytes(server_share.begin() + l.ecdh_pub, server_share.end());
    Bytes pt = x() ? Bytes(server_share.begin() + l.ct, server_share.end())
                   : Bytes(server_share.begin(), server_share.begin() + l.ecdh_pub);
    Bytes kem(32), ecdh(l.ecdh_secret);
    EXPECT_EQ(group == GTLS_GROUP_SECP384R1MLKEM1024
                  ? gsec_mlkem1024_decaps(dk.data(), dk.size(), ct.data(), ct.size(), kem.data())
                  : gsec_mlkem768_decaps(dk.data(), dk.size(), ct.data(), ct.size(), kem.data()),
        GSEC_OK);
    if (x()) {
      EXPECT_EQ(gsec_x25519(ecdh_priv.data(), pt.data(), ecdh.data()), GSEC_OK);
    } else {
      EXPECT_EQ(pt[0], 4u);
      EXPECT_EQ(group == GTLS_GROUP_SECP384R1MLKEM1024
                    ? gsec_ecdh_p384(ecdh_priv.data(), pt.data() + 1, ecdh.data())
                    : gsec_ecdh_p256(ecdh_priv.data(), pt.data() + 1, ecdh.data()),
          GSEC_OK);
    }
    Bytes out = x() ? kem : ecdh;
    const Bytes & tail = x() ? ecdh : kem;
    out.insert(out.end(), tail.begin(), tail.end());
    return out;
  }
};

/**
 * The ServerHello (or HelloRetryRequest) a server sent at the initial epoch;
 * its key_exchange, which points into a copy that is gone on return, is
 * copied to @p kx.
 */
GTLS_ServerHello sent_server_hello(Srv & s, Bytes * kx = nullptr) {
  Bytes out = s.out(GTLS_EPOCH_INITIAL);
  GTLS_ServerHello sh;
  std::memset(&sh, 0, sizeof sh);
  EXPECT_GE(out.size(), 4u);
  if (out.size() < 4u) return sh;
  size_t n = 4 + ((static_cast<size_t>(out[1]) << 16) | (static_cast<size_t>(out[2]) << 8) | out[3]);
  EXPECT_LE(n, out.size());
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  EXPECT_EQ(gtls_msg_parse_server_hello(out.data() + 4, n - 4, &lim, &sh), GTLS_OK);
  if (kx != nullptr && sh.key_exchange != nullptr) {
    kx->assign(sh.key_exchange, sh.key_exchange + sh.key_exchange_len);
  }
  sh.key_exchange = nullptr;
  return sh;
}

/** A ClientHello offering @p groups, with a share for each of @p shares. */
HelloSpec hybrid_hello(std::vector<unsigned> groups, std::vector<std::pair<unsigned, Bytes>> shares) {
  HelloSpec h;
  h.suites = {0x1301}; /* SHA-256, which the schedule check below assumes */
  h.groups = std::move(groups);
  h.shares = std::move(shares);
  return h;
}

/** A server, with @p groups (none: the defaults), fed @p ch; the result of the feed. */
GTLS_Result serve(Srv & s, const Bytes & ch, std::vector<GTLS_Group> * groups = nullptr) {
  if (groups != nullptr) {
    s.cfg.groups = groups->data();
    s.cfg.group_count = groups->size();
  }
  GTLS_Result r = s.build();
  EXPECT_EQ(r, GTLS_OK);
  if (r != GTLS_OK) return r;
  r = s.hello(ch);
  EXPECT_SCRATCH_WIPED(s.conn);
  return r;
}

}  // namespace

/* ------------------------------------------------------------------ defaults */

TEST(HybridDefaults, AClientListsBothHybridsFirstAndSharesX25519MLKEM768ThenX25519) {
  World w;
  Bytes ch = first_hello(w);
  std::vector<Share> shares;
  std::vector<unsigned> groups;
  ASSERT_NO_FATAL_FAILURE(read_hello(ch, &shares, &groups));
  EXPECT_EQ(groups, (std::vector<unsigned>{0x11ec, 0x11eb, 0x001d, 0x0017, 0x0018}));
  ASSERT_EQ(shares.size(), 2u) << "a server without the hybrid needs no HelloRetryRequest";
  EXPECT_EQ(shares[0].group, 0x11ecu);
  EXPECT_EQ(shares[0].kx.size(), 1216u) << "1184 bytes of ML-KEM-768 key, then 32 of X25519";
  EXPECT_EQ(shares[1].group, 0x001du);
  EXPECT_EQ(shares[1].kx.size(), 32u);
  /* The choice named: the X25519 key of the hybrid is the X25519 share's
   * (RFC 9954 section 3.2 allows it within one hello). */
  EXPECT_EQ(Bytes(shares[0].kx.begin() + kEk, shares[0].kx.end()), shares[1].kx);
}

TEST(HybridDefaults, SecP384r1MLKEM1024IsInNoDefaultList) {
  /* The client's default hello does not name it (the test above pins the whole
   * list); a default server neither takes its share nor retries for it. */
  std::unique_ptr<Cred> cred = ed_cred();
  {
    HybridClient cl(0x11ed);
    Srv s(*cred);
    HelloSpec h = hybrid_hello({0x11ed}, {{0x11ed, cl.share()}});
    EXPECT_EQ(serve(s, h.build()), GTLS_ERR_NO_COMMON);
    EXPECT_EQ(s.alert(), GTLS_ALERT_HANDSHAKE_FAILURE);
  }
  {
    Srv s(*cred);
    HelloSpec h = hybrid_hello({0x11ed, GTLS_GROUP_X25519},
        {{GTLS_GROUP_X25519, client_share(GTLS_GROUP_X25519)}});
    ASSERT_EQ(serve(s, h.build()), GTLS_OK);
    GTLS_ServerHello sh = sent_server_hello(s);
    EXPECT_FALSE(sh.is_hrr);
    EXPECT_EQ(sh.group, static_cast<unsigned>(GTLS_GROUP_X25519));
  }
}

TEST(HybridDefaults, AContextWithoutTls13HasNoHybridAndRefusesOne) {
  World w;
  GTLS_ContextConfig cfg = w.cfg;
  cfg.trust = w.trust->store;
  cfg.versions = GTLS_VERSION_TLS12;
  GTLS_Context * ctx = nullptr;
  for (GTLS_Group g : {GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_SECP256R1MLKEM768,
           GTLS_GROUP_SECP384R1MLKEM1024}) {
    GTLS_Group list[2] = {GTLS_GROUP_X25519, g};
    cfg.groups = list;
    cfg.group_count = 2;
    EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_INVALID) << g;
    EXPECT_EQ(ctx, nullptr);
  }
  cfg.groups = nullptr;
  cfg.group_count = 0;
  ASSERT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_OK);
  EXPECT_EQ(ctx->group_count, 3u);
  EXPECT_EQ(ctx->groups[0], GTLS_GROUP_X25519);
  EXPECT_EQ(ctx->groups[1], GTLS_GROUP_SECP256R1);
  EXPECT_EQ(ctx->groups[2], GTLS_GROUP_SECP384R1);
  gtls_context_free(ctx);
}

TEST(HybridDefaults, AListOfEveryGroupIsTakenAndASeventhOrARepeatIsRefused) {
  World w;
  GTLS_ContextConfig cfg = w.cfg;
  cfg.trust = w.trust->store;
  GTLS_Context * ctx = nullptr;
  GTLS_Group six[6] = {GTLS_GROUP_SECP384R1, GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_X25519,
      GTLS_GROUP_SECP256R1MLKEM768, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1MLKEM1024};
  cfg.groups = six;
  cfg.group_count = 6;
  ASSERT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_OK);
  EXPECT_EQ(ctx->group_count, 6u);
  gtls_context_free(ctx);
  ctx = nullptr;
  GTLS_Group seven[7] = {GTLS_GROUP_SECP384R1, GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_X25519,
      GTLS_GROUP_SECP256R1MLKEM768, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1MLKEM1024,
      GTLS_GROUP_X25519};
  cfg.groups = seven;
  cfg.group_count = 7;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_INVALID);
  GTLS_Group twice[2] = {GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_X25519MLKEM768};
  cfg.groups = twice;
  cfg.group_count = 2;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_INVALID);
  GTLS_Group mlkem1024 = static_cast<GTLS_Group>(0x0202);
  cfg.groups = &mlkem1024;
  cfg.group_count = 1;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_INVALID) << "pure ML-KEM-1024 is not built";
  EXPECT_EQ(ctx, nullptr);
}

/* --------------------------------------------------- a client's share policy */

TEST(HybridClientShares, AnExplicitListIsHonoredAsGiven) {
  struct Case {
    std::vector<GTLS_Group> list;
    std::vector<unsigned> shares;
    std::vector<size_t> sizes;
  };
  const Case cases[] = {
      {{GTLS_GROUP_X25519}, {0x001d}, {32}},
      {{GTLS_GROUP_X25519MLKEM768}, {0x11ec}, {1216}},
      {{GTLS_GROUP_SECP256R1MLKEM768}, {0x11eb}, {1249}},
      {{GTLS_GROUP_SECP256R1, GTLS_GROUP_X25519MLKEM768}, {0x0017}, {65}},
      {{GTLS_GROUP_SECP256R1MLKEM768, GTLS_GROUP_SECP256R1}, {0x11eb, 0x0017}, {1249, 65}},
      {{GTLS_GROUP_SECP256R1MLKEM768, GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_SECP384R1},
          {0x11eb, 0x0018}, {1249, 97}},
      {{GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_SECP256R1MLKEM768}, {0x11ec}, {1216}},
      {{GTLS_GROUP_SECP384R1MLKEM1024}, {0x11ed}, {1665}},
      {{GTLS_GROUP_SECP384R1MLKEM1024, GTLS_GROUP_X25519}, {0x11ed, 0x001d}, {1665, 32}},
      {{GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_SECP384R1MLKEM1024, GTLS_GROUP_SECP384R1},
          {0x11ec, 0x0018}, {1216, 97}},
  };
  for (const Case & c : cases) {
    World w;
    Bytes ch = first_hello(w, c.list);
    std::vector<Share> shares;
    std::vector<unsigned> groups;
    ASSERT_NO_FATAL_FAILURE(read_hello(ch, &shares, &groups));
    std::vector<unsigned> want_groups(c.list.begin(), c.list.end());
    EXPECT_EQ(groups, want_groups) << "supported_groups is the list, in its order";
    EXPECT_EQ(groups_of(shares), c.shares);
    for (size_t i = 0; i < shares.size() && i < c.sizes.size(); i++) {
      EXPECT_EQ(shares[i].kx.size(), c.sizes[i]) << i;
    }
  }
}

TEST(HybridClientShares, SecP256r1MLKEM768IsThePointThenTheKeyAndSharesItsP256Key) {
  World w;
  Bytes ch = first_hello(w, {GTLS_GROUP_SECP256R1MLKEM768, GTLS_GROUP_SECP256R1});
  std::vector<Share> shares;
  std::vector<unsigned> groups;
  ASSERT_NO_FATAL_FAILURE(read_hello(ch, &shares, &groups));
  ASSERT_EQ(shares.size(), 2u);
  EXPECT_EQ(shares[0].kx[0], 4u) << "an uncompressed P-256 point first";
  EXPECT_EQ(Bytes(shares[0].kx.begin(), shares[0].kx.begin() + 65), shares[1].kx);
}

TEST(HybridClientShares, SecP384r1MLKEM1024IsThePointThenTheKeyAndSharesItsP384Key) {
  World w;
  Bytes ch = first_hello(w, {GTLS_GROUP_SECP384R1MLKEM1024, GTLS_GROUP_SECP384R1});
  std::vector<Share> shares;
  std::vector<unsigned> groups;
  ASSERT_NO_FATAL_FAILURE(read_hello(ch, &shares, &groups));
  ASSERT_EQ(shares.size(), 2u);
  ASSERT_EQ(shares[0].kx.size(), 1665u) << "97 bytes of point, then 1568 of ML-KEM-1024 key";
  EXPECT_EQ(shares[0].kx[0], 4u) << "an uncompressed P-384 point first";
  EXPECT_EQ(Bytes(shares[0].kx.begin(), shares[0].kx.begin() + 97), shares[1].kx);
}

/* ----------------------------------------------- the client, each group */

TEST(HybridClientShares, TwoHybridSharesInOneHelloAreRefused) {
  /* One decapsulation key is kept, so one hybrid share is made. The share
   * rule never asks for two; this is the guard should it ever be changed to. */
  World w;
  w.build();
  const GTLS_Group two[2] = {GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_SECP256R1MLKEM768};
  std::vector<GTLS_KeyShare> shares(2);
  EXPECT_EQ(gtls_conn_gen_shares(w.conn, two, 2, shares.data()), GTLS_ERR_INVALID);
  EXPECT_EQ(w.conn->mlkem_dk, nullptr);
  EXPECT_TRUE(gtls_conn_secrets_are_wiped(w.conn));
  /* The control: a hybrid and an ECDH group are two shares. */
  const GTLS_Group mixed[2] = {GTLS_GROUP_SECP256R1MLKEM768, GTLS_GROUP_X25519};
  EXPECT_EQ(gtls_conn_gen_shares(w.conn, mixed, 2, shares.data()), GTLS_OK);
  EXPECT_EQ(shares[0].pub_len, 1249u);
  EXPECT_EQ(shares[1].pub_len, 32u);
}

TEST(HybridClient, EachGroupCompletesAgainstAServerWrittenFromTheRfc) {
  for (const Layout & L : kHybrids) {
    const GTLS_Group g = L.group;
    for (size_t chunk : {size_t(0), size_t(1), size_t(100)}) {
      World w;
      std::vector<GTLS_Group> list;
      if (g != GTLS_GROUP_X25519MLKEM768) list = {g};
      SimServer * s = nullptr;
      ASSERT_EQ(run_against(g, list, nullptr, &w, &s, chunk), GTLS_OK) << g << " chunk " << chunk;
      std::unique_ptr<SimServer> owned(s);
      EXPECT_EQ(gtls_conn_group(w.conn), g);
      EXPECT_FALSE(gtls_conn_retried(w.conn));
      EXPECT_TRUE(gtls_conn_is_connected(w.conn));
    }
  }
}

TEST(HybridClient, AServerThatConcatenatesInTheOtherOrderIsNotAgreedWith) {
  /* The control for the test above: with the secret's halves swapped the
   * handshake secrets differ, so the server's Finished cannot verify. */
  for (const Layout & L : kHybrids) {
    const GTLS_Group g = L.group;
    World w;
    std::vector<GTLS_Group> list = {g};
    EXPECT_EQ(run_against(g, list, [](SimOptions & o) { o.hybrid_swap = true; }, &w),
        GTLS_ERR_FINISHED) << g;
    EXPECT_EQ(gtls_conn_alert(w.conn), GTLS_ALERT_DECRYPT_ERROR);
  }
}

TEST(HybridClient, AServerThatDisagreesOnlyInTheSecondHalfIsNotAgreedWith) {
  /* The control for a key schedule that reads less than the whole 64 bytes:
   * the parts agree up to the last byte of the second one. */
  for (const Layout & L : kHybrids) {
    const GTLS_Group g = L.group;
    World w;
    std::vector<GTLS_Group> list = {g};
    EXPECT_EQ(run_against(g, list, [](SimOptions & o) { o.hybrid_tail_flip = true; }, &w),
        GTLS_ERR_FINISHED) << g;
    EXPECT_EQ(gtls_conn_alert(w.conn), GTLS_ALERT_DECRYPT_ERROR) << g;
  }
}

TEST(HybridClient, EachWrongServerShareLengthIsIllegalParameter) {
  struct Case {
    GTLS_Group g;
    size_t len;
  };
  const Case cases[] = {{GTLS_GROUP_X25519MLKEM768, 1119}, {GTLS_GROUP_X25519MLKEM768, 1121},
      {GTLS_GROUP_X25519MLKEM768, 1088}, {GTLS_GROUP_X25519MLKEM768, 32},
      {GTLS_GROUP_X25519MLKEM768, 1}, {GTLS_GROUP_X25519MLKEM768, 1216},
      {GTLS_GROUP_SECP256R1MLKEM768, 1152}, {GTLS_GROUP_SECP256R1MLKEM768, 1154},
      {GTLS_GROUP_SECP256R1MLKEM768, 1120}, {GTLS_GROUP_SECP256R1MLKEM768, 65},
      {GTLS_GROUP_SECP384R1MLKEM1024, 1664}, {GTLS_GROUP_SECP384R1MLKEM1024, 1666},
      {GTLS_GROUP_SECP384R1MLKEM1024, 1568}, {GTLS_GROUP_SECP384R1MLKEM1024, 97},
      {GTLS_GROUP_SECP384R1MLKEM1024, 1153}};
  for (const Case & c : cases) {
    World w;
    std::vector<GTLS_Group> list = {c.g};
    const size_t len = c.len;
    GTLS_Result r = run_against(c.g, list, [len](SimOptions & o) {
      o.mut_share = [len](Bytes & pub) { pub.resize(len, 0x5a); };
    }, &w);
    EXPECT_EQ(r, GTLS_ERR_PROTOCOL) << c.g << " " << c.len;
    EXPECT_EQ(gtls_conn_alert(w.conn), GTLS_ALERT_ILLEGAL_PARAMETER) << c.g << " " << c.len
        << ": a ciphertext of the wrong length is the client's check (RFC 10024 section 4.2)";
    EXPECT_TRUE(gtls_conn_secrets_are_wiped(w.conn));
  }
}

TEST(HybridClient, AnEcdhPartTheCurveRefusesIsIllegalParameter) {
  struct Case {
    const char * what;
    GTLS_Group g;
    std::function<void(Bytes &)> mut;
  };
  const Case cases[] = {
      {"X25519 part all zero", GTLS_GROUP_X25519MLKEM768,
          [](Bytes & p) { std::fill(p.begin() + kCt, p.end(), 0); }},
      {"P-256 point off the curve", GTLS_GROUP_SECP256R1MLKEM768, [](Bytes & p) { p[64] ^= 1; }},
      {"P-256 point compressed form byte", GTLS_GROUP_SECP256R1MLKEM768, [](Bytes & p) { p[0] = 2; }},
      /* 0x04 then zeros: the uncompressed form, so it passes the form check
       * and reaches the curve check, which (0, 0) fails. */
      {"P-256 point uncompressed (0, 0)", GTLS_GROUP_SECP256R1MLKEM768,
          [](Bytes & p) { std::fill(p.begin() + 1, p.begin() + 65, 0); p[0] = 4; }},
      {"P-384 point off the curve", GTLS_GROUP_SECP384R1MLKEM1024, [](Bytes & p) { p[96] ^= 1; }},
      {"P-384 point compressed form byte", GTLS_GROUP_SECP384R1MLKEM1024, [](Bytes & p) { p[0] = 2; }},
      {"P-384 point uncompressed (0, 0)", GTLS_GROUP_SECP384R1MLKEM1024,
          [](Bytes & p) { std::fill(p.begin() + 1, p.begin() + 97, 0); p[0] = 4; }},
  };
  for (const Case & c : cases) {
    World w;
    std::vector<GTLS_Group> list = {c.g};
    auto mut = c.mut;
    GTLS_Result r = run_against(c.g, list, [mut](SimOptions & o) { o.mut_share = mut; }, &w);
    EXPECT_EQ(r, GTLS_ERR_PROTOCOL) << c.what;
    EXPECT_EQ(gtls_conn_alert(w.conn), GTLS_ALERT_ILLEGAL_PARAMETER) << c.what;
  }
}

TEST(HybridClient, ACiphertextThatDoesNotDecryptFailsAtTheFinishedNotAtTheShare) {
  /* FIPS 203's implicit rejection: decapsulation succeeds with a key the
   * server does not hold, so nothing tells the server whether the ciphertext
   * was well formed; the handshake then fails as any key mismatch does. */
  for (const Layout & L : kHybrids) {
    const GTLS_Group g = L.group;
    World w;
    std::vector<GTLS_Group> list = {g};
    const size_t at = ek_at(g) + 10;  /* inside the ciphertext */
    SimServer * sp = nullptr;
    GTLS_Result r = run_against(g, list, [at](SimOptions & o) {
      o.mut_share = [at](Bytes & p) { p[at] ^= 0x40; };
    }, &w, &sp);
    std::unique_ptr<SimServer> s(sp);
    EXPECT_EQ(r, GTLS_ERR_FINISHED) << g;
    EXPECT_EQ(gtls_conn_alert(w.conn), GTLS_ALERT_DECRYPT_ERROR) << g;
    /* and the failure there leaves nothing of the exchange behind */
    EXPECT_TRUE(gtls_conn_secrets_are_wiped(w.conn)) << g;
    EXPECT_SCRATCH_WIPED(w.conn);
    EXPECT_EQ(w.conn->mlkem_dk, nullptr) << g;
    EXPECT_FALSE(conn_holds(w.conn, s->ecdh_ss)) << g;
    EXPECT_FALSE(conn_holds(w.conn, s->kem_ss)) << g;
  }
}

TEST(HybridClient, ADecapsulationThatFailsIsInternalError) {
  /* The only decapsulation failure left once the lengths are right is a
   * decapsulation key whose stored hash is not its encapsulation key's
   * (FIPS 203 section 7.3), which only a fault in this end can make. */
  for (const Layout & L : kHybrids) {
    const GTLS_Group g = L.group;
    World w;
    std::vector<GTLS_Group> list = {g};
    w.cfg.groups = list.data();
    w.cfg.group_count = list.size();
    w.build();
    SimOptions o = w.server_options();
    o.group = g;
    SimServer s(o);
    ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
    Bytes ch = w.out(GTLS_EPOCH_INITIAL);
    w.drain(GTLS_EPOCH_INITIAL);
    s.accept_hello(ch);
    ASSERT_NE(w.conn->mlkem_dk, nullptr);
    w.conn->mlkem_dk[L.dk - 64] ^= 1; /* H(ek), the hash check's input */
    EXPECT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.sh_msg), GTLS_ERR_INTERNAL) << g;
    EXPECT_EQ(gtls_conn_alert(w.conn), GTLS_ALERT_INTERNAL_ERROR) << g;
    EXPECT_TRUE(gtls_conn_secrets_are_wiped(w.conn));
  }
}

TEST(HybridClient, AServerHelloInAGroupNotSharedIsIllegalParameter) {
  /* The default client shared X25519MLKEM768 and X25519; SecP256r1MLKEM768 it listed only. */
  World w;
  GTLS_Result r = run_against(GTLS_GROUP_SECP256R1MLKEM768, {}, [](SimOptions & o) {
    o.mut_sh = [](Bytes & m) {
      /* The key_share's group, in the sim's extension block: find 0x0033 and rename. */
      for (size_t i = 0; i + 6 < m.size(); i++) {
        if (m[i] == 0x00 && m[i + 1] == 0x33 && m[i + 4] == 0x11 && m[i + 5] == 0xec) {
          m[i + 4] = 0x11;
          m[i + 5] = 0xeb;
          return;
        }
      }
    };
    o.group = GTLS_GROUP_X25519MLKEM768;
  }, &w);
  EXPECT_EQ(r, GTLS_ERR_PROTOCOL);
  EXPECT_EQ(gtls_conn_alert(w.conn), GTLS_ALERT_ILLEGAL_PARAMETER);
}

/* ------------------------------------------- HelloRetryRequest, the client */

TEST(HybridClientRetry, ARetryForAGroupAlreadySharedIsIllegal) {
  for (GTLS_Group g : {GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_X25519}) {
    World w;
    GTLS_Result r = run_against(GTLS_GROUP_X25519, {}, [g](SimOptions & o) {
      o.hrr = true;
      o.hrr_group = g;
    }, &w);
    EXPECT_EQ(r, GTLS_ERR_PROTOCOL) << g << ": RFC 8446 section 4.2.8";
    EXPECT_EQ(gtls_conn_alert(w.conn), GTLS_ALERT_ILLEGAL_PARAMETER) << g;
  }
}

TEST(HybridClientRetry, OutOfAHybridIntoAnEcdhGroup) {
  World w;
  w.build();
  SimOptions o = w.server_options();
  o.hrr = true;
  o.hrr_group = GTLS_GROUP_SECP256R1;
  SimServer s(o);
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  Bytes dk = held_dk(w.conn);
  Bytes ch = w.out(GTLS_EPOCH_INITIAL);
  w.drain(GTLS_EPOCH_INITIAL);
  s.accept_hello(ch);
  ASSERT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.hrr_msg), GTLS_OK);
  EXPECT_FALSE(conn_holds(w.conn, dk)) << "the decapsulation key went with the hybrid share";
  Bytes ch2 = w.out(GTLS_EPOCH_INITIAL);
  std::vector<Share> shares;
  std::vector<unsigned> groups;
  ASSERT_NO_FATAL_FAILURE(read_hello(ch2, &shares, &groups));
  EXPECT_EQ(groups_of(shares), std::vector<unsigned>{0x0017}) << "one share, for the group asked for";
  w.drain(GTLS_EPOCH_INITIAL);
  s.accept_hello(ch2);
  ASSERT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.sh_msg), GTLS_OK);
  for (const Bytes * m : {&s.ee_wire, &s.cert_msg, &s.cv_msg, &s.fin_msg}) {
    ASSERT_EQ(w.feed(GTLS_EPOCH_HANDSHAKE, *m), GTLS_OK);
  }
  EXPECT_EQ(gtls_conn_group(w.conn), GTLS_GROUP_SECP256R1);
  EXPECT_TRUE(gtls_conn_retried(w.conn));
}

TEST(HybridClientRetry, IntoEachHybrid) {
  struct Case {
    std::vector<GTLS_Group> list;
    GTLS_Group into;
    size_t size;
  };
  const Case cases[] = {
      {{}, GTLS_GROUP_SECP256R1MLKEM768, 1249},
      {{GTLS_GROUP_X25519, GTLS_GROUP_X25519MLKEM768}, GTLS_GROUP_X25519MLKEM768, 1216},
      {{GTLS_GROUP_X25519, GTLS_GROUP_SECP384R1MLKEM1024}, GTLS_GROUP_SECP384R1MLKEM1024, 1665},
      /* From an ML-KEM-768 key to the longer ML-KEM-1024 one, and back. */
      {{GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_SECP384R1MLKEM1024}, GTLS_GROUP_SECP384R1MLKEM1024, 1665},
      {{GTLS_GROUP_SECP384R1MLKEM1024, GTLS_GROUP_X25519MLKEM768}, GTLS_GROUP_X25519MLKEM768, 1216},
  };
  for (const Case & c : cases) {
    World w;
    if (!c.list.empty()) {
      w.cfg.groups = c.list.data();
      w.cfg.group_count = c.list.size();
    }
    w.build();
    SimOptions o = w.server_options();
    o.hrr = true;
    o.hrr_group = c.into;
    SimServer s(o);
    ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
    Bytes ch = w.out(GTLS_EPOCH_INITIAL);
    w.drain(GTLS_EPOCH_INITIAL);
    s.accept_hello(ch);
    ASSERT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.hrr_msg), GTLS_OK) << c.into;
    Bytes ch2 = w.out(GTLS_EPOCH_INITIAL);
    std::vector<Share> shares;
    std::vector<unsigned> groups;
    ASSERT_NO_FATAL_FAILURE(read_hello(ch2, &shares, &groups));
    ASSERT_EQ(shares.size(), 1u);
    EXPECT_EQ(shares[0].group, static_cast<unsigned>(c.into));
    EXPECT_EQ(shares[0].kx.size(), c.size);
    /* A retry that names a group gets a fresh key pair (RFC 9954
     * section 2): the second hello's encapsulation key is not the first's. */
    std::vector<Share> first;
    ASSERT_NO_FATAL_FAILURE(read_hello(ch, &first, &groups));
    for (const Share & f : first) {
      if (f.group != 0x11ec) continue;
      Bytes ek1(f.kx.begin(), f.kx.begin() + kEk);
      const size_t at = ek_at(c.into);
      Bytes ek2(shares[0].kx.begin() + at, shares[0].kx.begin() + at + kEk);
      EXPECT_NE(ek1, ek2) << c.into;
    }
    w.drain(GTLS_EPOCH_INITIAL);
    s.accept_hello(ch2);
    ASSERT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.sh_msg), GTLS_OK) << c.into;
    for (const Bytes * m : {&s.ee_wire, &s.cert_msg, &s.cv_msg, &s.fin_msg}) {
      ASSERT_EQ(w.feed(GTLS_EPOCH_HANDSHAKE, *m), GTLS_OK) << c.into;
    }
    EXPECT_EQ(gtls_conn_group(w.conn), c.into);
    EXPECT_TRUE(gtls_conn_retried(w.conn));
  }
}

TEST(HybridClientRetry, ACookieOnlyRetryResendsTheSameShares) {
  /* RFC 8446 section 4.1.2: a HelloRetryRequest that names no group leaves
   * the key_share as it was, so the second ClientHello carries the same
   * encapsulation key and the client keeps the decapsulation key for it. */
  World w;
  w.build();
  SimOptions o = w.server_options();
  o.hrr = true;
  o.hrr_group = GTLS_GROUP_NONE;
  o.cookie = {0x01, 0x02, 0x03};
  o.group = GTLS_GROUP_X25519;
  SimServer s(o);
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  Bytes dk = held_dk(w.conn);
  Bytes ch = w.out(GTLS_EPOCH_INITIAL);
  w.drain(GTLS_EPOCH_INITIAL);
  s.accept_hello(ch);
  ASSERT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.hrr_msg), GTLS_OK);
  EXPECT_EQ(held_dk(w.conn), dk) << "kept for the share sent again";
  Bytes ch2 = w.out(GTLS_EPOCH_INITIAL);
  std::vector<Share> one, two;
  std::vector<unsigned> groups;
  ASSERT_NO_FATAL_FAILURE(read_hello(ch, &one, &groups));
  ASSERT_NO_FATAL_FAILURE(read_hello(ch2, &two, &groups));
  ASSERT_EQ(groups_of(two), (std::vector<unsigned>{0x11ec, 0x001d}));
  ASSERT_EQ(one.size(), two.size());
  for (size_t i = 0; i < one.size(); i++) {
    EXPECT_EQ(one[i].kx, two[i].kx) << "share " << i << ": the same encapsulation and X25519 keys";
  }
  w.drain(GTLS_EPOCH_INITIAL);
  s.accept_hello(ch2);
  ASSERT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.sh_msg), GTLS_OK);
  EXPECT_EQ(w.conn->mlkem_dk, nullptr);
  EXPECT_FALSE(conn_holds(w.conn, dk));
  for (const Bytes * m : {&s.ee_wire, &s.cert_msg, &s.cv_msg, &s.fin_msg}) {
    ASSERT_EQ(w.feed(GTLS_EPOCH_HANDSHAKE, *m), GTLS_OK);
  }
  EXPECT_EQ(gtls_conn_group(w.conn), GTLS_GROUP_X25519);
  EXPECT_TRUE(gtls_conn_retried(w.conn));
}

/* ------------------------------------------------------- the client's wipes */

TEST(HybridClientWipe, TheKeyAndBothPartsOfTheSecretAreGoneOnceTheServerHelloIsRead) {
  for (const Layout & L : kHybrids) {
    const GTLS_Group g = L.group;
    World w;
    std::vector<GTLS_Group> list = {g};
    w.cfg.groups = list.data();
    w.cfg.group_count = list.size();
    w.build();
    SimOptions o = w.server_options();
    o.group = g;
    SimServer s(o);
    ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
    Bytes dk = held_dk(w.conn);
    EXPECT_TRUE(conn_holds(w.conn, dk)) << "held while it is needed";
    Bytes ch = w.out(GTLS_EPOCH_INITIAL);
    w.drain(GTLS_EPOCH_INITIAL);
    s.accept_hello(ch);
    ASSERT_EQ(s.kem_ss.size(), 32u);
    ASSERT_EQ(s.ecdh_ss.size(), L.ecdh_secret);
    ASSERT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.sh_msg), GTLS_OK);
    EXPECT_SCRATCH_WIPED(w.conn);
    EXPECT_EQ(w.conn->mlkem_dk, nullptr) << g << ": freed with the share";
    EXPECT_FALSE(conn_holds(w.conn, dk)) << g;
    EXPECT_FALSE(conn_holds(w.conn, s.kem_ss)) << g << ": the ML-KEM part";
    EXPECT_FALSE(conn_holds(w.conn, s.ecdh_ss)) << g << ": the ECDH part";
  }
}

TEST(HybridClientWipe, EveryFailureAtTheShareLeavesNothing) {
  /* A share of the wrong length, an ECDH part the curve refuses, and a
   * decapsulation that fails once the ECDH part has been computed, so that
   * half of the secret already exists when the handshake fails. */
  enum Kind { kShort, kBadEcdh, kDecapsAfterEcdh };
  for (const Layout & L : kHybrids) {
    const GTLS_Group g = L.group;
    const bool x = g == GTLS_GROUP_X25519MLKEM768;
    for (Kind kind : {kShort, kBadEcdh, kDecapsAfterEcdh}) {
      World w;
      std::vector<GTLS_Group> list = {g};
      w.cfg.groups = list.data();
      w.cfg.group_count = list.size();
      w.build();
      SimOptions o = w.server_options();
      o.group = g;
      if (kind == kShort) {
        o.mut_share = [](Bytes & p) { p.pop_back(); };
      } else if (kind == kBadEcdh) {
        const size_t point_end = L.ecdh_pub;
        o.mut_share = [x, point_end](Bytes & p) {
          if (x) {
            std::fill(p.begin() + kCt, p.end(), 0);
          } else {
            p[point_end - 1] ^= 1;
          }
        };
      }
      SimServer s(o);
      ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
      Bytes dk = held_dk(w.conn);
      Bytes ch = w.out(GTLS_EPOCH_INITIAL);
      w.drain(GTLS_EPOCH_INITIAL);
      s.accept_hello(ch);
      if (kind == kDecapsAfterEcdh) {
        w.conn->mlkem_dk[L.dk - 64] ^= 1;
        dk = held_dk(w.conn);
      }
      const GTLS_Result want = kind == kDecapsAfterEcdh ? GTLS_ERR_INTERNAL : GTLS_ERR_PROTOCOL;
      EXPECT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.sh_msg), want) << g << " " << kind;
      EXPECT_TRUE(gtls_conn_secrets_are_wiped(w.conn)) << g << " " << kind;
      EXPECT_SCRATCH_WIPED(w.conn);
      EXPECT_EQ(w.conn->mlkem_dk, nullptr) << g << " " << kind;
      EXPECT_FALSE(conn_holds(w.conn, dk)) << g << " " << kind;
      EXPECT_FALSE(conn_holds(w.conn, s.kem_ss)) << g << " " << kind;
      if (kind == kDecapsAfterEcdh) {
        ASSERT_EQ(s.ecdh_ss.size(), L.ecdh_secret);
        EXPECT_FALSE(conn_holds(w.conn, s.ecdh_ss)) << g << ": the half that existed";
      }
    }
  }
}

TEST(HybridClientWipe, ADefaultClientAnsweredInAClassicalGroupDropsTheKey) {
  /* The default client sent X25519MLKEM768 and X25519; a server that takes
   * X25519 never uses the decapsulation key, which goes with the ServerHello. */
  World w;
  w.build();
  SimOptions o = w.server_options();
  o.group = GTLS_GROUP_X25519;
  SimServer s(o);
  ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
  Bytes dk = held_dk(w.conn);
  Bytes ch = w.out(GTLS_EPOCH_INITIAL);
  w.drain(GTLS_EPOCH_INITIAL);
  s.accept_hello(ch);
  ASSERT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.sh_msg), GTLS_OK);
  EXPECT_EQ(gtls_conn_group(w.conn), GTLS_GROUP_X25519);
  EXPECT_EQ(w.conn->mlkem_dk, nullptr);
  EXPECT_FALSE(conn_holds(w.conn, dk));
}

TEST(HybridClientWipe, NoPartOfTheSecretOrTheKeyReachesAFreedBlock) {
  for (const Layout & L : kHybrids) {
    const GTLS_Group g = L.group;
    TestAlloc alloc;
    std::vector<Bytes> needles;
    int found = 0;
    {
      World w;
      w.allocator = &alloc.a;
      std::vector<GTLS_Group> list = {g};
      w.cfg.groups = list.data();
      w.cfg.group_count = list.size();
      w.build();
      SimOptions o = w.server_options();
      o.group = g;
      SimServer s(o);
      ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
      needles.push_back(held_dk(w.conn));
      /* The key's own block must be zero from end to end: a wipe that stopped
       * short would leave no whole needle to find. */
      alloc.expect_zero(w.conn->mlkem_dk);
      /* Watched from here: the key's own block is freed at the ServerHello. */
      alloc.on_free = [&](const unsigned char * p, size_t n) {
        for (const Bytes & b : needles) {
          if (contains(p, n, b)) found++;
        }
      };
      Bytes ch = w.out(GTLS_EPOCH_INITIAL);
      w.drain(GTLS_EPOCH_INITIAL);
      s.accept_hello(ch);
      needles.push_back(s.kem_ss);
      needles.push_back(s.ecdh_ss);
      ASSERT_EQ(w.feed(GTLS_EPOCH_INITIAL, s.sh_msg), GTLS_OK);
    }
    EXPECT_EQ(found, 0) << g;
    EXPECT_EQ(alloc.zero_seen, 1) << g << ": the key's block was freed";
    EXPECT_EQ(alloc.zero_dirty, 0) << g << ": part of the key was in its block when it was freed";
    EXPECT_EQ(alloc.live, 0);
  }
}

/* ------------------------------------------ the decapsulation key's block */

TEST(HybridDecapsulationKey, OnlyAClientThatSharesAHybridAllocatesOne) {
  /* 2400 or 3168 bytes a connection does not carry unless it needs them. */
  {
    TestAlloc alloc;
    alloc.fail_size = GSEC_MLKEM768_DK_LEN;
    World w;
    w.allocator = &alloc.a;
    std::vector<GTLS_Group> list = {GTLS_GROUP_X25519, GTLS_GROUP_X25519MLKEM768};
    w.cfg.groups = list.data();
    w.cfg.group_count = list.size();
    w.build();
    ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
    EXPECT_EQ(w.conn->mlkem_dk, nullptr);
    EXPECT_EQ(alloc.fail_size_hits, 0) << "a client that shares no hybrid";
  }
  for (const Layout & L : kHybrids) {
    const unsigned g = L.group;
    TestAlloc alloc;
    alloc.fail_size = L.dk;
    std::unique_ptr<Cred> cred = ed_cred();
    Srv s(*cred);
    s.allocator = &alloc.a;
    HybridClient cl(g);
    HelloSpec h = hybrid_hello({g, GTLS_GROUP_X25519}, {{g, cl.share()}});
    std::vector<GTLS_Group> list = server_groups(g);
    ASSERT_EQ(serve(s, h.build(), list.empty() ? nullptr : &list), GTLS_OK) << g;
    EXPECT_EQ(gtls_conn_group(s.conn), static_cast<GTLS_Group>(g));
    EXPECT_EQ(s.conn->mlkem_dk, nullptr);
    EXPECT_EQ(alloc.fail_size_hits, 0) << g << ": a server, in a hybrid";
  }
}

TEST(HybridDecapsulationKey, AClientThatCannotAllocateItFailsWithOom) {
  for (const Layout & L : kHybrids) {
    TestAlloc alloc;
    alloc.fail_size = L.dk;
    {
      World w;
      w.allocator = &alloc.a;
      GTLS_Group list[1] = {L.group};
      w.cfg.groups = list;
      w.cfg.group_count = 1;
      w.build();
      EXPECT_EQ(gtls_conn_start(w.conn), GTLS_ERR_OOM) << L.group;
      EXPECT_EQ(alloc.fail_size_hits, 1) << L.group;
      EXPECT_EQ(w.conn->mlkem_dk, nullptr);
      EXPECT_TRUE(gtls_conn_secrets_are_wiped(w.conn));
    }
    EXPECT_EQ(alloc.live, 0) << L.group;
  }
}

TEST(HybridDecapsulationKey, AClientFreedWhileHoldingItLeavesNothing) {
  TestAlloc alloc;
  Bytes dk;
  int found = 0;
  {
    World w;
    w.allocator = &alloc.a;
    w.build();
    ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
    dk = held_dk(w.conn);
    alloc.on_free = [&](const unsigned char * p, size_t n) {
      if (contains(p, n, dk)) found++;
    };
  }
  EXPECT_EQ(found, 0);
  EXPECT_EQ(alloc.live, 0) << "the key's block is freed with the connection";
}

TEST(HybridDecapsulationKey, AClientThatFailsBeforeTheServerHelloFreesIt) {
  /* A failure that is not at the share: the ServerHello does not parse. */
  TestAlloc alloc;
  {
    World w;
    w.allocator = &alloc.a;
    w.build();
    ASSERT_EQ(gtls_conn_start(w.conn), GTLS_OK);
    Bytes dk = held_dk(w.conn);
    void * block = w.conn->mlkem_dk;
    ASSERT_EQ(alloc.blocks.count(block), 1u);
    w.drain(GTLS_EPOCH_INITIAL);
    Bytes junk = {0x02, 0x00, 0x00, 0x02, 0x03, 0x03};
    EXPECT_NE(w.feed(GTLS_EPOCH_INITIAL, junk), GTLS_OK);
    EXPECT_EQ(w.conn->mlkem_dk, nullptr);
    EXPECT_FALSE(conn_holds(w.conn, dk));
    EXPECT_TRUE(gtls_conn_secrets_are_wiped(w.conn));
    auto it = alloc.blocks.find(block);
    EXPECT_TRUE(it == alloc.blocks.end() || it->second != GSEC_MLKEM768_DK_LEN)
        << "its block is released at the failure";
  }
  EXPECT_EQ(alloc.live, 0);
}

/* ------------------------------------------------ the server, each group */

TEST(HybridServer, EachGroupsShareAndSecretAreTheRfcsLayout) {
  for (const Layout & L : kHybrids) {
    const unsigned g = L.group;
    std::unique_ptr<Cred> cred = ed_cred();
    Srv s(*cred);
    HybridClient cl(g);
    HelloSpec h = hybrid_hello({g, GTLS_GROUP_X25519}, {{g, cl.share()}});
    std::vector<GTLS_Group> list = server_groups(g);
    ASSERT_EQ(serve(s, h.build(), list.empty() ? nullptr : &list), GTLS_OK) << g;
    Bytes kx;
    GTLS_ServerHello sh = sent_server_hello(s, &kx);
    EXPECT_FALSE(sh.is_hrr);
    EXPECT_EQ(sh.group, g);
    EXPECT_EQ(gtls_conn_group(s.conn), static_cast<GTLS_Group>(g));
    EXPECT_EQ(kx.size(), L.server);
    Bytes shared = cl.secret(kx);
    ASSERT_EQ(shared.size(), L.ecdh_secret + 32);
    /* The first part is ML-KEM's for X25519MLKEM768, ECDH's for the others. */
    const size_t first = g == 0x11ec ? 32 : L.ecdh_secret;
    /* Neither part of the secret, nor the whole, outlives the flight that used it. */
    EXPECT_FALSE(conn_holds(s.conn, Bytes(shared.begin(), shared.begin() + first))) << g;
    EXPECT_FALSE(conn_holds(s.conn, Bytes(shared.begin() + first, shared.end()))) << g;
    /* The handshake secret is HKDF-Extract over the whole secret in the RFC's
     * order (RFC 8446 section 7.1), computed here without the library's key
     * schedule; the server's must be it. */
    Bytes got(GTLS_HASH_MAX);
    size_t n = 0;
    ASSERT_EQ(gtls_conn_debug_secret(s.conn, GTLS_SECRET_HANDSHAKE, got.data(), got.size(), &n), GTLS_OK);
    got.resize(n);
    EXPECT_EQ(got, handshake_secret_of(shared)) << g;
    /* and not over the other order, nor over the first part alone, nor over
     * less than all of it */
    Bytes swapped(shared.begin() + first, shared.end());
    swapped.insert(swapped.end(), shared.begin(), shared.begin() + first);
    EXPECT_NE(got, handshake_secret_of(swapped)) << g;
    EXPECT_NE(got, handshake_secret_of(Bytes(shared.begin(), shared.begin() + first))) << g;
    EXPECT_NE(got, handshake_secret_of(Bytes(shared.begin(), shared.end() - 1))) << g;
  }
}

TEST(HybridServer, EachWrongClientShareLengthIsIllegalParameter) {
  for (const Layout & L : kHybrids) {
    const unsigned g = L.group;
    HybridClient cl(g);
    const size_t good = L.client;
    for (size_t len : {good - 1, good + 1, L.ek, L.ecdh_pub, size_t(32), size_t(65), size_t(1)}) {
      std::unique_ptr<Cred> cred = ed_cred();
      Srv s(*cred);
      Bytes share = cl.share();
      share.resize(len, 0x5a);
      HelloSpec h = hybrid_hello({g, GTLS_GROUP_X25519}, {{g, share}});
      std::vector<GTLS_Group> list = server_groups(g);
      EXPECT_EQ(serve(s, h.build(), list.empty() ? nullptr : &list), GTLS_ERR_PROTOCOL) << g << " " << len;
      EXPECT_EQ(s.alert(), GTLS_ALERT_ILLEGAL_PARAMETER) << g << " " << len;
      EXPECT_TRUE(gtls_conn_secrets_are_wiped(s.conn));
    }
  }
}

TEST(HybridServer, AnEncapsulationKeyThatFailsTheModulusCheckIsIllegalParameter) {
  /* FIPS 203 section 7.2: every 12-bit coefficient of the key is below q =
   * 3329. The first coefficient is the low byte and the low nibble of the
   * second: 0xfff is 4095. */
  for (const Layout & L : kHybrids) {
    const unsigned g = L.group;
    HybridClient cl(g);
    Bytes share = cl.share();
    const size_t at = ek_at(g);
    share[at] = 0xff;
    share[at + 1] |= 0x0f;
    std::unique_ptr<Cred> cred = ed_cred();
    Srv s(*cred);
    HelloSpec h = hybrid_hello({g, GTLS_GROUP_X25519}, {{g, share}});
    std::vector<GTLS_Group> list = server_groups(g);
    EXPECT_EQ(serve(s, h.build(), list.empty() ? nullptr : &list), GTLS_ERR_PROTOCOL) << g;
    EXPECT_EQ(s.alert(), GTLS_ALERT_ILLEGAL_PARAMETER) << g;
    EXPECT_EQ(s.state(), GTLS_STATE_FAILED) << "no flight";
  }
  /* The control: one coefficient at q - 1 is a key. */
  HybridClient cl(0x11ec);
  Bytes share = cl.share();
  share[0] = 0x00;
  share[1] = static_cast<unsigned char>((share[1] & 0xf0) | 0x0d); /* 0xd00 = 3328 */
  std::unique_ptr<Cred> cred = ed_cred();
  Srv s(*cred);
  HelloSpec h = hybrid_hello({0x11ec, GTLS_GROUP_X25519}, {{0x11ec, share}});
  EXPECT_EQ(serve(s, h.build()), GTLS_OK);
}

TEST(HybridServer, AnEcdhPartTheCurveRefusesIsIllegalParameter) {
  struct Case {
    const char * what;
    unsigned g;
    std::function<void(Bytes &)> mut;
  };
  const Case cases[] = {
      {"X25519 part all zero", 0x11ec, [](Bytes & p) { std::fill(p.begin() + kEk, p.end(), 0); }},
      {"P-256 point off the curve", 0x11eb, [](Bytes & p) { p[64] ^= 1; }},
      {"P-256 point compressed form byte", 0x11eb, [](Bytes & p) { p[0] = 3; }},
      {"P-384 point off the curve", 0x11ed, [](Bytes & p) { p[96] ^= 1; }},
      {"P-384 point compressed form byte", 0x11ed, [](Bytes & p) { p[0] = 3; }},
  };
  for (const Case & c : cases) {
    HybridClient cl(c.g);
    Bytes share = cl.share();
    c.mut(share);
    std::unique_ptr<Cred> cred = ed_cred();
    Srv s(*cred);
    HelloSpec h = hybrid_hello({c.g, GTLS_GROUP_X25519}, {{c.g, share}});
    std::vector<GTLS_Group> list = server_groups(c.g);
    EXPECT_EQ(serve(s, h.build(), list.empty() ? nullptr : &list), GTLS_ERR_PROTOCOL) << c.what;
    EXPECT_EQ(s.alert(), GTLS_ALERT_ILLEGAL_PARAMETER) << c.what;
    EXPECT_TRUE(gtls_conn_secrets_are_wiped(s.conn)) << c.what;
  }
}

/* ------------------------------------------- the server's group preference */

TEST(HybridServerChoice, AHybridShareWinsOverAClassicalOne) {
  HybridClient cl(0x11ec);
  std::unique_ptr<Cred> cred = ed_cred();
  Srv s(*cred);
  HelloSpec h = hybrid_hello({GTLS_GROUP_X25519, 0x11ec},
      {{GTLS_GROUP_X25519, client_share(GTLS_GROUP_X25519)}, {0x11ec, cl.share()}});
  ASSERT_EQ(serve(s, h.build()), GTLS_OK);
  EXPECT_EQ(gtls_conn_group(s.conn), GTLS_GROUP_X25519MLKEM768) << "the server's order, not the client's";
}

TEST(HybridServerChoice, AServerThatRanksTheHybridFirstRetriesForIt) {
  /* The client lists X25519MLKEM768 but sent only an X25519 share. */
  std::unique_ptr<Cred> cred = ed_cred();
  Srv s(*cred);
  HelloSpec h = hybrid_hello({GTLS_GROUP_X25519, 0x11ec},
      {{GTLS_GROUP_X25519, client_share(GTLS_GROUP_X25519)}});
  ASSERT_EQ(serve(s, h.build()), GTLS_OK);
  GTLS_ServerHello sh = sent_server_hello(s);
  EXPECT_TRUE(sh.is_hrr) << "a share in hand does not buy a group without ML-KEM";
  EXPECT_EQ(sh.group, 0x11ecu);
  /* The retry, with the share asked for, completes on it. */
  HybridClient cl(0x11ec);
  HelloSpec h2 = h;
  h2.shares = {{0x11ec, cl.share()}};
  ASSERT_EQ(gtls_conn_consume_output(s.conn, GTLS_EPOCH_INITIAL, s.out(GTLS_EPOCH_INITIAL).size()), GTLS_OK);
  ASSERT_EQ(s.hello(h2.build()), GTLS_OK);
  EXPECT_SCRATCH_WIPED(s.conn);
  GTLS_ServerHello sh2 = sent_server_hello(s);
  EXPECT_FALSE(sh2.is_hrr);
  EXPECT_EQ(sh2.group, 0x11ecu);
  EXPECT_EQ(sh2.key_exchange_len, 1120u);
  EXPECT_TRUE(gtls_conn_retried(s.conn));
}

TEST(HybridServerChoice, AServerThatRanksAClassicalGroupFirstTakesItsShare) {
  std::vector<GTLS_Group> list = {GTLS_GROUP_X25519, GTLS_GROUP_X25519MLKEM768};
  std::unique_ptr<Cred> cred = ed_cred();
  Srv s(*cred);
  HelloSpec h = hybrid_hello({0x11ec, GTLS_GROUP_X25519},
      {{GTLS_GROUP_X25519, client_share(GTLS_GROUP_X25519)}});
  ASSERT_EQ(serve(s, h.build(), &list), GTLS_OK);
  GTLS_ServerHello sh = sent_server_hello(s);
  EXPECT_FALSE(sh.is_hrr);
  EXPECT_EQ(sh.group, static_cast<unsigned>(GTLS_GROUP_X25519));
}

TEST(HybridServerChoice, AnotherHybridsShareIsTakenWithoutARetry) {
  HybridClient cl(0x11eb);
  std::unique_ptr<Cred> cred = ed_cred();
  Srv s(*cred);
  HelloSpec h = hybrid_hello({0x11ec, 0x11eb, GTLS_GROUP_X25519},
      {{0x11eb, cl.share()}, {GTLS_GROUP_X25519, client_share(GTLS_GROUP_X25519)}});
  ASSERT_EQ(serve(s, h.build()), GTLS_OK);
  GTLS_ServerHello sh = sent_server_hello(s);
  EXPECT_FALSE(sh.is_hrr);
  EXPECT_EQ(sh.group, 0x11ebu);
  EXPECT_EQ(sh.key_exchange_len, 1153u);
}

TEST(HybridServerChoice, ARetryIntoSecP256r1MLKEM768) {
  std::vector<GTLS_Group> list = {GTLS_GROUP_SECP256R1MLKEM768, GTLS_GROUP_X25519};
  std::unique_ptr<Cred> cred = ed_cred();
  Srv s(*cred);
  HelloSpec h = hybrid_hello({GTLS_GROUP_X25519, 0x11eb},
      {{GTLS_GROUP_X25519, client_share(GTLS_GROUP_X25519)}});
  ASSERT_EQ(serve(s, h.build(), &list), GTLS_OK);
  GTLS_ServerHello sh = sent_server_hello(s);
  ASSERT_TRUE(sh.is_hrr);
  EXPECT_EQ(sh.group, 0x11ebu);
  HybridClient cl(0x11eb);
  HelloSpec h2 = h;
  h2.shares = {{0x11eb, cl.share()}};
  ASSERT_EQ(gtls_conn_consume_output(s.conn, GTLS_EPOCH_INITIAL, s.out(GTLS_EPOCH_INITIAL).size()), GTLS_OK);
  ASSERT_EQ(s.hello(h2.build()), GTLS_OK);
  GTLS_ServerHello sh2 = sent_server_hello(s);
  EXPECT_EQ(sh2.group, 0x11ebu);
  EXPECT_EQ(sh2.key_exchange_len, 1153u);
}

TEST(HybridServerChoice, ARetryIntoSecP384r1MLKEM1024) {
  std::vector<GTLS_Group> list = {GTLS_GROUP_SECP384R1MLKEM1024, GTLS_GROUP_X25519};
  std::unique_ptr<Cred> cred = ed_cred();
  Srv s(*cred);
  HelloSpec h = hybrid_hello({GTLS_GROUP_X25519, 0x11ed},
      {{GTLS_GROUP_X25519, client_share(GTLS_GROUP_X25519)}});
  ASSERT_EQ(serve(s, h.build(), &list), GTLS_OK);
  GTLS_ServerHello sh = sent_server_hello(s);
  ASSERT_TRUE(sh.is_hrr);
  EXPECT_EQ(sh.group, 0x11edu);
  HybridClient cl(0x11ed);
  HelloSpec h2 = h;
  h2.shares = {{0x11ed, cl.share()}};
  ASSERT_EQ(gtls_conn_consume_output(s.conn, GTLS_EPOCH_INITIAL, s.out(GTLS_EPOCH_INITIAL).size()), GTLS_OK);
  ASSERT_EQ(s.hello(h2.build()), GTLS_OK);
  GTLS_ServerHello sh2 = sent_server_hello(s);
  EXPECT_EQ(sh2.group, 0x11edu);
  EXPECT_EQ(sh2.key_exchange_len, 1665u);
}

TEST(HybridServerChoice, AClientWithoutAHybridIsServedItsShareWithoutARetry) {
  std::unique_ptr<Cred> cred = ed_cred();
  Srv s(*cred);
  HelloSpec h;   /* X25519, P-256, P-384 listed; an X25519 share */
  ASSERT_EQ(serve(s, h.build()), GTLS_OK);
  GTLS_ServerHello sh = sent_server_hello(s);
  EXPECT_FALSE(sh.is_hrr);
  EXPECT_EQ(sh.group, static_cast<unsigned>(GTLS_GROUP_X25519));
}

/* ------------------------------------------------------------- TLS 1.2 */

TEST(HybridTls12, AServerNeverPicksAHybridForAServerKeyExchange) {
  std::unique_ptr<Cred> cred = ed_cred();
  StreamSrv s(*cred, GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13);
  std::vector<GTLS_Group> list = {GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_SECP256R1MLKEM768,
      GTLS_GROUP_SECP384R1MLKEM1024, GTLS_GROUP_SECP256R1};
  s.cfg.groups = list.data();
  s.cfg.group_count = list.size();
  ASSERT_EQ(s.build(), GTLS_OK);
  Hello12 h;
  h.groups = {0x11ec, 0x11eb, 0x11ed, GTLS_GROUP_SECP256R1};
  ASSERT_EQ(s.hello(h.build12()), GTLS_OK);
  EXPECT_EQ(gtls_conn_version(s.conn), 0x0303u);
  EXPECT_EQ(gtls_conn_group(s.conn), GTLS_GROUP_SECP256R1);
  ASSERT_GE(s.msgs.size(), 3u);
  GTLS_ServerKeyExchange ske;
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  Bytes kbody = s.msgs[2].body();
  ASSERT_EQ(gtls_msg_parse_server_key_exchange(kbody.data(), kbody.size(), &lim, &ske), GTLS_OK);
  EXPECT_EQ(ske.group, static_cast<unsigned>(GTLS_GROUP_SECP256R1));
}

TEST(HybridTls12, AServerWithOnlyHybridsInCommonHasNoTls12Group) {
  std::unique_ptr<Cred> cred = ed_cred();
  StreamSrv s(*cred, GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13);
  ASSERT_EQ(s.build(), GTLS_OK);
  Hello12 h;
  h.groups = {0x11ec, 0x11eb};
  EXPECT_EQ(s.hello(h.build12()), GTLS_ERR_NO_COMMON);
  EXPECT_EQ(s.alert(), GTLS_ALERT_HANDSHAKE_FAILURE);
}

/* -------------------------------------------- both ends of this library */

TEST(HybridLoopback, TheDefaultsSettleOnX25519MLKEM768WithoutARetry) {
  /* The allocation sweeps, the wipe scans and the stream tests that run on
   * the defaults lean on this to reach the hybrid code. */
  std::unique_ptr<Cred> cred = ed_cred();
  Pair p(*cred);
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  EXPECT_EQ(gtls_conn_group(p.c.conn), GTLS_GROUP_X25519MLKEM768);
  EXPECT_EQ(gtls_conn_group(p.s.conn), GTLS_GROUP_X25519MLKEM768);
  EXPECT_FALSE(gtls_conn_retried(p.c.conn));
}

TEST(HybridLoopback, EachHybridCompletesBetweenTwoEndsThatListIt) {
  for (const Layout & L : kHybrids) {
    std::unique_ptr<Cred> cred = ed_cred();
    Pair p(*cred);
    GTLS_Group list[1] = {L.group};
    p.ccfg.groups = list;
    p.ccfg.group_count = 1;
    p.scfg.groups = list;
    p.scfg.group_count = 1;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    ASSERT_TRUE(p.connected()) << L.group;
    EXPECT_EQ(gtls_conn_group(p.c.conn), L.group);
    EXPECT_EQ(gtls_conn_group(p.s.conn), L.group);
    EXPECT_FALSE(gtls_conn_retried(p.c.conn)) << L.group;
  }
}

TEST(HybridLoopback, AClientThatSharesOnlyX25519IsRetriedIntoTheHybridByADefaultServer) {
  std::unique_ptr<Cred> cred = ed_cred();
  Pair p(*cred);
  GTLS_Group list[2] = {GTLS_GROUP_X25519, GTLS_GROUP_X25519MLKEM768};
  p.ccfg.groups = list;
  p.ccfg.group_count = 2;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  EXPECT_EQ(gtls_conn_group(p.c.conn), GTLS_GROUP_X25519MLKEM768);
  EXPECT_TRUE(gtls_conn_retried(p.c.conn));
  EXPECT_TRUE(gtls_conn_retried(p.s.conn));
}

TEST(HybridLoopback, AServerThatRanksX25519FirstTakesTheDefaultClientsX25519Share) {
  std::unique_ptr<Cred> cred = ed_cred();
  Pair p(*cred);
  GTLS_Group list[2] = {GTLS_GROUP_X25519, GTLS_GROUP_X25519MLKEM768};
  p.scfg.groups = list;
  p.scfg.group_count = 2;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  EXPECT_EQ(gtls_conn_group(p.c.conn), GTLS_GROUP_X25519);
  EXPECT_FALSE(gtls_conn_retried(p.c.conn));
}

TEST(HybridLoopback, AClassicalOnlyServerTakesTheDefaultClientsSecondShare) {
  std::unique_ptr<Cred> cred = ed_cred();
  Pair p(*cred);
  GTLS_Group list[3] = {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1};
  p.scfg.groups = list;
  p.scfg.group_count = 3;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  EXPECT_EQ(gtls_conn_group(p.c.conn), GTLS_GROUP_X25519);
  EXPECT_FALSE(gtls_conn_retried(p.c.conn)) << "the reason a default client sends two shares";
}

TEST(HybridLoopback, Tls12BetweenTwoEndsThatBothHaveTheHybridUsesAnEcdhGroup) {
  std::unique_ptr<Cred> cred = ed_cred();
  Pair p(*cred);
  p.ccfg.versions = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;
  p.scfg.versions = GTLS_VERSION_TLS12;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  EXPECT_EQ(gtls_conn_version(p.c.conn), 0x0303u);
  EXPECT_EQ(gtls_conn_group(p.c.conn), GTLS_GROUP_X25519);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
