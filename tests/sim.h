/**
 * @file
 *
 * What the negative tests need from a server: a small PKI built in memory, a
 * server that answers a ClientHello with a flight the test can corrupt at any
 * message, and an allocator that can fail the Nth allocation and look at what
 * is freed.
 *
 * The simulated server computes its key schedule with the library's own
 * functions. That is deliberate and safe: the schedule is checked against
 * RFC 8448 byte for byte in test_schedule and test_rfc8448, so what these
 * tests are about is how the client behaves when the *messages* are wrong,
 * not whether HKDF is.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GTLS_TEST_SIM_H
#define GHOTI_IO_GTLS_TEST_SIM_H

#include "test_helpers.h"

#include <ghoti.io/cutil/allocator.h>

#include <cstdint>
#include <ctime>
#include <memory>
#include <functional>
#include <map>
#include <set>
#include <algorithm>

namespace gtlstest {

/* ------------------------------------------------------------------- DER */

inline Bytes der_len(size_t n) {
  if (n < 128) {
    return Bytes{static_cast<unsigned char>(n)};
  }
  if (n < 256) {
    return Bytes{0x81, static_cast<unsigned char>(n)};
  }
  return Bytes{0x82, static_cast<unsigned char>(n >> 8), static_cast<unsigned char>(n)};
}

inline Bytes tlv(unsigned char tag, const Bytes & body) {
  Bytes out{tag};
  Bytes l = der_len(body.size());
  out.insert(out.end(), l.begin(), l.end());
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

inline Bytes seq(const std::vector<Bytes> & parts, unsigned char tag = 0x30) {
  Bytes body;
  for (const Bytes & p : parts) {
    body.insert(body.end(), p.begin(), p.end());
  }
  return tlv(tag, body);
}

inline Bytes oid(const Bytes & content) { return tlv(0x06, content); }

inline Bytes cn_name(const std::string & cn) {
  Bytes atv = seq({oid(Bytes{0x55, 0x04, 0x03}), tlv(0x0c, Bytes(cn.begin(), cn.end()))});
  return seq({tlv(0x31, atv)});
}

inline Bytes der_time(int64_t t) {
  std::time_t tt = static_cast<std::time_t>(t);
  struct tm g;
#ifdef _WIN32
  gmtime_s(&g, &tt);
#else
  gmtime_r(&tt, &g);
#endif
  char buf[32];
  if (g.tm_year + 1900 < 2050) {
    std::snprintf(buf, sizeof buf, "%02d%02d%02d%02d%02d%02dZ", g.tm_year % 100, g.tm_mon + 1,
        g.tm_mday, g.tm_hour, g.tm_min, g.tm_sec);
    return tlv(0x17, Bytes(buf, buf + std::strlen(buf)));
  }
  std::snprintf(buf, sizeof buf, "%04d%02d%02d%02d%02d%02dZ", g.tm_year + 1900, g.tm_mon + 1,
      g.tm_mday, g.tm_hour, g.tm_min, g.tm_sec);
  return tlv(0x18, Bytes(buf, buf + std::strlen(buf)));
}

inline Bytes seed_of(unsigned char tag) { return Bytes(32, tag); }

inline Bytes ed_public(unsigned char tag) {
  Bytes pub(32);
  EXPECT_EQ(gsec_ed25519_public(seed_of(tag).data(), pub.data()), GSEC_OK);
  return pub;
}

/* --------------------------------------------------------- certificates */

const int64_t kNow = 1700000000;
const int64_t kDay = 86400;

struct CertSpec {
  std::string subject = "leaf";
  std::string issuer = "inter";
  unsigned char key_tag = 3;
  unsigned char signer_tag = 2;
  bool ca = false;
  int path_len = -1;
  int64_t not_before = kNow - 30 * kDay;
  int64_t not_after = kNow + 30 * kDay;
  std::string dns;
  Bytes ip;  /* an iPAddress SAN, 4 or 16 bytes */
  bool has_eku = false;
  bool eku_server = false;
  bool eku_client = false;
  Bytes key_usage;  /* a keyUsage extension's BIT STRING contents; empty for none */
  unsigned serial = 1;
  Bytes serial_octets;  /* when set, the serial INTEGER's content octets as given, in place of @p serial */
  bool corrupt_signature = false;
  std::vector<Bytes> policies;  /* certificatePolicies, as OID content octets; empty for none */
  std::vector<Bytes> extra_exts;  /* whole Extension TLVs, appended as given */
};

inline Bytes make_cert(const CertSpec & s) {
  const Bytes ed_alg = seq({oid(Bytes{0x2b, 0x65, 0x70})});
  std::vector<Bytes> exts;
  Bytes bc_value = s.ca ? (s.path_len >= 0
          ? seq({Bytes{0x01, 0x01, 0xff}, tlv(0x02, Bytes{static_cast<unsigned char>(s.path_len)})})
          : seq({Bytes{0x01, 0x01, 0xff}}))
      : seq({});
  exts.push_back(seq({oid(Bytes{0x55, 0x1d, 0x13}), Bytes{0x01, 0x01, 0xff}, tlv(0x04, bc_value)}));
  if (!s.dns.empty() || !s.ip.empty()) {
    std::vector<Bytes> names;
    if (!s.dns.empty()) {
      names.push_back(tlv(0x82, Bytes(s.dns.begin(), s.dns.end())));
    }
    if (!s.ip.empty()) {
      names.push_back(tlv(0x87, s.ip));
    }
    Bytes san = seq(names);
    exts.push_back(seq({oid(Bytes{0x55, 0x1d, 0x11}), tlv(0x04, san)}));
  }
  if (s.has_eku) {
    std::vector<Bytes> ekus;
    if (s.eku_server) {
      ekus.push_back(oid(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01}));
    }
    if (s.eku_client) {
      ekus.push_back(oid(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02}));
    }
    exts.push_back(seq({oid(Bytes{0x55, 0x1d, 0x25}), tlv(0x04, seq(ekus))}));
  }
  if (!s.key_usage.empty()) {
    exts.push_back(seq({oid(Bytes{0x55, 0x1d, 0x0f}), Bytes{0x01, 0x01, 0xff},
        tlv(0x04, tlv(0x03, s.key_usage))}));
  }
  if (!s.policies.empty()) {
    std::vector<Bytes> infos;
    for (const Bytes & p : s.policies) {
      infos.push_back(seq({oid(p)}));
    }
    exts.push_back(seq({oid(Bytes{0x55, 0x1d, 0x20}), tlv(0x04, seq(infos))}));
  }
  for (const Bytes & e : s.extra_exts) exts.push_back(e);
  Bytes pub = ed_public(s.key_tag);
  Bytes spki_bits{0x00};
  append(spki_bits, pub.begin(), pub.end());
  Bytes serial{static_cast<unsigned char>(s.serial >> 8), static_cast<unsigned char>(s.serial)};
  serial = tlv(0x02, s.serial_octets.empty() ? Bytes{0x01, static_cast<unsigned char>(s.serial)}
                                              : s.serial_octets);
  Bytes tbs = seq({Bytes{0xa0, 0x03, 0x02, 0x01, 0x02}, serial, ed_alg, cn_name(s.issuer),
      seq({der_time(s.not_before), der_time(s.not_after)}), cn_name(s.subject),
      seq({ed_alg, tlv(0x03, spki_bits)}), seq({seq(exts)}, 0xa3)});
  Bytes sig(64);
  EXPECT_EQ(gsec_ed25519_sign(seed_of(s.signer_tag).data(), tbs.data(), tbs.size(), sig.data()),
      GSEC_OK);
  if (s.corrupt_signature) {
    sig[10] ^= 1;
  }
  Bytes sig_bits{0x00};
  append(sig_bits, sig.begin(), sig.end());
  return seq({tbs, ed_alg, tlv(0x03, sig_bits)});
}

/** PKCS#8 PrivateKeyInfo for an Ed25519 seed. */
inline Bytes ed_pkcs8(unsigned char tag) {
  Bytes out = {0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
      0x04, 0x22, 0x04, 0x20};
  Bytes seed = seed_of(tag);
  out.insert(out.end(), seed.begin(), seed.end());
  return out;
}

/** root -> inter -> leaf, the leaf naming example.test. Keys are tags 1, 2, 3. */
struct Pki {
  Bytes root;
  Bytes inter;
  Bytes leaf;
  Pki() {
    CertSpec r;
    r.subject = "root";
    r.issuer = "root";
    r.key_tag = 1;
    r.signer_tag = 1;
    r.ca = true;
    root = make_cert(r);
    CertSpec i;
    i.subject = "inter";
    i.issuer = "root";
    i.key_tag = 2;
    i.signer_tag = 1;
    i.ca = true;
    inter = make_cert(i);
    CertSpec l;
    l.subject = "leaf";
    l.issuer = "inter";
    l.key_tag = 3;
    l.signer_tag = 2;
    l.dns = "example.test";
    l.has_eku = true;
    l.eku_server = true;
    leaf = make_cert(l);
  }
};

struct Trust {
  GCERT_TrustStore * store = nullptr;
  /** @p allocator is certificate's: what the chain check allocates, it allocates from this. */
  explicit Trust(const std::vector<Bytes> & anchors, const GTLS_Allocator * allocator = nullptr) {
    EXPECT_EQ(gcert_trust_new(allocator, nullptr, &store), GCERT_OK);
    for (const Bytes & a : anchors) {
      EXPECT_EQ(gcert_trust_add_der(store, a.data(), a.size()), GCERT_OK);
    }
  }
  ~Trust() { gcert_trust_free(store); }
  Trust(const Trust &) = delete;
  Trust & operator=(const Trust &) = delete;
};

/* ----------------------------------------------------------- allocator */

/**
 * An allocator that counts, can fail the Nth allocation, remembers what is
 * live, and shows every block to a callback just before it is freed so a
 * test can look for secrets that were not wiped.
 */
struct TestAlloc {
  GTLS_Allocator a;
  long count = 0;
  long fail_at = -1;     /* fail the allocation with this index, from 0 */
  long live = 0;
  /* Nonzero: fail the next allocation of exactly this many bytes, once
   * (counted in fail_size_hits), whatever its index. */
  size_t fail_size = 0;
  int fail_size_hits = 0;
  std::map<void *, size_t> blocks;
  std::function<void(const unsigned char *, size_t)> on_free;
  /* Blocks that must be all zero when they are freed, for a secret of
   * variable length: a search for the whole secret misses a wipe that stops
   * short of the end. A test asserts zero_seen too, so that it cannot pass
   * on a block that was never freed. */
  std::set<const void *> zero_expected;
  int zero_seen = 0;
  int zero_dirty = 0;
  /* Nonzero: every block of exactly this size must be all zero when it is
   * freed, for a block a test cannot reach while it is live. */
  size_t zero_size = 0;
  int zero_size_seen = 0;

  void expect_zero(const void * p) {
    if (blocks.count(const_cast<void *>(p)) == 0) {
      ADD_FAILURE() << "not a live block of this allocator";
      return;
    }
    zero_expected.insert(p);
  }
  /** expect_zero() on every live block that holds @p marker; how many there are. */
  int expect_zero_holding(const std::vector<unsigned char> & marker) {
    int n = 0;
    for (const auto & b : blocks) {
      const unsigned char * p = static_cast<const unsigned char *>(b.first);
      if (b.second >= marker.size() && std::search(p, p + b.second, marker.begin(), marker.end()) != p + b.second) {
        zero_expected.insert(p);
        n++;
      }
    }
    return n;
  }

  TestAlloc() {
    a.ctx = this;
    a.malloc_fn = [](void * c, size_t n) -> void * { return static_cast<TestAlloc *>(c)->get(nullptr, n, false); };
    a.calloc_fn = [](void * c, size_t n, size_t m) -> void * {
      if (m != 0 && n > SIZE_MAX / m) {
        return nullptr;  /* as calloc: a product that does not fit is refused */
      }
      return static_cast<TestAlloc *>(c)->get(nullptr, n * m, true);
    };
    a.realloc_fn = [](void * c, void * p, size_t n) -> void * { return static_cast<TestAlloc *>(c)->get(p, n, false); };
    a.free_fn = [](void * c, void * p) { static_cast<TestAlloc *>(c)->release(p); };
  }
  void * get(void * old, size_t n, bool zero) {
    if (fail_size != 0 && n == fail_size) {
      fail_size = 0;
      fail_size_hits++;
      count++;  /* an allocation asked for, as every other */
      return nullptr;
    }
    if (fail_at >= 0 && count++ == fail_at) {
      return nullptr;
    } else if (fail_at < 0) {
      count++;
    }
    if (old != nullptr) {
      size_t was = blocks[old];
      void * p = std::calloc(1, n == 0 ? 1 : n);
      if (p == nullptr) {
        return nullptr;
      }
      std::memcpy(p, old, was < n ? was : n);
      release(old);
      blocks[p] = n;
      live++;
      return p;
    }
    /* Always zeroed, calloc or not: the scan in test_wipe reads whole blocks,
     * and a block with bytes the library never wrote would be reported by
     * Valgrind as the scan branching on uninitialised memory. */
    (void)zero;
    void * p = std::calloc(1, n == 0 ? 1 : n);
    if (p != nullptr) {
      blocks[p] = n;
      live++;
    }
    return p;
  }
  void release(void * p) {
    if (p == nullptr) {
      return;
    }
    auto it = blocks.find(p);
    if (it == blocks.end()) {
      ADD_FAILURE() << "free of a block this allocator did not give";
      return;
    }
    if (zero_expected.erase(p) != 0) {
      zero_seen++;
      if (!all_zero(p, it->second)) {
        zero_dirty++;
      }
    }
    if (zero_size != 0 && it->second == zero_size) {
      zero_size_seen++;
      if (!all_zero(p, it->second)) {
        zero_dirty++;
      }
    }
    if (on_free) {
      on_free(static_cast<const unsigned char *>(p), it->second);
    }
    blocks.erase(it);
    live--;
    std::free(p);
  }
  ~TestAlloc() {
    for (auto & b : blocks) {
      std::free(b.first);
    }
  }
};

/* -------------------------------------------------------------- the server */

struct SimOptions {
  GTLS_Suite suite = GTLS_SUITE_AES_128_GCM_SHA256;
  GTLS_Group group = GTLS_GROUP_X25519;
  std::vector<Bytes> chain;
  unsigned char cv_key_tag = 3;
  unsigned cv_scheme = 0x0807;
  /* Signs the CertificateVerify content in the Ed25519 key's place, for a
   * leaf of another kind or a signature of the wrong length. */
  std::function<Bytes(const Bytes &)> cv_sign;
  bool hrr = false;
  GTLS_Group hrr_group = GTLS_GROUP_SECP256R1;
  Bytes cookie;
  Bytes alpn;
  bool ack_sni = true;
  std::vector<Bytes> ee_extras;
  int sentinel = 0; /* 0 none, 2 the TLS 1.2 one, 3 the TLS 1.1 one */
  bool cv_wrong_transcript = false;
  bool bad_finished = false;
  /* A whole CertificateRequest, sent after EncryptedExtensions; empty for none. */
  Bytes cert_request;
  std::function<void(Bytes &)> mut_sh, mut_ee, mut_cert, mut_cv, mut_fin, mut_hrr;
  /* Per Certificate entry, an OCSP response stapled in its status_request
   * (RFC 8446 section 4.4.2.1); empty, or missing, for none. */
  std::vector<Bytes> staples;
  /* Applied to what the client is sent, after the server has hashed the original. */
  std::function<void(Bytes &)> wire_ee;
  /* Applied to the server's key_exchange before the ServerHello is built. */
  std::function<void(Bytes &)> mut_share;
  /* A hybrid group's secret concatenated in the other order than its
   * definition: a server that disagrees, which the client must not
   * complete with. */
  bool hybrid_swap = false;
  /* A hybrid group's secret with its last byte changed: a server that
   * disagrees only past the first part, which a key schedule reading the
   * whole secret (64 bytes, or SecP384r1MLKEM1024's 80) must notice. */
  bool hybrid_tail_flip = false;
};

class SimServer {
 public:
  SimOptions o;
  Bytes hrr_msg, sh_msg, ee_msg, cr_msg, cert_msg, cv_msg, fin_msg;
  Bytes ee_wire;
  Bytes expected_client_finished;
  GTLS_Schedule sched;
  bool retried = false;
  bool wants_retry = false;
  GTLS_Transcript tr;
  GTLS_Hash hash = GTLS_HASH_NONE;
  Bytes session_id;
  bool selected = false;

  explicit SimServer(const SimOptions & opts) : o(opts) {
    std::memset(&sched, 0, sizeof sched);
    gtls_transcript_init(&tr);
  }
  ~SimServer() {
    gtls_schedule_wipe(&sched);
    gtls_transcript_wipe(&tr);
  }

  static void put16(Bytes & b, unsigned v) { b.push_back(v >> 8); b.push_back(v & 255); }
  static void put24(Bytes & b, unsigned v) { b.push_back(v >> 16); b.push_back((v >> 8) & 255); b.push_back(v & 255); }

  static Bytes wrap(unsigned type, const Bytes & body) {
    Bytes m{static_cast<unsigned char>(type)};
    put24(m, body.size());
    m.insert(m.end(), body.begin(), body.end());
    return m;
  }

  static Bytes ext(unsigned type, const Bytes & data) {
    Bytes e;
    put16(e, type);
    put16(e, data.size());
    e.insert(e.end(), data.begin(), data.end());
    return e;
  }

  static Bytes ext_block(const std::vector<Bytes> & exts) {
    Bytes body;
    for (const Bytes & e : exts) {
      body.insert(body.end(), e.begin(), e.end());
    }
    Bytes out;
    put16(out, body.size());
    out.insert(out.end(), body.begin(), body.end());
    return out;
  }

  void absorb(const Bytes & m) { ASSERT_EQ(gtls_transcript_update(&tr, m.data(), m.size()), GTLS_OK); }

  Bytes th() {
    Bytes out(GTLS_HASH_MAX);
    EXPECT_EQ(gtls_transcript_snapshot(&tr, hash, out.data()), GTLS_OK);
    out.resize(gtls_hash_len(hash));
    return out;
  }

  /* The two parts of the last hybrid exchange's secret, for the wipe tests. */
  Bytes kem_ss, ecdh_ss;

  /**
   * A hybrid group's server share and secret (RFC 10024 section 4):
   * X25519MLKEM768 is ciphertext || X25519 key and ML-KEM secret || X25519
   * secret; SecP256r1MLKEM768 and SecP384r1MLKEM1024 are point || ciphertext
   * and ECDH secret || ML-KEM secret, with ML-KEM-768 and ML-KEM-1024.
   */
  bool exchange_hybrid(GTLS_Group group, const Bytes & client, Bytes * pub, Bytes * shared) {
    const bool x = group == GTLS_GROUP_X25519MLKEM768;
    const bool big = group == GTLS_GROUP_SECP384R1MLKEM1024;
    const GTLS_Group curve = x ? GTLS_GROUP_X25519 : big ? GTLS_GROUP_SECP384R1 : GTLS_GROUP_SECP256R1;
    const size_t elen = x ? 32 : big ? 97 : 65;
    const size_t eklen = big ? GSEC_MLKEM1024_EK_LEN : GSEC_MLKEM768_EK_LEN;
    if (client.size() != eklen + elen) return false;
    Bytes ek = x ? Bytes(client.begin(), client.begin() + eklen)
                 : Bytes(client.begin() + elen, client.end());
    Bytes epub = x ? Bytes(client.begin() + eklen, client.end())
                   : Bytes(client.begin(), client.begin() + elen);
    Bytes ct(big ? GSEC_MLKEM1024_CT_LEN : GSEC_MLKEM768_CT_LEN);
    kem_ss.assign(32, 0);
    if ((big ? gsec_mlkem1024_encaps(ek.data(), ek.size(), ct.data(), kem_ss.data())
             : gsec_mlkem768_encaps(ek.data(), ek.size(), ct.data(), kem_ss.data())) != GSEC_OK) return false;
    Bytes mine;
    if (!exchange(curve, epub, &mine, &ecdh_ss)) return false;
    *pub = x ? ct : mine;
    pub->insert(pub->end(), x ? mine.begin() : ct.begin(), x ? mine.end() : ct.end());
    const bool kem_first = x != o.hybrid_swap;
    *shared = kem_first ? kem_ss : ecdh_ss;
    shared->insert(shared->end(), kem_first ? ecdh_ss.begin() : kem_ss.begin(),
        kem_first ? ecdh_ss.end() : kem_ss.end());
    if (o.hybrid_tail_flip) shared->back() ^= 0x01;
    return true;
  }

  /** The server's key share in @p group, and the shared secret with @p client. */
  bool exchange(GTLS_Group group, const Bytes & client, Bytes * pub, Bytes * shared) {
    if (group == GTLS_GROUP_X25519MLKEM768 || group == GTLS_GROUP_SECP256R1MLKEM768 ||
        group == GTLS_GROUP_SECP384R1MLKEM1024) {
      return exchange_hybrid(group, client, pub, shared);
    }
    if (group == GTLS_GROUP_X25519) {
      Bytes priv(32, 0x55);
      pub->assign(32, 0);
      shared->assign(32, 0);
      if (gsec_x25519_public(priv.data(), pub->data()) != GSEC_OK) return false;
      return gsec_x25519(priv.data(), client.data(), shared->data()) == GSEC_OK;
    }
    if (group == GTLS_GROUP_SECP256R1) {
      Bytes priv(32, 0x11);
      Bytes raw(64);
      if (gsec_ecdh_p256_public(priv.data(), raw.data()) != GSEC_OK) return false;
      pub->assign(1, 4);
      pub->insert(pub->end(), raw.begin(), raw.end());
      shared->assign(32, 0);
      if (client.size() != 65) return false;
      return gsec_ecdh_p256(priv.data(), client.data() + 1, shared->data()) == GSEC_OK;
    }
    Bytes priv(48, 0x11);
    Bytes raw(96);
    if (gsec_ecdh_p384_public(priv.data(), raw.data()) != GSEC_OK) return false;
    pub->assign(1, 4);
    pub->insert(pub->end(), raw.begin(), raw.end());
    shared->assign(48, 0);
    if (client.size() != 97) return false;
    return gsec_ecdh_p384(priv.data(), client.data() + 1, shared->data()) == GSEC_OK;
  }

  /**
   * Take the client's ClientHello (a whole message). Fills hrr_msg and sets
   * wants_retry, or fills the whole flight.
   */
  void accept_hello(const Bytes & ch) {
    GTLS_Limits lim;
    gtls_limits_default(&lim);
    GTLS_ClientHello h;
    ASSERT_EQ(gtls_msg_parse_client_hello(ch.data() + 4, ch.size() - 4, &lim, &h), GTLS_OK);
    session_id.assign(h.session_id, h.session_id + h.session_id_len);
    hash = gtls_suite_hash(o.suite);
    absorb(ch);
    wants_retry = false;
    if (o.hrr && !retried) {
      Bytes random(32);
      ASSERT_EQ(gsec_sha256("HelloRetryRequest", 17, random.data()), GSEC_OK);
      Bytes exts;
      std::vector<Bytes> list;
      Bytes g;
      put16(g, o.hrr_group);
      if (o.hrr_group != GTLS_GROUP_NONE) {
        list.push_back(ext(GTLS_EXT_KEY_SHARE, g));
      }
      if (!o.cookie.empty()) {
        Bytes c;
        put16(c, o.cookie.size());
        c.insert(c.end(), o.cookie.begin(), o.cookie.end());
        list.push_back(ext(GTLS_EXT_COOKIE, c));
      }
      list.push_back(ext(GTLS_EXT_SUPPORTED_VERSIONS, Bytes{3, 4}));
      Bytes body;
      put16(body, 0x0303);
      body.insert(body.end(), random.begin(), random.end());
      body.push_back(session_id.size());
      body.insert(body.end(), session_id.begin(), session_id.end());
      put16(body, o.suite);
      body.push_back(0);
      Bytes blk = ext_block(list);
      body.insert(body.end(), blk.begin(), blk.end());
      hrr_msg = wrap(GTLS_HS_SERVER_HELLO, body);
      if (o.mut_hrr) o.mut_hrr(hrr_msg);
      /* what the transcript becomes after a retry */
      ASSERT_EQ(gtls_transcript_select(&tr, hash), GTLS_OK);
      ASSERT_EQ(gtls_transcript_restart(&tr, hash), GTLS_OK);
      absorb(hrr_msg);
      retried = true;
      wants_retry = true;
      selected = true;
      return;
    }
    GTLS_Group group = retried && o.hrr_group != GTLS_GROUP_NONE ? o.hrr_group : o.group;
    /* The client's share in the chosen group. */
    const GTLS_Ext * ks = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_KEY_SHARE);
    ASSERT_NE(ks, nullptr);
    GTLS_Reader r;
    gtls_reader_init(&r, ks->data, ks->len);
    GTLS_Reader list;
    ASSERT_EQ(gtls_reader_vector(&r, 2, 0, 0, &list), GTLS_OK);
    Bytes client_kx;
    while (gtls_reader_left(&list) != 0) {
      unsigned gid;
      GTLS_Reader kx;
      ASSERT_EQ(gtls_reader_u16(&list, &gid), GTLS_OK);
      ASSERT_EQ(gtls_reader_vector(&list, 2, 0, 0, &kx), GTLS_OK);
      if (gid == static_cast<unsigned>(group)) {
        client_kx.assign(kx.p, kx.p + kx.len);
      }
    }
    Bytes pub;
    Bytes shared;
    ASSERT_TRUE(exchange(group, client_kx, &pub, &shared)) << "client share unusable";
    if (o.mut_share) o.mut_share(pub);

    Bytes random(32, 0x99);
    if (o.sentinel != 0) {
      const unsigned char tail[7] = {0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44};
      std::memcpy(random.data() + 24, tail, 7);
      random[31] = o.sentinel == 2 ? 1 : 0;
    }
    Bytes kxe;
    put16(kxe, group);
    put16(kxe, pub.size());
    kxe.insert(kxe.end(), pub.begin(), pub.end());
    Bytes body;
    put16(body, 0x0303);
    body.insert(body.end(), random.begin(), random.end());
    body.push_back(session_id.size());
    body.insert(body.end(), session_id.begin(), session_id.end());
    put16(body, o.suite);
    body.push_back(0);
    Bytes blk = ext_block({ext(GTLS_EXT_KEY_SHARE, kxe), ext(GTLS_EXT_SUPPORTED_VERSIONS, Bytes{3, 4})});
    body.insert(body.end(), blk.begin(), blk.end());
    sh_msg = wrap(GTLS_HS_SERVER_HELLO, body);
    if (o.mut_sh) o.mut_sh(sh_msg);
    if (!retried) {
      ASSERT_EQ(gtls_transcript_select(&tr, hash), GTLS_OK);
    }
    absorb(sh_msg);
    ASSERT_EQ(gtls_schedule_early(&sched, hash), GTLS_OK);
    Bytes t = th();
    ASSERT_EQ(gtls_schedule_handshake(&sched, shared.data(), shared.size(), t.data()), GTLS_OK);

    std::vector<Bytes> ees;
    if (o.ack_sni) ees.push_back(ext(GTLS_EXT_SERVER_NAME, Bytes()));
    if (!o.alpn.empty()) {
      Bytes a;
      put16(a, o.alpn.size() + 1);
      a.push_back(o.alpn.size());
      a.insert(a.end(), o.alpn.begin(), o.alpn.end());
      ees.push_back(ext(GTLS_EXT_ALPN, a));
    }
    for (const Bytes & e : o.ee_extras) ees.push_back(e);
    ee_msg = wrap(GTLS_HS_ENCRYPTED_EXTENSIONS, ext_block(ees));
    if (o.mut_ee) o.mut_ee(ee_msg);
    absorb(ee_msg);
    ee_wire = ee_msg;
    if (o.wire_ee) o.wire_ee(ee_wire);
    cr_msg = o.cert_request;
    if (!cr_msg.empty()) absorb(cr_msg);

    Bytes entries;
    for (size_t k = 0; k < o.chain.size(); k++) {
      const Bytes & c = o.chain[k];
      put24(entries, c.size());
      entries.insert(entries.end(), c.begin(), c.end());
      if (k < o.staples.size() && !o.staples[k].empty()) {
        Bytes status{1};
        put24(status, o.staples[k].size());
        status.insert(status.end(), o.staples[k].begin(), o.staples[k].end());
        Bytes e = ext(GTLS_EXT_STATUS_REQUEST, status);
        put16(entries, e.size());
        entries.insert(entries.end(), e.begin(), e.end());
      } else {
        put16(entries, 0);
      }
    }
    Bytes cbody{0};
    put24(cbody, entries.size());
    cbody.insert(cbody.end(), entries.begin(), entries.end());
    cert_msg = wrap(GTLS_HS_CERTIFICATE, cbody);
    if (o.mut_cert) o.mut_cert(cert_msg);
    absorb(cert_msg);

    static const char label[] = "TLS 1.3, server CertificateVerify";
    /* Built in one piece: GCC 16.2 reports the insert into a 64-byte vector
     * as writing past it. */
    Bytes content(64 + sizeof label, 0x20);
    std::memcpy(content.data() + 64, label, sizeof label);
    Bytes ct = th();
    if (o.cv_wrong_transcript) ct[0] ^= 1;
    content.insert(content.end(), ct.begin(), ct.end());
    Bytes sig(64);
    if (o.cv_sign) {
      sig = o.cv_sign(content);
    }
    else {
      ASSERT_EQ(gsec_ed25519_sign(seed_of(o.cv_key_tag).data(), content.data(), content.size(),
                    sig.data()), GSEC_OK);
    }
    Bytes cvb;
    put16(cvb, o.cv_scheme);
    put16(cvb, sig.size());
    cvb.insert(cvb.end(), sig.begin(), sig.end());
    cv_msg = wrap(GTLS_HS_CERTIFICATE_VERIFY, cvb);
    if (o.mut_cv) o.mut_cv(cv_msg);
    absorb(cv_msg);

    Bytes fin(gtls_hash_len(hash));
    Bytes ft = th();
    ASSERT_EQ(t_finished_verify_data(hash, sched.s_hs, ft.data(), fin.data()), GTLS_OK);
    if (o.bad_finished) fin[0] ^= 1;
    fin_msg = wrap(GTLS_HS_FINISHED, fin);
    if (o.mut_fin) o.mut_fin(fin_msg);
    absorb(fin_msg);
    Bytes t2 = th();
    ASSERT_EQ(gtls_schedule_master(&sched, t2.data()), GTLS_OK);
    Bytes cfin(gtls_hash_len(hash));
    ASSERT_EQ(t_finished_verify_data(hash, sched.c_hs, t2.data(), cfin.data()), GTLS_OK);
    expected_client_finished = wrap(GTLS_HS_FINISHED, cfin);
    selected = true;
  }

  /**
   * After a CertificateRequest: absorb the client's Certificate (and
   * CertificateVerify) into the transcript and return the Finished the
   * client must send over it.
   */
  Bytes client_finished_after(const std::vector<Bytes> & answer) {
    for (const Bytes & m : answer) absorb(m);
    Bytes t = th();
    Bytes cfin(gtls_hash_len(hash));
    EXPECT_EQ(t_finished_verify_data(hash, sched.c_hs, t.data(), cfin.data()), GTLS_OK);
    return wrap(GTLS_HS_FINISHED, cfin);
  }

  Bytes flight() const {
    Bytes out = ee_wire;
    out.insert(out.end(), cr_msg.begin(), cr_msg.end());
    out.insert(out.end(), cert_msg.begin(), cert_msg.end());
    out.insert(out.end(), cv_msg.begin(), cv_msg.end());
    out.insert(out.end(), fin_msg.begin(), fin_msg.end());
    return out;
  }
};

/** Everything needed to run a real client against a simulated server. */
struct World {
  Pki pki;
  std::unique_ptr<Trust> trust;
  GTLS_Context * ctx = nullptr;
  GTLS_Conn * conn = nullptr;
  std::string host = "example.test";
  const GTLS_Allocator * allocator = nullptr;
  GTLS_ContextConfig cfg;
  std::vector<const char *> alpn;
  GTLS_Limits limits;
  int64_t now = kNow;
  ScriptedRandom * rnd = nullptr;

  World() {
    trust.reset(new Trust({pki.root}));
    gtls_context_config_default(&cfg);
    gtls_limits_default(&limits);
  }
  ~World() {
    gtls_conn_free(conn);
    gtls_context_free(ctx);
  }

  SimOptions server_options() const {
    SimOptions o;
    o.chain = {pki.leaf, pki.inter};
    return o;
  }

  void build() {
    cfg.trust = trust->store;
    cfg.limits = &limits;
    if (!alpn.empty()) {
      cfg.alpn = alpn.data();
      cfg.alpn_count = alpn.size();
    }
    GTLS_Result r = gtls_context_new(allocator, &cfg, &ctx);
    ASSERT_EQ(r, GTLS_OK);
    ASSERT_EQ(gtls_conn_new(ctx, host.data(), host.size(), &conn), GTLS_OK);
  }

  Bytes out(GTLS_Epoch e) {
    const unsigned char * p = nullptr;
    size_t n = 0;
    EXPECT_EQ(gtls_conn_pending_output(conn, e, &p, &n), GTLS_OK);
    return n == 0 ? Bytes() : Bytes(p, p + n);
  }
  void drain(GTLS_Epoch e) {
    Bytes b = out(e);
    EXPECT_EQ(gtls_conn_consume_output(conn, e, b.size()), GTLS_OK);
  }

  GTLS_Result feed(GTLS_Epoch e, const Bytes & b, size_t chunk = 0) {
    if (chunk == 0 || b.empty()) {
      GTLS_Result r = gtls_conn_feed(conn, e, b.data(), b.size(), now);
      EXPECT_SCRATCH_WIPED(conn);
      return r;
    }
    for (size_t at = 0; at < b.size(); at += chunk) {
      size_t n = b.size() - at < chunk ? b.size() - at : chunk;
      GTLS_Result r = gtls_conn_feed(conn, e, b.data() + at, n, now);
      EXPECT_SCRATCH_WIPED(conn);
      if (r != GTLS_OK) {
        return r;
      }
    }
    return GTLS_OK;
  }

  /**
   * Run the whole handshake against @p server, a message at a time, and
   * return the first result that was not OK. @p chunk splits each feed.
   */
  GTLS_Result run(SimServer & server, size_t chunk = 0) {
    GTLS_Result r = gtls_conn_start(conn);
    if (r != GTLS_OK) {
      return r;
    }
    Bytes ch = out(GTLS_EPOCH_INITIAL);
    drain(GTLS_EPOCH_INITIAL);
    server.accept_hello(ch);
    if (server.wants_retry) {
      r = feed(GTLS_EPOCH_INITIAL, server.hrr_msg, chunk);
      if (r != GTLS_OK) {
        return r;
      }
      Bytes ch2 = out(GTLS_EPOCH_INITIAL);
      drain(GTLS_EPOCH_INITIAL);
      server.accept_hello(ch2);
    }
    r = feed(GTLS_EPOCH_INITIAL, server.sh_msg, chunk);
    if (r != GTLS_OK) {
      return r;
    }
    const Bytes * msgs[] = {&server.ee_wire, &server.cr_msg, &server.cert_msg, &server.cv_msg, &server.fin_msg};
    for (const Bytes * m : msgs) {
      if (m == &server.cr_msg && m->empty()) {
        continue; /* no request */
      }
      r = feed(GTLS_EPOCH_HANDSHAKE, *m, chunk);
      if (r != GTLS_OK) {
        return r;
      }
    }
    return GTLS_OK;
  }
};

/* ------------------------------------------------------- a TLS 1.2 server */

/**
 * What the scripted TLS 1.2 server does, and each way it can do it wrong. The
 * defaults are a correct RFC 5246 / RFC 9325 server: EMS, an empty
 * renegotiation_info, uncompressed points, the whole first flight in one
 * record (as common servers send it).
 */
struct Sim12Options {
  unsigned suite = 0xC02B;
  GTLS_Group group = GTLS_GROUP_X25519;
  unsigned scheme = 0x0807;
  std::vector<Bytes> chain;
  const GCERT_Key * key = nullptr;
  /* The ServerHello. */
  unsigned legacy_version = 0x0303;
  unsigned supported_version = 0;   /* when nonzero, a supported_versions extension with it */
  int sentinel = 0;                 /* 0 none, 2 the TLS 1.2 one (...01), 3 the TLS 1.1 one (...00) */
  unsigned compression = 0;
  int ems = 1;                      /* 0 absent, 1 empty, 2 with a byte in it */
  int reneg = 1;                    /* 0 absent, 1 {0}, 2 {1, 0x55} */
  Bytes point_formats = Bytes{1, 0};  /* the extension body; empty: not sent */
  Bytes alpn;                       /* the protocol chosen; empty: not sent */
  bool ack_sni = false;
  bool echo_session_id = false;
  Bytes session_id = Bytes(32, 0x5a);  /* the id of a full handshake */
  std::vector<Bytes> sh_extras;
  /* A CertificateStatus (RFC 6066 section 8), whole body; empty: none sent. */
  Bytes status_body;
  int status_at = 1;                /* 1 after the Certificate (its place), 2 after the
                                       ServerKeyExchange, 3 before the Certificate */
  /* The ServerKeyExchange. */
  unsigned curve_type = 3;
  unsigned ske_group = 0;           /* when nonzero, named in place of the group's own */
  std::function<void(Bytes &)> mut_point;
  int flip_signed = -1;             /* sign over a flipped byte: 0 client random, 1 server random, 2 params */
  bool flip_signature = false;
  /* The rest of the flight. */
  bool cert_request = false;
  bool cert_request_twice = false;  /* with cert_request, the request sent twice */
  Bytes cr_body;                    /* with cert_request, the CertificateRequest's body; empty: types
                                       {ecdsa_sign}, schemes {0x0403}, no CAs */
  Bytes shd_body;
  bool hello_request_in_flight = false;
  bool separate_records = false;    /* one record per message */
  unsigned late_record_version = 0x0303;  /* the version of the records after the first */
  size_t ccs_at = 0;                /* when nonzero, a CCS record ahead of the first flight's message at this index */
  bool second_ccs = false;
  bool bad_finished = false;
  int finished_len = 12;
  bool flight_after_shd = false;    /* a HelloRequest in the record that ends the plaintext flight: the ServerHelloDone's, or resuming the ServerHello's (and NewSessionTicket's) */
  Bytes before_first_record;        /* whole records put ahead of the first flight */
  Bytes after_first_record;         /* whole records put after the first flight's first record */
  std::function<void(Bytes &)> mut_sh, mut_cert, mut_ske, mut_fin;
  /* Resumption (RFC 5077, RFC 5246 section 7.3). */
  bool ack_ticket = false;          /* an empty session_ticket in the ServerHello */
  bool send_ticket = false;         /* a NewSessionTicket where it belongs: after the client's
                                       Finished, or after the ServerHello when resuming */
  Bytes ticket = Bytes(48, 0x7e);   /* the ticket it holds */
  uint32_t ticket_hint = 7200;
  std::function<void(Bytes &)> mut_nst;
  bool ticket_after_shd = false;    /* the NewSessionTicket in the first flight, after ServerHelloDone */
  bool ticket_after_ccs = false;    /* the NewSessionTicket after the ChangeCipherSpec, sealed */
  Bytes resume_master;              /* when set, an abbreviated handshake under this master
                                       secret that echoes the client's session id */
  bool status_on_resume = false;    /* resuming, a CertificateStatus of status_body right
                                       after the ServerHello, where none belongs */
};

/** A plaintext or protected record, as the stream carries it. */
struct Record12 {
  unsigned type;
  unsigned version;
  Bytes body;
};

inline std::vector<Record12> split_records(const Bytes & wire) {
  std::vector<Record12> out;
  size_t at = 0;
  while (at + 5 <= wire.size()) {
    size_t n = (static_cast<size_t>(wire[at + 3]) << 8) | wire[at + 4];
    if (at + 5 + n > wire.size()) {
      break;
    }
    out.push_back(Record12{wire[at], (static_cast<unsigned>(wire[at + 1]) << 8) | wire[at + 2],
        Bytes(wire.begin() + at + 5, wire.begin() + at + 5 + n)});
    at += 5 + n;
  }
  EXPECT_EQ(at, wire.size()) << "a record cut short";
  return out;
}

inline Bytes plain_record(unsigned type, unsigned version, const Bytes & body) {
  Bytes r{static_cast<unsigned char>(type), static_cast<unsigned char>(version >> 8),
      static_cast<unsigned char>(version)};
  r.push_back(static_cast<unsigned char>(body.size() >> 8));
  r.push_back(static_cast<unsigned char>(body.size()));
  r.insert(r.end(), body.begin(), body.end());
  return r;
}

/**
 * A TLS 1.2 server built from this library's own S0, S1 and S2 pieces (each
 * pinned against an independent oracle), over the record stream: what the
 * client's state machine meets, message by message and record by record.
 */
class Sim12Server {
 public:
  Sim12Options o;
  GTLS_Transcript tr;
  GTLS_Hash hash = GTLS_HASH_NONE;
  Bytes client_random, server_random, client_session_id;
  Bytes master;
  GTLS_RecordKeys rd, wr;
  bool keyed = false;
  bool client_finished_ok = false;
  bool hold_finished = false; /* accept_flight returns the ChangeCipherSpec alone; the Finished is kept unsealed */
  Bytes finished_msg;         /* the server's Finished, as sent or held */
  Bytes flight1;              /* the first flight's records */
  Bytes sh_msg, cert_msg, status_msg, ske_msg, shd_msg, nst_msg;
  bool offered_ticket = false; /* the ClientHello carried session_ticket */
  Bytes client_ticket;         /* ... holding this */
  bool resuming = false;
  std::vector<Record12> client_plain;   /* what the client sent, opened */
  Bytes raw;                   /* every handshake message absorbed, back to back */
  Bytes cr_msg;                /* the CertificateRequest sent, if one was */
  Bytes client_cert_msg;       /* the client's Certificate, when a request was sent */
  Bytes client_cv_msg;         /* its CertificateVerify, when it sent one */
  bool client_cv_ok = false;   /* that CertificateVerify verified over raw through the ClientKeyExchange */
  Bytes session_hash;          /* the transcript hash through the ClientKeyExchange */

  explicit Sim12Server(const Sim12Options & opts) : o(opts) {
    std::memset(&rd, 0, sizeof rd);
    std::memset(&wr, 0, sizeof wr);
    gtls_transcript_init(&tr);
  }
  ~Sim12Server() {
    gtls_transcript_wipe(&tr);
    gsec_wipe(&rd, sizeof rd);
    gsec_wipe(&wr, sizeof wr);
  }
  Sim12Server(const Sim12Server &) = delete;
  Sim12Server & operator=(const Sim12Server &) = delete;

  void absorb(const Bytes & m) {
    raw.insert(raw.end(), m.begin(), m.end());
    ASSERT_EQ(gtls_transcript_update(&tr, m.data(), m.size()), GTLS_OK);
  }

  Bytes th() {
    Bytes out(GTLS_HASH_MAX);
    EXPECT_EQ(gtls_transcript_snapshot(&tr, hash, out.data()), GTLS_OK);
    out.resize(gtls_hash_len(hash));
    return out;
  }

  /** The server's ephemeral key on @p group: fixed, the public half returned. */
  static Bytes server_public(GTLS_Group group) {
    if (group == GTLS_GROUP_X25519) {
      Bytes pub(32);
      EXPECT_EQ(gsec_x25519_public(Bytes(32, 0x55).data(), pub.data()), GSEC_OK);
      return pub;
    }
    size_t w = group == GTLS_GROUP_SECP256R1 ? 32 : 48;
    Bytes raw(2 * w);
    if (w == 32) {
      EXPECT_EQ(gsec_ecdh_p256_public(Bytes(32, 0x11).data(), raw.data()), GSEC_OK);
    } else {
      EXPECT_EQ(gsec_ecdh_p384_public(Bytes(48, 0x11).data(), raw.data()), GSEC_OK);
    }
    Bytes pub{4};
    pub.insert(pub.end(), raw.begin(), raw.end());
    return pub;
  }

  bool premaster(const Bytes & client, Bytes * out) const {
    if (o.group == GTLS_GROUP_X25519) {
      out->assign(32, 0);
      return client.size() == 32 &&
          gsec_x25519(Bytes(32, 0x55).data(), client.data(), out->data()) == GSEC_OK;
    }
    if (o.group == GTLS_GROUP_SECP256R1) {
      out->assign(32, 0);
      return client.size() == 65 &&
          gsec_ecdh_p256(Bytes(32, 0x11).data(), client.data() + 1, out->data()) == GSEC_OK;
    }
    out->assign(48, 0);
    return client.size() == 97 &&
        gsec_ecdh_p384(Bytes(48, 0x11).data(), client.data() + 1, out->data()) == GSEC_OK;
  }

  /** Take the client's first records (its ClientHello) and build the first flight. */
  void accept_hello(const Bytes & wire) {
    Bytes ch;
    for (const Record12 & r : split_records(wire)) {
      if (r.type == GTLS_CT_HANDSHAKE) {  /* a 1.3 client's CCS and early records are not */
        ch.insert(ch.end(), r.body.begin(), r.body.end());
      }
    }
    GTLS_Limits lim;
    gtls_limits_default(&lim);
    GTLS_ClientHello h;
    ASSERT_EQ(gtls_msg_parse_client_hello(ch.data() + 4, ch.size() - 4, &lim, &h), GTLS_OK);
    client_random.assign(h.random, h.random + 32);
    client_session_id.assign(h.session_id, h.session_id + h.session_id_len);
    {
      GTLS_ClientHello12 h12;
      ASSERT_EQ(gtls_msg_parse_ch_tls12(&h, &h12), GTLS_OK);
      offered_ticket = h12.session_ticket != 0;
      client_ticket.assign(h12.ticket, h12.ticket + h12.ticket_len);
    }
    resuming = !o.resume_master.empty();
    if (!gtls_tls12_suite_params(o.suite, &hash, nullptr, nullptr, nullptr)) {
      hash = GTLS_HASH_SHA256; /* a suite the client should refuse */
    }
    ASSERT_EQ(gtls_transcript_select(&tr, hash), GTLS_OK);
    absorb(ch);

    server_random.assign(32, 0x77);
    if (o.sentinel != 0) {
      const unsigned char tail[7] = {0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44};
      std::memcpy(server_random.data() + 24, tail, 7);
      server_random[31] = o.sentinel == 2 ? 1 : 0;
    }
    std::vector<Bytes> exts;
    if (o.supported_version != 0) {
      Bytes v;
      SimServer::put16(v, o.supported_version);
      exts.push_back(SimServer::ext(GTLS_EXT_SUPPORTED_VERSIONS, v));
    }
    if (o.ems != 0) {
      exts.push_back(SimServer::ext(GTLS_EXT_EXTENDED_MASTER_SECRET, o.ems == 2 ? Bytes{0} : Bytes()));
    }
    if (o.reneg != 0) {
      exts.push_back(SimServer::ext(GTLS_EXT_RENEGOTIATION_INFO,
          o.reneg == 2 ? Bytes{1, 0x55} : Bytes{0}));
    }
    if (!o.point_formats.empty()) {
      exts.push_back(SimServer::ext(GTLS_EXT_EC_POINT_FORMATS, o.point_formats));
    }
    if (!o.alpn.empty()) {
      Bytes a;
      SimServer::put16(a, o.alpn.size() + 1);
      a.push_back(static_cast<unsigned char>(o.alpn.size()));
      a.insert(a.end(), o.alpn.begin(), o.alpn.end());
      exts.push_back(SimServer::ext(GTLS_EXT_ALPN, a));
    }
    if (o.ack_sni) {
      exts.push_back(SimServer::ext(GTLS_EXT_SERVER_NAME, Bytes()));
    }
    if (o.ack_ticket) {
      exts.push_back(SimServer::ext(GTLS_EXT_SESSION_TICKET, Bytes()));
    }
    for (const Bytes & e : o.sh_extras) {
      exts.push_back(e);
    }
    Bytes body;
    SimServer::put16(body, o.legacy_version);
    body.insert(body.end(), server_random.begin(), server_random.end());
    Bytes sid = o.echo_session_id || resuming ? client_session_id : o.session_id;
    body.push_back(static_cast<unsigned char>(sid.size()));
    body.insert(body.end(), sid.begin(), sid.end());
    SimServer::put16(body, o.suite);
    body.push_back(static_cast<unsigned char>(o.compression));
    if (!exts.empty()) {
      Bytes blk = SimServer::ext_block(exts);
      body.insert(body.end(), blk.begin(), blk.end());
    }
    sh_msg = SimServer::wrap(GTLS_HS_SERVER_HELLO, body);
    if (o.mut_sh) o.mut_sh(sh_msg);
    absorb(sh_msg);
    nst_msg = new_session_ticket();
    if (resuming) {
      abbreviated_flight();
      return;
    }

    std::vector<const unsigned char *> ders;
    std::vector<size_t> lens;
    for (const Bytes & c : o.chain) {
      ders.push_back(c.data());
      lens.push_back(c.size());
    }
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1u << 20);
    if (!ders.empty()) {
      ASSERT_EQ(gtls_msg_build_certificate12(ders.data(), lens.data(), ders.size(), &b), GTLS_OK);
      cert_msg.assign(b.data, b.data + b.len);
    } else {
      cert_msg = SimServer::wrap(GTLS_HS_CERTIFICATE, Bytes{0, 0, 0});
    }
    gtls_buf_free(&b);
    if (o.mut_cert) o.mut_cert(cert_msg);
    if (!o.status_body.empty()) {
      status_msg = SimServer::wrap(GTLS_HS_CERTIFICATE_STATUS, o.status_body);
    }
    if (!status_msg.empty() && o.status_at == 3) absorb(status_msg);
    absorb(cert_msg);
    if (!status_msg.empty() && o.status_at == 1) absorb(status_msg);

    Bytes point = server_public(o.group);
    if (o.mut_point) o.mut_point(point);
    Bytes params{static_cast<unsigned char>(o.curve_type)};
    SimServer::put16(params, o.ske_group != 0 ? o.ske_group : static_cast<unsigned>(o.group));
    params.push_back(static_cast<unsigned char>(point.size()));
    params.insert(params.end(), point.begin(), point.end());
    Bytes signed_part = client_random;
    signed_part.insert(signed_part.end(), server_random.begin(), server_random.end());
    signed_part.insert(signed_part.end(), params.begin(), params.end());
    if (o.flip_signed == 0) signed_part[0] ^= 1;
    if (o.flip_signed == 1) signed_part[32] ^= 1;
    if (o.flip_signed == 2) signed_part[signed_part.size() - 1] ^= 1;
    Bytes sig(GCERT_SIG_MAX);
    size_t sig_len = 0;
    if (o.key != nullptr) {
      GCERT_Result sr = gcert_key_sign_tls12(o.key, static_cast<GCERT_SigScheme>(o.scheme),
          signed_part.data(), signed_part.size(), sig.data(), sig.size(), &sig_len);
      if (sr != GCERT_OK) {
        /* A scheme the key cannot make (the test wants the client to refuse
         * it before it looks at the signature): any bytes will do. */
        sig_len = 64;
      }
    } else {
      sig_len = 64;
    }
    sig.resize(sig_len);
    if (o.flip_signature) sig[sig.size() / 2] ^= 1;
    Bytes ske = params;
    SimServer::put16(ske, o.scheme);
    SimServer::put16(ske, sig.size());
    ske.insert(ske.end(), sig.begin(), sig.end());
    ske_msg = SimServer::wrap(GTLS_HS_SERVER_KEY_EXCHANGE, ske);
    if (o.mut_ske) o.mut_ske(ske_msg);
    absorb(ske_msg);
    if (!status_msg.empty() && o.status_at == 2) absorb(status_msg);

    if (o.cert_request) {
      cr_msg = SimServer::wrap(GTLS_HS_CERTIFICATE_REQUEST,
          o.cr_body.empty() ? Bytes{1, 64, 0, 2, 4, 3, 0, 0} : o.cr_body);
      absorb(cr_msg);
      if (o.cert_request_twice) absorb(cr_msg);
    }
    shd_msg = SimServer::wrap(GTLS_HS_SERVER_HELLO_DONE, o.shd_body);
    absorb(shd_msg);

    std::vector<Bytes> msgs = {sh_msg};
    if (o.hello_request_in_flight) {
      msgs.push_back(SimServer::wrap(GTLS_HS_HELLO_REQUEST, Bytes()));
    }
    if (!status_msg.empty() && o.status_at == 3) msgs.push_back(status_msg);
    msgs.push_back(cert_msg);
    if (!status_msg.empty() && o.status_at == 1) msgs.push_back(status_msg);
    msgs.push_back(ske_msg);
    if (!status_msg.empty() && o.status_at == 2) msgs.push_back(status_msg);
    if (o.cert_request) {
      msgs.push_back(cr_msg);
      if (o.cert_request_twice) msgs.push_back(cr_msg);
    }
    msgs.push_back(shd_msg);
    if (o.ticket_after_shd) {
      msgs.push_back(nst_msg);
    }
    if (o.flight_after_shd) {
      msgs.push_back(SimServer::wrap(GTLS_HS_HELLO_REQUEST, Bytes()));
    }
    if (o.ccs_at != 0 && o.ccs_at < msgs.size()) {
      std::vector<Bytes> before(msgs.begin(), msgs.begin() + static_cast<long>(o.ccs_at));
      std::vector<Bytes> after(msgs.begin() + static_cast<long>(o.ccs_at), msgs.end());
      flight1 = build_records(before);
      Bytes ccs = plain_record(GTLS_CT_CHANGE_CIPHER_SPEC, 0x0303, Bytes{1});
      flight1.insert(flight1.end(), ccs.begin(), ccs.end());
      Bytes rest = build_records(after, true);
      flight1.insert(flight1.end(), rest.begin(), rest.end());
      return;
    }
    flight1 = build_records(msgs);
    if (!o.after_first_record.empty()) {
      size_t n = 5u + ((static_cast<size_t>(flight1[3]) << 8) | flight1[4]);
      flight1.insert(flight1.begin() + static_cast<long>(n), o.after_first_record.begin(),
          o.after_first_record.end());
    }
    flight1.insert(flight1.begin(), o.before_first_record.begin(), o.before_first_record.end());
  }

  /** The NewSessionTicket this server sends (RFC 5077 section 3.3), built by hand. */
  Bytes new_session_ticket() const {
    Bytes b;
    for (int i = 3; i >= 0; i--) b.push_back(static_cast<unsigned char>(o.ticket_hint >> (8 * i)));
    SimServer::put16(b, o.ticket.size());
    b.insert(b.end(), o.ticket.begin(), o.ticket.end());
    Bytes m = SimServer::wrap(GTLS_HS_NEW_SESSION_TICKET, b);
    if (o.mut_nst) o.mut_nst(m);
    return m;
  }

  /** Keys from the master secret and the two randoms, both directions. */
  void install_keys() {
    GTLS_Tls12Keys keys;
    EXPECT_EQ(gtls_tls12_traffic_keys(o.suite, master.data(), client_random.data(),
                  server_random.data(), &keys), GTLS_OK);
    EXPECT_EQ(gtls_record12_keys_install(&rd, o.suite, &keys, 1, 0), GTLS_OK);
    EXPECT_EQ(gtls_record12_keys_install(&wr, o.suite, &keys, 0, 0), GTLS_OK);
    gsec_wipe(&keys, sizeof keys);
    keyed = true;
  }

  /** The server's Finished over the transcript so far, as the options make it; absorbed. */
  Bytes server_finished() {
    Bytes sf(12);
    Bytes t = th();
    EXPECT_EQ(t_tls12_finished_verify_data(hash, master.data(), 0, t.data(), sf.data()),
        GTLS_OK);
    if (o.bad_finished) sf[3] ^= 1;
    sf.resize(static_cast<size_t>(o.finished_len), 0x42);
    Bytes fin_msg = SimServer::wrap(GTLS_HS_FINISHED, sf);
    if (o.mut_fin) o.mut_fin(fin_msg);
    finished_msg = fin_msg;
    absorb(fin_msg);
    return fin_msg;
  }

  /**
   * Resuming (RFC 5246 section 7.3): ServerHello, a NewSessionTicket when
   * asked, then the ChangeCipherSpec and the Finished, in flight1.
   */
  void abbreviated_flight() {
    master = o.resume_master;
    std::vector<Bytes> msgs = {sh_msg};
    if (o.status_on_resume) {
      status_msg = SimServer::wrap(GTLS_HS_CERTIFICATE_STATUS, o.status_body);
      msgs.push_back(status_msg);
      absorb(status_msg);
    }
    if (o.send_ticket) {
      msgs.push_back(nst_msg);
      absorb(nst_msg);
    }
    if (o.flight_after_shd) {
      msgs.push_back(SimServer::wrap(GTLS_HS_HELLO_REQUEST, Bytes()));
    }
    install_keys();
    Bytes fin = server_finished();
    flight1 = build_records(msgs);
    flight1.insert(flight1.begin(), o.before_first_record.begin(), o.before_first_record.end());
    Bytes ccs = plain_record(GTLS_CT_CHANGE_CIPHER_SPEC, 0x0303, Bytes{1});
    flight1.insert(flight1.end(), ccs.begin(), ccs.end());
    if (o.second_ccs) {
      flight1.insert(flight1.end(), ccs.begin(), ccs.end());
    }
    if (o.ticket_after_ccs) {
      Bytes sealed = seal(GTLS_CT_HANDSHAKE, nst_msg);
      flight1.insert(flight1.end(), sealed.begin(), sealed.end());
    }
    if (hold_finished) {
      return;
    }
    Bytes sealed = seal(GTLS_CT_HANDSHAKE, fin);
    flight1.insert(flight1.end(), sealed.begin(), sealed.end());
  }

  /**
   * Resuming: take the client's ChangeCipherSpec and Finished, which come
   * after the server's, and check them.
   */
  void accept_finish(const Bytes & wire) {
    std::vector<Record12> recs = split_records(wire);
    EXPECT_EQ(recs.size(), 2u) << "ChangeCipherSpec, Finished";
    if (recs.size() != 2u) return;
    EXPECT_EQ(recs[0].type, GTLS_CT_CHANGE_CIPHER_SPEC);
    EXPECT_EQ(recs[0].body, Bytes{1});
    EXPECT_EQ(recs[1].type, GTLS_CT_HANDSHAKE);
    Bytes header = plain_record(recs[1].type, recs[1].version, recs[1].body);
    Bytes fin(GTLS_RECORD_CIPHERTEXT_MAX);
    size_t fin_len = 0;
    EXPECT_EQ(gtls_record12_open(&rd, header.data(), header.data() + 5, recs[1].body.size(),
                  fin.data(), &fin_len), GTLS_OK);
    fin.resize(fin_len);
    Bytes want(12);
    Bytes t = th();
    EXPECT_EQ(t_tls12_finished_verify_data(hash, master.data(), 1, t.data(), want.data()),
        GTLS_OK);
    client_finished_ok = fin == SimServer::wrap(GTLS_HS_FINISHED, want);
    EXPECT_TRUE(client_finished_ok) << "the client's Finished";
    absorb(fin);
  }

  /** The messages as records: one record, or one each; the first record says 1.2 always. */
  Bytes build_records(const std::vector<Bytes> & msgs, bool none_first = false) const {
    Bytes out;
    if (!o.separate_records) {
      Bytes all;
      for (const Bytes & m : msgs) all.insert(all.end(), m.begin(), m.end());
      return plain_record(GTLS_CT_HANDSHAKE, none_first ? o.late_record_version : 0x0303, all);
    }
    bool first = !none_first;
    for (const Bytes & m : msgs) {
      Bytes r = plain_record(GTLS_CT_HANDSHAKE, first ? 0x0303 : o.late_record_version, m);
      out.insert(out.end(), r.begin(), r.end());
      first = false;
    }
    return out;
  }

  /**
   * Take the client's second flight (its Certificate when a request was sent,
   * ClientKeyExchange, its CertificateVerify when the Certificate had a
   * chain, ChangeCipherSpec, Finished), check it, and return the server's
   * ChangeCipherSpec and Finished. The session hash runs through the
   * ClientKeyExchange, the Certificate included (RFC 7627 section 3), and the
   * CertificateVerify is checked over every message before it, as sent (RFC
   * 5246 section 7.4.8), both from this server's own copies.
   */
  Bytes accept_flight(const Bytes & wire) {
    std::vector<Record12> recs = split_records(wire);
    size_t n_hs = 0;
    Bytes hs;
    while (n_hs < recs.size() && recs[n_hs].type == GTLS_CT_HANDSHAKE) {
      EXPECT_EQ(recs[n_hs].version, 0x0303u);
      hs.insert(hs.end(), recs[n_hs].body.begin(), recs[n_hs].body.end());
      n_hs++;
    }
    EXPECT_EQ(recs.size(), n_hs + 2u) << "the handshake messages, ChangeCipherSpec, Finished";
    if (n_hs == 0 || recs.size() != n_hs + 2u) return Bytes();
    EXPECT_EQ(recs[n_hs].type, GTLS_CT_CHANGE_CIPHER_SPEC);
    EXPECT_EQ(recs[n_hs].body, Bytes{1});
    EXPECT_EQ(recs[n_hs + 1].type, GTLS_CT_HANDSHAKE);
    std::vector<Bytes> msgs;
    for (size_t at = 0; at + 4 <= hs.size();) {
      size_t n = (static_cast<size_t>(hs[at + 1]) << 16) | (static_cast<size_t>(hs[at + 2]) << 8) | hs[at + 3];
      EXPECT_LE(at + 4 + n, hs.size()) << "a message cut short";
      if (at + 4 + n > hs.size()) return Bytes();
      msgs.push_back(Bytes(hs.begin() + at, hs.begin() + at + 4 + n));
      at += 4 + n;
    }
    size_t m = 0;
    GTLS_Limits lim;
    gtls_limits_default(&lim);
    GTLS_CertificateMsg cert;
    std::memset(&cert, 0, sizeof cert);
    if (o.cert_request) {
      EXPECT_TRUE(m < msgs.size() && msgs[m][0] == GTLS_HS_CERTIFICATE) << "the client's Certificate first";
      if (m >= msgs.size() || msgs[m][0] != GTLS_HS_CERTIFICATE) return Bytes();
      client_cert_msg = msgs[m++];
      EXPECT_EQ(gtls_msg_parse_client_certificate12(client_cert_msg.data() + 4,
                    client_cert_msg.size() - 4, &lim, &cert), GTLS_OK);
      absorb(client_cert_msg);
    }
    EXPECT_TRUE(m < msgs.size() && msgs[m][0] == GTLS_HS_CLIENT_KEY_EXCHANGE) << "ClientKeyExchange";
    if (m >= msgs.size() || msgs[m][0] != GTLS_HS_CLIENT_KEY_EXCHANGE) return Bytes();
    const Bytes cke = msgs[m++];
    Bytes point(cke.begin() + 5, cke.end());
    EXPECT_EQ(static_cast<size_t>(cke[4]), point.size());
    absorb(cke);
    Bytes pms;
    EXPECT_TRUE(premaster(point, &pms)) << "the client's point";
    session_hash = th();
    master.assign(48, 0);
    EXPECT_EQ(gtls_tls12_master_secret(hash, pms.data(), pms.size(), session_hash.data(),
                  master.data()), GTLS_OK);
    if (cert.count != 0) {
      EXPECT_TRUE(m < msgs.size() && msgs[m][0] == GTLS_HS_CERTIFICATE_VERIFY) << "CertificateVerify";
      if (m >= msgs.size() || msgs[m][0] != GTLS_HS_CERTIFICATE_VERIFY) return Bytes();
      client_cv_msg = msgs[m++];
      GTLS_CertificateVerifyMsg cv;
      GCERT_X509 leaf;
      client_cv_ok = gtls_msg_parse_certificate_verify(client_cv_msg.data() + 4,
                         client_cv_msg.size() - 4, &lim, &cv) == GTLS_OK &&
          gcert_x509_parse(cert.der[0], cert.der_len[0], &leaf) == GCERT_OK &&
          gcert_x509_verify_signature_tls12(&leaf, static_cast<GCERT_SigScheme>(cv.scheme), raw.data(),
              raw.size(), cv.signature, cv.signature_len) == GCERT_OK;
      absorb(client_cv_msg);
    }
    EXPECT_EQ(m, msgs.size()) << "nothing more before the ChangeCipherSpec";
    install_keys();
    /* The client's Finished, opened and checked. */
    const Record12 & fr = recs[n_hs + 1];
    Bytes header = plain_record(fr.type, fr.version, fr.body);
    Bytes fin(GTLS_RECORD_CIPHERTEXT_MAX);
    size_t fin_len = 0;
    EXPECT_EQ(gtls_record12_open(&rd, header.data(), header.data() + 5, fr.body.size(),
                  fin.data(), &fin_len), GTLS_OK);
    fin.resize(fin_len);
    Bytes want(12);
    Bytes t = th();
    EXPECT_EQ(t_tls12_finished_verify_data(hash, master.data(), 1, t.data(), want.data()),
        GTLS_OK);
    Bytes want_msg = SimServer::wrap(GTLS_HS_FINISHED, want);
    client_finished_ok = fin == want_msg;
    EXPECT_TRUE(client_finished_ok) << "the client's Finished";
    absorb(fin);
    /* RFC 5077 section 3.3: the NewSessionTicket goes ahead of the
     * ChangeCipherSpec, and the Finished covers it. */
    Bytes out;
    if (o.send_ticket) {
      absorb(nst_msg);
      out = plain_record(GTLS_CT_HANDSHAKE, 0x0303, nst_msg);
    }
    Bytes fin_msg = server_finished();
    Bytes ccs = plain_record(GTLS_CT_CHANGE_CIPHER_SPEC, 0x0303, Bytes{1});
    out.insert(out.end(), ccs.begin(), ccs.end());
    if (o.second_ccs) {
      Bytes again = plain_record(GTLS_CT_CHANGE_CIPHER_SPEC, 0x0303, Bytes{1});
      out.insert(out.end(), again.begin(), again.end());
    }
    if (o.ticket_after_ccs) {
      Bytes late = seal(GTLS_CT_HANDSHAKE, nst_msg);
      out.insert(out.end(), late.begin(), late.end());
    }
    if (hold_finished) {
      return out;
    }
    Bytes sealed = seal(GTLS_CT_HANDSHAKE, fin_msg);
    out.insert(out.end(), sealed.begin(), sealed.end());
    return out;
  }

  /** One record under the server's write keys. */
  Bytes seal(unsigned type, const Bytes & pt) {
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1u << 20);
    EXPECT_EQ(gtls_record12_seal(&wr, type, pt.data(), pt.size(), &b), GTLS_OK);
    Bytes out(b.data, b.data + b.len);
    gtls_buf_free(&b);
    return out;
  }

  /** Open every record the client sent under keys; returns false on any failure. */
  bool open(const Bytes & wire, std::vector<Record12> * out) {
    for (const Record12 & r : split_records(wire)) {
      Bytes header = plain_record(r.type, r.version, r.body);
      Bytes pt(GTLS_RECORD_CIPHERTEXT_MAX);
      size_t n = 0;
      if (r.version != 0x0303u ||
          gtls_record12_open(&rd, header.data(), header.data() + 5, r.body.size(), pt.data(),
              &n) != GTLS_OK) {
        return false;
      }
      pt.resize(n);
      out->push_back(Record12{r.type, r.version, pt});
    }
    return true;
  }
};

/**
 * What a ::Sim12Client sends after the server's first flight, and how. The
 * defaults are a well-behaved client: ClientKeyExchange with its point, one
 * ChangeCipherSpec, then its Finished under its keys, one record each.
 */
struct Sim12ClientOptions {
  std::function<void(Bytes &)> mut_point;   /* the point in ClientKeyExchange */
  bool certificate_first = false;   /* a Certificate (empty) ahead of ClientKeyExchange */
  bool ccs_first = false;           /* the ChangeCipherSpec ahead of ClientKeyExchange */
  int ccs_count = 1;                /* ChangeCipherSpec records after ClientKeyExchange */
  bool flip_finished = false;       /* one byte of verify_data flipped */
  int finished_len = 12;
  /* Its answer to a CertificateRequest (RFC 5246 sections 7.4.6 and 7.4.8). */
  std::vector<Bytes> chain;         /* the Certificate's chain; empty: an empty Certificate */
  const GCERT_Key * key = nullptr;  /* signs the CertificateVerify */
  unsigned cv_scheme = 0x0807;      /* the scheme it signs under */
  unsigned cv_scheme_on_wire = 0;   /* when nonzero, the scheme the message names in its place */
  bool omit_certificate = false;    /* no Certificate though one was asked for */
  bool omit_cv = false;             /* no CertificateVerify after a chain */
  bool cv_anyway = false;           /* a CertificateVerify after an empty Certificate */
  int cv_skip = -1;                 /* signed over the messages without the one at this index
                                       (0 the ClientHello ... in the order they went) */
  bool flip_cv = false;             /* one byte of the signature flipped */
  bool empty_cv = false;            /* an empty signature (well formed: RFC 5246 section 7.4.8) */
};

/**
 * A TLS 1.2 client built from this library's own S1 and S2 pieces (each
 * pinned against an independent oracle), the counterpart of ::Sim12Server:
 * it reads a server's first flight from the wire, answers it, and checks
 * the server's ChangeCipherSpec and Finished. It holds a fixed private key
 * on each group, the ones client_share (hello.h) uses: X25519 0x33...,
 * P-256 and P-384 0x21....
 */
class Sim12Client {
 public:
  Sim12ClientOptions o;
  GTLS_Transcript tr;
  GTLS_Hash hash = GTLS_HASH_NONE;
  unsigned suite = 0;
  unsigned group = 0;
  Bytes client_random, server_random, server_point, master;
  Bytes sh_msg, cert_msg, ske_msg, cr_msg, shd_msg;
  Bytes client_cert_msg, cke_msg, cv_msg;   /* what it sent, when it did */
  Bytes session_hash;               /* the transcript hash through the ClientKeyExchange */
  GTLS_RecordKeys rd, wr;
  bool flight_ok = false;           /* the server's first flight was whole and in order */
  bool server_finished_ok = false;

  explicit Sim12Client(const Sim12ClientOptions & opts = Sim12ClientOptions()) : o(opts) {
    std::memset(&rd, 0, sizeof rd);
    std::memset(&wr, 0, sizeof wr);
    gtls_transcript_init(&tr);
  }
  ~Sim12Client() {
    gtls_transcript_wipe(&tr);
    gsec_wipe(&rd, sizeof rd);
    gsec_wipe(&wr, sizeof wr);
  }
  Sim12Client(const Sim12Client &) = delete;
  Sim12Client & operator=(const Sim12Client &) = delete;

  /** The ClientHello, in a record that says 1.0. It is kept for the transcript. */
  Bytes hello(const Bytes & ch) {
    hello_msg = ch;
    client_random.assign(ch.begin() + 6, ch.begin() + 38);
    return plain_record(GTLS_CT_HANDSHAKE, 0x0301, ch);
  }

  /** The private key this client holds on @p g, and its public half. */
  static Bytes client_point(unsigned g) {
    if (g == GTLS_GROUP_X25519) {
      Bytes pub(32);
      EXPECT_EQ(gsec_x25519_public(Bytes(32, 0x33).data(), pub.data()), GSEC_OK);
      return pub;
    }
    size_t w = g == GTLS_GROUP_SECP256R1 ? 32 : 48;
    Bytes raw(2 * w);
    if (w == 32) {
      EXPECT_EQ(gsec_ecdh_p256_public(Bytes(32, 0x21).data(), raw.data()), GSEC_OK);
    } else {
      EXPECT_EQ(gsec_ecdh_p384_public(Bytes(48, 0x21).data(), raw.data()), GSEC_OK);
    }
    Bytes pub{4};
    pub.insert(pub.end(), raw.begin(), raw.end());
    return pub;
  }

  /** The premaster secret with the server's point. */
  Bytes premaster() const {
    Bytes out;
    if (group == GTLS_GROUP_X25519) {
      out.assign(32, 0);
      EXPECT_EQ(gsec_x25519(Bytes(32, 0x33).data(), server_point.data(), out.data()), GSEC_OK);
    } else if (group == GTLS_GROUP_SECP256R1) {
      out.assign(32, 0);
      EXPECT_EQ(gsec_ecdh_p256(Bytes(32, 0x21).data(), server_point.data() + 1, out.data()), GSEC_OK);
    } else {
      out.assign(48, 0);
      EXPECT_EQ(gsec_ecdh_p384(Bytes(48, 0x21).data(), server_point.data() + 1, out.data()), GSEC_OK);
    }
    return out;
  }

  Bytes th() {
    Bytes out(GTLS_HASH_MAX);
    EXPECT_EQ(gtls_transcript_snapshot(&tr, hash, out.data()), GTLS_OK);
    out.resize(gtls_hash_len(hash));
    return out;
  }

  /**
   * Read the server's first flight (plaintext records that say 1.2) and
   * answer it: what this client sends next, by the options.
   */
  Bytes answer(const Bytes & wire) {
    Bytes hs;
    for (const Record12 & r : split_records(wire)) {
      EXPECT_EQ(r.type, GTLS_CT_HANDSHAKE);
      EXPECT_EQ(r.version, 0x0303u);
      hs.insert(hs.end(), r.body.begin(), r.body.end());
    }
    std::vector<Bytes> msgs;
    size_t at = 0;
    while (at + 4 <= hs.size()) {
      size_t n = (static_cast<size_t>(hs[at + 1]) << 16) | (static_cast<size_t>(hs[at + 2]) << 8) | hs[at + 3];
      if (at + 4 + n > hs.size()) break;
      msgs.push_back(Bytes(hs.begin() + at, hs.begin() + at + 4 + n));
      at += 4 + n;
    }
    const bool asked = msgs.size() == 5u && msgs[3][0] == GTLS_HS_CERTIFICATE_REQUEST;
    flight_ok = (msgs.size() == 4u || asked) && at == hs.size() && msgs[0][0] == GTLS_HS_SERVER_HELLO &&
        msgs[1][0] == GTLS_HS_CERTIFICATE && msgs[2][0] == GTLS_HS_SERVER_KEY_EXCHANGE &&
        msgs.back()[0] == GTLS_HS_SERVER_HELLO_DONE;
    EXPECT_TRUE(flight_ok) << "ServerHello, Certificate, ServerKeyExchange, [CertificateRequest,] ServerHelloDone";
    if (!flight_ok) return Bytes();
    sh_msg = msgs[0];
    cert_msg = msgs[1];
    ske_msg = msgs[2];
    cr_msg = asked ? msgs[3] : Bytes();
    shd_msg = msgs.back();
    GTLS_Limits lim;
    gtls_limits_default(&lim);
    GTLS_ServerHello sh;
    EXPECT_EQ(gtls_msg_parse_server_hello(sh_msg.data() + 4, sh_msg.size() - 4, &lim, &sh), GTLS_OK);
    server_random.assign(sh.random, sh.random + 32);
    suite = sh.suite;
    EXPECT_TRUE(gtls_tls12_suite_params(suite, &hash, nullptr, nullptr, nullptr));
    GTLS_ServerKeyExchange ske;
    EXPECT_EQ(gtls_msg_parse_server_key_exchange(ske_msg.data() + 4, ske_msg.size() - 4, &lim, &ske),
        GTLS_OK);
    group = ske.group;
    server_point.assign(ske.point, ske.point + ske.point_len);
    EXPECT_EQ(gtls_transcript_select(&tr, hash), GTLS_OK);
    std::vector<Bytes> sent = {hello_msg, sh_msg, cert_msg, ske_msg};
    if (asked) sent.push_back(cr_msg);
    sent.push_back(shd_msg);
    for (const Bytes & m : sent) {
      absorb(m);
    }

    Bytes out;
    if (o.ccs_first) {
      append_rec(out, plain_record(GTLS_CT_CHANGE_CIPHER_SPEC, 0x0303, Bytes{1}));
    }
    if ((asked && !o.omit_certificate) || o.certificate_first) {
      Bytes entries;
      for (const Bytes & c : asked ? o.chain : std::vector<Bytes>()) {
        SimServer::put24(entries, static_cast<unsigned>(c.size()));
        entries.insert(entries.end(), c.begin(), c.end());
      }
      Bytes body;
      SimServer::put24(body, static_cast<unsigned>(entries.size()));
      body.insert(body.end(), entries.begin(), entries.end());
      client_cert_msg = SimServer::wrap(GTLS_HS_CERTIFICATE, body);
      absorb(client_cert_msg);
      sent.push_back(client_cert_msg);
      append_rec(out, plain_record(GTLS_CT_HANDSHAKE, 0x0303, client_cert_msg));
    }
    Bytes point = client_point(group);
    Bytes pms = premaster();
    if (o.mut_point) o.mut_point(point);
    Bytes body{static_cast<unsigned char>(point.size())};
    body.insert(body.end(), point.begin(), point.end());
    Bytes cke = SimServer::wrap(GTLS_HS_CLIENT_KEY_EXCHANGE, body);
    cke_msg = cke;
    absorb(cke);
    sent.push_back(cke);
    append_rec(out, plain_record(GTLS_CT_HANDSHAKE, 0x0303, cke));
    session_hash = th();
    const bool chain_sent = asked && !o.omit_certificate && !o.chain.empty();
    if ((chain_sent && !o.omit_cv) || (asked && o.cv_anyway)) {
      Bytes signed_part;
      for (size_t i = 0; i < sent.size(); i++) {
        if (static_cast<int>(i) != o.cv_skip) signed_part.insert(signed_part.end(), sent[i].begin(), sent[i].end());
      }
      Bytes sig(GCERT_SIG_MAX);
      size_t sig_len = 0;
      EXPECT_EQ(gcert_key_sign_tls12(o.key, static_cast<GCERT_SigScheme>(o.cv_scheme), signed_part.data(),
                    signed_part.size(), sig.data(), sig.size(), &sig_len), GCERT_OK);
      sig.resize(sig_len);
      if (o.flip_cv && !sig.empty()) sig[sig.size() / 2] ^= 1;
      if (o.empty_cv) sig.clear();
      Bytes cv;
      SimServer::put16(cv, o.cv_scheme_on_wire != 0 ? o.cv_scheme_on_wire : o.cv_scheme);
      SimServer::put16(cv, static_cast<unsigned>(sig.size()));
      cv.insert(cv.end(), sig.begin(), sig.end());
      cv_msg = SimServer::wrap(GTLS_HS_CERTIFICATE_VERIFY, cv);
      absorb(cv_msg);
      append_rec(out, plain_record(GTLS_CT_HANDSHAKE, 0x0303, cv_msg));
    }
    master.assign(48, 0);
    EXPECT_EQ(gtls_tls12_master_secret(hash, pms.data(), pms.size(), session_hash.data(),
                  master.data()), GTLS_OK);
    GTLS_Tls12Keys keys;
    EXPECT_EQ(gtls_tls12_traffic_keys(suite, master.data(), client_random.data(),
                  server_random.data(), &keys), GTLS_OK);
    EXPECT_EQ(gtls_record12_keys_install(&wr, suite, &keys, 1, 0), GTLS_OK);
    EXPECT_EQ(gtls_record12_keys_install(&rd, suite, &keys, 0, 0), GTLS_OK);
    gsec_wipe(&keys, sizeof keys);
    for (int i = 0; i < o.ccs_count; i++) {
      append_rec(out, plain_record(GTLS_CT_CHANGE_CIPHER_SPEC, 0x0303, Bytes{1}));
    }
    Bytes vd(12);
    Bytes t = th();
    EXPECT_EQ(t_tls12_finished_verify_data(hash, master.data(), 1, t.data(), vd.data()), GTLS_OK);
    if (o.flip_finished) vd[5] ^= 1;
    vd.resize(static_cast<size_t>(o.finished_len), 0x42);
    Bytes fin = SimServer::wrap(GTLS_HS_FINISHED, vd);
    absorb(fin);
    append_rec(out, seal(GTLS_CT_HANDSHAKE, fin));
    return out;
  }

  /**
   * Resuming under @p session_master: read the server's abbreviated flight
   * (a plaintext ServerHello, its ChangeCipherSpec, its sealed Finished),
   * check its Finished, and answer with this client's ChangeCipherSpec and
   * Finished, by the options. resumed_ok says whether the flight was that.
   */
  bool resumed_ok = false;
  Bytes resume(const Bytes & wire, const Bytes & session_master) {
    std::vector<Record12> recs = split_records(wire);
    resumed_ok = recs.size() == 3u && recs[0].type == GTLS_CT_HANDSHAKE &&
        recs[1].type == GTLS_CT_CHANGE_CIPHER_SPEC && recs[1].body == Bytes{1} &&
        recs[2].type == GTLS_CT_HANDSHAKE && !recs[0].body.empty() &&
        recs[0].body[0] == GTLS_HS_SERVER_HELLO;
    EXPECT_TRUE(resumed_ok) << "ServerHello, ChangeCipherSpec, Finished";
    if (!resumed_ok) return Bytes();
    sh_msg = recs[0].body;
    GTLS_Limits lim;
    gtls_limits_default(&lim);
    GTLS_ServerHello sh;
    EXPECT_EQ(gtls_msg_parse_server_hello(sh_msg.data() + 4, sh_msg.size() - 4, &lim, &sh), GTLS_OK);
    server_random.assign(sh.random, sh.random + 32);
    suite = sh.suite;
    EXPECT_TRUE(gtls_tls12_suite_params(suite, &hash, nullptr, nullptr, nullptr));
    EXPECT_EQ(gtls_transcript_select(&tr, hash), GTLS_OK);
    absorb(hello_msg);
    absorb(sh_msg);
    master = session_master;
    GTLS_Tls12Keys keys;
    EXPECT_EQ(gtls_tls12_traffic_keys(suite, master.data(), client_random.data(),
                  server_random.data(), &keys), GTLS_OK);
    EXPECT_EQ(gtls_record12_keys_install(&wr, suite, &keys, 1, 0), GTLS_OK);
    EXPECT_EQ(gtls_record12_keys_install(&rd, suite, &keys, 0, 0), GTLS_OK);
    gsec_wipe(&keys, sizeof keys);
    std::vector<Record12> pt;
    EXPECT_TRUE(open(plain_record(recs[2].type, recs[2].version, recs[2].body), &pt));
    Bytes want(12);
    Bytes t = th();
    EXPECT_EQ(t_tls12_finished_verify_data(hash, master.data(), 0, t.data(), want.data()), GTLS_OK);
    server_finished_ok = pt.size() == 1u && pt[0].body == SimServer::wrap(GTLS_HS_FINISHED, want);
    EXPECT_TRUE(server_finished_ok) << "the server's Finished";
    if (!pt.empty()) absorb(pt[0].body);
    Bytes out;
    for (int i = 0; i < o.ccs_count; i++) {
      append_rec(out, plain_record(GTLS_CT_CHANGE_CIPHER_SPEC, 0x0303, Bytes{1}));
    }
    Bytes vd(12);
    Bytes t2 = th();
    EXPECT_EQ(t_tls12_finished_verify_data(hash, master.data(), 1, t2.data(), vd.data()), GTLS_OK);
    if (o.flip_finished) vd[5] ^= 1;
    vd.resize(static_cast<size_t>(o.finished_len), 0x42);
    Bytes fin = SimServer::wrap(GTLS_HS_FINISHED, vd);
    absorb(fin);
    append_rec(out, seal(GTLS_CT_HANDSHAKE, fin));
    return out;
  }

  /**
   * The server's last flight with a NewSessionTicket ahead of its
   * ChangeCipherSpec (RFC 5077 section 3.3) taken off: the ticket is absorbed,
   * since the server's Finished covers it, and kept in ::ticket_msg; the rest
   * is returned for ::finish.
   */
  Bytes ticket_msg;
  Bytes take_ticket(const Bytes & wire) {
    Bytes out;
    for (const Record12 & r : split_records(wire)) {
      if (out.empty() && r.type == GTLS_CT_HANDSHAKE && !r.body.empty() &&
          r.body[0] == GTLS_HS_NEW_SESSION_TICKET) {
        ticket_msg = r.body;
        absorb(r.body);
        continue;
      }
      Bytes one = plain_record(r.type, r.version, r.body);
      out.insert(out.end(), one.begin(), one.end());
    }
    return out;
  }

  /** Check the server's ChangeCipherSpec and Finished; true when both are right. */
  bool finish(const Bytes & wire) {
    std::vector<Record12> recs = split_records(wire);
    if (recs.size() != 2u || recs[0].type != GTLS_CT_CHANGE_CIPHER_SPEC || recs[0].body != Bytes{1} ||
        recs[1].type != GTLS_CT_HANDSHAKE) {
      ADD_FAILURE() << "ChangeCipherSpec, then the Finished";
      return false;
    }
    std::vector<Record12> pt;
    if (!open(Bytes(wire.begin() + 6, wire.end()), &pt) || pt.size() != 1u) {
      ADD_FAILURE() << "the Finished does not open";
      return false;
    }
    Bytes want(12);
    Bytes t = th();
    EXPECT_EQ(t_tls12_finished_verify_data(hash, master.data(), 0, t.data(), want.data()), GTLS_OK);
    server_finished_ok = pt[0].body == SimServer::wrap(GTLS_HS_FINISHED, want);
    absorb(pt[0].body);
    return server_finished_ok;
  }

  /** One record under this client's write keys. */
  Bytes seal(unsigned type, const Bytes & p) {
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1u << 20);
    EXPECT_EQ(gtls_record12_seal(&wr, type, p.data(), p.size(), &b), GTLS_OK);
    Bytes out(b.data, b.data + b.len);
    gtls_buf_free(&b);
    return out;
  }

  /** Open every record the server sent under keys; false on any failure. */
  bool open(const Bytes & wire, std::vector<Record12> * out) {
    for (const Record12 & r : split_records(wire)) {
      Bytes header = plain_record(r.type, r.version, r.body);
      Bytes p(GTLS_RECORD_CIPHERTEXT_MAX);
      size_t n = 0;
      if (r.version != 0x0303u ||
          gtls_record12_open(&rd, header.data(), header.data() + 5, r.body.size(), p.data(), &n) !=
              GTLS_OK) {
        return false;
      }
      p.resize(n);
      out->push_back(Record12{r.type, r.version, p});
    }
    return true;
  }

 private:
  Bytes hello_msg;

  void absorb(const Bytes & m) { ASSERT_EQ(gtls_transcript_update(&tr, m.data(), m.size()), GTLS_OK); }
  static void append_rec(Bytes & out, const Bytes & r) { out.insert(out.end(), r.begin(), r.end()); }
};

/** A real client, driven over the stream interface against a ::Sim12Server. */
struct Client12 {
  std::unique_ptr<Trust> trust;
  GTLS_Context * ctx = nullptr;
  GTLS_Conn * conn = nullptr;
  std::string host;
  GTLS_ContextConfig cfg;
  GTLS_Limits limits;
  std::vector<const char *> alpn;
  int64_t now = kNow;
  GTLS_Result result = GTLS_OK;   /* the first result of a feed that was not OK */
  Bytes got;                      /* application data read */
  const GTLS_Allocator * allocator = nullptr;   /* the context's and so the connection's */

  Client12(const Bytes & root, const std::string & name) : host(name) {
    trust.reset(new Trust({root}));
    gtls_context_config_default(&cfg);
    gtls_limits_default(&limits);
    cfg.versions = GTLS_VERSION_TLS12;
  }
  ~Client12() {
    gtls_conn_free(conn);
    gtls_context_free(ctx);
  }
  Client12(const Client12 &) = delete;
  Client12 & operator=(const Client12 &) = delete;

  GTLS_Result build() {
    cfg.trust = trust->store;
    cfg.limits = &limits;
    if (!alpn.empty()) {
      cfg.alpn = alpn.data();
      cfg.alpn_count = alpn.size();
    }
    GTLS_Result r = gtls_context_new(allocator, &cfg, &ctx);
    if (r != GTLS_OK) return r;
    return gtls_conn_new(ctx, host.data(), host.size(), &conn);
  }

  /** What the client has to send; consumed. */
  Bytes take() {
    const unsigned char * p = nullptr;
    size_t n = 0;
    GTLS_Result r = gtls_conn_stream_output(conn, &p, &n);
    if (r != GTLS_OK) {
      /* Writing the records failed the connection, and the call says so. */
      EXPECT_TRUE(gtls_conn_is_failed(conn));
      EXPECT_EQ(r, gtls_conn_failure(conn));
    }
    EXPECT_SCRATCH_WIPED(conn);
    Bytes out = n == 0 ? Bytes() : Bytes(p, p + n);
    EXPECT_EQ(gtls_conn_stream_consume(conn, n), GTLS_OK);
    return out;
  }

  /** Feed @p b in pieces of @p chunk (0: at once); read what arrives. */
  GTLS_Result feed(const Bytes & b, size_t chunk = 0) {
    size_t at = 0;
    while (at < b.size()) {
      size_t n = chunk == 0 ? b.size() - at : std::min(chunk, b.size() - at);
      size_t used = 0;
      GTLS_Result r = gtls_conn_stream_feed(conn, b.data() + at, n, now, &used);
      EXPECT_SCRATCH_WIPED(conn);
      unsigned char buf[4096];
      size_t got_n = 0;
      while (gtls_conn_read(conn, buf, sizeof buf, &got_n) == GTLS_OK && got_n != 0) {
        got.insert(got.end(), buf, buf + got_n);
      }
      if (r != GTLS_OK) {
        if (result == GTLS_OK) result = r;
        return r;
      }
      at += used;
      if (used == 0) {
        ADD_FAILURE() << "the client took nothing";
        return GTLS_ERR_INTERNAL;
      }
    }
    return GTLS_OK;
  }

  /**
   * The whole handshake against @p s: the first result that was not OK, or
   * OK with the client connected.
   */
  GTLS_Result handshake(Sim12Server & s, size_t chunk = 0) {
    GTLS_Result r = gtls_conn_start(conn);
    if (r != GTLS_OK) return r;
    Bytes hello = take();
    if (gtls_conn_is_failed(conn)) return gtls_conn_failure(conn);
    if (hello.empty()) {
      ADD_FAILURE() << "the client started and sent nothing";
      return GTLS_ERR_INTERNAL;
    }
    s.accept_hello(hello);
    r = feed(s.flight1, chunk);
    if (r != GTLS_OK) return r;
    Bytes flight = take();
    if (gtls_conn_is_failed(conn)) return gtls_conn_failure(conn);
    Bytes back = s.accept_flight(flight);
    r = feed(back, chunk);
    if (r != GTLS_OK) return r;
    return gtls_conn_is_connected(conn) ? GTLS_OK : GTLS_ERR_INTERNAL;
  }

  /**
   * An abbreviated handshake against @p s, which resumes: its flight, then
   * the client's ChangeCipherSpec and Finished. The first result that was not
   * OK, or OK with the client connected.
   */
  GTLS_Result resume(Sim12Server & s, size_t chunk = 0) {
    GTLS_Result r = gtls_conn_start(conn);
    if (r != GTLS_OK) return r;
    s.accept_hello(take());
    r = feed(s.flight1, chunk);
    if (r != GTLS_OK) return r;
    if (!gtls_conn_is_connected(conn)) return GTLS_ERR_INTERNAL;
    s.accept_finish(take());
    return GTLS_OK;
  }

  /** The one session the connection holds, copied; null when it holds none. */
  GTLS_Session * session() {
    if (gtls_conn_session_count(conn) != 1) return nullptr;
    GTLS_Session * out = nullptr;
    EXPECT_EQ(gtls_conn_session(conn, 0, &out), GTLS_OK);
    return out;
  }
};

} /* namespace gtlstest */

#endif /* GHOTI_IO_GTLS_TEST_SIM_H */
