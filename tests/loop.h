/**
 * @file
 *
 * A real client and a real server, joined by a loopback the test pumps: what
 * one side has to send is carried to the other in pieces of any size, and
 * what each side reads is kept. No simulated peer is involved; the
 * credentials are chains `certificate` really validates.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GTLS_TEST_LOOP_H
#define GHOTI_IO_GTLS_TEST_LOOP_H

#include "sim.h"

#include <ghoti.io/security/ecdsa_p256.h>
#include <ghoti.io/security/ecdsa_p384.h>
#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha384.h>
#include <ghoti.io/tls/record.h>

#include <algorithm>
#include <memory>

namespace gtlstest {

inline Bytes read_file(const std::string & path) {
  std::ifstream in(path, std::ios::binary);
  EXPECT_TRUE(in.good()) << path;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

/** A chain the server presents, its key, the anchor, and the name it carries. */
struct Cred {
  Bytes root;
  std::vector<Bytes> chain;   /* leaf first */
  Bytes pkcs8;
  std::string name;
  GCERT_Key * key = nullptr;

  Cred() = default;
  Cred(const Cred &) = delete;
  Cred & operator=(const Cred &) = delete;
  ~Cred() { gcert_key_free(key); }

  void load_key() {
    ASSERT_EQ(gcert_key_from_pkcs8(nullptr, pkcs8.data(), pkcs8.size(), &key), GCERT_OK);
  }
};

/** A DER INTEGER for a big-endian unsigned value. */
inline Bytes der_uint(const unsigned char * v, size_t n) {
  while (n > 1 && v[0] == 0) {
    v++;
    n--;
  }
  Bytes body;
  if ((v[0] & 0x80) != 0) {
    body.push_back(0);
  }
  body.insert(body.end(), v, v + n);
  return tlv(0x02, body);
}

/**
 * A certificate signed with ECDSA under SHA-256 or SHA-384 by the P-256 key
 * (or, with @p p384, the P-384 key) whose scalar is @p signer_tag repeated. A
 * CA's own key is the key of @p key_tag on that curve; a leaf's is the
 * Ed25519 key of @p key_tag, naming example.test, for serverAuth.
 */
inline Bytes ecdsa_signed_cert(const std::string & subject, const std::string & issuer, bool ca,
    unsigned char key_tag, unsigned char signer_tag, bool p384, bool sha384) {
  const Bytes ec_key_oid = oid(Bytes{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01});
  const Bytes curve_oid = p384 ? oid(Bytes{0x2b, 0x81, 0x04, 0x00, 0x22})
                               : oid(Bytes{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07});
  const Bytes sig_alg = seq({oid(Bytes{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03,
      static_cast<unsigned char>(sha384 ? 0x03 : 0x02)})});
  const size_t scalar_len = p384 ? GSEC_ECDSA_P384_LEN : GSEC_ECDSA_P256_LEN;
  Bytes spki;
  if (ca) {
    Bytes pub(p384 ? GSEC_ECDSA_P384_PUBLIC_LEN : GSEC_ECDSA_P256_PUBLIC_LEN);
    Bytes scalar(scalar_len, key_tag);
    EXPECT_EQ(p384 ? gsec_ecdsa_p384_public(scalar.data(), pub.data())
                   : gsec_ecdsa_p256_public(scalar.data(), pub.data()), GSEC_OK);
    Bytes bits{0x00, 0x04};
    bits.insert(bits.end(), pub.begin(), pub.end());
    spki = seq({seq({ec_key_oid, curve_oid}), tlv(0x03, bits)});
  } else {
    Bytes bits{0x00};
    Bytes pub = ed_public(key_tag);
    bits.insert(bits.end(), pub.begin(), pub.end());
    spki = seq({seq({oid(Bytes{0x2b, 0x65, 0x70})}), tlv(0x03, bits)});
  }
  std::vector<Bytes> exts;
  exts.push_back(seq({oid(Bytes{0x55, 0x1d, 0x13}), Bytes{0x01, 0x01, 0xff},
      tlv(0x04, ca ? seq({Bytes{0x01, 0x01, 0xff}}) : seq({}))}));
  if (!ca) {
    const std::string dns = "example.test";
    exts.push_back(seq({oid(Bytes{0x55, 0x1d, 0x11}),
        tlv(0x04, seq({tlv(0x82, Bytes(dns.begin(), dns.end()))}))}));
    exts.push_back(seq({oid(Bytes{0x55, 0x1d, 0x25}),
        tlv(0x04, seq({oid(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01})}))}));
  }
  Bytes tbs = seq({Bytes{0xa0, 0x03, 0x02, 0x01, 0x02}, tlv(0x02, Bytes{0x01, key_tag}), sig_alg,
      cn_name(issuer), seq({der_time(kNow - 30 * kDay), der_time(kNow + 30 * kDay)}),
      cn_name(subject), spki, seq({seq(exts)}, 0xa3)});
  Bytes digest(sha384 ? 48 : 32);
  if (sha384) {
    GSEC_Sha384 h;
    EXPECT_EQ(gsec_sha384_init(&h), GSEC_OK);
    EXPECT_EQ(gsec_sha384_update(&h, tbs.data(), tbs.size()), GSEC_OK);
    EXPECT_EQ(gsec_sha384_final(&h, digest.data()), GSEC_OK);
  } else {
    GSEC_Sha256 h;
    EXPECT_EQ(gsec_sha256_init(&h), GSEC_OK);
    EXPECT_EQ(gsec_sha256_update(&h, tbs.data(), tbs.size()), GSEC_OK);
    EXPECT_EQ(gsec_sha256_final(&h, digest.data()), GSEC_OK);
  }
  unsigned char rs[GSEC_ECDSA_P384_SIG_LEN];
  Bytes signer(scalar_len, signer_tag);
  const uint32_t hash = sha384 ? GSEC_HMAC_SHA384 : GSEC_HMAC_SHA256;
  EXPECT_EQ(p384 ? gsec_ecdsa_p384_sign_digest(signer.data(), hash, digest.data(), digest.size(), rs)
                 : gsec_ecdsa_p256_sign_digest(signer.data(), hash, digest.data(), digest.size(), rs),
      GSEC_OK);
  Bytes bits{0x00};
  Bytes sig = seq({der_uint(rs, scalar_len), der_uint(rs + scalar_len, scalar_len)});
  bits.insert(bits.end(), sig.begin(), sig.end());
  return seq({tbs, sig_alg, tlv(0x03, bits)});
}

/** An Ed25519 leaf for example.test signed by a P-256 or P-384 root with SHA-256 or SHA-384. */
inline std::unique_ptr<Cred> ecdsa_root_cred(bool p384, bool sha384) {
  std::unique_ptr<Cred> c(new Cred);
  c->root = ecdsa_signed_cert("ecdsa root", "ecdsa root", true, 9, 9, p384, sha384);
  c->chain = {ecdsa_signed_cert("leaf", "ecdsa root", false, 3, 9, p384, sha384)};
  c->pkcs8 = ed_pkcs8(3);
  c->name = "example.test";
  c->load_key();
  return c;
}

/** The in-memory Ed25519 chain: root, inter, a leaf naming example.test. */
inline std::unique_ptr<Cred> ed_cred(const std::string & name = "example.test") {
  std::unique_ptr<Cred> c(new Cred);
  Pki pki;
  CertSpec l;
  l.subject = "leaf";
  l.issuer = "inter";
  l.key_tag = 3;
  l.signer_tag = 2;
  l.dns = name;
  l.has_eku = true;
  l.eku_server = true;
  c->root = pki.root;
  c->chain = {make_cert(l), pki.inter};
  c->pkcs8 = ed_pkcs8(3);
  c->name = name;
  c->load_key();
  return c;
}

/** One of tests/data/pki: kind is rsa, p256, p384, ed, rsa1024, p384sha256, mldsa44, mldsa65 or mldsa87 (see its SOURCE). */
inline std::unique_ptr<Cred> file_cred(const std::string & kind) {
  static const std::map<std::string, std::string> names = {
      {"rsa", "rsa.example.com"}, {"p256", "www.example.com"},
      {"p384", "p384.example.com"}, {"ed", "ed.example.com"},
      {"rsa1024", "rsa1024.example.com"}, {"p384sha256", "client.example.com"},
      {"mldsa44", "mldsa44.example.com"}, {"mldsa65", "mldsa65.example.com"},
      {"mldsa87", "mldsa87.example.com"}};
  std::unique_ptr<Cred> c(new Cred);
  const std::string dir = data_dir() + "/pki/";
  c->root = read_file(dir + kind + "-ca.der");
  c->chain = {read_file(dir + kind + "-leaf.der")};
  c->pkcs8 = read_file(dir + kind + "-leaf.pkcs8");
  c->name = names.at(kind);
  c->load_key();
  return c;
}

/** What one end has read, and why it stopped. */
struct Endpoint {
  GTLS_Context * ctx = nullptr;
  GTLS_Conn * conn = nullptr;
  Bytes got;
  GTLS_Result read_end = GTLS_OK;   /* the last result of gtls_conn_read */
  GTLS_Result feed_result = GTLS_OK; /* the first result of a feed that was not OK */
  GTLS_Result output_result = GTLS_OK; /* the first result of taking output that was not OK */
  size_t sent = 0;                  /* bytes this end handed to the wire */
  ~Endpoint() {
    gtls_conn_free(conn);
    gtls_context_free(ctx);
  }
};

/**
 * What @p c has to send. Taking it can fail the connection (a record that
 * cannot be written), and then the call returns that failure, which is the
 * connection's; what was written, an alert, is still there.
 */
inline Bytes stream_out(GTLS_Conn * c) {
  const unsigned char * p = nullptr;
  size_t n = 0;
  GTLS_Result r = gtls_conn_stream_output(c, &p, &n);
  if (r != GTLS_OK) {
    EXPECT_TRUE(gtls_conn_is_failed(c)) << "an output that failed fails the connection";
    EXPECT_EQ(r, gtls_conn_failure(c));
  }
  return n == 0 ? Bytes() : Bytes(p, p + n);
}

inline void drain_reads(Endpoint & e) {
  unsigned char buf[4096];
  for (;;) {
    size_t n = 0;
    e.read_end = gtls_conn_read(e.conn, buf, sizeof buf, &n);
    if (e.read_end != GTLS_OK || n == 0) {
      return;
    }
    e.got.insert(e.got.end(), buf, buf + n);
  }
}

struct Pair {
  std::vector<Cred *> creds;          /* the server's identities; the first is the default */
  std::unique_ptr<Trust> trust;
  GTLS_ContextConfig ccfg, scfg;
  std::vector<const char *> calpn, salpn;
  std::vector<std::vector<const char *>> names;   /* per identity */
  std::vector<std::vector<const void *>> chains;
  std::vector<std::vector<size_t>> chain_lens;
  std::vector<GTLS_Identity> ids;
  GTLS_Limits climits, slimits;
  const GTLS_Allocator * allocator = nullptr;
  std::string host;
  int64_t now = kNow;
  bool auto_read = true;   /* read what arrives into Endpoint::got as it comes */
  Bytes raw_hello;         /* when set, the client starts from this ClientHello (its X25519 private key is 0x33 repeated) */
  std::vector<GTLS_TicketKey> keys;   /* the server's ticket keyring */
  const GTLS_Session * offer = nullptr;   /* a session the client offers when it starts */
  int64_t offer_time = 0;              /* ... at this second (0: now) */
  int offer_early = -1;                /* when not -1, told to gtls_conn_offer_early_data before the start */
  /* Test seams: a random source for either end, set before it starts (NULL: the system's). */
  GTLS_RandomFn crandom = nullptr;
  void * crandom_user = nullptr;
  GTLS_RandomFn srandom = nullptr;
  void * srandom_user = nullptr;
  Endpoint c, s;

  explicit Pair(std::vector<Cred *> cs) : creds(cs) {
    std::vector<Bytes> roots;
    for (Cred * cr : creds) {
      roots.push_back(cr->root);
    }
    trust.reset(new Trust(roots));
    gtls_context_config_default(&ccfg);
    gtls_context_config_default(&scfg);
    gtls_limits_default(&climits);
    gtls_limits_default(&slimits);
    host = creds[0]->name;
    names.resize(creds.size());
    for (size_t i = 0; i < creds.size(); i++) {
      names[i].push_back(creds[i]->name.c_str());
    }
  }
  explicit Pair(Cred & cr) : Pair(std::vector<Cred *>{&cr}) {}

  /** Make both contexts, both connections, and start both. */
  GTLS_Result build() {
    ccfg.trust = trust->store;
    ccfg.limits = &climits;
    if (!calpn.empty()) {
      ccfg.alpn = calpn.data();
      ccfg.alpn_count = calpn.size();
    }
    scfg.role = GTLS_ROLE_SERVER;
    scfg.limits = &slimits;
    if (!salpn.empty()) {
      scfg.alpn = salpn.data();
      scfg.alpn_count = salpn.size();
    }
    chains.assign(creds.size(), {});
    chain_lens.assign(creds.size(), {});
    ids.assign(creds.size(), GTLS_Identity());
    for (size_t i = 0; i < creds.size(); i++) {
      for (const Bytes & d : creds[i]->chain) {
        chains[i].push_back(d.data());
        chain_lens[i].push_back(d.size());
      }
      ids[i].chain = chains[i].data();
      ids[i].chain_lens = chain_lens[i].data();
      ids[i].chain_count = chains[i].size();
      ids[i].key = creds[i]->key;
      ids[i].names = names[i].empty() ? nullptr : names[i].data();
      ids[i].name_count = names[i].size();
    }
    scfg.identities = ids.data();
    scfg.identity_count = ids.size();
    if (!keys.empty()) {
      scfg.ticket_keys = keys.data();
      scfg.ticket_key_count = keys.size();
    }
    GTLS_Result r = gtls_context_new(allocator, &ccfg, &c.ctx);
    if (r != GTLS_OK) {
      return r;
    }
    r = gtls_context_new(allocator, &scfg, &s.ctx);
    if (r != GTLS_OK) {
      return r;
    }
    r = gtls_conn_new(c.ctx, host.data(), host.size(), &c.conn);
    if (r != GTLS_OK) {
      return r;
    }
    r = gtls_conn_new_server(s.ctx, &s.conn);
    if (r != GTLS_OK) {
      return r;
    }
    if (crandom != nullptr) {
      gtls_conn_set_hooks(c.conn, crandom, crandom_user, nullptr, nullptr);
    }
    if (srandom != nullptr) {
      gtls_conn_set_hooks(s.conn, srandom, srandom_user, nullptr, nullptr);
    }
    return begin();
  }

  /** Offer the session if there is one, and start both connections. */
  GTLS_Result begin() {
    GTLS_Result r = GTLS_OK;
    if (offer != nullptr) {
      r = gtls_conn_set_session(c.conn, offer, offer_time != 0 ? offer_time : now);
      if (r != GTLS_OK) {
        return r;
      }
    }
    if (offer_early >= 0) {
      r = gtls_conn_offer_early_data(c.conn, offer_early);
      if (r != GTLS_OK) {
        return r;
      }
    }
    r = raw_hello.empty() ? gtls_conn_start(c.conn)
                          : gtls_conn_start_raw(c.conn, raw_hello.data(), raw_hello.size(),
                                Bytes(32, 0x33).data());
    if (r != GTLS_OK) {
      return r;
    }
    return gtls_conn_start(s.conn);
  }

  /**
   * Carry what @p from has to send to @p to, in pieces of @p chunk bytes (0
   * for all at once). Returns the bytes carried.
   */
  size_t carry(Endpoint & from, Endpoint & to, size_t chunk) {
    /* Taking the output can fail the connection (a record that cannot be
     * written), and says so; what was written, an alert, still goes. */
    const unsigned char * op = nullptr;
    size_t on = 0;
    GTLS_Result taken = gtls_conn_stream_output(from.conn, &op, &on);
    if (taken != GTLS_OK) {
      EXPECT_TRUE(gtls_conn_is_failed(from.conn)) << "an output that failed fails the connection";
      EXPECT_EQ(taken, gtls_conn_failure(from.conn));
      if (from.output_result == GTLS_OK) {
        from.output_result = taken;
      }
    }
    Bytes out = on == 0 ? Bytes() : Bytes(op, op + on);
    EXPECT_SCRATCH_WIPED(from.conn);
    size_t at = 0;
    while (at < out.size()) {
      size_t n = chunk == 0 ? out.size() - at : std::min(chunk, out.size() - at);
      size_t used = 0;
      GTLS_Result r = gtls_conn_stream_feed(to.conn, out.data() + at, n, now, &used);
      EXPECT_SCRATCH_WIPED(to.conn);
      if (r != GTLS_OK && to.feed_result == GTLS_OK) {
        to.feed_result = r;
      }
      if (auto_read) {
        drain_reads(to);
      }
      at += used;
      if (r != GTLS_OK || (used == 0 && n != 0)) {
        break;
      }
    }
    EXPECT_EQ(gtls_conn_stream_consume(from.conn, out.size()), GTLS_OK);
    from.sent += out.size();
    return out.size();
  }

  /** Carry bytes both ways until neither side has any. */
  void run(size_t chunk = 0, int rounds = 400) {
    for (int i = 0; i < rounds; i++) {
      size_t moved = carry(c, s, chunk) + carry(s, c, chunk);
      if (moved == 0) {
        return;
      }
    }
    ADD_FAILURE() << "the two ends were still talking after " << rounds << " rounds";
  }

  bool connected() const {
    return gtls_conn_is_connected(c.conn) && gtls_conn_is_connected(s.conn);
  }

  /**
   * Replace both connections with new ones from the same contexts and start
   * them, the client offering @p session (if any) at @p at (0: now). The
   * contexts, and so the keyring, are the ones the first handshake used.
   */
  GTLS_Result again(const GTLS_Session * session, int64_t at = 0) {
    gtls_conn_free(c.conn);
    gtls_conn_free(s.conn);
    c.conn = nullptr;
    s.conn = nullptr;
    c.got.clear();
    s.got.clear();
    c.feed_result = s.feed_result = GTLS_OK;
    c.output_result = s.output_result = GTLS_OK;
    offer = session;
    offer_time = at;
    GTLS_Result r = gtls_conn_new(c.ctx, host.data(), host.size(), &c.conn);
    if (r == GTLS_OK) {
      r = gtls_conn_new_server(s.ctx, &s.conn);
    }
    return r == GTLS_OK ? begin() : r;
  }

  /** Write all of @p data from @p from, draining the output as it goes. */
  void send_all(Endpoint & from, Endpoint & to, const Bytes & data, size_t chunk = 0) {
    size_t at = 0;
    for (int i = 0; i < 100000 && at < data.size(); i++) {
      size_t w = 0;
      ASSERT_EQ(gtls_conn_write(from.conn, data.data() + at, data.size() - at, &w), GTLS_OK);
      at += w;
      carry(from, to, chunk);
    }
    ASSERT_EQ(at, data.size());
  }
};

/**
 * The same two ends, driven through the message interface, as QUIC would:
 * handshake bytes carried by epoch, no records.
 */
struct MessagePair : Pair {
  using Pair::Pair;

  static Bytes pending(Endpoint & e, GTLS_Epoch ep) {
    const unsigned char * p = nullptr;
    size_t n = 0;
    EXPECT_EQ(gtls_conn_pending_output(e.conn, ep, &p, &n), GTLS_OK);
    Bytes out = n == 0 ? Bytes() : Bytes(p, p + n);
    EXPECT_EQ(gtls_conn_consume_output(e.conn, ep, n), GTLS_OK);
    return out;
  }

  /** Carry every epoch's bytes both ways until neither has any. */
  void run(size_t chunk = 0) {
    for (int round = 0; round < 50; round++) {
      size_t moved = 0;
      for (int dir = 0; dir < 2; dir++) {
        Endpoint & from = dir == 0 ? c : s;
        Endpoint & to = dir == 0 ? s : c;
        for (int e = 0; e < GTLS_EPOCH_COUNT; e++) {
          Bytes b = pending(from, static_cast<GTLS_Epoch>(e));
          moved += b.size();
          for (size_t at = 0; at < b.size(); at += chunk == 0 ? b.size() : chunk) {
            size_t n = chunk == 0 ? b.size() : std::min(chunk, b.size() - at);
            GTLS_Result r = gtls_conn_feed(to.conn, static_cast<GTLS_Epoch>(e), b.data() + at, n, now);
            EXPECT_SCRATCH_WIPED(to.conn);
            if (r != GTLS_OK && to.feed_result == GTLS_OK) {
              to.feed_result = r;
            }
          }
        }
      }
      if (moved == 0) {
        return;
      }
    }
    ADD_FAILURE() << "the message pair did not settle";
  }
};

/**
 * A TLS 1.2 client of @p kind's CA (rsa, p256, p384, ed, or mem for the
 * in-memory Ed25519 chain) and a scripted 1.2 server presenting that chain.
 */
struct Run12 {
  std::unique_ptr<Cred> cred;
  Client12 c;
  Sim12Options o;
  explicit Run12(const std::string & kind)
      : cred(kind == "mem" ? ed_cred() : file_cred(kind)), c(cred->root, cred->name) {
    o.chain = cred->chain;
    o.key = cred->key;
    o.suite = kind == "rsa" ? 0xC02F : 0xC02B;
    o.scheme = kind == "rsa" ? 0x0804 : (kind == "ed" || kind == "mem" ? 0x0807 : 0x0403);
  }
  const GTLS_Session * offer = nullptr;  /* when set, offered before the handshake starts */
  GTLS_Result begin() {
    GTLS_Result r = c.build();
    if (r != GTLS_OK) return r;
    if (offer != nullptr) {
      r = gtls_conn_set_session(c.conn, offer, c.now);
      if (r != GTLS_OK) return r;
    }
    server.reset(new Sim12Server(o));
    return GTLS_OK;
  }
  GTLS_Result go(size_t chunk = 0) {
    GTLS_Result r = begin();
    if (r != GTLS_OK) return r;
    return c.handshake(*server, chunk);
  }
  /** An abbreviated handshake, the server resuming under @p master. */
  GTLS_Result resume(const Bytes & master, size_t chunk = 0) {
    o.resume_master = master;
    GTLS_Result r = begin();
    if (r != GTLS_OK) return r;
    return c.resume(*server, chunk);
  }
  std::unique_ptr<Sim12Server> server;
};

/* ------------------------------------------------ an output that cannot grow */

/**
 * Arm @p alloc to fail the next growth of an output whose capacity is
 * @p cap. Both ways a connection's output grows (a record appended in the
 * clear, and a record sealed into it) ask for twice the capacity when what
 * is added fits in that, so the allocation of exactly 2 * @p cap is the one.
 * A test that uses it checks the consequences afterwards (failed_for_memory);
 * that the refused allocation was the growth and not another of the same
 * size is what the coverage run shows, where the growth's failure arm is
 * executed by these tests.
 */
inline void fail_output_growth(TestAlloc & alloc, size_t cap) {
  alloc.fail_size = 2u * cap;
  alloc.fail_size_hits = 0;
}

/**
 * Write application data on @p conn (connected, its output consumed) until
 * its output is exactly full: one record to measure what a record adds,
 * then one that takes the rest. The next record grows the output.
 */
inline void fill_output(GTLS_Conn * conn) {
  size_t w = 0;
  const size_t before = conn->wire.len;
  ASSERT_EQ(gtls_conn_write(conn, "m", 1, &w), GTLS_OK);
  ASSERT_GT(conn->wire.len, before + 1u);
  const size_t overhead = conn->wire.len - before - 1u;
  const size_t room = conn->wire.cap - conn->wire.len;
  ASSERT_GT(room, overhead) << "no room for a record of one byte";
  ASSERT_LE(room - overhead, static_cast<size_t>(GTLS_RECORD_PLAIN_MAX));
  const Bytes rest(room - overhead, 'f');
  ASSERT_EQ(gtls_conn_write(conn, rest.data(), rest.size(), &w), GTLS_OK);
  ASSERT_EQ(w, rest.size());
  ASSERT_EQ(conn->wire.len, conn->wire.cap);
}

/** What an output holds, to compare with what it holds after. */
inline Bytes output_of(const GTLS_Conn * c) { return Bytes(c->wire.data, c->wire.data + c->wire.len); }

/**
 * The end has failed for want of memory, and the record that wanted the
 * room is not in its output: that is what was there before, and at most the
 * one alert that the failure then sent (the growth fails once). With
 * @p eoed_first, a TLS 1.3 client that had accepted early data: its
 * EndOfEarlyData, sealed under the early key, comes ahead of that alert,
 * which goes under its handshake key (RFC 8446 section 4.5 and appendix
 * A.1: the server reads nothing else under the early key).
 */
inline void failed_for_memory(GTLS_Conn * c, const TestAlloc & alloc, Bytes before, size_t put_first = 0,
    bool eoed_first = false) {
  EXPECT_EQ(alloc.fail_size_hits, 1) << "the growth was asked for";
  EXPECT_TRUE(gtls_conn_is_failed(c));
  EXPECT_EQ(gtls_conn_failure(c), GTLS_ERR_OOM);
  const Bytes after = output_of(c);
  if (put_first != 0) {
    /* A record that fitted went in ahead of the one that did not. */
    ASSERT_GE(after.size(), before.size() + put_first);
    before.insert(before.end(), after.begin() + static_cast<std::ptrdiff_t>(before.size()),
        after.begin() + static_cast<std::ptrdiff_t>(before.size() + put_first));
  }
  ASSERT_GE(after.size(), before.size());
  EXPECT_EQ(Bytes(after.begin(), after.begin() + static_cast<std::ptrdiff_t>(before.size())), before)
      << "what was in the output is as it was";
  size_t extra = after.size() - before.size();
  if (eoed_first) {
    const size_t eoed = 5u + 4u + 1u + 16u;   /* the message, its inner type, the tag */
    ASSERT_GE(extra, eoed) << "the EndOfEarlyData went first";
    const unsigned char * e = after.data() + before.size();
    EXPECT_EQ(e[0], GTLS_CT_APPLICATION_DATA);
    EXPECT_EQ(5u + ((static_cast<size_t>(e[3]) << 8) | e[4]), eoed) << "a sealed EndOfEarlyData";
    before.insert(before.end(), e, e + eoed);
    extra -= eoed;
  }
  if (extra != 0) {
    ASSERT_GE(extra, 5u);
    const unsigned char * h = after.data() + before.size();
    EXPECT_TRUE(h[0] == GTLS_CT_ALERT || h[0] == GTLS_CT_APPLICATION_DATA) << "an alert, in the clear or sealed";
    EXPECT_EQ(extra, 5u + ((static_cast<size_t>(h[3]) << 8) | h[4])) << "one record and nothing else";
    EXPECT_LE(extra, 5u + 2u + 1u + 16u + 8u) << "of an alert's size";
  }
  EXPECT_SCRATCH_WIPED(c);
  EXPECT_TRUE(gtls_conn_secrets_are_wiped(c));
}

inline Bytes pattern(size_t n, unsigned seed = 1) {
  Bytes b(n);
  for (size_t i = 0; i < n; i++) {
    b[i] = static_cast<unsigned char>((i * 7 + seed * 31 + (i >> 8)) & 0xff);
  }
  return b;
}

inline std::string result_name(GTLS_Result r) { return gtls_result_string(r); }

} /* namespace gtlstest */

#endif /* GHOTI_IO_GTLS_TEST_LOOP_H */
