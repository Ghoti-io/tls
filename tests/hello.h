/**
 * @file
 *
 * ClientHellos of any shape, built byte by byte, for the server's tests: a
 * valid one by default, and a field at a time made wrong, missing or
 * repeated. Independent of the library's own ClientHello builder, which only
 * makes the one a client sends.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GTLS_TEST_HELLO_H
#define GHOTI_IO_GTLS_TEST_HELLO_H

#include "loop.h"

namespace gtlstest {

inline void put16(Bytes & b, unsigned v) { b.push_back(v >> 8); b.push_back(v & 255); }
inline Bytes ext_of(unsigned type, const Bytes & data) { return SimServer::ext(type, data); }
inline Bytes lp8(const Bytes & b) { Bytes o{static_cast<unsigned char>(b.size())}; o.insert(o.end(), b.begin(), b.end()); return o; }
inline Bytes lp16(const Bytes & b) { Bytes o; put16(o, b.size()); o.insert(o.end(), b.begin(), b.end()); return o; }

/** The client's key share in @p group, from a fixed private key. */
inline Bytes client_share(unsigned group) {
  if (group == GTLS_GROUP_X25519) {
    Bytes priv(32, 0x33), pub(32);
    EXPECT_EQ(gsec_x25519_public(priv.data(), pub.data()), GSEC_OK);
    return pub;
  }
  if (group == GTLS_GROUP_SECP256R1) {
    Bytes priv(32, 0x21), raw(64);
    EXPECT_EQ(gsec_ecdh_p256_public(priv.data(), raw.data()), GSEC_OK);
    Bytes pub{4};
    pub.insert(pub.end(), raw.begin(), raw.end());
    return pub;
  }
  Bytes priv(48, 0x21), raw(96);
  EXPECT_EQ(gsec_ecdh_p384_public(priv.data(), raw.data()), GSEC_OK);
  Bytes pub{4};
  pub.insert(pub.end(), raw.begin(), raw.end());
  return pub;
}

struct HelloSpec {
  unsigned legacy_version = 0x0303;
  Bytes random = Bytes(32, 0x42);
  Bytes session_id;
  std::vector<unsigned> suites = {0x1301, 0x1303, 0x1302};
  Bytes compression = Bytes{0};
  bool has_versions = true;
  std::vector<unsigned> versions = {0x0304};
  bool has_groups = true;
  std::vector<unsigned> groups = {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1};
  bool has_sigs = true;
  std::vector<unsigned> sigs = {0x0804, 0x0805, 0x0806, 0x0403, 0x0503, 0x0807};
  bool has_key_share = true;
  std::vector<std::pair<unsigned, Bytes>> shares = {{GTLS_GROUP_X25519, client_share(GTLS_GROUP_X25519)}};
  std::string sni;
  bool has_sni = false;
  std::vector<std::string> alpn;
  bool psk_modes = true;
  bool early_data = false;       /* an empty early_data extension, after `extra` */
  int psk_identities = 0;        /* a pre_shared_key, last of all, when either count is nonzero */
  int psk_binders = 0;
  size_t psk_identity_len = 16;
  size_t psk_binder_len = 32;
  size_t psk_last_identity_len = static_cast<size_t>(-1);   /* the last identity's length, when not the same as the others' */
  size_t psk_first_binder_len = 0;   /* nonzero: the first binder's length, the others keeping psk_binder_len */
  std::vector<Bytes> psk_ids;    /* nonempty: these identities instead of psk_identities made-up ones */
  std::vector<Bytes> extra;      /* whole extensions, appended */
  std::vector<Bytes> before;     /* whole extensions, put first */
  bool no_extensions_field = false;   /* end the hello after its compression methods */

  /** The body of a pre_shared_key: the identities, then the binders (RFC 8446 section 4.2.11). */
  Bytes psk_body() const {
    Bytes ids, binders;
    for (const Bytes & id : psk_ids) {
      put16(ids, id.size());
      ids.insert(ids.end(), id.begin(), id.end());
      put16(ids, 0);
      put16(ids, 0x1234);   /* obfuscated_ticket_age */
    }
    for (int i = 0; psk_ids.empty() && i < psk_identities; i++) {
      size_t n = (i == psk_identities - 1 && psk_last_identity_len != static_cast<size_t>(-1)) ? psk_last_identity_len : psk_identity_len;
      Bytes id(n, static_cast<unsigned char>(0x50 + i));
      put16(ids, id.size());
      ids.insert(ids.end(), id.begin(), id.end());
      put16(ids, 0);
      put16(ids, 0x1234);   /* obfuscated_ticket_age */
    }
    for (int i = 0; i < psk_binders; i++) {
      size_t n = (i == 0 && psk_first_binder_len != 0) ? psk_first_binder_len : psk_binder_len;
      binders.push_back(static_cast<unsigned char>(n));
      binders.insert(binders.end(), n, static_cast<unsigned char>(0x60 + i));
    }
    Bytes body;
    put16(body, ids.size());
    body.insert(body.end(), ids.begin(), ids.end());
    put16(body, binders.size());
    body.insert(body.end(), binders.begin(), binders.end());
    return body;
  }

  Bytes build() const {
    std::vector<Bytes> exts = before;
    if (has_sni) {
      Bytes name{0};
      Bytes h(sni.begin(), sni.end());
      Bytes entry = name;
      put16(entry, h.size());
      entry.insert(entry.end(), h.begin(), h.end());
      exts.push_back(ext_of(GTLS_EXT_SERVER_NAME, lp16(entry)));
    }
    if (has_groups) {
      Bytes l;
      for (unsigned g : groups) put16(l, g);
      exts.push_back(ext_of(GTLS_EXT_SUPPORTED_GROUPS, lp16(l)));
    }
    if (has_sigs) {
      Bytes l;
      for (unsigned s : sigs) put16(l, s);
      exts.push_back(ext_of(GTLS_EXT_SIGNATURE_ALGORITHMS, lp16(l)));
    }
    if (!alpn.empty()) {
      Bytes l;
      for (const std::string & a : alpn) {
        l.push_back(a.size());
        l.insert(l.end(), a.begin(), a.end());
      }
      exts.push_back(ext_of(GTLS_EXT_ALPN, lp16(l)));
    }
    if (has_versions) {
      Bytes l;
      for (unsigned v : versions) put16(l, v);
      exts.push_back(ext_of(GTLS_EXT_SUPPORTED_VERSIONS, lp8(l)));
    }
    if (has_key_share) {
      Bytes l;
      for (const auto & sh : shares) {
        put16(l, sh.first);
        put16(l, sh.second.size());
        l.insert(l.end(), sh.second.begin(), sh.second.end());
      }
      exts.push_back(ext_of(GTLS_EXT_KEY_SHARE, lp16(l)));
    }
    if (psk_modes) {
      exts.push_back(ext_of(GTLS_EXT_PSK_KEY_EXCHANGE_MODES, Bytes{1, 1}));
    }
    for (const Bytes & e : extra) exts.push_back(e);
    if (early_data) {
      exts.push_back(ext_of(GTLS_EXT_EARLY_DATA, Bytes()));
    }
    if (psk_identities != 0 || psk_binders != 0 || !psk_ids.empty()) {
      exts.push_back(ext_of(GTLS_EXT_PRE_SHARED_KEY, psk_body()));
    }
    Bytes body;
    put16(body, legacy_version);
    body.insert(body.end(), random.begin(), random.end());
    body.push_back(session_id.size());
    body.insert(body.end(), session_id.begin(), session_id.end());
    Bytes s;
    for (unsigned x : suites) put16(s, x);
    put16(body, s.size());
    body.insert(body.end(), s.begin(), s.end());
    body.push_back(compression.size());
    body.insert(body.end(), compression.begin(), compression.end());
    if (!no_extensions_field) {
      Bytes block = SimServer::ext_block(exts);
      body.insert(body.end(), block.begin(), block.end());
    }
    return SimServer::wrap(GTLS_HS_CLIENT_HELLO, body);
  }
};

/** A server connection fed ClientHellos at the message level. */
struct Srv {
  std::vector<Cred *> creds;
  GTLS_ContextConfig cfg;
  std::vector<const char *> alpn;
  std::vector<const char *> alpn_tls13_only;
  std::vector<std::vector<const char *>> names;
  std::vector<std::vector<const void *>> chains;
  std::vector<std::vector<size_t>> chain_lens;
  std::vector<GTLS_Identity> ids;
  GTLS_Limits limits;
  const GTLS_Allocator * allocator = nullptr;
  GTLS_Context * ctx = nullptr;
  GTLS_Conn * conn = nullptr;
  int64_t now = kNow;

  explicit Srv(std::vector<Cred *> cs) : creds(cs) {
    gtls_context_config_default(&cfg);
    gtls_limits_default(&limits);
    cfg.role = GTLS_ROLE_SERVER;
    names.resize(creds.size());
    for (size_t i = 0; i < creds.size(); i++) names[i].push_back(creds[i]->name.c_str());
  }
  explicit Srv(Cred & c) : Srv(std::vector<Cred *>{&c}) {}
  ~Srv() {
    gtls_conn_free(conn);
    gtls_context_free(ctx);
  }
  GTLS_Result build() {
    cfg.limits = &limits;
    if (!alpn.empty()) {
      cfg.alpn = alpn.data();
      cfg.alpn_count = alpn.size();
    }
    if (!alpn_tls13_only.empty()) {
      cfg.alpn_tls13_only = alpn_tls13_only.data();
      cfg.alpn_tls13_only_count = alpn_tls13_only.size();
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
    cfg.identities = ids.data();
    cfg.identity_count = ids.size();
    GTLS_Result r = gtls_context_new(allocator, &cfg, &ctx);
    if (r != GTLS_OK) return r;
    r = gtls_conn_new_server(ctx, &conn);
    if (r != GTLS_OK) return r;
    return gtls_conn_start(conn);
  }
  GTLS_Result hello(const Bytes & ch, GTLS_Epoch e = GTLS_EPOCH_INITIAL) {
    return gtls_conn_feed(conn, e, ch.data(), ch.size(), now);
  }
  Bytes out(GTLS_Epoch e) {
    const unsigned char * p = nullptr;
    size_t n = 0;
    EXPECT_EQ(gtls_conn_pending_output(conn, e, &p, &n), GTLS_OK);
    return n == 0 ? Bytes() : Bytes(p, p + n);
  }
  unsigned alert() const { return gtls_conn_alert(conn); }
  GTLS_State state() const { return gtls_conn_state(conn); }
};

/**
 * A ClientHello as a TLS 1.2 client sends one: no supported_versions (so
 * legacy_version speaks), the six suites, no key_share and no PSK modes, and
 * the three extensions a 1.2 server needs: an empty renegotiation_info, an
 * empty extended_master_secret and ec_point_formats {uncompressed}. Each of
 * those three can be dropped or replaced through the flags.
 */
struct Hello12 : HelloSpec {
  int ems = 1;          /* 0 absent, 1 empty, 2 with a byte in it */
  int reneg = 1;        /* 0 absent, 1 {0}, 2 {1, 0x55} */
  Bytes point_formats = Bytes{1, 0};   /* the extension body; empty: not sent */
  std::vector<unsigned> sigs_cert;   /* signature_algorithms_cert's list; empty: not sent */

  Hello12() {
    has_versions = false;
    versions = {0x0303};
    suites = {0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8};
    has_key_share = false;
    psk_modes = false;
    sigs = {0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603, 0x0807};
  }

  Bytes build12() const {
    HelloSpec h = *this;
    if (reneg != 0) {
      h.extra.push_back(ext_of(GTLS_EXT_RENEGOTIATION_INFO, reneg == 1 ? Bytes{0} : Bytes{1, 0x55}));
    }
    if (ems != 0) {
      h.extra.push_back(ext_of(GTLS_EXT_EXTENDED_MASTER_SECRET, ems == 1 ? Bytes() : Bytes{0}));
    }
    if (!point_formats.empty()) {
      h.extra.push_back(ext_of(GTLS_EXT_EC_POINT_FORMATS, point_formats));
    }
    if (!sigs_cert.empty()) {
      Bytes l;
      for (unsigned v : sigs_cert) put16(l, v);
      h.extra.push_back(ext_of(GTLS_EXT_SIGNATURE_ALGORITHMS_CERT, lp16(l)));
    }
    return h.build();
  }
};

/** One handshake message, cut out of a flight. */
struct HsMsg {
  unsigned type;
  Bytes whole;   /* header included */
  Bytes body() const { return Bytes(whole.begin() + 4, whole.end()); }
};

/**
 * A server connection on the record stream (which TLS 1.2 needs), fed a
 * ClientHello in one plaintext record. What it answers is kept as records
 * and, for the plaintext handshake records among them, as messages.
 */
struct StreamSrv {
  std::vector<Cred *> creds;
  GTLS_ContextConfig cfg;
  std::vector<const char *> alpn;
  std::vector<const char *> alpn_tls13_only;
  std::vector<std::vector<const char *>> names;
  std::vector<std::vector<const void *>> chains;
  std::vector<std::vector<size_t>> chain_lens;
  std::vector<GTLS_Identity> ids;
  GTLS_Limits limits;
  std::vector<GTLS_TicketKey> keys;   /* the ticket keyring */
  const GTLS_Allocator * allocator = nullptr;   /* the context's, and so the connection's */
  GTLS_Context * ctx = nullptr;
  GTLS_Conn * conn = nullptr;
  int64_t now = kNow;
  GTLS_Result result = GTLS_OK;   /* what the last feed returned */
  std::vector<Record12> records;  /* what the server sent, as records */
  std::vector<HsMsg> msgs;        /* ... and the handshake messages in its plaintext records */

  explicit StreamSrv(std::vector<Cred *> cs, unsigned versions = GTLS_VERSION_TLS12) : creds(cs) {
    gtls_context_config_default(&cfg);
    gtls_limits_default(&limits);
    cfg.role = GTLS_ROLE_SERVER;
    cfg.versions = versions;
    names.resize(creds.size());
    for (size_t i = 0; i < creds.size(); i++) names[i].push_back(creds[i]->name.c_str());
  }
  explicit StreamSrv(Cred & c, unsigned versions = GTLS_VERSION_TLS12)
      : StreamSrv(std::vector<Cred *>{&c}, versions) {}
  ~StreamSrv() {
    gtls_conn_free(conn);
    gtls_context_free(ctx);
  }
  StreamSrv(const StreamSrv &) = delete;
  StreamSrv & operator=(const StreamSrv &) = delete;

  GTLS_Result build() {
    cfg.limits = &limits;
    if (!alpn.empty()) {
      cfg.alpn = alpn.data();
      cfg.alpn_count = alpn.size();
    }
    if (!alpn_tls13_only.empty()) {
      cfg.alpn_tls13_only = alpn_tls13_only.data();
      cfg.alpn_tls13_only_count = alpn_tls13_only.size();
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
    cfg.identities = ids.data();
    cfg.identity_count = ids.size();
    if (!keys.empty()) {
      cfg.ticket_keys = keys.data();
      cfg.ticket_key_count = keys.size();
    }
    GTLS_Result r = gtls_context_new(allocator, &cfg, &ctx);
    if (r != GTLS_OK) return r;
    r = gtls_conn_new_server(ctx, &conn);
    if (r != GTLS_OK) return r;
    return gtls_conn_start(conn);
  }

  /** Feed whole records; collect what comes back. */
  GTLS_Result feed(const Bytes & wire) {
    size_t at = 0;
    result = GTLS_OK;
    while (at < wire.size()) {
      size_t used = 0;
      result = gtls_conn_stream_feed(conn, wire.data() + at, wire.size() - at, now, &used);
      EXPECT_SCRATCH_WIPED(conn);
      if (result != GTLS_OK || used == 0) break;
      at += used;
    }
    Bytes out = stream_out(conn);
    EXPECT_EQ(gtls_conn_stream_consume(conn, out.size()), GTLS_OK);
    records = split_records(out);
    msgs.clear();
    Bytes hs;
    for (const Record12 & r : records) {
      if (r.type == GTLS_CT_HANDSHAKE) hs.insert(hs.end(), r.body.begin(), r.body.end());
    }
    size_t m = 0;
    while (m + 4 <= hs.size()) {
      size_t n = (static_cast<size_t>(hs[m + 1]) << 16) | (static_cast<size_t>(hs[m + 2]) << 8) | hs[m + 3];
      if (m + 4 + n > hs.size()) break;
      msgs.push_back(HsMsg{hs[m], Bytes(hs.begin() + m, hs.begin() + m + 4 + n)});
      m += 4 + n;
    }
    return result;
  }

  /** What the server sent last, as it came. */
  Bytes wire() const {
    Bytes out;
    for (const Record12 & r : records) {
      Bytes one = plain_record(r.type, r.version, r.body);
      out.insert(out.end(), one.begin(), one.end());
    }
    return out;
  }

  /** Feed a ClientHello, in a record that says 1.0 as clients' do. */
  GTLS_Result hello(const Bytes & ch) { return feed(plain_record(GTLS_CT_HANDSHAKE, 0x0301, ch)); }

  unsigned alert() const { return gtls_conn_alert(conn); }
  GTLS_State state() const { return gtls_conn_state(conn); }
};

} /* namespace gtlstest */

#endif /* GHOTI_IO_GTLS_TEST_HELLO_H */
