/**
 * @file
 *
 * What the fuzzers do with one input, kept in a header so that the unit test
 * test_fuzzseeds can replay the seed corpus through exactly the same code and
 * ask which states of the client's table it reached.
 *
 * No gtest in here: a libFuzzer binary does not link it.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GTLS_FUZZ_COMMON_H
#define GHOTI_IO_GTLS_FUZZ_COMMON_H

#include <ghoti.io/tls/tls.h>
#include <ghoti.io/security/security.h>

extern "C" {
#include "../../src/client/client_internal.h"
#include "../../src/core/core_internal.h"
#include "../../src/status/status_internal.h"
}

#include <ghoti.io/certificate/crl.h>
#include <ghoti.io/certificate/ocsp.h>
#include <ghoti.io/certificate/revocation.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <type_traits>
#include <utility>
#include <string>
#include <vector>

namespace gtlsfuzz {

typedef std::vector<unsigned char> Bytes;

/** Bit i is set once state i has been seen after any call. */
inline unsigned & visited() {
  static unsigned mask = 0;
  return mask;
}

/** When set, the two-endpoint pumps append what each end sent, before any
 * flip, to [0] (the client's) and [1] (the server's): the offsets a flip
 * names count in these, so a test can say which field a seed's flip lands in. */
inline std::vector<std::vector<unsigned char>> *& wire_log() {
  static std::vector<std::vector<unsigned char>> * log = nullptr;
  return log;
}

inline void die(const char * what) {
  std::fprintf(stderr, "invariant broken: %s\n", what);
  std::abort();
}

/**
 * Called after each call into a connection: records the state it reached,
 * and requires that the call left nothing secret in the connection's scratch,
 * whatever the input was and however the call ended.
 */
inline void note(const GTLS_Conn * c) {
  visited() |= 1u << static_cast<unsigned>(gtls_conn_state(c));
  if (!gtls_conn_scratch_is_wiped(c)) {
    die("a call into a connection left a secret in its scratch");
  }
}

/**
 * How the last single-endpoint TLS 1.2 run ended, for the seed tests: a
 * recorded conversation is current while replaying it still ends where it
 * ended when it was recorded.
 */
struct End12 {
  int connected = 0;
  int resumed = 0;
  unsigned alert = 0;   /* the alert the endpoint sent, or 0 */
};

inline End12 & last_end12() {
  static End12 end;
  return end;
}

/**
 * What TLS 1.2 runs reached beyond their states: the parsers whose output a
 * run went on to use, read off the connection when the run ends. A parser
 * that accepted its input and whose result the handshake used was reached by
 * that input; a state mask cannot say it, because the state a parser runs in
 * is left both when it accepts and when it refuses.
 */
enum Fact12 : unsigned {
  FACT_S12_OFFER = 1u << 0,        /* a server read a hello's TLS 1.2 offer and answered under 1.2 */
  FACT_S12_TICKET = 1u << 1,       /* a server read a session_ticket, opened it and resumed */
  FACT_S12_SESSION_ID = 1u << 2,   /* ... echoing the hello's non-empty session_id */
  FACT_S12_CKE = 1u << 3,          /* a server read a ClientKeyExchange and went on to the CCS */
  FACT_S12_CKE_REFUSED = 1u << 4,  /* a server's ClientKeyExchange handler refused one (fed bytewise) */
  FACT_S12_SENTINEL = 1u << 5,     /* a server that enables 1.3 answered under 1.2 (the sentinel) */
  FACT_C12_FULL = 1u << 6,         /* a client completed a full 1.2 handshake */
  FACT_C12_RESUMED = 1u << 7,      /* a client resumed under 1.2 */
  FACT_C12_TICKET = 1u << 8,       /* a client kept a session from a NewSessionTicket's non-empty ticket */
  FACT_C12_ID = 1u << 9,           /* a client kept a session by the server's session id (no ticket) */
  FACT_S12_CLIENT_AUTH = 1u << 10, /* a server checked a client's chain, CertificateVerify and Finished, and connected */
  FACT_S12_CLIENT_REFUSED = 1u << 11, /* a server refused a client's certificate, its absence, or its CertificateVerify */
  FACT_C12_CERT_REQUEST = 1u << 12,   /* a client read a CertificateRequest, answered it, and connected */
};

inline unsigned & facts12() {
  static unsigned mask = 0;
  return mask;
}

inline int client12_one(const uint8_t * data, size_t size, bool segments);

/** The ticket calls with a work area that must be zero when they return, however they end. */
inline bool zero_bytes(const void * p, size_t n) {
  const unsigned char * b = static_cast<const unsigned char *>(p);
  for (size_t i = 0; i < n; i++) {
    if (b[i] != 0) {
      return false;
    }
  }
  return true;
}

inline GTLS_Result f_ticket_open(const GTLS_TicketKey * keys, size_t count, int64_t now,
    const unsigned char * ticket, size_t len, GTLS_TicketPlain * out, uint16_t version = 0x0304) {
  GTLS_TicketScratch w;
  std::memset(&w, 0, sizeof w);
  GTLS_Result r = gtls_ticket_open(keys, count, now, version, ticket, len, out, &w,
      gtls_allocator_default());
  if (!zero_bytes(&w, sizeof w)) {
    die("gtls_ticket_open left its work area");
  }
  return r;
}

inline GTLS_Result f_ticket_seal(const GTLS_TicketKey * keys, size_t count, int64_t now,
    const unsigned char * nonce, const GTLS_TicketPlain * p, unsigned char * out, size_t cap,
    size_t * out_len) {
  GTLS_TicketScratch w;
  std::memset(&w, 0, sizeof w);
  GTLS_Result r = gtls_ticket_seal(keys, count, now, nonce, p, out, cap, out_len, &w);
  if (!zero_bytes(&w, sizeof w)) {
    die("gtls_ticket_seal left its work area");
  }
  return r;
}

inline Bytes from_hex(const std::string & text) {
  Bytes out;
  for (size_t i = 0; i + 1 < text.size(); i += 2) {
    out.push_back(static_cast<unsigned char>(std::stoi(text.substr(i, 2), nullptr, 16)));
  }
  return out;
}

/** The RFC 8448 vectors the client harness needs, read once. */
struct Trace {
  Bytes ch1, ch2, x25519, p256;
  Bytes cert_der, cv_sig, ee_prefix, sh_random, server_x25519;
  bool ok = false;
};

inline const Trace & trace(bool hrr) {
  static Trace t[2];
  static bool loaded = false;
  if (!loaded) {
    loaded = true;
    for (int i = 0; i < 2; i++) {
      std::map<std::string, Bytes> m;
#ifdef GTLS_TEST_DATA
      const std::string dir = GTLS_TEST_DATA;
#else
      const std::string dir = "tests/data";
#endif
      std::ifstream in(dir + "/rfc8448/" + (i ? "hrr" : "simple-1rtt") + ".vec");
      std::string line;
      while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        size_t sp = line.find(' ');
        m[line.substr(0, sp)] = from_hex(line.substr(sp + 1));
      }
      t[i].ch1 = m["client.construct-a-clienthello-handshake-message.clienthello"];
      t[i].x25519 = m["client.create-an-ephemeral-x25519-key-pair.private-key"];
      t[i].p256 = m["client.create-an-ephemeral-p-256-key-pair.private-key"];
      t[i].ch2 = m["client.construct-a-clienthello-handshake-message@2.clienthello"];
      t[i].server_x25519 = m["server.create-an-ephemeral-x25519-key-pair.private-key"];
      const Bytes & sh = m[i ? "server.construct-a-serverhello-handshake-message@2.serverhello"
                             : "server.construct-a-serverhello-handshake-message.serverhello"];
      if (sh.size() >= 38) t[i].sh_random.assign(sh.begin() + 6, sh.begin() + 38);
      const Bytes & cert = m["server.construct-a-certificate-handshake-message.certificate"];
      if (cert.size() > 11) {
        size_t n = (static_cast<size_t>(cert[8]) << 16) | (static_cast<size_t>(cert[9]) << 8) | cert[10];
        if (11 + n <= cert.size()) t[i].cert_der.assign(cert.begin() + 11, cert.begin() + 11 + n);
      }
      const Bytes & cv = m["server.construct-a-certificateverify-handshake-message.certificateverify"];
      if (cv.size() > 8) t[i].cv_sig.assign(cv.begin() + 8, cv.end());
      const Bytes & ee = m["server.construct-an-encryptedextensions-handshake-message.encryptedextensions"];
      if (ee.size() > 10) t[i].ee_prefix.assign(ee.begin() + 6, ee.end() - 4);
      t[i].ok = !t[i].ch1.empty() && t[i].x25519.size() == 32;
    }
  }
  return t[hrr ? 1 : 0];
}

struct Random {
  Bytes scalar;
  static GTLS_Result fn(void * user, void * out, size_t n) {
    Random * self = static_cast<Random *>(user);
    if (self->scalar.size() != n) {
      std::memset(out, 0x2a, n);
      return GTLS_OK;
    }
    std::memcpy(out, self->scalar.data(), n);
    return GTLS_OK;
  }
};

/** Accept whatever chain there is: the certificate is exercised by test_negative. */
inline GTLS_Result accept(void *, const GTLS_Conn *, const GTLS_CertificateMsg *, int64_t) {
  return GTLS_OK;
}

/**
 * The client against a server stream. Input: an options byte, then segments
 * of [epoch][length high][length low][bytes]. Options: bit 0 picks the
 * HelloRetryRequest trace's ClientHello, bits 1-3 the feed size, bit 4 a
 * small message limit, bit 5 a TLS 1.2 client (see client12_one, where the
 * other bits are read as it says), and bits 6-7, with bit 5 clear, a client
 * that shares a hybrid: 1 X25519MLKEM768 and X25519, 2 SecP256r1MLKEM768 and
 * P-256 (with bit 0, SecP384r1MLKEM1024 and P-384: such a client starts from
 * no trace, so bit 0 has nothing else to pick), 3 the default list. That
 * client is started as a client starts, not
 * from the RFC's hello, so a ServerHello's hybrid share reaches the client's
 * checks of it. Its random and its ECDH keys come from the random seam,
 * every draw 0x2a bytes, and it sends no session id; its ML-KEM key pair
 * comes from the kernel inside `security`, which a fuzzer lives with (a
 * ciphertext decapsulates under any key pair).
 */
inline int client_one(const uint8_t * data, size_t size) {
  if (size < 1) {
    return 0;
  }
  const unsigned opt = data[0];
  if ((opt & 0x20u) != 0) {
    return client12_one(data, size, true);
  }
  const Trace & tr = trace((opt & 1u) != 0);
  if (!tr.ok) {
    die("the RFC 8448 vectors could not be read");
  }
  static const size_t chunks[8] = {0, 1, 2, 3, 5, 16, 100, 0};
  const size_t chunk = chunks[(opt >> 1) & 7u];
  const unsigned hybrid = (opt >> 6) & 3u;

  GCERT_TrustStore * store = nullptr;
  if (gcert_trust_new(nullptr, nullptr, &store) != GCERT_OK) {
    die("trust store");
  }
  GTLS_ContextConfig cfg;
  gtls_context_config_default(&cfg);
  cfg.trust = store;
  static const GTLS_Group x25519_hybrid[2] = {GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_X25519};
  static const GTLS_Group p256_hybrid[2] = {GTLS_GROUP_SECP256R1MLKEM768, GTLS_GROUP_SECP256R1};
  static const GTLS_Group p384_hybrid[2] = {GTLS_GROUP_SECP384R1MLKEM1024, GTLS_GROUP_SECP384R1};
  if (hybrid == 1 || hybrid == 2) {
    cfg.groups = hybrid == 1 ? x25519_hybrid : (opt & 1u) != 0 ? p384_hybrid : p256_hybrid;
    cfg.group_count = 2;
  }
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  if ((opt & 0x10u) != 0) {
    lim.max_handshake_message = 700;
    lim.max_certificates = 1;
    lim.max_extensions = 4;
    lim.max_signature_bytes = 64;
  }
  cfg.limits = &lim;
  GTLS_Context * ctx = nullptr;
  GTLS_Conn * conn = nullptr;
  if (gtls_context_new(nullptr, &cfg, &ctx) != GTLS_OK ||
      gtls_conn_new(ctx, "server", 6, &conn) != GTLS_OK) {
    die("context or connection");
  }
  Random rnd;
  rnd.scalar = hybrid != 0 ? Bytes() : tr.p256;
  gtls_conn_set_hooks(conn, Random::fn, &rnd, accept, nullptr);
  note(conn);
  const GTLS_Result started = hybrid != 0 ? gtls_conn_start(conn)
                                          : gtls_conn_start_raw(conn, tr.ch1.data(), tr.ch1.size(), tr.x25519.data());
  if (started != GTLS_OK) {
    die("start");
  }
  note(conn);
  if (hybrid != 0 && conn->mlkem_dk == nullptr) {
    die("a hybrid client holds no decapsulation key");
  }

  size_t at = 1;
  while (at + 3 <= size && !gtls_conn_is_failed(conn)) {
    const GTLS_Epoch epoch = static_cast<GTLS_Epoch>(data[at] & 3u);
    size_t len = (static_cast<size_t>(data[at + 1]) << 8) | data[at + 2];
    at += 3;
    if (len > size - at) {
      len = size - at;
    }
    size_t step = chunk == 0 ? len : chunk;
    for (size_t off = 0; off < len && !gtls_conn_is_failed(conn); off += step) {
      size_t n = len - off < step ? len - off : step;
      GTLS_Result r = gtls_conn_feed(conn, epoch, data + at + off, n, 1700000000);
      note(conn);
      if (r != GTLS_OK && !gtls_conn_is_failed(conn)) {
        die("feed failed without failing the connection");
      }
      if (r == GTLS_OK && gtls_conn_is_failed(conn)) {
        die("connection failed on a call that returned OK");
      }
    }
    at += len;
  }
  if (gtls_conn_is_failed(conn)) {
    if (!gtls_conn_secrets_are_wiped(conn)) {
      die("a failed connection kept a secret");
    }
    if (gtls_conn_alert(conn) == GTLS_ALERT_NONE) {
      die("a failed connection has no alert");
    }
    if (gtls_conn_failure(conn) == GTLS_OK) {
      die("a failed connection has no reason");
    }
  }
  /* Accessors never trip, whatever the state. */
  unsigned char buf[GTLS_HASH_MAX];
  size_t n = 0;
  const unsigned char * p = nullptr;
  for (int e = 0; e < GTLS_EPOCH_COUNT; e++) {
    (void)gtls_conn_pending_output(conn, static_cast<GTLS_Epoch>(e), &p, &n);
    for (int d = 0; d < 2; d++) {
      (void)gtls_conn_secret(conn, static_cast<GTLS_Epoch>(e), static_cast<GTLS_Direction>(d),
          buf, sizeof buf, &n);
    }
  }
  const unsigned char * q = nullptr;
  (void)gtls_conn_alpn(conn, &q, &n);
  (void)gtls_conn_peer_certificate(conn, &q, &n);
  gtls_conn_free(conn);
  gtls_context_free(ctx);
  gcert_trust_free(store);
  return 0;
}

/* ------------------------------------------- client authentication's messages */

/** A copy of @p n schemes in the type the builders take, without a C++ enum load of an unnamed value. */
inline std::vector<GCERT_SigScheme> as_schemes(const uint16_t * v, size_t n) {
  std::vector<GCERT_SigScheme> out(n);
  for (size_t i = 0; i < n; i++) {
    std::underlying_type_t<GCERT_SigScheme> x = v[i];
    std::memcpy(&out[i], &x, sizeof x);
  }
  return out;
}

/** The names of a parsed request, as views, checked against its count and caps. */
inline std::vector<std::pair<const unsigned char *, size_t>> cr_names_checked(const GTLS_CertRequest & cr,
    const GTLS_Limits & lim, const uint8_t * body, size_t len) {
  std::vector<std::pair<const unsigned char *, size_t>> out;
  size_t off = 0;
  const unsigned char * dn;
  size_t n;
  while (gtls_msg_cr_authority_next(&cr, &off, &dn, &n)) {
    if (n == 0 || n > lim.max_ca_name_bytes || dn < body || dn + n > body + len) die("a name view");
    if (gcert_x509_name_equal(dn, n, dn, n) == GCERT_ERR_CORRUPT) die("a name that is not a Name was accepted");
    out.emplace_back(dn, n);
  }
  if (out.size() != cr.authority_count || out.size() > lim.max_ca_names || off != cr.authorities_len) {
    die("the names walked are not the names counted");
  }
  return out;
}

/** The alert a CertificateRequest parse names must be the one for its result. */
inline void cr_alert_fits(GTLS_Result r, unsigned alert) {
  const bool fits = ((r == GTLS_ERR_CORRUPT || r == GTLS_ERR_LIMIT) && alert == GTLS_ALERT_DECODE_ERROR) ||
      (r == GTLS_ERR_PROTOCOL && (alert == GTLS_ALERT_ILLEGAL_PARAMETER || alert == GTLS_ALERT_MISSING_EXTENSION));
  if (!fits) die("a refused CertificateRequest named the wrong alert");
}

/** Parse @p body as a request with @p fn and compare it, list for list, with @p a. */
inline void cr_same(GTLS_Result (*fn)(const void *, size_t, const GTLS_Limits *, GTLS_CertRequest *, unsigned *),
    const GTLS_Buf & b, const GTLS_CertRequest & a, const GTLS_Limits & lim, const uint8_t * abody, size_t alen) {
  GTLS_CertRequest c;
  unsigned alert = 0;
  if (b.len < 4 || b.data[0] != GTLS_HS_CERTIFICATE_REQUEST ||
      fn(b.data + 4, b.len - 4, &lim, &c, &alert) != GTLS_OK) {
    die("a request built from a parsed one does not parse");
  }
  if (c.tls12 != a.tls12 || c.context_len != a.context_len ||
      (a.context_len != 0 && std::memcmp(c.context, a.context, a.context_len) != 0) ||
      c.cert_type_count != a.cert_type_count ||
      (a.cert_type_count != 0 && std::memcmp(c.cert_types, a.cert_types, a.cert_type_count) != 0) ||
      c.sig_alg_count != a.sig_alg_count || std::memcmp(c.sig_algs, a.sig_algs, 2 * a.sig_alg_count) != 0 ||
      c.has_sig_algs_cert != a.has_sig_algs_cert || c.sig_alg_cert_count != a.sig_alg_cert_count ||
      std::memcmp(c.sig_algs_cert, a.sig_algs_cert, 2 * a.sig_alg_cert_count) != 0 ||
      c.authority_count != a.authority_count || c.has_filters || c.has_status_request != a.has_status_request) {
    die("a request built from a parsed one parses to something else");
  }
  auto x = cr_names_checked(a, lim, abody, alen);
  auto y = cr_names_checked(c, lim, b.data, b.len);
  for (size_t i = 0; i < x.size(); i++) {
    if (x[i].second != y[i].second || std::memcmp(x[i].first, y[i].first, x[i].second) != 0) {
      die("a name changed on the way through the builder");
    }
  }
}

/** The staple cap a parse applies: max_status_responses, or max_certificates where it is 0 (unresolved). */
inline uint32_t staple_cap(const GTLS_Limits & lim) {
  return lim.max_status_responses != 0 ? lim.max_status_responses : lim.max_certificates;
}

/** The growth cap of every GTLS_Buf this file builds into: a rebuild past it is GTLS_ERR_LIMIT, not a defect. */
constexpr size_t kBuildCap = size_t(1) << 20;

/**
 * msg_one's limits: the defaults, with the caps a peer controls taken from
 * bits 4-7 of the options byte. Shared with the unit test of the seeds, so
 * that a seed's verdict there is the one the fuzzer sees.
 */
inline GTLS_Limits msg_limits(unsigned opt) {
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  lim.max_extensions = 1u + ((opt >> 4) & 15u);
  lim.max_certificates = 1u + ((opt >> 4) & 7u);
  lim.max_certificate_bytes = 16u << ((opt >> 5) & 7u);
  lim.max_signature_bytes = 8u << ((opt >> 5) & 7u);
  lim.max_ticket_bytes = 8u << ((opt >> 4) & 7u);
  lim.max_cookie_bytes = 4u << ((opt >> 4) & 7u);
  return lim;
}

/**
 * status_one's reading of its first body byte @p sel: bits 0-1 choose the
 * structure (returned), bits 2-5 the largest response (1 << n bytes), and
 * bits 6-7 the most staples (1, 2, 3, or 0: unresolved, max_certificates).
 * No bit of the options byte is read here, so every structure meets every
 * one of msg_limits' caps.
 */
inline unsigned status_limits(unsigned sel, GTLS_Limits & lim) {
  lim.max_status_response_bytes = 1u << ((sel >> 2) & 15u);
  lim.max_status_responses = (sel >> 6) & 3u;
  return sel & 3u;
}

/**
 * Every parse of a whole TLS 1.3 Certificate whose entries carry nothing but
 * staples (each entry's extensions empty, or exactly one status_request)
 * builds back to its own bytes, and with no staples the plain builder does too.
 */
inline void certificate13_round(const uint8_t * body, size_t len, const GTLS_Limits & lim) {
  GTLS_CertificateMsg c;
  if (gtls_msg_parse_certificate(body, len, &lim, &c) != GTLS_OK || c.has_sct || c.has_unknown_entry_ext ||
      len + 4 > kBuildCap) {
    return;
  }
  size_t stapled = 0;
  for (size_t i = 0; i < c.count; i++) {
    if ((c.staple[i] == nullptr) != (c.staple_len[i] == 0)) die("a staple view and its length disagree");
    if (c.staple[i] != nullptr) {
      stapled++;
      if (c.staple[i] < body || c.staple[i] + c.staple_len[i] > body + len ||
          c.staple_len[i] > lim.max_status_response_bytes) {
        die("a staple view");
      }
    }
  }
  if (stapled != c.staple_count || stapled > staple_cap(lim) || c.has_entry_extensions != (stapled != 0)) {
    die("the staples counted are not the staples found");
  }
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, kBuildCap);
  GTLS_Result r = stapled == 0
      ? gtls_msg_build_certificate_ctx(c.context, c.context_len, c.der, c.der_len, c.count, &b)
      : gtls_msg_build_certificate_staples(c.context, c.context_len, c.der, c.der_len, c.staple, c.staple_len,
            c.count, &b);
  if (r != GTLS_OK || b.len != len + 4 || std::memcmp(b.data + 4, body, len) != 0) {
    die("a Certificate with a context does not build back to itself");
  }
  gtls_buf_free(&b);
}

/**
 * Option 13 of msg_one: the certificate-status codec (RFC 6066 section 8,
 * RFC 8446 section 4.4.2.1). The body's first byte chooses what the rest is
 * read as and sets the two staple caps (status_limits):
 *
 * - 0: a ClientHello's status_request, and the request rebuilt from the view
 *   (the same bytes), then one built from the bytes and parsed back;
 * - 1: a CertificateStatus body, rebuilt as a whole message, and one built
 *   from the bytes; and a 1.2 ServerHello's status_request body;
 * - 2: a TLS 1.3 Certificate (certificate13_round), and one built from the
 *   bytes with every other entry stapled, parsed back to the same views;
 * - 3: a 1.2 ServerHello built with or without status_request, parsed back,
 *   and the bytes parsed as one.
 */
inline void status_one(unsigned opt, const uint8_t * data, size_t size, GTLS_Limits lim) {
  if (size < 1) {
    return;
  }
  const unsigned p = data[0];
  const uint8_t * body = data + 1;
  const size_t len = size - 1;
  const unsigned which = status_limits(p, lim);
  auto inside = [&](const void * q, size_t n) {
    const unsigned char * c = static_cast<const unsigned char *>(q);
    return n == 0 || (c >= body && c + n <= body + len);
  };
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1u << 20);
  switch (which) {
    case 0: {
      GTLS_Ext e = {GTLS_EXT_STATUS_REQUEST, body, len};
      GTLS_StatusRequest sr;
      if (gtls_msg_parse_ch_status_request(&e, &sr) == GTLS_OK) {
        if (len == 0 || sr.status_type != body[0] || sr.ocsp != (sr.status_type == GTLS_STATUS_TYPE_OCSP)) {
          die("a status_request's type");
        }
        if (!sr.ocsp && (sr.responder_count != 0 || sr.request_extensions_len != 0)) die("a status_request not read");
        if (sr.responder_count > GTLS_CH_STATUS_RESPONDERS_MAX) die("responders past their cap");
        for (size_t i = 0; i < sr.responder_count; i++) {
          if (sr.responders[i].len == 0 || !inside(sr.responders[i].p, sr.responders[i].len)) die("a responder view");
        }
        if (!inside(sr.request_extensions, sr.request_extensions_len) ||
            (sr.request_extensions_len != 0 && sr.request_extensions[0] != 0x30)) {
          die("a request_extensions view");
        }
        if (sr.ocsp) {
          if (gtls_msg_build_status_request(sr.responders, sr.responder_count, sr.request_extensions,
                  sr.request_extensions_len, &b) != GTLS_OK ||
              b.len != len || std::memcmp(b.data, body, len) != 0) {
            die("a status_request does not build back to itself");
          }
        }
      }
      /* Built from the bytes: up to eight responders cut from the body, and
       * the request extensions empty. Parsed back, the same views. */
      gtls_buf_free(&b);
      gtls_buf_init(&b, nullptr, 1u << 20);
      GTLS_Name names[8];
      const size_t k = len == 0 ? 0 : 1u + (opt >> 5) % 8u;
      size_t at = 0;
      size_t count = 0;
      bool too_long = false;
      for (size_t i = 0; i < k && at < len; i++) {
        size_t n = i + 1 == k ? len - at : (len - at + k - 1) / k;
        if (n == 0) break;
        names[count].p = body + at;
        names[count].len = n;
        too_long = too_long || n > 0xffffu;
        count++;
        at += n;
      }
      GTLS_Result r = gtls_msg_build_status_request(count != 0 ? names : nullptr, count, nullptr, 0, &b);
      const GTLS_Result want = too_long ? GTLS_ERR_INVALID : len + 2u * count > 0xffffu ? GTLS_ERR_LIMIT : GTLS_OK;
      if (r != want) die("a status_request built from bytes did not end as its sizes say");
      if (r == GTLS_OK) {
        GTLS_Ext e2 = {GTLS_EXT_STATUS_REQUEST, b.data, b.len};
        GTLS_StatusRequest back;
        if (gtls_msg_parse_ch_status_request(&e2, &back) != GTLS_OK || !back.ocsp ||
            back.responder_count != count || back.request_extensions_len != 0) {
          die("a built status_request does not parse back");
        }
        for (size_t i = 0; i < count; i++) {
          if (back.responders[i].len != names[i].len ||
              std::memcmp(back.responders[i].p, names[i].p, names[i].len) != 0) {
            die("a responder changed on the way through the builder");
          }
        }
      }
      break;
    }
    case 1: {
      const unsigned char * resp = nullptr;
      size_t n = 0;
      if (len + 8 > kBuildCap) {
        break; /* past what the builds below may grow to */
      }
      if (gtls_msg_parse_certificate_status(body, len, &lim, &resp, &n) == GTLS_OK) {
        if (n == 0 || n > lim.max_status_response_bytes || !inside(resp, n) || body[0] != GTLS_STATUS_TYPE_OCSP ||
            n + 4 != len) {
          die("a CertificateStatus view");
        }
        if (gtls_msg_build_certificate_status(resp, n, &b) != GTLS_OK || b.len != len + 4 ||
            b.data[0] != GTLS_HS_CERTIFICATE_STATUS || std::memcmp(b.data + 4, body, len) != 0) {
          die("a CertificateStatus does not build back to itself");
        }
      }
      gtls_buf_free(&b);
      gtls_buf_init(&b, nullptr, 1u << 20);
      GTLS_Result r = gtls_msg_build_certificate_status(len != 0 ? body : nullptr, len, &b);
      if ((r == GTLS_OK) != (len != 0)) die("a CertificateStatus built from bytes");
      if (r == GTLS_OK) {
        GTLS_Limits wide = lim;
        wide.max_status_response_bytes = 0xffffffu;
        if (gtls_msg_parse_certificate_status(b.data + 4, b.len - 4, &wide, &resp, &n) != GTLS_OK || n != len ||
            std::memcmp(resp, body, len) != 0) {
          die("a built CertificateStatus does not parse back");
        }
      }
      if ((gtls_msg_parse_sh_status_request(body, len) == GTLS_OK) != (len == 0)) {
        die("a ServerHello's status_request accepted a body, or refused an empty one");
      }
      break;
    }
    case 2: {
      certificate13_round(body, len, lim);
      /* Built from the bytes: up to four certificates cut from the body,
       * the even ones stapled with the same bytes. */
      const size_t k = len == 0 ? 0 : 1u + (opt >> 4) % 4u;
      const unsigned char * der[4] = {};
      size_t dl[4] = {};
      const unsigned char * st[4] = {};
      size_t sl[4] = {};
      size_t at = 0, count = 0;
      for (size_t i = 0; i < k && at < len; i++) {
        size_t n = i + 1 == k ? len - at : (len - at + k - 1) / k;
        if (n == 0) break;
        der[count] = body + at;
        dl[count] = n;
        if (count % 2 == 0 && n <= 65527u) {
          st[count] = body + at;
          sl[count] = n;
        }
        count++;
        at += n;
      }
      if (count != 0 && gtls_msg_build_certificate_staples(nullptr, 0, der, dl, st, sl, count, &b) == GTLS_OK) {
        GTLS_Limits wide = lim;
        wide.max_certificates = GTLS_CERT_MAX;
        wide.max_certificate_bytes = 1u << 20;
        wide.max_status_response_bytes = 1u << 20;
        wide.max_status_responses = GTLS_CERT_MAX;
        GTLS_CertificateMsg c;
        if (gtls_msg_parse_certificate(b.data + 4, b.len - 4, &wide, &c) != GTLS_OK || c.count != count ||
            c.has_sct || c.has_unknown_entry_ext) {
          die("a stapled Certificate does not parse back");
        }
        for (size_t i = 0; i < count; i++) {
          if (c.der_len[i] != dl[i] || std::memcmp(c.der[i], der[i], dl[i]) != 0 || c.staple_len[i] != sl[i] ||
              (sl[i] != 0 && std::memcmp(c.staple[i], st[i], sl[i]) != 0)) {
            die("an entry or its staple changed on the way through the builder");
          }
        }
      }
      break;
    }
    default: {
      GTLS_ServerHello12Params sp;
      std::memset(&sp, 0, sizeof sp);
      sp.suite = 0xc02b;
      sp.ack_status_request = (p & 4u) != 0;
      sp.ack_session_ticket = (p & 8u) != 0;
      if (gtls_msg_build_server_hello12(&sp, &b) != GTLS_OK) die("a 1.2 ServerHello did not build");
      GTLS_Limits wide = lim;
      wide.max_extensions = GTLS_EXT_MAX;
      GTLS_ServerHello sh;
      if (gtls_msg_parse_server_hello(b.data + 4, b.len - 4, &wide, &sh) != GTLS_OK ||
          ((sh.flags & GTLS_SH_FLAG_STATUS_REQUEST) != 0) != sp.ack_status_request ||
          (sp.ack_status_request && gtls_msg_parse_sh_status_request(sh.status_request, sh.status_request_len) != GTLS_OK)) {
        die("a 1.2 ServerHello's status_request does not parse back to what was asked");
      }
      if (gtls_msg_parse_server_hello(body, len, &lim, &sh) == GTLS_OK) {
        if (((sh.flags & GTLS_SH_FLAG_STATUS_REQUEST) == 0 &&
                (sh.status_request != nullptr || sh.status_request_len != 0)) ||
            !inside(sh.status_request, sh.status_request_len)) {
          die("a ServerHello's status_request view");
        }
        if ((sh.flags & GTLS_SH_FLAG_STATUS_REQUEST) != 0 &&
            (gtls_msg_parse_sh_status_request(sh.status_request, sh.status_request_len) == GTLS_OK) !=
                (sh.status_request_len == 0)) {
          die("a ServerHello's status_request judged wrongly");
        }
      }
      break;
    }
  }
  gtls_buf_free(&b);
}

/**
 * Option 14 of msg_one: a TLS 1.3 CertificateRequest, its alert, its views
 * and caps, and the request rebuilt from what was read; then the same bytes
 * as a Certificate with a context.
 */
inline void certrequest13_one(unsigned opt, const uint8_t * body, size_t len, GTLS_Limits lim) {
  lim.max_ca_names = 1u + ((opt >> 4) & 7u);
  lim.max_ca_name_bytes = 16u << ((opt >> 5) & 7u);
  lim.max_oid_filters = 1u + ((opt >> 4) & 15u);
  GTLS_CertRequest cr;
  unsigned alert = 0;
  GTLS_Result r = gtls_msg_parse_certificate_request(body, len, &lim, &cr, &alert);
  if (r != GTLS_OK) {
    cr_alert_fits(r, alert);
  } else {
    if (cr.tls12 || cr.cert_type_count != 0 || cr.sig_alg_count == 0 || cr.sig_alg_count > GTLS_CH_LIST_MAX ||
        cr.sig_alg_cert_count > GTLS_CH_LIST_MAX || (cr.has_sig_algs_cert && cr.sig_alg_cert_count == 0) ||
        cr.context_len > 255 || (cr.context_len != 0 && (cr.context < body || cr.context + cr.context_len > body + len))) {
      die("a TLS 1.3 request's fields");
    }
    auto names = cr_names_checked(cr, lim, body, len);
    if (cr.has_authorities && names.empty()) die("an empty certificate_authorities was accepted");
    size_t off = 0, count = 0;
    const unsigned char * oid;
    const unsigned char * values;
    size_t oid_len, values_len;
    while (gtls_msg_cr_filter_next(&cr, &off, &oid, &oid_len, &values, &values_len)) {
      if (oid_len == 0 || oid < body || oid + oid_len > body + len || values + values_len > body + len) {
        die("a filter view");
      }
      count++;
    }
    if (count != cr.filter_count || count > lim.max_oid_filters || off != cr.filters_len) {
      die("the filters walked are not the filters counted");
    }
    std::vector<const unsigned char *> dns;
    std::vector<size_t> dn_lens;
    for (auto & n : names) {
      dns.push_back(n.first);
      dn_lens.push_back(n.second);
    }
    std::vector<GCERT_SigScheme> sigs = as_schemes(cr.sig_algs, cr.sig_alg_count);
    std::vector<GCERT_SigScheme> certs = as_schemes(cr.sig_algs_cert, cr.sig_alg_cert_count);
    GTLS_CertRequestParams p;
    std::memset(&p, 0, sizeof p);
    p.context = cr.context;
    p.context_len = cr.context_len;
    p.sig_algs = sigs.data();
    p.sig_alg_count = sigs.size();
    p.sig_algs_cert = certs.empty() ? nullptr : certs.data();
    p.sig_alg_cert_count = certs.size();
    p.authorities = dns.empty() ? nullptr : dns.data();
    p.authority_lens = dn_lens.empty() ? nullptr : dn_lens.data();
    p.authority_count = dns.size();
    p.status_request = cr.has_status_request;
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1u << 20);
    if (gtls_msg_build_certificate_request(&p, &b) != GTLS_OK) die("a parsed request does not build");
    GTLS_Limits wide = lim;
    wide.max_extensions = GTLS_EXT_MAX;
    GTLS_CertRequest a = cr;
    a.has_filters = 0; /* never sent */
    cr_same(gtls_msg_parse_certificate_request, b, a, wide, body, len);
    gtls_buf_free(&b);
  }
  certificate13_round(body, len, lim);
}

/**
 * Option 15 of msg_one: a TLS 1.2 CertificateRequest as option 14 reads a
 * 1.3 one; the bytes as a client's TLS 1.2 Certificate, rebuilt; as a
 * post_handshake_auth body; and appended to a raw transcript in pieces, which
 * holds exactly the bytes it took and never more than its cap.
 */
inline void certrequest12_one(unsigned opt, const uint8_t * body, size_t len, GTLS_Limits lim) {
  lim.max_ca_names = 1u + ((opt >> 4) & 7u);
  lim.max_ca_name_bytes = 16u << ((opt >> 5) & 7u);
  GTLS_CertRequest cr;
  unsigned alert = 0;
  GTLS_Result r = gtls_msg_parse_certificate_request12(body, len, &lim, &cr, &alert);
  if (r != GTLS_OK) {
    if (r == GTLS_ERR_PROTOCOL) die("a TLS 1.2 request has no illegal value to find");
    cr_alert_fits(r, alert);
  } else {
    if (!cr.tls12 || cr.cert_type_count == 0 || cr.sig_alg_count == 0 || cr.context_len != 0 ||
        cr.has_sig_algs_cert || cr.has_filters || !cr.has_authorities || cr.cert_types < body ||
        cr.cert_types + cr.cert_type_count > body + len) {
      die("a TLS 1.2 request's fields");
    }
    auto names = cr_names_checked(cr, lim, body, len);
    std::vector<const unsigned char *> dns;
    std::vector<size_t> dn_lens;
    for (auto & n : names) {
      dns.push_back(n.first);
      dn_lens.push_back(n.second);
    }
    std::vector<GCERT_SigScheme> sigs = as_schemes(cr.sig_algs, cr.sig_alg_count);
    GTLS_CertRequestParams p;
    std::memset(&p, 0, sizeof p);
    p.cert_types = cr.cert_types;
    p.cert_type_count = cr.cert_type_count;
    p.sig_algs = sigs.data();
    p.sig_alg_count = sigs.size();
    p.authorities = dns.empty() ? nullptr : dns.data();
    p.authority_lens = dn_lens.empty() ? nullptr : dn_lens.data();
    p.authority_count = dns.size();
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1u << 20);
    if (gtls_msg_build_certificate_request12(&p, &b) != GTLS_OK) die("a parsed 1.2 request does not build");
    /* A 1.2 request is written exactly as it is read: the same bytes. */
    if (b.len != len + 4 || std::memcmp(b.data + 4, body, len) != 0) die("a 1.2 request does not build back to itself");
    cr_same(gtls_msg_parse_certificate_request12, b, cr, lim, body, len);
    gtls_buf_free(&b);
  }

  GTLS_CertificateMsg c;
  const bool client_ok = gtls_msg_parse_client_certificate12(body, len, &lim, &c) == GTLS_OK;
  const size_t count = client_ok ? c.count : 0;
  if (client_ok) {
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1u << 20);
    if (gtls_msg_build_client_certificate12(c.der, c.der_len, c.count, &b) != GTLS_OK || b.len != len + 4 ||
        std::memcmp(b.data + 4, body, len) != 0) {
      die("a client's 1.2 Certificate does not build back to itself");
    }
    gtls_buf_free(&b);
  }
  /* Both ways: the two parses differ in the empty list and nothing else. */
  if ((gtls_msg_parse_certificate12(body, len, &lim, &c) == GTLS_OK) != (client_ok && count != 0)) {
    die("the server's 1.2 Certificate parse and the client's disagree beyond the empty list");
  }

  GTLS_Ext e = {GTLS_EXT_POST_HANDSHAKE_AUTH, body, len};
  if ((gtls_msg_parse_ch_post_handshake_auth(&e) == GTLS_OK) != (len == 0)) {
    die("post_handshake_auth accepted a body, or refused an empty one");
  }

  /* The raw transcript: a cap and a piece size from the options. */
  const size_t cap = len / (1u + ((opt >> 4) & 3u));
  const size_t piece = 1u + ((opt >> 6) & 3u) * 7u;
  GTLS_RawTranscript t;
  gtls_raw_transcript_init(&t);
  if (gtls_raw_transcript_start(&t, nullptr, cap) != GTLS_OK) die("a raw transcript did not start");
  size_t took = 0;
  bool refused = false;
  for (size_t at = 0; at < len; at += piece) {
    size_t n = len - at < piece ? len - at : piece;
    GTLS_Result a = gtls_raw_transcript_append(&t, body + at, n);
    if (a == GTLS_OK) {
      if (refused) die("a raw transcript took bytes after a refusal");
      took += n;
    } else if (a == GTLS_ERR_LIMIT) {
      if (!refused && took + n <= cap) die("a raw transcript refused bytes within its cap");
      refused = true;
    } else {
      die("a raw transcript failed for a reason other than its cap");
    }
  }
  if (t.buf.len != took || took > cap || (took != 0 && std::memcmp(t.buf.data, body, took) != 0)) {
    die("a raw transcript does not hold exactly what it took");
  }
  gtls_raw_transcript_end(&t);
}

/**
 * Every parser and builder, with limits taken from the input. Input: an
 * options byte (bits 0-3 pick the parser, bits 4-7 the limits), then the
 * message body. Options 9 to 12 build a message from the input and parse it
 * back; 13 is the certificate-status codec (status_one); 14 and 15 the
 * CertificateRequests.
 */
inline int msg_one(const uint8_t * data, size_t size) {
  if (size < 1) {
    return 0;
  }
  const unsigned opt = data[0];
  const uint8_t * body = data + 1;
  const size_t len = size - 1;
  GTLS_Limits lim = msg_limits(opt);

  auto inside = [&](const void * p, size_t n) {
    const unsigned char * c = static_cast<const unsigned char *>(p);
    return n == 0 || (c >= body && c + n <= body + len);
  };
  switch (opt & 15u) {
    case 0: {
      GTLS_ServerHello s;
      if (gtls_msg_parse_server_hello(body, len, &lim, &s) == GTLS_OK) {
        if (!inside(s.random, 32) || !inside(s.session_id, s.session_id_len) ||
            !inside(s.key_exchange, s.key_exchange_len) || !inside(s.cookie, s.cookie_len) ||
            !inside(s.status_request, s.status_request_len)) {
          die("a ServerHello view points outside its input");
        }
        if (s.cookie_len > lim.max_cookie_bytes) die("cookie past its cap");
      }
      break;
    }
    case 1: {
      GTLS_EncryptedExtensions e;
      if (gtls_msg_parse_encrypted_extensions(body, len, &lim, &e) == GTLS_OK) {
        if (e.ext_count > lim.max_extensions) die("extensions past their cap");
        for (size_t i = 0; i < e.ext_count; i++) {
          if (!inside(e.exts[i].data, e.exts[i].len)) die("an extension points outside");
        }
        if (e.has_alpn && (!inside(e.alpn, e.alpn_len) || e.alpn_len == 0)) die("alpn");
      }
      break;
    }
    case 2: {
      GTLS_CertificateMsg c;
      if (gtls_msg_parse_certificate(body, len, &lim, &c) == GTLS_OK) {
        if (c.count > lim.max_certificates || c.count > GTLS_CERT_MAX) die("certificates past the cap");
        for (size_t i = 0; i < c.count; i++) {
          if (!inside(c.der[i], c.der_len[i]) || c.der_len[i] > lim.max_certificate_bytes ||
              c.der_len[i] == 0) {
            die("a certificate view");
          }
          if (!inside(c.staple[i], c.staple_len[i]) || c.staple_len[i] > lim.max_status_response_bytes ||
              (c.staple[i] == nullptr) != (c.staple_len[i] == 0)) {
            die("a staple view");
          }
        }
        if (c.staple_count > staple_cap(lim)) die("staples past their cap");
        certificate13_round(body, len, lim);
      }
      break;
    }
    case 3: {
      GTLS_CertificateVerifyMsg cv;
      /* An empty signature parses (opaque signature<0..2^16-1>, RFC 8446
       * section 4.4.3): verification refuses it, not the parser. */
      if (gtls_msg_parse_certificate_verify(body, len, &lim, &cv) == GTLS_OK) {
        if (!inside(cv.signature, cv.signature_len) || cv.signature_len > lim.max_signature_bytes) {
          die("a signature view");
        }
      }
      break;
    }
    case 4: {
      GTLS_NewSessionTicket t;
      if (gtls_msg_parse_new_session_ticket(body, len, &lim, &t) == GTLS_OK) {
        /* The cap on a ticket is the client's to apply, not the parser's. */
        if (!inside(t.ticket, t.ticket_len) || !inside(t.nonce, t.nonce_len) || t.ticket_len == 0) {
          die("a ticket view");
        }
      }
      break;
    }
    case 5: {
      GTLS_ClientHello h;
      if (gtls_msg_parse_client_hello(body, len, &lim, &h) == GTLS_OK) {
        if (!inside(h.random, 32) || !inside(h.suites, h.suites_len) || h.ext_count > lim.max_extensions ||
            !inside(h.compression, h.compression_len) || h.compression_len == 0) {
          die("a ClientHello view");
        }
      }
      break;
    }
    case 6: {
      /* The retry transform takes a whole message, header included: make
       * one of the fuzzer's bytes and see that what it makes parses. */
      Bytes m = {1, static_cast<unsigned char>(len >> 16), static_cast<unsigned char>(len >> 8),
          static_cast<unsigned char>(len)};
      m.insert(m.end(), body, body + len);
      GTLS_Buf out;
      gtls_buf_init(&out, nullptr, 1u << 16);
      GTLS_KeyShare share;
      std::memset(&share, 0, sizeof share);
      share.group = GTLS_GROUP_SECP256R1;
      share.pub_len = 65;
      share.pub[0] = 4;
      unsigned char cookie[4] = {1, 2, 3, 4};
      /* With bit 6 the transform is also given a PSK to put in the second hello. */
      GTLS_PskParams pp = {body, len > 0 ? (len % 29) + 1 : 0, 0xdeadbeefu, (opt & 128u) ? 48u : 32u};
      const bool with_psk = (opt & 64u) != 0 && len > 0 && pp.identity_len <= len;
      GTLS_Result r = gtls_msg_retry_client_hello_psk(m.data(), m.size(),
          (opt & 16u) ? &share : nullptr, cookie, (opt & 32u) ? 4 : 0, with_psk ? &pp : nullptr,
          &lim, &out);
      if (r == GTLS_OK && with_psk) {
        GTLS_ClientHello h3;
        GTLS_Limits wide3;
        GTLS_PskOffer offer3;
        gtls_limits_default(&wide3);
        wide3.max_extensions = GTLS_EXT_MAX;
        if (gtls_msg_parse_client_hello(out.data + 4, out.len - 4, &wide3, &h3) != GTLS_OK ||
            h3.ext_count == 0 || h3.exts[h3.ext_count - 1].type != GTLS_EXT_PRE_SHARED_KEY ||
            gtls_msg_parse_ch_psk_offer(&h3.exts[h3.ext_count - 1], &wide3, &offer3) != GTLS_OK ||
            offer3.count != 1 || offer3.entries[0].identity_len != pp.identity_len ||
            offer3.entries[0].age != pp.obfuscated_age ||
            out.len - GTLS_PSK_BINDERS_TAIL(pp.binder_len) !=
                static_cast<size_t>(h3.exts[h3.ext_count - 1].data - (out.data + 4)) + 4 + offer3.binders_off) {
          die("the retry transform's PSK is not the one it was given, last, with the binders where they should be");
        }
      }
      if (r == GTLS_OK) {
        GTLS_ClientHello h2;
        GTLS_Limits wide;
        gtls_limits_default(&wide);
        wide.max_extensions = GTLS_EXT_MAX;
        if (gtls_msg_parse_client_hello(out.data + 4, out.len - 4, &wide, &h2) != GTLS_OK) {
          die("the retry transform wrote a hello that does not parse");
        }
        if (((static_cast<size_t>(out.data[1]) << 16) | (static_cast<size_t>(out.data[2]) << 8) |
                out.data[3]) != out.len - 4) {
          die("the retry transform's header length is wrong");
        }
      }
      gtls_buf_free(&out);
      break;
    }
    case 7: {
      /* What a server reads out of a ClientHello: every extension through its
       * own parser. Views stay inside the input, counts stay under their caps. */
      GTLS_ClientHello h;
      if (gtls_msg_parse_client_hello(body, len, &lim, &h) != GTLS_OK) {
        break;
      }
      for (size_t i = 0; i < h.ext_count; i++) {
        const GTLS_Ext * e = &h.exts[i];
        switch (e->type) {
          case GTLS_EXT_SUPPORTED_VERSIONS: {
            int has = 0;
            int has12 = 0;
            (void)gtls_msg_parse_ch_versions(e, &has, &has12);
            break;
          }
          case GTLS_EXT_SUPPORTED_GROUPS:
          case GTLS_EXT_SIGNATURE_ALGORITHMS: {
            uint16_t list[GTLS_CH_LIST_MAX];
            size_t n = 0;
            if (gtls_msg_parse_ch_u16_list(e, list, GTLS_CH_LIST_MAX, &n) == GTLS_OK &&
                (n > GTLS_CH_LIST_MAX || n * 2 > e->len)) {
              die("a list longer than its extension");
            }
            break;
          }
          case GTLS_EXT_KEY_SHARE: {
            GTLS_ClientShare shares[GTLS_CH_SHARES_MAX];
            size_t n = 0;
            if (gtls_msg_parse_ch_key_shares(e, shares, &n) == GTLS_OK) {
              if (n > GTLS_CH_SHARES_MAX) die("shares past their cap");
              for (size_t k = 0; k < n; k++) {
                if (!inside(shares[k].kx, shares[k].kx_len) || shares[k].kx_len == 0) die("a share view");
                for (size_t j = 0; j < k; j++) {
                  if (shares[j].group == shares[k].group) die("two shares for one group");
                }
              }
            }
            break;
          }
          case GTLS_EXT_ALPN: {
            GTLS_Name names[GTLS_CH_NAMES_MAX];
            size_t n = 0;
            if (gtls_msg_parse_ch_alpn(e, names, &n) == GTLS_OK) {
              if (n > GTLS_CH_NAMES_MAX || n == 0) die("alpn names past their cap");
              for (size_t k = 0; k < n; k++) {
                if (!inside(names[k].p, names[k].len) || names[k].len == 0 || names[k].len > 255) {
                  die("an alpn name view");
                }
              }
            }
            break;
          }
          case GTLS_EXT_SERVER_NAME: {
            GTLS_Name host;
            if (gtls_msg_parse_ch_server_name(e, &host) == GTLS_OK && !inside(host.p, host.len)) {
              die("a host name view");
            }
            break;
          }
          case GTLS_EXT_COOKIE: {
            GTLS_Name c;
            if (gtls_msg_parse_ch_cookie(e, &c) == GTLS_OK && (!inside(c.p, c.len) || c.len == 0)) {
              die("a cookie view");
            }
            break;
          }
          case GTLS_EXT_PSK_KEY_EXCHANGE_MODES: {
            int dhe = 0;
            (void)gtls_msg_parse_ch_psk_modes(e, &dhe);
            break;
          }
          case GTLS_EXT_STATUS_REQUEST: {
            GTLS_StatusRequest sr;
            if (gtls_msg_parse_ch_status_request(e, &sr) == GTLS_OK) {
              if (sr.responder_count > GTLS_CH_STATUS_RESPONDERS_MAX ||
                  !inside(sr.request_extensions, sr.request_extensions_len)) {
                die("a status_request's views");
              }
              for (size_t k = 0; k < sr.responder_count; k++) {
                if (!inside(sr.responders[k].p, sr.responders[k].len) || sr.responders[k].len == 0) {
                  die("a responder view");
                }
              }
            }
            break;
          }
          case GTLS_EXT_PRE_SHARED_KEY: {
            GTLS_PskOffer o;
            if (gtls_msg_parse_ch_psk_offer(e, &lim, &o) == GTLS_OK) {
              if (o.count > lim.max_tickets || o.stored > GTLS_PSK_MAX || o.stored > o.count ||
                  (o.count <= GTLS_PSK_MAX && o.stored != o.count) || o.count == 0) {
                die("a PSK offer's counts");
              }
              if (o.binders_off < 2 || o.binders_off > e->len) die("the binders offset is outside the extension");
              for (size_t k = 0; k < o.stored; k++) {
                const GTLS_PskEntry & en = o.entries[k];
                if (!inside(en.identity, en.identity_len) || en.identity_len == 0 ||
                    !inside(en.binder, en.binder_len) ||
                    en.binder_len < 32) {
                  die("a PSK entry view");
                }
              }
            }
            break;
          }
          default:
            break;
        }
      }
      break;
    }
    case 8: {
      const unsigned char * v = nullptr;
      size_t hlen = (opt & 16u) ? 48 : 32;
      if (gtls_msg_parse_finished(body, len, hlen, &v) == GTLS_OK) {
        if (len != hlen || v != body) die("a Finished view");
      }
      unsigned req = 9;
      if (gtls_msg_parse_key_update(body, len, &req) == GTLS_OK) {
        if (len != 1 || req > 1) die("a KeyUpdate that is not one");
      }
      if ((gtls_msg_parse_end_of_early_data(body, len) == GTLS_OK) != (len == 0)) {
        die("an EndOfEarlyData that has a body, or one that does not parse");
      }
      break;
    }
    case 13:
      status_one(opt, body, len, lim);
      break;
    case 14:
      certrequest13_one(opt, body, len, lim);
      break;
    case 15:
      certrequest12_one(opt, body, len, lim);
      break;
    default: {
      /* Build from the input's bytes, then parse back what was built. */
      GTLS_Buf b;
      gtls_buf_init(&b, nullptr, 1u << 18);
      size_t n = len < 200 ? len : 200;
      GTLS_Result r;
      switch (opt & 3u) {
        case 0: {
          GTLS_ServerHelloParams p;
          std::memset(&p, 0, sizeof p);
          p.is_hrr = (opt & 16u) != 0;
          std::memcpy(p.random, "0123456789abcdef0123456789abcdef", 32);
          p.session_id = body;
          p.session_id_len = n < 32 ? n : 32;
          p.suite = 0x1301;
          p.group = 0x001d;
          unsigned char kx[32] = {1};
          p.key_exchange = kx;
          p.key_exchange_len = 32;
          r = gtls_msg_build_server_hello(&p, &b);
          if (r == GTLS_OK) {
            GTLS_ServerHello sh;
            if (gtls_msg_parse_server_hello(b.data + 4, b.len - 4, &lim, &sh) == GTLS_OK) {
              if (sh.is_hrr != (p.is_hrr != 0) || sh.suite != 0x1301 || sh.session_id_len != p.session_id_len) {
                die("a built ServerHello does not parse back to itself");
              }
            } else if (lim.max_extensions >= 3) {
              die("a built ServerHello does not parse");
            }
          }
          break;
        }
        case 1: {
          GTLS_EeParams p;
          std::memset(&p, 0, sizeof p);
          p.ack_server_name = (opt & 16u) != 0;
          p.early_data = (opt & 32u) != 0;
          p.alpn = n > 0 ? body : nullptr;
          p.alpn_len = n < 255 ? n : 255;
          r = gtls_msg_build_encrypted_extensions(&p, &b);
          if (r == GTLS_OK) {
            GTLS_EncryptedExtensions ee;
            if (gtls_msg_parse_encrypted_extensions(b.data + 4, b.len - 4, &lim, &ee) == GTLS_OK) {
              if (ee.has_alpn != (p.alpn_len != 0) || ee.has_server_name != p.ack_server_name ||
                  ee.has_early_data != p.early_data) {
                die("built EncryptedExtensions do not parse back to themselves");
              }
            }
          }
          break;
        }
        case 2: {
          const unsigned char * der[3] = {body, body, body};
          size_t dl[3] = {n, n, n};
          r = n > 0 ? gtls_msg_build_certificate(der, dl, 1 + (opt >> 4) % 3, &b) : GTLS_ERR_INVALID;
          if (r == GTLS_OK) {
            GTLS_CertificateMsg c;
            if (gtls_msg_parse_certificate(b.data + 4, b.len - 4, &lim, &c) == GTLS_OK) {
              if (c.count != 1u + (opt >> 4) % 3) die("built Certificate does not parse back");
            }
          }
          break;
        }
        default: {
          r = n > 0 ? gtls_msg_build_certificate_verify(0x0804, body, n, &b) : GTLS_ERR_INVALID;
          if (r == GTLS_OK) {
            GTLS_CertificateVerifyMsg cv;
            if (gtls_msg_parse_certificate_verify(b.data + 4, b.len - 4, &lim, &cv) == GTLS_OK) {
              if (cv.signature_len != n || cv.scheme != 0x0804) die("built CertificateVerify does not parse back");
            }
          }
          break;
        }
      }
      gtls_buf_free(&b);
      break;
    }
  }
  return 0;
}

/* --------------------------------------------------------------- the records */

/**
 * Record protection with the input choosing everything: an options byte
 * (bits 0-1 the suite, bit 2 padding, bit 3 open-only), then bytes. A
 * record sealed from the input must open to it; arbitrary bytes given as a
 * record must never open to more than a record may hold, and never move the
 * counter on failure.
 */
inline int record_one(const uint8_t * data, size_t size) {
  if (size < 1) {
    return 0;
  }
  const unsigned opt = data[0];
  static const GTLS_Suite suites[3] = {GTLS_SUITE_AES_128_GCM_SHA256, GTLS_SUITE_AES_256_GCM_SHA384,
      GTLS_SUITE_CHACHA20_POLY1305_SHA256};
  const GTLS_Suite suite = suites[(opt & 3u) % 3u];
  unsigned char secret[GTLS_HASH_MAX];
  std::memset(secret, 0x5c, sizeof secret);
  GTLS_RecordKeys w, r;
  if (gtls_record_keys_from_secret(&w, suite, secret, 4) != GTLS_OK ||
      gtls_record_keys_from_secret(&r, suite, secret, 4) != GTLS_OK) {
    die("record keys");
  }
  const uint8_t * body = data + 1;
  const size_t len = size - 1;
  unsigned char out[GTLS_RECORD_CIPHER_MAX + 16];
  if ((opt & 8u) == 0) {
    size_t pt_len = len < GTLS_RECORD_PLAIN_MAX ? len : GTLS_RECORD_PLAIN_MAX;
    size_t pad = (opt & 4u) ? (len % 40u) : 0;
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1u << 16);
    unsigned type = 21u + (len % 3u);
    if (gtls_record_seal(&w, type, body, pt_len, pad, &b) == GTLS_OK) {
      size_t n = 0;
      unsigned t = 0;
      if (gtls_record_open(&r, b.data, b.data + 5, b.len - 5, 100, out, &n, &t) != GTLS_OK ||
          n != pt_len || t != type || (pt_len != 0 && std::memcmp(out, body, pt_len) != 0)) {
        die("a sealed record does not open to what was sealed");
      }
      /* the same record again is a replay */
      if (gtls_record_open(&r, b.data, b.data + 5, b.len - 5, 100, out, &n, &t) == GTLS_OK) {
        die("a record opened twice under one number");
      }
      if (b.len > 6) {
        b.data[b.len / 2] ^= 1;
        if (gtls_record_open(&r, b.data, b.data + 5, b.len - 5, 100, out, &n, &t) == GTLS_OK) {
          die("a tampered record opened");
        }
      }
    }
    gtls_buf_free(&b);
  } else if (len >= 5) {
    size_t n = 0;
    unsigned t = 0;
    uint64_t before = r.seq;
    GTLS_Result res = gtls_record_open(&r, body, body + 5, len - 5, 64, out, &n, &t);
    if (res == GTLS_OK) {
      die("an arbitrary record opened");
    }
    if (r.seq != before) die("a failed open moved the counter");
    (void)n;
  }
  return 0;
}

/* ------------------------------------------------- the server and the client, as streams */

/** A file of tests/data/@p sub. */
inline Bytes read_test_file(const char * sub, const std::string & name) {
#ifdef GTLS_TEST_DATA
  const std::string dir = GTLS_TEST_DATA;
#else
  const std::string dir = "tests/data";
#endif
  std::ifstream in(dir + "/" + sub + "/" + name, std::ios::binary);
  Bytes out;
  char buf[4096];
  while (in.read(buf, sizeof buf) || in.gcount() > 0) {
    const size_t n = static_cast<size_t>(in.gcount());
    for (size_t i = 0; i < n; i++) {
      out.push_back(static_cast<unsigned char>(buf[i]));
    }
  }
  return out;
}

inline Bytes read_data(const std::string & name) {
  return read_test_file("pki", name);
}

/**
 * tests/data/revocation: OpenSSL's P-256 PKI (root, intermediate, leaves the
 * intermediate signed) and its evidence, every response and list fresh at
 * @p now, an hour after the latest of their thisUpdates.
 */
struct RevFixtures {
  Bytes root, inter, leaf, leaf_pkcs8, staple_leaf, client_leaf, client_leaf_pkcs8;
  Bytes leaf_good, staple_leaf_good, client_leaf_good, inter_good, root_crl, inter_crl;
  int64_t now = 0;
};

inline const RevFixtures & rev_fixtures() {
  static RevFixtures f;
  static bool loaded = false;
  if (!loaded) {
    loaded = true;
    auto rd = [](const char * name) {
      Bytes b = read_test_file("revocation", name);
      if (b.empty()) die("the revocation fixtures could not be read");
      return b;
    };
    f.root = rd("root.der");
    f.inter = rd("inter.der");
    f.leaf = rd("leaf.der");
    f.leaf_pkcs8 = rd("leaf.pkcs8");
    f.staple_leaf = rd("staple-leaf.der");
    f.client_leaf = rd("client-leaf.der");
    f.client_leaf_pkcs8 = rd("client-leaf.pkcs8");
    f.leaf_good = rd("leaf-good.ocsp");
    f.staple_leaf_good = rd("staple-leaf-good.ocsp");
    f.client_leaf_good = rd("client-leaf-good.ocsp");
    f.inter_good = rd("inter-good.ocsp");
    f.root_crl = rd("root-empty.crl");
    f.inter_crl = rd("inter-empty.crl");
    int64_t latest = 0;
    for (const Bytes * b : {&f.leaf_good, &f.staple_leaf_good, &f.client_leaf_good, &f.inter_good}) {
      GCERT_Ocsp o;
      if (gcert_ocsp_parse(b->data(), b->size(), &o) != GCERT_OK) die("a fixture's OCSP response");
      latest = o.produced_at > latest ? o.produced_at : latest;
    }
    for (const Bytes * b : {&f.root_crl, &f.inter_crl}) {
      GCERT_Crl c;
      if (gcert_crl_parse(b->data(), b->size(), nullptr, &c) != GCERT_OK) die("a fixture's CRL");
      latest = c.this_update > latest ? c.this_update : latest;
    }
    f.now = latest + 3600;
  }
  return f;
}

struct Pcg {
  uint64_t state = 0x853c49e6748fea9bull;
  uint64_t inc = 0xda3e39cb94b95bdbull;
  uint32_t next() {
    uint64_t old = state;
    state = old * 6364136223846793005ull + inc;
    uint32_t xs = static_cast<uint32_t>(((old >> 18u) ^ old) >> 27u);
    uint32_t rot = static_cast<uint32_t>(old >> 59u);
    return (xs >> rot) | (xs << ((~rot + 1u) & 31u));
  }
};

/** Deterministic bytes: the first two draws of a server are the RFC trace's, the rest a counter stream. */
struct ServerRandom {
  Bytes first, second;
  int draws = 0;
  Pcg pcg;
  static GTLS_Result fn(void * user, void * out, size_t n) {
    ServerRandom * self = static_cast<ServerRandom *>(user);
    int d = self->draws++;
    if (d == 0 && self->first.size() == n) {
      std::memcpy(out, self->first.data(), n);
      return GTLS_OK;
    }
    if (d == 1 && self->second.size() == n) {
      std::memcpy(out, self->second.data(), n);
      return GTLS_OK;
    }
    unsigned char * p = static_cast<unsigned char *>(out);
    for (size_t i = 0; i < n; i++) p[i] = static_cast<unsigned char>(self->pcg.next());
    return GTLS_OK;
  }
};

/** The replay decision of the harnesses that accept early data: a verdict the input chose. */
struct FuzzReplay {
  int verdict = 1;
  int calls = 0;
  static int fn(void * user, const GTLS_EarlyOffer *) {
    FuzzReplay * self = static_cast<FuzzReplay *>(user);
    self->calls++;
    return self->verdict;
  }
};

struct FuzzSign {
  const Bytes * sig;
  static GTLS_Result fn(void * user, const GTLS_Conn *, unsigned, const unsigned char *, size_t,
      unsigned char * out, size_t cap, size_t * len) {
    FuzzSign * self = static_cast<FuzzSign *>(user);
    if (self->sig->size() > cap) return GTLS_ERR_LIMIT;
    std::memcpy(out, self->sig->data(), self->sig->size());
    *len = self->sig->size();
    return GTLS_OK;
  }
};

/** What every connection must satisfy once an input has been run through it. */
inline void check_end_state(GTLS_Conn * conn) {
  if (gtls_conn_is_failed(conn)) {
    if (!gtls_conn_secrets_are_wiped(conn)) die("a failed connection kept a secret");
    GTLS_Result why = gtls_conn_failure(conn);
    if (why == GTLS_OK) die("a failed connection has no reason");
    /* A peer's alert and the end of the stream have nobody to be answered. */
    if (gtls_conn_alert(conn) == GTLS_ALERT_NONE && why != GTLS_ERR_ALERT && why != GTLS_ERR_TRUNCATED &&
        why != GTLS_ERR_CLOSED) {
      die("a failed connection has no alert");
    }
    unsigned char b[8];
    size_t n = 0;
    if (gtls_conn_read(conn, b, sizeof b, &n) != GTLS_ERR_FAILED && n != 0) die("read after failure");
    size_t w = 0;
    if (gtls_conn_write(conn, b, 1, &w) != GTLS_ERR_FAILED || w != 0) die("write after failure");
    /* Early data neither side hands out nor takes once the connection has failed. */
    GTLS_Result early = gtls_conn_read_early(conn, b, sizeof b, &n);
    if ((early != GTLS_ERR_FAILED && early != GTLS_ERR_INVALID) || n != 0) die("early data read after failure");
    if (gtls_conn_write_early(conn, b, 1, &w) != GTLS_ERR_FAILED || w != 0) die("early write after failure");
    GTLS_EarlyStatus status = GTLS_EARLY_NONE;
    if (gtls_conn_early_status(conn, &status) != GTLS_ERR_FAILED) die("early status after failure");
    early = gtls_conn_early_resend(conn, b, sizeof b, &n);
    if ((early != GTLS_ERR_FAILED && early != GTLS_ERR_INVALID) || n != 0) die("early data handed back after failure");
    size_t used = 7;
    if (gtls_conn_stream_feed(conn, b, 1, 1700000000, &used) != GTLS_ERR_FAILED || used != 0) {
      die("a record accepted after a failure");
    }
  }
}

/* ------------------------------------------------------------------ TLS 1.2 */

/** Deterministic bytes from a counter stream, seeded by the caller. */
struct Pcg12Random {
  Pcg pcg;
  explicit Pcg12Random(uint64_t seed) { pcg.state = seed; }
  static GTLS_Result fn(void * user, void * out, size_t n) {
    Pcg12Random * self = static_cast<Pcg12Random *>(user);
    unsigned char * p = static_cast<unsigned char *>(out);
    for (size_t i = 0; i < n; i++) p[i] = static_cast<unsigned char>(self->pcg.next());
    return GTLS_OK;
  }
};

/** The test PKI's four key kinds (tests/data/pki): Ed25519, P-256, P-384 and RSA. */
struct Pki12 {
  static constexpr int kKinds = 4;
  Bytes leaf[kKinds], ca[kKinds], pkcs8[kKinds];
  const char * name[kKinds] = {"ed.example.com", "www.example.com", "p384.example.com", "rsa.example.com"};
};

inline const Pki12 & pki12() {
  static Pki12 p;
  static bool loaded = false;
  if (!loaded) {
    loaded = true;
    static const char * const files[Pki12::kKinds] = {"ed", "p256", "p384", "rsa"};
    for (int i = 0; i < Pki12::kKinds; i++) {
      p.leaf[i] = read_data(std::string(files[i]) + "-leaf.der");
      p.ca[i] = read_data(std::string(files[i]) + "-ca.der");
      p.pkcs8[i] = read_data(std::string(files[i]) + "-leaf.pkcs8");
      if (p.leaf[i].empty() || p.ca[i].empty() || p.pkcs8[i].empty()) {
        die("the test certificates could not be read");
      }
    }
  }
  return p;
}

/** The schemes an RSA key signs deterministically: PKCS#1 v1.5 (PSS draws its salt from the kernel). */
static const GCERT_SigScheme kPkcs1Schemes[3] = {GCERT_SIG_RSA_PKCS1_SHA256, GCERT_SIG_RSA_PKCS1_SHA384,
    GCERT_SIG_RSA_PKCS1_SHA512};
/** Those, and Ed25519 for a client certificate's CertificateVerify. */
static const GCERT_SigScheme kPkcs1SchemesAndEd25519[4] = {GCERT_SIG_RSA_PKCS1_SHA256,
    GCERT_SIG_RSA_PKCS1_SHA384, GCERT_SIG_RSA_PKCS1_SHA512, GCERT_SIG_ED25519};

/**
 * The TLS 1.2 server of server12_one, made from its options byte. It is a
 * type of its own so that the seed tests can drive the very server the
 * harness replays into, a record at a time, and record what a peer said to
 * it. Options (bit 2, which selects it, aside): bit 0 a server that enables
 * TLS 1.3 as well (a hello offering only 1.2 is answered with the RFC 8446
 * sentinel), bit 3 two suites only (ECDHE_ECDSA with AES-128-GCM and
 * ECDHE_RSA with ChaCha20-Poly1305) and a connection whose ticket cap no
 * ticket fits (the ticket goes out empty), bit 4 P-256 only, bit 6 small
 * limits (and no keyring). The identities are the four key kinds, each under
 * its own name; the keyring is server_one's (name and key 0x6b). With
 * @p client_auth other than none (server12_one's client-auth byte), the
 * server asks for a client certificate in that mode and trusts the CA of the
 * Ed25519 leaf, the identity the pump's client presents.
 */
struct Server12End {
  GCERT_Key * keys[Pki12::kKinds] = {};
  const void * chain[Pki12::kKinds][1] = {};
  size_t lens[Pki12::kKinds][1] = {};
  const char * names[Pki12::kKinds][1] = {};
  GTLS_Identity ids[Pki12::kKinds];
  GTLS_ContextConfig cfg;
  GTLS_Limits lim;
  GTLS_TicketKey ticket_key;
  GCERT_TrustStore * client_trust = nullptr;
  GTLS_Context * ctx = nullptr;
  GTLS_Conn * conn = nullptr;
  Pcg12Random rnd{0x5e12f00d};

  explicit Server12End(unsigned opt, GTLS_ClientAuthMode client_auth = GTLS_CLIENT_AUTH_NONE) {
    const Pki12 & p = pki12();
    for (int i = 0; i < Pki12::kKinds; i++) {
      if (gcert_key_from_pkcs8(nullptr, p.pkcs8[i].data(), p.pkcs8[i].size(), &keys[i]) != GCERT_OK) {
        die("key");
      }
      chain[i][0] = p.leaf[i].data();
      lens[i][0] = p.leaf[i].size();
      names[i][0] = p.name[i];
      ids[i] = GTLS_Identity{chain[i], lens[i], 1, keys[i], names[i], 1};
    }
    gtls_context_config_default(&cfg);
    cfg.role = GTLS_ROLE_SERVER;
    cfg.versions = GTLS_VERSION_TLS12 | ((opt & 0x01u) != 0 ? GTLS_VERSION_TLS13 : 0u);
    cfg.identities = ids;
    cfg.identity_count = Pki12::kKinds;
    static const GTLS_Tls12Suite two[2] = {GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256};
    if ((opt & 0x08u) != 0) {
      cfg.tls12_suites = two;
      cfg.tls12_suite_count = 2;
    }
    static const GTLS_Group p256only[1] = {GTLS_GROUP_SECP256R1};
    if ((opt & 0x10u) != 0) {
      cfg.groups = p256only;
      cfg.group_count = 1;
    }
    static const char * const alpn[] = {"h2", "http/1.1"};
    cfg.alpn = alpn;
    cfg.alpn_count = 2;
    gtls_limits_default(&lim);
    if ((opt & 0x40u) != 0) {
      lim.max_client_hello = 400;
      lim.max_extensions = 16;
      lim.max_records_per_key = 3;
      lim.max_app_buffer = 20000;
      lim.max_warning_alerts = 1;
      lim.max_renegotiations = 1;
    }
    cfg.limits = &lim;
    std::memset(&ticket_key, 0x6b, sizeof ticket_key);
    ticket_key.not_before = 1699990000;
    ticket_key.not_after = 1700100000;
    if ((opt & 0x40u) == 0) {
      cfg.ticket_keys = &ticket_key;
      cfg.ticket_key_count = 1;
    }
    if (client_auth != GTLS_CLIENT_AUTH_NONE) {
      if (gcert_trust_new(nullptr, nullptr, &client_trust) != GCERT_OK ||
          gcert_trust_add_der(client_trust, p.ca[0].data(), p.ca[0].size()) != GCERT_OK) {
        die("the client CA's trust store");
      }
      cfg.client_auth = client_auth;
      cfg.trust = client_trust;
    }
    if (gtls_context_new(nullptr, &cfg, &ctx) != GTLS_OK || gtls_conn_new_server(ctx, &conn) != GTLS_OK) {
      die("the TLS 1.2 server's context or connection");
    }
    gtls_conn_set_hooks(conn, Pcg12Random::fn, &rnd, nullptr, nullptr);
    if ((opt & 0x08u) != 0 && (opt & 0x40u) == 0) {
      conn->limits.max_ticket_bytes = 90;   /* below the smallest ticket, as server_one's bit 3 */
    }
    note(conn);
    if (gtls_conn_start(conn) != GTLS_OK) {
      die("start");
    }
    note(conn);
  }
  ~Server12End() {
    gtls_conn_free(conn);
    gtls_context_free(ctx);
    gcert_trust_free(client_trust);
    for (GCERT_Key * k : keys) gcert_key_free(k);
  }
  Server12End(const Server12End &) = delete;
  Server12End & operator=(const Server12End &) = delete;
};

/** The master secret of the session the TLS 1.2 client harness offers, and of the tickets sealed for the server's. */
static const unsigned char kMaster12Byte = 0x56;

/**
 * The TLS 1.2 client of client12_one, made from the options byte. Options:
 * bit 0 a client that offers TLS 1.3 as well (so a 1.2 ServerHello with the
 * sentinel is a downgrade), and, read the same in both harnesses that take
 * it, small limits (bit 4 in the message harness, bit 6 in the stream one,
 * which the caller passes as @p small). With @p session 1 the client offers
 * a 1.2 session by ticket (48 bytes of 0x7e), with 2 by session id (32
 * bytes of 0x77); either is for ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 with
 * the master secret 48 bytes of 0x56, and host "server".
 */
struct Client12End {
  GCERT_TrustStore * store = nullptr;
  GTLS_ContextConfig cfg;
  GTLS_Limits lim;
  GTLS_Context * ctx = nullptr;
  GTLS_Conn * conn = nullptr;
  Pcg12Random rnd{0xc1e112ab};

  Client12End(bool dual, bool small, int session) {
    if (gcert_trust_new(nullptr, nullptr, &store) != GCERT_OK) die("trust store");
    gtls_context_config_default(&cfg);
    cfg.trust = store;
    cfg.versions = GTLS_VERSION_TLS12 | (dual ? GTLS_VERSION_TLS13 : 0u);
    /* The three ECDH groups, without the default list's ML-KEM hybrids: a
     * client that offers TLS 1.3 would send a hybrid share, whose key pair is
     * drawn from the kernel generator, outside the random seam, and a
     * recording of it could not be replayed. */
    static const GTLS_Group ecdh[3] = {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1};
    cfg.groups = ecdh;
    cfg.group_count = 3;
    static const char * const alpn[] = {"h2", "http/1.1"};
    cfg.alpn = alpn;
    cfg.alpn_count = 2;
    gtls_limits_default(&lim);
    if (small) {
      lim.max_handshake_message = 700;
      lim.max_certificates = 1;
      lim.max_records_per_key = 3;
      lim.max_app_buffer = 20000;
      lim.max_warning_alerts = 1;
      lim.max_renegotiations = 1;
    }
    cfg.limits = &lim;
    if (gtls_context_new(nullptr, &cfg, &ctx) != GTLS_OK || gtls_conn_new(ctx, "server", 6, &conn) != GTLS_OK) {
      die("the TLS 1.2 client's context or connection");
    }
    gtls_conn_set_hooks(conn, Pcg12Random::fn, &rnd, accept, nullptr);
    if (session != 0) {
      GTLS_Session * s = gtls_session_alloc(gtls_allocator_default(), session == 1 ? 48u : 0u);
      if (s == nullptr) die("alloc");
      s->version = 0x0303;
      s->suite = GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
      std::memset(s->master12, kMaster12Byte, sizeof s->master12);
      s->ems = 1;
      std::memcpy(s->host, "server", 6);
      s->host_len = 6;
      s->lifetime = 7200;
      s->received = 1700000000 - 60;
      if (session == 1) {
        std::memset(s->ticket, 0x7e, s->ticket_len);
      } else {
        std::memset(s->sid, 0x77, sizeof s->sid);
        s->sid_len = sizeof s->sid;
      }
      GTLS_Result r = gtls_conn_set_session(conn, s, 1700000000);
      gtls_session_free(s);
      if (r != GTLS_OK) die("the TLS 1.2 client's session");
    }
    note(conn);
    if (gtls_conn_start(conn) != GTLS_OK) die("start");
    note(conn);
  }
  ~Client12End() {
    gtls_conn_free(conn);
    gtls_context_free(ctx);
    gcert_trust_free(store);
  }
  Client12End(const Client12End &) = delete;
  Client12End & operator=(const Client12End &) = delete;
};

/**
 * Whether the plaintext records of @p in (a stream of them, read as far as
 * they are whole) hold a handshake message of @p type at the start of a
 * message: the first of a record's body, or one after a whole message in it.
 */
inline bool has_message12(const uint8_t * in, size_t len, unsigned type) {
  size_t at = 0;
  while (at + 5 <= len) {
    const size_t n = (static_cast<size_t>(in[at + 3]) << 8) | in[at + 4];
    if (at + 5 + n > len) return false;
    if (in[at] == GTLS_CT_HANDSHAKE) {
      size_t m = 0;
      while (m + 4 <= n) {
        if (in[at + 5 + m] == type) return true;
        m += 4 + ((static_cast<size_t>(in[at + 6 + m]) << 16) | (static_cast<size_t>(in[at + 7 + m]) << 8) |
            in[at + 8 + m]);
      }
    }
    at += 5 + n;
  }
  return false;
}

/** Feed @p len bytes to a stream endpoint in steps of @p chunk (0: at once), reading and draining as it goes. */
inline void feed12(GTLS_Conn * conn, const uint8_t * in, size_t len, size_t chunk, unsigned * run_states,
    GTLS_State * last_live, Bytes * first_out = nullptr) {
  size_t at = 0;
  unsigned char rd[256];
  while (at < len && !gtls_conn_is_failed(conn)) {
    size_t n = chunk == 0 ? len - at : (len - at < chunk ? len - at : chunk);
    size_t used = 0;
    GTLS_Result r = gtls_conn_stream_feed(conn, in + at, n, 1700000000, &used);
    note(conn);
    *run_states |= 1u << static_cast<unsigned>(gtls_conn_state(conn));
    if (!gtls_conn_is_failed(conn)) *last_live = gtls_conn_state(conn);
    if (r != GTLS_OK && !gtls_conn_is_failed(conn)) die("feed failed without failing the connection");
    if (r == GTLS_OK && gtls_conn_is_failed(conn)) die("connection failed on a call that returned OK");
    if (used > n) die("more consumed than offered");
    at += used;
    size_t k = 0;
    while (gtls_conn_read(conn, rd, sizeof rd, &k) == GTLS_OK && k != 0) {
    }
    const unsigned char * p = nullptr;
    size_t m = 0;
    if (gtls_conn_stream_output(conn, &p, &m) != GTLS_OK) die("output");
    if (first_out != nullptr && first_out->empty() && m > 0) first_out->assign(p, p + m);
    if (m > 0) (void)gtls_conn_stream_consume(conn, m);
    if (used == 0 && r == GTLS_OK) break;
  }
}

/** What every TLS 1.2 endpoint does after its input: act on a completed handshake, end the stream, check. */
inline void finish12(GTLS_Conn * conn, bool act, bool eof) {
  if (act && gtls_conn_is_connected(conn)) {
    static unsigned char payload[40000];
    std::memset(payload, 0x61, sizeof payload);
    size_t w = 0;
    (void)gtls_conn_write(conn, payload, sizeof payload, &w);
    if (gtls_conn_key_update(conn, 1) == GTLS_OK) die("a TLS 1.2 connection took a key update");
    (void)gtls_conn_write(conn, payload, 10, &w);
    const unsigned char * p = nullptr;
    size_t m = 0;
    (void)gtls_conn_stream_output(conn, &p, &m);
    (void)gtls_conn_close(conn);
    note(conn);
  }
  if (eof) {
    (void)gtls_conn_stream_eof(conn);
    note(conn);
  }
  check_end_state(conn);
  last_end12().connected = gtls_conn_is_connected(conn);
  last_end12().resumed = gtls_conn_resumed(conn);
  last_end12().alert = gtls_conn_alert(conn) == GTLS_ALERT_NONE ? 0u : static_cast<unsigned>(gtls_conn_alert(conn));
  /* accessors never trip */
  const unsigned char * q = nullptr;
  size_t ql = 0;
  (void)gtls_conn_alpn(conn, &q, &ql);
  (void)gtls_conn_peer_certificate(conn, &q, &ql);
  (void)gtls_conn_version(conn);
  (void)gtls_conn_suite(conn);
}

/** The feed sizes of the client harnesses, and of the server ones behind a feed byte (server_feed). */
static const size_t kFeedSizes[8] = {0, 1, 2, 3, 5, 16, 100, 0};

/**
 * How a server harness feeds its stream: in steps of the size returned
 * (0: at once), from @p data + *@p skip. Bit 1 of the options byte is whole
 * or a byte at a time; but when the byte after the options is 0xF8 to 0xFF,
 * that byte is a feed byte instead, its low three bits picking from
 * kFeedSizes, and the stream starts behind it. No stream of records starts
 * with such a byte (a content type is 20 to 24), so this takes nothing from
 * what bit 1 and the stream already mean.
 */
inline size_t server_feed(const uint8_t * data, size_t size, size_t * skip) {
  if (size >= 2 && data[1] >= 0xF8u) {
    *skip = 2;
    return kFeedSizes[data[1] & 7u];
  }
  *skip = size >= 1 ? 1 : 0;
  return (data[0] & 0x02u) != 0 ? 1u : 0u;
}

/**
 * The client-auth byte of server12_one: 0xF0 a server that requires a client
 * certificate, 0xF1 one that requests it. Like a feed byte, it cannot start
 * a stream of records.
 */
static const uint8_t kClientAuthRequire12 = 0xF0;
static const uint8_t kClientAuthRequest12 = 0xF1;

/**
 * The TLS 1.2 server, fed a stream of records: server_one with bit 2 set,
 * the other bits as Server12End says, and bits 1 (feed a byte at a time, or
 * the feed byte server_feed reads), 5 (act on a completed handshake: write,
 * a key update it must refuse, close) and 7 (the end of the stream) as
 * server_one reads them. When the byte after the options is a client-auth
 * byte, the server asks for a client certificate as it says, the stream
 * starts behind it, and bit 1 alone says how it is fed.
 */
inline int server12_one(const uint8_t * data, size_t size) {
  const unsigned opt = data[0];
  GTLS_ClientAuthMode client_auth = GTLS_CLIENT_AUTH_NONE;
  if (size >= 2 && (data[1] == kClientAuthRequire12 || data[1] == kClientAuthRequest12)) {
    client_auth = data[1] == kClientAuthRequire12 ? GTLS_CLIENT_AUTH_REQUIRE : GTLS_CLIENT_AUTH_REQUEST;
  }
  last_end12() = End12();
  Server12End s(opt, client_auth);
  unsigned run_states = 0;
  GTLS_State last_live = gtls_conn_state(s.conn);
  Bytes first_out;
  size_t skip = 1;
  size_t chunk = 0;
  if (client_auth != GTLS_CLIENT_AUTH_NONE) {
    skip = 2;
    chunk = (opt & 0x02u) != 0 ? 1u : 0u;
  } else {
    chunk = server_feed(data, size, &skip);
  }
  feed12(s.conn, data + skip, size - skip, chunk, &run_states, &last_live, &first_out);
  GTLS_Conn * c = s.conn;
  if (c->version == 0x0303u) {
    facts12() |= FACT_S12_OFFER;
    if ((opt & 0x01u) != 0) facts12() |= FACT_S12_SENTINEL;
    if (c->resumed) {
      facts12() |= FACT_S12_TICKET;
      /* The ServerHello (the first record, a plaintext one) echoes the hello's session_id at byte 43:
       * header 5, message header 4, version 2, random 32. */
      if (first_out.size() > 43 && first_out[0] == GTLS_CT_HANDSHAKE && first_out[5] == GTLS_HS_SERVER_HELLO &&
          first_out[43] != 0) {
        facts12() |= FACT_S12_SESSION_ID;
      }
    } else if ((run_states & (1u << GTLS_STATE_S_WAIT_CCS12)) != 0) {
      facts12() |= FACT_S12_CKE;
    }
  }
  /* Refused by the ClientKeyExchange handler: a parse or a point it refuses
   * (decode_error, illegal_parameter), not another message in that state
   * (unexpected_message), with a ClientKeyExchange in the input. The state is
   * noted between feed calls only, so a run fed whole goes from the hello
   * to the refusal in one call and never counts here: only a seed fed in
   * steps reaches this fact. */
  const unsigned cke_alert = gtls_conn_alert(c);
  if (gtls_conn_is_failed(c) && last_live == GTLS_STATE_S_WAIT_CKE &&
      (cke_alert == GTLS_ALERT_DECODE_ERROR || cke_alert == GTLS_ALERT_ILLEGAL_PARAMETER) &&
      has_message12(data + skip, size - skip, GTLS_HS_CLIENT_KEY_EXCHANGE)) {
    facts12() |= FACT_S12_CKE_REFUSED;
  }
  if (c->version == 0x0303u && client_auth != GTLS_CLIENT_AUTH_NONE) {
    GTLS_ClientAuthStatus st = GTLS_CLIENT_AUTH_NOT_REQUESTED;
    (void)gtls_conn_client_auth(c, &st, nullptr);
    if (st == GTLS_CLIENT_AUTH_AUTHENTICATED && gtls_conn_is_connected(c)) {
      facts12() |= FACT_S12_CLIENT_AUTH;
    } else if (st == GTLS_CLIENT_AUTH_REFUSED) {
      facts12() |= FACT_S12_CLIENT_REFUSED;
    }
  }
  finish12(c, (opt & 0x20u) != 0, (opt & 0x80u) != 0);
  size_t index = 0;
  const unsigned char * q = nullptr;
  size_t ql = 0;
  (void)gtls_conn_identity(c, &index);
  (void)gtls_conn_server_name(c, &q, &ql);
  return 0;
}

/** One record of @p type around @p body, as a TLS 1.2 peer frames it. */
inline void put_record12(Bytes & out, unsigned type, const uint8_t * body, size_t len) {
  out.push_back(static_cast<unsigned char>(type));
  out.push_back(3);
  out.push_back(3);
  out.push_back(static_cast<unsigned char>(len >> 8));
  out.push_back(static_cast<unsigned char>(len));
  out.insert(out.end(), body, body + len);
}

/**
 * The TLS 1.2 client: client_one with bit 5 set (@p segments), or
 * client_stream_one with bit 4. Both read bit 0 as a client that offers TLS
 * 1.3 as well; the message harness reads bits 1-3 as the feed size, bit 4 as
 * small limits, bit 6 as a client that offers a session and bit 7 as that
 * session being an id one rather than a ticket (Client12End); the stream
 * harness reads bits 1-3, 5, 6 and 7 as client_stream_one does.
 *
 * TLS 1.2 has the record stream only, so the message harness keeps its
 * segments and frames each as records, which leaves the fuzzer the
 * message bytes to change without the record lengths to keep right. A
 * segment's epoch says how: 0 handshake messages (a record each 16384
 * bytes), 1 a change_cipher_spec record around its bytes, 2 an alert record
 * around its bytes, 3 the bytes as they are (protected records, made by the
 * peer that was recorded).
 */
inline int client12_one(const uint8_t * data, size_t size, bool segments) {
  const unsigned opt = data[0];
  static const size_t chunks[8] = {0, 1, 2, 3, 5, 16, 100, 0};
  const size_t chunk = chunks[(opt >> 1) & 7u];
  const bool small = segments ? (opt & 0x10u) != 0 : (opt & 0x40u) != 0;
  const int session = segments && (opt & 0x40u) != 0 ? ((opt & 0x80u) != 0 ? 2 : 1) : 0;
  last_end12() = End12();
  Client12End e((opt & 0x01u) != 0, small, session);
  unsigned run_states = 0;
  GTLS_State last_live = gtls_conn_state(e.conn);
  if (segments) {
    size_t at = 1;
    while (at + 3 <= size && !gtls_conn_is_failed(e.conn)) {
      const unsigned epoch = data[at] & 3u;
      size_t len = (static_cast<size_t>(data[at + 1]) << 8) | data[at + 2];
      at += 3;
      if (len > size - at) len = size - at;
      Bytes wire;
      if (epoch == 0) {
        for (size_t off = 0; off < len || off == 0; off += GTLS_RECORD_PLAIN_MAX) {
          size_t n = len - off < GTLS_RECORD_PLAIN_MAX ? len - off : GTLS_RECORD_PLAIN_MAX;
          put_record12(wire, GTLS_CT_HANDSHAKE, data + at + off, n);
          if (len == 0) break;
        }
      } else if (epoch == 1) {
        put_record12(wire, GTLS_CT_CHANGE_CIPHER_SPEC, data + at, len);
      } else if (epoch == 2) {
        put_record12(wire, GTLS_CT_ALERT, data + at, len);
      } else {
        wire.assign(data + at, data + at + len);
      }
      feed12(e.conn, wire.data(), wire.size(), chunk, &run_states, &last_live);
      at += len;
    }
  } else {
    feed12(e.conn, data + 1, size - 1, chunk, &run_states, &last_live);
  }
  GTLS_Conn * c = e.conn;
  if (c->version == 0x0303u && gtls_conn_is_connected(c)) {
    facts12() |= c->resumed ? FACT_C12_RESUMED : FACT_C12_FULL;
    if (c->cert_requested) {
      facts12() |= FACT_C12_CERT_REQUEST;
    }
  }
  for (size_t i = 0; c->version == 0x0303u && i < gtls_conn_session_count(c); i++) {
    GTLS_Session * kept = nullptr;
    if (gtls_conn_session(c, i, &kept) != GTLS_OK) continue;
    facts12() |= kept->ticket_len != 0 ? FACT_C12_TICKET : FACT_C12_ID;
    gtls_session_free(kept);
  }
  finish12(c, !segments && (opt & 0x20u) != 0, !segments && (opt & 0x80u) != 0);
  return 0;
}

/* --------------------------------------------------------- the TLS 1.2 records */

/** The six TLS 1.2 suites, in the order record12_one's options bits 0-2 pick them (6 and 7 wrap). */
static const uint32_t kSuites12[6] = {GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384, GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256};

/** The key block record12_one protects its records with: a fixed master secret and randoms. */
inline GTLS_Tls12Keys keys12_for(uint32_t suite) {
  unsigned char master[GTLS_TLS12_MASTER_LEN];
  unsigned char cr[GTLS_TLS12_RANDOM_LEN];
  unsigned char sr[GTLS_TLS12_RANDOM_LEN];
  for (size_t i = 0; i < sizeof master; i++) {
    master[i] = static_cast<unsigned char>(i * 13 + 5);
  }
  std::memset(cr, 0x3c, sizeof cr);
  std::memset(sr, 0xc3, sizeof sr);
  GTLS_Tls12Keys k;
  if (gtls_tls12_traffic_keys(suite, master, cr, sr, &k) != GTLS_OK) die("TLS 1.2 key block");
  return k;
}

/** The nonce and additional data of one TLS 1.2 record, built from RFC 5246 6.2.3.3, RFC 5288 3 and RFC 7905 2. */
inline void reference_nonce_aad12(const GTLS_Tls12Keys & keys, bool client, uint64_t seq,
    const unsigned char * type_version, size_t n, const unsigned char * explicit_part, unsigned char nonce[12],
    unsigned char aad[13]) {
  const unsigned char * iv = client ? keys.client_iv : keys.server_iv;
  if (keys.iv_len == 4) {
    std::memcpy(nonce, iv, 4);
    std::memcpy(nonce + 4, explicit_part, 8);
  } else {
    std::memcpy(nonce, iv, 12);
    for (unsigned i = 0; i < 8; i++) nonce[4 + i] ^= static_cast<unsigned char>(seq >> (56 - 8 * i));
  }
  for (unsigned i = 0; i < 8; i++) aad[i] = static_cast<unsigned char>(seq >> (56 - 8 * i));
  aad[8] = type_version[0];
  aad[9] = type_version[1];
  aad[10] = type_version[2];
  aad[11] = static_cast<unsigned char>(n >> 8);
  aad[12] = static_cast<unsigned char>(n);
}

/**
 * A TLS 1.2 record sealed with security's AEADs directly, as the RFCs say,
 * for the library's to be compared with: @p seq the sequence number, and for
 * AES-GCM @p explicit_part the explicit nonce (the library sends @p seq; a
 * peer may send anything).
 */
inline Bytes reference_seal12(const GTLS_Tls12Keys & keys, bool client, uint64_t seq, unsigned type,
    unsigned version, const uint8_t * pt, size_t n, uint64_t explicit_part) {
  const bool gcm = keys.iv_len == 4;
  const size_t body = (gcm ? 8u : 0u) + n + 16u;
  Bytes out(5 + body, 0);
  out[0] = static_cast<unsigned char>(type);
  out[1] = static_cast<unsigned char>(version >> 8);
  out[2] = static_cast<unsigned char>(version);
  out[3] = static_cast<unsigned char>(body >> 8);
  out[4] = static_cast<unsigned char>(body);
  unsigned char ex[8];
  for (unsigned i = 0; i < 8; i++) ex[i] = static_cast<unsigned char>(explicit_part >> (56 - 8 * i));
  if (gcm) std::memcpy(out.data() + 5, ex, 8);
  unsigned char nonce[12], aad[13];
  reference_nonce_aad12(keys, client, seq, out.data(), n, ex, nonce, aad);
  const size_t at = 5 + (gcm ? 8u : 0u);
  static const unsigned char none[1] = {0};
  const uint8_t * p = n == 0 ? none : pt;
  const unsigned char * key = client ? keys.client_key : keys.server_key;
  GSEC_Result r = gcm ? gsec_aes_gcm_encrypt(key, keys.key_len, nonce, 12, aad, 13, p, n, out.data() + at,
                            out.data() + at + n, 16)
                      : gsec_chacha20_poly1305_encrypt(key, nonce, aad, 13, p, n, out.data() + at, out.data() + at + n);
  if (r != GSEC_OK) die("the reference seal");
  return out;
}

/** Whether security's AEADs, used directly, open @p wire under @p seq; the plaintext into @p pt. */
inline bool reference_open12(const GTLS_Tls12Keys & keys, bool client, uint64_t seq, const Bytes & wire, Bytes * pt) {
  const bool gcm = keys.iv_len == 4;
  const size_t ex = gcm ? 8u : 0u;
  if (wire.size() < 5 + ex + 16) return false;
  const size_t n = wire.size() - 5 - ex - 16;
  unsigned char nonce[12], aad[13];
  reference_nonce_aad12(keys, client, seq, wire.data(), n, wire.data() + 5, nonce, aad);
  pt->assign(n + 1, 0);
  const unsigned char * ct = wire.data() + 5 + ex;
  const unsigned char * key = client ? keys.client_key : keys.server_key;
  GSEC_Result r = gcm ? gsec_aes_gcm_decrypt(key, keys.key_len, nonce, 12, aad, 13, ct, n, pt->data(), ct + n, 16)
                      : gsec_chacha20_poly1305_decrypt(key, nonce, aad, 13, ct, n, pt->data(), ct + n);
  pt->resize(n);
  return r == GSEC_OK;
}

/** Room for one opened record and a sentinel past it. */
static const size_t kOpen12Room = GTLS_RECORD_PLAIN_MAX + 64u;
static const unsigned char kOpen12Sentinel = 0xa5;

/**
 * Open @p wire (header, then a body of the bytes after it) with @p k into
 * @p pt, which is filled with a sentinel first. On failure the counter must
 * not have moved and every byte written must have been wiped: each byte of
 * @p pt is the sentinel or zero.
 */
inline GTLS_Result open12_checked(GTLS_RecordKeys * k, const Bytes & wire, unsigned char * pt, size_t * n) {
  std::memset(pt, kOpen12Sentinel, kOpen12Room);
  const uint64_t before = k->seq;
  *n = 0;
  GTLS_Result r = gtls_record12_open(k, wire.data(), wire.data() + 5, wire.size() - 5, pt, n);
  if (r == GTLS_OK) {
    if (k->seq != before + 1) die("an opened TLS 1.2 record did not move the counter by one");
    if (*n > GTLS_RECORD_PLAIN_MAX) die("a TLS 1.2 record opened to more than 2^14 bytes");
    return r;
  }
  if (k->seq != before) die("a failed TLS 1.2 open moved the counter");
  for (size_t i = 0; i < kOpen12Room; i++) {
    if (pt[i] != kOpen12Sentinel && pt[i] != 0) die("a failed TLS 1.2 open left plaintext behind");
  }
  return r;
}

/** Bytes appended to the stream @p conn sends, taken off it. */
inline Bytes out12(GTLS_Conn * conn) {
  const unsigned char * p = nullptr;
  size_t m = 0;
  if (gtls_conn_stream_output(conn, &p, &m) != GTLS_OK) die("output");
  Bytes b(p, p + m);
  if (m > 0) (void)gtls_conn_stream_consume(conn, m);
  return b;
}

/** Feed @p in to @p conn in steps of @p chunk (0: at once); what it sends in return is appended to @p out. */
inline void into12(GTLS_Conn * conn, const Bytes & in, size_t chunk, Bytes * out) {
  size_t at = 0;
  while (at < in.size() && !gtls_conn_is_failed(conn)) {
    const size_t n = chunk == 0 || in.size() - at < chunk ? in.size() - at : chunk;
    size_t used = 0;
    GTLS_Result r = gtls_conn_stream_feed(conn, in.data() + at, n, 1700000000, &used);
    note(conn);
    if (r != GTLS_OK && !gtls_conn_is_failed(conn)) die("feed failed without failing the connection");
    if (r == GTLS_OK && gtls_conn_is_failed(conn)) die("connection failed on a call that returned OK");
    if (used > n) die("more consumed than offered");
    at += used;
    Bytes o = out12(conn);
    out->insert(out->end(), o.begin(), o.end());
    if (used == 0) break;
  }
}

/** Everything @p conn can read now. */
inline Bytes read_all12(GTLS_Conn * conn) {
  Bytes got;
  unsigned char rd[512];
  size_t k = 0;
  while (gtls_conn_read(conn, rd, sizeof rd, &k) == GTLS_OK && k != 0) got.insert(got.end(), rd, rd + k);
  return got;
}

/**
 * The record layer inside a connection: the harness's TLS 1.2 client and
 * server over loopback, with the input's bytes put into one direction's
 * stream at one point of the handshake. That is where ChangeCipherSpec is
 * handled (early, late, twice, with a body that is not 1), and where any
 * other record can arrive in a state that does not want it. Whatever the
 * bytes, the checks every endpoint makes hold, and two endpoints that both
 * end connected agree on their keys: what one writes the other reads (the
 * end the bytes went to may refuse it, or still be waiting for the rest of
 * a record of theirs, but never reads anything else).
 * Input: the options byte (bits 3-4 both set), then a byte saying where
 * (bits 1-2 the flight, bit 0 after it rather than before; flights 2 and 3
 * are after the handshake, to the connected endpoints), then the bytes.
 * Bit 3 of that byte seals the bytes (at most 2^14 of them) as one handshake
 * record under the write keys of the end that sends that flight, so that
 * they reach the handshake layer of an endpoint past its ChangeCipherSpec (a
 * HelloRequest, a ClientHello to a connected server); an end with no TLS 1.2
 * write keys yet, or past its limit, has nothing put in.
 * Options: bit 0 a server with two suites (one ChaCha20) and a ticket cap no
 * ticket fits (its NewSessionTicket carries an empty ticket), bit 1 one that
 * wants only P-256, bit 2 small limits, bit 5 the bytes go to the
 * server (else the client), bit 6 every stream fed a byte at a time, bit 7
 * each end acts (write, refused key update, close) at the end.
 */
inline int record12_conn_one(const uint8_t * data, size_t size) {
  const unsigned opt = data[0];
  const unsigned sopt = ((opt & 1u) ? 0x08u : 0u) | ((opt & 2u) ? 0x10u : 0u) | ((opt & 4u) ? 0x40u : 0u);
  const bool to_server = (opt & 0x20u) != 0;
  const size_t chunk = (opt & 0x40u) ? 1u : 0u;
  const unsigned where = size > 1 ? data[1] : 0u;
  const Bytes inj(data + (size > 1 ? 2 : 1), data + size);
  const bool seal = (where & 0x08u) != 0;
  /* Flight 2k + 1 goes to the client, 2k to the server. */
  const unsigned at_step = 2u * ((where >> 1) & 3u) + (to_server ? 0u : 1u);
  last_end12() = End12();
  Server12End s(sopt);
  Client12End c(false, (opt & 4u) != 0, 0);
  Bytes to_s = out12(c.conn);
  Bytes to_c = out12(s.conn);
  for (unsigned step = 0; step < 10; step++) {
    const bool c2s = step % 2 == 0;
    Bytes & flight = c2s ? to_s : to_c;
    if (step == at_step && !seal) {
      flight.insert((where & 1u) ? flight.end() : flight.begin(), inj.begin(), inj.end());
    } else if (step == at_step) {
      GTLS_RecordKeys & wr = (c2s ? c.conn : s.conn)->sec.wr;
      if (wr.active && wr.version == GTLS_RECORD_V12) {
        GTLS_Buf b;
        gtls_buf_init(&b, nullptr, 1u << 16);
        const size_t m = inj.size() < GTLS_RECORD_PLAIN_MAX ? inj.size() : GTLS_RECORD_PLAIN_MAX;
        if (gtls_record12_seal(&wr, GTLS_CT_HANDSHAKE, m == 0 ? nullptr : inj.data(), m, &b) == GTLS_OK) {
          flight.insert((where & 1u) ? flight.end() : flight.begin(), b.data, b.data + b.len);
        }
        gtls_buf_free(&b);
      }
    }
    Bytes back;
    into12(c2s ? s.conn : c.conn, flight, chunk, &back);
    flight.clear();
    Bytes & other = c2s ? to_c : to_s;
    other.insert(other.end(), back.begin(), back.end());
  }
  if (gtls_conn_is_connected(c.conn) && gtls_conn_is_connected(s.conn)) {
    if (c.conn->version != 0x0303u || s.conn->version != 0x0303u) die("a TLS 1.2 loopback settled on another version");
    for (int dir = 0; dir < 2; dir++) {
      GTLS_Conn * from = dir == 0 ? c.conn : s.conn;
      GTLS_Conn * to = dir == 0 ? s.conn : c.conn;
      static const char msg[] = "the same keys at both ends";
      size_t w = 0;
      if (gtls_conn_write(from, msg, sizeof msg - 1, &w) != GTLS_OK || w != sizeof msg - 1) continue;
      Bytes back;
      into12(to, out12(from), chunk, &back);
      /* The end the bytes went to may hold the start of a record of theirs,
       * which the data then completes wrongly. The other direction cannot,
       * and both directions' keys come from one key block. */
      const bool injected_into = !inj.empty() && (to == s.conn) == to_server;
      if (!gtls_conn_is_connected(to)) {
        if (injected_into) continue;
        die("a connected TLS 1.2 endpoint refused its peer's application data");
      }
      Bytes got = read_all12(to);
      if (got.empty() && injected_into) continue;
      if (got != Bytes(msg, msg + sizeof msg - 1)) die("two connected TLS 1.2 endpoints do not share their keys");
    }
  }
  finish12(c.conn, (opt & 0x80u) != 0, false);
  finish12(s.conn, (opt & 0x80u) != 0, false);
  return 0;
}

/**
 * TLS 1.2 record protection with the input choosing everything. Input: an
 * options byte, then bytes. Options: bits 0-2 the suite (kSuites12, 6 and 7
 * wrap), bits 3-4 the mode, bit 5 the client's write keys (else the
 * server's), bit 6 a key-usage limit of 1-3 records, bit 7 a counter that
 * starts four records short of its bound.
 * Modes:
 * - 0: the bytes sealed, in records of at most 2^14 (a fifth of them each
 *   with a limit or a counter near its bound), each compared with the
 *   record the RFCs describe, then
 *   opened, replayed, opened under the other direction's keys, opened with
 *   each part changed (type, version, explicit nonce, ciphertext, tag), and
 *   opened as a peer's record whose explicit nonce is not its sequence
 *   number. A record past the limit is refused in both directions, and
 *   neither ChangeCipherSpec nor a type that means nothing is ever sealed.
 * - 1: bytes 0-1 a position and byte 2 a mask; the rest sealed, the byte at
 *   the position xored with the mask, and the record opened: it opens if and
 *   only if the mask is zero.
 * - 2: the bytes given as a record: header, then body. Whatever opens, the
 *   reference opens to the same; a refusal is the one the bytes call for.
 * - 3: inside a connection (record12_conn_one).
 * In every mode a failed open leaves the counter where it was and no
 * plaintext behind.
 *
 * What the reference builds on its own is the record's framing: the nonce
 * (the implicit salt and the explicit part for AES-GCM, the sequence number
 * xored into the IV for ChaCha20-Poly1305), the additional data, and where
 * the explicit part and the tag go. The AEAD is security's, which the record
 * layer calls too, and the keys are the library's own split of a key block
 * (gtls_tls12_traffic_keys). So a defect in either is not seen here: the AEADs
 * are checked against their known answers in security, and the key block
 * against NIST's CAVP and ACVP vectors (test_schedule12) and the recorded
 * OpenSSL handshakes.
 */
inline int record12_one(const uint8_t * data, size_t size) {
  if (size < 1) {
    return 0;
  }
  const unsigned opt = data[0];
  const unsigned mode = (opt >> 3) & 3u;
  if (mode == 3) {
    return record12_conn_one(data, size);
  }
  const uint32_t suite = kSuites12[(opt & 7u) % 6u];
  const bool client = (opt & 0x20u) != 0;
  const GTLS_Tls12Keys keys = keys12_for(suite);
  const bool gcm = keys.iv_len == 4;
  const size_t ex = gcm ? GTLS_RECORD12_EXPLICIT : 0u;
  const uint64_t limit = (opt & 0x40u) ? 1u + size % 3u : 0u;
  GTLS_RecordKeys w, r, peer, other;
  if (gtls_record12_keys_install(&w, suite, &keys, client, limit) != GTLS_OK ||
      gtls_record12_keys_install(&r, suite, &keys, client, limit) != GTLS_OK ||
      gtls_record12_keys_install(&peer, suite, &keys, client, 0) != GTLS_OK ||
      gtls_record12_keys_install(&other, suite, &keys, !client, 0) != GTLS_OK) {
    die("TLS 1.2 record keys");
  }
  if (w.limit != (limit == 0 ? UINT64_MAX - 1u : limit)) die("the TLS 1.2 limit installed is not the one asked for");
  if ((opt & 0x80u) != 0) {
    w.seq = r.seq = UINT64_MAX - 5u;   /* the bound is 2^64 - 2: four records left */
  }
  const uint64_t bound = w.limit;
  const uint8_t * body = data + 1;
  const size_t len = size - 1;
  static unsigned char pt[kOpen12Room];
  size_t n = 0;

  if (mode == 2) {
    if (len < 5) return 0;
    const Bytes wire(body, body + len);
    const size_t said = (static_cast<size_t>(wire[3]) << 8) | wire[4];
    const uint64_t seq = r.seq;
    GTLS_Result res = open12_checked(&r, wire, pt, &n);
    Bytes ref;
    if (said != len - 5) {
      if (res != GTLS_ERR_INVALID) die("a TLS 1.2 header whose length is not its body's was not refused as such");
    } else if (len - 5 > GTLS_RECORD_PLAIN_MAX + ex + GTLS_RECORD_TAG) {
      if (res != GTLS_ERR_LIMIT) die("a TLS 1.2 body past 2^14 of plaintext was not refused as an overflow");
    } else if (len - 5 < ex + GTLS_RECORD_TAG) {
      if (res != GTLS_ERR_MISMATCH) die("a TLS 1.2 body with no room for its nonce and tag was not refused");
    } else if (seq >= bound) {
      if (res != GTLS_ERR_LIMIT) die("a TLS 1.2 record past the key's limit was not refused");
    } else if (reference_open12(keys, client, seq, wire, &ref)) {
      if (res != GTLS_OK || n != ref.size() || (n != 0 && std::memcmp(pt, ref.data(), n) != 0)) {
        die("a TLS 1.2 record the RFCs open did not open to the same plaintext");
      }
    } else if (res != GTLS_ERR_MISMATCH) {
      die("a TLS 1.2 record the RFCs refuse was not refused as a forgery");
    }
    return 0;
  }

  if (mode == 1) {
    if (len < 3) return 0;
    const size_t pos = (static_cast<size_t>(body[0]) << 8) | body[1];
    const unsigned mask = body[2];
    size_t m = len - 3;
    if (m > GTLS_RECORD_PLAIN_MAX) m = GTLS_RECORD_PLAIN_MAX;
    const unsigned type = GTLS_CT_ALERT + static_cast<unsigned>(len % 3u);
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1u << 16);
    GTLS_Result res = gtls_record12_seal(&w, type, m == 0 ? nullptr : body + 3, m, &b);
    if (res == GTLS_OK) {
      Bytes wire(b.data, b.data + b.len);
      wire[pos % wire.size()] ^= static_cast<unsigned char>(mask);
      res = open12_checked(&r, wire, pt, &n);
      if (mask == 0) {
        if (res != GTLS_OK || n != m || (m != 0 && std::memcmp(pt, body + 3, m) != 0)) {
          die("a sealed TLS 1.2 record does not open to what was sealed");
        }
      } else if (res == GTLS_OK) {
        die("a changed TLS 1.2 record opened");
      }
    } else if (res != GTLS_ERR_LIMIT || w.seq < bound) {
      die("a TLS 1.2 seal failed short of its limit");
    }
    gtls_buf_free(&b);
    return 0;
  }

  /* Mode 0. Neither ChangeCipherSpec nor a type that means nothing is sealed. */
  {
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1u << 16);
    const uint64_t seq = w.seq;
    for (unsigned t : {GTLS_CT_CHANGE_CIPHER_SPEC, 24u, 0u, 255u}) {
      if (gtls_record12_seal(&w, t, "\x01", 1, &b) != GTLS_ERR_INVALID || b.len != 0 || w.seq != seq) {
        die("a TLS 1.2 record of a type that is never protected was sealed");
      }
    }
    static unsigned char big[GTLS_RECORD_PLAIN_MAX + 1];
    if (gtls_record12_seal(&w, GTLS_CT_APPLICATION_DATA, big, sizeof big, &b) != GTLS_ERR_LIMIT || b.len != 0 ||
        w.seq != seq) {
      die("a TLS 1.2 record of more than 2^14 bytes was sealed");
    }
    gtls_buf_free(&b);
    /* The lengths a body cannot have, under keys whose counter is short of its bound. */
    peer.seq = 0;
    auto header_and_zeros = [](size_t body_len) {
      Bytes rec(5 + body_len, 0);
      rec[0] = GTLS_CT_APPLICATION_DATA;
      rec[1] = 3;
      rec[2] = 3;
      rec[3] = static_cast<unsigned char>(body_len >> 8);
      rec[4] = static_cast<unsigned char>(body_len);
      return rec;
    };
    const Bytes over = header_and_zeros(GTLS_RECORD_PLAIN_MAX + ex + GTLS_RECORD_TAG + 1u);
    if (open12_checked(&peer, over, pt, &n) != GTLS_ERR_LIMIT) die("a TLS 1.2 body past 2^14 of plaintext opened");
    Bytes shorter = header_and_zeros(ex + GTLS_RECORD_TAG - 1u);
    if (open12_checked(&peer, shorter, pt, &n) != GTLS_ERR_MISMATCH) die("a TLS 1.2 body with no room for its tag opened");
    shorter[4] ^= 1;
    if (open12_checked(&peer, shorter, pt, &n) != GTLS_ERR_INVALID) die("a TLS 1.2 header that lies about its length opened");
  }
  /* With a limit or a counter near its bound, five records of a fifth each
   * reach it from a short input; otherwise records are as long as they may be. */
  size_t piece = (opt & 0xc0u) != 0 ? (len + 4u) / 5u : GTLS_RECORD_PLAIN_MAX;
  if (piece > GTLS_RECORD_PLAIN_MAX) piece = GTLS_RECORD_PLAIN_MAX;
  if (piece == 0) piece = 1;
  size_t off = 0;
  for (unsigned i = 0; i < 6; i++) {
    const size_t m = len - off < piece ? len - off : piece;
    const uint8_t * p = body + off;
    const unsigned type = GTLS_CT_ALERT + static_cast<unsigned>((i + len) % 3u);
    const uint64_t seq = w.seq;
    if (r.seq != seq) die("the two ends of one TLS 1.2 direction disagree on the counter");
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1u << 16);
    GTLS_Result res = gtls_record12_seal(&w, type, m == 0 ? nullptr : p, m, &b);
    const Bytes ref = reference_seal12(keys, client, seq, type, 0x0303, p, m, seq);
    if (seq >= bound) {
      if (res != GTLS_ERR_LIMIT || b.len != 0 || w.seq != seq) die("a TLS 1.2 record past the key's limit was sealed");
      if (open12_checked(&r, ref, pt, &n) != GTLS_ERR_LIMIT) die("a TLS 1.2 record past the key's limit was opened");
      gtls_buf_free(&b);
      break;
    }
    if (res != GTLS_OK || w.seq != seq + 1) die("a TLS 1.2 seal failed short of its limit");
    const Bytes wire(b.data, b.data + b.len);
    gtls_buf_free(&b);
    if (wire != ref) die("a sealed TLS 1.2 record is not the one the RFCs describe");
    /* Under the other direction's keys, it does not open. */
    other.seq = seq;
    if (open12_checked(&other, wire, pt, &n) == GTLS_OK) die("a TLS 1.2 record opened under the other direction's keys");
    /* Each part changed: the type, a version byte, the explicit nonce, the ciphertext, the tag. */
    for (size_t at : {size_t{0}, size_t{1 + (i & 1u)}, size_t{5}, 5 + ex + (m == 0 ? 0 : m / 2), wire.size() - 1}) {
      if (at >= wire.size()) continue;
      Bytes bad = wire;
      bad[at] ^= static_cast<unsigned char>(1u << (i + off) % 8u);
      if (open12_checked(&r, bad, pt, &n) == GTLS_OK) die("a changed TLS 1.2 record opened");
    }
    /* A peer's record whose explicit nonce is its own choice opens; so does a
     * protected ChangeCipherSpec, which only the handshake may refuse. */
    peer.seq = seq;
    const uint64_t chosen = ~seq ^ (m == 0 ? 0 : p[0]);
    const Bytes theirs = reference_seal12(keys, client, seq, type, 0x0303, p, m, chosen);
    if (open12_checked(&peer, theirs, pt, &n) != GTLS_OK || n != m || (m != 0 && std::memcmp(pt, p, m) != 0)) {
      die("a TLS 1.2 record with the peer's own explicit nonce did not open");
    }
    peer.seq = seq;
    const Bytes ccs = reference_seal12(keys, client, seq, GTLS_CT_CHANGE_CIPHER_SPEC, 0x0303, p, m, seq);
    if (open12_checked(&peer, ccs, pt, &n) != GTLS_OK) die("a protected TLS 1.2 record of another type did not open");
    /* Opened, then replayed. */
    if (open12_checked(&r, wire, pt, &n) != GTLS_OK || n != m || (m != 0 && std::memcmp(pt, p, m) != 0)) {
      die("a sealed TLS 1.2 record does not open to what was sealed");
    }
    if (open12_checked(&r, wire, pt, &n) == GTLS_OK) die("a TLS 1.2 record opened twice");
    off += m;
    if (off >= len) break;
  }
  gtls_record_keys_wipe(&w);
  gtls_record_keys_wipe(&r);
  gtls_record_keys_wipe(&peer);
  gtls_record_keys_wipe(&other);
  return 0;
}

/**
 * The server, fed a stream of records. Input: an options byte, then the raw
 * bytes of the stream (or a feed byte and then the stream: server_feed).
 * Options: bit 0 picks the HelloRetryRequest trace's ClientHellos and keys,
 * bit 1 the feed size (whole, or a byte at a time, unless a feed byte says),
 * bit 2 a TLS 1.2 server (see server12_one, where the other bits are read as
 * it says), bit 3 a server with two suites whose connection cannot issue a
 * ticket, bit 4 a server that wants only P-256 (so the RFC's X25519 share is
 * answered with a retry), bit 5 has the server act on what it can (write,
 * key update, close) when the handshake completes, bit 6 small limits, bit 7
 * the end of the stream after the input.
 */
inline int server12_one(const uint8_t * data, size_t size);

inline int server_one(const uint8_t * data, size_t size) {
  if (size < 1) {
    return 0;
  }
  const unsigned opt = data[0];
  if ((opt & 0x04u) != 0) {
    return server12_one(data, size);
  }
  const Trace & tr = trace((opt & 1u) != 0);
  if (!tr.ok || tr.cert_der.empty()) {
    die("the RFC 8448 vectors could not be read");
  }
  size_t skip = 1;
  const size_t chunk = server_feed(data, size, &skip);
  /* Bit 3: a server that offers two of the three suites (no AES-256) and whose
   * connection will not carry a ticket as large as the smallest it seals, so a
   * ticket for the missing suite meets the context's list and a handshake that
   * finishes meets the cap on issuing. */
  const bool restricted = (opt & 0x08u) != 0;

  /* An identity is needed to make the context; the trace's chain replaces it. */
  static const Bytes cert = read_data("ed-leaf.der");
  static const Bytes pkcs8 = read_data("ed-leaf.pkcs8");
  if (cert.empty() || pkcs8.empty()) {
    die("the test certificates could not be read");
  }
  GCERT_Key * key = nullptr;
  if (gcert_key_from_pkcs8(nullptr, pkcs8.data(), pkcs8.size(), &key) != GCERT_OK) {
    die("key");
  }
  const void * chain[1] = {cert.data()};
  size_t lens[1] = {cert.size()};
  GTLS_Identity id = {chain, lens, 1, key, nullptr, 0};
  GTLS_ContextConfig cfg;
  gtls_context_config_default(&cfg);
  cfg.role = GTLS_ROLE_SERVER;
  cfg.identities = &id;
  cfg.identity_count = 1;
  GTLS_Group p256only[1] = {GTLS_GROUP_SECP256R1};
  /* Every group there is, in the default order with SecP384r1MLKEM1024 behind
   * the other hybrids: a client that does not list it is answered as by the
   * default server. */
  static const GTLS_Group every_group[6] = {GTLS_GROUP_X25519MLKEM768, GTLS_GROUP_SECP256R1MLKEM768,
      GTLS_GROUP_SECP384R1MLKEM1024, GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1};
  cfg.groups = every_group;
  cfg.group_count = 6;
  if ((opt & 0x10u) != 0) {
    cfg.groups = p256only;
    cfg.group_count = 1;
  }
  static const GTLS_Suite two_suites[2] = {GTLS_SUITE_AES_128_GCM_SHA256,
      GTLS_SUITE_CHACHA20_POLY1305_SHA256};
  if (restricted) {
    cfg.suites = two_suites;
    cfg.suite_count = 2;
  }
  static const char * const alpn[] = {"h2", "http/1.1"};
  cfg.alpn = alpn;
  cfg.alpn_count = 2;
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  if ((opt & 0x40u) != 0) {
    lim.max_client_hello = 400;   /* the RFC's hello is 192 bytes and 9 extensions: room for a PSK offer */
    lim.max_extensions = 16;
    lim.max_records_per_key = 3;
    lim.max_app_buffer = 20000;
    lim.max_key_updates = 2;
    lim.max_record_padding = 8;
    lim.max_tickets = 1;        /* the PSK offer's caps: one identity of 12 bytes */
    lim.max_ticket_bytes = 12;
  }
  cfg.limits = &lim;
  /* Early data: allowed, with a replay decision the input's size chooses (even
   * accepts, odd refuses), so a seed with a ticket that carries an allowance can
   * be accepted and the same seed a byte longer refused. */
  FuzzReplay replay;
  replay.verdict = (size & 1u) == 0 ? 1 : 0;
  cfg.max_early_data = 1024;
  cfg.anti_replay = FuzzReplay::fn;
  cfg.anti_replay_user = &replay;
  /* A keyring, so that a ticket in an offer is opened. No mutation can seal one;
   * the seeds carry tickets sealed under this key (name and key all 0x6b) by
   * tools/make-fuzz-seeds.py. The small-limits server has a ticket cap too
   * small for one. */
  GTLS_TicketKey ticket_key;
  std::memset(&ticket_key, 0x6b, sizeof ticket_key);
  ticket_key.not_before = 1699990000;
  ticket_key.not_after = 1700100000;
  if ((opt & 0x40u) == 0) {
    cfg.ticket_keys = &ticket_key;
    cfg.ticket_key_count = 1;
  }
  GTLS_Context * ctx = nullptr;
  GTLS_Conn * conn = nullptr;
  if (gtls_context_new(nullptr, &cfg, &ctx) != GTLS_OK || gtls_conn_new_server(ctx, &conn) != GTLS_OK) {
    die("context or connection");
  }
  ServerRandom rnd;
  rnd.first = tr.sh_random;
  rnd.second = tr.server_x25519;
  const unsigned char * seam_chain[1] = {tr.cert_der.data()};
  size_t seam_len[1] = {tr.cert_der.size()};
  FuzzSign sign;
  sign.sig = &tr.cv_sig;
  gtls_conn_set_hooks(conn, ServerRandom::fn, &rnd, nullptr, nullptr);
  gtls_conn_set_server_hooks(conn, FuzzSign::fn, &sign, seam_chain, seam_len, 1, 0x0804,
      tr.ee_prefix.data(), tr.ee_prefix.size());
  if (restricted && (opt & 0x40u) == 0) {
    /* The context refuses a cap below the largest ticket, so the connection's copy is lowered: no
     * ticket (98 bytes at least) fits it. */
    conn->limits.max_ticket_bytes = 90;
  }
  note(conn);
  if (gtls_conn_start(conn) != GTLS_OK) {
    die("start");
  }
  note(conn);

  const uint8_t * in = data + skip;
  const size_t in_len = size - skip;
  size_t at = 0;
  unsigned char rd[256];
  while (at < in_len && !gtls_conn_is_failed(conn)) {
    size_t n = chunk == 0 ? in_len - at : (in_len - at < chunk ? in_len - at : chunk);
    size_t used = 0;
    GTLS_Result r = gtls_conn_stream_feed(conn, in + at, n, 1700000000, &used);
    note(conn);
    if (r != GTLS_OK && !gtls_conn_is_failed(conn)) die("feed failed without failing the connection");
    if (r == GTLS_OK && gtls_conn_is_failed(conn)) die("connection failed on a call that returned OK");
    if (used > n) die("more consumed than offered");
    at += used;
    size_t k = 0;
    while (gtls_conn_read(conn, rd, sizeof rd, &k) == GTLS_OK && k != 0) {
    }
    k = 0;
    while (gtls_conn_read_early(conn, rd, sizeof rd, &k) == GTLS_OK && k != 0) {
    }
    const unsigned char * p = nullptr;
    size_t m = 0;
    if (gtls_conn_stream_output(conn, &p, &m) != GTLS_OK) die("output");
    if (m > 0) (void)gtls_conn_stream_consume(conn, m);
    if (used == 0 && r == GTLS_OK) break;
  }
  {
    GTLS_EarlyStatus st = GTLS_EARLY_NONE;
    GTLS_Result sr = gtls_conn_early_status(conn, &st);
    if (!gtls_conn_is_failed(conn) && (sr == GTLS_ERR_EARLY_REJECTED) != (st == GTLS_EARLY_REJECTED)) {
      die("the early status and its result disagree");
    }
    if (st == GTLS_EARLY_ACCEPTED && replay.calls != 1) die("early data accepted without one decision");
    if (st != GTLS_EARLY_ACCEPTED && replay.calls > 1) die("the replay decision was asked twice");
  }
  if ((opt & 0x20u) != 0 && gtls_conn_is_connected(conn)) {
    size_t w = 0;
    unsigned char payload[40000];
    std::memset(payload, 0x61, sizeof payload);
    (void)gtls_conn_write(conn, payload, sizeof payload, &w);
    (void)gtls_conn_key_update(conn, 1);
    (void)gtls_conn_write(conn, payload, 10, &w);
    const unsigned char * p = nullptr;
    size_t m = 0;
    (void)gtls_conn_stream_output(conn, &p, &m);
    (void)gtls_conn_close(conn);
    note(conn);
  }
  if ((opt & 0x80u) != 0) {
    (void)gtls_conn_stream_eof(conn);
    note(conn);
  }
  check_end_state(conn);
  /* accessors never trip */
  unsigned char buf[GTLS_HASH_MAX];
  size_t n = 0;
  for (int e = 0; e < GTLS_EPOCH_COUNT; e++) {
    for (int d = 0; d < 2; d++) {
      (void)gtls_conn_secret(conn, static_cast<GTLS_Epoch>(e), static_cast<GTLS_Direction>(d), buf, sizeof buf, &n);
    }
  }
  const unsigned char * q = nullptr;
  size_t ql = 0;
  (void)gtls_conn_alpn(conn, &q, &ql);
  (void)gtls_conn_server_name(conn, &q, &ql);
  size_t index = 0;
  (void)gtls_conn_identity(conn, &index);
  (void)gtls_conn_peer_certificate(conn, &q, &ql);
  gtls_conn_free(conn);
  gtls_context_free(ctx);
  gcert_key_free(key);
  return 0;
}

/**
 * The client, fed a stream of records, in the RFC's own setting. Input: an
 * options byte (bit 0 the retry trace, bits 1-3 the feed size, bit 4 a TLS
 * 1.2 client, read as client12_one says, bit 5 act on a completed
 * handshake, bit 6 small limits, bit 7 the end of the stream after the
 * input), then the stream.
 */
inline int client_stream_one(const uint8_t * data, size_t size) {
  if (size < 1) {
    return 0;
  }
  const unsigned opt = data[0];
  if ((opt & 0x10u) != 0) {
    return client12_one(data, size, false);
  }
  const Trace & tr = trace((opt & 1u) != 0);
  if (!tr.ok) {
    die("the RFC 8448 vectors could not be read");
  }
  static const size_t chunks[8] = {0, 1, 2, 3, 5, 16, 100, 0};
  const size_t chunk = chunks[(opt >> 1) & 7u];
  GCERT_TrustStore * store = nullptr;
  if (gcert_trust_new(nullptr, nullptr, &store) != GCERT_OK) die("trust store");
  GTLS_ContextConfig cfg;
  gtls_context_config_default(&cfg);
  cfg.trust = store;
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  if ((opt & 0x40u) != 0) {
    lim.max_handshake_message = 700;
    lim.max_certificates = 1;
    lim.max_records_per_key = 3;
    lim.max_app_buffer = 20000;
    lim.max_key_updates = 2;
    lim.max_record_padding = 8;
  }
  cfg.limits = &lim;
  GTLS_Context * ctx = nullptr;
  GTLS_Conn * conn = nullptr;
  if (gtls_context_new(nullptr, &cfg, &ctx) != GTLS_OK || gtls_conn_new(ctx, "server", 6, &conn) != GTLS_OK) {
    die("context or connection");
  }
  Random rnd;
  rnd.scalar = tr.p256;
  gtls_conn_set_hooks(conn, Random::fn, &rnd, accept, nullptr);
  note(conn);
  if (gtls_conn_start_raw(conn, tr.ch1.data(), tr.ch1.size(), tr.x25519.data()) != GTLS_OK) die("start");
  note(conn);
  const uint8_t * in = data + 1;
  const size_t in_len = size - 1;
  size_t at = 0;
  unsigned char rd[256];
  while (at < in_len && !gtls_conn_is_failed(conn)) {
    size_t n = chunk == 0 ? in_len - at : (in_len - at < chunk ? in_len - at : chunk);
    size_t used = 0;
    GTLS_Result r = gtls_conn_stream_feed(conn, in + at, n, 1700000000, &used);
    note(conn);
    if (r != GTLS_OK && !gtls_conn_is_failed(conn)) die("feed failed without failing the connection");
    if (r == GTLS_OK && gtls_conn_is_failed(conn)) die("connection failed on a call that returned OK");
    if (used > n) die("more consumed than offered");
    at += used;
    size_t k = 0;
    while (gtls_conn_read(conn, rd, sizeof rd, &k) == GTLS_OK && k != 0) {
    }
    const unsigned char * p = nullptr;
    size_t m = 0;
    if (gtls_conn_stream_output(conn, &p, &m) != GTLS_OK) die("output");
    if (m > 0) (void)gtls_conn_stream_consume(conn, m);
    if (used == 0 && r == GTLS_OK) break;
  }
  if ((opt & 0x20u) != 0 && gtls_conn_is_connected(conn)) {
    size_t w = 0;
    (void)gtls_conn_write(conn, "hello", 5, &w);
    (void)gtls_conn_key_update(conn, 1);
    (void)gtls_conn_write(conn, "world", 5, &w);
    (void)gtls_conn_close(conn);
    note(conn);
  }
  if ((opt & 0x80u) != 0) {
    (void)gtls_conn_stream_eof(conn);
    note(conn);
  }
  check_end_state(conn);
  gtls_conn_free(conn);
  gtls_context_free(ctx);
  gcert_trust_free(store);
  return 0;
}

/* ------------------------------------------------------- the status store */

/**
 * A status store set with a response from the input. Input: a mode byte,
 * then the OCSPResponse. Bits 0-1 of the mode pick the certificate and its
 * issuer (rev_fixtures' leaf, must-staple leaf and client leaf, each the
 * intermediate's, or the intermediate, the root's); bit 2 sets that
 * certificate's good fixture response first; bits 3-5 move the clock from
 * the fixtures' `now` (-2 days, -1 hour, 0, +1 hour, +2 days, +30 days,
 * +10 years), or (7) to the first second the response is no longer sent,
 * as a set of it at the fixtures' time reports (that time when the set
 * refuses it); bits 6-7 the policy (the defaults; an age limit of an hour;
 * nextUpdate required; a response bound of 600 bytes).
 *
 * Properties: the result is a documented one; on any result but GTLS_OK
 * what was held for the certificate (whether, its status and thisUpdate) is
 * as before, and the report's held is 0; on GTLS_OK the store holds exactly
 * the bytes given, with the status, times and must-staple the set reported
 * and a send window the report's freshness agrees with; a second set of the
 * same bytes at the same time is GTLS_OK and not older (a set refuses as
 * older only a thisUpdate before the one held, and what made the first set
 * take it holds for the second); a removal leaves nothing held. Nothing leaks (the store is
 * freed every run).
 */
inline int status_store_one(const uint8_t * data, size_t size) {
  if (size < 1) {
    return 0;
  }
  const RevFixtures & f = rev_fixtures();
  const unsigned mode = data[0];
  const uint8_t * body = data + 1;
  const size_t len = size - 1;
  const Bytes * certs[4] = {&f.leaf, &f.staple_leaf, &f.client_leaf, &f.inter};
  const Bytes * issuers[4] = {&f.inter, &f.inter, &f.inter, &f.root};
  const Bytes * goods[4] = {&f.leaf_good, &f.staple_leaf_good, &f.client_leaf_good, &f.inter_good};
  const unsigned which = mode & 3u;
  const Bytes & cert = *certs[which];
  const Bytes & issuer = *issuers[which];
  static const int64_t shifts[7] = {-2 * 86400, -3600, 0, 3600, 2 * 86400, 30 * 86400, 10 * 365 * 86400LL};
  const unsigned clock = (mode >> 3) & 7u;
  GCERT_RevocationPolicy rp;
  gcert_revocation_policy_default(&rp);
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  GTLS_StatusPolicy policy;
  std::memset(&policy, 0, sizeof policy);
  switch ((mode >> 6) & 3u) {
    case 1:
      rp.max_age = 3600;
      policy.revocation = &rp;
      break;
    case 2:
      rp.require_next_update = 1;
      policy.revocation = &rp;
      break;
    case 3:
      lim.max_status_response_bytes = 600;
      policy.limits = &lim;
      break;
    default:
      break;
  }
  int64_t now = f.now;
  if (clock < 7) {
    now += shifts[clock];
  } else {
    GTLS_StatusStore * probe = nullptr;
    GTLS_StatusSetReport pr;
    if (gtls_status_store_new(nullptr, &probe) != GTLS_OK) die("a status store");
    if (len != 0 && gtls_status_store_set(probe, cert.data(), cert.size(), issuer.data(), issuer.size(), body, len,
                        &policy, f.now, &pr) == GTLS_OK) {
      now = pr.send_until;   /* the response is usable here, and not sent */
    }
    gtls_status_store_free(probe);
  }
  GTLS_StatusStore * st = nullptr;
  if (gtls_status_store_new(nullptr, &st) != GTLS_OK) die("a status store");
  if ((mode & 4u) != 0 && gtls_status_store_set(st, cert.data(), cert.size(), issuer.data(), issuer.size(),
                              goods[which]->data(), goods[which]->size(), nullptr, f.now, nullptr) != GTLS_OK) {
    die("a fixture's good response was not stored");
  }
  auto held = [&](GTLS_StatusSetReport & r) {
    std::memset(&r, 0x5a, sizeof r);
    if (gtls_status_store_get_report(st, cert.data(), cert.size(), now, &r) != GTLS_OK) die("a report");
    return r.held;
  };
  GTLS_StatusSetReport before;
  const int held_before = held(before);
  GTLS_StatusSetReport rep;
  std::memset(&rep, 0x5a, sizeof rep);
  const GTLS_Result r = gtls_status_store_set(st, cert.data(), cert.size(), issuer.data(), issuer.size(),
      len == 0 ? nullptr : body, len, &policy, now, &rep);
  if (r != GTLS_OK && r != GTLS_ERR_MISMATCH && r != GTLS_ERR_LIMIT && r != GTLS_ERR_INVALID && r != GTLS_ERR_OOM) {
    die("a status store set gave an undocumented result");
  }
  GTLS_StatusSetReport after;
  const int held_after = held(after);
  if (r != GTLS_OK) {
    if (rep.held != 0) die("a refused response was reported held");
    if (held_after != held_before ||
        (held_before && (after.status != before.status || after.this_update != before.this_update))) {
      die("a refused response changed what was held");
    }
  } else {
    if (rep.held != 1 || !held_after) die("a stored response was not held");
    if (rep.status != GCERT_REVOCATION_GOOD && rep.status != GCERT_REVOCATION_REVOKED) {
      die("a stored response is neither good nor revoked");
    }
    if (after.status != rep.status || after.this_update != rep.this_update || after.next_update != rep.next_update ||
        after.send_from != rep.send_from || after.send_until != rep.send_until ||
        after.refresh_at != rep.refresh_at || after.must_staple != rep.must_staple) {
      die("what the store holds is not what the set reported");
    }
    if (!(rep.send_from < rep.send_until) || now >= rep.send_until || rep.refresh_at < rep.send_from ||
        rep.refresh_at >= rep.send_until) {
      die("a stored response's send window is not one");
    }
    if (after.fresh != (now >= rep.send_from && now < rep.send_until ? 1 : 0)) {
      die("a held response's freshness disagrees with its window");
    }
    GTLS_StatusEntry * e = gtls_status_acquire(st, cert.data(), cert.size());
    if (e == nullptr || e->len != len || std::memcmp(e->der, body, len) != 0) {
      die("the store does not hold the bytes it was given");
    }
    gtls_status_release(st, e);
    GTLS_StatusSetReport again;
    const GTLS_Result r2 = gtls_status_store_set(st, cert.data(), cert.size(), issuer.data(), issuer.size(), body,
        len, &policy, now, &again);
    if (r2 != GTLS_OK || again.older) die("the same response set twice was not taken again");
    if (gtls_status_store_remove(st, cert.data(), cert.size()) != GTLS_OK) die("a removal");
    GTLS_StatusSetReport gone;
    if (held(gone)) die("a removed response is still held");
  }
  gtls_status_store_free(st);
  return 0;
}

/* ------------------------------------------------- two endpoints and mutated bytes */

struct PumpRandom {
  Pcg pcg;
  static GTLS_Result fn(void * user, void * out, size_t n) {
    PumpRandom * self = static_cast<PumpRandom *>(user);
    unsigned char * p = static_cast<unsigned char *>(out);
    for (size_t i = 0; i < n; i++) p[i] = static_cast<unsigned char>(self->pcg.next());
    return GTLS_OK;
  }
};

/**
 * A real client and a real server, with every byte that crosses between them
 * liable to be changed. Input: an options byte, then three-byte entries
 * (a direction bit and a 15-bit offset into that direction's stream, and a
 * byte to xor in there). Options: bits 0-1 the suite (3 is the default
 * order), bits 2-3 the group (3: the default order, a retry when the server
 * wants P-256 only), bit 4 a server that wants P-256 only, bits 5-7 the
 * feed size.
 *
 * A resume run whose size is 2 more than a multiple of 3 (the flips use whole
 * triples) ends in a byte that picks a hostile peer, by its low three bits (bit 3 has the client
 * write no early data, bit 4 puts it in compatibility mode, bit 5 makes the server's decision yes;
 * 3 and 5 make it yes too):
 *   1 a server that does not take the PSK and says `early_data` in EncryptedExtensions anyway;
 *   2 a session whose suite is another of the same hash than the ticket's, so that the
 *     acceptance the server gives is for a suite the early records were not sealed under;
 *   3 a session whose ALPN protocol is not the ticket's;
 *   4 a server that answers with an ALPN protocol the client never offered;
 *   5 a wire that loses the client's EndOfEarlyData and keeps the Finished behind it;
 *   6 a server that has turned early data off in its context but holds a ticket with an allowance;
 *   7 a client that closes before the handshake is complete.
 * Modes 1-6 make the server's replay decision yes. What each must come to when
 * nothing else is changed is checked at the end of the run.
 *
 * In the pump (not a resume run) under TLS 1.3, bits 0-1 of that last byte
 * ask for the client's certificate: bit 0 a server that requires one and a
 * client that presents the Ed25519 leaf of tests/data/pki (whose CA the
 * server trusts), bit 1 a server that requests one and a client that has
 * none. Bit 2 drives both ends through the message interface, as QUIC
 * would: the flips are into each direction's handshake bytes, all epochs in
 * the order they are carried, and nothing is written once connected. Fed a
 * message at a time, the server stops between the client's Certificate and
 * its CertificateVerify, which a record carries together. An unmutated run
 * ends authenticated, or declined, on both ends.
 *
 * Without bits 0-2, bits 3-4 ask for the certificate after the handshake
 * (RFC 8446 section 4.6.2): both ends set post_handshake_auth, and once
 * connected the server sends a CertificateRequest ahead of the data. Bit 3
 * a request under GTLS_CLIENT_AUTH_REQUIRE answered with the Ed25519 leaf,
 * bit 4 one under GTLS_CLIENT_AUTH_REQUEST from a client with none. An
 * unmutated run ends authenticated, or declined, on both ends, as above.
 *
 * In a resume run under TLS 1.3, bit 7 of that last byte has the first
 * handshake authenticate the client (a server that requires a certificate,
 * a client that presents the Ed25519 leaf), so the ticket carries the
 * identity: the resumed handshake sends no CertificateRequest (RFC 8446
 * section 4.3.2) and an unmutated one ends authenticated on both ends.
 *
 * Bit 6 of that last byte, in the pump as in a resume run, makes both
 * endpoints TLS 1.2 ones. The hostile modes and bits 3-5 are TLS 1.3's (early
 * data) and are not read then; instead bits 0-1 pick the server's key kind
 * (Ed25519, P-256, P-384, RSA, from tests/data/pki, the client naming that
 * leaf, and a client limited to one group offering an ECDSA key's curve as
 * well), the suite bits of the options byte pick AES-128-GCM, AES-256-GCM or
 * ChaCha20-Poly1305 of the suites that key signs for (3 the default order),
 * and bit 7 has the server enable TLS 1.3 as well, so its 1.2 ServerHello
 * carries the RFC 8446 sentinel to a client that offered 1.2 alone. An RSA
 * key signs with PKCS#1 v1.5 here, the client offering nothing else: PSS
 * draws its salt from the kernel, which would make a run unrepeatable. In the
 * pump, bits 2 and 3 ask for the client's certificate as bits 0 and 1 do
 * under TLS 1.3 (the Ed25519 leaf, its CertificateVerify over the bytes kept
 * since the ClientHello; a client offering PKCS#1 alone offers Ed25519 behind
 * it, to sign with). In a TLS 1.2 resume run bit 2 does the same for the
 * first handshake, and the resumed one (an abbreviated handshake, which has
 * no CertificateRequest) ends authenticated on both ends.
 *
 * Bit 5 of that last byte, in the pump (not a resume run) under either
 * version, checks the server's path for revocation under hard fail: the
 * server presents the P-256 leaf and intermediate of tests/data/revocation
 * (rev_fixtures), the client trusts that root, and every clock is the
 * fixtures'. A TLS 1.2 run then takes the P-256 kind for its suites and
 * groups whatever bits 0-1 say, so those bits are not read (inputs that
 * differ only there are one input).
 * Without the fetch bit the server staples from a status store holding the
 * leaf's and the intermediate's good responses, and the client's evidence
 * store holds the root's CRL (a TLS 1.2 server staples the leaf alone).
 * With it (bit 7 under TLS 1.3, bit 4 under TLS 1.2) the server staples
 * nothing, the client fetches with an empty store, and the harness answers
 * each want from the fixtures (the leaf's OCSP response, the root's CRL for
 * the intermediate; anything else unavailable) and resumes the client,
 * whose bytes meanwhile are held. With client authentication asked for too
 * (bit 0 under TLS 1.3, bit 2 under TLS 1.2) the server checks the client's
 * path the same way: the client presents the fixtures' client leaf and the
 * intermediate, the server trusts the root, and its evidence store holds
 * the intermediate's and the root's CRLs, or with the fetch bit is empty
 * and it fetches, answered as above (the client leaf's OCSP response). A
 * TLS 1.3 client is connected while that server waits, and writes its data
 * then, which the server holds and reads once resumed. An unmutated run ends
 * with the client's report CHECKED (and the server's when it checked), each
 * end that fetched having waited once, and the server's staple report SENT
 * for the leaf, and for the intermediate SENT under TLS 1.3 and
 * WITHHELD_VERSION under TLS 1.2, which staples the leaf alone.
 */
inline int pump_core(const uint8_t * data, size_t size, bool resume) {
  if (size < 1) {
    return 0;
  }
  const unsigned opt = data[0];
  unsigned mode = 0;
  bool no_early = false;
  bool compat = false;
  bool accept = false;
  bool tls12 = false;
  bool server13 = false;
  bool mtls = false;           /* the server requires a certificate and the client has one */
  bool mtls_declined = false;  /* the server requests one and the client has none */
  bool messages = false;       /* both ends driven through the message interface */
  bool pha = false;            /* after the handshake, the server requires a certificate; the client has one */
  bool pha_declined = false;   /* after the handshake, the server requests one; the client has none */
  unsigned kind = 0;
  bool rev = false;            /* the client checks the server's path for revocation */
  bool rev_fetch = false;      /* ... fetching what it lacks, the server stapling nothing */
  bool srv_rev = false;        /* the server checks the client's path too */
  if (size >= 3 && (size - 1) % 3 == 2) {
    const unsigned last = data[size - 1];
    tls12 = (last & 0x40u) != 0;
    if (tls12) {
      kind = last & 3u;
      server13 = (last & 0x80u) != 0;
      mtls = (last & 4u) != 0;
      mtls_declined = !resume && !mtls && (last & 8u) != 0;
      rev = !resume && (last & 0x20u) != 0;
      rev_fetch = rev && (last & 0x10u) != 0;
      if (rev) {
        kind = 1;   /* the fixtures' keys are P-256 */
      }
    } else if (!resume) {
      mtls = (last & 1u) != 0;
      mtls_declined = !mtls && (last & 2u) != 0;
      messages = (last & 4u) != 0;
      if (!mtls && !mtls_declined && !messages) {
        pha = (last & 8u) != 0;
        pha_declined = !pha && (last & 0x10u) != 0;
      }
      rev = (last & 0x20u) != 0;
      rev_fetch = rev && (last & 0x80u) != 0;
    } else {
      mode = last & 7u;
      no_early = (last & 8u) != 0;   /* the client offers early data and writes none */
      compat = (last & 0x10u) != 0;  /* the client is in compatibility mode */
      accept = (last & 0x20u) != 0;  /* the server's decision is yes */
      mtls = (last & 0x80u) != 0;    /* the first handshake authenticates the client */
    }
  }
  srv_rev = rev && mtls;
  static const GTLS_Suite suites[3] = {GTLS_SUITE_AES_128_GCM_SHA256, GTLS_SUITE_AES_256_GCM_SHA384,
      GTLS_SUITE_CHACHA20_POLY1305_SHA256};
  static const GTLS_Tls12Suite ecdsa12[3] = {GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
      GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256};
  static const GTLS_Tls12Suite rsa12[3] = {GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
      GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384, GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256};
  static const GTLS_Group groups[3] = {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1};
  static const size_t chunks[8] = {0, 1, 3, 7, 29, 100, 1000, 0};
  const size_t chunk = chunks[(opt >> 5) & 7u];
  static const Bytes ed_leaf = read_data("ed-leaf.der");
  static const Bytes ed_ca = read_data("ed-ca.der");
  static const Bytes ed_key = read_data("ed-leaf.pkcs8");
  if (ed_leaf.empty() || ed_ca.empty() || ed_key.empty()) {
    die("the test certificates could not be read");
  }
  const RevFixtures * rf = rev ? &rev_fixtures() : nullptr;
  const int64_t now = rev ? rf->now : 1700000000;
  const Bytes & leaf = rev ? rf->leaf : tls12 ? pki12().leaf[kind] : ed_leaf;
  const Bytes & ca = rev ? rf->root : tls12 ? pki12().ca[kind] : ed_ca;
  const Bytes & key_der = rev ? rf->leaf_pkcs8 : tls12 ? pki12().pkcs8[kind] : ed_key;
  const char * host = rev ? "example.test" : tls12 ? pki12().name[kind] : "ed.example.com";
  const size_t host_len = std::strlen(host);
  GCERT_TrustStore * store = nullptr;
  GCERT_Key * key = nullptr;
  if (gcert_trust_new(nullptr, nullptr, &store) != GCERT_OK ||
      gcert_trust_add_der(store, ca.data(), ca.size()) != GCERT_OK ||
      gcert_key_from_pkcs8(nullptr, key_der.data(), key_der.size(), &key) != GCERT_OK) {
    die("trust or key");
  }
  GTLS_ContextConfig ccfg, scfg;
  gtls_context_config_default(&ccfg);
  gtls_context_config_default(&scfg);
  ccfg.trust = store;
  scfg.role = GTLS_ROLE_SERVER;
  const void * chain[2] = {leaf.data(), rev ? rf->inter.data() : nullptr};
  size_t lens[2] = {leaf.size(), rev ? rf->inter.size() : 0};
  const char * names[1] = {host};
  GTLS_Identity id = {chain, lens, rev ? 2u : 1u, key, names, 1};
  scfg.identities = &id;
  scfg.identity_count = 1;
  static const char * const calpn[] = {"h2", "http/1.1"};
  static const char * const salpn[] = {"http/1.1"};
  ccfg.alpn = calpn;
  ccfg.alpn_count = 2;
  ccfg.middlebox_compat = compat ? 1 : 0;
  scfg.alpn = salpn;
  scfg.alpn_count = 1;
  GTLS_Suite suite = suites[(opt & 3u) % 3u];
  if ((opt & 3u) != 3u) {
    scfg.suites = &suite;
    scfg.suite_count = 1;
  }
  GTLS_Tls12Suite suite12 = (kind == 3 ? rsa12 : ecdsa12)[(opt & 3u) % 3u];
  if (tls12) {
    ccfg.versions = GTLS_VERSION_TLS12;
    scfg.versions = GTLS_VERSION_TLS12 | (server13 ? GTLS_VERSION_TLS13 : 0u);
    scfg.suites = nullptr;
    scfg.suite_count = 0;
    if ((opt & 3u) != 3u) {
      scfg.tls12_suites = &suite12;
      scfg.tls12_suite_count = 1;
    }
    if (kind == 3) {
      ccfg.sig_algs = mtls ? kPkcs1SchemesAndEd25519 : kPkcs1Schemes;
      ccfg.sig_alg_count = mtls ? 4 : 3;
    }
  }
  GTLS_Group cgroups[2] = {groups[((opt >> 2) & 3u) % 3u], GTLS_GROUP_X25519};
  /* "The default order" is the three ECDH groups in their default order, not
   * the context's default list: that list starts with the ML-KEM hybrids,
   * whose key pair and encapsulation draw from the kernel generator, outside
   * the random seam, so a run in one could not be replayed. */
  ccfg.groups = groups;
  ccfg.group_count = 3;
  if (((opt >> 2) & 3u) != 3u) {
    ccfg.groups = cgroups;
    ccfg.group_count = 1;
    /* Under TLS 1.2 an ECDSA key's curve has to be one the client offers
     * (RFC 8422 section 5.1.3), so a client limited to another group could not
     * be served at all; it offers the key's curve as well, behind its own. */
    const GTLS_Group curve = kind == 1 ? GTLS_GROUP_SECP256R1 : GTLS_GROUP_SECP384R1;
    if (tls12 && (kind == 1 || kind == 2) && cgroups[0] != curve) {
      cgroups[1] = curve;
      ccfg.group_count = 2;
    }
  }
  GTLS_Group p256only[1] = {GTLS_GROUP_SECP256R1};
  if ((opt & 0x10u) != 0) {
    scfg.groups = p256only;
    scfg.group_count = 1;
    /* A client limited to another group has nothing in common with a server
     * that wants P-256 only, and an unmutated pump must connect. */
    ccfg.groups = nullptr;
    ccfg.group_count = 0;
  }
  /* Client authentication: the server trusts the CA of the client's leaf. */
  GCERT_TrustStore * cstore = nullptr;
  GCERT_Key * ckey = nullptr;
  const void * cchain[2] = {srv_rev ? rf->client_leaf.data() : pki12().leaf[0].data(),
      srv_rev ? rf->inter.data() : nullptr};
  size_t clens[2] = {srv_rev ? rf->client_leaf.size() : pki12().leaf[0].size(), srv_rev ? rf->inter.size() : 0};
  const Bytes & cca = srv_rev ? rf->root : pki12().ca[0];
  const Bytes & ckey_der = srv_rev ? rf->client_leaf_pkcs8 : pki12().pkcs8[0];
  if (mtls || mtls_declined || pha || pha_declined) {
    if (gcert_trust_new(nullptr, nullptr, &cstore) != GCERT_OK ||
        gcert_trust_add_der(cstore, cca.data(), cca.size()) != GCERT_OK) {
      die("the client CA's trust store");
    }
    if (mtls || mtls_declined) {
      scfg.client_auth = mtls ? GTLS_CLIENT_AUTH_REQUIRE : GTLS_CLIENT_AUTH_REQUEST;
    } else {
      scfg.post_handshake_auth = 1;
      ccfg.post_handshake_auth = 1;
    }
    scfg.trust = cstore;
  }
  if (mtls || pha) {
    if (gcert_key_from_pkcs8(nullptr, ckey_der.data(), ckey_der.size(), &ckey) != GCERT_OK) {
      die("the client's key");
    }
    ccfg.chain = cchain;
    ccfg.chain_lens = clens;
    ccfg.chain_count = srv_rev ? 2 : 1;
    ccfg.key = ckey;
  }
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  lim.max_records_per_key = 6;
  ccfg.limits = &lim;
  scfg.limits = &lim;
  /* Revocation: the client's evidence store, and the server's staples. */
  GCERT_RevocationStore * revstore = nullptr;
  GTLS_StatusStore * staples = nullptr;
  if (rev) {
    if (gcert_revstore_new(nullptr, nullptr, &revstore) != GCERT_OK) die("an evidence store");
    if (!rev_fetch &&
        gcert_revstore_add_crl(revstore, rf->root_crl.data(), rf->root_crl.size(), GCERT_STORE_LOADED, now,
            nullptr) != GCERT_OK) {
      die("the root's CRL");
    }
    ccfg.revocation_store = revstore;
    ccfg.revocation_mode = GTLS_REVOCATION_HARD;
    if (rev_fetch) {
      ccfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    } else {
      if (gtls_status_store_new(nullptr, &staples) != GTLS_OK ||
          gtls_status_store_set(staples, rf->leaf.data(), rf->leaf.size(), rf->inter.data(), rf->inter.size(),
              rf->leaf_good.data(), rf->leaf_good.size(), nullptr, now, nullptr) != GTLS_OK ||
          gtls_status_store_set(staples, rf->inter.data(), rf->inter.size(), rf->root.data(), rf->root.size(),
              rf->inter_good.data(), rf->inter_good.size(), nullptr, now, nullptr) != GTLS_OK) {
        die("the server's staples");
      }
      scfg.status_store = staples;
    }
  }
  /* And the server's, when it checks the client's path. */
  GCERT_RevocationStore * srevstore = nullptr;
  if (srv_rev) {
    if (gcert_revstore_new(nullptr, nullptr, &srevstore) != GCERT_OK) die("the server's evidence store");
    if (!rev_fetch &&
        (gcert_revstore_add_crl(srevstore, rf->inter_crl.data(), rf->inter_crl.size(), GCERT_STORE_LOADED, now,
             nullptr) != GCERT_OK ||
            gcert_revstore_add_crl(srevstore, rf->root_crl.data(), rf->root_crl.size(), GCERT_STORE_LOADED, now,
                nullptr) != GCERT_OK)) {
      die("the server's CRLs");
    }
    scfg.revocation_store = srevstore;
    scfg.revocation_mode = GTLS_REVOCATION_HARD;
    if (rev_fetch) {
      scfg.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    }
  }
  GTLS_TicketKey ticket_key;
  std::memset(&ticket_key, 0x6c, sizeof ticket_key);
  ticket_key.not_before = now - 10000;
  ticket_key.not_after = now + 100000;
  scfg.ticket_keys = &ticket_key;      /* every pump server issues tickets; resume mode uses one */
  scfg.ticket_key_count = 1;
  /* Early data on both sides: the tickets carry an allowance, and a resuming
   * client sends some. The server's replay decision is the input's size: even
   * says yes, odd says no. */
  FuzzReplay replay;
  replay.verdict = (size & 1u) == 0 || (mode >= 1 && mode <= 6) || no_early || accept ? 1 : 0;
  if (!tls12) {   /* TLS 1.2 has no early data */
    scfg.max_early_data = 512;
    scfg.anti_replay = FuzzReplay::fn;
    scfg.anti_replay_user = &replay;
    ccfg.max_early_data = 512;
  }
  GTLS_Context * cctx = nullptr;
  GTLS_Context * sctx = nullptr;
  GTLS_Conn * c = nullptr;
  GTLS_Conn * s = nullptr;
  if (gtls_context_new(nullptr, &ccfg, &cctx) != GTLS_OK || gtls_context_new(nullptr, &scfg, &sctx) != GTLS_OK ||
      gtls_conn_new(cctx, host, host_len, &c) != GTLS_OK || gtls_conn_new_server(sctx, &s) != GTLS_OK) {
    die("contexts or connections");
  }
  /* Resume mode: a first handshake, untouched, gives the session the mutated
   * one offers. */
  GTLS_Session * session = nullptr;
  if (resume) {
    GTLS_Conn * c1 = nullptr;
    GTLS_Conn * s1 = nullptr;
    PumpRandom r1, r2;
    r1.pcg.state = 0xabcdef1;
    r2.pcg.state = 0x1fedcba;
    if (gtls_conn_new(cctx, host, host_len, &c1) != GTLS_OK || gtls_conn_new_server(sctx, &s1) != GTLS_OK) {
      die("first connections");
    }
    gtls_conn_set_hooks(c1, PumpRandom::fn, &r1, nullptr, nullptr);
    gtls_conn_set_hooks(s1, PumpRandom::fn, &r2, nullptr, nullptr);
    if (gtls_conn_start(c1) != GTLS_OK || gtls_conn_start(s1) != GTLS_OK) die("first start");
    GTLS_Conn * pair[2] = {c1, s1};
    for (int round = 0; round < 20; round++) {
      bool moved = false;
      for (int dir = 0; dir < 2; dir++) {
        const unsigned char * p = nullptr;
        size_t n = 0;
        if (gtls_conn_stream_output(pair[dir], &p, &n) != GTLS_OK) die("first output");
        if (n == 0) continue;
        moved = true;
        Bytes wire(p, p + n);
        (void)gtls_conn_stream_consume(pair[dir], n);
        size_t used = 0;
        if (gtls_conn_stream_feed(pair[1 - dir], wire.data(), wire.size(), now, &used) != GTLS_OK) {
          die("the first handshake of a resume run failed");
        }
      }
      if (!moved) break;
    }
    if (!gtls_conn_is_connected(c1) || !gtls_conn_is_connected(s1) || gtls_conn_session_count(c1) != 1 ||
        gtls_conn_session(c1, 0, &session) != GTLS_OK) {
      die("the first handshake of a resume run gave no session");
    }
    gtls_conn_free(c1);
    gtls_conn_free(s1);
  }
  /* The hostile servers are made from a context of their own, once the first handshake has given the
   * ticket: one with another ticket key (so the PSK is not taken), one with no ALPN list, one with
   * early data off. */
  static const unsigned char hostile_early[] = {0x00, 0x2a, 0x00, 0x00};
  static const unsigned char hostile_alpn[] = {0x00, 0x10, 0x00, 0x09, 0x00, 0x07, 0x06, 's', 'p', 'd', 'y', '/', '3'};
  const unsigned char * prefix = nullptr;
  size_t prefix_len = 0;
  GTLS_Context * sctx2 = nullptr;
  GTLS_TicketKey ticket_key2;
  if (session != nullptr && (mode == 1 || mode == 4 || mode == 6)) {
    GTLS_ContextConfig scfg2 = scfg;
    std::memset(&ticket_key2, 0x6d, sizeof ticket_key2);
    ticket_key2.not_before = now - 10000;
    ticket_key2.not_after = now + 100000;
    if (mode == 1) {
      scfg2.ticket_keys = &ticket_key2;
      prefix = hostile_early;
      prefix_len = sizeof hostile_early;
    } else if (mode == 4) {
      scfg2.alpn = nullptr;
      scfg2.alpn_count = 0;
      prefix = hostile_alpn;
      prefix_len = sizeof hostile_alpn;
    } else {
      scfg2.max_early_data = 0;
      scfg2.anti_replay = nullptr;
      scfg2.anti_replay_user = nullptr;
    }
    if (gtls_context_new(nullptr, &scfg2, &sctx2) != GTLS_OK) die("the hostile server's context");
    gtls_conn_free(s);
    s = nullptr;
    if (gtls_conn_new_server(sctx2, &s) != GTLS_OK) die("the hostile server");
  }
  /* Sessions that say something the server will not bear out (the early records are sealed under the
   * session's suite and the client believes an acceptance only for it). */
  bool tampered = false;
  if (session != nullptr && mode == 2) {
    if (session->suite == GTLS_SUITE_AES_128_GCM_SHA256) {
      session->suite = GTLS_SUITE_CHACHA20_POLY1305_SHA256;
      tampered = true;
    } else if (session->suite == GTLS_SUITE_CHACHA20_POLY1305_SHA256) {
      session->suite = GTLS_SUITE_AES_128_GCM_SHA256;
      tampered = true;
    }
  }
  if (session != nullptr && mode == 3) {
    std::memcpy(session->alpn, "h2", 2);
    session->alpn_len = 2;
    tampered = true;
  }
  PumpRandom crnd, srnd;
  crnd.pcg.state = 0x1234567;
  srnd.pcg.state = 0x7654321;
  gtls_conn_set_hooks(c, PumpRandom::fn, &crnd, nullptr, nullptr);
  gtls_conn_set_hooks(s, PumpRandom::fn, &srnd, nullptr, nullptr);
  if (prefix != nullptr) {
    gtls_conn_set_server_hooks(s, nullptr, nullptr, nullptr, nullptr, 0, 0, prefix, prefix_len);
  }
  note(c);
  note(s);
  if (session != nullptr && gtls_conn_set_session(c, session, now) != GTLS_OK) die("set session");
  if (gtls_conn_start(c) != GTLS_OK || gtls_conn_start(s) != GTLS_OK) die("start");
  note(c);
  note(s);
  /* A resuming client sends early data, ahead of anything the server has said. */
  const Bytes early_bytes(200, 0x5a);
  Bytes got_early;
  bool early_sent = false;
  if (session != nullptr && !tls12) {
    size_t w = 7;
    /* Nothing to write takes nothing and sends nothing; more than any allowance is refused whole. */
    if (gtls_conn_write_early(c, early_bytes.data(), 0, &w) != GTLS_OK || w != 0) {
      die("an empty early write was not taken as nothing");
    }
    if (c->wr_epoch != GTLS_EPOCH_INITIAL || c->wire.len != 0 || c->hello_flushed) {
      die("an empty early write flushed the hello or installed a key");
    }
    static const Bytes too_much(100000, 0x5a);
    w = 7;
    if (gtls_conn_write_early(c, too_much.data(), too_much.size(), &w) != GTLS_ERR_LIMIT || w != 0) {
      die("an early write past the allowance was not refused whole");
    }
    /* A session of another suite has the records sealed under it, which a server that accepts cannot
     * open: it would fail before the client reads what it sent, so that client writes none. */
    if (mode != 2 && !no_early) {
      if (gtls_conn_write_early(c, early_bytes.data(), early_bytes.size(), &w) != GTLS_OK ||
          w != early_bytes.size()) {
        die("early data could not be written by a client resuming a ticket that allows it");
      }
      early_sent = true;
    }
    if (mode == 7 && early_sent && gtls_conn_close(c) != GTLS_ERR_CLOSED) {
      die("a close in the early window was not told to the caller");
    }
  }

  struct Flip {
    int dir;
    size_t at;
    unsigned char xor_;
  };
  std::vector<Flip> flips;
  for (size_t i = 1; i + 3 <= size; i += 3) {
    unsigned v = (static_cast<unsigned>(data[i]) << 8) | data[i + 1];
    flips.push_back(Flip{static_cast<int>(v >> 15), static_cast<size_t>(v & 0x7fffu), data[i + 2]});
  }
  size_t sent[2] = {0, 0};
  GTLS_Conn * ends[2] = {c, s};
  /* An end waiting for its fetches is answered from the fixtures and resumed.
   * What a server held while it waited is read once it resumes. */
  int suspensions[2] = {0, 0};
  Bytes got_up;
  auto answer_end = [&](int end) {
    GTLS_Conn * e = ends[end];
    const GTLS_RevocationWant * wants = nullptr;
    size_t count = 0;
    if (gtls_conn_revocation_wanted(e, &wants, &count) != GTLS_OK) die("the wants");
    if (count == 0) return;
    if (!rev_fetch || (end == 1 && !srv_rev)) die("an end that does not fetch was suspended");
    suspensions[end]++;
    for (size_t i = 0; i < count; i++) {
      const Bytes cert(wants[i].cert, wants[i].cert + wants[i].cert_len);
      GTLS_Result r;
      if (wants[i].max_ocsp_bytes == 0 && (cert == rf->leaf || cert == rf->client_leaf)) {
        /* The second suspension, for a CRL the fixtures do not have. */
        r = gtls_conn_revocation_unavailable(e, i);
      } else if (cert == rf->leaf) {
        r = gtls_conn_revocation_answer(e, i, GCERT_EVIDENCE_OCSP, rf->leaf_good.data(), rf->leaf_good.size());
      } else if (cert == rf->client_leaf) {
        r = gtls_conn_revocation_answer(e, i, GCERT_EVIDENCE_OCSP, rf->client_leaf_good.data(),
            rf->client_leaf_good.size());
      } else if (cert == rf->inter) {
        r = gtls_conn_revocation_answer(e, i, GCERT_EVIDENCE_CRL, rf->root_crl.data(), rf->root_crl.size());
      } else {
        r = gtls_conn_revocation_unavailable(e, i);
      }
      if (r != GTLS_OK) die("an answer within the bounds was not taken");
    }
    const GTLS_Result r = gtls_conn_revocation_resume(e, now);
    note(e);
    if (r != GTLS_OK && !gtls_conn_is_failed(e)) die("a resume failed without failing the connection");
    if (r == GTLS_OK && gtls_conn_is_failed(e)) die("a connection failed on a resume that returned OK");
    if (gtls_conn_revocation_wanted(e, &wants, &count) != GTLS_OK) die("the wants after a resume");
    if (count != 0 && suspensions[end] > 1) die("suspended a third time");
    for (size_t i = 0; i < count; i++) {
      if (wants[i].max_ocsp_bytes != 0 || wants[i].request != NULL) die("a second suspension asked for OCSP");
    }
    if (end == 1 && !messages) {
      unsigned char rd[512];
      size_t got = 0;
      while (gtls_conn_read(e, rd, sizeof rd, &got) == GTLS_OK && got != 0) {
        got_up.insert(got_up.end(), rd, rd + got);
      }
    }
  };
  /* A server is answered only once the client has nothing left to send it,
   * so that what a connected TLS 1.3 client wrote meanwhile reaches the
   * server while it waits, and is held. */
  auto answer_wants = [&]() {
    answer_end(0);
    const unsigned char * p = nullptr;
    size_t n = 0;
    if (messages || (gtls_conn_stream_output(c, &p, &n) == GTLS_OK && n == 0)) answer_end(1);
  };
  if (messages) {
    /* The handshake by epoch, as QUIC carries it: every epoch's bytes, in
     * pieces of the feed size, a message completing within one call. */
    for (int round = 0; round < 30; round++) {
      bool moved = false;
      if (rev_fetch) answer_wants();
      for (int dir = 0; dir < 2; dir++) {
        for (int e = 0; e < GTLS_EPOCH_COUNT; e++) {
          const unsigned char * p = nullptr;
          size_t n = 0;
          if (gtls_conn_pending_output(ends[dir], static_cast<GTLS_Epoch>(e), &p, &n) != GTLS_OK) {
            die("pending output");
          }
          if (n == 0) continue;
          moved = true;
          Bytes wire(p, p + n);
          if (wire_log() != nullptr) {
            (*wire_log())[dir].insert((*wire_log())[dir].end(), wire.begin(), wire.end());
          }
          for (const Flip & f : flips) {
            if (f.dir == dir && f.at >= sent[dir] && f.at < sent[dir] + n) wire[f.at - sent[dir]] ^= f.xor_;
          }
          sent[dir] += n;
          if (gtls_conn_consume_output(ends[dir], static_cast<GTLS_Epoch>(e), n) != GTLS_OK) die("consume");
          GTLS_Conn * to = ends[1 - dir];
          for (size_t at = 0; at < wire.size() && !gtls_conn_is_failed(to);) {
            const size_t k = chunk == 0 ? wire.size() - at : std::min(chunk, wire.size() - at);
            const GTLS_Result r = gtls_conn_feed(to, static_cast<GTLS_Epoch>(e), wire.data() + at, k, now);
            note(to);
            if (r != GTLS_OK && !gtls_conn_is_failed(to)) die("feed failed without failing the connection");
            if (r == GTLS_OK && gtls_conn_is_failed(to)) die("connection failed on a call that returned OK");
            at += k;
          }
        }
      }
      if (!moved) break;
    }
    for (GTLS_Conn * e : ends) {
      if (gtls_conn_is_failed(e) && (!gtls_conn_secrets_are_wiped(e) || gtls_conn_failure(e) == GTLS_OK)) {
        die("a failed connection kept a secret or has no reason");
      }
    }
    if (flips.empty()) {
      GTLS_ClientAuthStatus cs = GTLS_CLIENT_AUTH_REFUSED;
      GTLS_ClientAuthStatus ss = GTLS_CLIENT_AUTH_REFUSED;
      (void)gtls_conn_client_auth(c, &cs, nullptr);
      (void)gtls_conn_client_auth(s, &ss, nullptr);
      if (!gtls_conn_is_connected(c) || !gtls_conn_is_connected(s) ||
          (mtls && (cs != GTLS_CLIENT_AUTH_AUTHENTICATED || ss != GTLS_CLIENT_AUTH_AUTHENTICATED)) ||
          (mtls_declined && (cs != GTLS_CLIENT_AUTH_DECLINED_NONE_CONFIGURED || ss != GTLS_CLIENT_AUTH_DECLINED))) {
        die("an unmutated message pump did not connect as asked");
      }
    }
  }
  bool wrote = messages;   /* the message interface carries no application data */
  bool dropped = false;
  Bytes expect_up(300, 0x55);
  size_t taken_up = 0;   /* what the client's writes took: all of it under 1.3; under 1.2 until the key is used up */
  int stopped_at = -1;   /* the first of the client's writes that did not succeed, and what it returned */
  GTLS_Result stopped_with = GTLS_OK;
  for (int round = 0; round < 60 && !messages; round++) {
    bool moved = false;
    if (rev_fetch) answer_wants();
    for (int dir = 0; dir < 2; dir++) {
      GTLS_Conn * from = ends[dir];
      GTLS_Conn * to = ends[1 - dir];
      const unsigned char * p = nullptr;
      size_t n = 0;
      if (gtls_conn_stream_output(from, &p, &n) != GTLS_OK) die("output");
      if (n == 0) continue;
      moved = true;
      Bytes wire(p, p + n);
      if (wire_log() != nullptr) {
        (*wire_log())[dir].insert((*wire_log())[dir].end(), wire.begin(), wire.end());
      }
      for (const Flip & f : flips) {
        if (f.dir == dir && f.at >= sent[dir] && f.at < sent[dir] + n) wire[f.at - sent[dir]] ^= f.xor_;
      }
      sent[dir] += n;
      (void)gtls_conn_stream_consume(from, n);
      if (mode == 5 && dir == 0 && !dropped && gtls_conn_state(s) == GTLS_STATE_S_WAIT_EOED && wire.size() >= 5) {
        /* The first record of what the client sends now is its EndOfEarlyData. */
        const size_t first = 5 + ((static_cast<size_t>(wire[3]) << 8) | wire[4]);
        if (first < wire.size()) {
          wire.erase(wire.begin(), wire.begin() + static_cast<long>(first));
          dropped = true;
        }
      }
      size_t at = 0;
      while (at < wire.size() && !gtls_conn_is_failed(to)) {
        size_t k = chunk == 0 ? wire.size() - at : (wire.size() - at < chunk ? wire.size() - at : chunk);
        size_t used = 0;
        GTLS_Result r = gtls_conn_stream_feed(to, wire.data() + at, k, now, &used);
        note(to);
        if (r != GTLS_OK && !gtls_conn_is_failed(to)) die("feed failed without failing the connection");
        if (r == GTLS_OK && gtls_conn_is_failed(to)) die("connection failed on a call that returned OK");
        at += used;
        unsigned char rd[512];
        size_t got = 0;
        while (gtls_conn_read(to, rd, sizeof rd, &got) == GTLS_OK && got != 0) {
          if (to == s) got_up.insert(got_up.end(), rd, rd + got);
        }
        while (to == s && gtls_conn_read_early(to, rd, sizeof rd, &got) == GTLS_OK && got != 0) {
          got_early.insert(got_early.end(), rd, rd + got);
        }
        if (used == 0 && r == GTLS_OK) break;
      }
    }
    /* A TLS 1.3 client is connected while a server checking it waits: it writes then. */
    if (!wrote && gtls_conn_is_connected(c) && (gtls_conn_is_connected(s) || (srv_rev && !tls12))) {
      wrote = true;
      size_t w = 0;
      if ((pha || pha_declined) &&
          gtls_conn_request_client_auth(s, pha ? GTLS_CLIENT_AUTH_REQUIRE : GTLS_CLIENT_AUTH_REQUEST) != GTLS_OK &&
          flips.empty()) {
        die("a connected server could not ask for a certificate after the handshake");
      }
      for (int i = 0; i < 12; i++) {
        w = 0;
        const GTLS_Result wr = gtls_conn_write(c, expect_up.data(), expect_up.size(), &w);
        if (wr == GTLS_OK) {
          taken_up += w;
        } else if (stopped_at < 0) {
          stopped_at = i;
          stopped_with = wr;
        }
      }
      (void)gtls_conn_key_update(s, 1);
      (void)gtls_conn_write(s, expect_up.data(), 100, &w);
      moved = true;
    }
    if (!moved) break;
  }
  /* What a hostile peer, left alone, must bring about. */
  const bool retried = (opt & 0x10u) != 0;
  if (flips.empty() && mode == 1) {
    if (!gtls_conn_is_failed(c) || gtls_conn_failure(c) != GTLS_ERR_PROTOCOL ||
        gtls_conn_alert(c) != GTLS_ALERT_UNSUPPORTED_EXTENSION) {
      die("early_data from a server that did not take the PSK was believed");
    }
  } else if (flips.empty() && mode == 4) {
    if (!gtls_conn_is_failed(c) || gtls_conn_failure(c) != GTLS_ERR_PROTOCOL ||
        gtls_conn_alert(c) != GTLS_ALERT_ILLEGAL_PARAMETER) {
      die("an ALPN protocol that was never offered was believed");
    }
  } else if (flips.empty() && (mode == 2 || mode == 3) && tampered && !retried) {
    if (!gtls_conn_is_failed(c) || gtls_conn_failure(c) != GTLS_ERR_PROTOCOL ||
        gtls_conn_alert(c) != GTLS_ALERT_ILLEGAL_PARAMETER) {
      die("an acceptance for another suite or protocol than the ticket's was believed");
    }
  } else if (flips.empty() && mode == 5 && !retried) {
    if (!dropped || !gtls_conn_is_failed(s) || gtls_conn_failure(s) != GTLS_ERR_PROTOCOL ||
        gtls_conn_alert(s) != GTLS_ALERT_UNEXPECTED_MESSAGE) {
      die("a Finished with no EndOfEarlyData before it was not unexpected_message");
    }
  } else if (flips.empty() && mode == 6) {
    unsigned char back[256];
    size_t n = 0;
    GTLS_EarlyStatus cs = GTLS_EARLY_NONE;
    GTLS_EarlyStatus ss = GTLS_EARLY_NONE;
    (void)gtls_conn_early_status(c, &cs);
    (void)gtls_conn_early_status(s, &ss);
    if (!gtls_conn_is_connected(c) || !gtls_conn_is_connected(s) || cs != GTLS_EARLY_REJECTED ||
        ss != GTLS_EARLY_REJECTED || !got_early.empty() || replay.calls != 0 ||
        gtls_conn_early_resend(c, back, sizeof back, &n) != GTLS_OK ||
        n != (early_sent ? early_bytes.size() : 0u)) {
      die("a server with early data off did not refuse it and hand it back");
    }
  } else if (flips.empty() && mode == 7 && early_sent) {
    if (!gtls_conn_is_failed(c) || gtls_conn_failure(c) != GTLS_ERR_CLOSED || gtls_conn_alert(c) != GTLS_ALERT_NONE) {
      die("a close in the early window did not end the connection");
    }
    const unsigned char * p = nullptr;
    size_t n = 1;
    if (gtls_conn_stream_output(c, &p, &n) != GTLS_OK || n != 0) die("a close in the early window left output");
  } else if (flips.empty() && !messages && !(mode == 5 || ((mode == 2 || mode == 3) && tampered))) {
    /* With no mutation at all, the run must have gone through completely. */
    if (!gtls_conn_is_connected(c) || !gtls_conn_is_connected(s)) die("an unmutated pump did not connect");
    if (got_up.size() != taken_up || (!tls12 && (taken_up != 12 * expect_up.size() || stopped_at != -1))) {
      die("an unmutated pump lost data");
    }
    /* Under TLS 1.2 the client's write key carries six records (the limits
     * above): its Finished, four writes, and the close_notify the fifth write
     * sends in place of its data, which it refuses as a limit; in a full
     * handshake and a resumed one alike. */
    if (tls12 && (taken_up != 4 * expect_up.size() || stopped_at != 4 || stopped_with != GTLS_ERR_LIMIT)) {
      die("an unmutated TLS 1.2 pump did not stop its writes at the key's limit");
    }
    if (tls12 && (gtls_conn_version(c) != 0x0303u || gtls_conn_version(s) != 0x0303u)) {
      die("an unmutated TLS 1.2 pump did not settle on TLS 1.2");
    }
    if (resume && (!gtls_conn_resumed(c) || !gtls_conn_resumed(s))) die("an unmutated resume did not resume");
    {
      GTLS_ClientAuthStatus cs = GTLS_CLIENT_AUTH_REFUSED;
      GTLS_ClientAuthStatus ss = GTLS_CLIENT_AUTH_REFUSED;
      size_t idx = 99;
      (void)gtls_conn_client_auth(c, &cs, &idx);
      (void)gtls_conn_client_auth(s, &ss, nullptr);
      if (mtls || pha ? (cs != GTLS_CLIENT_AUTH_AUTHENTICATED || idx != 0 || ss != GTLS_CLIENT_AUTH_AUTHENTICATED)
          : mtls_declined || pha_declined
              ? (cs != GTLS_CLIENT_AUTH_DECLINED_NONE_CONFIGURED || ss != GTLS_CLIENT_AUTH_DECLINED)
              : (cs != GTLS_CLIENT_AUTH_NOT_REQUESTED || ss != GTLS_CLIENT_AUTH_NOT_REQUESTED)) {
        die("an unmutated pump's client authentication did not come out as asked");
      }
      /* The server's identity came from where it was asked for: a ticket the first handshake
       * sealed it in, or an answer to the request made once connected. */
      if (mtls || pha) {
        static GTLS_PeerChain chain;
        if (gtls_conn_peer_chain(s, &chain) != GTLS_OK || (resume && mtls && chain.resumed != 1) ||
            (pha && chain.post_handshake != 1)) {
          die("an unmutated pump's client identity did not come from where it was asked for");
        }
      }
    }
    if (early_sent) {
      /* Accepted and delivered once, or (after a HelloRetryRequest) refused and handed back. */
      GTLS_EarlyStatus cs = GTLS_EARLY_NONE;
      GTLS_EarlyStatus ss = GTLS_EARLY_NONE;
      (void)gtls_conn_early_status(c, &cs);
      (void)gtls_conn_early_status(s, &ss);
      const bool retried_hello = (opt & 0x10u) != 0;
      if (retried_hello || replay.verdict != 1) {
        /* Refused (after a HelloRetryRequest, or by the server's decision): handed back, none delivered,
         * and the decision asked once, or not at all after a retry. */
        unsigned char back[256];
        size_t n = 0;
        if (cs != GTLS_EARLY_REJECTED || ss != GTLS_EARLY_REJECTED || !got_early.empty() ||
            gtls_conn_early_resend(c, back, sizeof back, &n) != GTLS_OK || n != early_bytes.size() ||
            std::memcmp(back, early_bytes.data(), n) != 0 || replay.calls != (retried_hello ? 0 : 1)) {
          die("early data that was refused was not handed back and left undelivered");
        }
      } else if (cs != GTLS_EARLY_ACCEPTED || ss != GTLS_EARLY_ACCEPTED || got_early != early_bytes ||
                 replay.calls != 1) {
        die("an unmutated resume did not deliver its early data once");
      }
    }
    (void)gtls_conn_close(c);
    (void)gtls_conn_close(s);
  }
  if (rev && flips.empty()) {
    GTLS_RevocationReport rr;
    if (gtls_conn_revocation(c, &rr) != GTLS_OK || rr.summary != GTLS_REVOCATION_CHECKED) {
      die("an unmutated revocation pump did not check the server's path");
    }
    if (srv_rev && (gtls_conn_revocation(s, &rr) != GTLS_OK || rr.summary != GTLS_REVOCATION_CHECKED)) {
      die("an unmutated revocation pump's server did not check the client's path");
    }
    if (suspensions[0] != (rev_fetch ? 1 : 0) || suspensions[1] != (rev_fetch && srv_rev ? 1 : 0)) {
      die("an unmutated revocation pump did not wait once exactly where it fetched");
    }
    GTLS_StapleReport sr;
    if (!rev_fetch && (gtls_conn_staple_report(s, &sr) != GTLS_OK || sr.count != 2 ||
                          sr.entry[0].outcome != GTLS_STAPLE_SENT ||
                          sr.entry[1].outcome != (tls12 ? GTLS_STAPLE_WITHHELD_VERSION : GTLS_STAPLE_SENT))) {
      die("an unmutated revocation pump's server did not staple the leaf, and the intermediate under TLS 1.3");
    }
  }
  for (int round = 0; round < 6; round++) {
    for (int dir = 0; dir < 2; dir++) {
      const unsigned char * p = nullptr;
      size_t n = 0;
      (void)gtls_conn_stream_output(ends[dir], &p, &n);
      if (n == 0) continue;
      Bytes wire(p, p + n);
      (void)gtls_conn_stream_consume(ends[dir], n);
      size_t used = 0;
      (void)gtls_conn_stream_feed(ends[1 - dir], wire.data(), wire.size(), now, &used);
      note(ends[1 - dir]);
    }
  }
  if (!messages) {
    check_end_state(c);
    check_end_state(s);
  }
  gtls_conn_free(c);
  gtls_conn_free(s);
  gtls_session_free(session);
  gtls_context_free(cctx);
  gtls_context_free(sctx);
  gtls_context_free(sctx2);
  gcert_key_free(key);
  gcert_key_free(ckey);
  gcert_trust_free(store);
  gcert_trust_free(cstore);
  gtls_status_store_free(staples);
  gcert_revstore_free(revstore);
  gcert_revstore_free(srevstore);
  return 0;
}

inline int pump_one(const uint8_t * data, size_t size) {
  return pump_core(data, size, false);
}

/** The pump, with a first handshake that gives the client a session to offer in the one that is mutated. */
inline int resume_one(const uint8_t * data, size_t size) {
  return pump_core(data, size, true);
}

/* ---------------------------------------------------- sessions and tickets */

/**
 * The session blob and the ticket. Input: an options byte (bits 0-1 which:
 * 0 a blob to parse, 1 bytes to open as a ticket, 2 a state to seal and open,
 * 3 a session to serialise and parse; bits 2-3 the suite; bits 4-6 the cap on
 * a ticket, which only 0 reads; bit 4, with 2 and bit 5, a revocation sealed
 * beside the identity (state 6 or 7); bit 5, with 2, a client's identity;
 * bit 6, with 1, 2 and 3, a TLS 1.2 ticket, state or session instead of a
 * 1.3 one; bit 7, with 2, the clocks of a freshness check taken from the
 * input), then bytes. The tickets of 1 are
 * opened, as the version bit 6 names, under a key whose name is 0x42 and whose
 * bytes are 0x24; the seeds hold tickets sealed under it with states the
 * sealer would not write, and a well-formed state of the other version.
 */
inline int session_one(const uint8_t * data, size_t size) {
  if (size < 1) {
    return 0;
  }
  const unsigned opt = data[0];
  const uint8_t * body = data + 1;
  const size_t len = size - 1;
  static const uint32_t suites[3] = {0x1301, 0x1302, 0x1303};
  const uint32_t suite = suites[((opt >> 2) & 3u) % 3u];
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  lim.max_ticket_bytes = 64u << ((opt >> 4) & 7u);
  GTLS_TicketKey key;
  std::memset(&key, 0, sizeof key);
  std::memset(key.name, 0x42, sizeof key.name);
  std::memset(key.key, 0x24, sizeof key.key);
  key.not_before = 0;
  key.not_after = 1000;

  switch (opt & 3u) {
    case 0: {
      GTLS_Session * s = nullptr;
      if (gtls_session_parse(nullptr, &lim, body, len, &s) == GTLS_OK) {
        Bytes out(len + 1);
        size_t n = 0;
        GTLS_SessionInfo info;
        if (gtls_session_serialize(s, out.data(), out.size(), &n) != GTLS_OK || n != len ||
            (len != 0 && std::memcmp(out.data(), body, len) != 0)) {
          die("a parsed session does not serialise to its input");
        }
        if (gtls_session_info(s, &info) != GTLS_OK || info.host_len == 0 ||
            info.lifetime > GTLS_TICKET_LIFETIME_MAX || info.expires < info.received) {
          die("a parsed session's description");
        }
        /* A buffer one byte short, and none at all, are limits that say how much is needed. */
        size_t need = 0;
        if (gtls_session_serialize(s, out.data(), n - 1, &need) != GTLS_ERR_LIMIT || need != n ||
            gtls_session_serialize(s, nullptr, 0, &need) != GTLS_ERR_LIMIT || need != n) {
          die("a short buffer for a session was not a limit");
        }
        gtls_session_free(s);
      } else if (s != nullptr) {
        die("a failed parse wrote a session");
      }
      break;
    }
    case 1: {
      GTLS_TicketPlain p;
      std::memset(&p, 0, sizeof p);
      const uint16_t version = (opt & 0x40u) != 0 ? 0x0303 : 0x0304;
      if (f_ticket_open(&key, 1, 100, body, len, &p, version) == GTLS_OK) {
        /* Only a ticket the key sealed opens: what opened is a state of the
         * version asked for, and sealing it again under the same nonce gives
         * back the very bytes. Anything else opening is a forgery. */
        std::vector<unsigned char> again(GTLS_TICKET_WIRE_MAX);
        size_t again_len = 0;
        if (p.version != version || len < GTLS_TICKET_KEY_NAME_LEN + GTLS_TICKET_NONCE_LEN ||
            f_ticket_seal(&key, 1, 100, body + GTLS_TICKET_KEY_NAME_LEN, &p, again.data(), again.size(),
                &again_len) != GTLS_OK ||
            again_len != len || std::memcmp(again.data(), body, len) != 0) {
          die("arbitrary bytes opened as a ticket");
        }
        gtls_ticket_plain_release(gtls_allocator_default(), &p);
      }
      /* The same bytes behind the key's own name, which is the one thing a forger has. */
      Bytes named(key.name, key.name + sizeof key.name);
      {
        Bytes joined(named.size() + len);
        std::copy(named.begin(), named.end(), joined.begin());
        std::copy(body, body + len, joined.begin() +
            static_cast<std::ptrdiff_t>(named.size()));
        named.swap(joined);
      }
      if (f_ticket_open(&key, 1, 100, named.data(), named.size(), &p, version) == GTLS_OK) {
        die("bytes behind a key's name opened as a ticket");
      }
      gtls_ticket_plain_release(gtls_allocator_default(), &p);
      break;
    }
    case 2: {
      GTLS_TicketPlain p;
      /* With bit 6, a TLS 1.2 state (3); without it, a 1.3 one (1 or 2). */
      const bool tls12 = (opt & 0x40u) != 0;
      const uint16_t version = tls12 ? 0x0303 : 0x0304;
      std::memset(&p, 0, sizeof p);
      p.version = version;
      if (tls12) {
        p.suite = 0xc02bu + static_cast<uint32_t>(len % 2u);   /* ECDHE_ECDSA_AES_128/256_GCM */
        for (size_t i = 0; i < sizeof p.master; i++) p.master[i] = i < len ? body[i] : static_cast<unsigned char>(i);
        p.ems = static_cast<int>(len % 2u);
      } else {
        p.suite = suite;
        p.psk_len = gtls_hash_len(gtls_suite_hash(suite));
        for (size_t i = 0; i < p.psk_len && i < len; i++) p.psk[i] = body[i];
        p.age_add = len >= 4 ? (static_cast<uint32_t>(body[0]) << 24) | (static_cast<uint32_t>(body[1]) << 16) |
                                   (static_cast<uint32_t>(body[2]) << 8) | body[3]
                             : 7u;
        p.max_early_data = len % 3u == 0 ? 0u : static_cast<uint32_t>(len) * 100u;   /* sealed as state 1 or 2 */
      }
      p.issued = 500;
      p.lifetime = 1u + static_cast<uint32_t>(len % 1000u);
      p.alpn_len = len < 100 ? len : 100;
      std::memcpy(p.alpn, body, p.alpn_len);
      p.sni_len = len < 200 ? len / 2 : 100;
      std::memcpy(p.sni, body, p.sni_len);
      /* With bit 5, a client's identity (state 4 or 5): the input is the
       * certificate, and its first bytes say how many policies there are and
       * how long each is, cut from the input too. */
      const bool with_id = (opt & 0x20u) != 0 && len != 0;
      if (with_id) {
        p.identity = 1;
        p.not_after = static_cast<int64_t>(len) * 1000003;
        for (size_t i = 0; i < sizeof p.fingerprint; i++) p.fingerprint[i] = body[i % len];
        p.leaf = body;
        p.leaf_len = len;
        p.policies.any_policy = len % 5u == 0;
        p.policies.explicit_policy = len % 3u == 0;
        p.policies.count = p.policies.any_policy ? 0u : body[0] % (GCERT_X509_POLICY_SET_MAX + 1u);
        for (size_t i = 0; i < p.policies.count; i++) {
          p.policies.oid[i] = body + (i % len);
          p.policies.oid_len[i] = 1u + (len - 1u - (i % len)) % 9u;
        }
      }
      /* With bit 4 too, a revocation: a bound, and 1 to GTLS_REV_IDS_MAX
       * identifiers cut from the input, each with a serial of 1 to 20 octets. */
      GCERT_RevocationId ids[GTLS_REV_IDS_MAX];
      std::memset(ids, 0, sizeof ids);
      if (with_id && (opt & 0x10u) != 0) {
        p.rev = 1;
        p.rev_bound = static_cast<int64_t>(len) * 7919 - 5000;
        p.rev_id_count = 1u + len % GTLS_REV_IDS_MAX;
        for (size_t i = 0; i < p.rev_id_count; i++) {
          unsigned char * o = reinterpret_cast<unsigned char *>(&ids[i]);
          for (size_t k = 0; k + 1u < sizeof ids[i]; k++) o[k] = body[(i * 31u + k) % len];
          ids[i].serial_len = static_cast<unsigned char>(1u + body[i % len] % GCERT_REVOCATION_ID_SERIAL_MAX);
          std::memset(ids[i].serial + ids[i].serial_len, 0, sizeof ids[i].serial - ids[i].serial_len);
        }
        p.rev_ids = ids;
      }
      unsigned char nonce[12];
      for (size_t i = 0; i < sizeof nonce; i++) nonce[i] = static_cast<unsigned char>(len + i);
      std::vector<unsigned char> ticket_buf(GTLS_TICKET_WIRE_MAX);
      unsigned char * ticket = ticket_buf.data();
      size_t n = 0;
      GTLS_TicketPlain back;
      std::memset(&back, 0, sizeof back);
      if (f_ticket_seal(&key, 1, 500, nonce, &p, ticket, ticket_buf.size(), &n) != GTLS_OK ||
          n != gtls_ticket_sealed_len(&p) || (!with_id && n > GTLS_TICKET_MAX) || n < GTLS_TICKET_MIN) {
        die("a state could not be sealed");
      }
      if (f_ticket_open(&key, 1, 500, ticket, n, &back, version) != GTLS_OK || back.suite != p.suite ||
          back.version != p.version || back.ems != p.ems ||
          std::memcmp(back.master, p.master, sizeof p.master) != 0 ||
          back.psk_len != p.psk_len || std::memcmp(back.psk, p.psk, p.psk_len) != 0 ||
          back.age_add != p.age_add || back.issued != p.issued || back.lifetime != p.lifetime ||
          back.max_early_data != p.max_early_data ||
          back.alpn_len != p.alpn_len || std::memcmp(back.alpn, p.alpn, p.alpn_len) != 0 ||
          back.sni_len != p.sni_len || std::memcmp(back.sni, p.sni, p.sni_len) != 0 ||
          back.identity != p.identity || back.rev != p.rev) {
        die("a sealed state does not open to itself");
      }
      if (p.rev && (back.rev_bound != p.rev_bound || back.rev_id_count != p.rev_id_count ||
                       back.rev_ids == nullptr ||
                       std::memcmp(back.rev_ids, p.rev_ids, p.rev_id_count * sizeof ids[0]) != 0)) {
        die("a sealed revocation does not open to itself");
      }
      if (with_id) {
        bool same = back.not_after == p.not_after && back.leaf_len == p.leaf_len &&
            std::memcmp(back.leaf, p.leaf, p.leaf_len) == 0 &&
            std::memcmp(back.fingerprint, p.fingerprint, sizeof p.fingerprint) == 0 &&
            back.policies.any_policy == p.policies.any_policy &&
            back.policies.explicit_policy == p.policies.explicit_policy &&
            back.policies.count == p.policies.count;
        for (size_t i = 0; same && i < p.policies.count; i++) {
          same = back.policies.oid_len[i] == p.policies.oid_len[i] &&
              std::memcmp(back.policies.oid[i], p.policies.oid[i], p.policies.oid_len[i]) == 0;
        }
        if (!same) {
          die("a sealed identity does not open to itself");
        }
      }
      gtls_ticket_plain_release(gtls_allocator_default(), &back);
      if (f_ticket_open(&key, 1, 500, ticket, n, &back, tls12 ? 0x0304 : 0x0303) == GTLS_OK) {
        die("a ticket opened as the other protocol version's");
      }
      ticket[(len * 7u) % n] ^= static_cast<unsigned char>(1u << (opt & 7u));
      if (f_ticket_open(&key, 1, 500, ticket, n, &back, version) == GTLS_OK) {
        die("a ticket with a bit changed opened");
      }
      /* Freshness never throws or loops, whatever the clocks. */
      (void)gtls_ticket_fresh(&p, static_cast<int64_t>(len) * 123456789 - 1000, p.age_add + static_cast<uint32_t>(len), 10000);
      if ((opt & 0x80u) != 0) {
        /* With bit 7 the lifetime, the issue time, the clock, the age and the window all come from
         * the input: four 8-byte big-endian words, the first holding the lifetime and age_add. */
        auto word = [&](size_t at) {
          uint64_t v = 0;
          for (size_t i = 0; i < 8; i++) v = (v << 8) | (at + i < len ? body[at + i] : 0u);
          return v;
        };
        GTLS_TicketPlain q = p;
        q.lifetime = static_cast<uint32_t>(word(0) >> 32);
        q.age_add = static_cast<uint32_t>(word(0));
        q.issued = static_cast<int64_t>(word(8));
        const int64_t now = static_cast<int64_t>(word(16));
        const int fresh = gtls_ticket_fresh(&q, now, static_cast<uint32_t>(word(24) >> 32),
            static_cast<uint32_t>(word(24)));
        if (fresh && q.lifetime > GTLS_TICKET_LIFETIME_MAX) die("a ticket lived past seven days");
      }
      break;
    }
    default: {
      GTLS_Session * s = gtls_session_alloc(gtls_allocator_default(), 1u + (len % 200u));
      if (s == nullptr) die("alloc");
      if ((opt & 0x40u) != 0) {
        /* A TLS 1.2 ticket session: a master secret, EMS, no age_add. */
        s->version = 0x0303;
        s->suite = 0xc02fu;
        s->ems = 1;
        for (size_t i = 0; i < sizeof s->master12; i++) s->master12[i] = i < len ? body[i] : static_cast<unsigned char>(i);
      } else {
        s->version = 0x0304;
        s->suite = suite;
        s->psk_len = gtls_hash_len(gtls_suite_hash(suite));
        for (size_t i = 0; i < s->psk_len; i++) s->psk[i] = i < len ? body[i] : static_cast<unsigned char>(i);
        s->age_add = static_cast<uint32_t>(len) * 2654435761u;
      }
      for (size_t i = 0; i < s->ticket_len; i++) s->ticket[i] = i < len ? body[i] : 0;
      s->lifetime = static_cast<uint32_t>(len) % (GTLS_TICKET_LIFETIME_MAX + 1u);
      s->received = static_cast<int64_t>(len) << 20;
      s->host_len = 1u + (len % 255u);
      for (size_t i = 0; i < s->host_len; i++) s->host[i] = static_cast<unsigned char>('a' + i % 26);
      s->alpn_len = len % 8u;
      for (size_t i = 0; i < s->alpn_len; i++) s->alpn[i] = static_cast<unsigned char>('h' + i);
      Bytes blob(1024 + 16384);
      size_t n = 0;
      if (gtls_session_serialize(s, blob.data(), blob.size(), &n) != GTLS_OK) die("serialise");
      GTLS_Limits wide;
      gtls_limits_default(&wide);
      GTLS_Session * back = nullptr;
      if (gtls_session_parse(nullptr, &wide, blob.data(), n, &back) != GTLS_OK) die("a serialised session does not parse");
      if (back->suite != s->suite || back->version != s->version || back->ems != s->ems ||
          std::memcmp(back->master12, s->master12, sizeof s->master12) != 0 || back->psk_len != s->psk_len ||
          std::memcmp(back->psk, s->psk, s->psk_len) != 0 || back->ticket_len != s->ticket_len ||
          std::memcmp(back->ticket, s->ticket, s->ticket_len) != 0 || back->host_len != s->host_len ||
          back->received != s->received || back->age_add != s->age_add) {
        die("a session does not parse back to itself");
      }
      /* One byte changed, anywhere, is refused. */
      blob[len % n] ^= 0x10;
      GTLS_Session * bad = nullptr;
      if (gtls_session_parse(nullptr, &wide, blob.data(), n, &bad) == GTLS_OK) die("a damaged session parsed");
      gtls_session_free(back);
      gtls_session_free(s);
      break;
    }
  }
  return 0;
}

} /* namespace gtlsfuzz */

#endif /* GHOTI_IO_GTLS_FUZZ_COMMON_H */
