/**
 * @file
 *
 * Handshake message encoding and decoding: the ClientHello builder and its
 * retry transform, and every parser, each against well-formed input, against
 * every truncation of it, and against the caps in GTLS_Limits.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "fuzz/fuzz_common.h"

#include <algorithm>
#include <fstream>
#include <functional>
#include <iterator>

using namespace gtlstest;

namespace {

void put16(Bytes & b, unsigned v) { b.push_back(v >> 8); b.push_back(v & 255); }
void put24(Bytes & b, unsigned v) { b.push_back(v >> 16); b.push_back((v >> 8) & 255); b.push_back(v & 255); }
void put(Bytes & b, const Bytes & o) { b.insert(b.end(), o.begin(), o.end()); }

Bytes ext(unsigned type, const Bytes & data) {
  Bytes e;
  put16(e, type);
  put16(e, data.size());
  put(e, data);
  return e;
}

Bytes ext_block(const std::vector<Bytes> & exts) {
  Bytes body;
  for (const Bytes & e : exts) {
    put(body, e);
  }
  Bytes out;
  put16(out, body.size());
  put(out, body);
  return out;
}

GTLS_Limits limits() {
  GTLS_Limits l;
  gtls_limits_default(&l);
  return l;
}

GTLS_HelloParams params() {
  static const GTLS_Suite suites[] = {GTLS_SUITE_AES_128_GCM_SHA256,
      GTLS_SUITE_CHACHA20_POLY1305_SHA256, GTLS_SUITE_AES_256_GCM_SHA384};
  static const GTLS_Group groups[] = {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1,
      GTLS_GROUP_SECP384R1};
  static const GCERT_SigScheme sigs[] = {GCERT_SIG_RSA_PSS_SHA256, GCERT_SIG_ED25519};
  GTLS_HelloParams p;
  std::memset(&p, 0, sizeof p);
  p.versions = GTLS_VERSION_TLS13;
  for (int i = 0; i < 32; i++) {
    p.random[i] = static_cast<unsigned char>(i);
  }
  p.suites = suites;
  p.suite_count = 3;
  p.host = "example.com";
  p.host_len = 11;
  p.groups = groups;
  p.group_count = 3;
  p.sig_algs = sigs;
  p.sig_alg_count = 2;
  p.share.group = GTLS_GROUP_X25519;
  p.share.pub_len = 32;
  for (int i = 0; i < 32; i++) {
    p.share.pub[i] = static_cast<unsigned char>(0x80 + i);
  }
  return p;
}

Bytes build(const GTLS_HelloParams & p) {
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1 << 20);
  EXPECT_EQ(gtls_msg_build_client_hello(&p, &b), GTLS_OK);
  Bytes out(b.data, b.data + b.len);
  gtls_buf_free(&b);
  return out;
}

GTLS_Result parse_hello(const Bytes & msg, GTLS_ClientHello * h) {
  GTLS_Limits l = limits();
  return gtls_msg_parse_client_hello(msg.data() + 4, msg.size() - 4, &l, h);
}
/* The parsed hello points into msg, so msg has to outlive it: a temporary
 * would be freed before the hello is read. */
GTLS_Result parse_hello(Bytes && msg, GTLS_ClientHello * h) = delete;

Bytes body_of(const Bytes & msg) { return Bytes(msg.begin() + 4, msg.end()); }

}  // namespace

/* ------------------------------------------------------------ ClientHello */

TEST(ClientHello, HeaderLengthsAreTheLengthsOfWhatFollows) {
  Bytes m = build(params());
  ASSERT_GT(m.size(), 4u);
  EXPECT_EQ(m[0], 1);
  EXPECT_EQ((size_t(m[1]) << 16 | size_t(m[2]) << 8 | m[3]), m.size() - 4);
  GTLS_ClientHello h;
  ASSERT_EQ(parse_hello(m, &h), GTLS_OK) << "the whole body is consumed, to the byte";
}

TEST(ClientHello, CarriesWhatWasAskedFor) {
  GTLS_HelloParams p = params();
  Bytes m = build(p);
  GTLS_ClientHello h;
  ASSERT_EQ(parse_hello(m, &h), GTLS_OK);
  EXPECT_EQ(h.legacy_version, 0x0303u);
  EXPECT_EQ(Bytes(h.random, h.random + 32), Bytes(p.random, p.random + 32));
  EXPECT_EQ(h.session_id_len, 0u) << "empty unless middlebox compatibility asks";
  EXPECT_EQ(Bytes(h.suites, h.suites + h.suites_len),
      (Bytes{0x13, 0x01, 0x13, 0x03, 0x13, 0x02}));

  const GTLS_Ext * sv = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_SUPPORTED_VERSIONS);
  ASSERT_NE(sv, nullptr);
  EXPECT_EQ(Bytes(sv->data, sv->data + sv->len), (Bytes{2, 3, 4})) << "TLS 1.3 only";

  const GTLS_Ext * sn = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_SERVER_NAME);
  ASSERT_NE(sn, nullptr);
  Bytes want_sni = {0, 14, 0, 0, 11};
  want_sni.insert(want_sni.end(), {'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'});
  EXPECT_EQ(Bytes(sn->data, sn->data + sn->len), want_sni);

  const GTLS_Ext * g = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_SUPPORTED_GROUPS);
  ASSERT_NE(g, nullptr);
  EXPECT_EQ(Bytes(g->data, g->data + g->len),
      (Bytes{0, 6, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18}));

  const GTLS_Ext * sa = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_SIGNATURE_ALGORITHMS);
  ASSERT_NE(sa, nullptr);
  EXPECT_EQ(Bytes(sa->data, sa->data + sa->len), (Bytes{0, 4, 0x08, 0x04, 0x08, 0x07}));

  const GTLS_Ext * ks = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_KEY_SHARE);
  ASSERT_NE(ks, nullptr);
  ASSERT_EQ(ks->len, 2u + 4u + 32u);
  EXPECT_EQ(Bytes(ks->data, ks->data + 6), (Bytes{0, 36, 0x00, 0x1d, 0, 32}));
  EXPECT_EQ(Bytes(ks->data + 6, ks->data + ks->len), Bytes(p.share.pub, p.share.pub + 32));

  EXPECT_EQ(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_ALPN), nullptr);
  EXPECT_EQ(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_COOKIE), nullptr);
  EXPECT_EQ(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_PRE_SHARED_KEY), nullptr)
      << "no PSK is offered";
}

TEST(ClientHello, NoServerNameForAnIpLiteralAndAlpnWhenAsked) {
  GTLS_HelloParams p = params();
  p.host = nullptr;
  p.host_len = 0;
  const unsigned char alpn[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
  p.alpn = alpn;
  p.alpn_len = sizeof alpn;
  GTLS_ClientHello h;
  Bytes m = build(p);
  ASSERT_EQ(parse_hello(m, &h), GTLS_OK);
  EXPECT_EQ(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_SERVER_NAME), nullptr);
  const GTLS_Ext * a = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_ALPN);
  ASSERT_NE(a, nullptr);
  EXPECT_EQ(a->len, 2u + sizeof alpn);
  EXPECT_EQ(Bytes(a->data, a->data + 2), (Bytes{0, 12}));
}

/* A 1.3 hello carries a 32-byte ID for middlebox compatibility (RFC 8446
 * D.4); a 1.2 hello resuming by ID carries the server's ID, which RFC 5246
 * 7.4.1.2 allows to be 1 to 32 bytes. Over 32 cannot be encoded. */
TEST(ClientHello, SessionIdIsUpToThirtyTwoBytesAndEchoed) {
  GTLS_HelloParams p = params();
  p.session_id_len = 32;
  for (int i = 0; i < 32; i++) {
    p.session_id[i] = static_cast<unsigned char>(0xa0 + i);
  }
  GTLS_ClientHello h;
  const Bytes m = build(p);  /* the views in h point into this */
  ASSERT_EQ(parse_hello(m, &h), GTLS_OK);
  EXPECT_EQ(h.session_id_len, 32u);
  EXPECT_EQ(h.session_id[0], 0xa0);
  p.session_id_len = 31;
  const Bytes m31 = build(p);
  ASSERT_EQ(parse_hello(m31, &h), GTLS_OK);
  EXPECT_EQ(h.session_id_len, 31u);
  EXPECT_EQ(h.session_id[30], 0xa0 + 30);
  p.session_id_len = 33;
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 4096);
  EXPECT_EQ(gtls_msg_build_client_hello(&p, &b), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_msg_build_client_hello(nullptr, &b), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_msg_build_client_hello(&p, nullptr), GTLS_ERR_INVALID);
  gtls_buf_free(&b);
}

/* RFC 7685: a hello of 256 to 511 bytes upsets some servers, so it is padded
 * to 512. Swept over every size that range and its edges can be reached at. */
TEST(ClientHello, PaddingKeepsEveryLengthOutOfTwoFiftySixToFiveEleven) {
  bool padded = false;
  bool unpadded_small = false;
  bool large = false;
  for (size_t alpn_len = 0; alpn_len < 700; alpn_len += 1) {
    GTLS_HelloParams p = params();
    Bytes alpn;
    if (alpn_len >= 2) {
      /* protocol names of up to 200 bytes, each with its length byte, until
       * alpn_len bytes are used */
      size_t left = alpn_len;
      while (left >= 2) {
        size_t name = left - 1 > 200 ? 200 : left - 1;
        alpn.push_back(static_cast<unsigned char>(name));
        alpn.insert(alpn.end(), name, 'p');
        left -= name + 1;
      }
      p.alpn = alpn.data();
      p.alpn_len = alpn.size();
    }
    Bytes m = build(p);
    GTLS_ClientHello h;
    ASSERT_EQ(parse_hello(m, &h), GTLS_OK) << alpn_len;
    EXPECT_TRUE(m.size() < 256 || m.size() >= 512) << "length " << m.size();
    const GTLS_Ext * pad = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_PADDING);
    if (pad != nullptr) {
      padded = true;
      for (size_t i = 0; i < pad->len; i++) {
        EXPECT_EQ(pad->data[i], 0);
      }
      EXPECT_LE(m.size(), 515u);
      EXPECT_EQ(pad->data + pad->len, m.data() + m.size()) << "padding is last";
    } else if (m.size() < 256) {
      unpadded_small = true;
    } else {
      large = true;
    }
  }
  EXPECT_TRUE(padded);
  EXPECT_TRUE(unpadded_small);
  EXPECT_TRUE(large);
}

TEST(ClientHello, RejectsParametersThatCannotBeEncoded) {
  GTLS_Buf b;
  GTLS_HelloParams p = params();
  p.suite_count = 0;
  gtls_buf_init(&b, nullptr, 4096);
  EXPECT_EQ(gtls_msg_build_client_hello(&p, &b), GTLS_ERR_INVALID);
  gtls_buf_free(&b);
  p = params();
  p.group_count = 0;
  gtls_buf_init(&b, nullptr, 4096);
  EXPECT_EQ(gtls_msg_build_client_hello(&p, &b), GTLS_ERR_INVALID);
  gtls_buf_free(&b);
  p = params();
  gtls_buf_init(&b, nullptr, 100);
  EXPECT_EQ(gtls_msg_build_client_hello(&p, &b), GTLS_ERR_LIMIT) << "the buffer's ceiling";
  gtls_buf_free(&b);
}

TEST(ClientHello, EveryTruncationOfTheBodyIsRefused) {
  Bytes body = body_of(build(params()));
  GTLS_Limits l = limits();
  GTLS_ClientHello whole;
  ASSERT_EQ(gtls_msg_parse_client_hello(body.data(), body.size(), &l, &whole), GTLS_OK);
  for (size_t n = 0; n < body.size(); n++) {
    GTLS_ClientHello h;
    GTLS_Result r = gtls_msg_parse_client_hello(body.data(), n, &l, &h);
    if (n == whole.prefix_len) {
      EXPECT_EQ(r, GTLS_OK) << "the one cut that is a hello without the extensions field";
    } else {
      EXPECT_NE(r, GTLS_OK) << n;
    }
  }
}

TEST(ClientHello, NoExtensionsFieldIsAnOlderClientNotAParseError) {
  /* RFC 5246 section 7.4.1.2: a server accepts a ClientHello with or without
   * the extensions field. Without it there are none. */
  Bytes body = body_of(build(params()));
  GTLS_Limits l = limits();
  GTLS_ClientHello whole;
  ASSERT_EQ(gtls_msg_parse_client_hello(body.data(), body.size(), &l, &whole), GTLS_OK);
  body.resize(whole.prefix_len);
  GTLS_ClientHello h;
  ASSERT_EQ(gtls_msg_parse_client_hello(body.data(), body.size(), &l, &h), GTLS_OK);
  EXPECT_EQ(h.ext_count, 0u);
  EXPECT_EQ(h.prefix_len, body.size());
  EXPECT_EQ(h.suites_len, whole.suites_len);
  /* One byte where the field's length would be is still a truncation. */
  body.push_back(0);
  EXPECT_EQ(gtls_msg_parse_client_hello(body.data(), body.size(), &l, &h), GTLS_ERR_CORRUPT);
}

TEST(ClientHello, ATrailingByteIsRefused) {
  Bytes body = body_of(build(params()));
  body.push_back(0);
  GTLS_Limits l = limits();
  GTLS_ClientHello h;
  EXPECT_EQ(gtls_msg_parse_client_hello(body.data(), body.size(), &l, &h), GTLS_ERR_CORRUPT);
}

/* The retry transform. */

TEST(RetryClientHello, ReplacesTheShareAddsTheCookieAndKeepsTheRest) {
  GTLS_HelloParams p = params();
  Bytes m1 = build(p);
  GTLS_KeyShare share;
  std::memset(&share, 0, sizeof share);
  share.group = GTLS_GROUP_SECP256R1;
  share.pub_len = 65;
  share.pub[0] = 4;
  for (int i = 1; i < 65; i++) {
    share.pub[i] = static_cast<unsigned char>(i);
  }
  const Bytes cookie = {9, 8, 7, 6};
  GTLS_Buf b;
  GTLS_Limits l = limits();
  gtls_buf_init(&b, nullptr, 1 << 16);
  ASSERT_EQ(gtls_msg_retry_client_hello(m1.data(), m1.size(), &share, cookie.data(),
                cookie.size(), &l, &b), GTLS_OK);
  Bytes m2(b.data, b.data + b.len);
  gtls_buf_free(&b);

  GTLS_ClientHello h1;
  GTLS_ClientHello h2;
  ASSERT_EQ(parse_hello(m1, &h1), GTLS_OK);
  ASSERT_EQ(parse_hello(m2, &h2), GTLS_OK);
  EXPECT_EQ(Bytes(h2.random, h2.random + 32), Bytes(h1.random, h1.random + 32))
      << "same random (RFC 8446 section 4.1.2)";
  EXPECT_EQ(h2.suites_len, h1.suites_len);
  const GTLS_Ext * ks = gtls_msg_find_ext(h2.exts, h2.ext_count, GTLS_EXT_KEY_SHARE);
  ASSERT_NE(ks, nullptr);
  EXPECT_EQ(Bytes(ks->data, ks->data + 6), (Bytes{0, 69, 0x00, 0x17, 0, 65}));
  const GTLS_Ext * ck = gtls_msg_find_ext(h2.exts, h2.ext_count, GTLS_EXT_COOKIE);
  ASSERT_NE(ck, nullptr);
  EXPECT_EQ(Bytes(ck->data, ck->data + ck->len), (Bytes{0, 4, 9, 8, 7, 6}));
  /* Every other extension, in order and byte for byte. */
  size_t j = 0;
  for (size_t i = 0; i < h1.ext_count; i++) {
    if (h1.exts[i].type == GTLS_EXT_KEY_SHARE || h1.exts[i].type == GTLS_EXT_PADDING) {
      continue;
    }
    while (j < h2.ext_count && (h2.exts[j].type == GTLS_EXT_COOKIE ||
                                   h2.exts[j].type == GTLS_EXT_KEY_SHARE ||
                                   h2.exts[j].type == GTLS_EXT_PADDING)) {
      j++;
    }
    ASSERT_LT(j, h2.ext_count);
    EXPECT_EQ(h2.exts[j].type, h1.exts[i].type);
    EXPECT_EQ(Bytes(h2.exts[j].data, h2.exts[j].data + h2.exts[j].len),
        Bytes(h1.exts[i].data, h1.exts[i].data + h1.exts[i].len));
    j++;
  }
}

TEST(RetryClientHello, CookieOnlyKeepsTheShareAndCookieGoesBeforePskModes) {
  GTLS_HelloParams p = params();
  /* Every 1.3 hello carries psk_key_exchange_modes, offer or not, so this
   * one sees where the cookie lands relative to it. */
  Bytes m = build(p);
  GTLS_ClientHello h;
  ASSERT_EQ(parse_hello(m, &h), GTLS_OK);
  ASSERT_NE(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_PSK_KEY_EXCHANGE_MODES), nullptr);

  const Bytes cookie = {1, 2, 3};
  GTLS_Buf b;
  GTLS_Limits l = limits();
  gtls_buf_init(&b, nullptr, 1 << 16);
  ASSERT_EQ(gtls_msg_retry_client_hello(m.data(), m.size(), nullptr, cookie.data(), 3, &l, &b),
      GTLS_OK);
  Bytes m2(b.data, b.data + b.len);
  gtls_buf_free(&b);
  GTLS_ClientHello h2;
  ASSERT_EQ(parse_hello(m2, &h2), GTLS_OK);
  size_t cookie_at = h2.ext_count;
  size_t modes_at = h2.ext_count;
  for (size_t i = 0; i < h2.ext_count; i++) {
    if (h2.exts[i].type == GTLS_EXT_COOKIE) cookie_at = i;
    if (h2.exts[i].type == GTLS_EXT_PSK_KEY_EXCHANGE_MODES) modes_at = i;
  }
  ASSERT_LT(cookie_at, h2.ext_count);
  ASSERT_LT(modes_at, h2.ext_count);
  EXPECT_EQ(cookie_at + 1, modes_at) << "immediately before psk_key_exchange_modes";
  /* The share was not replaced. */
  const GTLS_Ext * ks1 = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_KEY_SHARE);
  const GTLS_Ext * ks2 = gtls_msg_find_ext(h2.exts, h2.ext_count, GTLS_EXT_KEY_SHARE);
  ASSERT_NE(ks2, nullptr);
  EXPECT_EQ(Bytes(ks2->data, ks2->data + ks2->len), Bytes(ks1->data, ks1->data + ks1->len));
}

TEST(RetryClientHello, WithoutPskModesTheCookieIsLast) {
  /* The builder always writes the modes now; take them out, to see the
   * cookie go last in a hello that has none. */
  Bytes built = build(params());
  GTLS_ClientHello h1;
  ASSERT_EQ(parse_hello(built, &h1), GTLS_OK);
  Bytes body = body_of(built);
  Bytes prefix(body.begin(), body.begin() + h1.prefix_len);
  std::vector<Bytes> exts;
  for (size_t i = 0; i < h1.ext_count; i++) {
    if (h1.exts[i].type != GTLS_EXT_PSK_KEY_EXCHANGE_MODES) {
      exts.push_back(ext(h1.exts[i].type, Bytes(h1.exts[i].data, h1.exts[i].data + h1.exts[i].len)));
    }
  }
  ASSERT_EQ(exts.size() + 1, h1.ext_count);
  Bytes body2 = prefix;
  put(body2, ext_block(exts));
  Bytes m1;
  m1.push_back(1);
  put24(m1, body2.size());
  put(m1, body2);
  const Bytes cookie = {5, 5};
  GTLS_Buf b;
  GTLS_Limits l = limits();
  gtls_buf_init(&b, nullptr, 1 << 16);
  ASSERT_EQ(gtls_msg_retry_client_hello(m1.data(), m1.size(), nullptr, cookie.data(), 2, &l, &b),
      GTLS_OK);
  Bytes m2(b.data, b.data + b.len);
  gtls_buf_free(&b);
  GTLS_ClientHello h;
  ASSERT_EQ(parse_hello(m2, &h), GTLS_OK);
  EXPECT_EQ(h.exts[h.ext_count - 1].type, GTLS_EXT_COOKIE);
}

TEST(RetryClientHello, RefusesWhatIsNotAClientHello) {
  GTLS_Buf b;
  GTLS_Limits l = limits();
  gtls_buf_init(&b, nullptr, 1 << 16);
  Bytes m = build(params());
  EXPECT_EQ(gtls_msg_retry_client_hello(m.data(), m.size() - 1, nullptr, nullptr, 0, &l, &b),
      GTLS_ERR_INVALID) << "header length disagrees with the data";
  m[0] = 2;
  EXPECT_EQ(gtls_msg_retry_client_hello(m.data(), m.size(), nullptr, nullptr, 0, &l, &b),
      GTLS_ERR_INVALID);
  gtls_buf_free(&b);
}

/* ------------------------------------------------------------ ServerHello */

namespace {

Bytes server_hello_body(const std::vector<Bytes> & exts, bool with_ext_block = true,
    unsigned suite = 0x1301, const Bytes * random = nullptr, unsigned session_len = 0) {
  Bytes b;
  put16(b, 0x0303);
  if (random != nullptr) {
    put(b, *random);
  } else {
    b.insert(b.end(), 32, 0x11);
  }
  b.push_back(session_len);
  b.insert(b.end(), session_len, 0x22);
  put16(b, suite);
  b.push_back(0);
  if (with_ext_block) {
    put(b, ext_block(exts));
  }
  return b;
}

Bytes versions13() { return ext(GTLS_EXT_SUPPORTED_VERSIONS, Bytes{3, 4}); }
Bytes keyshare(unsigned group, const Bytes & kx) {
  Bytes d;
  put16(d, group);
  put16(d, kx.size());
  put(d, kx);
  return ext(GTLS_EXT_KEY_SHARE, d);
}

}  // namespace

TEST(ServerHello, ParsesTheSimpleCase) {
  GTLS_Limits l = limits();
  Bytes kx(32, 0x77);
  Bytes body = server_hello_body({keyshare(0x1d, kx), versions13()});
  GTLS_ServerHello s;
  ASSERT_EQ(gtls_msg_parse_server_hello(body.data(), body.size(), &l, &s), GTLS_OK);
  EXPECT_FALSE(s.is_hrr);
  EXPECT_EQ(s.legacy_version, 0x0303u);
  EXPECT_EQ(s.suite, 0x1301u);
  EXPECT_EQ(s.compression, 0u);
  EXPECT_EQ(s.selected_version, 0x0304u);
  EXPECT_EQ(s.group, 0x1du);
  EXPECT_EQ(s.key_exchange_len, 32u);
  EXPECT_EQ(s.flags, GTLS_SH_FLAG_VERSION | GTLS_SH_FLAG_KEY_SHARE);
}

TEST(ServerHello, TheHrrRandomMakesItAnHrrWhoseKeyShareIsOnlyAGroup) {
  GTLS_Limits l = limits();
  Bytes hrr(32);
  ASSERT_EQ(gsec_sha256("HelloRetryRequest", 17, hrr.data()), GSEC_OK)
      << "RFC 8446 section 4.1.3 defines the value as this hash";
  EXPECT_TRUE(gtls_msg_is_hrr_random(hrr.data()));
  Bytes other = hrr;
  other[31] ^= 1;
  EXPECT_FALSE(gtls_msg_is_hrr_random(other.data()));
  Bytes group;
  put16(group, 0x17);
  Bytes cookie;
  put16(cookie, 3);
  cookie.insert(cookie.end(), {1, 2, 3});
  Bytes body = server_hello_body({ext(GTLS_EXT_KEY_SHARE, group),
      ext(GTLS_EXT_COOKIE, cookie), versions13()}, true, 0x1301, &hrr);
  GTLS_ServerHello s;
  ASSERT_EQ(gtls_msg_parse_server_hello(body.data(), body.size(), &l, &s), GTLS_OK);
  EXPECT_TRUE(s.is_hrr);
  EXPECT_EQ(s.group, 0x17u);
  EXPECT_EQ(s.cookie_len, 3u);
  EXPECT_EQ(s.flags & GTLS_SH_FLAG_COOKIE, GTLS_SH_FLAG_COOKIE);
}

TEST(ServerHello, ADowngradeSentinelIsRecognisedAtTheEndOfTheRandom) {
  Bytes r(32, 0);
  EXPECT_EQ(gtls_msg_downgrade_sentinel(r.data()), 0);
  const unsigned char tail[7] = {0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44};
  std::memcpy(r.data() + 24, tail, 7);
  r[31] = 1;
  EXPECT_EQ(gtls_msg_downgrade_sentinel(r.data()), 2) << "TLS 1.2";
  r[31] = 0;
  EXPECT_EQ(gtls_msg_downgrade_sentinel(r.data()), 3) << "TLS 1.1 or below";
  r[31] = 2;
  EXPECT_EQ(gtls_msg_downgrade_sentinel(r.data()), 0) << "the last byte decides";
  r[31] = 1;
  r[24] ^= 1;
  EXPECT_EQ(gtls_msg_downgrade_sentinel(r.data()), 0);
}

TEST(ServerHello, FlagsPskAndUnknownExtensionsInsteadOfIgnoringThem) {
  GTLS_Limits l = limits();
  Bytes body = server_hello_body({versions13(), ext(GTLS_EXT_PRE_SHARED_KEY, Bytes{0, 0}),
      ext(0x1234, Bytes{1}), ext(GTLS_EXT_SUPPORTED_GROUPS, Bytes{0, 2, 0, 0x1d})});
  GTLS_ServerHello s;
  ASSERT_EQ(gtls_msg_parse_server_hello(body.data(), body.size(), &l, &s), GTLS_OK);
  EXPECT_NE(s.flags & GTLS_SH_FLAG_PSK, 0u);
  EXPECT_NE(s.flags & GTLS_SH_FLAG_UNKNOWN, 0u);
  /* Every one the parser does not name, in order: the client asks of each
   * whether it was offered. */
  ASSERT_EQ(s.unknown_count, 2u);
  EXPECT_EQ(s.unknown_exts[0], 0x1234u);
  EXPECT_EQ(s.unknown_exts[1], unsigned{GTLS_EXT_SUPPORTED_GROUPS});
  /* A 1.2-only extension is flagged, not unknown: under 1.3 the client
   * refuses the flag as it refuses an unknown extension. */
  body = server_hello_body({versions13(), ext(GTLS_EXT_EXTENDED_MASTER_SECRET, Bytes())});
  ASSERT_EQ(gtls_msg_parse_server_hello(body.data(), body.size(), &l, &s), GTLS_OK);
  EXPECT_NE(s.flags & GTLS_SH_FLAG_EMS, 0u);
  EXPECT_NE(s.flags & GTLS_SH_FLAGS_TLS12, 0u);
  EXPECT_EQ(s.flags & GTLS_SH_FLAG_UNKNOWN, 0u);
  EXPECT_EQ(s.unknown_count, 0u);
}

TEST(ServerHello, NoExtensionBlockIsAnOlderServerNotAParseError) {
  GTLS_Limits l = limits();
  Bytes body = server_hello_body({}, false);
  GTLS_ServerHello s;
  ASSERT_EQ(gtls_msg_parse_server_hello(body.data(), body.size(), &l, &s), GTLS_OK);
  EXPECT_EQ(s.flags, 0u) << "so the caller sees 'no supported_versions'";
}

TEST(ServerHello, EveryOtherTruncationIsRefused) {
  GTLS_Limits l = limits();
  Bytes body = server_hello_body({keyshare(0x1d, Bytes(32, 1)), versions13()});
  const size_t after_compression = 2 + 32 + 1 + 2 + 1;
  for (size_t n = 0; n < body.size(); n++) {
    GTLS_ServerHello s;
    GTLS_Result r = gtls_msg_parse_server_hello(body.data(), n, &l, &s);
    if (n == after_compression) {
      EXPECT_EQ(r, GTLS_OK) << "the one cut that is a valid pre-1.3 hello";
    } else {
      EXPECT_EQ(r, GTLS_ERR_CORRUPT) << n;
    }
  }
}

TEST(ServerHello, DuplicateExtensionsAreAProtocolError) {
  GTLS_Limits l = limits();
  Bytes body = server_hello_body({versions13(), versions13()});
  GTLS_ServerHello s;
  EXPECT_EQ(gtls_msg_parse_server_hello(body.data(), body.size(), &l, &s), GTLS_ERR_PROTOCOL);
}

TEST(ServerHello, CookieLargerThanTheLimitIsALimitNotATruncation) {
  GTLS_Limits l = limits();
  l.max_cookie_bytes = 8;
  Bytes cookie;
  put16(cookie, 9);
  cookie.insert(cookie.end(), 9, 7);
  Bytes hrr(32);
  ASSERT_EQ(gsec_sha256("HelloRetryRequest", 17, hrr.data()), GSEC_OK);
  Bytes body = server_hello_body({ext(GTLS_EXT_COOKIE, cookie), versions13()}, true, 0x1301, &hrr);
  GTLS_ServerHello s;
  EXPECT_EQ(gtls_msg_parse_server_hello(body.data(), body.size(), &l, &s), GTLS_ERR_LIMIT);
  l.max_cookie_bytes = 9;
  EXPECT_EQ(gtls_msg_parse_server_hello(body.data(), body.size(), &l, &s), GTLS_OK);
}

TEST(ServerHello, AZeroCookieCapRefusesAnyCookie) {
  Bytes hrr(32);
  ASSERT_EQ(gsec_sha256("HelloRetryRequest", 17, hrr.data()), GSEC_OK);
  Bytes cookie;
  put16(cookie, 1);
  cookie.push_back(7);
  Bytes body = server_hello_body({ext(GTLS_EXT_COOKIE, cookie), versions13()}, true, 0x1301, &hrr);
  GTLS_ServerHello s;
  for (bool zero : {false, true}) {
    GTLS_Limits in, l;
    gtls_limits_default(&in);
    in.max_cookie_bytes = zero ? GTLS_LIMIT_ZERO : 0;
    gtls_limits_resolve(&in, &l);
    EXPECT_EQ(gtls_msg_parse_server_hello(body.data(), body.size(), &l, &s),
        zero ? GTLS_ERR_LIMIT : GTLS_OK);
  }
}

TEST(ServerHello, MoreExtensionsThanTheLimitIsALimit) {
  GTLS_Limits l = limits();
  l.max_extensions = 3;
  Bytes body = server_hello_body({versions13(), ext(0x100, {}), ext(0x101, {}), ext(0x102, {})});
  GTLS_ServerHello s;
  EXPECT_EQ(gtls_msg_parse_server_hello(body.data(), body.size(), &l, &s), GTLS_ERR_LIMIT);
  l.max_extensions = 4;
  EXPECT_EQ(gtls_msg_parse_server_hello(body.data(), body.size(), &l, &s), GTLS_OK);
}

TEST(ServerHello, SessionIdLongerThanThirtyTwoIsRefused) {
  GTLS_Limits l = limits();
  Bytes body = server_hello_body({versions13()}, true, 0x1301, nullptr, 33);
  GTLS_ServerHello s;
  EXPECT_EQ(gtls_msg_parse_server_hello(body.data(), body.size(), &l, &s), GTLS_ERR_CORRUPT);
}

/* ----------------------------------------------------- EncryptedExtensions */

TEST(EncryptedExtensions, ParsesAlpnAndServerNameAndListsTheTypes) {
  GTLS_Limits l = limits();
  Bytes alpn = {0, 3, 2, 'h', '2'};
  Bytes body = ext_block({ext(GTLS_EXT_ALPN, alpn), ext(GTLS_EXT_SERVER_NAME, {}),
      ext(GTLS_EXT_SUPPORTED_GROUPS, Bytes{0, 2, 0, 0x1d})});
  GTLS_EncryptedExtensions e;
  ASSERT_EQ(gtls_msg_parse_encrypted_extensions(body.data(), body.size(), &l, &e), GTLS_OK);
  EXPECT_TRUE(e.has_alpn);
  EXPECT_EQ(Bytes(e.alpn, e.alpn + e.alpn_len), (Bytes{'h', '2'}));
  EXPECT_TRUE(e.has_server_name);
  EXPECT_EQ(e.ext_count, 3u);
}

TEST(EncryptedExtensions, EmptyIsFine) {
  GTLS_Limits l = limits();
  Bytes body = {0, 0};
  GTLS_EncryptedExtensions e;
  ASSERT_EQ(gtls_msg_parse_encrypted_extensions(body.data(), body.size(), &l, &e), GTLS_OK);
  EXPECT_EQ(e.ext_count, 0u);
  EXPECT_FALSE(e.has_alpn);
}

TEST(EncryptedExtensions, AlpnMustNameExactlyOneProtocol) {
  GTLS_Limits l = limits();
  GTLS_EncryptedExtensions e;
  Bytes two = ext_block({ext(GTLS_EXT_ALPN, Bytes{0, 6, 2, 'h', '2', 1, 'x'})});
  EXPECT_EQ(gtls_msg_parse_encrypted_extensions(two.data(), two.size(), &l, &e), GTLS_ERR_CORRUPT);
  Bytes none = ext_block({ext(GTLS_EXT_ALPN, Bytes{0, 0})});
  EXPECT_EQ(gtls_msg_parse_encrypted_extensions(none.data(), none.size(), &l, &e), GTLS_ERR_CORRUPT);
  Bytes empty_name = ext_block({ext(GTLS_EXT_ALPN, Bytes{0, 1, 0})});
  EXPECT_EQ(gtls_msg_parse_encrypted_extensions(empty_name.data(), empty_name.size(), &l, &e),
      GTLS_ERR_CORRUPT);
  Bytes trailing = ext_block({ext(GTLS_EXT_ALPN, Bytes{0, 3, 2, 'h', '2', 0})});
  EXPECT_EQ(gtls_msg_parse_encrypted_extensions(trailing.data(), trailing.size(), &l, &e),
      GTLS_ERR_CORRUPT);
}

TEST(EncryptedExtensions, ServerNameMustBeEmpty) {
  GTLS_Limits l = limits();
  GTLS_EncryptedExtensions e;
  Bytes body = ext_block({ext(GTLS_EXT_SERVER_NAME, Bytes{0, 0})});
  EXPECT_EQ(gtls_msg_parse_encrypted_extensions(body.data(), body.size(), &l, &e), GTLS_ERR_PROTOCOL);
}

TEST(EncryptedExtensions, EveryTruncationAndATrailingByteAreRefused) {
  GTLS_Limits l = limits();
  Bytes body = ext_block({ext(GTLS_EXT_ALPN, Bytes{0, 3, 2, 'h', '2'}), ext(GTLS_EXT_SERVER_NAME, {})});
  for (size_t n = 0; n < body.size(); n++) {
    GTLS_EncryptedExtensions e;
    EXPECT_NE(gtls_msg_parse_encrypted_extensions(body.data(), n, &l, &e), GTLS_OK) << n;
  }
  body.push_back(0);
  GTLS_EncryptedExtensions e;
  EXPECT_EQ(gtls_msg_parse_encrypted_extensions(body.data(), body.size(), &l, &e), GTLS_ERR_CORRUPT);
}

TEST(EncryptedExtensions, DuplicatesAreAProtocolErrorAndTheCountIsCapped) {
  GTLS_Limits l = limits();
  GTLS_EncryptedExtensions e;
  Bytes dup = ext_block({ext(GTLS_EXT_SERVER_NAME, {}), ext(GTLS_EXT_SERVER_NAME, {})});
  EXPECT_EQ(gtls_msg_parse_encrypted_extensions(dup.data(), dup.size(), &l, &e), GTLS_ERR_PROTOCOL);
  l.max_extensions = 2;
  Bytes three = ext_block({ext(100, {}), ext(101, {}), ext(102, {})});
  EXPECT_EQ(gtls_msg_parse_encrypted_extensions(three.data(), three.size(), &l, &e), GTLS_ERR_LIMIT);
}

/* ------------------------------------------------------------ Certificate */

namespace {

Bytes certificate_body(const std::vector<Bytes> & certs, const Bytes & entry_ext = {0, 0},
    unsigned context_len = 0) {
  Bytes list;
  for (const Bytes & c : certs) {
    put24(list, c.size());
    put(list, c);
    put(list, entry_ext);
  }
  Bytes b;
  b.push_back(context_len);
  b.insert(b.end(), context_len, 0x33);
  put24(b, list.size());
  put(b, list);
  return b;
}

}  // namespace

TEST(CertificateMsg, ParsesAChainInOrder) {
  GTLS_Limits l = limits();
  Bytes body = certificate_body({Bytes(10, 1), Bytes(20, 2), Bytes(30, 3)});
  GTLS_CertificateMsg c;
  ASSERT_EQ(gtls_msg_parse_certificate(body.data(), body.size(), &l, &c), GTLS_OK);
  ASSERT_EQ(c.count, 3u);
  EXPECT_EQ(c.der_len[0], 10u);
  EXPECT_EQ(c.der_len[2], 30u);
  EXPECT_EQ(c.der[1][0], 2);
  EXPECT_EQ(c.context_len, 0u);
  EXPECT_FALSE(c.has_entry_extensions);
}

TEST(CertificateMsg, EmptyListAndRequestContextAreReportedNotJudged) {
  GTLS_Limits l = limits();
  GTLS_CertificateMsg c;
  Bytes none = certificate_body({});
  ASSERT_EQ(gtls_msg_parse_certificate(none.data(), none.size(), &l, &c), GTLS_OK);
  EXPECT_EQ(c.count, 0u);
  Bytes ctx = certificate_body({Bytes(4, 1)}, {0, 0}, 5);
  ASSERT_EQ(gtls_msg_parse_certificate(ctx.data(), ctx.size(), &l, &c), GTLS_OK);
  EXPECT_EQ(c.context_len, 5u);
}

TEST(CertificateMsg, EntryExtensionsAreFlagged) {
  GTLS_Limits l = limits();
  GTLS_CertificateMsg c;
  Bytes body = certificate_body({Bytes(4, 1)}, ext_block({ext(GTLS_EXT_STATUS_REQUEST, Bytes{1, 0, 0, 1, 0x30})}));
  ASSERT_EQ(gtls_msg_parse_certificate(body.data(), body.size(), &l, &c), GTLS_OK);
  EXPECT_TRUE(c.has_entry_extensions);
  EXPECT_EQ(c.staple_count, 1u);
  EXPECT_FALSE(c.has_sct);
  EXPECT_FALSE(c.has_unknown_entry_ext);
  body = certificate_body({Bytes(4, 1)}, ext_block({ext(GTLS_EXT_SIGNED_CERTIFICATE_TIMESTAMP, Bytes{7}),
      ext(0x1a1a, Bytes())}));
  ASSERT_EQ(gtls_msg_parse_certificate(body.data(), body.size(), &l, &c), GTLS_OK);
  EXPECT_TRUE(c.has_entry_extensions);
  EXPECT_EQ(c.staple_count, 0u);
  EXPECT_TRUE(c.has_sct) << "passed over, but reported, for the caller to judge as unasked";
  EXPECT_TRUE(c.has_unknown_entry_ext);
}

TEST(CertificateMsg, CountAndSizeCapsAreLimitsAtTheirEdges) {
  GTLS_Limits l = limits();
  GTLS_CertificateMsg c;
  l.max_certificates = 3;
  Bytes four = certificate_body({Bytes(4, 1), Bytes(4, 1), Bytes(4, 1), Bytes(4, 1)});
  EXPECT_EQ(gtls_msg_parse_certificate(four.data(), four.size(), &l, &c), GTLS_ERR_LIMIT);
  Bytes three = certificate_body({Bytes(4, 1), Bytes(4, 1), Bytes(4, 1)});
  EXPECT_EQ(gtls_msg_parse_certificate(three.data(), three.size(), &l, &c), GTLS_OK);
  l.max_certificate_bytes = 100;
  Bytes big = certificate_body({Bytes(101, 1)});
  EXPECT_EQ(gtls_msg_parse_certificate(big.data(), big.size(), &l, &c), GTLS_ERR_LIMIT);
  Bytes edge = certificate_body({Bytes(100, 1)});
  EXPECT_EQ(gtls_msg_parse_certificate(edge.data(), edge.size(), &l, &c), GTLS_OK);
  /* A cap above the parser's own array is clamped to it, not overrun. */
  l = limits();
  l.max_certificates = 1000;
  std::vector<Bytes> many(GTLS_CERT_MAX + 1, Bytes(4, 1));
  Bytes lots = certificate_body(many);
  EXPECT_EQ(gtls_msg_parse_certificate(lots.data(), lots.size(), &l, &c), GTLS_ERR_LIMIT);
}

TEST(CertificateMsg, ZeroLengthCertificateAndEveryTruncationAreRefused) {
  GTLS_Limits l = limits();
  GTLS_CertificateMsg c;
  Bytes zero = certificate_body({Bytes()});
  EXPECT_EQ(gtls_msg_parse_certificate(zero.data(), zero.size(), &l, &c), GTLS_ERR_CORRUPT);
  Bytes body = certificate_body({Bytes(10, 1), Bytes(12, 2)});
  for (size_t n = 0; n < body.size(); n++) {
    EXPECT_NE(gtls_msg_parse_certificate(body.data(), n, &l, &c), GTLS_OK) << n;
  }
  body.push_back(0);
  EXPECT_EQ(gtls_msg_parse_certificate(body.data(), body.size(), &l, &c), GTLS_ERR_CORRUPT);
}

TEST(CertificateMsg, AnEntryLongerThanTheListItIsInIsRefused) {
  /* The list's own length is right; what is inside it is not. Truncating the
   * message (above) breaks the list's length first, so these are the cases
   * that reach the entries. */
  GTLS_Limits l = limits();
  GTLS_CertificateMsg c;
  const Bytes cert_past_list{0, 0, 10, 1, 2, 3};          /* a certificate of 10 bytes, 3 there */
  const Bytes exts_past_list{0, 0, 2, 7, 7, 0, 5, 1};     /* its extensions claim 5, 1 there */
  for (const Bytes & list : {cert_past_list, exts_past_list}) {
    Bytes b{0};
    put24(b, list.size());
    put(b, list);
    EXPECT_EQ(gtls_msg_parse_certificate(b.data(), b.size(), &l, &c), GTLS_ERR_CORRUPT);
  }
  Bytes b12;
  put24(b12, cert_past_list.size());
  put(b12, cert_past_list);
  EXPECT_EQ(gtls_msg_parse_certificate12(b12.data(), b12.size(), &l, &c), GTLS_ERR_CORRUPT) << "TLS 1.2";
}

/* -------------------------------------------------------- CertificateVerify */

TEST(CertificateVerifyMsg, ParsesAndEnforcesItsCap) {
  GTLS_Limits l = limits();
  Bytes body;
  put16(body, 0x0804);
  put16(body, 5);
  body.insert(body.end(), 5, 0x44);
  GTLS_CertificateVerifyMsg cv;
  ASSERT_EQ(gtls_msg_parse_certificate_verify(body.data(), body.size(), &l, &cv), GTLS_OK);
  EXPECT_EQ(cv.scheme, 0x0804u);
  EXPECT_EQ(cv.signature_len, 5u);
  l.max_signature_bytes = 4;
  EXPECT_EQ(gtls_msg_parse_certificate_verify(body.data(), body.size(), &l, &cv), GTLS_ERR_LIMIT);
  l.max_signature_bytes = 5;
  EXPECT_EQ(gtls_msg_parse_certificate_verify(body.data(), body.size(), &l, &cv), GTLS_OK);
}

TEST(CertificateVerifyMsg, AnEmptySignatureParsesAndTruncationsAndTrailingBytesAreRefused) {
  GTLS_Limits l = limits();
  GTLS_CertificateVerifyMsg cv;
  /* `opaque signature<0..2^16-1>` (RFC 8446 section 4.4.3): an empty one is
   * well formed, and is for the verification to refuse (decrypt_error). */
  Bytes empty = {0x08, 0x04, 0, 0};
  ASSERT_EQ(gtls_msg_parse_certificate_verify(empty.data(), empty.size(), &l, &cv), GTLS_OK);
  EXPECT_EQ(cv.scheme, 0x0804u);
  EXPECT_EQ(cv.signature_len, 0u);
  Bytes body = {0x08, 0x04, 0, 3, 1, 2, 3};
  for (size_t n = 0; n < body.size(); n++) {
    EXPECT_NE(gtls_msg_parse_certificate_verify(body.data(), n, &l, &cv), GTLS_OK) << n;
  }
  body.push_back(0);
  EXPECT_EQ(gtls_msg_parse_certificate_verify(body.data(), body.size(), &l, &cv), GTLS_ERR_CORRUPT);
}

/* ------------------------------------------------------- NewSessionTicket */

namespace {

Bytes ticket_body(size_t nonce, size_t ticket, const Bytes & exts = {0, 0}) {
  Bytes b = {0, 0, 0x1c, 0x20, 1, 2, 3, 4};
  b.push_back(nonce);
  b.insert(b.end(), nonce, 9);
  put16(b, ticket);
  b.insert(b.end(), ticket, 8);
  put(b, exts);
  return b;
}

}  // namespace

TEST(NewSessionTicket, ParsesEveryField) {
  GTLS_Limits l = limits();
  GTLS_NewSessionTicket t;
  Bytes body = ticket_body(4, 20);
  ASSERT_EQ(gtls_msg_parse_new_session_ticket(body.data(), body.size(), &l, &t), GTLS_OK);
  EXPECT_EQ(t.lifetime, 7200u);
  EXPECT_EQ(t.age_add, 0x01020304u);
  EXPECT_EQ(t.nonce_len, 4u);
  EXPECT_EQ(t.ticket_len, 20u);
  EXPECT_FALSE(t.early_data);
}

TEST(NewSessionTicket, EarlyDataExtensionCarriesTheMaximum) {
  GTLS_Limits l = limits();
  GTLS_NewSessionTicket t;
  Bytes body = ticket_body(0, 3, ext_block({ext(GTLS_EXT_EARLY_DATA, Bytes{0, 0, 4, 0})}));
  ASSERT_EQ(gtls_msg_parse_new_session_ticket(body.data(), body.size(), &l, &t), GTLS_OK);
  EXPECT_TRUE(t.early_data);
  EXPECT_EQ(t.max_early_data, 1024u);
  Bytes bad = ticket_body(0, 3, ext_block({ext(GTLS_EXT_EARLY_DATA, Bytes{0, 0, 4})}));
  EXPECT_EQ(gtls_msg_parse_new_session_ticket(bad.data(), bad.size(), &l, &t), GTLS_ERR_CORRUPT);
  /* Nor is a byte after the four: the extension is exactly the size. */
  Bytes more = ticket_body(0, 3, ext_block({ext(GTLS_EXT_EARLY_DATA, Bytes{0, 0, 4, 0, 0})}));
  EXPECT_EQ(gtls_msg_parse_new_session_ticket(more.data(), more.size(), &l, &t), GTLS_ERR_CORRUPT);
  Bytes empty = ticket_body(0, 3, ext_block({ext(GTLS_EXT_EARLY_DATA, Bytes{})}));
  EXPECT_EQ(gtls_msg_parse_new_session_ticket(empty.data(), empty.size(), &l, &t), GTLS_ERR_CORRUPT);
}

TEST(NewSessionTicket, TheParserLeavesTheTicketCapToTheClientAndAnEmptyTicketIsRefused) {
  GTLS_Limits l = limits();
  GTLS_NewSessionTicket t;
  l.max_ticket_bytes = 20;
  Bytes over = ticket_body(0, 21);
  ASSERT_EQ(gtls_msg_parse_new_session_ticket(over.data(), over.size(), &l, &t), GTLS_OK)
      << "a well formed message; the client decides not to keep it";
  EXPECT_EQ(t.ticket_len, 21u);
  Bytes at = ticket_body(0, 20);
  EXPECT_EQ(gtls_msg_parse_new_session_ticket(at.data(), at.size(), &l, &t), GTLS_OK);
  Bytes empty = ticket_body(0, 0);
  EXPECT_EQ(gtls_msg_parse_new_session_ticket(empty.data(), empty.size(), &l, &t), GTLS_ERR_CORRUPT);
}

TEST(NewSessionTicket, EveryTruncationAndATrailingByteAreRefused) {
  GTLS_Limits l = limits();
  GTLS_NewSessionTicket t;
  Bytes body = ticket_body(3, 5, ext_block({ext(GTLS_EXT_EARLY_DATA, Bytes{0, 0, 0, 1})}));
  for (size_t n = 0; n < body.size(); n++) {
    EXPECT_NE(gtls_msg_parse_new_session_ticket(body.data(), n, &l, &t), GTLS_OK) << n;
  }
  body.push_back(0);
  EXPECT_EQ(gtls_msg_parse_new_session_ticket(body.data(), body.size(), &l, &t), GTLS_ERR_CORRUPT);
}

/* The RFC's own NewSessionTicket parses, with its early_data extension. */
TEST(NewSessionTicket, TheRfc8448TicketParses) {
  Vec v("simple-1rtt");
  const Bytes m = v["server.construct-a-newsessionticket-handshake-message.newsessionticket"];
  GTLS_Limits l = limits();
  GTLS_NewSessionTicket t;
  ASSERT_EQ(gtls_msg_parse_new_session_ticket(m.data() + 4, m.size() - 4, &l, &t), GTLS_OK);
  /* 00 00 00 1e | fa d6 aa c5 | 02 00 00 | 00 b2 ... | 00 08 00 2a 00 04 00 00 04 00 */
  EXPECT_EQ(t.lifetime, 30u);
  EXPECT_EQ(t.age_add, 0xfad6aac5u);
  EXPECT_EQ(t.nonce_len, 2u);
  EXPECT_EQ(t.ticket_len, 178u);
  EXPECT_TRUE(t.early_data);
  EXPECT_EQ(t.max_early_data, 1024u);
}

/* ----------------------------------------------------------------- buffer */

TEST(Buf, AppendConsumeAndTheCeiling) {
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 10);
  EXPECT_EQ(gtls_buf_append(&b, "abcdef", 6), GTLS_OK);
  EXPECT_EQ(gtls_buf_append(&b, "ghij", 4), GTLS_OK);
  EXPECT_EQ(b.len, 10u);
  EXPECT_EQ(gtls_buf_append(&b, "k", 1), GTLS_ERR_LIMIT);
  EXPECT_EQ(gtls_buf_append(&b, "", 0), GTLS_ERR_LIMIT) << "the first failure sticks";
  gtls_buf_consume(&b, 3);
  EXPECT_EQ(b.len, 7u);
  EXPECT_EQ(std::memcmp(b.data, "defghij", 7), 0);
  gtls_buf_free(&b);
  EXPECT_EQ(b.data, nullptr);
}

TEST(Buf, LengthFieldsThatDoNotFitAreALimitNotAWrap) {
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1 << 20);
  size_t at = gtls_buf_begin(&b, 1);
  Bytes big(256, 1);
  gtls_buf_append(&b, big.data(), big.size());
  gtls_buf_end(&b, at, 1);
  EXPECT_EQ(b.err, GTLS_ERR_LIMIT);
  gtls_buf_free(&b);
  gtls_buf_init(&b, nullptr, 1 << 20);
  at = gtls_buf_begin(&b, 1);
  gtls_buf_append(&b, big.data(), 255);
  gtls_buf_end(&b, at, 1);
  EXPECT_EQ(b.err, GTLS_OK);
  EXPECT_EQ(b.data[0], 255);
  gtls_buf_free(&b);
}

TEST(Buf, AnAllocationFailureIsRememberedAsOom) {
  GTLS_Allocator failing;
  failing.ctx = nullptr;
  failing.malloc_fn = [](void *, size_t) -> void * { return nullptr; };
  failing.calloc_fn = [](void *, size_t, size_t) -> void * { return nullptr; };
  failing.realloc_fn = [](void *, void *, size_t) -> void * { return nullptr; };
  failing.free_fn = [](void *, void *) {};
  GTLS_Buf b;
  gtls_buf_init(&b, &failing, 100);
  EXPECT_EQ(gtls_buf_append(&b, "x", 1), GTLS_ERR_OOM);
  EXPECT_EQ(b.err, GTLS_ERR_OOM);
}

TEST(Reader, VectorBoundsAndNoReadPastTheEnd) {
  const unsigned char data[] = {3, 1, 2, 3, 9};
  GTLS_Reader r;
  GTLS_Reader sub;
  gtls_reader_init(&r, data, sizeof data);
  ASSERT_EQ(gtls_reader_vector(&r, 1, 1, 3, &sub), GTLS_OK);
  EXPECT_EQ(sub.len, 3u);
  EXPECT_EQ(gtls_reader_left(&r), 1u);
  unsigned v;
  EXPECT_EQ(gtls_reader_u16(&r, &v), GTLS_ERR_CORRUPT) << "one byte left";
  EXPECT_EQ(gtls_reader_u24(&r, &v), GTLS_ERR_CORRUPT);
  EXPECT_EQ(gtls_reader_u8(&r, &v), GTLS_OK);
  EXPECT_EQ(gtls_reader_end(&r), GTLS_OK);
  gtls_reader_init(&r, data, sizeof data);
  EXPECT_EQ(gtls_reader_vector(&r, 1, 4, 0, &sub), GTLS_ERR_CORRUPT) << "below the minimum";
  gtls_reader_init(&r, data, sizeof data);
  EXPECT_EQ(gtls_reader_vector(&r, 1, 0, 2, &sub), GTLS_ERR_CORRUPT) << "above the maximum";
  const unsigned char huge[] = {0xff, 0xff, 0xff, 1};
  gtls_reader_init(&r, huge, sizeof huge);
  EXPECT_EQ(gtls_reader_vector(&r, 3, 0, 0, &sub), GTLS_ERR_CORRUPT) << "a length past the data";
  const unsigned char more[] = {1, 2};
  gtls_reader_init(&r, more, 2);
  const unsigned char * p;
  EXPECT_EQ(gtls_reader_bytes(&r, 3, &p), GTLS_ERR_CORRUPT);
  EXPECT_EQ(gtls_reader_left(&r), 2u) << "a failed read consumes nothing";
}

/* ------------------------------------------- ClientHello, as a server reads it */

namespace {

GTLS_Ext mk(unsigned type, const Bytes & data) {
  GTLS_Ext e;
  e.type = static_cast<uint16_t>(type);
  e.data = data.data();
  e.len = data.size();
  return e;
}

Bytes list16(const std::vector<unsigned> & v) {
  Bytes inner;
  for (unsigned x : v) put16(inner, x);
  Bytes out;
  put16(out, inner.size());
  put(out, inner);
  return out;
}

}  // namespace

TEST(ClientHelloParsers, SupportedVersions) {
  Bytes ok = {6, 3, 4, 3, 3, 3, 2};
  int has = -1;
  GTLS_Ext e = mk(GTLS_EXT_SUPPORTED_VERSIONS, ok);
  int has12 = -1;
  ASSERT_EQ(gtls_msg_parse_ch_versions(&e, &has, &has12), GTLS_OK);
  EXPECT_EQ(has, 1);
  EXPECT_EQ(has12, 1);
  Bytes no = {4, 3, 3, 3, 2};
  e = mk(GTLS_EXT_SUPPORTED_VERSIONS, no);
  ASSERT_EQ(gtls_msg_parse_ch_versions(&e, &has, &has12), GTLS_OK);
  EXPECT_EQ(has, 0);
  EXPECT_EQ(has12, 1);
  Bytes only13 = {2, 3, 4};
  e = mk(GTLS_EXT_SUPPORTED_VERSIONS, only13);
  ASSERT_EQ(gtls_msg_parse_ch_versions(&e, &has, &has12), GTLS_OK);
  EXPECT_EQ(has, 1);
  EXPECT_EQ(has12, 0);
  ASSERT_EQ(gtls_msg_parse_ch_versions(&e, &has, nullptr), GTLS_OK) << "the 1.2 answer is optional";
  for (const Bytes & bad : {Bytes{}, Bytes{0}, Bytes{1, 3}, Bytes{3, 3, 4, 3}, Bytes{4, 3, 4},
           Bytes{2, 3, 4, 0}, Bytes{255, 3}}) {
    e = mk(GTLS_EXT_SUPPORTED_VERSIONS, bad);
    has = 5;
    has12 = 5;
    EXPECT_EQ(gtls_msg_parse_ch_versions(&e, &has, &has12), GTLS_ERR_CORRUPT) << to_hex(bad);
    EXPECT_EQ(has, 5) << "written only on success";
    EXPECT_EQ(has12, 5) << "written only on success";
  }
}

TEST(ClientHelloParsers, U16Lists) {
  uint16_t out[GTLS_CH_LIST_MAX];
  size_t n = 0;
  Bytes ok = list16({0x001d, 0x0017, 0x0018});
  GTLS_Ext e = mk(GTLS_EXT_SUPPORTED_GROUPS, ok);
  ASSERT_EQ(gtls_msg_parse_ch_u16_list(&e, out, GTLS_CH_LIST_MAX, &n), GTLS_OK);
  ASSERT_EQ(n, 3u);
  EXPECT_EQ(out[0], 0x001d);
  EXPECT_EQ(out[2], 0x0018);
  /* a smaller destination keeps what fits and says how many that is */
  ASSERT_EQ(gtls_msg_parse_ch_u16_list(&e, out, 2, &n), GTLS_OK);
  EXPECT_EQ(n, 2u);
  for (const Bytes & bad : {Bytes{}, Bytes{0}, Bytes{0, 0}, Bytes{0, 1, 0}, Bytes{0, 3, 0, 1, 0},
           Bytes{0, 4, 0, 1, 0}, Bytes{0, 2, 0, 1, 9}}) {
    e = mk(GTLS_EXT_SUPPORTED_GROUPS, bad);
    EXPECT_EQ(gtls_msg_parse_ch_u16_list(&e, out, GTLS_CH_LIST_MAX, &n), GTLS_ERR_CORRUPT) << to_hex(bad);
  }
  std::vector<unsigned> many(GTLS_CH_LIST_MAX + 1, 7);
  Bytes big = list16(many);
  e = mk(GTLS_EXT_SUPPORTED_GROUPS, big);
  EXPECT_EQ(gtls_msg_parse_ch_u16_list(&e, out, GTLS_CH_LIST_MAX, &n), GTLS_ERR_LIMIT);
  many.pop_back();
  big = list16(many);
  e = mk(GTLS_EXT_SUPPORTED_GROUPS, big);
  EXPECT_EQ(gtls_msg_parse_ch_u16_list(&e, out, GTLS_CH_LIST_MAX, &n), GTLS_OK);
  EXPECT_EQ(n, static_cast<size_t>(GTLS_CH_LIST_MAX));
}

TEST(ClientHelloParsers, KeyShares) {
  GTLS_ClientShare out[GTLS_CH_SHARES_MAX];
  size_t n = 0;
  Bytes body;
  put16(body, 0x001d);
  put16(body, 3);
  put(body, Bytes{1, 2, 3});
  put16(body, 0x0017);
  put16(body, 1);
  put(body, Bytes{9});
  Bytes ext_data;
  put16(ext_data, body.size());
  put(ext_data, body);
  GTLS_Ext e = mk(GTLS_EXT_KEY_SHARE, ext_data);
  ASSERT_EQ(gtls_msg_parse_ch_key_shares(&e, out, &n), GTLS_OK);
  ASSERT_EQ(n, 2u);
  EXPECT_EQ(out[0].group, 0x001du);
  EXPECT_EQ(out[0].kx_len, 3u);
  EXPECT_EQ(out[0].kx, ext_data.data() + 6);
  EXPECT_EQ(out[1].group, 0x0017u);
  /* an empty list is a request for a retry, and is fine */
  Bytes empty = {0, 0};
  e = mk(GTLS_EXT_KEY_SHARE, empty);
  ASSERT_EQ(gtls_msg_parse_ch_key_shares(&e, out, &n), GTLS_OK);
  EXPECT_EQ(n, 0u);
  /* two for one group */
  Bytes dup;
  for (int i = 0; i < 2; i++) {
    put16(dup, 0x001d);
    put16(dup, 1);
    dup.push_back(5);
  }
  Bytes dup_ext;
  put16(dup_ext, dup.size());
  put(dup_ext, dup);
  e = mk(GTLS_EXT_KEY_SHARE, dup_ext);
  EXPECT_EQ(gtls_msg_parse_ch_key_shares(&e, out, &n), GTLS_ERR_PROTOCOL);
  /* truncated, an empty share, trailing bytes */
  for (const Bytes & bad : {Bytes{}, Bytes{0}, Bytes{0, 5, 0, 29, 0, 2, 0}, Bytes{0, 4, 0, 29, 0, 0},
           Bytes{0, 2, 0, 29}, Bytes{0, 0, 7}}) {
    e = mk(GTLS_EXT_KEY_SHARE, bad);
    EXPECT_EQ(gtls_msg_parse_ch_key_shares(&e, out, &n), GTLS_ERR_CORRUPT) << to_hex(bad);
  }
  Bytes many;
  for (unsigned i = 0; i <= GTLS_CH_SHARES_MAX; i++) {
    put16(many, 0x2a00 + i);
    put16(many, 1);
    many.push_back(1);
  }
  Bytes many_ext;
  put16(many_ext, many.size());
  put(many_ext, many);
  e = mk(GTLS_EXT_KEY_SHARE, many_ext);
  EXPECT_EQ(gtls_msg_parse_ch_key_shares(&e, out, &n), GTLS_ERR_LIMIT);
}

TEST(ClientHelloParsers, Alpn) {
  GTLS_Name out[GTLS_CH_NAMES_MAX];
  size_t n = 0;
  Bytes names = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
  Bytes ext_data;
  put16(ext_data, names.size());
  put(ext_data, names);
  GTLS_Ext e = mk(GTLS_EXT_ALPN, ext_data);
  ASSERT_EQ(gtls_msg_parse_ch_alpn(&e, out, &n), GTLS_OK);
  ASSERT_EQ(n, 2u);
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(out[0].p), out[0].len), "h2");
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(out[1].p), out[1].len), "http/1.1");
  for (const Bytes & bad : {Bytes{}, Bytes{0}, Bytes{0, 0}, Bytes{0, 1, 0}, Bytes{0, 2, 0, 5},
           Bytes{0, 3, 2, 'h', '2', 7}, Bytes{0, 2, 1, 'h', 'x'}}) {
    e = mk(GTLS_EXT_ALPN, bad);
    EXPECT_EQ(gtls_msg_parse_ch_alpn(&e, out, &n), GTLS_ERR_CORRUPT) << to_hex(bad);
  }
  Bytes lots;
  for (unsigned i = 0; i <= GTLS_CH_NAMES_MAX; i++) {
    lots.push_back(1);
    lots.push_back('a');
  }
  Bytes lots_ext;
  put16(lots_ext, lots.size());
  put(lots_ext, lots);
  e = mk(GTLS_EXT_ALPN, lots_ext);
  EXPECT_EQ(gtls_msg_parse_ch_alpn(&e, out, &n), GTLS_ERR_LIMIT);
}

TEST(ClientHelloParsers, ServerName) {
  GTLS_Name host;
  Bytes entry = {0, 0, 3, 'a', '.', 'b'};
  Bytes ext_data;
  put16(ext_data, entry.size());
  put(ext_data, entry);
  GTLS_Ext e = mk(GTLS_EXT_SERVER_NAME, ext_data);
  ASSERT_EQ(gtls_msg_parse_ch_server_name(&e, &host), GTLS_OK);
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(host.p), host.len), "a.b");
  /* a list of another type only has no host name */
  Bytes other = {0, 4, 7, 0, 1, 'x'};
  e = mk(GTLS_EXT_SERVER_NAME, other);
  ASSERT_EQ(gtls_msg_parse_ch_server_name(&e, &host), GTLS_OK);
  EXPECT_EQ(host.len, 0u);
  /* two host names */
  Bytes two = {0, 12, 0, 0, 1, 'a', 0, 0, 1, 'b'};
  two[1] = 8;
  e = mk(GTLS_EXT_SERVER_NAME, two);
  EXPECT_EQ(gtls_msg_parse_ch_server_name(&e, &host), GTLS_ERR_PROTOCOL);
  /* an other type before the host name is skipped */
  Bytes mixed = {0, 8, 5, 0, 1, 'z', 0, 0, 1, 'q'};
  e = mk(GTLS_EXT_SERVER_NAME, mixed);
  ASSERT_EQ(gtls_msg_parse_ch_server_name(&e, &host), GTLS_OK);
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(host.p), host.len), "q");
  for (const Bytes & bad : {Bytes{}, Bytes{0}, Bytes{0, 0}, Bytes{0, 3, 0, 0, 0}, Bytes{0, 4, 0, 0, 1},
           Bytes{0, 4, 0, 0, 1, 'a', 9}, Bytes{0, 3, 0, 0, 0, 0}}) {
    e = mk(GTLS_EXT_SERVER_NAME, bad);
    EXPECT_EQ(gtls_msg_parse_ch_server_name(&e, &host), GTLS_ERR_CORRUPT) << to_hex(bad);
  }
}

TEST(ClientHelloParsers, CookieAndPskModes) {
  GTLS_Name c;
  Bytes ok = {0, 3, 7, 8, 9};
  GTLS_Ext e = mk(GTLS_EXT_COOKIE, ok);
  ASSERT_EQ(gtls_msg_parse_ch_cookie(&e, &c), GTLS_OK);
  EXPECT_EQ(c.len, 3u);
  for (const Bytes & bad : {Bytes{}, Bytes{0}, Bytes{0, 0}, Bytes{0, 3, 1, 2}, Bytes{0, 1, 1, 1}}) {
    e = mk(GTLS_EXT_COOKIE, bad);
    EXPECT_EQ(gtls_msg_parse_ch_cookie(&e, &c), GTLS_ERR_CORRUPT) << to_hex(bad);
  }
  int dhe = -1;
  Bytes modes = {2, 0, 1};
  e = mk(GTLS_EXT_PSK_KEY_EXCHANGE_MODES, modes);
  ASSERT_EQ(gtls_msg_parse_ch_psk_modes(&e, &dhe), GTLS_OK);
  EXPECT_EQ(dhe, 1);
  Bytes ke_only = {1, 0};
  e = mk(GTLS_EXT_PSK_KEY_EXCHANGE_MODES, ke_only);
  ASSERT_EQ(gtls_msg_parse_ch_psk_modes(&e, &dhe), GTLS_OK);
  EXPECT_EQ(dhe, 0);
  for (const Bytes & bad : {Bytes{}, Bytes{0}, Bytes{2, 1}, Bytes{1, 1, 1}}) {
    e = mk(GTLS_EXT_PSK_KEY_EXCHANGE_MODES, bad);
    EXPECT_EQ(gtls_msg_parse_ch_psk_modes(&e, &dhe), GTLS_ERR_CORRUPT) << to_hex(bad);
  }
}

TEST(ClientHelloParsers, TheCompressionMethodsAreAView) {
  GTLS_Limits l = limits();
  GTLS_HelloParams hp = params();
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1 << 16);
  ASSERT_EQ(gtls_msg_build_client_hello(&hp, &b), GTLS_OK);
  GTLS_ClientHello h;
  ASSERT_EQ(gtls_msg_parse_client_hello(b.data + 4, b.len - 4, &l, &h), GTLS_OK);
  ASSERT_EQ(h.compression_len, 1u);
  EXPECT_EQ(h.compression[0], 0);
  gtls_buf_free(&b);
}

/* ----------------------------------------------------- what a server builds */

TEST(ServerBuilders, ServerHelloParsesBackToWhatWentIn) {
  GTLS_ServerHelloParams p;
  std::memset(&p, 0, sizeof p);
  for (int i = 0; i < 32; i++) p.random[i] = static_cast<unsigned char>(0x40 + i);
  Bytes sid(32, 9), kx(32, 7);
  p.session_id = sid.data();
  p.session_id_len = sid.size();
  p.suite = 0x1302;
  p.group = 0x001d;
  p.key_exchange = kx.data();
  p.key_exchange_len = kx.size();
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 4096);
  ASSERT_EQ(gtls_msg_build_server_hello(&p, &b), GTLS_OK);
  EXPECT_EQ(b.data[0], GTLS_HS_SERVER_HELLO);
  EXPECT_EQ(static_cast<size_t>((b.data[1] << 16) | (b.data[2] << 8) | b.data[3]), b.len - 4);
  GTLS_Limits l = limits();
  GTLS_ServerHello sh;
  ASSERT_EQ(gtls_msg_parse_server_hello(b.data + 4, b.len - 4, &l, &sh), GTLS_OK);
  EXPECT_FALSE(sh.is_hrr);
  EXPECT_EQ(sh.legacy_version, 0x0303u);
  EXPECT_EQ(Bytes(sh.random, sh.random + 32), Bytes(p.random, p.random + 32));
  EXPECT_EQ(Bytes(sh.session_id, sh.session_id + sh.session_id_len), sid);
  EXPECT_EQ(sh.suite, 0x1302u);
  EXPECT_EQ(sh.compression, 0u);
  EXPECT_EQ(sh.selected_version, 0x0304u);
  EXPECT_EQ(sh.group, 0x001du);
  EXPECT_EQ(Bytes(sh.key_exchange, sh.key_exchange + sh.key_exchange_len), kx);
  EXPECT_EQ(sh.flags, GTLS_SH_FLAG_VERSION | GTLS_SH_FLAG_KEY_SHARE);
  gtls_buf_free(&b);
}

TEST(ServerBuilders, ARetryRequestHasTheFixedRandomAndAGroupAndAnOptionalCookie) {
  GTLS_ServerHelloParams p;
  std::memset(&p, 0, sizeof p);
  Bytes sid(32, 9), cookie(40, 3);
  p.is_hrr = 1;
  p.session_id = sid.data();
  p.session_id_len = 32;
  p.suite = 0x1301;
  p.group = 0x0017;
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 4096);
  ASSERT_EQ(gtls_msg_build_server_hello(&p, &b), GTLS_OK);
  GTLS_Limits l = limits();
  GTLS_ServerHello sh;
  ASSERT_EQ(gtls_msg_parse_server_hello(b.data + 4, b.len - 4, &l, &sh), GTLS_OK);
  EXPECT_TRUE(sh.is_hrr);
  EXPECT_TRUE(gtls_msg_is_hrr_random(sh.random));
  EXPECT_EQ(sh.group, 0x0017u);
  EXPECT_EQ(sh.flags, GTLS_SH_FLAG_VERSION | GTLS_SH_FLAG_KEY_SHARE);
  gtls_buf_free(&b);
  gtls_buf_init(&b, nullptr, 4096);
  p.cookie = cookie.data();
  p.cookie_len = cookie.size();
  ASSERT_EQ(gtls_msg_build_server_hello(&p, &b), GTLS_OK);
  ASSERT_EQ(gtls_msg_parse_server_hello(b.data + 4, b.len - 4, &l, &sh), GTLS_OK);
  EXPECT_EQ(Bytes(sh.cookie, sh.cookie + sh.cookie_len), cookie);
  gtls_buf_free(&b);
  /* what is not allowed */
  gtls_buf_init(&b, nullptr, 4096);
  p.session_id_len = 33;
  EXPECT_EQ(gtls_msg_build_server_hello(&p, &b), GTLS_ERR_INVALID);
  p.session_id_len = 32;
  p.is_hrr = 0;
  EXPECT_EQ(gtls_msg_build_server_hello(&p, &b), GTLS_ERR_INVALID) << "a ServerHello with no share";
  gtls_buf_free(&b);
  gtls_buf_init(&b, nullptr, 20);
  p.is_hrr = 1;
  EXPECT_EQ(gtls_msg_build_server_hello(&p, &b), GTLS_ERR_LIMIT) << "a full buffer is a limit";
  gtls_buf_free(&b);
}

TEST(ServerBuilders, EncryptedExtensions) {
  GTLS_Limits l = limits();
  GTLS_EncryptedExtensions ee;
  GTLS_EeParams p;
  std::memset(&p, 0, sizeof p);
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 4096);
  ASSERT_EQ(gtls_msg_build_encrypted_extensions(&p, &b), GTLS_OK);
  EXPECT_EQ(Bytes(b.data, b.data + b.len), (Bytes{8, 0, 0, 2, 0, 0})) << "an empty block";
  gtls_buf_free(&b);
  gtls_buf_init(&b, nullptr, 4096);
  const unsigned char h2[2] = {'h', '2'};
  p.alpn = h2;
  p.alpn_len = 2;
  p.ack_server_name = 1;
  ASSERT_EQ(gtls_msg_build_encrypted_extensions(&p, &b), GTLS_OK);
  ASSERT_EQ(gtls_msg_parse_encrypted_extensions(b.data + 4, b.len - 4, &l, &ee), GTLS_OK);
  EXPECT_TRUE(ee.has_alpn);
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(ee.alpn), ee.alpn_len), "h2");
  EXPECT_TRUE(ee.has_server_name);
  gtls_buf_free(&b);
  gtls_buf_init(&b, nullptr, 4096);
  Bytes prefix = ext(0x7a7a, Bytes{1, 2});
  p.prefix = prefix.data();
  p.prefix_len = prefix.size();
  p.alpn_len = 0;
  p.alpn = nullptr;
  p.ack_server_name = 0;
  ASSERT_EQ(gtls_msg_build_encrypted_extensions(&p, &b), GTLS_OK);
  ASSERT_EQ(gtls_msg_parse_encrypted_extensions(b.data + 4, b.len - 4, &l, &ee), GTLS_OK);
  ASSERT_EQ(ee.ext_count, 1u);
  EXPECT_EQ(ee.exts[0].type, 0x7a7a);
  gtls_buf_free(&b);
  gtls_buf_init(&b, nullptr, 4096);
  p.alpn_len = 256;
  p.alpn = h2;
  EXPECT_EQ(gtls_msg_build_encrypted_extensions(&p, &b), GTLS_ERR_INVALID);
  gtls_buf_free(&b);
}

TEST(ServerBuilders, CertificateAndCertificateVerifyAndFinished) {
  GTLS_Limits l = limits();
  Bytes a(300, 0xaa), c(10, 0xcc);
  const unsigned char * der[2] = {a.data(), c.data()};
  size_t lens[2] = {a.size(), c.size()};
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 4096);
  ASSERT_EQ(gtls_msg_build_certificate(der, lens, 2, &b), GTLS_OK);
  GTLS_CertificateMsg cert;
  ASSERT_EQ(gtls_msg_parse_certificate(b.data + 4, b.len - 4, &l, &cert), GTLS_OK);
  EXPECT_EQ(cert.context_len, 0u);
  ASSERT_EQ(cert.count, 2u);
  EXPECT_EQ(Bytes(cert.der[0], cert.der[0] + cert.der_len[0]), a);
  EXPECT_EQ(Bytes(cert.der[1], cert.der[1] + cert.der_len[1]), c);
  EXPECT_FALSE(cert.has_entry_extensions);
  gtls_buf_free(&b);
  gtls_buf_init(&b, nullptr, 4096);
  EXPECT_EQ(gtls_msg_build_certificate(der, lens, 0, &b), GTLS_ERR_INVALID);
  lens[1] = 0;
  EXPECT_EQ(gtls_msg_build_certificate(der, lens, 2, &b), GTLS_ERR_INVALID);
  gtls_buf_free(&b);

  Bytes sig(64, 0x5a);
  gtls_buf_init(&b, nullptr, 4096);
  ASSERT_EQ(gtls_msg_build_certificate_verify(0x0807, sig.data(), sig.size(), &b), GTLS_OK);
  GTLS_CertificateVerifyMsg cv;
  ASSERT_EQ(gtls_msg_parse_certificate_verify(b.data + 4, b.len - 4, &l, &cv), GTLS_OK);
  EXPECT_EQ(cv.scheme, 0x0807u);
  EXPECT_EQ(Bytes(cv.signature, cv.signature + cv.signature_len), sig);
  gtls_buf_free(&b);
  gtls_buf_init(&b, nullptr, 4096);
  EXPECT_EQ(gtls_msg_build_certificate_verify(0x0807, sig.data(), 0, &b), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_msg_build_certificate_verify(0x0807, nullptr, 4, &b), GTLS_ERR_INVALID);
  gtls_buf_free(&b);

  Bytes verify(32, 0x33);
  gtls_buf_init(&b, nullptr, 4096);
  ASSERT_EQ(gtls_msg_build_finished(verify.data(), verify.size(), &b), GTLS_OK);
  EXPECT_EQ(Bytes(b.data, b.data + 4), (Bytes{20, 0, 0, 32}));
  const unsigned char * got = nullptr;
  ASSERT_EQ(gtls_msg_parse_finished(b.data + 4, b.len - 4, 32, &got), GTLS_OK);
  EXPECT_EQ(got, b.data + 4);
  EXPECT_EQ(gtls_msg_parse_finished(b.data + 4, b.len - 4, 48, &got), GTLS_ERR_CORRUPT);
  EXPECT_EQ(gtls_msg_parse_finished(b.data + 4, 31, 32, &got), GTLS_ERR_CORRUPT);
  EXPECT_EQ(gtls_msg_parse_finished(b.data + 4, 0, 0, &got), GTLS_ERR_CORRUPT);
  gtls_buf_free(&b);
  gtls_buf_init(&b, nullptr, 4096);
  EXPECT_EQ(gtls_msg_build_finished(verify.data(), 49, &b), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_msg_build_finished(verify.data(), 0, &b), GTLS_ERR_INVALID);
  gtls_buf_free(&b);
}

TEST(ServerBuilders, KeyUpdate) {
  GTLS_Buf b;
  for (unsigned req : {0u, 1u}) {
    gtls_buf_init(&b, nullptr, 64);
    ASSERT_EQ(gtls_msg_build_key_update(req, &b), GTLS_OK);
    EXPECT_EQ(Bytes(b.data, b.data + b.len), (Bytes{24, 0, 0, 1, static_cast<unsigned char>(req)}));
    unsigned got = 9;
    ASSERT_EQ(gtls_msg_parse_key_update(b.data + 4, 1, &got), GTLS_OK);
    EXPECT_EQ(got, req);
    gtls_buf_free(&b);
  }
  gtls_buf_init(&b, nullptr, 64);
  EXPECT_EQ(gtls_msg_build_key_update(2, &b), GTLS_ERR_INVALID);
  gtls_buf_free(&b);
  unsigned got = 9;
  const unsigned char two[1] = {2};
  EXPECT_EQ(gtls_msg_parse_key_update(two, 1, &got), GTLS_ERR_PROTOCOL);
  EXPECT_EQ(gtls_msg_parse_key_update(two, 0, &got), GTLS_ERR_CORRUPT);
  EXPECT_EQ(gtls_msg_parse_key_update(two, 2, &got), GTLS_ERR_CORRUPT);
  EXPECT_EQ(got, 9u);
}

TEST(ServerBuilders, ABuiltMessageIsCutAtEveryLengthAndNeverParsesShort) {
  GTLS_ServerHelloParams p;
  std::memset(&p, 0, sizeof p);
  Bytes kx(32, 7);
  p.session_id_len = 0;
  p.suite = 0x1301;
  p.group = 0x001d;
  p.key_exchange = kx.data();
  p.key_exchange_len = 32;
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 4096);
  ASSERT_EQ(gtls_msg_build_server_hello(&p, &b), GTLS_OK);
  GTLS_Limits l = limits();
  for (size_t n = 0; n < b.len - 4; n++) {
    GTLS_ServerHello sh;
    if (n == 38) {
      continue; /* a ServerHello with no extensions at all parses: it is the client that refuses it */
    }
    EXPECT_NE(gtls_msg_parse_server_hello(b.data + 4, n, &l, &sh), GTLS_OK) << n;
  }
  gtls_buf_free(&b);
}

/* ------------------------------------------------------------- TLS 1.2 */

namespace {

const GTLS_Tls12Suite kTls12Suites[] = {GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384};

GTLS_HelloParams params12(unsigned versions) {
  GTLS_HelloParams p = params();
  p.versions = versions;
  p.tls12_suites = kTls12Suites;
  p.tls12_suite_count = 2;
  return p;
}

/** The extension types of a hello, in order. */
std::vector<unsigned> ext_order(const GTLS_ClientHello & h) {
  std::vector<unsigned> out;
  for (size_t i = 0; i < h.ext_count; i++) {
    out.push_back(h.exts[i].type);
  }
  return out;
}

Bytes ext_data(const GTLS_ClientHello & h, unsigned type) {
  const GTLS_Ext * e = gtls_msg_find_ext(h.exts, h.ext_count, type);
  return e == nullptr ? Bytes{0xde, 0xad} : Bytes(e->data, e->data + e->len);
}

GTLS_Result build_into(const GTLS_HelloParams & p) {
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1 << 20);
  GTLS_Result r = gtls_msg_build_client_hello(&p, &b);
  gtls_buf_free(&b);
  return r;
}

}  // namespace

TEST(ClientHello12, BothVersionsOfferBothAndPutTheThreeExtensionsAfterTheKeyShare) {
  Bytes m = build(params12(GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12));
  GTLS_ClientHello h;
  ASSERT_EQ(parse_hello(m, &h), GTLS_OK);
  EXPECT_EQ(h.legacy_version, 0x0303u);
  EXPECT_EQ(Bytes(h.suites, h.suites + h.suites_len),
      (Bytes{0x13, 0x01, 0x13, 0x03, 0x13, 0x02, 0xc0, 0x2b, 0xc0, 0x30}))
      << "the 1.2 suites follow the 1.3 ones";
  EXPECT_EQ(ext_data(h, GTLS_EXT_SUPPORTED_VERSIONS), (Bytes{4, 3, 4, 3, 3}));
  EXPECT_EQ(ext_data(h, GTLS_EXT_EC_POINT_FORMATS), (Bytes{1, 0}));
  EXPECT_EQ(ext_data(h, GTLS_EXT_EXTENDED_MASTER_SECRET), Bytes());
  EXPECT_EQ(ext_data(h, GTLS_EXT_RENEGOTIATION_INFO), (Bytes{0}));
  std::vector<unsigned> order = ext_order(h);
  EXPECT_EQ(order, (std::vector<unsigned>{GTLS_EXT_SERVER_NAME, GTLS_EXT_SUPPORTED_GROUPS,
      GTLS_EXT_SIGNATURE_ALGORITHMS, GTLS_EXT_SUPPORTED_VERSIONS, GTLS_EXT_KEY_SHARE,
      GTLS_EXT_EC_POINT_FORMATS, GTLS_EXT_EXTENDED_MASTER_SECRET,
      GTLS_EXT_RENEGOTIATION_INFO, GTLS_EXT_PSK_KEY_EXCHANGE_MODES}));
}

TEST(ClientHello12, SessionTicketFollowsTheThreeWhenAskedAndHoldsTheTicket) {
  for (unsigned v : {GTLS_VERSION_TLS12, GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12}) {
    GTLS_HelloParams p = params12(v);
    p.session_ticket = 1;
    GTLS_ClientHello h;
    Bytes m = build(p);
    ASSERT_EQ(parse_hello(m, &h), GTLS_OK);
    EXPECT_EQ(ext_data(h, GTLS_EXT_SESSION_TICKET), Bytes()) << "empty: asking for a ticket";
    std::vector<unsigned> order = ext_order(h);
    auto ri = std::find(order.begin(), order.end(), GTLS_EXT_RENEGOTIATION_INFO);
    ASSERT_NE(ri, order.end());
    ASSERT_NE(ri + 1, order.end());
    EXPECT_EQ(*(ri + 1), GTLS_EXT_SESSION_TICKET);
    const Bytes ticket(200, 0x5e);
    p.ticket = ticket.data();
    p.ticket_len = ticket.size();
    Bytes id(32, 0x21);
    std::memcpy(p.session_id, id.data(), id.size());
    p.session_id_len = 32;
    m = build(p);
    ASSERT_EQ(parse_hello(m, &h), GTLS_OK);
    EXPECT_EQ(ext_data(h, GTLS_EXT_SESSION_TICKET), ticket);
    EXPECT_EQ(Bytes(h.session_id, h.session_id + h.session_id_len), id);
    /* A session id of any length up to 32 is written as given. */
    for (size_t n : {static_cast<size_t>(1), static_cast<size_t>(16), static_cast<size_t>(32)}) {
      p.session_id_len = n;
      m = build(p);
      ASSERT_EQ(parse_hello(m, &h), GTLS_OK);
      EXPECT_EQ(h.session_id_len, n);
    }
  }
  /* Without the flag nothing is written: a hello is unchanged. */
  GTLS_ClientHello h;
  const Bytes plain = build(params12(GTLS_VERSION_TLS12));
  ASSERT_EQ(parse_hello(plain, &h), GTLS_OK);
  EXPECT_EQ(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_SESSION_TICKET), nullptr);
}

TEST(ClientHello12, ATicketIsRefusedWhereItCannotBeOffered) {
  const Bytes ticket(16, 1);
  GTLS_HelloParams p = params12(GTLS_VERSION_TLS13);
  p.session_ticket = 1;
  EXPECT_EQ(build_into(p), GTLS_ERR_INVALID) << "session_ticket in a 1.3-only hello";
  p = params12(GTLS_VERSION_TLS12);
  p.ticket = ticket.data();
  p.ticket_len = ticket.size();
  EXPECT_EQ(build_into(p), GTLS_ERR_INVALID) << "a ticket without the extension";
  p.session_ticket = 1;
  EXPECT_EQ(build_into(p), GTLS_OK);
  p.ticket = nullptr;
  EXPECT_EQ(build_into(p), GTLS_ERR_INVALID) << "a length with no ticket";
  Bytes huge(65536, 2);
  p.ticket = huge.data();
  p.ticket_len = huge.size();
  EXPECT_EQ(build_into(p), GTLS_ERR_INVALID) << "more than the extension holds";
  p = params12(GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12);
  p.session_ticket = 1;
  p.ticket = ticket.data();
  p.ticket_len = ticket.size();
  Bytes id(8, 1);
  GTLS_PskParams psk;
  std::memset(&psk, 0, sizeof psk);
  psk.identity = id.data();
  psk.identity_len = id.size();
  psk.binder_len = 32;
  p.psk = &psk;
  EXPECT_EQ(build_into(p), GTLS_ERR_INVALID) << "a ticket beside a PSK";
  p.ticket = nullptr;
  p.ticket_len = 0;
  EXPECT_EQ(build_into(p), GTLS_OK) << "an empty session_ticket beside a PSK";
  p = params12(GTLS_VERSION_TLS12);
  p.session_id_len = 33;
  EXPECT_EQ(build_into(p), GTLS_ERR_INVALID) << "a session id over 32";
}

TEST(NewSessionTicket12, TheHintAndTheTicketRoundTripAndAnEmptyTicketIsOne) {
  GTLS_Limits l = limits();
  for (size_t n : {static_cast<size_t>(0), static_cast<size_t>(1), static_cast<size_t>(190)}) {
    Bytes ticket(n, 0x7d);
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 4096);
    ASSERT_EQ(gtls_msg_build_new_session_ticket12(0x01020304u, n ? ticket.data() : nullptr, n, &b), GTLS_OK);
    Bytes m(b.data, b.data + b.len);
    gtls_buf_free(&b);
    Bytes want{GTLS_HS_NEW_SESSION_TICKET, 0, 0, static_cast<unsigned char>(6 + n), 1, 2, 3, 4, 0,
        static_cast<unsigned char>(n)};
    put(want, ticket);
    EXPECT_EQ(to_hex(m), to_hex(want));
    GTLS_NewSessionTicket12 t;
    ASSERT_EQ(gtls_msg_parse_new_session_ticket12(m.data() + 4, m.size() - 4, &l, &t), GTLS_OK);
    EXPECT_EQ(t.lifetime_hint, 0x01020304u);
    EXPECT_EQ(Bytes(t.ticket, t.ticket + t.ticket_len), ticket);
    /* Cut anywhere, or one byte longer, it is a decode error. */
    for (size_t cut = 0; cut + 4 < m.size(); cut++) {
      EXPECT_EQ(gtls_msg_parse_new_session_ticket12(m.data() + 4, cut, &l, &t), GTLS_ERR_CORRUPT) << cut;
    }
    Bytes longer(m.begin() + 4, m.end());
    longer.push_back(0);
    EXPECT_EQ(gtls_msg_parse_new_session_ticket12(longer.data(), longer.size(), &l, &t), GTLS_ERR_CORRUPT);
  }
  /* A 1.3 NewSessionTicket is not a 1.2 one. */
  Bytes v13{0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 1, 9, 0, 0};
  GTLS_NewSessionTicket12 t;
  EXPECT_EQ(gtls_msg_parse_new_session_ticket12(v13.data(), v13.size(), &l, &t), GTLS_ERR_CORRUPT);
}

TEST(NewSessionTicket12, ATicketOverTheLimitIsALimitAtItsEdgeAndTheBuilderChecksItsInput) {
  GTLS_Limits l = limits();
  l.max_ticket_bytes = 100;
  for (size_t n : {static_cast<size_t>(100), static_cast<size_t>(101)}) {
    Bytes body{0, 0, 0, 0, 0, static_cast<unsigned char>(n)};
    put(body, Bytes(n, 1));
    GTLS_NewSessionTicket12 t;
    std::memset(&t, 0x5a, sizeof t);
    EXPECT_EQ(gtls_msg_parse_new_session_ticket12(body.data(), body.size(), &l, &t),
        n == 100 ? GTLS_OK : GTLS_ERR_LIMIT) << n;
    if (n == 101) {
      EXPECT_EQ(t.lifetime_hint, 0x5a5a5a5au) << "nothing written on a refusal";
    }
  }
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1 << 20);
  EXPECT_EQ(gtls_msg_build_new_session_ticket12(0, nullptr, 1, &b), GTLS_ERR_INVALID);
  Bytes huge(65536, 1);
  EXPECT_EQ(gtls_msg_build_new_session_ticket12(0, huge.data(), huge.size(), &b), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_msg_build_new_session_ticket12(0, huge.data(), 65535, &b), GTLS_OK);
  EXPECT_EQ(gtls_msg_build_new_session_ticket12(0, nullptr, 0, nullptr), GTLS_ERR_INVALID);
  gtls_buf_free(&b);
}

TEST(ClientHello12, WithAPskThePskStaysLastAndPaddingBeforeIt) {
  GTLS_HelloParams p = params12(GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12);
  Bytes id(150, 0x44);
  GTLS_PskParams psk;
  std::memset(&psk, 0, sizeof psk);
  psk.identity = id.data();
  psk.identity_len = id.size();
  psk.binder_len = 32;
  p.psk = &psk;
  p.early_data = 1;
  Bytes m = build(p);
  GTLS_ClientHello h;
  ASSERT_EQ(parse_hello(m, &h), GTLS_OK);
  std::vector<unsigned> order = ext_order(h);
  ASSERT_GE(order.size(), 4u);
  EXPECT_EQ(order.back(), GTLS_EXT_PRE_SHARED_KEY);
  auto at = [&](unsigned t) {
    return std::find(order.begin(), order.end(), t) - order.begin();
  };
  EXPECT_LT(at(GTLS_EXT_KEY_SHARE), at(GTLS_EXT_EC_POINT_FORMATS));
  EXPECT_LT(at(GTLS_EXT_RENEGOTIATION_INFO), at(GTLS_EXT_PSK_KEY_EXCHANGE_MODES));
  if (at(GTLS_EXT_PADDING) < static_cast<long>(order.size())) {
    EXPECT_EQ(at(GTLS_EXT_PADDING) + 1, at(GTLS_EXT_PRE_SHARED_KEY));
  }
}

TEST(ClientHello12, OneTwoOnlyHasNoSupportedVersionsKeyShareOrPsk) {
  Bytes m = build(params12(GTLS_VERSION_TLS12));
  GTLS_ClientHello h;
  ASSERT_EQ(parse_hello(m, &h), GTLS_OK);
  EXPECT_EQ(h.legacy_version, 0x0303u);
  EXPECT_EQ(Bytes(h.suites, h.suites + h.suites_len), (Bytes{0xc0, 0x2b, 0xc0, 0x30}));
  EXPECT_EQ(ext_order(h), (std::vector<unsigned>{GTLS_EXT_SERVER_NAME,
      GTLS_EXT_SUPPORTED_GROUPS, GTLS_EXT_SIGNATURE_ALGORITHMS, GTLS_EXT_EC_POINT_FORMATS,
      GTLS_EXT_EXTENDED_MASTER_SECRET, GTLS_EXT_RENEGOTIATION_INFO}));
  /* ALPN and padding as for 1.3. */
  GTLS_HelloParams p = params12(GTLS_VERSION_TLS12);
  const unsigned char alpn[] = {2, 'h', '2'};
  p.alpn = alpn;
  p.alpn_len = 3;
  m = build(p);
  ASSERT_EQ(parse_hello(m, &h), GTLS_OK);
  EXPECT_EQ(ext_data(h, GTLS_EXT_ALPN), (Bytes{0, 3, 2, 'h', '2'}));
}

TEST(ClientHello12, OneTwoOnlyCannotOfferAPskOrEarlyData) {
  GTLS_HelloParams p = params12(GTLS_VERSION_TLS12);
  Bytes id(8, 1);
  GTLS_PskParams psk;
  std::memset(&psk, 0, sizeof psk);
  psk.identity = id.data();
  psk.identity_len = id.size();
  psk.binder_len = 32;
  p.psk = &psk;
  EXPECT_EQ(build_into(p), GTLS_ERR_INVALID);
  p.early_data = 1;
  EXPECT_EQ(build_into(p), GTLS_ERR_INVALID);
}

TEST(ClientHello12, TheVersionMaskAndEachFamilysSuitesAreChecked) {
  GTLS_HelloParams p = params12(0);
  EXPECT_EQ(build_into(p), GTLS_ERR_INVALID) << "no version";
  p = params12(GTLS_VERSION_TLS13 | 0x80u);
  EXPECT_EQ(build_into(p), GTLS_ERR_INVALID) << "an unknown version bit";
  p = params12(GTLS_VERSION_TLS12);
  p.tls12_suite_count = 0;
  EXPECT_EQ(build_into(p), GTLS_ERR_INVALID);
  p = params12(GTLS_VERSION_TLS12);
  p.tls12_suites = nullptr;
  EXPECT_EQ(build_into(p), GTLS_ERR_INVALID);
  p = params12(GTLS_VERSION_TLS12);
  p.suites = nullptr;
  p.suite_count = 0;
  EXPECT_EQ(build_into(p), GTLS_OK) << "1.3 suites are not needed without 1.3";
  p = params12(GTLS_VERSION_TLS13);
  p.tls12_suites = nullptr;
  p.tls12_suite_count = 0;
  EXPECT_EQ(build_into(p), GTLS_OK) << "nor 1.2 suites without 1.2";
}

TEST(ClientHello12, SignatureAlgorithmsCertFollowsSignatureAlgorithmsWhenConfigured) {
  const GCERT_SigScheme cert[] = {GCERT_SIG_ED25519, GCERT_SIG_RSA_PKCS1_SHA256};
  for (unsigned v : {GTLS_VERSION_TLS13, GTLS_VERSION_TLS12,
           GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12}) {
    GTLS_HelloParams p = params12(v);
    GTLS_ClientHello h;
    Bytes m = build(p);
    ASSERT_EQ(parse_hello(m, &h), GTLS_OK);
    EXPECT_EQ(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_SIGNATURE_ALGORITHMS_CERT),
        nullptr) << "not sent unless configured";
    p.sig_algs_cert = cert;
    p.sig_alg_cert_count = 2;
    m = build(p);
    ASSERT_EQ(parse_hello(m, &h), GTLS_OK);
    EXPECT_EQ(ext_data(h, GTLS_EXT_SIGNATURE_ALGORITHMS_CERT),
        (Bytes{0, 4, 0x08, 0x07, 0x04, 0x01}));
    std::vector<unsigned> order = ext_order(h);
    auto sa = std::find(order.begin(), order.end(), GTLS_EXT_SIGNATURE_ALGORITHMS);
    ASSERT_NE(sa, order.end());
    ASSERT_NE(sa + 1, order.end());
    EXPECT_EQ(*(sa + 1), GTLS_EXT_SIGNATURE_ALGORITHMS_CERT);
  }
  GTLS_HelloParams p = params12(GTLS_VERSION_TLS13);
  p.sig_alg_cert_count = 1;
  EXPECT_EQ(build_into(p), GTLS_ERR_INVALID) << "a count with no list";
}

TEST(ServerHello12, RecordsTheSevenExtensionsAndTheirBodiesWithoutJudging) {
  GTLS_Limits l = limits();
  Bytes body = server_hello_body({ext(GTLS_EXT_EXTENDED_MASTER_SECRET, Bytes{9}),
      ext(GTLS_EXT_RENEGOTIATION_INFO, Bytes{1, 7}), ext(GTLS_EXT_EC_POINT_FORMATS, Bytes{1, 2}),
      ext(GTLS_EXT_ALPN, Bytes{0, 3, 2, 'h', '2'}), ext(GTLS_EXT_SERVER_NAME, Bytes{5}),
      ext(GTLS_EXT_SESSION_TICKET, Bytes{6, 6}), ext(GTLS_EXT_STATUS_REQUEST, Bytes{4})},
      true, 0xc02b);
  GTLS_ServerHello s;
  ASSERT_EQ(gtls_msg_parse_server_hello(body.data(), body.size(), &l, &s), GTLS_OK);
  EXPECT_EQ(s.flags, GTLS_SH_FLAGS_TLS12);
  EXPECT_EQ(Bytes(s.ems, s.ems + s.ems_len), (Bytes{9}));
  EXPECT_EQ(Bytes(s.renegotiation, s.renegotiation + s.renegotiation_len), (Bytes{1, 7}));
  EXPECT_EQ(Bytes(s.point_formats, s.point_formats + s.point_formats_len), (Bytes{1, 2}));
  EXPECT_EQ(Bytes(s.alpn, s.alpn + s.alpn_len), (Bytes{0, 3, 2, 'h', '2'}));
  EXPECT_EQ(Bytes(s.server_name, s.server_name + s.server_name_len), (Bytes{5}));
  EXPECT_EQ(Bytes(s.session_ticket, s.session_ticket + s.session_ticket_len), (Bytes{6, 6}))
      << "a session_ticket acknowledgement with a body is the version's to refuse";
  EXPECT_EQ(Bytes(s.status_request, s.status_request + s.status_request_len), (Bytes{4}))
      << "and so is a status_request with one";
  EXPECT_EQ(s.flags & GTLS_SH_FLAG_UNKNOWN, 0u);
  Bytes dup = server_hello_body({ext(GTLS_EXT_EXTENDED_MASTER_SECRET, Bytes()),
      ext(GTLS_EXT_EXTENDED_MASTER_SECRET, Bytes())}, true, 0xc02b);
  EXPECT_EQ(gtls_msg_parse_server_hello(dup.data(), dup.size(), &l, &s), GTLS_ERR_PROTOCOL);
}

TEST(Alpn12, AnAnswerNamesExactlyOneProtocol) {
  const unsigned char * n = nullptr;
  size_t len = 0;
  Bytes one{0, 3, 2, 'h', '2'};
  ASSERT_EQ(gtls_msg_parse_alpn_answer(one.data(), one.size(), &n, &len), GTLS_OK);
  EXPECT_EQ(Bytes(n, n + len), (Bytes{'h', '2'}));
  for (const Bytes & bad : {Bytes{0, 6, 2, 'h', '2', 2, 'h', '3'}, Bytes{0, 1, 0}, Bytes{0, 0},
           Bytes{0, 3, 2, 'h', '2', 0}, Bytes{0, 4, 2, 'h', '2'}, Bytes()}) {
    EXPECT_EQ(gtls_msg_parse_alpn_answer(bad.data(), bad.size(), &n, &len), GTLS_ERR_CORRUPT)
        << to_hex(bad);
  }
}

TEST(PointFormats, UncompressedIsFoundAndAMalformedListRefused) {
  int has = -1;
  Bytes good{2, 1, 0};
  ASSERT_EQ(gtls_msg_parse_point_formats(good.data(), good.size(), &has), GTLS_OK);
  EXPECT_EQ(has, 1);
  Bytes without{1, 1};
  ASSERT_EQ(gtls_msg_parse_point_formats(without.data(), without.size(), &has), GTLS_OK);
  EXPECT_EQ(has, 0);
  for (const Bytes & bad : {Bytes(), Bytes{0}, Bytes{2, 0}, Bytes{1, 0, 0}}) {
    EXPECT_EQ(gtls_msg_parse_point_formats(bad.data(), bad.size(), &has), GTLS_ERR_CORRUPT)
        << to_hex(bad);
  }
}

namespace {

Bytes certificate12_body(const std::vector<Bytes> & certs) {
  Bytes list;
  for (const Bytes & c : certs) {
    put24(list, c.size());
    put(list, c);
  }
  Bytes b;
  put24(b, list.size());
  put(b, list);
  return b;
}

}  // namespace

TEST(Certificate12, ParsesAChainWithNoContextAndNoEntryExtensions) {
  GTLS_Limits l = limits();
  Bytes body = certificate12_body({Bytes(10, 1), Bytes(20, 2)});
  GTLS_CertificateMsg c;
  ASSERT_EQ(gtls_msg_parse_certificate12(body.data(), body.size(), &l, &c), GTLS_OK);
  ASSERT_EQ(c.count, 2u);
  EXPECT_EQ(c.der_len[1], 20u);
  EXPECT_EQ(c.der[1][0], 2);
  EXPECT_EQ(c.context_len, 0u);
  EXPECT_FALSE(c.has_entry_extensions);
}

TEST(Certificate12, AnEmptyListAnEmptyCertificateAndEveryTruncationAreDecodeErrors) {
  GTLS_Limits l = limits();
  GTLS_CertificateMsg c;
  Bytes none = certificate12_body({});
  EXPECT_EQ(gtls_msg_parse_certificate12(none.data(), none.size(), &l, &c), GTLS_ERR_CORRUPT);
  Bytes zero = certificate12_body({Bytes()});
  EXPECT_EQ(gtls_msg_parse_certificate12(zero.data(), zero.size(), &l, &c), GTLS_ERR_CORRUPT);
  Bytes body = certificate12_body({Bytes(10, 1), Bytes(12, 2)});
  for (size_t n = 0; n < body.size(); n++) {
    EXPECT_EQ(gtls_msg_parse_certificate12(body.data(), n, &l, &c), GTLS_ERR_CORRUPT) << n;
  }
  body.push_back(0);
  EXPECT_EQ(gtls_msg_parse_certificate12(body.data(), body.size(), &l, &c), GTLS_ERR_CORRUPT);
}

TEST(Certificate12, CountAndSizeCapsAreLimitsAtTheirEdges) {
  GTLS_Limits l = limits();
  GTLS_CertificateMsg c;
  l.max_certificates = 2;
  Bytes three = certificate12_body({Bytes(4, 1), Bytes(4, 1), Bytes(4, 1)});
  EXPECT_EQ(gtls_msg_parse_certificate12(three.data(), three.size(), &l, &c), GTLS_ERR_LIMIT);
  Bytes two = certificate12_body({Bytes(4, 1), Bytes(4, 1)});
  EXPECT_EQ(gtls_msg_parse_certificate12(two.data(), two.size(), &l, &c), GTLS_OK);
  l.max_certificate_bytes = 50;
  Bytes big = certificate12_body({Bytes(51, 1)});
  EXPECT_EQ(gtls_msg_parse_certificate12(big.data(), big.size(), &l, &c), GTLS_ERR_LIMIT);
  Bytes edge = certificate12_body({Bytes(50, 1)});
  EXPECT_EQ(gtls_msg_parse_certificate12(edge.data(), edge.size(), &l, &c), GTLS_OK);
  l = limits();
  l.max_certificates = 1000;
  std::vector<Bytes> many(GTLS_CERT_MAX + 1, Bytes(4, 1));
  Bytes lots = certificate12_body(many);
  EXPECT_EQ(gtls_msg_parse_certificate12(lots.data(), lots.size(), &l, &c), GTLS_ERR_LIMIT);
}

TEST(Certificate12, TheBuilderWritesWhatTheParserReads) {
  Bytes a(7, 0xaa);
  Bytes b2(9, 0xbb);
  const unsigned char * der[2] = {a.data(), b2.data()};
  size_t lens[2] = {a.size(), b2.size()};
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 4096);
  ASSERT_EQ(gtls_msg_build_certificate12(der, lens, 2, &b), GTLS_OK);
  Bytes m(b.data, b.data + b.len);
  gtls_buf_free(&b);
  EXPECT_EQ(m[0], GTLS_HS_CERTIFICATE);
  EXPECT_EQ(Bytes(m.begin() + 4, m.end()), certificate12_body({a, b2}));
  gtls_buf_init(&b, nullptr, 4096);
  EXPECT_EQ(gtls_msg_build_certificate12(der, lens, 0, &b), GTLS_ERR_INVALID);
  lens[1] = 0;
  EXPECT_EQ(gtls_msg_build_certificate12(der, lens, 2, &b), GTLS_ERR_INVALID);
  EXPECT_EQ(b.len, 0u) << "nothing is written for a refused chain";
  gtls_buf_free(&b);
}

namespace {

Bytes ske_body(unsigned type, unsigned group, const Bytes & point, unsigned scheme,
    const Bytes & sig) {
  Bytes b{static_cast<unsigned char>(type)};
  put16(b, group);
  b.push_back(point.size());
  put(b, point);
  put16(b, scheme);
  put16(b, sig.size());
  put(b, sig);
  return b;
}

}  // namespace

TEST(ServerKeyExchange12, ParsesTheParamsThePointAndTheSignature) {
  GTLS_Limits l = limits();
  Bytes point(32, 0x42);
  Bytes body = ske_body(3, 0x1d, point, 0x0403, Bytes(70, 0x55));
  GTLS_ServerKeyExchange k;
  ASSERT_EQ(gtls_msg_parse_server_key_exchange(body.data(), body.size(), &l, &k), GTLS_OK);
  EXPECT_EQ(k.group, 0x1du);
  EXPECT_EQ(Bytes(k.point, k.point + k.point_len), point);
  EXPECT_EQ(k.params, body.data());
  EXPECT_EQ(k.params_len, 1u + 2u + 1u + 32u) << "what the signature covers after the randoms";
  EXPECT_EQ(k.scheme, 0x0403u);
  EXPECT_EQ(k.signature_len, 70u);
  EXPECT_EQ(k.signature, body.data() + k.params_len + 4);
}

TEST(ServerKeyExchange12, OnlyANamedCurveIsRead) {
  GTLS_Limits l = limits();
  GTLS_ServerKeyExchange k;
  for (unsigned type : {0u, 1u, 2u, 4u, 255u}) {
    Bytes body = ske_body(type, 0x1d, Bytes(32, 1), 0x0403, Bytes(8, 1));
    EXPECT_EQ(gtls_msg_parse_server_key_exchange(body.data(), body.size(), &l, &k),
        GTLS_ERR_PROTOCOL) << type;
  }
}

TEST(ServerKeyExchange12, EmptyPartsEveryTruncationAndATrailingByteAreDecodeErrors) {
  GTLS_Limits l = limits();
  GTLS_ServerKeyExchange k;
  Bytes nopoint = ske_body(3, 0x1d, Bytes(), 0x0403, Bytes(8, 1));
  EXPECT_EQ(gtls_msg_parse_server_key_exchange(nopoint.data(), nopoint.size(), &l, &k),
      GTLS_ERR_CORRUPT);
  /* `opaque signature<0..2^16-1>` (RFC 5246 section 4.7): an empty signature
   * is well formed, and is for the verification to refuse. */
  Bytes nosig = ske_body(3, 0x1d, Bytes(32, 1), 0x0403, Bytes());
  ASSERT_EQ(gtls_msg_parse_server_key_exchange(nosig.data(), nosig.size(), &l, &k), GTLS_OK);
  EXPECT_EQ(k.signature_len, 0u);
  Bytes body = ske_body(3, 0x17, Bytes(65, 4), 0x0804, Bytes(16, 1));
  for (size_t n = 0; n < body.size(); n++) {
    EXPECT_EQ(gtls_msg_parse_server_key_exchange(body.data(), n, &l, &k), GTLS_ERR_CORRUPT) << n;
  }
  body.push_back(0);
  EXPECT_EQ(gtls_msg_parse_server_key_exchange(body.data(), body.size(), &l, &k),
      GTLS_ERR_CORRUPT);
}

TEST(ServerKeyExchange12, ASignatureOverTheCapIsALimitAtItsEdge) {
  GTLS_Limits l = limits();
  l.max_signature_bytes = 100;
  GTLS_ServerKeyExchange k;
  Bytes edge = ske_body(3, 0x1d, Bytes(32, 1), 0x0403, Bytes(100, 1));
  EXPECT_EQ(gtls_msg_parse_server_key_exchange(edge.data(), edge.size(), &l, &k), GTLS_OK);
  Bytes over = ske_body(3, 0x1d, Bytes(32, 1), 0x0403, Bytes(101, 1));
  EXPECT_EQ(gtls_msg_parse_server_key_exchange(over.data(), over.size(), &l, &k),
      GTLS_ERR_LIMIT);
}

TEST(ServerKeyExchange12, TheBuildersWriteWhatTheParserReads) {
  Bytes point(65, 4);
  Bytes sig(72, 0x30);
  GTLS_Buf params;
  gtls_buf_init(&params, nullptr, 4096);
  ASSERT_EQ(gtls_msg_build_ecdh_params(0x17, point.data(), point.size(), &params), GTLS_OK);
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 4096);
  ASSERT_EQ(gtls_msg_build_server_key_exchange(params.data, params.len, 0x0403, sig.data(),
                sig.size(), &b), GTLS_OK);
  Bytes m(b.data, b.data + b.len);
  EXPECT_EQ(m[0], GTLS_HS_SERVER_KEY_EXCHANGE);
  EXPECT_EQ(Bytes(m.begin() + 4, m.end()), ske_body(3, 0x17, point, 0x0403, sig));
  EXPECT_EQ(gtls_msg_build_ecdh_params(0x17, point.data(), 0, &params), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_msg_build_ecdh_params(0x17, point.data(), 256, &params), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_msg_build_server_key_exchange(params.data, params.len, 0x0403, sig.data(), 0,
                &b), GTLS_ERR_INVALID);
  gtls_buf_free(&params);
  gtls_buf_free(&b);
}

TEST(EmptyMessages12, ServerHelloDoneAndHelloRequestHaveNoBody) {
  EXPECT_EQ(gtls_msg_parse_server_hello_done(nullptr, 0), GTLS_OK);
  EXPECT_EQ(gtls_msg_parse_hello_request(nullptr, 0), GTLS_OK);
  unsigned char one = 0;
  EXPECT_EQ(gtls_msg_parse_server_hello_done(&one, 1), GTLS_ERR_CORRUPT);
  EXPECT_EQ(gtls_msg_parse_hello_request(&one, 1), GTLS_ERR_CORRUPT);
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 64);
  ASSERT_EQ(gtls_msg_build_server_hello_done(&b), GTLS_OK);
  ASSERT_EQ(gtls_msg_build_hello_request(&b), GTLS_OK);
  EXPECT_EQ(Bytes(b.data, b.data + b.len), (Bytes{14, 0, 0, 0, 0, 0, 0, 0}));
  gtls_buf_free(&b);
  EXPECT_EQ(gtls_msg_build_server_hello_done(nullptr), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_msg_build_hello_request(nullptr), GTLS_ERR_INVALID);
}

TEST(ClientKeyExchange12, ThePointRoundTripsAndAMalformedOneIsRefused) {
  Bytes point(97, 4);
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 4096);
  ASSERT_EQ(gtls_msg_build_client_key_exchange(point.data(), point.size(), &b), GTLS_OK);
  Bytes m(b.data, b.data + b.len);
  gtls_buf_free(&b);
  ASSERT_EQ(m.size(), 4u + 1u + 97u);
  EXPECT_EQ(m[0], GTLS_HS_CLIENT_KEY_EXCHANGE);
  EXPECT_EQ(m[3], 98);
  EXPECT_EQ(m[4], 97);
  const unsigned char * p = nullptr;
  size_t n = 0;
  ASSERT_EQ(gtls_msg_parse_client_key_exchange(m.data() + 4, m.size() - 4, &p, &n), GTLS_OK);
  EXPECT_EQ(Bytes(p, p + n), point);
  for (size_t cut = 0; cut + 4 < m.size(); cut++) {
    EXPECT_EQ(gtls_msg_parse_client_key_exchange(m.data() + 4, cut, &p, &n), GTLS_ERR_CORRUPT)
        << cut;
  }
  m.push_back(0);
  EXPECT_EQ(gtls_msg_parse_client_key_exchange(m.data() + 4, m.size() - 4, &p, &n),
      GTLS_ERR_CORRUPT);
  Bytes empty{0};
  EXPECT_EQ(gtls_msg_parse_client_key_exchange(empty.data(), 1, &p, &n), GTLS_ERR_CORRUPT);
  gtls_buf_init(&b, nullptr, 4096);
  EXPECT_EQ(gtls_msg_build_client_key_exchange(point.data(), 0, &b), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_msg_build_client_key_exchange(point.data(), 256, &b), GTLS_ERR_INVALID);
  gtls_buf_free(&b);
}

/* ------------------------------------------- what a TLS 1.2 server reads and builds */

namespace {

/** A ClientHello body: version 0x0303, a random of 0x21, no session id, these suites, compression and extensions. */
Bytes client_hello_body(const std::vector<unsigned> & suites, const Bytes & compression,
    const std::vector<Bytes> & exts) {
  Bytes b;
  put16(b, 0x0303);
  put(b, Bytes(32, 0x21));
  b.push_back(0);
  put16(b, suites.size() * 2);
  for (unsigned v : suites) put16(b, v);
  b.push_back(static_cast<unsigned char>(compression.size()));
  put(b, compression);
  put(b, ext_block(exts));
  return b;
}

GTLS_Result read12(const Bytes & body, GTLS_ClientHello12 * out) {
  GTLS_Limits l = limits();
  GTLS_ClientHello h;
  EXPECT_EQ(gtls_msg_parse_client_hello(body.data(), body.size(), &l, &h), GTLS_OK);
  return gtls_msg_parse_ch_tls12(&h, out);
}

}  // namespace

TEST(ClientHelloFor12, ASessionTicketIsReadAsTheOpaqueTicketItHolds) {
  GTLS_ClientHello12 t;
  Bytes body = client_hello_body({0xc02b}, Bytes{0}, {ext(GTLS_EXT_SESSION_TICKET, Bytes())});
  ASSERT_EQ(read12(body, &t), GTLS_OK);
  EXPECT_EQ(t.session_ticket, 1);
  EXPECT_EQ(t.ticket_len, 0u) << "empty: the client asks for a ticket";
  const Bytes ticket(300, 0x3c);
  body = client_hello_body({0xc02b}, Bytes{0}, {ext(GTLS_EXT_SESSION_TICKET, ticket)});
  ASSERT_EQ(read12(body, &t), GTLS_OK);
  EXPECT_EQ(t.session_ticket, 1);
  EXPECT_EQ(Bytes(t.ticket, t.ticket + t.ticket_len), ticket);
  body = client_hello_body({0xc02b}, Bytes{0}, {});
  ASSERT_EQ(read12(body, &t), GTLS_OK);
  EXPECT_EQ(t.session_ticket, 0);
  EXPECT_EQ(t.ticket_len, 0u);
}

TEST(ClientHelloFor12, ReadsCompressionTheScsvAndTheThreeExtensions) {
  GTLS_ClientHello12 t;
  Bytes body = client_hello_body({0xc02b, 0x00ff}, Bytes{1, 0},
      {ext(GTLS_EXT_EXTENDED_MASTER_SECRET, Bytes()), ext(GTLS_EXT_RENEGOTIATION_INFO, Bytes{0}),
          ext(GTLS_EXT_EC_POINT_FORMATS, Bytes{2, 1, 0})});
  ASSERT_EQ(read12(body, &t), GTLS_OK);
  EXPECT_EQ(t.null_compression, 1);
  EXPECT_EQ(t.renegotiation_scsv, 1);
  EXPECT_EQ(t.ems, 1);
  EXPECT_EQ(t.renegotiation, 1);
  EXPECT_EQ(t.renegotiation_len, 0u);
  EXPECT_EQ(t.point_formats, 1);
  EXPECT_EQ(t.point_uncompressed, 1);
}

TEST(ClientHelloFor12, WhatIsAbsentIsReportedAbsentAndNotRefused) {
  GTLS_ClientHello12 t;
  Bytes body = client_hello_body({0xc02b, 0x5600}, Bytes{1}, {});
  ASSERT_EQ(read12(body, &t), GTLS_OK);
  EXPECT_EQ(t.null_compression, 0);
  EXPECT_EQ(t.renegotiation_scsv, 0) << "the fallback SCSV is not the renegotiation one";
  EXPECT_EQ(t.ems, 0);
  EXPECT_EQ(t.renegotiation, 0);
  EXPECT_EQ(t.point_formats, 0);
  /* A renegotiated_connection that is not empty, and point formats without
   * uncompressed, are read; refusing them is the server's to say. */
  body = client_hello_body({0xc02b}, Bytes{0},
      {ext(GTLS_EXT_RENEGOTIATION_INFO, Bytes{2, 7, 7}), ext(GTLS_EXT_EC_POINT_FORMATS, Bytes{1, 1})});
  ASSERT_EQ(read12(body, &t), GTLS_OK);
  EXPECT_EQ(t.renegotiation, 1);
  EXPECT_EQ(t.renegotiation_len, 2u);
  EXPECT_EQ(t.point_formats, 1);
  EXPECT_EQ(t.point_uncompressed, 0);
}

TEST(ClientHelloFor12, AMalformedExtensionIsADecodeErrorAndWritesNothing) {
  for (const Bytes & bad : {ext(GTLS_EXT_EXTENDED_MASTER_SECRET, Bytes{0}),
           ext(GTLS_EXT_RENEGOTIATION_INFO, Bytes()), ext(GTLS_EXT_RENEGOTIATION_INFO, Bytes{1}),
           ext(GTLS_EXT_RENEGOTIATION_INFO, Bytes{0, 0}), ext(GTLS_EXT_EC_POINT_FORMATS, Bytes{0}),
           ext(GTLS_EXT_EC_POINT_FORMATS, Bytes{2, 0}), ext(GTLS_EXT_EC_POINT_FORMATS, Bytes())}) {
    GTLS_ClientHello12 t;
    std::memset(&t, 0x5a, sizeof t);
    Bytes body = client_hello_body({0xc02b}, Bytes{0}, {bad});
    EXPECT_EQ(read12(body, &t), GTLS_ERR_CORRUPT) << to_hex(bad);
    EXPECT_EQ(t.ems, 0x5a5a5a5a) << "written only on success";
  }
}

TEST(RenegotiationInfo, TheConnectionIsAOneByteVectorWithNothingAfterIt) {
  size_t n = 99;
  Bytes ok{3, 1, 2, 3};
  ASSERT_EQ(gtls_msg_parse_renegotiation_info(ok.data(), ok.size(), &n), GTLS_OK);
  EXPECT_EQ(n, 3u);
  Bytes empty{0};
  ASSERT_EQ(gtls_msg_parse_renegotiation_info(empty.data(), empty.size(), &n), GTLS_OK);
  EXPECT_EQ(n, 0u);
  for (const Bytes & bad : {Bytes(), Bytes{1}, Bytes{0, 0}, Bytes{2, 1}}) {
    n = 99;
    EXPECT_EQ(gtls_msg_parse_renegotiation_info(bad.data(), bad.size(), &n), GTLS_ERR_CORRUPT)
        << to_hex(bad);
    EXPECT_EQ(n, 99u);
  }
}

TEST(ServerHello12Builder, TheMinimalHelloCarriesRenegotiationInfoAndEmsAndParsesBack) {
  GTLS_ServerHello12Params p;
  std::memset(&p, 0, sizeof p);
  for (int i = 0; i < 32; i++) p.random[i] = static_cast<unsigned char>(0x60 + i);
  p.suite = 0xc02f;
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 4096);
  ASSERT_EQ(gtls_msg_build_server_hello12(&p, &b), GTLS_OK);
  Bytes m(b.data, b.data + b.len);
  gtls_buf_free(&b);
  /* type, length; version; random; empty session id; suite; null compression;
   * extensions: renegotiation_info {0}, extended_master_secret {}. */
  Bytes want{GTLS_HS_SERVER_HELLO, 0, 0, 0x31, 3, 3};
  put(want, Bytes(p.random, p.random + 32));
  put(want, Bytes{0, 0xc0, 0x2f, 0, 0, 9, 0xff, 0x01, 0, 1, 0, 0, 23, 0, 0});
  EXPECT_EQ(to_hex(m), to_hex(want));
  GTLS_Limits l = limits();
  GTLS_ServerHello sh;
  ASSERT_EQ(gtls_msg_parse_server_hello(m.data() + 4, m.size() - 4, &l, &sh), GTLS_OK);
  EXPECT_FALSE(sh.is_hrr);
  EXPECT_EQ(sh.legacy_version, 0x0303u);
  EXPECT_EQ(sh.session_id_len, 0u);
  EXPECT_EQ(sh.suite, 0xc02fu);
  EXPECT_EQ(sh.compression, 0u);
  EXPECT_EQ(sh.flags, GTLS_SH_FLAG_EMS | GTLS_SH_FLAG_RENEGOTIATION);
  EXPECT_EQ(gtls_msg_downgrade_sentinel(sh.random), 0);
}

TEST(ServerHello12Builder, PointFormatsAlpnServerNameAndSessionTicketWhenAsked) {
  GTLS_ServerHello12Params p;
  std::memset(&p, 0, sizeof p);
  Bytes sid(32, 0x44);
  const unsigned char h2[] = {'h', '2'};
  p.suite = 0xcca9;
  p.session_id = sid.data();
  p.session_id_len = sid.size();
  p.point_formats = 1;
  p.alpn = h2;
  p.alpn_len = 2;
  p.ack_server_name = 1;
  p.ack_session_ticket = 1;
  p.ack_status_request = 1;
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 4096);
  ASSERT_EQ(gtls_msg_build_server_hello12(&p, &b), GTLS_OK);
  GTLS_Limits lim = limits();
  GTLS_ServerHello sh;
  ASSERT_EQ(gtls_msg_parse_server_hello(b.data + 4, b.len - 4, &lim, &sh), GTLS_OK);
  EXPECT_EQ(sh.flags, GTLS_SH_FLAGS_TLS12);
  EXPECT_EQ(Bytes(sh.session_id, sh.session_id + sh.session_id_len), sid);
  EXPECT_EQ(Bytes(sh.point_formats, sh.point_formats + sh.point_formats_len), (Bytes{1, 0}));
  const unsigned char * name = nullptr;
  size_t name_len = 0;
  ASSERT_EQ(gtls_msg_parse_alpn_answer(sh.alpn, sh.alpn_len, &name, &name_len), GTLS_OK);
  EXPECT_EQ(Bytes(name, name + name_len), (Bytes{'h', '2'}));
  EXPECT_EQ(sh.server_name_len, 0u);
  EXPECT_EQ(sh.session_ticket_len, 0u) << "an empty acknowledgement";
  EXPECT_EQ(gtls_msg_parse_sh_status_request(sh.status_request, sh.status_request_len), GTLS_OK);
  EXPECT_EQ(sh.ems_len, 0u);
  EXPECT_EQ(Bytes(sh.renegotiation, sh.renegotiation + sh.renegotiation_len), (Bytes{0}));
  /* Cut anywhere, it never parses, except where the extension block begins
   * (a ServerHello with no extensions is well formed). */
  const size_t prefix = 2 + 32 + 1 + sid.size() + 2 + 1;
  for (size_t cut = 0; cut + 4 < b.len; cut++) {
    if (cut == prefix) continue;
    EXPECT_NE(gtls_msg_parse_server_hello(b.data + 4, cut, &lim, &sh), GTLS_OK) << cut;
  }
  gtls_buf_free(&b);
}

TEST(ServerHello12Builder, OnlyTheAcknowledgementsAskedForAreWritten) {
  for (int sni = 0; sni < 2; sni++) {
    for (int ticket = 0; ticket < 2; ticket++) {
      GTLS_ServerHello12Params p;
      std::memset(&p, 0, sizeof p);
      p.suite = 0xc02f;
      p.ack_server_name = sni;
      p.ack_session_ticket = ticket;
      GTLS_Buf b;
      gtls_buf_init(&b, nullptr, 4096);
      ASSERT_EQ(gtls_msg_build_server_hello12(&p, &b), GTLS_OK);
      GTLS_Limits lim = limits();
      GTLS_ServerHello sh;
      ASSERT_EQ(gtls_msg_parse_server_hello(b.data + 4, b.len - 4, &lim, &sh), GTLS_OK);
      EXPECT_EQ((sh.flags & GTLS_SH_FLAG_SERVER_NAME) != 0, sni != 0);
      EXPECT_EQ((sh.flags & GTLS_SH_FLAG_SESSION_TICKET) != 0, ticket != 0);
      gtls_buf_free(&b);
    }
  }
}

TEST(ServerHello12Builder, BadParametersAreInvalid) {
  GTLS_ServerHello12Params p;
  std::memset(&p, 0, sizeof p);
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 4096);
  EXPECT_EQ(gtls_msg_build_server_hello12(nullptr, &b), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_msg_build_server_hello12(&p, nullptr), GTLS_ERR_INVALID);
  p.session_id_len = 1;
  EXPECT_EQ(gtls_msg_build_server_hello12(&p, &b), GTLS_ERR_INVALID) << "a length with no id";
  Bytes sid(33, 1);
  p.session_id = sid.data();
  p.session_id_len = 33;
  EXPECT_EQ(gtls_msg_build_server_hello12(&p, &b), GTLS_ERR_INVALID) << "over 32";
  p.session_id_len = 0;
  p.alpn_len = 2;
  EXPECT_EQ(gtls_msg_build_server_hello12(&p, &b), GTLS_ERR_INVALID) << "a length with no name";
  Bytes longname(256, 'a');
  p.alpn = longname.data();
  p.alpn_len = 256;
  EXPECT_EQ(gtls_msg_build_server_hello12(&p, &b), GTLS_ERR_INVALID) << "over 255";
  EXPECT_EQ(b.len, 0u) << "nothing written";
  gtls_buf_free(&b);
}

/* ------------------------------------------------- certificate status (RFC 6066 section 8) */

namespace {

GTLS_Ext as_ext(unsigned type, const Bytes & b) {
  GTLS_Ext e;
  e.type = static_cast<uint16_t>(type);
  e.data = b.data();
  e.len = b.size();
  return e;
}

/** A status_request body: type ocsp, the responders, the request extensions. */
Bytes status_request_body(const std::vector<Bytes> & responders, const Bytes & exts, unsigned type = 1) {
  Bytes list;
  for (const Bytes & r : responders) {
    put16(list, r.size());
    put(list, r);
  }
  Bytes b{static_cast<unsigned char>(type)};
  put16(b, list.size());
  put(b, list);
  put16(b, exts.size());
  put(b, exts);
  return b;
}

/** A CertificateStatus body: a status type and a u24 response. */
Bytes certificate_status_body(const Bytes & response, unsigned type = 1) {
  Bytes b{static_cast<unsigned char>(type)};
  put24(b, response.size());
  put(b, response);
  return b;
}

Bytes pattern(size_t n, unsigned seed) {
  Bytes out(n);
  for (size_t i = 0; i < n; i++) out[i] = static_cast<unsigned char>(seed * 31u + i * 7u);
  return out;
}

Bytes built(GTLS_Result want, const std::function<GTLS_Result(GTLS_Buf *)> & f) {
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1u << 20);
  EXPECT_EQ(f(&b), want);
  Bytes out(b.data, b.data + b.len);
  gtls_buf_free(&b);
  return out;
}

/* A request_extensions value: SEQUENCE { Extension { nonce OID, OCTET STRING } }. */
const Bytes kNonceExt{0x30, 0x11, 0x30, 0x0f, 0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01,
    0x02, 0x04, 0x02, 0x04, 0x00};

}  // namespace

TEST(StatusRequest, TheClientsRequestIsOcspWithNoRespondersAndNoExtensionsAndParsesBack) {
  Bytes b = built(GTLS_OK, [](GTLS_Buf * o) { return gtls_msg_build_status_request(nullptr, 0, nullptr, 0, o); });
  EXPECT_EQ(b, (Bytes{1, 0, 0, 0, 0}));
  GTLS_Ext e = as_ext(GTLS_EXT_STATUS_REQUEST, b);
  GTLS_StatusRequest sr;
  ASSERT_EQ(gtls_msg_parse_ch_status_request(&e, &sr), GTLS_OK);
  EXPECT_EQ(sr.status_type, GTLS_STATUS_TYPE_OCSP);
  EXPECT_TRUE(sr.ocsp);
  EXPECT_EQ(sr.responder_count, 0u);
  EXPECT_EQ(sr.request_extensions_len, 0u);
}

TEST(StatusRequest, RespondersAndRequestExtensionsRoundTrip) {
  const Bytes r1{0xa1, 0x02, 0x30, 0x00}, r2(300, 0x55);
  GTLS_Name names[2] = {{r1.data(), r1.size()}, {r2.data(), r2.size()}};
  Bytes b = built(GTLS_OK, [&](GTLS_Buf * o) {
    return gtls_msg_build_status_request(names, 2, kNonceExt.data(), kNonceExt.size(), o);
  });
  EXPECT_EQ(b, status_request_body({r1, r2}, kNonceExt));
  GTLS_Ext e = as_ext(GTLS_EXT_STATUS_REQUEST, b);
  GTLS_StatusRequest sr;
  ASSERT_EQ(gtls_msg_parse_ch_status_request(&e, &sr), GTLS_OK);
  ASSERT_TRUE(sr.ocsp);
  ASSERT_EQ(sr.responder_count, 2u);
  EXPECT_EQ(Bytes(sr.responders[0].p, sr.responders[0].p + sr.responders[0].len), r1);
  EXPECT_EQ(Bytes(sr.responders[1].p, sr.responders[1].p + sr.responders[1].len), r2);
  EXPECT_EQ(Bytes(sr.request_extensions, sr.request_extensions + sr.request_extensions_len), kNonceExt);
  /* Every truncation is refused, and so is a byte after the end. */
  for (size_t n = 0; n < b.size(); n++) {
    GTLS_Ext cut = as_ext(GTLS_EXT_STATUS_REQUEST, Bytes(b.begin(), b.begin() + n));
    Bytes keep(b.begin(), b.begin() + n);
    cut.data = keep.data();
    EXPECT_EQ(gtls_msg_parse_ch_status_request(&cut, &sr), GTLS_ERR_CORRUPT) << n;
  }
  b.push_back(0);
  e = as_ext(GTLS_EXT_STATUS_REQUEST, b);
  EXPECT_EQ(gtls_msg_parse_ch_status_request(&e, &sr), GTLS_ERR_CORRUPT);
}

TEST(StatusRequest, AnUnknownStatusTypeIsNotOcspAndNotAnError) {
  for (const Bytes & b : {Bytes{2}, Bytes{2, 0xde, 0xad}, status_request_body({Bytes()}, Bytes{1}, 2)}) {
    GTLS_Ext e = as_ext(GTLS_EXT_STATUS_REQUEST, b);
    GTLS_StatusRequest sr;
    std::memset(&sr, 0x5a, sizeof sr);
    ASSERT_EQ(gtls_msg_parse_ch_status_request(&e, &sr), GTLS_OK);
    EXPECT_EQ(sr.status_type, 2u);
    EXPECT_FALSE(sr.ocsp) << "the server treats the extension as absent";
    EXPECT_EQ(sr.responder_count, 0u);
    EXPECT_EQ(sr.request_extensions_len, 0u);
  }
  Bytes none;
  GTLS_Ext e = as_ext(GTLS_EXT_STATUS_REQUEST, none);
  GTLS_StatusRequest sr;
  EXPECT_EQ(gtls_msg_parse_ch_status_request(&e, &sr), GTLS_ERR_CORRUPT) << "no status_type at all";
}

TEST(StatusRequest, TheResponderListIsALimitPastItsCap) {
  std::vector<Bytes> at_cap(GTLS_CH_STATUS_RESPONDERS_MAX, Bytes{0xa2, 0x00});
  Bytes ok = status_request_body(at_cap, Bytes());
  GTLS_Ext e = as_ext(GTLS_EXT_STATUS_REQUEST, ok);
  GTLS_StatusRequest sr;
  ASSERT_EQ(gtls_msg_parse_ch_status_request(&e, &sr), GTLS_OK);
  EXPECT_EQ(sr.responder_count, GTLS_CH_STATUS_RESPONDERS_MAX);
  std::vector<Bytes> past = at_cap;
  past.push_back(Bytes{0xa2, 0x00});
  Bytes over = status_request_body(past, Bytes());
  e = as_ext(GTLS_EXT_STATUS_REQUEST, over);
  EXPECT_EQ(gtls_msg_parse_ch_status_request(&e, &sr), GTLS_ERR_LIMIT);
  /* Past the cap the rest is still read: LIMIT only for an extension that
   * is well formed, CORRUPT for one that is not. */
  std::vector<Bytes> bad = past;
  bad.push_back(Bytes());
  Bytes bad_id = status_request_body(bad, Bytes());
  e = as_ext(GTLS_EXT_STATUS_REQUEST, bad_id);
  EXPECT_EQ(gtls_msg_parse_ch_status_request(&e, &sr), GTLS_ERR_CORRUPT) << "an empty id after the cap";
  Bytes bad_exts = status_request_body(past, Bytes{0x04, 0x00});
  e = as_ext(GTLS_EXT_STATUS_REQUEST, bad_exts);
  EXPECT_EQ(gtls_msg_parse_ch_status_request(&e, &sr), GTLS_ERR_CORRUPT) << "request_extensions not a SEQUENCE";
  /* The builder will not write what the parser will not read. */
  std::vector<GTLS_Name> names(GTLS_CH_STATUS_RESPONDERS_MAX + 1, GTLS_Name{past[0].data(), past[0].size()});
  built(GTLS_ERR_LIMIT, [&](GTLS_Buf * o) {
    return gtls_msg_build_status_request(names.data(), names.size(), nullptr, 0, o);
  });
  built(GTLS_OK, [&](GTLS_Buf * o) {
    return gtls_msg_build_status_request(names.data(), names.size() - 1, nullptr, 0, o);
  });
}

TEST(StatusRequest, AnEmptyResponderIdIsCorrupt) {
  Bytes b = status_request_body({Bytes{0xa1, 0x00}, Bytes()}, Bytes());
  GTLS_Ext e = as_ext(GTLS_EXT_STATUS_REQUEST, b);
  GTLS_StatusRequest sr;
  EXPECT_EQ(gtls_msg_parse_ch_status_request(&e, &sr), GTLS_ERR_CORRUPT);
  const Bytes empty;
  GTLS_Name name = {empty.data(), 0};
  built(GTLS_ERR_INVALID, [&](GTLS_Buf * o) { return gtls_msg_build_status_request(&name, 1, nullptr, 0, o); });
}

TEST(StatusRequest, RequestExtensionsAreOneDerSequenceOrNothing) {
  const std::vector<Bytes> bad = {
      Bytes{0x31, 0x00},                 /* a SET */
      Bytes{0x30},                       /* no length */
      Bytes{0x30, 0x01},                 /* a length past the end */
      Bytes{0x30, 0x01, 0x00, 0x00},     /* a byte after the SEQUENCE */
      Bytes{0x30, 0x00},                 /* empty: RFC 6066 section 8 says none with a zero-length field */
      Bytes{0x30, 0x81, 0x01, 0x00},     /* a long form the short one could say */
      Bytes{0x30, 0x80, 0x00, 0x00},     /* indefinite: BER, not DER */
      Bytes{0x04, 0x00},                 /* an OCTET STRING */
  };
  /* The two-byte length form: a length under 256 needed no more than one. */
  auto two_byte = [](unsigned n, size_t content) {
    Bytes x{0x30, 0x82, static_cast<unsigned char>(n >> 8), static_cast<unsigned char>(n & 255)};
    x.insert(x.end(), content, 0x00);
    return x;
  };
  std::vector<Bytes> refused = bad;
  refused.push_back(two_byte(5, 5));
  refused.push_back(two_byte(0xff, 0xff));
  refused.push_back(two_byte(0x100, 0xff)); /* a length past the end */
  GTLS_StatusRequest sr;
  for (const Bytes & x : refused) {
    SCOPED_TRACE(to_hex(Bytes(x.begin(), x.begin() + std::min<size_t>(x.size(), 8))));
    Bytes b = status_request_body({}, x);
    GTLS_Ext e = as_ext(GTLS_EXT_STATUS_REQUEST, b);
    EXPECT_EQ(gtls_msg_parse_ch_status_request(&e, &sr), GTLS_ERR_CORRUPT);
    built(GTLS_ERR_INVALID, [&](GTLS_Buf * o) { return gtls_msg_build_status_request(nullptr, 0, x.data(), x.size(), o); });
  }
  Bytes long_form{0x30, 0x81, 0x80};
  long_form.insert(long_form.end(), 0x80, 0x00);
  for (const Bytes & x : {Bytes{0x30, 0x01, 0x00}, kNonceExt, long_form, two_byte(0x100, 0x100)}) {
    SCOPED_TRACE(x.size());
    Bytes b = status_request_body({}, x);
    GTLS_Ext e = as_ext(GTLS_EXT_STATUS_REQUEST, b);
    ASSERT_EQ(gtls_msg_parse_ch_status_request(&e, &sr), GTLS_OK);
    EXPECT_EQ(sr.request_extensions_len, x.size());
    Bytes back = built(GTLS_OK, [&](GTLS_Buf * o) { return gtls_msg_build_status_request(nullptr, 0, x.data(), x.size(), o); });
    EXPECT_EQ(back, b);
  }
}

TEST(StatusRequest, TheBuilderChecksItsArguments) {
  const Bytes one{1};
  built(GTLS_ERR_INVALID, [&](GTLS_Buf * o) { return gtls_msg_build_status_request(nullptr, 1, nullptr, 0, o); });
  built(GTLS_ERR_INVALID, [&](GTLS_Buf * o) { return gtls_msg_build_status_request(nullptr, 0, nullptr, 1, o); });
  EXPECT_EQ(gtls_msg_build_status_request(nullptr, 0, nullptr, 0, nullptr), GTLS_ERR_INVALID);
  Bytes huge(0x10000, 0);
  built(GTLS_ERR_LIMIT, [&](GTLS_Buf * o) { return gtls_msg_build_status_request(nullptr, 0, huge.data(), huge.size(), o); });
}

TEST(ServerHelloStatusRequest, IsEmptyAndABodyIsCorrupt) {
  EXPECT_EQ(gtls_msg_parse_sh_status_request(nullptr, 0), GTLS_OK);
  const unsigned char one[1] = {0};
  EXPECT_EQ(gtls_msg_parse_sh_status_request(one, 1), GTLS_ERR_CORRUPT);
  /* A 1.2 ServerHello that carries one reports it, with its body. */
  GTLS_Limits l = limits();
  Bytes body = server_hello_body({ext(GTLS_EXT_STATUS_REQUEST, Bytes{0})}, true, 0xc02b);
  GTLS_ServerHello sh;
  ASSERT_EQ(gtls_msg_parse_server_hello(body.data(), body.size(), &l, &sh), GTLS_OK);
  EXPECT_EQ(sh.flags, GTLS_SH_FLAG_STATUS_REQUEST);
  EXPECT_EQ(gtls_msg_parse_sh_status_request(sh.status_request, sh.status_request_len), GTLS_ERR_CORRUPT);
}

TEST(CertificateStatus, TheMessageRoundTrips) {
  const Bytes resp = pattern(1000, 3);
  Bytes m = built(GTLS_OK, [&](GTLS_Buf * o) { return gtls_msg_build_certificate_status(resp.data(), resp.size(), o); });
  Bytes want{GTLS_HS_CERTIFICATE_STATUS};
  put24(want, 4 + resp.size());
  put(want, certificate_status_body(resp));
  EXPECT_EQ(m, want);
  GTLS_Limits l = limits();
  const unsigned char * r = nullptr;
  size_t n = 0;
  ASSERT_EQ(gtls_msg_parse_certificate_status(m.data() + 4, m.size() - 4, &l, &r, &n), GTLS_OK);
  EXPECT_EQ(Bytes(r, r + n), resp);
  EXPECT_EQ(r, m.data() + 8) << "a view, not a copy";
  for (size_t cut = 0; cut + 4 < m.size(); cut++) {
    EXPECT_EQ(gtls_msg_parse_certificate_status(m.data() + 4, cut, &l, &r, &n), GTLS_ERR_CORRUPT) << cut;
  }
  m.push_back(0);
  EXPECT_EQ(gtls_msg_parse_certificate_status(m.data() + 4, m.size() - 4, &l, &r, &n), GTLS_ERR_CORRUPT)
      << "a trailing byte";
}

TEST(CertificateStatus, AnEmptyResponseIsCorrupt) {
  GTLS_Limits l = limits();
  Bytes b = certificate_status_body(Bytes());
  const unsigned char * r = nullptr;
  size_t n = 0;
  EXPECT_EQ(gtls_msg_parse_certificate_status(b.data(), b.size(), &l, &r, &n), GTLS_ERR_CORRUPT);
  const Bytes empty;
  built(GTLS_ERR_INVALID, [&](GTLS_Buf * o) { return gtls_msg_build_certificate_status(empty.data(), 0, o); });
  built(GTLS_ERR_INVALID, [&](GTLS_Buf * o) { return gtls_msg_build_certificate_status(nullptr, 1, o); });
  EXPECT_EQ(gtls_msg_build_certificate_status(b.data(), 1, nullptr), GTLS_ERR_INVALID);
}

TEST(CertificateStatus, AResponseOverTheCapIsALimitAtItsEdge) {
  GTLS_Limits l = limits();
  EXPECT_EQ(l.max_status_response_bytes, 16384u);
  const unsigned char * r = nullptr;
  size_t n = 0;
  Bytes edge = certificate_status_body(Bytes(16384, 1));
  EXPECT_EQ(gtls_msg_parse_certificate_status(edge.data(), edge.size(), &l, &r, &n), GTLS_OK);
  Bytes over = certificate_status_body(Bytes(16385, 1));
  EXPECT_EQ(gtls_msg_parse_certificate_status(over.data(), over.size(), &l, &r, &n), GTLS_ERR_LIMIT);
  l.max_status_response_bytes = 10;
  Bytes ten = certificate_status_body(Bytes(10, 1));
  EXPECT_EQ(gtls_msg_parse_certificate_status(ten.data(), ten.size(), &l, &r, &n), GTLS_OK);
  Bytes eleven = certificate_status_body(Bytes(11, 1));
  EXPECT_EQ(gtls_msg_parse_certificate_status(eleven.data(), eleven.size(), &l, &r, &n), GTLS_ERR_LIMIT);
  /* The cap is checked before the bytes are looked for: a length alone past it is enough. */
  Bytes claim{1, 0, 0, 11};
  EXPECT_EQ(gtls_msg_parse_certificate_status(claim.data(), claim.size(), &l, &r, &n), GTLS_ERR_LIMIT);
}

/* The builder's edge is the message's own 24-bit length, which holds the
 * status type and the response's 3-byte length as well: 2^24-1 less 4. */
TEST(CertificateStatus, TheBuilderStopsWhereTheMessageLengthDoes) {
  EXPECT_EQ(GTLS_STATUS_RESPONSE_MAX, 0xfffffbu);
  Bytes huge(GTLS_STATUS_RESPONSE_MAX + 1u, 0x42);
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1u << 25);
  EXPECT_EQ(gtls_msg_build_certificate_status(huge.data(), huge.size(), &b), GTLS_ERR_LIMIT);
  EXPECT_EQ(b.len, 0u) << "refused before anything is written";
  EXPECT_EQ(gtls_msg_build_certificate_status(huge.data(), GTLS_STATUS_RESPONSE_MAX, &b), GTLS_OK);
  ASSERT_EQ(b.len, 4u + 0xffffffu);
  EXPECT_EQ(b.data[0], GTLS_HS_CERTIFICATE_STATUS);
  EXPECT_EQ(b.data[1], 0xff);
  EXPECT_EQ(b.data[2], 0xff);
  EXPECT_EQ(b.data[3], 0xff);
  gtls_buf_free(&b);
}

TEST(CertificateStatus, AStatusTypeOtherThanOcspIsCorrupt) {
  GTLS_Limits l = limits();
  const unsigned char * r = nullptr;
  size_t n = 0;
  for (unsigned t : {0u, 2u, 255u}) {
    Bytes b = certificate_status_body(Bytes{0x30, 0x00}, t);
    EXPECT_EQ(gtls_msg_parse_certificate_status(b.data(), b.size(), &l, &r, &n), GTLS_ERR_CORRUPT) << t;
  }
}

/* --------------------------------------------- TLS 1.3 CertificateEntry status_request */

TEST(CertificateStaples, EachEntryReportsItsOwnStaple) {
  const Bytes c0(40, 1), c1(50, 2), c2(60, 3);
  const Bytes s0 = pattern(300, 7), s2 = pattern(17, 9);
  const unsigned char * der[3] = {c0.data(), c1.data(), c2.data()};
  const size_t dl[3] = {c0.size(), c1.size(), c2.size()};
  const unsigned char * st[3] = {s0.data(), nullptr, s2.data()};
  const size_t sl[3] = {s0.size(), 0, s2.size()};
  Bytes m = built(GTLS_OK, [&](GTLS_Buf * o) {
    return gtls_msg_build_certificate_staples(nullptr, 0, der, dl, st, sl, 3, o);
  });
  /* Entry 0 is the certificate, then an extension block holding exactly the status_request. */
  Bytes entry0;
  put24(entry0, c0.size());
  put(entry0, c0);
  put(entry0, ext_block({ext(GTLS_EXT_STATUS_REQUEST, certificate_status_body(s0))}));
  EXPECT_EQ(Bytes(m.begin() + 8, m.begin() + 8 + entry0.size()), entry0);
  GTLS_Limits l = limits();
  GTLS_CertificateMsg c;
  ASSERT_EQ(gtls_msg_parse_certificate(m.data() + 4, m.size() - 4, &l, &c), GTLS_OK);
  ASSERT_EQ(c.count, 3u);
  EXPECT_EQ(c.staple_count, 2u);
  EXPECT_TRUE(c.has_entry_extensions);
  EXPECT_EQ(Bytes(c.staple[0], c.staple[0] + c.staple_len[0]), s0);
  EXPECT_EQ(c.staple[1], nullptr);
  EXPECT_EQ(c.staple_len[1], 0u);
  EXPECT_EQ(Bytes(c.staple[2], c.staple[2] + c.staple_len[2]), s2);
  EXPECT_EQ(Bytes(c.der[2], c.der[2] + c.der_len[2]), c2);
  /* No staples is the plain builder's message, byte for byte. */
  Bytes plain = built(GTLS_OK, [&](GTLS_Buf * o) { return gtls_msg_build_certificate_ctx(nullptr, 0, der, dl, 3, o); });
  Bytes none = built(GTLS_OK, [&](GTLS_Buf * o) {
    return gtls_msg_build_certificate_staples(nullptr, 0, der, dl, nullptr, nullptr, 3, o);
  });
  EXPECT_EQ(plain, none);
  for (size_t cut = 0; cut + 4 < m.size(); cut++) {
    EXPECT_NE(gtls_msg_parse_certificate(m.data() + 4, cut, &l, &c), GTLS_OK) << cut;
  }
}

TEST(CertificateStaples, StaplesPastTheirCapAreALimitAtItsEdge) {
  const Bytes c(40, 1), s{0x30, 0x00};
  const unsigned char * der[3] = {c.data(), c.data(), c.data()};
  const size_t dl[3] = {c.size(), c.size(), c.size()};
  const unsigned char * st[3] = {s.data(), s.data(), s.data()};
  size_t sl[3] = {s.size(), s.size(), s.size()};
  Bytes m = built(GTLS_OK, [&](GTLS_Buf * o) {
    return gtls_msg_build_certificate_staples(nullptr, 0, der, dl, st, sl, 3, o);
  });
  GTLS_Limits l = limits();
  GTLS_CertificateMsg cm;
  l.max_status_responses = 3;
  EXPECT_EQ(gtls_msg_parse_certificate(m.data() + 4, m.size() - 4, &l, &cm), GTLS_OK);
  l.max_status_responses = 2;
  EXPECT_EQ(gtls_msg_parse_certificate(m.data() + 4, m.size() - 4, &l, &cm), GTLS_ERR_LIMIT);
  /* 0, as gtls_limits_default leaves it, is max_certificates (a staple per
   * entry), never a cap of none. */
  l.max_status_responses = 0;
  l.max_certificates = 3;
  EXPECT_EQ(gtls_msg_parse_certificate(m.data() + 4, m.size() - 4, &l, &cm), GTLS_OK);
  l.max_status_responses = 2;
  /* Unstapled entries do not count. */
  st[1] = nullptr;
  sl[1] = 0;
  m = built(GTLS_OK, [&](GTLS_Buf * o) { return gtls_msg_build_certificate_staples(nullptr, 0, der, dl, st, sl, 3, o); });
  EXPECT_EQ(gtls_msg_parse_certificate(m.data() + 4, m.size() - 4, &l, &cm), GTLS_OK);
}

TEST(CertificateStaples, AStapleIsACertificateStatusWithItsRefusals) {
  GTLS_Limits l = limits();
  GTLS_CertificateMsg c;
  struct Case {
    const char * what;
    Bytes body;
    GTLS_Result want;
  } cases[] = {
      {"an empty response", certificate_status_body(Bytes()), GTLS_ERR_CORRUPT},
      {"status type 2", certificate_status_body(Bytes{0x30, 0x00}, 2), GTLS_ERR_CORRUPT},
      {"a byte after the response", [] { Bytes b = certificate_status_body(Bytes{0x30, 0x00}); b.push_back(0); return b; }(),
       GTLS_ERR_CORRUPT},
      {"a response over the cap", certificate_status_body(Bytes(16385, 1)), GTLS_ERR_LIMIT},
      {"an empty extension", Bytes(), GTLS_ERR_CORRUPT},
  };
  for (const Case & k : cases) {
    Bytes body = certificate_body({Bytes(4, 1)}, ext_block({ext(GTLS_EXT_STATUS_REQUEST, k.body)}));
    EXPECT_EQ(gtls_msg_parse_certificate(body.data(), body.size(), &l, &c), k.want) << k.what;
  }
}

TEST(CertificateStaples, AnEntryExtensionNotAllowedThereOrRepeatedIsIllegal) {
  GTLS_Limits l = limits();
  GTLS_CertificateMsg c;
  const Bytes staple = certificate_status_body(Bytes{0x30, 0x00});
  for (unsigned type : {static_cast<unsigned>(GTLS_EXT_KEY_SHARE), static_cast<unsigned>(GTLS_EXT_SERVER_NAME),
           static_cast<unsigned>(GTLS_EXT_SIGNATURE_ALGORITHMS), static_cast<unsigned>(GTLS_EXT_EARLY_DATA),
           static_cast<unsigned>(GTLS_EXT_CERTIFICATE_AUTHORITIES), static_cast<unsigned>(GTLS_EXT_RENEGOTIATION_INFO)}) {
    Bytes body = certificate_body({Bytes(4, 1)}, ext_block({ext(type, Bytes())}));
    EXPECT_EQ(gtls_msg_parse_certificate(body.data(), body.size(), &l, &c), GTLS_ERR_PROTOCOL) << type;
  }
  Bytes twice = certificate_body({Bytes(4, 1)},
      ext_block({ext(GTLS_EXT_STATUS_REQUEST, staple), ext(GTLS_EXT_STATUS_REQUEST, staple)}));
  EXPECT_EQ(gtls_msg_parse_certificate(twice.data(), twice.size(), &l, &c), GTLS_ERR_PROTOCOL);
  Bytes sct_twice = certificate_body({Bytes(4, 1)},
      ext_block({ext(GTLS_EXT_SIGNED_CERTIFICATE_TIMESTAMP, Bytes()), ext(GTLS_EXT_SIGNED_CERTIFICATE_TIMESTAMP, Bytes())}));
  EXPECT_EQ(gtls_msg_parse_certificate(sct_twice.data(), sct_twice.size(), &l, &c), GTLS_ERR_PROTOCOL);
  /* status_request_v2 is not named here: it is the caller's unsupported_extension, not illegal. */
  Bytes v2 = certificate_body({Bytes(4, 1)}, ext_block({ext(GTLS_EXT_STATUS_REQUEST_V2, Bytes())}));
  ASSERT_EQ(gtls_msg_parse_certificate(v2.data(), v2.size(), &l, &c), GTLS_OK);
  EXPECT_TRUE(c.has_unknown_entry_ext);
  /* An entry's extensions are capped as any message's are. */
  l.max_extensions = 1;
  Bytes two = certificate_body({Bytes(4, 1)},
      ext_block({ext(GTLS_EXT_STATUS_REQUEST, staple), ext(GTLS_EXT_SIGNED_CERTIFICATE_TIMESTAMP, Bytes())}));
  EXPECT_EQ(gtls_msg_parse_certificate(two.data(), two.size(), &l, &c), GTLS_ERR_LIMIT);
}

TEST(CertificateStaples, TheBuilderRefusesAnEmptyStapleAndOneTooLongForTheEntry) {
  const Bytes cert(40, 1);
  const unsigned char * der[1] = {cert.data()};
  const size_t dl[1] = {cert.size()};
  const Bytes big(65528, 0x42);
  const unsigned char * st[1] = {big.data()};
  size_t sl[1] = {0};
  built(GTLS_ERR_INVALID, [&](GTLS_Buf * o) { return gtls_msg_build_certificate_staples(nullptr, 0, der, dl, st, sl, 1, o); });
  built(GTLS_ERR_INVALID, [&](GTLS_Buf * o) { return gtls_msg_build_certificate_staples(nullptr, 0, der, dl, st, nullptr, 1, o); });
  /* A length with no staple is a mistake, not "no staple". */
  const unsigned char * none[1] = {nullptr};
  sl[0] = 5;
  built(GTLS_ERR_INVALID, [&](GTLS_Buf * o) { return gtls_msg_build_certificate_staples(nullptr, 0, der, dl, none, sl, 1, o); });
  sl[0] = 0;
  built(GTLS_OK, [&](GTLS_Buf * o) { return gtls_msg_build_certificate_staples(nullptr, 0, der, dl, none, sl, 1, o); });
  sl[0] = big.size();
  {
    /* Refused before anything is written, not by the 16-bit block's
     * overflow after the staple went in. */
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1u << 20);
    EXPECT_EQ(gtls_msg_build_certificate_staples(nullptr, 0, der, dl, st, sl, 1, &b), GTLS_ERR_LIMIT);
    EXPECT_EQ(b.len, 0u);
    EXPECT_EQ(b.err, GTLS_OK) << "the buffer was never asked to hold it";
    gtls_buf_free(&b);
  }
  sl[0] = big.size() - 1;   /* 65527: the entry's 16-bit extension block exactly full */
  Bytes m = built(GTLS_OK, [&](GTLS_Buf * o) { return gtls_msg_build_certificate_staples(nullptr, 0, der, dl, st, sl, 1, o); });
  GTLS_Limits l = limits();
  l.max_status_response_bytes = 65527;
  l.max_handshake_message = 1u << 20;
  GTLS_CertificateMsg c;
  ASSERT_EQ(gtls_msg_parse_certificate(m.data() + 4, m.size() - 4, &l, &c), GTLS_OK);
  EXPECT_EQ(c.staple_len[0], 65527u);
}

/* ------------------------------------------------ TLS 1.3 CertificateRequest status_request */

namespace {

Bytes cr_built(int status_request) {
  static const GCERT_SigScheme sigs[] = {GCERT_SIG_ED25519};
  GTLS_CertRequestParams p;
  std::memset(&p, 0, sizeof p);
  p.sig_algs = sigs;
  p.sig_alg_count = 1;
  p.status_request = status_request;
  return built(GTLS_OK, [&](GTLS_Buf * o) { return gtls_msg_build_certificate_request(&p, o); });
}

}  // namespace

TEST(CertRequestStatus, AnEmptyStatusRequestIsReportedAndWrittenWhenAsked) {
  GTLS_Limits l = limits();
  GTLS_CertRequest cr;
  unsigned alert = 0;
  Bytes with = cr_built(1);
  ASSERT_EQ(gtls_msg_parse_certificate_request(with.data() + 4, with.size() - 4, &l, &cr, &alert), GTLS_OK);
  EXPECT_TRUE(cr.has_status_request);
  Bytes without = cr_built(0);
  ASSERT_EQ(gtls_msg_parse_certificate_request(without.data() + 4, without.size() - 4, &l, &cr, &alert), GTLS_OK);
  EXPECT_FALSE(cr.has_status_request);
  EXPECT_EQ(with.size(), without.size() + 4) << "an extension of type 5 and length 0";
  EXPECT_EQ(Bytes(with.end() - 4, with.end()), (Bytes{0, 5, 0, 0}));
}

TEST(CertRequestStatus, AStatusRequestWithABodyIsADecodeError) {
  GTLS_Limits l = limits();
  Bytes body{0};
  put(body, ext_block({ext(GTLS_EXT_SIGNATURE_ALGORITHMS, Bytes{0, 2, 8, 7}),
      ext(GTLS_EXT_STATUS_REQUEST, Bytes{1, 0, 0, 0, 0})}));
  GTLS_CertRequest cr;
  unsigned alert = 0;
  EXPECT_EQ(gtls_msg_parse_certificate_request(body.data(), body.size(), &l, &cr, &alert), GTLS_ERR_CORRUPT);
  EXPECT_EQ(alert, GTLS_ALERT_DECODE_ERROR);
}

TEST(CertRequestStatus, ATls12RequestHasNoExtensionToCarryIt) {
  static const GCERT_SigScheme sigs[] = {GCERT_SIG_ED25519};
  static const unsigned char types[] = {GTLS_CERT_TYPE_ECDSA_SIGN};
  GTLS_CertRequestParams p;
  std::memset(&p, 0, sizeof p);
  p.cert_types = types;
  p.cert_type_count = 1;
  p.sig_algs = sigs;
  p.sig_alg_count = 1;
  p.status_request = 1;
  built(GTLS_ERR_INVALID, [&](GTLS_Buf * o) { return gtls_msg_build_certificate_request12(&p, o); });
}

/* ------------------------------------------- every named extension, classified */

namespace {

enum class InEntry { Forbidden, Staple, Sct, Unknown };
enum class InRequest { Forbidden, Read, PassedOver };

struct NamedExt {
  const char * name;
  unsigned type;
  InEntry entry;
  InRequest request;
};

#define GTLS_NAMED(n, e, r) {#n, GTLS_EXT_##n, InEntry::e, InRequest::r}
/* RFC 8446 section 4.2's table, column CT for an entry and CR for a request;
 * status_request_v2 is named only to be sent, so it is "not named" for both. */
const NamedExt kNamedExts[] = {
    GTLS_NAMED(SERVER_NAME, Forbidden, Forbidden),
    GTLS_NAMED(MAX_FRAGMENT_LENGTH, Forbidden, Forbidden),
    GTLS_NAMED(STATUS_REQUEST, Staple, Read),
    GTLS_NAMED(SUPPORTED_GROUPS, Forbidden, Forbidden),
    GTLS_NAMED(EC_POINT_FORMATS, Forbidden, Forbidden),
    GTLS_NAMED(SIGNATURE_ALGORITHMS, Forbidden, Read),
    GTLS_NAMED(USE_SRTP, Forbidden, Forbidden),
    GTLS_NAMED(HEARTBEAT, Forbidden, Forbidden),
    GTLS_NAMED(ALPN, Forbidden, Forbidden),
    GTLS_NAMED(STATUS_REQUEST_V2, Unknown, PassedOver),
    GTLS_NAMED(SIGNED_CERTIFICATE_TIMESTAMP, Sct, PassedOver),
    GTLS_NAMED(CLIENT_CERT_TYPE, Forbidden, Forbidden),
    GTLS_NAMED(SERVER_CERT_TYPE, Forbidden, Forbidden),
    GTLS_NAMED(PADDING, Forbidden, Forbidden),
    GTLS_NAMED(EXTENDED_MASTER_SECRET, Forbidden, Forbidden),
    GTLS_NAMED(SESSION_TICKET, Forbidden, Forbidden),
    GTLS_NAMED(RECORD_SIZE_LIMIT, Forbidden, Forbidden),
    GTLS_NAMED(PRE_SHARED_KEY, Forbidden, Forbidden),
    GTLS_NAMED(EARLY_DATA, Forbidden, Forbidden),
    GTLS_NAMED(SUPPORTED_VERSIONS, Forbidden, Forbidden),
    GTLS_NAMED(COOKIE, Forbidden, Forbidden),
    GTLS_NAMED(PSK_KEY_EXCHANGE_MODES, Forbidden, Forbidden),
    GTLS_NAMED(CERTIFICATE_AUTHORITIES, Forbidden, Read),
    GTLS_NAMED(OID_FILTERS, Forbidden, Read),
    GTLS_NAMED(POST_HANDSHAKE_AUTH, Forbidden, Forbidden),
    GTLS_NAMED(SIGNATURE_ALGORITHMS_CERT, Forbidden, Read),
    GTLS_NAMED(KEY_SHARE, Forbidden, Forbidden),
    GTLS_NAMED(RENEGOTIATION_INFO, Forbidden, Forbidden),
};
#undef GTLS_NAMED

}  // namespace

/* The parsers keep their own lists of the types a Certificate entry and a
 * CertificateRequest may not carry. A type added to the header and to
 * neither list would fall silently into "not named": so the table above must
 * name every GTLS_EXT_* type the header defines, read from the header itself. */
TEST(NamedExtensions, TheTableNamesEveryExtensionTheHeaderDefines) {
  std::ifstream in(data_dir() + "/../../src/msg/msg_internal.h");
  ASSERT_TRUE(in.good());
  std::vector<std::string> defined;
  std::string line;
  const std::string head = "#define GTLS_EXT_";
  while (std::getline(in, line)) {
    if (line.compare(0, head.size(), head) != 0) continue;
    std::string name = line.substr(head.size(), line.find(' ', head.size()) - head.size());
    if (name != "MAX") defined.push_back(name); /* GTLS_EXT_MAX is a count, not a type */
  }
  ASSERT_GE(defined.size(), 28u);
  for (const std::string & d : defined) {
    bool found = false;
    for (const NamedExt & n : kNamedExts) found = found || d == n.name;
    EXPECT_TRUE(found) << "GTLS_EXT_" << d << " is defined and not classified here";
  }
  EXPECT_EQ(defined.size(), sizeof kNamedExts / sizeof *kNamedExts);
}

TEST(NamedExtensions, EachIsClassifiedInACertificateEntryAndACertificateRequest) {
  GTLS_Limits l = limits();
  const Bytes staple = certificate_status_body(Bytes{0x30, 0x00});
  Bytes sigs;
  put16(sigs, 2);
  put16(sigs, 0x0807);
  for (const NamedExt & n : kNamedExts) {
    SCOPED_TRACE(n.name);
    /* An entry: a status_request gets a well-formed staple, the rest empty. */
    Bytes body = certificate_body({Bytes(4, 1)},
        ext_block({ext(n.type, n.entry == InEntry::Staple ? staple : Bytes())}));
    GTLS_CertificateMsg c;
    GTLS_Result r = gtls_msg_parse_certificate(body.data(), body.size(), &l, &c);
    if (n.entry == InEntry::Forbidden) {
      EXPECT_EQ(r, GTLS_ERR_PROTOCOL);
    } else {
      ASSERT_EQ(r, GTLS_OK);
      EXPECT_EQ(c.staple_count, n.entry == InEntry::Staple ? 1u : 0u);
      EXPECT_EQ(c.has_sct != 0, n.entry == InEntry::Sct);
      EXPECT_EQ(c.has_unknown_entry_ext != 0, n.entry == InEntry::Unknown);
    }
    /* A request, beside a signature list (alone when it is the signature
     * list): a body that no reader accepts tells a type that is read from
     * one passed over. */
    std::vector<Bytes> exts;
    if (n.type != GTLS_EXT_SIGNATURE_ALGORITHMS) exts.push_back(ext(GTLS_EXT_SIGNATURE_ALGORITHMS, sigs));
    exts.push_back(ext(n.type, Bytes{0x01, 0x02}));
    Bytes cr{0};
    put(cr, ext_block(exts));
    GTLS_CertRequest req;
    unsigned alert = 0;
    r = gtls_msg_parse_certificate_request(cr.data(), cr.size(), &l, &req, &alert);
    switch (n.request) {
      case InRequest::Forbidden:
        EXPECT_EQ(r, GTLS_ERR_PROTOCOL);
        EXPECT_EQ(alert, GTLS_ALERT_ILLEGAL_PARAMETER);
        break;
      case InRequest::Read:
        EXPECT_EQ(r, GTLS_ERR_CORRUPT);
        EXPECT_EQ(alert, GTLS_ALERT_DECODE_ERROR);
        break;
      case InRequest::PassedOver:
        EXPECT_EQ(r, GTLS_OK);
        break;
    }
  }
}

/* ------------------------------------------------------------ fuzz seeds */

namespace {

Bytes msg_seed(const std::string & name) {
  std::ifstream in(data_dir() + "/../fuzz/corpus/msg/seed-" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

}  // namespace

/* A seed that does not reach the parse it is named for starts the fuzzer
 * outside the certificate-status codec: each reaches it, with its verdict,
 * under the caps msg_one and status_one take from its first two bytes (their
 * own helpers, so the two cannot drift apart). */
TEST(StatusSeeds, EachSeedReachesItsParse) {
  struct Case {
    const char * name;
    unsigned which;   /* status_one's structure */
    GTLS_Result want;
    size_t staples;   /* on success, for a Certificate */
  } cases[] = {
      {"status-request-client", 0, GTLS_OK, 0},
      {"status-request-responders-and-extensions", 0, GTLS_OK, 0},
      {"status-request-unknown-type", 0, GTLS_OK, 0},
      {"status-request-responders-past-cap", 0, GTLS_ERR_LIMIT, 0},
      {"status-request-bad-extensions", 0, GTLS_ERR_CORRUPT, 0},
      {"status-request-empty-extensions-sequence", 0, GTLS_ERR_CORRUPT, 0},
      {"certificate-status", 1, GTLS_OK, 0},
      {"certificate-status-empty", 1, GTLS_ERR_CORRUPT, 0},
      {"certificate-status-type-2", 1, GTLS_ERR_CORRUPT, 0},
      {"certificate-status-over-cap", 1, GTLS_ERR_LIMIT, 0},
      {"certificate-stapled", 2, GTLS_OK, 1},
      {"certificate-staples-past-cap", 2, GTLS_ERR_LIMIT, 0},
      {"certificate-staples-small-caps", 2, GTLS_OK, 2},
      {"certificate-staple-and-sct", 2, GTLS_OK, 1},
      {"certificate-entry-forbidden-extension", 2, GTLS_ERR_PROTOCOL, 0},
      {"server-hello12-status-request", 3, GTLS_OK, 0},
  };
  for (const Case & c : cases) {
    SCOPED_TRACE(c.name);
    Bytes b = msg_seed(c.name);
    ASSERT_GE(b.size(), 2u);
    EXPECT_EQ(b[0] & 15u, 13u);
    GTLS_Limits l = gtlsfuzz::msg_limits(b[0]);
    EXPECT_EQ(gtlsfuzz::status_limits(b[1], l), c.which);
    const Bytes body(b.begin() + 2, b.end());
    GTLS_Result got = GTLS_ERR_INTERNAL;
    if (c.which == 0) {
      GTLS_Ext e = as_ext(GTLS_EXT_STATUS_REQUEST, body);
      GTLS_StatusRequest sr;
      got = gtls_msg_parse_ch_status_request(&e, &sr);
    } else if (c.which == 1) {
      const unsigned char * r = nullptr;
      size_t n = 0;
      got = gtls_msg_parse_certificate_status(body.data(), body.size(), &l, &r, &n);
    } else if (c.which == 2) {
      GTLS_CertificateMsg m;
      got = gtls_msg_parse_certificate(body.data(), body.size(), &l, &m);
      if (got == GTLS_OK) {
        EXPECT_EQ(m.staple_count, c.staples);
      }
    } else {
      GTLS_ServerHello sh{};
      got = gtls_msg_parse_server_hello(body.data(), body.size(), &l, &sh);
      if (got == GTLS_OK) {
        EXPECT_NE(sh.flags & GTLS_SH_FLAG_STATUS_REQUEST, 0u);
      }
    }
    EXPECT_EQ(got, c.want);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
