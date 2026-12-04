/**
 * @file
 *
 * TLS 1.2 record protection (RFC 5246 section 6.2.3.3) against two answers
 * the library did not compute:
 *
 * - the three OpenSSL handshakes in tests/data/trace12 (AES-128-GCM,
 *   AES-256-GCM, ChaCha20-Poly1305): every protected record, both directions,
 *   opens to the plaintext the reference in trace12.h finds, and every byte of
 *   each flipped is refused;
 * - that reference, which calls the AEADs directly: a record this library
 *   seals is the one the reference builds with the explicit nonce set to the
 *   sequence number. ChaCha20-Poly1305 has no explicit part, so there the
 *   records sealed again are OpenSSL's own, byte for byte. OpenSSL's GCM
 *   explicit part is a counter of its own, which this library does not
 *   reproduce and need not: opening reads it from the record.
 *
 * Then the rules around it: the counter and its limit, the size caps, the two
 * readings of the keys structure kept apart, the types that may be sealed,
 * the install that is a ChangeCipherSpec, arguments, and wiping.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "trace12.h"

using gtlstest::Bytes;
using gtlstest::all_zero;
using namespace trace12;

/* Named, not anonymous: see test_negative.cpp. */
namespace record12test {

constexpr unsigned char kSentinel = 0xA5;
/** Room for any plaintext a header's length can claim, so a planted run cannot overrun. */
constexpr size_t kOutRoom = 65536;

/** A trace, its keys, and the records each direction protected. */
struct Loaded {
  Trace t;
  GTLS_Tls12Keys keys;
  std::vector<Record> c2s;
  std::vector<Record> s2c;
  bool gcm = false;
};

bool load(const std::string & code, Loaded * l) {
  l->t = load_trace(code);
  if (l->t.master.size() != GTLS_TLS12_MASTER_LEN) {
    ADD_FAILURE() << code << ": no master secret";
    return false;
  }
  std::vector<Bytes> cmsg = plain_messages(l->t.c2s);
  std::vector<Bytes> smsg = plain_messages(l->t.s2c);
  if (cmsg.empty() || smsg.empty()) {
    ADD_FAILURE() << code << ": no hellos";
    return false;
  }
  const Bytes cr = hello_random(cmsg[0]);
  const Bytes sr = hello_random(smsg[0]);
  if (cr.size() != 32 || sr.size() != 32) {
    return false;
  }
  if (gtls_tls12_traffic_keys(l->t.suite, l->t.master.data(), cr.data(), sr.data(), &l->keys) !=
      GTLS_OK) {
    ADD_FAILURE() << code << ": no keys";
    return false;
  }
  l->c2s = protected_records(l->t.c2s);
  l->s2c = protected_records(l->t.s2c);
  l->gcm = l->keys.iv_len == 4;
  return true;
}

Bytes header_of(unsigned type, unsigned version, size_t len) {
  return Bytes{(unsigned char)type, (unsigned char)(version >> 8), (unsigned char)version,
      (unsigned char)(len >> 8), (unsigned char)len};
}

/** The record as it was on the wire: header, then body. */
Bytes wire_of(const Record & r) {
  Bytes out = header_of(r.type, r.version, r.body.size());
  out.insert(out.end(), r.body.begin(), r.body.end());
  return out;
}

GTLS_RecordKeys install(uint32_t suite, const GTLS_Tls12Keys & keys, bool client,
    uint64_t limit = 0) {
  GTLS_RecordKeys k;
  std::memset(&k, 0x5a, sizeof k);
  EXPECT_EQ(gtls_record12_keys_install(&k, suite, &keys, client ? 1 : 0, limit), GTLS_OK);
  return k;
}

/** Synthetic keys for @p suite: a fixed master secret and randoms. */
GTLS_Tls12Keys keys_for(uint32_t suite) {
  unsigned char master[GTLS_TLS12_MASTER_LEN];
  unsigned char cr[GTLS_TLS12_RANDOM_LEN];
  unsigned char sr[GTLS_TLS12_RANDOM_LEN];
  for (size_t i = 0; i < sizeof master; i++) {
    master[i] = (unsigned char)(i * 13 + 5);
  }
  std::memset(cr, 0x3c, sizeof cr);
  std::memset(sr, 0xc3, sizeof sr);
  GTLS_Tls12Keys k;
  EXPECT_EQ(gtls_tls12_traffic_keys(suite, master, cr, sr, &k), GTLS_OK);
  return k;
}

/** Seal one record; the bytes appended. */
Bytes seal12(GTLS_RecordKeys * k, unsigned type, const Bytes & pt) {
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1 << 20);
  EXPECT_EQ(gtls_record12_seal(k, type, pt.empty() ? nullptr : pt.data(), pt.size(), &b), GTLS_OK);
  Bytes out(b.data, b.data + b.len);
  gtls_buf_free(&b);
  return out;
}

/**
 * Open @p wire (header and body) the way a stream would: the body is as many
 * bytes as the header says, zeros past what @p wire holds. @p out is filled
 * with the sentinel first and holds what the call left.
 */
GTLS_Result open12(GTLS_RecordKeys * k, const Bytes & wire, Bytes * pt, Bytes * out = nullptr) {
  Bytes local;
  Bytes & buf = out != nullptr ? *out : local;
  size_t len = (size_t)wire[3] << 8 | wire[4];
  Bytes body(wire.begin() + 5, wire.end());
  body.resize(len < 1 ? 1 : len, 0);
  buf.assign(kOutRoom, kSentinel);
  size_t n = 12345;
  GTLS_Result r = gtls_record12_open(k, wire.data(), body.data(), len, buf.data(), &n);
  if (r == GTLS_OK && pt != nullptr) {
    *pt = Bytes(buf.begin(), buf.begin() + (std::ptrdiff_t)n);
  }
  return r;
}

/** Bytes [from, to) of @p buf are all @p want. */
::testing::AssertionResult all_equal(const Bytes & buf, size_t from, size_t to, unsigned char want) {
  for (size_t i = from; i < to; i++) {
    if (buf[i] != want) {
      return ::testing::AssertionFailure() << "byte " << i << " is 0x" << std::hex << unsigned(buf[i])
                                           << ", not 0x" << unsigned(want);
    }
  }
  return ::testing::AssertionSuccess();
}

const uint32_t kSuites[] = {
    GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
};

bool is_gcm(uint32_t suite) {
  return (suite & 0xff00u) == 0xC000u;
}

/** Bytes of a body that are not plaintext: the explicit nonce, if any, and the tag. */
size_t overhead(uint32_t suite) {
  return is_gcm(suite) ? 24u : 16u;
}

}  // namespace record12test

using namespace record12test;

/* ------------------------------------------------------------------ traces */

class Record12Trace : public ::testing::TestWithParam<const char *> {};

TEST_P(Record12Trace, EveryRecordOpensToTheReferencesPlaintext) {
  Loaded l;
  ASSERT_TRUE(load(GetParam(), &l));
  ASSERT_GE(l.c2s.size(), 3u) << "Finished, the line and close_notify";
  ASSERT_GE(l.s2c.size(), 2u) << "Finished and the line";
  for (bool client : {true, false}) {
    SCOPED_TRACE(client ? "client to server" : "server to client");
    const std::vector<Record> & recs = client ? l.c2s : l.s2c;
    RefKeys rk;
    ASSERT_TRUE(ref_keys(l.keys, client, &rk));
    GTLS_RecordKeys k = install(l.t.suite, l.keys, client);
    EXPECT_EQ(k.seq, 0u);
    for (size_t i = 0; i < recs.size(); i++) {
      Bytes want;
      ASSERT_TRUE(ref_open(rk, i, recs[i], &want)) << "the reference opens record " << i;
      Bytes got;
      ASSERT_EQ(open12(&k, wire_of(recs[i]), &got), GTLS_OK) << "record " << i;
      EXPECT_EQ(got, want) << "record " << i;
      EXPECT_EQ(k.seq, i + 1);
      EXPECT_TRUE(all_zero(k.nonce, sizeof k.nonce));
    }
  }
}

TEST_P(Record12Trace, SealedAgainEachRecordIsTheRecordedOneOrTheReferences) {
  Loaded l;
  ASSERT_TRUE(load(GetParam(), &l));
  for (bool client : {true, false}) {
    SCOPED_TRACE(client ? "client to server" : "server to client");
    const std::vector<Record> & recs = client ? l.c2s : l.s2c;
    RefKeys rk;
    ASSERT_TRUE(ref_keys(l.keys, client, &rk));
    GTLS_RecordKeys w = install(l.t.suite, l.keys, client);
    GTLS_RecordKeys r = install(l.t.suite, l.keys, client);
    for (size_t i = 0; i < recs.size(); i++) {
      Bytes pt;
      ASSERT_TRUE(ref_open(rk, i, recs[i], &pt));
      Bytes got = seal12(&w, recs[i].type, pt);
      if (!l.gcm) {
        /* Nothing explicit: the record is OpenSSL's, byte for byte. */
        EXPECT_EQ(got, wire_of(recs[i])) << "record " << i;
      }
      /* The reference's record with the explicit part set to the sequence
       * number (for ChaCha20 the same thing again, the part ignored). */
      Bytes want = header_of(recs[i].type, 0x0303, recs[i].body.size());
      Bytes body = ref_seal(rk, i, recs[i].type, 0x0303, pt, be64(i).data());
      ASSERT_FALSE(body.empty());
      want.insert(want.end(), body.begin(), body.end());
      EXPECT_EQ(got, want) << "record " << i;
      Bytes back;
      ASSERT_EQ(open12(&r, got, &back), GTLS_OK) << "record " << i;
      EXPECT_EQ(back, pt);
    }
    EXPECT_EQ(w.seq, recs.size());
  }
}

TEST_P(Record12Trace, EveryByteFlippedIsRefusedAndLeavesNothing) {
  Loaded l;
  ASSERT_TRUE(load(GetParam(), &l));
  const size_t over = overhead(l.t.suite);
  size_t tried = 0;
  size_t limits = 0;
  for (bool client : {true, false}) {
    const std::vector<Record> & recs = client ? l.c2s : l.s2c;
    for (size_t i = 0; i < recs.size(); i++) {
      const Bytes rec = wire_of(recs[i]);
      const size_t blen = recs[i].body.size();
      ASSERT_LE(blen, 16384 + over) << "a recorded record is within the cap";
      ASSERT_GE(blen, over) << "a recorded record holds its nonce and tag";
      for (size_t j = 0; j < rec.size(); j++) {
        for (unsigned char mask : {(unsigned char)0x01, (unsigned char)0x80}) {
          Bytes bad = rec;
          bad[j] ^= mask;
          GTLS_RecordKeys k = install(l.t.suite, l.keys, client);
          k.seq = i;
          Bytes out;
          GTLS_Result res = open12(&k, bad, nullptr, &out);
          /* The length the flipped header claims, from this record's own body
           * length and where the flip landed: past the cap it is LIMIT, and
           * anything else is MISMATCH (short, a wrong length, or a wrong byte). */
          size_t len = blen;
          if (j == 3) {
            len ^= (size_t)mask << 8;
          } else if (j == 4) {
            len ^= mask;
          }
          const bool too_long = len > 16384 + over;
          EXPECT_EQ(res, too_long ? GTLS_ERR_LIMIT : GTLS_ERR_MISMATCH)
              << (client ? "c2s" : "s2c") << " record " << i << " byte " << j << " mask " << unsigned(mask);
          EXPECT_EQ(k.seq, i) << "a failed open does not move the counter";
          EXPECT_TRUE(all_zero(k.nonce, sizeof k.nonce));
          const size_t n = too_long || len < over ? 0 : len - over;
          EXPECT_TRUE(all_equal(out, 0, n, 0)) << "what was decrypted is wiped, byte " << j;
          EXPECT_TRUE(all_equal(out, n, out.size(), kSentinel)) << "nothing past it is touched, byte " << j;
          tried++;
          limits += too_long ? 1 : 0;
        }
      }
    }
  }
  EXPECT_GT(tried, 200u);
  EXPECT_GE(limits, l.c2s.size() + l.s2c.size())
      << "the high bit of the length's first byte passes the cap in every record, so each saw LIMIT";
}

INSTANTIATE_TEST_SUITE_P(Traces, Record12Trace, ::testing::Values("c02b", "c030", "cca8"),
    [](const ::testing::TestParamInfo<const char *> & info) {
      return std::string(info.param);
    });

/* ---------------------------------------------------------- the reference */

TEST(Record12, EverySuiteSealsTheReferencesRecordAtAnySequenceNumber) {
  const uint64_t seqs[] = {0, 1, 255, 256, 0x0102030405060708ull, UINT64_MAX - 2};
  for (uint32_t suite : kSuites) {
    SCOPED_TRACE(suite);
    GTLS_Tls12Keys keys = keys_for(suite);
    for (bool client : {true, false}) {
      RefKeys rk;
      ASSERT_TRUE(ref_keys(keys, client, &rk));
      ASSERT_EQ(rk.gcm, is_gcm(suite));
      for (uint64_t seq : seqs) {
        for (unsigned type : {21u, 22u, 23u}) {
          GTLS_RecordKeys w = install(suite, keys, client);
          GTLS_RecordKeys r = install(suite, keys, client);
          w.seq = seq;
          r.seq = seq;
          Bytes pt(37, (unsigned char)(type + seq));
          Bytes got = seal12(&w, type, pt);
          Bytes want = header_of(type, 0x0303, pt.size() + overhead(suite));
          Bytes body = ref_seal(rk, seq, type, 0x0303, pt, be64(seq).data());
          want.insert(want.end(), body.begin(), body.end());
          EXPECT_EQ(got, want) << "seq " << seq << " type " << type;
          EXPECT_EQ(w.seq, seq + 1);
          Bytes back;
          ASSERT_EQ(open12(&r, got, &back), GTLS_OK) << "seq " << seq;
          EXPECT_EQ(back, pt);
          EXPECT_EQ(r.seq, seq + 1);
        }
      }
    }
  }
}

TEST(Record12, TheExplicitPartOfAGcmRecordIsTheSequenceNumber) {
  for (uint32_t suite : kSuites) {
    if (!is_gcm(suite)) {
      continue;
    }
    SCOPED_TRACE(suite);
    GTLS_Tls12Keys keys = keys_for(suite);
    GTLS_RecordKeys w = install(suite, keys, true);
    for (uint64_t n = 0; n < 3; n++) {
      Bytes rec = seal12(&w, 23, Bytes(10, 1));
      ASSERT_EQ(rec.size(), 5u + 8 + 10 + 16);
      EXPECT_EQ(Bytes(rec.begin() + 5, rec.begin() + 13), be64(n)) << "record " << n;
    }
    w.seq = 0x0102030405060708ull;
    Bytes rec = seal12(&w, 23, Bytes(10, 1));
    EXPECT_EQ(Bytes(rec.begin() + 5, rec.begin() + 13), (Bytes{1, 2, 3, 4, 5, 6, 7, 8}));
  }
}

TEST(Record12, AnExplicitPartThatIsNotTheSequenceNumberOpens) {
  /* A peer picks its own explicit part (OpenSSL's is its own counter): the
   * record is opened with the one it carries. */
  GTLS_Tls12Keys keys = keys_for(GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
  RefKeys rk;
  ASSERT_TRUE(ref_keys(keys, false, &rk));
  GTLS_RecordKeys r = install(GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256, keys, false);
  const unsigned char mine[8] = {0xde, 0xad, 0xbe, 0xef, 0, 1, 2, 3};
  for (uint64_t seq = 0; seq < 3; seq++) {
    Bytes pt(20, (unsigned char)seq);
    Bytes body = ref_seal(rk, seq, 23, 0x0303, pt, mine);
    Bytes wire = header_of(23, 0x0303, body.size());
    wire.insert(wire.end(), body.begin(), body.end());
    Bytes got;
    ASSERT_EQ(open12(&r, wire, &got), GTLS_OK) << seq;
    EXPECT_EQ(got, pt);
  }
}

TEST(Record12, AnyTypeThatAuthenticatesOpensAndRefusingItIsTheCallers) {
  /* The library will not seal a ChangeCipherSpec, so the reference does. The
   * open authenticates the type byte as received and judges nothing else. */
  for (uint32_t suite : {(uint32_t)GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
           (uint32_t)GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256}) {
    SCOPED_TRACE(suite);
    GTLS_Tls12Keys keys = keys_for(suite);
    RefKeys rk;
    ASSERT_TRUE(ref_keys(keys, true, &rk));
    GTLS_RecordKeys r = install(suite, keys, true);
    uint64_t seq = 0;
    for (unsigned type : {20u, 99u, 0u, 255u}) {
      Bytes pt = type == 20 ? Bytes{1} : Bytes(5, (unsigned char)type);
      Bytes body = ref_seal(rk, seq, type, 0x0303, pt, be64(seq).data());
      Bytes wire = header_of(type, 0x0303, body.size());
      wire.insert(wire.end(), body.begin(), body.end());
      Bytes got;
      ASSERT_EQ(open12(&r, wire, &got), GTLS_OK) << "type " << type;
      EXPECT_EQ(got, pt);
      seq++;
      EXPECT_EQ(r.seq, seq);
    }
  }
}

/* ------------------------------------------------------------------ sizes */

TEST(Record12, TheSizeBoundsAreTheRfcs) {
  for (uint32_t suite : {(uint32_t)GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
           (uint32_t)GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256}) {
    SCOPED_TRACE(suite);
    const size_t over = overhead(suite);
    GTLS_Tls12Keys keys = keys_for(suite);
    GTLS_RecordKeys w = install(suite, keys, true);
    GTLS_RecordKeys r = install(suite, keys, true);

    /* Below the minimum: no room for the nonce and tag. */
    for (size_t len : {size_t(0), over - 1}) {
      Bytes wire = header_of(23, 0x0303, len);
      wire.resize(5 + len, 0x11);
      Bytes out;
      EXPECT_EQ(open12(&r, wire, nullptr, &out), GTLS_ERR_MISMATCH) << len;
      EXPECT_TRUE(all_equal(out, 0, out.size(), kSentinel));
    }
    /* At the minimum: an empty record, which opens. */
    Bytes empty = seal12(&w, 23, Bytes());
    ASSERT_EQ(empty.size(), 5 + over);
    Bytes got(3, 9);
    ASSERT_EQ(open12(&r, empty, &got), GTLS_OK);
    EXPECT_TRUE(got.empty());
    /* An empty handshake or alert fragment opens too: refusing it is the caller's. */
    for (unsigned type : {21u, 22u}) {
      Bytes e = seal12(&w, type, Bytes());
      ASSERT_EQ(open12(&r, e, &got), GTLS_OK) << type;
      EXPECT_TRUE(got.empty());
    }
    /* At the maximum: 2^14 bytes of plaintext. */
    Bytes big(16384, 0x42);
    Bytes full = seal12(&w, 23, big);
    ASSERT_EQ(full.size(), 5 + 16384 + over);
    ASSERT_EQ(open12(&r, full, &got), GTLS_OK);
    EXPECT_EQ(got, big);
    /* One byte past it is record_overflow, before any decryption. */
    Bytes past = header_of(23, 0x0303, 16384 + over + 1);
    past.resize(5 + 16384 + over + 1, 0x11);
    Bytes out;
    const uint64_t seq = r.seq;
    EXPECT_EQ(open12(&r, past, nullptr, &out), GTLS_ERR_LIMIT);
    EXPECT_TRUE(all_equal(out, 0, out.size(), kSentinel));
    EXPECT_EQ(r.seq, seq);
    /* And a seal of 2^14 + 1 is refused. */
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1 << 20);
    Bytes over_pt(16385, 1);
    EXPECT_EQ(gtls_record12_seal(&w, 23, over_pt.data(), over_pt.size(), &b), GTLS_ERR_LIMIT);
    EXPECT_EQ(b.len, 0u);
    gtls_buf_free(&b);
  }
}

/* ---------------------------------------------------------------- counter */

TEST(Record12, TheCounterAtItsLimitRefusesAndDoesNotMove) {
  for (uint32_t suite : {(uint32_t)GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
           (uint32_t)GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256}) {
    SCOPED_TRACE(suite);
    GTLS_Tls12Keys keys = keys_for(suite);
    GTLS_RecordKeys w = install(suite, keys, false, 2);
    GTLS_RecordKeys r = install(suite, keys, false, 2);
    EXPECT_EQ(w.limit, 2u);
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1 << 16);
    Bytes pt(5, 1);
    std::vector<Bytes> recs;
    for (int i = 0; i < 2; i++) {
      size_t before = b.len;
      ASSERT_EQ(gtls_record12_seal(&w, 23, pt.data(), pt.size(), &b), GTLS_OK);
      recs.push_back(Bytes(b.data + before, b.data + b.len));
    }
    size_t len = b.len;
    Bytes held(b.data, b.data + b.len);
    EXPECT_EQ(gtls_record12_seal(&w, 23, pt.data(), pt.size(), &b), GTLS_ERR_LIMIT);
    EXPECT_EQ(b.len, len);
    EXPECT_EQ(Bytes(b.data, b.data + b.len), held);
    EXPECT_EQ(w.seq, 2u);
    gtls_buf_free(&b);
    for (const Bytes & rec : recs) {
      ASSERT_EQ(open12(&r, rec, nullptr), GTLS_OK);
    }
    /* A third record, sealed by a writer without the limit, is refused unread. */
    GTLS_RecordKeys x = install(suite, keys, false);
    x.seq = 2;
    Bytes third = seal12(&x, 23, pt);
    Bytes out;
    EXPECT_EQ(open12(&r, third, nullptr, &out), GTLS_ERR_LIMIT);
    EXPECT_EQ(r.seq, 2u);
    EXPECT_TRUE(all_equal(out, 0, out.size(), kSentinel));
  }
  /* A limit of 0 is the largest the counter allows, and it never wraps. */
  GTLS_Tls12Keys keys = keys_for(GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
  GTLS_RecordKeys w = install(GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256, keys, true, 0);
  EXPECT_EQ(w.limit, UINT64_MAX - 1);
  w.seq = UINT64_MAX - 2;
  Bytes last = seal12(&w, 23, Bytes(3, 3));
  EXPECT_FALSE(last.empty());
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1 << 16);
  EXPECT_EQ(gtls_record12_seal(&w, 23, "x", 1, &b), GTLS_ERR_LIMIT);
  EXPECT_EQ(w.seq, UINT64_MAX - 1);
  gtls_buf_free(&b);
  /* The reading side, at the same top: the last number opens, then nothing. */
  GTLS_RecordKeys r = install(GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256, keys, true, 0);
  EXPECT_EQ(r.limit, UINT64_MAX - 1);
  r.seq = UINT64_MAX - 2;
  Bytes got;
  ASSERT_EQ(open12(&r, last, &got), GTLS_OK);
  EXPECT_EQ(got, Bytes(3, 3));
  EXPECT_EQ(r.seq, UINT64_MAX - 1);
  Bytes out;
  EXPECT_EQ(open12(&r, last, nullptr, &out), GTLS_ERR_LIMIT) << "the counter never wraps";
  EXPECT_EQ(r.seq, UINT64_MAX - 1);
  EXPECT_TRUE(all_equal(out, 0, out.size(), kSentinel));
}

/* -------------------------------------------------------- readings, types */

TEST(Record12, TheTwoReadingsOfTheKeysDoNotCross) {
  GTLS_Tls12Keys keys = keys_for(GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
  GTLS_RecordKeys k12 = install(GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256, keys, true);
  Bytes key(16, 1), iv(12, 2);
  GTLS_RecordKeys k13;
  ASSERT_EQ(gtls_record_keys_from_raw(&k13, GTLS_SUITE_AES_128_GCM_SHA256, key.data(), iv.data(), 0),
      GTLS_OK);
  EXPECT_EQ(k12.version, GTLS_RECORD_V12);
  EXPECT_EQ(k13.version, GTLS_RECORD_V13);

  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1 << 16);
  EXPECT_EQ(gtls_record_seal(&k12, 23, "x", 1, 0, &b), GTLS_ERR_INVALID) << "1.2 keys, 1.3 seal";
  EXPECT_EQ(gtls_record12_seal(&k13, 23, "x", 1, &b), GTLS_ERR_INVALID) << "1.3 keys, 1.2 seal";
  EXPECT_EQ(b.len, 0u);

  /* A record each reading sealed, offered to the other's open. */
  GTLS_RecordKeys w12 = install(GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256, keys, true);
  Bytes rec12 = seal12(&w12, 23, Bytes(4, 4));
  GTLS_RecordKeys w13 = k13;
  ASSERT_EQ(gtls_record_seal(&w13, 23, "abcd", 4, 0, &b), GTLS_OK);
  Bytes rec13(b.data, b.data + b.len);
  gtls_buf_free(&b);

  Bytes out(kOutRoom, kSentinel);
  size_t n = 0;
  unsigned type = 0;
  EXPECT_EQ(gtls_record_open(&k12, rec12.data(), rec12.data() + 5, rec12.size() - 5, 100,
                out.data(), &n, &type),
      GTLS_ERR_INVALID)
      << "1.2 keys, 1.3 open";
  EXPECT_EQ(gtls_record12_open(&k13, rec13.data(), rec13.data() + 5, rec13.size() - 5, out.data(),
                &n),
      GTLS_ERR_INVALID)
      << "1.3 keys, 1.2 open";
  EXPECT_EQ(k12.seq, 0u);
  EXPECT_EQ(k13.seq, 0u);
  EXPECT_TRUE(all_equal(out, 0, out.size(), kSentinel));
}

TEST(Record12, OnlyAlertHandshakeAndApplicationDataAreSealed) {
  GTLS_Tls12Keys keys = keys_for(GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256);
  GTLS_RecordKeys w = install(GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, keys, true);
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1 << 16);
  for (unsigned type : {20u, 0u, 24u, 19u, 255u, 256u, 0x117u}) {
    EXPECT_EQ(gtls_record12_seal(&w, type, "x", 1, &b), GTLS_ERR_INVALID) << type;
  }
  EXPECT_EQ(b.len, 0u);
  EXPECT_EQ(w.seq, 0u);
  for (unsigned type : {21u, 22u, 23u}) {
    size_t before = b.len;
    EXPECT_EQ(gtls_record12_seal(&w, type, "x", 1, &b), GTLS_OK) << type;
    EXPECT_EQ(b.data[before], type) << "the header carries the type";
    EXPECT_EQ(b.data[before + 1], 3u);
    EXPECT_EQ(b.data[before + 2], 3u);
  }
  EXPECT_EQ(w.seq, 3u);
  gtls_buf_free(&b);
}

/* ---------------------------------------------------------------- install */

TEST(Record12, InstallingIsTheChangeCipherSpecTheCounterStartsAtZero) {
  for (uint32_t suite : kSuites) {
    SCOPED_TRACE(suite);
    GTLS_Tls12Keys keys = keys_for(suite);
    GTLS_RecordKeys w = install(suite, keys, true);
    EXPECT_EQ(w.seq, 0u);
    EXPECT_EQ(w.active, 1);
    EXPECT_EQ(w.suite, suite);
    Bytes first = seal12(&w, 22, Bytes(16, 0x14));
    for (int i = 0; i < 4; i++) {
      seal12(&w, 23, Bytes(3, 1));
    }
    ASSERT_EQ(w.seq, 5u);
    /* The next state replaces this one, its counter at 0: the same keys give
     * the same first record again. */
    ASSERT_EQ(gtls_record12_keys_install(&w, suite, &keys, 1, 0), GTLS_OK);
    EXPECT_EQ(w.seq, 0u);
    EXPECT_EQ(seal12(&w, 22, Bytes(16, 0x14)), first);
    /* The direction chooses the key: the server's write key seals another record. */
    GTLS_RecordKeys s = install(suite, keys, false);
    EXPECT_NE(seal12(&s, 22, Bytes(16, 0x14)), first);
    EXPECT_EQ(Bytes(s.key, s.key + keys.key_len), Bytes(keys.server_key, keys.server_key + keys.key_len));
    EXPECT_EQ(Bytes(w.key, w.key + keys.key_len), Bytes(keys.client_key, keys.client_key + keys.key_len));
    /* The bytes past the key and IV are zero, not what was there before. */
    EXPECT_TRUE(all_zero(w.key + keys.key_len, sizeof w.key - keys.key_len));
    EXPECT_TRUE(all_zero(w.iv + keys.iv_len, sizeof w.iv - keys.iv_len));
  }
}

TEST(Record12, InstallRefusesWhatIsNotATls12SuiteItsKeysAndWipes) {
  GTLS_Tls12Keys gcm128 = keys_for(GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
  GTLS_Tls12Keys gcm256 = keys_for(GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384);
  GTLS_Tls12Keys chacha = keys_for(GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256);
  GTLS_RecordKeys k;
  auto bad = [&](uint32_t suite, const GTLS_Tls12Keys * keys, const char * what) {
    /* Over keys that work: a failed switch leaves none in use. */
    ASSERT_EQ(gtls_record12_keys_install(&k, GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256, &gcm128,
                  1, 0),
        GTLS_OK);
    EXPECT_EQ(gtls_record12_keys_install(&k, suite, keys, 1, 0), GTLS_ERR_INVALID) << what;
    EXPECT_TRUE(all_zero(&k, sizeof k)) << what;
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1000);
    EXPECT_EQ(gtls_record12_seal(&k, 23, "x", 1, &b), GTLS_ERR_INVALID) << what;
    gtls_buf_free(&b);
  };
  bad(GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256, nullptr, "no keys");
  for (uint32_t suite : {0u, 0x1301u, 0x1302u, 0x1303u, 0xC02Du, 0xC031u, 0xCCAAu, 0x009Cu,
           0x10000u | 0xC02Bu}) {
    bad(suite, &gcm128, "not a TLS 1.2 suite built here");
  }
  bad(GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384, &gcm128, "a 16-byte key for a 32-byte suite");
  bad(GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256, &gcm256, "a 32-byte key for a 16-byte suite");
  bad(GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384, &chacha, "a 12-byte IV where a salt is 4");
  bad(GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, &gcm256, "a 4-byte salt where the IV is 12");
  EXPECT_EQ(gtls_record12_keys_install(nullptr, GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256, &gcm128,
                1, 0),
      GTLS_ERR_INVALID);
}

/* ------------------------------------------------------- arguments, wiping */

TEST(Record12, ArgumentsAreChecked) {
  GTLS_Tls12Keys keys = keys_for(GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
  GTLS_RecordKeys k = install(GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256, keys, true);
  GTLS_RecordKeys none;
  std::memset(&none, 0, sizeof none);
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1000);
  EXPECT_EQ(gtls_record12_seal(nullptr, 23, "x", 1, &b), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_record12_seal(&k, 23, "x", 1, nullptr), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_record12_seal(&k, 23, nullptr, 1, &b), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_record12_seal(&none, 23, "x", 1, &b), GTLS_ERR_INVALID) << "no keys";
  EXPECT_EQ(b.len, 0u);
  EXPECT_EQ(k.seq, 0u);
  ASSERT_EQ(gtls_record12_seal(&k, 23, nullptr, 0, &b), GTLS_OK) << "NULL with 0 is empty";
  Bytes rec(b.data, b.data + b.len);
  gtls_buf_free(&b);

  GTLS_RecordKeys r = install(GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256, keys, true);
  Bytes out(kOutRoom, kSentinel);
  size_t n = 0;
  const unsigned char * h = rec.data();
  const unsigned char * body = rec.data() + 5;
  const size_t blen = rec.size() - 5;
  EXPECT_EQ(gtls_record12_open(nullptr, h, body, blen, out.data(), &n), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_record12_open(&r, nullptr, body, blen, out.data(), &n), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_record12_open(&r, h, nullptr, blen, out.data(), &n), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_record12_open(&r, h, body, blen, nullptr, &n), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_record12_open(&r, h, body, blen, out.data(), nullptr), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_record12_open(&none, h, body, blen, out.data(), &n), GTLS_ERR_INVALID) << "no keys";
  EXPECT_EQ(gtls_record12_open(&r, h, body, blen - 1, out.data(), &n), GTLS_ERR_INVALID)
      << "a body that is not the header's length";
  EXPECT_EQ(gtls_record12_open(&r, h, body, blen + 1, out.data(), &n), GTLS_ERR_INVALID);
  EXPECT_EQ(r.seq, 0u);
  EXPECT_TRUE(all_equal(out, 0, out.size(), kSentinel));
  n = 99;
  EXPECT_EQ(gtls_record12_open(&r, h, body, blen, out.data(), &n), GTLS_OK);
  EXPECT_EQ(n, 0u);
}

TEST(Record12, TheNonceWorkAreaIsZeroAfterEveryCall) {
  for (uint32_t suite : {(uint32_t)GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
           (uint32_t)GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256}) {
    SCOPED_TRACE(suite);
    GTLS_Tls12Keys keys = keys_for(suite);
    GTLS_RecordKeys w = install(suite, keys, true);
    GTLS_RecordKeys r = install(suite, keys, true);
    EXPECT_TRUE(all_zero(w.nonce, sizeof w.nonce)) << "after install";
    Bytes rec = seal12(&w, 23, Bytes(30, 7));
    EXPECT_TRUE(all_zero(w.nonce, sizeof w.nonce)) << "after a seal";
    Bytes bad = rec;
    bad.back() ^= 1;
    EXPECT_EQ(open12(&r, bad, nullptr), GTLS_ERR_MISMATCH);
    EXPECT_TRUE(all_zero(r.nonce, sizeof r.nonce)) << "after an open that failed";
    EXPECT_EQ(open12(&r, rec, nullptr), GTLS_OK);
    EXPECT_TRUE(all_zero(r.nonce, sizeof r.nonce)) << "after an open";
  }
}

TEST(Record12, AnOpenThatFailsLeavesNothingOfTheDecryptedRecord) {
  GTLS_Tls12Keys keys = keys_for(GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384);
  GTLS_RecordKeys w = install(GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384, keys, false);
  GTLS_RecordKeys r = install(GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384, keys, false);
  Bytes pt(60, 0x42);
  Bytes rec = seal12(&w, 23, pt);
  Bytes bad = rec;
  bad.back() ^= 1;
  Bytes out;
  EXPECT_EQ(open12(&r, bad, nullptr, &out), GTLS_ERR_MISMATCH);
  EXPECT_TRUE(all_equal(out, 0, 60, 0));
  EXPECT_TRUE(all_equal(out, 60, out.size(), kSentinel));
  EXPECT_EQ(r.seq, 0u);
  Bytes got;
  ASSERT_EQ(open12(&r, rec, &got, &out), GTLS_OK);
  EXPECT_EQ(got, pt);
  EXPECT_TRUE(all_equal(out, 60, out.size(), kSentinel)) << "past the plaintext is not touched";
}

TEST(Record12, ABufferThatIsFullOrFailedRefusesTheRecordAndKeepsTheCounter) {
  for (uint32_t suite : {(uint32_t)GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
           (uint32_t)GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256}) {
    SCOPED_TRACE(suite);
    GTLS_Tls12Keys keys = keys_for(suite);
    GTLS_RecordKeys w = install(suite, keys, true);
    const size_t total = 5 + 30 + overhead(suite);
    Bytes pt(30, 1);
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, total - 1);
    EXPECT_EQ(gtls_record12_seal(&w, 23, pt.data(), pt.size(), &b), GTLS_ERR_LIMIT);
    EXPECT_EQ(w.seq, 0u);
    EXPECT_EQ(b.len, 0u);
    EXPECT_EQ(b.err, GTLS_OK);
    gtls_buf_free(&b);
    /* Exactly the room it needs. */
    gtls_buf_init(&b, nullptr, total);
    EXPECT_EQ(gtls_record12_seal(&w, 23, pt.data(), pt.size(), &b), GTLS_OK);
    EXPECT_EQ(b.len, total);
    EXPECT_EQ(w.seq, 1u);
    /* Now full: refused, and what it holds stays. */
    Bytes held(b.data, b.data + b.len);
    EXPECT_EQ(gtls_record12_seal(&w, 23, nullptr, 0, &b), GTLS_ERR_LIMIT);
    EXPECT_EQ(Bytes(b.data, b.data + b.len), held);
    EXPECT_EQ(w.seq, 1u);
    gtls_buf_free(&b);
    /* A buffer already in error reports its error and takes nothing. */
    gtls_buf_init(&b, nullptr, 1000);
    b.err = GTLS_ERR_OOM;
    EXPECT_EQ(gtls_record12_seal(&w, 23, pt.data(), pt.size(), &b), GTLS_ERR_OOM);
    EXPECT_EQ(b.len, 0u);
    EXPECT_EQ(w.seq, 1u);
    gtls_buf_free(&b);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
