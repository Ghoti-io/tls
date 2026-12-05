/**
 * @file
 *
 * The TLS 1.2 key schedule against two independent known answers.
 *
 * - NIST: CAVP's SP 800-135 TLS 1.2 KDF vectors (the PRF with "master secret",
 *   and the key block) and ACVP's RFC 7627 set (the extended master secret and
 *   the key block), from tests/data/nist12, which tools/extract-nist12.py
 *   wrote from the pinned sources.
 * - OpenSSL: three TLS 1.2 handshakes recorded byte for byte by
 *   tools/oracle/record-trace12.py, in tests/data/trace12. From the keylog's
 *   master secret and the randoms in the recorded hellos, the keys open every
 *   encrypted record, sealing each plaintext again gives the recorded bytes,
 *   and both Finished messages are the ones the transcript yields.
 *
 * Each answer is shown able to fail: a key block made with the randoms
 * swapped must not open the trace.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "trace12.h"

extern "C" {
#include "../src/schedule/schedule_internal.h"
}

using gtlstest::Bytes;
using gtlstest::Vec;
using gtlstest::all_zero;
using gtlstest::cat;
using gtlstest::from_hex;
using gtlstest::to_hex;
using gtlstest::t_tls12_finished_check;
using gtlstest::t_tls12_finished_verify_data;

/* Named, not anonymous: see test_negative.cpp. */
namespace schedule12test {

GTLS_Hash hash_of(const std::string & name) {
  if (name.compare(0, 7, "sha256-") == 0) {
    return GTLS_HASH_SHA256;
  }
  if (name.compare(0, 7, "sha384-") == 0) {
    return GTLS_HASH_SHA384;
  }
  ADD_FAILURE() << "no hash in case name " << name;
  return GTLS_HASH_NONE;
}

Bytes str(const char * s) {
  return Bytes(s, s + std::strlen(s));
}

/**
 * 1 if the ClientHello or ServerHello @p msg (handshake header included)
 * carries extension @p type, 0 if not; a malformed hello fails the test.
 */
bool hello_has_extension(const Bytes & msg, uint16_t type) {
  const bool client = !msg.empty() && msg[0] == 1;
  size_t i = 4 + 2 + 32;
  auto need = [&](size_t n) {
    if (i + n > msg.size()) {
      ADD_FAILURE() << "a hello cut short";
      return false;
    }
    return true;
  };
  if (!need(1)) {
    return false;
  }
  i += 1 + msg[i];  // session id
  if (client) {
    if (!need(2)) {
      return false;
    }
    i += 2 + ((size_t)msg[i] << 8 | msg[i + 1]);  // cipher suites
    if (!need(1)) {
      return false;
    }
    i += 1 + msg[i];  // compression methods
  } else {
    i += 2 + 1;  // cipher suite, compression method
  }
  if (!need(2)) {
    return false;
  }
  size_t end = i + 2 + ((size_t)msg[i] << 8 | msg[i + 1]);
  i += 2;
  if (end != msg.size()) {
    ADD_FAILURE() << "the extensions do not end the hello";
    return false;
  }
  while (i + 4 <= end) {
    uint16_t t = (uint16_t)(msg[i] << 8 | msg[i + 1]);
    size_t len = (size_t)msg[i + 2] << 8 | msg[i + 3];
    if (t == type) {
      return true;
    }
    i += 4 + len;
  }
  EXPECT_EQ(i, end) << "an extension runs past the list";
  return false;
}

struct TraceCase {
  const char * code;
  GTLS_Hash hash;
  size_t key_len;
  size_t iv_len;
};

const TraceCase kTraceCases[] = {
    {"c02b", GTLS_HASH_SHA256, 16, 4},
    {"c030", GTLS_HASH_SHA384, 32, 4},
    {"cca8", GTLS_HASH_SHA256, 32, 12},
};

}  // namespace schedule12test

using namespace schedule12test;
using namespace trace12;

/* ------------------------------------------------------------------- NIST */

TEST(Schedule12Nist, CavpMasterSecretAndKeyBlock) {
  Vec v("nist12", "cavp-tls12");
  const std::vector<std::string> cases = v.cases();
  ASSERT_GT(v.declared_cases(), 0);
  ASSERT_EQ((long)cases.size(), v.declared_cases());
  int per_hash[3] = {0, 0, 0};
  for (const std::string & c : cases) {
    SCOPED_TRACE(c);
    GTLS_Hash hash = hash_of(c);
    ASSERT_NE(hash, GTLS_HASH_NONE);
    per_hash[hash]++;
    const Bytes & pms = v[c + ".pre_master_secret"];
    ASSERT_EQ(v[c + ".clientHello_random"].size(), GTLS_TLS12_RANDOM_LEN);
    ASSERT_EQ(v[c + ".serverHello_random"].size(), GTLS_TLS12_RANDOM_LEN);
    ASSERT_EQ(v[c + ".client_random"].size(), GTLS_TLS12_RANDOM_LEN);
    ASSERT_EQ(v[c + ".server_random"].size(), GTLS_TLS12_RANDOM_LEN);
    ASSERT_EQ(v[c + ".master_secret"].size(), GTLS_TLS12_MASTER_LEN);
    const Bytes seed = cat(v[c + ".clientHello_random"], v[c + ".serverHello_random"]);
    unsigned char ms[GTLS_TLS12_MASTER_LEN];
    /* The RFC 5246 master secret, which the library does not build: the PRF
     * is driven with its label directly. */
    ASSERT_EQ(gtls_tls12_prf(hash, pms.data(), pms.size(), "master secret", 13,
                  seed.data(), seed.size(), ms, sizeof ms),
        GTLS_OK);
    EXPECT_EQ(Bytes(ms, ms + sizeof ms), v[c + ".master_secret"]);

    const Bytes & want = v[c + ".key_block"];
    Bytes kb(want.size());
    ASSERT_EQ(gtls_tls12_key_block(hash, v[c + ".master_secret"].data(),
                  v[c + ".client_random"].data(), v[c + ".server_random"].data(),
                  kb.data(), kb.size()),
        GTLS_OK);
    EXPECT_EQ(to_hex(kb), to_hex(want));
  }
  EXPECT_EQ(per_hash[GTLS_HASH_SHA256], 10);
  EXPECT_EQ(per_hash[GTLS_HASH_SHA384], 10);
}

TEST(Schedule12Nist, AcvpExtendedMasterSecretAndKeyBlock) {
  Vec v("nist12", "acvp-ems");
  const std::vector<std::string> cases = v.cases();
  ASSERT_GT(v.declared_cases(), 0);
  ASSERT_EQ((long)cases.size(), v.declared_cases());
  int per_hash[3] = {0, 0, 0};
  for (const std::string & c : cases) {
    SCOPED_TRACE(c);
    GTLS_Hash hash = hash_of(c);
    ASSERT_NE(hash, GTLS_HASH_NONE);
    per_hash[hash]++;
    const Bytes & pms = v[c + ".preMasterSecret"];
    const Bytes & sh = v[c + ".sessionHash"];
    ASSERT_EQ(sh.size(), gtls_hash_len(hash));
    ASSERT_EQ(v[c + ".clientRandom"].size(), GTLS_TLS12_RANDOM_LEN);
    ASSERT_EQ(v[c + ".serverRandom"].size(), GTLS_TLS12_RANDOM_LEN);
    ASSERT_EQ(v[c + ".masterSecret"].size(), GTLS_TLS12_MASTER_LEN);
    unsigned char ms[GTLS_TLS12_MASTER_LEN];
    ASSERT_EQ(gtls_tls12_master_secret(hash, pms.data(), pms.size(), sh.data(), ms),
        GTLS_OK);
    EXPECT_EQ(Bytes(ms, ms + sizeof ms), v[c + ".masterSecret"]);

    const Bytes & want = v[c + ".keyBlock"];
    Bytes kb(want.size());
    ASSERT_EQ(gtls_tls12_key_block(hash, ms, v[c + ".clientRandom"].data(),
                  v[c + ".serverRandom"].data(), kb.data(), kb.size()),
        GTLS_OK);
    EXPECT_EQ(to_hex(kb), to_hex(want));
  }
  EXPECT_EQ(per_hash[GTLS_HASH_SHA256], 40);
  EXPECT_EQ(per_hash[GTLS_HASH_SHA384], 40);
}

/* ------------------------------------------------------------------ traces */

class Schedule12Trace : public ::testing::TestWithParam<TraceCase> {};

TEST_P(Schedule12Trace, KeysOpenAndResealEveryRecordAndFinishedMatches) {
  const TraceCase tc = GetParam();
  Trace t = load_trace(tc.code);
  ASSERT_EQ(t.master.size(), GTLS_TLS12_MASTER_LEN);

  std::vector<Bytes> cmsg = plain_messages(t.c2s);
  std::vector<Bytes> smsg = plain_messages(t.s2c);
  /* ClientHello, ClientKeyExchange; ServerHello, Certificate,
   * ServerKeyExchange, ServerHelloDone. */
  ASSERT_EQ(cmsg.size(), 2u);
  ASSERT_EQ(smsg.size(), 4u);
  EXPECT_EQ(cmsg[0][0], 1u);
  EXPECT_EQ(cmsg[1][0], 16u);
  EXPECT_EQ(smsg[0][0], 2u);
  EXPECT_EQ(smsg[3][0], 14u);
  const Bytes cr = hello_random(cmsg[0]);
  const Bytes sr = hello_random(smsg[0]);
  ASSERT_EQ(cr.size(), GTLS_TLS12_RANDOM_LEN);
  ASSERT_EQ(sr.size(), GTLS_TLS12_RANDOM_LEN);
  EXPECT_EQ(cr, t.keylog_random) << "the keylog names another connection";
  /* The extended master secret was negotiated: offered and answered. */
  EXPECT_TRUE(hello_has_extension(cmsg[0], 0x0017)) << "ClientHello without extended_master_secret";
  EXPECT_TRUE(hello_has_extension(smsg[0], 0x0017)) << "ServerHello without extended_master_secret";

  GTLS_Tls12Keys keys;
  ASSERT_EQ(gtls_tls12_traffic_keys(t.suite, t.master.data(), cr.data(), sr.data(), &keys),
      GTLS_OK);
  ASSERT_EQ(keys.key_len, tc.key_len);
  ASSERT_EQ(keys.iv_len, tc.iv_len);

  /* The split is the key block's: keys, then IVs, client before server. */
  Bytes kb(2 * keys.key_len + 2 * keys.iv_len);
  ASSERT_EQ(gtls_tls12_key_block(tc.hash, t.master.data(), cr.data(), sr.data(),
                kb.data(), kb.size()),
      GTLS_OK);
  Bytes split;
  gtlstest::append(split, keys.client_key, keys.client_key + keys.key_len);
  gtlstest::append(split, keys.server_key, keys.server_key + keys.key_len);
  gtlstest::append(split, keys.client_iv, keys.client_iv + keys.iv_len);
  gtlstest::append(split, keys.server_iv, keys.server_iv + keys.iv_len);
  EXPECT_EQ(split, kb);

  Opened c, s;
  std::string why;
  ASSERT_TRUE(open_direction(protected_records(t.c2s), keys, true, &c, &why))
      << "client: " << why;
  ASSERT_TRUE(open_direction(protected_records(t.s2c), keys, false, &s, &why))
      << "server: " << why;

  /* Each direction: Finished, the line, and the client's close_notify. */
  ASSERT_GE(c.plain.size(), 3u);
  ASSERT_GE(s.plain.size(), 2u);
  EXPECT_EQ(c.plain[0].type, 22u);
  EXPECT_EQ(s.plain[0].type, 22u);
  EXPECT_EQ(c.plain[1].type, 23u);
  EXPECT_EQ(s.plain[1].type, 23u);
  EXPECT_EQ(c.plain[1].body, t.app_c2s);
  EXPECT_EQ(s.plain[1].body, t.app_s2c);
  EXPECT_EQ(c.plain[2].type, 21u);
  EXPECT_EQ(c.plain[2].body, Bytes({1, 0})) << "the client's close_notify";

  /* OpenSSL's explicit GCM nonce is not the sequence number (it starts from
   * a value of its own), so open_direction takes it from the record; what is
   * pinned is where it goes in the nonce and that seq_num is in the
   * additional data, which a wrong sequence number would fail to open. The
   * ChaCha20-Poly1305 nonce is all derived, so there the sequence number is
   * pinned in the nonce too. */

  /* Finished: PRF(master, label, Hash(every handshake message before it)). */
  const Bytes & cfin = c.plain[0].body;
  const Bytes & sfin = s.plain[0].body;
  ASSERT_EQ(cfin.size(), 4u + GTLS_TLS12_VERIFY_LEN);
  ASSERT_EQ(sfin.size(), 4u + GTLS_TLS12_VERIFY_LEN);
  EXPECT_EQ(Bytes(cfin.begin(), cfin.begin() + 4), Bytes({20, 0, 0, 12}));
  EXPECT_EQ(Bytes(sfin.begin(), sfin.begin() + 4), Bytes({20, 0, 0, 12}));

  GTLS_Transcript tr;
  ASSERT_EQ(gtls_transcript_init(&tr), GTLS_OK);
  ASSERT_EQ(gtls_transcript_update(&tr, cmsg[0].data(), cmsg[0].size()), GTLS_OK);
  for (const Bytes & m : smsg) {
    ASSERT_EQ(gtls_transcript_update(&tr, m.data(), m.size()), GTLS_OK);
  }
  ASSERT_EQ(gtls_transcript_select(&tr, tc.hash), GTLS_OK);
  ASSERT_EQ(gtls_transcript_update(&tr, cmsg[1].data(), cmsg[1].size()), GTLS_OK);
  unsigned char th[GTLS_HASH_MAX];
  ASSERT_EQ(gtls_transcript_snapshot(&tr, tc.hash, th), GTLS_OK);

  unsigned char vd[GTLS_TLS12_VERIFY_LEN];
  ASSERT_EQ(t_tls12_finished_verify_data(tc.hash, t.master.data(), 1, th, vd), GTLS_OK);
  EXPECT_EQ(Bytes(vd, vd + sizeof vd), Bytes(cfin.begin() + 4, cfin.end()));
  EXPECT_EQ(t_tls12_finished_check(tc.hash, t.master.data(), 1, th, cfin.data() + 4, 12),
      GTLS_OK);
  /* The client's Finished under the server's label is not it. */
  EXPECT_EQ(t_tls12_finished_check(tc.hash, t.master.data(), 0, th, cfin.data() + 4, 12),
      GTLS_ERR_FINISHED);

  ASSERT_EQ(gtls_transcript_update(&tr, cfin.data(), cfin.size()), GTLS_OK);
  ASSERT_EQ(gtls_transcript_snapshot(&tr, tc.hash, th), GTLS_OK);
  ASSERT_EQ(t_tls12_finished_verify_data(tc.hash, t.master.data(), 0, th, vd), GTLS_OK);
  EXPECT_EQ(Bytes(vd, vd + sizeof vd), Bytes(sfin.begin() + 4, sfin.end()));
  EXPECT_EQ(t_tls12_finished_check(tc.hash, t.master.data(), 0, th, sfin.data() + 4, 12),
      GTLS_OK);
  gtls_transcript_wipe(&tr);
}

TEST_P(Schedule12Trace, PlantedSwappedRandomsFailTheTrace) {
  /* A key block seeded client_random + server_random, the master secret's
   * order instead of the key block's, is what a PRF caller that swaps the
   * randoms computes. The trace must refuse it: if it opened under these keys
   * the trace would be measuring nothing about the seed. */
  const TraceCase tc = GetParam();
  Trace t = load_trace(tc.code);
  ASSERT_EQ(t.master.size(), GTLS_TLS12_MASTER_LEN);
  std::vector<Bytes> cmsg = plain_messages(t.c2s);
  std::vector<Bytes> smsg = plain_messages(t.s2c);
  ASSERT_FALSE(cmsg.empty());
  ASSERT_FALSE(smsg.empty());
  const Bytes cr = hello_random(cmsg[0]);
  const Bytes sr = hello_random(smsg[0]);
  ASSERT_EQ(cr.size(), GTLS_TLS12_RANDOM_LEN);
  ASSERT_EQ(sr.size(), GTLS_TLS12_RANDOM_LEN);
  GTLS_Tls12Keys swapped;
  ASSERT_EQ(gtls_tls12_traffic_keys(t.suite, t.master.data(), sr.data(), cr.data(), &swapped),
      GTLS_OK);
  Opened c, s;
  std::string why;
  EXPECT_FALSE(open_direction(protected_records(t.c2s), swapped, true, &c, &why));
  EXPECT_FALSE(open_direction(protected_records(t.s2c), swapped, false, &s, &why));
  /* And the right keys, from the same inputs, do open it: the control. */
  GTLS_Tls12Keys keys;
  ASSERT_EQ(gtls_tls12_traffic_keys(t.suite, t.master.data(), cr.data(), sr.data(), &keys),
      GTLS_OK);
  Opened c2, s2;
  EXPECT_TRUE(open_direction(protected_records(t.c2s), keys, true, &c2, &why)) << why;
  EXPECT_TRUE(open_direction(protected_records(t.s2c), keys, false, &s2, &why)) << why;
}

TEST_P(Schedule12Trace, WrongFinishedIsRefused) {
  const TraceCase tc = GetParam();
  Trace t = load_trace(tc.code);
  ASSERT_EQ(t.master.size(), GTLS_TLS12_MASTER_LEN);
  unsigned char th[GTLS_HASH_MAX];
  std::memset(th, 0x5a, sizeof th);
  for (int is_client = 0; is_client < 2; is_client++) {
    unsigned char vd[GTLS_TLS12_VERIFY_LEN];
    ASSERT_EQ(t_tls12_finished_verify_data(tc.hash, t.master.data(), is_client, th, vd),
        GTLS_OK);
    EXPECT_EQ(t_tls12_finished_check(tc.hash, t.master.data(), is_client, th, vd, 12),
        GTLS_OK);
    for (size_t bit = 0; bit < 8 * sizeof vd; bit++) {
      unsigned char bad[sizeof vd];
      std::memcpy(bad, vd, sizeof vd);
      bad[bit / 8] ^= (unsigned char)(1u << (bit % 8));
      EXPECT_EQ(t_tls12_finished_check(tc.hash, t.master.data(), is_client, th, bad, 12),
          GTLS_ERR_FINISHED) << "bit " << bit;
    }
    unsigned char longer[13];
    std::memcpy(longer, vd, sizeof vd);
    longer[12] = 0;
    EXPECT_EQ(t_tls12_finished_check(tc.hash, t.master.data(), is_client, th, vd, 11),
        GTLS_ERR_FINISHED);
    EXPECT_EQ(t_tls12_finished_check(tc.hash, t.master.data(), is_client, th, longer, 13),
        GTLS_ERR_FINISHED);
    EXPECT_EQ(t_tls12_finished_check(tc.hash, t.master.data(), is_client, th, vd, 0),
        GTLS_ERR_FINISHED);
    /* Under the other hash the same bytes are another MAC. */
    GTLS_Hash other = tc.hash == GTLS_HASH_SHA256 ? GTLS_HASH_SHA384 : GTLS_HASH_SHA256;
    EXPECT_EQ(t_tls12_finished_check(other, t.master.data(), is_client, th, vd, 12),
        GTLS_ERR_FINISHED);
  }
}

INSTANTIATE_TEST_SUITE_P(Traces, Schedule12Trace, ::testing::ValuesIn(kTraceCases),
    [](const ::testing::TestParamInfo<TraceCase> & info) {
      return std::string(info.param.code);
    });

/* -------------------------------------------------------------- properties */

TEST(Schedule12, PrfOfAnyLengthIsAPrefixOfALongerOne) {
  /* P_hash is cut at the requested length, including within one HMAC block. */
  const Bytes secret = str("a secret");
  const Bytes seed = str("a seed");
  for (GTLS_Hash hash : {GTLS_HASH_SHA256, GTLS_HASH_SHA384}) {
    Bytes whole(200);
    ASSERT_EQ(gtls_tls12_prf(hash, secret.data(), secret.size(), "label", 5, seed.data(),
                  seed.size(), whole.data(), whole.size()),
        GTLS_OK);
    for (size_t n = 1; n <= whole.size(); n++) {
      Bytes part(n);
      ASSERT_EQ(gtls_tls12_prf(hash, secret.data(), secret.size(), "label", 5, seed.data(),
                    seed.size(), part.data(), n),
          GTLS_OK);
      ASSERT_EQ(part, Bytes(whole.begin(), whole.begin() + (std::ptrdiff_t)n)) << n;
    }
  }
}

TEST(Schedule12, PrfTakesAnEmptySecretLabelAndSeed) {
  /* HMAC allows an empty key, and NULL with a length of 0 is empty. The
   * result is not all zero, and differs from the result under a one-byte key
   * (not a zero byte: HMAC pads a short key with zeros, so "" and "\0" are
   * the same key). */
  for (GTLS_Hash hash : {GTLS_HASH_SHA256, GTLS_HASH_SHA384}) {
    unsigned char a[40];
    unsigned char b[40];
    ASSERT_EQ(gtls_tls12_prf(hash, nullptr, 0, nullptr, 0, nullptr, 0, a, sizeof a), GTLS_OK);
    EXPECT_FALSE(all_zero(a, sizeof a));
    const unsigned char one = 1;
    ASSERT_EQ(gtls_tls12_prf(hash, &one, 1, nullptr, 0, nullptr, 0, b, sizeof b), GTLS_OK);
    EXPECT_NE(Bytes(a, a + sizeof a), Bytes(b, b + sizeof b));
  }
}

TEST(Schedule12, EverySuiteSplitsItsKeyBlock) {
  struct Want {
    uint32_t suite;
    GTLS_Hash hash;
    size_t key_len;
    size_t iv_len;
  };
  const Want wants[] = {
      {GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, GTLS_HASH_SHA256, 16, 4},
      {GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256, GTLS_HASH_SHA256, 16, 4},
      {GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, GTLS_HASH_SHA384, 32, 4},
      {GTLS_TLS12_ECDHE_RSA_WITH_AES_256_GCM_SHA384, GTLS_HASH_SHA384, 32, 4},
      {GTLS_TLS12_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, GTLS_HASH_SHA256, 32, 12},
      {GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, GTLS_HASH_SHA256, 32, 12},
  };
  unsigned char master[GTLS_TLS12_MASTER_LEN];
  unsigned char cr[GTLS_TLS12_RANDOM_LEN];
  unsigned char sr[GTLS_TLS12_RANDOM_LEN];
  for (size_t i = 0; i < sizeof master; i++) {
    master[i] = (unsigned char)(i * 7 + 1);
  }
  std::memset(cr, 0xc1, sizeof cr);
  std::memset(sr, 0x5e, sizeof sr);
  for (const Want & w : wants) {
    SCOPED_TRACE(w.suite);
    /* A TLS 1.2 suite is not a TLS 1.3 one, and that answer did not move. */
    EXPECT_EQ(gtls_suite_valid(w.suite), 0);
    /* The one table of suites, which the record layer reads too. */
    GTLS_Hash ph = GTLS_HASH_NONE;
    GTLS_Aead pa = GTLS_AEAD_NONE;
    size_t pk = 0;
    size_t pv = 0;
    ASSERT_EQ(gtls_tls12_suite_params(w.suite, &ph, &pa, &pk, &pv), 1);
    EXPECT_EQ(ph, w.hash);
    EXPECT_EQ(pa, w.iv_len == 4 ? GTLS_AEAD_AES_GCM : GTLS_AEAD_CHACHA20);
    EXPECT_EQ(pk, w.key_len);
    EXPECT_EQ(pv, w.iv_len);
    EXPECT_EQ(gtls_tls12_suite_params(w.suite, nullptr, nullptr, nullptr, nullptr), 1);
    GTLS_Tls12Keys k;
    std::memset(&k, 0xaa, sizeof k);
    ASSERT_EQ(gtls_tls12_traffic_keys(w.suite, master, cr, sr, &k), GTLS_OK);
    EXPECT_EQ(k.key_len, w.key_len);
    EXPECT_EQ(k.iv_len, w.iv_len);
    Bytes kb(2 * w.key_len + 2 * w.iv_len);
    ASSERT_EQ(gtls_tls12_key_block(w.hash, master, cr, sr, kb.data(), kb.size()), GTLS_OK);
    size_t o = 0;
    EXPECT_EQ(Bytes(k.client_key, k.client_key + w.key_len),
        Bytes(kb.begin() + (std::ptrdiff_t)o, kb.begin() + (std::ptrdiff_t)(o + w.key_len)));
    o += w.key_len;
    EXPECT_EQ(Bytes(k.server_key, k.server_key + w.key_len),
        Bytes(kb.begin() + (std::ptrdiff_t)o, kb.begin() + (std::ptrdiff_t)(o + w.key_len)));
    o += w.key_len;
    EXPECT_EQ(Bytes(k.client_iv, k.client_iv + w.iv_len),
        Bytes(kb.begin() + (std::ptrdiff_t)o, kb.begin() + (std::ptrdiff_t)(o + w.iv_len)));
    o += w.iv_len;
    EXPECT_EQ(Bytes(k.server_iv, k.server_iv + w.iv_len),
        Bytes(kb.begin() + (std::ptrdiff_t)o, kb.begin() + (std::ptrdiff_t)(o + w.iv_len)));
    /* The bytes past each length are zero, not what was there before. */
    EXPECT_TRUE(all_zero(k.client_key + w.key_len, GTLS_KEY_MAX - w.key_len));
    EXPECT_TRUE(all_zero(k.server_key + w.key_len, GTLS_KEY_MAX - w.key_len));
    EXPECT_TRUE(all_zero(k.client_iv + w.iv_len, GTLS_IV_LEN - w.iv_len));
    EXPECT_TRUE(all_zero(k.server_iv + w.iv_len, GTLS_IV_LEN - w.iv_len));
  }
}

/* ---------------------------------------------------------------- bad args */

TEST(Schedule12Args, PrfRefusesAndWipes) {
  const unsigned char k[4] = {1, 2, 3, 4};
  unsigned char out[20];
  auto bad = [&](GTLS_Result r) {
    EXPECT_EQ(r, GTLS_ERR_INVALID);
    EXPECT_TRUE(all_zero(out, sizeof out));
    std::memset(out, 0xaa, sizeof out);
  };
  std::memset(out, 0xaa, sizeof out);
  bad(gtls_tls12_prf(GTLS_HASH_NONE, k, 4, "l", 1, k, 4, out, sizeof out));
  bad(gtls_tls12_prf((GTLS_Hash)7, k, 4, "l", 1, k, 4, out, sizeof out));
  bad(gtls_tls12_prf(GTLS_HASH_SHA256, nullptr, 4, "l", 1, k, 4, out, sizeof out));
  bad(gtls_tls12_prf(GTLS_HASH_SHA256, k, 4, nullptr, 1, k, 4, out, sizeof out));
  bad(gtls_tls12_prf(GTLS_HASH_SHA384, k, 4, "l", 1, nullptr, 4, out, sizeof out));
  EXPECT_EQ(gtls_tls12_prf(GTLS_HASH_SHA256, k, 4, "l", 1, k, 4, out, 0), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_tls12_prf(GTLS_HASH_SHA256, k, 4, "l", 1, k, 4, nullptr, 20), GTLS_ERR_INVALID);
}

TEST(Schedule12Args, MasterSecretRefusesAndWipes) {
  unsigned char pms[32];
  unsigned char sh[GTLS_HASH_MAX];
  unsigned char out[GTLS_TLS12_MASTER_LEN];
  std::memset(pms, 1, sizeof pms);
  std::memset(sh, 2, sizeof sh);
  auto bad = [&](GTLS_Result r) {
    EXPECT_EQ(r, GTLS_ERR_INVALID);
    EXPECT_TRUE(all_zero(out, sizeof out));
    std::memset(out, 0xaa, sizeof out);
  };
  std::memset(out, 0xaa, sizeof out);
  bad(gtls_tls12_master_secret(GTLS_HASH_NONE, pms, sizeof pms, sh, out));
  bad(gtls_tls12_master_secret(GTLS_HASH_SHA256, nullptr, sizeof pms, sh, out));
  bad(gtls_tls12_master_secret(GTLS_HASH_SHA256, pms, 0, sh, out));
  bad(gtls_tls12_master_secret(GTLS_HASH_SHA384, pms, sizeof pms, nullptr, out));
  EXPECT_EQ(gtls_tls12_master_secret(GTLS_HASH_SHA256, pms, sizeof pms, sh, nullptr),
      GTLS_ERR_INVALID);
  /* The session hash is one digest long: SHA-384 reads all 48 bytes. */
  unsigned char a[GTLS_TLS12_MASTER_LEN];
  unsigned char b[GTLS_TLS12_MASTER_LEN];
  ASSERT_EQ(gtls_tls12_master_secret(GTLS_HASH_SHA384, pms, sizeof pms, sh, a), GTLS_OK);
  sh[47] ^= 1;
  ASSERT_EQ(gtls_tls12_master_secret(GTLS_HASH_SHA384, pms, sizeof pms, sh, b), GTLS_OK);
  EXPECT_NE(Bytes(a, a + sizeof a), Bytes(b, b + sizeof b));
  /* And SHA-256 reads only 32. */
  ASSERT_EQ(gtls_tls12_master_secret(GTLS_HASH_SHA256, pms, sizeof pms, sh, a), GTLS_OK);
  sh[40] ^= 1;
  ASSERT_EQ(gtls_tls12_master_secret(GTLS_HASH_SHA256, pms, sizeof pms, sh, b), GTLS_OK);
  EXPECT_EQ(Bytes(a, a + sizeof a), Bytes(b, b + sizeof b));
}

TEST(Schedule12Args, KeyBlockRefusesAndWipes) {
  unsigned char m[GTLS_TLS12_MASTER_LEN];
  unsigned char r[GTLS_TLS12_RANDOM_LEN];
  unsigned char out[40];
  std::memset(m, 3, sizeof m);
  std::memset(r, 4, sizeof r);
  auto bad = [&](GTLS_Result res) {
    EXPECT_EQ(res, GTLS_ERR_INVALID);
    EXPECT_TRUE(all_zero(out, sizeof out));
    std::memset(out, 0xaa, sizeof out);
  };
  std::memset(out, 0xaa, sizeof out);
  bad(gtls_tls12_key_block(GTLS_HASH_NONE, m, r, r, out, sizeof out));
  bad(gtls_tls12_key_block(GTLS_HASH_SHA256, nullptr, r, r, out, sizeof out));
  bad(gtls_tls12_key_block(GTLS_HASH_SHA256, m, nullptr, r, out, sizeof out));
  bad(gtls_tls12_key_block(GTLS_HASH_SHA384, m, r, nullptr, out, sizeof out));
  EXPECT_EQ(gtls_tls12_key_block(GTLS_HASH_SHA256, m, r, r, out, 0), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_tls12_key_block(GTLS_HASH_SHA256, m, r, r, nullptr, 8), GTLS_ERR_INVALID);
}

TEST(Schedule12Args, TrafficKeysRefusesAndWipes) {
  unsigned char m[GTLS_TLS12_MASTER_LEN];
  unsigned char r[GTLS_TLS12_RANDOM_LEN];
  std::memset(m, 3, sizeof m);
  std::memset(r, 4, sizeof r);
  GTLS_Tls12Keys k;
  auto bad = [&](GTLS_Result res) {
    EXPECT_EQ(res, GTLS_ERR_INVALID);
    EXPECT_TRUE(all_zero(&k, sizeof k));
    std::memset(&k, 0xaa, sizeof k);
  };
  std::memset(&k, 0xaa, sizeof k);
  /* Unknown suites, the TLS 1.3 ones and the legacy 1.2 ones among them. */
  for (uint32_t suite : {0u, 0x1301u, 0x1302u, 0x1303u, 0xC02Du, 0xC02Eu, 0xC031u, 0xCCAAu,
           0x009Cu, 0xC013u, 0x10000u | 0xC02Bu}) {
    bad(gtls_tls12_traffic_keys(suite, m, r, r, &k));
    size_t untouched = 77;
    EXPECT_EQ(gtls_tls12_suite_params(suite, nullptr, nullptr, &untouched, nullptr), 0) << suite;
    EXPECT_EQ(untouched, 77u);
  }
  bad(gtls_tls12_traffic_keys(0xC02B, nullptr, r, r, &k));
  bad(gtls_tls12_traffic_keys(0xC02B, m, nullptr, r, &k));
  bad(gtls_tls12_traffic_keys(0xC02B, m, r, nullptr, &k));
  EXPECT_EQ(gtls_tls12_traffic_keys(0xC02B, m, r, r, nullptr), GTLS_ERR_INVALID);
}

/* The internal functions refuse a missing work area as they refuse any other
 * bad argument: the output they were given is wiped, so a caller that does
 * not check the result is never left holding a stale secret. */
TEST(Schedule12Args, AMissingWorkAreaIsRefusedAndTheOutputWiped) {
  const Bytes secret(48, 0x5a), seed(64, 0x17), m(48, 3), r(32, 4), th(48, 5);
  unsigned char out[48];
  std::memset(out, 0xaa, sizeof out);
  EXPECT_EQ(gtls_tls12_prf_in(GTLS_HASH_SHA256, secret.data(), secret.size(), "x", 1, seed.data(),
                seed.size(), out, sizeof out, nullptr), GTLS_ERR_INVALID);
  EXPECT_TRUE(all_zero(out, sizeof out)) << "the PRF";
  std::memset(out, 0xaa, sizeof out);
  EXPECT_EQ(gtls_tls12_master_secret_in(GTLS_HASH_SHA256, secret.data(), 32, th.data(), out, nullptr),
      GTLS_ERR_INVALID);
  EXPECT_TRUE(all_zero(out, GTLS_TLS12_MASTER_LEN)) << "the master secret";
  GTLS_Tls12Keys k;
  std::memset(&k, 0xaa, sizeof k);
  EXPECT_EQ(gtls_tls12_traffic_keys_in(0xC02Bu, m.data(), r.data(), r.data(), &k, nullptr),
      GTLS_ERR_INVALID);
  EXPECT_TRUE(all_zero(&k, sizeof k)) << "the traffic keys";
  std::memset(out, 0xaa, sizeof out);
  EXPECT_EQ(gtls_tls12_finished_verify_data(GTLS_HASH_SHA256, m.data(), 1, th.data(), out, nullptr),
      GTLS_ERR_INVALID);
  EXPECT_TRUE(all_zero(out, GTLS_TLS12_VERIFY_LEN)) << "the verify_data";
}

TEST(Schedule12Args, FinishedRefusesAndWipes) {
  unsigned char m[GTLS_TLS12_MASTER_LEN];
  unsigned char th[GTLS_HASH_MAX];
  unsigned char out[GTLS_TLS12_VERIFY_LEN];
  std::memset(m, 3, sizeof m);
  std::memset(th, 4, sizeof th);
  auto bad = [&](GTLS_Result res) {
    EXPECT_EQ(res, GTLS_ERR_INVALID);
    EXPECT_TRUE(all_zero(out, sizeof out));
    std::memset(out, 0xaa, sizeof out);
  };
  std::memset(out, 0xaa, sizeof out);
  bad(t_tls12_finished_verify_data(GTLS_HASH_NONE, m, 1, th, out));
  bad(t_tls12_finished_verify_data(GTLS_HASH_SHA256, nullptr, 1, th, out));
  bad(t_tls12_finished_verify_data(GTLS_HASH_SHA256, m, 0, nullptr, out));
  EXPECT_EQ(t_tls12_finished_verify_data(GTLS_HASH_SHA256, m, 1, th, nullptr),
      GTLS_ERR_INVALID);

  unsigned char got[GTLS_TLS12_VERIFY_LEN] = {0};
  EXPECT_EQ(t_tls12_finished_check(GTLS_HASH_NONE, m, 1, th, got, 12), GTLS_ERR_INVALID);
  EXPECT_EQ(t_tls12_finished_check(GTLS_HASH_SHA256, m, 1, th, nullptr, 12),
      GTLS_ERR_INVALID);
  EXPECT_EQ(t_tls12_finished_check(GTLS_HASH_SHA256, nullptr, 1, th, got, 12),
      GTLS_ERR_INVALID);
  EXPECT_EQ(t_tls12_finished_check(GTLS_HASH_SHA256, m, 1, nullptr, got, 12),
      GTLS_ERR_INVALID);
  /* A bad pointer is reported as one whatever the length. */
  EXPECT_EQ(t_tls12_finished_check(GTLS_HASH_SHA256, nullptr, 1, th, got, 11),
      GTLS_ERR_INVALID);
  EXPECT_EQ(t_tls12_finished_check(GTLS_HASH_SHA256, m, 1, nullptr, got, 13),
      GTLS_ERR_INVALID);
}

/* The temporaries of the PRF, the key block and the Finished check are in the
 * caller's GTLS_Prf12Scratch, so a test can see each of them wiped: the
 * keyed HMAC state, A(i), the output block, the key block before its split
 * and the expected verify_data. Each call that succeeds is made into a
 * zeroed area, which it writes (every case below reaches the member) and
 * must leave zero again. Every refusal happens on the arguments, before any
 * work: no refusal is possible once a temporary holds a secret (an HMAC over
 * a live context does not fail), so a refused call is made into an area
 * filled with a pattern and must leave it exactly as it was, which fails if
 * a refusal ever moves after the work starts without a wipe. A connection
 * passes its own (GTLS_Scratch::prf12), which every loopback test asks after
 * every call. */
namespace schedule12test {

struct Area {
  GTLS_Prf12Scratch w;
  Area() { std::memset(&w, 0, sizeof w); }
  explicit Area(unsigned char fill) { std::memset(&w, fill, sizeof w); }
  /* Every byte still the fill: the call wrote nothing. */
  void expect_untouched(unsigned char fill, const char * what) const {
    const unsigned char * p = reinterpret_cast<const unsigned char *>(&w);
    size_t changed = 0;
    for (size_t i = 0; i < sizeof w; i++) {
      changed += p[i] != fill;
    }
    EXPECT_EQ(changed, 0u) << what << ": a refusal wrote into the work area";
  }
  /* The members, one by one, so a failure names the one left behind. */
  void expect_zero(const char * what) const {
    EXPECT_TRUE(all_zero(&w.hmac, sizeof w.hmac)) << what << ": the HMAC state";
    EXPECT_TRUE(all_zero(w.a, sizeof w.a)) << what << ": A(i)";
    EXPECT_TRUE(all_zero(w.block, sizeof w.block)) << what << ": the output block";
    EXPECT_TRUE(all_zero(w.key_block, sizeof w.key_block)) << what << ": the key block";
    EXPECT_TRUE(all_zero(w.want, sizeof w.want)) << what << ": the expected verify_data";
  }
};

}  // namespace schedule12test

TEST(Schedule12Wipe, ThePrfLeavesItsHmacStateAndBlocksZero) {
  using schedule12test::Area;
  const Bytes secret(48, 0x5a), seed(64, 0x17);
  for (GTLS_Hash h : {GTLS_HASH_SHA256, GTLS_HASH_SHA384}) {
    /* 1, 2 and 3 blocks of output: the chaining of A(i) is reached from the second. */
    for (size_t len : {static_cast<size_t>(12), static_cast<size_t>(48), static_cast<size_t>(104)}) {
      SCOPED_TRACE(len);
      Area area;
      Bytes out(len), want(len);
      ASSERT_EQ(gtls_tls12_prf_in(h, secret.data(), secret.size(), "test label", 10, seed.data(),
                    seed.size(), out.data(), out.size(), &area.w), GTLS_OK);
      area.expect_zero("gtls_tls12_prf_in");
      ASSERT_EQ(gtls_tls12_prf(h, secret.data(), secret.size(), "test label", 10, seed.data(),
                    seed.size(), want.data(), want.size()), GTLS_OK);
      EXPECT_EQ(out, want) << "the public function is the same PRF";
      EXPECT_FALSE(all_zero(out.data(), out.size()));
    }
  }
  Area refused(0xa5);
  unsigned char out[16];
  EXPECT_EQ(gtls_tls12_prf_in(GTLS_HASH_NONE, secret.data(), secret.size(), "x", 1, nullptr, 0, out,
                sizeof out, &refused.w), GTLS_ERR_INVALID);
  refused.expect_untouched(0xa5, "a refused PRF");
  EXPECT_EQ(gtls_tls12_prf_in(GTLS_HASH_SHA256, secret.data(), secret.size(), "x", 1, nullptr, 0, out,
                sizeof out, nullptr), GTLS_ERR_INVALID)
      << "no work area is refused";
}

TEST(Schedule12Wipe, TheMasterSecretAndTheKeysLeaveTheirWorkAreaZero) {
  using schedule12test::Area;
  const Bytes pms(32, 0x21), session_hash(48, 0x22), cr(32, 0x23), sr(32, 0x24);
  for (uint32_t suite : {0xC02Bu, 0xC02Fu, 0xC02Cu, 0xC030u, 0xCCA9u, 0xCCA8u}) {
    SCOPED_TRACE(suite);
    GTLS_Hash h = GTLS_HASH_NONE;
    ASSERT_TRUE(gtls_tls12_suite_params(suite, &h, nullptr, nullptr, nullptr));
    Area area;
    unsigned char master[GTLS_TLS12_MASTER_LEN];
    ASSERT_EQ(gtls_tls12_master_secret_in(h, pms.data(), pms.size(), session_hash.data(), master,
                  &area.w), GTLS_OK);
    area.expect_zero("gtls_tls12_master_secret_in");
    GTLS_Tls12Keys k, want;
    ASSERT_EQ(gtls_tls12_traffic_keys_in(suite, master, cr.data(), sr.data(), &k, &area.w), GTLS_OK);
    area.expect_zero("gtls_tls12_traffic_keys_in");
    ASSERT_EQ(gtls_tls12_traffic_keys(suite, master, cr.data(), sr.data(), &want), GTLS_OK);
    EXPECT_EQ(std::memcmp(&k, &want, sizeof k), 0) << "the public function splits the same block";
    std::memset(&k, 0, sizeof k);
    std::memset(&want, 0, sizeof want);
  }
  Area refused(0xa5);
  GTLS_Tls12Keys k;
  unsigned char master[GTLS_TLS12_MASTER_LEN];
  EXPECT_EQ(gtls_tls12_traffic_keys_in(0x1301u, pms.data(), cr.data(), sr.data(), &k, &refused.w),
      GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_tls12_master_secret_in(GTLS_HASH_SHA256, nullptr, 32, session_hash.data(), master,
                &refused.w), GTLS_ERR_INVALID);
  refused.expect_untouched(0xa5, "refused calls");
}

TEST(Schedule12Wipe, TheFinishedCheckLeavesTheExpectedValueZero) {
  using schedule12test::Area;
  const Bytes master(48, 0x31), th(48, 0x32);
  for (GTLS_Hash h : {GTLS_HASH_SHA256, GTLS_HASH_SHA384}) {
    for (int is_client : {0, 1}) {
      Area area;
      unsigned char vd[GTLS_TLS12_VERIFY_LEN];
      ASSERT_EQ(gtls_tls12_finished_verify_data(h, master.data(), is_client, th.data(), vd, &area.w),
          GTLS_OK);
      area.expect_zero("gtls_tls12_finished_verify_data");
      EXPECT_EQ(gtls_tls12_finished_check(h, master.data(), is_client, th.data(), vd, sizeof vd, &area.w),
          GTLS_OK);
      area.expect_zero("a Finished that matches");
      vd[5] ^= 1;
      EXPECT_EQ(gtls_tls12_finished_check(h, master.data(), is_client, th.data(), vd, sizeof vd, &area.w),
          GTLS_ERR_FINISHED);
      area.expect_zero("a Finished that differs");
      EXPECT_EQ(gtls_tls12_finished_check(h, master.data(), is_client, th.data(), vd, 11, &area.w),
          GTLS_ERR_FINISHED);
      area.expect_zero("a Finished of the wrong length");
    }
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
