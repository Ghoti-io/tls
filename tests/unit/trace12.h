/**
 * @file
 *
 * The recorded TLS 1.2 handshakes in tests/data/trace12, and a reference for
 * their protected records that shares no code with src/record.
 *
 * tools/oracle/record-trace12.py recorded each one: an OpenSSL client and
 * server, the keylog's master secret, and both directions' bytes. The loader
 * splits a direction into records, the handshake messages before
 * ChangeCipherSpec, and the records after it.
 *
 * The reference AEAD record (RFC 5246 section 6.2.3.3) is written out here
 * from the RFCs and calls the AEADs directly:
 * - the additional data is seq_num, type, version and the plaintext's length;
 * - AES-GCM (an IV of 4 bytes): the nonce is the 4-byte salt and the
 *   record's 8-byte explicit part (RFC 5288 section 3), which goes in front
 *   of the ciphertext;
 * - ChaCha20-Poly1305 (an IV of 12 bytes): the nonce is the IV XORed with the
 *   sequence number, left-padded to 12 bytes, and nothing explicit is sent
 *   (RFC 7905 section 2).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GTLS_TEST_TRACE12_H
#define GHOTI_IO_GTLS_TEST_TRACE12_H

#include "test_helpers.h"

#include <ghoti.io/security/aes_gcm.h>
#include <ghoti.io/security/chacha20_poly1305.h>

/* Named, not anonymous: see test_negative.cpp. */
namespace trace12 {

using gtlstest::Bytes;

/** One TLS record as it was on the wire. */
struct Record {
  unsigned type;
  unsigned version;
  Bytes body;
};

/** A recorded handshake: tests/data/trace12/<suite>.trace. */
struct Trace {
  uint32_t suite = 0;
  Bytes keylog_random;
  Bytes master;
  std::vector<Record> c2s;
  std::vector<Record> s2c;
  Bytes app_c2s;
  Bytes app_s2c;
};

inline std::vector<Record> records(const Bytes & stream) {
  std::vector<Record> out;
  size_t i = 0;
  while (i + 5 <= stream.size()) {
    size_t len = (size_t)stream[i + 3] << 8 | stream[i + 4];
    EXPECT_LE(i + 5 + len, stream.size()) << "a record runs past the end of the stream";
    if (i + 5 + len > stream.size()) {
      break;
    }
    Record r;
    r.type = stream[i];
    r.version = (unsigned)stream[i + 1] << 8 | stream[i + 2];
    r.body.assign(stream.begin() + (std::ptrdiff_t)(i + 5),
        stream.begin() + (std::ptrdiff_t)(i + 5 + len));
    out.push_back(r);
    i += 5 + len;
  }
  EXPECT_EQ(i, stream.size()) << "bytes after the last whole record";
  return out;
}

inline Trace load_trace(const std::string & code) {
  Trace t;
  std::ifstream in(gtlstest::data_dir() + "/trace12/" + code + ".trace");
  EXPECT_TRUE(in.good()) << code;
  std::string line;
  std::map<std::string, std::string> f;
  while (std::getline(in, line)) {
    if (line.empty() || line[0] == '#') {
      continue;
    }
    size_t sp = line.find(' ');
    f[line.substr(0, sp)] = line.substr(sp + 1);
  }
  t.suite = (uint32_t)std::stoul(f["suite"], nullptr, 16);
  std::istringstream kl(f["keylog"]);
  std::string label, random, master;
  kl >> label >> random >> master;
  EXPECT_EQ(label, "CLIENT_RANDOM");
  t.keylog_random = gtlstest::from_hex(random);
  t.master = gtlstest::from_hex(master);
  t.c2s = records(gtlstest::from_hex(f["c2s"]));
  t.s2c = records(gtlstest::from_hex(f["s2c"]));
  t.app_c2s = gtlstest::from_hex(f["app.c2s"]);
  t.app_s2c = gtlstest::from_hex(f["app.s2c"]);
  return t;
}

/** The handshake messages in the plaintext records before ChangeCipherSpec. */
inline std::vector<Bytes> plain_messages(const std::vector<Record> & recs) {
  Bytes hs;
  for (const Record & r : recs) {
    if (r.type == 20) {
      break;
    }
    if (r.type == 22) {
      gtlstest::append(hs, r.body.begin(), r.body.end());
    }
  }
  std::vector<Bytes> out;
  size_t i = 0;
  while (i + 4 <= hs.size()) {
    size_t len = (size_t)hs[i + 1] << 16 | (size_t)hs[i + 2] << 8 | hs[i + 3];
    if (i + 4 + len > hs.size()) {
      ADD_FAILURE() << "a handshake message runs past its records";
      break;
    }
    out.emplace_back(hs.begin() + (std::ptrdiff_t)i,
        hs.begin() + (std::ptrdiff_t)(i + 4 + len));
    i += 4 + len;
  }
  EXPECT_EQ(i, hs.size());
  return out;
}

/** The records after ChangeCipherSpec: the ones under the new keys. */
inline std::vector<Record> protected_records(const std::vector<Record> & recs) {
  std::vector<Record> out;
  bool after = false;
  for (const Record & r : recs) {
    if (after) {
      out.push_back(r);
    } else if (r.type == 20) {
      after = true;
    }
  }
  return out;
}

/** ClientHello.random or ServerHello.random: after the type, length and version. */
inline Bytes hello_random(const Bytes & msg) {
  if (msg.size() < 4 + 2 + 32) {
    ADD_FAILURE() << "a hello too short for its random";
    return Bytes();
  }
  return Bytes(msg.begin() + 6, msg.begin() + 6 + 32);
}

/* ------------------------------------------------------------ the reference */

/** One direction's write key and IV, as the key block split them. */
struct RefKeys {
  const unsigned char * key;
  size_t key_len;
  const unsigned char * iv;
  bool gcm;   ///< an IV of 4 bytes: AES-GCM; of 12: ChaCha20-Poly1305
};

/** The direction's keys from @p k; false when the IV length is neither AEAD's. */
inline bool ref_keys(const GTLS_Tls12Keys & k, bool client, RefKeys * out) {
  out->key = client ? k.client_key : k.server_key;
  out->key_len = k.key_len;
  out->iv = client ? k.client_iv : k.server_iv;
  out->gcm = k.iv_len == 4;
  return k.iv_len == 4 || k.iv_len == 12;
}

/** Bytes before the ciphertext: the explicit nonce of AES-GCM, none for ChaCha20. */
inline size_t ref_explicit_len(const RefKeys & k) {
  return k.gcm ? 8 : 0;
}

/** seq_num(8) || type || version(2) || length(2). */
inline void ref_aad(uint64_t seq, unsigned type, unsigned version, size_t len,
    unsigned char aad[13]) {
  for (int i = 0; i < 8; i++) {
    aad[i] = (unsigned char)(seq >> (56 - 8 * i));
  }
  aad[8] = (unsigned char)type;
  aad[9] = (unsigned char)(version >> 8);
  aad[10] = (unsigned char)version;
  aad[11] = (unsigned char)(len >> 8);
  aad[12] = (unsigned char)len;
}

/** The nonce: salt || @p explicit8 for AES-GCM, the IV XOR @p seq for ChaCha20. */
inline void ref_nonce(const RefKeys & k, uint64_t seq, const unsigned char * explicit8,
    unsigned char nonce[12]) {
  if (k.gcm) {
    std::memcpy(nonce, k.iv, 4);
    std::memcpy(nonce + 4, explicit8, 8);
  } else {
    std::memcpy(nonce, k.iv, 12);
    for (int i = 0; i < 8; i++) {
      nonce[4 + i] ^= (unsigned char)(seq >> (56 - 8 * i));
    }
  }
}

/**
 * Open the body of record @p r as record number @p seq into @p pt. The
 * explicit part, for AES-GCM, is the record's own.
 */
inline bool ref_open(const RefKeys & k, uint64_t seq, const Record & r, Bytes * pt) {
  const size_t explicit_len = ref_explicit_len(k);
  if (r.body.size() < explicit_len + 16) {
    return false;
  }
  const size_t pt_len = r.body.size() - explicit_len - 16;
  unsigned char nonce[12];
  unsigned char aad[13];
  ref_nonce(k, seq, r.body.data(), nonce);
  ref_aad(seq, r.type, r.version, pt_len, aad);
  const unsigned char * ct = r.body.data() + explicit_len;
  Bytes out(pt_len + 1);
  GSEC_Result g = k.gcm
      ? gsec_aes_gcm_decrypt(k.key, k.key_len, nonce, 12, aad, 13, ct, pt_len, out.data(),
            ct + pt_len, 16)
      : gsec_chacha20_poly1305_decrypt(k.key, nonce, aad, 13, ct, pt_len, out.data(),
            ct + pt_len);
  if (g != GSEC_OK) {
    return false;
  }
  out.resize(pt_len);
  *pt = out;
  return true;
}

/**
 * The body of record number @p seq holding @p pt. For AES-GCM the explicit
 * part is @p explicit8, written in front of the ciphertext; ChaCha20 ignores
 * it. Empty on failure.
 */
inline Bytes ref_seal(const RefKeys & k, uint64_t seq, unsigned type, unsigned version,
    const Bytes & pt, const unsigned char * explicit8) {
  const size_t explicit_len = ref_explicit_len(k);
  Bytes body(explicit_len + pt.size() + 16);
  unsigned char nonce[12];
  unsigned char aad[13];
  if (explicit_len != 0) {
    std::memcpy(body.data(), explicit8, explicit_len);
  }
  ref_nonce(k, seq, body.data(), nonce);
  ref_aad(seq, type, version, pt.size(), aad);
  unsigned char * ct = body.data() + explicit_len;
  GSEC_Result g = k.gcm
      ? gsec_aes_gcm_encrypt(k.key, k.key_len, nonce, 12, aad, 13, pt.data(), pt.size(), ct,
            ct + pt.size(), 16)
      : gsec_chacha20_poly1305_encrypt(k.key, nonce, aad, 13, pt.data(), pt.size(), ct,
            ct + pt.size());
  return g == GSEC_OK ? body : Bytes();
}

/** The 8 bytes of @p seq, big-endian: the explicit part this library sends. */
inline Bytes be64(uint64_t seq) {
  Bytes out(8);
  for (int i = 0; i < 8; i++) {
    out[(size_t)i] = (unsigned char)(seq >> (56 - 8 * i));
  }
  return out;
}

/** What one direction's protected records hold, once opened. */
struct Opened {
  std::vector<Record> plain;   ///< type, version and plaintext of each
};

/**
 * Open every record of one direction with the reference, and seal each
 * plaintext again with the record's own explicit part: it must give the
 * recorded bytes. A failure is reported in @p why rather than as a test
 * failure, so the planted run can expect one.
 */
inline bool open_direction(const std::vector<Record> & recs, const GTLS_Tls12Keys & k,
    bool client, Opened * out, std::string * why) {
  RefKeys rk;
  if (!ref_keys(k, client, &rk)) {
    *why = "an IV length of neither AEAD";
    return false;
  }
  uint64_t seq = 0;
  for (const Record & r : recs) {
    if (r.body.size() < ref_explicit_len(rk) + 16) {
      *why = "a protected record shorter than its nonce and tag";
      return false;
    }
    Bytes pt;
    if (!ref_open(rk, seq, r, &pt)) {
      *why = "record " + std::to_string(seq) + " does not open";
      return false;
    }
    if (ref_seal(rk, seq, r.type, r.version, pt, r.body.data()) != r.body) {
      *why = "record " + std::to_string(seq) + " sealed again is not the recorded bytes";
      return false;
    }
    Record p;
    p.type = r.type;
    p.version = r.version;
    p.body = pt;
    out->plain.push_back(p);
    seq++;
  }
  return true;
}

}  // namespace trace12

#endif /* GHOTI_IO_GTLS_TEST_TRACE12_H */
