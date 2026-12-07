/**
 * @file
 *
 * Shared helpers for the Ghoti.io TLS unit tests: the vector loader for the
 * RFC 8448 files, a scripted random source, and the pieces that put a
 * connection through a flight.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GTLS_TEST_HELPERS_H
#define GHOTI_IO_GTLS_TEST_HELPERS_H

#include <gtest/gtest.h>

#include <ghoti.io/tls/tls.h>
#include <ghoti.io/security/security.h>

/* The internal headers are C and have no extern "C" of their own. */
extern "C" {
#include "../src/client/client_internal.h"
#include "../src/core/core_internal.h"
}

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace gtlstest {

typedef std::vector<unsigned char> Bytes;

/** Append [first, last) to v. GCC 16.2 reports vector::insert of a range into
 *  a short vector as writing past it, and -Werror makes that a failed build,
 *  so the result is made at its final size instead. */
template <typename It>
inline void append(Bytes & v, It first, It last) {
  Bytes out(v.size() + static_cast<size_t>(last - first));
  std::copy(v.begin(), v.end(), out.begin());
  std::copy(first, last, out.begin() + static_cast<std::ptrdiff_t>(v.size()));
  v.swap(out);
}

/** Directory holding the checked-in data. The Makefile bakes in
 *  GTLS_TEST_DATA so the binaries can run from the build tree. */
inline std::string data_dir() {
  const char * env = std::getenv("GTLS_TEST_DATA");
  if (env != nullptr && env[0] != '\0') {
    return std::string(env);
  }
#ifdef GTLS_TEST_DATA
  return std::string(GTLS_TEST_DATA);
#else
  return std::string("tests/data");
#endif
}

inline Bytes from_hex(const std::string & text) {
  Bytes out;
  for (size_t i = 0; i + 1 < text.size(); i += 2) {
    out.push_back(static_cast<unsigned char>(std::stoi(text.substr(i, 2), nullptr, 16)));
  }
  return out;
}

inline std::string to_hex(const Bytes & b) {
  static const char digits[] = "0123456789abcdef";
  std::string out;
  for (unsigned char c : b) {
    out += digits[c >> 4];
    out += digits[c & 15];
  }
  return out;
}

/**
 * One of the .vec files under tests/data: by default rfc8448, which
 * tools/extract-rfc8448.py wrote; or another directory, such as nist12, which
 * tools/extract-nist12.py wrote. A file of many cases names each vector
 * `<case>.<field>` and states its case count in a `# cases: N` line, which
 * is kept as declared_cases() (-1 when there is none).
 */
class Vec {
 public:
  explicit Vec(const std::string & name) : Vec("rfc8448", name) {}
  Vec(const std::string & dir, const std::string & name) {
    std::ifstream in(data_dir() + "/" + dir + "/" + name + ".vec");
    EXPECT_TRUE(in.good()) << dir << "/" << name;
    std::string line;
    const std::string cases = "# cases: ";
    while (std::getline(in, line)) {
      if (line.compare(0, cases.size(), cases) == 0) {
        try {
          declared_ = std::stol(line.substr(cases.size()));
        } catch (const std::exception &) {
          ADD_FAILURE() << dir << "/" << name << ": malformed header line: " << line;
        }
      }
      if (line.empty() || line[0] == '#') {
        continue;
      }
      size_t sp = line.find(' ');
      map_[line.substr(0, sp)] = from_hex(line.substr(sp + 1));
    }
  }
  /** Every case name: the part of a vector's name before its last dot. */
  std::vector<std::string> cases() const {
    std::set<std::string> seen;
    for (const auto & kv : map_) {
      seen.insert(kv.first.substr(0, kv.first.rfind('.')));
    }
    return std::vector<std::string>(seen.begin(), seen.end());
  }
  long declared_cases() const { return declared_; }
  const Bytes & operator[](const std::string & key) const {
    auto it = map_.find(key);
    EXPECT_TRUE(it != map_.end()) << "no vector " << key;
    static const Bytes empty;
    return it == map_.end() ? empty : it->second;
  }
  bool has(const std::string & key) const { return map_.count(key) != 0; }
  size_t size() const { return map_.size(); }

 private:
  std::map<std::string, Bytes> map_;
  long declared_ = -1;
};

inline Bytes cat(const Bytes & a, const Bytes & b) {
  Bytes out = a;
  out.insert(out.end(), b.begin(), b.end());
  return out;
}

/** A random source that returns scripted chunks, then fails the test. */
struct ScriptedRandom {
  std::deque<Bytes> chunks;
  int draws = 0;
  static GTLS_Result fn(void * user, void * out, size_t n) {
    ScriptedRandom * self = static_cast<ScriptedRandom *>(user);
    self->draws++;
    if (self->chunks.empty()) {
      ADD_FAILURE() << "random drawn with nothing scripted";
      return GTLS_ERR_IO;
    }
    Bytes chunk = self->chunks.front();
    self->chunks.pop_front();
    EXPECT_EQ(chunk.size(), n);
    if (chunk.size() != n) {
      return GTLS_ERR_IO;
    }
    std::memcpy(out, chunk.data(), n);
    return GTLS_OK;
  }
};

/** A chain verdict that is whatever the test says, counted. */
struct FixedVerdict {
  GTLS_Result result = GTLS_OK;
  int calls = 0;
  static GTLS_Result fn(void * user, const GTLS_Conn *, const GTLS_CertificateMsg *,
      int64_t) {
    FixedVerdict * self = static_cast<FixedVerdict *>(user);
    self->calls++;
    return self->result;
  }
};

/** gtls_conn_server_name_acknowledged as a plain value, failing the test if it errs. */
inline int sni_ack(const GTLS_Conn * c) {
  int v = -1;
  EXPECT_EQ(gtls_conn_server_name_acknowledged(c, &v), GTLS_OK);
  return v;
}

/** An empty trust store, for the tests that supply their own verdict. */
struct EmptyTrust {
  GCERT_TrustStore * store = nullptr;
  EmptyTrust() { EXPECT_EQ(gcert_trust_new(nullptr, nullptr, &store), GCERT_OK); }
  ~EmptyTrust() { gcert_trust_free(store); }
};

/*
 * The functions that take a work area the caller owns, with one that is checked:
 * zero going in (a state the library promises between calls) and zero coming
 * out, whatever the call returned. A wipe taken out of one of them fails here.
 */
inline bool all_zero(const void * p, size_t n) {
  const unsigned char * b = static_cast<const unsigned char *>(p);
  for (size_t i = 0; i < n; i++) {
    if (b[i] != 0) {
      return false;
    }
  }
  return true;
}

inline GTLS_Result t_finished_verify_data(GTLS_Hash hash, const void * base, const void * th, void * out) {
  GTLS_MacScratch m;
  std::memset(&m, 0, sizeof m);
  GTLS_Result r = gtls_finished_verify_data(hash, base, th, out, &m);
  EXPECT_TRUE(all_zero(&m, sizeof m)) << "gtls_finished_verify_data left its work area";
  return r;
}

inline GTLS_Result t_finished_check(GTLS_Hash hash, const void * base, const void * th, const void * got, size_t got_len) {
  GTLS_MacScratch m;
  std::memset(&m, 0, sizeof m);
  GTLS_Result r = gtls_finished_check(hash, base, th, got, got_len, &m);
  EXPECT_TRUE(all_zero(&m, sizeof m)) << "gtls_finished_check left its work area";
  return r;
}

inline GTLS_Result t_binder_compute(GTLS_Hash hash, const void * psk, size_t psk_len, const void * th, void * out) {
  GTLS_MacScratch m;
  std::memset(&m, 0, sizeof m);
  GTLS_Result r = gtls_binder_compute(hash, psk, psk_len, th, out, &m);
  EXPECT_TRUE(all_zero(&m, sizeof m)) << "gtls_binder_compute left its work area";
  return r;
}

inline GTLS_Result t_binder_check(GTLS_Hash hash, const void * psk, size_t psk_len, const void * th, const void * got, size_t got_len) {
  GTLS_MacScratch m;
  std::memset(&m, 0, sizeof m);
  GTLS_Result r = gtls_binder_check(hash, psk, psk_len, th, got, got_len, &m);
  EXPECT_TRUE(all_zero(&m, sizeof m)) << "gtls_binder_check left its work area";
  return r;
}

inline GTLS_Result t_tls12_finished_verify_data(GTLS_Hash hash, const void * master, int is_client,
    const void * th, void * out12) {
  GTLS_Prf12Scratch w;
  std::memset(&w, 0, sizeof w);
  GTLS_Result r = gtls_tls12_finished_verify_data(hash, master, is_client, th, out12, &w);
  EXPECT_TRUE(all_zero(&w, sizeof w)) << "gtls_tls12_finished_verify_data left its work area";
  return r;
}

inline GTLS_Result t_tls12_finished_check(GTLS_Hash hash, const void * master, int is_client,
    const void * th, const void * got, size_t got_len) {
  GTLS_Prf12Scratch w;
  std::memset(&w, 0, sizeof w);
  GTLS_Result r = gtls_tls12_finished_check(hash, master, is_client, th, got, got_len, &w);
  EXPECT_TRUE(all_zero(&w, sizeof w)) << "gtls_tls12_finished_check left its work area";
  return r;
}

inline GTLS_Result t_record_next_secret(uint32_t suite, const void * secret, void * out) {
  unsigned char tmp[GTLS_HASH_MAX];
  std::memset(tmp, 0, sizeof tmp);
  GTLS_Result r = gtls_record_next_secret(suite, secret, out, tmp);
  EXPECT_TRUE(all_zero(tmp, sizeof tmp)) << "gtls_record_next_secret left its work area";
  return r;
}

inline GTLS_Result t_ticket_open(const GTLS_TicketKey * keys, size_t count, int64_t now,
    const unsigned char * ticket, size_t len, GTLS_TicketPlain * out, uint16_t version = 0x0304) {
  GTLS_TicketScratch w;
  std::memset(&w, 0, sizeof w);
  GTLS_Result r = gtls_ticket_open(keys, count, now, version, ticket, len, out, &w,
      gtls_allocator_default());
  EXPECT_TRUE(all_zero(&w, sizeof w)) << "gtls_ticket_open left its work area";
  return r;
}

inline GTLS_Result t_ticket_seal(const GTLS_TicketKey * keys, size_t count, int64_t now,
    const unsigned char * nonce, const GTLS_TicketPlain * p, unsigned char * out, size_t cap,
    size_t * out_len) {
  GTLS_TicketScratch w;
  std::memset(&w, 0, sizeof w);
  GTLS_Result r = gtls_ticket_seal(keys, count, now, nonce, p, out, cap, out_len, &w);
  EXPECT_TRUE(all_zero(&w, sizeof w)) << "gtls_ticket_seal left its work area";
  return r;
}

/** After any call into a connection, failed or not: nothing secret is left in its scratch. */
#define EXPECT_SCRATCH_WIPED(conn) \
  EXPECT_TRUE(gtls_conn_scratch_is_wiped(conn)) << "a connection call left a secret in its scratch"

} /* namespace gtlstest */

#endif /* GHOTI_IO_GTLS_TEST_HELPERS_H */
