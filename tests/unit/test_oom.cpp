/**
 * @file
 *
 * Running out of memory while signing or verifying a handshake signature is
 * reported as that, never as a bad signature: ML-DSA allocates in both. The
 * calls this library makes into `certificate` are wrapped by the linker to
 * fail on demand, on Linux (see the Makefile).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "clientauth.h"

#ifdef __linux__

/* The wrapped names are the versioned ones the macros expand to. */
#define GTLS_T_CAT(a, b) a##b
#define GTLS_T_XCAT(a, b) GTLS_T_CAT(a, b)

namespace {

/* Which call to fail, counting from 1; 0 for none. And the calls so far. */
int g_fail_verify = 0;
int g_verifies = 0;
int g_fail_sign = 0;
int g_signs = 0;

}  // namespace

#define GTLS_T_WRAP_VERIFY(fn) \
  extern "C" GCERT_Result GTLS_T_XCAT(__real_, fn)(const GCERT_X509 *, GCERT_SigScheme, \
      const void *, size_t, const void *, size_t); \
  extern "C" GCERT_Result GTLS_T_XCAT(__wrap_, fn)(const GCERT_X509 * cert, \
      GCERT_SigScheme scheme, const void * msg, size_t msg_len, const void * sig, \
      size_t sig_len) { \
    if (++g_verifies == g_fail_verify) { \
      return GCERT_ERR_OOM; \
    } \
    return GTLS_T_XCAT(__real_, fn)(cert, scheme, msg, msg_len, sig, sig_len); \
  }

#define GTLS_T_WRAP_SIGN(fn) \
  extern "C" GCERT_Result GTLS_T_XCAT(__real_, fn)(const GCERT_Key *, GCERT_SigScheme, \
      const void *, size_t, void *, size_t, size_t *); \
  extern "C" GCERT_Result GTLS_T_XCAT(__wrap_, fn)(const GCERT_Key * key, \
      GCERT_SigScheme scheme, const void * msg, size_t msg_len, void * out, size_t cap, \
      size_t * out_len) { \
    if (++g_signs == g_fail_sign) { \
      *out_len = 0; \
      return GCERT_ERR_OOM; \
    } \
    return GTLS_T_XCAT(__real_, fn)(key, scheme, msg, msg_len, out, cap, out_len); \
  }

GTLS_T_WRAP_VERIFY(gcert_x509_verify_signature)
GTLS_T_WRAP_VERIFY(gcert_x509_verify_signature_tls12)
GTLS_T_WRAP_SIGN(gcert_key_sign)
GTLS_T_WRAP_SIGN(gcert_key_sign_tls12)

using namespace gtlstest;

namespace {

/*
 * One handshake with client authentication, in which the nth signature (the
 * server's is the first, the client's the second) or the nth verification
 * (the client's of the server's, then the server's of the client's) finds no
 * memory. The end that was doing it says so.
 */
void run_out(unsigned versions, int sign, int verify) {
  ClientCa ca("oom", 0x60);
  std::unique_ptr<Cred> client = ca.leaf();
  Mtls<Pair> m(GTLS_CLIENT_AUTH_REQUIRE, {ca.root});
  m.p.scfg.versions = versions;
  m.p.ccfg.versions = versions;
  m.shorthand(*client);
  ASSERT_EQ(m.p.build(), GTLS_OK);
  g_signs = g_verifies = 0;
  g_fail_sign = sign;
  g_fail_verify = verify;
  m.p.run();
  g_fail_sign = g_fail_verify = 0;
  ASSERT_GE(g_signs, sign) << "the wrap is not in the link, or nothing signed";
  ASSERT_GE(g_verifies, verify) << "the wrap is not in the link, or nothing verified";

  const bool at_server = sign == 1 || verify == 2;
  const GTLS_Conn * end = at_server ? m.p.s.conn : m.p.c.conn;
  EXPECT_EQ(gtls_conn_failure(end), GTLS_ERR_OOM) << m.why();
  EXPECT_EQ(gtls_conn_alert(end), GTLS_ALERT_INTERNAL_ERROR) << m.why();
  EXPECT_FALSE(m.p.connected());
}

}  // namespace

TEST(VerifyOom, Tls13ServerCertificateVerify) { run_out(GTLS_VERSION_TLS13, 0, 1); }
TEST(VerifyOom, Tls13ClientCertificateVerify) { run_out(GTLS_VERSION_TLS13, 0, 2); }
TEST(VerifyOom, Tls12ServerKeyExchange) { run_out(GTLS_VERSION_TLS12, 0, 1); }
TEST(VerifyOom, Tls12ClientCertificateVerify) { run_out(GTLS_VERSION_TLS12, 0, 2); }
TEST(SignOom, Tls13Server) { run_out(GTLS_VERSION_TLS13, 1, 0); }
TEST(SignOom, Tls13Client) { run_out(GTLS_VERSION_TLS13, 2, 0); }
TEST(SignOom, Tls12Server) { run_out(GTLS_VERSION_TLS12, 1, 0); }
TEST(SignOom, Tls12Client) { run_out(GTLS_VERSION_TLS12, 2, 0); }

#else

TEST(VerifyOom, NeedsTheLinkersWrap) {
  GTEST_SKIP() << "no --wrap in this platform's linker";
}

#endif

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
