/**
 * @file
 *
 * Every way the scripted TLS 1.2 server (sim.h) can be wrong, one at a time,
 * each with the result and the alert the client must fail with: the
 * ServerHello's version, sentinel, suite and extensions; the Certificate and
 * its key; the ServerKeyExchange's curve, point, scheme and signature; the
 * ServerHelloDone; the ChangeCipherSpec and the Finished. Then the 1.2 state
 * table, every handshake message type offered in every state.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "loop.h"

#include <functional>

using namespace gtlstest;

namespace {

struct Case {
  const char * name;
  const char * kind;
  std::function<void(Run12 &)> setup;
  GTLS_Result result;
  unsigned alert;
};

std::ostream & operator<<(std::ostream & os, const Case & c) { return os << c.name; }

const GCERT_SigScheme kNoEd[] = {GCERT_SIG_ECDSA_P256_SHA256, GCERT_SIG_RSA_PSS_SHA256};
const GTLS_Group kX25519Only[] = {GTLS_GROUP_X25519};
const GTLS_Group kNoP384[] = {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1};
const GTLS_Group kNoP256[] = {GTLS_GROUP_X25519, GTLS_GROUP_SECP384R1};
const GTLS_Tls12Suite kOnlyC02B[] = {GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256};

void dual(Run12 & t) { t.c.cfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12; }

/** A P-256 point that is not on the curve: the generator with y moved by one. */
void off_curve(Bytes & p) { p[64] ^= 1; }

const Case kCases[] = {
    /* --- the version and the sentinel --- */
    {"Tls11Server", "ed", [](Run12 & t) { t.o.legacy_version = 0x0302; },
        GTLS_ERR_UNSUPPORTED, GTLS_ALERT_PROTOCOL_VERSION},
    {"Tls11ServerToADualClient", "ed", [](Run12 & t) { dual(t); t.o.legacy_version = 0x0302; },
        GTLS_ERR_UNSUPPORTED, GTLS_ALERT_PROTOCOL_VERSION},
    {"LegacyVersionAboveTls12", "ed", [](Run12 & t) { t.o.legacy_version = 0x0304; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"SupportedVersionsSaysTls12", "ed", [](Run12 & t) { dual(t); t.o.supported_version = 0x0303; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"SupportedVersionsToAClientThatSentNone", "ed",
        [](Run12 & t) { t.o.supported_version = 0x0304; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_UNSUPPORTED_EXTENSION},
    {"HelloRetryRandomWithoutSupportedVersions", "ed", [](Run12 & t) {
          t.o.mut_sh = [](Bytes & m) {
            static const unsigned char hrr[32] = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
                0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb,
                0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};
            std::copy(hrr, hrr + 32, m.begin() + 6);  /* after the header and legacy_version */
          };
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"HelloRetryRandomWithoutSupportedVersionsToADualClient", "ed", [](Run12 & t) {
          dual(t);
          t.o.mut_sh = [](Bytes & m) {
            static const unsigned char hrr[32] = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
                0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb,
                0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};
            std::copy(hrr, hrr + 32, m.begin() + 6);
          };
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"Tls12SentinelToADualClient", "ed", [](Run12 & t) { dual(t); t.o.sentinel = 2; },
        GTLS_ERR_DOWNGRADE, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"Tls11SentinelToADualClient", "ed", [](Run12 & t) { dual(t); t.o.sentinel = 3; },
        GTLS_ERR_DOWNGRADE, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"Tls11SentinelToATls12OnlyClient", "ed", [](Run12 & t) { t.o.sentinel = 3; },
        GTLS_ERR_DOWNGRADE, GTLS_ALERT_ILLEGAL_PARAMETER},
    /* --- the ServerHello --- */
    {"Tls13Suite", "ed", [](Run12 & t) { dual(t); t.o.suite = 0x1301; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"UnofferedTls12Suite", "p256", [](Run12 & t) {
          t.c.cfg.tls12_suites = kOnlyC02B;
          t.c.cfg.tls12_suite_count = 1;
          t.o.suite = 0xC02C;
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"CbcSuite", "rsa", [](Run12 & t) { t.o.suite = 0xC013; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"RsaKeyTransportSuite", "rsa", [](Run12 & t) { t.o.suite = 0x009C; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"RsaKeyTransportCbcSuite", "rsa", [](Run12 & t) { t.o.suite = 0x002F; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"Compression", "ed", [](Run12 & t) { t.o.compression = 1; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"NoExtendedMasterSecret", "ed", [](Run12 & t) { t.o.ems = 0; },
        GTLS_ERR_UNSUPPORTED, GTLS_ALERT_HANDSHAKE_FAILURE},
    {"ExtendedMasterSecretWithABody", "ed", [](Run12 & t) { t.o.ems = 2; },
        GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
    {"NoRenegotiationInfo", "ed", [](Run12 & t) { t.o.reneg = 0; },
        GTLS_ERR_UNSUPPORTED, GTLS_ALERT_HANDSHAKE_FAILURE},
    {"RenegotiationInfoNotEmpty", "ed", [](Run12 & t) { t.o.reneg = 2; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_HANDSHAKE_FAILURE},
    {"PointFormatsWithoutUncompressed", "ed", [](Run12 & t) { t.o.point_formats = Bytes{1, 1}; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"PointFormatsMalformed", "ed", [](Run12 & t) { t.o.point_formats = Bytes{2, 0}; },
        GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
    {"AlpnNotOffered", "ed", [](Run12 & t) { t.o.alpn = Bytes{'h', '2'}; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_UNSUPPORTED_EXTENSION},
    {"AlpnProtocolNotOffered", "ed", [](Run12 & t) {
          t.c.alpn = {"http/1.1"};
          t.o.alpn = Bytes{'h', '2'};
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"ServerNameNotOffered", "ed", [](Run12 & t) {
          t.c.host = "192.0.2.1";  /* an address: no server_name is sent for one (RFC 6066 section 3) */
          t.o.ack_sni = true;
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNSUPPORTED_EXTENSION},
    /* RFC 6066 section 8: a CertificateStatus follows the Certificate only
     * when the client asked and the ServerHello acknowledged; this client
     * never asks, so one there is out of order, well formed or not. */
    {"CertificateStatusNotAsked", "ed", [](Run12 & t) {
          t.o.mut_cert = [](Bytes & m) {
            const Bytes status = SimServer::wrap(GTLS_HS_CERTIFICATE_STATUS,
                Bytes{1, 0, 0, 5, 0x30, 0x03, 0x0a, 0x01, 0x01});
            m.insert(m.end(), status.begin(), status.end());
          };
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
    /* RFC 6066 section 8: the server's acknowledgement of status_request
     * is empty. */
    {"StatusRequestWithABody", "ed", [](Run12 & t) {
          t.o.sh_extras = {SimServer::ext(GTLS_EXT_STATUS_REQUEST, Bytes{0})};
        }, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
    {"ServerNameNotEmpty", "ed", [](Run12 & t) {
          t.o.sh_extras = {SimServer::ext(GTLS_EXT_SERVER_NAME, Bytes{0})};
        }, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
    {"SessionTicketWithABody", "ed", [](Run12 & t) {
          t.o.sh_extras = {SimServer::ext(GTLS_EXT_SESSION_TICKET, Bytes{0})};
        }, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
    {"KeyShareInATls12Hello", "ed", [](Run12 & t) {
          dual(t);
          t.o.sh_extras = {SimServer::ext(GTLS_EXT_KEY_SHARE, Bytes{0, 29, 0, 1, 9})};
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNSUPPORTED_EXTENSION},
    {"DuplicateExtension", "ed", [](Run12 & t) {
          t.o.sh_extras = {SimServer::ext(GTLS_EXT_EXTENDED_MASTER_SECRET, Bytes())};
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    /* --- the Certificate --- */
    {"EmptyCertificateList", "ed", [](Run12 & t) { t.o.chain.clear(); },
        GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
    {"RsaLeafWithAnEcdsaSuite", "rsa", [](Run12 & t) { t.o.suite = 0xC02B; },
        GTLS_ERR_CERT_INVALID, GTLS_ALERT_UNSUPPORTED_CERTIFICATE},
    {"EcdsaLeafWithAnRsaSuite", "p256", [](Run12 & t) { t.o.suite = 0xC02F; },
        GTLS_ERR_CERT_INVALID, GTLS_ALERT_UNSUPPORTED_CERTIFICATE},
    {"Ed25519LeafWithAnRsaSuite", "ed", [](Run12 & t) { t.o.suite = 0xCCA8; },
        GTLS_ERR_CERT_INVALID, GTLS_ALERT_UNSUPPORTED_CERTIFICATE},
    {"WrongHost", "ed", [](Run12 & t) { t.c.host = "other.example.com"; },
        GTLS_ERR_CERT_HOST, GTLS_ALERT_BAD_CERTIFICATE},
    /* --- the ServerKeyExchange --- */
    {"ExplicitCurve", "ed", [](Run12 & t) { t.o.curve_type = 1; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"UnofferedCurve", "ed", [](Run12 & t) {
          t.c.cfg.groups = kX25519Only;
          t.c.cfg.group_count = 1;
          t.o.group = GTLS_GROUP_SECP256R1;
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"UnknownCurve", "ed", [](Run12 & t) { t.o.ske_group = 30; /* x448 */ },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    /* A client that offers TLS 1.3 lists the ML-KEM hybrids, which are TLS
     * 1.3's alone (draft-ietf-tls-ecdhe-mlkem-05): one named in a 1.2
     * ServerKeyExchange is refused, offered or not. */
    {"HybridCurveOffered", "ed", [](Run12 & t) {
          dual(t);
          t.o.ske_group = GTLS_GROUP_X25519MLKEM768;
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"HybridCurveOfferedP256", "ed", [](Run12 & t) {
          dual(t);
          t.o.ske_group = GTLS_GROUP_SECP256R1MLKEM768;
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"X25519PointTooShort", "ed", [](Run12 & t) {
          t.o.mut_point = [](Bytes & p) { p.pop_back(); };
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"X25519AllZero", "ed", [](Run12 & t) {
          t.o.mut_point = [](Bytes & p) { std::fill(p.begin(), p.end(), 0); };
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"P256Compressed", "ed", [](Run12 & t) {
          t.o.group = GTLS_GROUP_SECP256R1;
          t.o.mut_point = [](Bytes & p) { p.resize(33); p[0] = 2; };
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"P256WrongForm", "ed", [](Run12 & t) {
          t.o.group = GTLS_GROUP_SECP256R1;
          t.o.mut_point = [](Bytes & p) { p[0] = 6; };
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"P256OffTheCurve", "ed", [](Run12 & t) {
          t.o.group = GTLS_GROUP_SECP256R1;
          t.o.mut_point = off_curve;
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"P384WithAP256Point", "ed", [](Run12 & t) {
          t.o.group = GTLS_GROUP_SECP384R1;
          t.o.mut_point = [](Bytes & p) { p.resize(65); };
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"UnofferedScheme", "ed", [](Run12 & t) {
          t.c.cfg.sig_algs = kNoEd;
          t.c.cfg.sig_alg_count = 2;
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"Md5Scheme", "rsa", [](Run12 & t) { t.o.scheme = 0x0101; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"Sha1RsaScheme", "rsa", [](Run12 & t) { t.o.scheme = 0x0201; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"Sha1EcdsaScheme", "p256", [](Run12 & t) { t.o.scheme = 0x0203; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"SchemeNotFittingTheKey", "p256", [](Run12 & t) { t.o.scheme = 0x0804; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"Ed25519SchemeOnAnEcdsaKey", "p384", [](Run12 & t) { t.o.scheme = 0x0807; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"EcdsaKeyOnACurveNotOffered", "p384", [](Run12 & t) {
          t.c.cfg.groups = kNoP384;
          t.c.cfg.group_count = 2;
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"P256KeyOnACurveNotOffered", "p256", [](Run12 & t) {
          t.c.cfg.groups = kNoP256;
          t.c.cfg.group_count = 2;
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"SignatureFlipped", "p256", [](Run12 & t) { t.o.flip_signature = true; },
        GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR},
    {"SignedOverAnotherClientRandom", "rsa", [](Run12 & t) { t.o.flip_signed = 0; },
        GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR},
    {"SignedOverAnotherServerRandom", "ed", [](Run12 & t) { t.o.flip_signed = 1; },
        GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR},
    {"SignedOverOtherParams", "p384", [](Run12 & t) { t.o.flip_signed = 2; },
        GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR},
    {"SignatureWithTheWrongHash", "p256", [](Run12 & t) {
          /* Signed with SHA-384, labelled SHA-256. */
          t.o.scheme = 0x0503;
          t.o.mut_ske = [](Bytes & m) {
            size_t at = 4 + 4 + m[4 + 3];
            m[at] = 4;
          };
        }, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR},
    /* An empty signature is well formed (RFC 5246 section 4.7) and does not
     * verify: decrypt_error, not decode_error. */
    {"SignatureEmpty", "p256", [](Run12 & t) {
          t.o.mut_ske = [](Bytes & m) {
            size_t at = 4 + 4 + m[4 + 3];
            m.resize(at + 4);
            m[at + 2] = 0;
            m[at + 3] = 0;
            const size_t body = m.size() - 4;
            m[1] = static_cast<unsigned char>(body >> 16);
            m[2] = static_cast<unsigned char>(body >> 8);
            m[3] = static_cast<unsigned char>(body);
          };
        }, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR},
    {"SignatureTooLong", "ed", [](Run12 & t) { t.c.limits.max_signature_bytes = 63; },
        GTLS_ERR_LIMIT, GTLS_ALERT_DECODE_ERROR},
    /* --- ServerHelloDone and what may stand in its place --- */
    {"ServerHelloDoneWithABody", "ed", [](Run12 & t) { t.o.shd_body = Bytes{0}; },
        GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
    {"CertificateRequestWithoutSchemes", "ed", [](Run12 & t) {
          t.o.cert_request = true;
          t.o.cr_body = Bytes{1, 64, 0, 0, 0, 0};
        }, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
    {"MoreAfterServerHelloDoneInItsRecord", "ed", [](Run12 & t) { t.o.flight_after_shd = true; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
    /* --- ChangeCipherSpec --- */
    {"CcsAfterTheServerHello", "ed", [](Run12 & t) { t.o.ccs_at = 1; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
    {"CcsBeforeTheKeyExchange", "ed", [](Run12 & t) { t.o.ccs_at = 2; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
    {"CcsBeforeServerHelloDone", "ed", [](Run12 & t) { t.o.ccs_at = 3; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
    {"TwoCcs", "ed", [](Run12 & t) { t.o.second_ccs = true; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
    /* --- the server's Finished --- */
    {"FinishedFlipped", "ed", [](Run12 & t) { t.o.bad_finished = true; },
        GTLS_ERR_FINISHED, GTLS_ALERT_DECRYPT_ERROR},
    {"FinishedEleven", "ed", [](Run12 & t) { t.o.finished_len = 11; },
        GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
    {"FinishedThirteen", "ed", [](Run12 & t) { t.o.finished_len = 13; },
        GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
    {"FinishedWithTheTls13Length", "rsa", [](Run12 & t) { t.o.finished_len = 32; },
        GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
};

}  // namespace

class Failures12 : public ::testing::TestWithParam<Case> {};

TEST_P(Failures12, FailWithTheirOwnResultAndAlert) {
  const Case & k = GetParam();
  Run12 t(k.kind);
  k.setup(t);
  EXPECT_EQ(t.go(), k.result) << gtls_result_string(t.c.result);
  EXPECT_EQ(gtls_conn_failure(t.c.conn), k.result);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), k.alert);
  EXPECT_TRUE(gtls_conn_secrets_are_wiped(t.c.conn));
  /* The alert went out, in the clear before the client's ChangeCipherSpec and
   * sealed after it. */
  Bytes out = t.c.take();
  std::vector<Record12> recs = split_records(out);
  ASSERT_FALSE(recs.empty());
  const Record12 & last = recs.back();
  EXPECT_EQ(last.type, GTLS_CT_ALERT);
  if (t.server->keyed) {
    std::vector<Record12> opened;
    std::vector<Record12> one = {last};
    ASSERT_TRUE(t.server->open(plain_record(last.type, last.version, last.body), &opened));
    ASSERT_EQ(opened.size(), 1u);
    EXPECT_EQ(opened[0].body, (Bytes{2, static_cast<unsigned char>(k.alert)}));
  } else {
    EXPECT_EQ(last.body, (Bytes{2, static_cast<unsigned char>(k.alert)}));
  }
}

INSTANTIATE_TEST_SUITE_P(Matrix, Failures12, ::testing::ValuesIn(kCases),
    [](const ::testing::TestParamInfo<Case> & i) { return std::string(i.param.name); });

/* Every hello this client builds for 1.2 offers session_ticket, so an
 * acknowledgement nobody asked for needs a hello brought whole: the same
 * hello without the extension. */
TEST(Failures12, ASessionTicketAcknowledgementToAHelloWithoutTheExtensionIsUnsupported) {
  for (bool acked : {true, false}) {
    Run12 t("ed");
    ASSERT_EQ(t.c.build(), GTLS_OK);
    const GTLS_Context * ctx = t.c.conn->context;
    GTLS_HelloParams p;
    std::memset(&p, 0, sizeof p);
    for (int i = 0; i < 32; i++) p.random[i] = static_cast<unsigned char>(i + 1);
    p.versions = ctx->versions;
    p.suites = ctx->suites;
    p.suite_count = ctx->suite_count;
    p.host = t.c.host.data();
    p.host_len = t.c.host.size();
    p.groups = ctx->groups;
    p.group_count = ctx->group_count;
    p.sig_algs = ctx->sig_algs;
    p.sig_alg_count = ctx->sig_alg_count;
    p.tls12_suites = ctx->tls12_suites;
    p.tls12_suite_count = ctx->tls12_suite_count;
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1 << 16);
    ASSERT_EQ(gtls_msg_build_client_hello(&p, &b), GTLS_OK);
    Bytes hello(b.data, b.data + b.len);
    gtls_buf_free(&b);
    const unsigned char key[32] = {7};
    ASSERT_EQ(gtls_conn_start_raw(t.c.conn, hello.data(), hello.size(), key), GTLS_OK);
    if (acked) {
      t.o.sh_extras = {SimServer::ext(GTLS_EXT_SESSION_TICKET, Bytes())};
    }
    t.server.reset(new Sim12Server(t.o));
    t.server->accept_hello(t.c.take());
    EXPECT_FALSE(t.server->offered_ticket);
    GTLS_Result r = t.c.feed(t.server->flight1);
    if (acked) {
      EXPECT_EQ(r, GTLS_ERR_PROTOCOL);
      EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNSUPPORTED_EXTENSION);
    } else {
      EXPECT_EQ(r, GTLS_OK) << "the control: the same hello, unanswered";
    }
  }
}

/* A hello brought whole (the raw-start seam: a hello someone else built)
 * whose supported_groups, signature_algorithms or ALPN body does not parse,
 * or that leaves supported_groups out: the client reads what it offered from
 * the hello it sent, so a choice drawn from a list it cannot read is a choice
 * it did not offer, and the server's answer is refused. This client never
 * builds such a hello; a hello from elsewhere is read the same way. */
namespace {

Bytes raw_hello12(Run12 & t) {
  const GTLS_Context * ctx = t.c.conn->context;
  GTLS_HelloParams p;
  std::memset(&p, 0, sizeof p);
  for (int i = 0; i < 32; i++) p.random[i] = static_cast<unsigned char>(i + 1);
  p.versions = ctx->versions;
  p.tls12_suites = ctx->tls12_suites;
  p.tls12_suite_count = ctx->tls12_suite_count;
  p.host = t.c.host.data();
  p.host_len = t.c.host.size();
  static const unsigned char kAlpn[] = {2, 'h', '2'};
  p.alpn = kAlpn;
  p.alpn_len = sizeof kAlpn;
  p.groups = ctx->groups;
  p.group_count = ctx->group_count;
  p.sig_algs = ctx->sig_algs;
  p.sig_alg_count = ctx->sig_alg_count;
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1 << 16);
  EXPECT_EQ(gtls_msg_build_client_hello(&p, &b), GTLS_OK);
  Bytes hello(b.data, b.data + b.len);
  gtls_buf_free(&b);
  return hello;
}

/** Where extension @p type's body starts in @p hello (a handshake message). */
size_t ext_body_at(const Bytes & hello, unsigned type) {
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  GTLS_ClientHello h;
  EXPECT_EQ(gtls_msg_parse_client_hello(hello.data() + 4, hello.size() - 4, &lim, &h), GTLS_OK);
  const GTLS_Ext * e = gtls_msg_find_ext(h.exts, h.ext_count, type);
  EXPECT_NE(e, nullptr);
  return e == nullptr ? 0 : static_cast<size_t>(e->data - hello.data());
}

}  // namespace

TEST(Failures12, ARawHelloWhoseListsDoNotParseOffersNothingFromThem) {
  struct Case {
    const char * name;
    unsigned type;
    bool rename;  /* the extension's type changed: left out */
    bool alpn;    /* the server chooses a protocol */
  };
  const Case cases[] = {
    {"the control", 0, false, true},
    {"supported_groups whose list overruns its body", GTLS_EXT_SUPPORTED_GROUPS, false, false},
    {"no supported_groups", GTLS_EXT_SUPPORTED_GROUPS, true, false},
    {"signature_algorithms whose list overruns its body", GTLS_EXT_SIGNATURE_ALGORITHMS, false, false},
    {"ALPN whose list overruns its body", GTLS_EXT_ALPN, false, true},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.name);
    Run12 t("p256");
    t.c.alpn = {"h2"};
    if (k.alpn) t.o.alpn = Bytes{'h', '2'};
    ASSERT_EQ(t.c.build(), GTLS_OK);
    Bytes hello = raw_hello12(t);
    if (k.type != 0) {
      size_t at = ext_body_at(hello, k.type);
      ASSERT_NE(at, 0u);
      if (k.rename) {
        hello[at - 4] = 0xfa;  /* a GREASE type, which nothing reads */
        hello[at - 3] = 0xfa;
      } else {
        hello[at + 1] = static_cast<unsigned char>(hello[at + 1] + 1u);  /* the list one byte longer */
      }
    }
    const unsigned char key[32] = {7};
    ASSERT_EQ(gtls_conn_start_raw(t.c.conn, hello.data(), hello.size(), key), GTLS_OK)
        << "the seam parses the hello, not each extension's body";
    t.server.reset(new Sim12Server(t.o));
    t.server->accept_hello(t.c.take());
    GTLS_Result r = t.c.feed(t.server->flight1);
    if (k.type == 0) {
      EXPECT_EQ(r, GTLS_OK) << "the same hello, whole, is answered";
    } else {
      EXPECT_EQ(r, GTLS_ERR_PROTOCOL) << result_name(r);
      EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_ILLEGAL_PARAMETER);
    }
  }
}

TEST(Failures12, TheTls12SentinelIsNoDowngradeForATls12OnlyClient) {
  Run12 t("ed");
  t.o.sentinel = 2;
  EXPECT_EQ(t.go(), GTLS_OK) << "a 1.3 server answering a client that offered only 1.2";
}

TEST(Failures12, ACcsBeforeATls12ServerHelloIsUnexpected) {
  for (bool dual : {false, true}) {
    Run12 t("ed");
    if (dual) {
      t.c.cfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
    }
    ASSERT_EQ(t.c.build(), GTLS_OK);
    t.server.reset(new Sim12Server(t.o));
    ASSERT_EQ(gtls_conn_start(t.c.conn), GTLS_OK);
    t.server->accept_hello(t.c.take());
    Bytes wire = plain_record(GTLS_CT_CHANGE_CIPHER_SPEC, 0x0303, Bytes{1});
    wire.insert(wire.end(), t.server->flight1.begin(), t.server->flight1.end());
    EXPECT_EQ(t.c.feed(wire), GTLS_ERR_PROTOCOL) << dual;
    EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE) << dual;
  }
}

TEST(Failures12, EarlyDataSentAndTls12ChosenIsAProtocolVersionError) {
  /* A dual client resumes a 1.3 session with early data; the answer is a
   * 1.2 ServerHello (RFC 8446 appendix D.3). */
  std::unique_ptr<Cred> cred = ed_cred();
  Pair p(*cred);
  GTLS_TicketKey k;
  std::memset(&k, 0, sizeof k);
  for (unsigned i = 0; i < GTLS_TICKET_KEY_NAME_LEN; i++) k.name[i] = static_cast<unsigned char>(i);
  for (unsigned i = 0; i < GTLS_TICKET_KEY_LEN; i++) k.key[i] = static_cast<unsigned char>(3 * i + 1);
  k.not_before = kNow - 1000;
  k.not_after = kNow + 1000000;
  p.keys = {k};
  p.scfg.max_early_data = 4096;
  p.scfg.anti_replay = [](void *, const unsigned char *, int64_t, uint32_t) { return 1; };
  p.ccfg.max_early_data = 4096;
  p.ccfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  ASSERT_GT(gtls_conn_session_count(p.c.conn), 0u);
  GTLS_Session * session = nullptr;
  ASSERT_EQ(gtls_conn_session(p.c.conn, 0, &session), GTLS_OK);
  GTLS_Conn * conn = nullptr;
  ASSERT_EQ(gtls_conn_new(p.c.ctx, p.host.data(), p.host.size(), &conn), GTLS_OK);
  ASSERT_EQ(gtls_conn_set_session(conn, session, kNow), GTLS_OK);
  gtls_session_free(session);
  ASSERT_EQ(gtls_conn_start(conn), GTLS_OK);
  size_t w = 0;
  ASSERT_EQ(gtls_conn_write_early(conn, "early", 5, &w), GTLS_OK);
  const unsigned char * o = nullptr;
  size_t n = 0;
  ASSERT_EQ(gtls_conn_stream_output(conn, &o, &n), GTLS_OK);
  Bytes hello(o, o + n);
  ASSERT_EQ(gtls_conn_stream_consume(conn, n), GTLS_OK);
  Sim12Options so;
  so.chain = cred->chain;
  so.key = cred->key;
  so.scheme = 0x0807;
  Sim12Server s(so);
  s.accept_hello(hello);
  size_t used = 0;
  EXPECT_EQ(gtls_conn_stream_feed(conn, s.flight1.data(), s.flight1.size(), kNow, &used),
      GTLS_ERR_PROTOCOL);
  EXPECT_EQ(gtls_conn_alert(conn), GTLS_ALERT_PROTOCOL_VERSION);
  EXPECT_SCRATCH_WIPED(conn);
  gtls_conn_free(conn);
}

TEST(Failures12, AOneTwoServerTo13OnlyClientIsStillRefused) {
  /* The flip's other half: a client without TLS 1.2 refuses the server a
   * 1.2 client now completes with. */
  Run12 t("ed");
  t.c.cfg.versions = GTLS_VERSION_TLS13;
  t.o.echo_session_id = true;  /* the empty one a 1.3 client sends by default */
  EXPECT_EQ(t.go(), GTLS_ERR_UNSUPPORTED);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_PROTOCOL_VERSION);
}

/* ------------------------------------------------------------ the state table */

namespace {

/** A 1.2 client brought to @p target, one record of the server's at a time. */
struct Driven12 {
  Run12 t{"ed"};
  explicit Driven12(GTLS_State target) {
    t.o.separate_records = true;
    /* NewSessionTicket is waited for only after an acknowledgement. */
    t.o.ack_ticket = target == GTLS_STATE_WAIT_NST12;
    EXPECT_EQ(t.c.build(), GTLS_OK);
    t.server.reset(new Sim12Server(t.o));
    EXPECT_EQ(gtls_conn_start(t.c.conn), GTLS_OK);
    t.server->accept_hello(t.c.take());
    std::vector<Record12> recs = split_records(t.server->flight1);
    const GTLS_State after[] = {GTLS_STATE_WAIT_CERT12, GTLS_STATE_WAIT_SKE, GTLS_STATE_WAIT_SHD,
        t.o.ack_ticket ? GTLS_STATE_WAIT_NST12 : GTLS_STATE_WAIT_CCS12};
    EXPECT_EQ(recs.size(), 4u);
    for (size_t i = 0; i < recs.size() && i < 4; i++) {
      EXPECT_EQ(t.c.feed(plain_record(recs[i].type, recs[i].version, recs[i].body)), GTLS_OK);
      EXPECT_EQ(gtls_conn_state(t.c.conn), after[i]);
      if (after[i] == target) {
        return;
      }
    }
    t.server->hold_finished = true;
    Bytes ccs = t.server->accept_flight(t.c.take());
    EXPECT_EQ(t.c.feed(ccs), GTLS_OK);
    EXPECT_EQ(gtls_conn_state(t.c.conn), GTLS_STATE_WAIT_FIN12);
    if (target == GTLS_STATE_WAIT_FIN12) {
      return;
    }
    EXPECT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, t.server->finished_msg)), GTLS_OK);
    EXPECT_EQ(gtls_conn_state(t.c.conn), GTLS_STATE_CONNECTED);
  }
  /** A message of @p type with an empty body, in a record as this state reads one. */
  GTLS_Result offer(unsigned type) {
    Bytes msg{static_cast<unsigned char>(type), 0, 0, 0};
    GTLS_State s = gtls_conn_state(t.c.conn);
    if (s == GTLS_STATE_WAIT_FIN12 || s == GTLS_STATE_CONNECTED) {
      return t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, msg));
    }
    return t.c.feed(plain_record(GTLS_CT_HANDSHAKE, 0x0303, msg));
  }
};

}  // namespace

TEST(StateTable12, EveryTls12StateIsReached) {
  for (GTLS_State target : {GTLS_STATE_WAIT_CERT12, GTLS_STATE_WAIT_SKE, GTLS_STATE_WAIT_SHD,
           GTLS_STATE_WAIT_NST12, GTLS_STATE_WAIT_CCS12, GTLS_STATE_WAIT_FIN12,
           GTLS_STATE_CONNECTED}) {
    Driven12 d(target);
    EXPECT_EQ(gtls_conn_state(d.t.c.conn), target) << target;
    EXPECT_EQ(gtls_conn_version(d.t.c.conn), 0x0303u) << target;
  }
}

TEST(StateTable12, EveryMessageTypeInEveryWaitingState) {
  const unsigned types[] = {GTLS_HS_HELLO_REQUEST, GTLS_HS_CLIENT_HELLO, GTLS_HS_SERVER_HELLO, 3,
      GTLS_HS_NEW_SESSION_TICKET, GTLS_HS_END_OF_EARLY_DATA, GTLS_HS_ENCRYPTED_EXTENSIONS,
      GTLS_HS_CERTIFICATE, GTLS_HS_SERVER_KEY_EXCHANGE, GTLS_HS_CERTIFICATE_REQUEST,
      GTLS_HS_SERVER_HELLO_DONE, GTLS_HS_CERTIFICATE_VERIFY, GTLS_HS_CLIENT_KEY_EXCHANGE,
      GTLS_HS_FINISHED, GTLS_HS_KEY_UPDATE, GTLS_HS_MESSAGE_HASH, 255};
  struct Want {
    GTLS_State state;
    unsigned type;          /* the one the state wants */
    GTLS_Result empty;      /* what it does with an empty body */
  };
  const Want wants[] = {
      {GTLS_STATE_WAIT_CERT12, GTLS_HS_CERTIFICATE, GTLS_ERR_CORRUPT},
      {GTLS_STATE_WAIT_SKE, GTLS_HS_SERVER_KEY_EXCHANGE, GTLS_ERR_CORRUPT},
      {GTLS_STATE_WAIT_SHD, GTLS_HS_SERVER_HELLO_DONE, GTLS_OK},
      {GTLS_STATE_WAIT_NST12, GTLS_HS_NEW_SESSION_TICKET, GTLS_ERR_CORRUPT},
      {GTLS_STATE_WAIT_CCS12, 0x100, GTLS_OK},  /* a ChangeCipherSpec, not a message */
      {GTLS_STATE_WAIT_FIN12, GTLS_HS_FINISHED, GTLS_ERR_CORRUPT},
      {GTLS_STATE_CONNECTED, GTLS_HS_HELLO_REQUEST, GTLS_OK},
  };
  for (const Want & w : wants) {
    for (unsigned type : types) {
      SCOPED_TRACE(std::to_string(w.state) + " type " + std::to_string(type));
      Driven12 d(w.state);
      ASSERT_EQ(gtls_conn_state(d.t.c.conn), w.state);
      GTLS_Result r = d.offer(type);
      const bool before_ccs = w.state == GTLS_STATE_WAIT_CERT12 ||
          w.state == GTLS_STATE_WAIT_SKE || w.state == GTLS_STATE_WAIT_SHD ||
          w.state == GTLS_STATE_WAIT_NST12 || w.state == GTLS_STATE_WAIT_CCS12;
      if (type == w.type) {
        EXPECT_EQ(r, w.empty);
      } else if (type == GTLS_HS_HELLO_REQUEST && (before_ccs || w.state == GTLS_STATE_WAIT_FIN12)) {
        EXPECT_EQ(r, GTLS_OK) << "ignored in every state of the handshake";
        EXPECT_EQ(gtls_conn_state(d.t.c.conn), w.state);
      } else if (type == GTLS_HS_CERTIFICATE_REQUEST && w.state == GTLS_STATE_WAIT_SHD) {
        /* Taken here (RFC 5246 section 7.3), and an empty body does not parse. */
        EXPECT_EQ(r, GTLS_ERR_CORRUPT);
        EXPECT_EQ(gtls_conn_alert(d.t.c.conn), GTLS_ALERT_DECODE_ERROR);
      } else {
        EXPECT_EQ(r, GTLS_ERR_PROTOCOL);
        EXPECT_EQ(gtls_conn_alert(d.t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
      }
    }
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
