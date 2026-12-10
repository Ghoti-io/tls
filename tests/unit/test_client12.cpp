/**
 * @file
 *
 * The TLS 1.2 client against a scripted TLS 1.2 server (sim.h): the whole
 * handshake for every suite, group and fitting scheme over the four key
 * kinds, data and closure both ways, and the record layer's 1.2 rules
 * (versions, ChangeCipherSpec, alerts, HelloRequest, the key-usage limit).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "loop.h"

using namespace gtlstest;

namespace {

const unsigned kEcdsaSuites[] = {0xC02B, 0xC02C, 0xCCA9};
const unsigned kRsaSuites[] = {0xC02F, 0xC030, 0xCCA8};
const GTLS_Group kGroups[] = {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1};

/** The schemes a key of @p kind signs a ServerKeyExchange with, among the client's defaults. */
std::vector<unsigned> schemes_for(const std::string & kind) {
  if (kind == "rsa") return {0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601};
  if (kind == "ed") return {0x0807};
  return {0x0403, 0x0503};  /* either hash on either curve, under 1.2 */
}

/** Application data both ways and close_notify both ways, on a connected pair. */
void exchange_and_close(Run12 & t) {
  Sim12Server & s = *t.server;
  Bytes msg = pattern(40000, 3);
  size_t at = 0;
  Bytes wire;
  while (at < msg.size()) {
    size_t w = 0;
    ASSERT_EQ(gtls_conn_write(t.c.conn, msg.data() + at, msg.size() - at, &w), GTLS_OK);
    at += w;
    Bytes out = t.c.take();
    wire.insert(wire.end(), out.begin(), out.end());
  }
  std::vector<Record12> recs;
  ASSERT_TRUE(s.open(wire, &recs));
  Bytes got;
  for (const Record12 & r : recs) {
    ASSERT_EQ(r.type, GTLS_CT_APPLICATION_DATA);
    got.insert(got.end(), r.body.begin(), r.body.end());
  }
  EXPECT_EQ(got, msg);
  Bytes reply = pattern(20000, 5);
  Bytes back = s.seal(GTLS_CT_APPLICATION_DATA, Bytes(reply.begin(), reply.begin() + 16384));
  Bytes back2 = s.seal(GTLS_CT_APPLICATION_DATA, Bytes(reply.begin() + 16384, reply.end()));
  back.insert(back.end(), back2.begin(), back2.end());
  ASSERT_EQ(t.c.feed(back, 7), GTLS_OK);
  EXPECT_EQ(t.c.got, reply);
  /* The server closes; the client sees it and closes too. */
  ASSERT_EQ(t.c.feed(s.seal(GTLS_CT_ALERT, Bytes{1, 0})), GTLS_OK);
  EXPECT_TRUE(gtls_conn_peer_closed(t.c.conn));
  size_t n = 0;
  unsigned char buf[16];
  EXPECT_EQ(gtls_conn_read(t.c.conn, buf, sizeof buf, &n), GTLS_ERR_CLOSED);
  ASSERT_EQ(gtls_conn_close(t.c.conn), GTLS_OK);
  recs.clear();
  ASSERT_TRUE(s.open(t.c.take(), &recs));
  ASSERT_EQ(recs.size(), 1u);
  EXPECT_EQ(recs[0].type, GTLS_CT_ALERT);
  EXPECT_EQ(recs[0].body, (Bytes{1, 0}));
}


}  // namespace

/* --------------------------------------------------------------- handshakes */

TEST(Handshake12, EverySuiteGroupAndFittingSchemeOverEveryKeyKind) {
  int runs = 0;
  for (const std::string kind : {"rsa", "p256", "p384", "ed", "mem"}) {
    const bool rsa = kind == "rsa";
    for (unsigned suite : rsa ? std::vector<unsigned>(kRsaSuites, kRsaSuites + 3)
                              : std::vector<unsigned>(kEcdsaSuites, kEcdsaSuites + 3)) {
      for (GTLS_Group group : kGroups) {
        for (unsigned scheme : schemes_for(kind == "mem" ? "ed" : kind)) {
          SCOPED_TRACE(kind + " suite " + std::to_string(suite) + " group " +
              std::to_string(group) + " scheme " + std::to_string(scheme));
          Run12 t(kind);
          t.o.suite = suite;
          t.o.group = group;
          t.o.scheme = scheme;
          ASSERT_EQ(t.go(), GTLS_OK) << gtls_result_string(t.c.result);
          EXPECT_TRUE(t.server->client_finished_ok);
          EXPECT_EQ(gtls_conn_version(t.c.conn), 0x0303u);
          EXPECT_EQ(gtls_conn_suite(t.c.conn), suite);
          EXPECT_EQ(gtls_conn_group(t.c.conn), group);
          EXPECT_EQ(gtls_conn_session_count(t.c.conn), 1u)
              << "the scripted server gives a session id, which is a session to resume";
          EXPECT_TRUE(gtls_conn_secrets_are_wiped(t.c.conn) == 0)
              << "the record keys are live";
          unsigned char master_zero[48] = {0};
          EXPECT_EQ(std::memcmp(t.c.conn->sec.master12, master_zero, 48), 0)
              << "the master secret is wiped once the handshake is done";
          exchange_and_close(t);
          runs++;
        }
      }
    }
  }
  EXPECT_EQ(runs, 3 * 3 * 6 + 2 * 3 * 3 * 2 + 3 * 3 + 3 * 3);
}

TEST(Handshake12, AServerKeyExchangePointOfTheWrongLengthOrFormIsRefusedBeforeItsSignatureIsRead) {
  /* The key agreement would refuse these points too, with the same alert,
   * but only after the signature: the point's length and form are checked
   * first, so a bad point under a bad signature is illegal_parameter and not
   * decrypt_error, and nothing is verified or agreed on a malformed key. */
  struct Case {
    const char * name;
    GTLS_Group group;
    std::function<void(Bytes &)> mut;
  };
  const Case cases[] = {
      {"x25519 short", GTLS_GROUP_X25519, [](Bytes & p) { p.pop_back(); }},
      {"x25519 long", GTLS_GROUP_X25519, [](Bytes & p) { p.push_back(9); }},
      {"p256 compressed", GTLS_GROUP_SECP256R1, [](Bytes & p) { p.resize(33); p[0] = 2; }},
      {"p256 form", GTLS_GROUP_SECP256R1, [](Bytes & p) { p[0] = 6; }},
      {"p384 with a p256 point", GTLS_GROUP_SECP384R1, [](Bytes & p) { p.resize(65); }},
      {"p384 form", GTLS_GROUP_SECP384R1, [](Bytes & p) { p[0] = 7; }},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.name);
    Run12 t("ed");
    t.o.group = k.group;
    t.o.mut_point = k.mut;
    t.o.flip_signature = true;
    EXPECT_EQ(t.go(), GTLS_ERR_PROTOCOL);
    EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_ILLEGAL_PARAMETER);
  }
  {
    Run12 t("ed");  /* the control: a good point under a bad signature */
    t.o.flip_signature = true;
    EXPECT_EQ(t.go(), GTLS_ERR_SIGNATURE);
    EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_DECRYPT_ERROR);
  }
}

TEST(Handshake12, TheClientHelloOffersExtendedMasterSecretAndAnEmptyRenegotiationInfo) {
  /* RFC 7627 section 5.1 and RFC 5746 section 3.4, whether 1.3 is offered
   * beside 1.2 or not: the scripted server does not insist on either, so
   * the hello itself is read here. */
  for (unsigned versions : {static_cast<unsigned>(GTLS_VERSION_TLS12), GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12}) {
    SCOPED_TRACE(versions);
    Run12 t("ed");
    t.c.cfg.versions = versions;
    ASSERT_EQ(t.begin(), GTLS_OK);
    ASSERT_EQ(gtls_conn_start(t.c.conn), GTLS_OK);
    Bytes hello;
    for (const Record12 & r : split_records(t.c.take())) {
      if (r.type == GTLS_CT_HANDSHAKE) hello.insert(hello.end(), r.body.begin(), r.body.end());
    }
    ASSERT_GT(hello.size(), 4u);
    GTLS_Limits lim;
    gtls_limits_default(&lim);
    GTLS_ClientHello h;
    ASSERT_EQ(gtls_msg_parse_client_hello(hello.data() + 4, hello.size() - 4, &lim, &h), GTLS_OK);
    GTLS_ClientHello12 h12;
    ASSERT_EQ(gtls_msg_parse_ch_tls12(&h, &h12), GTLS_OK);
    EXPECT_TRUE(h12.ems);
    EXPECT_TRUE(h12.renegotiation);
    EXPECT_EQ(h12.renegotiation_len, 0u);
    EXPECT_TRUE(h12.null_compression);
    EXPECT_TRUE(h12.point_formats && h12.point_uncompressed);
  }
}

TEST(Handshake12, ThePremasterSecretIsWipedOnceTheMasterSecretIsMade) {
  Run12 t("ed");
  ASSERT_EQ(t.c.build(), GTLS_OK);
  t.server.reset(new Sim12Server(t.o));
  ASSERT_EQ(gtls_conn_start(t.c.conn), GTLS_OK);
  t.server->accept_hello(t.c.take());
  ASSERT_EQ(t.c.feed(t.server->flight1), GTLS_OK);
  ASSERT_EQ(gtls_conn_state(t.c.conn), GTLS_STATE_WAIT_CCS12);
  const unsigned char zero[sizeof t.c.conn->sec.pms12] = {0};
  EXPECT_EQ(std::memcmp(t.c.conn->sec.pms12, zero, sizeof zero), 0) << "the premaster secret is gone";
  EXPECT_EQ(t.c.conn->sec.pms12_len, 0u);
  EXPECT_NE(std::memcmp(t.c.conn->sec.master12, zero, sizeof t.c.conn->sec.master12), 0)
      << "the control: the master secret is still needed for the server's Finished";
  ASSERT_EQ(t.c.feed(t.server->accept_flight(t.c.take())), GTLS_OK);
  ASSERT_TRUE(gtls_conn_is_connected(t.c.conn));
  EXPECT_EQ(std::memcmp(t.c.conn->sec.master12, zero, sizeof t.c.conn->sec.master12), 0)
      << "and the master secret once it has verified";
}

TEST(Handshake12, ADualClientTakesTls12FromATls12OnlyServer) {
  Run12 t("p256");
  t.c.cfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  ASSERT_EQ(t.go(), GTLS_OK);
  EXPECT_EQ(gtls_conn_version(t.c.conn), 0x0303u);
  exchange_and_close(t);
}

TEST(Handshake12, TheFlightMayComeAByteAtATimeOrAMessageARecord) {
  for (bool separate : {false, true}) {
    for (size_t chunk : {size_t{1}, size_t{5}, size_t{0}}) {
      Run12 t("p384");
      t.o.separate_records = separate;
      ASSERT_EQ(t.go(chunk), GTLS_OK) << separate << " " << chunk;
      exchange_and_close(t);
    }
  }
}

TEST(Handshake12, AlpnAndServerNameAreTakenFromTheServerHello) {
  Run12 t("ed");
  t.c.alpn = {"h2", "http/1.1"};
  t.o.alpn = Bytes{'h', 't', 't', 'p', '/', '1', '.', '1'};
  t.o.ack_sni = true;
  ASSERT_EQ(t.go(), GTLS_OK);
  const unsigned char * p = nullptr;
  size_t n = 0;
  ASSERT_EQ(gtls_conn_alpn(t.c.conn, &p, &n), GTLS_OK);
  EXPECT_EQ(Bytes(p, p + n), t.o.alpn);
  int acked = 0;
  ASSERT_EQ(gtls_conn_server_name_acknowledged(t.c.conn, &acked), GTLS_OK);
  EXPECT_EQ(acked, 1);
}

TEST(Handshake12, TheSessionIdIsKeptAndAnEchoOfTheClientsIsRefused) {
  {
    Run12 t("ed");
    ASSERT_EQ(t.go(), GTLS_OK);
    EXPECT_EQ(Bytes(t.c.conn->sid12, t.c.conn->sid12 + t.c.conn->sid12_len), Bytes(32, 0x5a));
  }
  {
    Run12 t("ed");
    t.c.cfg.middlebox_compat = 1;  /* the client sends a session id of its own */
    t.c.cfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
    t.o.echo_session_id = true;
    EXPECT_EQ(t.go(), GTLS_ERR_PROTOCOL);
    EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_ILLEGAL_PARAMETER);
  }
}

/* ------------------------------------------------------- the record layer */

TEST(Records12, AfterTheServerHelloEveryRecordSaysTls12) {
  Run12 t("ed");
  t.o.separate_records = true;
  t.o.late_record_version = 0x0301;
  EXPECT_EQ(t.go(), GTLS_ERR_PROTOCOL);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_PROTOCOL_VERSION);
}

TEST(Records12, TheClientsFlightIsPlainKeyExchangeThenChangeCipherSpecThenSealedFinished) {
  Run12 t("ed");
  ASSERT_EQ(t.c.build(), GTLS_OK);
  t.server.reset(new Sim12Server(t.o));
  ASSERT_EQ(gtls_conn_start(t.c.conn), GTLS_OK);
  t.server->accept_hello(t.c.take());
  ASSERT_EQ(t.c.feed(t.server->flight1), GTLS_OK);
  EXPECT_EQ(gtls_conn_state(t.c.conn), GTLS_STATE_WAIT_CCS12);
  Bytes flight = t.c.take();
  std::vector<Record12> recs = split_records(flight);
  ASSERT_EQ(recs.size(), 3u);
  EXPECT_EQ(recs[0].type, GTLS_CT_HANDSHAKE);
  EXPECT_EQ(recs[0].body[0], GTLS_HS_CLIENT_KEY_EXCHANGE);
  EXPECT_EQ(recs[1].type, GTLS_CT_CHANGE_CIPHER_SPEC);
  EXPECT_EQ(recs[2].type, GTLS_CT_HANDSHAKE);
  EXPECT_EQ(recs[2].body.size(), 8u + 16u + 16u) << "explicit nonce, the 16-byte Finished, the tag";
  Bytes back = t.server->accept_flight(flight);
  EXPECT_TRUE(t.server->client_finished_ok);
  ASSERT_EQ(t.c.feed(back), GTLS_OK);
  EXPECT_TRUE(gtls_conn_is_connected(t.c.conn));
}

TEST(Records12, AnAlertBeforeTheChangeCipherSpecEndsTheHandshakeAndIsNotAClose) {
  Run12 t("ed");
  ASSERT_EQ(t.c.build(), GTLS_OK);
  t.server.reset(new Sim12Server(t.o));
  ASSERT_EQ(gtls_conn_start(t.c.conn), GTLS_OK);
  t.server->accept_hello(t.c.take());
  Bytes sh = plain_record(GTLS_CT_HANDSHAKE, 0x0303, t.server->sh_msg);
  ASSERT_EQ(t.c.feed(sh), GTLS_OK);
  EXPECT_EQ(t.c.feed(plain_record(GTLS_CT_ALERT, 0x0303, Bytes{1, 0})), GTLS_ERR_ALERT);
  EXPECT_FALSE(gtls_conn_peer_closed(t.c.conn));
}

/* A record header alone, of @p type, saying 1.2 and @p len bytes follow. */
static Bytes header12(unsigned type, size_t len) {
  return Bytes{static_cast<unsigned char>(type), 3, 3, static_cast<unsigned char>(len >> 8),
      static_cast<unsigned char>(len)};
}

TEST(Records12, ARecordPastItsSizeIsAnOverflowFromItsHeader) {
  /* In the clear, before the ChangeCipherSpec, a record carries at most
   * 2^14 bytes; under the keys, at most the ciphertext cap. Each is refused
   * from its header, before its body has come. */
  for (size_t len : {size_t{16384}, size_t{16385}}) {
    Run12 t("ed");
    ASSERT_EQ(t.c.build(), GTLS_OK);
    t.server.reset(new Sim12Server(t.o));
    ASSERT_EQ(gtls_conn_start(t.c.conn), GTLS_OK);
    t.server->accept_hello(t.c.take());
    ASSERT_EQ(t.c.feed(plain_record(GTLS_CT_HANDSHAKE, 0x0303, t.server->sh_msg)), GTLS_OK);
    ASSERT_EQ(gtls_conn_version(t.c.conn), 0x0303u);
    GTLS_Result r = t.c.feed(header12(GTLS_CT_HANDSHAKE, len));
    if (len == 16384) {
      EXPECT_EQ(r, GTLS_OK) << "2^14 is allowed: the body is awaited";
    } else {
      EXPECT_EQ(r, GTLS_ERR_LIMIT) << len;
      EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_RECORD_OVERFLOW);
    }
  }
  for (size_t len : {size_t{GTLS_RECORD_CIPHERTEXT_MAX}, size_t{GTLS_RECORD_CIPHERTEXT_MAX + 1u}}) {
    Run12 t("ed");
    ASSERT_EQ(t.go(), GTLS_OK);
    GTLS_Result r = t.c.feed(header12(GTLS_CT_APPLICATION_DATA, len));
    if (len == GTLS_RECORD_CIPHERTEXT_MAX) {
      EXPECT_EQ(r, GTLS_OK) << "under the keys the ciphertext cap, which is above 2^14";
    } else {
      EXPECT_EQ(r, GTLS_ERR_LIMIT) << len;
      EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_RECORD_OVERFLOW);
    }
  }
}

TEST(Records12, AlertsUnderKeysFollowTheLevelRules) {
  /* A warning of a type RFC 5246 section 7.2.2 or RFC 6066 leaves to the
   * warning level is ignored, and every one counts against the cap. */
  for (unsigned type : {90u, 112u, 42u, 43u, 44u, 45u, 46u}) {
    Run12 t("ed");
    t.c.limits.max_warning_alerts = 2;
    ASSERT_EQ(t.go(), GTLS_OK);
    ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_ALERT, Bytes{1, static_cast<unsigned char>(type)})), GTLS_OK)
        << type;
    ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_ALERT, Bytes{1, 90})), GTLS_OK) << type;
    Bytes data = t.server->seal(GTLS_CT_APPLICATION_DATA, Bytes{'h', 'i'});
    ASSERT_EQ(t.c.feed(data), GTLS_OK) << type << ": the connection carries on";
    EXPECT_EQ(t.c.feed(t.server->seal(GTLS_CT_ALERT, Bytes{1, 112})), GTLS_ERR_LIMIT)
        << type << ": the third ignored warning is past a cap of 2";
    EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  /* The fatal level is fatal; so is an always-fatal type sent as a warning, a
   * type neither RFC names, and a warning no_renegotiation (this client never
   * asks). */
  for (const Bytes & a : {Bytes{2, 90}, Bytes{2, 112}, Bytes{2, 42}, Bytes{2, 40}, Bytes{1, 100},
           Bytes{1, 10}, Bytes{1, 20}, Bytes{1, 40}, Bytes{1, 47}, Bytes{1, 48}, Bytes{1, 50},
           Bytes{1, 51}, Bytes{1, 70}, Bytes{1, 80}, Bytes{1, 109}, Bytes{1, 110}, Bytes{1, 111},
           Bytes{1, 113}, Bytes{1, 41}, Bytes{1, 200}}) {
    Run12 t("ed");
    ASSERT_EQ(t.go(), GTLS_OK);
    EXPECT_EQ(t.c.feed(t.server->seal(GTLS_CT_ALERT, a)), GTLS_ERR_ALERT) << int(a[0]) << "," << int(a[1]);
    EXPECT_EQ(gtls_conn_peer_alert(t.c.conn), a[1]);
  }
  {
    /* An empty alert is unexpected_message, as an empty handshake record is. */
    Run12 t("ed");
    ASSERT_EQ(t.go(), GTLS_OK);
    EXPECT_EQ(t.c.feed(t.server->seal(GTLS_CT_ALERT, Bytes{})), GTLS_ERR_PROTOCOL);
    EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  for (const Bytes & a : {Bytes{1}, Bytes{1, 0, 0}}) {
    Run12 t("ed");
    ASSERT_EQ(t.go(), GTLS_OK);
    EXPECT_EQ(t.c.feed(t.server->seal(GTLS_CT_ALERT, a)), GTLS_ERR_CORRUPT) << a.size();
    EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_DECODE_ERROR);
  }
}

TEST(Records12, AWarningInTheClearDuringTheHandshakeIsIgnoredAndCounted) {
  /* s_server warns unrecognized_name for a name it has no identity for
   * (RFC 6066 section 3), in the clear, after its ServerHello. */
  {
    Run12 t("ed");
    t.o.separate_records = true;
    t.o.after_first_record = plain_record(GTLS_CT_ALERT, 0x0303, Bytes{1, 112});
    ASSERT_EQ(t.go(), GTLS_OK);
    EXPECT_TRUE(gtls_conn_is_connected(t.c.conn));
    EXPECT_EQ(gtls_conn_peer_alert(t.c.conn), 0u);
  }
  {
    Run12 t("ed");
    t.c.limits.max_warning_alerts = GTLS_LIMIT_ZERO;
    t.o.separate_records = true;
    t.o.after_first_record = plain_record(GTLS_CT_ALERT, 0x0303, Bytes{1, 112});
    EXPECT_EQ(t.go(), GTLS_ERR_LIMIT) << "counted, so a cap of zero refuses the first";
    EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  for (const Bytes & a : {Bytes{1, 40}, Bytes{1, 100}, Bytes{2, 112}}) {
    Run12 t("ed");
    t.o.separate_records = true;
    t.o.after_first_record = plain_record(GTLS_CT_ALERT, 0x0303, a);
    EXPECT_EQ(t.go(), GTLS_ERR_ALERT) << int(a[0]) << "," << int(a[1]);
    EXPECT_EQ(gtls_conn_peer_alert(t.c.conn), a[1]);
  }
  /* OpenSSL's s_server warns while it reads the ClientHello, so the warning
   * comes ahead of the ServerHello, before the version is chosen: a client
   * that offered 1.2 reads it by the 1.2 rules, and a 1.3-only one does not. */
  for (unsigned v : {GTLS_VERSION_TLS12, GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12}) {
    Run12 t("ed");
    t.c.cfg.versions = v;
    t.o.before_first_record = plain_record(GTLS_CT_ALERT, 0x0303, Bytes{1, 112});
    ASSERT_EQ(t.go(), GTLS_OK) << v;
    EXPECT_TRUE(gtls_conn_is_connected(t.c.conn)) << v;
  }
  {
    Run12 t("ed");
    t.c.limits.max_warning_alerts = GTLS_LIMIT_ZERO;
    t.o.before_first_record = plain_record(GTLS_CT_ALERT, 0x0303, Bytes{1, 112});
    EXPECT_EQ(t.go(), GTLS_ERR_LIMIT) << "counted ahead of the ServerHello too";
  }
  {
    Run12 t("ed");
    t.c.cfg.versions = GTLS_VERSION_TLS13;
    t.o.before_first_record = plain_record(GTLS_CT_ALERT, 0x0303, Bytes{1, 112});
    EXPECT_EQ(t.go(), GTLS_ERR_ALERT) << "a 1.3-only client: every alert but a closure is fatal";
    EXPECT_EQ(gtls_conn_peer_alert(t.c.conn), 112u);
  }
  {
    /* A HelloRetryRequest chose 1.3: a client that offered both reads a
     * warning after it by the 1.3 rules. */
    std::unique_ptr<Cred> cred = file_cred("ed");
    Pair p(*cred);
    GTLS_Group want = GTLS_GROUP_SECP256R1;
    p.ccfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
    p.scfg.groups = &want;
    p.scfg.group_count = 1;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.carry(p.c, p.s, 0);
    p.carry(p.s, p.c, 0);
    ASSERT_EQ(p.c.feed_result, GTLS_OK);
    ASSERT_TRUE(gtls_conn_retried(p.c.conn));
    Bytes alert = plain_record(GTLS_CT_ALERT, 0x0303, Bytes{1, 112});
    size_t used = 0;
    EXPECT_EQ(gtls_conn_stream_feed(p.c.conn, alert.data(), alert.size(), p.now, &used), GTLS_ERR_ALERT);
    EXPECT_EQ(gtls_conn_peer_alert(p.c.conn), 112u);
  }
}

TEST(Records12, EmptyRecordsUnderKeys) {
  {
    /* Application data may be empty, so many times in a row. */
    Run12 t("ed");
    t.c.limits.max_empty_records = 3;
    ASSERT_EQ(t.go(), GTLS_OK);
    for (int i = 0; i < 3; i++) {
      ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_APPLICATION_DATA, Bytes())), GTLS_OK);
    }
    EXPECT_EQ(t.c.feed(t.server->seal(GTLS_CT_APPLICATION_DATA, Bytes())), GTLS_ERR_LIMIT);
    EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
  {
    /* An empty handshake fragment is not. */
    Run12 t("ed");
    ASSERT_EQ(t.go(), GTLS_OK);
    EXPECT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, Bytes())), GTLS_ERR_PROTOCOL);
    EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
}

TEST(Records12, AProtectedChangeCipherSpecOrAnUnknownTypeIsUnexpected) {
  for (unsigned type : {20u, 24u, 99u}) {
    Run12 t("ed");
    ASSERT_EQ(t.go(), GTLS_OK);
    /* Sealed by hand: the record layer seals only the three types it sends. */
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1u << 16);
    ASSERT_EQ(gtls_record12_seal(&t.server->wr, GTLS_CT_APPLICATION_DATA, "\x01", 1, &b), GTLS_OK);
    Bytes rec(b.data, b.data + b.len);
    gtls_buf_free(&b);
    rec[0] = static_cast<unsigned char>(type);
    EXPECT_EQ(t.c.feed(rec), GTLS_ERR_PROTOCOL) << type;
    EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE) << type;
  }
}

TEST(Records12, ARecordThatDoesNotOpenIsABadRecordMac) {
  Run12 t("ed");
  ASSERT_EQ(t.go(), GTLS_OK);
  Bytes rec = t.server->seal(GTLS_CT_APPLICATION_DATA, Bytes{1, 2, 3});
  rec[rec.size() - 1] ^= 1;
  EXPECT_EQ(t.c.feed(rec), GTLS_ERR_MISMATCH);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_BAD_RECORD_MAC);
}

TEST(Records12, ThereIsNoKeyUpdate) {
  Run12 t("ed");
  ASSERT_EQ(t.go(), GTLS_OK);
  EXPECT_EQ(gtls_conn_key_update(t.c.conn, 0), GTLS_ERR_INVALID);
  EXPECT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, Bytes{GTLS_HS_KEY_UPDATE, 0, 0, 1, 0})),
      GTLS_ERR_PROTOCOL);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
}

TEST(Records12, OtherPostHandshakeMessagesAreUnexpected) {
  for (unsigned type : {unsigned{GTLS_HS_NEW_SESSION_TICKET}, unsigned{GTLS_HS_FINISHED},
           unsigned{GTLS_HS_SERVER_HELLO}, unsigned{GTLS_HS_CERTIFICATE}}) {
    Run12 t("ed");
    ASSERT_EQ(t.go(), GTLS_OK);
    EXPECT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, Bytes{static_cast<unsigned char>(type), 0, 0, 0})),
        GTLS_ERR_PROTOCOL) << type;
    EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
  }
}

TEST(Records12, AHelloRequestAfterTheHandshakeIsAnsweredWithAWarningUpToTheCap) {
  Run12 t("ed");
  ASSERT_EQ(t.go(), GTLS_OK);
  const Bytes hr{GTLS_HS_HELLO_REQUEST, 0, 0, 0};
  for (int i = 0; i < 4; i++) {
    ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, hr)), GTLS_OK) << i;
    std::vector<Record12> recs;
    ASSERT_TRUE(t.server->open(t.c.take(), &recs));
    ASSERT_EQ(recs.size(), 1u);
    EXPECT_EQ(recs[0].type, GTLS_CT_ALERT);
    EXPECT_EQ(recs[0].body, (Bytes{1, GTLS_ALERT_NO_RENEGOTIATION}));
    /* ... and data carries on. */
    ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_APPLICATION_DATA, Bytes{'x'})), GTLS_OK);
  }
  EXPECT_EQ(t.c.got, Bytes(4, 'x'));
  EXPECT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, hr)), GTLS_ERR_LIMIT);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
}

TEST(Records12, DataAndAlertsMayComeBetweenThePiecesOfAHelloRequest) {
  /* RFC 5246 section 6.2.1: "Data of different TLS record layer content
   * types MAY be interleaved." TLS 1.3 forbids it (RFC 8446 section 5.1);
   * TLS 1.2 does not, so application data and an ignored warning between
   * the two halves of a HelloRequest are taken, and the HelloRequest is
   * answered once it is whole. */
  Run12 t("ed");
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, Bytes{GTLS_HS_HELLO_REQUEST, 0})), GTLS_OK);
  ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_APPLICATION_DATA, Bytes{'h', 'i'})), GTLS_OK);
  ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_ALERT, Bytes{1, 90})), GTLS_OK);
  ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, Bytes{0, 0})), GTLS_OK);
  std::vector<Record12> recs;
  ASSERT_TRUE(t.server->open(t.c.take(), &recs));
  ASSERT_EQ(recs.size(), 1u);
  EXPECT_EQ(recs[0].body, (Bytes{1, GTLS_ALERT_NO_RENEGOTIATION}));
  EXPECT_EQ(t.c.got, (Bytes{'h', 'i'}));
}

TEST(Records12, AHelloRequestWithABodyIsADecodeError) {
  Run12 t("ed");
  ASSERT_EQ(t.go(), GTLS_OK);
  EXPECT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, Bytes{GTLS_HS_HELLO_REQUEST, 0, 0, 1, 0})),
      GTLS_ERR_CORRUPT);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_DECODE_ERROR);
}

TEST(Records12, AHelloRequestDuringTheHandshakeIsIgnored) {
  Run12 t("ed");
  t.o.hello_request_in_flight = true;
  ASSERT_EQ(t.go(), GTLS_OK) << "and the transcripts still agree";
  EXPECT_TRUE(t.server->client_finished_ok);
}

TEST(Records12, AHelloRequestInEveryHandshakeStateIsIgnored) {
  /* One ahead of the Certificate, one ahead of the server's ChangeCipherSpec,
   * one under the new keys ahead of its Finished (RFC 5246 section 7.4.1.1:
   * ignored "while negotiating"). Those are under a cap of their own, so
   * after the handshake the cap of 4 on attempts is whole. */
  const Bytes hr{GTLS_HS_HELLO_REQUEST, 0, 0, 0};
  Run12 t("ed");
  t.c.limits.max_renegotiations = 4;
  t.o.hello_request_in_flight = true;
  ASSERT_EQ(t.c.build(), GTLS_OK);
  t.server.reset(new Sim12Server(t.o));
  ASSERT_EQ(gtls_conn_start(t.c.conn), GTLS_OK);
  t.server->accept_hello(t.c.take());
  ASSERT_EQ(t.c.feed(t.server->flight1), GTLS_OK);
  ASSERT_EQ(gtls_conn_state(t.c.conn), GTLS_STATE_WAIT_CCS12);
  ASSERT_EQ(t.c.feed(plain_record(GTLS_CT_HANDSHAKE, 0x0303, hr)), GTLS_OK);
  t.server->hold_finished = true;
  ASSERT_EQ(t.c.feed(t.server->accept_flight(t.c.take())), GTLS_OK);
  ASSERT_EQ(gtls_conn_state(t.c.conn), GTLS_STATE_WAIT_FIN12);
  ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, hr)), GTLS_OK) << "ignored ahead of the Finished";
  EXPECT_EQ(gtls_conn_state(t.c.conn), GTLS_STATE_WAIT_FIN12);
  EXPECT_TRUE(t.c.take().empty()) << "and not answered: nothing renegotiates while negotiating";
  ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, t.server->finished_msg)), GTLS_OK)
      << "and left out of the transcript the Finished covers";
  ASSERT_TRUE(gtls_conn_is_connected(t.c.conn));
  for (int i = 0; i < 4; i++) {
    ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, hr)), GTLS_OK) << i;
  }
  EXPECT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, hr)), GTLS_ERR_LIMIT) << "the fifth";
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
}

TEST(Records12, AHelloRequestWithABodyDuringTheHandshakeIsADecodeError) {
  /* Ignored while negotiating, but still read: HelloRequest is empty (RFC
   * 5246 section 7.4.1.1), so one with a body is malformed, in this state as
   * after the handshake. */
  Run12 t("ed");
  ASSERT_EQ(t.c.build(), GTLS_OK);
  t.server.reset(new Sim12Server(t.o));
  ASSERT_EQ(gtls_conn_start(t.c.conn), GTLS_OK);
  t.server->accept_hello(t.c.take());
  ASSERT_EQ(t.c.feed(t.server->flight1), GTLS_OK);
  ASSERT_EQ(gtls_conn_state(t.c.conn), GTLS_STATE_WAIT_CCS12);
  const Bytes hr{GTLS_HS_HELLO_REQUEST, 0, 0, 1, 0};
  EXPECT_EQ(t.c.feed(plain_record(GTLS_CT_HANDSHAKE, 0x0303, hr)), GTLS_ERR_CORRUPT);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_DECODE_ERROR);
  EXPECT_EQ(gtls_conn_state(t.c.conn), GTLS_STATE_FAILED);
}

TEST(Records12, ACapOfZeroRefusesTheFirstHelloRequestDuringTheHandshake) {
  Run12 t("ed");
  t.c.limits.max_renegotiations = GTLS_LIMIT_ZERO;
  t.o.hello_request_in_flight = true;
  EXPECT_EQ(t.go(), GTLS_ERR_LIMIT);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
}

TEST(Records12, AtTheKeyUsageLimitTheClientSendsCloseNotifyAndTheWriteIsALimit) {
  Run12 t("ed");
  t.c.limits.max_records_per_key = 4;  /* the Finished, two records of data, the close */
  ASSERT_EQ(t.go(), GTLS_OK);
  size_t w = 0;
  Bytes one(10, 'a');
  ASSERT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_OK);
  ASSERT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_OK);
  EXPECT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_ERR_LIMIT);
  EXPECT_EQ(w, 0u);
  std::vector<Record12> recs;
  ASSERT_TRUE(t.server->open(t.c.take(), &recs));
  ASSERT_EQ(recs.size(), 3u);
  EXPECT_EQ(recs[2].type, GTLS_CT_ALERT);
  EXPECT_EQ(recs[2].body, (Bytes{1, 0}));
  EXPECT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_ERR_CLOSED);
  EXPECT_EQ(gtls_conn_close(t.c.conn), GTLS_OK);
  EXPECT_TRUE(t.c.take().empty()) << "closed once";
}

/* The output's room, shrunk by hand to @p room bytes past what it holds, as
 * a caller who never drains it would leave it. */
static void squeeze_output(GTLS_Conn * c, size_t room) { c->wire.max = c->wire.len + room; }

TEST(Records12, ANoRenegotiationTheOutputHasNoRoomForWaitsForTheNextFlush) {
  Run12 t("ed");
  ASSERT_EQ(t.go(), GTLS_OK);
  size_t w = 0;
  Bytes one(10, 'a');
  ASSERT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_OK);
  size_t keep = t.c.conn->wire.max;
  squeeze_output(t.c.conn, 10);  /* an alert record is 31 bytes */
  ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, Bytes{GTLS_HS_HELLO_REQUEST, 0, 0, 0})), GTLS_OK)
      << "a full output is not an internal error";
  EXPECT_TRUE(gtls_conn_is_connected(t.c.conn));
  std::vector<Record12> recs;
  ASSERT_TRUE(t.server->open(t.c.take(), &recs));
  ASSERT_EQ(recs.size(), 1u) << "the data alone: the warning did not fit";
  EXPECT_EQ(recs[0].type, GTLS_CT_APPLICATION_DATA);
  t.c.conn->wire.max = keep;
  recs.clear();
  ASSERT_TRUE(t.server->open(t.c.take(), &recs));
  ASSERT_EQ(recs.size(), 1u) << "the next flush sends it";
  EXPECT_EQ(recs[0].type, GTLS_CT_ALERT);
  EXPECT_EQ(recs[0].body, (Bytes{1, GTLS_ALERT_NO_RENEGOTIATION}));
  EXPECT_TRUE(t.c.take().empty()) << "once";
}

TEST(Records12, NoNoRenegotiationTakesTheKeysLastRecordNumber) {
  /* The Finished is record 0 and two writes are 1 and 2: 3 is the last a
   * key of 4 may use, and it is close_notify's. */
  Run12 t("ed");
  t.c.limits.max_records_per_key = 4;
  ASSERT_EQ(t.go(), GTLS_OK);
  size_t w = 0;
  Bytes one(10, 'a');
  ASSERT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_OK);
  ASSERT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_OK);
  ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, Bytes{GTLS_HS_HELLO_REQUEST, 0, 0, 0})), GTLS_OK);
  std::vector<Record12> recs;
  ASSERT_TRUE(t.server->open(t.c.take(), &recs));
  ASSERT_EQ(recs.size(), 2u) << "the two records of data, and no warning";
  EXPECT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_ERR_LIMIT);
  recs.clear();
  ASSERT_TRUE(t.server->open(t.c.take(), &recs)) << "close_notify under the last number";
  ASSERT_EQ(recs.size(), 1u);
  EXPECT_EQ(recs[0].body, (Bytes{1, 0}));
}

TEST(Records12, ACloseNotifyTheOutputHasNoRoomForGoesOnTheNextWriteEvenOfNothing) {
  Run12 t("ed");
  t.c.limits.max_records_per_key = 4;
  ASSERT_EQ(t.go(), GTLS_OK);
  size_t w = 0;
  Bytes one(10, 'a');
  ASSERT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_OK);
  ASSERT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_OK);
  size_t keep = t.c.conn->wire.max;
  squeeze_output(t.c.conn, 10);
  EXPECT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_OK) << "the close did not fit";
  EXPECT_EQ(w, 0u);
  EXPECT_EQ(gtls_conn_write(t.c.conn, one.data(), 0, &w), GTLS_OK) << "nor does it now";
  std::vector<Record12> recs;
  ASSERT_TRUE(t.server->open(t.c.take(), &recs));
  ASSERT_EQ(recs.size(), 2u) << "the data, and no close yet";
  t.c.conn->wire.max = keep;
  EXPECT_EQ(gtls_conn_write(t.c.conn, one.data(), 0, &w), GTLS_ERR_LIMIT)
      << "a write of nothing sends the close that waited";
  EXPECT_EQ(w, 0u);
  recs.clear();
  ASSERT_TRUE(t.server->open(t.c.take(), &recs));
  ASSERT_EQ(recs.size(), 1u);
  EXPECT_EQ(recs[0].body, (Bytes{1, 0}));
  EXPECT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_ERR_CLOSED);
}

TEST(Records12, AWriteOfNothingAtTheKeysLastNumberSendsTheClose) {
  Run12 t("ed");
  t.c.limits.max_records_per_key = 3;  /* the Finished, one record of data, the close */
  ASSERT_EQ(t.go(), GTLS_OK);
  size_t w = 0;
  Bytes one(10, 'a');
  ASSERT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_OK);
  ASSERT_EQ(w, one.size());
  EXPECT_EQ(gtls_conn_write(t.c.conn, one.data(), 0, &w), GTLS_ERR_LIMIT);
  std::vector<Record12> recs;
  ASSERT_TRUE(t.server->open(t.c.take(), &recs));
  ASSERT_EQ(recs.size(), 2u);
  EXPECT_EQ(recs[1].body, (Bytes{1, 0}));
}

TEST(Records12, AKeyWithNoNumberLeftIsALimitAndAClosedEndNeverOkForEver) {
  /* Nothing in the library spends the last number on anything but
   * close_notify, so a key with none left is reached here by hand. */
  {
    Run12 t("ed");
    ASSERT_EQ(t.go(), GTLS_OK);
    size_t w = 0;
    Bytes one(10, 'a');
    ASSERT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_OK);
    t.c.conn->sec.wr.seq = t.c.conn->sec.wr.limit;
    EXPECT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_ERR_LIMIT)
        << "not a full output, with output waiting";
    EXPECT_EQ(w, 0u);
    EXPECT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_ERR_CLOSED);
    EXPECT_EQ(gtls_conn_failure(t.c.conn), GTLS_OK) << "the connection has not failed";
    EXPECT_EQ(gtls_conn_close(t.c.conn), GTLS_OK);
  }
  {
    Run12 t("ed");
    ASSERT_EQ(t.go(), GTLS_OK);
    t.c.conn->sec.wr.seq = t.c.conn->sec.wr.limit;
    EXPECT_EQ(gtls_conn_close(t.c.conn), GTLS_ERR_LIMIT) << "the close cannot be said";
    EXPECT_TRUE(t.c.take().empty());
    EXPECT_EQ(gtls_conn_close(t.c.conn), GTLS_OK) << "and the end is closed, not failing for ever";
    size_t w = 0;
    EXPECT_EQ(gtls_conn_write(t.c.conn, "x", 1, &w), GTLS_ERR_CLOSED);
  }
}

TEST(Records12, AFailureAfterTheChangeCipherSpecSendsItsAlertUnderTheKeys) {
  Run12 t("ed");
  t.o.bad_finished = true;
  EXPECT_EQ(t.go(), GTLS_ERR_FINISHED);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_DECRYPT_ERROR);
  std::vector<Record12> recs;
  ASSERT_TRUE(t.server->open(t.c.take(), &recs));
  ASSERT_EQ(recs.size(), 1u);
  EXPECT_EQ(recs[0].body, (Bytes{2, GTLS_ALERT_DECRYPT_ERROR}));
  EXPECT_TRUE(gtls_conn_secrets_are_wiped(t.c.conn));
}

/* ------------------------------------------------- signature_algorithms_cert */

TEST(SigAlgsCert, ThePathMustMapToAListedSchemeUnderEitherVersion) {
  /* The p256 chain's CA signs with ECDSA P-256 SHA-256 (0x0403 under both
   * readings); the Ed25519 chain with Ed25519. */
  struct Case {
    const char * kind;
    unsigned listed;
    bool ok;
  };
  for (const Case & k : {Case{"p256", 0x0403, true}, Case{"p256", 0x0807, false},
           Case{"p256", 0x0503, false}, Case{"ed", 0x0807, true}, Case{"ed", 0x0403, false},
           Case{"mem", 0x0807, true}, Case{"rsa", 0x0401, true}, Case{"rsa", 0x0804, false}}) {
    SCOPED_TRACE(std::string(k.kind) + " " + std::to_string(k.listed));
    {
      Run12 t(k.kind);
      GCERT_SigScheme list[1] = {static_cast<GCERT_SigScheme>(k.listed)};
      t.c.cfg.sig_algs_cert = list;
      t.c.cfg.sig_alg_cert_count = 1;
      GTLS_Result r = t.go();
      if (k.ok) {
        EXPECT_EQ(r, GTLS_OK);
      } else {
        EXPECT_EQ(r, GTLS_ERR_CERT_INVALID);
        EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNSUPPORTED_CERTIFICATE);
      }
    }
    if (std::string(k.kind) == "rsa") {
      continue;  /* the 1.3 loop below has no RSA-PSS identity among these */
    }
    {
      std::unique_ptr<Cred> cred(std::string(k.kind) == "mem" ? ed_cred() : file_cred(k.kind));
      Pair p(*cred);
      GCERT_SigScheme list[1] = {static_cast<GCERT_SigScheme>(k.listed)};
      p.ccfg.sig_algs_cert = list;
      p.ccfg.sig_alg_cert_count = 1;
      ASSERT_EQ(p.build(), GTLS_OK);
      p.run();
      EXPECT_EQ(gtls_conn_is_connected(p.c.conn) != 0, k.ok);
      if (!k.ok) {
        EXPECT_EQ(gtls_conn_failure(p.c.conn), GTLS_ERR_CERT_INVALID);
        EXPECT_EQ(gtls_conn_alert(p.c.conn), GTLS_ALERT_UNSUPPORTED_CERTIFICATE);
      }
    }
  }
}

TEST(SigAlgsCert, UnderTls13AnEcdsaSchemeNamesTheIssuersCurve) {
  /* The p384 chain's CA is a P-384 key signing with SHA-384: 0x0503 under
   * either version; and 0x0403 is P-256 with SHA-256 under 1.3, which the
   * chain does not use. */
  std::unique_ptr<Cred> cred = file_cred("p384");
  GCERT_X509 leaf;
  ASSERT_EQ(gcert_x509_parse(cred->chain[0].data(), cred->chain[0].size(), &leaf), GCERT_OK);
  ASSERT_EQ(leaf.sig_key, static_cast<uint32_t>(GCERT_X509_ECDSA));
  for (unsigned listed : {0x0503u, 0x0403u}) {
    Pair p(*cred);
    GCERT_SigScheme list[1] = {static_cast<GCERT_SigScheme>(listed)};
    p.ccfg.sig_algs_cert = list;
    p.ccfg.sig_alg_cert_count = 1;
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    EXPECT_EQ(gtls_conn_is_connected(p.c.conn) != 0,
        (leaf.sig_hash == GSEC_RSA_SHA384) == (listed == 0x0503u)) << listed;
  }
}

TEST(SigAlgsCert, AnEcdsaIssuerWhoseCurveAndHashDisagreeIsNoTls13SchemeAndIsATls12One) {
  /* P-256 with SHA-384, or P-384 with SHA-256: under 1.3 that is no scheme
   * at all, so no list admits it; under 1.2 0x0503 or 0x0403 names the hash
   * alone. P-256 with SHA-256 is 0x0403 under both, and P-384 with SHA-384
   * 0x0503. */
  for (int k = 0; k < 4; k++) {
    const bool p384 = (k & 1) != 0;
    const bool sha384 = (k & 2) != 0;
    SCOPED_TRACE(std::string(p384 ? "p384 " : "p256 ") + (sha384 ? "sha384" : "sha256"));
    std::unique_ptr<Cred> cred = ecdsa_root_cred(p384, sha384);
    for (unsigned listed : {0x0403u, 0x0503u}) {
      SCOPED_TRACE(listed);
      GCERT_SigScheme list[1] = {static_cast<GCERT_SigScheme>(listed)};
      {
        Pair p(*cred);
        p.ccfg.sig_algs_cert = list;
        p.ccfg.sig_alg_cert_count = 1;
        ASSERT_EQ(p.build(), GTLS_OK);
        p.run();
        bool ok = p384 == sha384 && (listed == 0x0503u) == sha384;
        EXPECT_EQ(gtls_conn_is_connected(p.c.conn) != 0, ok);
        if (!ok) {
          EXPECT_EQ(gtls_conn_failure(p.c.conn), GTLS_ERR_CERT_INVALID);
          EXPECT_EQ(gtls_conn_alert(p.c.conn), GTLS_ALERT_UNSUPPORTED_CERTIFICATE);
        }
      }
      {
        Client12 c(cred->root, cred->name);
        c.cfg.sig_algs_cert = list;
        c.cfg.sig_alg_cert_count = 1;
        ASSERT_EQ(c.build(), GTLS_OK);
        Sim12Options o;
        o.chain = cred->chain;
        o.key = cred->key;
        o.suite = 0xC02B;
        o.scheme = 0x0807;
        Sim12Server server(o);
        GTLS_Result r = c.handshake(server);
        if ((listed == 0x0503u) == sha384) {
          EXPECT_EQ(r, GTLS_OK);
        } else {
          EXPECT_EQ(r, GTLS_ERR_CERT_INVALID);
          EXPECT_EQ(gtls_conn_alert(c.conn), GTLS_ALERT_UNSUPPORTED_CERTIFICATE);
        }
      }
    }
  }
}

/* --------------------------------------------------------------- the 1.3 side */

TEST(Tls13Unchanged, ATls13ServerHelloWithAnExtensionItDoesNotTakeIsRefused) {
  /* RFC 8446 section 4.2: from this TLS 1.3-only client, extended_master_secret
   * and its kin were never sent, so they are unsupported_extension; server_name
   * was sent, so in a ServerHello, which does not take it, it is
   * illegal_parameter. */
  for (unsigned type : {unsigned{GTLS_EXT_EXTENDED_MASTER_SECRET},
           unsigned{GTLS_EXT_RENEGOTIATION_INFO}, unsigned{GTLS_EXT_EC_POINT_FORMATS},
           unsigned{GTLS_EXT_ALPN}, unsigned{GTLS_EXT_SERVER_NAME},
           unsigned{GTLS_EXT_SESSION_TICKET}}) {
    World w;
    w.build();
    SimOptions o = w.server_options();
    o.mut_sh = [type](Bytes & m) {
      /* Append one more extension to the block, and fix the lengths. */
      Bytes e = SimServer::ext(type, type == GTLS_EXT_RENEGOTIATION_INFO ? Bytes{0}
              : type == GTLS_EXT_EC_POINT_FORMATS ? Bytes{1, 0}
              : type == GTLS_EXT_ALPN ? Bytes{0, 3, 2, 'h', '2'} : Bytes());
      size_t body = m.size() - 4;
      size_t ext_at = 4 + 2 + 32 + 1 + m[4 + 2 + 32] + 2 + 1;
      size_t ext_len = (static_cast<size_t>(m[ext_at]) << 8) | m[ext_at + 1];
      ext_len += e.size();
      m[ext_at] = static_cast<unsigned char>(ext_len >> 8);
      m[ext_at + 1] = static_cast<unsigned char>(ext_len);
      m.insert(m.end(), e.begin(), e.end());
      body += e.size();
      m[1] = static_cast<unsigned char>(body >> 16);
      m[2] = static_cast<unsigned char>(body >> 8);
      m[3] = static_cast<unsigned char>(body);
    };
    SimServer s(o);
    EXPECT_EQ(w.run(s), GTLS_ERR_PROTOCOL) << type;
    bool sent = type == GTLS_EXT_SERVER_NAME;
    EXPECT_EQ(gtls_conn_alert(w.conn),
        sent ? GTLS_ALERT_ILLEGAL_PARAMETER : GTLS_ALERT_UNSUPPORTED_EXTENSION) << type;
  }
}

TEST(Tls13Unchanged, ADualClientStillPrefersTls13) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  Pair p(*cred);
  p.ccfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  EXPECT_EQ(gtls_conn_version(p.c.conn), 0x0304u);
  EXPECT_EQ(gtls_conn_suite(p.c.conn), static_cast<uint16_t>(GTLS_SUITE_AES_128_GCM_SHA256));
}

TEST(Records12, OnlyHelloRequestsAfterTheHandshakeAreCountedAsAttempts) {
  /* The ones ignored during the handshake (in the server's first flight,
   * ahead of its ChangeCipherSpec, ahead of its Finished) ask for nothing
   * not already under way and are not attempts; after it, each is answered
   * and counted, readable as it is taken, up to the cap and one past it. */
  const Bytes hr{GTLS_HS_HELLO_REQUEST, 0, 0, 0};
  Run12 t("ed");
  t.c.limits.max_renegotiations = 4;
  t.o.hello_request_in_flight = true;
  ASSERT_EQ(t.c.build(), GTLS_OK);
  t.server.reset(new Sim12Server(t.o));
  ASSERT_EQ(gtls_conn_start(t.c.conn), GTLS_OK);
  EXPECT_EQ(gtls_conn_renegotiation_attempts(t.c.conn), 0u);
  t.server->accept_hello(t.c.take());
  ASSERT_EQ(t.c.feed(t.server->flight1), GTLS_OK);
  ASSERT_EQ(t.c.feed(plain_record(GTLS_CT_HANDSHAKE, 0x0303, hr)), GTLS_OK);
  t.server->hold_finished = true;
  ASSERT_EQ(t.c.feed(t.server->accept_flight(t.c.take())), GTLS_OK);
  ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, hr)), GTLS_OK);
  EXPECT_EQ(gtls_conn_renegotiation_attempts(t.c.conn), 0u) << "three ignored, none counted";
  ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, t.server->finished_msg)), GTLS_OK);
  ASSERT_TRUE(gtls_conn_is_connected(t.c.conn));
  for (uint32_t i = 1; i <= 4; i++) {
    SCOPED_TRACE(i);
    ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, hr)), GTLS_OK);
    EXPECT_EQ(gtls_conn_renegotiation_attempts(t.c.conn), i) << "answered and counted";
  }
  EXPECT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, hr)), GTLS_ERR_LIMIT);
  EXPECT_EQ(gtls_conn_renegotiation_attempts(t.c.conn), 5u) << "the one past the cap, after the failure";
}

TEST(Records12, HelloRequestsIgnoredDuringTheHandshakeHaveACapOfTheirOwn) {
  /* Ignoring one costs its sender nothing, so only so many are ignored: the
   * same number as the cap on attempts, counted apart from them. Under a
   * cap of 2 the third, ahead of the server's Finished, fails the
   * connection, and no attempt was counted. */
  const Bytes hr{GTLS_HS_HELLO_REQUEST, 0, 0, 0};
  Run12 t("ed");
  t.c.limits.max_renegotiations = 2;
  t.o.hello_request_in_flight = true;
  ASSERT_EQ(t.c.build(), GTLS_OK);
  t.server.reset(new Sim12Server(t.o));
  ASSERT_EQ(gtls_conn_start(t.c.conn), GTLS_OK);
  t.server->accept_hello(t.c.take());
  ASSERT_EQ(t.c.feed(t.server->flight1), GTLS_OK);
  ASSERT_EQ(t.c.feed(plain_record(GTLS_CT_HANDSHAKE, 0x0303, hr)), GTLS_OK);
  t.server->hold_finished = true;
  ASSERT_EQ(t.c.feed(t.server->accept_flight(t.c.take())), GTLS_OK);
  EXPECT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, hr)), GTLS_ERR_LIMIT);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
  EXPECT_EQ(gtls_conn_renegotiation_attempts(t.c.conn), 0u);
}

TEST(Records12, AHelloRequestBeforeTheServerHelloIsUnexpectedAndNotCounted) {
  /* Before the ServerHello nothing has settled on TLS 1.2, and no state that
   * waits for one takes a HelloRequest. */
  const Bytes hr{GTLS_HS_HELLO_REQUEST, 0, 0, 0};
  Run12 t("ed");
  ASSERT_EQ(t.c.build(), GTLS_OK);
  ASSERT_EQ(gtls_conn_start(t.c.conn), GTLS_OK);
  (void)t.c.take();
  EXPECT_EQ(t.c.feed(plain_record(GTLS_CT_HANDSHAKE, 0x0303, hr)), GTLS_ERR_PROTOCOL);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
  EXPECT_EQ(gtls_conn_renegotiation_attempts(t.c.conn), 0u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
