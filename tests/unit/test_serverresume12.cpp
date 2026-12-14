/**
 * @file
 *
 * TLS 1.2 resumption from the server's side: the one NewSessionTicket of a
 * full handshake (RFC 5077 section 3.3), and a ticket in a ClientHello taken
 * for the abbreviated handshake (RFC 5246 section 7.3) or passed over for a
 * full one, under every condition that decides it; against scripted
 * ClientHellos and a scripted client (hello.h, sim.h), and against this
 * library's own client.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "hello.h"

#include <functional>

using namespace gtlstest;

namespace {

const unsigned kBoth = GTLS_VERSION_TLS12 | GTLS_VERSION_TLS13;

GTLS_TicketKey ticket_key(unsigned char tag, int64_t not_before, int64_t not_after) {
  GTLS_TicketKey k;
  std::memset(&k, 0, sizeof k);
  std::memset(k.name, tag, sizeof k.name);
  std::memset(k.key, tag ^ 0x5a, sizeof k.key);
  k.not_before = not_before;
  k.not_after = not_after;
  return k;
}

/** The state of a 1.2 ticket for @p host, as this library's server writes it. */
GTLS_TicketPlain plain12(const std::string & host, unsigned suite = 0xC02B) {
  GTLS_TicketPlain p;
  std::memset(&p, 0, sizeof p);
  p.version = 0x0303;
  p.suite = suite;
  for (size_t i = 0; i < sizeof p.master; i++) p.master[i] = static_cast<unsigned char>(0x90 + i);
  p.ems = 1;
  p.issued = kNow - 100;
  p.lifetime = 3600;
  std::memcpy(p.sni, host.data(), host.size());
  p.sni_len = host.size();
  return p;
}

Bytes seal(const std::vector<GTLS_TicketKey> & keys, int64_t now, const GTLS_TicketPlain & p) {
  Bytes out(GTLS_TICKET_MAX);
  size_t n = 0;
  const unsigned char nonce[GTLS_TICKET_NONCE_LEN] = {1, 2, 3};
  EXPECT_EQ(t_ticket_seal(keys.data(), keys.size(), now, nonce, &p, out.data(), out.size(), &n),
      GTLS_OK);
  out.resize(n);
  return out;
}

/** A 1.2 ClientHello for @p host that holds @p ticket in session_ticket, with a 32-byte session id. */
Hello12 hello_with(const std::string & host, const Bytes & ticket) {
  Hello12 h;
  h.has_sni = true;
  h.sni = host;
  h.session_id = Bytes(32, 0x99);
  h.extra.push_back(ext_of(GTLS_EXT_SESSION_TICKET, ticket));
  return h;
}

GTLS_ServerHello parse_sh(const HsMsg & m) {
  GTLS_ServerHello sh;
  std::memset(&sh, 0, sizeof sh);
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  EXPECT_EQ(m.type, GTLS_HS_SERVER_HELLO);
  EXPECT_EQ(gtls_msg_parse_server_hello(m.whole.data() + 4, m.whole.size() - 4, &lim, &sh), GTLS_OK);
  return sh;
}

/** A server with one key and a ticket of its own sealing ready to present. */
struct Scripted {
  std::unique_ptr<Cred> cred;
  StreamSrv s;
  explicit Scripted(const char * kind = "ed") : cred(file_cred(kind)), s(*cred) {
    s.keys.push_back(ticket_key(0x11, kNow - 1000, kNow + 100000));
  }
};

void exchange_and_close(Pair & p) {
  Bytes up = pattern(2500, 1);
  Bytes down = pattern(3100, 2);
  p.send_all(p.c, p.s, up);
  p.send_all(p.s, p.c, down);
  p.run();
  EXPECT_EQ(p.s.got, up);
  EXPECT_EQ(p.c.got, down);
  ASSERT_EQ(gtls_conn_close(p.c.conn), GTLS_OK);
  p.run();
  EXPECT_TRUE(gtls_conn_peer_closed(p.s.conn));
}

GTLS_Session * first_session(Pair & p) {
  if (gtls_conn_session_count(p.c.conn) != 1u) {
    ADD_FAILURE() << "sessions: " << gtls_conn_session_count(p.c.conn);
    return nullptr;
  }
  GTLS_Session * s = nullptr;
  EXPECT_EQ(gtls_conn_session(p.c.conn, 0, &s), GTLS_OK);
  return s;
}

}  // namespace

/* ------------------------------------------------- the abbreviated flight */

TEST(ServerResume12, AGoodTicketGivesTheAbbreviatedFlightAndNoCertificate) {
  for (unsigned versions : {static_cast<unsigned>(GTLS_VERSION_TLS12), kBoth}) {
    Scripted t;
    t.s.cfg.versions = versions;
    ASSERT_EQ(t.s.build(), GTLS_OK);
    GTLS_TicketPlain p = plain12(t.cred->name);
    Hello12 h = hello_with(t.cred->name, seal(t.s.keys, kNow, p));
    Sim12Client sc;
    Bytes rec = sc.hello(h.build12());
    ASSERT_EQ(t.s.feed(rec), GTLS_OK);
    EXPECT_EQ(t.s.state(), GTLS_STATE_S_WAIT_CCS12);
    EXPECT_EQ(gtls_conn_resumed(t.s.conn), 1);
    ASSERT_EQ(t.s.records.size(), 3u) << "ServerHello, ChangeCipherSpec, Finished: no Certificate";
    ASSERT_FALSE(t.s.msgs.empty()) << "the ServerHello, the one plaintext message";
    GTLS_ServerHello sh = parse_sh(t.s.msgs[0]);
    EXPECT_EQ(Bytes(sh.session_id, sh.session_id + sh.session_id_len), h.session_id)
        << "the client's session id, echoed (RFC 5077 section 3.4)";
    EXPECT_EQ(sh.suite, 0xC02Bu);
    EXPECT_NE(sh.flags & GTLS_SH_FLAG_EMS, 0u);
    EXPECT_NE(sh.flags & GTLS_SH_FLAG_RENEGOTIATION, 0u);
    EXPECT_EQ(sh.flags & GTLS_SH_FLAG_SERVER_NAME, 0u) << "RFC 6066 section 3";
    int ack = 9;
    EXPECT_EQ(gtls_conn_server_name_acknowledged(t.s.conn, &ack), GTLS_OK);
    EXPECT_EQ(ack, 0) << "and none is reported";
    EXPECT_EQ(sh.flags & GTLS_SH_FLAG_SESSION_TICKET, 0u) << "no renewal";
    EXPECT_EQ(gtls_msg_downgrade_sentinel(sh.random) != 0, versions == kBoth);
    EXPECT_EQ(t.s.records[1].type, GTLS_CT_CHANGE_CIPHER_SPEC);
    EXPECT_EQ(t.s.records[2].type, GTLS_CT_HANDSHAKE);
    Bytes back = sc.resume(t.s.wire(), Bytes(p.master, p.master + 48));
    EXPECT_TRUE(sc.server_finished_ok);
    ASSERT_EQ(t.s.feed(back), GTLS_OK);
    EXPECT_TRUE(gtls_conn_is_connected(t.s.conn));
    EXPECT_TRUE(t.s.records.empty()) << "nothing more from the server";
    EXPECT_TRUE(all_zero(t.s.conn->sec.master12, sizeof t.s.conn->sec.master12));
    size_t index = 9;
    EXPECT_EQ(gtls_conn_identity(t.s.conn, &index), GTLS_OK);
    EXPECT_EQ(index, 0u);
    const unsigned char * der = nullptr;
    size_t len = 0;
    EXPECT_EQ(gtls_conn_local_certificate(t.s.conn, &der, &len), GTLS_OK)
        << "TLS 1.2, resumed";
    EXPECT_NE(der, nullptr);
    EXPECT_GT(len, 0u);
    EXPECT_EQ(gtls_conn_suite(t.s.conn), 0xC02Bu);
  }
}

/* Every handshake message type, offered in each state of the abbreviated
 * handshake: the client's ChangeCipherSpec comes first, so no message is read
 * ahead of it, and after it only its Finished, under its keys. Any other is
 * unexpected_message, and the connection fails rather than moving on. */
TEST(ServerResume12, EveryMessageTypeInEachStateOfTheAbbreviatedHandshake) {
  for (bool after_ccs : {false, true}) {
    for (unsigned type : {0u, 1u, 2u, 3u, 4u, 5u, 8u, 11u, 12u, 13u, 14u, 15u, 16u, 20u, 24u, 254u, 255u}) {
      if (after_ccs && type == GTLS_HS_FINISHED) {
        continue;
      }
      SCOPED_TRACE(std::to_string(after_ccs) + " type " + std::to_string(type));
      Scripted t;
      ASSERT_EQ(t.s.build(), GTLS_OK);
      GTLS_TicketPlain p = plain12(t.cred->name);
      Hello12 h = hello_with(t.cred->name, seal(t.s.keys, kNow, p));
      Sim12Client sc;
      ASSERT_EQ(t.s.feed(sc.hello(h.build12())), GTLS_OK);
      ASSERT_EQ(t.s.state(), GTLS_STATE_S_WAIT_CCS12);
      ASSERT_EQ(gtls_conn_resumed(t.s.conn), 1);
      const Bytes m = SimServer::wrap(type, type == 0u ? Bytes() : Bytes(12, 1));
      Bytes offer = plain_record(GTLS_CT_HANDSHAKE, 0x0303, m);
      if (after_ccs) {
        Bytes back = sc.resume(t.s.wire(), Bytes(p.master, p.master + 48));
        ASSERT_GE(back.size(), 6u);
        ASSERT_EQ(t.s.feed(Bytes(back.begin(), back.begin() + 6)), GTLS_OK) << "the ChangeCipherSpec";
        ASSERT_EQ(t.s.state(), GTLS_STATE_S_WAIT_FIN12);
        sc.wr.seq = 0;   /* in place of the Finished the client sealed */
        offer = sc.seal(GTLS_CT_HANDSHAKE, m);
      }
      EXPECT_EQ(t.s.feed(offer), GTLS_ERR_PROTOCOL);
      EXPECT_EQ(t.s.alert(), GTLS_ALERT_UNEXPECTED_MESSAGE);
      EXPECT_EQ(t.s.state(), GTLS_STATE_FAILED);
    }
  }
}

TEST(ServerResume12, ATicketWithAnEmptySessionIdResumesAndTheEmptyIdIsEchoed) {
  /* RFC 5077 section 3.4 lets a client send its ticket with an empty session id; the abbreviated
   * ServerHello echoes it as sent, empty. */
  Scripted t;
  ASSERT_EQ(t.s.build(), GTLS_OK);
  GTLS_TicketPlain p = plain12(t.cred->name);
  Hello12 h = hello_with(t.cred->name, seal(t.s.keys, kNow, p));
  h.session_id.clear();
  Sim12Client sc;
  ASSERT_EQ(t.s.feed(sc.hello(h.build12())), GTLS_OK);
  EXPECT_EQ(gtls_conn_resumed(t.s.conn), 1);
  ASSERT_EQ(t.s.records.size(), 3u) << "ServerHello, ChangeCipherSpec, Finished";
  GTLS_ServerHello sh = parse_sh(t.s.msgs[0]);
  EXPECT_EQ(sh.session_id_len, 0u);
  Bytes back = sc.resume(t.s.wire(), Bytes(p.master, p.master + 48));
  EXPECT_TRUE(sc.server_finished_ok);
  ASSERT_EQ(t.s.feed(back), GTLS_OK);
  EXPECT_TRUE(gtls_conn_is_connected(t.s.conn));
}

TEST(ServerResume12, TheClientsFinishedIsCheckedAndItsChangeCipherSpecComesOnce) {
  struct Case {
    const char * name;
    Sim12ClientOptions o;
    GTLS_Result result;
    unsigned alert;
  };
  Sim12ClientOptions flipped, two, none, short_fin;
  flipped.flip_finished = true;
  two.ccs_count = 2;
  none.ccs_count = 0;
  short_fin.finished_len = 11;
  const Case cases[] = {
      {"flipped", flipped, GTLS_ERR_FINISHED, GTLS_ALERT_DECRYPT_ERROR},
      {"two ccs", two, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
      {"no ccs", none, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
      {"eleven", short_fin, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.name);
    Scripted t;
    ASSERT_EQ(t.s.build(), GTLS_OK);
    GTLS_TicketPlain p = plain12(t.cred->name);
    Sim12Client sc(k.o);
    ASSERT_EQ(t.s.feed(sc.hello(hello_with(t.cred->name, seal(t.s.keys, kNow, p)).build12())),
        GTLS_OK);
    Bytes back = sc.resume(t.s.wire(), Bytes(p.master, p.master + 48));
    EXPECT_EQ(t.s.feed(back), k.result);
    EXPECT_EQ(t.s.alert(), k.alert);
    EXPECT_TRUE(gtls_conn_secrets_are_wiped(t.s.conn));
  }
}

/* --------------------------------------- every way a ticket is passed over */

namespace {

struct Fallback {
  const char * name;
  /* Adjust the server, the ticket's state, the keys it is sealed under, or the hello. */
  std::function<void(Scripted &, GTLS_TicketPlain &, std::vector<GTLS_TicketKey> &, Hello12 &)> setup;
  bool garbage;   /* the ticket is not a sealed one at all */
};

const GTLS_Tls12Suite kOnlyC02C[] = {GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384};

const Fallback kFallbacks[] = {
    {"Expired", [](Scripted &, GTLS_TicketPlain & p, std::vector<GTLS_TicketKey> &, Hello12 &) {
          p.issued = kNow - 3600;  /* its age is its lifetime */
        }, false},
    {"IssuedInTheFuture", [](Scripted &, GTLS_TicketPlain & p, std::vector<GTLS_TicketKey> &, Hello12 &) {
          p.issued = kNow + 1;
        }, false},
    {"OlderThanThisServersLifetime", [](Scripted & t, GTLS_TicketPlain &, std::vector<GTLS_TicketKey> &, Hello12 &) {
          t.s.cfg.ticket_lifetime = 100;  /* its age is 100 */
        }, false},
    {"KeyRotatedOut", [](Scripted &, GTLS_TicketPlain &, std::vector<GTLS_TicketKey> & k, Hello12 &) {
          k = {ticket_key(0x22, kNow - 1000, kNow + 100000)};
        }, false},
    {"KeyExpired", [](Scripted & t, GTLS_TicketPlain &, std::vector<GTLS_TicketKey> & k, Hello12 &) {
          k = {ticket_key(0x33, kNow - 1000, kNow)};  /* sealed under it at kNow - 1, it opens no more */
          t.s.keys.push_back(k[0]);
        }, false},
    {"SuiteNoLongerEnabled", [](Scripted & t, GTLS_TicketPlain &, std::vector<GTLS_TicketKey> &, Hello12 &) {
          t.s.cfg.tls12_suites = kOnlyC02C;
          t.s.cfg.tls12_suite_count = 1;
        }, false},
    {"SuiteNotOffered", [](Scripted &, GTLS_TicketPlain &, std::vector<GTLS_TicketKey> &, Hello12 & h) {
          h.suites = {0xC02C, 0xCCA9};
        }, false},
    {"AnotherServerName", [](Scripted &, GTLS_TicketPlain & p, std::vector<GTLS_TicketKey> &, Hello12 &) {
          std::memcpy(p.sni, "other.example", 13);
          p.sni_len = 13;
        }, false},
    {"NoServerNameNow", [](Scripted &, GTLS_TicketPlain &, std::vector<GTLS_TicketKey> &, Hello12 & h) {
          h.has_sni = false;
        }, false},
    {"AnotherAlpnProtocol", [](Scripted & t, GTLS_TicketPlain & p, std::vector<GTLS_TicketKey> &, Hello12 & h) {
          t.s.alpn = {"h2", "http/1.1"};
          h.alpn = {"http/1.1"};
          std::memcpy(p.alpn, "h2", 2);
          p.alpn_len = 2;
        }, false},
    {"AnotherAlpnProtocolOfTheSameLength", [](Scripted & t, GTLS_TicketPlain & p, std::vector<GTLS_TicketKey> &, Hello12 & h) {
          t.s.alpn = {"h2", "h3"};
          h.alpn = {"h3"};
          std::memcpy(p.alpn, "h2", 2);
          p.alpn_len = 2;
        }, false},
    {"AnAlpnProtocolTheTicketHadNone", [](Scripted & t, GTLS_TicketPlain &, std::vector<GTLS_TicketKey> &, Hello12 & h) {
          t.s.alpn = {"h2"};
          h.alpn = {"h2"};
        }, false},
    {"NoAlpnProtocolNow", [](Scripted &, GTLS_TicketPlain & p, std::vector<GTLS_TicketKey> &, Hello12 &) {
          std::memcpy(p.alpn, "h2", 2);
          p.alpn_len = 2;
        }, false},
    {"ATls13Ticket", [](Scripted &, GTLS_TicketPlain & p, std::vector<GTLS_TicketKey> &, Hello12 &) {
          GTLS_TicketPlain q;
          std::memset(&q, 0, sizeof q);
          q.version = 0x0304;
          q.suite = 0x1301;
          q.psk_len = 32;
          q.issued = p.issued;
          q.lifetime = p.lifetime;
          std::memcpy(q.sni, p.sni, p.sni_len);
          q.sni_len = p.sni_len;
          p = q;
        }, false},
    {"ASessionWithoutExtendedMasterSecret", [](Scripted &, GTLS_TicketPlain & p, std::vector<GTLS_TicketKey> &, Hello12 &) {
          p.ems = 0;  /* RFC 7627 section 5.3 */
        }, false},
    {"Garbage", [](Scripted &, GTLS_TicketPlain &, std::vector<GTLS_TicketKey> &, Hello12 &) {}, true},
    {"NoKeyring", [](Scripted & t, GTLS_TicketPlain &, std::vector<GTLS_TicketKey> &, Hello12 &) {
          t.s.keys.clear();
        }, false},
    {"TicketCountZero", [](Scripted & t, GTLS_TicketPlain &, std::vector<GTLS_TicketKey> &, Hello12 &) {
          t.s.cfg.ticket_count = 0;
        }, false},
};

std::ostream & operator<<(std::ostream & os, const Fallback & f) { return os << f.name; }

}  // namespace

class Fallbacks12 : public ::testing::TestWithParam<Fallback> {};

TEST_P(Fallbacks12, GiveTheFullHandshakeAndNoAlert) {
  const Fallback & f = GetParam();
  Scripted t;
  GTLS_TicketPlain p = plain12(t.cred->name);
  std::vector<GTLS_TicketKey> sealing = t.s.keys;
  Hello12 h = hello_with(t.cred->name, Bytes());
  f.setup(t, p, sealing, h);
  Bytes ticket = f.garbage ? Bytes(120, 0x47) : seal(sealing, kNow - 1, p);
  h.extra.back() = ext_of(GTLS_EXT_SESSION_TICKET, ticket);
  ASSERT_EQ(t.s.build(), GTLS_OK);
  ASSERT_EQ(t.s.hello(h.build12()), GTLS_OK);
  EXPECT_EQ(t.s.state(), GTLS_STATE_S_WAIT_CKE) << "the full handshake";
  EXPECT_EQ(gtls_conn_resumed(t.s.conn), 0);
  ASSERT_EQ(t.s.msgs.size(), 4u);
  GTLS_ServerHello sh = parse_sh(t.s.msgs[0]);
  EXPECT_EQ(sh.session_id_len, 0u) << "a full handshake's session id is empty";
  EXPECT_EQ(t.s.msgs[1].type, GTLS_HS_CERTIFICATE);
}

INSTANTIATE_TEST_SUITE_P(Matrix, Fallbacks12, ::testing::ValuesIn(kFallbacks),
    [](const ::testing::TestParamInfo<Fallback> & i) { return std::string(i.param.name); });

TEST(Fallbacks12, TheControlEachRowDepartsFromResumes) {
  /* The rows above with nothing changed: the same server, ticket and hello. */
  Scripted t;
  GTLS_TicketPlain p = plain12(t.cred->name);
  Hello12 h = hello_with(t.cred->name, seal(t.s.keys, kNow - 1, p));
  ASSERT_EQ(t.s.build(), GTLS_OK);
  ASSERT_EQ(t.s.hello(h.build12()), GTLS_OK);
  EXPECT_EQ(t.s.state(), GTLS_STATE_S_WAIT_CCS12);
  EXPECT_EQ(gtls_conn_resumed(t.s.conn), 1);
}

TEST(Fallbacks12, AnAlpnProtocolAsTheTicketsResumes) {
  Scripted t;
  t.s.alpn = {"h2", "http/1.1"};
  GTLS_TicketPlain p = plain12(t.cred->name);
  std::memcpy(p.alpn, "h2", 2);
  p.alpn_len = 2;
  Hello12 h = hello_with(t.cred->name, seal(t.s.keys, kNow - 1, p));
  h.alpn = {"http/1.1", "h2"};
  ASSERT_EQ(t.s.build(), GTLS_OK);
  ASSERT_EQ(t.s.hello(h.build12()), GTLS_OK);
  EXPECT_EQ(gtls_conn_resumed(t.s.conn), 1);
  GTLS_ServerHello sh = parse_sh(t.s.msgs[0]);
  EXPECT_NE(sh.flags & GTLS_SH_FLAG_ALPN, 0u) << "the protocol is answered as in a full handshake";
}

TEST(Fallbacks12, AResumptionTakesTheIdentityItsServerNameNames) {
  std::unique_ptr<Cred> ed = file_cred("ed");
  std::unique_ptr<Cred> rsa = file_cred("rsa");
  for (size_t want : {0u, 1u}) {
    SCOPED_TRACE(want);
    const std::string host = want == 0 ? ed->name : rsa->name;
    StreamSrv s(std::vector<Cred *>{ed.get(), rsa.get()});
    s.keys.push_back(ticket_key(0x11, kNow - 1000, kNow + 100000));
    ASSERT_EQ(s.build(), GTLS_OK);
    GTLS_TicketPlain p = plain12(host, want == 0 ? 0xC02B : 0xC02F);
    ASSERT_EQ(s.hello(hello_with(host, seal(s.keys, kNow - 1, p)).build12()), GTLS_OK);
    EXPECT_EQ(gtls_conn_resumed(s.conn), 1);
    size_t index = 9;
    EXPECT_EQ(gtls_conn_identity(s.conn, &index), GTLS_OK);
    EXPECT_EQ(index, want);
  }
}

TEST(Fallbacks12, AHelloThatDoesNotResumeMeetsTheFullHandshakesRefusalsInTheirOrder) {
  /* No group in common and no ALPN protocol in common: the full handshake refuses the group first
   * (handshake_failure), with or without a ticket that would have resumed, since judging the
   * ticket's protocol sends no alert. */
  for (bool ticket : {false, true}) {
    SCOPED_TRACE(ticket);
    Scripted t;
    t.s.alpn = {"h2"};
    GTLS_TicketPlain p = plain12(t.cred->name);
    Hello12 h = hello_with(t.cred->name, ticket ? seal(t.s.keys, kNow - 1, p) : Bytes());
    h.alpn = {"spdy/3"};
    h.groups = {0x0019};  /* secp521r1, which this server has not */
    ASSERT_EQ(t.s.build(), GTLS_OK);
    EXPECT_EQ(t.s.hello(h.build12()), GTLS_ERR_NO_COMMON);
    EXPECT_EQ(t.s.alert(), GTLS_ALERT_HANDSHAKE_FAILURE);
  }
}

TEST(Fallbacks12, AHelloWithoutExtendedMasterSecretIsRefusedNotResumed) {
  Scripted t;
  GTLS_TicketPlain p = plain12(t.cred->name);
  Hello12 h = hello_with(t.cred->name, seal(t.s.keys, kNow - 1, p));
  h.ems = 0;
  ASSERT_EQ(t.s.build(), GTLS_OK);
  EXPECT_EQ(t.s.hello(h.build12()), GTLS_ERR_UNSUPPORTED);
  EXPECT_EQ(t.s.alert(), GTLS_ALERT_HANDSHAKE_FAILURE);
}

/* ------------------------------------------------------------- issuing */

TEST(ServerIssue12, TheAcknowledgementNeedsAnAskAKeyThatSealsNowAndACount) {
  struct Case {
    const char * name;
    std::function<void(Scripted &, Hello12 &)> setup;
    bool acked;
  };
  const Case cases[] = {
      {"asked", [](Scripted &, Hello12 &) {}, true},
      {"not asked", [](Scripted &, Hello12 & h) { h.extra.clear(); }, false},
      {"no keyring", [](Scripted & t, Hello12 &) { t.s.keys.clear(); }, false},
      {"ticket_count 0", [](Scripted & t, Hello12 &) { t.s.cfg.ticket_count = 0; }, false},
      {"no key seals yet", [](Scripted & t, Hello12 &) {
            t.s.keys = {ticket_key(0x44, kNow + 10, kNow + 100000)};
          }, false},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.name);
    Scripted t;
    Hello12 h = hello_with(t.cred->name, Bytes());
    k.setup(t, h);
    ASSERT_EQ(t.s.build(), GTLS_OK);
    ASSERT_EQ(t.s.hello(h.build12()), GTLS_OK);
    ASSERT_EQ(t.s.msgs.size(), 4u);
    GTLS_ServerHello sh = parse_sh(t.s.msgs[0]);
    EXPECT_EQ((sh.flags & GTLS_SH_FLAG_SESSION_TICKET) != 0, k.acked);
    EXPECT_EQ(sh.session_ticket_len, 0u);
    EXPECT_EQ(sh.session_id_len, 0u);
  }
}

TEST(ServerIssue12, OneTicketBeforeTheChangeCipherSpecWhateverTheCount) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  for (unsigned count : {1u, 3u}) {
    SCOPED_TRACE(count);
    Pair p(*cred);
    p.ccfg.versions = GTLS_VERSION_TLS12;
    p.scfg.versions = kBoth;
    p.scfg.ticket_count = count;
    p.scfg.ticket_lifetime = 5000;
    p.calpn = {"h2"};
    p.salpn = {"h2"};
    p.keys.push_back(ticket_key(0x11, p.now - 10, p.now + 1000));
    ASSERT_EQ(p.build(), GTLS_OK);
    p.carry(p.c, p.s, 0);
    p.carry(p.s, p.c, 0);
    p.carry(p.c, p.s, 0);
    ASSERT_TRUE(gtls_conn_is_connected(p.s.conn));
    std::vector<Record12> recs = split_records(stream_out(p.s.conn));
    ASSERT_EQ(recs.size(), 3u) << "NewSessionTicket, ChangeCipherSpec, Finished";
    EXPECT_EQ(recs[0].type, GTLS_CT_HANDSHAKE);
    ASSERT_FALSE(recs[0].body.empty());
    EXPECT_EQ(recs[0].body[0], GTLS_HS_NEW_SESSION_TICKET);
    EXPECT_EQ(recs[1].type, GTLS_CT_CHANGE_CIPHER_SPEC);
    EXPECT_EQ(recs[2].type, GTLS_CT_HANDSHAKE);
    GTLS_Limits lim;
    gtls_limits_default(&lim);
    GTLS_NewSessionTicket12 nst;
    ASSERT_EQ(gtls_msg_parse_new_session_ticket12(recs[0].body.data() + 4, recs[0].body.size() - 4,
                  &lim, &nst), GTLS_OK);
    EXPECT_EQ(nst.lifetime_hint, 5000u);
    GTLS_TicketPlain opened;
    ASSERT_EQ(t_ticket_open(p.keys.data(), p.keys.size(), p.now, nst.ticket, nst.ticket_len, &opened,
                  0x0303), GTLS_OK);
    EXPECT_EQ(opened.suite, static_cast<uint32_t>(gtls_conn_suite(p.s.conn)));
    EXPECT_EQ(opened.ems, 1);
    EXPECT_EQ(opened.issued, p.now);
    EXPECT_EQ(opened.lifetime, 5000u);
    EXPECT_EQ(std::string(reinterpret_cast<const char *>(opened.sni), opened.sni_len), cred->name);
    EXPECT_EQ(std::string(reinterpret_cast<const char *>(opened.alpn), opened.alpn_len), "h2");
    EXPECT_TRUE(all_zero(p.s.conn->sec.master12, sizeof p.s.conn->sec.master12));
    p.run();
    ASSERT_TRUE(p.connected());
    EXPECT_EQ(gtls_conn_session_count(p.c.conn), 1u);
    GTLS_Session * s = first_session(p);
    ASSERT_NE(s, nullptr);
    EXPECT_EQ(std::memcmp(s->master12, opened.master, 48), 0)
        << "the client's session and the server's ticket hold one master secret";
    gtls_session_free(s);
    EXPECT_EQ(gtls_server_issue_tickets(p.s.conn, p.now), GTLS_ERR_INVALID)
        << "1.2 issues its one ticket in the handshake";
  }
}

TEST(ServerIssue12, ATicketOverTheLimitIsSentEmpty) {
  /* The context refuses a limit below the largest ticket, so the limit is met through the connection's copy. */
  std::unique_ptr<Cred> cred = file_cred("ed");
  uint32_t exact = 0;
  for (int round = 0; round < 3; round++) {
    SCOPED_TRACE(round);
    Pair p(*cred);
    p.ccfg.versions = GTLS_VERSION_TLS12;
    p.scfg.versions = GTLS_VERSION_TLS12;
    p.keys.push_back(ticket_key(0x11, p.now - 10, p.now + 100000));
    ASSERT_EQ(p.build(), GTLS_OK);
    if (round > 0) p.s.conn->limits.max_ticket_bytes = round == 1 ? exact : exact - 1;
    p.run();
    ASSERT_TRUE(p.connected()) << "an empty ticket ends the handshake as well";
    if (round == 0) {
      GTLS_Session * s = first_session(p);
      ASSERT_NE(s, nullptr);
      exact = static_cast<uint32_t>(s->ticket_len);
      gtls_session_free(s);
      ASSERT_GT(exact, 0u);
    } else {
      EXPECT_EQ(gtls_conn_session_count(p.c.conn), round == 1 ? 1u : 0u)
          << "a ticket as long as the limit is sent; one byte over, it is sent empty";
      EXPECT_EQ(gtls_conn_ticket_withheld(p.s.conn), round == 1 ? 0 : 1) << "and the server says so";
    }
  }
}

TEST(ServerIssue12, AKeyThatRanOutAfterTheHelloSendsAnEmptyTicket) {
  std::unique_ptr<Cred> cred = file_cred("ed");
  Pair p(*cred);
  p.ccfg.versions = GTLS_VERSION_TLS12;
  p.scfg.versions = GTLS_VERSION_TLS12;
  p.keys.push_back(ticket_key(0x11, p.now - 10, p.now + 5));
  ASSERT_EQ(p.build(), GTLS_OK);
  p.carry(p.c, p.s, 0);
  ASSERT_EQ(p.s.conn->ticket12_acked, 1) << "a key sealed when the hello came";
  p.carry(p.s, p.c, 0);
  p.now += 5;
  p.run();
  ASSERT_TRUE(p.connected());
  EXPECT_EQ(gtls_conn_session_count(p.c.conn), 0u) << "no key seals at the client's Finished";
  EXPECT_EQ(gtls_conn_ticket_withheld(p.s.conn), 0) << "no key is not a ticket withheld for its length";
}

TEST(ServerIssue12, AServerWithoutKeysGivesAClientNoSession) {
  std::unique_ptr<Cred> cred = file_cred("ed");
  Pair p(*cred);
  p.ccfg.versions = GTLS_VERSION_TLS12;
  p.scfg.versions = GTLS_VERSION_TLS12;
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_TRUE(p.connected());
  EXPECT_EQ(gtls_conn_session_count(p.c.conn), 0u) << "no ticket, and an empty session id";
}

/* ----------------------------------------------------------- loopback */

TEST(ServerResume12Loopback, EverySuiteResumesWithItsTicket) {
  int runs = 0;
  for (const char * kind : {"ed", "rsa"}) {
    std::unique_ptr<Cred> cred = file_cred(kind);
    const bool rsa = std::string(kind) == "rsa";
    for (unsigned suite : rsa ? std::vector<unsigned>{0xC02F, 0xC030, 0xCCA8}
                              : std::vector<unsigned>{0xC02B, 0xC02C, 0xCCA9}) {
      SCOPED_TRACE(std::string(kind) + " " + std::to_string(suite));
      GTLS_Tls12Suite s12 = static_cast<GTLS_Tls12Suite>(suite);
      Pair p(*cred);
      p.ccfg.versions = GTLS_VERSION_TLS12;
      p.scfg.versions = GTLS_VERSION_TLS12;
      p.ccfg.tls12_suites = &s12;
      p.ccfg.tls12_suite_count = 1;
      p.keys.push_back(ticket_key(0x11, p.now - 10, p.now + 100000));
      ASSERT_EQ(p.build(), GTLS_OK);
      p.run();
      ASSERT_TRUE(p.connected());
      EXPECT_EQ(gtls_conn_resumed(p.c.conn), 0);
      GTLS_Session * s = first_session(p);
      ASSERT_NE(s, nullptr);
      ASSERT_EQ(p.again(s, p.now + 60), GTLS_OK);
      gtls_session_free(s);
      p.now += 60;
      p.run();
      ASSERT_TRUE(p.connected()) << p.c.feed_result << " " << p.s.feed_result;
      EXPECT_EQ(gtls_conn_resumed(p.c.conn), 1);
      EXPECT_EQ(gtls_conn_resumed(p.s.conn), 1);
      EXPECT_EQ(gtls_conn_version(p.s.conn), 0x0303u);
      EXPECT_EQ(gtls_conn_suite(p.c.conn), suite);
      EXPECT_EQ(gtls_conn_suite(p.s.conn), suite);
      EXPECT_EQ(p.c.conn->leaf_len, 0u) << "no Certificate came";
      EXPECT_EQ(gtls_conn_session_count(p.c.conn), 0u) << "no renewal";
      size_t index = 9;
      EXPECT_EQ(gtls_conn_identity(p.s.conn, &index), GTLS_OK);
      EXPECT_EQ(index, 0u);
      EXPECT_TRUE(all_zero(p.c.conn->sec.master12, 48));
      EXPECT_TRUE(all_zero(p.s.conn->sec.master12, 48));
      exchange_and_close(p);
      runs++;
    }
  }
  EXPECT_EQ(runs, 6);
}

TEST(ServerResume12Loopback, ASessionThroughItsBlobResumesAndTheOldBlobVersionIsRefused) {
  std::unique_ptr<Cred> cred = file_cred("p256");
  Pair p(*cred);
  p.ccfg.versions = GTLS_VERSION_TLS12;
  p.scfg.versions = GTLS_VERSION_TLS12;
  p.keys.push_back(ticket_key(0x11, p.now - 10, p.now + 100000));
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  GTLS_Session * s = first_session(p);
  ASSERT_NE(s, nullptr);
  size_t n = 0;
  EXPECT_EQ(gtls_session_serialize(s, nullptr, 0, &n), GTLS_ERR_LIMIT);
  Bytes blob(n);
  ASSERT_EQ(gtls_session_serialize(s, blob.data(), blob.size(), &n), GTLS_OK);
  gtls_session_free(s);
  GTLS_Session * back = nullptr;
  ASSERT_EQ(gtls_session_parse(nullptr, nullptr, blob.data(), blob.size(), &back), GTLS_OK);
  ASSERT_EQ(p.again(back), GTLS_OK);
  gtls_session_free(back);
  p.run();
  ASSERT_TRUE(p.connected());
  EXPECT_EQ(gtls_conn_resumed(p.s.conn), 1);
  blob[0] = 1;
  GTLS_Session * old = nullptr;
  EXPECT_EQ(gtls_session_parse(nullptr, nullptr, blob.data(), blob.size(), &old), GTLS_ERR_UNSUPPORTED)
      << "a version this library no longer reads";
  EXPECT_EQ(old, nullptr);
  /* The version is judged before the length: a version 1, 2 or 3 blob longer than any version 4 blob may be. */
  Bytes long_old(70000, 0x00);
  for (unsigned char v : {1, 2, 3}) {
    long_old[0] = v;
    EXPECT_EQ(gtls_session_parse(nullptr, nullptr, long_old.data(), long_old.size(), &old), GTLS_ERR_UNSUPPORTED)
        << unsigned(v);
  }
  long_old[0] = 4;
  EXPECT_EQ(gtls_session_parse(nullptr, nullptr, long_old.data(), long_old.size(), &old), GTLS_ERR_LIMIT)
      << "the control: the current version's length bound";
  EXPECT_EQ(old, nullptr);
}

TEST(ServerResume12Loopback, ARotatedKeyringOrAnExpiredTicketGivesAFullHandshakeAndANewSession) {
  std::unique_ptr<Cred> cred = file_cred("ed");
  for (int how = 0; how < 2; how++) {
    SCOPED_TRACE(how);
    Pair p(*cred);
    p.ccfg.versions = GTLS_VERSION_TLS12;
    p.scfg.versions = GTLS_VERSION_TLS12;
    p.scfg.ticket_lifetime = 600;
    p.keys.push_back(ticket_key(0x11, p.now - 10, p.now + 100000));
    ASSERT_EQ(p.build(), GTLS_OK);
    p.run();
    GTLS_Session * s = first_session(p);
    ASSERT_NE(s, nullptr);
    Pair q(*cred);
    q.ccfg.versions = GTLS_VERSION_TLS12;
    q.scfg.versions = GTLS_VERSION_TLS12;
    q.scfg.ticket_lifetime = 600;
    if (how == 0) {
      q.keys.push_back(ticket_key(0x66, p.now - 10, p.now + 100000));  /* the old key gone */
      q.offer = s;
    } else {
      q.keys = p.keys;
      q.offer = s;
      q.offer_time = p.now + 599;  /* the client still holds it ... */
      q.now = p.now + 600;         /* ... the server finds it too old */
    }
    ASSERT_EQ(q.build(), GTLS_OK);
    gtls_session_free(s);
    q.run();
    ASSERT_TRUE(q.connected()) << q.c.feed_result << " " << q.s.feed_result;
    EXPECT_EQ(gtls_conn_resumed(q.c.conn), 0);
    EXPECT_EQ(gtls_conn_resumed(q.s.conn), 0);
    EXPECT_EQ(gtls_conn_session_count(q.c.conn), 1u) << "and a new ticket";
  }
}

TEST(ServerResume12Loopback, ADualClientsTls12SessionMeetsATls13ServerInAFullTls13Handshake) {
  std::unique_ptr<Cred> cred = file_cred("ed");
  Pair p(*cred);
  p.ccfg.versions = GTLS_VERSION_TLS12;
  p.scfg.versions = kBoth;
  p.keys.push_back(ticket_key(0x11, p.now - 10, p.now + 100000));
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  GTLS_Session * s = first_session(p);
  ASSERT_NE(s, nullptr);
  Pair q(*cred);
  q.ccfg.versions = kBoth;
  q.scfg.versions = kBoth;
  q.keys = p.keys;
  q.offer = s;
  ASSERT_EQ(q.build(), GTLS_OK);
  gtls_session_free(s);
  q.run();
  ASSERT_TRUE(q.connected());
  EXPECT_EQ(gtls_conn_version(q.c.conn), 0x0304u);
  EXPECT_EQ(gtls_conn_resumed(q.c.conn), 0);
  EXPECT_EQ(gtls_conn_resumed(q.s.conn), 0);
}

TEST(ServerResume12Loopback, ARetryDropsATls12SessionAndTheSecondHelloKeepsItsTicket) {
  std::unique_ptr<Cred> cred = file_cred("ed");
  Pair p(*cred);
  p.ccfg.versions = GTLS_VERSION_TLS12;
  p.scfg.versions = GTLS_VERSION_TLS12;
  p.keys.push_back(ticket_key(0x11, p.now - 10, p.now + 100000));
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  GTLS_Session * s = first_session(p);
  ASSERT_NE(s, nullptr);
  const Bytes ticket(s->ticket, s->ticket + s->ticket_len);
  ASSERT_FALSE(ticket.empty());
  Pair q(*cred);
  static const GTLS_Group p256 = GTLS_GROUP_SECP256R1;
  q.ccfg.versions = kBoth;
  q.scfg.versions = kBoth;
  q.scfg.groups = &p256;   /* the client's first share is X25519: a retry */
  q.scfg.group_count = 1;
  q.keys = p.keys;
  q.offer = s;
  ASSERT_EQ(q.build(), GTLS_OK);
  gtls_session_free(s);
  q.carry(q.c, q.s, 0);
  q.carry(q.s, q.c, 0);
  ASSERT_EQ(q.c.conn->offer, nullptr) << "the 1.2 session is dropped at the retry";
  std::vector<Record12> recs = split_records(stream_out(q.c.conn));
  Bytes hs;
  for (const Record12 & r : recs) {
    if (r.type == GTLS_CT_HANDSHAKE) hs.insert(hs.end(), r.body.begin(), r.body.end());
  }
  ASSERT_GT(hs.size(), 4u);
  ASSERT_EQ(hs[0], GTLS_HS_CLIENT_HELLO);
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  GTLS_ClientHello ch;
  ASSERT_EQ(gtls_msg_parse_client_hello(hs.data() + 4, hs.size() - 4, &lim, &ch), GTLS_OK);
  const GTLS_Ext * e = gtls_msg_find_ext(ch.exts, ch.ext_count, GTLS_EXT_SESSION_TICKET);
  ASSERT_NE(e, nullptr) << "RFC 8446 section 4.1.2: the second hello keeps the extension";
  EXPECT_EQ(Bytes(e->data, e->data + e->len), ticket);
  EXPECT_EQ(gtls_msg_find_ext(ch.exts, ch.ext_count, GTLS_EXT_PRE_SHARED_KEY), nullptr);
  q.run();
  ASSERT_TRUE(q.connected());
  EXPECT_EQ(gtls_conn_version(q.c.conn), 0x0304u);
  EXPECT_EQ(gtls_conn_retried(q.c.conn), 1);
  EXPECT_EQ(gtls_conn_resumed(q.c.conn), 0);
}

TEST(ServerResume12Loopback, ATls13SessionIsNotOfferedOnATls12OnlyContext) {
  std::unique_ptr<Cred> cred = file_cred("ed");
  Pair p(*cred);
  p.keys.push_back(ticket_key(0x11, p.now - 10, p.now + 100000));
  ASSERT_EQ(p.build(), GTLS_OK);
  p.run();
  ASSERT_GT(gtls_conn_session_count(p.c.conn), 0u);
  GTLS_Session * s = nullptr;
  ASSERT_EQ(gtls_conn_session(p.c.conn, 0, &s), GTLS_OK);
  GTLS_SessionInfo info;
  ASSERT_EQ(gtls_session_info(s, &info), GTLS_OK);
  EXPECT_EQ(info.version, 0x0304u);
  Pair q(*cred);
  q.ccfg.versions = GTLS_VERSION_TLS12;
  q.offer = s;
  EXPECT_EQ(q.build(), GTLS_ERR_INVALID);
  gtls_session_free(s);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
