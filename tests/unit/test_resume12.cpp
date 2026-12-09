/**
 * @file
 *
 * TLS 1.2 resumption from the client's side, against the scripted TLS 1.2
 * server (sim.h): a session from a NewSessionTicket (RFC 5077) or from the
 * server's session id, offered in the next hello and resumed in an
 * abbreviated handshake (RFC 5246 section 7.3), or passed over in a full
 * one; and every way a server that claims to resume, or sends a ticket, can
 * be wrong.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "fetch_pki.h"
#include "loop.h"
#include "../src/session/session_internal.h"

#include <functional>

using namespace gtlstest;

namespace {

/** A session a first, full handshake gave, with the master secret the server holds for it. */
struct Issued {
  GTLS_Session * session = nullptr;
  Bytes master;
  Bytes server_sid;
  ~Issued() { gtls_session_free(session); }
};

/**
 * A full handshake of @p kind against a server that acknowledges
 * session_ticket and sends a ticket (or, with @p ticket false, neither,
 * leaving its session id as the session), after @p setup.
 */
void issue(Issued * out, const std::string & kind, bool ticket,
    const std::function<void(Run12 &)> & setup = nullptr) {
  Run12 t(kind);
  t.o.ack_ticket = ticket;
  t.o.send_ticket = ticket;
  if (setup) setup(t);
  ASSERT_EQ(t.go(), GTLS_OK) << gtls_result_string(t.c.result);
  EXPECT_EQ(gtls_conn_resumed(t.c.conn), 0);
  ASSERT_EQ(gtls_conn_session_count(t.c.conn), 1u);
  out->session = t.c.session();
  ASSERT_NE(out->session, nullptr);
  out->master = t.server->master;
}

/** Application data both ways on a connected pair, and close_notify from the client. */
void exchange(Run12 & t) {
  Sim12Server & s = *t.server;
  Bytes msg = pattern(3000, 4);
  size_t w = 0;
  ASSERT_EQ(gtls_conn_write(t.c.conn, msg.data(), msg.size(), &w), GTLS_OK);
  ASSERT_EQ(w, msg.size());
  std::vector<Record12> recs;
  ASSERT_TRUE(s.open(t.c.take(), &recs));
  Bytes got;
  for (const Record12 & r : recs) {
    EXPECT_EQ(r.type, GTLS_CT_APPLICATION_DATA);
    got.insert(got.end(), r.body.begin(), r.body.end());
  }
  EXPECT_EQ(got, msg);
  Bytes reply = pattern(2000, 6);
  t.c.got.clear();
  ASSERT_EQ(t.c.feed(s.seal(GTLS_CT_APPLICATION_DATA, reply)), GTLS_OK);
  EXPECT_EQ(t.c.got, reply);
}

unsigned suite_of(const GTLS_Session * s) {
  GTLS_SessionInfo info;
  EXPECT_EQ(gtls_session_info(s, &info), GTLS_OK);
  return info.suite;
}

const unsigned char kZero48[48] = {0};

}  // namespace

/* ------------------------------------------------------------ the sessions */

TEST(Sessions12, ANewSessionTicketMakesASessionOfTheTicketWithTheConnectionsSecret) {
  Run12 t("ed");
  t.c.alpn = {"h2"};
  t.o.alpn = Bytes{'h', '2'};
  t.o.ack_ticket = true;
  t.o.send_ticket = true;
  t.o.ticket_hint = 5000;
  ASSERT_EQ(t.go(), GTLS_OK) << gtls_result_string(t.c.result);
  EXPECT_TRUE(t.server->offered_ticket);
  EXPECT_TRUE(t.server->client_ticket.empty()) << "nothing to resume: the extension asks for one";
  ASSERT_EQ(gtls_conn_session_count(t.c.conn), 1u);
  GTLS_Session * s = t.c.session();
  ASSERT_NE(s, nullptr);
  GTLS_SessionInfo info;
  ASSERT_EQ(gtls_session_info(s, &info), GTLS_OK);
  EXPECT_EQ(info.version, 0x0303u);
  EXPECT_EQ(info.suite, 0xC02Bu);
  EXPECT_EQ(info.lifetime, 5000u);
  EXPECT_EQ(info.received, t.c.now);
  EXPECT_EQ(Bytes(info.alpn, info.alpn + info.alpn_len), (Bytes{'h', '2'}));
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(info.host), info.host_len), t.c.host);
  EXPECT_EQ(info.max_early_data, 0u);
  EXPECT_EQ(Bytes(s->ticket, s->ticket + s->ticket_len), t.o.ticket);
  EXPECT_EQ(s->sid_len, 0u) << "a ticket session holds no id";
  EXPECT_EQ(Bytes(s->master12, s->master12 + 48), t.server->master);
  EXPECT_EQ(s->ems, 1);
  EXPECT_EQ(std::memcmp(t.c.conn->sec.master12, kZero48, 48), 0)
      << "the connection's copy is wiped once the session has its own";
  gtls_session_free(s);
}

TEST(Sessions12, WithoutATicketTheServersSessionIdIsTheSession) {
  Run12 t("ed");
  ASSERT_EQ(t.go(), GTLS_OK);
  ASSERT_EQ(gtls_conn_session_count(t.c.conn), 1u);
  GTLS_Session * s = t.c.session();
  ASSERT_NE(s, nullptr);
  EXPECT_EQ(s->ticket_len, 0u);
  EXPECT_EQ(Bytes(s->sid, s->sid + s->sid_len), Bytes(32, 0x5a));
  EXPECT_EQ(Bytes(s->master12, s->master12 + 48), t.server->master);
  EXPECT_EQ(s->lifetime, GTLS_SESSION12_ID_LIFETIME);
  gtls_session_free(s);
}

TEST(Sessions12, AServerThatGivesNeitherAnIdNorATicketGivesNoSession) {
  Run12 t("ed");
  t.o.session_id.clear();
  ASSERT_EQ(t.go(), GTLS_OK) << gtls_result_string(t.c.result);
  EXPECT_EQ(gtls_conn_session_count(t.c.conn), 0u);
}

TEST(Sessions12, AnEmptyTicketMakesNoTicketSessionAndTheIdStillServes) {
  Run12 t("ed");
  t.o.ack_ticket = true;
  t.o.send_ticket = true;
  t.o.ticket.clear();
  ASSERT_EQ(t.go(), GTLS_OK) << gtls_result_string(t.c.result);
  ASSERT_EQ(gtls_conn_session_count(t.c.conn), 1u);
  GTLS_Session * s = t.c.session();
  ASSERT_NE(s, nullptr);
  EXPECT_EQ(s->ticket_len, 0u);
  EXPECT_EQ(s->sid_len, 32u);
  gtls_session_free(s);
}

TEST(Sessions12, AHintOfZeroIsADayAndNoHintIsTakenPastSevenDays) {
  const struct {
    uint32_t hint;
    uint32_t lifetime;
  } cases[] = {{0, GTLS_SESSION12_ID_LIFETIME}, {1, 1}, {GTLS_TICKET_LIFETIME_MAX, GTLS_TICKET_LIFETIME_MAX},
      {GTLS_TICKET_LIFETIME_MAX + 1, GTLS_TICKET_LIFETIME_MAX}, {0xffffffffu, GTLS_TICKET_LIFETIME_MAX}};
  for (const auto & k : cases) {
    Run12 t("ed");
    t.o.ack_ticket = true;
    t.o.send_ticket = true;
    t.o.ticket_hint = k.hint;
    ASSERT_EQ(t.go(), GTLS_OK) << k.hint;
    GTLS_Session * s = t.c.session();
    ASSERT_NE(s, nullptr);
    EXPECT_EQ(s->lifetime, k.lifetime) << k.hint;
    gtls_session_free(s);
  }
}

TEST(Sessions12, ATicketAtTheLimitIsKeptAndOneByteOverIsALimit) {
  for (size_t extra : {size_t{0}, size_t{1}}) {
    Run12 t("ed");
    t.c.limits.max_ticket_bytes = 100;
    t.o.ack_ticket = true;
    t.o.send_ticket = true;
    t.o.ticket = Bytes(100 + extra, 0x61);
    if (extra == 0) {
      ASSERT_EQ(t.go(), GTLS_OK);
      GTLS_Session * s = t.c.session();
      ASSERT_NE(s, nullptr);
      EXPECT_EQ(s->ticket_len, 100u);
      gtls_session_free(s);
    } else {
      EXPECT_EQ(t.go(), GTLS_ERR_LIMIT);
      EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_DECODE_ERROR);
      EXPECT_EQ(gtls_conn_session_count(t.c.conn), 0u);
    }
  }
}

/* --------------------------------------------------------------- resuming */

TEST(Resume12, ATicketResumesInAnAbbreviatedHandshakeForEverySuite) {
  int runs = 0;
  for (const std::string kind : {"ed", "rsa"}) {
    for (unsigned suite : kind == "rsa" ? std::vector<unsigned>{0xC02F, 0xC030, 0xCCA8}
                                        : std::vector<unsigned>{0xC02B, 0xC02C, 0xCCA9}) {
      SCOPED_TRACE(kind + " " + std::to_string(suite));
      Issued is;
      issue(&is, kind, true, [&](Run12 & t) { t.o.suite = suite; });
      ASSERT_NE(is.session, nullptr);
      EXPECT_EQ(suite_of(is.session), suite);
      Run12 t(kind);
      t.o.suite = suite;
      t.offer = is.session;
      ASSERT_EQ(t.resume(is.master), GTLS_OK) << gtls_result_string(t.c.result);
      EXPECT_EQ(gtls_conn_resumed(t.c.conn), 1);
      EXPECT_EQ(gtls_conn_version(t.c.conn), 0x0303u);
      EXPECT_EQ(gtls_conn_suite(t.c.conn), suite);
      EXPECT_TRUE(t.server->client_finished_ok);
      EXPECT_EQ(t.server->client_ticket, t.o.ticket) << "the ticket went back in session_ticket";
      EXPECT_EQ(t.server->client_session_id.size(), 32u)
          << "with a fresh session id, which the server echoed (RFC 5077 section 3.4)";
      EXPECT_EQ(gtls_conn_session_count(t.c.conn), 0u)
          << "no new ticket, and a resumption gives no id session";
      EXPECT_EQ(std::memcmp(t.c.conn->sec.master12, kZero48, 48), 0);
      exchange(t);
      runs++;
    }
  }
  EXPECT_EQ(runs, 6);
}

TEST(Resume12, EachOfferOfATicketHasAFreshSessionId) {
  Issued is;
  issue(&is, "ed", true);
  Bytes first;
  for (int i = 0; i < 2; i++) {
    Run12 t("ed");
    t.offer = is.session;
    ASSERT_EQ(t.resume(is.master), GTLS_OK);
    if (i == 0) {
      first = t.server->client_session_id;
    } else {
      EXPECT_NE(t.server->client_session_id, first);
    }
  }
}

/* An abbreviated handshake has no Certificate, so nothing a CertificateStatus
 * could vouch for (RFC 6066 section 8 places it after the Certificate): one
 * after the ServerHello is unexpected_message, whether or not the server
 * acknowledged status_request, and whatever comes after it. */
TEST(Resume12, ACertificateStatusInAnAbbreviatedHandshakeIsUnexpected) {
  Issued is;
  issue(&is, "ed", true);
  ASSERT_NE(is.session, nullptr);
  for (int echo = 0; echo < 2; echo++) {
    for (int ticket = 0; ticket < 2; ticket++) {
      for (int status = 0; status < 2; status++) {
        SCOPED_TRACE(::testing::Message() << "echo " << echo << " ticket " << ticket << " status " << status);
        Run12 t("ed");
        t.offer = is.session;
        t.o.ack_ticket = ticket != 0;
        t.o.send_ticket = ticket != 0;
        if (echo) {
          t.o.sh_extras = {SimServer::ext(GTLS_EXT_STATUS_REQUEST, Bytes())};
        }
        t.o.status_body = {1, 0, 0, 1, 0x30};
        t.o.status_on_resume = status != 0;
        const GTLS_Result r = t.resume(is.master);
        if (!status) {
          ASSERT_EQ(r, GTLS_OK) << "the control: " << gtls_result_string(t.c.result);
          EXPECT_EQ(gtls_conn_resumed(t.c.conn), 1);
          continue;
        }
        EXPECT_NE(r, GTLS_OK);
        EXPECT_TRUE(gtls_conn_is_failed(t.c.conn));
        EXPECT_EQ(gtls_conn_failure(t.c.conn), GTLS_ERR_PROTOCOL) << gtls_result_string(gtls_conn_failure(t.c.conn));
        EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
      }
    }
  }
}

TEST(Resume12, ASessionIdResumesWithItsIdAndAnEmptySessionTicket) {
  Issued is;
  issue(&is, "ed", false);
  ASSERT_NE(is.session, nullptr);
  Run12 t("ed");
  t.offer = is.session;
  ASSERT_EQ(t.resume(is.master), GTLS_OK) << gtls_result_string(t.c.result);
  EXPECT_EQ(t.server->client_session_id, Bytes(32, 0x5a));
  EXPECT_TRUE(t.server->offered_ticket);
  EXPECT_TRUE(t.server->client_ticket.empty());
  EXPECT_EQ(gtls_conn_resumed(t.c.conn), 1);
  EXPECT_EQ(gtls_conn_session_count(t.c.conn), 0u) << "the caller still holds the one it offered";
  exchange(t);
}

TEST(Resume12, AResumingServerMayRenewWithANewTicket) {
  Issued is;
  issue(&is, "ed", true);
  Run12 t("ed");
  t.offer = is.session;
  t.o.ack_ticket = true;
  t.o.send_ticket = true;
  t.o.ticket = Bytes(60, 0x33);
  t.o.ticket_hint = 900;
  ASSERT_EQ(t.resume(is.master), GTLS_OK) << gtls_result_string(t.c.result);
  ASSERT_EQ(gtls_conn_session_count(t.c.conn), 1u);
  GTLS_Session * s = t.c.session();
  ASSERT_NE(s, nullptr);
  EXPECT_EQ(Bytes(s->ticket, s->ticket + s->ticket_len), Bytes(60, 0x33));
  EXPECT_EQ(s->lifetime, 900u);
  EXPECT_EQ(Bytes(s->master12, s->master12 + 48), is.master) << "the session's own master secret";
  gtls_session_free(s);
}

/* A client whose revocation check is configured resumes a session, and the
 * server renews it with a new ticket: the renewed session is the resumed
 * one's, carrying on its revocation bound, its identifiers and the server
 * path's notAfter, since nothing was checked in the abbreviated handshake. */
TEST(Resume12, ARenewedSessionCarriesOnWhatTheResumedOneSealed) {
  FetchPki pki;
  revb::Store store;
  store.crl(revb::crl("inter", 2, {}, kNow - 3600, kNow + 7200));
  store.crl(revb::crl("root", 1, {}, kNow - 3600, kNow + kDay));
  GTLS_Session * first = nullptr;
  GTLS_Session * renewed = nullptr;
  Bytes master;
  for (int resuming = 0; resuming < 2; resuming++) {
    SCOPED_TRACE(resuming ? "the abbreviated handshake" : "the full handshake");
    Client12 c(pki.root, pki.server_cred->name);
    c.now = resuming ? kNow + 60 : kNow;
    c.cfg.revocation_store = store.store;
    Sim12Options o;
    o.chain = pki.server_cred->chain;
    o.key = pki.server_cred->key;
    o.suite = 0xC02B;
    o.scheme = 0x0807;
    o.ack_ticket = true;
    o.send_ticket = true;
    o.ticket = Bytes(60, resuming ? 0x33 : 0x22);
    if (resuming) {
      o.resume_master = master;
    }
    ASSERT_EQ(c.build(), GTLS_OK);
    if (resuming) {
      ASSERT_EQ(gtls_conn_set_session(c.conn, first, c.now), GTLS_OK);
      ASSERT_NE(c.conn->offer, nullptr) << "within its bound and the notAfter, it is offered";
    }
    Sim12Server server(o);
    ASSERT_EQ(resuming ? c.resume(server) : c.handshake(server), GTLS_OK) << gtls_result_string(c.result);
    EXPECT_EQ(gtls_conn_resumed(c.conn), resuming);
    ASSERT_EQ(gtls_conn_session_count(c.conn), 1u);
    (resuming ? renewed : first) = c.session();
    master = server.master;
  }
  ASSERT_NE(first, nullptr);
  ASSERT_NE(renewed, nullptr);
  EXPECT_EQ(Bytes(renewed->ticket, renewed->ticket + renewed->ticket_len), Bytes(60, 0x33)) << "the renewal";
  GTLS_SessionInfo a, b;
  ASSERT_EQ(gtls_session_info(first, &a), GTLS_OK);
  ASSERT_EQ(gtls_session_info(renewed, &b), GTLS_OK);
  EXPECT_EQ(a.revocation_sealed, 1);
  EXPECT_EQ(a.revocation_bound, kNow + 7200 + 300) << "the intermediate's CRL, and the clock skew";
  EXPECT_EQ(a.server_not_after, kNow + 30 * kDay);
  EXPECT_EQ(b.revocation_sealed, 1);
  EXPECT_EQ(b.revocation_bound, a.revocation_bound) << "the check's bound, not the renewal's";
  EXPECT_EQ(b.server_not_after, a.server_not_after);
  ASSERT_EQ(renewed->rev_id_count, 2u);
  ASSERT_EQ(first->rev_id_count, 2u);
  EXPECT_EQ(std::memcmp(renewed->rev_ids, first->rev_ids, 2 * GTLS_REV_ID_LEN), 0);
  gtls_session_free(first);
  gtls_session_free(renewed);
}

TEST(Resume12, AnEmptyRenewalLeavesNoNewSession) {
  Issued is;
  issue(&is, "ed", true);
  Run12 t("ed");
  t.offer = is.session;
  t.o.ack_ticket = true;
  t.o.send_ticket = true;
  t.o.ticket.clear();
  ASSERT_EQ(t.resume(is.master), GTLS_OK) << gtls_result_string(t.c.result);
  EXPECT_EQ(gtls_conn_session_count(t.c.conn), 0u);
}

TEST(Resume12, AServerThatPassesTheSessionOverGivesAFullHandshake) {
  for (bool ticket : {true, false}) {
    Issued is;
    issue(&is, "ed", ticket);
    Run12 t("ed");
    t.offer = is.session;
    t.o.ack_ticket = true;
    t.o.send_ticket = true;
    t.o.ticket = Bytes(20, 0x44);
    t.o.session_id = Bytes(32, 0x6b);  /* a new id: the one offered is passed over */
    ASSERT_EQ(t.go(), GTLS_OK) << gtls_result_string(t.c.result);
    EXPECT_EQ(gtls_conn_resumed(t.c.conn), 0);
    EXPECT_NE(t.server->master, is.master);
    GTLS_Session * s = t.c.session();
    ASSERT_NE(s, nullptr);
    EXPECT_EQ(Bytes(s->ticket, s->ticket + s->ticket_len), Bytes(20, 0x44)) << "the new session";
    gtls_session_free(s);
  }
}

TEST(Resume12, TheClientsChangeCipherSpecWaitsForTheServersFinished) {
  Issued is;
  issue(&is, "ed", true);
  Run12 t("ed");
  t.offer = is.session;
  t.o.resume_master = is.master;
  ASSERT_EQ(t.begin(), GTLS_OK);
  t.server->hold_finished = true;
  ASSERT_EQ(gtls_conn_start(t.c.conn), GTLS_OK);
  t.server->accept_hello(t.c.take());
  ASSERT_EQ(t.c.feed(t.server->flight1), GTLS_OK);
  EXPECT_EQ(gtls_conn_state(t.c.conn), GTLS_STATE_WAIT_FIN12);
  EXPECT_TRUE(t.c.take().empty()) << "nothing goes out before the server's Finished";
  size_t w = 0;
  EXPECT_EQ(gtls_conn_write(t.c.conn, "x", 1, &w), GTLS_ERR_INVALID) << "and no data";
  ASSERT_EQ(t.c.feed(t.server->seal(GTLS_CT_HANDSHAKE, t.server->finished_msg)), GTLS_OK);
  EXPECT_TRUE(gtls_conn_is_connected(t.c.conn));
  t.server->accept_finish(t.c.take());
  EXPECT_TRUE(t.server->client_finished_ok);
}

/* Every handshake message type, offered in each state of the client's
 * abbreviated handshake: ahead of the server's ChangeCipherSpec, and after it
 * under the server's keys ahead of its Finished. A HelloRequest is ignored
 * there as in every state of a handshake (RFC 5246 section 7.4.1.1); any
 * other type is unexpected_message, and the connection fails rather than
 * moving on. */
TEST(Resume12, EveryMessageTypeInEachStateOfTheAbbreviatedHandshake) {
  for (bool after_ccs : {false, true}) {
    for (unsigned type : {0u, 1u, 2u, 3u, 4u, 5u, 8u, 11u, 12u, 13u, 14u, 15u, 16u, 20u, 24u, 254u, 255u}) {
      if (after_ccs && type == GTLS_HS_FINISHED) {
        continue;
      }
      SCOPED_TRACE(std::to_string(after_ccs) + " type " + std::to_string(type));
      Issued is;
      issue(&is, "ed", true);
      Run12 t("ed");
      t.offer = is.session;
      t.o.resume_master = is.master;
      ASSERT_EQ(t.begin(), GTLS_OK);
      t.server->hold_finished = true;
      ASSERT_EQ(gtls_conn_start(t.c.conn), GTLS_OK);
      t.server->accept_hello(t.c.take());
      std::vector<Record12> flight = split_records(t.server->flight1);
      ASSERT_EQ(flight.size(), 2u) << "the ServerHello, then the ChangeCipherSpec";
      ASSERT_EQ(t.c.feed(plain_record(flight[0].type, flight[0].version, flight[0].body)), GTLS_OK);
      ASSERT_EQ(gtls_conn_state(t.c.conn), GTLS_STATE_WAIT_CCS12);
      const GTLS_State at = after_ccs ? GTLS_STATE_WAIT_FIN12 : GTLS_STATE_WAIT_CCS12;
      const Bytes m = SimServer::wrap(type, type == 0u ? Bytes() : Bytes(12, 1));
      Bytes offer = plain_record(GTLS_CT_HANDSHAKE, 0x0303, m);
      if (after_ccs) {
        ASSERT_EQ(t.c.feed(plain_record(flight[1].type, flight[1].version, flight[1].body)), GTLS_OK);
        ASSERT_EQ(gtls_conn_state(t.c.conn), GTLS_STATE_WAIT_FIN12);
        offer = t.server->seal(GTLS_CT_HANDSHAKE, m);
      }
      const GTLS_Result r = t.c.feed(offer);
      if (type == GTLS_HS_HELLO_REQUEST) {
        EXPECT_EQ(r, GTLS_OK);
        EXPECT_EQ(gtls_conn_state(t.c.conn), at) << "ignored";
      } else {
        EXPECT_EQ(r, GTLS_ERR_PROTOCOL);
        EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
        EXPECT_EQ(gtls_conn_state(t.c.conn), GTLS_STATE_FAILED);
      }
    }
  }
}

TEST(Resume12, TheAbbreviatedFlightMayComeAByteAtATimeOrAMessageARecord) {
  for (bool separate : {false, true}) {
    for (size_t chunk : {size_t{1}, size_t{7}, size_t{0}}) {
      Issued is;
      issue(&is, "p256", true);
      Run12 t("p256");
      t.offer = is.session;
      t.o.separate_records = separate;
      t.o.ack_ticket = true;
      t.o.send_ticket = true;
      ASSERT_EQ(t.resume(is.master, chunk), GTLS_OK) << separate << " " << chunk;
      EXPECT_EQ(gtls_conn_session_count(t.c.conn), 1u);
    }
  }
}

TEST(Resume12, TheAccessorsOfAResumedConnection) {
  /* What conn.h says of a resumed 1.2 client: connected, 1.2, no retry, no
   * server_name acknowledgement, and no certificate, since none was sent. */
  Issued is;
  issue(&is, "ed", true);
  Run12 t("ed");
  t.offer = is.session;
  ASSERT_EQ(t.resume(is.master), GTLS_OK);
  EXPECT_EQ(gtls_conn_resumed(t.c.conn), 1);
  EXPECT_EQ(gtls_conn_is_connected(t.c.conn), 1);
  EXPECT_EQ(gtls_conn_version(t.c.conn), 0x0303u);
  EXPECT_EQ(gtls_conn_retried(t.c.conn), 0);
  int ack = -1;
  ASSERT_EQ(gtls_conn_server_name_acknowledged(t.c.conn, &ack), GTLS_OK);
  EXPECT_EQ(ack, 0);
  const unsigned char * der = nullptr;
  size_t n = 1;
  ASSERT_EQ(gtls_conn_peer_certificate(t.c.conn, &der, &n), GTLS_OK);
  EXPECT_EQ(n, 0u);
}

TEST(Resume12, ResumedTheClientsWriteKeyHasTheKeyUsageLimit) {
  /* The abbreviated handshake installs its keys on its own path; the limit
   * binds there as after a full handshake: the Finished, two records of
   * data, the close. */
  Issued is;
  issue(&is, "ed", true);
  Run12 t("ed");
  t.offer = is.session;
  t.c.limits.max_records_per_key = 4;
  ASSERT_EQ(t.resume(is.master), GTLS_OK);
  ASSERT_EQ(gtls_conn_resumed(t.c.conn), 1);
  size_t w = 0;
  Bytes one(10, 'a');
  ASSERT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_OK);
  ASSERT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_OK);
  EXPECT_EQ(gtls_conn_write(t.c.conn, one.data(), one.size(), &w), GTLS_ERR_LIMIT);
  EXPECT_EQ(w, 0u);
}

TEST(Resume12, ASessionOfAnotherProtocolVersionIsNotOffered) {
  /* Only 1.3 and 1.2 sessions exist. gtls_session_parse refuses a blob of
   * any other version, so no caller can hold such a session; the field is
   * set by hand here to see that gtls_conn_set_session refuses it too,
   * before anything else is read of it. */
  for (unsigned v : {0x0302u, 0x0301u, 0x0300u, 0x0305u, 0u}) {
    SCOPED_TRACE(v);
    Issued is;
    issue(&is, "ed", true);
    ASSERT_NE(is.session, nullptr);
    is.session->version = static_cast<uint16_t>(v);
    Run12 t("ed");
    t.offer = is.session;
    EXPECT_EQ(t.begin(), GTLS_ERR_INVALID);
  }
}

TEST(Resume12, ADualClientOffersATls12SessionWithoutAPreSharedKey) {
  Issued is;
  issue(&is, "ed", true);
  Run12 t("ed");
  t.c.cfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  t.c.cfg.max_early_data = 4096;
  t.offer = is.session;
  ASSERT_EQ(t.begin(), GTLS_OK);
  ASSERT_EQ(gtls_conn_start(t.c.conn), GTLS_OK);
  EXPECT_EQ(t.c.conn->early_status, GTLS_EARLY_NONE);
  GTLS_ClientHello h;
  Bytes hello(t.c.conn->hello.data, t.c.conn->hello.data + t.c.conn->hello.len);
  GTLS_Limits lim;
  gtls_limits_default(&lim);
  ASSERT_EQ(gtls_msg_parse_client_hello(hello.data() + 4, hello.size() - 4, &lim, &h), GTLS_OK);
  bool psk = false, modes = false, early = false, ticket = false;
  for (size_t i = 0; i < h.ext_count; i++) {
    psk |= h.exts[i].type == GTLS_EXT_PRE_SHARED_KEY;
    modes |= h.exts[i].type == GTLS_EXT_PSK_KEY_EXCHANGE_MODES;
    early |= h.exts[i].type == GTLS_EXT_EARLY_DATA;
    ticket |= h.exts[i].type == GTLS_EXT_SESSION_TICKET;
  }
  EXPECT_FALSE(psk);
  EXPECT_TRUE(modes) << "a hello with 1.3 in it names its PSK mode, offer or not";
  EXPECT_FALSE(early);
  EXPECT_TRUE(ticket);
  t.server->accept_hello(t.c.take());
  EXPECT_EQ(t.server->client_ticket, t.o.ticket);
}

TEST(Resume12, ATls12SessionIsOfferedOnlyWhereTls12AndItsSuiteAre) {
  Issued is;
  issue(&is, "ed", true);
  {
    Run12 t("ed");
    t.c.cfg.versions = GTLS_VERSION_TLS13;
    t.offer = is.session;
    EXPECT_EQ(t.begin(), GTLS_ERR_INVALID) << "a 1.3-only context";
  }
  {
    static const GTLS_Tls12Suite only[] = {GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384};
    Run12 t("ed");
    t.c.cfg.tls12_suites = only;
    t.c.cfg.tls12_suite_count = 1;
    t.offer = is.session;
    EXPECT_EQ(t.begin(), GTLS_ERR_INVALID) << "its suite no longer enabled";
  }
  {
    Run12 t("ed");
    t.c.now += GTLS_TICKET_LIFETIME_MAX;
    t.offer = is.session;
    EXPECT_EQ(t.begin(), GTLS_ERR_INVALID) << "past its lifetime";
  }
  {
    Run12 t("ed");
    t.c.host = "other.example.test";
    t.offer = is.session;
    EXPECT_EQ(t.begin(), GTLS_ERR_INVALID) << "another name";
  }
  {
    Run12 t("ed");
    t.c.cfg.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
    t.offer = is.session;
    EXPECT_EQ(t.begin(), GTLS_OK) << "the control: a dual context";
  }
}

/* --------------------------------------------- what an accepting server owes */

namespace {

struct Bad {
  const char * name;
  std::function<void(Run12 &)> setup;
  GTLS_Result result;
  unsigned alert;
};

std::ostream & operator<<(std::ostream & os, const Bad & b) { return os << b.name; }

const Bad kBad[] = {
    {"AnotherSuite", [](Run12 & t) { t.o.suite = 0xC02C; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"NoExtendedMasterSecret", [](Run12 & t) { t.o.ems = 0; },
        GTLS_ERR_UNSUPPORTED, GTLS_ALERT_HANDSHAKE_FAILURE},
    {"ServerNameAcknowledged", [](Run12 & t) { t.o.ack_sni = true; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
    {"SessionTicketAcknowledgedAndNoTicket", [](Run12 & t) { t.o.ack_ticket = true; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
    {"ATicketNotAcknowledged", [](Run12 & t) { t.o.send_ticket = true; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
    {"ATicketAfterTheChangeCipherSpec", [](Run12 & t) {
          t.o.ack_ticket = true;
          t.o.ticket_after_ccs = true;
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
    {"AMalformedTicket", [](Run12 & t) {
          t.o.ack_ticket = true;
          t.o.send_ticket = true;
          t.o.mut_nst = [](Bytes & m) { m.pop_back(); m[3]--; };
        }, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
    {"ATicketOverTheLimit", [](Run12 & t) {
          t.c.limits.max_ticket_bytes = 64;
          t.o.ack_ticket = true;
          t.o.send_ticket = true;
          t.o.ticket = Bytes(65, 1);
        }, GTLS_ERR_LIMIT, GTLS_ALERT_DECODE_ERROR},
    {"ACertificateInsteadOfTheChangeCipherSpec", [](Run12 & t) {
          t.o.mut_sh = [](Bytes & m) {
            Bytes cert = SimServer::wrap(GTLS_HS_CERTIFICATE, Bytes{0, 0, 0});
            m.insert(m.end(), cert.begin(), cert.end());
          };
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
    {"AChangeCipherSpecAheadOfTheServerHello", [](Run12 & t) {
          t.o.before_first_record = plain_record(GTLS_CT_CHANGE_CIPHER_SPEC, 0x0303, Bytes{1});
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
    {"TwoChangeCipherSpecs", [](Run12 & t) { t.o.second_ccs = true; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
    /* What follows the plaintext of an abbreviated flight comes after the ChangeCipherSpec, so a
     * record that holds more is refused, even a HelloRequest, which a client otherwise answers. */
    {"MoreAfterTheServerHelloInItsRecord", [](Run12 & t) { t.o.flight_after_shd = true; },
        GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
    {"MoreAfterTheTicketInItsRecord", [](Run12 & t) {
          t.o.ack_ticket = true;
          t.o.send_ticket = true;
          t.o.flight_after_shd = true;
        }, GTLS_ERR_PROTOCOL, GTLS_ALERT_UNEXPECTED_MESSAGE},
    {"FinishedFlipped", [](Run12 & t) { t.o.bad_finished = true; },
        GTLS_ERR_FINISHED, GTLS_ALERT_DECRYPT_ERROR},
    {"FinishedOverAnotherMasterSecret", [](Run12 & t) { t.o.resume_master[0] ^= 1; },
        GTLS_ERR_MISMATCH, GTLS_ALERT_BAD_RECORD_MAC},
};

}  // namespace

class AbbreviatedFailures : public ::testing::TestWithParam<Bad> {};

TEST_P(AbbreviatedFailures, FailWithTheirOwnResultAndAlert) {
  const Bad & k = GetParam();
  Issued is;
  issue(&is, "ed", true);
  Run12 t("ed");
  t.offer = is.session;
  t.o.resume_master = is.master;
  k.setup(t);
  GTLS_Result r = t.begin();
  ASSERT_EQ(r, GTLS_OK);
  r = t.c.resume(*t.server);
  EXPECT_EQ(r, k.result) << gtls_result_string(r);
  EXPECT_EQ(gtls_conn_failure(t.c.conn), k.result);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), k.alert);
  EXPECT_TRUE(gtls_conn_secrets_are_wiped(t.c.conn));
  EXPECT_EQ(gtls_conn_session_count(t.c.conn), 0u);
  /* The alert went out in the clear: the client's ChangeCipherSpec never did. */
  std::vector<Record12> recs = split_records(t.c.take());
  ASSERT_EQ(recs.size(), 1u);
  EXPECT_EQ(recs[0].type, GTLS_CT_ALERT);
  EXPECT_EQ(recs[0].body, (Bytes{2, static_cast<unsigned char>(k.alert)}));
}

INSTANTIATE_TEST_SUITE_P(Matrix, AbbreviatedFailures, ::testing::ValuesIn(kBad),
    [](const ::testing::TestParamInfo<Bad> & i) { return std::string(i.param.name); });

TEST(Resume12, AnAlpnProtocolOtherThanTheSessionsResumesAndIsTheOneReported) {
  /* RFC 7301 section 3.1: on resumption the previous protocol is irrelevant. A resumption whose
   * ServerHello selects another protocol the client offered, or none, completes and reports it,
   * and a ticket in that handshake keeps it. */
  struct Case {
    std::vector<std::string> session, offered;
    Bytes selected;
  };
  const Bytes h2{'h', '2'}, h3{'h', '3'}, http1{'h', 't', 't', 'p', '/', '1', '.', '1'};
  const Case cases[] = {
      {{"h2"}, {"h2", "h3", "http/1.1"}, h3},      /* another, of the same length */
      {{"h2"}, {"h2", "h3", "http/1.1"}, http1},   /* another, of another length */
      {{"h2"}, {"h2", "h3", "http/1.1"}, Bytes()}, /* none */
      {{"h2"}, {"http/1.1"}, http1},               /* the session's no longer offered */
      {{"h2"}, {"http/1.1"}, Bytes()},
      {{}, {"h2"}, h2},                            /* a session that had none */
      {{"h2"}, {"h2"}, h2},                        /* the control: the same */
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(std::string(k.selected.begin(), k.selected.end()) + " of " + std::to_string(k.offered.size()));
    Issued is;
    issue(&is, "ed", true, [&](Run12 & t) {
      t.c.alpn.clear();
      for (const std::string & a : k.session) t.c.alpn.push_back(a.c_str());
      t.o.alpn = k.session.empty() ? Bytes() : h2;
    });
    ASSERT_NE(is.session, nullptr);
    Run12 t("ed");
    for (const std::string & a : k.offered) t.c.alpn.push_back(a.c_str());
    t.o.alpn = k.selected;
    t.o.ack_ticket = true;
    t.o.send_ticket = true;
    t.offer = is.session;
    ASSERT_EQ(t.resume(is.master), GTLS_OK);
    EXPECT_EQ(gtls_conn_resumed(t.c.conn), 1);
    const unsigned char * alpn = nullptr;
    size_t alpn_len = 9;
    ASSERT_EQ(gtls_conn_alpn(t.c.conn, &alpn, &alpn_len), GTLS_OK);
    EXPECT_EQ(Bytes(alpn, alpn + alpn_len), k.selected);
    ASSERT_EQ(gtls_conn_session_count(t.c.conn), 1u) << "the ticket in the abbreviated handshake";
    GTLS_Session * s = nullptr;
    ASSERT_EQ(gtls_conn_session(t.c.conn, 0, &s), GTLS_OK);
    GTLS_SessionInfo info;
    ASSERT_EQ(gtls_session_info(s, &info), GTLS_OK);
    EXPECT_EQ(Bytes(info.alpn, info.alpn + info.alpn_len), k.selected) << "the new session keeps the new protocol";
    gtls_session_free(s);
  }
}

TEST(AbbreviatedFailures, OurOwnIdBackWithNoSessionOnOfferIsStillRefused) {
  Run12 t("ed");
  t.c.cfg.middlebox_compat = 1;
  t.o.resume_master = Bytes(48, 9);
  ASSERT_EQ(t.begin(), GTLS_OK);
  EXPECT_EQ(t.c.resume(*t.server), GTLS_ERR_PROTOCOL);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_ILLEGAL_PARAMETER);
}

/* ------------------------------------- tickets in a full handshake, misplaced */

TEST(FullHandshakeTickets, ATicketInTheFirstFlightIsUnexpected) {
  Run12 t("ed");
  t.o.ack_ticket = true;
  t.o.ticket_after_shd = true;
  EXPECT_EQ(t.go(), GTLS_ERR_PROTOCOL);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
}

TEST(FullHandshakeTickets, AnAcknowledgementWithoutATicketIsUnexpectedAtTheChangeCipherSpec) {
  Run12 t("ed");
  t.o.ack_ticket = true;
  EXPECT_EQ(t.go(), GTLS_ERR_PROTOCOL);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
}

TEST(FullHandshakeTickets, ATicketWithoutAnAcknowledgementIsUnexpected) {
  Run12 t("ed");
  t.o.send_ticket = true;
  EXPECT_EQ(t.go(), GTLS_ERR_PROTOCOL);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
}

TEST(FullHandshakeTickets, ATicketAfterTheChangeCipherSpecIsUnexpected) {
  Run12 t("ed");
  t.o.ack_ticket = true;
  t.o.ticket_after_ccs = true;
  EXPECT_EQ(t.go(), GTLS_ERR_PROTOCOL);
  EXPECT_EQ(gtls_conn_alert(t.c.conn), GTLS_ALERT_UNEXPECTED_MESSAGE);
}

TEST(FullHandshakeTickets, TheFinishedCoversTheTicket) {
  /* The server's Finished is over the transcript with the NewSessionTicket
   * in it: one the client left out would not verify. */
  Run12 t("ed");
  t.o.ack_ticket = true;
  t.o.send_ticket = true;
  ASSERT_EQ(t.go(), GTLS_OK);
  Run12 u("ed");
  u.o.ack_ticket = true;
  u.o.send_ticket = true;
  u.o.mut_nst = [](Bytes & m) { m[4] ^= 1; };  /* a hint the server's transcript does not have */
  ASSERT_EQ(u.begin(), GTLS_OK);
  ASSERT_EQ(gtls_conn_start(u.c.conn), GTLS_OK);
  u.server->accept_hello(u.c.take());
  ASSERT_EQ(u.c.feed(u.server->flight1), GTLS_OK);
  Bytes back = u.server->accept_flight(u.c.take());
  std::vector<Record12> recs = split_records(back);
  ASSERT_GE(recs.size(), 1u);
  recs[0].body[4] ^= 1;  /* the client reads one hint, the server hashed another */
  Bytes wire;
  for (const Record12 & r : recs) {
    Bytes one = plain_record(r.type, r.version, r.body);
    wire.insert(wire.end(), one.begin(), one.end());
  }
  EXPECT_EQ(u.c.feed(wire), GTLS_ERR_FINISHED);
  EXPECT_EQ(gtls_conn_alert(u.c.conn), GTLS_ALERT_DECRYPT_ERROR);
  EXPECT_EQ(gtls_conn_session_count(u.c.conn), 0u) << "the ticket the Finished did not cover is not kept";
}

TEST(FullHandshakeTickets, ATicketIsKeptOnlyOnceTheServersFinishedVerifies) {
  /* A ticket, in a full handshake or renewing a session in an abbreviated one, becomes a session
   * only after the server's Finished has verified; a Finished that fails keeps nothing. */
  for (bool flip : {false, true}) {
    SCOPED_TRACE(flip);
    Run12 t("ed");
    t.o.ack_ticket = true;
    t.o.send_ticket = true;
    t.o.bad_finished = flip;
    EXPECT_EQ(t.go(), flip ? GTLS_ERR_FINISHED : GTLS_OK);
    EXPECT_EQ(gtls_conn_session_count(t.c.conn), flip ? 0u : 1u) << "full handshake";

    Issued is;
    issue(&is, "ed", true);
    ASSERT_NE(is.session, nullptr);
    Run12 r("ed");
    r.o.ack_ticket = true;
    r.o.send_ticket = true;
    r.o.bad_finished = flip;
    r.offer = is.session;
    EXPECT_EQ(r.resume(is.master), flip ? GTLS_ERR_FINISHED : GTLS_OK);
    EXPECT_EQ(gtls_conn_resumed(r.c.conn), 1);
    EXPECT_EQ(gtls_conn_session_count(r.c.conn), flip ? 0u : 1u) << "a renewal";
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
