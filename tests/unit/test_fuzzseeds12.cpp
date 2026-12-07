/**
 * @file
 *
 * The TLS 1.2 conversations the fuzz seeds are made from.
 *
 * A seed for a fuzzer that plays one endpoint has to be what a peer would
 * say to that very endpoint: its randoms, its key share and its signature
 * are in every later message the peer sends, through the session hash, the
 * keys and the Finished. So each conversation here is held between the
 * harness's own endpoint (gtlsfuzz::Server12End or gtlsfuzz::Client12End,
 * built from the options byte the seed will carry, with its fixed random)
 * and a peer: the scripted TLS 1.2 peers of sim.h, or this library's other
 * role (loopback). What the peer said is kept, record by record, in
 * tests/data/fuzz12/<name>.rec with the options, the mode a server asks for
 * a client certificate in (when it asks), and how the endpoint ended;
 * tools/make-fuzz-seeds.py turns each into seeds. The server conversations
 * that ask for a client certificate are scripted client flights, a good one
 * and one for each check the server makes of the client's flight, so the
 * record-fed server reaches S_WAIT_CERT12 and S_WAIT_CV12 and both outcomes.
 *
 * Run with GTLS_FUZZ12_RECORD=1 this writes the recordings. Run without, it
 * holds every conversation again and requires the committed recording to be
 * the same bytes, except for one whose peer signs with RSA-PSS (its salt
 * comes from the kernel, so no two runs agree), and then replays every
 * recording's seed through its harness and requires it to end where it ended
 * when it was recorded. A change to the library that changes what these
 * endpoints say fails here, naming the recording, rather than leaving seeds
 * that stop where they used to go on.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../hello.h"
#include "../fuzz/fuzz_common.h"

#include <ghoti.io/certificate/key.h>

#include <dirent.h>
#include <functional>
#include <iomanip>

namespace {

using gtlstest::Bytes;
using gtlstest::Hello12;
using gtlstest::Sim12Client;
using gtlstest::Sim12ClientOptions;
using gtlstest::Sim12Options;
using gtlstest::Sim12Server;
using gtlstest::SimServer;

const int64_t kNow12 = 1700000000;

std::vector<Bytes> records_of(const Bytes & wire) {
  std::vector<Bytes> out;
  size_t at = 0;
  while (at + 5 <= wire.size()) {
    size_t n = 5 + ((static_cast<size_t>(wire[at + 3]) << 8) | wire[at + 4]);
    if (at + n > wire.size()) break;
    out.push_back(Bytes(wire.begin() + static_cast<long>(at), wire.begin() + static_cast<long>(at + n)));
    at += n;
  }
  EXPECT_EQ(at, wire.size()) << "a record cut short";
  return out;
}

Bytes take_output(GTLS_Conn * c) {
  const unsigned char * p = nullptr;
  size_t n = 0;
  EXPECT_EQ(gtls_conn_stream_output(c, &p, &n), GTLS_OK);
  Bytes out = n == 0 ? Bytes() : Bytes(p, p + n);
  EXPECT_EQ(gtls_conn_stream_consume(c, n), GTLS_OK);
  return out;
}

/** One conversation: who the harness endpoint was, what its peer said to it, how it ended. */
struct Recording {
  std::string name;
  std::string what;
  bool server = false;
  unsigned options = 0;        /* server: server_one's options byte (bit 2 set) */
  int dual = 0;                /* client: offers TLS 1.3 as well */
  int session = 0;             /* client: 0 none, 1 by ticket, 2 by id */
  int client_auth = 0;         /* server: 0 none, 1 it requests a client certificate, 2 it requires one */
  bool deterministic = true;
  std::vector<Bytes> records;
  int connected = 0;
  int resumed = 0;
  unsigned alert = 0;

  std::string text() const {
    std::ostringstream o;
    o << "# " << what << "\n";
    o << "# Written by testFuzzseeds12 (GTLS_FUZZ12_RECORD=1); tools/make-fuzz-seeds.py makes the seeds.\n";
    o << "role " << (server ? "server" : "client") << "\n";
    if (server) {
      o << "options " << std::hex << std::setw(2) << std::setfill('0') << options << std::dec << "\n";
      if (client_auth != 0) {
        o << "client_auth " << client_auth << "\n";
      }
    } else {
      o << "dual " << dual << "\n";
      o << "session " << session << "\n";
    }
    o << "deterministic " << (deterministic ? 1 : 0) << "\n";
    o << "end connected=" << connected << " resumed=" << resumed << " alert=" << alert << "\n";
    for (const Bytes & r : records) {
      o << "r ";
      for (unsigned char b : r) o << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(b);
      o << std::dec << "\n";
    }
    return o.str();
  }
};

std::string dir12() { return gtlstest::data_dir() + "/fuzz12"; }

/** Every recording is made once per run, then written or compared. */
std::vector<Recording> & made() {
  static std::vector<Recording> all;
  return all;
}

void keep(const Recording & r) {
  for (const Recording & m : made()) {
    ASSERT_NE(m.name, r.name) << "two recordings of one name";
  }
  made().push_back(r);
}

/** The endpoint a recording is made against, the peer's bytes fed to it as the harness will feed them. */
struct Endpoint {
  GTLS_Conn * conn;
  Recording * rec;
  Bytes give(const Bytes & wire) {
    for (const Bytes & r : records_of(wire)) rec->records.push_back(r);
    size_t at = 0;
    while (at < wire.size() && !gtls_conn_is_failed(conn)) {
      size_t used = 0;
      GTLS_Result r = gtls_conn_stream_feed(conn, wire.data() + at, wire.size() - at, kNow12, &used);
      unsigned char buf[512];
      size_t n = 0;
      while (gtls_conn_read(conn, buf, sizeof buf, &n) == GTLS_OK && n != 0) {
      }
      if (r != GTLS_OK || used == 0) break;
      at += used;
    }
    return take_output(conn);
  }
  bool live() const { return !gtls_conn_is_failed(conn); }
  void end() {
    rec->connected = gtls_conn_is_connected(conn);
    rec->resumed = gtls_conn_resumed(conn);
    rec->alert = gtls_conn_alert(conn) == GTLS_ALERT_NONE ? 0u : static_cast<unsigned>(gtls_conn_alert(conn));
  }
};

/** The four key kinds of tests/data/pki, as keys a scripted peer signs with. */
struct Keys12 {
  GCERT_Key * key[gtlsfuzz::Pki12::kKinds] = {};
  Keys12() {
    const gtlsfuzz::Pki12 & p = gtlsfuzz::pki12();
    for (int i = 0; i < gtlsfuzz::Pki12::kKinds; i++) {
      EXPECT_EQ(gcert_key_from_pkcs8(nullptr, p.pkcs8[i].data(), p.pkcs8[i].size(), &key[i]), GCERT_OK);
    }
  }
  ~Keys12() {
    for (GCERT_Key * k : key) gcert_key_free(k);
  }
};

enum { kEd = 0, kP256 = 1, kP384 = 2, kRsa = 3 };

Keys12 & keys12() {
  static Keys12 k;
  return k;
}

Sim12Options sim(unsigned suite, int kind, unsigned scheme, GTLS_Group group) {
  Sim12Options o;
  o.suite = suite;
  o.scheme = scheme;
  o.group = group;
  o.chain = {gtlsfuzz::pki12().leaf[kind]};
  o.key = keys12().key[kind];
  return o;
}

Bytes master12() { return Bytes(48, gtlsfuzz::kMaster12Byte); }

/* ------------------------------------------------------------------ the client */

/** What the scripted server sends once the handshake is done, if it is. */
typedef std::function<void(Endpoint &, Sim12Server &)> AfterClient;

void app_and_close(Endpoint & e, Sim12Server & s) {
  e.give(s.seal(GTLS_CT_APPLICATION_DATA, Bytes(100, 'a')));
  if (e.live()) e.give(s.seal(GTLS_CT_HANDSHAKE, SimServer::wrap(GTLS_HS_HELLO_REQUEST, Bytes())));
  if (e.live()) e.give(s.seal(GTLS_CT_APPLICATION_DATA, Bytes(20, 'b')));
  if (e.live()) e.give(s.seal(GTLS_CT_ALERT, Bytes{1, 0}));
}

/** The harness's client against a scripted server. */
void client_vs_sim(const std::string & name, const std::string & what, const Sim12Options & o,
    int dual = 0, int session = 0, AfterClient after = AfterClient(), bool deterministic = true) {
  Recording rec;
  rec.name = "client-" + name;
  rec.what = what;
  rec.dual = dual;
  rec.session = session;
  rec.deterministic = deterministic;
  gtlsfuzz::Client12End c(dual != 0, false, session);
  Endpoint e{c.conn, &rec};
  Sim12Server s(o);
  s.accept_hello(take_output(c.conn));
  Bytes back = e.give(s.flight1);
  if (e.live() && s.resuming) {
    if (gtls_conn_is_connected(c.conn)) s.accept_finish(back);
  } else if (e.live() && !back.empty()) {
    e.give(s.accept_flight(back));
  }
  if (e.live() && gtls_conn_is_connected(c.conn) && after) after(e, s);
  e.end();
  keep(rec);
}

/** The harness's client against this library's server, as a peer. */
void client_vs_loopback(const std::string & name, const std::string & what, unsigned server_opt, int dual,
    int session) {
  Recording rec;
  rec.name = "client-" + name;
  rec.what = what;
  rec.dual = dual;
  rec.session = session;
  gtlsfuzz::Client12End c(dual != 0, false, session);
  gtlsfuzz::Server12End peer(server_opt);
  Endpoint e{c.conn, &rec};
  Bytes up = take_output(c.conn);
  for (int round = 0; round < 10; round++) {
    size_t used = 0;
    if (!up.empty()) (void)gtls_conn_stream_feed(peer.conn, up.data(), up.size(), kNow12, &used);
    if (round == 2 && gtls_conn_is_connected(peer.conn)) {
      size_t w = 0;
      EXPECT_EQ(gtls_conn_write(peer.conn, "from the server", 15, &w), GTLS_OK);
    }
    Bytes down = take_output(peer.conn);
    if (up.empty() && down.empty()) break;
    up = down.empty() ? Bytes() : e.give(down);
  }
  EXPECT_TRUE(gtls_conn_is_connected(c.conn)) << name << ": the client in state " << gtls_conn_state(c.conn)
      << ", the server in " << gtls_conn_state(peer.conn) << " (alert " << gtls_conn_alert(peer.conn) << ")";
  e.end();
  keep(rec);
}

void record_clients() {
  Sim12Options ed = sim(0xC02B, kEd, 0x0807, GTLS_GROUP_X25519);
  client_vs_sim("full-ecdsa-aes128-ed25519", "A full handshake, ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 over X25519 "
      "with an Ed25519 key, then data, a HelloRequest (answered with no_renegotiation), data and close_notify.",
      ed, 0, 0, app_and_close);
  client_vs_sim("full-ecdsa-aes256-p384", "A full handshake, ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 over P-384 with "
      "a P-384 key, then data and close_notify.", sim(0xC02C, kP384, 0x0503, GTLS_GROUP_SECP384R1), 0, 0,
      app_and_close);
  client_vs_sim("full-ecdsa-chacha-p256", "A full handshake, ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 over P-256 "
      "with a P-256 key, then data and close_notify.", sim(0xCCA9, kP256, 0x0403, GTLS_GROUP_SECP256R1), 0, 0,
      app_and_close);
  client_vs_sim("full-rsa-aes128", "A full handshake, ECDHE_RSA_WITH_AES_128_GCM_SHA256 with an RSA key "
      "(PKCS#1 v1.5 with SHA-256), then data and close_notify.", sim(0xC02F, kRsa, 0x0401, GTLS_GROUP_X25519), 0, 0,
      app_and_close);
  client_vs_sim("full-rsa-aes256", "A full handshake, ECDHE_RSA_WITH_AES_256_GCM_SHA384 over P-256 with an RSA "
      "key (PKCS#1 v1.5 with SHA-512).", sim(0xC030, kRsa, 0x0601, GTLS_GROUP_SECP256R1), 0, 0, app_and_close);
  client_vs_sim("full-rsa-chacha-pss", "A full handshake, ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 with an RSA key "
      "signing with RSA-PSS, whose salt makes each recording differ.", sim(0xCCA8, kRsa, 0x0804, GTLS_GROUP_X25519),
      0, 0, app_and_close, false);
  {
    Sim12Options o = ed;
    o.separate_records = true;
    client_vs_sim("separate-records", "The first flight one record per message.", o, 0, 0, app_and_close);
  }
  {
    Sim12Options o = ed;
    o.hello_request_in_flight = true;
    o.separate_records = true;
    client_vs_sim("hello-request-in-flight", "A HelloRequest inside the first flight, which a client ignores "
        "during the handshake (RFC 5246 section 7.4.1.1).", o, 0, 0, app_and_close);
  }
  {
    Sim12Options o = ed;
    o.ack_ticket = true;
    o.send_ticket = true;
    client_vs_sim("ticket", "session_ticket acknowledged and a NewSessionTicket ahead of the server's "
        "ChangeCipherSpec: the client keeps a session.", o, 0, 0, app_and_close);
  }
  {
    Sim12Options o = ed;
    o.resume_master = master12();
    client_vs_sim("resume-ticket", "The client offers its session by ticket and the server resumes: the "
        "abbreviated handshake, the server's ChangeCipherSpec and Finished first.", o, 0, 1, app_and_close);
    client_vs_sim("resume-id", "The client offers its session by session id and the server resumes.", o, 0, 2,
        app_and_close);
    o.ack_ticket = true;
    o.send_ticket = true;
    o.separate_records = true;
    client_vs_sim("resume-renewed", "A resumption with a renewed ticket after the ServerHello.", o, 0, 1,
        app_and_close);
  }
  client_vs_sim("resume-refused", "The client offers a ticket and the server ignores it: a full handshake.", ed,
      0, 1, app_and_close);
  {
    Sim12Options o = ed;
    o.cert_request = true;
    client_vs_sim("cert-request", "A CertificateRequest in the first flight: the client, with no identity, "
        "answers with an empty Certificate and connects.", o, 0, 0, app_and_close);
    o.cert_request_twice = true;
    client_vs_sim("cert-request-twice", "A CertificateRequest sent twice in the first flight.", o);
  }
  client_vs_sim("dual-no-sentinel", "A client that offers TLS 1.3 as well, a server that answers 1.2 without "
      "the sentinel (a 1.2-only server).", ed, 1, 0, app_and_close);
  {
    Sim12Options o = ed;
    o.sentinel = 2;
    client_vs_sim("dual-sentinel", "A client that offers TLS 1.3 meets the RFC 8446 sentinel in a 1.2 ServerHello: "
        "a downgrade, refused.", o, 1);
    o.sentinel = 3;
    client_vs_sim("dual-sentinel-11", "The TLS 1.1 sentinel (...00) in a 1.2 ServerHello to a client that offered "
        "1.3: refused.", o, 1);
    o.sentinel = 2;
    client_vs_sim("sentinel-to-12-only", "The sentinel to a client that offered TLS 1.2 alone, which does not read "
        "it as a downgrade.", o, 0, 0, app_and_close);
  }
  {
    Sim12Options o = ed;
    o.ems = 0;
    client_vs_sim("no-ems", "A ServerHello without extended_master_secret: refused (RFC 7627).", o);
  }
  {
    Sim12Options o = ed;
    o.reneg = 0;
    client_vs_sim("no-renegotiation-info", "A ServerHello without renegotiation_info: refused (RFC 5746).", o);
    o.reneg = 2;
    client_vs_sim("renegotiation-info-not-empty", "renegotiation_info with a body: refused.", o);
  }
  {
    Sim12Options o = ed;
    o.bad_finished = true;
    client_vs_sim("bad-finished", "The server's Finished with one byte flipped.", o);
  }
  {
    Sim12Options o = ed;
    o.finished_len = 13;
    client_vs_sim("finished-13", "The server's Finished one byte too long.", o);
  }
  {
    Sim12Options o = ed;
    o.separate_records = true;
    o.ccs_at = 1;
    client_vs_sim("early-ccs", "A ChangeCipherSpec after the ServerHello, before any key exists "
        "(CVE-2014-0224): unexpected_message.", o);
  }
  {
    Sim12Options o = ed;
    o.second_ccs = true;
    client_vs_sim("second-ccs", "Two ChangeCipherSpec records from the server.", o);
  }
  {
    Sim12Options o = sim(0xC013, kRsa, 0x0401, GTLS_GROUP_X25519);
    client_vs_sim("cbc-suite", "A ServerHello selecting ECDHE_RSA_WITH_AES_128_CBC_SHA, which was not offered and "
        "is not built.", o);
    o.suite = 0x009C;
    client_vs_sim("rsa-key-transport-suite", "A ServerHello selecting RSA_WITH_AES_128_GCM_SHA256 (RSA key "
        "transport).", o);
  }
  {
    Sim12Options o = ed;
    o.flip_signature = true;
    client_vs_sim("bad-signature", "A ServerKeyExchange whose signature does not verify.", o);
    o.flip_signature = false;
    o.flip_signed = 0;
    client_vs_sim("signature-over-another-random", "A ServerKeyExchange signed over another client random.", o);
  }
  {
    Sim12Options o = sim(0xC02B, kP256, 0x0403, GTLS_GROUP_SECP256R1);
    o.mut_point = [](Bytes & p) { p[40] ^= 1; };
    client_vs_sim("off-curve-point", "A P-256 point off the curve in ServerKeyExchange (invalid curve).", o);
    o.mut_point = [](Bytes & p) { p.pop_back(); };
    client_vs_sim("short-point", "A P-256 point one byte short.", o);
  }
  {
    Sim12Options o = ed;
    o.ske_group = 0x0019;
    client_vs_sim("unoffered-curve", "A ServerKeyExchange on secp521r1, which was not offered.", o);
    o.ske_group = 0;
    o.scheme = 0x0403;
    client_vs_sim("unoffered-scheme-for-the-key", "An Ed25519 key with an ECDSA scheme in ServerKeyExchange.", o);
  }
  {
    Sim12Options o = ed;
    o.send_ticket = true;
    client_vs_sim("ticket-unasked", "A NewSessionTicket the ServerHello did not acknowledge.", o);
  }
  {
    Sim12Options o = ed;
    o.before_first_record = gtlstest::plain_record(GTLS_CT_ALERT, 0x0303, Bytes{1, 112});
    client_vs_sim("warning-before-flight", "A warning unrecognized_name ahead of the first flight, ignored.", o, 0,
        0, app_and_close);
    o.before_first_record = gtlstest::plain_record(GTLS_CT_ALERT, 0x0303, Bytes{2, 40});
    client_vs_sim("fatal-alert", "A fatal handshake_failure in place of the first flight.", o);
  }
  client_vs_loopback("loopback", "This library's TLS 1.2 server, its ticket and data.", 0x00, 0, 0);
  client_vs_loopback("loopback-restricted", "This library's server with two suites (one RSA) and a ticket "
      "cap it cannot meet: an empty ticket.", 0x08, 0, 0);
  client_vs_loopback("loopback-server-enables-13", "This library's server enabling 1.3 as well, answering a "
      "1.2-only client with the sentinel, which that client does not read as a downgrade.", 0x01, 0, 0);
  client_vs_loopback("loopback-ticket-refused", "The client offers a ticket this library's server cannot open: "
      "a full handshake and a new ticket.", 0x00, 0, 1);
}

/* ------------------------------------------------------------------ the server */

typedef std::function<void(Endpoint &, Sim12Client &)> AfterServer;

/** A ClientHello offering only @p suites, with the schemes the key kind needs and the groups given. */
Hello12 hello12(std::vector<unsigned> suites, const std::string & sni = "", std::vector<unsigned> groups = {}) {
  Hello12 h;
  h.suites = suites;
  if (!sni.empty()) {
    h.has_sni = true;
    h.sni = sni;
  }
  if (!groups.empty()) h.groups = groups;
  /* No RSA-PSS: an RSA server signs with PKCS#1 v1.5, whose bytes repeat. */
  h.sigs = {0x0807, 0x0403, 0x0503, 0x0603, 0x0401, 0x0501, 0x0601};
  return h;
}

void reneg_app_close(Endpoint & e, Sim12Client & k) {
  e.give(k.seal(GTLS_CT_APPLICATION_DATA, Bytes(100, 'c')));
  Hello12 again = hello12({0xC02B});
  if (e.live()) e.give(k.seal(GTLS_CT_HANDSHAKE, again.build12()));
  if (e.live()) e.give(k.seal(GTLS_CT_APPLICATION_DATA, Bytes(20, 'd')));
  if (e.live()) e.give(k.seal(GTLS_CT_ALERT, Bytes{1, 0}));
}

/** The harness's server against a scripted client. */
void server_vs_sim(const std::string & name, const std::string & what, unsigned opt, const Hello12 & h,
    const Sim12ClientOptions & co = Sim12ClientOptions(), AfterServer after = AfterServer(),
    const Bytes & before_answer = Bytes(), GTLS_ClientAuthMode client_auth = GTLS_CLIENT_AUTH_NONE) {
  Recording rec;
  rec.name = "server-" + name;
  rec.what = what;
  rec.server = true;
  rec.options = 0x04u | opt;
  rec.client_auth = client_auth == GTLS_CLIENT_AUTH_REQUIRE ? 2 : client_auth == GTLS_CLIENT_AUTH_REQUEST ? 1 : 0;
  gtlsfuzz::Server12End s(rec.options, client_auth);
  Endpoint e{s.conn, &rec};
  Sim12Client k(co);
  Bytes flight = e.give(k.hello(h.build12()));
  if (e.live() && !before_answer.empty()) e.give(before_answer);
  if (e.live() && !flight.empty()) {
    Bytes fin = e.give(k.answer(flight));
    if (e.live() && gtls_conn_is_connected(s.conn)) {
      EXPECT_TRUE(k.finish(k.take_ticket(fin))) << name;
      if (after) after(e, k);
    }
  }
  e.end();
  keep(rec);
}

/** A ticket the harness's server opens: its key (name and bytes 0x6b), the master secret 0x56. */
Bytes ticket12(unsigned suite) {
  GTLS_TicketKey key;
  std::memset(&key, 0x6b, sizeof key);
  key.not_before = 1699990000;
  key.not_after = 1700100000;
  GTLS_TicketPlain p;
  std::memset(&p, 0, sizeof p);
  p.version = 0x0303;
  p.suite = suite;
  std::memset(p.master, gtlsfuzz::kMaster12Byte, sizeof p.master);
  p.ems = 1;
  p.issued = kNow12 - 4;
  p.lifetime = 3600;
  unsigned char nonce[GTLS_TICKET_NONCE_LEN];
  for (size_t i = 0; i < sizeof nonce; i++) nonce[i] = static_cast<unsigned char>(0xa0 + i);
  Bytes out(GTLS_TICKET_MAX);
  size_t n = 0;
  EXPECT_EQ(gtlsfuzz::f_ticket_seal(&key, 1, kNow12, nonce, &p, out.data(), out.size(), &n), GTLS_OK);
  out.resize(n);
  return out;
}

/** The harness's server resumed by a scripted client offering @p ticket under @p session_id. */
void server_resume(const std::string & name, const std::string & what, const Bytes & ticket,
    const Bytes & session_id) {
  Recording rec;
  rec.name = "server-" + name;
  rec.what = what;
  rec.server = true;
  rec.options = 0x04u;
  gtlsfuzz::Server12End s(rec.options);
  Endpoint e{s.conn, &rec};
  Sim12Client k;
  Hello12 h = hello12({0xC02B, 0xC02F});
  h.session_id = session_id;
  h.extra.push_back(gtlstest::ext_of(GTLS_EXT_SESSION_TICKET, ticket));
  Bytes flight = e.give(k.hello(h.build12()));
  EXPECT_TRUE(gtls_conn_resumed(s.conn)) << name;
  if (e.live()) {
    e.give(k.resume(flight, master12()));
    if (e.live() && gtls_conn_is_connected(s.conn)) reneg_app_close(e, k);
  }
  e.end();
  keep(rec);
}

/** The harness's server against this library's client, as a peer. */
void server_vs_loopback(const std::string & name, const std::string & what, unsigned opt, int dual) {
  Recording rec;
  rec.name = "server-" + name;
  rec.what = what;
  rec.server = true;
  rec.options = 0x04u | opt;
  gtlsfuzz::Server12End s(rec.options);
  gtlsfuzz::Client12End peer(dual != 0, false, 0);
  Endpoint e{s.conn, &rec};
  Bytes up = take_output(peer.conn);
  for (int round = 0; round < 10; round++) {
    Bytes down = up.empty() ? Bytes() : e.give(up);
    size_t used = 0;
    if (!down.empty()) (void)gtls_conn_stream_feed(peer.conn, down.data(), down.size(), kNow12, &used);
    if (round == 2 && gtls_conn_is_connected(peer.conn)) {
      size_t w = 0;
      EXPECT_EQ(gtls_conn_write(peer.conn, "from the client", 15, &w), GTLS_OK);
    }
    Bytes next = take_output(peer.conn);
    if (up.empty() && down.empty() && next.empty()) break;
    up = next;
  }
  EXPECT_TRUE(gtls_conn_is_connected(s.conn)) << name << ": the server in state " << gtls_conn_state(s.conn)
      << ", the client in " << gtls_conn_state(peer.conn) << " (alert " << gtls_conn_alert(peer.conn) << ")";
  e.end();
  keep(rec);
}

/** A scripted client's answer to a CertificateRequest: the Ed25519 leaf the pump's client presents, its CA the
 * one the harness's server trusts when it asks. */
Sim12ClientOptions client_identity() {
  Sim12ClientOptions co;
  co.chain = {gtlsfuzz::pki12().leaf[kEd]};
  co.key = keys12().key[kEd];
  co.cv_scheme = 0x0807;
  return co;
}

/** The harness's server asking for a client certificate, and a scripted client answering each way. */
void record_servers_client_auth() {
  const GTLS_ClientAuthMode require = GTLS_CLIENT_AUTH_REQUIRE, request = GTLS_CLIENT_AUTH_REQUEST;
  const Hello12 h = hello12({0xC02B});
  server_vs_sim("mtls-required", "A server that requires a client certificate: an Ed25519 chain, its "
      "CertificateVerify, then data, a ClientHello refused, close_notify.", 0, h, client_identity(),
      reneg_app_close, Bytes(), require);
  server_vs_sim("mtls-requested", "A server that requests a client certificate, and gets one.", 0, h,
      client_identity(), reneg_app_close, Bytes(), request);
  server_vs_sim("mtls-requested-declined", "A server that requests a client certificate, and gets an empty "
      "Certificate: the handshake goes on unauthenticated.", 0, h, Sim12ClientOptions(), reneg_app_close, Bytes(),
      request);
  server_vs_sim("mtls-required-declined", "A server that requires a client certificate, and gets an empty "
      "Certificate: handshake_failure.", 0, h, Sim12ClientOptions(), AfterServer(), Bytes(), require);
  {
    Sim12ClientOptions co = client_identity();
    co.omit_certificate = true;
    co.omit_cv = true;
    server_vs_sim("mtls-no-certificate", "No Certificate at all where one was asked for: the ClientKeyExchange "
        "is unexpected.", 0, h, co, AfterServer(), Bytes(), request);
  }
  {
    Sim12ClientOptions co = client_identity();
    co.omit_cv = true;
    server_vs_sim("mtls-cv-missing", "A chain and no CertificateVerify after the ClientKeyExchange.", 0, h, co,
        AfterServer(), Bytes(), require);
  }
  {
    Sim12ClientOptions co;
    co.cv_anyway = true;
    co.key = keys12().key[kEd];
    server_vs_sim("mtls-cv-after-empty", "A CertificateVerify after an empty Certificate.", 0, h, co,
        AfterServer(), Bytes(), request);
  }
  {
    Sim12ClientOptions co = client_identity();
    co.flip_cv = true;
    server_vs_sim("mtls-cv-flipped", "A CertificateVerify whose signature has a byte flipped.", 0, h, co,
        AfterServer(), Bytes(), require);
    co.flip_cv = false;
    co.cv_skip = 1;
    server_vs_sim("mtls-cv-without-server-hello", "A CertificateVerify over the handshake without the "
        "ServerHello.", 0, h, co, AfterServer(), Bytes(), require);
    co.cv_skip = -1;
    co.empty_cv = true;
    server_vs_sim("mtls-cv-empty-signature", "A CertificateVerify with an empty signature.", 0, h, co,
        AfterServer(), Bytes(), require);
    co.empty_cv = false;
    co.cv_scheme_on_wire = 0x0403;
    server_vs_sim("mtls-cv-scheme-not-the-keys", "A CertificateVerify naming ECDSA with P-256 for an Ed25519 "
        "key.", 0, h, co, AfterServer(), Bytes(), require);
    co.cv_scheme_on_wire = 0x0201;
    server_vs_sim("mtls-cv-sha1", "A CertificateVerify naming RSA PKCS#1 with SHA-1, which the request did not "
        "offer (RFC 9155).", 0, h, co, AfterServer(), Bytes(), require);
  }
  {
    Sim12ClientOptions co;
    co.chain = {gtlsfuzz::pki12().leaf[kRsa]};
    co.key = keys12().key[kRsa];
    co.cv_scheme = 0x0401;
    server_vs_sim("mtls-untrusted-chain", "A client chain of a CA the server does not trust, its "
        "CertificateVerify good.", 0, h, co, AfterServer(), Bytes(), require);
  }
}

void record_servers() {
  server_vs_sim("full-ecdsa-aes128-ed25519", "A full handshake, ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 over X25519, "
      "the Ed25519 identity; then data, a ClientHello after the handshake (refused with a warning "
      "no_renegotiation), data and close_notify.", 0, hello12({0xC02B}), Sim12ClientOptions(), reneg_app_close);
  server_vs_sim("full-ecdsa-aes256-p384", "A full handshake, ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 over P-384, the "
      "P-384 identity by name.", 0, hello12({0xC02C}, "p384.example.com", {GTLS_GROUP_SECP384R1}),
      Sim12ClientOptions(), reneg_app_close);
  server_vs_sim("full-ecdsa-chacha-p256", "A full handshake, ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 over P-256, "
      "the P-256 identity by name.", 0, hello12({0xCCA9}, "www.example.com", {GTLS_GROUP_SECP256R1}),
      Sim12ClientOptions(), reneg_app_close);
  server_vs_sim("full-rsa-aes128", "A full handshake, ECDHE_RSA_WITH_AES_128_GCM_SHA256, the RSA identity by "
      "name.", 0, hello12({0xC02F}, "rsa.example.com"), Sim12ClientOptions(), reneg_app_close);
  server_vs_sim("rsa-suite-without-the-name", "An ECDHE_RSA suite alone with no server_name: the default "
      "identity, an Ed25519 key, cannot serve it, and no other is a candidate.", 0, hello12({0xC02F}));
  server_vs_sim("full-rsa-aes256", "A full handshake, ECDHE_RSA_WITH_AES_256_GCM_SHA384 over P-256.", 0,
      hello12({0xC030}, "rsa.example.com", {GTLS_GROUP_SECP256R1}), Sim12ClientOptions(), reneg_app_close);
  server_vs_sim("full-rsa-chacha", "A full handshake, ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256.", 0,
      hello12({0xCCA8}, "rsa.example.com"), Sim12ClientOptions(), reneg_app_close);
  {
    Hello12 h = hello12({0xC02B});
    h.extra.push_back(gtlstest::ext_of(GTLS_EXT_SESSION_TICKET, Bytes()));
    server_vs_sim("ticket", "session_ticket asked for: acknowledged, and a NewSessionTicket ahead of the server's "
        "ChangeCipherSpec.", 0, h, Sim12ClientOptions(), reneg_app_close);
    server_vs_sim("ticket-empty", "session_ticket asked for of a server that cannot fit a ticket under its cap: the "
        "ticket goes out empty.", 0x08, h);
  }
  server_resume("resume-ticket", "A ticket the server sealed, under a 32-byte session id: the abbreviated "
      "handshake, then data, a ClientHello refused, close_notify.", ticket12(0xC02B), Bytes(32, 0x33));
  server_resume("resume-ticket-empty-id", "A ticket under an empty session id (RFC 5077 section 3.4).",
      ticket12(0xC02B), Bytes());
  {
    Hello12 h = hello12({0xC02B});
    h.session_id = Bytes(32, 0x33);
    h.extra.push_back(gtlstest::ext_of(GTLS_EXT_SESSION_TICKET, Bytes(120, 0x7e)));
    server_vs_sim("ticket-garbage", "A ticket that does not open: a full handshake.", 0, h);
    Hello12 r = hello12({0xC02B});
    r.extra.push_back(gtlstest::ext_of(GTLS_EXT_SESSION_TICKET, ticket12(0xC030)));
    server_vs_sim("ticket-suite-not-offered", "A ticket for a suite the hello does not offer: a full handshake.",
        0, r);
  }
  server_vs_sim("server-enables-13", "A server that enables TLS 1.3 answers a 1.2-only hello with the RFC 8446 "
      "sentinel in its random.", 0x01, hello12({0xC02B}));
  server_vs_sim("p256-only", "A server that wants P-256 only, offered X25519 and P-256.", 0x10,
      hello12({0xC02B}, "", {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1}));
  server_vs_sim("p256-only-refused", "A server that wants P-256 only, offered X25519 alone.", 0x10,
      hello12({0xC02B}, "", {GTLS_GROUP_X25519}));
  {
    Hello12 h = hello12({0xC02B});
    h.ems = 0;
    server_vs_sim("no-ems", "A hello without extended_master_secret: handshake_failure (RFC 7627).", 0, h);
  }
  {
    Hello12 h = hello12({0xC02B});
    h.reneg = 0;
    server_vs_sim("no-renegotiation-info", "A hello with neither renegotiation_info nor the SCSV.", 0, h);
    h.suites = {0xC02B, 0x00FF};
    server_vs_sim("renegotiation-scsv", "A hello with TLS_EMPTY_RENEGOTIATION_INFO_SCSV in place of the "
        "extension (RFC 5746 section 3.3).", 0, h);
    h.reneg = 2;
    h.suites = {0xC02B};
    server_vs_sim("renegotiation-info-not-empty", "renegotiation_info with a body.", 0, h);
  }
  server_vs_sim("cbc-only", "A hello offering CBC suites alone (ECDHE_ECDSA and ECDHE_RSA with AES-CBC): "
      "nothing to choose.", 0, hello12({0xC009, 0xC013, 0xC023, 0xC027}));
  server_vs_sim("rsa-key-transport-only", "A hello offering RSA key transport suites alone.", 0,
      hello12({0x009C, 0x009D, 0x002F, 0x0035}));
  {
    Hello12 h = hello12({0xC02B});
    h.compression = Bytes{1};
    server_vs_sim("compression-only", "A hello offering DEFLATE and not the null method.", 0, h);
  }
  {
    Sim12ClientOptions co;
    co.mut_point = [](Bytes & p) { p[40] ^= 1; };
    server_vs_sim("cke-off-curve", "A ClientKeyExchange with a P-256 point off the curve (invalid curve).", 0,
        hello12({0xC02B}, "", {GTLS_GROUP_SECP256R1}), co);
    co.mut_point = [](Bytes & p) { p.pop_back(); };
    server_vs_sim("cke-short", "A ClientKeyExchange whose X25519 point is one byte short.", 0, hello12({0xC02B}),
        co);
    co.mut_point = [](Bytes & p) { std::fill(p.begin(), p.end(), 0); };
    server_vs_sim("cke-zero-x25519", "A ClientKeyExchange whose X25519 point gives an all-zero secret.", 0,
        hello12({0xC02B}), co);
  }
  {
    Sim12ClientOptions co;
    co.ccs_first = true;
    server_vs_sim("ccs-first", "A ChangeCipherSpec ahead of the ClientKeyExchange.", 0, hello12({0xC02B}), co);
  }
  {
    Sim12ClientOptions co;
    co.ccs_count = 2;
    server_vs_sim("second-ccs", "Two ChangeCipherSpec records from the client.", 0, hello12({0xC02B}), co);
  }
  {
    Sim12ClientOptions co;
    co.flip_finished = true;
    server_vs_sim("bad-finished", "The client's Finished with a byte flipped.", 0, hello12({0xC02B}), co);
    co.flip_finished = false;
    co.finished_len = 13;
    server_vs_sim("finished-13", "The client's Finished one byte too long.", 0, hello12({0xC02B}), co);
  }
  {
    Sim12ClientOptions co;
    co.certificate_first = true;
    server_vs_sim("certificate-first", "A Certificate the server never asked for, ahead of the "
        "ClientKeyExchange.", 0, hello12({0xC02B}), co);
  }
  server_vs_sim("warning-before-cke", "A warning user_canceled after the server's flight, ignored.", 0,
      hello12({0xC02B}), Sim12ClientOptions(), AfterServer(),
      gtlstest::plain_record(GTLS_CT_ALERT, 0x0303, Bytes{1, 90}));
  server_vs_sim("small-limits", "A full handshake with the small limits, then more data than the key may "
      "carry.", 0x40, hello12({0xC02B}), Sim12ClientOptions(), [](Endpoint & e, Sim12Client & k) {
        for (int i = 0; i < 5 && e.live(); i++) e.give(k.seal(GTLS_CT_APPLICATION_DATA, Bytes(30, 'e')));
      });
  record_servers_client_auth();
  server_vs_loopback("loopback", "This library's TLS 1.2 client, and data.", 0x00, 0);
  server_vs_loopback("loopback-dual-client", "This library's client offering TLS 1.3 as well, to a 1.2-only "
      "server.", 0x00, 1);
  server_vs_loopback("loopback-restricted", "This library's client to a server of two suites.", 0x08, 0);
}

/* --------------------------------------------------------------- write, compare, replay */

std::string read_file(const std::string & path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return std::string();
  return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

/** The value of `key` in a recording's text, or "". */
std::string field(const std::string & text, const std::string & key) {
  std::istringstream in(text);
  std::string line;
  while (std::getline(in, line)) {
    if (line.rfind(key + " ", 0) == 0) return line.substr(key.size() + 1);
  }
  return std::string();
}

std::vector<std::string> committed() {
  std::vector<std::string> out;
  DIR * d = opendir(dir12().c_str());
  if (d == nullptr) return out;
  while (struct dirent * e = readdir(d)) {
    std::string n = e->d_name;
    if (n.size() > 4 && n.compare(n.size() - 4, 4, ".rec") == 0) out.push_back(n.substr(0, n.size() - 4));
  }
  closedir(d);
  std::sort(out.begin(), out.end());
  return out;
}

void make_all() {
  if (!made().empty()) return;
  record_clients();
  record_servers();
}

}  // namespace

TEST(FuzzSeeds12, TheRecordingsAreWhatTheEndpointsSayNow) {
  make_all();
  const bool write = std::getenv("GTLS_FUZZ12_RECORD") != nullptr;
  std::set<std::string> names;
  for (const Recording & r : made()) {
    names.insert(r.name);
    const std::string path = dir12() + "/" + r.name + ".rec";
    if (write) {
      std::ofstream out(path, std::ios::binary);
      out << r.text();
      out.close();
      EXPECT_TRUE(out.good()) << path << " could not be written";
      continue;
    }
    const std::string have = read_file(path);
    ASSERT_FALSE(have.empty()) << path << " is missing; GTLS_FUZZ12_RECORD=1 writes it";
    if (r.deterministic) {
      EXPECT_EQ(have, r.text()) << path << " is not what the endpoints say now. Write the recordings again "
          "(GTLS_FUZZ12_RECORD=1 testFuzzseeds12) and the seeds (tools/make-fuzz-seeds.py).";
    } else {
      EXPECT_EQ(field(have, "end"), field(r.text(), "end")) << path;
    }
  }
  for (const std::string & n : committed()) {
    EXPECT_TRUE(names.count(n) == 1) << dir12() << "/" << n << ".rec is made by nothing";
  }
}

TEST(FuzzSeeds12, ThereIsAConversationForEachOfTheirKinds) {
  make_all();
  int clients = 0, servers = 0, refused = 0, resumed = 0;
  for (const Recording & r : made()) {
    (r.server ? servers : clients)++;
    if (r.alert != 0 && !r.connected) refused++;
    if (r.resumed) resumed++;
  }
  EXPECT_GE(clients, 30);
  EXPECT_GE(servers, 30);
  EXPECT_GE(refused, 30);
  EXPECT_GE(resumed, 5);
}

/** The seed tools/make-fuzz-seeds.py makes from each recording, run through its harness, ends where it did. */
TEST(FuzzSeeds12, EachRecordingsSeedEndsWhereTheConversationDid) {
  size_t replayed = 0;
  for (const std::string & n : committed()) {
    const std::string text = read_file(dir12() + "/" + n + ".rec");
    const bool server = field(text, "role") == "server";
    const std::string end = field(text, "end");
    std::vector<std::pair<std::string, int (*)(const uint8_t *, size_t)>> seeds;
    const std::string corpus = gtlstest::data_dir() + "/../fuzz/corpus/";
    const std::string stem = n.substr(n.find('-') + 1);
    if (server) {
      seeds.push_back({corpus + "server/seed-tls12-" + stem, gtlsfuzz::server_one});
    } else {
      seeds.push_back({corpus + "client/seed-tls12-" + stem, gtlsfuzz::client_one});
      if (field(text, "session") == "0") {
        seeds.push_back({corpus + "stream/seed-tls12-" + stem, gtlsfuzz::client_stream_one});
      }
    }
    for (const auto & s : seeds) {
      const std::string bytes = read_file(s.first);
      ASSERT_FALSE(bytes.empty()) << s.first << " is missing; tools/make-fuzz-seeds.py writes it";
      s.second(reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size());
      const gtlsfuzz::End12 & e = gtlsfuzz::last_end12();
      std::ostringstream got;
      got << "connected=" << e.connected << " resumed=" << e.resumed << " alert=" << e.alert;
      EXPECT_EQ(got.str(), end) << s.first;
      replayed++;
    }
  }
  EXPECT_GE(replayed, 80u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
