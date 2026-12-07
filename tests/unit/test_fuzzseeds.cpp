/**
 * @file
 *
 * The fuzz seeds, replayed in-process through the fuzzers' own code, with
 * the states they reach counted against the whole state table, TLS 1.2's
 * states in both roles included: a state the corpus never reaches is a state
 * the fuzzers can only reach by luck. Every seed byte is also flipped once,
 * and the stream is cut at every length, which is what a mutation-based
 * fuzzer does first.
 *
 * A state is left both when its parser accepts and when it refuses, so the
 * states cannot say that a parser's output was used. For the TLS 1.2
 * parsers that matter most to a server (the ClientHello's 1.2 offer, its
 * session_ticket and session_id, and ClientKeyExchange) the harnesses read
 * that off the connection when a run ends (gtlsfuzz::Fact12): a 1.2
 * ServerHello means the offer was read, a resumption that the ticket was
 * opened, an echoed id that the session_id was, a ChangeCipherSpec awaited
 * after a full handshake that ClientKeyExchange was; a failure while waiting
 * for ClientKeyExchange, with the alert its handler sends and that message in
 * the input, is its handler refusing. A client's are a full and a resumed
 * handshake, and a session kept from a NewSessionTicket and one kept by the
 * server's session id, apart: the scripted servers always send an id, so a
 * single fact for both would hold with no ticket ever kept. The corpus must
 * reach each.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../test_helpers.h"
#include "../fuzz/fuzz_common.h"

#include <dirent.h>

namespace {

std::vector<std::string> seeds(const std::string & kind) {
  std::vector<std::string> out;
  const std::string dir = gtlstest::data_dir() + "/../fuzz/corpus/" + kind;
  DIR * d = opendir(dir.c_str());
  if (d == nullptr) {
    return out;
  }
  while (struct dirent * e = readdir(d)) {
    std::string n = e->d_name;
    if (n.rfind("seed-", 0) == 0) {
      out.push_back(dir + "/" + n);
    }
  }
  closedir(d);
  return out;
}

gtlsfuzz::Bytes read(const std::string & path) {
  std::ifstream in(path, std::ios::binary);
  return gtlsfuzz::Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

}  // namespace

namespace {

/** One harness: its corpus directory and the function that runs an input through it. */
struct Harness {
  const char * kind;
  int (*run)(const uint8_t *, size_t);
  size_t min_seeds;
};

const Harness kHarnesses[] = {
    {"client", gtlsfuzz::client_one, 50},
    {"msg", gtlsfuzz::msg_one, 24},
    {"server", gtlsfuzz::server_one, 120},
    {"stream", gtlsfuzz::client_stream_one, 40},
    {"record", gtlsfuzz::record_one, 7},
    {"record12", gtlsfuzz::record12_one, 40},
    {"pump", gtlsfuzz::pump_one, 25},
    {"resume", gtlsfuzz::resume_one, 65},
    {"session", gtlsfuzz::session_one, 34},
};

/* The TLS 1.2 states, the client's and the server's. */
const unsigned kClient12States = (1u << GTLS_STATE_WAIT_CERT12) | (1u << GTLS_STATE_WAIT_SKE) |
    (1u << GTLS_STATE_WAIT_SHD) | (1u << GTLS_STATE_WAIT_CCS12) | (1u << GTLS_STATE_WAIT_FIN12) |
    (1u << GTLS_STATE_WAIT_NST12);
const unsigned kServer12States = (1u << GTLS_STATE_S_WAIT_CKE) | (1u << GTLS_STATE_S_WAIT_CCS12) |
    (1u << GTLS_STATE_S_WAIT_FIN12) | (1u << GTLS_STATE_S_WAIT_CERT12) | (1u << GTLS_STATE_S_WAIT_CV12);
const unsigned kAllStates = (1u << GTLS_STATE_COUNT) - 1u;
static_assert(GTLS_STATE_COUNT <= 32, "the state masks are 32 bits");

const char * const kStateNames[] = {"NEW", "WAIT_SH", "WAIT_SH2", "WAIT_EE", "WAIT_CERT", "WAIT_CV",
    "WAIT_FIN", "CONNECTED", "FAILED", "S_WAIT_CH", "S_WAIT_CH2", "S_WAIT_FIN", "S_WAIT_EOED",
    "WAIT_CERT12", "WAIT_SKE", "WAIT_SHD", "WAIT_CCS12", "WAIT_FIN12", "WAIT_NST12", "S_WAIT_CKE",
    "S_WAIT_CCS12", "S_WAIT_FIN12", "S_WAIT_CERT", "S_WAIT_CV", "S_WAIT_CERT12", "S_WAIT_CV12"};
static_assert(sizeof kStateNames / sizeof kStateNames[0] == GTLS_STATE_COUNT, "a name for every state");

/** The states in @p want that @p got lacks, by name. */
std::string missing_states(unsigned got, unsigned want) {
  std::string out;
  for (unsigned i = 0; i < GTLS_STATE_COUNT; i++) {
    if ((want & (1u << i)) != 0 && (got & (1u << i)) == 0) {
      out += std::string(out.empty() ? "" : ", ") + kStateNames[i];
    }
  }
  return out.empty() ? "none" : out;
}

/** A TLS 1.2 seed that is a conversation's bytes behind another options byte (tools/make-fuzz-seeds.py). */
bool is_variant12(const std::string & path) {
  for (const char * v : {"-bytewise", "-act", "-act-eof", "-small-limits", "-truncated", "-server-enables-13",
           "-tight-limits", "-in-fives"}) {
    const std::string suffix = v;
    if (path.size() > suffix.size() && path.compare(path.size() - suffix.size(), suffix.size(), suffix) == 0) {
      return true;
    }
  }
  return false;
}

/** Every seed of @p kind through its harness. */
void run_kind(const char * kind) {
  for (const Harness & h : kHarnesses) {
    if (std::string(h.kind) != kind) {
      continue;
    }
    for (const std::string & p : seeds(h.kind)) {
      gtlsfuzz::Bytes b = read(p);
      h.run(b.data(), b.size());
    }
  }
}

}  // namespace

TEST(FuzzSeeds, TheCorpusIsThereAndNotEmpty) {
  for (const Harness & h : kHarnesses) {
    EXPECT_GE(seeds(h.kind).size(), h.min_seeds) << h.kind;
  }
}

TEST(FuzzSeeds, EverySeedRunsCleanThroughItsHarness) {
  for (const Harness & h : kHarnesses) {
    for (const std::string & p : seeds(h.kind)) {
      gtlsfuzz::Bytes b = read(p);
      EXPECT_EQ(h.run(b.data(), b.size()), 0) << p;
    }
  }
}

/* The denominator is the state table, both roles and both versions: the
 * client's harnesses reach the client's states, the server's the server's. */
TEST(FuzzSeeds, TheCorpusReachesEveryStateInTheTable) {
  gtlsfuzz::visited() = 0;
  for (const char * kind : {"client", "server", "stream", "pump", "resume", "session"}) {
    run_kind(kind);
  }
  EXPECT_EQ(gtlsfuzz::visited(), kAllStates)
      << "no seed reaches: " << missing_states(gtlsfuzz::visited(), kAllStates);
}

/* What the TLS 1.2 parsers accepted and the handshake used (see the top of
 * this file), each harness's own share named. */
TEST(FuzzSeeds, TheCorpusReachesTheTls12Parsers) {
  gtlsfuzz::facts12() = 0;
  run_kind("server");
  const unsigned server = gtlsfuzz::FACT_S12_OFFER | gtlsfuzz::FACT_S12_TICKET | gtlsfuzz::FACT_S12_SESSION_ID |
      gtlsfuzz::FACT_S12_CKE | gtlsfuzz::FACT_S12_CKE_REFUSED | gtlsfuzz::FACT_S12_SENTINEL |
      gtlsfuzz::FACT_S12_CLIENT_AUTH | gtlsfuzz::FACT_S12_CLIENT_REFUSED;
  EXPECT_EQ(gtlsfuzz::facts12(), server) << "the server's: 0x" << std::hex << gtlsfuzz::facts12();
  gtlsfuzz::facts12() = 0;
  run_kind("client");
  const unsigned client = gtlsfuzz::FACT_C12_FULL | gtlsfuzz::FACT_C12_RESUMED | gtlsfuzz::FACT_C12_TICKET |
      gtlsfuzz::FACT_C12_ID | gtlsfuzz::FACT_C12_CERT_REQUEST;
  EXPECT_EQ(gtlsfuzz::facts12(), client) << "the client's: 0x" << std::hex << gtlsfuzz::facts12();
  gtlsfuzz::facts12() = 0;
  run_kind("stream");
  EXPECT_EQ(gtlsfuzz::facts12(), gtlsfuzz::FACT_C12_FULL | gtlsfuzz::FACT_C12_TICKET | gtlsfuzz::FACT_C12_ID |
          gtlsfuzz::FACT_C12_CERT_REQUEST)
      << "the stream client's (which offers no session): 0x" << std::hex << gtlsfuzz::facts12();
}

/* The fact of a refused ClientKeyExchange is that handler's refusal and
 * nothing else that ends a server waiting for it. */
TEST(FuzzSeeds, TheRefusedClientKeyExchangeFactIsItsHandlersRefusal) {
  const std::string dir = gtlstest::data_dir() + "/../fuzz/corpus/server/";
  const gtlsfuzz::Bytes seed = read(dir + "seed-tls12-cke-off-curve-bytewise");
  ASSERT_GT(seed.size(), 1u);
  gtlsfuzz::facts12() = 0;
  gtlsfuzz::server_one(seed.data(), seed.size());
  EXPECT_NE(gtlsfuzz::facts12() & gtlsfuzz::FACT_S12_CKE_REFUSED, 0u) << "the control: the point off the curve";
  /* Where the ClientKeyExchange record starts. */
  size_t cke = 0;
  for (size_t at = 1; at + 5 < seed.size();) {
    const size_t n = (static_cast<size_t>(seed[at + 3]) << 8) | seed[at + 4];
    if (seed[at] == GTLS_CT_HANDSHAKE && n > 0 && seed[at + 5] == GTLS_HS_CLIENT_KEY_EXCHANGE) {
      cke = at;
      break;
    }
    at += 5 + n;
  }
  ASSERT_NE(cke, 0u) << "the seed holds a ClientKeyExchange";
  /* An empty Certificate before it: refused in that state as
   * unexpected_message, by no ClientKeyExchange handler, though one follows. */
  gtlsfuzz::Bytes other = seed;
  static const unsigned char cert[9] = {GTLS_CT_HANDSHAKE, 3, 3, 0, 4, GTLS_HS_CERTIFICATE, 0, 0, 0};
  other.insert(other.begin() + static_cast<long>(cke), cert, cert + sizeof cert);
  gtlsfuzz::facts12() = 0;
  gtlsfuzz::server_one(other.data(), other.size());
  EXPECT_EQ(gtlsfuzz::last_end12().alert, GTLS_ALERT_UNEXPECTED_MESSAGE) << "refused, in the state that waits for it";
  EXPECT_EQ(gtlsfuzz::facts12() & gtlsfuzz::FACT_S12_CKE_REFUSED, 0u) << "another message refused there";
  /* In its place, a record that ends the server with an alert the handler
   * could have sent, and no ClientKeyExchange in the input. */
  gtlsfuzz::Bytes none(seed.begin(), seed.begin() + static_cast<long>(cke));
  static const unsigned char cut[6] = {GTLS_CT_ALERT, 3, 3, 0, 1, 2};   /* an alert of one byte */
  none.insert(none.end(), cut, cut + sizeof cut);
  gtlsfuzz::facts12() = 0;
  gtlsfuzz::server_one(none.data(), none.size());
  EXPECT_EQ(gtlsfuzz::last_end12().alert, GTLS_ALERT_DECODE_ERROR) << "refused, in the state that waits for it";
  EXPECT_EQ(gtlsfuzz::facts12() & gtlsfuzz::FACT_S12_CKE_REFUSED, 0u) << "no ClientKeyExchange to refuse";
  /* Fed whole, the run goes from the hello to the refusal in one call. */
  const gtlsfuzz::Bytes whole = read(dir + "seed-tls12-cke-off-curve");
  ASSERT_GT(whole.size(), 1u);
  gtlsfuzz::facts12() = 0;
  gtlsfuzz::server_one(whole.data(), whole.size());
  EXPECT_EQ(gtlsfuzz::last_end12().alert, GTLS_ALERT_ILLEGAL_PARAMETER);
  EXPECT_EQ(gtlsfuzz::facts12() & gtlsfuzz::FACT_S12_CKE_REFUSED, 0u)
      << "a feed of one call is not seen in the state; the fact is the bytewise seeds'";
}

/* A server harness's feed byte, after the options, picks the client
 * harness's feed sizes; a stream byte there leaves bit 1 to say. */
TEST(FuzzSeeds, AServerFeedByteGivesTheClientsFeedSizes) {
  size_t skip = 0;
  for (unsigned b = 0xF8; b <= 0xFF; b++) {
    const uint8_t in[3] = {0x00, static_cast<uint8_t>(b), GTLS_CT_HANDSHAKE};
    EXPECT_EQ(gtlsfuzz::server_feed(in, sizeof in, &skip), gtlsfuzz::kFeedSizes[b & 7u]) << b;
    EXPECT_EQ(skip, 2u);
  }
  const uint8_t whole[2] = {0x00, GTLS_CT_HANDSHAKE};
  const uint8_t bytewise[2] = {0x02, GTLS_CT_HANDSHAKE};
  EXPECT_EQ(gtlsfuzz::server_feed(whole, sizeof whole, &skip), 0u);
  EXPECT_EQ(skip, 1u);
  EXPECT_EQ(gtlsfuzz::server_feed(bytewise, sizeof bytewise, &skip), 1u);
  EXPECT_EQ(skip, 1u);
  /* Fed whole, the server goes from the hello to connected in one call; fed
   * three bytes at a time, it is seen waiting for the client's Finished. */
  const std::string dir = gtlstest::data_dir() + "/../fuzz/corpus/server/";
  for (const char * name : {"seed-whole", "seed-whole-in-threes"}) {
    const gtlsfuzz::Bytes b = read(dir + name);
    ASSERT_GT(b.size(), 2u) << name;
    gtlsfuzz::visited() = 0;
    gtlsfuzz::server_one(b.data(), b.size());
    EXPECT_EQ((gtlsfuzz::visited() & (1u << GTLS_STATE_S_WAIT_FIN)) != 0, std::string(name) != "seed-whole")
        << name;
    EXPECT_NE(gtlsfuzz::visited() & (1u << GTLS_STATE_CONNECTED), 0u) << name;
  }
}

/* A TLS 1.2 seed fed in other steps is the same conversation: it ends where
 * the seed it was made from ends (connected, resumed, the alert sent). */
TEST(FuzzSeeds, ATls12SeedFedInOtherStepsEndsWhereItsBaseEnds) {
  size_t checked = 0;
  for (const char * kind : {"client", "server", "stream"}) {
    for (const Harness & h : kHarnesses) {
      if (std::string(h.kind) != kind) {
        continue;
      }
      for (const std::string & p : seeds(h.kind)) {
        std::string base;
        for (const char * v : {"-bytewise", "-in-fives"}) {
          const std::string suffix = v;
          if (p.find("/seed-tls12-") != std::string::npos && p.size() > suffix.size() &&
              p.compare(p.size() - suffix.size(), suffix.size(), suffix) == 0) {
            base = p.substr(0, p.size() - suffix.size());
          }
        }
        if (base.empty()) {
          continue;
        }
        const gtlsfuzz::Bytes b = read(base);
        ASSERT_FALSE(b.empty()) << base << ", the seed " << p << " was made from";
        h.run(b.data(), b.size());
        const gtlsfuzz::End12 want = gtlsfuzz::last_end12();
        const gtlsfuzz::Bytes v = read(p);
        h.run(v.data(), v.size());
        const gtlsfuzz::End12 got = gtlsfuzz::last_end12();
        EXPECT_EQ(got.connected, want.connected) << p;
        EXPECT_EQ(got.resumed, want.resumed) << p;
        EXPECT_EQ(got.alert, want.alert) << p;
        checked++;
      }
    }
  }
  EXPECT_GE(checked, 22u) << "the variants of the main recordings, in three harnesses";
}

TEST(FuzzSeeds, EachHarnessAloneReachesItsOwnRolesStates) {
  const unsigned client_states = (1u << GTLS_STATE_NEW) | (1u << GTLS_STATE_WAIT_SH) |
      (1u << GTLS_STATE_WAIT_SH2) | (1u << GTLS_STATE_WAIT_EE) | (1u << GTLS_STATE_WAIT_CERT) |
      (1u << GTLS_STATE_WAIT_CV) | (1u << GTLS_STATE_WAIT_FIN) | (1u << GTLS_STATE_CONNECTED) |
      (1u << GTLS_STATE_FAILED) | kClient12States;
  const unsigned server_states = (1u << GTLS_STATE_NEW) | (1u << GTLS_STATE_S_WAIT_CH) |
      (1u << GTLS_STATE_S_WAIT_CH2) | (1u << GTLS_STATE_S_WAIT_FIN) | (1u << GTLS_STATE_S_WAIT_EOED) |
      (1u << GTLS_STATE_CONNECTED) | (1u << GTLS_STATE_FAILED) | kServer12States;
  /* The RFC's flight is one protected record, so a client fed records goes
   * from waiting for EncryptedExtensions to connected in one call: the
   * message-level harness is the one that stops between the messages. The
   * TLS 1.2 flights are plaintext records a byte-at-a-time seed stops
   * inside, so every 1.2 state is the stream harness's too. */
  const unsigned stream_states = (1u << GTLS_STATE_NEW) | (1u << GTLS_STATE_WAIT_SH) |
      (1u << GTLS_STATE_WAIT_SH2) | (1u << GTLS_STATE_WAIT_EE) | (1u << GTLS_STATE_CONNECTED) |
      (1u << GTLS_STATE_FAILED) | kClient12States;
  struct Want {
    const char * kind;
    unsigned states;
  };
  for (const Want & w : {Want{"client", client_states}, Want{"stream", stream_states},
           Want{"server", server_states}}) {
    gtlsfuzz::visited() = 0;
    for (const Harness & h : kHarnesses) {
      if (std::string(h.kind) != w.kind) {
        continue;
      }
      for (const std::string & p : seeds(h.kind)) {
        gtlsfuzz::Bytes b = read(p);
        h.run(b.data(), b.size());
      }
    }
    EXPECT_EQ(gtlsfuzz::visited(), w.states) << w.kind << ": missing " << missing_states(gtlsfuzz::visited(), w.states)
        << "; extra " << missing_states(w.states, gtlsfuzz::visited());
  }
  gtlsfuzz::visited() = 0;
  for (const std::string & p : seeds("pump")) {
    gtlsfuzz::Bytes b = read(p);
    gtlsfuzz::pump_one(b.data(), b.size());
  }
  const unsigned pump_not = (1u << GTLS_STATE_S_WAIT_EOED) | (1u << GTLS_STATE_WAIT_CERT12) |
      (1u << GTLS_STATE_WAIT_SKE) | (1u << GTLS_STATE_WAIT_SHD);
  EXPECT_EQ(gtlsfuzz::visited(), kAllStates & ~pump_not)
      << "two real endpoints with a few flipped bytes visit every state of both roles and both versions "
         "(the ones a record-fed TLS 1.3 end passes through inside one call through the message "
         "interface) but the three a TLS 1.2 client passes through inside the one record this library's "
         "server sends its first flight in, and the one a server waits in for early data, which only a "
         "resumption reaches (the resume harness does); missing "
      << missing_states(gtlsfuzz::visited(), kAllStates & ~pump_not) << ", extra "
      << missing_states(kAllStates & ~pump_not, gtlsfuzz::visited());
  gtlsfuzz::visited() = 0;
  for (const std::string & p : seeds("resume")) {
    gtlsfuzz::Bytes b = read(p);
    gtlsfuzz::resume_one(b.data(), b.size());
  }
  EXPECT_NE(gtlsfuzz::visited() & (1u << GTLS_STATE_S_WAIT_EOED), 0u)
      << "a resumption with early data waits for EndOfEarlyData";
}

TEST(FuzzSeeds, ByteFlipsAndTruncationsAtAStrideOfEveryStreamSeed) {
  size_t runs = 0;
  for (const Harness & h : kHarnesses) {
    const std::string kind = h.kind;
    if (kind != "client" && kind != "server" && kind != "stream") {
      continue;
    }
    for (const std::string & p : seeds(h.kind)) {
      /* The TLS 1.2 conversations are longer, and each carries a signature to
       * verify or make: a wider stride, and none of the variants, which carry
       * their conversation's bytes behind another options byte. */
      const bool tls12 = p.find("/seed-tls12-") != std::string::npos;
      if (tls12 && is_variant12(p)) {
        continue;
      }
      gtlsfuzz::Bytes b = read(p);
      const size_t stride = kind == "client" ? (tls12 ? 29 : 9) : (tls12 ? 59 : 23);
      for (size_t i = 0; i < b.size(); i += stride) {
        gtlsfuzz::Bytes m = b;
        m[i] ^= 0x01u << (i % 8);
        h.run(m.data(), m.size());
        runs++;
      }
      for (size_t n = 0; n < b.size(); n += 61) {
        h.run(b.data(), n);
        runs++;
      }
    }
  }
  EXPECT_GT(runs, 800u);
}

TEST(FuzzSeeds, ByteFlipsAndTruncationsOfEveryMessageAndRecordSeed) {
  for (const char * kind : {"msg", "record", "record12", "session"}) {
    const std::string k = kind;
    int (*run)(const uint8_t *, size_t) = k == "msg" ? gtlsfuzz::msg_one
        : k == "record"                ? gtlsfuzz::record_one
        : k == "record12"              ? gtlsfuzz::record12_one
                                       : gtlsfuzz::session_one;
    for (const std::string & p : seeds(kind)) {
      gtlsfuzz::Bytes b = read(p);
      /* record12's long seed is two records of 2^14 each sealed and opened
       * several times over: about a hundred positions of it. */
      size_t step = b.size() > 2000 ? (k == "record12" ? b.size() / 100 : 7) : 1;
      /* A record12 seed of the connection mode is a whole handshake a run:
       * one bit of each byte it puts into the stream, since the seeds of
       * that mode already vary where the bytes go. */
      const bool handshake = k == "record12" && !b.empty() && ((b[0] >> 3) & 3u) == 3u;
      for (size_t i = handshake ? 2 : 0; i < b.size(); i += step) {
        for (unsigned bit : {0x01u, 0x80u}) {
          if (handshake && bit == 0x80u) {
            continue;
          }
          gtlsfuzz::Bytes m = b;
          m[i] ^= bit;
          run(m.data(), m.size());
        }
      }
      /* Cut at every length; for the connection mode, from the first byte of
       * what it puts into the stream. */
      for (size_t n = handshake ? 2 : 0; n <= b.size(); n += step) {
        run(b.data(), n);
      }
      /* The same body under every parser and every limits byte; for
       * record12, every one but the connection mode's, each of which is a
       * whole handshake (its own seeds sweep that mode). */
      for (unsigned opt = 0; opt < 256; opt++) {
        if (k == "record12" && ((opt >> 3) & 3u) == 3u) {
          continue;
        }
        gtlsfuzz::Bytes m = b;
        m[0] = static_cast<unsigned char>(opt);
        run(m.data(), m.size());
      }
    }
  }
}

/* Two real endpoints, one byte of the traffic changed at a time: whichever
 * byte it is, in whichever direction, no check fails to hold. */
TEST(FuzzSeeds, PositionsAtAStrideOfBothStreamsOfARealHandshakeChangedInTurn) {
  size_t runs = 0;
  for (int direction = 0; direction < 2; direction++) {
    for (unsigned at = 0; at < 3200; at += 31) {
      for (unsigned x : {0x01u, 0x80u}) {
        unsigned v = (static_cast<unsigned>(direction) << 15) | at;
        gtlsfuzz::Bytes in = {0x0f, static_cast<unsigned char>(v >> 8), static_cast<unsigned char>(v),
            static_cast<unsigned char>(x)};
        gtlsfuzz::pump_one(in.data(), in.size());
        runs++;
      }
    }
  }
  EXPECT_GT(runs, 400u);
}

/* The same, with a first handshake behind them: the second one offers its
 * ticket, and a byte of the hello, the binder, the ServerHello or the abbreviated
 * flight is changed. */
TEST(FuzzSeeds, PositionsAtAStrideOfBothStreamsOfAResumedHandshakeChangedInTurn) {
  size_t runs = 0;
  for (unsigned option : {0x0fu, 0x1fu}) {
    for (int direction = 0; direction < 2; direction++) {
      for (unsigned at = 0; at < 1500; at += 29) {
        for (unsigned x : {0x01u, 0x80u}) {
          unsigned v = (static_cast<unsigned>(direction) << 15) | at;
          gtlsfuzz::Bytes in = {static_cast<unsigned char>(option), static_cast<unsigned char>(v >> 8),
              static_cast<unsigned char>(v), static_cast<unsigned char>(x)};
          gtlsfuzz::resume_one(in.data(), in.size());
          runs++;
        }
      }
    }
  }
  EXPECT_GT(runs, 200u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
