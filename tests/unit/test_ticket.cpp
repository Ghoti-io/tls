/**
 * @file
 *
 * Tickets and resumption, the pieces that have a known answer: RFC 8448's
 * resumed handshake (section 4) fed through the schedule and the binder, the
 * NewSessionTicket and ServerHello the RFC prints rebuilt byte for byte, the
 * PSK offer of its ClientHello parsed and cut where the binder is computed,
 * and the ClientHello builder's own offer and its retry. Every value is read
 * from tests/data/rfc8448, which tools/extract-rfc8448.py wrote from the
 * pinned RFC text.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "loop.h"

using namespace gtlstest;

namespace ticketkat {

GTLS_Limits limits() {
  GTLS_Limits l;
  gtls_limits_default(&l);
  return l;
}

Bytes sha256(const Bytes & in) {
  Bytes out(32);
  EXPECT_EQ(gsec_sha256(in.data(), in.size(), out.data()), GSEC_OK);
  return out;
}

Bytes slice(const Bytes & b, size_t from, size_t n) {
  return Bytes(b.begin() + static_cast<long>(from), b.begin() + static_cast<long>(from + n));
}

}  // namespace ticketkat

using namespace ticketkat;

/* ------------------------------------------------------------ the secrets */

TEST(ResumedSchedule, ThePskIsTheOneTheTicketStandsFor) {
  Vec simple("simple-1rtt");
  Vec resumed("resumed");
  const Bytes nonce = {0x00, 0x00};   /* the ticket_nonce the RFC's NewSessionTicket carries */
  Bytes psk(32);

  ASSERT_EQ(gtls_resumption_psk(GTLS_HASH_SHA256,
                simple["client.derive-secret-tls13-res-master.expanded"].data(),
                nonce.data(), nonce.size(), psk.data()),
      GTLS_OK);
  EXPECT_EQ(psk, resumed["client.extract-secret-early.ikm"]);
  EXPECT_EQ(psk, simple["server.generate-resumption-secret-tls13-resumption.expanded"]);
}

TEST(ResumedSchedule, TheResumptionMasterSecretIsKeptAndWiped) {
  Vec simple("simple-1rtt");
  GTLS_Schedule s;
  const Bytes sh = simple["server.derive-secret-tls13-c-hs-traffic.hash"];
  const Bytes fin = simple["server.derive-secret-tls13-c-ap-traffic.hash"];

  ASSERT_EQ(gtls_schedule_early(&s, GTLS_HASH_SHA256), GTLS_OK);
  ASSERT_EQ(gtls_schedule_handshake(&s, simple["server.extract-secret-handshake.ikm"].data(),
                32, sh.data()),
      GTLS_OK);
  ASSERT_EQ(gtls_schedule_master(&s, fin.data()), GTLS_OK);
  EXPECT_EQ(s.has_res, 0);
  ASSERT_EQ(gtls_schedule_keep_resumption(&s,
                simple["client.derive-secret-tls13-res-master.hash"].data()),
      GTLS_OK);
  EXPECT_EQ(s.has_res, 1);
  EXPECT_EQ(Bytes(s.res, s.res + 32), simple["client.derive-secret-tls13-res-master.expanded"]);
  gtls_schedule_wipe(&s);
  EXPECT_EQ(Bytes(s.res, s.res + 32), Bytes(32, 0));
  EXPECT_EQ(s.has_res, 0);
}

TEST(ResumedSchedule, TheEarlySecretIsExtractedFromThePsk) {
  Vec v("resumed");
  GTLS_Schedule s;

  ASSERT_EQ(gtls_schedule_early_psk(&s, GTLS_HASH_SHA256,
                v["client.extract-secret-early.ikm"].data(), 32),
      GTLS_OK);
  EXPECT_EQ(Bytes(s.early, s.early + 32), v["client.extract-secret-early.secret"]);
  EXPECT_EQ(s.stage, 1);
  gtls_schedule_wipe(&s);
}

TEST(ResumedSchedule, ThePskMustBeADigestLong) {
  Vec v("resumed");
  GTLS_Schedule s;
  const Bytes psk = v["client.extract-secret-early.ikm"];

  EXPECT_EQ(gtls_schedule_early_psk(&s, GTLS_HASH_SHA256, psk.data(), 31), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_schedule_early_psk(&s, GTLS_HASH_SHA256, psk.data(), 33), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_schedule_early_psk(&s, GTLS_HASH_SHA384, psk.data(), 32), GTLS_ERR_INVALID)
      << "a PSK is not used across hashes";
  EXPECT_EQ(gtls_schedule_early_psk(&s, GTLS_HASH_NONE, psk.data(), 32), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_schedule_early_psk(&s, GTLS_HASH_SHA256, nullptr, 32), GTLS_ERR_INVALID);
}

TEST(ResumedSchedule, TheHandshakeAndApplicationSecretsFollowThePsk) {
  Vec v("resumed");
  GTLS_Schedule s;
  const Bytes sh_hash = v["server.derive-secret-tls13-c-hs-traffic.hash"];
  const Bytes fin_hash = v["server.derive-secret-tls13-c-ap-traffic.hash"];

  ASSERT_EQ(gtls_schedule_early_psk(&s, GTLS_HASH_SHA256,
                v["client.extract-secret-early.ikm"].data(), 32),
      GTLS_OK);
  ASSERT_EQ(gtls_schedule_handshake(&s, v["server.extract-secret-handshake.ikm"].data(), 32,
                sh_hash.data()),
      GTLS_OK);
  EXPECT_EQ(Bytes(s.handshake, s.handshake + 32), v["server.extract-secret-handshake.secret"]);
  EXPECT_EQ(Bytes(s.c_hs, s.c_hs + 32), v["server.derive-secret-tls13-c-hs-traffic.expanded"]);
  EXPECT_EQ(Bytes(s.s_hs, s.s_hs + 32), v["server.derive-secret-tls13-s-hs-traffic.expanded"]);
  ASSERT_EQ(gtls_schedule_master(&s, fin_hash.data()), GTLS_OK);
  EXPECT_EQ(Bytes(s.master, s.master + 32), v["server.extract-secret-master.secret"]);
  EXPECT_EQ(Bytes(s.c_ap, s.c_ap + 32), v["server.derive-secret-tls13-c-ap-traffic.expanded"]);
  EXPECT_EQ(Bytes(s.s_ap, s.s_ap + 32), v["server.derive-secret-tls13-s-ap-traffic.expanded"]);
  gtls_schedule_wipe(&s);
}

/* ---------------------------------------------------------------- binder */

TEST(Binder, TheBinderKeyAndTheBinderAreTheRfcs) {
  Vec v("resumed");
  GTLS_Schedule s;
  Bytes key(32);
  Bytes binder(32);
  const Bytes prefix = v["client.calculate-psk-binder.clienthello-prefix"];
  const Bytes th = sha256(prefix);

  EXPECT_EQ(th, v["client.calculate-psk-binder.binder-hash"]);
  ASSERT_EQ(gtls_schedule_early_psk(&s, GTLS_HASH_SHA256,
                v["client.extract-secret-early.ikm"].data(), 32),
      GTLS_OK);
  ASSERT_EQ(gtls_schedule_binder_key(&s, key.data()), GTLS_OK);
  EXPECT_EQ(key, v["client.calculate-psk-binder.prk"]);
  gtls_schedule_wipe(&s);

  ASSERT_EQ(t_binder_compute(GTLS_HASH_SHA256, v["client.extract-secret-early.ikm"].data(),
                32, th.data(), binder.data()),
      GTLS_OK);
  EXPECT_EQ(binder, v["client.calculate-psk-binder.finished"]);
}

TEST(Binder, TheBinderKeyNeedsAPskStage) {
  GTLS_Schedule s;
  Bytes out(32);

  ASSERT_EQ(gtls_schedule_early(&s, GTLS_HASH_SHA256), GTLS_OK);
  s.stage = 2;
  EXPECT_EQ(gtls_schedule_binder_key(&s, out.data()), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_schedule_binder_key(nullptr, out.data()), GTLS_ERR_INVALID);
}

TEST(Binder, TheCheckAcceptsTheRfcsAndRefusesEveryFlippedBit) {
  Vec v("resumed");
  const Bytes psk = v["client.extract-secret-early.ikm"];
  const Bytes th = v["client.calculate-psk-binder.binder-hash"];
  Bytes good = v["client.calculate-psk-binder.finished"];

  ASSERT_EQ(t_binder_check(GTLS_HASH_SHA256, psk.data(), 32, th.data(), good.data(), 32),
      GTLS_OK);
  for (size_t byte = 0; byte < good.size(); byte++) {
    for (int bit = 0; bit < 8; bit++) {
      Bytes bad = good;
      bad[byte] ^= static_cast<unsigned char>(1u << bit);
      ASSERT_EQ(t_binder_check(GTLS_HASH_SHA256, psk.data(), 32, th.data(), bad.data(), 32),
          GTLS_ERR_MISMATCH) << byte << ":" << bit;
    }
  }
  EXPECT_EQ(t_binder_check(GTLS_HASH_SHA256, psk.data(), 32, th.data(), good.data(), 31),
      GTLS_ERR_MISMATCH);
  EXPECT_EQ(t_binder_check(GTLS_HASH_SHA256, psk.data(), 32, th.data(), good.data(), 33),
      GTLS_ERR_MISMATCH);
  const Bytes th48(48, 1);
  const Bytes got48(48, 2);
  EXPECT_EQ(t_binder_check(GTLS_HASH_SHA384, psk.data(), 32, th48.data(), got48.data(), 48),
      GTLS_ERR_INVALID) << "a PSK of the wrong hash";
  Bytes other_th = th;
  other_th[0] ^= 1;
  EXPECT_EQ(t_binder_check(GTLS_HASH_SHA256, psk.data(), 32, other_th.data(), good.data(), 32),
      GTLS_ERR_MISMATCH) << "the binder covers the transcript";
  Bytes other_psk = psk;
  other_psk[31] ^= 1;
  EXPECT_EQ(t_binder_check(GTLS_HASH_SHA256, other_psk.data(), 32, th.data(), good.data(), 32),
      GTLS_ERR_MISMATCH) << "the binder is under the PSK";
}

TEST(Binder, TheTranscriptIsTheRunningOneWithTheTruncatedHelloAndItIsNotDisturbed) {
  Vec v("resumed");
  GTLS_Transcript t;
  const Bytes prefix = v["client.calculate-psk-binder.clienthello-prefix"];
  Bytes th(32);
  Bytes before(32);
  Bytes after(32);

  ASSERT_EQ(gtls_transcript_init(&t), GTLS_OK);
  ASSERT_EQ(gtls_transcript_select(&t, GTLS_HASH_SHA256), GTLS_OK);
  ASSERT_EQ(gtls_transcript_snapshot(&t, GTLS_HASH_SHA256, before.data()), GTLS_OK);
  ASSERT_EQ(gtls_binder_transcript(&t, prefix.data(), prefix.size(), th.data()), GTLS_OK);
  EXPECT_EQ(th, v["client.calculate-psk-binder.binder-hash"]);
  ASSERT_EQ(gtls_transcript_snapshot(&t, GTLS_HASH_SHA256, after.data()), GTLS_OK);
  EXPECT_EQ(before, after);

  /* After a HelloRetryRequest the transcript is not empty: the binder covers it too. */
  ASSERT_EQ(gtls_transcript_update(&t, prefix.data(), 5), GTLS_OK);
  Bytes with_history(32);
  ASSERT_EQ(gtls_binder_transcript(&t, prefix.data(), prefix.size(), with_history.data()), GTLS_OK);
  EXPECT_NE(with_history, th);
  EXPECT_EQ(with_history, sha256(cat(slice(prefix, 0, 5), prefix)));

  GTLS_Transcript unselected;
  ASSERT_EQ(gtls_transcript_init(&unselected), GTLS_OK);
  EXPECT_EQ(gtls_binder_transcript(&unselected, prefix.data(), prefix.size(), th.data()),
      GTLS_ERR_INVALID);
  gtls_transcript_wipe(&t);
  gtls_transcript_wipe(&unselected);
}

/* -------------------------------------------------------------- messages */

TEST(ResumedMessages, TheRfcsPskOfferParsesAndIsCutWhereTheBinderStarts) {
  Vec v("resumed");
  const Bytes hello = v["client.send-handshake-record.payload"];
  const Bytes prefix = v["client.calculate-psk-binder.clienthello-prefix"];
  GTLS_ClientHello h;
  GTLS_PskOffer offer;
  GTLS_Limits l = limits();

  ASSERT_EQ(gtls_msg_parse_client_hello(hello.data() + 4, hello.size() - 4, &l, &h), GTLS_OK);
  const GTLS_Ext * e = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_PRE_SHARED_KEY);
  ASSERT_NE(e, nullptr);
  EXPECT_EQ(h.exts[h.ext_count - 1].type, GTLS_EXT_PRE_SHARED_KEY) << "it is the last extension";
  ASSERT_EQ(gtls_msg_parse_ch_psk_offer(e, &l, &offer), GTLS_OK);
  EXPECT_EQ(offer.count, 1u);
  EXPECT_EQ(offer.stored, 1u);
  EXPECT_EQ(offer.entries[0].identity_len, 0xb2u) << "the RFC's ticket";
  EXPECT_EQ(offer.entries[0].binder_len, 32u);
  EXPECT_EQ(Bytes(offer.entries[0].binder, offer.entries[0].binder + 32),
      v["client.calculate-psk-binder.finished"]);
  const size_t cut = static_cast<size_t>(e->data - (hello.data() + 4)) + 4 + offer.binders_off;
  EXPECT_EQ(cut, prefix.size());
  EXPECT_EQ(slice(hello, 0, cut), prefix) << "the message cut before the binders list";
  EXPECT_EQ(hello.size() - cut, GTLS_PSK_BINDERS_TAIL(32));
}

TEST(ResumedMessages, TheRfcsNewSessionTicketRebuildsByteForByte) {
  Vec v("simple-1rtt");
  const Bytes msg = v["server.construct-a-newsessionticket-handshake-message.newsessionticket"];
  GTLS_NewSessionTicket t;
  GTLS_Limits l = limits();
  GTLS_Buf b;

  ASSERT_EQ(gtls_msg_parse_new_session_ticket(msg.data() + 4, msg.size() - 4, &l, &t), GTLS_OK);
  EXPECT_EQ(t.nonce_len, 2u);
  EXPECT_EQ(t.ticket_len, 178u);
  EXPECT_TRUE(t.early_data);
  gtls_buf_init(&b, nullptr, 1 << 16);
  ASSERT_EQ(gtls_msg_build_new_session_ticket(&t, &b), GTLS_OK);
  EXPECT_EQ(Bytes(b.data, b.data + b.len), msg);
  gtls_buf_free(&b);

  t.early_data = 0;
  gtls_buf_init(&b, nullptr, 1 << 16);
  ASSERT_EQ(gtls_msg_build_new_session_ticket(&t, &b), GTLS_OK);
  EXPECT_EQ(b.len, msg.size() - 8) << "no early_data extension";
  GTLS_NewSessionTicket back;
  ASSERT_EQ(gtls_msg_parse_new_session_ticket(b.data + 4, b.len - 4, &l, &back), GTLS_OK);
  EXPECT_FALSE(back.early_data);
  EXPECT_EQ(back.lifetime, t.lifetime);
  EXPECT_EQ(back.age_add, t.age_add);
  gtls_buf_free(&b);
}

TEST(ResumedMessages, ANewSessionTicketBuilderRefusesWhatCannotBeSent) {
  const Bytes ticket(10, 7);
  GTLS_NewSessionTicket t;
  GTLS_Buf b;

  std::memset(&t, 0, sizeof t);
  t.ticket = ticket.data();
  t.ticket_len = ticket.size();
  t.nonce = ticket.data();
  t.nonce_len = 256;
  gtls_buf_init(&b, nullptr, 1 << 16);
  EXPECT_EQ(gtls_msg_build_new_session_ticket(&t, &b), GTLS_ERR_INVALID) << "a nonce of 256 bytes";
  t.nonce_len = 0;
  t.ticket_len = 0;
  EXPECT_EQ(gtls_msg_build_new_session_ticket(&t, &b), GTLS_ERR_INVALID) << "an empty ticket";
  t.ticket_len = 0x10000;
  EXPECT_EQ(gtls_msg_build_new_session_ticket(&t, &b), GTLS_ERR_INVALID);
  t.ticket_len = ticket.size();
  EXPECT_EQ(gtls_msg_build_new_session_ticket(nullptr, &b), GTLS_ERR_INVALID);
  gtls_buf_free(&b);
}

TEST(ResumedMessages, TheRfcsServerHelloWithItsPskRebuildsByteForByte) {
  Vec v("resumed");
  const Bytes sh = v["server.construct-a-serverhello-handshake-message.serverhello"];
  GTLS_ServerHelloParams p;
  GTLS_Buf b;

  std::memset(&p, 0, sizeof p);
  std::memcpy(p.random, sh.data() + 6, 32);
  p.suite = GTLS_SUITE_AES_128_GCM_SHA256;
  p.group = GTLS_GROUP_X25519;
  const Bytes pub = v["server.create-an-ephemeral-x25519-key-pair.public-key"];
  p.key_exchange = pub.data();
  p.key_exchange_len = pub.size();
  p.psk = 1;
  p.psk_identity = 0;
  gtls_buf_init(&b, nullptr, 4096);
  ASSERT_EQ(gtls_msg_build_server_hello(&p, &b), GTLS_OK);
  EXPECT_EQ(Bytes(b.data, b.data + b.len), sh);
  gtls_buf_free(&b);

  GTLS_ServerHello parsed;
  GTLS_Limits l = limits();
  ASSERT_EQ(gtls_msg_parse_server_hello(sh.data() + 4, sh.size() - 4, &l, &parsed), GTLS_OK);
  EXPECT_NE(parsed.flags & GTLS_SH_FLAG_PSK, 0u);
  EXPECT_EQ(parsed.psk_identity, 0u);
}

TEST(ResumedMessages, ASelectedIdentityIsReadAndMustBeTwoBytes) {
  Vec v("resumed");
  Bytes sh = v["server.construct-a-serverhello-handshake-message.serverhello"];
  GTLS_ServerHello parsed;
  GTLS_Limits l = limits();

  /* Select identity 0x0102, then cut the extension short and make it long. */
  const size_t at = 4 + 2 + 32 + 1 + 2 + 1 + 2;   /* the first extension: pre_shared_key */
  ASSERT_EQ(sh[at], 0x00);
  ASSERT_EQ(sh[at + 1], 0x29);
  sh[at + 4] = 0x01;
  sh[at + 5] = 0x02;
  ASSERT_EQ(gtls_msg_parse_server_hello(sh.data() + 4, sh.size() - 4, &l, &parsed), GTLS_OK);
  EXPECT_EQ(parsed.psk_identity, 0x0102u);

  Bytes shorter = sh;
  shorter[at + 3] = 1;   /* the extension says one byte */
  EXPECT_NE(gtls_msg_parse_server_hello(shorter.data() + 4, shorter.size() - 4, &l, &parsed), GTLS_OK);
  Bytes longer = sh;
  longer[at + 3] = 3;
  EXPECT_NE(gtls_msg_parse_server_hello(longer.data() + 4, longer.size() - 4, &l, &parsed), GTLS_OK);
}

TEST(PskOfferParser, EveryIdentityAndBinderIsReturnedAndTheCountsAreChecked) {
  Bytes ids;
  Bytes bind;
  GTLS_Limits l = limits();
  GTLS_PskOffer o;

  for (unsigned i = 0; i < 3; i++) {
    ids.push_back(0);
    ids.push_back(static_cast<unsigned char>(2 + i));           /* identity length */
    for (unsigned k = 0; k < 2 + i; k++) {
      ids.push_back(static_cast<unsigned char>(0x10 * (i + 1) + k));
    }
    ids.push_back(0);
    ids.push_back(0);
    ids.push_back(0);
    ids.push_back(static_cast<unsigned char>(i + 1));            /* age */
    bind.push_back(32);
    for (unsigned k = 0; k < 32; k++) {
      bind.push_back(static_cast<unsigned char>(0xa0 + i));
    }
  }
  Bytes body;
  body.push_back(static_cast<unsigned char>(ids.size() >> 8));
  body.push_back(static_cast<unsigned char>(ids.size()));
  body.insert(body.end(), ids.begin(), ids.end());
  body.push_back(static_cast<unsigned char>(bind.size() >> 8));
  body.push_back(static_cast<unsigned char>(bind.size()));
  body.insert(body.end(), bind.begin(), bind.end());
  GTLS_Ext e = {GTLS_EXT_PRE_SHARED_KEY, body.data(), body.size()};

  ASSERT_EQ(gtls_msg_parse_ch_psk_offer(&e, &l, &o), GTLS_OK);
  ASSERT_EQ(o.count, 3u);
  ASSERT_EQ(o.stored, 3u);
  for (unsigned i = 0; i < 3; i++) {
    EXPECT_EQ(o.entries[i].identity_len, 2u + i);
    EXPECT_EQ(o.entries[i].identity[0], 0x10 * (i + 1));
    EXPECT_EQ(o.entries[i].age, i + 1);
    EXPECT_EQ(o.entries[i].binder_len, 32u);
    EXPECT_EQ(o.entries[i].binder[0], 0xa0 + i);
  }
  EXPECT_EQ(o.binders_off, 2 + ids.size());

  l.max_tickets = 2;
  EXPECT_EQ(gtls_msg_parse_ch_psk_offer(&e, &l, &o), GTLS_ERR_LIMIT);
  {
    /* Three identities and one binder: the count of identities is judged first, so past the cap it
     * is a limit and not a mismatch of the two lists. */
    Bytes one_binder(bind.begin(), bind.begin() + 33);
    Bytes body2;
    body2.push_back(static_cast<unsigned char>(ids.size() >> 8));
    body2.push_back(static_cast<unsigned char>(ids.size()));
    body2.insert(body2.end(), ids.begin(), ids.end());
    body2.push_back(0);
    body2.push_back(static_cast<unsigned char>(one_binder.size()));
    body2.insert(body2.end(), one_binder.begin(), one_binder.end());
    GTLS_Ext e2 = {GTLS_EXT_PRE_SHARED_KEY, body2.data(), body2.size()};
    EXPECT_EQ(gtls_msg_parse_ch_psk_offer(&e2, &l, &o), GTLS_ERR_LIMIT);
    l = limits();
    EXPECT_EQ(gtls_msg_parse_ch_psk_offer(&e2, &l, &o), GTLS_ERR_PROTOCOL) << "within the cap the lists differ";
    l.max_tickets = 2;
  }
  l = limits();
  l.max_ticket_bytes = 3;
  ASSERT_EQ(gtls_msg_parse_ch_psk_offer(&e, &l, &o), GTLS_OK)
      << "an identity longer than the ticket limit is returned: the server passes it over";
  EXPECT_EQ(o.count, 3u);
}

TEST(PskOfferParser, MoreIdentitiesThanAreKeptAreCountedAndNotLookedAt) {
  GTLS_Limits l = limits();
  GTLS_PskOffer o;
  Bytes ids;
  Bytes bind;
  const unsigned n = GTLS_PSK_MAX + 4;

  l.max_tickets = 64;
  for (unsigned i = 0; i < n; i++) {
    ids.push_back(0);
    ids.push_back(1);
    ids.push_back(static_cast<unsigned char>(i));
    for (int k = 0; k < 4; k++) {
      ids.push_back(0);
    }
    bind.push_back(32);
    bind.insert(bind.end(), 32, static_cast<unsigned char>(i));
  }
  Bytes body = {static_cast<unsigned char>(ids.size() >> 8), static_cast<unsigned char>(ids.size())};
  body.insert(body.end(), ids.begin(), ids.end());
  body.push_back(static_cast<unsigned char>(bind.size() >> 8));
  body.push_back(static_cast<unsigned char>(bind.size()));
  body.insert(body.end(), bind.begin(), bind.end());
  GTLS_Ext e = {GTLS_EXT_PRE_SHARED_KEY, body.data(), body.size()};

  ASSERT_EQ(gtls_msg_parse_ch_psk_offer(&e, &l, &o), GTLS_OK);
  EXPECT_EQ(o.count, n);
  EXPECT_EQ(o.stored, GTLS_PSK_MAX);
  EXPECT_EQ(o.entries[GTLS_PSK_MAX - 1].identity[0], GTLS_PSK_MAX - 1);
  EXPECT_EQ(o.entries[GTLS_PSK_MAX - 1].binder[0], GTLS_PSK_MAX - 1);
}

/* --------------------------------------------- the ClientHello that offers */

namespace {

GTLS_HelloParams hello_params(const GTLS_PskParams * psk) {
  static const GTLS_Suite suites[] = {GTLS_SUITE_AES_128_GCM_SHA256,
      GTLS_SUITE_CHACHA20_POLY1305_SHA256, GTLS_SUITE_AES_256_GCM_SHA384};
  static const GTLS_Group groups[] = {GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1,
      GTLS_GROUP_SECP384R1};
  static const GCERT_SigScheme sigs[] = {GCERT_SIG_RSA_PSS_SHA256, GCERT_SIG_ED25519};
  GTLS_HelloParams p;
  std::memset(&p, 0, sizeof p);
  p.versions = GTLS_VERSION_TLS13;
  for (int i = 0; i < 32; i++) {
    p.random[i] = static_cast<unsigned char>(i);
  }
  p.suites = suites;
  p.suite_count = 3;
  p.host = "example.com";
  p.host_len = 11;
  p.groups = groups;
  p.group_count = 3;
  p.sig_algs = sigs;
  p.sig_alg_count = 2;
  p.share.group = GTLS_GROUP_X25519;
  p.share.pub_len = 32;
  for (int i = 0; i < 32; i++) {
    p.share.pub[i] = static_cast<unsigned char>(0x80 + i);
  }
  p.psk = psk;
  return p;
}

Bytes build_hello(const GTLS_HelloParams & p) {
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1 << 20);
  EXPECT_EQ(gtls_msg_build_client_hello(&p, &b), GTLS_OK);
  Bytes out(b.data, b.data + b.len);
  gtls_buf_free(&b);
  return out;
}

}  // namespace

/* RFC 8446 section 4.2.9: a server SHOULD NOT send a NewSessionTicket whose
 * modes the client did not advertise, so a first hello without
 * psk_key_exchange_modes is one no conforming server sends a ticket to, and
 * the client never gets a session to resume. A 1.2-only hello has no PSKs and
 * stays without it. */
TEST(PskClientHello, AHelloWithoutAnOfferStillAdvertisesTheModes) {
  const Bytes m = build_hello(hello_params(nullptr));
  GTLS_ClientHello h;
  GTLS_Limits l = limits();
  int dhe = 0;

  ASSERT_EQ(gtls_msg_parse_client_hello(m.data() + 4, m.size() - 4, &l, &h), GTLS_OK);
  EXPECT_EQ(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_PRE_SHARED_KEY), nullptr);
  const GTLS_Ext * modes = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_PSK_KEY_EXCHANGE_MODES);
  ASSERT_NE(modes, nullptr) << "no ticket comes to a client that names no mode";
  ASSERT_EQ(gtls_msg_parse_ch_psk_modes(modes, &dhe), GTLS_OK);
  EXPECT_EQ(dhe, 1);
  EXPECT_EQ(modes->len, 2u) << "psk_dhe_ke alone, never psk_ke";

  static const GTLS_Tls12Suite suites12[] = {GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256};
  GTLS_HelloParams p12 = hello_params(nullptr);
  p12.versions = GTLS_VERSION_TLS12;
  p12.tls12_suites = suites12;
  p12.tls12_suite_count = 1;
  const Bytes m12 = build_hello(p12);
  ASSERT_EQ(gtls_msg_parse_client_hello(m12.data() + 4, m12.size() - 4, &l, &h), GTLS_OK);
  EXPECT_EQ(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_PSK_KEY_EXCHANGE_MODES), nullptr)
      << "a 1.2-only hello offers no PSK mode";
}

TEST(PskClientHello, TheOfferIsLastAfterTheModesAndItsBinderIsTheTail) {
  const Bytes identity(50, 0x5a);
  GTLS_PskParams psk = {identity.data(), identity.size(), 0xdeadbeefu, 32};
  const Bytes m = build_hello(hello_params(&psk));
  GTLS_ClientHello h;
  GTLS_PskOffer offer;
  GTLS_Limits l = limits();
  int dhe = 0;

  ASSERT_EQ(gtls_msg_parse_client_hello(m.data() + 4, m.size() - 4, &l, &h), GTLS_OK);
  EXPECT_EQ(h.exts[h.ext_count - 1].type, GTLS_EXT_PRE_SHARED_KEY);
  const GTLS_Ext * modes = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_PSK_KEY_EXCHANGE_MODES);
  ASSERT_NE(modes, nullptr);
  ASSERT_EQ(gtls_msg_parse_ch_psk_modes(modes, &dhe), GTLS_OK);
  EXPECT_EQ(dhe, 1);
  EXPECT_EQ(modes->len, 2u) << "psk_dhe_ke alone, never psk_ke";
  EXPECT_EQ(modes->data[1], 1);
  ASSERT_EQ(gtls_msg_parse_ch_psk_offer(&h.exts[h.ext_count - 1], &l, &offer), GTLS_OK);
  ASSERT_EQ(offer.count, 1u);
  EXPECT_EQ(offer.entries[0].identity_len, identity.size());
  EXPECT_EQ(offer.entries[0].age, 0xdeadbeefu);
  EXPECT_EQ(Bytes(offer.entries[0].binder, offer.entries[0].binder + 32), Bytes(32, 0));
  const size_t cut = static_cast<size_t>(h.exts[h.ext_count - 1].data - (m.data() + 4)) + 4 +
      offer.binders_off;
  EXPECT_EQ(m.size() - cut, GTLS_PSK_BINDERS_TAIL(32));
}

TEST(PskClientHello, ThePaddingComesBeforeThePskAndTheLengthsStillAddUp) {
  for (size_t id_len = 1; id_len < 400; id_len += 7) {
    const Bytes identity(id_len, 1);
    for (size_t binder_len : {32u, 48u}) {
      GTLS_PskParams psk = {identity.data(), identity.size(), 1, binder_len};
      const Bytes m = build_hello(hello_params(&psk));
      GTLS_ClientHello h;
      GTLS_Limits l = limits();

      ASSERT_EQ(gtls_msg_parse_client_hello(m.data() + 4, m.size() - 4, &l, &h), GTLS_OK)
          << id_len << " " << binder_len;
      ASSERT_EQ(h.exts[h.ext_count - 1].type, GTLS_EXT_PRE_SHARED_KEY);
      EXPECT_FALSE(m.size() >= 256 && m.size() <= 511) << id_len;
      const GTLS_Ext * pad = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_PADDING);
      if (pad != nullptr) {
        EXPECT_LT(pad, &h.exts[h.ext_count - 1]) << "the padding is before the PSK";
        EXPECT_GE(m.size(), 512u);
        EXPECT_LE(m.size(), 515u);
      }
    }
  }
}

TEST(PskClientHello, ABuilderRefusesAnOfferItCannotWrite) {
  const Bytes identity(10, 1);
  GTLS_Buf b;

  GTLS_PskParams no_identity = {nullptr, 10, 1, 32};
  GTLS_PskParams empty = {identity.data(), 0, 1, 32};
  GTLS_PskParams short_binder = {identity.data(), identity.size(), 1, 31};
  GTLS_PskParams long_binder = {identity.data(), identity.size(), 1, 49};
  const GTLS_PskParams * bad[] = {&no_identity, &empty, &short_binder, &long_binder};

  for (const GTLS_PskParams * p : bad) {
    gtls_buf_init(&b, nullptr, 1 << 20);
    GTLS_HelloParams hp = hello_params(p);
    EXPECT_EQ(gtls_msg_build_client_hello(&hp, &b), GTLS_ERR_INVALID);
    gtls_buf_free(&b);
  }
}

TEST(PskClientHello, TheRetryReplacesTheOfferWithTheNewAgeOrDropsIt) {
  const Bytes identity(20, 9);
  GTLS_PskParams psk = {identity.data(), identity.size(), 100, 32};
  const Bytes m1 = build_hello(hello_params(&psk));
  GTLS_Limits l = limits();
  const Bytes cookie = {1, 2, 3};
  GTLS_Buf b;
  GTLS_ClientHello h;
  GTLS_PskOffer offer;

  GTLS_PskParams later = {identity.data(), identity.size(), 5100, 32};
  gtls_buf_init(&b, nullptr, 1 << 20);
  ASSERT_EQ(gtls_msg_retry_client_hello_psk(m1.data(), m1.size(), nullptr, cookie.data(),
                cookie.size(), &later, &l, &b),
      GTLS_OK);
  Bytes m2(b.data, b.data + b.len);
  gtls_buf_free(&b);
  ASSERT_EQ(gtls_msg_parse_client_hello(m2.data() + 4, m2.size() - 4, &l, &h), GTLS_OK);
  EXPECT_EQ(h.exts[h.ext_count - 1].type, GTLS_EXT_PRE_SHARED_KEY);
  ASSERT_EQ(gtls_msg_parse_ch_psk_offer(&h.exts[h.ext_count - 1], &l, &offer), GTLS_OK);
  EXPECT_EQ(offer.entries[0].age, 5100u);
  EXPECT_EQ(Bytes(offer.entries[0].binder, offer.entries[0].binder + 32), Bytes(32, 0))
      << "a fresh binder is left for the caller";
  EXPECT_NE(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_COOKIE), nullptr);
  const GTLS_Ext * cookie_ext = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_COOKIE);
  const GTLS_Ext * modes = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_PSK_KEY_EXCHANGE_MODES);
  EXPECT_LT(cookie_ext, modes) << "the cookie goes before the modes, as the RFC's does";

  gtls_buf_init(&b, nullptr, 1 << 20);
  ASSERT_EQ(gtls_msg_retry_client_hello_psk(m1.data(), m1.size(), nullptr, cookie.data(),
                cookie.size(), nullptr, &l, &b),
      GTLS_OK);
  Bytes m3(b.data, b.data + b.len);
  gtls_buf_free(&b);
  ASSERT_EQ(gtls_msg_parse_client_hello(m3.data() + 4, m3.size() - 4, &l, &h), GTLS_OK);
  EXPECT_EQ(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_PRE_SHARED_KEY), nullptr);
  EXPECT_NE(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_PSK_KEY_EXCHANGE_MODES), nullptr);

  /* The plain retry (no PSK argument) is the PSK dropped. */
  gtls_buf_init(&b, nullptr, 1 << 20);
  ASSERT_EQ(gtls_msg_retry_client_hello(m1.data(), m1.size(), nullptr, cookie.data(),
                cookie.size(), &l, &b),
      GTLS_OK);
  EXPECT_EQ(Bytes(b.data, b.data + b.len), m3);
  gtls_buf_free(&b);
}

/* -------------------------------------------------------- the ticket itself */

namespace {

GTLS_TicketKey key_named(unsigned seed, int64_t from, int64_t to) {
  GTLS_TicketKey k;
  std::memset(&k, 0, sizeof k);
  std::memset(k.name, static_cast<int>(seed), sizeof k.name);
  std::memset(k.key, static_cast<int>(seed + 100), sizeof k.key);
  k.not_before = from;
  k.not_after = to;
  return k;
}

GTLS_TicketPlain plain_for(uint32_t suite) {
  GTLS_TicketPlain p;
  std::memset(&p, 0, sizeof p);
  p.version = 0x0304;
  p.suite = suite;
  p.psk_len = gtls_hash_len(gtls_suite_hash(suite));
  for (size_t i = 0; i < p.psk_len; i++) {
    p.psk[i] = static_cast<unsigned char>(i + 1);
  }
  p.age_add = 0x01020304u;
  p.issued = 1700000000;
  p.lifetime = 3600;
  std::memcpy(p.alpn, "h2", 2);
  p.alpn_len = 2;
  std::memcpy(p.sni, "example.test", 12);
  p.sni_len = 12;
  return p;
}

Bytes nonce12(unsigned seed) {
  Bytes n(12);
  for (size_t i = 0; i < n.size(); i++) {
    n[i] = static_cast<unsigned char>(seed + i);
  }
  return n;
}

}  // namespace

TEST(Ticket, SealedStateComesBackExactlyAndOnlyUnderTheRightKey) {
  const GTLS_TicketKey keys[] = {key_named(1, 100, 1000)};
  for (uint32_t suite : {0x1301u, 0x1302u, 0x1303u}) {
    GTLS_TicketPlain p = plain_for(suite);
    unsigned char ticket[GTLS_TICKET_MAX];
    size_t n = 0;
    GTLS_TicketPlain back;

    ASSERT_EQ(t_ticket_seal(keys, 1, 500, nonce12(7).data(), &p, ticket, sizeof ticket, &n), GTLS_OK);
    EXPECT_EQ(n, 16u + 12u + (1u + 2u + 1u + p.psk_len + 4u + 8u + 4u + 1u + 2u + 1u + 12u) + 16u);
    EXPECT_EQ(Bytes(ticket, ticket + 16), Bytes(keys[0].name, keys[0].name + 16)) << "the name leads";
    EXPECT_EQ(Bytes(ticket + 16, ticket + 28), nonce12(7)) << "then the nonce";
    ASSERT_EQ(t_ticket_open(keys, 1, 500, ticket, n, &back), GTLS_OK);
    EXPECT_EQ(back.suite, p.suite);
    EXPECT_EQ(back.psk_len, p.psk_len);
    EXPECT_EQ(Bytes(back.psk, back.psk + back.psk_len), Bytes(p.psk, p.psk + p.psk_len));
    EXPECT_EQ(back.age_add, p.age_add);
    EXPECT_EQ(back.issued, p.issued);
    EXPECT_EQ(back.lifetime, p.lifetime);
    EXPECT_EQ(Bytes(back.alpn, back.alpn + back.alpn_len), Bytes(p.alpn, p.alpn + p.alpn_len));
    EXPECT_EQ(Bytes(back.sni, back.sni + back.sni_len), Bytes(p.sni, p.sni + p.sni_len));

    /* Nothing of the PSK is visible in the ticket. */
    EXPECT_TRUE(std::search(ticket, ticket + n, p.psk, p.psk + 8) == ticket + n);

    /* Every bit of every byte: the name, the nonce, the ciphertext and the tag. */
    for (size_t i = 0; i < n; i++) {
      for (int bit = 0; bit < 8; bit += 7) {
        Bytes bad(ticket, ticket + n);
        bad[i] ^= static_cast<unsigned char>(1u << bit);
        ASSERT_EQ(t_ticket_open(keys, 1, 500, bad.data(), bad.size(), &back), GTLS_ERR_MISMATCH)
            << i << ":" << bit;
      }
    }
    EXPECT_EQ(t_ticket_open(keys, 1, 500, ticket, n - 1, &back), GTLS_ERR_MISMATCH);
    EXPECT_EQ(t_ticket_open(keys, 1, 500, ticket, GTLS_TICKET_MIN - 1, &back), GTLS_ERR_MISMATCH);
    Bytes longer(ticket, ticket + n);
    longer.push_back(0);
    EXPECT_EQ(t_ticket_open(keys, 1, 500, longer.data(), longer.size(), &back), GTLS_ERR_MISMATCH);
    Bytes padded(ticket, ticket + n);
    padded.resize(GTLS_TICKET_MAX + 1, 0);
    EXPECT_EQ(t_ticket_open(keys, 1, 500, padded.data(), padded.size(), &back), GTLS_ERR_MISMATCH);
  }
}

TEST(Ticket, TheKeyIsFoundByNameAndMustNotHaveExpired) {
  const GTLS_TicketKey a = key_named(1, 100, 1000);
  const GTLS_TicketKey b = key_named(2, 200, 2000);
  const GTLS_TicketKey both[] = {a, b};
  GTLS_TicketPlain p = plain_for(0x1301);
  unsigned char ticket[GTLS_TICKET_MAX];
  size_t n = 0;
  GTLS_TicketPlain back;

  ASSERT_EQ(t_ticket_seal(both, 2, 300, nonce12(1).data(), &p, ticket, sizeof ticket, &n), GTLS_OK);
  EXPECT_EQ(Bytes(ticket, ticket + 16), Bytes(b.name, b.name + 16)) << "the later start seals";
  EXPECT_EQ(t_ticket_open(both, 2, 300, ticket, n, &back), GTLS_OK);
  const GTLS_TicketKey only_a[] = {a};
  EXPECT_EQ(t_ticket_open(only_a, 1, 300, ticket, n, &back), GTLS_ERR_MISMATCH) << "not ours";
  const GTLS_TicketKey only_b[] = {b};
  EXPECT_EQ(t_ticket_open(only_b, 1, 1999, ticket, n, &back), GTLS_OK);
  EXPECT_EQ(t_ticket_open(only_b, 1, 2000, ticket, n, &back), GTLS_ERR_MISMATCH) << "expired exactly then";
  EXPECT_EQ(t_ticket_open(only_b, 1, 100, ticket, n, &back), GTLS_OK)
      << "a key that has not begun still opens: it only does not seal";
  const GTLS_TicketKey renamed_key[] = {[]() { GTLS_TicketKey k = key_named(2, 200, 2000); k.key[5] ^= 1; return k; }()};
  EXPECT_EQ(t_ticket_open(renamed_key, 1, 300, ticket, n, &back), GTLS_ERR_MISMATCH) << "another key, same name";
  const GTLS_TicketKey other_name[] = {[]() { GTLS_TicketKey k = key_named(2, 200, 2000); k.name[0] ^= 1; return k; }()};
  EXPECT_EQ(t_ticket_open(other_name, 1, 300, ticket, n, &back), GTLS_ERR_MISMATCH)
      << "the same key bytes under another name is not the key that sealed it";
  EXPECT_EQ(t_ticket_open(nullptr, 0, 300, ticket, n, &back), GTLS_ERR_MISMATCH);

  /* The sealing key: the newest start that is valid now; none when none is. */
  EXPECT_EQ(gtls_ticket_sealing_key(both, 2, 150), &both[0]);
  EXPECT_EQ(gtls_ticket_sealing_key(both, 2, 250), &both[1]);
  EXPECT_EQ(gtls_ticket_sealing_key(both, 2, 1500), &both[1]) << "the first has expired";
  EXPECT_EQ(gtls_ticket_sealing_key(both, 2, 50), nullptr);
  EXPECT_EQ(gtls_ticket_sealing_key(both, 2, 2000), nullptr);
  const GTLS_TicketKey reversed[] = {b, a};
  EXPECT_EQ(gtls_ticket_sealing_key(reversed, 2, 250), &reversed[0]) << "the order of the list does not matter";
  const GTLS_TicketKey tie[] = {key_named(3, 100, 1000), key_named(4, 100, 1000)};
  EXPECT_EQ(gtls_ticket_sealing_key(tie, 2, 500), &tie[0]) << "the first listed among equals";
  EXPECT_EQ(t_ticket_seal(only_a, 1, 5000, nonce12(1).data(), &p, ticket, sizeof ticket, &n),
      GTLS_ERR_INVALID) << "no valid key, no ticket";
}

TEST(Ticket, SealingRefusesWhatItCannotEncode) {
  const GTLS_TicketKey keys[] = {key_named(1, 100, 1000)};
  unsigned char ticket[GTLS_TICKET_MAX];
  size_t n = 0;
  GTLS_TicketPlain p = plain_for(0x1301);

  EXPECT_EQ(t_ticket_seal(keys, 1, 500, nonce12(1).data(), &p, ticket, 50, &n), GTLS_ERR_LIMIT);
  p.psk_len = 31;
  EXPECT_EQ(t_ticket_seal(keys, 1, 500, nonce12(1).data(), &p, ticket, sizeof ticket, &n), GTLS_ERR_INVALID)
      << "a PSK is a digest long";
  p = plain_for(0x1301);
  p.suite = 0x1234;
  EXPECT_EQ(t_ticket_seal(keys, 1, 500, nonce12(1).data(), &p, ticket, sizeof ticket, &n), GTLS_ERR_INVALID);
  p = plain_for(0x1301);
  p.lifetime = GTLS_TICKET_LIFETIME_MAX + 1;
  EXPECT_EQ(t_ticket_seal(keys, 1, 500, nonce12(1).data(), &p, ticket, sizeof ticket, &n), GTLS_ERR_INVALID);
  p = plain_for(0x1301);
  p.sni_len = 256;
  EXPECT_EQ(t_ticket_seal(keys, 1, 500, nonce12(1).data(), &p, ticket, sizeof ticket, &n), GTLS_ERR_INVALID);
  p = plain_for(0x1302);
  p.alpn_len = 255;
  p.sni_len = 255;
  ASSERT_EQ(t_ticket_seal(keys, 1, 500, nonce12(1).data(), &p, ticket, sizeof ticket, &n), GTLS_OK)
      << "the largest state";
  EXPECT_EQ(n, GTLS_TICKET_MAX - 4 - (GTLS_HASH_MAX - 48)) << "a state with no allowance is the one it always was";
  GTLS_TicketPlain back;
  EXPECT_EQ(t_ticket_open(keys, 1, 500, ticket, n, &back), GTLS_OK);
  EXPECT_EQ(back.max_early_data, 0u);
  p.max_early_data = 0xfffffffeu;
  ASSERT_EQ(t_ticket_seal(keys, 1, 500, nonce12(1).data(), &p, ticket, sizeof ticket, &n), GTLS_OK)
      << "the largest state with an allowance";
  EXPECT_EQ(n, GTLS_TICKET_MAX - (GTLS_HASH_MAX - 48)) << "four bytes more";
  EXPECT_EQ(t_ticket_open(keys, 1, 500, ticket, n, &back), GTLS_OK);
  EXPECT_EQ(back.max_early_data, 0xfffffffeu);
}

TEST(Ticket, AStateTheSealerWouldNotHaveWrittenIsNotOpened) {
  /* A ticket sealed (by another program) under a key we hold, with a state that does not decode. */
  const GTLS_TicketKey keys[] = {key_named(1, 100, 1000)};
  static const char label[] = "ghoti.io tls ticket v1";
  struct Case {
    const char * what;
    Bytes state;
  };
  Bytes good;
  {
    GTLS_TicketPlain p = plain_for(0x1301);
    good = {1, 0x13, 0x01, 32};
    good.insert(good.end(), p.psk, p.psk + 32);
    for (int i = 0; i < 4; i++) good.push_back(0);
    for (int i = 0; i < 8; i++) good.push_back(0);
    for (int i = 0; i < 4; i++) good.push_back(0);
    good.push_back(0);   /* no ALPN */
    good.push_back(0);   /* no SNI */
  }
  std::vector<Case> cases;
  cases.push_back({"the good one", good});
  { Bytes b = good; b[0] = 2; cases.push_back({"version 2 with the body of version 1", b}); }
  /* Versions this code never wrote, and 3, the TLS 1.2 state, which is not
   * opened where a 1.3 PSK is expected. The body is exactly version 1's, so
   * only the version byte can be what refuses them (the case above is refused
   * by its length, which is why it never measured the version check). */
  for (unsigned v : {0u, 3u, 4u, 0x80u, 0xffu}) {
    Bytes b = good;
    b[0] = static_cast<unsigned char>(v);
    cases.push_back({"an unknown state version", b});
  }
  { Bytes b = good; b[1] = 0x12; cases.push_back({"an unknown suite", b}); }
  { Bytes b = good; b[3] = 31; cases.push_back({"a PSK the wrong length for the hash", b}); }
  { Bytes b = good; b.push_back(0); cases.push_back({"a byte too many", b}); }
  { Bytes b = good; b.pop_back(); cases.push_back({"a byte too few", b}); }
  { Bytes b = good; b[4 + 32 + 4 + 8] = 0xff; cases.push_back({"a lifetime above seven days", b}); }
  { Bytes b = good; b[4 + 32 + 4 + 8 + 4] = 200; cases.push_back({"an ALPN longer than the rest", b}); }
  { Bytes b = good; b.back() = 5; cases.push_back({"an SNI longer than the rest", b}); }

  for (const Case & c : cases) {
    Bytes ticket(keys[0].name, keys[0].name + 16);
    const Bytes nonce = nonce12(3);
    append(ticket, nonce.begin(), nonce.end());
    Bytes aad(label, label + sizeof label - 1);
    append(aad, keys[0].name, keys[0].name + 16);
    append(aad, nonce.begin(), nonce.end());
    Bytes ct(c.state.size());
    Bytes tag(16);
    ASSERT_EQ(gsec_aes_gcm_encrypt(keys[0].key, 32, nonce.data(), 12, aad.data(), aad.size(),
                  c.state.data(), c.state.size(), ct.data(), tag.data(), 16), GSEC_OK);
    ticket.insert(ticket.end(), ct.begin(), ct.end());
    ticket.insert(ticket.end(), tag.begin(), tag.end());
    GTLS_TicketPlain back;
    GTLS_Result r = t_ticket_open(keys, 1, 500, ticket.data(), ticket.size(), &back);
    if (std::string(c.what) == "the good one") {
      EXPECT_EQ(r, GTLS_OK) << "the harness builds a real ticket";
    } else {
      EXPECT_EQ(r, GTLS_ERR_MISMATCH) << c.what << " (version byte " << unsigned(c.state[0]) << ")";
    }
  }
}

namespace {

/** The state the sealer writes for @p suite with a PSK of the hash's length, @p alpn and @p sni. */
Bytes state_of(uint32_t suite, const std::string & alpn, const std::string & sni,
    uint32_t lifetime = 3600, long early = -1) {
  const size_t hlen = gtls_hash_len(gtls_suite_hash(suite));
  Bytes b = {static_cast<unsigned char>(early < 0 ? 1 : 2), static_cast<unsigned char>(suite >> 8),
      static_cast<unsigned char>(suite), static_cast<unsigned char>(hlen)};
  for (size_t i = 0; i < hlen; i++) {
    b.push_back(static_cast<unsigned char>(0x40 + i));
  }
  for (int i = 0; i < 4; i++) b.push_back(static_cast<unsigned char>(0x10 + i));      /* age_add */
  for (int i = 0; i < 8; i++) b.push_back(i < 4 ? 0 : static_cast<unsigned char>(0x20 + i)); /* issued */
  b.push_back(static_cast<unsigned char>(lifetime >> 24));
  b.push_back(static_cast<unsigned char>(lifetime >> 16));
  b.push_back(static_cast<unsigned char>(lifetime >> 8));
  b.push_back(static_cast<unsigned char>(lifetime));
  if (early >= 0) {
    for (int i = 3; i >= 0; i--) b.push_back(static_cast<unsigned char>(static_cast<uint32_t>(early) >> (8 * i)));
  }
  b.push_back(static_cast<unsigned char>(alpn.size()));
  b.insert(b.end(), alpn.begin(), alpn.end());
  b.push_back(static_cast<unsigned char>(sni.size()));
  b.insert(b.end(), sni.begin(), sni.end());
  return b;
}

/** A ticket as a program with the key would write it: any state at all, sealed with the real key. */
Bytes forge(const GTLS_TicketKey & key, const Bytes & state, unsigned nonce_seed = 3) {
  static const char label[] = "ghoti.io tls ticket v1";
  Bytes ticket(key.name, key.name + 16);
  const Bytes nonce = nonce12(nonce_seed);
  append(ticket, nonce.begin(), nonce.end());
  Bytes aad(label, label + sizeof label - 1);
  append(aad, key.name, key.name + 16);
  append(aad, nonce.begin(), nonce.end());
  Bytes ct(state.size() == 0 ? 1 : state.size());
  Bytes tag(16);
  EXPECT_EQ(gsec_aes_gcm_encrypt(key.key, 32, nonce.data(), 12, aad.data(), aad.size(),
                state.data(), state.size(), ct.data(), tag.data(), 16), GSEC_OK);
  ticket.insert(ticket.end(), ct.begin(), ct.begin() + static_cast<long>(state.size()));
  ticket.insert(ticket.end(), tag.begin(), tag.end());
  return ticket;
}

GTLS_Result open_bytes(const GTLS_TicketKey & key, const Bytes & ticket, int64_t now = 500) {
  GTLS_TicketPlain back;
  /* An exact-size heap copy, so that a read past the end is something a memory checker sees. */
  std::unique_ptr<unsigned char[]> copy(new unsigned char[ticket.size() == 0 ? 1 : ticket.size()]);
  if (!ticket.empty()) {
    std::memcpy(copy.get(), ticket.data(), ticket.size());
  }
  GTLS_Result r = t_ticket_open(&key, 1, now, copy.get(), ticket.size(), &back);
  if (r == GTLS_OK) {
    gtls_ticket_plain_release(gtls_allocator_default(), &back);
  }
  return r;
}

}  // namespace

TEST(Ticket, TheEarlyDataAllowanceIsInTheSealedStateAndAStateWithoutOneIsStillTheOldOne) {
  const GTLS_TicketKey key = key_named(1, 100, 1000);
  GTLS_TicketPlain p = plain_for(0x1301);
  unsigned char ticket[GTLS_TICKET_MAX];
  size_t none_len = 0;
  size_t some_len = 0;
  GTLS_TicketPlain back;

  ASSERT_EQ(t_ticket_seal(&key, 1, 500, nonce12(1).data(), &p, ticket, sizeof ticket, &none_len), GTLS_OK);
  ASSERT_EQ(t_ticket_open(&key, 1, 500, ticket, none_len, &back), GTLS_OK);
  EXPECT_EQ(back.max_early_data, 0u);
  for (uint32_t allowance : {1u, 16384u, 0xffffffffu}) {
    p.max_early_data = allowance;
    ASSERT_EQ(t_ticket_seal(&key, 1, 500, nonce12(1).data(), &p, ticket, sizeof ticket, &some_len), GTLS_OK);
    EXPECT_EQ(some_len, none_len + 4) << "the allowance is four bytes of the state";
    ASSERT_EQ(t_ticket_open(&key, 1, 500, ticket, some_len, &back), GTLS_OK);
    EXPECT_EQ(back.max_early_data, allowance);
    EXPECT_EQ(back.age_add, p.age_add) << "and the fields after it did not move";
    EXPECT_EQ(back.alpn_len, p.alpn_len);
    EXPECT_EQ(back.sni_len, p.sni_len);
  }
  /* The allowance is authenticated with the rest. */
  ticket[some_len - 1] ^= 1;
  EXPECT_EQ(t_ticket_open(&key, 1, 500, ticket, some_len, &back), GTLS_ERR_MISMATCH);
}

TEST(Ticket, AVersionTwoStateIsRefusedAtEveryLengthShortOfItsEndAndOtherVersionsNot) {
  const GTLS_TicketKey key = key_named(1, 100, 1000);
  const Bytes good = state_of(0x1301, "h2", "example.test", 3600, 4096);

  ASSERT_EQ(good[0], 2u);
  EXPECT_EQ(open_bytes(key, forge(key, good)), GTLS_OK);
  for (size_t n = 0; n < good.size(); n++) {
    ASSERT_EQ(open_bytes(key, forge(key, Bytes(good.begin(), good.begin() + static_cast<long>(n)))),
        GTLS_ERR_MISMATCH) << "a prefix of " << n;
  }
  for (unsigned version : {0u, 3u, 4u, 255u}) {
    Bytes bad = good;
    bad[0] = static_cast<unsigned char>(version);
    EXPECT_EQ(open_bytes(key, forge(key, bad)), GTLS_ERR_MISMATCH) << "version " << version;
  }
  /* A version 1 layout under the version 2 byte lacks the four bytes: refused, not read as shorter. */
  Bytes old = state_of(0x1301, "", "");
  old[0] = 2;
  EXPECT_EQ(open_bytes(key, forge(key, old)), GTLS_ERR_MISMATCH);
  /* And a version 2 layout under the version 1 byte has four bytes too many. */
  Bytes extra = good;
  extra[0] = 1;
  EXPECT_EQ(open_bytes(key, forge(key, extra)), GTLS_ERR_MISMATCH);
}

TEST(Ticket, AVersionTwoStateWithOnlyAFewBytesAfterTheLifetimeIsRefusedUnderValgrindToo) {
  /* Exactly one to four bytes after the lifetime: not room for the allowance and the length that follows. */
  const GTLS_TicketKey key = key_named(1, 100, 1000);
  const Bytes good = state_of(0x1301, "", "", 3600, 7);
  const size_t after_lifetime = 1 + 2 + 1 + 32 + 4 + 8 + 4;

  for (size_t extra = 1; extra <= 5; extra++) {
    Bytes cut(good.begin(), good.begin() + static_cast<long>(after_lifetime + extra));
    EXPECT_EQ(open_bytes(key, forge(key, cut)), GTLS_ERR_MISMATCH) << extra;
  }
}

TEST(Ticket, TheAeadsReturnAnErrorAndZeroTheirOutputOnABadTag) {
  /* The ticket's own tag check has no plant that can be seen to fail: with the check
   * removed, the plaintext that security wipes on a failed tag decodes as version 0
   * and is refused anyway. So the check rests on that behaviour of security, and this
   * test pins it, for each of the three AEADs the library uses (the ticket is
   * AES-256-GCM; the records are these three). If security stops wiping, this fails
   * before a forged ticket's plaintext can be read. */
  const Bytes key(32, 0x42);
  const Bytes nonce(12, 0x24);
  const Bytes aad = {1, 2, 3, 4};
  const Bytes pt(100, 0x5a);

  for (int which = 0; which < 3; which++) {
    const size_t key_len = which == 0 ? 16 : 32;   /* AES-128, AES-256, ChaCha20 */
    Bytes ct(pt.size());
    Bytes tag(16);
    if (which < 2) {
      ASSERT_EQ(gsec_aes_gcm_encrypt(key.data(), key_len, nonce.data(), 12, aad.data(), aad.size(),
                    pt.data(), pt.size(), ct.data(), tag.data(), 16), GSEC_OK);
    } else {
      ASSERT_EQ(gsec_chacha20_poly1305_encrypt(key.data(), nonce.data(), aad.data(), aad.size(),
                    pt.data(), pt.size(), ct.data(), tag.data()), GSEC_OK);
    }
    auto open = [&](const Bytes & c, const Bytes & t, Bytes & out) {
      out.assign(pt.size(), 0xaa);
      return which < 2
          ? gsec_aes_gcm_decrypt(key.data(), key_len, nonce.data(), 12, aad.data(), aad.size(),
                c.data(), c.size(), out.data(), t.data(), 16)
          : gsec_chacha20_poly1305_decrypt(key.data(), nonce.data(), aad.data(), aad.size(),
                c.data(), c.size(), out.data(), t.data());
    };
    Bytes out;
    ASSERT_EQ(open(ct, tag, out), GSEC_OK) << which;
    EXPECT_EQ(out, pt);
    for (size_t i = 0; i < tag.size(); i++) {
      Bytes bad = tag;
      bad[i] ^= 0x01;
      EXPECT_EQ(open(ct, bad, out), GSEC_ERR_MISMATCH) << which << ":" << i;
      EXPECT_EQ(out, Bytes(pt.size(), 0)) << "the plaintext of a failed tag is wiped: " << which << ":" << i;
    }
    Bytes bad_ct = ct;
    bad_ct[0] ^= 0x80;
    EXPECT_EQ(open(bad_ct, tag, out), GSEC_ERR_MISMATCH) << which;
    EXPECT_EQ(out, Bytes(pt.size(), 0)) << which;
  }
}

TEST(Ticket, TheLengthBoundsAreExactAndALongTicketIsRefusedBeforeItIsRead) {
  const GTLS_TicketKey key = key_named(1, 100, 1000);

  /* The shortest ticket the sealer writes (SHA-256, no ALPN, no name) opens... */
  {
    GTLS_TicketPlain p = plain_for(0x1301);
    p.alpn_len = 0;
    p.sni_len = 0;
    unsigned char ticket[GTLS_TICKET_MAX];
    size_t n = 0;
    GTLS_TicketPlain back;
    ASSERT_EQ(t_ticket_seal(&key, 1, 500, nonce12(2).data(), &p, ticket, sizeof ticket, &n), GTLS_OK);
    ASSERT_EQ(n, GTLS_TICKET_MIN);
    EXPECT_EQ(t_ticket_open(&key, 1, 500, ticket, n, &back), GTLS_OK) << "exactly the minimum";
  }
  /* ... and the longest (SHA-384, both strings at 255) does too, and is exactly the maximum. */
  {
    GTLS_TicketPlain p = plain_for(0x1302);
    p.alpn_len = 255;
    p.sni_len = 255;
    unsigned char ticket[GTLS_TICKET_MAX];
    size_t n = 0;
    GTLS_TicketPlain back;
    p.max_early_data = 100;   /* with an allowance: the longest state there is */
    ASSERT_EQ(t_ticket_seal(&key, 1, 500, nonce12(2).data(), &p, ticket, sizeof ticket, &n), GTLS_OK);
    ASSERT_EQ(n, GTLS_TICKET_MAX);
    EXPECT_EQ(t_ticket_open(&key, 1, 500, ticket, n, &back), GTLS_OK) << "exactly the maximum";
  }
  /* One byte either side, authentic and sealed with the real key, and the same at every length from nothing. */
  const Bytes shortest = state_of(0x1301, "", "");
  ASSERT_EQ(shortest.size() + 44, GTLS_TICKET_MIN);
  EXPECT_EQ(open_bytes(key, forge(key, shortest)), GTLS_OK);
  EXPECT_EQ(open_bytes(key, forge(key, Bytes(shortest.begin(), shortest.end() - 1))), GTLS_ERR_MISMATCH)
      << "one below the minimum";
  Bytes longest = state_of(0x1302, std::string(255, 'a'), std::string(255, 'b'), 3600, 100);
  ASSERT_EQ(longest.size() + 44, GTLS_TICKET_MAX);
  EXPECT_EQ(open_bytes(key, forge(key, longest)), GTLS_OK);
  longest.push_back(0);
  EXPECT_EQ(open_bytes(key, forge(key, longest)), GTLS_ERR_MISMATCH) << "one above the maximum";
  Bytes ticket = forge(key, Bytes(2000, 0x41));
  for (size_t n = 0; n < GTLS_TICKET_MIN; n++) {
    ASSERT_EQ(open_bytes(key, Bytes(ticket.begin(), ticket.begin() + static_cast<long>(n))), GTLS_ERR_MISMATCH)
        << "a ticket of " << n << " bytes";
  }
  /* A ticket past the largest state without an identity, led by a real key name, is opened
   * in a block of its own (only a state with an identity is that long), and one past what a
   * NewSessionTicket can carry is refused by its length before anything is read. */
  for (size_t extra : {static_cast<size_t>(1), static_cast<size_t>(100), static_cast<size_t>(5000),
           static_cast<size_t>(GTLS_TICKET_WIRE_MAX - GTLS_TICKET_MAX),
           static_cast<size_t>(GTLS_TICKET_WIRE_MAX - GTLS_TICKET_MAX + 1), static_cast<size_t>(65000)}) {
    Bytes big = forge(key, Bytes(extra + GTLS_TICKET_MAX - 44, 0x41));
    EXPECT_EQ(open_bytes(key, big), GTLS_ERR_MISMATCH) << extra;
  }
  TestAlloc none;
  none.fail_at = 0;
  GTLS_TicketScratch w;
  std::memset(&w, 0, sizeof w);
  GTLS_TicketPlain back;
  const Bytes wire = forge(key, Bytes(GTLS_TICKET_WIRE_MAX - 44, 0x41));
  ASSERT_EQ(wire.size(), GTLS_TICKET_WIRE_MAX);
  EXPECT_EQ(gtls_ticket_open(&key, 1, 500, 0x0304, wire.data(), wire.size(), &back, &w, &none.a), GTLS_ERR_OOM)
      << "the longest a wire carries is decrypted, so it needs its block";
  Bytes over = forge(key, Bytes(GTLS_TICKET_WIRE_MAX - 43, 0x41));
  TestAlloc counted;
  EXPECT_EQ(gtls_ticket_open(&key, 1, 500, 0x0304, over.data(), over.size(), &back, &w, &counted.a),
      GTLS_ERR_MISMATCH) << "one byte more is refused...";
  EXPECT_EQ(counted.count, 0) << "...before a block is asked for";
  TestAlloc control;
  EXPECT_EQ(gtls_ticket_open(&key, 1, 500, 0x0304, wire.data(), wire.size(), &back, &w, &control.a),
      GTLS_ERR_MISMATCH) << "the control: the longest is decrypted and its state refused";
  EXPECT_EQ(control.count, 1);
  EXPECT_EQ(none.live, 0);
  EXPECT_EQ(counted.live, 0);
  EXPECT_EQ(control.live, 0);
}

TEST(Ticket, AnAuthenticStateThatEndsTooSoonOrClaimsTooMuchIsRefusedAtEveryLength) {
  /* Sealed by the real key, so only the decode stands between these and the caller. Every
   * prefix of a good state, and every value of the PSK, ALPN and name lengths. A check
   * that stops a read past the end of the state changes no result (a later check catches
   * it), so tools/controls.sh plants these three under Valgrind. */
  const GTLS_TicketKey key = key_named(1, 100, 1000);

  for (uint32_t suite : {0x1301u, 0x1302u}) {
    const Bytes good = state_of(suite, "h2", "example.test");
    ASSERT_EQ(open_bytes(key, forge(key, good)), GTLS_OK);
    for (size_t n = 0; n < good.size(); n++) {
      ASSERT_EQ(open_bytes(key, forge(key, Bytes(good.begin(), good.begin() + static_cast<long>(n)))),
          GTLS_ERR_MISMATCH) << "the first " << n << " bytes, suite " << suite;
    }
    const size_t hlen = gtls_hash_len(gtls_suite_hash(suite));
    for (unsigned v = 0; v < 256; v++) {
      Bytes b = good;
      b[3] = static_cast<unsigned char>(v);   /* psk_len */
      ASSERT_EQ(open_bytes(key, forge(key, b)), v == hlen ? GTLS_OK : GTLS_ERR_MISMATCH)
          << "psk_len " << v << " suite " << suite;
    }
    /* A PSK of the other hash's length, with the bytes to match, so only its length is wrong. */
    {
      const size_t other = hlen == 32 ? 48 : 32;
      Bytes b = good;
      b[3] = static_cast<unsigned char>(other);
      b.erase(b.begin() + 4, b.begin() + 4 + static_cast<long>(hlen));
      b.insert(b.begin() + 4, other, 0x77);
      EXPECT_EQ(open_bytes(key, forge(key, b)), GTLS_ERR_MISMATCH) << "a PSK that is the other hash's size";
    }
    const size_t alpn_at = 4 + hlen + 4 + 8 + 4;
    for (unsigned v = 0; v < 256; v++) {
      Bytes b = good;
      b[alpn_at] = static_cast<unsigned char>(v);
      ASSERT_EQ(open_bytes(key, forge(key, b)), v == 2 ? GTLS_OK : GTLS_ERR_MISMATCH)
          << "alpn_len " << v << " suite " << suite;
    }
    const size_t sni_at = alpn_at + 1 + 2;
    for (unsigned v = 0; v < 256; v++) {
      Bytes b = good;
      b[sni_at] = static_cast<unsigned char>(v);
      ASSERT_EQ(open_bytes(key, forge(key, b)), v == 12 ? GTLS_OK : GTLS_ERR_MISMATCH)
          << "sni_len " << v << " suite " << suite;
    }
  }
  /* A state of the longest kind whose ALPN length overruns by exactly the one byte its own length needs. */
  {
    Bytes b = state_of(0x1301, "", "");
    b[4 + 32 + 4 + 8 + 4] = 1;   /* one ALPN byte claimed; only the name's length byte follows */
    EXPECT_EQ(open_bytes(key, forge(key, b)), GTLS_ERR_MISMATCH);
  }
}

TEST(Ticket, TheLifetimeCapIsExactInTheStateAndInTheFreshnessCheck) {
  const GTLS_TicketKey key = key_named(1, 100, 1000);
  EXPECT_EQ(open_bytes(key, forge(key, state_of(0x1301, "h2", "example.test", GTLS_TICKET_LIFETIME_MAX))), GTLS_OK)
      << "exactly seven days";
  EXPECT_EQ(open_bytes(key, forge(key, state_of(0x1301, "h2", "example.test", GTLS_TICKET_LIFETIME_MAX + 1))),
      GTLS_ERR_MISMATCH);

  GTLS_TicketPlain p = plain_for(0x1301);
  p.issued = 1000;
  p.age_add = 77;
  p.lifetime = GTLS_TICKET_LIFETIME_MAX;
  EXPECT_TRUE(gtls_ticket_fresh(&p, 1000, p.age_add, 10000)) << "a lifetime of exactly seven days is good";
  EXPECT_TRUE(gtls_ticket_fresh(&p, 1000 + GTLS_TICKET_LIFETIME_MAX - 1,
      p.age_add + (GTLS_TICKET_LIFETIME_MAX - 1) * 1000u, 10000)) << "to the last second";
  EXPECT_FALSE(gtls_ticket_fresh(&p, 1000 + GTLS_TICKET_LIFETIME_MAX,
      p.age_add + GTLS_TICKET_LIFETIME_MAX * 1000u, 10000));
  p.lifetime = GTLS_TICKET_LIFETIME_MAX + 1;
  EXPECT_FALSE(gtls_ticket_fresh(&p, 1000, p.age_add, 10000));
}

TEST(Ticket, ATicketFromTheFutureIsForgivenExactlyTheWindowsWorthAndItsSignMatters) {
  GTLS_TicketPlain p = plain_for(0x1301);
  p.age_add = 5000;
  p.lifetime = 3600;
  const uint32_t most_ms = GTLS_TICKET_AGE_WINDOW_MAX * 1000u;

  /* Issued exactly the largest forgiven distance ahead, the client saying 0 ms. */
  p.issued = 100000 + GTLS_TICKET_AGE_WINDOW_MAX;
  EXPECT_TRUE(gtls_ticket_fresh(&p, 100000, p.age_add, most_ms)) << "exactly 86400 s ahead";
  p.issued = 100000 + GTLS_TICKET_AGE_WINDOW_MAX + 1;
  EXPECT_FALSE(gtls_ticket_fresh(&p, 100000, p.age_add, most_ms)) << "one second more";

  /* A client age that is not zero: the server's age is minus five seconds, the client's is two. */
  p.issued = 100005;
  const uint32_t obf = p.age_add + 2000u;
  EXPECT_TRUE(gtls_ticket_fresh(&p, 100000, obf, 7000)) << "|2000 - (-5000)| = 7000";
  EXPECT_FALSE(gtls_ticket_fresh(&p, 100000, obf, 6999));
  /* Twelve seconds old to the client, five ahead to the server: seventeen apart. Were the
   * server's age taken as plus five, they would be seven apart and this would be good. */
  EXPECT_FALSE(gtls_ticket_fresh(&p, 100000, p.age_add + 12000u, 7000));
  EXPECT_TRUE(gtls_ticket_fresh(&p, 100000, p.age_add + 12000u, 17000));
  EXPECT_FALSE(gtls_ticket_fresh(&p, 100000, p.age_add + 12000u, 16999));
}

TEST(Ticket, TheSealingKeyBeginsExactlyAtItsNotBefore) {
  const GTLS_TicketKey a = key_named(1, 100, 1000);
  const GTLS_TicketKey b = key_named(2, 200, 2000);
  const GTLS_TicketKey both[] = {a, b};
  const GTLS_TicketKey only_b[] = {b};

  EXPECT_EQ(gtls_ticket_sealing_key(both, 2, 199), &both[0]);
  EXPECT_EQ(gtls_ticket_sealing_key(both, 2, 200), &both[1]) << "the second it begins";
  EXPECT_EQ(gtls_ticket_sealing_key(only_b, 1, 199), nullptr);
  EXPECT_EQ(gtls_ticket_sealing_key(only_b, 1, 200), &only_b[0]);
  EXPECT_EQ(gtls_ticket_sealing_key(only_b, 1, 1999), &only_b[0]);
  EXPECT_EQ(gtls_ticket_sealing_key(only_b, 1, 2000), nullptr);
}

TEST(Ticket, TheAdditionalDataBindsTheLabelTheNameAndTheNonce) {
  /* The same state sealed with no additional data does not open. */
  const GTLS_TicketKey keys[] = {key_named(1, 100, 1000)};
  GTLS_TicketPlain p = plain_for(0x1301);
  unsigned char ticket[GTLS_TICKET_MAX];
  size_t n = 0;
  ASSERT_EQ(t_ticket_seal(keys, 1, 500, nonce12(9).data(), &p, ticket, sizeof ticket, &n), GTLS_OK);
  Bytes state(n - 44);
  GTLS_TicketPlain back;
  ASSERT_EQ(gsec_aes_gcm_decrypt(keys[0].key, 32, ticket + 16, 12, nullptr, 0, ticket + 28, state.size(),
                state.data(), ticket + 28 + state.size(), 16), GSEC_ERR_MISMATCH)
      << "the tag covers more than the ciphertext";
  EXPECT_EQ(t_ticket_open(keys, 1, 500, ticket, n, &back), GTLS_OK);
}

TEST(Ticket, AgeAndLifetimeAreMillisecondsThatCannotOverflow) {
  GTLS_TicketPlain p = plain_for(0x1301);
  p.issued = 1000;
  p.lifetime = 100;
  p.age_add = 0xfffffff0u;   /* the obfuscation wraps */
  const uint32_t window = 10000;

  EXPECT_TRUE(gtls_ticket_fresh(&p, 1000, p.age_add, window)) << "age 0";
  EXPECT_TRUE(gtls_ticket_fresh(&p, 1042, p.age_add + 42000u, window)) << "age 42 s, the sum wrapped";
  EXPECT_TRUE(gtls_ticket_fresh(&p, 1042, p.age_add + 42000u + 10000u, window)) << "the edge of the window";
  EXPECT_FALSE(gtls_ticket_fresh(&p, 1042, p.age_add + 42000u + 10001u, window));
  EXPECT_TRUE(gtls_ticket_fresh(&p, 1042, p.age_add + 42000u - 10000u, window));
  EXPECT_FALSE(gtls_ticket_fresh(&p, 1042, p.age_add + 42000u - 10001u, window));
  EXPECT_TRUE(gtls_ticket_fresh(&p, 1099, p.age_add + 99000u, window));
  EXPECT_FALSE(gtls_ticket_fresh(&p, 1100, p.age_add + 100000u, window)) << "expired exactly at its lifetime";
  EXPECT_FALSE(gtls_ticket_fresh(&p, 1000 + 604801, p.age_add, window));
  EXPECT_TRUE(gtls_ticket_fresh(&p, 995, p.age_add, window)) << "a server clock a few seconds behind";
  EXPECT_FALSE(gtls_ticket_fresh(&p, 1000 - 86401 - 1, p.age_add, window)) << "far in the future";

  /* Extremes of the clocks: nothing wraps into acceptance. */
  const int64_t extremes[] = {INT64_MIN, INT64_MIN + 1, -1, 0, 1, INT64_MAX - 1, INT64_MAX};
  for (int64_t issued : extremes) {
    for (int64_t now : extremes) {
      GTLS_TicketPlain q = p;
      q.issued = issued;
      q.lifetime = GTLS_TICKET_LIFETIME_MAX;
      bool fresh = gtls_ticket_fresh(&q, now, q.age_add, window);
      const uint64_t apart = now >= issued ? static_cast<uint64_t>(now) - static_cast<uint64_t>(issued)
                                           : static_cast<uint64_t>(issued) - static_cast<uint64_t>(now);
      /* The client says 0 ms; the server's own age is the clocks' difference. */
      EXPECT_EQ(fresh, apart <= 10) << issued << " " << now;
    }
  }
  p.lifetime = GTLS_TICKET_LIFETIME_MAX + 1;
  EXPECT_FALSE(gtls_ticket_fresh(&p, 1000, p.age_add, window)) << "a lifetime above seven days is not one";
  p.lifetime = 100;
  EXPECT_TRUE(gtls_ticket_fresh(&p, 1000, p.age_add, 0)) << "a zero window accepts an exact age";
  EXPECT_FALSE(gtls_ticket_fresh(&p, 1000, p.age_add + 1u, 0));
}

/* --------------------------------------------------------------- the blob */

namespace {

GTLS_Session * make_session(size_t ticket_len = 130, uint32_t suite = 0x1302) {
  GTLS_Session * s = gtls_session_alloc(gtls_allocator_default(), ticket_len);
  s->version = 0x0304;
  s->suite = suite;
  s->psk_len = gtls_hash_len(gtls_suite_hash(suite));
  for (size_t i = 0; i < s->psk_len; i++) {
    s->psk[i] = static_cast<unsigned char>(0x30 + i);
  }
  for (size_t i = 0; i < ticket_len; i++) {
    s->ticket[i] = static_cast<unsigned char>(i * 5 + 1);
  }
  s->lifetime = 7200;
  s->age_add = 0xa1b2c3d4u;
  s->max_early_data = 16384;
  s->received = 1700000123;
  std::memcpy(s->host, "www.example.test", 16);
  s->host_len = 16;
  std::memcpy(s->alpn, "h2", 2);
  s->alpn_len = 2;
  return s;
}

/** @p s with a revocation: a bound and @p n identifiers, each with a serial of @p serial_len octets. */
GTLS_Session * with_ids(GTLS_Session * s, size_t n, unsigned serial_len = 20) {
  s->rev = 1;
  s->rev_bound = 1700003600;
  s->rev_id_count = n;
  for (size_t i = 0; i < n; i++) {
    unsigned char * id = reinterpret_cast<unsigned char *>(&s->rev_ids[i]);
    for (size_t k = 0; k < GTLS_REV_ID_LEN - 1; k++) {
      id[k] = static_cast<unsigned char>(i * 31 + k + 1);
    }
    std::memset(s->rev_ids[i].serial + serial_len, 0, sizeof s->rev_ids[i].serial - serial_len);
    s->rev_ids[i].serial_len = static_cast<unsigned char>(serial_len);
  }
  return s;
}

Bytes blob_of(const GTLS_Session * s) {
  size_t n = 0;
  EXPECT_EQ(gtls_session_serialize(s, nullptr, 0, &n), GTLS_ERR_LIMIT);
  Bytes b(n);
  size_t m = 0;
  EXPECT_EQ(gtls_session_serialize(s, b.data(), b.size(), &m), GTLS_OK);
  EXPECT_EQ(m, n);
  return b;
}

}  // namespace

TEST(SessionBlob, ARoundTripKeepsEveryField) {
  for (uint32_t suite : {0x1301u, 0x1302u, 0x1303u}) {
    GTLS_Session * s = make_session(130, suite);
    const Bytes b = blob_of(s);
    GTLS_Session * back = nullptr;

    ASSERT_EQ(gtls_session_parse(nullptr, nullptr, b.data(), b.size(), &back), GTLS_OK);
    EXPECT_EQ(back->suite, s->suite);
    EXPECT_EQ(Bytes(back->psk, back->psk + back->psk_len), Bytes(s->psk, s->psk + s->psk_len));
    EXPECT_EQ(Bytes(back->ticket, back->ticket + back->ticket_len), Bytes(s->ticket, s->ticket + s->ticket_len));
    EXPECT_EQ(back->lifetime, s->lifetime);
    EXPECT_EQ(back->age_add, s->age_add);
    EXPECT_EQ(back->max_early_data, s->max_early_data);
    EXPECT_EQ(back->received, s->received);
    EXPECT_EQ(Bytes(back->host, back->host + back->host_len), Bytes(s->host, s->host + s->host_len));
    EXPECT_EQ(Bytes(back->alpn, back->alpn + back->alpn_len), Bytes(s->alpn, s->alpn + s->alpn_len));
    EXPECT_EQ(back->server_not_after, INT64_MAX) << "a session made by hand knows no notAfter";
    EXPECT_EQ(back->rev, 0);
    EXPECT_EQ(back->rev_id_count, 0u);
    EXPECT_EQ(blob_of(back), b) << "and it serialises to the same bytes";
    GTLS_SessionInfo info;
    ASSERT_EQ(gtls_session_info(back, &info), GTLS_OK);
    EXPECT_EQ(info.expires, 1700000123 + 7200);
    gtls_session_free(back);
    gtls_session_free(s);
  }
  /* The server's path: its notAfter, the revocation fingerprint, the bound
   * and every identifier, from one to the most a path has. */
  for (size_t n : {static_cast<size_t>(1), static_cast<size_t>(GTLS_REV_IDS_MAX)}) {
    GTLS_Session * s = with_ids(make_session(130, 0x1301), n, n == 1 ? 1u : 20u);
    s->server_not_after = 1700086400;
    std::memset(s->rev_fp, 0xa5, sizeof s->rev_fp);
    const Bytes b = blob_of(s);
    GTLS_Session * back = nullptr;
    ASSERT_EQ(gtls_session_parse(nullptr, nullptr, b.data(), b.size(), &back), GTLS_OK);
    EXPECT_EQ(back->server_not_after, 1700086400);
    EXPECT_EQ(Bytes(back->rev_fp, back->rev_fp + 32), Bytes(32, 0xa5));
    EXPECT_EQ(back->rev, 1);
    EXPECT_EQ(back->rev_bound, 1700003600);
    ASSERT_EQ(back->rev_id_count, n);
    EXPECT_EQ(std::memcmp(back->rev_ids, s->rev_ids, n * GTLS_REV_ID_LEN), 0);
    EXPECT_EQ(blob_of(back), b);
    GTLS_Session * copy = gtls_session_copy(gtls_allocator_default(), back);
    ASSERT_NE(copy, nullptr);
    EXPECT_EQ(blob_of(copy), b) << "a copy keeps them too";
    gtls_session_free(copy);
    gtls_session_free(back);
    gtls_session_free(s);
  }
}

TEST(SessionBlob, AnyByteChangedAnyTruncationAndAnyExtensionIsRefused) {
  GTLS_Session * s = make_session();
  const Bytes b = blob_of(s);
  GTLS_Session * out = nullptr;

  for (size_t i = 0; i < b.size(); i++) {
    for (int bit = 0; bit < 8; bit++) {
      Bytes bad = b;
      bad[i] ^= static_cast<unsigned char>(1u << bit);
      GTLS_Result r = gtls_session_parse(nullptr, nullptr, bad.data(), bad.size(), &out);
      ASSERT_NE(r, GTLS_OK) << i << ":" << bit;
      ASSERT_EQ(out, nullptr);
    }
  }
  for (size_t cut = 0; cut < b.size(); cut++) {
    ASSERT_NE(gtls_session_parse(nullptr, nullptr, b.data(), cut, &out), GTLS_OK) << cut;
  }
  Bytes longer = b;
  longer.push_back(0);
  EXPECT_NE(gtls_session_parse(nullptr, nullptr, longer.data(), longer.size(), &out), GTLS_OK);
  Bytes doubled = b;
  doubled.insert(doubled.end(), b.begin(), b.end());
  EXPECT_NE(gtls_session_parse(nullptr, nullptr, doubled.data(), doubled.size(), &out), GTLS_OK);
  Bytes version = b;
  version[0] = 5;
  EXPECT_EQ(gtls_session_parse(nullptr, nullptr, version.data(), version.size(), &out), GTLS_ERR_UNSUPPORTED)
      << "a blob version this library never wrote";
  version[0] = 3;
  EXPECT_EQ(gtls_session_parse(nullptr, nullptr, version.data(), version.size(), &out), GTLS_ERR_UNSUPPORTED)
      << "the layout before a session recorded the server's path is a version this library no longer reads";
  version[0] = 2;
  EXPECT_EQ(gtls_session_parse(nullptr, nullptr, version.data(), version.size(), &out), GTLS_ERR_UNSUPPORTED)
      << "the layout before a session recorded the client's identity is a version this library no longer reads";
  version[0] = 1;
  EXPECT_EQ(gtls_session_parse(nullptr, nullptr, version.data(), version.size(), &out), GTLS_ERR_UNSUPPORTED)
      << "the layout before TLS 1.2 sessions is a version this library no longer reads";
  EXPECT_EQ(gtls_session_parse(nullptr, nullptr, nullptr, 5, &out), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_session_parse(nullptr, nullptr, b.data(), b.size(), nullptr), GTLS_ERR_INVALID);
  gtls_session_free(s);
}

TEST(SessionBlob, AValidDigestOverAnImpossibleSessionIsStillRefused) {
  /* Whoever can write the blob can write the digest; the fields are checked on their own. */
  GTLS_Session * s = make_session();
  Bytes b = blob_of(s);
  auto resign = [](Bytes & x) {
    ASSERT_EQ(gsec_sha256(x.data(), x.size() - 32, x.data() + x.size() - 32), GSEC_OK);
  };
  GTLS_Session * out = nullptr;

  Bytes bad = b;
  bad[3] = 0x99;   /* a suite that is none */
  resign(bad);
  EXPECT_EQ(gtls_session_parse(nullptr, nullptr, bad.data(), bad.size(), &out), GTLS_ERR_CORRUPT);
  bad = b;
  bad[2] = 0x03;   /* a 1.3 session that says it is 1.2 */
  resign(bad);
  EXPECT_EQ(gtls_session_parse(nullptr, nullptr, bad.data(), bad.size(), &out), GTLS_ERR_CORRUPT);
  bad = b;
  bad[2] = 0x02;   /* a protocol version that is neither */
  resign(bad);
  EXPECT_EQ(gtls_session_parse(nullptr, nullptr, bad.data(), bad.size(), &out), GTLS_ERR_CORRUPT);
  bad = b;
  bad[25] = 1;     /* a 1.3 session with the EMS flag */
  resign(bad);
  EXPECT_EQ(gtls_session_parse(nullptr, nullptr, bad.data(), bad.size(), &out), GTLS_ERR_CORRUPT);
  bad = b;
  bad[5] = 0xff;   /* a lifetime above seven days */
  resign(bad);
  EXPECT_EQ(gtls_session_parse(nullptr, nullptr, bad.data(), bad.size(), &out), GTLS_ERR_CORRUPT);
  s->host_len = 0;   /* a session for nobody */
  bad = blob_of(s);
  EXPECT_EQ(gtls_session_parse(nullptr, nullptr, bad.data(), bad.size(), &out), GTLS_ERR_CORRUPT);
  s->host_len = 16;
  s->psk_len = 31;   /* a PSK the wrong size for its hash */
  bad = blob_of(s);
  EXPECT_EQ(gtls_session_parse(nullptr, nullptr, bad.data(), bad.size(), &out), GTLS_ERR_CORRUPT);
  gtls_session_free(s);
}

TEST(SessionBlob, TheIdentityAndTheLengthsAreCheckedUnderAValidDigest) {
  /* The identity is a flag byte and a certificate digest, just ahead of the
   * blob's own digest: the flag is 0 or 1, and a session whose client was
   * not authenticated has no certificate, so its digest is zero. A name
   * length that runs past the blob is refused before anything is read past
   * it. Each is re-digested, so only the field is wrong. */
  GTLS_Session * s = make_session(16);
  const Bytes b = blob_of(s);
  auto resign = [](Bytes & x) {
    ASSERT_EQ(gsec_sha256(x.data(), x.size() - 32, x.data() + x.size() - 32), GSEC_OK);
  };
  const size_t flag = b.size() - 32 - 50 - 33;   /* the identity, then the server's path (no revocation) */
  ASSERT_EQ(b[flag], 0u) << "the session is not an authenticated one";
  GTLS_Session * out = nullptr;
  struct Case {
    const char * what;
    std::function<void(Bytes &)> edit;
    GTLS_Result result;
  };
  const std::vector<Case> cases = {
      {"as written", [](Bytes &) {}, GTLS_OK},
      {"authenticated, with any digest", [flag](Bytes & x) { x[flag] = 1; x[flag + 5] = 0x77; }, GTLS_OK},
      {"a flag of 2", [flag](Bytes & x) { x[flag] = 2; }, GTLS_ERR_CORRUPT},
      {"not authenticated, with a digest", [flag](Bytes & x) { x[flag + 32] = 1; }, GTLS_ERR_CORRUPT},
      {"a name length past the blob", [](Bytes & x) { x[26] = 0xff; }, GTLS_ERR_CORRUPT},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    Bytes x = b;
    k.edit(x);
    resign(x);
    out = nullptr;
    EXPECT_EQ(gtls_session_parse(nullptr, nullptr, x.data(), x.size(), &out), k.result);
    if (k.result == GTLS_OK) {
      ASSERT_NE(out, nullptr);
      EXPECT_EQ(out->client_auth, x[flag]);
      gtls_session_free(out);
    } else {
      EXPECT_EQ(out, nullptr);
    }
  }
  gtls_session_free(s);
}

namespace {

/** @p body with its SHA-256 appended, in a buffer of exactly that size (for a memory checker). */
Bytes signed_blob(const Bytes & body) {
  Bytes b = body;
  b.resize(body.size() + 32);
  EXPECT_EQ(gsec_sha256(body.data(), body.size(), b.data() + body.size()), GSEC_OK);
  return b;
}

GTLS_Result parse_exact(const Bytes & blob, const GTLS_Limits * l = nullptr, GTLS_Session ** keep = nullptr) {
  std::unique_ptr<unsigned char[]> copy(new unsigned char[blob.size() == 0 ? 1 : blob.size()]);
  if (!blob.empty()) {
    std::memcpy(copy.get(), blob.data(), blob.size());
  }
  GTLS_Session * out = nullptr;
  GTLS_Result r = gtls_session_parse(nullptr, l, copy.get(), blob.size(), &out);
  if (r == GTLS_OK) {
    EXPECT_NE(out, nullptr);
    if (keep != nullptr) {
      *keep = out;
    } else {
      gtls_session_free(out);
    }
  } else {
    EXPECT_EQ(out, nullptr) << "nothing is returned on a refusal";
  }
  return r;
}

}  // namespace

/* The revocation block under a valid digest: a flag of 0 or 1, no bound and
 * no identifiers without one, 1 to GTLS_REV_IDS_MAX identifiers with one,
 * and each identifier's serial 1 to 20 octets. */
TEST(SessionBlob, TheRevocationIsCheckedUnderAValidDigest) {
  auto parse = [](GTLS_Session * s) {
    GTLS_Session * out = nullptr;
    const Bytes b = blob_of(s);
    GTLS_Result r = gtls_session_parse(nullptr, nullptr, b.data(), b.size(), &out);
    gtls_session_free(out);
    gtls_session_free(s);
    return r;
  };
  EXPECT_EQ(parse(with_ids(make_session(), 2)), GTLS_OK);
  EXPECT_EQ(parse(with_ids(make_session(), 2, 1)), GTLS_OK);
  EXPECT_EQ(parse(with_ids(make_session(), 2, 0)), GTLS_ERR_CORRUPT) << "a serial of no octets";
  {
    GTLS_Session * s = with_ids(make_session(), 2);
    s->rev_ids[1].serial_len = 21;
    EXPECT_EQ(parse(s), GTLS_ERR_CORRUPT) << "a serial longer than an identifier holds";
  }
  /* A revocation with no identifiers is written without one (and so parses as none). */
  {
    GTLS_Session * s = with_ids(make_session(), 0);
    GTLS_Session * out = nullptr;
    const Bytes b = blob_of(s);
    ASSERT_EQ(gtls_session_parse(nullptr, nullptr, b.data(), b.size(), &out), GTLS_OK);
    EXPECT_EQ(out->rev, 0);
    gtls_session_free(out);
    gtls_session_free(s);
  }
  /* Field by field, each re-digested. */
  GTLS_Session * s = with_ids(make_session(16), 1);
  const Bytes good = blob_of(s);
  const size_t rev_at = good.size() - 32 - GTLS_REV_ID_LEN - 50;
  const size_t flag = rev_at + 8 + 32;
  struct Case {
    const char * what;
    std::function<void(Bytes &)> edit;
    GTLS_Result result;
  };
  const std::vector<Case> cases = {
      {"as written", [](Bytes &) {}, GTLS_OK},
      {"any notAfter", [rev_at](Bytes & x) { x[rev_at] ^= 0x40; }, GTLS_OK},
      {"any fingerprint", [rev_at](Bytes & x) { x[rev_at + 8] ^= 1; }, GTLS_OK},
      {"a flag of 2", [flag](Bytes & x) { x[flag] = 2; }, GTLS_ERR_CORRUPT},
      {"no revocation, an identifier", [flag](Bytes & x) { x[flag] = 0; x[flag + 1] = 0; x[flag + 2] = 0; x[flag + 3] = 0; x[flag + 4] = 0; x[flag + 5] = 0; x[flag + 6] = 0; x[flag + 7] = 0; x[flag + 8] = 0; }, GTLS_ERR_CORRUPT},
      {"a count past the blob", [flag](Bytes & x) { x[flag + 9] = 2; }, GTLS_ERR_CORRUPT},
      {"a count of none", [flag](Bytes & x) { x[flag + 9] = 0; }, GTLS_ERR_CORRUPT},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.what);
    Bytes x(good.begin(), good.end() - 32);
    k.edit(x);
    EXPECT_EQ(parse_exact(signed_blob(x)), k.result);
  }
  /* No revocation and a bound: refused. */
  {
    GTLS_Session * none = make_session(16);
    Bytes x = blob_of(none);
    x.resize(x.size() - 32);
    x[x.size() - 2] = 1;   /* the bound's last octet */
    EXPECT_EQ(parse_exact(signed_blob(x)), GTLS_ERR_CORRUPT);
    x[x.size() - 2] = 0;
    EXPECT_EQ(parse_exact(signed_blob(x)), GTLS_OK) << "the control";
    gtls_session_free(none);
  }
  /* The most identifiers a path has, and one more (each written as the writer would). */
  {
    GTLS_Session * most = with_ids(make_session(16), GTLS_REV_IDS_MAX);
    Bytes x = blob_of(most);
    x.resize(x.size() - 32);
    EXPECT_EQ(parse_exact(signed_blob(x)), GTLS_OK);
    const size_t count_at = x.size() - GTLS_REV_IDS_MAX * GTLS_REV_ID_LEN - 1;
    ASSERT_EQ(x[count_at], GTLS_REV_IDS_MAX);
    x[count_at] = GTLS_REV_IDS_MAX + 1;
    Bytes extra(x.end() - GTLS_REV_ID_LEN, x.end());
    x.insert(x.end(), extra.begin(), extra.end());
    EXPECT_EQ(parse_exact(signed_blob(x)), GTLS_ERR_CORRUPT);
    gtls_session_free(most);
  }
  gtls_session_free(s);
}

TEST(SessionBlob, EveryPrefixOfAGoodBlobWithAValidDigestIsRefused) {
  /* The digest is whatever the writer says it is; the structure has to stand on its own. */
  GTLS_Session * s = make_session(130, 0x1302);
  const Bytes good = blob_of(s);
  const Bytes body(good.begin(), good.end() - 32);

  ASSERT_EQ(parse_exact(good), GTLS_OK);
  for (size_t n = 0; n < body.size(); n++) {
    const GTLS_Result r = parse_exact(signed_blob(Bytes(body.begin(), body.begin() + static_cast<long>(n))));
    ASSERT_NE(r, GTLS_OK) << "the first " << n << " bytes";
  }
  /* And the blob itself cut at every length, in a buffer of exactly that length. */
  for (size_t n = 0; n < good.size(); n++) {
    ASSERT_NE(parse_exact(Bytes(good.begin(), good.begin() + static_cast<long>(n))), GTLS_OK) << n;
  }
  /* Nor does anything follow the last field: every field reads where it did,
   * so only the length as a whole can refuse these. */
  for (size_t extra : {static_cast<size_t>(1), static_cast<size_t>(GTLS_REV_ID_LEN), static_cast<size_t>(1000)}) {
    Bytes longer = body;
    longer.resize(body.size() + extra, 0);
    EXPECT_EQ(parse_exact(signed_blob(longer)), GTLS_ERR_CORRUPT) << extra << " bytes more";
  }
  gtls_session_free(s);
}

TEST(SessionBlob, EachLengthAndEachFieldIsCheckedOnItsOwnUnderAValidDigest) {
  GTLS_Session * s = make_session(130, 0x1302);   /* host 16, ALPN 2, PSK 48 */
  const Bytes good = blob_of(s);
  const Bytes body(good.begin(), good.end() - 32);
  const size_t host_at = 26;   // the fixed prefix: version, protocol version, suite, three u32, received, ems
  const size_t alpn_at = host_at + 1 + 16;
  const size_t psk_at = alpn_at + 1 + 2;
  const size_t sid_at = psk_at + 1 + 48;
  const size_t ticket_at = sid_at + 1;

  /* The four one-byte lengths, over their whole range. */
  for (unsigned v = 0; v < 256; v++) {
    for (size_t at : {host_at, alpn_at, psk_at, sid_at}) {
      Bytes b = body;
      b[at] = static_cast<unsigned char>(v);
      const bool same = (at == host_at && v == 16) || (at == alpn_at && v == 2) || (at == psk_at && v == 48) ||
          (at == sid_at && v == 0);
      EXPECT_EQ(parse_exact(signed_blob(b)) == GTLS_OK, same) << "length byte at " << at << " = " << v;
    }
  }
  /* The ticket's length, by the whole 16 bits it has: only the true one parses. */
  for (unsigned v : {0u, 1u, 129u, 131u, 255u, 256u, 65535u}) {
    Bytes b = body;
    b[ticket_at] = static_cast<unsigned char>(v >> 8);
    b[ticket_at + 1] = static_cast<unsigned char>(v);
    EXPECT_NE(parse_exact(signed_blob(b)), GTLS_OK) << v;
  }
  /* No ticket at all: a blob that would otherwise be good. */
  {
    GTLS_Session * none = make_session(0, 0x1302);
    EXPECT_EQ(parse_exact(blob_of(none)), GTLS_ERR_CORRUPT) << "a session with no ticket offers nothing";
    gtls_session_free(none);
  }
  /* No host: the session is for nobody. */
  {
    GTLS_Session * nobody = make_session(130, 0x1302);
    nobody->host_len = 0;
    EXPECT_EQ(parse_exact(blob_of(nobody)), GTLS_ERR_CORRUPT);
    gtls_session_free(nobody);
  }
  /* A suite that is none, with the PSK length that "none" has: only the suite is wrong. */
  {
    GTLS_Session * odd = make_session(130, 0x1302);
    odd->suite = 0x1234;
    odd->psk_len = 0;
    EXPECT_EQ(parse_exact(blob_of(odd)), GTLS_ERR_CORRUPT) << "an unknown suite with an empty PSK";
    odd->psk_len = 32;
    EXPECT_EQ(parse_exact(blob_of(odd)), GTLS_ERR_CORRUPT);
    gtls_session_free(odd);
  }
  /* The suite and the PSK each of the right size for the other's hash. */
  {
    GTLS_Session * mixed = make_session(130, 0x1301);
    mixed->psk_len = 48;
    EXPECT_EQ(parse_exact(blob_of(mixed)), GTLS_ERR_CORRUPT);
    gtls_session_free(mixed);
  }
  /* The lifetime: the seven days exactly, and one second more. */
  {
    GTLS_Session * edge = make_session();
    edge->lifetime = GTLS_TICKET_LIFETIME_MAX;
    EXPECT_EQ(parse_exact(blob_of(edge)), GTLS_OK);
    edge->lifetime = GTLS_TICKET_LIFETIME_MAX + 1;
    EXPECT_EQ(parse_exact(blob_of(edge)), GTLS_ERR_CORRUPT);
    gtls_session_free(edge);
  }
  gtls_session_free(s);
}

TEST(SessionBlob, TheLargestBlobALimitAllowsParsesAndOneByteMoreIsALimit) {
  GTLS_Limits l;
  gtls_limits_default(&l);
  l.max_ticket_bytes = 300;

  GTLS_Session * s = with_ids(make_session(300, 0x1302), GTLS_REV_IDS_MAX);
  s->host_len = 255;
  std::memset(s->host, 'h', 255);
  s->alpn_len = 255;
  std::memset(s->alpn, 'a', 255);
  const Bytes biggest = blob_of(s);
  EXPECT_EQ(parse_exact(biggest, &l), GTLS_OK) << "exactly the largest";
  Bytes more = biggest;
  more.push_back(0);
  EXPECT_EQ(parse_exact(more, &l), GTLS_ERR_LIMIT) << "one byte over";
  Bytes much = biggest;
  much.insert(much.end(), 100, 0);
  EXPECT_EQ(parse_exact(much, &l), GTLS_ERR_LIMIT);
  gtls_session_free(s);

  /* A shorter blob, just under: not a limit. */
  GTLS_Session * t = with_ids(make_session(299, 0x1302), GTLS_REV_IDS_MAX);
  t->host_len = 255;
  std::memset(t->host, 'h', 255);
  t->alpn_len = 255;
  std::memset(t->alpn, 'a', 255);
  EXPECT_EQ(parse_exact(blob_of(t), &l), GTLS_OK);
  gtls_session_free(t);
  GTLS_Session * u = make_session(301, 0x1302);
  EXPECT_EQ(parse_exact(blob_of(u), &l), GTLS_ERR_LIMIT) << "a ticket one byte over its limit";
  gtls_session_free(u);
}

TEST(SessionBlob, ATimeThatCannotHaveALifetimeAddedIsRefusedAndExpiresSaturates) {
  GTLS_Session * s = make_session();
  s->lifetime = 7200;

  s->received = INT64_MAX - 7200;
  GTLS_Session * back = nullptr;
  ASSERT_EQ(parse_exact(blob_of(s), nullptr, &back), GTLS_OK) << "the last received time that fits";
  GTLS_SessionInfo info;
  ASSERT_EQ(gtls_session_info(back, &info), GTLS_OK);
  EXPECT_EQ(info.expires, INT64_MAX);
  gtls_session_free(back);
  s->received = INT64_MAX - 7199;
  EXPECT_EQ(parse_exact(blob_of(s)), GTLS_ERR_CORRUPT) << "one second later, the sum would overflow";
  s->received = INT64_MAX;
  EXPECT_EQ(parse_exact(blob_of(s)), GTLS_ERR_CORRUPT);
  s->lifetime = 0;
  EXPECT_EQ(parse_exact(blob_of(s)), GTLS_OK) << "a lifetime of nothing adds nothing";
  s->received = INT64_MIN;
  s->lifetime = GTLS_TICKET_LIFETIME_MAX;
  ASSERT_EQ(parse_exact(blob_of(s), nullptr, &back), GTLS_OK) << "a time before the epoch is a time";
  ASSERT_EQ(gtls_session_info(back, &info), GTLS_OK);
  EXPECT_EQ(info.expires, INT64_MIN + static_cast<int64_t>(GTLS_TICKET_LIFETIME_MAX));
  gtls_session_free(back);

  /* A session built by hand can hold what a parse would refuse; asking about it must not overflow. */
  s->received = INT64_MAX;
  s->lifetime = 7200;
  ASSERT_EQ(gtls_session_info(s, &info), GTLS_OK);
  EXPECT_EQ(info.expires, INT64_MAX) << "saturated, not wrapped";
  s->received = INT64_MAX - 7200;
  ASSERT_EQ(gtls_session_info(s, &info), GTLS_OK);
  EXPECT_EQ(info.expires, INT64_MAX);
  s->received = INT64_MAX - 7201;
  ASSERT_EQ(gtls_session_info(s, &info), GTLS_OK);
  EXPECT_EQ(info.expires, INT64_MAX - 1);
  gtls_session_free(s);
}

TEST(SessionBlob, TheLimitOnATicketIsHonouredBeforeAnythingIsAllocated) {
  GTLS_Session * s = make_session(200);
  const Bytes b = blob_of(s);
  GTLS_Limits l;
  gtls_limits_default(&l);
  GTLS_Session * out = nullptr;

  l.max_ticket_bytes = 200;
  ASSERT_EQ(gtls_session_parse(nullptr, &l, b.data(), b.size(), &out), GTLS_OK);
  gtls_session_free(out);
  l.max_ticket_bytes = 199;
  EXPECT_EQ(gtls_session_parse(nullptr, &l, b.data(), b.size(), &out), GTLS_ERR_LIMIT);
  /* A blob far larger than any limit allows is refused by its length alone. */
  Bytes huge(200000, 7);
  huge[0] = 4;  /* the current version, so that the length is what refuses it */
  l.max_ticket_bytes = 16384;
  EXPECT_EQ(gtls_session_parse(nullptr, &l, huge.data(), huge.size(), &out), GTLS_ERR_LIMIT);
  gtls_session_free(s);
}

TEST(SessionBlob, SerialisingNeedsRoomAndSaysHowMuch) {
  GTLS_Session * s = make_session();
  size_t need = 0;

  EXPECT_EQ(gtls_session_serialize(s, nullptr, 0, &need), GTLS_ERR_LIMIT);
  Bytes small(need - 1, 0xee);
  size_t n = 0;
  EXPECT_EQ(gtls_session_serialize(s, small.data(), small.size(), &n), GTLS_ERR_LIMIT);
  EXPECT_EQ(n, need);
  EXPECT_EQ(small, Bytes(need - 1, 0xee)) << "nothing was written";
  EXPECT_EQ(gtls_session_serialize(nullptr, small.data(), small.size(), &n), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_session_serialize(s, small.data(), small.size(), nullptr), GTLS_ERR_INVALID);
  gtls_session_free(s);
}

TEST(SessionBlob, AFreedSessionIsWipedAndNullIsAllowed) {
  GTLS_Session * s = make_session();
  unsigned char * ticket = s->ticket;
  gtls_session_free(nullptr);
  gtls_session_free(s);
  (void)ticket;   /* the memory is gone; the wipe is observed with a counting allocator in test_wipe */
  SUCCEED();
}

/* ------------------------------------------------------- TLS 1.2 tickets */

namespace {

const uint32_t kSuites12[] = {0xc02bu, 0xc02cu, 0xc02fu, 0xc030u, 0xcca8u, 0xcca9u};

GTLS_TicketPlain plain12_for(uint32_t suite) {
  GTLS_TicketPlain p;
  std::memset(&p, 0, sizeof p);
  p.version = 0x0303;
  p.suite = suite;
  for (size_t i = 0; i < sizeof p.master; i++) {
    p.master[i] = static_cast<unsigned char>(0x90 + i);
  }
  p.ems = 1;
  p.issued = 1700000000;
  p.lifetime = 3600;
  std::memcpy(p.alpn, "h2", 2);
  p.alpn_len = 2;
  std::memcpy(p.sni, "example.test", 12);
  p.sni_len = 12;
  return p;
}

/** The 1.2 state the sealer writes. */
Bytes state12_of(uint32_t suite, const std::string & alpn, const std::string & sni,
    uint32_t lifetime = 3600, unsigned ems = 1) {
  Bytes b = {3, 0x03, 0x03, static_cast<unsigned char>(suite >> 8), static_cast<unsigned char>(suite)};
  for (size_t i = 0; i < 48; i++) {
    b.push_back(static_cast<unsigned char>(0x60 + i));
  }
  b.push_back(static_cast<unsigned char>(ems));
  for (int i = 0; i < 8; i++) b.push_back(i < 4 ? 0 : static_cast<unsigned char>(0x20 + i)); /* issued */
  for (int i = 3; i >= 0; i--) b.push_back(static_cast<unsigned char>(lifetime >> (8 * i)));
  b.push_back(static_cast<unsigned char>(alpn.size()));
  b.insert(b.end(), alpn.begin(), alpn.end());
  b.push_back(static_cast<unsigned char>(sni.size()));
  b.insert(b.end(), sni.begin(), sni.end());
  return b;
}

GTLS_Result open12_bytes(const GTLS_TicketKey & key, const Bytes & ticket, uint16_t version = 0x0303) {
  GTLS_TicketPlain back;
  std::unique_ptr<unsigned char[]> copy(new unsigned char[ticket.size() == 0 ? 1 : ticket.size()]);
  if (!ticket.empty()) {
    std::memcpy(copy.get(), ticket.data(), ticket.size());
  }
  GTLS_Result r = t_ticket_open(&key, 1, 500, copy.get(), ticket.size(), &back, version);
  if (r == GTLS_OK) {
    gtls_ticket_plain_release(gtls_allocator_default(), &back);
  }
  return r;
}

}  // namespace

TEST(Ticket12, EverySuitesStateComesBackExactlyAndOnlyAsTls12) {
  const GTLS_TicketKey keys[] = {key_named(1, 100, 1000)};
  for (uint32_t suite : kSuites12) {
    for (int ems : {0, 1}) {
      GTLS_TicketPlain p = plain12_for(suite);
      p.ems = ems;
      unsigned char ticket[GTLS_TICKET_MAX];
      size_t n = 0;
      GTLS_TicketPlain back;

      ASSERT_EQ(t_ticket_seal(keys, 1, 500, nonce12(9).data(), &p, ticket, sizeof ticket, &n), GTLS_OK);
      EXPECT_EQ(n, 16u + 12u + (1u + 2u + 2u + 48u + 1u + 8u + 4u + 1u + 2u + 1u + 12u) + 16u);
      ASSERT_EQ(t_ticket_open(keys, 1, 500, ticket, n, &back, 0x0303), GTLS_OK);
      EXPECT_EQ(back.version, 0x0303);
      EXPECT_EQ(back.suite, suite);
      EXPECT_EQ(Bytes(back.master, back.master + 48), Bytes(p.master, p.master + 48));
      EXPECT_EQ(back.ems, ems);
      EXPECT_EQ(back.psk_len, 0u);
      EXPECT_EQ(back.age_add, 0u);
      EXPECT_EQ(back.max_early_data, 0u);
      EXPECT_EQ(back.issued, p.issued);
      EXPECT_EQ(back.lifetime, p.lifetime);
      EXPECT_EQ(Bytes(back.alpn, back.alpn + back.alpn_len), Bytes(p.alpn, p.alpn + p.alpn_len));
      EXPECT_EQ(Bytes(back.sni, back.sni + back.sni_len), Bytes(p.sni, p.sni + p.sni_len));
      EXPECT_TRUE(std::search(ticket, ticket + n, p.master, p.master + 8) == ticket + n)
          << "nothing of the master secret is visible";
      /* Never opened where a 1.3 PSK is expected, or as any other version. */
      EXPECT_EQ(t_ticket_open(keys, 1, 500, ticket, n, &back, 0x0304), GTLS_ERR_MISMATCH);
      EXPECT_EQ(t_ticket_open(keys, 1, 500, ticket, n, &back, 0x0302), GTLS_ERR_MISMATCH);
      EXPECT_EQ(t_ticket_open(keys, 1, 500, ticket, n, &back, 0), GTLS_ERR_MISMATCH);
    }
  }
  /* And a 1.3 ticket is never opened where a 1.2 one is expected. */
  GTLS_TicketPlain p13 = plain_for(0x1301);
  unsigned char ticket[GTLS_TICKET_MAX];
  size_t n = 0;
  GTLS_TicketPlain back;
  ASSERT_EQ(t_ticket_seal(keys, 1, 500, nonce12(9).data(), &p13, ticket, sizeof ticket, &n), GTLS_OK);
  EXPECT_EQ(t_ticket_open(keys, 1, 500, ticket, n, &back, 0x0303), GTLS_ERR_MISMATCH);
  EXPECT_EQ(t_ticket_open(keys, 1, 500, ticket, n, &back, 0x0304), GTLS_OK);
  p13.max_early_data = 100;
  ASSERT_EQ(t_ticket_seal(keys, 1, 500, nonce12(9).data(), &p13, ticket, sizeof ticket, &n), GTLS_OK);
  EXPECT_EQ(t_ticket_open(keys, 1, 500, ticket, n, &back, 0x0303), GTLS_ERR_MISMATCH) << "nor a version 2 state";
}

TEST(Ticket12, SealingRefusesA12StateItCannotEncode) {
  const GTLS_TicketKey key = key_named(1, 100, 1000);
  unsigned char ticket[GTLS_TICKET_MAX];
  size_t n = 0;
  GTLS_TicketPlain p = plain12_for(0xc02f);
  ASSERT_EQ(t_ticket_seal(&key, 1, 500, nonce12(1).data(), &p, ticket, sizeof ticket, &n), GTLS_OK);
  p.suite = 0x1301;
  EXPECT_EQ(t_ticket_seal(&key, 1, 500, nonce12(1).data(), &p, ticket, sizeof ticket, &n), GTLS_ERR_INVALID)
      << "a 1.3 suite in a 1.2 state";
  p = plain12_for(0xc02f);
  p.ems = 2;
  EXPECT_EQ(t_ticket_seal(&key, 1, 500, nonce12(1).data(), &p, ticket, sizeof ticket, &n), GTLS_ERR_INVALID);
  p = plain12_for(0xc02f);
  p.version = 0x0302;
  EXPECT_EQ(t_ticket_seal(&key, 1, 500, nonce12(1).data(), &p, ticket, sizeof ticket, &n), GTLS_ERR_INVALID);
  p.version = 0;
  EXPECT_EQ(t_ticket_seal(&key, 1, 500, nonce12(1).data(), &p, ticket, sizeof ticket, &n), GTLS_ERR_INVALID);
  GTLS_TicketPlain r = plain_for(0x1301);
  r.version = 0;
  EXPECT_EQ(t_ticket_seal(&key, 1, 500, nonce12(1).data(), &r, ticket, sizeof ticket, &n), GTLS_ERR_INVALID)
      << "a 1.3 state that names no version";
  r.version = 0x0304;
  EXPECT_EQ(t_ticket_seal(&key, 1, 500, nonce12(1).data(), &r, ticket, sizeof ticket, &n), GTLS_OK);
  GTLS_TicketPlain q = plain_for(0xc02f);
  q.version = 0x0304;
  EXPECT_EQ(t_ticket_seal(&key, 1, 500, nonce12(1).data(), &q, ticket, sizeof ticket, &n), GTLS_ERR_INVALID)
      << "a 1.2 suite in a 1.3 state";
  p = plain12_for(0xc02f);
  p.lifetime = GTLS_TICKET_LIFETIME_MAX + 1;
  EXPECT_EQ(t_ticket_seal(&key, 1, 500, nonce12(1).data(), &p, ticket, sizeof ticket, &n), GTLS_ERR_INVALID);
  p = plain12_for(0xc02f);
  ASSERT_EQ(t_ticket_seal(&key, 1, 500, nonce12(1).data(), &p, ticket, sizeof ticket, &n), GTLS_OK);
  const size_t need = n;
  EXPECT_EQ(t_ticket_seal(&key, 1, 500, nonce12(1).data(), &p, ticket, need - 1, &n), GTLS_ERR_LIMIT)
      << "a byte short of room";
  EXPECT_EQ(t_ticket_seal(&key, 1, 500, nonce12(1).data(), &p, ticket, need, &n), GTLS_OK);
}

TEST(Ticket12, AnAuthentic12StateTheSealerWouldNotHaveWrittenIsRefusedAtEveryLength) {
  const GTLS_TicketKey key = key_named(1, 100, 1000);
  const Bytes good = state12_of(0xc030, "h2", "example.test");
  ASSERT_EQ(open12_bytes(key, forge(key, good)), GTLS_OK);
  EXPECT_EQ(open12_bytes(key, forge(key, good), 0x0304), GTLS_ERR_MISMATCH);
  for (size_t n = 0; n < good.size(); n++) {
    ASSERT_EQ(open12_bytes(key, forge(key, Bytes(good.begin(), good.begin() + static_cast<long>(n)))),
        GTLS_ERR_MISMATCH) << "the first " << n << " bytes";
  }
  { Bytes b = good; b.push_back(0); EXPECT_EQ(open12_bytes(key, forge(key, b)), GTLS_ERR_MISMATCH); }
  /* The protocol version inside the state must be 1.2's. */
  for (unsigned v : {0x0304u, 0x0302u, 0x0003u, 0x0300u, 0u}) {
    Bytes b = good;
    b[1] = static_cast<unsigned char>(v >> 8);
    b[2] = static_cast<unsigned char>(v);
    EXPECT_EQ(open12_bytes(key, forge(key, b)), GTLS_ERR_MISMATCH) << std::hex << v;
  }
  /* A suite that is not one of 1.2's six, including 1.3's. */
  for (unsigned v : {0x1301u, 0xc009u, 0xc031u, 0u, 0xffffu}) {
    Bytes b = good;
    b[3] = static_cast<unsigned char>(v >> 8);
    b[4] = static_cast<unsigned char>(v);
    EXPECT_EQ(open12_bytes(key, forge(key, b)), GTLS_ERR_MISMATCH) << std::hex << v;
  }
  /* The EMS flag is 0 or 1. */
  for (unsigned v = 0; v < 256; v++) {
    EXPECT_EQ(open12_bytes(key, forge(key, state12_of(0xc030, "h2", "example.test", 3600, v))),
        v <= 1 ? GTLS_OK : GTLS_ERR_MISMATCH) << v;
  }
  EXPECT_EQ(open12_bytes(key, forge(key, state12_of(0xc030, "", "", GTLS_TICKET_LIFETIME_MAX))), GTLS_OK);
  EXPECT_EQ(open12_bytes(key, forge(key, state12_of(0xc030, "", "", GTLS_TICKET_LIFETIME_MAX + 1))),
      GTLS_ERR_MISMATCH);
  /* The two string lengths over their whole range. */
  const size_t alpn_at = 1 + 2 + 2 + 48 + 1 + 8 + 4;
  for (unsigned v = 0; v < 256; v++) {
    Bytes b = good;
    b[alpn_at] = static_cast<unsigned char>(v);
    ASSERT_EQ(open12_bytes(key, forge(key, b)), v == 2 ? GTLS_OK : GTLS_ERR_MISMATCH) << "alpn_len " << v;
    b = good;
    b[alpn_at + 3] = static_cast<unsigned char>(v);
    ASSERT_EQ(open12_bytes(key, forge(key, b)), v == 12 ? GTLS_OK : GTLS_ERR_MISMATCH) << "sni_len " << v;
  }
  /* The longest and shortest 1.2 states lie inside the bounds 1.3 set. */
  const Bytes longest = state12_of(0xc030, std::string(255, 'a'), std::string(255, 'b'));
  EXPECT_LE(longest.size() + 44, GTLS_TICKET_MAX);
  EXPECT_EQ(open12_bytes(key, forge(key, longest)), GTLS_OK);
  const Bytes shortest = state12_of(0xc030, "", "");
  EXPECT_GE(shortest.size() + 44, GTLS_TICKET_MIN);
  EXPECT_EQ(open12_bytes(key, forge(key, shortest)), GTLS_OK);
  /* A 1.3 layout under the 1.2 version byte, and the reverse. */
  { Bytes b = state_of(0x1301, "h2", "example.test"); b[0] = 3; EXPECT_EQ(open12_bytes(key, forge(key, b)), GTLS_ERR_MISMATCH); }
  { Bytes b = good; b[0] = 1; EXPECT_EQ(open12_bytes(key, forge(key, b), 0x0304), GTLS_ERR_MISMATCH); }
}

/* -------------------------------------------------------- TLS 1.2 sessions */

namespace {

GTLS_Session * make_session12(size_t ticket_len, size_t sid_len, uint32_t suite = 0xc02c) {
  GTLS_Session * s = gtls_session_alloc(gtls_allocator_default(), ticket_len);
  s->version = 0x0303;
  s->suite = suite;
  for (size_t i = 0; i < sizeof s->master12; i++) {
    s->master12[i] = static_cast<unsigned char>(0x70 + i);
  }
  s->ems = 1;
  for (size_t i = 0; i < ticket_len; i++) {
    s->ticket[i] = static_cast<unsigned char>(i * 3 + 2);
  }
  /* The length may exceed the array (the "an id of 33 bytes" case); only the
   * array's own bytes are filled, so that case writes past nothing. */
  for (size_t i = 0; i < sid_len && i < sizeof s->sid; i++) {
    s->sid[i] = static_cast<unsigned char>(0xe0 + i);
  }
  s->sid_len = sid_len;
  s->lifetime = GTLS_SESSION12_ID_LIFETIME;
  s->received = 1700000123;
  std::memcpy(s->host, "www.example.test", 16);
  s->host_len = 16;
  std::memcpy(s->alpn, "h2", 2);
  s->alpn_len = 2;
  return s;
}

}  // namespace

TEST(SessionBlob12, ATicketSessionAndAnIdSessionComeBackWithEveryField) {
  for (uint32_t suite : kSuites12) {
    for (int by_id = 0; by_id < 2; by_id++) {
      GTLS_Session * s = by_id ? make_session12(0, 32, suite) : make_session12(200, 0, suite);
      const Bytes b = blob_of(s);
      GTLS_Session * back = nullptr;

      ASSERT_EQ(parse_exact(b, nullptr, &back), GTLS_OK) << suite << " " << by_id;
      EXPECT_EQ(back->version, 0x0303);
      EXPECT_EQ(back->suite, suite);
      EXPECT_EQ(Bytes(back->master12, back->master12 + 48), Bytes(s->master12, s->master12 + 48));
      EXPECT_EQ(back->ems, 1);
      EXPECT_EQ(back->psk_len, 0u);
      EXPECT_EQ(Bytes(back->sid, back->sid + back->sid_len), Bytes(s->sid, s->sid + s->sid_len));
      EXPECT_EQ(Bytes(back->ticket, back->ticket + back->ticket_len), Bytes(s->ticket, s->ticket + s->ticket_len));
      EXPECT_EQ(back->lifetime, s->lifetime);
      EXPECT_EQ(back->received, s->received);
      EXPECT_EQ(Bytes(back->host, back->host + back->host_len), Bytes(s->host, s->host + s->host_len));
      EXPECT_EQ(Bytes(back->alpn, back->alpn + back->alpn_len), Bytes(s->alpn, s->alpn + s->alpn_len));
      EXPECT_EQ(blob_of(back), b) << "and it serialises to the same bytes";
      EXPECT_TRUE(std::search(b.begin(), b.end(), s->master12, s->master12 + 48) != b.end())
          << "the blob holds the master secret in the clear, as session.h says";
      GTLS_SessionInfo info;
      ASSERT_EQ(gtls_session_info(back, &info), GTLS_OK);
      EXPECT_EQ(info.version, 0x0303);
      EXPECT_EQ(info.suite, suite);
      EXPECT_EQ(info.max_early_data, 0u);
      EXPECT_EQ(info.expires, 1700000123 + static_cast<int64_t>(GTLS_SESSION12_ID_LIFETIME));
      /* A copy carries the 1.2 fields too. */
      GTLS_Session * copy = gtls_session_copy(gtls_allocator_default(), back);
      ASSERT_NE(copy, nullptr);
      EXPECT_EQ(blob_of(copy), b);
      gtls_session_free(copy);
      gtls_session_free(back);
      gtls_session_free(s);
    }
  }
  GTLS_Session * s13 = make_session(130, 0x1301);
  GTLS_SessionInfo info;
  ASSERT_EQ(gtls_session_info(s13, &info), GTLS_OK);
  EXPECT_EQ(info.version, 0x0304);
  EXPECT_EQ(info.suite, 0x1301);
  gtls_session_free(s13);
}

TEST(SessionBlob12, EachTls12RuleIsCheckedOnItsOwnUnderAValidDigest) {
  auto check = [](GTLS_Session * s, GTLS_Result want, const char * what) {
    EXPECT_EQ(parse_exact(blob_of(s)), want) << what;
    gtls_session_free(s);
  };
  check(make_session12(100, 0), GTLS_OK, "a ticket");
  check(make_session12(0, 1), GTLS_OK, "an id of one byte");
  check(make_session12(0, 32), GTLS_OK, "an id of 32 bytes");
  check(make_session12(100, 32), GTLS_ERR_CORRUPT, "both a ticket and an id");
  check(make_session12(0, 0), GTLS_ERR_CORRUPT, "neither a ticket nor an id");
  check(make_session12(0, 33), GTLS_ERR_CORRUPT, "an id of 33 bytes");
  { GTLS_Session * s = make_session12(100, 0); s->ems = 0; check(s, GTLS_ERR_CORRUPT, "no EMS"); }
  { GTLS_Session * s = make_session12(100, 0); s->ems = 2; check(s, GTLS_ERR_CORRUPT, "an EMS flag of 2"); }
  { GTLS_Session * s = make_session12(100, 0); s->age_add = 1; check(s, GTLS_ERR_CORRUPT, "an age_add"); }
  { GTLS_Session * s = make_session12(100, 0); s->max_early_data = 1; check(s, GTLS_ERR_CORRUPT, "an early-data allowance"); }
  { GTLS_Session * s = make_session12(100, 0); s->suite = 0x1301; check(s, GTLS_ERR_CORRUPT, "a 1.3 suite"); }
  { GTLS_Session * s = make_session12(100, 0); s->suite = 0xc009; check(s, GTLS_ERR_CORRUPT, "a 1.2 suite not built"); }
  { GTLS_Session * s = make_session12(100, 0); s->lifetime = GTLS_TICKET_LIFETIME_MAX; check(s, GTLS_OK, "seven days"); }
  { GTLS_Session * s = make_session12(100, 0); s->lifetime = GTLS_TICKET_LIFETIME_MAX + 1; check(s, GTLS_ERR_CORRUPT, "more"); }
  { GTLS_Session * s = make_session12(100, 0); s->host_len = 0; check(s, GTLS_ERR_CORRUPT, "no host"); }
  /* The secret's length byte: only 48 parses under 1.2. */
  {
    GTLS_Session * s = make_session12(100, 0);
    const Bytes good = blob_of(s);
    const Bytes body(good.begin(), good.end() - 32);
    const size_t secret_at = 26 + 1 + 16 + 1 + 2;
    for (unsigned v = 0; v < 256; v++) {
      Bytes b = body;
      b[secret_at] = static_cast<unsigned char>(v);
      EXPECT_EQ(parse_exact(signed_blob(b)) == GTLS_OK, v == 48) << v;
    }
    gtls_session_free(s);
  }
  /* A secret of a 1.3 hash's length under 1.2, in a blob whose structure is
   * otherwise sound: only the master secret's length is wrong. */
  for (uint32_t suite13 : {0x1301u, 0x1302u}) {
    GTLS_Session * s = make_session(130, suite13);
    s->age_add = 0;
    s->max_early_data = 0;
    Bytes body = blob_of(s);
    body.resize(body.size() - 32);
    body[1] = 0x03;
    body[2] = 0x03;
    body[3] = 0xc0;
    body[4] = 0x2f;
    body[25] = 1;
    EXPECT_EQ(parse_exact(signed_blob(body)), suite13 == 0x1302u ? GTLS_OK : GTLS_ERR_CORRUPT)
        << "a secret of " << (suite13 == 0x1302u ? 48 : 32) << " bytes under 1.2";
    gtls_session_free(s);
  }
  /* An id session is bounded by its id, not the ticket limit: the largest
   * one parses under a ticket limit below 32 bytes, and a byte more does not. */
  {
    GTLS_Limits l;
    gtls_limits_default(&l);
    l.max_ticket_bytes = 1;
    GTLS_Session * s = with_ids(make_session12(0, 32), GTLS_REV_IDS_MAX);
    s->host_len = 255;
    std::memset(s->host, 'h', 255);
    s->alpn_len = 255;
    std::memset(s->alpn, 'a', 255);
    const Bytes biggest = blob_of(s);
    EXPECT_EQ(parse_exact(biggest, &l), GTLS_OK) << "the largest id session";
    Bytes more = biggest;
    more.push_back(0);
    EXPECT_EQ(parse_exact(more, &l), GTLS_ERR_LIMIT);
    gtls_session_free(s);
  }
  /* A 1.3 session that claims an id is not one. */
  { GTLS_Session * s = make_session(130, 0x1301); s->sid_len = 4; check(s, GTLS_ERR_CORRUPT, "a 1.3 session with an id"); }
}

/* ---------------------------------------------------- the context's config */

TEST(TicketConfig, TheKeyringIsCheckedWhenTheContextIsMade) {
  std::unique_ptr<Cred> cred = ed_cred();
  GTLS_ContextConfig cfg;
  const void * chain[2] = {cred->chain[0].data(), cred->chain[1].data()};
  size_t lens[2] = {cred->chain[0].size(), cred->chain[1].size()};
  GTLS_Context * ctx = nullptr;
  const GTLS_TicketKey k1 = key_named(1, 100, 1000);
  const GTLS_TicketKey k2 = key_named(2, 100, 1000);
  GTLS_TicketKey keys[GTLS_TICKET_KEYS_MAX + 1];

  auto fresh = [&]() {
    gtls_context_config_default(&cfg);
    cfg.role = GTLS_ROLE_SERVER;
    cfg.chain = chain;
    cfg.chain_lens = lens;
    cfg.chain_count = 2;
    cfg.key = cred->key;
  };
  EXPECT_EQ((fresh(), cfg.ticket_count), 1u) << "one ticket by default";
  const GTLS_TicketKey two[] = {k1, k2};
  fresh();
  cfg.ticket_keys = two;
  cfg.ticket_key_count = 2;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_OK);
  gtls_context_free(ctx);

  fresh();   /* a NULL list with a count, and the reverse */
  cfg.ticket_key_count = 1;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_INVALID);
  fresh();
  cfg.ticket_keys = two;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_INVALID);

  const GTLS_TicketKey dup[] = {k1, k1};
  fresh();
  cfg.ticket_keys = dup;
  cfg.ticket_key_count = 2;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_INVALID) << "a name repeated";

  const GTLS_TicketKey backwards[] = {key_named(1, 1000, 100)};
  fresh();
  cfg.ticket_keys = backwards;
  cfg.ticket_key_count = 1;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_INVALID) << "a window that ends before it begins";
  const GTLS_TicketKey empty_window[] = {key_named(1, 100, 100)};
  cfg.ticket_keys = empty_window;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_INVALID);

  for (size_t i = 0; i < GTLS_TICKET_KEYS_MAX + 1; i++) {
    keys[i] = key_named(static_cast<unsigned>(i + 1), 100, 1000);
  }
  fresh();
  cfg.ticket_keys = keys;
  cfg.ticket_key_count = GTLS_TICKET_KEYS_MAX;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_OK) << "the most";
  gtls_context_free(ctx);
  cfg.ticket_key_count = GTLS_TICKET_KEYS_MAX + 1;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_INVALID);

  fresh();
  cfg.ticket_lifetime = GTLS_TICKET_LIFETIME_MAX + 1;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_INVALID);
  fresh();
  cfg.ticket_lifetime = GTLS_TICKET_LIFETIME_MAX;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_OK);
  gtls_context_free(ctx);
  fresh();
  cfg.ticket_age_window = GTLS_TICKET_AGE_WINDOW_MAX + 1;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_INVALID);
  fresh();
  cfg.ticket_count = 17;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_INVALID) << "more than max_tickets";
  cfg.ticket_count = 16;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_OK);
  gtls_context_free(ctx);

  /* The ticket nonce is one byte: 255 tickets can be told apart, 256 cannot. */
  {
    GTLS_Limits roomy;
    gtls_limits_default(&roomy);
    roomy.max_tickets = 1000;
    fresh();
    cfg.limits = &roomy;
    cfg.ticket_count = GTLS_TICKET_COUNT_MAX;
    EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_OK) << "255";
    gtls_context_free(ctx);
    cfg.ticket_count = GTLS_TICKET_COUNT_MAX + 1;
    EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_LIMIT) << "256";
    cfg.ticket_count = 100000;
    EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_LIMIT);
    cfg.limits = nullptr;
    cfg.ticket_count = GTLS_TICKET_COUNT_MAX + 1;
    EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_LIMIT) << "and under the default limits too";
  }

  /* A ticket must fit the caps the context was given. */
  GTLS_Limits l;
  gtls_limits_default(&l);
  l.max_ticket_bytes = GTLS_TICKET_MAX - 1;
  fresh();
  cfg.limits = &l;
  cfg.ticket_keys = two;
  cfg.ticket_key_count = 2;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_ERR_LIMIT);
  l.max_ticket_bytes = GTLS_TICKET_MAX;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_OK);
  gtls_context_free(ctx);
  fresh();
  cfg.limits = &l;
  l.max_ticket_bytes = 100;
  EXPECT_EQ(gtls_context_new(nullptr, &cfg, &ctx), GTLS_OK) << "without keys no ticket is sealed";
  gtls_context_free(ctx);

  /* A client has none of this. */
  GTLS_ContextConfig client;
  Trust trust({cred->root});
  gtls_context_config_default(&client);
  client.trust = trust.store;
  client.ticket_keys = two;
  client.ticket_key_count = 2;
  EXPECT_EQ(gtls_context_new(nullptr, &client, &ctx), GTLS_ERR_INVALID);
  gtls_context_config_default(&client);
  client.trust = trust.store;
  client.ticket_lifetime = 5;
  EXPECT_EQ(gtls_context_new(nullptr, &client, &ctx), GTLS_ERR_INVALID);
  gtls_context_config_default(&client);
  client.trust = trust.store;
  client.ticket_age_window = 5;
  EXPECT_EQ(gtls_context_new(nullptr, &client, &ctx), GTLS_ERR_INVALID);
  gtls_context_config_default(&client);
  client.trust = trust.store;
  EXPECT_EQ(gtls_context_new(nullptr, &client, &ctx), GTLS_OK) << "the default count of 1 is harmless there";
  gtls_context_free(ctx);
}

/* ---------------------------------------- tickets that carry a client identity */

namespace {

const Bytes kPolA = {0x2a, 0x03, 0x04, 0x05};
const Bytes kPolB = {0x55, 0x1d, 0x20, 0x00, 0x01};

/** An identity for @p p: a leaf of @p leaf_len bytes, two policies, a fingerprint and a date. */
struct Ident {
  Bytes leaf;
  std::vector<Bytes> oids;
  explicit Ident(size_t leaf_len = 300, std::vector<Bytes> o = {kPolA, kPolB}) : oids(std::move(o)) {
    leaf = pattern(leaf_len, 5);
  }
  void into(GTLS_TicketPlain & p, int explicit_policy = 1, int any = 0) const {
    p.identity = 1;
    p.not_after = 1700003600;
    for (size_t i = 0; i < GTLS_TICKET_FP_LEN; i++) {
      p.fingerprint[i] = static_cast<unsigned char>(0xa0 + i);
    }
    std::memset(&p.policies, 0, sizeof p.policies);
    p.policies.any_policy = any;
    p.policies.explicit_policy = explicit_policy;
    p.policies.count = oids.size();
    for (size_t i = 0; i < oids.size(); i++) {
      p.policies.oid[i] = oids[i].data();
      p.policies.oid_len[i] = oids[i].size();
    }
    p.leaf = leaf.data();
    p.leaf_len = leaf.size();
  }
};

/** Seal @p p into a vector of exactly the length gtls_ticket_sealed_len gives. */
Bytes seal_identity(const GTLS_TicketKey & key, const GTLS_TicketPlain & p) {
  Bytes out(gtls_ticket_sealed_len(&p));
  size_t n = 0;
  EXPECT_EQ(t_ticket_seal(&key, 1, 500, nonce12(4).data(), &p, out.data(), out.size(), &n), GTLS_OK);
  EXPECT_EQ(n, out.size());
  return out;
}

/** The identity of an opened state, as it would be sealed again. */
void expect_identity(const GTLS_TicketPlain & back, const Ident & id, int explicit_policy, int any) {
  EXPECT_EQ(back.identity, 1);
  EXPECT_EQ(back.not_after, 1700003600);
  for (size_t i = 0; i < GTLS_TICKET_FP_LEN; i++) {
    ASSERT_EQ(back.fingerprint[i], static_cast<unsigned char>(0xa0 + i)) << i;
  }
  EXPECT_EQ(back.policies.any_policy, any);
  EXPECT_EQ(back.policies.explicit_policy, explicit_policy);
  ASSERT_EQ(back.policies.count, id.oids.size());
  for (size_t i = 0; i < id.oids.size(); i++) {
    EXPECT_EQ(Bytes(back.policies.oid[i], back.policies.oid[i] + back.policies.oid_len[i]), id.oids[i]) << i;
  }
  ASSERT_NE(back.id_block, nullptr);
  EXPECT_EQ(back.leaf, back.id_block) << "the leaf leads the block it owns";
  EXPECT_EQ(Bytes(back.leaf, back.leaf + back.leaf_len), id.leaf);
}

/** The identity part of a state as the sealer writes it. */
Bytes identity_tail(const Bytes & leaf, const std::vector<Bytes> & oids, unsigned flags = 2,
    long count = -1) {
  Bytes b;
  for (int i = 0; i < 8; i++) b.push_back(i < 4 ? 0 : static_cast<unsigned char>(0x30 + i));  /* not_after */
  for (unsigned i = 0; i < GTLS_TICKET_FP_LEN; i++) b.push_back(static_cast<unsigned char>(0xa0 + i));
  b.push_back(static_cast<unsigned char>(flags));
  b.push_back(static_cast<unsigned char>(count < 0 ? oids.size() : static_cast<size_t>(count)));
  for (const Bytes & o : oids) {
    b.push_back(static_cast<unsigned char>(o.size() >> 8));
    b.push_back(static_cast<unsigned char>(o.size()));
    b.insert(b.end(), o.begin(), o.end());
  }
  b.insert(b.end(), leaf.begin(), leaf.end());
  return b;
}

/** A version 4 state: the 1.3 head with its allowance, then @p tail. */
Bytes state4(const Bytes & tail, uint32_t early = 0) {
  Bytes b = state_of(0x1301, "h2", "example.test", 3600, early);
  b[0] = 4;
  b.insert(b.end(), tail.begin(), tail.end());
  return b;
}

/** A version 5 state: the 1.2 head, then @p tail. */
Bytes state5(const Bytes & tail) {
  Bytes b = state12_of(0xc02b, "h2", "example.test");
  b[0] = 5;
  b.insert(b.end(), tail.begin(), tail.end());
  return b;
}

GTLS_Result open_any(const GTLS_TicketKey & key, const Bytes & ticket, uint16_t version, GTLS_TicketPlain * keep = nullptr) {
  GTLS_TicketPlain back;
  std::memset(&back, 0, sizeof back);
  std::unique_ptr<unsigned char[]> copy(new unsigned char[ticket.size() == 0 ? 1 : ticket.size()]);
  if (!ticket.empty()) {
    std::memcpy(copy.get(), ticket.data(), ticket.size());
  }
  GTLS_Result r = t_ticket_open(&key, 1, 500, copy.get(), ticket.size(), &back, version);
  if (r == GTLS_OK && keep != nullptr) {
    *keep = back;
  } else if (r == GTLS_OK) {
    gtls_ticket_plain_release(gtls_allocator_default(), &back);
  } else {
    EXPECT_EQ(back.id_block, nullptr) << "a refused state hands back no block";
  }
  return r;
}

}  // namespace

TEST(TicketIdentity, AnIdentityComesBackExactlyInEitherVersionAndOnlyInItsOwn) {
  const GTLS_TicketKey key = key_named(1, 100, 1000);
  for (int v12 = 0; v12 < 2; v12++) {
    for (uint32_t early : {0u, 77u}) {
      if (v12 && early != 0) continue;
      for (size_t leaf_len : {static_cast<size_t>(1), static_cast<size_t>(300), static_cast<size_t>(3000)}) {
        for (int shape = 0; shape < 3; shape++) {
          SCOPED_TRACE(::testing::Message() << "v12 " << v12 << " early " << early << " leaf " << leaf_len
                                            << " shape " << shape);
          /* Two explicit policies; any-policy and none listed; none at all and not explicit. */
          Ident id(leaf_len, shape == 0 ? std::vector<Bytes>{kPolA, kPolB} : std::vector<Bytes>{});
          GTLS_TicketPlain p = v12 ? plain12_for(0xc02b) : plain_for(0x1301);
          p.max_early_data = early;
          id.into(p, shape == 0 ? 1 : 0, shape == 1 ? 1 : 0);
          const Bytes t = seal_identity(key, p);
          GTLS_TicketPlain plain_only = p;
          plain_only.identity = 0;
          EXPECT_EQ(t.size(), gtls_ticket_sealed_len(&plain_only) + (early == 0 && !v12 ? 4u : 0u) + 8u + 32u + 2u +
              (shape == 0 ? 2u + kPolA.size() + 2u + kPolB.size() : 0u) + leaf_len)
              << "the allowance (1.3), the date, the fingerprint, the flags and count, the policies, the leaf";
          GTLS_TicketPlain back;
          ASSERT_EQ(open_any(key, t, v12 ? 0x0303 : 0x0304, &back), GTLS_OK);
          expect_identity(back, id, shape == 0 ? 1 : 0, shape == 1 ? 1 : 0);
          EXPECT_EQ(back.max_early_data, early);
          EXPECT_EQ(Bytes(back.sni, back.sni + back.sni_len), Bytes(p.sni, p.sni + p.sni_len));
          EXPECT_EQ(Bytes(back.alpn, back.alpn + back.alpn_len), Bytes(p.alpn, p.alpn + p.alpn_len));
          gtls_ticket_plain_release(gtls_allocator_default(), &back);
          EXPECT_EQ(back.id_block, nullptr);
          EXPECT_EQ(back.leaf, nullptr);
          EXPECT_EQ(back.policies.count, 0u);
          EXPECT_EQ(open_any(key, t, v12 ? 0x0304 : 0x0303), GTLS_ERR_MISMATCH) << "not as the other version";
          Bytes bad = t;
          bad[bad.size() - 17] ^= 0x01;   /* the last byte of the leaf */
          EXPECT_EQ(open_any(key, bad, v12 ? 0x0303 : 0x0304), GTLS_ERR_MISMATCH) << "the leaf is authenticated";
        }
      }
    }
  }
}

TEST(TicketIdentity, SealingRefusesAnIdentityItCannotEncodeAndOneTooLongForTheWire) {
  const GTLS_TicketKey key = key_named(1, 100, 1000);
  Ident id;
  std::vector<unsigned char> out(GTLS_TICKET_WIRE_MAX + 1);
  size_t n = 0;
  auto seal = [&](const GTLS_TicketPlain & p) {
    return t_ticket_seal(&key, 1, 500, nonce12(4).data(), &p, out.data(), out.size(), &n);
  };
  GTLS_TicketPlain p = plain_for(0x1301);
  id.into(p);
  ASSERT_EQ(seal(p), GTLS_OK) << "the control";
  GTLS_TicketPlain q = p;
  q.leaf = nullptr;
  EXPECT_EQ(seal(q), GTLS_ERR_INVALID) << "no certificate";
  q = p;
  q.leaf_len = 0;
  EXPECT_EQ(seal(q), GTLS_ERR_INVALID) << "an empty certificate";
  q = p;
  q.policies.count = GCERT_X509_POLICY_SET_MAX + 1;
  EXPECT_EQ(seal(q), GTLS_ERR_INVALID) << "more policies than a set holds";
  q = p;
  q.policies.any_policy = 1;
  EXPECT_EQ(seal(q), GTLS_ERR_INVALID) << "any-policy with policies listed";
  q = p;
  q.policies.oid_len[1] = 0;
  EXPECT_EQ(seal(q), GTLS_ERR_INVALID) << "an empty policy";
  q = p;
  q.policies.oid[0] = nullptr;
  EXPECT_EQ(seal(q), GTLS_ERR_INVALID) << "a missing policy";
  /* The most a set holds is sealed. */
  std::vector<Bytes> many;
  for (unsigned i = 0; i < GCERT_X509_POLICY_SET_MAX; i++) {
    many.push_back(Bytes{0x2a, 0x03, static_cast<unsigned char>(i + 1)});
  }
  Ident full(300, many);
  q = plain_for(0x1301);
  full.into(q);
  const Bytes t = seal_identity(key, q);
  GTLS_TicketPlain back;
  ASSERT_EQ(open_any(key, t, 0x0304, &back), GTLS_OK);
  expect_identity(back, full, 1, 0);
  gtls_ticket_plain_release(gtls_allocator_default(), &back);

  /* The wire's bound is exact: a ticket of 65535 bytes is sealed, one byte more is a limit. */
  for (int v12 = 0; v12 < 2; v12++) {
    GTLS_TicketPlain r = v12 ? plain12_for(0xc02b) : plain_for(0x1301);
    Ident one(1);
    one.into(r);
    const size_t base = gtls_ticket_sealed_len(&r);
    Ident fits(1 + GTLS_TICKET_WIRE_MAX - base);
    fits.into(r);
    ASSERT_EQ(gtls_ticket_sealed_len(&r), GTLS_TICKET_WIRE_MAX);
    EXPECT_EQ(seal(r), GTLS_OK) << v12;
    EXPECT_EQ(n, GTLS_TICKET_WIRE_MAX);
    GTLS_TicketPlain wide;
    ASSERT_EQ(open_any(key, Bytes(out.begin(), out.begin() + static_cast<long>(n)), v12 ? 0x0303 : 0x0304, &wide),
        GTLS_OK);
    EXPECT_EQ(wide.leaf_len, fits.leaf.size());
    gtls_ticket_plain_release(gtls_allocator_default(), &wide);
    Ident over(2 + GTLS_TICKET_WIRE_MAX - base);
    over.into(r);
    EXPECT_EQ(seal(r), GTLS_ERR_LIMIT) << v12;
    /* And the room the caller gives is exact too. */
    Ident small(10);
    small.into(r);
    const size_t need = gtls_ticket_sealed_len(&r);
    EXPECT_EQ(t_ticket_seal(&key, 1, 500, nonce12(4).data(), &r, out.data(), need - 1, &n), GTLS_ERR_LIMIT);
    EXPECT_EQ(t_ticket_seal(&key, 1, 500, nonce12(4).data(), &r, out.data(), need, &n), GTLS_OK);
  }
}

TEST(TicketIdentity, AnAuthenticIdentityStateThatDoesNotDecodeIsRefusedAndHandsBackNothing) {
  /* Sealed with the real key, so only the decode stands between these and the caller. */
  const GTLS_TicketKey key = key_named(1, 100, 1000);
  const Bytes leaf = pattern(40, 3);
  const std::vector<Bytes> oids = {kPolA, kPolB};
  for (int v12 = 0; v12 < 2; v12++) {
    SCOPED_TRACE(v12);
    const uint16_t want = v12 ? 0x0303 : 0x0304;
    auto make = [&](const Bytes & tail) { return v12 ? state5(tail) : state4(tail); };
    const Bytes good = make(identity_tail(leaf, oids));
    GTLS_TicketPlain back;
    ASSERT_EQ(open_any(key, forge(key, good), want, &back), GTLS_OK) << "the control";
    EXPECT_EQ(Bytes(back.leaf, back.leaf + back.leaf_len), leaf);
    EXPECT_EQ(back.policies.count, 2u);
    gtls_ticket_plain_release(gtls_allocator_default(), &back);

    /* Every prefix that ends before the first byte of the leaf. */
    const size_t leaf_at = good.size() - leaf.size();
    for (size_t cut = 0; cut <= leaf_at; cut++) {
      ASSERT_EQ(open_any(key, forge(key, Bytes(good.begin(), good.begin() + static_cast<long>(cut))), want),
          GTLS_ERR_MISMATCH) << "a prefix of " << cut;
    }
    EXPECT_EQ(open_any(key, forge(key, Bytes(good.begin(), good.begin() + static_cast<long>(leaf_at + 1))), want),
        GTLS_OK) << "the leaf is the rest of the state, so one byte of it is a (short) leaf";

    EXPECT_EQ(open_any(key, forge(key, make(identity_tail(Bytes(), oids))), want), GTLS_ERR_MISMATCH)
        << "no leaf";
    EXPECT_EQ(open_any(key, forge(key, make(identity_tail(leaf, oids, 4))), want), GTLS_ERR_MISMATCH)
        << "an unknown flag";
    EXPECT_EQ(open_any(key, forge(key, make(identity_tail(leaf, oids, 1))), want), GTLS_ERR_MISMATCH)
        << "any-policy with policies listed";
    EXPECT_EQ(open_any(key, forge(key, make(identity_tail(leaf, {}, 1))), want), GTLS_OK)
        << "any-policy alone is the control";
    EXPECT_EQ(open_any(key, forge(key, make(identity_tail(leaf, {}, 3))), want), GTLS_OK)
        << "any-policy, explicit, alone";
    std::vector<Bytes> many(GCERT_X509_POLICY_SET_MAX + 1, kPolA);
    EXPECT_EQ(open_any(key, forge(key, make(identity_tail(leaf, many))), want), GTLS_ERR_MISMATCH)
        << "more policies than a set holds";
    many.pop_back();
    EXPECT_EQ(open_any(key, forge(key, make(identity_tail(leaf, many))), want), GTLS_OK) << "as many as it holds";
    EXPECT_EQ(open_any(key, forge(key, make(identity_tail(leaf, {kPolA, Bytes()}))), want), GTLS_ERR_MISMATCH)
        << "an empty policy";
    /* A policy whose length runs to the end of the state, and one past it. */
    Bytes tail = identity_tail(Bytes(), {}, 2, 1);
    const size_t rest = 5;
    tail.push_back(0);
    tail.push_back(static_cast<unsigned char>(rest));
    tail.insert(tail.end(), rest, 0x2a);
    EXPECT_EQ(open_any(key, forge(key, make(tail)), want), GTLS_ERR_MISMATCH) << "a policy and no leaf";
    tail[tail.size() - rest - 1] = static_cast<unsigned char>(rest + 1);
    EXPECT_EQ(open_any(key, forge(key, make(tail)), want), GTLS_ERR_MISMATCH) << "a policy past the end";
    tail[tail.size() - rest - 1] = static_cast<unsigned char>(rest - 1);
    EXPECT_EQ(open_any(key, forge(key, make(tail)), want), GTLS_OK) << "and the control: one byte of leaf";
    /* A name that claims more than is left. */
    Bytes name_long = make(identity_tail(leaf, {}, 0, 0));
    const size_t sni_at = name_long.size() - (8 + 32 + 2) - leaf.size() - 13;
    ASSERT_EQ(name_long[sni_at], 12u);
    EXPECT_EQ(open_any(key, forge(key, name_long), want), GTLS_OK) << "the control";
    name_long[sni_at] = 255;
    EXPECT_EQ(open_any(key, forge(key, name_long), want), GTLS_ERR_MISMATCH) << "a name past the end";
    /* The other version's identity state. */
    Bytes other = good;
    other[0] = v12 ? 4 : 5;
    EXPECT_EQ(open_any(key, forge(key, other), want), GTLS_ERR_MISMATCH) << "the other protocol's version";
  }
  /* A version 4 state is opened only as 1.3, and 5 only as 1.2, whatever follows. */
  EXPECT_EQ(open_any(key, forge(key, state4(identity_tail(leaf, oids))), 0x0303), GTLS_ERR_MISMATCH);
  EXPECT_EQ(open_any(key, forge(key, state5(identity_tail(leaf, oids))), 0x0304), GTLS_ERR_MISMATCH);
}

TEST(TicketIdentity, AStateLongerThanTheWorkAreaIsReadOnlyWithinItsOwnBlock) {
  /* Policies long enough that a state cut short among them is still longer than the work area,
   * so it is opened in a block of exactly its length: a read past the state is a read past the
   * block, which tools/controls.sh plants under Valgrind. */
  const GTLS_TicketKey key = key_named(1, 100, 1000);
  const Bytes leaf = pattern(40, 3);
  const std::vector<Bytes> oids = {Bytes(700, 0x2a), Bytes(3, 0x2b)};
  for (int v12 = 0; v12 < 2; v12++) {
    SCOPED_TRACE(v12);
    const uint16_t want = v12 ? 0x0303 : 0x0304;
    const Bytes good = v12 ? state5(identity_tail(leaf, oids)) : state4(identity_tail(leaf, oids));
    ASSERT_GT(good.size(), GTLS_TICKET_PLAIN_MAX + 256u);
    EXPECT_EQ(open_any(key, forge(key, good), want), GTLS_OK) << "the control";
    const size_t leaf_at = good.size() - leaf.size();
    for (size_t cut = GTLS_TICKET_PLAIN_MAX + 1; cut <= leaf_at; cut++) {
      ASSERT_EQ(open_any(key, forge(key, Bytes(good.begin(), good.begin() + static_cast<long>(cut))), want),
          GTLS_ERR_MISMATCH) << "a prefix of " << cut;
    }
    /* The second policy's length claims one byte more than the state holds. */
    Bytes past = good;
    past.resize(leaf_at - 3);
    past.back() = 4;
    past.resize(past.size() + 3, 0x2b);
    EXPECT_EQ(open_any(key, forge(key, past), want), GTLS_ERR_MISMATCH);
  }
}

TEST(TicketIdentity, OpeningFailsCleanlyWhenItsBlocksCannotBeHad) {
  const GTLS_TicketKey key = key_named(1, 100, 1000);
  /* Within the work area; past the largest state without an identity but within the work
   * area's slack (still a block of its own); and far past it. */
  for (size_t leaf_len : {static_cast<size_t>(100), static_cast<size_t>(GTLS_TICKET_PLAIN_MAX + 1),
           static_cast<size_t>(3000)}) {
    SCOPED_TRACE(leaf_len);
    Ident id(leaf_len);
    GTLS_TicketPlain p = plain_for(0x1301);
    id.into(p);
    const Bytes t = seal_identity(key, p);
    /* One block for the leaf and policies; a second, first, for a state too long for the work area. */
    const long blocks = leaf_len > GTLS_TICKET_PLAIN_MAX ? 2 : 1;
    for (long at = 0; at <= blocks; at++) {
      TestAlloc alloc;
      alloc.fail_at = at;
      int secrets_freed = 0;
      int freed = 0;
      int dirty = 0;
      alloc.on_free = [&](const unsigned char * b, size_t len) {
        freed++;
        dirty += all_zero(b, len) ? 0 : 1;
        secrets_freed += std::search(b, b + len, p.psk, p.psk + 16) != b + len ? 1 : 0;
      };
      GTLS_TicketScratch w;
      std::memset(&w, 0, sizeof w);
      GTLS_TicketPlain back;
      std::memset(&back, 0, sizeof back);
      GTLS_Result r = gtls_ticket_open(&key, 1, 500, 0x0304, t.data(), t.size(), &back, &w, &alloc.a);
      EXPECT_TRUE(all_zero(&w, sizeof w)) << "the work area is wiped on every path";
      /* What the open itself let go of is the block for a long state, if it
       * had one: zero from end to end, not only where the secret sat. */
      EXPECT_EQ(freed, blocks == 2 && at >= 1 ? 1 : 0) << at;
      EXPECT_EQ(dirty, 0) << at;
      if (at < blocks) {
        EXPECT_EQ(r, GTLS_ERR_OOM) << at;
        EXPECT_EQ(back.id_block, nullptr);
      } else {
        ASSERT_EQ(r, GTLS_OK) << "the control: every block was had";
        expect_identity(back, id, 1, 0);
        EXPECT_EQ(alloc.live, 1) << "the opened state owns one block";
        gtls_ticket_plain_release(&alloc.a, &back);
      }
      EXPECT_EQ(secrets_freed, 0) << "a block that held the state in the clear is wiped before it is freed";
      EXPECT_EQ(alloc.live, 0) << at;
      EXPECT_EQ(alloc.count, std::min(at + 1, blocks)) << "the allocations asked for";
    }
  }
}

/* ------------------------------ identity tickets that carry a revocation */

namespace {

/** @p n identifiers, each with a serial of @p serial_len octets and every other octet set. */
std::vector<GCERT_RevocationId> rev_ids(size_t n, unsigned serial_len = 20) {
  std::vector<GCERT_RevocationId> ids(n);
  for (size_t i = 0; i < n; i++) {
    unsigned char * b = reinterpret_cast<unsigned char *>(&ids[i]);
    for (size_t k = 0; k < GTLS_REV_ID_LEN - 1; k++) {
      b[k] = static_cast<unsigned char>(i * 7 + k * 3 + 1);
    }
    std::memset(ids[i].serial + serial_len, 0, sizeof ids[i].serial - serial_len);
    ids[i].serial_len = static_cast<unsigned char>(serial_len);
  }
  return ids;
}

void with_rev(GTLS_TicketPlain & p, const std::vector<GCERT_RevocationId> & ids, int64_t bound = 1700001800) {
  p.rev = 1;
  p.rev_bound = bound;
  p.rev_ids = ids.data();
  p.rev_id_count = ids.size();
}

/** The revocation part of a state as the sealer writes it: the bound, the count, the identifiers. */
Bytes rev_part(const std::vector<GCERT_RevocationId> & ids, long count = -1, int64_t bound = 1700001800) {
  Bytes b;
  for (int i = 7; i >= 0; i--) b.push_back(static_cast<unsigned char>(static_cast<uint64_t>(bound) >> (8 * i)));
  b.push_back(static_cast<unsigned char>(count < 0 ? ids.size() : static_cast<size_t>(count)));
  const unsigned char * p = reinterpret_cast<const unsigned char *>(ids.data());
  b.insert(b.end(), p, p + ids.size() * GTLS_REV_ID_LEN);
  return b;
}

}  // namespace

/* The block an opened state owns holds the certificate, then the policies,
 * then the identifiers: release wipes all of it, not the certificate alone. */
TEST(TicketIdentity, AReleasedBlockIsAllZeroFromEndToEnd) {
  const GTLS_TicketKey key = key_named(1, 100, 1000);
  Ident id;
  const std::vector<GCERT_RevocationId> ids = rev_ids(3);
  GTLS_TicketPlain p = plain_for(0x1301);
  id.into(p);
  with_rev(p, ids);
  const Bytes t = seal_identity(key, p);
  TestAlloc alloc;
  GTLS_TicketScratch w;
  std::memset(&w, 0, sizeof w);
  GTLS_TicketPlain back;
  std::memset(&back, 0, sizeof back);
  ASSERT_EQ(gtls_ticket_open(&key, 1, 500, 0x0304, t.data(), t.size(), &back, &w, &alloc.a), GTLS_OK);
  ASSERT_NE(back.id_block, nullptr);
  EXPECT_EQ(alloc.blocks[back.id_block],
      id.leaf.size() + id.oids[0].size() + id.oids[1].size() + ids.size() * GTLS_REV_ID_LEN);
  alloc.expect_zero(back.id_block);
  gtls_ticket_plain_release(&alloc.a, &back);
  EXPECT_EQ(alloc.zero_seen, 1);
  EXPECT_EQ(alloc.zero_dirty, 0) << "part of the identity was in its block when it was freed";
  EXPECT_EQ(alloc.live, 0);
}

/* States 6 (1.3) and 7 (1.2): the identity with the revocation bound and
 * the identifier of every certificate of the path but the anchor, between
 * the policies and the leaf. Each comes back exactly, only in its own
 * version, and costs exactly its octets. */
TEST(TicketRevocation, TheBoundAndEveryIdentifierComeBackInEitherVersionAndOnlyInItsOwn) {
  const GTLS_TicketKey key = key_named(1, 100, 1000);
  for (int v12 = 0; v12 < 2; v12++) {
    for (size_t n : {static_cast<size_t>(1), static_cast<size_t>(2), static_cast<size_t>(GTLS_REV_IDS_MAX)}) {
      SCOPED_TRACE(::testing::Message() << "v12 " << v12 << " ids " << n);
      Ident id;
      const std::vector<GCERT_RevocationId> ids = rev_ids(n, n == 2 ? 1u : 20u);
      GTLS_TicketPlain p = v12 ? plain12_for(0xc02b) : plain_for(0x1301);
      id.into(p);
      GTLS_TicketPlain without = p;
      with_rev(p, ids);
      const Bytes t = seal_identity(key, p);
      EXPECT_EQ(t.size(), gtls_ticket_sealed_len(&without) + 8u + 1u + n * GTLS_REV_ID_LEN)
          << "the bound, the count and each identifier's 105 octets";
      GTLS_TicketPlain back;
      ASSERT_EQ(open_any(key, t, v12 ? 0x0303 : 0x0304, &back), GTLS_OK);
      expect_identity(back, id, 1, 0);
      EXPECT_EQ(back.rev, 1);
      EXPECT_EQ(back.rev_bound, 1700001800);
      ASSERT_EQ(back.rev_id_count, n);
      ASSERT_NE(back.rev_ids, nullptr);
      EXPECT_EQ(std::memcmp(back.rev_ids, ids.data(), n * GTLS_REV_ID_LEN), 0);
      EXPECT_GE(reinterpret_cast<const unsigned char *>(back.rev_ids), back.id_block) << "in the block the state owns";
      gtls_ticket_plain_release(gtls_allocator_default(), &back);
      EXPECT_EQ(back.rev, 0);
      EXPECT_EQ(back.rev_ids, nullptr);
      EXPECT_EQ(back.rev_id_count, 0u);
      EXPECT_EQ(open_any(key, t, v12 ? 0x0304 : 0x0303), GTLS_ERR_MISMATCH) << "not as the other version";
      /* Without the revocation, the state is the one before it. */
      GTLS_TicketPlain old;
      ASSERT_EQ(open_any(key, seal_identity(key, without), v12 ? 0x0303 : 0x0304, &old), GTLS_OK);
      EXPECT_EQ(old.rev, 0);
      EXPECT_EQ(old.rev_id_count, 0u);
      gtls_ticket_plain_release(gtls_allocator_default(), &old);
    }
  }
}

TEST(TicketRevocation, SealingRefusesARevocationItCouldNotHaveMade) {
  const GTLS_TicketKey key = key_named(1, 100, 1000);
  std::vector<unsigned char> out(GTLS_TICKET_WIRE_MAX + 1);
  size_t n = 0;
  auto seal = [&](const GTLS_TicketPlain & p) {
    return t_ticket_seal(&key, 1, 500, nonce12(4).data(), &p, out.data(), out.size(), &n);
  };
  Ident id;
  const std::vector<GCERT_RevocationId> ids = rev_ids(GTLS_REV_IDS_MAX + 1);
  for (int v12 = 0; v12 < 2; v12++) {
    SCOPED_TRACE(v12);
    GTLS_TicketPlain p = v12 ? plain12_for(0xc02b) : plain_for(0x1301);
    id.into(p);
    with_rev(p, ids);
    p.rev_id_count = 2;
    ASSERT_EQ(seal(p), GTLS_OK) << "the control";
    GTLS_TicketPlain q = p;
    q.rev_id_count = 0;
    EXPECT_EQ(seal(q), GTLS_ERR_INVALID) << "never sealed without its identifiers";
    q = p;
    q.rev_ids = nullptr;
    EXPECT_EQ(seal(q), GTLS_ERR_INVALID);
    q = p;
    q.rev_id_count = GTLS_REV_IDS_MAX;
    EXPECT_EQ(seal(q), GTLS_OK) << "every certificate of the longest path";
    q.rev_id_count = GTLS_REV_IDS_MAX + 1;
    EXPECT_EQ(seal(q), GTLS_ERR_INVALID) << "more than a path has";
    for (unsigned len : {0u, 21u, 255u}) {
      std::vector<GCERT_RevocationId> bad = rev_ids(2);
      bad[1].serial_len = static_cast<unsigned char>(len);
      q = p;
      q.rev_ids = bad.data();
      EXPECT_EQ(seal(q), GTLS_ERR_INVALID) << "a serial of " << len << " octets";
    }
  }
}

/* An authentic state 6 or 7 the sealer would not have written: a count of
 * none or past the longest path, identifiers that run into the leaf or past
 * the end, and a serial an identifier cannot hold. */
TEST(TicketRevocation, AnAuthenticRevocationThatDoesNotDecodeIsRefusedAndHandsBackNothing) {
  const GTLS_TicketKey key = key_named(1, 100, 1000);
  const Bytes leaf = pattern(200, 9);
  const std::vector<Bytes> oids = {kPolA};
  const std::vector<GCERT_RevocationId> two = rev_ids(2);
  for (int v12 = 0; v12 < 2; v12++) {
    SCOPED_TRACE(v12);
    const uint16_t want = v12 ? 0x0303 : 0x0304;
    auto make = [&](const Bytes & rev, const Bytes & l) {
      Bytes tail = identity_tail(Bytes(), oids);
      tail.insert(tail.end(), rev.begin(), rev.end());
      tail.insert(tail.end(), l.begin(), l.end());
      Bytes s = v12 ? state5(tail) : state4(tail);
      s[0] = v12 ? 7 : 6;
      return forge(key, s);
    };
    GTLS_TicketPlain back;
    ASSERT_EQ(open_any(key, make(rev_part(two), leaf), want, &back), GTLS_OK) << "the control";
    EXPECT_EQ(back.rev_id_count, 2u);
    EXPECT_EQ(Bytes(back.leaf, back.leaf + back.leaf_len), leaf);
    gtls_ticket_plain_release(gtls_allocator_default(), &back);
    EXPECT_EQ(open_any(key, make(rev_part(two, 0), leaf), want), GTLS_ERR_MISMATCH) << "a count of none";
    EXPECT_EQ(open_any(key, make(rev_part(rev_ids(GTLS_REV_IDS_MAX + 1)), leaf), want), GTLS_ERR_MISMATCH)
        << "more identifiers than a path has";
    EXPECT_EQ(open_any(key, make(rev_part(two), Bytes()), want), GTLS_ERR_MISMATCH) << "no leaf after them";
    Bytes cut = rev_part(two);
    cut.resize(cut.size() - 1);
    EXPECT_EQ(open_any(key, make(cut, Bytes()), want), GTLS_ERR_MISMATCH) << "identifiers past the end";
    EXPECT_EQ(open_any(key, make(Bytes(5, 0), Bytes()), want), GTLS_ERR_MISMATCH) << "a bound past the end";
    for (unsigned len : {0u, 21u}) {
      std::vector<GCERT_RevocationId> bad = rev_ids(2);
      bad[0].serial_len = static_cast<unsigned char>(len);
      EXPECT_EQ(open_any(key, make(rev_part(bad), leaf), want), GTLS_ERR_MISMATCH) << "a serial of " << len;
    }
    /* Version 4 or 5 with a revocation in it reads it as the leaf: no revocation. */
    Bytes tail = identity_tail(Bytes(), oids);
    const Bytes rp = rev_part(two);
    tail.insert(tail.end(), rp.begin(), rp.end());
    tail.insert(tail.end(), leaf.begin(), leaf.end());
    ASSERT_EQ(open_any(key, forge(key, v12 ? state5(tail) : state4(tail)), want, &back), GTLS_OK);
    EXPECT_EQ(back.rev, 0);
    gtls_ticket_plain_release(gtls_allocator_default(), &back);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
