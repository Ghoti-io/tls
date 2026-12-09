/**
 * @file
 *
 * What the client-authentication tests of both versions share: a CA of its
 * own for client certificates, a client's identities, a real pair whose
 * server asks for a certificate, the accessors' answers, and callbacks that
 * record what they were shown.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GTLS_TEST_CLIENTAUTH_H
#define GHOTI_IO_GTLS_TEST_CLIENTAUTH_H

#include "hello.h"

#include <functional>
#include <memory>

namespace gtlstest {

/* -------------------------------------------------------- client credentials */

/**
 * A CA of its own for clients: "<name> root" -> "<name> inter" -> a leaf
 * for clientAuth. Keys are the Ed25519 keys of @p base, base+1 and base+2.
 * @p policies, when given, are asserted by the intermediate and the leaf.
 */
struct ClientCa {
  std::string name;
  unsigned char base;
  std::vector<Bytes> policies;
  Bytes root;
  Bytes inter;

  ClientCa(const std::string & n, unsigned char b, std::vector<Bytes> pol = {})
      : name(n), base(b), policies(std::move(pol)) {
    CertSpec r;
    r.subject = name + " root";
    r.issuer = name + " root";
    r.key_tag = base;
    r.signer_tag = base;
    r.ca = true;
    root = make_cert(r);
    CertSpec i;
    i.subject = name + " inter";
    i.issuer = name + " root";
    i.key_tag = static_cast<unsigned char>(base + 1);
    i.signer_tag = base;
    i.ca = true;
    i.policies = policies;
    inter = make_cert(i);
  }

  std::unique_ptr<Cred> leaf(const std::function<void(CertSpec &)> & tweak = nullptr) const {
    CertSpec l;
    l.subject = name + " client";
    l.issuer = name + " inter";
    l.key_tag = static_cast<unsigned char>(base + 2);
    l.signer_tag = static_cast<unsigned char>(base + 1);
    l.has_eku = true;
    l.eku_client = true;
    l.policies = policies;
    if (tweak) {
      tweak(l);
    }
    std::unique_ptr<Cred> c(new Cred);
    c->root = root;
    c->chain = {make_cert(l), inter};
    c->pkcs8 = ed_pkcs8(l.key_tag);
    c->name = "client";
    c->load_key();
    return c;
  }

  Bytes root_name() const { return cn_name(name + " root"); }
};

inline const Bytes kPolicy = {0x2a, 0x03, 0x04, 0x05};   /* 1.2.3.4.5 */
inline const Bytes kOtherPolicy = {0x2a, 0x03, 0x04, 0x06};

/** The certificates of a Cred, as the arrays a GTLS_Identity points at. */
struct ChainArrays {
  std::vector<const void *> ptr;
  std::vector<size_t> len;
  explicit ChainArrays(const Cred & c) {
    for (const Bytes & d : c.chain) {
      ptr.push_back(d.data());
      len.push_back(d.size());
    }
  }
};

/** A client's identities: a list, or the chain/key shorthand. */
struct ClientIds {
  std::vector<std::unique_ptr<ChainArrays>> arrays;
  std::vector<GTLS_Identity> ids;

  void list(GTLS_ContextConfig & cfg, const std::vector<const Cred *> & creds) {
    arrays.clear();
    ids.assign(creds.size(), GTLS_Identity());
    for (size_t i = 0; i < creds.size(); i++) {
      arrays.emplace_back(new ChainArrays(*creds[i]));
      ids[i].chain = arrays[i]->ptr.data();
      ids[i].chain_lens = arrays[i]->len.data();
      ids[i].chain_count = arrays[i]->ptr.size();
      ids[i].key = creds[i]->key;
    }
    cfg.identities = ids.data();
    cfg.identity_count = ids.size();
  }

  void shorthand(GTLS_ContextConfig & cfg, const Cred & c) {
    arrays.clear();
    arrays.emplace_back(new ChainArrays(c));
    cfg.chain = arrays[0]->ptr.data();
    cfg.chain_lens = arrays[0]->len.data();
    cfg.chain_count = arrays[0]->ptr.size();
    cfg.key = c.key;
  }
};

inline GTLS_ClientAuthStatus status_of(const GTLS_Conn * c, size_t * identity = nullptr) {
  GTLS_ClientAuthStatus st = GTLS_CLIENT_AUTH_REFUSED;
  size_t id = 12345;
  EXPECT_EQ(gtls_conn_client_auth(c, &st, &id), GTLS_OK);
  if (identity != nullptr) {
    *identity = id;
  }
  return st;
}

inline Bytes peer_leaf(const GTLS_Conn * c) {
  const unsigned char * der = nullptr;
  size_t n = 0;
  EXPECT_EQ(gtls_conn_peer_certificate(c, &der, &n), GTLS_OK);
  return n == 0 ? Bytes() : Bytes(der, der + n);
}

/**
 * A real pair (stream or message interface) whose server asks for a client
 * certificate in @p mode and checks it against @p anchors.
 */
template <class P>
struct Mtls {
  std::unique_ptr<Cred> server_cred = ed_cred();
  std::unique_ptr<Trust> strust;
  P p;
  ClientIds cids;
  std::vector<const unsigned char *> pol_ptr;
  std::vector<size_t> pol_len;

  Mtls(GTLS_ClientAuthMode mode, const std::vector<Bytes> & anchors) : p(*server_cred) {
    p.scfg.client_auth = mode;
    if (!anchors.empty()) {
      strust.reset(new Trust(anchors));
      p.scfg.trust = strust->store;
    }
  }

  void identities(const std::vector<const Cred *> & creds) { cids.list(p.ccfg, creds); }
  void shorthand(const Cred & c) { cids.shorthand(p.ccfg, c); }

  /** Required policies for @p cfg (the server's or the client's). */
  void require_policies(GTLS_ContextConfig & cfg, const std::vector<const Bytes *> & oids) {
    pol_ptr.clear();
    pol_len.clear();
    for (const Bytes * o : oids) {
      pol_ptr.push_back(o->data());
      pol_len.push_back(o->size());
    }
    cfg.required_policies = pol_ptr.data();
    cfg.required_policy_lens = pol_len.data();
    cfg.required_policy_count = pol_ptr.size();
  }

  GTLS_Result go(size_t chunk = 0) {
    GTLS_Result r = p.build();
    if (r != GTLS_OK) {
      return r;
    }
    p.run(chunk);
    return GTLS_OK;
  }

  std::string why() const {
    return std::string("client: ") + result_name(gtls_conn_failure(p.c.conn)) + "/" +
        std::to_string(gtls_conn_alert(p.c.conn)) + ", server: " +
        result_name(gtls_conn_failure(p.s.conn)) + "/" + std::to_string(gtls_conn_alert(p.s.conn));
  }
};

/** The handshake messages in @p b, back to back. */
inline std::vector<Bytes> split_msgs(const Bytes & b) {
  std::vector<Bytes> out;
  size_t at = 0;
  while (at + 4 <= b.size()) {
    size_t n = (static_cast<size_t>(b[at + 1]) << 16) | (static_cast<size_t>(b[at + 2]) << 8) | b[at + 3];
    if (at + 4 + n > b.size()) {
      break;
    }
    out.emplace_back(b.begin() + static_cast<long>(at), b.begin() + static_cast<long>(at + 4 + n));
    at += 4 + n;
  }
  EXPECT_EQ(at, b.size()) << "whole messages";
  return out;
}

inline GTLS_TicketKey tkey(unsigned seed) {
  GTLS_TicketKey k;
  std::memset(&k, 0, sizeof k);
  for (unsigned i = 0; i < GTLS_TICKET_KEY_NAME_LEN; i++) {
    k.name[i] = static_cast<unsigned char>(seed * 16 + i);
  }
  for (unsigned i = 0; i < GTLS_TICKET_KEY_LEN; i++) {
    k.key[i] = static_cast<unsigned char>(seed * 7 + i * 3 + 1);
  }
  k.not_before = kNow - 1000;
  k.not_after = kNow + 1000000;
  return k;
}

/** A peer policy that counts its calls, keeps what it saw, and answers @p verdict. */
struct Policy {
  int calls = 0;
  int verdict = 1;
  GTLS_PeerChain seen;
  std::vector<Bytes> chain;
  GTLS_RevocationSummary revocation_summary = GTLS_REVOCATION_NOT_RUN;   /* what peer->revocation said, if anything */
  static int fn(void * user, const GTLS_Conn * conn, const GTLS_PeerChain * peer) {
    Policy * self = static_cast<Policy *>(user);
    (void)conn;
    self->calls++;
    self->seen = *peer;
    self->revocation_summary = peer->revocation != nullptr ? peer->revocation->summary : GTLS_REVOCATION_NOT_RUN;
    self->chain.clear();
    for (size_t i = 0; i < peer->count; i++) {
      self->chain.emplace_back(peer->der[i], peer->der[i] + peer->der_len[i]);
    }
    return self->verdict;
  }
};

/** A select_identity callback: what it was shown, and what it answers. */
struct Chooser {
  int calls = 0;
  int ret = 1;
  size_t choice = 0;
  std::vector<unsigned> fit;
  size_t suggested = 0;
  std::vector<unsigned> sig_algs;
  std::vector<unsigned> sig_algs_cert;
  bool had_sig_algs_cert = false;
  Bytes authorities;
  bool had_authorities = false;
  Bytes oid_filters;
  bool had_filters = false;
  std::vector<unsigned> cert_types;
  bool had_cert_types = false;
  static int fn(void * user, const GTLS_Conn * conn, const GTLS_CertRequestInfo * r, size_t * choice) {
    Chooser * self = static_cast<Chooser *>(user);
    (void)conn;
    self->calls++;
    self->fit.assign(r->fit, r->fit + r->identity_count);
    self->suggested = r->suggested;
    self->sig_algs.assign(r->sig_algs, r->sig_algs + r->sig_alg_count);
    self->had_sig_algs_cert = r->sig_algs_cert != nullptr;
    if (r->sig_algs_cert != nullptr) {
      self->sig_algs_cert.assign(r->sig_algs_cert, r->sig_algs_cert + r->sig_alg_cert_count);
    }
    self->had_authorities = r->authorities != nullptr;
    if (r->authorities != nullptr) {
      self->authorities.assign(r->authorities, r->authorities + r->authorities_len);
    }
    self->had_filters = r->oid_filters != nullptr;
    if (r->oid_filters != nullptr) {
      self->oid_filters.assign(r->oid_filters, r->oid_filters + r->oid_filters_len);
    }
    self->had_cert_types = r->certificate_types != nullptr;
    self->cert_types.assign(r->certificate_types, r->certificate_types + r->certificate_type_count);
    *choice = self->choice;
    return self->ret;
  }
};

}  // namespace gtlstest

#endif /* GHOTI_IO_GTLS_TEST_CLIENTAUTH_H */
