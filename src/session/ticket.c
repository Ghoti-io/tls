/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io TLS.
 *
 * Ghoti.io TLS is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io TLS is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file ticket.c
 *
 * Sealing and opening the ticket a server hands out. RFC 8446 section 4.6.1
 * leaves the ticket's contents to the server; RFC 5077 section 4 suggests the
 * shape this follows (a key name, an IV, the encrypted state, a MAC, here an
 * AEAD tag).
 */

#include <ghoti.io/tls/macros.h>

#include "../core/core_internal.h"
#include "session_internal.h"

#include <ghoti.io/security/aes_gcm.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/cutil/allocator.h>

#include <string.h>

/** The additional data begins with this label, so a ticket cannot be passed for another use of the key. */
static const char ticket_label[] = "ghoti.io tls ticket v1";

_Static_assert(sizeof ticket_label - 1u + GTLS_TICKET_KEY_NAME_LEN + GTLS_TICKET_NONCE_LEN <= GTLS_TICKET_AAD_MAX,
    "the additional data fits its work area");
/* A ticket that passes the length gate in gtls_ticket_open has a state of at
 * least this many bytes: enough for the version, the suite and the PSK length,
 * which the decoder reads before it checks anything else. */
_Static_assert(GTLS_TICKET_MIN - GTLS_TICKET_KEY_NAME_LEN - GTLS_TICKET_NONCE_LEN - GTLS_TICKET_TAG_LEN >= 1u + 2u + 1u,
    "the shortest state holds the fixed head");
/* The 1.2 state lies inside the 1.3 state's bounds, so adding it moved
 * neither: a ticket of either kind is between the two lengths 1.3 set. */
_Static_assert(GTLS_TICKET_PLAIN12_MAX <= GTLS_TICKET_PLAIN13_MAX && GTLS_TICKET_PLAIN12_MIN >= GTLS_TICKET_PLAIN13_MIN,
    "the 1.2 state fits the 1.3 state's length bounds");
/* The decoder reads a whole fixed head and then two length-prefixed strings
 * of up to 255 bytes before it compares the cursor with the state's length;
 * the work area's slack past the longest state covers that from the shortest. */
_Static_assert(1u + 2u + 2u + GTLS_TLS12_MASTER_LEN + 1u + 8u + 4u + 1u + 255u + 1u + 255u <=
        GTLS_TICKET_PLAIN_MAX + 256u, "a 1.2 decode never reads past the work area");

/* An identifier is sealed as its octets, which are all its bytes. */
_Static_assert(sizeof(GCERT_RevocationId) == GTLS_REV_ID_LEN, "an identifier is its octets, with no padding");

static size_t build_aad(unsigned char * aad, const unsigned char * name,
    const unsigned char * nonce) {
  size_t n = sizeof ticket_label - 1u;

  memcpy(aad, ticket_label, n);
  memcpy(aad + n, name, GTLS_TICKET_KEY_NAME_LEN);
  n += GTLS_TICKET_KEY_NAME_LEN;
  memcpy(aad + n, nonce, GTLS_TICKET_NONCE_LEN);
  return n + GTLS_TICKET_NONCE_LEN;
}

const GTLS_TicketKey * gtls_ticket_sealing_key(const GTLS_TicketKey * keys,
    size_t count, int64_t now) {
  const GTLS_TicketKey * best = NULL;
  size_t i;

  for (i = 0; keys != NULL && i < count; i++) {
    if (keys[i].not_before <= now && now < keys[i].not_after &&
        (best == NULL || keys[i].not_before > best->not_before)) {
      best = &keys[i];
    }
  }
  return best;
}

static void put64(unsigned char * p, int64_t v) {
  uint64_t u = (uint64_t)v;
  unsigned i;

  for (i = 0; i < 8u; i++) {
    p[i] = (unsigned char)(u >> (56u - 8u * i));
  }
}

static int64_t get64(const unsigned char * p) {
  uint64_t u = 0;
  unsigned i;

  for (i = 0; i < 8u; i++) {
    u = (u << 8) | p[i];
  }
  return (int64_t)u;
}

static void put32(unsigned char * p, uint32_t v) {
  p[0] = (unsigned char)(v >> 24);
  p[1] = (unsigned char)(v >> 16);
  p[2] = (unsigned char)(v >> 8);
  p[3] = (unsigned char)v;
}

static uint32_t get32(const unsigned char * p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void put16(unsigned char * p, size_t v) {
  p[0] = (unsigned char)(v >> 8);
  p[1] = (unsigned char)v;
}

/** The bytes of @p p's identity: the fixed part, each policy with its length, the revocation, then the leaf. */
static size_t identity_len(const GTLS_TicketPlain * p) {
  size_t n = GTLS_TICKET_ID_FIXED + p->leaf_len;
  size_t i;

  for (i = 0; i < p->policies.count && i < GCERT_X509_POLICY_SET_MAX; i++) {
    n += 2u + p->policies.oid_len[i];
  }
  if (p->rev) {
    n += 8u + 1u + (p->rev_id_count <= GTLS_REV_IDS_MAX ? p->rev_id_count : 0u) * GTLS_REV_ID_LEN;
  }
  return n;
}

/** The length of @p p's state: the fixed head, the ALPN protocol and name, and an identity. */
static size_t state_len(const GTLS_TicketPlain * p) {
  size_t n;

  if (p->version == 0x0303u) {
    n = 1u + 2u + 2u + GTLS_TLS12_MASTER_LEN + 1u + 8u + 4u;
  } else {
    n = 1u + 2u + 1u + p->psk_len + 4u + 8u + 4u +
        (p->max_early_data != 0 || p->identity ? 4u : 0u);
  }
  n += 1u + p->alpn_len + 1u + p->sni_len;
  return p->identity ? n + identity_len(p) : n;
}

size_t gtls_ticket_sealed_len(const GTLS_TicketPlain * p) {
  return GTLS_TICKET_KEY_NAME_LEN + GTLS_TICKET_NONCE_LEN + state_len(p) + GTLS_TICKET_TAG_LEN;
}

/** 1 for an identifier ::gcert_revocation_id could have made: a serial of 1 to 20 octets. */
static int rev_id_ok(const GCERT_RevocationId * id) {
  return id->serial_len >= 1u && id->serial_len <= GCERT_REVOCATION_ID_SERIAL_MAX;
}

/**
 * 1 when @p p's identity can be encoded: a certificate, a policy set as RFC
 * 5280 makes one, and with a revocation, 1 to GTLS_REV_IDS_MAX identifiers.
 */
static int identity_ok(const GTLS_TicketPlain * p) {
  size_t i;

  if (p->leaf == NULL || p->leaf_len == 0 || p->policies.count > GCERT_X509_POLICY_SET_MAX ||
      (p->policies.any_policy && p->policies.count != 0)) {
    return 0;
  }
  if (p->rev && (p->rev_ids == NULL || p->rev_id_count == 0 ||
          p->rev_id_count > GTLS_REV_IDS_MAX)) {
    return 0;
  }
  for (i = 0; p->rev && i < p->rev_id_count; i++) {
    if (!rev_id_ok(&p->rev_ids[i])) {
      return 0;
    }
  }
  for (i = 0; i < p->policies.count; i++) {
    if (p->policies.oid[i] == NULL || p->policies.oid_len[i] == 0 ||
        p->policies.oid_len[i] > GTLS_TICKET_WIRE_MAX) {
      return 0;
    }
  }
  return 1;
}

/** Write @p p's state at @p plain; @p plain has state_len(p) bytes. */
static void encode_state(const GTLS_TicketPlain * p, unsigned char * plain) {
  size_t n = 0;
  size_t i;

  if (p->version == 0x0303u) {
    plain[n++] = (unsigned char)(!p->identity ? GTLS_TICKET_STATE_VERSION_TLS12
        : p->rev ? GTLS_TICKET_STATE_VERSION_REV12 : GTLS_TICKET_STATE_VERSION_ID12);
    plain[n++] = 0x03;
    plain[n++] = 0x03;
    plain[n++] = (unsigned char)(p->suite >> 8);
    plain[n++] = (unsigned char)p->suite;
    memcpy(plain + n, p->master, GTLS_TLS12_MASTER_LEN);
    n += GTLS_TLS12_MASTER_LEN;
    plain[n++] = (unsigned char)p->ems;
    put64(plain + n, p->issued);
    n += 8;
    put32(plain + n, p->lifetime);
    n += 4;
  } else {
    plain[n++] = (unsigned char)(p->identity
            ? (p->rev ? GTLS_TICKET_STATE_VERSION_REV13 : GTLS_TICKET_STATE_VERSION_ID13)
        : p->max_early_data != 0 ? GTLS_TICKET_STATE_VERSION_EARLY : GTLS_TICKET_STATE_VERSION);
    plain[n++] = (unsigned char)(p->suite >> 8);
    plain[n++] = (unsigned char)p->suite;
    plain[n++] = (unsigned char)p->psk_len;
    memcpy(plain + n, p->psk, p->psk_len);
    n += p->psk_len;
    put32(plain + n, p->age_add);
    n += 4;
    put64(plain + n, p->issued);
    n += 8;
    put32(plain + n, p->lifetime);
    n += 4;
    if (p->max_early_data != 0 || p->identity) {
      put32(plain + n, p->max_early_data);
      n += 4;
    }
  }
  plain[n++] = (unsigned char)p->alpn_len;
  memcpy(plain + n, p->alpn, p->alpn_len);
  n += p->alpn_len;
  plain[n++] = (unsigned char)p->sni_len;
  memcpy(plain + n, p->sni, p->sni_len);
  n += p->sni_len;
  if (!p->identity) {
    return;
  }
  put64(plain + n, p->not_after);
  n += 8;
  memcpy(plain + n, p->fingerprint, GTLS_TICKET_FP_LEN);
  n += GTLS_TICKET_FP_LEN;
  plain[n++] = (unsigned char)((p->policies.any_policy ? GTLS_TICKET_POLICY_ANY : 0u) |
      (p->policies.explicit_policy ? GTLS_TICKET_POLICY_EXPLICIT : 0u));
  plain[n++] = (unsigned char)p->policies.count;
  for (i = 0; i < p->policies.count; i++) {
    put16(plain + n, p->policies.oid_len[i]);
    n += 2;
    memcpy(plain + n, p->policies.oid[i], p->policies.oid_len[i]);
    n += p->policies.oid_len[i];
  }
  if (p->rev) {
    put64(plain + n, p->rev_bound);
    n += 8;
    plain[n++] = (unsigned char)p->rev_id_count;
    memcpy(plain + n, p->rev_ids, p->rev_id_count * GTLS_REV_ID_LEN);
    n += p->rev_id_count * GTLS_REV_ID_LEN;
  }
  memcpy(plain + n, p->leaf, p->leaf_len);
}

GTLS_Result gtls_ticket_seal(const GTLS_TicketKey * keys, size_t count,
    int64_t now, const unsigned char * nonce, const GTLS_TicketPlain * p,
    unsigned char * out, size_t cap, size_t * out_len, GTLS_TicketScratch * w) {
  const GTLS_TicketKey * key = gtls_ticket_sealing_key(keys, count, now);
  unsigned char * plain;
  size_t n;
  size_t total;
  size_t aad_len;
  GTLS_Result result;

  if (key == NULL || nonce == NULL || p == NULL || out == NULL || out_len == NULL ||
      w == NULL || p->alpn_len > sizeof p->alpn || p->sni_len > sizeof p->sni ||
      p->lifetime > GTLS_TICKET_LIFETIME_MAX) {
    return GTLS_ERR_INVALID;
  }
  if (p->version == 0x0303u) {
    if (!gtls_tls12_suite_params(p->suite, NULL, NULL, NULL, NULL) ||
        (p->ems != 0 && p->ems != 1)) {
      return GTLS_ERR_INVALID;
    }
  } else if (p->version != 0x0304u || gtls_suite_hash(p->suite) == GTLS_HASH_NONE ||
             p->psk_len != gtls_hash_len(gtls_suite_hash(p->suite))) {
    return GTLS_ERR_INVALID;
  }
  if (p->identity && !identity_ok(p)) {
    return GTLS_ERR_INVALID;
  }
  n = state_len(p);
  total = gtls_ticket_sealed_len(p);
  if (cap < total || total > GTLS_TICKET_WIRE_MAX) {
    return GTLS_ERR_LIMIT;
  }
  /* The state is written where its ciphertext goes and encrypted there, so
   * its only copy in the clear is the one the cipher overwrites. */
  plain = out + GTLS_TICKET_KEY_NAME_LEN + GTLS_TICKET_NONCE_LEN;
  encode_state(p, plain);
  memcpy(out, key->name, GTLS_TICKET_KEY_NAME_LEN);
  memcpy(out + GTLS_TICKET_KEY_NAME_LEN, nonce, GTLS_TICKET_NONCE_LEN);
  aad_len = build_aad(w->aad, key->name, nonce);
  result = gtls_from_gsec(gsec_aes_gcm_encrypt(key->key, GTLS_TICKET_KEY_LEN, nonce,
      GTLS_TICKET_NONCE_LEN, w->aad, aad_len, plain, n, plain, plain + n, GTLS_TICKET_TAG_LEN));
  if (result == GTLS_OK) {
    *out_len = total;
  } else {
    (void)gsec_wipe(out, total);
  }
  /* The one place the additional data is wiped, on every path out. */
  (void)gsec_wipe(w->aad, sizeof w->aad);
  return result;
}

static uint16_t get16(const unsigned char * p) {
  return (uint16_t)(((unsigned)p[0] << 8) | p[1]);
}

/**
 * Decode the identity that follows the name in a state of version 4 to 7
 * (@p rev for 6 and 7, which carry a revocation): @p plain has @p n bytes
 * and the identity starts at @p at. Every read is checked against @p n,
 * since a certificate and up to 64 policies run far past any slack. The
 * leaf, the policies and the identifiers are copied into one block from
 * @p allocator, which @p t then owns.
 *
 * @return GTLS_OK; GTLS_ERR_MISMATCH for an identity that does not decode;
 *   GTLS_ERR_OOM.
 */
static GTLS_Result decode_identity(const unsigned char * plain, size_t n, size_t at,
    int rev, GTLS_TicketPlain * t, const GTLS_Allocator * allocator) {
  size_t first;
  size_t policy_bytes = 0;
  size_t rev_at = 0;
  size_t id_bytes = 0;
  size_t off;
  unsigned flags;
  size_t i;

  if (at > n || n - at < GTLS_TICKET_ID_FIXED) {
    return GTLS_ERR_MISMATCH;
  }
  t->not_after = get64(plain + at);
  at += 8;
  memcpy(t->fingerprint, plain + at, GTLS_TICKET_FP_LEN);
  at += GTLS_TICKET_FP_LEN;
  flags = plain[at++];
  t->policies.count = plain[at++];
  if ((flags & ~(GTLS_TICKET_POLICY_ANY | GTLS_TICKET_POLICY_EXPLICIT)) != 0 ||
      t->policies.count > GCERT_X509_POLICY_SET_MAX ||
      ((flags & GTLS_TICKET_POLICY_ANY) != 0 && t->policies.count != 0)) {
    return GTLS_ERR_MISMATCH;
  }
  t->policies.any_policy = (flags & GTLS_TICKET_POLICY_ANY) != 0;
  t->policies.explicit_policy = (flags & GTLS_TICKET_POLICY_EXPLICIT) != 0;
  first = at;
  for (i = 0; i < t->policies.count; i++) {
    size_t len;

    if (n - at < 2u) {
      return GTLS_ERR_MISMATCH;
    }
    len = get16(plain + at);
    at += 2;
    if (len == 0 || n - at < len) {
      return GTLS_ERR_MISMATCH;
    }
    at += len;
    policy_bytes += len;
  }
  if (rev) {
    if (n - at < 8u + 1u) {
      return GTLS_ERR_MISMATCH;
    }
    t->rev_bound = get64(plain + at);
    at += 8;
    t->rev_id_count = plain[at++];
    if (t->rev_id_count == 0 || t->rev_id_count > GTLS_REV_IDS_MAX ||
        n - at < t->rev_id_count * GTLS_REV_ID_LEN) {
      return GTLS_ERR_MISMATCH;
    }
    rev_at = at;
    id_bytes = t->rev_id_count * GTLS_REV_ID_LEN;
    for (i = 0; i < t->rev_id_count; i++) {
      GCERT_RevocationId id;

      memcpy(&id, plain + at, GTLS_REV_ID_LEN);
      if (!rev_id_ok(&id)) {
        return GTLS_ERR_MISMATCH;
      }
      at += GTLS_REV_ID_LEN;
    }
    t->rev = 1;
  }
  /* The certificate is the rest of the state, and there is one. */
  if (n == at) {
    return GTLS_ERR_MISMATCH;
  }
  t->leaf_len = n - at;
  t->id_block_len = t->leaf_len + policy_bytes + id_bytes;
  t->id_block = gcu_allocator_malloc(allocator, t->id_block_len);
  if (t->id_block == NULL) {
    return GTLS_ERR_OOM;
  }
  memcpy(t->id_block, plain + at, t->leaf_len);
  t->leaf = t->id_block;
  off = t->leaf_len;
  at = first;
  for (i = 0; i < t->policies.count; i++) {
    size_t len = get16(plain + at);

    memcpy(t->id_block + off, plain + at + 2u, len);
    t->policies.oid[i] = t->id_block + off;
    t->policies.oid_len[i] = len;
    off += len;
    at += 2u + len;
  }
  if (rev) {
    /* An identifier is octets only, so any offset holds one. */
    memcpy(t->id_block + off, plain + rev_at, id_bytes);
    t->rev_ids = (const GCERT_RevocationId *)(const void *)(t->id_block + off);
  }
  t->identity = 1;
  return GTLS_OK;
}

/* The head of a state (its fixed fields, the ALPN protocol and the name) is
 * read at offsets below this, whatever its length bytes say: a state longer
 * than the work area is decrypted into a block that holds at least this, so
 * the head's reads stay inside it. */
_Static_assert(1u + 2u + 1u + GTLS_HASH_MAX + 4u + 8u + 4u + 4u + 1u + 255u + 1u + 255u <=
        GTLS_TICKET_PLAIN_MAX, "the head of any state is read within GTLS_TICKET_PLAIN_MAX bytes");

GTLS_Result gtls_ticket_open(const GTLS_TicketKey * keys, size_t count,
    int64_t now, uint16_t want, const unsigned char * ticket, size_t len,
    GTLS_TicketPlain * out, GTLS_TicketScratch * w, const GTLS_Allocator * allocator) {
  const GTLS_TicketKey * key = NULL;
  unsigned char * plain;
  unsigned char * big = NULL;
  GTLS_TicketPlain * t;
  size_t i;
  size_t n;
  size_t at = 0;
  size_t aad_len;
  unsigned version;
  int with_identity;
  int with_rev;
  GSEC_Result opened;
  GTLS_Result result = GTLS_ERR_MISMATCH;

  if (ticket == NULL || out == NULL || w == NULL || allocator == NULL ||
      len < GTLS_TICKET_MIN || len > GTLS_TICKET_WIRE_MAX) {
    return GTLS_ERR_MISMATCH;
  }
  for (i = 0; keys != NULL && i < count; i++) {
    if (now < keys[i].not_after &&
        gsec_equal(keys[i].name, ticket, GTLS_TICKET_KEY_NAME_LEN) == GSEC_OK) {
      key = &keys[i];
      break;
    }
  }
  if (key == NULL) {
    return GTLS_ERR_MISMATCH;
  }
  t = &w->decoded;
  n = len - GTLS_TICKET_KEY_NAME_LEN - GTLS_TICKET_NONCE_LEN - GTLS_TICKET_TAG_LEN;
  if (n <= GTLS_TICKET_PLAIN_MAX) {
    plain = w->plain;
  } else {
    /* Only a state with an identity is this long, and its head is read below
     * GTLS_TICKET_PLAIN_MAX, inside the block. */
    big = gcu_allocator_malloc(allocator, n);
    if (big == NULL) {
      return GTLS_ERR_OOM;
    }
    plain = big;
  }
  /* The name the ticket carries is authenticated, whichever key was found by it. */
  aad_len = build_aad(w->aad, ticket, ticket + GTLS_TICKET_KEY_NAME_LEN);
  opened = gsec_aes_gcm_decrypt(key->key, GTLS_TICKET_KEY_LEN,
      ticket + GTLS_TICKET_KEY_NAME_LEN, GTLS_TICKET_NONCE_LEN, w->aad, aad_len,
      ticket + GTLS_TICKET_KEY_NAME_LEN + GTLS_TICKET_NONCE_LEN, n, plain,
      ticket + GTLS_TICKET_KEY_NAME_LEN + GTLS_TICKET_NONCE_LEN + n, GTLS_TICKET_TAG_LEN);
  if (opened != GSEC_OK) {
    goto done; /* the primitive wiped the plaintext of a tag that failed */
  }
  /* Decode strictly: the sealer wrote it, but a key shared with another
   * version of this code, or another program, would still have to be read
   * with the bounds checked. The work area is longer than any state without
   * an identity by more than the most a read of the head can run on (a length
   * byte of 255, twice), and is zero past what was decrypted, so a state that
   * is cut short is read to the end of its fields and the cursor ends up past
   * n. The exact-length test at the end then refuses it, as it refuses one
   * with bytes after its last field: that one test is the whole check of the
   * head, and the cursor never has to be compared with n anywhere else in it
   * (a guard before each read would be refused twice, and no test could tell
   * the first from the second). An identity follows the head of states 4 and
   * 5, and is read with every bound checked (decode_identity). */
  memset(t, 0, sizeof *t);
  version = plain[at++];
  with_rev = version == GTLS_TICKET_STATE_VERSION_REV12 ||
      version == GTLS_TICKET_STATE_VERSION_REV13;
  with_identity = with_rev || version == GTLS_TICKET_STATE_VERSION_ID12 ||
      version == GTLS_TICKET_STATE_VERSION_ID13;
  if (version == GTLS_TICKET_STATE_VERSION_TLS12 || version == GTLS_TICKET_STATE_VERSION_ID12 ||
      version == GTLS_TICKET_STATE_VERSION_REV12) {
    /* A 1.2 state is opened only where a 1.2 ticket is expected. */
    if (want != 0x0303u || plain[at] != 0x03u || plain[at + 1u] != 0x03u) {
      goto done;
    }
    at += 2;
    t->version = 0x0303u;
    t->suite = ((uint32_t)plain[at] << 8) | plain[at + 1u];
    at += 2;
    if (!gtls_tls12_suite_params(t->suite, NULL, NULL, NULL, NULL)) {
      goto done;
    }
    memcpy(t->master, plain + at, GTLS_TLS12_MASTER_LEN);
    at += GTLS_TLS12_MASTER_LEN;
    t->ems = plain[at++];
    if (t->ems > 1) {
      goto done;
    }
    t->issued = get64(plain + at);
    at += 8;
    t->lifetime = get32(plain + at);
    at += 4;
  } else {
    /* And a 1.3 one only where a 1.3 PSK is. */
    if (want != 0x0304u ||
        (version != GTLS_TICKET_STATE_VERSION && version != GTLS_TICKET_STATE_VERSION_EARLY &&
         version != GTLS_TICKET_STATE_VERSION_ID13 && version != GTLS_TICKET_STATE_VERSION_REV13)) {
      goto done;
    }
    t->version = 0x0304u;
    t->suite = ((uint32_t)plain[at] << 8) | plain[at + 1u];
    at += 2;
    t->psk_len = plain[at++];
    if (gtls_suite_hash(t->suite) == GTLS_HASH_NONE ||
        t->psk_len != gtls_hash_len(gtls_suite_hash(t->suite))) {
      goto done;
    }
    memcpy(t->psk, plain + at, t->psk_len);
    at += t->psk_len;
    t->age_add = get32(plain + at);
    at += 4;
    t->issued = get64(plain + at);
    at += 8;
    t->lifetime = get32(plain + at);
    at += 4;
    if (version != GTLS_TICKET_STATE_VERSION) {
      t->max_early_data = get32(plain + at);
      at += 4;
    }
  }
  t->alpn_len = plain[at++];
  if (t->lifetime > GTLS_TICKET_LIFETIME_MAX) {
    goto done;
  }
  memcpy(t->alpn, plain + at, t->alpn_len);
  at += t->alpn_len;
  t->sni_len = plain[at++];
  memcpy(t->sni, plain + at, t->sni_len);
  if (!with_identity) {
    if (n - at != t->sni_len) {
      goto done;
    }
  } else {
    /* The identity starts after the name, and decode_identity refuses a
     * start past the end, so a name that claims more than is left is
     * refused there. It allocates its block last, after every check, so a
     * refusal leaves nothing to release. */
    result = decode_identity(plain, n, at + t->sni_len, with_rev, t, allocator);
    if (result != GTLS_OK) {
      goto done;
    }
  }
  *out = *t;
  result = GTLS_OK;
done:
  /* The one place the work area and the block are wiped, on every path out.
   * The decoded state's block, if any, now belongs to @p out. */
  (void)gsec_wipe(w->plain, sizeof w->plain);
  (void)gsec_wipe(w->aad, sizeof w->aad);
  (void)gsec_wipe(&w->decoded, sizeof w->decoded);
  if (big != NULL) {
    (void)gsec_wipe(big, n);
    gcu_allocator_free(allocator, big);
  }
  return result;
}

void gtls_ticket_plain_release(const GTLS_Allocator * allocator, GTLS_TicketPlain * p) {
  if (p->id_block != NULL) {
    /* The client's certificate, its policies and its revocation identifiers. */
    (void)gsec_wipe(p->id_block, p->id_block_len);
    gcu_allocator_free(allocator, p->id_block);
  }
  p->id_block = NULL;
  p->id_block_len = 0;
  p->leaf = NULL;
  p->leaf_len = 0;
  memset(&p->policies, 0, sizeof p->policies);
  p->identity = 0;
  p->rev = 0;
  p->rev_bound = 0;
  p->rev_ids = NULL;
  p->rev_id_count = 0;
}

int gtls_ticket_fresh(const GTLS_TicketPlain * p, int64_t now,
    uint32_t obfuscated_age, uint32_t window_ms) {
  uint64_t elapsed_s;
  int64_t server_ms;
  int64_t client_ms;
  int64_t diff;

  if (p->lifetime > GTLS_TICKET_LIFETIME_MAX) {
    return 0;
  }
  if (now >= p->issued) {
    /* Unsigned subtraction: exact when now >= issued, whatever the signs. */
    elapsed_s = (uint64_t)now - (uint64_t)p->issued;
    if (elapsed_s >= p->lifetime) {
      return 0; /* expired (the first second past the lifetime is already too late) */
    }
    server_ms = (int64_t)(elapsed_s * 1000u);
  } else {
    /* Issued in the future: a clock that moved back, or a forged ticket. Only
     * the window's worth of it is forgiven. */
    elapsed_s = (uint64_t)p->issued - (uint64_t)now;
    if (elapsed_s > GTLS_TICKET_AGE_WINDOW_MAX) {
      return 0;
    }
    server_ms = -(int64_t)(elapsed_s * 1000u);
  }
  /* The client's age is the obfuscated one minus the ticket's age_add,
   * modulo 2^32 (RFC 8446 section 4.2.11.1). */
  client_ms = (int64_t)(uint32_t)(obfuscated_age - p->age_add);
  diff = client_ms - server_ms;
  if (diff < 0) {
    diff = -diff;
  }
  return diff <= (int64_t)window_ms;
}
