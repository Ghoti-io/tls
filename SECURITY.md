# Reporting a vulnerability

Report it privately, through GitHub's private vulnerability reporting on this
repository (the Security tab, "Report a vulnerability"), rather than in a
public issue. What the peer sent (a capture or a script), the configuration,
the commit you tested and the platform are what make a report easiest to act
on.

## No support and no warranty

This library has not been released, and no version of it is supported. Nothing
here promises a response, a fix, a timeline, an advisory or credit.

The library is distributed under the GNU Lesser General Public License version
3, WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
or FITNESS FOR A PARTICULAR PURPOSE. The disclaimer of warranty and the
limitation of liability are sections 15 and 16 of the GNU General Public
License (`COPYING`), which the Lesser General Public License incorporates.
Nothing in this file, or anywhere else in the documentation, changes them.

## What is worth reporting

- A read or write outside a buffer, a use after free, or undefined behavior
  reached from what a peer sends, including one that only a sanitizer sees.
- A handshake that completes when it should not: a chain, a name, a
  signature, a Finished, a binder, a downgrade sentinel or a version that is
  accepted wrongly, or a message accepted out of its place.
- A revoked certificate accepted, a must-staple leaf accepted without a
  satisfactory staple, or an unsatisfactory staple taken as good.
- Plaintext, a secret or a key that leaves the library where it should not:
  a record sent under the wrong key, an alert in the clear after the keys
  changed, or a secret left in memory the library owned after it let go of it.
- Work or memory out of proportion to what a peer sent, beyond what
  `GTLS_Limits` allows.
- Early data accepted where RFC 8446 says it must not be, or replayed.

## Things that are deliberate

These are listed because they are the ones most likely to be mistaken for
defects. A report about one is still welcome if you think the decision is
wrong.

- **There is no way to skip certificate verification.** A context needs a
  trust store, and the chain and the name are always checked.
- **Revocation cannot be switched off.** Every ClientHello offers
  `status_request`, every peer path is checked against the staples and the
  caller's evidence store, and a revoked certificate, an unsatisfactory
  staple and a must-staple leaf without a satisfactory staple refuse the
  handshake in every mode.
- **No usable revocation evidence is a soft fail by default.** A zeroed
  `revocation_mode` is `GTLS_REVOCATION_SOFT`: the handshake goes on and the
  certificate is reported unchecked (`gtls_conn_revocation`), so a context
  that sets nothing still connects. `GTLS_REVOCATION_HARD` refuses it. This is
  the opposite of `certificate`'s default, where a zeroed policy is hard.
  `GTLS_REVOCATION_SCOPE_LEAF` checks the leaf alone, which does not meet
  NIST SP 800-52r2.
- **The library never fetches.** It does no I/O; with `revocation_fetch` a
  handshake suspends and names what to fetch, and only `http:` URLs are
  marked fetchable, since TLS to a responder would need a revocation check of
  its own. A client's must-staple is reported by a server, not enforced.
- **`status_request_v2` (RFC 6961) is not supported**, in either role. RFC
  8446 deprecates it; a TLS 1.2 server staples its leaf, and intermediates'
  status comes from the evidence store or a fetch.
- **A resumed handshake trusts the full handshake's revocation check** until
  the bound it sealed, unless the evidence store now shows a certificate of
  the path revoked or the revocation settings changed.
- **TLS 1.2 leaves out** CBC suites, RSA key transport, DHE and the FFDHE
  groups, renegotiation, the RFC 5246 master secret (only the extended master
  secret), compression, heartbeat and `TLS_FALLBACK_SCSV`, each for the
  reason `documentation/design.md` gives. Versions below 1.2 are refused.
- **A server sends no half-RTT data.** It writes nothing ahead of the
  client's Finished, early data included.
- **The test seams are not API.** `gtls_conn_start_raw` and
  `gtls_conn_set_hooks` are declared in `src/client/client_internal.h`, are not
  exported, and exist so tests can feed RFC 8448 through the shipped code.
