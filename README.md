# Ghoti.io TLS

Secure connections, for clients and servers, using TLS 1.3 and TLS 1.2. The
library never touches a socket: you hand it the bytes that arrived, and it hands
you the bytes to send. That lets it work with any network code you already have.

It is written in C17, works from C++, and is part of the
[Ghoti.io suite](https://github.com/Ghoti-io/suite). If you would rather not
move the bytes yourself, [Ghoti.io Net](https://github.com/Ghoti-io/net) does
that part.

> The server's certificate and host name are always checked, and there is no way
> to turn that off. A certificate whose revocation status is unknown is accepted
> by default; see [Good to know](#good-to-know). The code has had no outside
> security audit, and it comes with no warranty.

**Contents:** [A first look](#a-first-look) · [Get it](#get-it) · [What's in the box](#whats-in-the-box) · [Set up a server](#set-up-a-server) · [Good to know](#good-to-know) · [Learn more](#learn-more) · [Platforms](#platforms-and-status) · [Working on TLS](#working-on-tls)

## A first look

This program, `show.c`, fetches a web page over TLS 1.3. The network code is for
Linux and other Unix systems.

```c
#define _POSIX_C_SOURCE 200809L
#include <ghoti.io/tls/tls.h>
#include <netdb.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int dial(const char * host, const char * port) {
  struct addrinfo hints = {.ai_socktype = SOCK_STREAM};
  struct addrinfo * list = NULL;
  int fd = -1;
  if (getaddrinfo(host, port, &hints, &list) != 0) {
    return -1;
  }
  for (struct addrinfo * a = list; a && fd < 0; a = a->ai_next) {
    fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
    if (fd >= 0 && connect(fd, a->ai_addr, a->ai_addrlen) != 0) {
      close(fd);
      fd = -1;
    }
  }
  freeaddrinfo(list);
  return fd;
}

// Send everything the library has waiting.
static void flush(int fd, GTLS_Conn * conn) {
  const unsigned char * out;
  size_t length;
  while (gtls_conn_stream_output(conn, &out, &length) == GTLS_OK && length) {
    ssize_t sent = send(fd, out, length, MSG_NOSIGNAL);
    if (sent <= 0) {
      return;
    }
    gtls_conn_stream_consume(conn, (size_t)sent);
  }
}

static GTLS_Result fetch(int fd, GTLS_Conn * conn, const char * host) {
  unsigned char in[4096], page[4096];
  bool asked = false;

  GTLS_Result result = gtls_conn_start(conn);
  while (result == GTLS_OK) {
    if (gtls_conn_is_connected(conn) && !asked) {
      char request[512];
      size_t written;
      snprintf(request, sizeof request,
          "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host);
      result = gtls_conn_write(conn, request, strlen(request), &written);
      asked = true;
    }
    flush(fd, conn);

    ssize_t got = recv(fd, in, sizeof in, 0);
    if (got <= 0) {
      return gtls_conn_stream_eof(conn);  // An error if we were cut off.
    }
    for (size_t used = 0; result == GTLS_OK && used < (size_t)got;) {
      size_t taken = 0;
      result = gtls_conn_stream_feed(conn, in + used, (size_t)got - used,
          (int64_t)time(NULL), &taken);
      used += taken;

      size_t length = 0;
      while (result == GTLS_OK
          && (result = gtls_conn_read(conn, page, sizeof page, &length))
              == GTLS_OK && length) {
        fwrite(page, 1, length, stdout);
      }
    }
  }
  flush(fd, conn);  // After a failure, this tells the server why.
  return result == GTLS_ERR_CLOSED ? GTLS_OK : result;  // CLOSED: a clean end.
}

int main(int argc, char ** argv) {
  const char * host = argc > 1 ? argv[1] : "example.com";
  GCERT_TrustStore * roots = NULL;
  GTLS_Context * context = NULL;
  GTLS_Conn * conn = NULL;
  GTLS_ContextConfig config;
  int status = 1;

  // The certificate authorities we trust: here, the operating system's.
  gtls_context_config_default(&config);
  if (gcert_trust_new(NULL, NULL, &roots) == GCERT_OK
      && gcert_trust_add_system(roots, NULL, NULL) == GCERT_OK) {
    config.trust = roots;
  }

  if (gtls_context_new(NULL, &config, &context) != GTLS_OK
      || gtls_conn_new(context, host, strlen(host), &conn) != GTLS_OK) {
    fprintf(stderr, "could not set up TLS\n");
  }
  else {
    int fd = dial(host, "443");
    if (fd < 0) {
      fprintf(stderr, "could not connect to %s\n", host);
    }
    else {
      GTLS_Result result = fetch(fd, conn, host);
      if (result == GTLS_OK) {
        status = 0;
      }
      else {
        fprintf(stderr, "%s: %s\n", host, gtls_result_string(result));
      }
      close(fd);
    }
  }

  gtls_conn_free(conn);
  gtls_context_free(context);
  gcert_trust_free(roots);
  return status;
}
```

`./show example.com` prints the server's reply, headers first. If the
certificate is expired, is for another host or comes from an authority you don't
trust, it prints the reason instead, and the request is never sent.

## Get it

TLS comes with the Ghoti.io suite. Follow the
[suite's instructions](https://github.com/Ghoti-io/suite) to build and install
the libraries, then compile your program with:

```bash
cc -o show show.c $(pkg-config --cflags --libs ghoti.io-tls-0)
```

The suite's "Use a library in your program" section covers the setup this
command needs.

## What's in the box

All headers live under `<ghoti.io/tls/...>`, and `tls.h` includes every one of
them.

| I want to... | Header | Start with |
| --- | --- | --- |
| Choose versions, trusted roots, certificates and other settings | [`context.h`](include/ghoti.io/tls/context.h) | `gtls_context_config_default()`, `gtls_context_new()` |
| Start a connection, and see what was agreed or why it failed | [`conn.h`](include/ghoti.io/tls/conn.h) | `gtls_conn_new()`, `gtls_conn_new_server()` |
| Send and receive over TCP or any other byte stream | [`record.h`](include/ghoti.io/tls/record.h) | `gtls_conn_stream_feed()`, `gtls_conn_read()`, `gtls_conn_write()` |
| Reconnect faster with a saved session | [`session.h`](include/ghoti.io/tls/session.h) | `gtls_conn_session()`, `gtls_conn_set_session()` |
| Send proof that my certificate is not revoked (OCSP stapling) | [`status.h`](include/ghoti.io/tls/status.h) | `gtls_status_store_new()` |
| Cap what a peer can make me store or compute | [`core.h`](include/ghoti.io/tls/core.h) | `gtls_limits_default()` |
| Build QUIC on top: raw handshake messages and keys | [`conn.h`](include/ghoti.io/tls/conn.h), [`schedule.h`](include/ghoti.io/tls/schedule.h) | `gtls_conn_feed()`, `gtls_conn_secret()` |

It also supports:

- **ALPN**, to agree on a protocol such as `h2`: the `alpn` setting.
- **Client certificates**: `client_auth` on a server, and `identities` on a
  client. A TLS 1.3 server can also ask later, with
  `gtls_conn_request_client_auth()`.
- **Post-quantum key exchange** in TLS 1.3, on by default: X25519 or P-256
  combined with ML-KEM-768 (RFC 10024). P-384 with ML-KEM-1024 is off by
  default: list `GTLS_GROUP_SECP384R1MLKEM1024` in `groups`.
- **SLH-DSA signatures** (FIPS 205) in TLS 1.3, off by default: name the
  schemes in `sig_algs` and raise the size limits. Their specification is still
  an Internet-Draft that may change, and their signatures are large and slow
  ([details](documentation/design.md#slh-dsa)).
- **Early data** (0-RTT), off by default.

## Set up a server

A server uses the same loop as the client above. Only the setup differs: it
needs its certificate and private key, and calls `gtls_conn_new_server()` for
each connection it accepts.

```c
#include <ghoti.io/security/security.h>
#include <ghoti.io/tls/tls.h>
#include <stdio.h>

static size_t read_file(const char * path, char * out, size_t capacity) {
  FILE * file = fopen(path, "rb");
  size_t length = file ? fread(out, 1, capacity, file) : 0;
  if (file) {
    fclose(file);
  }
  return length;
}

int main(void) {
  static char text[65536];
  static unsigned char leaf[GCERT_X509_DER_MAX];
  size_t leaf_length = 0;
  GCERT_Key * key = NULL;
  GTLS_Context * context = NULL;
  GTLS_Conn * conn = NULL;

  size_t length = read_file("cert.pem", text, sizeof text);
  GCERT_Result loaded = gcert_pem_decode(text, length, leaf, sizeof leaf,
      &leaf_length, NULL, 0);
  if (loaded == GCERT_OK) {
    length = read_file("key.pem", text, sizeof text);
    loaded = gcert_key_from_pem(NULL, text, length, NULL, 0, NULL, &key);
    gsec_wipe(text, sizeof text);  // It held the private key.
  }
  if (loaded != GCERT_OK) {
    fprintf(stderr, "certificate or key: %s\n", gcert_result_string(loaded));
    return 1;
  }

  // Your certificate first, then any intermediate ones.
  const void * chain[] = {leaf};
  const size_t chain_lengths[] = {leaf_length};

  GTLS_ContextConfig config;
  gtls_context_config_default(&config);
  config.role = GTLS_ROLE_SERVER;
  config.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
  config.chain = chain;
  config.chain_lens = chain_lengths;
  config.chain_count = 1;
  config.key = key;

  // Make one context, then one connection for each client.
  GTLS_Result result = gtls_context_new(NULL, &config, &context);
  if (result == GTLS_OK) {
    result = gtls_conn_new_server(context, &conn);
  }
  if (result == GTLS_OK) {
    result = gtls_conn_start(conn);
  }
  printf("%s\n", result == GTLS_OK ? "ready for a client"
                                   : gtls_result_string(result));

  gtls_conn_free(conn);
  gtls_context_free(context);
  gcert_key_free(key);
  return result == GTLS_OK ? 0 : 1;
}
```

It prints `ready for a client`. To see a server and client with real sockets,
read [`examples/echo.c`](examples/echo.c), whose opening comment lists all its
options. [`examples/handshake.c`](examples/handshake.c) shows the interface meant
for QUIC.

## Good to know

- **An unknown revocation status is accepted by default.** A certificate known to
  be revoked is always refused, and so is one that an out-of-date revocation
  list says was revoked for good, unless its issuer has said since that it is
  good. When there is no usable evidence either way,
  the connection goes on. `gtls_conn_revocation()` tells you which it was and
  what the answer rested on. Set `revocation_mode` to `GTLS_REVOCATION_HARD` to
  refuse the unknown ones too. (The Certificate library's own
  default is the opposite.) The library never downloads evidence: it can pause
  and tell you what to fetch, with the `revocation_fetch` setting.
- **TLS 1.2 is off until you turn it on,** with the `versions` setting. Nothing
  older than 1.2 is supported.
- **Send what is waiting, even after a failure.** The last output is often the
  alert that tells the other side what went wrong.
- **An early end is an error.** `gtls_conn_stream_eof()` returns
  `GTLS_ERR_TRUNCATED` if the other side did not say goodbye first. Someone may
  have cut the connection, so don't treat what you received as complete.
- **The context comes first and goes last.** It must outlive its connections, and
  the trust store, keys and allocator you gave it must outlive it. Threads can
  share a context, but use each connection from one thread at a time.
- **Saved sessions and ticket keys are secrets.** Store them like private keys. A
  resumed connection does not check the certificate chain again, so never offer a
  session saved under different trust settings.
- **Early data can be replayed.** Someone who records it can send it again. A
  server accepts it only if you supply the `anti_replay` function that decides,
  and reads it separately with `gtls_conn_read_early()`.
- **Servers have a few settings of their own.** A client asking for a name you
  don't serve gets your default certificate unless you set `strict_server_name`.
  When you ask for client certificates, trust only the authorities that issue
  them, not the operating system's whole list.

### What is protected against timing attacks

An automated test (Valgrind, on Linux) checks that three comparisons of secret
values do not branch on them: the handshake's final check in TLS 1.3, the same
check in TLS 1.2, and the check of a resumed session's key. The rest of this
library's handling of secrets has been reviewed by reading the source, not
tested. The cryptography itself is
[Security](https://github.com/Ghoti-io/security)'s, whose README says what is
tested there.

## Learn more

- [Design](documentation/design.md): how it works, every standard it follows and
  where it differs, the attacks it refuses, and what is left out and why
- [Oracles](documentation/oracles.md): the published test values behind the TLS
  1.2 keys
- [Security policy](SECURITY.md): behavior that is deliberate, and how to report
  a problem

For the full reference, run `make docs` and open `docs/html/index.html`.

## Platforms and status

TLS has not had its first release, so its API can still change. Everything above
works in both roles. Handshakes are tested against OpenSSL, GnuTLS, tlsfuzzer and
BoringSSL's test runner.

Not included:

- DTLS (TLS over UDP), and QUIC itself. Only the TLS part QUIC needs is here.
- Keys shared in advance (external PSKs).
- In TLS 1.2: renegotiation, CBC ciphers, RSA key exchange and DHE. These are
  left out on purpose, so some old servers and clients cannot connect.

| Platform | State |
| --- | --- |
| Linux | The main platform, tested with every change |
| Windows | Cross-built and tested under Wine; not tested on a real Windows machine |
| macOS | Has build support, but has never been run there |

## Working on TLS

TLS needs [CUtil](https://github.com/Ghoti-io/cutil) (memory allocation),
[Security](https://github.com/Ghoti-io/security) (the cryptography) and
[Certificate](https://github.com/Ghoti-io/certificate) (certificates and keys).
The suite installs them for you. The tests also need
[GoogleTest](https://github.com/google/googletest), Python 3 and Valgrind.

From the directory that holds `suite/` and `libs/`, after a local install:

```bash
export PKG_CONFIG_PATH="$PWD/.local/share/pkgconfig"
make -C libs/tls test PREFIX="$PWD/.local"
```

| Command | What it does |
| --- | --- |
| `make test` | Runs the tests and the timing check |
| `make test-asan` | Runs the tests with memory and undefined-behavior checks |
| `make test-valgrind` | Runs the tests under Valgrind |
| `make test-tsan` | Runs them with a data-race checker (the suite libraries it uses must be built that way too) |
| `make check-interop` | Connects to OpenSSL in both roles (needs a container image, built by `make oracle-build` in Certificate) |
| `make fuzz` | Builds and runs the fuzzers (needs Clang) |
| `make help` | Lists everything else |

## License

LGPL-3.0-only. See [COPYING.LESSER](COPYING.LESSER) for the license, and
[COPYING](COPYING) for the GPL text it is written as additional permissions
on top of.

Contributions are not being accepted at this time; see
[CONTRIBUTING.md](CONTRIBUTING.md) for what is useful instead.
