# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Repository status

Per the README, the intended purpose of this repository is:

> An EAP-AKA protocol and TACACS+ server

A TACACS+ daemon (RFC 8907) exists under `src/`, covering authentication,
authorization, and accounting.

EAP-AKA' full authentication and RADIUS/EAP transport are also implemented.
The method supports the full-authentication challenge/response exchange;
fast re-authentication, synchronization failure, and production AKA
algorithms are not included.

## Build, lint, test, run

Plain C11 + POSIX sockets/fork, linked against the system OpenSSL 3 `libcrypto`
library. No package manager is used.

```sh
make            # builds bin/tacacsd from src/*.c into build/*.o
make test       # builds and runs every tests/test_*.c binary
make clean      # removes build/ and bin/
```

There is no separate lint target; `make` itself builds with
`-Wall -Wextra -Wpedantic` and warnings should be treated as errors to fix.

To run a single test binary directly (each `main()` returns non-zero and
prints `FAIL: ...` lines on failure):

```sh
make bin/test_md5 && ./bin/test_md5
make bin/test_packet && ./bin/test_packet
make bin/test_eap && ./bin/test_eap
make bin/test_eap_attr && ./bin/test_eap_attr
```

To run the server against a local client, copy `tacacs.conf.example` to
`tacacs.conf`, edit the `key` and `user` lines, and run
`./bin/tacacsd tacacs.conf` (binding to the default port 49 requires root;
set `port = ` in the config to use an unprivileged port instead).

## Architecture

The wire protocol (packet framing, encryption) is decoupled from the three
TACACS+ services (authentication, authorization, accounting), which are in
turn decoupled from connection/process handling:

- `src/md5.c` / `md5.h` — standalone RFC 1321 MD5, used only to derive the
  TACACS+ body obfuscation pad (TACACS+ is not otherwise cryptographically
  secure and is expected to run over a trusted/tunneled network).
- `src/packet.c` / `packet.h` — the 12-byte header (encode/decode) and
  `tac_crypt`, the MD5 pseudo-pad XOR obfuscation from RFC 8907 §4.5. Pure
  functions, no I/O; this is what `tests/test_packet.c` exercises directly.
- `src/io.c` / `io.h` — `tac_read_packet` / `tac_write_packet` sit on top of
  `packet.h` and do the actual `read`/`write` on a connected socket,
  including decrypting/encrypting the body. Every service handler goes
  through these instead of touching the socket directly.
- `src/config.c` / `config.h` — loads the shared secret key, listen port,
  flat user/password list, optional RADIUS clients/listen port, EAP-AKA'
  network name, and explicit test-backend switch from the custom config
  format (see `tacacs.conf.example`). Deliberately not `tac_plus.conf`.
- `src/authen.c` / `authen.h` — the only stateful, multi-packet service:
  drives the ASCII-login START/CONTINUE/REPLY exchange (RFC 8907 §5),
  prompting for username and/or password as needed and checking them
  against `config.h`'s user list.
- `src/author.c` / `src/acct.c` — authorization and accounting are both
  single REQUEST/RESPONSE exchanges (RFC 8907 §6, §7), so unlike `authen.c`
  they don't need to read further packets themselves. Authorization grants
  `PASS_ADD` (no extra args) to any known user and denies everyone else;
  accounting logs the request and always replies `SUCCESS`.
- `src/server.c` / `server.h` — polls the TACACS+ TCP listener and optional
  RADIUS UDP listener. It forks one child per TACACS+ connection; the parent
  owns RADIUS EAP sessions.
- `src/radius.c` / `radius.h` — validates RADIUS client source addresses and
  Message-Authenticator values, transports EAP in Access-Request/Challenge/
  Accept/Reject, stores short-lived EAP state, and wraps the resulting MSK
  as Microsoft MPPE key attributes.
- `src/main.c` — loads the config file named on argv (default
  `tacacs.conf`) and calls into `server.h`.

Nothing here implements PAP/CHAP authentication, single-connect mode, or
persistent accounting storage — those would be the natural next additions
if the TACACS+ side needs to grow further.

- `src/eap.c` / `eap.h` — EAP packet framing per RFC 3748 §4: the
  Code/Identifier/Length/Type header plus Request/Response/Success/Failure
  encode/decode helpers.
- `src/eap_attr.c` / `eap_attr.h` — the Type/Length/Value attribute
  container shared by EAP-SIM (RFC 4186 §8.1), EAP-AKA, and EAP-AKA': an
  iterator for decoding a packed attribute list and an append helper for
  encoding one, including length-in-4-byte-words framing and zero padding.
- `src/crypto.c` / `crypto.h` and `src/eap_aka_prime.c` /
  `eap_aka_prime.h` — OpenSSL-backed RFC 9048 SHA-256/HMAC-SHA-256, CK'/IK'
  and PRF' key derivation, AT_MAC calculation/verification, and the
  full-authentication EAP-AKA' Challenge/Response exchange.
- `src/eap_aka_test_backend.c` — a fixed artificial backend restricted to
  `aka-test@example.invalid`. It exists only for protocol/integration tests;
  it is not suitable for real authentication.

## EAP-AKA' status

The byte-level method and RADIUS details were checked against RFC 9048,
RFC 4187, RFC 3579, RFC 2865, and RFC 2548. The implementation currently
supports full authentication only: no re-authentication, resynchronization,
identity privacy/pseudonyms, or result-indication negotiation. `aka_test_mode`
must remain off except for development; a production AKA algorithm/subscriber
provider must be supplied through the backend callback. RADIUS client
addresses are IPv4-only, and RADIUS is disabled by default.
