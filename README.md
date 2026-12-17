# Master
EAP-AKA is running in the root of a pod and TACACS+ is running on a server in a pod.

## Status

A TACACS+ daemon (`tacacsd`) implementing RFC 8907 is under `src/`:
authentication (ASCII login), authorization, and accounting, over a
forking TCP server. It can also listen for RADIUS/EAP authentication over
UDP when configured.

EAP-AKA' full authentication, RFC 9048 key derivation/MAC, and RADIUS
EAP-Message/Message-Authenticator handling are implemented. The AKA
algorithm is a pluggable interface; the bundled backend is a fixed,
development-only test vector and is disabled by default. Production
Milenage and subscriber credential storage are not included.

## Dependencies

The project uses C11, POSIX sockets, and OpenSSL 3 `libcrypto` for
SHA-256/HMAC, MD5 compatibility operations, and cryptographic randomness.

## Building and running

```sh
make            # builds bin/tacacsd
make test       # builds and runs the unit tests
cp tacacs.conf.example tacacs.conf   # edit the key/users to taste
./bin/tacacsd tacacs.conf            # defaults to port 49 (needs root); override with 'port =' in the config
```

See `CLAUDE.md` for architecture details.

RADIUS is disabled by default to preserve the existing TACACS+ setup.
To enable it, configure `radius_port`, at least one `radius_client <IPv4>
<secret>`, and `aka_network_name`. The optional `aka_test_mode = yes`
enables the development-only backend for the reserved identity
`aka-test@example.invalid`; do not enable it on a production server.
