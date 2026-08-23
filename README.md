# tailscale-host

[![CI](https://github.com/lukasa1993/tailscale-host/actions/workflows/ci.yml/badge.svg)](https://github.com/lukasa1993/tailscale-host/actions/workflows/ci.yml)

A standard-library fixture and live interoperability harness for
[`tailscale-embassy-core`](https://github.com/lukasa1993/tailscale-embassy-core).

Without `TAILSCALE_AUTH_KEY`, the binary stays offline and runs a deterministic
two-peer encrypted UDP/WireGuard fixture. When an operator deliberately supplies
an auth key, it can exercise verified-TLS control registration, map startup,
and the DERP handshake.

> The underlying embedded client is an unofficial experimental prototype and
> is not production-ready. Use only disposable test nodes and operator-owned
> credentials.

## Verify and run

```sh
cargo test
cargo run
cargo build --features live
```

The harness does not print auth keys or private keys. Persistent test identity
files are created with owner-only permissions on Unix. Never commit a runtime
credential file or captured key material.

## License

Licensed under either Apache-2.0 or MIT at your option.
