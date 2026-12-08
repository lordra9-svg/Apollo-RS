# Apollo-RS

Rust port of the **Apollo/Sunshine host** for the Moonlight / Artemis GameStream
protocol. Targets **x86_64 Linux** and **x86_64 Windows**.

> Status: **milestone 1 — control plane**. Pairing, capability discovery, app
> listing and launch negotiation work; the media plane (capture, encode, RTSP,
> ENet control, RTP/FEC) is milestone 2.

## What works today

| Area | Linux | Windows x64 | Notes |
|---|---|---|---|
| Host identity (self-signed cert) | yes | yes | ECDSA P-256, `rcgen` |
| PIN pairing ladder (4 phases) | yes | yes | verified by integration test |
| `/serverinfo` | yes | yes | captured schema from Starfire docs |
| `/applist` | yes | yes | desktop + example app |
| `/launch`, `/resume`, `/cancel` | yes | yes | requires a paired uniqueid |
| mTLS HTTPS (47984) | builds | builds | trusts only paired client certs |
| RTSP / ENet / video | no | no | milestone 2 |
| Capture / encode | traits only | traits only | test pattern + null encoder |

## Build and test

```sh
cargo test --workspace          # pairing round-trip + endpoint tests
cargo run -p apollo-rs -- --pin 1234
```

Cross-build for Windows from Linux (needs `cargo-xwin`):

```sh
rustup target add x86_64-pc-windows-msvc
cargo xwin build --target x86_64-pc-windows-msvc -p apollo-rs
```

Run:

```sh
apollo-rs --name "Game PC" --pin 1234 \
  --bind 0.0.0.0 --local-ip 192.168.1.10 \
  --http-port 47989 --https-port 47984 --rtsp-port 48010
```

The host prints the PIN. Pair a client against port 47989; `/serverinfo` then
reports `PairStatus=1` for that uniqueid.

## Layout

- `crates/host/src/identity.rs` — host cert/key, ECDSA + RSA client signature checks
- `crates/host/src/pairing.rs` — server side of the four-phase `/pair` ladder
- `crates/host/src/tls.rs` — mTLS verifier that trusts exactly the paired certs
- `crates/host/src/host.rs` — HTTP/HTTPS endpoints
- `crates/host/src/capture.rs`, `encode.rs` — media-plane seams
- `apps/apollo-rs` — CLI

## Provenance and license

- Wire crypto primitives are shared with the Rust client via
  [`starfire-protocol`](https://crates.io/crates/starfire-protocol)
  (Apache-2.0).
- Protocol behaviour was derived from the documented GameStream protocol and
  observed Sunshine/Apollo behaviour. No GPL source was copied.
- Apollo, Sunshine, Artemis and Moonlight are names of their respective
  projects; this is an independent interoperability implementation.
- License: Apache-2.0.