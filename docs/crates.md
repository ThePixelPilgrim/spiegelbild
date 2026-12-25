# External crates

Every external crate, with the reason it is not written here (AGENTS.md,
mandate 4).

| Crate | Used by | Reason |
|---|---|---|
| `blake3` | `spiegelbild-archive` | The content hash. A cryptographic hash is not written by hand; BLAKE3 is several times faster than SHA-256 on phone and server processors, which the hashing of every picture on both ends pays for (ARCH_D2). |
| `quinn` | `spiegelbild-transport`, which re-exports it (`spiegelbild_transport::quinn`) so that the server and the client name its endpoint, connection and streams at this one version and need no dependency of their own | QUIC (ARCH_P8). A transport protocol with its own loss recovery, flow control and TLS 1.3 is not written by hand. Over `quinn-proto` alone, which would be five crates fewer, it does the work at the UDP socket that a loop of our own would most likely get wrong: the address a server with several addresses answers from (IPv6 above all), the DF bit for path MTU, GSO and ECN. Default features off; `runtime-tokio` (its driver on tokio), `rustls-ring` (the TLS session on rustls with ring). |
| `rustls` | `spiegelbild-transport` | TLS 1.3 inside QUIC, with raw public keys (RFC 7250) on both ends, which work in its stable release without a certificate crate (ARCH_P8). TLS is not written by hand. Default features off; `ring` (the provider below), `std` (what quinn's TLS session needs). |
| `ring` | `spiegelbild-transport` | Ed25519 keys are made and the random bytes of pairing secrets are drawn with it, and it is the cryptographic provider of rustls. Cryptography is not written by hand. It builds with a C compiler alone (no cmake, perl or nasm), also for Android; `aws-lc-rs`, which rustls now prefers, brings cmake into the build. It is already under rustls, so using it directly adds nothing to the tree (ARCH_P8). Default features off; `alloc` (PKCS#8 key generation). |
| `tokio` | `spiegelbild-transport` (its `time`: the deadline of a handshake; brought in already by `quinn`'s `runtime-tokio`, so it adds no crate) | The async runtime quinn's driver runs on (ARCH_P8). Default features off; `time` (the handshake's deadline in `ServerEnd::admit`); in the tests also `rt` (a current-thread runtime built by hand, `spawn`, `spawn_blocking`). quinn's `runtime-tokio` itself adds `rt`, `time` and `net` (the UDP socket). No `macros` and no `rt-multi-thread`. |
