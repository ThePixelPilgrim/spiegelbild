# External crates

Every external crate, with the reason it is not written here (AGENTS.md,
mandate 4).

| Crate | Used by | Reason |
|---|---|---|
| `blake3` | `spiegelbild-archive` | The content hash. A cryptographic hash is not written by hand; BLAKE3 is several times faster than SHA-256 on phone and server processors, which the hashing of every picture on both ends pays for (ARCH_D2). |
