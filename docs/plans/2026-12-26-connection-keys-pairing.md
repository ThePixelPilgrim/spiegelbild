# The connection: QUIC, keys and pairing

> **For agentic workers:** this plan is built task by task with superpowers:subagent-driven-development. Each task is built test first (red, then green) by one agent and reviewed by another.

**Goal:** a server program that an operator starts with the archive's directory and nothing else, admits a device with a code, and takes pictures from it over one QUIC connection in which each end proves the key the other knows; and the device's end of that connection as a library, so that tests pair a device and send pictures to a running server over the loopback.

**What it serves:** decisions ARCH_P1, ARCH_P2, ARCH_P8, ARCH_D6, ARCH_D11, ARCH_D12, ARCH_D14; the components `Gate`, `DeviceRegistry` (`design/server.design`) and `Pairing`, `ServerLink` (`design/phone.design`); the rules `one_connection`, `one_wire_code`, `nothing_in_between`, `works_out_of_the_box`, `talk_without_io`.

**Not in this plan:** finding the server in the local network and its addresses from outside (`Announcer`, `Reachability`: the server is told its addresses by an option for now); the phone's ledger, the scan of the media store, hashing on the phone, a command-line client (the next plan); the QR form of the pairing code (with the Android app, which reads it); Android.

## Global Constraints

- Rust edition 2024, the workspace's toolchain. **External crates allowed in this plan, and no others:** `quinn` (default features off; `runtime-tokio`, `rustls-ring`), `tokio` (default features off; only the features a task shows it needs, starting from `rt` and `time`), `rustls` (default features off; `ring`, `std`), `ring` (default features off; `alloc`), and `rustls-webpki` only if the raw-key check cannot be written without it. Each is named with its reason in `docs/crates.md` in the change that adds it. Versions: the newest stable releases that work together (the spike used quinn 0.11.12, rustls 0.23.49, ring 0.17.14, tokio 1.55.0); no pre-release.
- **The machines decide, the drivers carry out** (ARCH_D14). Nothing about the protocol is decided in code that touches a socket: no retry, no default answer, no reordering. The contracts in the docs of `ServerSession` and `DeviceSession` (`crates/wire/src/server.rs`, `device.rs`: "must keep to") bind every driver point by point.
- **Keys:** Ed25519. A private key is made on the machine it belongs to, written to a file of mode `0600` in a directory of mode `0700`, and never leaves the process in a message or a log line. A public key is 32 bytes.
- **No certificate, no name, no clock in the handshake:** each end shows a raw public key (RFC 7250) and accepts exactly the key it knows.
- **Works out of the box** (ARCH_D12): everything has a working default; what a part cannot do alone it says in one plain sentence with what the operator can do about it. The server's only required argument is the archive's directory.
- **Bounded:** what an unpaired peer can make the server do is a handshake and nothing else; no stream, no file, no log line per attempt that could fill a disk.
- Strict red-green TDD; gates before every commit: `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `../bauaufsicht/target/release/sdlint check design --deny-warnings --source .`, and the first line of `sdlint progress design --source .` says `0 missing`. Never build under `/tmp`. Tests that need a directory make it below `CARGO_TARGET_TMPDIR`; tests that need a socket bind `127.0.0.1:0` or `[::1]:0` and never a fixed port. A test never sleeps to wait for something it could wait on; every wait has a timeout that fails the test with a message. Commits: one line, no attribution lines.
- A later task reads the code of the earlier ones for exact names and signatures.

## What is fixed here

**The two kinds of connection.** The TLS handshake names one of two protocols (ALPN): `spiegelbild/1` for a paired device's sync session, which carries the wire format of `docs/plans/2026-12-25-talk-without-io.md`, and `spiegelbild-pair/1` for a pairing. Under `spiegelbild/1` the server accepts only the key of a paired device that is not revoked. Under `spiegelbild-pair/1` it accepts any key, and only while at least one pairing offer is open; the pairing exchange below is all such a connection may do.

**The pairing exchange** (one bidirectional stream opened by the device, messages framed as in the wire format: one byte type, an integer length, the body):

| Type | Message | Direction | Body |
|---|---|---|---|
| `0x20` | PairRequest | device → server | the secret of the offer, 16 bytes |
| `0x21` | Paired | server → device | `person` (string), `device` (string): the names the operator gave |
| `0x22` | NotPaired | server → device | one byte reason: `1` no such offer (wrong, used, expired: the three are not told apart) |

The device's public key is the one it proved in the handshake. The server pairs it when the secret is that of an open offer: the offer is used up, the device's identity (person, device, key) is on the disk for good, and only then Paired is sent. A wrong secret counts against the open offers as a set: after 5 wrong secrets all offers open at that moment are void and the operator makes a new one. The count belongs to the time in which at least one offer is open: it starts at 0 when an offer is made while none is open, is not set back by a further offer made beside an open one, and is 0 again after a pairing and after the offers were voided. If the count cannot be read or written, the offers are voided: the limit fails closed. Secrets are compared in constant time.

**The pairing code** is what the operator's command prints and the device is given: the letters `SB1-` and then the Crockford base32 form (no padding; shown in groups of five with `-` between; read without regard to case, `-` and spaces, and with `O` as `0`, `I` and `L` as `1`) of these bytes: the secret (16), the server's public key (32), the count of addresses (1 byte) and per address one byte kind (`4` or `6`), the address (4 or 16 bytes) and the port (2 bytes, big-endian), then a CRC-32 (IEEE) of all bytes before it (4 bytes, big-endian). A code with a wrong check, an unknown kind, no address, or bytes left over is refused with a reason a person can act on ("the code was mistyped", "this code is from a newer version").

**An offer** is valid for 10 minutes and pairs one device.

**On the disk, below the archive's hidden directory** (the archive directory is all the server is given):

```
<root>/.spiegelbild/keys/server.key          the server's private key (0600, directory 0700)
<root>/.spiegelbild/registry/devices/<person>/<device>   one file per paired device: its public key, "revoked" when it is
<root>/.spiegelbild/registry/offers/<id>     one file per open offer: the BLAKE3 hash of its secret, person, device, the time it ends
<root>/.spiegelbild/registry/wrong           the count of wrong secrets against the offers now open
```

The operator's commands are separate runs of the program that write these files; the running server reads them. It looks at the registry when a connection comes and at least once a second while it runs, so that a revocation ends the device's open connection within about a second.

**The default port** is UDP 47474, on all addresses, IPv6 and IPv4.

## File structure

```
crates/wire/src/pairing.rs        the pairing messages, the pairing code, the two pairing machines (no input or output)
crates/transport/                 spiegelbild-transport: keys, the TLS and QUIC configuration of both ends (quinn, rustls, ring live here)
  src/lib.rs  src/keys.rs  src/tls.rs  src/quic.rs
crates/server/src/registry.rs     the device registry on the disk
crates/server/src/gate.rs         which key may connect, and as what
crates/server/src/connection.rs   the transport half of the server's driver
crates/server/src/serve.rs        the running server: endpoint, connections, the registry watched
crates/server/src/main.rs         the program `spiegelbild`: serve, enrol, devices, revoke
crates/client/                    spiegelbild-client: the device's end as a library
  src/lib.rs  src/identity.rs  src/pairing.rs  src/connection.rs
```

---

### Task 1: Pairing without input or output: the code, the messages, the two machines

**Files:** create `crates/wire/src/pairing.rs`, `crates/wire/tests/pairing.rs`; extend `crates/wire/src/lib.rs`. No new dependency: the wire crate still depends on nothing (the CRC-32 and the base32 are written here).

**Wanted:**
- The pairing code as a type with its text form: made from a secret, a public key and addresses (IPv4 or IPv6 with a port; at least one, at most 8); parsed from what a person typed, with the leniencies named above; a typed error per reason a code is refused, each with a sentence for a person.
- The three pairing messages, encoded and decoded with the crate's existing framing and decoder (the decoder must still refuse them on a sync connection and the sync messages on a pairing connection: two sets of types, chosen by who constructs the decoder).
- The device's pairing machine: built from a parsed code; says "send these bytes" (the PairRequest); is fed the server's bytes; ends in **paired** with the person and device names, **not paired** with the reason, or a protocol error. It never sends the secret twice and sends nothing after its request.
- The server's pairing machine: built from limits; is fed the device's bytes; when a whole PairRequest is there it says "look this secret up" exactly once; the driver answers **pair it as (person, device)** or **no such offer**; the machine then says "send these bytes" and that it is done. Anything else from the device (a second message, another type, more than a small bound of bytes) is a protocol error and nothing is looked up.
- Neither machine compares secrets or knows offers: looking up is the driver's (the registry's) work. Both do no input or output.

**Tests first:** round trips of the code with one and several addresses of both kinds; the pinned text of one example; every leniency; each refusal (one character changed anywhere fails the check; cut short; too long; unknown kind; no address); the messages' round trips and pinned bytes; the two machines joined in memory, fed whole and one byte at a time: paired, not paired; each wrong move of a device against the server's machine and of a server against the device's machine ends in a typed error without a panic; garbage of the generator used in `tests/codec.rs` does not panic either machine.

**Design:** none in this task.

---

### Task 2: The transport crate: keys and a connection in which each end accepts one key

**Files:** create `crates/transport/` (`Cargo.toml`, `src/lib.rs`, `src/keys.rs`, `src/tls.rs`, `src/quic.rs`, `tests/handshake.rs`); add the crate to the workspace; create or extend `docs/crates.md` entries for `quinn`, `tokio`, `rustls`, `ring` with their reasons (ARCH_P8 in `docs/decisions.md` holds the spike's findings to quote from).

**Wanted:**
- Keys: make an Ed25519 key pair from the system's random source; write the private key to a file (creating its directory `0700`, the file `0600`, never widening an existing mode; written whole and flushed before it is used, so that a crash leaves either no key or a whole key); load it again, refusing a file that others can read with a sentence that says how to repair it; the public key as 32 bytes with a text form (hex) for lists and logs. A `Debug` or `Display` of a key pair never shows the private part.
- A source of random bytes for callers (pairing secrets), from the same system source.
- The server's end: a QUIC endpoint configuration that shows the server's raw public key and decides about each client's key by asking a caller-supplied judge with the key and the protocol asked for; the judge answers accept or refuse. A refused key fails the handshake. After the handshake the server reads from the connection which key was proven and which of the two protocols was agreed.
- The device's end: a client configuration that shows the device's raw public key, asks for one of the two protocols, and accepts exactly one server key, given at construction.
- Both ends verify the signature of the handshake with the shown key (possession is proven); nothing checks a name, a date or a chain.
- The QUIC transport settings both drivers' contracts need, as one function per end with the wire crate's `Limits` as input: for the server, the count of concurrent unidirectional streams a device may open (twice `uploads`, per the contract), one bidirectional stream, the stream and connection receive windows (the connection window with room for twice `uploads` unread streams and the control stream, per the contract), an idle time after which a silent connection ends (30 seconds) with keep-alives from the device at a third of it; datagrams off. Say each choice in a comment with the contract's sentence it follows.
- If the judge cannot see the protocol asked for inside the TLS check (rustls gives the client's key to its verifier without the ALPN), say so and build what gives the same result: the verifier accepts on the key alone where it must, and the connection is refused right after the handshake, before any stream is accepted, when key and protocol do not fit; the test below must hold either way, and the report says which form was built and what an unpaired peer can cost in each.

**Tests first (`tests/handshake.rs`, over the loopback, both `127.0.0.1` and `[::1]`):**
1. a device with a key the judge accepts connects under `spiegelbild/1`; the server sees that key and that protocol; a stream opened by the device carries bytes both ways;
2. a device whose key the judge refuses does not get a connection: its connect fails; the server's application sees no stream; count what the server did (connections handed to the application: 0);
3. a device that pins another server key than the one the server shows fails to connect and sends nothing on any stream;
4. under `spiegelbild-pair/1` a key unknown to the judge's device list is accepted when the judge says pairing is open, and refused when it says it is not;
5. a device that asks for neither protocol is refused;
6. keys: a round trip through the file; the file's and the directory's modes; a file with mode `0644` is refused with the repair sentence; a cut-short file is refused; two made keys differ; the debug form of a key pair does not contain the private bytes (compare against their hex and base64 forms);
7. the server's limit on concurrent unidirectional streams holds: with a limit of 2 the device's third open waits until the server has read one to its end (a wait with a timeout, no sleep).

**Design:** none in this task (the places come with the server and the client).

---

### Task 3: The device registry on the disk

**Files:** create `crates/server/src/registry.rs`, `crates/server/tests/registry.rs`; extend `crates/server/src/lib.rs`. No new dependency: hashing by `spiegelbild-archive`'s BLAKE3, the secret's bytes and the time are given by the caller.

**Wanted,** all as plain functions over the archive's `Layout` (extend `Layout` in `crates/archive` only by the paths named in "On the disk" above, if that is the smallest way; say so) that take the present time as an argument:
- **enrol** (person, device, secret, now) → an open offer on the disk, ending 10 minutes after now. Refused, with a sentence for the operator, when: person or device is empty or, after the archive's cleaning of a path component, differs from what was typed (the operator is told the cleaned form to use) or is longer than 255 bytes; a device of that person with that name exists (paired or revoked: names never change hands) or has an open offer. Expired offers are cleared away on the way.
- **pair** (secret, the device's public key, now) → paired as (person, device), or no such offer. On success, in this order and each flushed: the device's file is written (public key, not revoked), then the offer is removed, then the count of wrong secrets is set to 0. A crash between the first two leaves a paired device and an offer that pairs the same key again to the same answer and no other key (check the key). A key that is already paired as another device is refused as no such offer. A wrong secret raises the count; at 5 every open offer is removed. Secrets are compared through their hashes in constant time.
- **revoke** (person, device) → the device's file says revoked; idempotent; an unknown device is an error with a sentence.
- **who is** (public key) → the device (person, device), revoked or not, or unknown; and **is pairing open** (now) → whether any offer has not ended. These two are what the gate asks on every connection: they cost a number of file reads bounded by the number of devices, read no tree of pictures, and take no lock a writer could hold for long. If a look-up by key over all device files is too slow for you to accept, keep an index in memory behind a function that reloads it when the registry's directory changed (its modification time), and say what you chose.
- **list** → every device with person, name, key and whether revoked, in a fixed order.
- Every write is whole or absent after a crash (write beside, flush, rename, flush the directory), and two processes writing at once (the operator's command and the running server) cannot lose an update or pair one offer twice: take an exclusive lock on one lock file of the registry for every change.

**Tests first:** each bullet's success and each refusal; the crash orders named (made by hand: a device file with its offer still there); an expired offer does not pair and is gone afterwards; the fifth wrong secret voids the offers and a sixth try with the right secret fails; two threads pairing the same secret with two keys: exactly one is paired; two threads enrolling the same name: exactly one succeeds; a registry directory that cannot be read is an error and not "unknown device"; modes of what is written (`0600` files, `0700` directories).

**Design:** `at` lines for the `DeviceRegistry` promises "a pairing offer pairs one device, once, within a short time…", "the person and the name of a device never change after pairing, and no two devices of one person share a name" and "a revoked device stays listed with its tree and its pictures; only its key stops being accepted".

---

### Task 4: Both ends of a sync connection over QUIC

**Files:** create `crates/server/src/gate.rs`, `crates/server/src/connection.rs`, `crates/server/src/serve.rs`; create `crates/client/` (`Cargo.toml`, `src/lib.rs`, `src/identity.rs`, `src/connection.rs`, `tests/sync_over_loopback.rs`); add the crate to the workspace.

**Wanted on the server:**
- The gate: the judge of Task 2 over the registry of Task 3: under `spiegelbild/1` a paired key that is not revoked is accepted, as its device; anything else is refused. (Pairing comes in Task 5; until then `spiegelbild-pair/1` is refused.)
- The transport half of the driver, around `Session` (`crates/server/src/session.rs`, the disk half): one connection is one `Session`. Disk work blocks, so each connection's `Session` lives on a thread of its own and the network side talks to it through bounded queues: at most one chunk of each stream is held unconsumed at a time (the contract: the transport's credit comes back only as the machine takes bytes; quinn returns flow-control credit when the driver reads, so the driver reads a stream's next chunk only after the machine took the last). Every `Order` of the `Session` is carried out: stop reading a stream, resume a stream, resume the control stream, end the connection with an error. A stream's end and reset are told to the `Session` in order with its bytes. The control bytes the machine wants sent are written before more control bytes are handed in, per the contract. When the connection is gone the `Session` is told, its remaining orders are carried out, and the thread ends; a `Session`'s faults (disk errors) are handed to a sink the caller gives, for the operator's log.
- `serve`: binds the endpoint, accepts connections through the gate, runs each as above, and stops cleanly when asked (connections are closed, threads joined). It reports the address it bound.

**Wanted on the device (the library `spiegelbild-client`):**
- The device's identity: its key in a directory the caller names (through Task 2's key functions).
- A sync connection: connect to an address with the device's key and the pinned server key under `spiegelbild/1`, and drive a `DeviceSession` over it: the control stream, one unidirectional stream per upload, its header and bytes, finish and reset as the machine says; a stream the server stops is reset by this driver (the library does not do it, and the server's count of streams stays taken otherwise); content bytes are read from a source the caller gives (a trait with "read up to n bytes of this picture from byte k", implemented in the tests over files) on a thread that may block; the machine's back-pressure rules are kept (what is unsent is told to the machine as its doc says). The caller hands in pictures and receives each picture's ending.
- The connection ends with a reason the caller can act on: the server's key was not the pinned one; the server refused this device (not paired, or revoked); the server cannot be reached; the connection was lost; a protocol error (with which).

**Tests first (`crates/client/tests/sync_over_loopback.rs`): a real server (`serve` on `127.0.0.1:0` or `[::1]:0` over an archive in a fresh directory, a device paired by calling the registry's functions directly) and the client library, in one process:**
1. pictures from files are archived: stored contents, device entries, shared entries; each ends as archived at the caller;
2. the same pictures again from a second paired device: archived, and the count of content bytes the second device's source was asked for is 0;
3. a large content (several MiB, more than the stream window) and many small ones side by side: all archived; the small ones end before the large one;
4. the connection is cut in the middle of the large content (the test closes the client's endpoint, or drops the connection, at a chosen count of bytes read from the source); a new connection sends only the rest: the source is asked for bytes from the offset the disk holds on;
5. a device that is not in the registry is refused with the reason "not paired or revoked"; a device that pins a wrong server key ends with "not the server's key"; nothing is in the archive;
6. a device revoked while its connection is open: the connection ends within 3 seconds with the refusal reason, the upload in flight is not stored as an entry, and what was received stays as a partial upload;
7. a source that fails for one picture: that picture ends as "offer again later", the others are archived, the connection goes on;
8. a server stopped while a device is connected: the device's connection ends with "lost" and `serve` returns; nothing half-linked is in the archive.

**Design:** `at` lines for the `Gate` promises "every offer and every byte the server takes belongs to a connection whose device has proven a paired, unrevoked key", "a peer that proves no such key costs the server a bounded, small amount of work, writes nothing to the disk and learns nothing of the archive", "a revocation ends the device's open connections; it does not wait for them to close", and the `ServerLink` promise "a server is talked to only when it proves the key the pairing code named; no certificate authority and no name decides it". Add `crates/client/src/lib.rs` and `crates/transport/src/lib.rs` to the `source root` list in `design/model.design` if the checker asks for it.

---

### Task 5: Pairing over the connection

**Files:** extend `crates/server/src/gate.rs`, `serve.rs`; create `crates/client/src/pairing.rs`, `crates/client/tests/pairing_over_loopback.rs`.

**Wanted:**
- The gate accepts any key under `spiegelbild-pair/1` while the registry says pairing is open, and no key under it otherwise.
- A pairing connection on the server: the one stream the device opens is driven through the server's pairing machine of Task 1; its look-up is the registry's **pair** with the key proven in the handshake and the present time; the answer is sent and the connection closed. A pairing connection may open one stream and send a bounded number of bytes; it has 10 seconds from the handshake, then it is closed. At most 4 pairing connections are open at once; one more is refused.
- On the device: **pair** (the code as typed, the directory for the identity) → makes the device's key if there is none, tries the code's addresses in turn (IPv6 first), each with the pinned server key under `spiegelbild-pair/1`, drives the device's pairing machine, and on success writes the pairing record (the server's key, the addresses, person and device) beside the key, whole or not at all. It returns the names, or a reason a person can act on: the code was mistyped (from the parser); no address of the code answered; the server at an address did not have the code's key (somebody else answered: say so); the code is used up, wrong or too old; this device is already paired (it has a record: the person must remove the pairing first, since a phone is paired with one archive at a time).
- A sync connection of the client library takes the server's key and the addresses from the pairing record.

**Tests first (a real server and the client library over the loopback, as in Task 4):**
1. enrol, pair with the code, then sync a picture: archived under the person and device the operator named;
2. the same code a second time (from a second device): refused as used up; the first device still syncs;
3. a code after its 10 minutes (the registry given a later "now" through a clock the test controls: `serve` takes its clock as an argument for this): refused;
4. five wrong secrets (codes with the right server key and address and other secrets): the real code is then void; a new enrolment pairs;
5. no offer open: a device's pairing connection does not get past the handshake, and the server handed no connection to its pairing code (count);
6. a code that names another server key than the server at its address has: "somebody else answered", and nothing was sent to that server on a stream;
7. a pairing connection that opens its stream and sends nothing is closed after the 10 seconds (the test's clock, not a real wait, where the timer can be given; otherwise a real wait bounded by 15 seconds, and say which);
8. a paired device's record survives a restart of the client library (a new instance over the same directory syncs without pairing); a crash between the key and the record (a key file with no record) pairs anew with the same key.

**Design:** `at` lines for the `DeviceRegistry` promises "pairing needs the server program and the phone and nothing else…" and "a peer that tries pairing secrets learns nothing from the answers and is slowed until guessing is hopeless", and the `Pairing` promises "the private part of the device key is made on the phone and leaves it in no message, no backup and no log" and "a pairing that fails leaves the phone unpaired, with the reason kept for the screen; a phone is paired with one archive at a time".

---

### Task 6: The program

**Files:** create `crates/server/src/main.rs` (a binary named `spiegelbild`), `crates/server/tests/program.rs`; extend `README.md` with a short "Running the server" section.

**Wanted,** with arguments read by hand (no crate):
- `spiegelbild serve <archive directory> [--listen <address:port>]`: opens (or makes) the archive, makes the server's key at the first start, listens (default: UDP 47474 on all addresses, IPv6 and IPv4), prints one line that says where it listens and how many devices are paired, then one line per event an operator wants to know: a device connected or went (person and device), a device was paired, a disk fault (what, for which picture), a refused start (the directory is not usable, with the archive crate's reason; the port is taken, with what to do). Nothing is printed per refused handshake. It ends on SIGINT or SIGTERM after closing its connections (if catching a signal needs a crate or `unsafe`, use tokio's signal support and name the feature in `docs/crates.md`; say what you chose).
- `spiegelbild enrol <archive directory> <person> <device> --address <address[:port]> [--address …]`: makes an offer and prints the pairing code in groups, the time it is valid, and the names. It needs no running server and can run beside one. Without `--address` it says in one sentence that this version must be told the address the phone reaches the server at, with an example.
- `spiegelbild devices <archive directory>`: the list, one device per line: person, device, the first 16 hex digits of its key, "revoked" when it is.
- `spiegelbild revoke <archive directory> <person> <device>`.
- No arguments, `--help`, or a wrong command: a usage text of at most 20 lines. Every failure is one sentence on standard error and an exit status other than 0; no panic message and no debug form of an error reaches the operator.

**Tests first (`tests/program.rs` runs the built binary, `env!("CARGO_BIN_EXE_spiegelbild")`):** the usage text; `enrol` then `devices` shows no device yet and `enrol` again for the same name is refused with its sentence; `serve` on `--listen 127.0.0.1:0` prints its line with the port it got (the test reads it), a device pairs with the printed code and syncs a picture through the client library, `devices` then lists it, `revoke` then ends its next connection attempt with the refusal reason; `serve` on a directory it cannot write says so in one sentence and exits with a status other than 0; `serve` ends within 5 seconds of SIGTERM with status 0; the server's key file has mode `0600` and a second start uses the same key (the device still accepts the server).

**Design:** `at` lines for the `Gate` promises `restart_keeps(server_key)` (if a place can stand on it; else on the component) and "the server proves its own key to every device before it takes anything from it, and the private part leaves the server in no message and no log"; for the rule `works_out_of_the_box` nothing (rules carry no place); run `sdlint progress design --source .` and put its first line into the report.

---

## After the build

This plan was built on the branch `quic-keys-pairing` by sub-agents, tests first, with a review after every task and one of the whole branch. The reviews changed rules this plan had fixed. The text above is left as it was written; this section says where the code now differs, what is accepted, and what later plans inherit.

### Rules the reviews changed

- **Before a device is admitted.** The plan said an unpaired peer costs "a handshake and nothing else". Every first packet from an address that has not been validated is now answered with a QUIC Retry, so a handshake costs a peer a round trip and a forged source address reaches nothing. At most 64 handshakes are in progress, at most 4 from one IPv4 address or one IPv6 /48; a handshake has 10 seconds. Before admission a connection has no stream and a 4 KiB window; streams and windows are granted per protocol after the gate has said yes.
- **While a pairing offer is open**, a peer with any key gets one stream, one look-up of the secret, and, for a wrong secret, one write of the count. At most 4 pairings run at once, 1 per address or /48, 10 seconds each. Outside that time the sentence of the plan holds.
- **The gate reads no file for a connection.** It answers from a snapshot of the registry in memory, read every 500 ms off the runtime. A snapshot older than 5 seconds admits nobody and says so as a fault of the server, not as a refusal. A device whose file can no longer be read is closed as a fault of the server too: a phone must never read "not paired" out of a broken disk.
- **One connection per device.** A newer connection of a device closes its older one, which is told that it was replaced. At most 64 sync connections; one more is told the server is busy.
- **The count of wrong secrets** belongs to the offers that are open together: it is 0 at the first offer, 0 again after a pairing or after the offers were voided, and it fails closed when it cannot be written.
- **A pairing whose outcome the phone did not learn** (ARCH_D15, the user's rule that an interrupted pairing can always be gone on from). The phone's pairing state is one enum, `State`, read from its directory in one place; the design's `pairing_record` has the same states, and the standing order `pairing_goes_on` lets `sdlint` find a state with no way out. The phone writes a pending record before it sends its request and settles a pending record before anything else. A key that went out in a request and was not confirmed is deleted with its record and never used for another pairing. A valid pairing code always gets on: a code of the same server settles over its addresses too, a code of another server or a damaged key or record starts anew under a new key. Every reason carries the step the app offers (`way_on`); `status` reads the state for the screen without connecting; `forget` removes key and record. One lock file per device directory keeps `pair`, `connect_paired` and `forget` apart; a wait for it ends after 15 minutes.
- **The server never says "refused" when it does not know.** Before its first read of the registry, while files of it cannot be read, and for a key it does not know while its snapshot is stale, the gate answers with a fault of the server; a phone then keeps what it has and tries again.
- **`enrol --again`** pairs a phone anew under the name of a device of which the archive holds nothing; the earlier key is admitted until the new one is paired. An offer of this kind that can no longer pair is void at once, without a count, and the operator is told why. `devices` shows whether the archive holds anything of each device.
- **Keys on the phone** are written by a hard link where the file system allows one and by a rename under a lock where it does not (Android forbids hard links for apps).
- **The program.** Only `serve` makes an archive, and says so when it did; `enrol` needs an existing directory, `devices` and `revoke` an existing archive. A command run by another user than the archive's owner is refused with the owner named. `--address` refuses addresses no phone can reach. `enrol` waits one second before it shows the code, so that the running server has seen the offer. `devices` is tab-separated and writes nothing into the archive. A second stop signal ends the program at once; a stop takes at most 4.5 seconds. A fault of the program is said in two sentences and ends with status 101.
- **Listening.** `[::]` is one socket set to take IPv4 too, with a fallback to IPv4 where the system has no IPv6.
- **Crates.** Beyond the plan's list: tokio's `signal` feature (it brings `signal-hook-registry` and `errno`; catching a signal otherwise needs `unsafe`) and `socket2` as a direct dependency (already in the tree; std cannot set `IPV6_V6ONLY`). Both are in `docs/crates.md`.
- **Tests.** Test hooks and the two test switches of the program are behind the cargo feature `test-hooks`, which a release build of the server package does not have. Unit tests make their directories beside the test binary, since `CARGO_TARGET_TMPDIR` is not set for them.
- **Rust 1.101 is the least version**: `File::try_lock` exists for Android only in newer toolchains.

### Accepted, and why

- One more round trip per connection (the Retry).
- 16 real IPv4 addresses, or 16 /48s, can hold the 64 handshake places, and 4 addresses the 4 pairing places while an offer is open. That costs availability for seconds and nothing else.
- A phone that threw away a key the server had already taken leaves a device on the server that nobody can use; the operator revokes it and enrols the phone under a new name.
- A pairing that was settled later has no names on the phone until the app asks the server again.
- A connection costs the server about 37 MiB at most; 64 connections about 2.4 GiB.
- Three fault paths have no test because nothing can bring them about without a hook: a thread that cannot be started, a session that cannot be made, a system without IPv6.
- The guard against a second stream on a connection is not reached by any test: the transport grants no second stream.
- Names are refused when they hold characters that hide or reorder text, as far as these can be listed without a Unicode table; this also refuses emoji joined by U+200D.

### For later plans

- **Client core:** back off after "busy" (1 second, doubling to 60, with jitter); one sync connection per device directory at a time; the ledger's store.
- **Android:** key and record in the directory that is not backed up; "remove pairing" cancels a pairing in flight before it forgets; `File::try_lock` in the app's directory tried on a device; the QR form of the code.
- **Server:** no command removes a device: a revoked name and key stay bound. A picture of the earlier phone that arrives in the moment `enrol --again` takes effect can go unreported. The archive's lock on a partial upload is let go by closing its file only.
- **Every crate:** states held by flags and options, most of them in the wire crate, become enums (the list is in the last build report of this plan). The UDP receive buffer is the system's default; `socket2` is at hand to raise it.
- **Reachability:** `enrol` needs `--address` until the server finds its own addresses.

Deferred by the user on 2026-12-26 ("Defer the rest"), not decided:

- **Phone:** a pairing code of a different server takes the place of a
  stale pairing in one step, after the app has asked. Today the pairing
  is removed first, then the code is entered.
- **Server:** `enrol --again` for a device of which the archive holds
  pictures, so that a reset or replaced phone goes on in its old tree.
  Today such a phone needs a new device name.
