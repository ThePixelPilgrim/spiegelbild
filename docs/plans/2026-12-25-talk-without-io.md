# The talk between phone and server, without input or output

> **For agentic workers:** this plan is built task by task with superpowers:subagent-driven-development. Each task is built test first (red, then green) by one agent and reviewed by another.

**Goal:** both ends of the protocol exist as state machines that do no input or output, and tests run whole exchanges between them in memory: offer, answer, bytes, receipt, and every way such an exchange breaks.

**What it serves:** decision ARCH_D14 and the rule `talk_without_io` (`design/system.design`); the components `Reception`, `Receiver`, `Confirmation` (`design/server.design`) and `Uploader`, `SyncLedger` (`design/phone.design`); the rules `nothing_sent_twice`, `one_wire_code`, `one_connection`, `confirmed_means_archived`.

**Not in this plan:** QUIC, keys, pairing, the gate, the phone's ledger store, the media store, hashing on the phone. The machines are built so that a QUIC driver and a ledger can be put around them later without changing them.

## Global Constraints

- Rust edition 2024, the workspace's toolchain. **No new external crate.** `spiegelbild-wire` depends on nothing; `spiegelbild-server` depends on `spiegelbild-wire` and `spiegelbild-archive`.
- **The machines do no input or output:** no `std::fs`, `std::net`, `std::time`, `std::thread`, no async, no trait object or callback through which they would reach the disk or the network. A machine is given what arrived (bytes of a stream, the end of a stream, the result of something it asked for) and is asked what it wants sent and done. The same inputs in the same order give the same outputs.
- **A driver decides nothing.** It carries out a machine's commands and reports the result. Every choice (what is asked for, from which byte, when a receipt goes out, what a refusal says) is made in a machine and is therefore under test.
- **Memory is bounded** by limits given at construction, never by what the other end sends: the size of a frame, the length of a name, the pictures in one offer, the pictures offered and not yet settled, the uploads open side by side. A peer that goes over a limit gets a protocol error and the session ends; nothing is allocated for the excess. Content bytes are not copied or buffered by a machine: they pass through as the slice they arrived in.
- **A machine never panics on input.** Any bytes, cut anywhere, in any order of streams, give either progress or a typed error.
- Strict red-green TDD; gates before every commit: `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `../bauaufsicht/target/release/sdlint check design --deny-warnings --source .`. Never build under `/tmp`. Tests that need a directory make it below `CARGO_TARGET_TMPDIR`. Commits: one line, no attribution lines.
- A later task reads the code of the earlier ones for exact names and signatures; this plan fixes behaviour and the wire format, not every signature.

## The wire format (version 1)

**Streams.** The transport gives ordered, reliable byte streams inside one connection (rule `one_connection`). The device opens one stream for control messages in both directions, and one stream per content it sends, device to server only. The machines know streams by a number their driver gives them; they never see transport ids.

**Integers** are QUIC variable-length integers (RFC 9000, section 16): 1, 2, 4 or 8 bytes, values below 2^62. A value must be written in its shortest form; a longer form is an error. **Strings** are a length (integer) and that many bytes of UTF-8. **A hash** is 32 raw bytes (BLAKE3).

**A control message** is: one byte type, an integer body length, the body. A body with bytes left over after its fields is an error; so is an unknown type.

| Type | Message | Direction | Body |
|---|---|---|---|
| `0x01` | Hello | device → server | `version` (integer, 1) |
| `0x02` | Welcome | server → device | `version`, then the server's limits as five integers: the largest frame body, the longest string, the pictures in one Offer, the pictures unsettled, the uploads side by side |
| `0x10` | Offer | device → server | `first` (integer: number of the first picture), `count`, then per picture: hash, `size` (integer), `reported` (integer, zigzag of the signed seconds since 1970), `album` (string), `name` (string) |
| `0x11` | Want | server → device | `first`, `count`, then per picture one byte: `0` stored, send nothing; `1` send, followed by `from` (integer: the first byte the server lacks); `2` busy, offer again later |
| `0x12` | Receipt | server → device | `count`, then per picture its number |
| `0x13` | Refusal | server → device | the picture's number, one byte reason |
| `0x14` | GivenUp | device → server | the picture's number |

**Limits.** The server's limits bind the connection; the device learns them from Welcome and keeps to the smaller of each of them and its own from then on (it sends nothing but Hello before). A limit of zero in a Welcome, or limits that cannot work together (fewer unsettled than one Offer plus the uploads), is a protocol error for the device. Without this a device built with larger limits than its server would be refused on every connection for good. Each end reads every frame the other may send under the agreed limits: from Welcome on the device reads frames up to the larger of its own frame limit and a Receipt of all agreed unsettled pictures (`varint_len(u) + 8·u` bytes for `u` unsettled), and still sends within the smaller frame limit.

**Numbers of pictures.** The device numbers the pictures it offers on a connection 0, 1, 2, … in the order offered. `first` of each Offer must be the next free number. The server answers every Offer with exactly one Want with the same `first` and `count`.

**An upload stream** carries: the picture's number (integer), `from` (integer), then the content's bytes from that byte to its end, unframed; the end of the stream is the end of the content. `from` must be the value the Want named.

**Reasons of a Refusal:** `1` the bytes did not match the hash; they are discarded, offer the picture again. `2` the picture cannot be archived under this album and name; offering it again under them will not help. `3` busy; offer again later. `4` the server could not do it now; offer again later.

**How a picture ends.** Every offered picture ends on the connection in exactly one of: a Receipt, a Refusal, a Want that says busy, or a GivenUp of the device. Both ends count a picture as unsettled from its Offer until that message is sent or received on the control stream, and by nothing else; since the control stream is ordered, both counts agree at every Offer.

**Giving up.** A device that will not finish an upload (it could not read the content, or it stops) resets the upload stream and sends GivenUp for the picture. The transport does not order streams against each other and may drop the bytes of a reset stream, header included, so the reset tells the server nothing about which picture it was: GivenUp does. On GivenUp the server lets go of what it was receiving for the picture (the received part stays on the disk), stops reading its stream if one is open, and says nothing more about the picture; a stream header that arrives later for a picture the server no longer follows (given up, or ended) is not an error, the stream is stopped: to refuse it the server would have to remember every ended number for the whole connection. A GivenUp for a picture that already ended (its Receipt or Refusal crossed it on the way) is ignored; for a number never offered it is a protocol error. An upload stream that is reset or ends short without a GivenUp lets go of the content and leaves the picture unsettled until its GivenUp comes.

**Errors of the protocol** end the session: the machine reports a typed error and wants nothing more sent. What is on the disk stays; the device connects again and offers again.

## File structure

```
crates/wire/                    spiegelbild-wire: no dependencies
  src/lib.rs
  src/varint.rs                 integers, strings
  src/message.rs                the messages, their encoding and decoding
  src/decoder.rs                bytes in any pieces -> messages, with limits
  src/limits.rs                 the bounds of a session
  src/server.rs                 the server's machine
  src/device.rs                 the device's machine
  tests/codec.rs
  tests/server_session.rs
  tests/conversation.rs         both machines joined in memory
  tests/common/mod.rs           the in-memory link, the pretend archive, the pretend pictures
crates/server/                  spiegelbild-server: wire + archive
  src/lib.rs
  src/session.rs                carries out the server machine's commands on the archive
  tests/session_on_disk.rs
crates/archive/src/store.rs     gains the look-up that reads no content
crates/archive/src/archive.rs   gains the typed refusal
```

---

### Task 1: The wire crate: messages, their bytes, and reading them from pieces

**Files:** create `crates/wire/` (`Cargo.toml`, `src/lib.rs`, `src/varint.rs`, `src/message.rs`, `src/decoder.rs`, `src/limits.rs`, `tests/codec.rs`); add the crate to the workspace `Cargo.toml`.

**Wanted:**
- A type for each message of the table above and one enum over them; a 32-byte hash type of the crate's own (`Hash([u8; 32])`, no hashing here); a `Limits` type with the bounds named in Global Constraints and a `Default` (frame body 1 MiB, string 4096 bytes, 1024 pictures per offer, 4096 pictures unsettled, 16 uploads side by side).
- Encoding: a message is appended to a `Vec<u8>`. Decoding one message from a whole frame.
- A decoder that is fed bytes in pieces of any size and gives the messages they hold, one by one. It keeps at most one unfinished frame, and never more bytes than the limit of a frame body; a length over the limit is an error at the moment the length is read, before the body arrives.
- Reading the header of an upload stream (two integers) from pieces of any size, giving back the rest of the piece as content bytes without copying.
- A typed error (`ProtocolError` or the like) that says what was wrong; no panic on any input.

**Tests first (`tests/codec.rs`), each seen red for its own reason:**
1. every message round-trips: encode, decode, equal; with the smallest and the largest values of each integer field, an empty and a full offer, names with non-ASCII characters, a negative `reported`;
2. the exact bytes of one small example of each message are pinned (so that the format cannot drift unseen);
3. a stream of several messages fed to the decoder one byte at a time, and split at every single position into two pieces, gives the same messages as fed whole;
4. an integer in a longer form than needed, a string that is not UTF-8, an unknown type, a body with bytes left over, a body that ends inside a field, a `count` larger than the body could hold: each is the fitting error, and nothing is allocated for the claimed `count` (a `count` of 2^40 in a 10-byte body must not try to reserve memory);
5. a frame length over the limit is refused as soon as the length is complete; a string over its limit and an offer over its limit are refused when the body is decoded, before anything is allocated for them;
6. the upload header read from pieces of every split gives the number, `from`, and the content bytes that followed in the same piece;
7. no panic: feed the decoder each prefix of a valid stream followed by a fixed set of garbage tails (for example 2000 inputs made by a simple counter-based generator written in the test, no crate), and it returns messages or an error.

**Design:** none in this task.

---

### Task 2: The archive answers a look-up without reading a content, and says why a picture cannot be archived

**Files:** modify `crates/archive/src/store.rs`, `crates/archive/src/archive.rs`, `crates/archive/src/lib.rs`, their tests in `crates/archive/tests/`.

**Wanted:**
- `ContentStore` gets a look-up for `Reception`: for a hash, whether the content is stored, or else how many bytes of it are received (0 when there is no partial upload). It costs a fixed number of `stat` calls, opens no file, takes no lock, reads no content and no directory. A partial upload that is longer than the offered size counts as 0 received (the `receive` call will start it again). It never changes the disk. An error of the look-up other than "not there" is an error, not "not stored".
- `archive_picture` distinguishes, in its error type, a picture that **cannot be archived under this album and name** (a name or path component longer than the file system allows; a file standing where a directory of the album is wanted) from trouble that may pass (any other I/O error). The first is permanent for that album and name; nothing is left behind by the failed call that a later call under another name would trip over. Keep `io::Error` reachable from the new error (`source()`), and keep every existing test's meaning (their `?`/`unwrap` may need the new type).
- A threaded stress test for `ContentStore::receive`: several threads receive the same content at once, in many rounds with fresh contents, each writing the whole content and finishing; at the end the content is stored once with the right bytes, no partial upload is left, and every thread got either success, "already stored" or "busy". (This is the test the earlier review asked for before receivers run side by side; it is a test of existing code, so say plainly whether a mutation, such as removing the inode check after the lock, makes it red.)

**Tests first:** for the look-up: nothing there; a partial of n bytes; a stored content; a stored content with a leftover partial beside it (stored wins); a partial longer than the offered size; and that the look-up of a partial of 64 MiB (a sparse file made with `set_len`) is not slower than a bound that reading it could not meet, or, better, that it succeeds on a partial with mode `0o000` (which no read could open; skip as root). For the refusal: a name of 300 bytes; an album one of whose parts is an existing file; and an ordinary failure (a device directory with mode `0o500`, skip as root) that must NOT be reported as permanent.

**Design:** add an `at` line to the `Reception` promise "the answer to a batch costs one look-up per picture and reads no tree and no file contents" for the look-up.

---

### Task 3: The server's machine

**Files:** create `crates/wire/src/server.rs`, `crates/wire/tests/server_session.rs`, `crates/wire/tests/common/mod.rs`.

**Wanted:** a `ServerSession` built from `Limits`. Its inputs:
- bytes that arrived on the control stream;
- a new upload stream (the driver's number for it), bytes that arrived on it, its end, its reset;
- the result of a command it gave;
- the connection is gone.

Its outputs, asked for by the driver until there are none:
- bytes to send on the control stream;
- commands, each with the picture's number so that its result can be matched:
  - **look up** a hash with its size → stored / received n bytes / busy / failed;
  - **begin** receiving a content (hash, size) → ready from byte n / already stored / busy / failed;
  - **write** these bytes to it (the slice as it arrived, not copied) → ok / failed;
  - **finish** it → stored / the bytes did not match / failed;
  - **archive** the picture (hash, album, name, reported time) → archived / cannot be archived under this name / failed;
  - **let go** of a content being received (its stream was reset or the connection is gone): the received part stays on the disk;
  - **stop reading** an upload stream / **end the connection** with an error.

**Behaviour:**
- Nothing is accepted before a Hello with version 1; it is answered with Welcome. Another version: the session ends with an error.
- An Offer is checked (`first` is the next number; limits) and gives one look-up per picture, then exactly one Want, in the Offer's order, sent when all its look-ups are answered. Stored → `0` and an **archive** command at once; received n → `1` with n; busy or failed → `2` (and, for failed, nothing else: the device offers again later).
- An upload stream is accepted only for a picture whose Want said send, once, and with the `from` the Want named; anything else is a protocol error. Its header gives **begin**. If begin answers with another offset than the Want named (another device got further in between), or busy, the stream is stopped and the picture gets Refusal `3`; already stored → the stream is stopped and the picture is archived as if it had been stored at the offer. Bytes give **write**; more bytes than `size - from` is a protocol error for a device and the content is let go. The end of the stream gives **finish** when exactly `size` bytes are there, and lets go when fewer are (see "Giving up" in the wire format: the picture stays unsettled until its GivenUp). Stored → **archive**. Did not match → Refusal `1`. Failed → Refusal `4`.
- **archive** answered archived → the picture's number goes into a Receipt. Receipts that become ready together go out in one Receipt message. Cannot be archived → Refusal `2`. Failed → Refusal `4`.
- **A Receipt is sent for a picture only after its archive command was answered "archived"** (rule `confirmed_means_archived`); no other path leads to a Receipt.
- At most the limit of uploads are open side by side; one more is a protocol error. At most the limit of pictures are unsettled; an Offer that would go over is a protocol error.
- The connection gone: every content being received is let go; nothing else is commanded.
- Results that arrive for a picture whose stream was reset meanwhile are handled without panic and without a second command for it.
- The machine holds, per unsettled picture, its hash, size, album, name, reported time and state, and nothing that grows with the size of a content.

**Tests first (`tests/server_session.rs`):** the tests drive the machine with bytes built by the Task 1 encoder and a small scripted archive in `tests/common/mod.rs` (a map from hash to "stored" or "n bytes received", in memory, that answers commands and records them). One test per bullet above, and in particular:
1. a stored picture gets Want `0`, an archive command, a Receipt, and no begin, write or finish;
2. a new picture: Want `1` from 0, upload, finish, archive, Receipt; the bytes the archive got are the bytes sent;
3. a partly received picture: Want `1` from n; an upload with another `from` is a protocol error;
4. no Receipt before the archive command is answered: hold the answer back and see that no Receipt bytes come out, then answer and see them;
5. a hash mismatch gives Refusal `1` and no archive command;
6. each of the refusal and error paths named above;
7. the control stream fed one byte at a time, and the upload stream in pieces of 1 byte, give the same commands and the same output as fed whole;
8. two uploads side by side, their pieces interleaved, both end in a Receipt;
9. the limits: one upload too many, an offer over the unsettled limit;
10. the connection gone in every state lets go of what was being received and commands nothing else;
11. no panic: the generated garbage of Task 1 fed as control bytes and as upload bytes.

**Design:** `at` lines for the `Reception` promises "a content that is stored is never asked for…" and "a content that is partly received is asked for from the first byte the server lacks", and for the `Confirmation` promise "a receipt is given after the content is stored and … on the disk for good, and not before", pointing at the machine.

---

### Task 4: The device's machine, and whole conversations in memory

**Files:** create `crates/wire/src/device.rs`, `crates/wire/tests/conversation.rs`; extend `crates/wire/tests/common/mod.rs`.

**Wanted:** a `DeviceSession` built from `Limits`. Its inputs:
- pictures to offer (hash, size, album, name, reported time, and a handle of the caller's by which the caller knows the picture again);
- bytes that arrived on the control stream;
- content bytes the driver read for an upload it was asked to feed, or that reading failed;
- an upload stream could be written / was reset by the server;
- the connection is gone.

Its outputs:
- bytes to send on the control stream;
- **open** an upload stream for a picture and send its header; **read** up to n bytes of that picture's content from byte k (the driver reads them from the media store and hands them in); **send** bytes on an upload stream (the slice as handed in); **finish** or **reset** an upload stream;
- per picture, how it ended: **archived** (a Receipt came: only this lets a ledger mark the picture archived, component `SyncLedger`), **offer again later** (busy, Refusal `3` or `4`, Refusal `1`), **cannot be archived under this name** (Refusal `2`), or, when the connection goes, **not ended** for everything still open.

**Behaviour:**
- Sends Hello first; offers nothing before Welcome; a Welcome with another version ends the session.
- Offers pictures in batches up to the limits (pictures per offer; pictures unsettled). An Offer is also cut so that its encoded body fits the limit of a frame: the limits of count and of string length together allow more than one frame holds, so the batch is ended by bytes as well as by count. A picture whose album or name is longer than the limit of a string is never offered: it ends at once as "cannot be archived under this name". Pictures handed in beyond what may be offered now wait in the machine only up to a bound given at construction; the machine says how many more it will take, so that the caller never has to queue without bound (component `Uploader`: "memory in use does not grow … with the number of pictures that wait").
- For a Want that says send from k: opens an upload when one of the allowed side-by-side places is free, smaller contents first among those that wait (so that a large video does not hold up the photos behind it), and feeds it by asking for reads from byte k on. **It never sends a byte for a picture the server did not ask for, and never a byte before k** (rule `nothing_sent_twice`).
- A Want, Receipt or Refusal for a number it never offered, a Want whose `first`/`count` do not match its Offer, a `from` beyond the size: protocol error. An answer, Receipt or Refusal for a picture it offered and no longer follows (it gave it up and the server's word crossed the GivenUp on the way) is ignored: the picture already ended as "offer again later", and if it was in fact archived the next offer gets its Receipt without a byte. The machine does not remember ended numbers to tell these apart; it knows the next free number and the pictures still open.
- The device counts an upload stream as open from opening it until its picture ends (Receipt, Refusal, or its own GivenUp), not until it sent the stream's end, and never has more than the limit open by that count: the server's own bound on streams rests on this. A Want that says busy for a picture it gave up before the Want came is ignored like any late word.
- A failed read of a content resets that upload, sends GivenUp for the picture and ends it as "offer again later"; the session goes on. The place among the unsettled is free from the moment GivenUp is queued on the control stream, before any later Offer.

**The conversation tests (`tests/conversation.rs`)** join a `DeviceSession` and a `ServerSession` in memory through a link in `tests/common/mod.rs` that carries each machine's output to the other's input, with the pretend archive of Task 3 behind the server machine and pretend pictures (bytes in memory) behind the device machine. The link is under the test's control: it delivers in pieces of a chosen size, chooses which stream moves next from a seeded sequence, and can cut the connection after a chosen number of delivered bytes. After a cut, a test makes two fresh machines over the same pretend archive, which keeps what was received, and offers again what did not end. Each seen red first:
1. many pictures, all new: all archived; the archive holds exactly their bytes; each content's bytes crossed the link once;
2. pictures the archive already stores: archived with no content byte on the link;
3. **cut at every byte**: for a small set of pictures (one of them larger than several pieces), cut the connection after 1, 2, 3, … delivered bytes up to the length of the whole exchange; after each cut reconnect and finish. Always: every picture ends archived exactly once; the archive's contents are right; over both connections no content byte that the archive had already received at the time of the second offer was sent again;
4. a lost Receipt: cut after the archive command was answered and before the Receipt was delivered; on the next connection the picture is offered again, gets Want `0` and a Receipt, and no byte travels;
5. two devices offering the same new content at once over one pretend archive (two pairs of machines, interleaved): one stored content, both get a Receipt, and the pretend archive never held two writers of one content (the second gets busy and ends as "offer again later", then succeeds on a second round);
6. a mismatch (the device's bytes differ from the offered hash): Refusal `1`, the picture ends as "offer again later", nothing is stored;
7. delivery in pieces of 1 byte, and in every seeded order of streams tried (say 200 seeds), gives the same archive and the same endings as delivery whole;
8. a large video offered first and many photos behind it: every photo is archived before the video's last byte is sent;
9. a device machine that is handed 100 000 pictures takes only up to its bound and says so; none is lost by the test harness that feeds it as places come free.

**Design:** `at` lines for the `Uploader` promises "pictures are offered in batches…", "bytes are sent only for a content the server asked for, and only from the byte it named" and "several contents travel side by side…", and the `SyncLedger` promise "a picture is confirmed by a receipt of the server and by nothing else…", pointing at the device machine. Add `crates/wire/src/lib.rs` to the `source root` list in `design/model.design` if `sdlint` asks for it.

---

### Task 5: The server machine on the real archive

**Files:** create `crates/server/` (`Cargo.toml`, `src/lib.rs`, `src/session.rs`, `tests/session_on_disk.rs`); add the crate to the workspace.

**Wanted:** the driver's disk half: a type that owns a `ServerSession`, a `Layout`/`ContentStore` and the `DeviceId` the connection belongs to, takes the stream events a transport would give it, carries out every command of the machine on the archive crate (look-up of Task 2, `receive`, `write`, `finish`, `archive_picture` with its typed refusal, dropping a `Receiving` to let go), reports each result to the machine, and gives back the control bytes to send. It decides nothing: every `match` on a result maps one archive outcome to one answer of the machine. It holds one `Receiving` per open upload and nothing that grows with the size of a content. No network, no async, no thread.

**Tests first (`tests/session_on_disk.rs`):** a `DeviceSession` joined to this type in memory (the link of Task 4 may be copied into this crate's `tests/common/mod.rs`; a test helper shared between two crates is no reason for a new crate), with pretend pictures whose hashes are real BLAKE3 hashes (`spiegelbild-archive` computes them), over an archive in a directory below `CARGO_TARGET_TMPDIR`:
1. new pictures from one device: after the conversation each is a stored content, an entry in the device's tree under its album and name, one entry in the shared tree, and a line in the device note; the device machine ended each as archived;
2. the same pictures from a second device: no content byte crosses the link; each gets an entry in the second device's tree; the shared tree is unchanged;
3. a cut after part of a large content, then a new pair of machines: the second connection's Want names the byte the disk holds, and only the rest crosses the link;
4. a name of 300 bytes: the picture ends as "cannot be archived under this name", the content is stored, and the same content offered under a good name is then archived without a byte crossing;
5. bytes that do not match the hash: nothing stored, no partial upload left, the picture ends as "offer again later";
6. a Receipt was given only for pictures whose device entry and shared entry exist on the disk at the moment the Receipt bytes come out of the machine (check inside the link, at the moment of delivery).

**Design:** add `crates/server/src/lib.rs` to the `source root` list if needed; an `at` line for the `Confirmation` promise "a picture whose content was already stored gets its receipt without a byte of it being sent" at this crate's test-proven path or the machine, whichever `sdlint` accepts as a place; run `sdlint progress design --source .` and put its first line into the report.

## After the build: what the reviews changed and what they left for later

Built on the branch `wire-sans-io` on 2026-12-25 and 26: five tasks, each reviewed, the machines twice, then a review of the whole branch and one of its fixes. The code and its tests are the truth where they differ from the task texts above; the wire format section was kept in step and is current.

**Changed by the reviews:** the message GivenUp, so that both ends count the unsettled pictures by control messages alone; the server's limits in Welcome, and a device that reads frames as large as the agreed limits allow; the server's machine stops reading control bytes instead of growing (tombstones for pictures given up while a command is out); an Offer is made when the driver takes the bytes, and refilled by whole batches; one upload place for the oldest picture, so that a video is not starved; a name too long for its hash suffix has its stem cut instead of being refused.

**Left for later:**
- **For the plan of the connection (QUIC, keys, pairing):** the transport must keep to the drivers' contracts in the docs of `ServerSession` and `DeviceSession` (the receive windows, stream credit only after the machine was told of a stream's end, bytes handed in again when the machine says so); the server validates its limits at start (`Session::new` refuses unworkable ones); names of a person or device over 255 bytes; uniqueness of cleaned device names.
- **For the plan of the phone's core:** a checked constructor of `DeviceSession` that refuses unworkable limits of the device's own (six tests build such machines on purpose, so the plain constructor stays open).
- **Efficiency:** the album is repeated for every picture of an Offer, the largest overhead per picture that could go; an unknown message type is refused only after its body arrived; the decoder keeps the capacity of its largest frame.
- **The archive:** a file system whose name limit is below 255 bytes can leave a note that names an unusable place (probe a 255-byte name in `Layout::open`); `received_len` and `contains` beside `look_up` swallow errors and are used by unit tests only.
- **Tests:** the recounts under debug assertions cost time per input that grows with the unsettled count, so the test of 100 000 pictures runs on small limits.
- **The design checker:** `sdlint check --source` reports no finding for an `at` place that does not exist; `sdlint progress` does. Until that is repaired in Bauaufsicht, `progress` saying `0 missing` is part of the gates here.

