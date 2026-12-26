# Spiegelbild

Spiegelbild is a self-hosted photo and video backup for phones: an Android
app sends the pictures and videos of a phone to a server program of your
own, which keeps them in plain directories. Each device has a tree of its
own, and one shared tree holds hard links to the pictures of all devices,
ordered by the month they were taken. It shows no pictures itself; you
look at the directories with any program you like.

The name is German for "mirror image": the archive mirrors the pictures
your phones hold, and *Bild* is also the German word for picture. The
mirror of this software only ever gains pictures, though; one deleted on a
phone stays in it.

Status: designed, not built. The design is in [`design/`](design/), in the
language of the system design linter `sdlint` (Bauaufsicht); the decisions
it rests on are in [`docs/decisions.md`](docs/decisions.md).

- The server is one Rust program, started with the archive's directory.
- The Android app is a Rust core in a thin Kotlin shell; an iPhone shell
  may follow.
- Phone and server talk directly over QUIC. No relay, no cloud service and
  no rented server is involved.

Check the design from the root of the repository:

```
sdlint check design --deny-warnings --source .
sdlint progress design --source .
sdlint view design -o design-view.html --source .
```

## Running the server

Build the program with `cargo build --release -p spiegelbild-server`; it
is `target/release/spiegelbild`. Whoever packages it builds it so: a
release build of all targets or of the tests (`cargo build --release
--all-targets`, `cargo test --release`) leaves in `target/release` a
binary with the switches of the tests in it.

```
spiegelbild serve <archive directory> [--listen <address:port>]
spiegelbild enrol <archive directory> <person> <device> [--again] --address <address[:port]> [--address …]
spiegelbild devices <archive directory>
spiegelbild revoke <archive directory> <person> <device>
```

`serve` keeps the archive in the directory it is given, making it on the
first start: the phones' trees and the shared tree, and in the hidden
directory `.spiegelbild` the server's key and the registry of the phones.
It listens on UDP port 47474 of all addresses, IPv6 and IPv4; open that
port in a firewall (`--listen` with port 0 lets the system choose one).
The line that begins with `listening on` says where it listens, the
address its third word, and how many phones are paired; when `serve` made
the archive anew, the next line says so, with the whole path, so that a
mistyped path is seen at once. Then one line per event. SIGINT or SIGTERM
stops it.

Only `serve` makes an archive where there is none: `devices` and `revoke`
need an existing archive and refuse a directory that holds none, and
`enrol` needs an existing directory (an empty one, made for the archive
before the first start, is taken), so that none of them makes an archive
where a path was mistyped.

`enrol` prints a pairing code for one phone, valid for 10 minutes, which
is typed into the phone's app. For now the server cannot find its own
address: give `--address` the address the phone reaches it at, such as
`--address 192.168.1.20`, up to 8 times. `devices` lists the phones, one
per line, tab-separated: the person, the device, the start of its key,
`paired` or `revoked`, and `empty` or `has pictures`, whether the archive
holds anything of the device (`unknown` where its tree cannot be read). Run every command as the user `serve` runs
as; one run as another user is refused.

A name is given once. A phone that lost its pairing before it sent
anything (`devices` shows its device `empty`) is paired anew under the
same name with `enrol … --again`: when a phone pairs with that code, its
key takes the place of the old one, which is refused from then on; until
then the old key stays valid. A device that is revoked or has pictures
is not paired anew: a phone that replaces it gets a new name. Between the
check that a device holds nothing and the pairing, a first picture of the
old phone can still arrive; the server then voids the offer and says so.
It does the same when the device was revoked or its entry removed in the
meantime: the phone is told the code was not taken, and the server's
output says why. The last of those checks and the writing of the new key
are not one step either: a picture of the old phone that arrives just
between them is not stopped. The server looks at the device once more
just after the write and says in its output when it finds pictures
there. The old phone is shut out only a moment after that look, and a
picture it is storing then still lands: such a picture goes unreported.
Either way, both phones' pictures are then under the one name.

## License

Apache License 2.0, see [`LICENSE`](LICENSE).
