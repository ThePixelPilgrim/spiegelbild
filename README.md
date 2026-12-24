# Spiegelbild

Phones send their photos and videos to one archive on a server of your
own. The archive keeps a directory tree per device and one shared tree
that holds hard links to the pictures of all devices, ordered by the month
they were taken.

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
