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

## License

Apache License 2.0, see [`LICENSE`](LICENSE).
