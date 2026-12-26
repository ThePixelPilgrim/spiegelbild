# AGENTS.md — spiegelbild

Spiegelbild is a self-hosted photo and video backup for phones.
`README.md` introduces it. The design is in `design/`, in the language of
`sdlint` (the Bauaufsicht repository, beside this one); the decisions it
rests on are in `docs/decisions.md`.

## Mandates of the user

Given by the user on 2026-12-24; they hold for every session here.

1. **The design comes first.** A capability is written into `design/` as
   an end state, with the user's decisions as `decision` declarations and
   their source in `docs/decisions.md`, and is then built against it. A
   built part gets its place in the design (`at`), so that
   `sdlint progress design --source .` shows what is located. (user: "die
   Implementierungsdetails werden dann durch das Bauaufsichtsprogramm
   verifiziert und gesteuert")
2. **Strict red–green TDD.** For every behaviour change, a test is
   written or extended first, run against the unchanged code and seen to
   fail for the intended reason; a compile error or a broken fixture does
   not count. Then the smallest change that makes it pass is written and
   the same test is seen to pass. Refactoring happens only while green.
   The test and its red and green results stand in the work report.
   (user: "Red green and sub agents yes")
3. **Building is done by sub-agents.** The session the user talks to
   briefs agents, reads their reports and checks their claims; it writes
   no product code and no test. Reading of the session that wrote this
   file, for the user to correct: the design files, the documents and the
   plans may be written by the orchestrating session itself.
4. **Crates are added sparingly.** External crates are allowed, and none
   is added for convenience: a crate comes in where writing the thing
   ourselves would be wrong or unsafe (QUIC, TLS, cryptography, hashing,
   the async runtime) or far out of proportion. Each crate is named with
   its reason in `docs/crates.md` in the change that adds it. (user: "Be
   conservative with your crates though..they arent forbidden but dont
   trivially include them for convenience sake.")

## Working rules

- **Green before a commit:** `cargo fmt --all -- --check`,
  `cargo clippy --all-targets -- -D warnings`, `cargo test`, and
  `sdlint check design --deny-warnings --source .`; and the first line
  of `sdlint progress design --source .` says `0 missing` (`check` does
  not report an `at` place that does not exist; found 2026-12-25).
- **States are explicit enums.** A thing that has states is one enum
  with a variant per state, read in one place and decided on by an
  exhaustive `match` without a catch-all arm; no booleans, options or
  files-that-happen-to-exist that together mean a state. The design names
  the same states (`states`, `moves`), so that `sdlint` finds a state
  with no way out. (user, 2026-12-26: "Use explicit enums to represent
  the states. Don't write implicit state machines.")
- **Never build under `/tmp`.** A build outside the project's own
  directory goes to `~/.cache/claude-builds/<name>` or sets
  `CARGO_TARGET_DIR` to such a directory; every brief that lets an agent
  build names it, and the output of a finished run is deleted.
- **`sdlint`** is `../bauaufsicht/target/release/sdlint`; `sdlint explain
  TOPIC` explains a word of the language or a finding.
- **Commits** carry the repository's own author address (the GitHub
  noreply address set in this clone) and no attribution lines.
