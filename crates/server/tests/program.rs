//! The program `spiegelbild`, run as the operator runs it: the built
//! binary as a child process, its output read line by line, and the
//! client library as the phone.
//!
//! Every child is killed when its test ends, however it ends ([`Child`]);
//! its output is read on threads of their own, and every wait for it has a
//! time-out that fails the test.

use std::fs;
use std::io::{self, BufRead, BufReader, Read};
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::str::FromStr;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use spiegelbild_archive::{ContentHash, Layout};
use spiegelbild_client::{
    Closed, Ending, Event, Handle, Hash, Identity, Paired, PairingFailed, Picture, Settings,
    Source, connect, connect_paired, pair,
};
use spiegelbild_transport::KeyPair;
use spiegelbild_wire::PairingCode;

/// How long a test waits for anything before it fails.
const WAIT: Duration = Duration::from_secs(20);

const PROGRAM: &str = env!("CARGO_BIN_EXE_spiegelbild");

/// An empty directory below the build directory, never under /tmp, of
/// this run of the tests: two runs at once (two agents in one tree) do not
/// meet in one directory. The directories of runs that have ended are
/// removed.
fn fresh_dir(name: &str) -> PathBuf {
    let runs = Path::new(env!("CARGO_TARGET_TMPDIR")).join("program");
    static SWEPT: std::sync::Once = std::sync::Once::new();
    SWEPT.call_once(|| {
        // Without /proc no run can be told to have ended: none is swept.
        if !Path::new("/proc/self").exists() {
            return;
        }
        for entry in fs::read_dir(&runs).into_iter().flatten().flatten() {
            let ended = entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_prefix("run-"))
                .is_some_and(|pid| !Path::new("/proc").join(pid).exists());
            if ended {
                make_writable(&entry.path());
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    });
    let dir = runs.join(format!("run-{}", std::process::id())).join(name);
    if dir.exists() {
        // A directory a test made unwritable is made writable to go.
        make_writable(&dir);
        fs::remove_dir_all(&dir).unwrap();
    }
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_writable(dir: &Path) {
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                make_writable(&entry.path());
            }
        }
    }
}

/// A running child, killed when dropped.
struct Child {
    child: std::process::Child,
    /// Its standard output, a line at a time; disconnected at its end.
    lines: mpsc::Receiver<String>,
    /// Every line it wrote, for messages.
    seen: Vec<String>,
    /// Its standard error, whole once the child closed it.
    errors: Arc<Mutex<String>>,
    errors_done: mpsc::Receiver<()>,
}

impl Child {
    fn start(args: &[&str]) -> Child {
        Child::start_with(args, &[])
    }

    fn start_with(args: &[&str], env: &[(&str, &str)]) -> Child {
        let mut child = Command::new(PROGRAM)
            .args(args)
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the program starts");
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let (to_lines, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if to_lines.send(line).is_err() {
                    break;
                }
            }
        });
        let errors = Arc::new(Mutex::new(String::new()));
        let (done, errors_done) = mpsc::channel();
        {
            let errors = errors.clone();
            thread::spawn(move || {
                let mut text = String::new();
                let _ = BufReader::new(stderr).read_to_string(&mut text);
                *errors.lock().unwrap() = text;
                let _ = done.send(());
            });
        }
        Child {
            child,
            lines,
            seen: Vec::new(),
            errors,
            errors_done,
        }
    }

    /// The next line of its output, within `WAIT`.
    fn next_line(&mut self, what: &str) -> String {
        match self.lines.recv_timeout(WAIT) {
            Ok(line) => {
                self.seen.push(line.clone());
                line
            }
            Err(RecvTimeoutError::Timeout) => {
                panic!("waited {WAIT:?} for {what}; the output was {:?}", self.seen)
            }
            Err(RecvTimeoutError::Disconnected) => panic!(
                "the program ended before {what}; the output was {:?}, its errors {:?}",
                self.seen,
                self.errors_now()
            ),
        }
    }

    /// The lines up to and with the first that `matches`.
    fn line_where(&mut self, what: &str, matches: impl Fn(&str) -> bool) -> Vec<String> {
        let mut lines = Vec::new();
        loop {
            let line = self.next_line(what);
            let found = matches(&line);
            lines.push(line);
            if found {
                return lines;
            }
        }
    }

    fn errors_now(&self) -> String {
        self.errors.lock().unwrap().clone()
    }

    /// Waits at most `within` for the child to end; its status, the rest
    /// of its output and its errors.
    fn ended_within(&mut self, within: Duration) -> (ExitStatus, Vec<String>, String) {
        let deadline = Instant::now() + within;
        let mut rest = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    self.seen.push(line.clone());
                    rest.push(line);
                }
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => panic!(
                    "the program did not end within {within:?}; its output was {:?}",
                    self.seen
                ),
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        self.errors_done
            .recv_timeout(left)
            .unwrap_or_else(|_| panic!("the program did not close its errors within {within:?}"));
        // Both its outputs are closed: it has ended, or is about to.
        let status = self.child.wait().unwrap();
        (status, rest, self.errors_now())
    }

    fn signal(&self, name: &str) {
        let sent = Command::new("kill")
            .arg(format!("-{name}"))
            .arg(self.child.id().to_string())
            .status()
            .expect("kill runs");
        assert!(sent.success(), "kill -{name}");
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if thread::panicking() {
            // What the child said, for the failed test's message.
            while let Ok(line) = self.lines.recv_timeout(Duration::from_millis(200)) {
                self.seen.push(line);
            }
            eprintln!(
                "the child's output: {:?}; its errors: {:?}",
                self.seen,
                self.errors_now()
            );
        }
    }
}

/// What a command that ends gave.
struct Ran {
    status: ExitStatus,
    out: String,
    err: String,
}

/// Runs the program with `args` to its end, within `WAIT`.
fn run(args: &[&str]) -> Ran {
    run_with(args, &[])
}

/// Runs the program with `args` and the environment `env` added.
fn run_with(args: &[&str], env: &[(&str, &str)]) -> Ran {
    let mut child = Child::start_with(args, env);
    let (status, lines, err) = child.ended_within(WAIT);
    let out = lines.iter().map(|line| format!("{line}\n")).collect();
    Ran { status, out, err }
}

/// The run failed with one sentence on standard error and nothing on its
/// output.
fn one_sentence(ran: &Ran, args: &[&str]) -> String {
    assert!(!ran.status.success(), "{args:?} succeeded: {:?}", ran.out);
    assert_eq!(ran.out, "", "{args:?} wrote to its output");
    let lines: Vec<&str> = ran.err.lines().collect();
    assert_eq!(lines.len(), 1, "{args:?}: not one line: {:?}", ran.err);
    let sentence = lines[0];
    assert!(
        sentence.ends_with('.'),
        "{args:?}: no sentence: {sentence:?}"
    );
    assert!(
        sentence.chars().next().is_some_and(char::is_uppercase),
        "{args:?}: no sentence: {sentence:?}"
    );
    for debug in ["panicked", "Os {", "kind:", "Error {", "{ "] {
        assert!(!sentence.contains(debug), "{args:?}: {sentence:?}");
    }
    sentence.to_string()
}

fn path(dir: &Path) -> &str {
    dir.to_str().unwrap()
}

/// The pairing code `enrol` printed: its lines of groups put together.
fn code_in(out: &str) -> String {
    let lines: Vec<&str> = out
        .lines()
        .map(str::trim)
        .skip_while(|line| !line.starts_with("SB1-"))
        .take_while(|line| !line.is_empty() && !line.contains(' '))
        .collect();
    assert!(!lines.is_empty(), "no code in {out:?}");
    lines.join("-")
}

/// The address of the start line: its third word.
fn listening_at(line: &str) -> SocketAddr {
    assert!(line.starts_with("listening on "), "{line:?}");
    line.split_whitespace()
        .nth(2)
        .and_then(|word| word.parse().ok())
        .unwrap_or_else(|| panic!("no address in {line:?}"))
}

fn on_runtime<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

async fn within<T>(what: &str, future: impl std::future::Future<Output = T>) -> T {
    match tokio::time::timeout(WAIT, future).await {
        Ok(output) => output,
        Err(_) => panic!("waited {WAIT:?} for {what}"),
    }
}

/// The pictures of a phone, in memory.
struct Pictures(Vec<Vec<u8>>);

impl Source for Pictures {
    fn read(&self, handle: Handle, from: u64, buf: &mut [u8]) -> io::Result<usize> {
        let content = &self.0[handle.0 as usize];
        let from = (from as usize).min(content.len());
        let n = buf.len().min(content.len() - from);
        buf[..n].copy_from_slice(&content[from..from + n]);
        Ok(n)
    }
}

fn content(seed: u8) -> Vec<u8> {
    (0..5_000u32)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn picture(seed: u8, content: &[u8]) -> Picture {
    let hash = ContentHash::of_reader(content).unwrap().0;
    Picture {
        handle: Handle(0),
        hash: Hash(*hash.as_bytes()),
        size: content.len() as u64,
        reported: 1_700_000_000,
        album: "Camera".into(),
        name: format!("{seed}.jpg"),
    }
}

/// Syncs one picture from the paired phone in `phone` by its record, and
/// sees it in the archive at `root` under anna's phone.
async fn syncs(phone: &Path, root: &Path, seed: u8) {
    syncs_to(phone, root, seed, None).await;
}

/// As [`syncs`], at `at` if given, with the server key of the phone's
/// record pinned: the phone connects only to the server it paired with.
async fn syncs_to(phone: &Path, root: &Path, seed: u8, at: Option<SocketAddr>) {
    let bytes = content(seed);
    let picture = picture(seed, &bytes);
    let name = picture.name.clone();
    let source = Arc::new(Pictures(vec![bytes]));
    let connected = match at {
        None => {
            within(
                "the connection",
                connect_paired(phone, source, Settings::default()),
            )
            .await
        }
        Some(at) => {
            // The server key the phone's record pins, as its line says.
            let record = fs::read_to_string(phone.join("pairing")).expect("the phone's record");
            let server = record
                .lines()
                .find_map(|line| line.strip_prefix("server "))
                .and_then(spiegelbild_transport::PublicKey::from_hex)
                .expect("the server's key");
            let identity = Identity::load_or_make(phone).unwrap();
            within(
                "the connection",
                connect(&identity, server, at, source, Settings::default()),
            )
            .await
        }
    };
    let mut connection = connected.expect("the paired phone connects");
    within("room", connection.offer(picture))
        .await
        .expect("the connection takes the picture");
    match within("the ending", connection.next()).await {
        Some(Event::Ended(_, Ending::Archived)) => {}
        other => panic!("the picture did not end archived: {other:?}"),
    }
    connection.close();
    match within("the close", connection.next()).await {
        Some(Event::Closed(Closed::Done)) => {}
        other => panic!("not closed as done: {other:?}"),
    }
    let layout = Layout::open(root).unwrap();
    let entry = layout
        .devices()
        .join("anna")
        .join("phone")
        .join("Camera")
        .join(name);
    assert!(entry.is_file(), "{entry:?} not archived");
}

/// Starts `serve` and reads its start line; the address it listens on.
fn serve(root: &Path, listen: &str) -> (Child, String, SocketAddr) {
    let mut server = Child::start(&["serve", path(root), "--listen", listen]);
    let line = server.next_line("the start line");
    let at = listening_at(&line);
    (server, line, at)
}

fn stops_on(mut server: Child, signal: &str) -> Vec<String> {
    let sent = Instant::now();
    server.signal(signal);
    let (status, rest, errors) = server.ended_within(Duration::from_secs(5));
    assert!(
        sent.elapsed() < Duration::from_secs(5),
        "{:?}",
        sent.elapsed()
    );
    assert!(status.success(), "{status:?}; errors {errors:?}");
    assert_eq!(errors, "", "errors on a stop");
    rest
}

// ---- the tests of the brief ----------------------------------------------

/// Every path below `dir`, sorted.
fn listing(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(next) = todo.pop() {
        for entry in fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                todo.push(path.clone());
            }
            found.push(path);
        }
    }
    found.sort();
    found
}

/// The user this test runs as, and its name in /etc/passwd if it has one.
fn own_user() -> (u32, Option<String>) {
    use std::os::unix::fs::MetadataExt;
    let dir = fresh_dir("own-user");
    let probe = dir.join("probe");
    fs::write(&probe, b"").unwrap();
    let uid = fs::metadata(&probe).unwrap().uid();
    let name = fs::read_to_string("/etc/passwd").ok().and_then(|text| {
        text.lines().find_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            (fields.get(2) == Some(&uid.to_string().as_str())).then(|| fields[0].to_string())
        })
    });
    (uid, name)
}

#[test]
fn a_command_run_as_another_user_than_the_archive_s_is_refused_with_who_owns_it() {
    let dir = fresh_dir("other-user");
    let root = dir.join("archive");
    Layout::open(&root).unwrap();
    let (uid, name) = own_user();
    // The program is told the files it makes get another owner than the
    // archive's (a seam for tests: the owner its probe is taken to have).
    let other = (uid + 1).to_string();
    let env = [("SPIEGELBILD_TEST_UID", other.as_str())];
    let before = listing(&root);
    let root = path(&root);
    // Each command that writes; `devices` writes nothing and compares
    // nothing.
    for args in [
        vec!["serve", root, "--listen", "127.0.0.1:0"],
        vec!["enrol", root, "anna", "phone", "--address", "192.0.2.7"],
        vec!["revoke", root, "anna", "phone"],
    ] {
        let ran = run_with(&args, &env);
        let sentence = one_sentence(&ran, &args);
        let shown = name.clone().unwrap_or_else(|| format!("uid {uid}"));
        assert!(
            sentence.starts_with(&format!("This archive belongs to another user ({shown})")),
            "{sentence}"
        );
        let user = name.clone().unwrap_or_else(|| format!("'#{uid}'"));
        assert!(
            sentence.contains(&format!(
                "for example: sudo -u {user} spiegelbild {}",
                args[0]
            )),
            "{sentence}"
        );
    }
    assert_eq!(listing(Path::new(root)), before, "a refused command wrote");
    let ran = run_with(&["devices", root], &env);
    assert!(ran.status.success(), "{:?}", ran.err);
    // As the archive's own user, a command that writes goes on.
    let own = uid.to_string();
    let ran = run_with(
        &["enrol", root, "anna", "phone", "--address", "192.0.2.7"],
        &[("SPIEGELBILD_TEST_UID", own.as_str())],
    );
    assert!(ran.status.success(), "{:?}", ran.err);
}

/// Every path below `dir` with the time it was last changed, sorted: a
/// file made and removed again changes its directory's time.
fn listing_with_times(dir: &Path) -> Vec<(PathBuf, i64, i64)> {
    use std::os::unix::fs::MetadataExt;
    let mut found: Vec<(PathBuf, i64, i64)> = std::iter::once(dir.to_path_buf())
        .chain(listing(dir))
        .map(|path| {
            let meta = fs::symlink_metadata(&path).unwrap();
            (path, meta.mtime(), meta.mtime_nsec())
        })
        .collect();
    found.sort();
    found
}

/// Makes `dir` and everything below it read-only, or writable again.
fn read_only(dir: &Path, read_only: bool) {
    for path in std::iter::once(dir.to_path_buf()).chain(listing(dir)) {
        if path.is_dir() {
            let mode = if read_only { 0o555 } else { 0o755 };
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        }
    }
}

#[test]
fn devices_writes_nothing_into_the_archive_and_reads_one_it_may_not_write() {
    let dir = fresh_dir("devices-reads-only");
    let root = dir.join("archive");
    Layout::open(&root).unwrap();
    let args = [
        "enrol",
        path(&root),
        "anna",
        "phone",
        "--address",
        "192.0.2.7",
    ];
    assert!(run(&args).status.success());
    // Times kept apart from the time of the run, which is in whole
    // seconds on some file systems.
    thread::sleep(Duration::from_millis(1100));
    let before = listing_with_times(&root);
    let ran = run(&["devices", path(&root)]);
    assert!(ran.status.success(), "{:?}", ran.err);
    assert_eq!(listing_with_times(&root), before, "devices wrote");

    // An archive of another user that may be read, not written, stands
    // in as one this user may not write.
    read_only(&root, true);
    let ran = run(&["devices", path(&root)]);
    read_only(&root, false);
    assert!(ran.status.success(), "{:?}", ran.err);
    assert_eq!(ran.out.trim(), "no device is paired yet");
}

#[test]
fn devices_on_a_registry_it_may_not_read_says_it_is_another_user_s() {
    let dir = fresh_dir("devices-registry-closed");
    let root = dir.join("archive");
    Layout::open(&root).unwrap();
    let args = [
        "enrol",
        path(&root),
        "anna",
        "phone",
        "--address",
        "192.0.2.7",
    ];
    assert!(run(&args).status.success());
    let registry = root.join(".spiegelbild").join("registry");
    fs::set_permissions(&registry, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&registry).is_ok() {
        fs::set_permissions(&registry, fs::Permissions::from_mode(0o700)).unwrap();
        eprintln!("skipped: a directory of mode 000 can still be read by this user");
        return;
    }
    let args = ["devices", path(&root)];
    let ran = run(&args);
    fs::set_permissions(&registry, fs::Permissions::from_mode(0o700)).unwrap();
    let sentence = one_sentence(&ran, &args);
    assert!(
        sentence.starts_with("This archive belongs to another user ("),
        "{sentence}"
    );
    assert!(sentence.contains("spiegelbild devices"), "{sentence}");
}

#[test]
fn an_archive_this_user_may_not_look_into_is_told_as_another_user_s() {
    let dir = fresh_dir("not-looked-into");
    let root = dir.join("archive");
    Layout::open(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&root).is_ok() {
        // This user looks into a directory of mode 000 (root).
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        eprintln!("skipped: a directory of mode 000 can still be read by this user");
        return;
    }
    let at = path(&root);
    let runs: Vec<(Vec<&str>, Ran)> = [
        vec!["serve", at, "--listen", "127.0.0.1:0"],
        vec!["enrol", at, "anna", "phone", "--address", "192.0.2.7"],
        vec!["devices", at],
        vec!["revoke", at, "anna", "phone"],
    ]
    .into_iter()
    .map(|args| {
        let ran = run(&args);
        (args, ran)
    })
    .collect();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    for (args, ran) in &runs {
        let sentence = one_sentence(ran, args);
        assert!(
            sentence.starts_with("This archive belongs to another user ("),
            "{args:?}: {sentence}"
        );
        assert!(
            sentence.contains(&format!("spiegelbild {}", args[0])),
            "{sentence}"
        );
    }
}

#[test]
fn commands_make_no_archive_where_the_directory_was_mistyped() {
    let dir = fresh_dir("mistyped");
    let missing = dir.join("missing");
    let args = [
        "enrol",
        path(&missing),
        "anna",
        "phone",
        "--address",
        "192.0.2.7",
    ];
    let sentence = one_sentence(&run(&args), &args);
    assert!(sentence.contains("no directory"), "{sentence}");
    assert!(!missing.exists(), "enrol made {missing:?}");

    // A directory that holds no archive: left exactly as it was.
    let other = dir.join("photos");
    fs::create_dir(&other).unwrap();
    fs::write(other.join("holiday.jpg"), b"a picture").unwrap();
    let before = listing(&other);
    for args in [
        vec!["devices", path(&other)],
        vec!["revoke", path(&other), "anna", "phone"],
    ] {
        let sentence = one_sentence(&run(&args), &args);
        assert!(sentence.contains("holds no archive"), "{sentence}");
        assert!(sentence.contains("the server serves"), "{sentence}");
        assert_eq!(listing(&other), before, "{args:?} changed the directory");
    }
    for args in [
        vec!["devices", path(&missing)],
        vec!["revoke", path(&missing), "anna", "phone"],
    ] {
        let sentence = one_sentence(&run(&args), &args);
        assert!(sentence.contains("no directory"), "{sentence}");
        assert!(!missing.exists(), "{args:?} made {missing:?}");
    }
}

#[test]
fn enrol_refuses_addresses_no_phone_can_reach_and_says_what_to_give() {
    let dir = fresh_dir("unreachable-addresses");
    let root = dir.join("archive");
    Layout::open(&root).unwrap();
    let root = path(&root);
    for (address, word) in [
        ("[::]", "every address"),
        ("[::]:47474", "every address"),
        ("::", "every address"),
        ("0.0.0.0", "every address"),
        ("0.0.0.0:47474", "every address"),
        ("224.0.0.1", "multicast"),
        ("[ff02::1]:47474", "multicast"),
        ("255.255.255.255", "broadcast"),
        // The IPv4-mapped forms of the same.
        ("[::ffff:0.0.0.0]", "every address"),
        ("[::ffff:224.0.0.1]", "multicast"),
        ("[::ffff:255.255.255.255]:47474", "broadcast"),
    ] {
        let args = ["enrol", root, "anna", "phone", "--address", address];
        let ran = run(&args);
        let sentence = one_sentence(&ran, &args);
        assert!(sentence.contains(word), "{address}: {sentence}");
        assert!(sentence.contains("--address 192.168.1.20"), "{sentence}");
    }
    // Loopback is taken, without a word: tests and an emulator use it.
    let ran = run(&["enrol", root, "anna", "phone", "--address", "127.0.0.1"]);
    assert!(ran.status.success(), "{:?}", ran.err);
    assert_eq!(ran.err, "");
}

#[test]
fn help_after_a_command_shows_the_usage_and_a_name_that_is_no_text_is_refused() {
    let help = run(&["--help"]);
    for args in [["serve", "-h"], ["enrol", "--help"]] {
        let ran = run(&args);
        assert!(ran.status.success(), "{args:?}: {:?}", ran.err);
        assert_eq!(ran.out, help.out, "{args:?}");
    }
    let dir = fresh_dir("name-no-text");
    let root = dir.join("archive");
    Layout::open(&root).unwrap();
    use std::os::unix::ffi::OsStrExt;
    let output = Command::new(PROGRAM)
        .arg("revoke")
        .arg(&root)
        .arg(std::ffi::OsStr::from_bytes(b"ann\xff"))
        .arg("phone")
        .output()
        .unwrap();
    let ran = Ran {
        status: output.status,
        out: String::from_utf8(output.stdout).unwrap(),
        err: String::from_utf8(output.stderr).unwrap(),
    };
    let sentence = one_sentence(&ran, &["revoke", "<not text>"]);
    assert!(sentence.contains("plain letters"), "{sentence}");
}

#[test]
fn no_arguments_help_and_a_wrong_command_show_the_usage_text() {
    let help = run(&["--help"]);
    assert!(help.status.success(), "{:?}", help.status);
    let usage = help.out.clone();
    let lines: Vec<&str> = usage.lines().collect();
    assert!(lines.len() <= 20, "{} lines: {usage}", lines.len());
    assert!(
        lines.iter().all(|line| line.chars().count() <= 80),
        "{usage}"
    );
    assert!(usage.contains("port 0"), "{usage}");
    for command in [
        "serve",
        "enrol",
        "devices",
        "revoke",
        "--address",
        "--listen",
    ] {
        assert!(usage.contains(command), "{command} not in {usage}");
    }
    let none = run(&[]);
    assert!(!none.status.success());
    assert_eq!(none.out, "");
    assert!(none.err.contains(&usage), "{:?}", none.err);
    let wrong = run(&["frobnicate"]);
    assert!(!wrong.status.success());
    assert_eq!(wrong.out, "");
    assert!(wrong.err.contains(&usage), "{:?}", wrong.err);
    assert!(wrong.err.lines().next().unwrap().contains("frobnicate"));
    assert!(wrong.err.lines().count() <= 20, "{:?}", wrong.err);
}

#[test]
fn enrol_prints_the_code_and_then_devices_shows_no_device_and_the_same_name_is_refused() {
    let dir = fresh_dir("enrol");
    let root = dir.join("archive");
    // An empty directory: enrol may run before the first serve.
    fs::create_dir(&root).unwrap();
    let enrolled = run(&[
        "enrol",
        path(&root),
        "anna",
        "phone",
        "--address",
        "192.0.2.7",
        "--address",
        "[2001:db8::7]:4000",
    ]);
    assert!(enrolled.status.success(), "{:?}", enrolled.err);
    assert_eq!(enrolled.err, "");
    let out = &enrolled.out;
    assert!(out.lines().all(|line| line.chars().count() <= 80), "{out}");
    let code = PairingCode::from_str(&code_in(out)).expect("the code reads");
    let addresses: Vec<SocketAddr> = vec![
        "192.0.2.7:47474".parse().unwrap(),
        "[2001:db8::7]:4000".parse().unwrap(),
    ];
    assert_eq!(code.addresses(), addresses);
    // The key of the code is the one the server will prove: made by enrol
    // before any start, where the server's start finds it.
    let layout = Layout::open(&root).unwrap();
    let key = KeyPair::load(layout.server_key()).expect("the server's key");
    assert_eq!(code.server_key(), key.public().as_bytes());
    assert!(out.contains("valid for 10 minutes"), "{out}");
    assert!(out.contains("anna") && out.contains("phone"), "{out}");

    let devices = run(&["devices", path(&root)]);
    assert!(devices.status.success(), "{:?}", devices.err);
    assert_eq!(devices.out, "no device is paired yet\n");

    let args = [
        "enrol",
        path(&root),
        "anna",
        "phone",
        "--address",
        "192.0.2.7",
    ];
    let again = run(&args);
    let sentence = one_sentence(&again, &args);
    assert!(sentence.contains("already open"), "{sentence}");
}

#[test]
fn wrong_arguments_to_each_command_are_one_sentence_and_a_failure() {
    let dir = fresh_dir("wrong-arguments");
    let root = dir.join("archive");
    // An archive is there, so that each case meets its own refusal.
    Layout::open(&root).unwrap();
    let root = path(&root);
    let nine: Vec<String> = (1..=9).map(|i| format!("192.0.2.{i}")).collect();
    let mut too_many = vec!["enrol", root, "anna", "phone"];
    for address in &nine {
        too_many.push("--address");
        too_many.push(address);
    }
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["serve"], "archive directory"),
        (vec!["serve", root, "--listen"], "--listen"),
        (vec!["serve", root, "--listen", "nonsense"], "nonsense"),
        (
            vec!["serve", root, "--listen", "example.com:47474"],
            "addresses only",
        ),
        (vec!["serve", root, "--bogus"], "--bogus"),
        (vec!["serve", root, "other"], "other"),
        (vec!["enrol", root, "anna"], "device"),
        (vec!["enrol", root, "anna", "phone"], "--address"),
        (
            vec!["enrol", root, "anna", "phone", "--address", "example.com"],
            "addresses only",
        ),
        (
            vec!["enrol", root, "anna", "phone", "--address", "192.0.2.1:0"],
            "port",
        ),
        (
            vec![
                "enrol",
                root,
                "anna",
                "phone",
                "--address",
                "192.0.2.1:99999",
            ],
            "port",
        ),
        (too_many, "8"),
        (
            vec!["enrol", root, "", "phone", "--address", "192.0.2.1"],
            "name",
        ),
        (vec!["devices"], "archive directory"),
        (vec!["devices", root, "extra"], "extra"),
        (vec!["revoke", root, "anna"], "device"),
        (vec!["revoke", root, "anna", "ghost"], "ghost"),
        (vec!["serve", "-x"], "option"),
        (vec!["devices", "-l"], "option"),
        (vec!["enrol", root, "-anna", "phone"], "option"),
    ];
    for (args, word) in cases {
        let ran = run(&args);
        let sentence = one_sentence(&ran, &args);
        assert!(
            sentence.contains(word),
            "{args:?}: {word:?} not in {sentence:?}"
        );
    }
    // Without --address, the sentence gives an example.
    let ran = run(&["enrol", root, "anna", "phone"]);
    assert!(ran.err.contains("--address 192.168."), "{:?}", ran.err);
}

#[test]
fn a_device_pairs_with_the_printed_code_syncs_is_listed_and_once_revoked_is_refused() {
    let dir = fresh_dir("pair-sync-revoke");
    let root = dir.join("archive");
    let phone = dir.join("phone");
    let (mut server, line, at) = serve(&root, "127.0.0.1:0");
    assert_ne!(at.port(), 0, "{line}");
    assert!(line.contains("0 devices paired"), "{line}");

    // The code is made while the server runs, with the port it got; the
    // phone types it at once.
    let address = at.to_string();
    let enrolled = run(&["enrol", path(&root), "anna", "phone", "--address", &address]);
    assert!(enrolled.status.success(), "{:?}", enrolled.err);
    let code = code_in(&enrolled.out);
    on_runtime(async {
        let paired = within("the pairing", pair(&code, &phone, Settings::default()))
            .await
            .expect("paired");
        assert!(matches!(paired, Paired::New(_)), "{paired:?}");
        let Paired::New(record) = &paired else {
            unreachable!()
        };
        assert_eq!(
            (record.person(), record.device()),
            (Some("anna"), Some("phone"))
        );
        syncs(&phone, &root, 1).await;
    });
    server.line_where("the pairing's line", |line| line == "paired anna/phone");
    server.line_where("the connection's line", |line| {
        line == "connected anna/phone"
    });
    server.line_where("its end's line", |line| line == "disconnected anna/phone");

    let devices = run(&["devices", path(&root)]);
    assert!(devices.status.success(), "{:?}", devices.err);
    let key = Identity::load_or_make(&phone).unwrap().public().to_string();
    let listed: Vec<&str> = devices.out.lines().collect();
    assert_eq!(listed.len(), 1, "{:?}", devices.out);
    // Tab-separated: names may hold spaces.
    let words: Vec<&str> = listed[0].split('\t').collect();
    assert_eq!(
        words,
        ["anna", "phone", &key[..16], "paired", "has pictures"],
        "{:?}",
        listed[0]
    );

    let revoked = run(&["revoke", path(&root), "anna", "phone"]);
    assert!(revoked.status.success(), "{:?}", revoked.err);
    assert_eq!(revoked.err, "");
    on_runtime(async {
        within("the refusal", async {
            loop {
                match connect_paired(&phone, Arc::new(Pictures(vec![])), Settings::default()).await
                {
                    Err(Closed::Refused) => break,
                    // Not yet seen by the server: closed, and tried again.
                    Ok(mut connection) => {
                        connection.close();
                        while let Some(event) = connection.next().await {
                            if matches!(event, Event::Closed(_)) {
                                break;
                            }
                        }
                    }
                    Err(other) => panic!("not refused: {other:?}"),
                }
            }
        })
        .await;
        // Refused attempts print nothing.
        for _ in 0..3 {
            let refused =
                connect_paired(&phone, Arc::new(Pictures(vec![])), Settings::default()).await;
            assert!(
                matches!(refused, Err(Closed::Refused)),
                "{:?}",
                refused.err()
            );
        }
    });
    let devices = run(&["devices", path(&root)]);
    let words: Vec<&str> = devices.out.trim_end().split('\t').collect();
    assert_eq!(
        words,
        ["anna", "phone", &key[..16], "revoked", "has pictures"],
        "{:?}",
        devices.out
    );

    let rest = stops_on(server, "TERM");
    for line in &rest {
        assert!(
            line.starts_with("connected ")
                || line.starts_with("disconnected ")
                || line.starts_with("stopp"),
            "{line:?} in {rest:?}"
        );
    }
}

/// Waits until process `pid` waits for a lock (`/proc/locks` lists its
/// waiters with `->`).
fn waits_for_a_lock(pid: u32) {
    let deadline = Instant::now() + WAIT;
    let pid = pid.to_string();
    loop {
        let locks = fs::read_to_string("/proc/locks").unwrap();
        if locks.lines().any(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            words.get(1) == Some(&"->") && words.get(5) == Some(&pid.as_str())
        }) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the server never waited for the lock"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_second_signal_while_the_server_stops_ends_it_at_once_with_status_0() {
    if !Path::new("/proc/locks").exists() {
        eprintln!("skipped: without /proc/locks the server's wait for the lock cannot be seen");
        return;
    }
    let dir = fresh_dir("second-signal");
    let root = dir.join("archive");
    let phone = dir.join("phone");
    let (mut server, _, at) = serve(&root, "127.0.0.1:0");
    let address = at.to_string();
    let enrolled = run(&["enrol", path(&root), "anna", "phone", "--address", &address]);
    assert!(enrolled.status.success(), "{:?}", enrolled.err);
    let code = code_in(&enrolled.out);
    // The operator's command holds the registry's lock: the pairing's
    // look-up waits on it, and so does the runtime's shutdown, for a
    // while.
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(Layout::open(&root).unwrap().registry().join("lock"))
        .unwrap();
    lock.lock().unwrap();
    // The phone gives up within 5 seconds, well inside the test's wait:
    // the server it talks to ends without a word to it. The server's
    // look-up waits on the lock all the same.
    let settings = Settings {
        connect_within: Duration::from_secs(5),
        ..Settings::default()
    };
    let (paired, pairing) = mpsc::channel();
    thread::spawn(move || {
        let ended = on_runtime(async { pair(&code, &phone, settings).await.is_ok() });
        let _ = paired.send(ended);
    });
    waits_for_a_lock(server.child.id());
    server.signal("TERM");
    server.line_where("the stop", |line| line.starts_with("stopping"));
    server.signal("TERM");
    // From once the signal is sent: the time `kill` itself took to start
    // is not the server's.
    let sent = Instant::now();
    let (status, rest, errors) = server.ended_within(WAIT);
    assert!(
        sent.elapsed() < Duration::from_millis(800),
        "{:?}",
        sent.elapsed()
    );
    assert!(status.success(), "{status:?}");
    assert_eq!(errors, "");
    assert_eq!(rest, ["stopped at once on a second signal"]);
    drop(lock);
    // The pairing ends with the server gone, within the test's wait.
    pairing
        .recv_timeout(WAIT)
        .expect("the pairing's thread ended within the wait");
}

#[test]
fn a_fault_of_the_program_is_said_in_words_and_ends_it_with_status_101() {
    let ran = run_with(&["--help"], &[("SPIEGELBILD_TEST_PANIC", "1")]);
    assert_eq!(ran.status.code(), Some(101), "{:?}", ran.status);
    let lines: Vec<&str> = ran.err.lines().collect();
    assert_eq!(lines.len(), 2, "{:?}", ran.err);
    assert!(
        lines[0].starts_with("A fault of the program at ")
            && lines[0].ends_with(
                "ended what it was doing; if no 'stopped' line follows, the server goes on. \
                 Please report it."
            ),
        "{}",
        lines[0]
    );
    assert_eq!(
        lines[1],
        "Spiegelbild stopped because of a fault of the program."
    );
    assert!(!ran.err.contains("panicked"), "{:?}", ran.err);
}

#[test]
fn the_start_line_comes_first_and_a_damaged_registry_is_said_after_it() {
    let dir = fresh_dir("damaged-registry");
    let root = dir.join("archive");
    let layout = Layout::open(&root).unwrap();
    let person = layout.registry().join("devices").join("anna");
    fs::create_dir_all(&person).unwrap();
    fs::write(person.join("phone"), "not a device's file\n").unwrap();
    let (mut server, line, _) = serve(&root, "127.0.0.1:0");
    assert!(line.contains("0 devices paired"), "{line}");
    let said = server.line_where("the registry's note", |line| {
        line.starts_with("registry unreadable: ")
    });
    assert!(said.last().unwrap().contains("phone"), "{said:?}");
    stops_on(server, "TERM");
}

#[test]
fn serve_on_a_directory_it_cannot_write_says_so_in_one_sentence() {
    let dir = fresh_dir("unwritable");
    let root = dir.join("archive");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();
    if fs::write(root.join("probe"), b"").is_ok() {
        // Still writable (the tests run as root): nothing to test.
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        eprintln!("skipped: the directory is writable after chmod 0500");
        return;
    }
    let args = ["serve", path(&root), "--listen", "127.0.0.1:0"];
    let ran = run(&args);
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    let sentence = one_sentence(&ran, &args);
    assert!(sentence.contains("cannot write"), "{sentence}");
}

#[test]
fn serve_on_a_port_taken_says_to_give_another_with_listen() {
    let dir = fresh_dir("port-taken");
    let root = dir.join("archive");
    let taken = UdpSocket::bind("127.0.0.1:0").unwrap();
    let at = taken.local_addr().unwrap().to_string();
    let args = ["serve", path(&root), "--listen", &at];
    let ran = run(&args);
    let sentence = one_sentence(&ran, &args);
    // Another port of the address given.
    let port = taken.local_addr().unwrap().port();
    let other = if port == u16::MAX { port - 1 } else { port + 1 };
    assert!(
        sentence.contains("taken") && sentence.contains(&format!("--listen 127.0.0.1:{other}")),
        "{sentence}"
    );
    drop(taken);
    // The last port: the advice is the one below, not port 1 or 0.
    if let Ok(last) = UdpSocket::bind("127.0.0.1:65535") {
        let args = ["serve", path(&root), "--listen", "127.0.0.1:65535"];
        let sentence = one_sentence(&run(&args), &args);
        assert!(sentence.contains("--listen 127.0.0.1:65534"), "{sentence}");
        drop(last);
    }
}

#[test]
fn serve_on_an_address_it_cannot_take_says_what_to_give() {
    let dir = fresh_dir("cannot-bind");
    let root = dir.join("archive");
    // An address of no machine here (TEST-NET-1).
    let args = ["serve", path(&root), "--listen", "192.0.2.1:0"];
    let sentence = one_sentence(&run(&args), &args);
    assert!(
        sentence.contains("not an address of this machine"),
        "{sentence}"
    );
    assert!(sentence.contains("--listen"), "{sentence}");
    // A port below 1024, where the system keeps those for root.
    let start = fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
        .ok()
        .and_then(|text| text.trim().parse::<u16>().ok())
        .unwrap_or(0);
    if start > 1 && own_user().0 != 0 {
        let args = ["serve", path(&root), "--listen", "127.0.0.1:1"];
        let sentence = one_sentence(&run(&args), &args);
        assert!(sentence.contains("below 1024"), "{sentence}");
        assert!(sentence.contains("--listen [::]:47474"), "{sentence}");
    }
}

#[test]
fn revoking_a_device_already_revoked_says_so_and_succeeds() {
    let dir = fresh_dir("revoked-twice");
    let root = dir.join("archive");
    let layout = Layout::open(&root).unwrap();
    spiegelbild_server::enrol(
        &layout,
        "anna",
        "phone",
        &spiegelbild_wire::Secret::new([3; 16]),
        std::time::SystemTime::now(),
    )
    .unwrap();
    spiegelbild_server::pair(
        &layout,
        &spiegelbild_wire::Secret::new([3; 16]),
        &spiegelbild_transport::PublicKey::from_bytes([9; 32]),
        std::time::SystemTime::now(),
    )
    .unwrap();
    let first = run(&["revoke", path(&root), "anna", "phone"]);
    assert!(first.status.success(), "{:?}", first.err);
    assert!(
        first.out.starts_with("revoked anna/phone"),
        "{:?}",
        first.out
    );
    let again = run(&["revoke", path(&root), "anna", "phone"]);
    assert!(again.status.success(), "{:?}", again.err);
    assert_eq!(again.err, "");
    assert!(again.out.contains("already revoked"), "{:?}", again.out);
    // A name in a sentence keeps its letters.
    let args = ["revoke", path(&root), "anna", "ghost"];
    let sentence = one_sentence(&run(&args), &args);
    assert!(sentence.contains("\"anna\""), "{sentence}");
}

#[test]
fn serve_ends_within_5_seconds_of_sigint_and_of_sigterm_with_status_0() {
    let dir = fresh_dir("signals");
    let root = dir.join("archive");
    // The first start makes the archive, and says so right after the start
    // line: a mistyped path does not get a new archive without a word.
    let (mut server, _, _) = serve(&root, "127.0.0.1:0");
    let made = server.next_line("the line of the new archive");
    let canonical = fs::canonicalize(&root).unwrap();
    assert_eq!(
        made,
        format!(
            "made a new archive in {}; if you meant an existing one, stop the server and \
             check the path.",
            canonical.display()
        )
    );
    let rest = stops_on(server, "INT");
    assert_eq!(rest.last().map(String::as_str), Some("stopped"), "{rest:?}");
    let (server, _, _) = serve(&root, "127.0.0.1:0");
    let rest = stops_on(server, "TERM");
    assert_eq!(rest.last().map(String::as_str), Some("stopped"), "{rest:?}");
    assert!(
        !rest
            .iter()
            .any(|line| line.starts_with("made a new archive")),
        "said again on the second start: {rest:?}"
    );
}

#[test]
fn the_key_file_is_private_and_a_second_start_proves_the_same_key() {
    let dir = fresh_dir("same-key");
    let root = dir.join("archive");
    let phone = dir.join("phone");
    fs::create_dir(&root).unwrap();
    // The key is made before the server ever ran, by an enrol of another
    // name at a placeholder address.
    let placeholder = run(&[
        "enrol",
        path(&root),
        "nobody",
        "placeholder",
        "--address",
        "192.0.2.7",
    ]);
    assert!(placeholder.status.success(), "{:?}", placeholder.err);
    let made = KeyPair::load(Layout::open(&root).unwrap().server_key())
        .unwrap()
        .public();
    let (server, _, at) = serve(&root, "127.0.0.1:0");
    let address = at.to_string();
    let enrolled = run(&["enrol", path(&root), "anna", "phone", "--address", &address]);
    assert!(enrolled.status.success(), "{:?}", enrolled.err);
    let code = code_in(&enrolled.out);
    let code_key = *PairingCode::from_str(&code).unwrap().server_key();
    assert_eq!(&code_key, made.as_bytes(), "the key of the first enrol");
    let layout = Layout::open(&root).unwrap();
    let key = layout.server_key();
    let mode = fs::metadata(key).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "{key:?}");
    let keys = key.parent().unwrap();
    let mode = fs::metadata(keys).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "{keys:?}");
    on_runtime(async {
        let Paired::New(_) = within("the pairing", pair(&code, &phone, Settings::default()))
            .await
            .expect("paired with the key enrol made")
        else {
            panic!("an earlier pairing was settled instead")
        };
        syncs(&phone, &root, 1).await;
    });
    stops_on(server, "TERM");

    // The second start is on a port of its own (no port is held for it
    // between the starts, so none is reused): the phone is pointed there,
    // with the key its record pins, and connects only if the server proves
    // the same key.
    let (server, line, again) = serve(&root, "127.0.0.1:0");
    assert!(line.contains("1 device paired"), "{line}");
    on_runtime(syncs_to(&phone, &root, 2, Some(again)));
    stops_on(server, "TERM");
}

#[test]
fn serve_on_all_ipv6_addresses_takes_ipv4_too_where_the_system_allows() {
    let dir = fresh_dir("dual-stack");
    let root = dir.join("archive");
    let phone = dir.join("phone");
    let (server, line, at) = serve(&root, "[::]:0");
    assert!(at.ip().is_unspecified() && at.is_ipv6(), "{line}");
    if line.contains("IPv6 only") {
        // The system keeps IPv6 sockets apart from IPv4: said, and done.
        stops_on(server, "TERM");
        return;
    }
    assert!(line.contains("IPv6 and IPv4"), "{line}");
    let v4 = format!("127.0.0.1:{}", at.port());
    let enrolled = run(&["enrol", path(&root), "anna", "phone", "--address", &v4]);
    assert!(enrolled.status.success(), "{:?}", enrolled.err);
    let code = code_in(&enrolled.out);
    on_runtime(async {
        let Paired::New(_) = within("the pairing", pair(&code, &phone, Settings::default()))
            .await
            .expect("paired over IPv4")
        else {
            panic!("an earlier pairing was settled instead")
        };
        syncs(&phone, &root, 1).await;
    });
    stops_on(server, "TERM");
}

/// Connects the paired phone in `phone` and closes the connection again;
/// why it was not had, if it was not.
async fn connects(phone: &Path) -> Result<(), Closed> {
    let mut connection = within(
        "the connection",
        connect_paired(phone, Arc::new(Pictures(vec![])), Settings::default()),
    )
    .await?;
    connection.close();
    while let Some(event) = within("the close", connection.next()).await {
        if matches!(event, Event::Closed(_)) {
            break;
        }
    }
    Ok(())
}

#[test]
fn a_phone_that_lost_its_pairing_before_it_sent_anything_is_paired_anew_under_its_name() {
    let dir = fresh_dir("enrol-again");
    let root = dir.join("archive");
    let (old_phone, new_phone) = (dir.join("old-phone"), dir.join("new-phone"));
    let (mut server, _, at) = serve(&root, "127.0.0.1:0");
    let address = at.to_string();
    let enrol = ["enrol", path(&root), "anna", "phone", "--address", &address];
    let enrolled = run(&enrol);
    assert!(enrolled.status.success(), "{:?}", enrolled.err);
    let code = code_in(&enrolled.out);
    on_runtime(async {
        let paired = within("the pairing", pair(&code, &old_phone, Settings::default())).await;
        assert!(matches!(paired, Ok(Paired::New(_))), "{paired:?}");
    });
    let old_key = Identity::load_or_make(&old_phone)
        .unwrap()
        .public()
        .to_string();
    // It never sent anything: the archive holds nothing of it.
    let devices = run(&["devices", path(&root)]);
    assert_eq!(
        devices.out,
        format!("anna\tphone\t{}\tpaired\tempty\n", &old_key[..16])
    );
    // The plain command for the taken name says the way.
    let taken = run(&enrol);
    let sentence = one_sentence(&taken, &enrol);
    assert!(
        sentence.contains("give the same command with --again"),
        "{sentence}"
    );

    let again = [
        "enrol",
        path(&root),
        "anna",
        "phone",
        "--again",
        "--address",
        &address,
    ];
    let enrolled = run(&again);
    assert!(enrolled.status.success(), "{:?}", enrolled.err);
    let code = code_in(&enrolled.out);
    on_runtime(async {
        // Until a phone pairs with the new code, the old one is admitted.
        connects(&old_phone)
            .await
            .expect("the old phone still connects");
        let paired = within("the pairing", pair(&code, &new_phone, Settings::default())).await;
        let Ok(Paired::New(record)) = paired else {
            panic!("{paired:?}")
        };
        assert_eq!(
            (record.person(), record.device()),
            (Some("anna"), Some("phone"))
        );
        // From then on the old key is refused.
        within("the refusal", async {
            loop {
                match connects(&old_phone).await {
                    Err(Closed::Refused) => break,
                    // Not yet seen by the server.
                    Ok(()) => {}
                    Err(other) => panic!("not refused: {other:?}"),
                }
            }
        })
        .await;
        syncs(&new_phone, &root, 7).await;
    });
    // Told as taking the earlier key's place.
    let took = format!(
        "paired anna/phone in the place of its earlier key {}",
        &old_key[..16]
    );
    server.line_where("the pairing's line", |line| line == took);
    let new_key = Identity::load_or_make(&new_phone)
        .unwrap()
        .public()
        .to_string();
    let devices = run(&["devices", path(&root)]);
    assert_eq!(
        devices.out,
        format!("anna\tphone\t{}\tpaired\thas pictures\n", &new_key[..16])
    );
    // A device with pictures is not paired anew.
    let refused = run(&again);
    let sentence = one_sentence(&refused, &again);
    assert!(
        sentence.contains("has pictures in the archive"),
        "{sentence}"
    );
    stops_on(server, "TERM");
}

#[test]
fn an_offer_to_pair_anew_whose_device_sent_a_picture_since_is_void_and_the_operator_is_told() {
    let dir = fresh_dir("enrol-again-void");
    let root = dir.join("archive");
    let (old_phone, new_phone) = (dir.join("old-phone"), dir.join("new-phone"));
    let (mut server, _, at) = serve(&root, "127.0.0.1:0");
    let address = at.to_string();
    let enrol = ["enrol", path(&root), "anna", "phone", "--address", &address];
    let enrolled = run(&enrol);
    assert!(enrolled.status.success(), "{:?}", enrolled.err);
    let code = code_in(&enrolled.out);
    on_runtime(async {
        let paired = within("the pairing", pair(&code, &old_phone, Settings::default())).await;
        assert!(matches!(paired, Ok(Paired::New(_))), "{paired:?}");
    });
    let again = [
        "enrol",
        path(&root),
        "anna",
        "phone",
        "--again",
        "--address",
        &address,
    ];
    let enrolled = run(&again);
    assert!(enrolled.status.success(), "{:?}", enrolled.err);
    let code = code_in(&enrolled.out);
    on_runtime(async {
        // The old phone was only switched off: its first picture arrives
        // between the check and the pairing.
        syncs(&old_phone, &root, 9).await;
        let paired = within("the pairing", pair(&code, &new_phone, Settings::default())).await;
        // The same answer as for an offer that is gone.
        assert_eq!(paired.err(), Some(PairingFailed::NoSuchOffer));
        connects(&old_phone)
            .await
            .expect("the old phone still connects");
    });
    server.line_where("the void offer's line", |line| {
        line == "anna/phone has pictures since --again; its offer is void; enrol the new phone \
                 under a new name"
    });
    stops_on(server, "TERM");
}

#[test]
fn an_offer_to_pair_anew_whose_device_was_revoked_since_is_void_and_the_operator_is_told() {
    let dir = fresh_dir("enrol-again-void-revoked");
    let root = dir.join("archive");
    let (old_phone, new_phone) = (dir.join("old-phone"), dir.join("new-phone"));
    let (mut server, _, at) = serve(&root, "127.0.0.1:0");
    let address = at.to_string();
    let enrol = ["enrol", path(&root), "anna", "phone", "--address", &address];
    let enrolled = run(&enrol);
    assert!(enrolled.status.success(), "{:?}", enrolled.err);
    let code = code_in(&enrolled.out);
    on_runtime(async {
        let paired = within("the pairing", pair(&code, &old_phone, Settings::default())).await;
        assert!(matches!(paired, Ok(Paired::New(_))), "{paired:?}");
    });
    let again = [
        "enrol",
        path(&root),
        "anna",
        "phone",
        "--again",
        "--address",
        &address,
    ];
    let enrolled = run(&again);
    assert!(enrolled.status.success(), "{:?}", enrolled.err);
    let code = code_in(&enrolled.out);
    let revoked = run(&["revoke", path(&root), "anna", "phone"]);
    assert!(revoked.status.success(), "{:?}", revoked.err);
    on_runtime(async {
        let paired = within("the pairing", pair(&code, &new_phone, Settings::default())).await;
        // The same answer as for an offer that is gone.
        assert_eq!(paired.err(), Some(PairingFailed::NoSuchOffer));
    });
    server.line_where("the void offer's line", |line| {
        line == "anna/phone was revoked since --again; its offer is void; enrol the new phone \
                 under a new name"
    });
    stops_on(server, "TERM");
}

/// Pairs `person`'s `device` with `key` through the registry, as a phone
/// would.
fn paired_by_hand(layout: &Layout, person: &str, device: &str, key: u8) {
    let secret = spiegelbild_wire::Secret::new([key; 16]);
    let now = std::time::SystemTime::now();
    spiegelbild_server::enrol(layout, person, device, &secret, now).unwrap();
    spiegelbild_server::pair(
        layout,
        &secret,
        &spiegelbild_transport::PublicKey::from_bytes([key; 32]),
        now,
    )
    .unwrap();
}

#[test]
fn devices_says_unknown_for_a_device_whose_tree_cannot_be_read_and_lists_the_others() {
    let dir = fresh_dir("devices-tree-closed");
    let root = dir.join("archive");
    let layout = Layout::open(&root).unwrap();
    paired_by_hand(&layout, "anna", "phone", 3);
    paired_by_hand(&layout, "ben", "phone", 4);
    let anna = root.join("devices").join("anna");
    fs::create_dir_all(anna.join("phone")).unwrap();
    fs::set_permissions(&anna, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&anna).is_ok() {
        fs::set_permissions(&anna, fs::Permissions::from_mode(0o700)).unwrap();
        eprintln!("skipped: a directory of mode 000 can still be read by this user");
        return;
    }
    let ran = run(&["devices", path(&root)]);
    fs::set_permissions(&anna, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(ran.status.success(), "{:?}", ran.err);
    let lines: Vec<&str> = ran.out.lines().collect();
    assert_eq!(lines.len(), 2, "{:?}", ran.out);
    assert!(lines[0].starts_with("anna\tphone\t"), "{:?}", lines[0]);
    assert!(lines[0].ends_with("\tpaired\tunknown"), "{:?}", lines[0]);
    assert!(lines[1].ends_with("\tpaired\tempty"), "{:?}", lines[1]);
}

#[test]
fn enrol_with_again_twice_is_refused_as_a_repeated_option() {
    let dir = fresh_dir("enrol-again-twice");
    let root = dir.join("archive");
    let layout = Layout::open(&root).unwrap();
    paired_by_hand(&layout, "anna", "phone", 3);
    let args = [
        "enrol",
        path(&root),
        "anna",
        "phone",
        "--again",
        "--again",
        "--address",
        "192.0.2.7",
    ];
    let ran = run(&args);
    assert_eq!(ran.status.code(), Some(2), "{:?} {:?}", ran.out, ran.err);
    let sentence = one_sentence(&ran, &args);
    assert!(sentence.contains("--again"), "{sentence}");
    assert!(sentence.contains("once"), "{sentence}");
}
