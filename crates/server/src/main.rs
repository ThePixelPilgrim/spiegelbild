//! The program `spiegelbild`: the server an operator starts with the
//! archive's directory and nothing else, and the operator's commands that
//! pair, list and revoke phones.
//!
//! ```text
//! spiegelbild serve <archive directory> [--listen <address:port>]
//! spiegelbild enrol <archive directory> <person> <device> --address <address[:port]>...
//! spiegelbild devices <archive directory>
//! spiegelbild revoke <archive directory> <person> <device>
//! ```
//!
//! **Output.** What happens goes to standard output, one line each, in
//! plain words; a failure is one sentence on standard error and an exit
//! status other than 0 (2 for arguments the program does not take, 1 for
//! anything else). No panic message and no debug form of an error reaches
//! the operator: a panic prints one sentence of its own.
//!
//! **The start line** of `serve` is `listening on <address> (UDP, …); <n>
//! devices paired`, the address its third word, with the port the system
//! gave when `--listen` named port 0.
//!
//! **The runtime** is tokio's current-thread runtime: the gate, the drivers
//! and [`serve`] were built and tested on it, the network side of a
//! connection is a few tasks that move bytes and wait, and the work that
//! blocks (the disk, the registry) runs on threads of its own.
//!
//! **The stop.** On SIGINT or SIGTERM the server stops: [`Server::stop`]
//! closes the endpoint and every connection and waits at most 3 seconds
//! for the sessions' threads ([`Settings::stop_within`]), the whole stop at
//! most 3.5 seconds; then the runtime is shut down, waiting at most 1
//! second for its blocking threads (a pairing's look-up may wait on the
//! registry's lock without limit). So the program ends within 4.5 seconds
//! of the signal, with status 0.

use std::ffi::OsString;
use std::fmt::Display;
use std::fs;
use std::future::poll_fn;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use spiegelbild_archive::{DeviceId, Layout};
use spiegelbild_server::{Note, ServeError, Server, Settings, Step};
use spiegelbild_transport::{KeyPair, PublicKey, fill_random};
use spiegelbild_wire::{PairingCode, Secret};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::oneshot;

const USAGE: &str = "\
spiegelbild: a self-hosted photo and video backup for phones.

usage:
  spiegelbild serve <archive directory> [--listen <address:port>]
  spiegelbild enrol <archive directory> <person> <device>
                    --address <address[:port]> [--address ...]
  spiegelbild devices <archive directory>
  spiegelbild revoke <archive directory> <person> <device>

serve    keeps the archive and takes pictures from the paired phones;
         by default on UDP port 47474 of all addresses, IPv6 and IPv4;
         --listen with port 0 lets the system choose the port
enrol    makes a pairing code for one phone, valid for 10 minutes;
         --address is where the phone reaches the server (at most 8)
devices  lists the phones: person, device, key, and whether revoked
revoke   stops a phone's key from being accepted; its pictures stay
";

/// The port the server listens on, and a phone tries, unless told another.
const PORT: u16 = 47474;

/// How long the stop waits for the sessions' threads.
const STOP_WITHIN: Duration = Duration::from_secs(3);
/// How long the whole stop may take, the closing of the endpoint with it.
const STOP_ALL_WITHIN: Duration = Duration::from_millis(3_500);
/// How long the runtime's shutdown waits for its blocking threads.
const SHUTDOWN_WITHIN: Duration = Duration::from_secs(1);

/// How long `enrol` waits between making the offer and showing the code.
/// A running server's gate sees a new offer only at its next look at the
/// registry, about every 500 ms; after a second, a person who types fast
/// (or a test) never meets a server that has not seen the offer yet.
/// `enrol` cannot know whether a server runs, so it always waits.
const OFFER_SEEN_WITHIN: Duration = Duration::from_secs(1);

/// The groups of five of a pairing code shown on one line: 12 groups and
/// their dashes are 71 characters, with the indent 73.
const GROUPS_PER_LINE: usize = 12;

/// Why the program ends early: with the usage text and status 0, or with
/// a status other than 0.
enum Exit {
    /// `-h` or `--help` after a command: the usage text, status 0.
    Help,
    /// Arguments it does not take: one sentence, or with none the usage
    /// text.
    Usage(Option<String>),
    /// A failure, in one sentence.
    Failed(String),
}

fn main() -> ExitCode {
    // A panic is a fault of the program: said in words, not as panic text.
    // The server catches a panic of one connection and goes on; one that
    // reaches `main` ends the program below.
    std::panic::set_hook(Box::new(|info| {
        let at = info
            .location()
            .map(|at| format!(" at {}:{}", at.file(), at.line()))
            .unwrap_or_default();
        say_err(&format!(
            "A fault of the program{at} ended what it was doing; if no 'stopped' line follows, \
             the server goes on. Please report it."
        ));
    }));
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let Ok(ran) = std::panic::catch_unwind(|| run(&args)) else {
        say_err("Spiegelbild stopped because of a fault of the program.");
        return ExitCode::from(101);
    };
    match ran {
        Ok(()) => ExitCode::SUCCESS,
        Err(Exit::Help) => {
            let _ = io::stdout().write_all(USAGE.as_bytes());
            ExitCode::SUCCESS
        }
        Err(Exit::Usage(None)) => {
            let _ = io::stderr().write_all(USAGE.as_bytes());
            ExitCode::from(2)
        }
        Err(Exit::Usage(Some(sentence))) => {
            say_err(&sentence);
            ExitCode::from(2)
        }
        Err(Exit::Failed(sentence)) => {
            say_err(&sentence);
            ExitCode::from(1)
        }
    }
}

fn run(args: &[OsString]) -> Result<(), Exit> {
    // A fault on demand, for the test of how one is told.
    if std::env::var_os("SPIEGELBILD_TEST_PANIC").is_some() {
        panic!("a fault for the tests");
    }
    let Some(command) = args.first() else {
        return Err(Exit::Usage(None));
    };
    let rest = &args[1..];
    match command.to_str() {
        Some("--help" | "-h" | "help") => {
            let _ = io::stdout().write_all(USAGE.as_bytes());
            Ok(())
        }
        Some("serve") => serve(rest),
        Some("enrol") => enrol(rest),
        Some("devices") => devices(rest),
        Some("revoke") => revoke(rest),
        _ => {
            let _ = writeln!(
                io::stderr(),
                "Spiegelbild has no command {:?}.\n",
                command.to_string_lossy()
            );
            Err(Exit::Usage(None))
        }
    }
}

// ---- the arguments --------------------------------------------------------

/// The arguments of one command: its places in order, and the values of
/// its options.
struct Parsed {
    places: Vec<OsString>,
    options: Vec<(&'static str, String)>,
}

/// Reads `args` of `command`, which takes the places `places` (all
/// needed) and the options `options` (each with a value). `form` is the
/// command's line in the usage text.
fn parse(
    command: &str,
    form: &str,
    args: &[OsString],
    places: &[&str],
    options: &[&'static str],
) -> Result<Parsed, Exit> {
    let mut parsed = Parsed {
        places: Vec::new(),
        options: Vec::new(),
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let text = arg.to_string_lossy();
        if text == "-h" || text == "--help" {
            return Err(Exit::Help);
        }
        if text.starts_with("--") {
            let Some(&option) = options.iter().find(|option| **option == text) else {
                return Err(Exit::Usage(Some(format!(
                    "The command {command} takes no option {text}: {form}."
                ))));
            };
            let Some(value) = args.next() else {
                return Err(Exit::Usage(Some(format!(
                    "The option {option} needs a value after it: {form}."
                ))));
            };
            let Some(value) = value.to_str() else {
                return Err(Exit::Usage(Some(format!(
                    "The value of {option} is not text: {form}."
                ))));
            };
            parsed.options.push((option, value.to_string()));
        } else if text.starts_with('-') && text.len() > 1 {
            return Err(Exit::Usage(Some(format!(
                "The argument {text:?} begins with -, as an option does, and the command \
                 {command} takes no such option: {form}."
            ))));
        } else if parsed.places.len() < places.len() {
            parsed.places.push(arg.clone());
        } else {
            return Err(Exit::Usage(Some(format!(
                "The command {command} takes nothing more than {}, not {text:?}: {form}.",
                places.join(" ")
            ))));
        }
    }
    if let Some(missing) = places.get(parsed.places.len()) {
        return Err(Exit::Usage(Some(format!(
            "The command {command} needs {missing}: {form}."
        ))));
    }
    Ok(parsed)
}

impl Parsed {
    fn values(&self, option: &str) -> Vec<&str> {
        self.options
            .iter()
            .filter(|(name, _)| *name == option)
            .map(|(_, value)| value.as_str())
            .collect()
    }

    fn name(&self, at: usize, what: &str) -> Result<String, Exit> {
        self.places[at].to_str().map(str::to_string).ok_or_else(|| {
            Exit::Usage(Some(format!(
                "The name of the {what} cannot be read as text (UTF-8): use plain \
                     letters, digits and spaces."
            )))
        })
    }
}

/// An address as the operator types it: `address` or `address:port`,
/// IPv4, or IPv6 in brackets with a port or bare without; no host name.
/// Without a port, [`PORT`]; port 0 only where `zero` allows it.
fn address(text: &str, zero: bool) -> Result<SocketAddr, Exit> {
    let not_an_address = || {
        Exit::Usage(Some(format!(
            "The address {text:?} is not an IP address: this version takes addresses only, \
             not host names, such as 192.168.1.20 or [2001:db8::20]:{PORT}."
        )))
    };
    let bracketed = |text: &str| {
        text.strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .and_then(|inner| inner.parse::<Ipv6Addr>().ok())
    };
    let at = if let Ok(at) = text.parse::<SocketAddr>() {
        at
    } else if let Ok(ip) = text.parse::<IpAddr>() {
        SocketAddr::new(ip, PORT)
    } else if let Some(ip) = bracketed(text) {
        SocketAddr::new(IpAddr::V6(ip), PORT)
    } else if let Some((host, port)) = text.rsplit_once(':')
        && (host.parse::<Ipv4Addr>().is_ok() || bracketed(host).is_some())
    {
        return Err(Exit::Usage(Some(format!(
            "The port {port:?} of {text} is no port: a port is a number from 1 to 65535."
        ))));
    } else {
        return Err(not_an_address());
    };
    if at.port() == 0 && !zero {
        return Err(Exit::Usage(Some(format!(
            "The address {text} has port 0, which no phone can reach: give the port the \
             server listens on, {PORT} unless --listen said another."
        ))));
    }
    Ok(at)
}

/// `at`, if a phone can reach one server there: not every address of the
/// server (`[::]`, `0.0.0.0`, as the start line shows them), not a group,
/// not the broadcast address. Loopback is taken (tests, an emulator on the
/// same machine).
fn reachable(text: &str, at: SocketAddr) -> Result<SocketAddr, Exit> {
    let ip = at.ip();
    let why = if ip.is_unspecified() {
        "means every address of this server"
    } else if ip.is_multicast() {
        "is a group (multicast) address, which names no one server"
    } else if ip == IpAddr::V4(Ipv4Addr::BROADCAST) {
        "is the broadcast address of the network, which names no one server"
    } else {
        return Ok(at);
    };
    Err(Exit::Usage(Some(format!(
        "The address {text} {why}: give the one the phone reaches it at, such as \
         --address 192.168.1.20."
    ))))
}

// ---- the commands ---------------------------------------------------------

const SERVE: &str = "spiegelbild serve <archive directory> [--listen <address:port>]";
const ENROL: &str =
    "spiegelbild enrol <archive directory> <person> <device> --address <address[:port]>";
const DEVICES: &str = "spiegelbild devices <archive directory>";
const REVOKE: &str = "spiegelbild revoke <archive directory> <person> <device>";

fn serve(args: &[OsString]) -> Result<(), Exit> {
    let parsed = parse(
        "serve",
        SERVE,
        args,
        &["<archive directory>"],
        &["--listen"],
    )?;
    let root = PathBuf::from(&parsed.places[0]);
    let at = match parsed.values("--listen")[..] {
        [] => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), PORT),
        [one] => address(one, true)?,
        _ => {
            return Err(Exit::Usage(Some(format!(
                "The option --listen is given once: {SERVE}."
            ))));
        }
    };
    same_user(&root, "serve")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| failed(format!("the server cannot start its runtime: {error}")))?;
    let stop = catch_signals()?;
    let served = runtime.block_on(serving(
        &root,
        at,
        parsed.values("--listen").is_empty(),
        stop,
    ));
    runtime.shutdown_timeout(SHUTDOWN_WITHIN);
    if served.is_ok() {
        say("stopped");
    }
    served
}

/// Catches SIGINT and SIGTERM on a thread of their own, with a runtime of
/// its own, so that they are heard through the whole stop, the shutdown of
/// the server's runtime too: the first is told by the receiver, a second
/// ends the process at once with status 0. Returns once both are caught,
/// so that a signal right after the start line stops the server and does
/// not kill it.
fn catch_signals() -> Result<oneshot::Receiver<()>, Exit> {
    let (ready, caught) = std::sync::mpsc::channel();
    let (first, stop) = oneshot::channel();
    let started = std::thread::Builder::new()
        .name("spiegelbild-signals".into())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = ready.send(Err(error));
                    return;
                }
            };
            runtime.block_on(async move {
                let catch = |kind| signal(kind);
                let (mut interrupt, mut terminate) = match (
                    catch(SignalKind::interrupt()),
                    catch(SignalKind::terminate()),
                ) {
                    (Ok(interrupt), Ok(terminate)) => (interrupt, terminate),
                    (Err(error), _) | (_, Err(error)) => {
                        let _ = ready.send(Err(error));
                        return;
                    }
                };
                let _ = ready.send(Ok(()));
                let mut first = Some(first);
                loop {
                    poll_fn(|cx| {
                        if interrupt.poll_recv(cx).is_ready() || terminate.poll_recv(cx).is_ready()
                        {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    })
                    .await;
                    match first.take() {
                        Some(first) => {
                            let _ = first.send(());
                        }
                        None => break,
                    }
                }
                say("stopped at once on a second signal");
                std::process::exit(0);
            });
        });
    let cannot = |error: io::Error| failed(format!("the server cannot catch signals: {error}"));
    started.map_err(cannot)?;
    match caught.recv() {
        Ok(Ok(())) => Ok(stop),
        Ok(Err(error)) => Err(cannot(error)),
        Err(_) => Err(failed("the server cannot catch signals")),
    }
}

async fn serving(
    root: &Path,
    at: SocketAddr,
    by_default: bool,
    stop: oneshot::Receiver<()>,
) -> Result<(), Exit> {
    let settings = Settings {
        stop_within: STOP_WITHIN,
        tell_arrivals: true,
        ..Settings::default()
    };
    let server = spiegelbild_server::serve(
        root,
        at,
        settings,
        Arc::new(SystemTime::now),
        Arc::new(tell),
    )
    .map_err(|error| serve_failed(error, by_default))?;
    say(&start_line(root, &server, by_default));
    // What the server told while it started comes after the start line.
    for line in lock(&HELD).take().unwrap_or_default() {
        say(&line);
    }
    // A closed sender (the signals' thread gone) stops the server too.
    let _ = stop.await;
    say("stopping: the connections are closed");
    let _ = tokio::time::timeout(STOP_ALL_WITHIN, server.stop()).await;
    Ok(())
}

fn serve_failed(error: ServeError, by_default: bool) -> Exit {
    match error {
        ServeError::Bind { at, source } if source.kind() == io::ErrorKind::AddrInUse => {
            let other = match at.port() {
                u16::MAX => u16::MAX - 1,
                port => port + 1,
            };
            failed(format!(
                "the port {} is taken by another program (it may be a server already running); \
                 start this one with --listen and another port, such as --listen {}",
                at.port(),
                SocketAddr::new(at.ip(), other)
            ))
        }
        ServeError::Bind { at, source } if source.kind() == io::ErrorKind::PermissionDenied => {
            failed(format!(
                "the server may not listen on port {} ({source}): this system keeps the ports \
                 below 1024 for root; give --listen a port from 1024 up, such as \
                 --listen [::]:{PORT}",
                at.port()
            ))
        }
        ServeError::Bind { at, source } if source.kind() == io::ErrorKind::AddrNotAvailable => {
            failed(format!(
                "the server cannot listen on {at}, which is not an address of this machine \
                 ({source}); give --listen one of its addresses, or leave --listen out to \
                 listen on all of them"
            ))
        }
        ServeError::Bind { at, source } if by_default => failed(format!(
            "the server cannot listen on {at}, all IPv6 and IPv4 addresses ({source}); give \
             --listen one address of this machine to listen on"
        )),
        ServeError::Bind { at, source } => {
            failed(format!("the server cannot listen on {at}: {source}"))
        }
        other => failed(other),
    }
}

/// Where the server listens and how many devices are paired.
fn start_line(root: &Path, server: &Server, by_default: bool) -> String {
    let at = server.addr();
    let family = match at.ip() {
        IpAddr::V4(_) if by_default => "UDP, IPv4 only, as this system has no IPv6",
        IpAddr::V4(_) => "UDP, IPv4",
        IpAddr::V6(ip) if ip.is_unspecified() && server.takes_ipv4() => "UDP, IPv6 and IPv4",
        IpAddr::V6(ip) if ip.is_unspecified() => {
            "UDP, IPv6 only, as this system does not let one socket take IPv4 too"
        }
        IpAddr::V6(_) => "UDP, IPv6",
    };
    // The server read the registry at its start and said what it could
    // not read; here it is only counted.
    let devices = Layout::open(root)
        .ok()
        .and_then(|layout| spiegelbild_server::list_readable(&layout).ok())
        .map(|(devices, _)| devices)
        .unwrap_or_default();
    let revoked = devices.iter().filter(|device| device.revoked).count();
    let paired = devices.len() - revoked;
    let mut line = format!(
        "listening on {at} ({family}); {paired} device{} paired",
        if paired == 1 { "" } else { "s" }
    );
    if revoked > 0 {
        line.push_str(&format!(", {revoked} revoked"));
    }
    line
}

/// The lines of notes told before the start line, held until it is out:
/// `Some` until then.
static HELD: Mutex<Option<Vec<String>>> = Mutex::new(Some(Vec::new()));

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The server's notes, one line each; before the start line, held.
fn tell(note: Note) {
    let line = match note {
        Note::Connected { device } => format!("connected {}", name(&device)),
        Note::Ended { device } => format!("disconnected {}", name(&device)),
        Note::Paired { device } => format!("paired {}", name(&device)),
        Note::Fault { device, fault } => {
            let doing = match fault.step {
                Step::LookUp => "looking it up",
                Step::Begin => "beginning to receive it",
                Step::Write => "writing it",
                Step::Finish => "finishing it",
                Step::Archive => "archiving it",
            };
            let content = fault
                .hash
                .map(|hash| format!(" ({})", hash.to_hex()))
                .unwrap_or_default();
            format!(
                "disk fault for {}, picture {}{content}: {doing} failed: {}; \
                 the phone was told the picture failed",
                name(&device),
                fault.picture,
                fault.error
            )
        }
        Note::RegistryUnreadable(error) => format!("registry unreadable: {error}"),
        Note::RegistryStale => "the registry was not read for too long: every connection is \
                                ended, and none is taken until it is read again"
            .to_string(),
        Note::PairingFault(error) => format!("a pairing failed: {error}"),
        Note::StillRunning { sessions } => format!(
            "{sessions} session{} still running at the stop end with their closed connections",
            if sessions == 1 { "" } else { "s" }
        ),
    };
    let mut held = lock(&HELD);
    match held.as_mut() {
        Some(held) => held.push(line),
        None => say(&line),
    }
}

fn name(device: &DeviceId) -> String {
    format!("{}/{}", device.person(), device.device())
}

fn enrol(args: &[OsString]) -> Result<(), Exit> {
    let parsed = parse(
        "enrol",
        ENROL,
        args,
        &["<archive directory>", "<person>", "<device>"],
        &["--address"],
    )?;
    let root = PathBuf::from(&parsed.places[0]);
    let person = parsed.name(1, "person")?;
    let device = parsed.name(2, "device")?;
    let typed = parsed.values("--address");
    if typed.is_empty() {
        return Err(Exit::Usage(Some(format!(
            "This version must be told the address the phone reaches the server at: add \
             --address with the server's address in your network, such as \
             --address 192.168.1.20 (port {PORT} unless --listen said another)."
        ))));
    }
    if typed.len() > PairingCode::MAX_ADDRESSES {
        return Err(Exit::Usage(Some(format!(
            "A pairing code holds at most {} addresses, not {}.",
            PairingCode::MAX_ADDRESSES,
            typed.len()
        ))));
    }
    let addresses = typed
        .iter()
        .map(|text| address(text, false).and_then(|at| reachable(text, at)))
        .collect::<Result<Vec<_>, _>>()?;
    same_user(directory(&root)?, "enrol")?;
    let layout = Layout::open(&root).map_err(failed)?;
    // The key `serve` makes at its first start, made here if this runs
    // first: of two processes that make it at once, both end with the one
    // written first.
    let keys = KeyPair::load_or_make(layout.server_key()).map_err(failed)?;
    let mut secret = [0u8; 16];
    fill_random(&mut secret).map_err(failed)?;
    let code = PairingCode::new(Secret::new(secret), *keys.public().as_bytes(), addresses)
        .map_err(failed)?;
    let ends = spiegelbild_server::enrol(&layout, &person, &device, &secret, SystemTime::now())
        .map_err(failed)?;
    std::thread::sleep(OFFER_SEEN_WITHIN);
    let mut text = String::from("pairing code:\n\n");
    let shown = code.to_string();
    let groups: Vec<&str> = shown.split('-').collect();
    for line in groups.chunks(GROUPS_PER_LINE) {
        text.push_str("  ");
        text.push_str(&line.join("-"));
        text.push('\n');
    }
    text.push_str(&format!(
        "\nvalid for 10 minutes, until {}, for one phone as {person}/{device}\n",
        utc(ends)
    ));
    let _ = io::stdout().write_all(text.as_bytes());
    Ok(())
}

fn devices(args: &[OsString]) -> Result<(), Exit> {
    let parsed = parse("devices", DEVICES, args, &["<archive directory>"], &[])?;
    let layout = existing(&PathBuf::from(&parsed.places[0]), "devices")?;
    let (mut devices, bad) = spiegelbild_server::list_readable(&layout).map_err(failed)?;
    devices.sort_by(|a, b| (a.id.person(), a.id.device()).cmp(&(b.id.person(), b.id.device())));
    if devices.is_empty() && bad.is_empty() {
        say("no device is paired yet");
        return Ok(());
    }
    // Tab-separated: names may hold spaces.
    for device in &devices {
        let key = PublicKey::from_bytes(device.key).to_string();
        let mut line = format!(
            "{}\t{}\t{}",
            device.id.person(),
            device.id.device(),
            &key[..16]
        );
        if device.revoked {
            line.push_str("\trevoked");
        }
        say(&line);
    }
    let Some(last) = bad.last() else {
        return Ok(());
    };
    for error in &bad[..bad.len() - 1] {
        say_err(&sentence(error));
    }
    Err(failed(last))
}

fn revoke(args: &[OsString]) -> Result<(), Exit> {
    let parsed = parse(
        "revoke",
        REVOKE,
        args,
        &["<archive directory>", "<person>", "<device>"],
        &[],
    )?;
    let layout = existing(&PathBuf::from(&parsed.places[0]), "revoke")?;
    let person = parsed.name(1, "person")?;
    let device = parsed.name(2, "device")?;
    // Only read here, to say so: revoking again changes nothing.
    let already = spiegelbild_server::list(&layout).is_ok_and(|devices| {
        devices.iter().any(|known| {
            known.revoked && known.id.person() == person && known.id.device() == device
        })
    });
    spiegelbild_server::revoke(&layout, &person, &device).map_err(failed)?;
    if already {
        say(&format!(
            "{person}/{device} was already revoked; nothing changed"
        ));
    } else {
        say(&format!(
            "revoked {person}/{device}: its key is no longer accepted, and its pictures stay"
        ));
    }
    Ok(())
}

/// `root`, if it is a directory: only `serve` makes one, so that a
/// mistyped path gets no archive and no key.
fn directory(root: &Path) -> Result<&Path, Exit> {
    if root.is_dir() {
        return Ok(root);
    }
    Err(failed(format!(
        "there is no directory {}; give the archive directory the server serves",
        root.display()
    )))
}

/// The archive at `root`, which must be one already: a command that only
/// reads or changes the registry looks before it opens anything, so that
/// it writes nothing into a directory that holds no archive.
fn existing(root: &Path, command: &str) -> Result<Layout, Exit> {
    if !directory(root)?.join(".spiegelbild").is_dir() {
        return Err(failed(format!(
            "the directory {} holds no archive (no .spiegelbild in it); give the directory \
             the server serves",
            root.display()
        )));
    }
    same_user(root, command)?;
    Layout::open(root).map_err(failed)
}

/// Refuses an archive at `root` whose hidden directory belongs to another
/// user than the one this runs as: what one writes there, the other may
/// not read (an offer the server cannot see, a tree `serve` cannot write).
/// An archive not made yet, or a user that cannot be told, passes.
fn same_user(root: &Path, command: &str) -> Result<(), Exit> {
    let Ok(hidden) = fs::metadata(root.join(".spiegelbild")) else {
        return Ok(());
    };
    let owner = hidden.uid();
    match own_uid() {
        Some(own) if own != owner => {
            let user = user_name(owner).unwrap_or_else(|| format!("#{owner}"));
            Err(failed(format!(
                "This archive belongs to another user (uid {owner}), and this runs as uid \
                 {own}; run spiegelbild as that user, for example with sudo -u {user} \
                 spiegelbild {command}"
            )))
        }
        _ => Ok(()),
    }
}

/// The user this program runs as: the effective uid of `/proc/self/status`
/// (the owner of the files it makes), else the owner of a file made for a
/// moment in the system's temporary directory. `SPIEGELBILD_TEST_UID`
/// stands in for it, for the tests (not documented for operators: it only
/// makes the check refuse or pass, and the files' own modes still decide
/// what may be read and written).
fn own_uid() -> Option<u32> {
    if let Some(uid) = std::env::var("SPIEGELBILD_TEST_UID")
        .ok()
        .and_then(|uid| uid.parse().ok())
    {
        return Some(uid);
    }
    let from_proc = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .and_then(|ids| ids.split_whitespace().nth(1))
                .and_then(|uid| uid.parse().ok())
        });
    from_proc.or_else(|| {
        let probe = std::env::temp_dir().join(format!(".spiegelbild-uid-{}", std::process::id()));
        let made = fs::File::create(&probe).and_then(|file| file.metadata());
        let _ = fs::remove_file(&probe);
        made.ok().map(|meta| meta.uid())
    })
}

/// The name of user `uid` in `/etc/passwd`, if it has one there.
fn user_name(uid: u32) -> Option<String> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let id = fields.nth(1)?;
        (id.parse() == Ok(uid)).then(|| name.to_string())
    })
}

// ---- output ---------------------------------------------------------------

/// One line on standard output; a closed output loses it.
fn say(line: &str) {
    let _ = writeln!(io::stdout().lock(), "{line}");
}

/// One line on standard error; a closed output loses it.
fn say_err(line: &str) {
    let _ = writeln!(io::stderr().lock(), "{line}");
}

fn failed(error: impl Display) -> Exit {
    Exit::Failed(sentence(error))
}

/// `text` as a sentence: its first letter upper-case, a full stop at its
/// end, on one line. No sentence given here begins with a name, so no
/// name's letters are changed.
fn sentence(text: impl Display) -> String {
    let text = text.to_string().replace('\n', " ");
    let text = text.trim_end();
    let mut chars = text.chars();
    let mut out: String = match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::from("Something failed"),
    };
    if !out.ends_with(['.', '!', '?']) {
        out.push('.');
    }
    out
}

/// `time` as the UTC date and minute, worked out from the seconds since
/// 1970 (the local time zone needs the system's C library).
fn utc(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let days = i64::try_from(seconds / 86_400).unwrap_or(i64::MAX / 2);
    let minute = seconds % 86_400 / 60;
    // The civil date of a count of days (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        minute / 60,
        minute % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_is_the_date_and_minute_of_the_seconds_since_1970() {
        let at = |seconds| utc(UNIX_EPOCH + Duration::from_secs(seconds));
        assert_eq!(at(0), "1970-01-01 00:00 UTC");
        assert_eq!(at(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(at(1_798_200_000), "2026-12-25 12:00 UTC");
        assert_eq!(at(1_798_243_199), "2026-12-25 23:59 UTC");
        // The year's end, and 2100, which is no leap year.
        assert_eq!(at(1_798_761_540), "2026-12-31 23:59 UTC");
        assert_eq!(at(1_798_761_600), "2027-01-01 00:00 UTC");
        assert_eq!(at(4_107_499_200), "2100-02-28 12:00 UTC");
        assert_eq!(at(4_107_499_200 + 86_400), "2100-03-01 12:00 UTC");
    }
}
