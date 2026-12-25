//! The transport half of the server's driver for one sync connection,
//! around [`Session`], the disk half.
//!
//! The disk work blocks, so the connection's `Session` lives on a thread of
//! its own; the network side is a few tasks on the runtime that talk to it
//! through queues:
//!
//! - one task reads the control stream, one writes it, one reads each
//!   upload stream, one accepts the upload streams, one waits for the
//!   connection to end;
//! - a reader hands its stream's chunk (at most [`CHUNK`] bytes) to the
//!   thread and reads the next one only once the session took all of it:
//!   at most one chunk of each stream is held unconsumed, and quinn gives
//!   the device its credit back only as the machine takes bytes;
//! - the thread keeps what the session left untaken and hands it in again
//!   on the session's orders; it hands in no control bytes while the
//!   control bytes taken before are not written to the transport;
//! - a stream's end and reset come from its reader after its bytes, so the
//!   session is told of them in order;
//! - an upload stream is handed to the session only while fewer than twice
//!   `uploads` streams are open to it: a place is taken for it and given
//!   back once the session was told of its end or reset, or stopped it.
//!
//! **What the device may not do with the transport.** It opens one control
//! stream, and it neither ends nor resets it, nor stops reading the
//! server's half: any of these ends the connection with
//! [`close::PROTOCOL`] (the machine has no word for them, and nothing more
//! can be said on the connection).
//!
//! The queues are not bounded by a count but by the protocol: each reader
//! holds one chunk unconsumed, each stream ends once, places bound the
//! streams, and the control bytes the session sends are bounded as its doc
//! says.

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::thread;
use std::time::Duration;

use spiegelbild_archive::{DeviceId, Layout};
use spiegelbild_transport::quinn::{self, ReadError, VarInt, WriteError};
use spiegelbild_wire::{Limits, close};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::serve::{Note, Settings};
use crate::session::{Order, Session};

/// The most bytes of a stream read at once.
const CHUNK: usize = 64 * 1024;

/// What the network side tells the thread.
enum Input {
    /// The control stream is open; `go` lets its reader read on.
    ControlOpen {
        go: mpsc::Sender<Go>,
    },
    Control(Vec<u8>),
    /// The control bytes of one taking are written.
    ControlWritten,
    Open {
        stream: u64,
        place: OwnedSemaphorePermit,
        go: mpsc::Sender<Go>,
    },
    Bytes {
        stream: u64,
        bytes: Vec<u8>,
    },
    End {
        stream: u64,
    },
    Reset {
        stream: u64,
    },
    Gone,
}

/// What the thread tells a reader.
#[derive(Debug)]
enum Go {
    /// Its chunk is taken: read the next.
    Next,
    /// Stop reading the stream.
    Stop,
}

/// Starts the driver of an admitted sync connection of `device`. `keep` is
/// dropped when the session's thread ends, before [`Note::Ended`]; `last`
/// is dropped after it, as the thread's very last step. `sink` is given the session's
/// faults and, last, [`Note::Ended`].
pub(crate) fn start(
    connection: quinn::Connection,
    device: DeviceId,
    layout: Arc<Layout>,
    settings: Settings,
    sink: Arc<dyn Fn(Note) + Send + Sync>,
    keep: impl Send + 'static,
    last: impl Send + 'static,
) -> std::io::Result<thread::JoinHandle<()>> {
    let (limits, first_bytes_within) = (settings.limits, settings.first_bytes_within);
    let (inputs, received) = mpsc::unbounded_channel();
    let (to_write, writes) = mpsc::unbounded_channel();
    let thread = {
        let connection = connection.clone();
        thread::Builder::new()
            .name("spiegelbild-session".into())
            .spawn(move || {
                // A panic of the session (or of the sink, called here) ends
                // the connection with a fault of the server; the server
                // goes on.
                let ran = catch_unwind(AssertUnwindSafe(|| {
                    if settings.tell_arrivals {
                        sink(Note::Connected {
                            device: device.clone(),
                        });
                    }
                    run(
                        received,
                        &connection,
                        &layout,
                        device.clone(),
                        limits,
                        to_write,
                        &*sink,
                    )
                }));
                if ran.is_err() {
                    close_as_fault(&connection);
                }
                drop(keep);
                let _ = catch_unwind(AssertUnwindSafe(|| sink(Note::Ended { device })));
                drop(last);
            })
    };
    let thread = match thread {
        Ok(thread) => thread,
        Err(error) => {
            connection.close(
                VarInt::from_u32(close::SERVER_FAULT),
                b"the server cannot start a thread for this connection now",
            );
            return Err(error);
        }
    };
    let places = Arc::new(Semaphore::new(limits.uploads.saturating_mul(2)));
    let heard = Arc::new(AtomicBool::new(false));
    tokio::spawn(watch_closed(connection.clone(), inputs.clone()));
    tokio::spawn(deadline(
        connection.clone(),
        heard.clone(),
        first_bytes_within,
    ));
    tokio::spawn(accept_control(
        connection.clone(),
        inputs.clone(),
        writes,
        heard,
    ));
    tokio::spawn(accept_uploads(connection, inputs, places));
    Ok(thread)
}

fn protocol_close(connection: &quinn::Connection, reason: &str) {
    connection.close(VarInt::from_u32(close::PROTOCOL), reason.as_bytes());
}

async fn watch_closed(connection: quinn::Connection, inputs: UnboundedSender<Input>) {
    connection.closed().await;
    let _ = inputs.send(Input::Gone);
}

/// Ends the connection when no control byte came within `within` of the
/// grant: an admitted connection that says nothing holds no place for long.
async fn deadline(connection: quinn::Connection, heard: Arc<AtomicBool>, within: Duration) {
    tokio::time::sleep(within).await;
    if !heard.load(Ordering::Acquire) {
        protocol_close(&connection, "no control bytes came in time");
    }
}

async fn accept_control(
    connection: quinn::Connection,
    inputs: UnboundedSender<Input>,
    writes: UnboundedReceiver<Vec<u8>>,
    heard: Arc<AtomicBool>,
) {
    let Ok((send, recv)) = connection.accept_bi().await else {
        return;
    };
    let (go, going) = mpsc::channel(4);
    if inputs.send(Input::ControlOpen { go }).is_err() {
        return;
    }
    tokio::spawn(write_control(
        connection.clone(),
        send,
        writes,
        inputs.clone(),
    ));
    tokio::spawn(read_control(connection.clone(), recv, going, inputs, heard));
    // The control stream is one. quinn renews the credit of a freed
    // stream, so a second could come only once the first is freed, which
    // needs its end or reset by the device, and each of those already ends
    // the connection (`read_control`): this cannot be reached, and stays
    // as a guard should that change.
    if connection.accept_bi().await.is_ok() {
        protocol_close(&connection, "a second control stream");
    }
}

async fn read_control(
    connection: quinn::Connection,
    mut recv: quinn::RecvStream,
    mut go: mpsc::Receiver<Go>,
    inputs: UnboundedSender<Input>,
    heard: Arc<AtomicBool>,
) {
    loop {
        match recv.read_chunk(CHUNK, true).await {
            Ok(Some(chunk)) => {
                heard.store(true, Ordering::Release);
                if inputs.send(Input::Control(Vec::from(chunk.bytes))).is_err() {
                    return;
                }
                match go.recv().await {
                    Some(Go::Next) => {}
                    Some(Go::Stop) | None => return,
                }
            }
            Ok(None) => return protocol_close(&connection, "the device ended its control stream"),
            Err(ReadError::Reset(_)) => {
                return protocol_close(&connection, "the device reset its control stream");
            }
            Err(_) => return,
        }
    }
}

async fn write_control(
    connection: quinn::Connection,
    mut send: quinn::SendStream,
    mut writes: UnboundedReceiver<Vec<u8>>,
    inputs: UnboundedSender<Input>,
) {
    while let Some(bytes) = writes.recv().await {
        match send.write_all(&bytes).await {
            Ok(()) => {
                if inputs.send(Input::ControlWritten).is_err() {
                    return;
                }
            }
            Err(WriteError::Stopped(_)) => {
                return protocol_close(
                    &connection,
                    "the device stopped reading the control stream",
                );
            }
            Err(_) => return,
        }
    }
    // The queue ended without a word: the session is gone without ending
    // the stream. It is reset, never finished as if done.
    let _ = send.reset(VarInt::from_u32(close::SERVER_FAULT));
}

async fn accept_uploads(
    connection: quinn::Connection,
    inputs: UnboundedSender<Input>,
    places: Arc<Semaphore>,
) {
    for stream in 0u64.. {
        let Ok(place) = places.clone().acquire_owned().await else {
            return;
        };
        let Ok(recv) = connection.accept_uni().await else {
            return;
        };
        let (go, going) = mpsc::channel(4);
        if inputs.send(Input::Open { stream, place, go }).is_err() {
            return;
        }
        tokio::spawn(read_upload(stream, recv, going, inputs.clone()));
    }
}

/// The first of two futures to be ready.
enum First<A, B> {
    A(A),
    B(B),
}

async fn first<A: Future, B: Future>(a: A, b: B) -> First<A::Output, B::Output> {
    let mut a = pin!(a);
    let mut b = pin!(b);
    poll_fn(|cx| {
        if let Poll::Ready(out) = a.as_mut().poll(cx) {
            return Poll::Ready(First::A(out));
        }
        if let Poll::Ready(out) = b.as_mut().poll(cx) {
            return Poll::Ready(First::B(out));
        }
        Poll::Pending
    })
    .await
}

async fn read_upload(
    stream: u64,
    mut recv: quinn::RecvStream,
    mut go: mpsc::Receiver<Go>,
    inputs: UnboundedSender<Input>,
) {
    let stop = |mut recv: quinn::RecvStream| {
        let _ = recv.stop(VarInt::from_u32(close::DONE));
    };
    loop {
        // A stop may come while the reader waits for bytes.
        let read = match first(go.recv(), recv.read_chunk(CHUNK, true)).await {
            First::A(Some(Go::Stop) | None) => return stop(recv),
            First::A(Some(Go::Next)) => continue,
            First::B(read) => read,
        };
        match read {
            Ok(Some(chunk)) => {
                let bytes = Vec::from(chunk.bytes);
                if inputs.send(Input::Bytes { stream, bytes }).is_err() {
                    return;
                }
                match go.recv().await {
                    Some(Go::Next) => {}
                    Some(Go::Stop) | None => return stop(recv),
                }
            }
            Ok(None) => {
                let _ = inputs.send(Input::End { stream });
                return;
            }
            Err(ReadError::Reset(_)) => {
                let _ = inputs.send(Input::Reset { stream });
                return;
            }
            Err(_) => return,
        }
    }
}

/// An upload stream the session knows.
struct Lane {
    /// Bytes handed in and not taken.
    untaken: Vec<u8>,
    go: mpsc::Sender<Go>,
    /// Given back when the lane is dropped: after the session was told of
    /// the stream's end or reset, or stopped it.
    _place: OwnedSemaphorePermit,
}

struct Driver<'a> {
    session: Session<'a>,
    connection: &'a quinn::Connection,
    device: DeviceId,
    sink: &'a (dyn Fn(Note) + Send + Sync),
    to_write: UnboundedSender<Vec<u8>>,
    /// Takings of control bytes sent to the writer, and those written.
    sent: u64,
    written: u64,
    /// Control bytes handed in and not taken, or not yet handed in.
    control: Vec<u8>,
    control_go: Option<mpsc::Sender<Go>>,
    lanes: BTreeMap<u64, Lane>,
}

/// Closes the connection as a fault of the server if dropped in a panic.
struct CloseOnPanic<'a>(&'a quinn::Connection);

impl Drop for CloseOnPanic<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            close_as_fault(self.0);
        }
    }
}

fn close_as_fault(connection: &quinn::Connection) {
    connection.close(
        VarInt::from_u32(close::SERVER_FAULT),
        b"the server failed on this connection",
    );
}

fn run(
    mut received: UnboundedReceiver<Input>,
    connection: &quinn::Connection,
    layout: &Layout,
    device: DeviceId,
    limits: Limits,
    to_write: UnboundedSender<Vec<u8>>,
    sink: &(dyn Fn(Note) + Send + Sync),
) {
    let Ok(session) = Session::new(limits, layout, device.clone()) else {
        // `serve` refuses unworkable limits before a connection comes.
        connection.close(
            VarInt::from_u32(close::SERVER_FAULT),
            b"the server cannot take this connection now",
        );
        return;
    };
    let mut driver = Driver {
        session,
        connection,
        device,
        sink,
        to_write,
        sent: 0,
        written: 0,
        control: Vec::new(),
        control_go: None,
        lanes: BTreeMap::new(),
    };
    // Dropped before the driver: a panic closes the connection before the
    // control writer is let go, which would end the stream as if done.
    let _fault = CloseOnPanic(connection);
    loop {
        // All senders gone: the runtime is gone, and so is the connection.
        let input = received.blocking_recv().unwrap_or(Input::Gone);
        let gone = matches!(input, Input::Gone);
        driver.take(input);
        driver.settle();
        if gone {
            return;
        }
    }
}

impl Driver<'_> {
    fn take(&mut self, input: Input) {
        match input {
            Input::ControlOpen { go } => self.control_go = Some(go),
            Input::Control(bytes) => {
                self.control.extend_from_slice(&bytes);
                self.feed_control();
            }
            Input::ControlWritten => {
                self.written += 1;
                self.feed_control();
            }
            Input::Open { stream, place, go } => {
                self.lanes.insert(
                    stream,
                    Lane {
                        untaken: Vec::new(),
                        go,
                        _place: place,
                    },
                );
                self.session.upload_open(stream);
            }
            Input::Bytes { stream, bytes } => {
                // Bytes of a stream the session stopped are dropped.
                if let Some(lane) = self.lanes.get_mut(&stream) {
                    lane.untaken = bytes;
                    self.feed(stream);
                }
            }
            Input::End { stream } => {
                if let Some(lane) = self.lanes.remove(&stream) {
                    self.session.upload_end(stream);
                    drop(lane);
                }
            }
            Input::Reset { stream } => {
                if let Some(lane) = self.lanes.remove(&stream) {
                    self.session.upload_reset(stream);
                    drop(lane);
                }
            }
            Input::Gone => {
                self.lanes.clear();
                self.session.gone();
            }
        }
    }

    /// Takes every output of the session and carries out its orders, and
    /// what they bring about, until there is none.
    fn settle(&mut self) {
        loop {
            let bytes = self.session.take_bytes();
            if !bytes.is_empty() {
                self.sent += 1;
                // A writer that is gone: the connection is gone, and
                // `Gone` comes.
                let _ = self.to_write.send(bytes);
            }
            for fault in self.session.take_faults() {
                (self.sink)(Note::Fault {
                    device: self.device.clone(),
                    fault,
                });
            }
            let Some(order) = self.session.next_order() else {
                return;
            };
            match order {
                Order::StopReading { stream } => {
                    if let Some(lane) = self.lanes.remove(&stream) {
                        let _ = lane.go.try_send(Go::Stop);
                    }
                }
                Order::Resume { stream } => self.feed(stream),
                Order::ResumeControl => self.feed_control(),
                Order::End(error) => protocol_close(self.connection, &format!("{error:?}")),
            }
        }
    }

    /// Hands in what the session has not taken of upload stream `stream`.
    fn feed(&mut self, stream: u64) {
        let Some(lane) = self.lanes.get_mut(&stream) else {
            return;
        };
        if lane.untaken.is_empty() {
            return;
        }
        let untaken = std::mem::take(&mut lane.untaken);
        let mut input = &untaken[..];
        self.session.upload_bytes(stream, &mut input);
        let rest = input.len();
        // The session may have stopped the stream in this input; its
        // order is carried out in `settle`.
        if let Some(lane) = self.lanes.get_mut(&stream) {
            if rest == 0 {
                let _ = lane.go.try_send(Go::Next);
            } else {
                let mut untaken = untaken;
                untaken.drain(..untaken.len() - rest);
                lane.untaken = untaken;
            }
        }
    }

    /// Hands in the control bytes not taken, once every control byte the
    /// session gave is written.
    fn feed_control(&mut self) {
        if self.sent != self.written || self.control.is_empty() {
            return;
        }
        let untaken = std::mem::take(&mut self.control);
        let mut input = &untaken[..];
        self.session.control_bytes(&mut input);
        let rest = input.len();
        if rest == 0 {
            if let Some(go) = &self.control_go {
                let _ = go.try_send(Go::Next);
            }
        } else {
            let mut untaken = untaken;
            untaken.drain(..untaken.len() - rest);
            self.control = untaken;
        }
    }
}
