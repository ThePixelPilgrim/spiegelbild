# Decisions

The decisions the design in `design/` rests on. `ARCH_D…` are the user's
word, with the date and where it was said. `ARCH_P…` are proposals of the
modelling session of 2026-12-24; each says what else was considered and
whether the user has confirmed it. All are confirmed.

## ARCH_D1

**Each device has a tree of its own, and one shared tree holds hard links.**
A picture is stored in a directory tree that belongs to the device that
sent it and holds pictures of that device alone. A shared tree gives one
view of the pictures of all devices and holds nothing but hard links.

Source: user, 2026-12-24, first message: "im Falle von dem Speicherordner
würde das dann meinen, dass das Bild zwar in dem Ordner abgespeichert wird,
wo die ein Bezug auf das Gerät ist und wo auch nur Bilder von diesem Gerät
dann auch zu finden sind, also ein eigener Verzeichnisbaum. Und in einem
gemeinsamen Verzeichnisbaum liegen dann nur Hardlinks auf die anderen
Bilder."

Consequence: every tree lies on one file system, since a hard link cannot
cross file systems.

## ARCH_D2

**The server is written in Rust alone, and its run-time performance and the
transfer protocol are as efficient as they can be made.**

Source: user, 2026-12-24, first message: "dass die Laufzeit Performance der
Serverkomponente, die vollständig in Rust geschrieben werden soll, und auch
das Übertragungsprotokoll so effizient wie möglich gestaltet wird."

## ARCH_D3

**The archive only grows.** A device uploads; the server never removes or
changes a picture of its own accord. A picture deleted on the device stays
in the archive, and an edited picture arrives as a further picture.

Source: user, 2026-12-24, answer "Nur hinzufügen" to "Was passiert im
Archiv, wenn ein Bild auf dem Handy gelöscht (oder bearbeitet) wird?".
Not chosen: mirroring deletions, two-way synchronisation.

## ARCH_D4

**The shared view is the directory tree and nothing else.** Spiegelbild
shows no pictures itself: no gallery in the app, no web page, no thumbnails.
People look at the trees with other programs (a file manager, a network
share, a gallery program that reads a directory).

Source: user, 2026-12-24, answer "Nur Verzeichnisbaum".

## ARCH_D5

**The same bytes are stored once and seen once in the shared tree.** Where
two devices send the same bytes, the content lies on the disk once, each
device's tree has its own hard link to it, and the shared tree shows it
once. The client asks by hash before it sends, and sends no bytes the
server already has.

Source: user, 2026-12-24, answer "Einmal gespeichert, einmal sichtbar".

## ARCH_D6

**A device reaches the server at home and over the internet.** At home
directly, elsewhere under a public address; the client picks the way. The
server therefore treats every peer as unknown until it has proven a paired
device's key.

Source: user, 2026-12-24, answer "Beides" to "Über welches Netz erreicht
das Handy den Server, und wem muss der Server misstrauen?".

## ARCH_D7

**The shared tree is ordered by the date a picture was taken.** Year, then
month, then the file name. The date comes from the picture's or video's own
metadata, and where it has none, from the time the device reports for it
(the first device that sends it, since an entry of the shared tree never
moves). Between the two stands the file name: where it holds a date, as
`IMG_20261224_101500.jpg` does, that date is used before the reported
time. User, 2026-12-24: "a file name could have a date encoded in its
filename".
Two different contents with one name in one month both get an entry.

Source: user, 2026-12-24, answer "Nach Aufnahmedatum".

## ARCH_D8

**Photos and videos are synchronised, from the albums a person picks.** The
camera album is the default; further albums are switched on per device.
Videos are large, so a transfer that broke off continues and does not start
again.

Source: user, 2026-12-24, answer "Fotos und Videos, wählbare Alben".

## ARCH_D9

**A device's tree stands under its person.** The path is person, then
device. A second phone of one person gets a tree of its own under the same
person. The names are given when the device is paired and stay.

Source: user, 2026-12-24, answer "Person/Gerät".

## ARCH_D10

**Android comes first, as a Rust core in a thin Kotlin shell; an iPhone
client may follow.** The protocol, the hashing, the record of what is
archived and the continuing of a transfer are Rust, shared with the server.
Kotlin holds the screens, the reading of the media store and the background
work. An iPhone client would add a Swift shell around the same core.

Source: user, 2026-12-24, first message ("Client Android zuerst, iPhone
eventuell später") and answer "Rust-Kern + dünne Kotlin-Hülle".

## ARCH_D11

**Pairing, finding the server and the transfer need the phone and the
Spiegelbild server program and nothing else.** No relay, no rendezvous or
discovery service, no proxy and no other hosted component stands between
or beside them, also none that would be hosted in the local network.

Source: user, 2026-12-24: "Für die Kopplung wäre es super ohne hosted
server Komponente auszukommen auch wenn im lokalen netz gehostet", and
then: "Nicht nur kopplung sondern auch Übertragung und das finden der
Gegenstelle".

Reading of the modelling session, for the user to correct: the Spiegelbild
server itself stays, since it is the archive. At home the phone finds it by
an announcement the server makes in the local network, whatever address it
has. Away from home there is nothing to ask where the server is, so the
phone uses the public address the operator set; making that address lead
to the server (a forwarded port, a name) is the operator's affair and no
part of Spiegelbild.

Consequence for ARCH_P1: a reverse proxy in front of the server is ruled
out, so the server ends the connection itself under either transport.

## ARCH_D12

**It works out of the box.** Installing and starting the server and
joining a phone need no step that a default or the program itself could
take. The user calls this a high goal: it is weighed in every choice, and
a choice that adds a step to the installation needs a reason.

Source: user, 2026-12-24: "Sollte die Geschichte nicht komplizierter zu
installieren machen? 'Works out of the box' ist ein hohes ziel."

Reading of the modelling session: the server is one program that is given
the archive's directory and nothing else; it makes its key, picks its
port, announces itself, opens the way through the router where it may,
and says in plain words what it could not do and what the operator can do
about it. The phone needs the app and one code.

## ARCH_D13

**The places of a content's entries are noted beside the stored content
from the start.** Each stored content has, next to its hash-named file,
a note of every entry made for it in the device trees (the place of its
shared entry is noted already). A later use that needs all names of a
content, such as removing a picture for good or saying who sent it, then
reads the note and never a whole tree.

Source: user, 2026-12-25: "Having a sidecar next to the hash file with
the other file locations would be another 80 20 I guess." and, to the
proposal to add it only with the first use that needs it: "Having it
early makes that use case not require anfull scan once though."

Reading of the session: the note is a helper under ARCH_P3. The trees
stay the truth; a noted place counts only where the tree holds this
content there, and lost notes are built from the trees again. No use
reads the notes yet; the archive still only grows (ARCH_D2).

## ARCH_D14

**The communication is verified without input or output.** What the phone
and the server say to each other, and what each does with what it hears,
is decided by code that reads no socket, no file and no clock: it is
given what arrived and says what is to be sent and done. Tests then run
whole exchanges in memory, also the broken ones (a connection cut at any
byte, a lost receipt, two devices with one content), without a network.

Source: user, 2026-12-25: "Abstract it enough such that sans io tests can
be written that verify the communication"

Reading of the session: both ends of the protocol are state machines in
the one wire crate (ARCH_D10, rule `one_wire_code`). The connection, the
disk and the media store are reached by a thin driver around each machine
that carries out what the machine asks for and reports the result; the
driver decides nothing. QUIC (ARCH_P1) is such a driver.

## ARCH_D15

**An interrupted pairing can always be gone on from.** Whatever breaks a
pairing (a lost connection, a server that stops, an app that is killed),
the phone is left in a state from which the person gets to "paired" or
back to "not paired" by an ordinary step the screen offers. No error is a
dead end, and what the screen says matches what is the case.

Source: user, 2026-12-26: "Interrupted pairing should always be result in
a resumable state, so the error may not be in a way that would be stuck
in an error state or something. Apart from that, I don't have any
preferences on how to treat this, as long as the user is not confused."

Reading of the session: how it is done is left to the build. As built,
the phone writes a pending record before it sends its request, settles a
pending record with the server before anything else, and deletes a key
that went out without being confirmed together with that record. The
user's sentence is the measure for this: every state the phone's files
can be in must have a way on.

## ARCH_D16

**One connection per device, for now.** A paired device has at most one
connection to the server at a time. When the same device connects again,
the new connection takes the place of the older one, and the older one is
told that it was replaced.

Source: user, 2026-12-26: "One connection for now."

Reading of the session: "for now" leaves several connections per device
open for a later need; nothing is built for it.

## ARCH_P1

**Proposal: one QUIC connection with a binary framing of our own, both ends
proven by keys fixed at pairing.** The server ends the connection itself,
with no reverse proxy in front. Reasons: a phone that changes between Wi-Fi
and the mobile network keeps its connection; many pictures travel side by
side without one large video holding up the rest; no certificate authority
and no domain name are needed, since each end knows the other's key from
the pairing.

Considered: HTTP/2 over TLS with resumable uploads (passes every proxy and
every network that blocks UDP, but costs headers per request, a certificate
for a public name, and loses the connection on a network change); a framing
of our own over TLS on TCP (simplest, same loss on a network change, one
lost packet holds up every stream).

Open: a network that blocks UDP cannot reach the server. Whether a TCP
fallback is wanted is the user's to say.

Confirmed by the user on 2026-12-24: "Lass uns mit quic beginnen." There is
no TCP fallback for now; a network that blocks UDP is a known gap
(ARCH_P7). The choice must not make the installation harder (ARCH_D12):
the server needs no certificate, no domain name and no proxy, makes its
key itself and listens on one UDP port with a default.

## ARCH_P2

**Proposal: the operator admits a device with a code made on the server,
and can turn a device away later.** The operator names the person and the
device on the server; the server makes a code that is valid once and for a
short time and shows it (as a QR code and as text). The app reads it,
makes its own key and is paired. A device that was lost is revoked on the
server: it can no longer connect, and its pictures stay.

Considered: accounts with passwords (a secret a person must keep and type,
and a login to defend on the internet).

Confirmed by the user on 2026-12-24 ("Der rest ist soweit ok"), with one
condition: "Für die Kopplung wäre es super ohne hosted server Komponente
auszukommen auch wenn im lokalen netz gehostet." Read as: pairing needs
nothing but the Spiegelbild server program itself. No cloud or rendezvous
service, no web interface and no further program is hosted for it, also
not in the local network; the operator's command prints the code in the
terminal, and pairing works in a network without internet. The reading is
the modelling session's and waits for the user to correct it.

## ARCH_P3

**Proposal: the file system is the whole truth of the archive.** The
pictures, which device sent which, and the shared view are all read from
the trees. The archive is backed up, restored and moved with file tools,
and the server builds anything else it keeps for speed from the trees
again.

Considered: a database as the record of the archive (faster to query, but a
second truth that can disagree with the disk and must be backed up with
it).

Confirmed by the user on 2026-12-24 ("Der rest ist soweit ok").

## ARCH_P4

**Proposal: a device learns of other devices only whether a content it
offers is already stored.** Asking by hash before sending (ARCH_D5) tells
a paired device that some device has sent the same bytes. That is accepted
among the devices of one household. A device learns nothing else: no names,
no paths, no lists, and no bytes of the archive.

Considered: storing per device and deduplicating only on the server after
the upload (hides it, and sends every duplicate in full).

Confirmed by the user on 2026-12-24 ("Arch_p4: das ist ok").

## ARCH_P5

**Proposal: a picture counts as archived on the phone only after the server
says it is on the disk for good and linked in both trees.** The server
answers after the bytes are complete, match their hash, are flushed to the
disk and have their entries in the device's tree and the shared tree.

Confirmed by the user on 2026-12-24 ("Der rest ist soweit ok").

## ARCH_P6

**Proposal: the app synchronises in the background, by default on networks
that are not metered.** New pictures go without the person's doing. A
person may allow the mobile network per device. The app says what is
archived, what waits and why.

Confirmed by the user on 2026-12-24 ("Der rest ist soweit ok").

## ARCH_P7

**The server finds its own addresses, asks the router to open the way, and
tells its devices; without a reachable address, synchronising happens at
home.**

1. The server finds the addresses under which it can be reached from
   outside by itself, IPv6 first.
2. It asks the home router to open the way (PCP or UPnP: an IPv4 port
   mapping, an IPv6 pinhole) where the router allows that. The router is
   part of the network, not a hosted component in the sense of ARCH_D11.
3. It tells each paired device its current addresses on every connection,
   and the device keeps them. An address that changed while the phone was
   away is learned again at home, through the server's announcement.
4. An address the operator sets by hand stays possible, for a line with a
   fixed address or a name of the operator's own.
5. Where the server has no address that can be reached from outside,
   pictures wait until the phone is in the home network, and the app says
   so. Nothing is lost.

Considered and dropped: the server opening the connection to the phone
(the phone cannot be reached from outside in mobile and foreign networks,
and the server cannot know its address); hole punching from both sides
(needs a meeting point, which ARCH_D11 rules out); a dynamic DNS name or a
rented server as relay (hosted components).

Known gaps, accepted as the 20 % of an 80/20 without a rented server: a
foreign Wi-Fi without IPv6 while the home line has no public IPv4 address;
a network that blocks UDP, if ARCH_P1 stays QUIC without a fallback; a
changed address while the phone is away.

Confirmed by the user on 2026-12-24: "Das ist derzeitiges 80 20 ohne ein
vps zu benötigen right? Agreed."

## ARCH_P8

**Proposal: the connection is made with `quinn` and `tokio`, `rustls`
and `ring`, and each end proves a raw public key.** No certificate, no
certificate authority, no name: each end holds an Ed25519 key pair, shows
its public key in the TLS 1.3 handshake as a raw public key (RFC 7250),
and accepts exactly the key it knows from the pairing. The server learns
from the handshake which paired device connected; a key it does not know
is refused in the handshake, before any stream.

Agreed by the user on 2026-12-25: "I go with your recommendation".

Found by a spike on 2026-12-25 (programs that ran):
- Raw public keys work on both sides with the stable releases
  (`rustls` 0.23.49, `quinn` 0.11.12); no crate for certificates is
  needed.
- `quinn` with `tokio` is 37 crates; `quinn-proto` alone with a loop of
  our own is 32. The five more do the work at the socket that a loop of
  our own would most likely get wrong (the address a server with several
  addresses answers from, IPv6 above all; path MTU; GSO; ECN). The
  protocol itself stays without input or output (ARCH_D14); `tokio` is
  in the driver around it only.
- `ring` builds with a C compiler alone. `aws-lc-rs`, which `rustls` now
  prefers, brings `cmake` into the build. The `ring` provider is marked
  deprecated in `rustls` since 0.23.48 because it has no post-quantum key
  exchange; it works, and the provider is exchanged in one place if that
  is wanted later.
- The same program builds and links for `aarch64-linux-android`,
  `armv7-linux-androideabi` and `x86_64-linux-android` with the NDK
  (30.0.16248370) and nothing else.
- A stream the receiver stops is not reset by the sender's library: the
  sender's driver resets it, or the receiver's count of streams stays
  taken. A reset can lose bytes sent before it, the header of an upload
  included.

Considered: self-signed certificates with a check of our own (works,
more code and nothing gained); a loop of our own over `quinn-proto`
(five crates fewer, several hundred lines of socket code to own).

