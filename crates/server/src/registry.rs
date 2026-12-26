//! The device registry on the disk: which phones belong to the archive,
//! under which person and name, and the pairing offers that admit them.
//!
//! Everything lies below [`Layout::registry`] as plain text files a person
//! can read with `cat`:
//!
//! ```text
//! registry/devices/<person>/<device>   "key <64 hex digits>", then "revoked" when it is
//! registry/offers/<id>                 "secret <hash>", "person …", "device …", "ends <seconds>",
//!                                      and "replaces <key>" for an offer that pairs a device anew
//! registry/wrong                       the count of wrong secrets against the offers now open
//! registry/lock                        locked by every change, never by a read
//! ```
//!
//! A device's file holds exactly the line `key ` and 64 lower-case hex
//! digits, and after it, when the device is revoked, exactly the line
//! `revoked`. Any other line (`Revoked`, `revoked ` typed by hand) makes the
//! file an error that names it, so that it never reads as "not revoked".
//! Names in `devices/` and in a person's directory that begin with a dot are
//! skipped (they are the registry's temporary files); anything else there
//! that is not a device's file makes [`who_is`] and [`list`] fail with an
//! error that names it.
//!
//! The count of wrong secrets belongs to the offers open together: it is
//! set to 0 when an offer is made while none is open, is not set back by an
//! offer made beside an open one, and is 0 again after a pairing and after
//! the offers were voided. A wrong secret while no offer is open counts
//! nothing. At 5 the open offers are void. A count that cannot be read or
//! written voids them too: the limit fails closed.
//!
//! Every change is made under an exclusive lock on `registry/lock`, so the
//! operator's command and the running server cannot lose each other's
//! update or pair one offer twice; every file is written beside, flushed and
//! renamed into place, and its directory flushed, so that after a crash it
//! is whole or absent. The reads ([`who_is`], [`is_pairing_open`], [`list`])
//! take no lock and make, change or remove nothing. The changes ([`enrol`],
//! [`enrol_again`], [`pair`], [`revoke`]) wait for the lock without limit: an operator's
//! command suspended while it holds the lock holds them up, so a caller on
//! an async runtime runs them off the runtime (a blocking thread).
//!
//! Times are kept in whole seconds since 1970; a time before 1970 counts as
//! 1970.

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use spiegelbild_archive::{ContentHash, DeviceId, Layout};
use spiegelbild_transport::PublicKey;
use spiegelbild_wire::Secret;

/// How long an offer is open.
const OFFER_VALID: u64 = 10 * 60;

/// After this many wrong secrets against the offers open together, every
/// open offer is void.
const WRONG_SECRETS: u64 = 5;

/// The longest name, in bytes, a file may have.
const NAME_MAX: usize = 255;

/// A device of the registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub id: DeviceId,
    pub key: PublicKey,
    pub standing: Standing,
}

/// Whether a device of the registry is admitted. On the disk, a revoked
/// device's file has the line `revoked` after its key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Paired, and admitted.
    Paired,
    /// Revoked: listed under its name, and its key refused.
    Revoked,
}

/// What a pairing came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pairing {
    /// Paired as a device under a name no device had.
    Paired(DeviceId),
    /// Paired anew under the name of `device` (`enrol --again`): the key
    /// took the place of `old`, which is no longer admitted. `meanwhile`:
    /// what the archive held of the device when it was looked at again
    /// after the write.
    Replaced {
        device: DeviceId,
        old: PublicKey,
        meanwhile: Meanwhile,
    },
    /// Wrong, used or expired: the three are not told apart.
    NoSuchOffer,
    /// The offer to pair `device` anew, whose secret was given, is void
    /// for `why`: it can no longer pair. The offer is removed and no wrong
    /// secret is counted; the phone is told no such offer.
    OfferVoid { device: DeviceId, why: Void },
}

/// What the archive held of a device paired anew, looked at after the new
/// key was written: the check before the write and the write are not one
/// step against the archive, so a first picture of the old phone can
/// arrive between them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Meanwhile {
    /// Nothing at the look; a picture the old phone was storing at that
    /// moment can still land after it.
    Nothing,
    /// Pictures: most likely of the earlier phone (in a pairing that
    /// crashed between the write and the removal of the offer, they can
    /// be the new phone's). Both phones' pictures are then under the
    /// device's name.
    Pictures,
    /// It could not be read; the error in words.
    Unknown(String),
}

/// Why an offer to pair a device anew, met with its right secret, was
/// void.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Void {
    /// The archive holds pictures of the device since the offer was made
    /// (its old phone was only switched off).
    Pictures,
    /// The device was revoked since the offer was made.
    Revoked,
    /// The device's file is gone since the offer was made.
    Gone,
    /// The device's file names another key than the one the offer
    /// replaces, and not the phone's (it was changed by hand).
    KeyChanged,
    /// The phone's key is paired as another device: `other`.
    KeyIsAnotherDevice { other: DeviceId },
}

/// Why the registry refused or failed, in a sentence for the operator.
#[derive(Debug)]
pub enum RegistryError {
    Io {
        path: PathBuf,
        source: io::Error,
    },
    /// No device's file lies at `path`: there is no such device (or its
    /// file was removed while it was read).
    NoSuchDevice {
        path: PathBuf,
    },
    /// A person or a device was given no name.
    EmptyName {
        what: &'static str,
    },
    /// The name would be stored otherwise than typed; `cleaned` is the form
    /// it would take.
    NotClean {
        what: &'static str,
        typed: String,
        cleaned: String,
    },
    /// The name is longer than a file name may be.
    TooLong {
        what: &'static str,
        len: usize,
    },
    /// A device of this person has this name, paired or revoked.
    NameTaken {
        person: String,
        device: String,
    },
    /// An open offer is for this person and name.
    OfferOpen {
        person: String,
        device: String,
    },
    /// No device of this person has this name.
    UnknownDevice {
        person: String,
        device: String,
    },
    /// A device to be paired anew has pictures in the archive.
    HasPictures {
        person: String,
        device: String,
    },
    /// A device to be paired anew is revoked.
    Revoked {
        person: String,
        device: String,
    },
    /// A device to be paired anew is not there: the plain enrolment is
    /// the one.
    NothingToReplace {
        person: String,
        device: String,
    },
}

/// An open or ended offer as its file says.
struct Offer {
    path: PathBuf,
    secret: [u8; 32],
    person: String,
    device: String,
    ends: u64,
    kind: OfferKind,
}

/// What an offer pairs.
#[derive(Clone, Debug, PartialEq, Eq)]
enum OfferKind {
    /// A device under a name no device has.
    New,
    /// The device of its name, paired with this key, for a phone that lost
    /// its pairing before it sent anything: the key of the phone that pairs
    /// takes this one's place. Its file has the line `replaces <key>`; an
    /// offer written before there were such offers has none and is new.
    Replaces(PublicKey),
}

/// Which enrolment the operator asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enrolment {
    /// A device under a name no device has ([`enrol`]).
    New,
    /// A device of which the archive holds nothing, paired anew under its
    /// name (`--again`, [`enrol_again`]).
    Again,
}

/// Makes an offer that pairs one device as `person`'s `device` with
/// `secret`, open until ten minutes after `now`; returns when it ends.
/// Offers that have ended are cleared away on the way.
pub fn enrol(
    layout: &Layout,
    person: &str,
    device: &str,
    secret: &Secret,
    now: SystemTime,
) -> Result<SystemTime, RegistryError> {
    make_offer(layout, person, device, secret, now, Enrolment::New)
}

fn make_offer(
    layout: &Layout,
    person: &str,
    device: &str,
    secret: &Secret,
    now: SystemTime,
    enrolment: Enrolment,
) -> Result<SystemTime, RegistryError> {
    check_name("person", person)?;
    check_name("device", device)?;
    let now = seconds(now);
    let registry = Registry::new(layout);
    let _lock = registry.lock()?;

    let offers = registry.clear_ended(now)?;
    if offers.is_empty() {
        // The first offer of a new time in which offers are open.
        registry.set_count(0)?;
    }
    if offers
        .iter()
        .any(|offer| offer.person == person && offer.device == device)
    {
        return Err(RegistryError::OfferOpen {
            person: person.to_string(),
            device: device.to_string(),
        });
    }
    let file = registry.device_path(person, device);
    let names = || (person.to_string(), device.to_string());
    let kind = match enrolment {
        Enrolment::New if exists(&file)? => {
            let (person, device) = names();
            return Err(RegistryError::NameTaken { person, device });
        }
        Enrolment::New => OfferKind::New,
        Enrolment::Again => match read_device(&file) {
            Err(RegistryError::NoSuchDevice { .. }) => {
                let (person, device) = names();
                return Err(RegistryError::NothingToReplace { person, device });
            }
            Err(error) => return Err(error),
            Ok(known) => match known.standing {
                Standing::Revoked => {
                    let (person, device) = names();
                    return Err(RegistryError::Revoked { person, device });
                }
                Standing::Paired => {
                    if holds_anything(layout, &known.id)? {
                        let (person, device) = names();
                        return Err(RegistryError::HasPictures { person, device });
                    }
                    OfferKind::Replaces(known.key)
                }
            },
        },
    };

    let ends = now.saturating_add(OFFER_VALID);
    let mut text = format!(
        "secret {}\nperson {person}\ndevice {device}\nends {ends}\n",
        hash_of(secret).to_hex()
    );
    match kind {
        OfferKind::New => {}
        OfferKind::Replaces(key) => text.push_str(&format!("replaces {key}\n")),
    }
    let dir = registry.dir("offers")?;
    let id = ContentHash::of_reader(format!("{person}\n{device}").as_bytes())
        .expect("hashing bytes in memory cannot fail")
        .0
        .to_hex();
    write_whole(&dir.join(id), text.as_bytes())?;
    Ok(UNIX_EPOCH + Duration::from_secs(ends))
}

/// Makes an offer that pairs a phone anew as `person`'s `device`, a device
/// that is paired, not revoked, and of which the archive holds nothing
/// (a phone that lost its pairing before it sent anything): when a phone
/// pairs with it, its key takes the place of the device's key. Until then
/// the device's key stays admitted.
pub fn enrol_again(
    layout: &Layout,
    person: &str,
    device: &str,
    secret: &Secret,
    now: SystemTime,
) -> Result<SystemTime, RegistryError> {
    make_offer(layout, person, device, secret, now, Enrolment::Again)
}

/// Whether the archive holds anything of `device`.
fn holds_anything(layout: &Layout, device: &DeviceId) -> Result<bool, RegistryError> {
    spiegelbild_archive::holds_anything_of(layout, device).map_err(|source| {
        io_error(
            &layout.devices().join(device.person()).join(device.device()),
            source,
        )
    })
}

/// Pairs the device that proved `key` with the open offer whose secret is
/// `secret`: the device's file is written, then the offer removed, then the
/// count of wrong secrets set to 0, each flushed. Where a crash came between
/// the first two, the offer pairs the same key again, to the same answer,
/// and no other key.
///
/// An offer to pair a device anew pairs as [`Pairing::Replaced`]. Met
/// with its right secret when it can no longer pair (the archive holds
/// pictures of the device since the offer was made, the device was revoked
/// or its file is gone since, its key was changed, or the phone's key is
/// another device's), the offer is removed and nothing is counted
/// ([`Pairing::OfferVoid`], with why). A wrong secret is counted as ever
/// and voids nothing by itself. The last check that the archive holds
/// nothing of the device and the write of the new key are not one step
/// against the archive: the device is looked at again after the write,
/// and what was found is given with [`Pairing::Replaced`].
///
/// Every other case is [`Pairing::NoSuchOffer`] and is handled alike, so
/// that its answer and what it leaves behind do not tell a wrong secret from
/// a used or ended offer or a key paired as another device.
pub fn pair(
    layout: &Layout,
    secret: &Secret,
    key: &PublicKey,
    now: SystemTime,
) -> Result<Pairing, RegistryError> {
    let now = seconds(now);
    let registry = Registry::new(layout);
    let _lock = registry.lock()?;

    let offers = registry.clear_ended(now)?;
    // A count at the limit or unreadable beside open offers is what a crash
    // or a failed removal while voiding leaves: they are void, whatever the
    // secret.
    if !offers.is_empty() && registry.count().is_none_or(|count| count >= WRONG_SECRETS) {
        registry.void(&offers)?;
        return Ok(Pairing::NoSuchOffer);
    }
    let Some(offer) = matching(&offers, &hash_of(secret)) else {
        return registry.no_such_offer(&offers);
    };
    let id = DeviceId::new(&offer.person, &offer.device);
    let devices = registry.devices()?;
    let key_of_another = devices
        .iter()
        .find(|device| device.key == *key && device.id != id)
        .map(|device| device.id.clone());
    // What lies at the offer's path, and not what the list of devices
    // calls by this name: a file system that ignores case finds another
    // device's file there, which is never written over.
    let path = registry.device_path(id.person(), id.device());
    let paired = match &offer.kind {
        OfferKind::New if key_of_another.is_some() => return registry.no_such_offer(&offers),
        OfferKind::New => match read_device(&path) {
            // The crash between writing the device and removing the offer.
            Ok(device) => match device.standing {
                Standing::Paired => {
                    if device.key != *key {
                        return registry.no_such_offer(&offers);
                    }
                    Pairing::Paired(id)
                }
                Standing::Revoked => return registry.no_such_offer(&offers),
            },
            Err(RegistryError::NoSuchDevice { .. }) => {
                registry.dir("devices")?;
                make_dir(
                    path.parent()
                        .expect("a device lies in its person's directory"),
                )?;
                write_whole(&path, format!("key {key}\n").as_bytes())?;
                Pairing::Paired(id)
            }
            Err(error) => return Err(error),
        },
        // The secret was right: an offer that can no longer pair is void,
        // and nothing is counted.
        OfferKind::Replaces(old) => {
            match replace(layout, &path, &id, *old, key, key_of_another.as_ref())? {
                Replacing::Done => {
                    // Looked at again: a first picture of the old phone may
                    // have arrived between the check and the write.
                    let meanwhile = match spiegelbild_archive::holds_anything_of(layout, &id) {
                        Ok(false) => Meanwhile::Nothing,
                        Ok(true) => Meanwhile::Pictures,
                        Err(error) => Meanwhile::Unknown(error.to_string()),
                    };
                    Pairing::Replaced {
                        device: id,
                        old: *old,
                        meanwhile,
                    }
                }
                Replacing::Void(why) => {
                    remove_all(std::slice::from_ref(offer))?;
                    return Ok(Pairing::OfferVoid { device: id, why });
                }
            }
        }
    };
    remove_all(std::slice::from_ref(offer))?;
    // The device is on the disk for good: it is paired whatever follows. A
    // count that cannot be set back voids the other offers instead.
    if registry.set_count(0).is_err() {
        let used = offer.path.clone();
        let others: Vec<Offer> = offers
            .into_iter()
            .filter(|other| other.path != used)
            .collect();
        let _ = remove_all(&others);
    }
    Ok(paired)
}

/// The pairing of the phone of `key` with an offer to pair the device
/// `id`, whose file lies at `path`, anew in the place of the key `old`:
/// done, or why the offer is void. The new key takes the old one's place,
/// in one write, while the device is still not revoked and the archive
/// still holds nothing of it.
fn replace(
    layout: &Layout,
    path: &Path,
    id: &DeviceId,
    old: PublicKey,
    key: &PublicKey,
    key_of_another: Option<&DeviceId>,
) -> Result<Replacing, RegistryError> {
    if let Some(other) = key_of_another {
        return Ok(Replacing::Void(Void::KeyIsAnotherDevice {
            other: other.clone(),
        }));
    }
    let device = match read_device(path) {
        Ok(device) => device,
        Err(RegistryError::NoSuchDevice { .. }) => return Ok(Replacing::Void(Void::Gone)),
        Err(error) => return Err(error),
    };
    match device.standing {
        Standing::Revoked => return Ok(Replacing::Void(Void::Revoked)),
        Standing::Paired => {}
    }
    if device.key == *key {
        // The crash between writing the device and removing the offer.
        return Ok(Replacing::Done);
    }
    if device.key != old {
        return Ok(Replacing::Void(Void::KeyChanged));
    }
    // Its old phone may have sent a picture since the offer was made.
    if holds_anything(layout, id)? {
        return Ok(Replacing::Void(Void::Pictures));
    }
    write_whole(path, format!("key {key}\n").as_bytes())?;
    Ok(Replacing::Done)
}

/// How an offer to pair a device anew, met with its right secret, ended.
enum Replacing {
    /// The phone's key is the device's.
    Done,
    /// The offer can no longer pair.
    Void(Void),
}

/// Marks `person`'s `device` revoked: it stays listed under its name, and
/// its key is no longer accepted. Revoking it again changes nothing.
pub fn revoke(layout: &Layout, person: &str, device: &str) -> Result<(), RegistryError> {
    let unknown = || RegistryError::UnknownDevice {
        person: person.to_string(),
        device: device.to_string(),
    };
    // A name that is not kept as typed names no device, and no path.
    if check_name("person", person).is_err() || check_name("device", device).is_err() {
        return Err(unknown());
    }
    let registry = Registry::new(layout);
    let path = registry.device_path(person, device);
    if !exists(&path)? {
        return Err(unknown());
    }
    let _lock = registry.lock()?;
    let known = match read_device(&path) {
        Ok(known) => known,
        Err(RegistryError::NoSuchDevice { .. }) => return Err(unknown()),
        Err(error) => return Err(error),
    };
    match known.standing {
        Standing::Paired => {
            let text = format!("key {}\nrevoked\n", known.key);
            write_whole(&path, text.as_bytes())?;
        }
        Standing::Revoked => {}
    }
    Ok(())
}

/// The device whose key is `key`, revoked or not. Reads the file of every
/// device and nothing else. No code of the server asks it (the gate reads
/// [`list_readable`] into its snapshot): it is for a tool or a test that
/// looks one key up.
pub fn who_is(layout: &Layout, key: &PublicKey) -> Result<Option<Device>, RegistryError> {
    Ok(Registry::new(layout)
        .devices()?
        .into_iter()
        .find(|device| device.key == *key))
}

/// Every device, by person and then by name.
pub fn list(layout: &Layout) -> Result<Vec<Device>, RegistryError> {
    Registry::new(layout).devices()
}

/// The devices whose files can be read, and apart from them an error for
/// each file, or person's directory, that cannot be read or is no device's
/// file. Fails only when the directory of the devices cannot be read. For
/// a reader that must not let one bad file hide every device; a device
/// whose file is bad is not among the devices.
pub fn list_readable(layout: &Layout) -> Result<(Vec<Device>, Vec<RegistryError>), RegistryError> {
    let registry = Registry::new(layout);
    let (mut devices, mut bad) = (Vec::new(), Vec::new());
    for person in entries(&registry.root.join("devices"))? {
        match entries(&person) {
            Ok(paths) => {
                for path in paths {
                    match read_device(&path) {
                        Ok(device) => devices.push(device),
                        Err(error) => bad.push(error),
                    }
                }
            }
            Err(error) => bad.push(error),
        }
    }
    Ok((devices, bad))
}

/// Whether any offer has not ended at `now`.
pub fn is_pairing_open(layout: &Layout, now: SystemTime) -> Result<bool, RegistryError> {
    let now = seconds(now);
    Ok(Registry::new(layout)
        .offers()?
        .iter()
        .any(|offer| now < offer.ends))
}

/// The registry's lock, held until this is dropped, and let go at once
/// then: the drop unlocks the file before it closes it. Closing alone is
/// not enough: the lock belongs to the open file, and a process that
/// another thread starts in the meantime has that open file too until it
/// runs its program.
struct Locked {
    file: File,
}

impl Drop for Locked {
    fn drop(&mut self) {
        // An error leaves it to the close.
        let _ = self.file.unlock();
    }
}

/// The registry's paths, and what reads and writes them.
struct Registry {
    root: PathBuf,
}

impl Registry {
    fn new(layout: &Layout) -> Self {
        Self {
            root: layout.registry().to_path_buf(),
        }
    }

    fn device_path(&self, person: &str, device: &str) -> PathBuf {
        self.root.join("devices").join(person).join(device)
    }

    /// Takes the registry's lock, waiting for whoever holds it; it is let go
    /// when the guard is dropped. Makes the registry's directory if it is
    /// missing.
    fn lock(&self) -> Result<Locked, RegistryError> {
        make_dir(&self.root)?;
        let path = self.root.join("lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(|source| io_error(&path, source))?;
        file.lock().map_err(|source| io_error(&path, source))?;
        Ok(Locked { file })
    }

    /// The directory `name` of the registry, made if it is missing.
    fn dir(&self, name: &str) -> Result<PathBuf, RegistryError> {
        let dir = self.root.join(name);
        make_dir(&dir)?;
        Ok(dir)
    }

    /// Every offer on the disk, in the order of their files' names. An offer
    /// removed by a writer between the listing and its reading is gone.
    fn offers(&self) -> Result<Vec<Offer>, RegistryError> {
        let dir = self.root.join("offers");
        let mut offers = Vec::new();
        for path in entries(&dir)? {
            if let Some(offer) = read_offer(&path)? {
                offers.push(offer);
            }
        }
        Ok(offers)
    }

    /// Every device on the disk, by person and then by name.
    fn devices(&self) -> Result<Vec<Device>, RegistryError> {
        let mut devices = Vec::new();
        for person in entries(&self.root.join("devices"))? {
            for path in entries(&person)? {
                devices.push(read_device(&path)?);
            }
        }
        Ok(devices)
    }

    /// Counts a try that paired nothing as a wrong secret against the
    /// offers `open`; none open, it counts nothing. At the fifth, or where the
    /// count cannot be read, the offers are void. Where the count cannot be
    /// written, the open offers are removed before the error is returned.
    fn no_such_offer(&self, open: &[Offer]) -> Result<Pairing, RegistryError> {
        if open.is_empty() {
            return Ok(Pairing::NoSuchOffer);
        }
        let count = self
            .count()
            .map_or(WRONG_SECRETS, |count| count.saturating_add(1));
        if count >= WRONG_SECRETS {
            self.void(open)?;
        } else if let Err(error) = self.set_count(count) {
            remove_all(open)?;
            return Err(error);
        }
        Ok(Pairing::NoSuchOffer)
    }

    /// The count of wrong secrets; none where it cannot be read.
    fn count(&self) -> Option<u64> {
        fs::read_to_string(self.root.join("wrong"))
            .ok()
            .and_then(|text| text.strip_suffix('\n')?.parse::<u64>().ok())
    }

    /// Voids the offers `open`: the count is written at the limit, then the
    /// offers are removed and flushed, then the count is set to 0. A crash or
    /// a failure between leaves the count at the limit, and the offers left
    /// are void at the next try.
    fn void(&self, open: &[Offer]) -> Result<(), RegistryError> {
        let at_limit = self.set_count(WRONG_SECRETS);
        remove_all(open)?;
        at_limit?;
        self.set_count(0)
    }

    fn set_count(&self, count: u64) -> Result<(), RegistryError> {
        write_whole(&self.root.join("wrong"), format!("{count}\n").as_bytes())
    }

    /// Removes the offers that have ended at `now`; returns the others.
    fn clear_ended(&self, now: u64) -> Result<Vec<Offer>, RegistryError> {
        let (open, ended): (Vec<Offer>, Vec<Offer>) = self
            .offers()?
            .into_iter()
            .partition(|offer| now < offer.ends);
        remove_all(&ended)?;
        Ok(open)
    }
}

fn check_name(what: &'static str, typed: &str) -> Result<(), RegistryError> {
    if typed.trim().is_empty() {
        return Err(RegistryError::EmptyName { what });
    }
    if typed.len() > NAME_MAX {
        return Err(RegistryError::TooLong {
            what,
            len: typed.len(),
        });
    }
    // Characters that reorder or hide text would make two names that look
    // alike, or a list that reads otherwise than it is: kept out.
    let visible: String = typed.chars().filter(|c| !reorders_or_hides(*c)).collect();
    let id = DeviceId::new(&visible, &visible);
    let cleaned = id.person();
    if cleaned != typed {
        return Err(RegistryError::NotClean {
            what,
            typed: typed.to_string(),
            cleaned: cleaned.to_string(),
        });
    }
    Ok(())
}

/// The characters that reorder or hide text: every format character
/// (general category Cf) as far as it can be listed without a crate of the
/// Unicode tables (the soft hyphen, the Arabic number signs and letter
/// mark, the Syriac abbreviation mark, the Mongolian vowel separator, the
/// zero-width spaces and joiners, the marks, embeddings and isolates of
/// direction, the invisible operators, the deprecated format characters,
/// the byte order mark, the interlinear annotation marks and the tags),
/// and the line and paragraph separators. So a name of emoji joined by
/// U+200D (the zero-width joiner) is refused too, and told the form
/// without it.
fn reorders_or_hides(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn hash_of(secret: &Secret) -> ContentHash {
    ContentHash::of_reader(&secret.expose()[..])
        .expect("hashing bytes in memory cannot fail")
        .0
}

fn io_error(path: &Path, source: io::Error) -> RegistryError {
    RegistryError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn invalid(path: &Path, what: &str) -> RegistryError {
    io_error(
        path,
        io::Error::new(io::ErrorKind::InvalidData, what.to_string()),
    )
}

fn exists(path: &Path) -> Result<bool, RegistryError> {
    path.try_exists().map_err(|source| io_error(path, source))
}

/// The files and directories in `dir` whose names do not begin with a dot,
/// in the order of their names; none where `dir` is missing.
fn entries(dir: &Path) -> Result<Vec<PathBuf>, RegistryError> {
    let read = match fs::read_dir(dir) {
        Ok(read) => read,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(io_error(dir, source)),
    };
    let mut paths = Vec::new();
    for entry in read {
        let entry = entry.map_err(|source| io_error(dir, source))?;
        if !entry.file_name().as_encoded_bytes().starts_with(b".") {
            paths.push(entry.path());
        }
    }
    paths.sort();
    Ok(paths)
}

/// The open offer whose secret has the hash `hash`. Every offer's hash is
/// compared, each over all its bytes, whatever the earlier ones gave.
fn matching<'a>(offers: &'a [Offer], hash: &ContentHash) -> Option<&'a Offer> {
    let mut found = None;
    for offer in offers {
        let same = same_in_constant_time(&offer.secret, hash.as_bytes());
        if same && found.is_none() {
            found = Some(offer);
        }
    }
    found
}

fn same_in_constant_time(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let difference = a
        .iter()
        .zip(b)
        .fold(0u8, |difference, (a, b)| difference | (a ^ b));
    std::hint::black_box(difference) == 0
}

/// The public key written as `hex`, 64 hex digits; the registry writes
/// them lower-case and takes no other form.
fn public_key(hex: &str) -> Option<PublicKey> {
    if hex.bytes().any(|digit| digit.is_ascii_uppercase()) {
        return None;
    }
    PublicKey::from_hex(hex)
}

fn read_device(path: &Path) -> Result<Device, RegistryError> {
    let text = fs::read_to_string(path).map_err(|source| match source.kind() {
        io::ErrorKind::NotFound => RegistryError::NoSuchDevice {
            path: path.to_path_buf(),
        },
        _ => io_error(path, source),
    })?;
    let mut lines = text.lines();
    let key = lines
        .next()
        .and_then(|line| line.strip_prefix("key "))
        .and_then(public_key);
    let standing = match (lines.next(), lines.next()) {
        (None, _) => Standing::Paired,
        (Some("revoked"), None) => Standing::Revoked,
        _ => {
            return Err(invalid(
                path,
                "a device's file holds its key line and, when it is revoked, the line \"revoked\", and nothing else",
            ));
        }
    };
    let name = |path: &Path| {
        path.file_name()
            .and_then(|name| name.to_str())
            .map(str::to_string)
    };
    let person = path.parent().and_then(name);
    match (key, person, name(path)) {
        (Some(key), Some(person), Some(device)) => Ok(Device {
            id: DeviceId::new(&person, &device),
            key,
            standing,
        }),
        _ => Err(invalid(path, "this is no device of the registry")),
    }
}

fn read_offer(path: &Path) -> Result<Option<Offer>, RegistryError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(io_error(path, source)),
    };
    let (mut secret, mut person, mut device, mut ends) = (None, None, None, None);
    let mut replaces = ReplacesLine::Absent;
    for line in text.lines() {
        if let Some(hex) = line.strip_prefix("secret ") {
            secret = ContentHash::from_hex(hex).map(|hash| *hash.as_bytes());
        } else if let Some(name) = line.strip_prefix("person ") {
            person = Some(name.to_string());
        } else if let Some(name) = line.strip_prefix("device ") {
            device = Some(name.to_string());
        } else if let Some(time) = line.strip_prefix("ends ") {
            ends = time.parse().ok();
        } else if let Some(hex) = line.strip_prefix("replaces ") {
            replaces = match public_key(hex) {
                Some(key) => ReplacesLine::Key(key),
                None => ReplacesLine::Unparseable,
            };
        }
    }
    let kind = match replaces {
        // An offer written before there were offers to pair anew.
        ReplacesLine::Absent => OfferKind::New,
        ReplacesLine::Key(key) => OfferKind::Replaces(key),
        ReplacesLine::Unparseable => return Err(invalid(path, "this is no pairing offer")),
    };
    match (secret, person, device, ends) {
        (Some(secret), Some(person), Some(device), Some(ends)) => Ok(Some(Offer {
            path: path.to_path_buf(),
            secret,
            person,
            device,
            ends,
            kind,
        })),
        _ => Err(invalid(path, "this is no pairing offer")),
    }
}

/// What an offer's `replaces` line says.
enum ReplacesLine {
    /// There is none: the offer pairs a new device.
    Absent,
    /// The key whose place the paired key takes.
    Key(PublicKey),
    /// It holds no key: the file is no pairing offer.
    Unparseable,
}

/// Removes the files of `offers` and flushes their directory.
fn remove_all(offers: &[Offer]) -> Result<(), RegistryError> {
    for offer in offers {
        match fs::remove_file(&offer.path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(source) => return Err(io_error(&offer.path, source)),
        }
    }
    if let Some(offer) = offers.first() {
        sync_dir(offer.path.parent().expect("an offer lies in a directory"))?;
    }
    Ok(())
}

/// Makes `dir` with mode `0700` where it is missing, and flushes it into its
/// parent either way: an earlier try may have made it and failed on the
/// flush. Its parent must be there.
fn make_dir(dir: &Path) -> Result<(), RegistryError> {
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(source) => return Err(io_error(dir, source)),
    }
    sync_dir(
        dir.parent()
            .expect("a directory of the registry has a parent"),
    )
}

fn sync_dir(dir: &Path) -> Result<(), RegistryError> {
    File::open(dir)
        .and_then(|dir| dir.sync_all())
        .map_err(|source| io_error(dir, source))
}

/// Writes `bytes` to `path` whole or not at all: beside it, flushed, renamed
/// into place, its directory flushed. The file has mode `0600`.
fn write_whole(path: &Path, bytes: &[u8]) -> Result<(), RegistryError> {
    let dir = path
        .parent()
        .expect("a file of the registry has a directory");
    // One name for every file of the directory, whatever the target's
    // length: every write holds the registry's lock, and reads skip it.
    // A leftover is removed, not opened: its mode would be kept.
    let beside = dir.join(".new");
    (|| {
        match fs::remove_file(&beside) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&beside)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&beside, path)
    })()
    .map_err(|source| io_error(path, source))?;
    sync_dir(dir)
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(
                f,
                "the device registry cannot use {}: {source}. \
                 The server needs to read and write its archive directory.",
                path.display()
            ),
            Self::NoSuchDevice { path } => write!(
                f,
                "the device registry has no device's file {}; the list of devices shows the \
                 names.",
                path.display()
            ),
            Self::EmptyName { what } => write!(f, "the {what} needs a name."),
            Self::NotClean {
                what,
                typed,
                cleaned,
            } => write!(
                f,
                "the {what} {typed:?} cannot be kept as typed; use \"{cleaned}\" instead."
            ),
            Self::TooLong { what, len } => write!(
                f,
                "the name of the {what} is {len} bytes long; use a name of at most {NAME_MAX} bytes."
            ),
            Self::NameTaken { person, device } => write!(
                f,
                "the person \"{person}\" already has a device named \"{device}\" (paired or \
                 revoked); names are not given twice, so choose another name; if that phone \
                 lost its pairing before it sent anything, give the same command with --again."
            ),
            Self::OfferOpen { person, device } => write!(
                f,
                "a pairing for {person}'s \"{device}\" is already open; \
                 use its code, or wait until it ends."
            ),
            Self::HasPictures { person, device } => write!(
                f,
                "the person \"{person}\"'s device \"{device}\" has pictures in the archive; a \
                 phone that replaces it gets a new name."
            ),
            Self::Revoked { person, device } => write!(
                f,
                "the person \"{person}\"'s device \"{device}\" is revoked, and a revoked device \
                 is not paired again; a phone that replaces it gets a new name."
            ),
            Self::NothingToReplace { person, device } => write!(
                f,
                "the person \"{person}\" has no device named \"{device}\", so --again is not \
                 needed: give the same command without it."
            ),
            Self::UnknownDevice { person, device } => write!(
                f,
                "the person \"{person}\" has no device named \"{device}\"; the list of devices \
                 shows the names."
            ),
        }
    }
}

impl std::error::Error for RegistryError {}
