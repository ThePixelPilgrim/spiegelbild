//! A part file left with this process's own process id and the first part
//! number, as a server that runs as pid 1 in a container leaves one after a
//! crash in its first key write. A test binary of its own, so that this
//! process has written no part before.

use std::fs;
use std::path::PathBuf;

use spiegelbild_transport::KeyPair;

#[test]
fn a_part_of_this_process_s_id_left_by_a_crash_does_not_stop_the_key() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("transport-own-pid-part");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("the test directory");
    let path = dir.join("server.key");
    let leftover = dir.join(format!("server.key.{}.0.part", std::process::id()));
    fs::write(&leftover, b"half a key from before the crash").expect("a leftover");

    let made = KeyPair::load_or_make(&path).expect("a key is made");
    assert_eq!(
        KeyPair::load(&path).expect("loaded").public(),
        made.public()
    );
    assert_eq!(
        fs::read(&leftover).expect("the leftover is not touched"),
        b"half a key from before the crash"
    );
}
