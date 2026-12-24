use spiegelbild_archive::ContentHash;

const EMPTY: &str = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";

#[test]
fn the_hash_of_no_bytes_is_the_known_blake3_value() {
    let (hash, len) = ContentHash::of_reader(&[][..]).unwrap();
    assert_eq!(hash.to_hex(), EMPTY);
    assert_eq!(len, 0);
}

#[test]
fn a_stream_longer_than_the_buffer_is_hashed_whole_and_counted() {
    let bytes = vec![7u8; 200_000];
    let (hash, len) = ContentHash::of_reader(&bytes[..]).unwrap();
    assert_eq!(len, 200_000);
    assert_eq!(hash.as_bytes(), blake3::hash(&bytes).as_bytes());
}

#[test]
fn hex_goes_there_and_back() {
    let hash = ContentHash::from_hex(EMPTY).unwrap();
    assert_eq!(hash.to_hex(), EMPTY);
    assert_eq!(ContentHash::from_bytes(*hash.as_bytes()), hash);
}

#[test]
fn text_that_is_no_hash_is_refused() {
    assert!(ContentHash::from_hex("").is_none());
    assert!(ContentHash::from_hex(&EMPTY[..63]).is_none());
    assert!(ContentHash::from_hex(&format!("{EMPTY}0")).is_none());
    assert!(ContentHash::from_hex(&EMPTY.replace('a', "g")).is_none());
    assert!(ContentHash::from_hex(&EMPTY.to_uppercase()).is_none());
}
