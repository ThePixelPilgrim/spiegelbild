#![allow(dead_code)] // used from Task 5 on
use std::path::PathBuf;

use crate::ContentHash;

/// Turns what a device calls a file, a person or a device into one path
/// component: no separator, no control character, no leading dot, not empty.
pub(crate) fn clean_component(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    if cleaned.is_empty() {
        "_".to_string()
    } else if cleaned.starts_with('.') {
        format!("_{cleaned}")
    } else {
        cleaned
    }
}

/// Turns what a device calls an album into a relative path of cleaned
/// components. It never leaves the directory it is joined to.
pub(crate) fn clean_relative(raw: &str) -> PathBuf {
    let path: PathBuf = raw
        .split('/')
        .filter(|part| !part.trim().is_empty())
        .map(clean_component)
        .collect();
    if path.as_os_str().is_empty() {
        PathBuf::from("_")
    } else {
        path
    }
}

/// The name for a second content with a taken name: `~` and the first eight
/// hex digits of the hash, before the extension.
pub(crate) fn with_hash_suffix(name: &str, hash: &ContentHash) -> String {
    let hex = hash.to_hex();
    let suffix = &hex[..8];
    match name.rfind('.') {
        Some(dot) if dot > 0 => format!("{}~{suffix}{}", &name[..dot], &name[dot..]),
        _ => format!("{name}~{suffix}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Component, Path};

    #[test]
    fn an_ordinary_name_is_kept() {
        assert_eq!(
            clean_component("IMG_20261224_101500.jpg"),
            "IMG_20261224_101500.jpg"
        );
        assert_eq!(
            clean_component("Übung 1 (Kopie).jpeg"),
            "Übung 1 (Kopie).jpeg"
        );
    }

    #[test]
    fn separators_and_control_characters_become_underscores() {
        assert_eq!(clean_component("a/b\\c"), "a_b_c");
        assert_eq!(clean_component("a\0b\nc"), "a_b_c");
    }

    #[test]
    fn names_that_would_hide_or_climb_are_defused() {
        assert_eq!(clean_component(".."), "_..");
        assert_eq!(clean_component("."), "_.");
        assert_eq!(clean_component(".hidden"), "_.hidden");
        assert_eq!(clean_component(""), "_");
        assert_eq!(clean_component("   "), "_");
    }

    #[test]
    fn an_album_keeps_its_levels_and_cannot_leave_its_tree() {
        assert_eq!(clean_relative("DCIM/Camera"), Path::new("DCIM/Camera"));
        assert_eq!(clean_relative("/DCIM//Camera/"), Path::new("DCIM/Camera"));
        assert_eq!(clean_relative(""), Path::new("_"));
        for hostile in ["../../etc", "/etc/passwd", "a/../../b", "./.."] {
            let cleaned = clean_relative(hostile);
            assert!(
                cleaned
                    .components()
                    .all(|part| matches!(part, Component::Normal(_))),
                "{hostile} became {}",
                cleaned.display()
            );
        }
    }

    #[test]
    fn the_hash_suffix_stands_before_the_extension() {
        let hash = ContentHash::from_bytes([0x1a; 32]);
        assert_eq!(with_hash_suffix("IMG_1.jpg", &hash), "IMG_1~1a1a1a1a.jpg");
        assert_eq!(
            with_hash_suffix("archive.tar.gz", &hash),
            "archive.tar~1a1a1a1a.gz"
        );
        assert_eq!(with_hash_suffix("README", &hash), "README~1a1a1a1a");
        assert_eq!(with_hash_suffix("_.hidden", &hash), "_~1a1a1a1a.hidden");
    }
}
