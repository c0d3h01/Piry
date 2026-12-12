//! Password generator using the OS CSPRNG with unbiased sampling.

use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

const LOWER: &str = "abcdefghijkmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &str = "23456789";
const SYMBOLS: &str = "!@#$%^&*-_=+?";

/// Uniform index in `0..n` by rejection sampling (no modulo bias).
fn uniform(n: usize) -> usize {
    let n = n as u32;
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let v = OsRng.next_u32();
        if v < zone {
            return (v % n) as usize;
        }
    }
}

/// Random password of `len` chars (clamped to 8..=128), with at least one char
/// from each enabled class. Look-alike chars (0/O, 1/l/I) are left out.
pub fn generate_password(len: usize, symbols: bool) -> String {
    let len = len.clamp(8, 128);
    let mut classes = vec![LOWER, UPPER, DIGITS];
    if symbols {
        classes.push(SYMBOLS);
    }
    let all: Vec<char> = classes.concat().chars().collect();
    loop {
        // Every char is ASCII, so the buffer never reallocates and leaves no copy behind.
        // A rejected candidate is wiped on drop; the accepted one is moved out.
        let mut pw = Zeroizing::new(String::with_capacity(len));
        for _ in 0..len {
            pw.push(all[uniform(all.len())]);
        }
        if classes.iter().all(|c| pw.chars().any(|ch| c.contains(ch))) {
            return std::mem::take(&mut *pw);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_classes_and_uniqueness() {
        let a = generate_password(20, true);
        assert_eq!(a.chars().count(), 20);
        assert!(a.chars().any(|c| SYMBOLS.contains(c)));
        assert!(!generate_password(20, false)
            .chars()
            .any(|c| SYMBOLS.contains(c)));
        assert_ne!(a, generate_password(20, true));
        assert_eq!(generate_password(1, false).len(), 8);
    }
}
