//! How guessable a master password is, estimated with zxcvbn (Dropbox's estimator).
//! It looks for common passwords, dictionary words, names, keyboard walks, dates,
//! repeats and sequences, and counts the guesses an attacker who tries those first
//! would need. Nothing leaves the device.

use serde::Serialize;
use zeroize::Zeroizing;

use crate::account::MIN_PASSWORD_CHARS;

/// Lowest zxcvbn score clients accept for a new master password. Score 3 means more
/// than 10^8 guesses, which zxcvbn rates as moderate protection against an offline
/// attack on a slow hash such as Argon2id.
pub const MIN_SCORE: u8 = 3;

/// Only the first this many characters are scored. zxcvbn slows down on long input,
/// and a password that long already scores well on its start alone.
const MAX_CHARS: usize = 100;

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Strength {
    /// 0 (found within 10^3 guesses) to 4 (needs more than 10^10).
    pub score: u8,
    /// Whether a client should accept it as a new master password: at least
    /// [`MIN_PASSWORD_CHARS`] characters and a score of at least [`MIN_SCORE`].
    pub acceptable: bool,
    /// What makes it weak, if zxcvbn can tell. Empty otherwise.
    pub warning: String,
    /// How to make it stronger. Empty for a strong password.
    pub suggestions: Vec<String>,
}

pub fn estimate(password: &str) -> Strength {
    let start = Zeroizing::new(password.chars().take(MAX_CHARS).collect::<String>());
    let entropy = zxcvbn::zxcvbn(&start, &[]);
    let score = u8::from(entropy.score());
    let feedback = entropy.feedback();
    Strength {
        score,
        acceptable: score >= MIN_SCORE && password.chars().count() >= MIN_PASSWORD_CHARS,
        warning: feedback
            .and_then(|f| f.warning())
            .map(|w| w.to_string())
            .unwrap_or_default(),
        suggestions: feedback
            .map(|f| f.suggestions().iter().map(|s| s.to_string()).collect())
            .unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_passwords_are_refused_whatever_their_length() {
        for pw in [
            "password1234",
            "qwertyuiop123",
            "aaaaaaaaaaaa",
            "Password123!",
        ] {
            let s = estimate(pw);
            assert!(!s.acceptable, "{pw} scored {}", s.score);
            assert!(s.score < MIN_SCORE, "{pw}");
        }
        assert_eq!(
            estimate("password1234").warning,
            "This is a very common password."
        );
        assert!(!estimate("aaaaaaaaaaaa").suggestions.is_empty());
    }

    #[test]
    fn a_few_uncommon_words_are_accepted() {
        let s = estimate("quarry tundra mantle sorrel");
        assert!(s.acceptable);
        assert_eq!(s.score, 4);
        assert!(s.warning.is_empty() && s.suggestions.is_empty());
    }

    #[test]
    fn a_strong_but_short_password_is_not_acceptable() {
        let s = estimate("Kx9#vQ2m!z");
        assert!(s.score >= MIN_SCORE);
        assert!(!s.acceptable, "shorter than MIN_PASSWORD_CHARS");
    }

    #[test]
    fn empty_and_very_long_input() {
        assert_eq!(estimate("").score, 0);
        let long = "correct horse battery staple ".repeat(400);
        let s = estimate(&long);
        assert!(s.acceptable);
    }
}
