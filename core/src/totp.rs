//! RFC 6238 TOTP. Accepts `otpauth://totp/...` URIs or bare base32 secrets.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use zeroize::Zeroizing;

use crate::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u64,
}

impl Totp {
    pub fn parse(input: &str) -> Result<Self, Error> {
        let input = input.trim();
        let mut t = Totp {
            secret: Zeroizing::new(vec![]),
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
        };
        let secret_str = if let Some(rest) = input.strip_prefix("otpauth://totp/") {
            let query = rest.split_once('?').map(|(_, q)| q).ok_or(Error::Totp)?;
            let mut secret = None;
            for pair in query.split('&') {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                match k.to_ascii_lowercase().as_str() {
                    "secret" => secret = Some(v.to_string()),
                    "algorithm" => {
                        t.algorithm = match v.to_ascii_uppercase().as_str() {
                            "SHA1" => Algorithm::Sha1,
                            "SHA256" => Algorithm::Sha256,
                            "SHA512" => Algorithm::Sha512,
                            _ => return Err(Error::Totp),
                        }
                    }
                    "digits" => t.digits = v.parse().map_err(|_| Error::Totp)?,
                    "period" => t.period = v.parse().map_err(|_| Error::Totp)?,
                    _ => {}
                }
            }
            Zeroizing::new(secret.ok_or(Error::Totp)?)
        } else {
            Zeroizing::new(input.to_string())
        };
        if !(6..=10).contains(&t.digits) || t.period == 0 {
            return Err(Error::Totp);
        }
        let cleaned: Zeroizing<String> = Zeroizing::new(
            secret_str
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '=' && *c != '-')
                .map(|c| c.to_ascii_uppercase())
                .collect(),
        );
        t.secret = Zeroizing::new(
            BASE32_NOPAD
                .decode(cleaned.as_bytes())
                .map_err(|_| Error::Totp)?,
        );
        if t.secret.is_empty() {
            return Err(Error::Totp);
        }
        Ok(t)
    }

    #[cfg(test)]
    fn from_raw(secret: &[u8], algorithm: Algorithm, digits: u32) -> Self {
        Totp {
            secret: Zeroizing::new(secret.to_vec()),
            algorithm,
            digits,
            period: 30,
        }
    }

    /// Code for a Unix time in seconds (callers pass the clock; works in wasm too).
    pub fn code_at(&self, unix_secs: u64) -> String {
        let counter = (unix_secs / self.period).to_be_bytes();
        let mac = match self.algorithm {
            Algorithm::Sha1 => hmac_bytes::<Hmac<sha1::Sha1>>(&self.secret, &counter),
            Algorithm::Sha256 => hmac_bytes::<Hmac<sha2::Sha256>>(&self.secret, &counter),
            Algorithm::Sha512 => hmac_bytes::<Hmac<sha2::Sha512>>(&self.secret, &counter),
        };
        // RFC 4226 §5.3 dynamic truncation.
        let off = (mac[mac.len() - 1] & 0x0f) as usize;
        let bin = u32::from_be_bytes([mac[off] & 0x7f, mac[off + 1], mac[off + 2], mac[off + 3]]);
        let code = bin as u64 % 10u64.pow(self.digits);
        format!("{code:0width$}", width = self.digits as usize)
    }

    /// Seconds until the current code expires.
    pub fn remaining(&self, unix_secs: u64) -> u64 {
        self.period - unix_secs % self.period
    }
}

fn hmac_bytes<M: Mac + hmac::digest::KeyInit>(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m =
        <M as hmac::digest::KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B test vectors (8 digits).
    #[test]
    fn rfc6238_vectors() {
        let s1 = b"12345678901234567890";
        let s256 = b"12345678901234567890123456789012";
        let s512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        let cases: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (t, c1, c256, c512) in cases {
            assert_eq!(Totp::from_raw(s1, Algorithm::Sha1, 8).code_at(t), c1);
            assert_eq!(Totp::from_raw(s256, Algorithm::Sha256, 8).code_at(t), c256);
            assert_eq!(Totp::from_raw(s512, Algorithm::Sha512, 8).code_at(t), c512);
        }
    }

    #[test]
    fn parses_uri_and_bare_secret() {
        // base32("12345678901234567890")
        let b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let uri = format!("otpauth://totp/Acme:alice?secret={b32}&issuer=Acme&digits=8");
        assert_eq!(Totp::parse(&uri).unwrap().code_at(59), "94287082");
        let bare = Totp::parse(&b32.to_lowercase()).unwrap();
        assert_eq!(bare.code_at(59), "287082");
        assert_eq!(bare.remaining(59), 1);
    }

    #[test]
    fn rejects_garbage() {
        assert!(Totp::parse("otpauth://totp/x").is_err());
        assert!(Totp::parse("not base32 !!").is_err());
        assert!(Totp::parse("otpauth://totp/x?secret=GEZDGNBV&digits=3").is_err());
    }
}
