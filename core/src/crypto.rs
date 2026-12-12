//! Crypto building blocks. Thin wrappers over RustCrypto crates; see docs/design.md §1.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Error;

/// Envelope format version byte.
pub const ENVELOPE_V1: u8 = 0x01;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// A 256-bit secret key, wiped on drop. Debug never prints the bytes, and
/// equality runs in constant time.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key([u8; 32]);

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for Key {}

impl Key {
    pub fn random() -> Self {
        let mut k = [0u8; 32];
        OsRng.fill_bytes(&mut k);
        Key(k)
    }
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Key(b)
    }
    pub fn from_slice(b: &[u8]) -> Result<Self, Error> {
        Ok(Key(b.try_into().map_err(|_| Error::Format)?))
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn to_b64(&self) -> String {
        STANDARD.encode(self.0)
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(<redacted>)")
    }
}

/// Argon2id parameters, stored per account so they can be raised later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m: u32,
    /// Iterations.
    pub t: u32,
    /// Parallelism.
    pub p: u32,
}

impl Default for KdfParams {
    /// RFC 9106 second recommended option: 64 MiB, t=3, p=4.
    fn default() -> Self {
        KdfParams {
            m: 64 * 1024,
            t: 3,
            p: 4,
        }
    }
}

impl KdfParams {
    /// Lowest parameters a client accepts from a server, so a malicious server
    /// cannot downgrade the KDF to make offline guessing cheap.
    pub const MIN: KdfParams = KdfParams {
        m: 19 * 1024,
        t: 2,
        p: 1,
    };

    /// Highest total work a client accepts, as memory in KiB times passes: 1 GiB at
    /// t=3, 16 times the default. Stops a server or backup file from demanding
    /// minutes of derivation (docs/decisions.md D27).
    pub const MAX_COST: u64 = 3 * 1024 * 1024;

    pub fn check(&self) -> Result<(), Error> {
        let ok = self.m >= Self::MIN.m
            && self.t >= Self::MIN.t
            && self.p >= Self::MIN.p
            && self.m <= 1024 * 1024
            && self.t <= 100
            && self.p <= 64
            && u64::from(self.m) * u64::from(self.t) <= Self::MAX_COST;
        if ok {
            Ok(())
        } else {
            Err(Error::WeakKdf)
        }
    }
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

/// Argon2id over the NFC-normalized password. Does not enforce `KdfParams::check`;
/// callers that take params from the network must check them first.
pub fn argon2id(password: &str, salt: &[u8], kdf: KdfParams) -> Result<Key, Error> {
    let normalized: Zeroizing<String> = Zeroizing::new(password.nfc().collect());
    let params = Params::new(kdf.m, kdf.t, kdf.p, Some(32)).map_err(|_| Error::Kdf)?;
    let mut out = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(normalized.as_bytes(), salt, &mut out)
        .map_err(|_| Error::Kdf)?;
    let k = Key(out);
    out.zeroize();
    Ok(k)
}

/// HKDF-SHA256 expand with no salt; `info` is a fixed domain-separation label.
pub fn hkdf(ikm: &Key, info: &str) -> Key {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(None, ikm.as_bytes())
        .expand(info.as_bytes(), &mut out)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    let k = Key(out);
    out.zeroize();
    k
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// XChaCha20-Poly1305 seal into a versioned envelope: `0x01 ‖ nonce ‖ ct ‖ tag`.
pub fn seal(key: &Key, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    seal_with_nonce(key, &random_bytes::<NONCE_LEN>(), plaintext, aad)
}

pub(crate) fn seal_with_nonce(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("XChaCha20-Poly1305 encryption cannot fail for in-memory buffers");
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
    out.push(ENVELOPE_V1);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    out
}

/// Open an envelope made by [`seal`]. Fails on wrong key, wrong aad, tampering or unknown version.
pub fn open(key: &Key, envelope: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if envelope.len() < 1 + NONCE_LEN + TAG_LEN {
        return Err(Error::Format);
    }
    if envelope[0] != ENVELOPE_V1 {
        return Err(Error::UnsupportedVersion);
    }
    let (nonce, ct) = envelope[1..].split_at(NONCE_LEN);
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

/// Wrap a key under another key (envelope over the raw 32 bytes).
pub fn wrap_key(kek: &Key, key: &Key, aad: &[u8]) -> Vec<u8> {
    seal(kek, key.as_bytes(), aad)
}

pub fn unwrap_key(kek: &Key, wrapped: &[u8], aad: &[u8]) -> Result<Key, Error> {
    Key::from_slice(&open(kek, wrapped, aad)?)
}

/// X25519 keypair for sharing.
pub struct KeyPair {
    pub secret: Key,
    pub public: [u8; 32],
}

impl KeyPair {
    pub fn generate() -> Self {
        let sk = crypto_box::SecretKey::generate(&mut OsRng);
        KeyPair {
            public: *sk.public_key().as_bytes(),
            secret: Key(sk.to_bytes()),
        }
    }
}

/// X25519 public key for a secret key.
pub fn public_from_secret(secret: &Key) -> [u8; 32] {
    *crypto_box::SecretKey::from(*secret.as_bytes())
        .public_key()
        .as_bytes()
}

/// Anonymous sealed box (libsodium `crypto_box_seal`) to a recipient's X25519 public key.
pub fn seal_to(public: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    crypto_box::PublicKey::from(*public)
        .seal(&mut OsRng, plaintext)
        .map_err(|_| Error::Crypto)
}

pub fn open_sealed(secret: &Key, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    crypto_box::SecretKey::from(*secret.as_bytes())
        .unseal(sealed)
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

/// Human-comparable public key fingerprint: first 16 bytes of SHA-256, hex, groups of 4.
pub fn fingerprint(public: &[u8; 32]) -> String {
    let h = sha256(public);
    let hex: String = h[..16].iter().map(|b| format!("{b:02x}")).collect();
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).expect("hex is ascii"))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn b64(data: &[u8]) -> String {
    STANDARD.encode(data)
}

pub fn unb64(s: &str) -> Result<Vec<u8>, Error> {
    STANDARD.decode(s).map_err(|_| Error::Format)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s.replace([' ', '\n'], "")).unwrap()
    }

    /// RFC 9106 §5.3 Argon2id test vector (exercises the same crate and params type).
    #[test]
    fn argon2id_rfc9106_vector() {
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(argon2::AssociatedData::new(&[0x04; 12]).unwrap())
            .build()
            .unwrap();
        let a = Argon2::new_with_secret(&[0x03; 8], Algorithm::Argon2id, Version::V0x13, params)
            .unwrap();
        let mut out = [0u8; 32];
        a.hash_password_into(&[0x01; 32], &[0x02; 16], &mut out)
            .unwrap();
        assert_eq!(
            out.to_vec(),
            h("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
        );
    }

    /// draft-irtf-cfrg-xchacha-03 §A.3.1 AEAD_XChaCha20_Poly1305 vector, through our envelope.
    #[test]
    fn xchacha20poly1305_draft_vector() {
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let aad = h("50515253c0c1c2c3c4c5c6c7");
        let key = Key::from_slice(&h(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        ))
        .unwrap();
        let nonce: [u8; 24] = h("404142434445464748494a4b4c4d4e4f5051525354555657")
            .try_into()
            .unwrap();
        let env = seal_with_nonce(&key, &nonce, pt, &aad);
        let expected_ct = h(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb
             731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452
             2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9
             21f9664c97637da9768812f615c68b13b52e",
        );
        let expected_tag = h("c0875924c1c7987947deafd8780acf49");
        assert_eq!(env[0], ENVELOPE_V1);
        assert_eq!(&env[1..25], &nonce);
        assert_eq!(&env[25..25 + pt.len()], expected_ct.as_slice());
        assert_eq!(&env[25 + pt.len()..], expected_tag.as_slice());
        assert_eq!(open(&key, &env, &aad).unwrap().as_slice(), pt);
    }

    /// RFC 5869 Appendix A.3 (SHA-256, zero-length salt and info) checks our HKDF wiring.
    #[test]
    fn hkdf_rfc5869_case3() {
        let ikm = h("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let mut okm = [0u8; 42];
        Hkdf::<Sha256>::new(None, &ikm)
            .expand(&[], &mut okm)
            .unwrap();
        assert_eq!(
            okm.to_vec(),
            h("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")
        );
    }

    #[test]
    fn open_rejects_tamper_wrong_key_wrong_aad_and_version() {
        let k = Key::random();
        let mut env = seal(&k, b"secret", b"ad");
        assert!(open(&k, &env, b"other").is_err());
        assert!(open(&Key::random(), &env, b"ad").is_err());
        let last = env.len() - 1;
        env[last] ^= 1;
        assert!(matches!(open(&k, &env, b"ad"), Err(Error::Decrypt)));
        env[last] ^= 1;
        env[0] = 2;
        assert!(matches!(
            open(&k, &env, b"ad"),
            Err(Error::UnsupportedVersion)
        ));
        assert!(matches!(open(&k, &[1, 2, 3], b"ad"), Err(Error::Format)));
    }

    #[test]
    fn seal_uses_fresh_nonces() {
        let k = Key::random();
        assert_ne!(seal(&k, b"x", b""), seal(&k, b"x", b""));
    }

    #[test]
    fn sealed_box_roundtrip_and_wrong_recipient() {
        let alice = KeyPair::generate();
        let bob = KeyPair::generate();
        let sealed = seal_to(&alice.public, b"share key").unwrap();
        assert_eq!(
            open_sealed(&alice.secret, &sealed).unwrap().as_slice(),
            b"share key"
        );
        assert!(open_sealed(&bob.secret, &sealed).is_err());
    }

    #[test]
    fn nfc_normalization_makes_composed_and_decomposed_equal() {
        let kdf = KdfParams { m: 64, t: 1, p: 1 };
        let a = argon2id("caf\u{e9}", b"saltsaltsaltsalt", kdf).unwrap();
        let b = argon2id("cafe\u{301}", b"saltsaltsaltsalt", kdf).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn kdf_check_rejects_downgrade() {
        assert!(KdfParams::default().check().is_ok());
        assert!(KdfParams {
            m: 1024,
            t: 1,
            p: 1
        }
        .check()
        .is_err());
    }

    #[test]
    fn key_equality_compares_every_byte() {
        let mut last = [7u8; 32];
        last[31] = 8;
        assert_eq!(Key::from_bytes([7; 32]), Key::from_bytes([7; 32]));
        assert_ne!(Key::from_bytes([7; 32]), Key::from_bytes(last));
        assert_ne!(Key::random(), Key::random());
    }

    #[test]
    fn kdf_check_caps_memory_times_passes() {
        let gib = 1024 * 1024;
        assert!(KdfParams { m: gib, t: 3, p: 4 }.check().is_ok());
        for (m, t) in [(gib, 4), (gib, 100), (gib / 2, 7)] {
            assert_eq!(KdfParams { m, t, p: 4 }.check(), Err(Error::WeakKdf));
        }
    }

    #[test]
    fn fingerprint_format_and_debug_redaction() {
        let fp = fingerprint(&[0u8; 32]);
        assert_eq!(fp.len(), 32 + 7);
        assert_eq!(format!("{:?}", Key::random()), "Key(<redacted>)");
    }
}
