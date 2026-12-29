//! Signing operations.
//!
//! libtumpa provides both the low-level dispatch primitives (sign with
//! software key, sign on card, locate a usable card) and a high-level
//! [`sign_detached`] that drives them, delegating only the passphrase/PIN
//! acquisition to the caller via a closure.
//!
//! The caller (tumpa-cli, tumpa desktop) is responsible for passphrase and
//! PIN entry — libtumpa never prompts.
//!
//! Ported from `tumpa-cli/src/gpg/sign.rs` with the `[GNUPG:]` stderr
//! lines stripped; tumpa-cli's `gpg/` shim keeps those for git.

use wecanencrypt::{HashAlgorithm, KeyInfo};

use crate::error::{Error, Result};
use crate::store;
use crate::{Passphrase, Pin};

/// Parse a tumpa-cli / GnuPG-style digest-algo name into a `HashAlgorithm`.
///
/// Accepts SHA256, SHA384, SHA512, SHA3-256 and SHA3-512 (case-insensitive). Any combination
/// of `-`, `_`, or space characters is stripped from the input before
/// matching, so `"SHA-256"`, `"sha_512"`, and `"SHA 384"` all work.
/// `SHA2` prefixes are also accepted (`"SHA2-256"`, `"SHA2_512"`, …)
/// and treated as their plain `SHA<n>` equivalent.
///
/// SHA1 / MD5 / RIPEMD-160 are deliberately rejected — they're outside
/// what RFC 9580 §9.5 considers acceptable for new signatures and we
/// don't want a `--digest-algo SHA1` flag to silently downgrade email
/// signatures.
pub fn parse_digest_algo(s: &str) -> Result<HashAlgorithm> {
    let normalized: String = s
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | ' '))
        .flat_map(|c| c.to_uppercase())
        .collect();
    match normalized.as_str() {
        "SHA256" | "SHA2256" => Ok(HashAlgorithm::Sha256),
        "SHA384" | "SHA2384" => Ok(HashAlgorithm::Sha384),
        "SHA512" | "SHA2512" => Ok(HashAlgorithm::Sha512),
        "SHA3256" => Ok(HashAlgorithm::Sha3_256),
        "SHA3512" => Ok(HashAlgorithm::Sha3_512),
        _ => Err(Error::InvalidInput(format!(
            "unsupported digest algorithm '{s}'; \
             accepted values: SHA256, SHA384, SHA512, SHA3-256, SHA3-512"
        ))),
    }
}

fn checked_passphrase(passphrase: &Passphrase) -> Result<&str> {
    if passphrase.is_empty() {
        return Err(Error::Sign("empty passphrase".into()));
    }
    Ok(passphrase.as_str())
}

/// Sign `data` with a software secret key, producing an armored detached
/// signature.
pub fn sign_detached_with_key(
    key_data: &[u8],
    data: &[u8],
    passphrase: &Passphrase,
) -> Result<String> {
    wecanencrypt::sign_bytes_detached(key_data, data, checked_passphrase(passphrase)?)
        .map_err(|e| Error::Sign(format!("sign_bytes_detached: {e}")))
}

/// Sign `data` with a software secret key, optionally pinning the hash
/// algorithm. Returns the armored signature plus the hash algorithm
/// actually used — needed for callers that have to fill the
/// `multipart/signed` `micalg` parameter (RFC 3156).
pub fn sign_detached_with_key_and_hash(
    key_data: &[u8],
    data: &[u8],
    passphrase: &Passphrase,
    hash_algo: Option<HashAlgorithm>,
) -> Result<wecanencrypt::DetachedSignOutput> {
    wecanencrypt::sign_bytes_detached_with_hash(
        key_data,
        data,
        checked_passphrase(passphrase)?,
        hash_algo,
    )
    .map_err(|e| Error::Sign(format!("sign_bytes_detached_with_hash: {e}")))
}

/// Sign `data` with a software secret key, producing a cleartext-signed
/// (`-----BEGIN PGP SIGNED MESSAGE-----`) message with the original text
/// embedded.
///
/// Input must be UTF-8. One optional leading UTF-8 BOM is removed.
/// Use [`sign_detached`] to sign arbitrary bytes.
pub fn sign_cleartext_with_key(
    key_data: &[u8],
    data: &[u8],
    passphrase: &Passphrase,
) -> Result<Vec<u8>> {
    wecanencrypt::sign_bytes_cleartext(key_data, data, checked_passphrase(passphrase)?)
        .map_err(|e| Error::Sign(format!("sign_bytes_cleartext: {e}")))
}

/// Convert an ASCII-armored detached signature (`-----BEGIN PGP
/// SIGNATURE-----` … `-----END PGP SIGNATURE-----`) to its binary
/// representation by round-tripping through `pgp::DetachedSignature`.
///
/// Used by callers that want a `.sig` (binary) output but have an armored
/// signature in hand because the underlying signer (software or card)
/// only emits armored output.
pub fn dearmor_detached_signature(armored: &[u8]) -> Result<Vec<u8>> {
    use pgp::composed::{Deserializable, DetachedSignature};
    use pgp::ser::Serialize;
    use std::io::Cursor;

    let (sig, _headers) = DetachedSignature::from_armor_single(Cursor::new(armored))
        .map_err(|e| Error::Sign(format!("dearmor: failed to parse armored signature: {e}")))?;
    let mut out = Vec::with_capacity(armored.len());
    sig.to_writer(&mut out).map_err(|e| {
        Error::Sign(format!(
            "dearmor: failed to serialize binary signature: {e}"
        ))
    })?;
    Ok(out)
}

#[cfg(feature = "card")]
mod card_signing {
    use super::*;
    use crate::card::{check_card_key, find_cards_for_key, CardKeyMatch, KeySlot};

    /// Find a connected card that holds a signing-capable slot for this key.
    pub fn find_signing_card(key_data: &[u8]) -> Result<Option<CardKeyMatch>> {
        let matches = find_cards_for_key(key_data).map_err(|e| Error::Card(e.to_string()))?;

        for m in matches {
            let has_signing = m
                .matching_slots
                .iter()
                .any(|s| matches!(s.slot, KeySlot::Signature));
            if has_signing {
                return Ok(Some(m));
            }
        }
        Ok(None)
    }

    /// Sign `data` with a connected OpenPGP card, producing an armored
    /// detached signature. The card must hold a signing-capable subkey
    /// matching `key_data`. Pass `ident` to bind to a specific card when
    /// multiple cards are connected.
    pub fn sign_detached_on_card(
        key_data: &[u8],
        data: &[u8],
        pin: &Pin,
        ident: Option<&str>,
    ) -> Result<String> {
        check_card_key(key_data)?;
        wecanencrypt::card::sign_bytes_detached_on_card(data, key_data, pin.as_slice(), ident)
            .map_err(|e| Error::Card(format!("sign_bytes_detached_on_card: {e}")))
    }

    /// Sign `text` with a connected OpenPGP card, producing a cleartext-
    /// signed (`-----BEGIN PGP SIGNED MESSAGE-----`) message.
    ///
    /// Counterpart to [`super::sign_cleartext_with_key`] for card-backed
    /// keys. The card produces the signature; the wrapping armored
    /// CleartextSignedMessage is built in software.
    pub fn sign_cleartext_on_card(
        key_data: &[u8],
        data: &[u8],
        pin: &Pin,
        ident: Option<&str>,
    ) -> Result<Vec<u8>> {
        check_card_key(key_data)?;
        wecanencrypt::card::sign_text_cleartext_on_card(data, key_data, pin.as_slice(), ident)
            .map_err(|e| Error::Card(format!("sign_text_cleartext_on_card: {e}")))
    }
}

#[cfg(feature = "card")]
pub use card_signing::{find_signing_card, sign_cleartext_on_card, sign_detached_on_card};

/// Tell a caller which signing backend was used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignBackend {
    Card,
    Software,
}

/// Result of [`sign_detached_with_hash`]: signature plus the metadata a
/// PGP/MIME `multipart/signed` builder needs (`micalg` parameter, signer
/// backend annotation).
#[derive(Debug, Clone)]
pub struct DetachedSignResult {
    pub armored: String,
    pub backend: SignBackend,
    pub hash_algorithm: HashAlgorithm,
}

/// Extract the hash algorithm field from an armored detached signature.
///
/// Used to surface the actual hash a card-backed signing produced
/// (the card chooses its own digest).
fn hash_algorithm_of_armored_sig(armored: &[u8]) -> Result<HashAlgorithm> {
    use pgp::composed::{Deserializable, DetachedSignature};
    use std::io::Cursor;

    let (sig, _) = DetachedSignature::from_armor_single(Cursor::new(armored))
        .map_err(|e| Error::Sign(format!("could not re-parse own signature: {e}")))?;
    let cfg = sig.signature.config().ok_or_else(|| {
        Error::Sign("signature config missing — cannot determine hash algorithm".into())
    })?;
    Ok(cfg.hash_alg)
}

/// A request for a secret during [`sign_detached`].
#[derive(Debug, Clone)]
pub enum SecretRequest<'a> {
    /// Card PIN required. `card_ident` is the card identifier
    /// (`"MANUFACTURER:SERIAL"`).
    CardPin {
        card_ident: &'a str,
        key_info: &'a KeyInfo,
    },
    /// Key passphrase required.
    KeyPassphrase { key_info: &'a KeyInfo },
}

/// Secret returned by the `secret` closure in [`sign_detached`].
///
/// The variant must match the [`SecretRequest`] variant: a `CardPin`
/// request expects a [`Secret::Pin`], a `KeyPassphrase` request expects
/// a [`Secret::Passphrase`]. A mismatch returns [`Error::Sign`].
pub enum Secret {
    Pin(Pin),
    Passphrase(Passphrase),
}

impl Secret {
    #[cfg(feature = "card")]
    fn into_pin(self) -> Result<Pin> {
        match self {
            Secret::Pin(p) => Ok(p),
            Secret::Passphrase(_) => Err(Error::Sign(
                "closure returned a passphrase, but a card PIN was requested".into(),
            )),
        }
    }
    fn into_passphrase(self) -> Result<Passphrase> {
        match self {
            Secret::Passphrase(p) => Ok(p),
            Secret::Pin(_) => Err(Error::Sign(
                "closure returned a PIN, but a key passphrase was requested".into(),
            )),
        }
    }
}

#[cfg(feature = "card")]
fn try_card<T>(
    key_data: &[u8],
    key_info: &KeyInfo,
    secret: &mut impl FnMut(SecretRequest<'_>) -> Result<Secret>,
    sign: impl FnOnce(&Pin, &str) -> Result<T>,
) -> Option<Result<T>> {
    let card = match find_signing_card(key_data) {
        Ok(matched) => matched?,
        Err(e) => {
            log::info!(
                "could not enumerate smartcards ({e}); skipping card path, using software key"
            );
            return None;
        }
    };
    let card_ident = &card.card.ident;
    Some(
        secret(SecretRequest::CardPin {
            card_ident,
            key_info,
        })
        .and_then(Secret::into_pin)
        .and_then(|pin| sign(&pin, card_ident)),
    )
}

enum SignatureFormat {
    Detached,
    Cleartext,
}

fn sign_with_fallback<C, T>(
    key_info: &KeyInfo,
    format: SignatureFormat,
    card_attempt: Option<Result<C>>,
    mut secret: impl FnMut(SecretRequest<'_>) -> Result<Secret>,
    card_success: impl FnOnce(C) -> Result<T>,
    software: impl FnOnce(&Passphrase) -> Result<T>,
) -> Result<T> {
    let operation = match format {
        SignatureFormat::Detached => "card signing",
        SignatureFormat::Cleartext => "card cleartext signing",
    };
    let card_err = match card_attempt {
        // A successful card signature must never prompt for a passphrase,
        // even if decoding its metadata fails.
        Some(Ok(signed)) => return card_success(signed),
        Some(Err(e)) => {
            log::info!("{operation} failed ({e}), falling back to software key");
            Some(e)
        }
        None => None,
    };

    if !key_info.is_secret {
        let fp = &key_info.fingerprint;
        let msg = match (card_err, format) {
            (Some(e), _) => format!("no software secret key available for {fp} (card path failed: {e})"),
            (None, SignatureFormat::Detached) => format!("no secret key available for {fp}"),
            #[cfg(feature = "card")]
            (None, SignatureFormat::Cleartext) => format!(
                "inline (cleartext) signing requires a software secret key for {fp} and no matching card was found"
            ),
            #[cfg(not(feature = "card"))]
            (None, SignatureFormat::Cleartext) => format!(
                "inline (cleartext) signing requires a software secret key for {fp}; \
                 card-only keys are not supported (build without `card` feature) \
                 — use detached signing instead"
            ),
        };
        return Err(Error::Sign(msg));
    }

    let pass = secret(SecretRequest::KeyPassphrase { key_info })?.into_passphrase()?;
    software(&pass).map_err(|sw_err| match card_err {
        Some(c) => Error::Sign(format!(
            "{operation} failed: {c}; software fallback failed: {sw_err}"
        )),
        None => sw_err,
    })
}

/// Sign `data`, trying a connected card first and falling back to the
/// software key.
///
/// The caller supplies a closure that is invoked whenever libtumpa needs a
/// secret. For card signing, return the PIN bytes; for software signing,
/// return the passphrase string. No pinentry or terminal prompting happens
/// inside libtumpa — the closure is where the caller's UI lives.
///
/// Returns the armored detached signature plus the backend that produced it.
///
/// # Fallback semantics
///
/// If a card matching the key is found but card signing fails (wrong PIN,
/// locked slot, card removed mid-flow, I/O error, caller closure returned
/// an error for `CardPin`), the function falls back to the software key
/// when one is available. The card-side error is logged at `info` level
/// and included in the final `Error::Sign` message if software signing
/// also fails or the key has no secret material.
///
/// If the key is public-only **and** there is no connected card,
/// [`Error::Sign`] is returned.
pub fn sign_detached<F>(
    key_data: &[u8],
    key_info: &KeyInfo,
    data: &[u8],
    mut secret: F,
) -> Result<(String, SignBackend)>
where
    F: FnMut(SecretRequest<'_>) -> Result<Secret>,
{
    store::ensure_key_usable_for_signing(key_info)?;
    let card_attempt = detached::card_attempt(key_data, key_info, data, &mut secret);
    detached::sign_detached_inner(key_data, key_info, data, card_attempt, secret)
}

/// Like [`sign_detached`] but accepts a `hash_preference` and reports the
/// hash algorithm that was actually used.
///
/// **Card path** ignores `hash_preference`: smartcards pick the digest
/// from their slot's algorithm capabilities and we don't override. We
/// still round-trip through the resulting signature packet to surface the
/// actual hash via [`DetachedSignResult::hash_algorithm`] so PGP/MIME
/// callers can fill `micalg` correctly.
///
/// **Software path** honors `hash_preference` if `Some`; if `None`, the
/// hash is auto-selected from the signing key's public params.
pub fn sign_detached_with_hash<F>(
    key_data: &[u8],
    key_info: &KeyInfo,
    data: &[u8],
    hash_preference: Option<HashAlgorithm>,
    mut secret: F,
) -> Result<DetachedSignResult>
where
    F: FnMut(SecretRequest<'_>) -> Result<Secret>,
{
    store::ensure_key_usable_for_signing(key_info)?;
    let card_attempt = detached::card_attempt(key_data, key_info, data, &mut secret);
    detached::sign_detached_inner_with_hash(
        key_data,
        key_info,
        data,
        hash_preference,
        card_attempt,
        secret,
    )
}

/// Sign `data` as a cleartext-signed message, trying a connected card
/// first and falling back to the software key.
///
/// Mirrors [`sign_detached`]: the caller's closure is invoked once for
/// [`SecretRequest::CardPin`] when a matching card is connected, and once
/// for [`SecretRequest::KeyPassphrase`] when falling back to a software
/// key. If the key has no software secret material **and** no matching
/// card, returns [`Error::Sign`].
///
/// Returns the cleartext-signed message bytes plus the backend that
/// produced the signature.
pub fn sign_cleartext<F>(
    key_data: &[u8],
    key_info: &KeyInfo,
    data: &[u8],
    mut secret: F,
) -> Result<(Vec<u8>, SignBackend)>
where
    F: FnMut(SecretRequest<'_>) -> Result<Secret>,
{
    store::ensure_key_usable_for_signing(key_info)?;
    #[cfg(feature = "card")]
    let card_attempt = try_card(key_data, key_info, &mut secret, |pin, ident| {
        sign_cleartext_on_card(key_data, data, pin, Some(ident))
    });
    #[cfg(not(feature = "card"))]
    let card_attempt = None;

    sign_with_fallback(
        key_info,
        SignatureFormat::Cleartext,
        card_attempt,
        &mut secret,
        |signed| Ok((signed, SignBackend::Card)),
        |pass| {
            Ok((
                sign_cleartext_with_key(key_data, data, pass)?,
                SignBackend::Software,
            ))
        },
    )
}

// Keep the existing injected-card entry points available to card callers.
#[cfg(feature = "card")]
#[doc(hidden)]
pub use detached::{sign_detached_inner, sign_detached_inner_with_hash};

mod detached {
    use super::*;

    pub(super) fn card_attempt(
        key_data: &[u8],
        key_info: &KeyInfo,
        data: &[u8],
        secret: &mut impl FnMut(SecretRequest<'_>) -> Result<Secret>,
    ) -> Option<Result<String>> {
        #[cfg(feature = "card")]
        {
            try_card(key_data, key_info, secret, |pin, ident| {
                sign_detached_on_card(key_data, data, pin, Some(ident))
            })
        }
        #[cfg(not(feature = "card"))]
        {
            let _ = (key_data, key_info, data, secret);
            None
        }
    }

    /// Testable core of [`sign_detached`] that accepts injected card-path
    /// outcomes. Exists so CI (which has no hardware) can exercise the
    /// card→software fallback logic.
    ///
    /// `card_attempt`:
    /// - `None`: no card matched (software-only flow).
    /// - `Some(Ok(sig))`: card path succeeded, return `sig` with `Card` backend.
    /// - `Some(Err(e))`: card path failed, fall back to software.
    pub fn sign_detached_inner<F>(
        key_data: &[u8],
        key_info: &KeyInfo,
        data: &[u8],
        card_attempt: Option<Result<String>>,
        secret: F,
    ) -> Result<(String, SignBackend)>
    where
        F: FnMut(SecretRequest<'_>) -> Result<Secret>,
    {
        sign_with_fallback(
            key_info,
            SignatureFormat::Detached,
            card_attempt,
            secret,
            |sig| Ok((sig, SignBackend::Card)),
            |pass| {
                Ok((
                    sign_detached_with_key(key_data, data, pass)?,
                    SignBackend::Software,
                ))
            },
        )
    }

    /// Hash-aware variant of [`sign_detached_inner`]. Card path returns
    /// whatever hash the card chose (parsed back out of the signature
    /// packet); software path honors `hash_preference`.
    pub fn sign_detached_inner_with_hash<F>(
        key_data: &[u8],
        key_info: &KeyInfo,
        data: &[u8],
        hash_preference: Option<HashAlgorithm>,
        card_attempt: Option<Result<String>>,
        secret: F,
    ) -> Result<DetachedSignResult>
    where
        F: FnMut(SecretRequest<'_>) -> Result<Secret>,
    {
        sign_with_fallback(
            key_info,
            SignatureFormat::Detached,
            card_attempt,
            secret,
            |sig| {
                if hash_preference.is_some() {
                    log::info!("hash preference ignored on card-backed sign; the card chose its own digest");
                }
                Ok(DetachedSignResult {
                    hash_algorithm: hash_algorithm_of_armored_sig(sig.as_bytes())?,
                    armored: sig,
                    backend: SignBackend::Card,
                })
            },
            |pass| {
                let out = sign_detached_with_key_and_hash(key_data, data, pass, hash_preference)?;
                Ok(DetachedSignResult {
                    armored: out.armored,
                    backend: SignBackend::Software,
                    hash_algorithm: out.hash_algorithm,
                })
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{alice_key, key_with_expired_subkeys, pw};
    use wecanencrypt::{parse_key_bytes, revoke_key};

    fn signing_key() -> (crate::GeneratedKey, KeyInfo) {
        let key = alice_key("pw");
        let info = parse_key_bytes(&key.secret_key, true).unwrap();
        (key, info)
    }

    #[test]
    fn sign_and_verify_software() {
        let key = alice_key("pw");
        let sig = sign_detached_with_key(&key.secret_key, b"hello", &pw("pw")).unwrap();
        assert!(sig.contains("BEGIN PGP SIGNATURE"));

        let info = parse_key_bytes(&key.secret_key, true).unwrap();
        assert!(info.is_secret);

        let verified = wecanencrypt::verify_bytes_detached(
            key.public_key.as_bytes(),
            b"hello",
            sig.as_bytes(),
        )
        .unwrap();
        assert!(verified);
    }

    #[test]
    fn sign_detached_uses_software_backend_without_card() {
        let (key, info) = signing_key();

        let (sig, backend) = sign_detached(&key.secret_key, &info, b"hello", |req| match req {
            SecretRequest::KeyPassphrase { .. } => Ok(Secret::Passphrase(pw("pw"))),
            SecretRequest::CardPin { .. } => panic!("no card, should not request PIN"),
        })
        .unwrap();
        assert!(sig.contains("BEGIN PGP SIGNATURE"));
        assert_eq!(backend, SignBackend::Software);
    }

    #[test]
    fn sign_detached_rejects_revoked_key() {
        let key = alice_key("pw");
        let revoked = revoke_key(&key.secret_key, "pw").unwrap();
        let info = parse_key_bytes(&revoked, true).unwrap();

        let err = sign_detached(&revoked, &info, b"hello", |_| {
            Ok(Secret::Passphrase(pw("pw")))
        })
        .unwrap_err();
        assert!(matches!(err, Error::UnusableKey { .. }));
    }

    #[test]
    fn sign_detached_rejects_expired_key() {
        let key = key_with_expired_subkeys("pw", true);
        let info = parse_key_bytes(&key.secret_key, true).unwrap();

        let err = sign_detached(&key.secret_key, &info, b"hello", |_| {
            Ok(Secret::Passphrase(pw("pw")))
        })
        .unwrap_err();
        assert!(matches!(err, Error::UnusableKey { .. }));
    }

    #[cfg(feature = "card")]
    #[test]
    fn card_failure_falls_back_to_software() {
        let (key, info) = signing_key();

        let card_attempt = Some(Err::<String, _>(Error::Card("wrong PIN".into())));
        let (sig, backend) = sign_detached_inner(
            &key.secret_key,
            &info,
            b"hello",
            card_attempt,
            |req| match req {
                SecretRequest::KeyPassphrase { .. } => Ok(Secret::Passphrase(pw("pw"))),
                SecretRequest::CardPin { .. } => {
                    panic!("card_attempt already consumed; should not be re-requested")
                }
            },
        )
        .unwrap();
        assert!(sig.contains("BEGIN PGP SIGNATURE"));
        assert_eq!(backend, SignBackend::Software);
    }

    #[cfg(feature = "card")]
    #[test]
    fn card_failure_and_software_failure_report_both() {
        let (key, info) = signing_key();

        let card_attempt = Some(Err::<String, _>(Error::Card("wrong PIN".into())));
        let err = sign_detached_inner(&key.secret_key, &info, b"hello", card_attempt, |_| {
            Ok(Secret::Passphrase(pw("bad-passphrase")))
        })
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("card signing failed"));
        assert!(msg.contains("software fallback failed"));
    }

    #[cfg(feature = "card")]
    #[test]
    fn card_failure_no_secret_reports_card_error() {
        let alice = alice_key("pw");
        let info = parse_key_bytes(alice.public_key.as_bytes(), true).unwrap();
        assert!(!info.is_secret);

        let card_attempt = Some(Err::<String, _>(Error::Card("wrong PIN".into())));
        let err = sign_detached_inner(
            alice.public_key.as_bytes(),
            &info,
            b"hello",
            card_attempt,
            |_| panic!("should not request any secret when key is public-only"),
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("no software secret key available"));
        assert!(msg.contains("card path failed"));
    }

    /// PCSC unavailable (pcscd not running, no reader) must degrade to
    /// the software path, not hard-fail the sign. Regression guard for
    /// the tumpa-cli CI failure where `Failed to create a pcsc smartcard
    /// context` bubbled all the way out of tclig.
    #[cfg(feature = "card")]
    #[test]
    fn pcsc_error_falls_back_to_software() {
        let (key, info) = signing_key();

        // Simulate the shape of the CI error: card_attempt is `None`
        // because the outer `sign_detached` converted the PCSC error
        // into "no card" via the new match arm. The software path
        // must still succeed with a good passphrase.
        let (sig, backend) =
            sign_detached_inner(&key.secret_key, &info, b"hello", None, |req| match req {
                SecretRequest::KeyPassphrase { .. } => Ok(Secret::Passphrase(pw("pw"))),
                SecretRequest::CardPin { .. } => {
                    panic!("card path should be skipped when PCSC is unavailable")
                }
            })
            .unwrap();
        assert!(sig.contains("BEGIN PGP SIGNATURE"));
        assert_eq!(backend, SignBackend::Software);
    }

    #[test]
    fn cleartext_sign_and_verify_software() {
        let (key, info) = signing_key();

        let (signed, backend) =
            sign_cleartext(&key.secret_key, &info, b"hello\n", |req| match req {
                SecretRequest::KeyPassphrase { .. } => Ok(Secret::Passphrase(pw("pw"))),
                SecretRequest::CardPin { .. } => {
                    // No card connected on CI, so the closure is only
                    // invoked for KeyPassphrase. Defensive panic guards
                    // against a regression in the no-card path.
                    panic!("cleartext path must not request a PIN when no card is present")
                }
            })
            .unwrap();
        assert_eq!(backend, SignBackend::Software);

        let signed_str = std::str::from_utf8(&signed).unwrap();
        assert!(signed_str.contains("-----BEGIN PGP SIGNED MESSAGE-----"));
        assert!(signed_str.contains("hello"));
        assert!(signed_str.contains("-----BEGIN PGP SIGNATURE-----"));

        let verified = wecanencrypt::verify_bytes(key.public_key.as_bytes(), &signed).unwrap();
        assert!(verified);
    }

    #[test]
    fn cleartext_sign_rejects_public_only_key() {
        let key = alice_key("pw");
        let info = parse_key_bytes(key.public_key.as_bytes(), true).unwrap();
        assert!(!info.is_secret);

        let err = sign_cleartext(key.public_key.as_bytes(), &info, b"hello", |_| {
            panic!("should reject before requesting any secret")
        })
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("inline (cleartext) signing requires a software secret key"));
    }

    #[test]
    fn dearmor_roundtrips_to_verifiable_binary() {
        let key = alice_key("pw");
        let armored = sign_detached_with_key(&key.secret_key, b"hello", &pw("pw")).unwrap();

        let binary = dearmor_detached_signature(armored.as_bytes()).unwrap();
        // Sanity: binary form is shorter than ASCII armor.
        assert!(binary.len() < armored.len());
        // First byte must be a packet header tag (high bit set per OpenPGP).
        assert!(
            !binary.is_empty() && (binary[0] & 0x80) != 0,
            "got first byte: {:#x}",
            binary[0]
        );

        // Verify the binary form is still a valid detached signature.
        let valid =
            wecanencrypt::verify_bytes_detached(key.public_key.as_bytes(), b"hello", &binary)
                .unwrap();
        assert!(valid);
    }

    #[test]
    fn dearmor_rejects_garbage() {
        let err = dearmor_detached_signature(b"not an armored signature").unwrap_err();
        assert!(err.to_string().contains("dearmor"));
    }

    #[test]
    fn parse_digest_algo_accepts_canonical_names() {
        assert_eq!(parse_digest_algo("SHA256").unwrap(), HashAlgorithm::Sha256);
        assert_eq!(parse_digest_algo("sha256").unwrap(), HashAlgorithm::Sha256);
        assert_eq!(parse_digest_algo("SHA-256").unwrap(), HashAlgorithm::Sha256);
        assert_eq!(
            parse_digest_algo("sha2-256").unwrap(),
            HashAlgorithm::Sha256
        );
        assert_eq!(parse_digest_algo("SHA384").unwrap(), HashAlgorithm::Sha384);
        assert_eq!(parse_digest_algo("SHA512").unwrap(), HashAlgorithm::Sha512);
        assert_eq!(
            parse_digest_algo("SHA3-256").unwrap(),
            HashAlgorithm::Sha3_256
        );
        assert_eq!(
            parse_digest_algo("sha3_512").unwrap(),
            HashAlgorithm::Sha3_512
        );
    }

    #[test]
    fn parse_digest_algo_rejects_weak_and_unknown() {
        // Explicit reject of weak algos: GnuPG accepts them; we do not.
        for weak in ["SHA1", "MD5", "RIPEMD160", "RIPEMD-160"] {
            let err = parse_digest_algo(weak).unwrap_err();
            assert!(
                err.to_string().contains("unsupported"),
                "should reject {weak}: got {err}"
            );
        }
        // Garbage.
        assert!(parse_digest_algo("blake3").is_err());
        assert!(parse_digest_algo("").is_err());
    }

    #[test]
    fn sign_detached_with_hash_default_software() {
        let (key, info) = signing_key();

        let result =
            sign_detached_with_hash(&key.secret_key, &info, b"hello", None, |req| match req {
                SecretRequest::KeyPassphrase { .. } => Ok(Secret::Passphrase(pw("pw"))),
                SecretRequest::CardPin { .. } => panic!("no card"),
            })
            .unwrap();

        assert_eq!(result.backend, SignBackend::Software);
        assert_eq!(result.hash_algorithm, HashAlgorithm::Sha256);
        assert!(result.armored.contains("BEGIN PGP SIGNATURE"));
    }

    #[test]
    fn sign_detached_with_hash_override_sha512() {
        let (key, info) = signing_key();

        let result = sign_detached_with_hash(
            &key.secret_key,
            &info,
            b"hello",
            Some(HashAlgorithm::Sha512),
            |req| match req {
                SecretRequest::KeyPassphrase { .. } => Ok(Secret::Passphrase(pw("pw"))),
                SecretRequest::CardPin { .. } => panic!("no card"),
            },
        )
        .unwrap();

        assert_eq!(result.backend, SignBackend::Software);
        assert_eq!(result.hash_algorithm, HashAlgorithm::Sha512);

        // Sanity: the signature must still verify.
        let ok = wecanencrypt::verify_bytes_detached(
            key.public_key.as_bytes(),
            b"hello",
            result.armored.as_bytes(),
        )
        .unwrap();
        assert!(ok);
    }

    /// Round-trip through the same hash-extraction helper used by the
    /// card path. Guards against a future change that breaks armored
    /// re-parsing.
    #[test]
    fn hash_algorithm_extraction_round_trip() {
        let key = alice_key("pw");
        let armored = sign_detached_with_key(&key.secret_key, b"x", &pw("pw")).unwrap();
        let alg = hash_algorithm_of_armored_sig(armored.as_bytes()).unwrap();
        assert_eq!(alg, HashAlgorithm::Sha256);
    }

    #[test]
    fn all_signing_formats_reject_empty_passphrases_and_pins() {
        let (key, info) = signing_key();
        for (secret, expected) in [
            (Secret::Passphrase(pw("")), "empty passphrase"),
            (Secret::Pin(Pin::new(vec![])), "PIN"),
        ] {
            let request = |_: SecretRequest<'_>| match &secret {
                Secret::Passphrase(p) => Ok(Secret::Passphrase(p.clone())),
                Secret::Pin(p) => Ok(Secret::Pin(p.clone())),
            };
            let data = &key.secret_key;
            for err in [
                sign_detached(data, &info, b"hello", request).unwrap_err(),
                sign_detached_with_hash(data, &info, b"hello", None, request).unwrap_err(),
                sign_cleartext(data, &info, b"hello", request).unwrap_err(),
            ] {
                assert!(matches!(err, Error::Sign(msg) if msg.contains(expected)));
            }
        }
    }

    #[cfg(feature = "card")]
    #[test]
    fn hash_preference_applies_only_to_software_fallback() {
        let (key, info) = signing_key();
        let data = &key.secret_key;
        let preference = Some(HashAlgorithm::Sha512);
        let sig = sign_detached_with_key(data, b"hello", &pw("pw")).unwrap();
        let on_card = |sig| {
            sign_detached_inner_with_hash(data, &info, b"hello", preference, Some(Ok(sig)), |_| {
                panic!("card success must not request a passphrase")
            })
        };
        let card = on_card(sig).unwrap();
        assert_eq!(card.backend, SignBackend::Card);
        assert_eq!(card.hash_algorithm, HashAlgorithm::Sha256);
        assert!(matches!(on_card("invalid".into()), Err(Error::Sign(_))));

        let fallback = sign_detached_inner_with_hash(
            data,
            &info,
            b"hello",
            preference,
            Some(Err(Error::CardNotConnected)),
            |_| Ok(Secret::Passphrase(pw("pw"))),
        )
        .unwrap();
        assert_eq!(fallback.backend, SignBackend::Software);
        assert_eq!(fallback.hash_algorithm, HashAlgorithm::Sha512);
    }
}
