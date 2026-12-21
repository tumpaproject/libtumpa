//! Decryption with optional card-first dispatch.
//!
//! Ported from `tumpa-cli/src/gpg/decrypt.rs` with prompting stripped.

use wecanencrypt::{DecryptVerifySignature, KeyInfo, KeyStore};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::revocation::signer_is_revoked;
use crate::store;
use crate::Passphrase;

/// Visible recipient key IDs (V4) or fingerprints (V6).
pub fn recipients_of(ciphertext: &[u8]) -> Result<Vec<String>> {
    wecanencrypt::bytes_encrypted_for(ciphertext)
        .map_err(|e| Error::Decrypt(format!("bytes_encrypted_for: {e}")))
}

/// Find a software secret key in the store that can decrypt this ciphertext.
/// Returns `None` if no matching secret key is present.
pub fn find_software_decryption_key(
    store: &KeyStore,
    ciphertext: &[u8],
) -> Result<Option<(Vec<u8>, KeyInfo)>> {
    for recipient in recipients_of(ciphertext)? {
        match store::resolve_recipient(store, &recipient) {
            Ok((data, info)) if info.is_secret => return Ok(Some((data, info))),
            Ok(_) | Err(Error::KeyNotFound(_)) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// Decrypt `ciphertext` with a software secret key.
pub fn decrypt_with_key(
    key_data: &[u8],
    ciphertext: &[u8],
    passphrase: &Passphrase,
) -> Result<Zeroizing<Vec<u8>>> {
    let plaintext = wecanencrypt::decrypt_bytes(key_data, ciphertext, passphrase.as_str())
        .map_err(|e| Error::Decrypt(format!("decrypt_bytes: {e}")))?;
    Ok(Zeroizing::new(plaintext))
}

/// Outcome of [`decrypt_and_verify_with_key`].
///
/// Distinct from [`crate::verify::VerifyOutcome`] in two ways: the
/// `Unsigned` variant is needed for the encrypt-only case, and `Good`
/// surfaces both the signer's [`KeyInfo`] and the specific subkey
/// fingerprint that produced the signature, so the caller can render
/// "signed by Alice (subkey 0xABCD…)" without re-querying the store.
#[derive(Debug, Clone)]
pub enum DecryptVerifyOutcome {
    /// Ciphertext was encrypt-only; no signature to check.
    Unsigned,
    /// Ciphertext was sign-then-encrypted, the non-revoked signer was found in
    /// the keystore, and the inner signature verified.
    Good {
        key_info: KeyInfo,
        /// Verifier fingerprint pulled from the signature; may be the
        /// fingerprint of the primary key or of a signing subkey.
        verifier_fingerprint: String,
    },
    /// Ciphertext was sign-then-encrypted and the signer key was in the
    /// keystore, but the inner signature failed to verify or the signer was
    /// revoked.
    Bad { key_info: KeyInfo },
    /// Ciphertext was sign-then-encrypted, but no signer is present in
    /// the keystore.
    UnknownKey {
        /// Issuer ids extracted from the inner signature, uppercase hex
        /// (40- or 64-character fingerprints and/or 16-character key IDs).
        issuer_ids: Vec<String>,
    },
}

/// Decrypt-and-verify result from [`decrypt_and_verify_with_key`].
pub struct DecryptVerifyResult {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub outcome: DecryptVerifyOutcome,
}

// Hand-written Debug to redact plaintext — `Zeroizing<Vec<u8>>` happily
// hex-dumps the cleartext into logs otherwise, defeating its whole point.
impl std::fmt::Debug for DecryptVerifyResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptVerifyResult")
            .field(
                "plaintext",
                &format!("<{} bytes redacted>", self.plaintext.len()),
            )
            .field("outcome", &self.outcome)
            .finish()
    }
}

/// Map a lower-level cryptographic signature result to libtumpa's trusted
/// decrypt-and-verify outcome.
///
/// The lower API intentionally leaves signer revocation policy to its caller.
/// Centralizing that policy here keeps the software and card-backed decryption
/// paths from returning different trust decisions for the same signer.
fn classify_decrypt_verify_signature(
    signature: DecryptVerifySignature,
    resolved_signer: Option<KeyInfo>,
) -> DecryptVerifyOutcome {
    match signature {
        DecryptVerifySignature::Unsigned => DecryptVerifyOutcome::Unsigned,
        DecryptVerifySignature::Good {
            mut verifier_fingerprint,
        } => {
            // Normalize the lower API's identifier at this public boundary.
            verifier_fingerprint.make_ascii_uppercase();
            match resolved_signer {
                Some(key_info)
                    if signer_is_revoked(
                        &key_info,
                        std::slice::from_ref(&verifier_fingerprint),
                    ) =>
                {
                    DecryptVerifyOutcome::Bad { key_info }
                }
                Some(key_info) => DecryptVerifyOutcome::Good {
                    key_info,
                    verifier_fingerprint,
                },
                // A cryptographic Good should have invoked the resolver, but
                // preserve the existing safe fallback if no metadata exists.
                None => DecryptVerifyOutcome::UnknownKey {
                    issuer_ids: vec![verifier_fingerprint],
                },
            }
        }
        DecryptVerifySignature::Bad => match resolved_signer {
            Some(key_info) => DecryptVerifyOutcome::Bad { key_info },
            None => DecryptVerifyOutcome::UnknownKey {
                issuer_ids: Vec::new(),
            },
        },
        DecryptVerifySignature::UnknownKey { mut issuer_ids } => {
            for id in &mut issuer_ids {
                id.make_ascii_uppercase();
            }
            DecryptVerifyOutcome::UnknownKey { issuer_ids }
        }
    }
}

/// Decrypt `ciphertext` with a software secret key, and if the inner
/// payload was sign-then-encrypted, look up the signer in `store` and
/// verify the inner signature.
///
/// This is the primitive a Mail extension uses for the common
/// "signed and encrypted" PGP/MIME message: one call returns plaintext
/// plus a typed signature outcome that maps cleanly to the lock /
/// checkmark UI in the mail client.
pub fn decrypt_and_verify_with_key(
    store: &KeyStore,
    key_data: &[u8],
    ciphertext: &[u8],
    passphrase: &Passphrase,
) -> Result<DecryptVerifyResult> {
    // Capture the resolved (cert_bytes, key_info) for whichever issuer
    // matched, so that on Good/Bad we can return the KeyInfo without
    // re-resolving. The closure runs synchronously inside the wecanencrypt
    // call, so a `RefCell`-style indirection isn't needed; we capture
    // into a mutable local via `&mut` over the closure.
    let mut resolved_signer: Option<KeyInfo> = None;

    let result =
        wecanencrypt::decrypt_and_verify(key_data, ciphertext, passphrase.as_str(), |issuer_ids| {
            match store::resolve_from_issuer_ids(store, issuer_ids) {
                Ok(Some((cert_bytes, key_info))) => {
                    resolved_signer = Some(key_info);
                    Some(cert_bytes)
                }
                Ok(None) => None,
                Err(e) => {
                    // Keystore failure (DB/IO) on signer lookup. Log so
                    // it isn't silently flattened into UnknownKey; we
                    // still hand back the decrypted plaintext.
                    log::warn!("signer lookup failed for {issuer_ids:?}: {e}");
                    None
                }
            }
        })
        .map_err(|e| Error::Decrypt(format!("decrypt_and_verify: {e}")))?;

    let outcome = classify_decrypt_verify_signature(result.signature, resolved_signer);

    Ok(DecryptVerifyResult {
        plaintext: Zeroizing::new(result.plaintext),
        outcome,
    })
}

#[cfg(feature = "card")]
mod card_decryption {
    use super::*;
    use crate::Pin;
    use wecanencrypt::card::{get_card_details, list_all_cards, CardSummary};

    /// Describes a card that can decrypt a particular ciphertext.
    pub struct DecryptionCard {
        pub card: CardSummary,
        pub encryption_fingerprint: String,
        pub key_data: Vec<u8>,
        pub key_info: KeyInfo,
    }

    /// Search connected cards for one whose encryption slot matches this
    /// ciphertext's recipients and whose secret key material is in `store`.
    pub fn find_decryption_card(
        store: &KeyStore,
        ciphertext: &[u8],
    ) -> Result<Option<DecryptionCard>> {
        // Avoid opening a reader for software-only recipients. V6 PKESKs
        // identify the encryption subkey by its complete fingerprint.
        let mut recipients = Vec::new();
        for id in recipients_of(ciphertext)? {
            match store::resolve_recipient(store, &id) {
                Ok((_, info)) if crate::card::ensure_card_supported(&info).is_ok() => {
                    recipients.push(id);
                }
                Ok(_) | Err(Error::KeyNotFound(_)) => continue,
                Err(e) => return Err(e),
            }
        }
        if recipients.is_empty() {
            return Ok(None);
        }
        let cards = list_all_cards().map_err(|e| Error::Card(e.to_string()))?;

        for card in cards {
            let info = match get_card_details(Some(&card.ident)) {
                Ok(i) => i,
                Err(_) => continue,
            };

            let Some(enc_fp) = info.encryption_fingerprint.clone() else {
                continue;
            };
            let enc_fp_upper = enc_fp.to_uppercase();
            let matches = recipients
                .iter()
                .any(|id| id == &enc_fp_upper || (id.len() == 16 && enc_fp_upper.ends_with(id)));
            if !matches {
                continue;
            }

            if let Ok(Some(key_data)) = store.find_by_subkey_fingerprint(&enc_fp_upper) {
                let key_info = wecanencrypt::parse_key_bytes(&key_data, false)?;
                if crate::card::ensure_card_supported(&key_info).is_err() {
                    continue;
                }
                return Ok(Some(DecryptionCard {
                    card,
                    encryption_fingerprint: enc_fp_upper,
                    key_data,
                    key_info,
                }));
            }
        }

        Ok(None)
    }

    /// Decrypt `ciphertext` on a connected card. Pass `ident` to bind to a
    /// specific card when multiple cards are connected.
    pub fn decrypt_on_card(
        key_data: &[u8],
        ciphertext: &[u8],
        pin: &Pin,
        ident: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        crate::card::check_card_key(key_data)?;
        let plaintext =
            wecanencrypt::card::decrypt_bytes_on_card(ciphertext, key_data, pin.as_slice(), ident)
                .map_err(|e| Error::Card(format!("decrypt_bytes_on_card: {e}")))?;
        Ok(Zeroizing::new(plaintext))
    }

    /// Decrypt `ciphertext` on a connected card and, if the inner payload was
    /// sign-then-encrypted, look up the signer in `store` and verify the
    /// inner signature.
    ///
    /// Card-backed counterpart to [`super::decrypt_and_verify_with_key`]. The
    /// session key is decrypted on the card; everything else (compression,
    /// inner signature classification, signer resolution) runs in software.
    /// The returned [`super::DecryptVerifyResult`] is shape-compatible with the
    /// software path so callers can share rendering / status code.
    pub fn decrypt_and_verify_on_card(
        store: &KeyStore,
        key_data: &[u8],
        ciphertext: &[u8],
        pin: &Pin,
        ident: Option<&str>,
    ) -> Result<super::DecryptVerifyResult> {
        crate::card::check_card_key(key_data)?;
        let mut resolved_signer: Option<KeyInfo> = None;

        let result = wecanencrypt::card::decrypt_and_verify_on_card(
            ciphertext,
            key_data,
            pin.as_slice(),
            ident,
            |issuer_ids| match super::store::resolve_from_issuer_ids(store, issuer_ids) {
                Ok(Some((cert_bytes, key_info))) => {
                    resolved_signer = Some(key_info);
                    Some(cert_bytes)
                }
                Ok(None) => None,
                Err(e) => {
                    // Keystore failure on signer lookup. Mirror the
                    // software path: log and continue rather than
                    // silently downgrading to UnknownKey.
                    log::warn!("signer lookup failed for {issuer_ids:?}: {e}");
                    None
                }
            },
        )
        .map_err(|e| Error::Card(format!("decrypt_and_verify_on_card: {e}")))?;

        // Share the same signer-revocation boundary as software decryption.
        let outcome = super::classify_decrypt_verify_signature(result.signature, resolved_signer);

        Ok(super::DecryptVerifyResult {
            plaintext: Zeroizing::new(result.plaintext),
            outcome,
        })
    }
}

#[cfg(feature = "card")]
pub use card_decryption::{
    decrypt_and_verify_on_card, decrypt_on_card, find_decryption_card, DecryptionCard,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::revocation::test_support::{parse_secret_key, revoke_subkey};
    use pgp::types::KeyDetails as _;
    use wecanencrypt::{create_key_simple, encrypt_bytes, sign_and_encrypt_to_multiple, KeyStore};

    fn pw(s: &str) -> Passphrase {
        Passphrase::new(s.to_string())
    }

    #[test]
    fn decrypt_and_verify_with_key_unsigned() {
        let alice = create_key_simple("pw", &["Alice <a@example.com>"]).unwrap();
        let store = KeyStore::open_in_memory().unwrap();
        store.import_key(&alice.secret_key).unwrap();

        let ct = encrypt_bytes(alice.public_key.as_bytes(), b"hello", true).unwrap();

        let result =
            decrypt_and_verify_with_key(&store, &alice.secret_key, &ct, &pw("pw")).unwrap();
        assert_eq!(result.plaintext.as_slice(), b"hello");
        assert!(matches!(result.outcome, DecryptVerifyOutcome::Unsigned));
    }

    #[test]
    fn decrypt_and_verify_with_key_good() {
        let alice = create_key_simple("alice-pw", &["Alice <a@example.com>"]).unwrap();
        let bob = create_key_simple("bob-pw", &["Bob <b@example.com>"]).unwrap();

        let store = KeyStore::open_in_memory().unwrap();
        store.import_key(&bob.secret_key).unwrap();
        // Alice's public key is what we'd have for incoming mail.
        store.import_key(alice.public_key.as_bytes()).unwrap();

        let ct = sign_and_encrypt_to_multiple(
            &alice.secret_key,
            "alice-pw",
            &[bob.public_key.as_bytes()],
            b"signed and sealed",
            true,
        )
        .unwrap();

        let result =
            decrypt_and_verify_with_key(&store, &bob.secret_key, &ct, &pw("bob-pw")).unwrap();
        assert_eq!(result.plaintext.as_slice(), b"signed and sealed");
        match result.outcome {
            DecryptVerifyOutcome::Good {
                key_info,
                verifier_fingerprint,
            } => {
                // KeyInfo must be Alice's, and the verifier fingerprint must
                // be a 40-char hex (subkey or primary).
                assert!(key_info
                    .user_ids
                    .iter()
                    .any(|u| u.value.contains("a@example.com")));
                assert_eq!(verifier_fingerprint.len(), 40);
            }
            other => panic!("expected Good, got {other:?}"),
        }
    }

    /// A signature made before primary-key revocation must not retain a
    /// trusted `Good` outcome after the revoked certificate is imported.
    #[test]
    fn decrypt_and_verify_with_key_rejects_revoked_signer() {
        let alice = create_key_simple("alice-pw", &["Alice <a@example.com>"]).unwrap();
        let bob = create_key_simple("bob-pw", &["Bob <b@example.com>"]).unwrap();
        let ciphertext = sign_and_encrypt_to_multiple(
            &alice.secret_key,
            "alice-pw",
            &[bob.public_key.as_bytes()],
            b"signed before revocation",
            true,
        )
        .unwrap();
        let revoked_alice = wecanencrypt::revoke_key(&alice.secret_key, "alice-pw").unwrap();

        let store = KeyStore::open_in_memory().unwrap();
        store.import_key(&bob.secret_key).unwrap();
        store.import_key(&revoked_alice).unwrap();

        let result =
            decrypt_and_verify_with_key(&store, &bob.secret_key, &ciphertext, &pw("bob-pw"))
                .unwrap();
        assert_eq!(result.plaintext.as_slice(), b"signed before revocation");
        match result.outcome {
            DecryptVerifyOutcome::Bad { key_info } => assert!(key_info.is_revoked),
            other => panic!("expected Bad for revoked signer, got {other:?}"),
        }
    }

    /// Decrypt-and-verify must reject a signature whose exact verifier subkey
    /// has a genuine self-issued revocation in the stored certificate.
    #[test]
    fn decrypt_and_verify_with_key_rejects_revoked_signing_subkey() {
        let alice = create_key_simple("alice-pw", &["Alice <a@example.com>"]).unwrap();
        let bob = create_key_simple("bob-pw", &["Bob <b@example.com>"]).unwrap();
        let ciphertext = sign_and_encrypt_to_multiple(
            &alice.secret_key,
            "alice-pw",
            &[bob.public_key.as_bytes()],
            b"signed before subkey revocation",
            true,
        )
        .unwrap();

        // Resolve and verify once with the live certificate to obtain the
        // exact verifier selected by the real sign-and-encrypt path.
        let live_store = KeyStore::open_in_memory().unwrap();
        live_store.import_key(&bob.secret_key).unwrap();
        live_store.import_key(alice.public_key.as_bytes()).unwrap();
        let live =
            decrypt_and_verify_with_key(&live_store, &bob.secret_key, &ciphertext, &pw("bob-pw"))
                .unwrap();
        let verifier_fingerprint = match live.outcome {
            DecryptVerifyOutcome::Good {
                verifier_fingerprint,
                ..
            } => verifier_fingerprint,
            other => panic!("expected Good before subkey revocation, got {other:?}"),
        };

        // Append a genuine revocation for that exact subkey, then import the
        // resulting certificate through the public keystore API.
        let secret_key = parse_secret_key(&alice.secret_key);
        let signing_index = secret_key
            .secret_subkeys
            .iter()
            .position(|subkey| {
                hex::encode_upper(subkey.key.fingerprint().as_bytes()) == verifier_fingerprint
            })
            .expect("signature verifier must identify a signing subkey");
        let revoked_alice = revoke_subkey(&secret_key, "alice-pw", signing_index);
        let revoked_store = KeyStore::open_in_memory().unwrap();
        revoked_store.import_key(&bob.secret_key).unwrap();
        revoked_store.import_key(&revoked_alice).unwrap();

        let result = decrypt_and_verify_with_key(
            &revoked_store,
            &bob.secret_key,
            &ciphertext,
            &pw("bob-pw"),
        )
        .unwrap();
        assert_eq!(
            result.plaintext.as_slice(),
            b"signed before subkey revocation"
        );
        match result.outcome {
            DecryptVerifyOutcome::Bad { key_info } => {
                assert!(!key_info.is_revoked);
                let verifier = key_info
                    .subkeys
                    .iter()
                    .find(|subkey| subkey.fingerprint == verifier_fingerprint)
                    .expect("revoked verifier subkey must remain in key metadata");
                assert!(verifier.is_revoked);
            }
            other => panic!("expected Bad for revoked verifier subkey, got {other:?}"),
        }
    }

    #[test]
    fn decrypt_and_verify_with_key_unknown_signer() {
        let alice = create_key_simple("alice-pw", &["Alice <a@example.com>"]).unwrap();
        let bob = create_key_simple("bob-pw", &["Bob <b@example.com>"]).unwrap();

        let store = KeyStore::open_in_memory().unwrap();
        store.import_key(&bob.secret_key).unwrap();
        // Alice's pubkey deliberately NOT imported.

        let ct = sign_and_encrypt_to_multiple(
            &alice.secret_key,
            "alice-pw",
            &[bob.public_key.as_bytes()],
            b"signed by alice",
            true,
        )
        .unwrap();

        let result =
            decrypt_and_verify_with_key(&store, &bob.secret_key, &ct, &pw("bob-pw")).unwrap();
        match result.outcome {
            DecryptVerifyOutcome::UnknownKey { issuer_ids } => {
                assert!(!issuer_ids.is_empty());
            }
            other => panic!("expected UnknownKey, got {other:?}"),
        }
    }

    #[test]
    fn decrypt_and_verify_with_key_wrong_passphrase() {
        let alice = create_key_simple("pw", &["Alice <a@example.com>"]).unwrap();
        let store = KeyStore::open_in_memory().unwrap();
        store.import_key(&alice.secret_key).unwrap();
        let ct = encrypt_bytes(alice.public_key.as_bytes(), b"hello", true).unwrap();

        let err =
            decrypt_and_verify_with_key(&store, &alice.secret_key, &ct, &pw("wrong")).unwrap_err();
        assert!(err.to_string().contains("decrypt"));
    }

    #[test]
    fn recipients_of_returns_key_ids() {
        let alice = create_key_simple("pw", &["Alice <alice@example.com>"]).unwrap();
        let ct = encrypt_bytes(alice.public_key.as_bytes(), b"hello", true).unwrap();
        let kids = recipients_of(&ct).unwrap();
        assert!(!kids.is_empty());
    }

    #[test]
    fn find_software_decryption_key_matches() {
        let alice = create_key_simple("pw", &["Alice <alice@example.com>"]).unwrap();
        let store = KeyStore::open_in_memory().unwrap();
        store.import_key(&alice.secret_key).unwrap();

        let ct = encrypt_bytes(alice.public_key.as_bytes(), b"hello", true).unwrap();
        let found = find_software_decryption_key(&store, &ct).unwrap();
        assert!(found.is_some());

        let (key_data, info) = found.unwrap();
        assert!(info.is_secret);
        let pw = Passphrase::new("pw".to_string());
        let pt = decrypt_with_key(&key_data, &ct, &pw).unwrap();
        assert_eq!(pt.as_slice(), b"hello");
    }

    #[test]
    fn find_software_decryption_key_missing() {
        let alice = create_key_simple("pw", &["Alice <alice@example.com>"]).unwrap();
        let store = KeyStore::open_in_memory().unwrap();
        // Key NOT imported.

        let ct = encrypt_bytes(alice.public_key.as_bytes(), b"hello", true).unwrap();
        assert!(find_software_decryption_key(&store, &ct).unwrap().is_none());
    }
}
