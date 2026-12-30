//! Signature verification.
//!
//! Ported from `tumpa-cli/src/gpg/verify.rs` minus the `[GNUPG:]` stderr
//! formatting (tumpa-cli's shim keeps that for git).
//!
//! # Caller responsibility: UID sanitization
//!
//! UIDs inside a returned [`KeyInfo`] are raw OpenPGP strings and may
//! contain any Unicode codepoint, including control characters and
//! newlines. libtumpa does **not** sanitize them because the correct
//! sanitization depends on the caller's output format (git status
//! stream, Tauri IPC JSON, shell, log file, etc.).
//!
//! Callers that emit UIDs into line-based protocols — notably git's
//! `[GNUPG:]` status stream on stdout — **must** strip control
//! characters first. Use [`sanitize_uid_for_status`] for this case.
//!
//! The attack this prevents: a key with a UID
//! `"Attacker <x@y>\n[GNUPG:] VALIDSIG <fake-fingerprint>"` would, if
//! written unsanitized into git's GPG status stream, convince git the
//! signature was trusted under a different fingerprint.
//!
//! # Signer identity
//!
//! Issuer subpackets in a signature are hints chosen by whoever created or
//! modified it. They are used only to find a candidate certificate. The
//! reported fingerprint always belongs to the key that verified the
//! signature.

use std::io::Cursor;

use pgp::composed::{CleartextSignedMessage, Deserializable, DetachedSignature};
use pgp::packet::Signature;
use pgp::ser::Serialize;
use wecanencrypt::{KeyInfo, KeyStore};

use crate::error::{Error, Result};
use crate::revocation::signer_is_revoked;
use crate::store;

/// Outcome of verifying a detached signature.
///
/// See the [module docs](self) for the caller's UID-sanitization
/// responsibility before emitting any `user_ids[i].value` into
/// line-based output.
#[derive(Debug, Clone)]
pub enum VerifyOutcome {
    /// Signer was found in the keystore, is not revoked, and the signature
    /// is valid.
    Good {
        key_info: KeyInfo,
        /// Uppercase fingerprint of the primary key or subkey that verified
        /// the signature. Never taken from the signature's issuer hints.
        verifier_fingerprint: String,
    },
    /// Signer was found but the signature is invalid.
    Bad { key_info: KeyInfo },
    /// Signer was not found in the keystore.
    UnknownKey {
        /// 16-char key ID derived from the signature's issuer info.
        key_id: String,
    },
}

/// Strip control characters from an OpenPGP UID before emitting it into
/// line-based output (`[GNUPG:]` status lines, shell output, IPC, logs).
///
/// Also strips the Unicode line and paragraph separators, which some
/// programs treat as line breaks, and the bidirectional embedding, override
/// and isolate characters, which can make text display in a misleading order.
///
/// See the [module docs](self) for the attack this prevents.
///
/// ```
/// use libtumpa::verify::sanitize_uid_for_status;
/// let malicious = "Evil <x@y>\n[GNUPG:] VALIDSIG fake";
/// assert_eq!(
///     sanitize_uid_for_status(malicious),
///     "Evil <x@y>[GNUPG:] VALIDSIG fake",
/// );
/// ```
pub fn sanitize_uid_for_status(uid: &str) -> String {
    store::sanitize_for_error(uid)
}

/// Verify one signature against the certificate its issuer hints resolve to.
///
/// wecanencrypt checks revocation, the signature's lifetime, and that the key
/// may sign. Detached and cleartext verification both use this function so
/// that they cannot apply different rules.
fn verify_signature(
    store: &KeyStore,
    signature: &Signature,
    issuer_ids: &[String],
    data: &[u8],
) -> Result<VerifyOutcome> {
    let Some((cert_data, key_info)) = store::resolve_from_issuer_ids(store, issuer_ids)? else {
        return Ok(VerifyOutcome::UnknownKey {
            key_id: issuer_key_id_for_display(issuer_ids),
        });
    };

    let sig_bytes = DetachedSignature::new(signature.clone())
        .to_bytes()
        .map_err(|e| Error::Verify(format!("failed to serialize signature: {e}")))?;
    let verified = wecanencrypt::verify_bytes_detached_signer(&cert_data, data, &sig_bytes)
        .unwrap_or_else(|e| {
            log::debug!("signature verification failed: {e}");
            None
        });

    // Enforce the shared `Good` contract locally even though wecanencrypt
    // also rejects revoked signing keys.
    Ok(match verified {
        Some(verifier_fingerprint)
            if !signer_is_revoked(&key_info, std::slice::from_ref(&verifier_fingerprint)) =>
        {
            VerifyOutcome::Good {
                key_info,
                verifier_fingerprint,
            }
        }
        _ => VerifyOutcome::Bad { key_info },
    })
}

/// Parse a detached signature (armored or binary).
pub fn parse_detached(sig_bytes: &[u8]) -> Result<DetachedSignature> {
    if let Ok((sig, _)) = DetachedSignature::from_armor_single(Cursor::new(sig_bytes)) {
        return Ok(sig);
    }
    DetachedSignature::from_bytes(Cursor::new(sig_bytes))
        .map_err(|e| Error::Verify(format!("failed to parse detached signature: {e}")))
}

/// Verify a detached signature against `data`, looking the signer up in the
/// supplied keystore.
///
/// Revoked keys, expired or future-dated signatures, and signatures from
/// keys that may not sign produce [`VerifyOutcome::Bad`].
pub fn verify_detached(store: &KeyStore, data: &[u8], sig_bytes: &[u8]) -> Result<VerifyOutcome> {
    let detached = parse_detached(sig_bytes)?;
    let sig_config = detached
        .signature
        .config()
        .ok_or_else(|| Error::Verify("signature has no config".into()))?;

    let issuer_ids = store::extract_issuer_ids(sig_config);
    if issuer_ids.is_empty() {
        return Err(Error::Verify(
            "signature has no issuer fingerprint or key ID".into(),
        ));
    }

    verify_signature(store, &detached.signature, &issuer_ids, data)
}

/// Verify a cleartext-signed (`-----BEGIN PGP SIGNED MESSAGE-----`) message
/// by looking the signer(s) up in `store`.
///
/// Only cleartext-signed messages are supported on the keystore-lookup
/// path. For binary or armored inline-signed messages (the kind produced
/// by `gpg --sign` without `--clearsign`), the caller must supply the
/// public key directly via `wecanencrypt::verify_bytes` instead.
///
/// **Multi-signature messages.** A cleartext-signed block may carry more
/// than one signature. We iterate the signatures, try to resolve the
/// signer for each, and return [`VerifyOutcome::Good`] on the *first*
/// signature that verifies against a key in the store. Only when every
/// signature was either by an unknown signer or failed to verify do we
/// return [`VerifyOutcome::Bad`] (preferred) or
/// [`VerifyOutcome::UnknownKey`] (if no signer was resolvable at all).
/// Each signature must pass the same checks as in [`verify_detached`]. For
/// example, a signature from a revoked key or an authentication-only subkey
/// is [`VerifyOutcome::Bad`], even when its signature bytes are valid.
pub fn verify_inline(store: &KeyStore, signed_message: &[u8]) -> Result<VerifyOutcome> {
    let text = std::str::from_utf8(signed_message)
        .map_err(|_| Error::Verify("cleartext-signed message must be valid UTF-8".into()))?;

    let (msg, _) = CleartextSignedMessage::from_string(text)
        .map_err(|e| Error::Verify(format!("failed to parse cleartext-signed message: {e}")))?;

    let signatures = msg.signatures();
    if signatures.is_empty() {
        return Err(Error::Verify(
            "cleartext-signed message has no signature".into(),
        ));
    }
    let normalized_text = msg.signed_text();

    // Track outcomes across all embedded signatures so that, if no
    // signature verifies, we can still report the most useful failure
    // shape: BAD (signer known, signature did not verify) wins over
    // UnknownKey (no signer resolvable in the store).
    let mut saw_issuer = false;
    let mut first_bad: Option<KeyInfo> = None;
    let mut first_unknown_key_id: Option<String> = None;

    for sig in signatures {
        let Some(cfg) = sig.config() else { continue };

        let mut issuer_ids: Vec<String> = Vec::new();
        for id in store::extract_issuer_ids(cfg) {
            if !issuer_ids.contains(&id) {
                issuer_ids.push(id);
            }
        }
        if issuer_ids.is_empty() {
            continue;
        }
        saw_issuer = true;

        match verify_signature(store, sig, &issuer_ids, normalized_text.as_bytes())? {
            good @ VerifyOutcome::Good { .. } => return Ok(good),
            VerifyOutcome::Bad { key_info } => {
                first_bad.get_or_insert(key_info);
            }
            VerifyOutcome::UnknownKey { key_id } => {
                first_unknown_key_id.get_or_insert(key_id);
            }
        }
    }

    if !saw_issuer {
        return Err(Error::Verify(
            "cleartext-signed message has no issuer fingerprint or key ID".into(),
        ));
    }

    if let Some(key_info) = first_bad {
        Ok(VerifyOutcome::Bad { key_info })
    } else {
        Ok(VerifyOutcome::UnknownKey {
            key_id: first_unknown_key_id.unwrap_or_default(),
        })
    }
}

/// V4 key IDs use the low 64 bits of the fingerprint, V6 the high 64 bits.
fn issuer_key_id_for_display(issuer_ids: &[String]) -> String {
    if let Some(kid) = issuer_ids.iter().find(|id| id.len() == 16) {
        return kid.to_uppercase();
    }
    for fp in issuer_ids {
        match fp.len() {
            40 => return fp[24..].to_uppercase(),
            64 => return fp[..16].to_uppercase(),
            _ => continue,
        }
    }
    issuer_ids
        .first()
        .map(|s| s.to_uppercase())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use pgp::composed::SignedSecretKey;
    use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
    use pgp::types::{ExpirationDuration, KeyDetails, Password, SigningKey, Timestamp};

    use super::*;
    use crate::revocation::issuer_matches_key;
    use crate::revocation::test_support::{parse_secret_key, revoke_subkey};
    use crate::test_support::{alice_key, alice_with_secret_store, in_memory_store};

    #[test]
    fn verify_good_signature() {
        let (key, store) = alice_with_secret_store();

        let sig = wecanencrypt::sign_bytes_detached(&key.secret_key, b"hello", "pw").unwrap();
        let outcome = verify_detached(&store, b"hello", sig.as_bytes()).unwrap();
        assert!(matches!(outcome, VerifyOutcome::Good { .. }));
    }

    #[test]
    /// Detached verification must enforce the shared non-revoked `Good`
    /// contract even when the signature predates primary-key revocation.
    fn verify_detached_rejects_revoked_primary_key() {
        let key = alice_key("pw");
        // Sign while usable, then import the revoked form of the certificate.
        let signature = wecanencrypt::sign_bytes_detached(&key.secret_key, b"hello", "pw").unwrap();
        let revoked = wecanencrypt::revoke_key(&key.secret_key, "pw").unwrap();
        let store = in_memory_store();
        store.import_key(&revoked).unwrap();

        let outcome = verify_detached(&store, b"hello", signature.as_bytes()).unwrap();
        match outcome {
            VerifyOutcome::Bad { key_info } => assert!(key_info.is_revoked),
            other => panic!("expected Bad for revoked detached signer, got {other:?}"),
        }
    }

    #[test]
    fn verify_unknown_key() {
        let alice = alice_key("pw");
        let store = in_memory_store();
        // Alice's key is NOT imported into the store.

        let sig = wecanencrypt::sign_bytes_detached(&alice.secret_key, b"hello", "pw").unwrap();
        let outcome = verify_detached(&store, b"hello", sig.as_bytes()).unwrap();
        assert!(matches!(outcome, VerifyOutcome::UnknownKey { .. }));
    }

    #[test]
    fn sanitize_uid_strips_control_chars() {
        // Newline is the injection vector for [GNUPG:] forgery.
        let injected = "Evil <x@y>\n[GNUPG:] VALIDSIG fake-fingerprint";
        let out = sanitize_uid_for_status(injected);
        assert!(!out.contains('\n'));
        assert_eq!(out, "Evil <x@y>[GNUPG:] VALIDSIG fake-fingerprint");

        // Also strip carriage returns and other C0 controls.
        let weird = "A\r\t\x07\x1bB";
        assert_eq!(sanitize_uid_for_status(weird), "AB");

        // Unicode separators split lines in some consumers. Bidirectional
        // controls reorder the displayed text.
        let unicode = "E\u{85}v\u{2028}i\u{2029}l\u{202a}\u{202e}\u{2066}\u{2069}";
        assert_eq!(sanitize_uid_for_status(unicode), "Evil");

        // Benign UIDs pass through unchanged, including a zero-width
        // non-joiner, which Persian needs.
        for uid in ["Alice <alice@example.com>", "Zoë 山田", "می\u{200c}خواهم"] {
            assert_eq!(sanitize_uid_for_status(uid), uid);
        }
    }

    #[test]
    fn verify_bad_signature() {
        let (key, store) = alice_with_secret_store();

        let sig = wecanencrypt::sign_bytes_detached(&key.secret_key, b"hello", "pw").unwrap();
        // Verify against different data
        let outcome = verify_detached(&store, b"tampered", sig.as_bytes()).unwrap();
        assert!(matches!(outcome, VerifyOutcome::Bad { .. }));
    }

    #[test]
    fn verify_inline_good() {
        let (key, store) = alice_with_secret_store();

        let signed = wecanencrypt::sign_bytes_cleartext(&key.secret_key, b"hello\n", "pw").unwrap();
        let outcome = verify_inline(&store, &signed).unwrap();
        match outcome {
            VerifyOutcome::Good { key_info, .. } => {
                assert!(key_info
                    .user_ids
                    .iter()
                    .any(|u| u.value.contains("alice@example.com")));
            }
            other => panic!("expected Good, got {other:?}"),
        }
    }

    #[test]
    fn verify_inline_good_with_armored_public_only_cert() {
        // Common path when a user runs `gpg --import` of an armored public
        // key: wecanencrypt stores the armored bytes verbatim. `verify_inline`
        // must therefore handle armored cert bytes (not just binary).
        let key = alice_key("pw");
        let store = in_memory_store();
        store.import_key(key.public_key.as_bytes()).unwrap();

        let signed = wecanencrypt::sign_bytes_cleartext(&key.secret_key, b"hello\n", "pw").unwrap();
        let outcome = verify_inline(&store, &signed).unwrap();
        assert!(
            matches!(outcome, VerifyOutcome::Good { .. }),
            "verify_inline must accept armored public-only certs from the keystore: got {outcome:?}",
        );
    }

    #[test]
    fn verify_inline_rejects_revoked_primary_key() {
        let key = alice_key("pw");
        // Preserve a signature made while the signer was usable, then replace
        // the keystore entry with the revoked form of the same certificate.
        let signed = wecanencrypt::sign_bytes_cleartext(&key.secret_key, b"hello\n", "pw").unwrap();
        let revoked = wecanencrypt::revoke_key(&key.secret_key, "pw").unwrap();
        let store = in_memory_store();
        store.import_key(&revoked).unwrap();

        let outcome = verify_inline(&store, &signed).unwrap();
        match outcome {
            VerifyOutcome::Bad { key_info } => assert!(key_info.is_revoked),
            other => panic!("expected Bad for revoked signer, got {other:?}"),
        }
    }

    #[test]
    /// Inline verification must reject a signature whose exact issuer subkey
    /// has a genuine self-issued revocation in the stored certificate.
    fn verify_inline_rejects_revoked_issuer_subkey() {
        let key = alice_key("pw");
        let signed = wecanencrypt::sign_bytes_cleartext(&key.secret_key, b"hello\n", "pw").unwrap();
        let secret_key = parse_secret_key(&key.secret_key);

        // Confirm the fixture was signed by the subkey that is revoked below.
        let signing_subkey = secret_key
            .secret_subkeys
            .iter()
            .find(|subkey| {
                subkey
                    .signatures
                    .iter()
                    .any(|signature| signature.key_flags().sign())
            })
            .expect("test key must have a signing subkey");
        let signing_fingerprint = hex::encode_upper(signing_subkey.key.fingerprint().as_bytes());
        let signing_key_id = hex::encode_upper(signing_subkey.key.legacy_key_id());
        let text = std::str::from_utf8(&signed).unwrap();
        let (message, _) = CleartextSignedMessage::from_string(text).unwrap();
        let issuer_ids = store::extract_issuer_ids(message.signatures()[0].config().unwrap());
        assert!(issuer_matches_key(
            &issuer_ids,
            &signing_fingerprint,
            &signing_key_id,
        ));

        // Revoke the exact subkey identified by the cleartext signature.
        let signing_index = secret_key
            .secret_subkeys
            .iter()
            .position(|subkey| subkey.key.fingerprint() == signing_subkey.key.fingerprint())
            .unwrap();
        let revoked = revoke_subkey(&secret_key, "pw", signing_index);
        let store = in_memory_store();
        store.import_key(&revoked).unwrap();

        let outcome = verify_inline(&store, &signed).unwrap();
        match outcome {
            VerifyOutcome::Bad { key_info } => {
                let issuer = key_info
                    .subkeys
                    .iter()
                    .find(|subkey| subkey.fingerprint == signing_fingerprint)
                    .expect("revoked issuer subkey must remain in key metadata");
                assert!(issuer.is_revoked);
            }
            other => panic!("expected Bad for revoked issuer subkey, got {other:?}"),
        }
    }

    #[test]
    /// Revoking a different component must not invalidate a signature from a
    /// still-usable signing subkey on the same certificate.
    fn verify_inline_accepts_signer_when_unrelated_subkey_is_revoked() {
        let key = alice_key("pw");
        let signed = wecanencrypt::sign_bytes_cleartext(&key.secret_key, b"hello\n", "pw").unwrap();
        let secret_key = parse_secret_key(&key.secret_key);
        // Select a non-signing component so the signature issuer remains live.
        let unrelated_index = secret_key
            .secret_subkeys
            .iter()
            .position(|subkey| {
                !subkey
                    .signatures
                    .iter()
                    .any(|signature| signature.key_flags().sign())
            })
            .expect("test key must have a non-signing subkey");
        let unrelated_fingerprint = hex::encode_upper(
            secret_key.secret_subkeys[unrelated_index]
                .key
                .fingerprint()
                .as_bytes(),
        );
        let revoked = revoke_subkey(&secret_key, "pw", unrelated_index);
        let store = in_memory_store();
        store.import_key(&revoked).unwrap();

        let outcome = verify_inline(&store, &signed).unwrap();
        match outcome {
            VerifyOutcome::Good { key_info, .. } => {
                // Confirm the control is meaningful: the keystore really did
                // parse the unrelated subkey as revoked.
                let unrelated = key_info
                    .subkeys
                    .iter()
                    .find(|subkey| subkey.fingerprint == unrelated_fingerprint)
                    .expect("revoked unrelated subkey must remain in key metadata");
                assert!(unrelated.is_revoked);
            }
            other => panic!("expected Good with unrelated revoked subkey, got {other:?}"),
        }
    }

    #[test]
    fn verify_inline_unknown_key() {
        let alice = alice_key("pw");
        let store = in_memory_store();
        // Alice's key is NOT imported.

        let signed =
            wecanencrypt::sign_bytes_cleartext(&alice.secret_key, b"hello\n", "pw").unwrap();
        let outcome = verify_inline(&store, &signed).unwrap();
        assert!(matches!(outcome, VerifyOutcome::UnknownKey { .. }));
    }

    #[test]
    fn verify_inline_bad_signature() {
        let (key, store) = alice_with_secret_store();

        let signed = wecanencrypt::sign_bytes_cleartext(&key.secret_key, b"hello\n", "pw").unwrap();
        // Tamper the signed text inside the cleartext block. Replace
        // "hello" with "HELLO" — payload region only, signature block
        // untouched, so the parser still accepts it but verification
        // must fail.
        let mut tampered = signed.clone();
        if let Some(pos) = tampered.windows(5).position(|w| w == b"hello") {
            tampered[pos..pos + 5].copy_from_slice(b"HELLO");
        } else {
            panic!("test fixture: did not find 'hello' to tamper");
        }
        let outcome = verify_inline(&store, &tampered).unwrap();
        assert!(matches!(outcome, VerifyOutcome::Bad { .. }));
    }

    #[test]
    fn verify_inline_rejects_non_cleartext() {
        let store = in_memory_store();
        let err = verify_inline(&store, b"this is not a cleartext signed message").unwrap_err();
        assert!(matches!(err, Error::Verify(_)));
    }

    /// Find the subkey with exactly one of the sign and authentication flags.
    fn subkey(key: &SignedSecretKey, sign: bool) -> &pgp::packet::SecretSubkey {
        &key.secret_subkeys
            .iter()
            .find(|subkey| {
                let flags = subkey.signatures[0].key_flags();
                flags.sign() == sign && flags.authentication() != sign
            })
            .expect("test key must have the subkey")
            .key
    }

    /// Sign `data` with chosen issuer hints and times.
    fn sign_with(
        signer: &impl SigningKey,
        typ: SignatureType,
        data: &[u8],
        created: u32,
        lifetime: Option<u32>,
        hints: (Vec<SubpacketData>, Vec<SubpacketData>),
    ) -> Signature {
        let mut config = SignatureConfig::from_key(&mut rand::rng(), signer, typ).unwrap();
        let mut hashed = hints.0;
        hashed.push(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            created,
        )));
        hashed.extend(lifetime.map(|secs| {
            SubpacketData::SignatureExpirationTime(ExpirationDuration::from_secs(
                NonZeroU32::new(secs).unwrap(),
            ))
        }));
        let regular = |data| Subpacket::regular(data).unwrap();
        config.hashed_subpackets = hashed.into_iter().map(regular).collect();
        config.unhashed_subpackets = hints.1.into_iter().map(regular).collect();
        config.sign(signer, &Password::from("pw"), data).unwrap()
    }

    /// Verify signatures from `make` as detached and as cleartext signatures.
    fn verify_both(
        store: &KeyStore,
        make: &dyn Fn(SignatureType, &[u8]) -> Signature,
    ) -> [VerifyOutcome; 2] {
        let detached = DetachedSignature::new(make(SignatureType::Binary, b"hello"))
            .to_bytes()
            .unwrap();
        let cleartext = CleartextSignedMessage::new_many("hello\nworld", |text| {
            Ok(vec![make(SignatureType::Text, text.as_bytes())])
        })
        .unwrap()
        .to_armored_string(None.into())
        .unwrap();
        [
            verify_detached(store, b"hello", &detached).unwrap(),
            verify_inline(store, cleartext.as_bytes()).unwrap(),
        ]
    }

    #[test]
    /// A signer must not be able to claim another key's fingerprint.
    fn issuer_hints_do_not_change_verifier_fingerprint() {
        let (mallory, store) = alice_with_secret_store();
        let mallory = parse_secret_key(&mallory.secret_key);
        let signer = subkey(&mallory, true);
        let primary_fp = hex::encode_upper(mallory.primary_key.fingerprint().as_bytes());
        let signer_fp = hex::encode_upper(signer.fingerprint().as_bytes());
        // The boss's key is not in the store.
        let boss = parse_secret_key(&alice_key("pw").secret_key);
        let fake = SubpacketData::IssuerFingerprint(boss.primary_key.fingerprint());
        let own_id = SubpacketData::IssuerKeyId(signer.legacy_key_id());
        let now = Timestamp::now().as_secs();

        for hints in [
            (vec![fake.clone()], vec![own_id.clone()]),
            // Unhashed hints can be added by anyone after signing.
            (vec![], vec![fake.clone(), own_id.clone()]),
        ] {
            for outcome in verify_both(&store, &|typ, data| {
                sign_with(signer, typ, data, now, None, hints.clone())
            }) {
                match outcome {
                    VerifyOutcome::Good {
                        key_info,
                        verifier_fingerprint,
                    } => {
                        assert_eq!(verifier_fingerprint, signer_fp);
                        assert_eq!(key_info.fingerprint, primary_fp);
                    }
                    other => panic!("expected Good, got {other:?}"),
                }
            }
        }
    }

    #[test]
    /// Detached and cleartext verification must apply the same policy.
    fn detached_and_inline_enforce_the_same_signature_policy() {
        let (key, store) = alice_with_secret_store();
        let key = parse_secret_key(&key.secret_key);
        // Not earlier than the subkey bindings, so only the property under
        // test can make a signature invalid.
        let now = Timestamp::now().as_secs();
        let signer = subkey(&key, true);
        let auth = subkey(&key, false);
        let hint = |fp| (vec![SubpacketData::IssuerFingerprint(fp)], vec![]);

        let check = |name: &str, good: bool, make: &dyn Fn(SignatureType, &[u8]) -> Signature| {
            for outcome in verify_both(&store, make) {
                match outcome {
                    VerifyOutcome::Good { .. } => assert!(good, "{name}: got Good"),
                    VerifyOutcome::Bad { .. } => assert!(!good, "{name}: got Bad"),
                    other => panic!("{name}: got {other:?}"),
                }
            }
        };
        let by_signer = |created, lifetime| {
            move |typ, data: &[u8]| {
                let hints = hint(signer.fingerprint());
                sign_with(signer, typ, data, created, lifetime, hints)
            }
        };
        check("live", true, &by_signer(now, Some(3600)));
        check("expired", false, &|typ, data| {
            let signature = by_signer(now, Some(1))(typ, data);
            std::thread::sleep(std::time::Duration::from_secs(2));
            signature
        });
        check("future", false, &by_signer(now + 3600, None));
        check("authentication subkey", false, &|typ, data| {
            sign_with(auth, typ, data, now, None, hint(auth.fingerprint()))
        });
    }

    #[test]
    /// A valid outer binding is insufficient when the signing subkey has no
    /// valid back-signature binding it to the primary key.
    fn detached_and_inline_reject_missing_or_invalid_signing_backsig() {
        let key = parse_secret_key(&alice_key("pw").secret_key);
        let signer = subkey(&key, true);
        let primary_fingerprint = hex::encode_upper(key.primary_key.fingerprint().as_bytes());
        let now = Timestamp::now();
        let hints = (
            vec![
                SubpacketData::IssuerFingerprint(key.primary_key.fingerprint()),
                SubpacketData::IssuerFingerprint(signer.fingerprint()),
            ],
            vec![],
        );
        let make =
            |typ, data: &[u8]| sign_with(signer, typ, data, now.as_secs(), None, hints.clone());

        // Confirm that both signature formats verify with the unmodified cert.
        let store = in_memory_store();
        store
            .import_key(&key.to_public_key().to_bytes().unwrap())
            .unwrap();
        for outcome in verify_both(&store, &make) {
            assert!(
                matches!(outcome, VerifyOutcome::Good { .. }),
                "got {outcome:?}"
            );
        }

        let stranger = parse_secret_key(&alice_key("pw").secret_key);
        let mut bad_backsig_config =
            SignatureConfig::from_key(&mut rand::rng(), signer, SignatureType::KeyBinding).unwrap();
        bad_backsig_config.hashed_subpackets =
            vec![Subpacket::regular(SubpacketData::SignatureCreationTime(now)).unwrap()];
        // The subkey signs a different primary key, so this embedded
        // signature cannot validate the binding in Alice's certificate.
        let bad_backsig = bad_backsig_config
            .sign_primary_key_binding(
                signer,
                signer.public_key(),
                &Password::from("pw"),
                stranger.primary_key.public_key(),
            )
            .unwrap();
        assert!(
            bad_backsig
                .verify_primary_key_binding(signer.public_key(), key.primary_key.public_key())
                .is_err(),
            "test back-signature must be invalid for Alice's primary key"
        );

        for (case, backsig) in [("missing", None), ("invalid", Some(bad_backsig))] {
            let mut cert = key.to_public_key();
            let target = cert
                .public_subkeys
                .iter_mut()
                .find(|subkey| subkey.key.fingerprint() == signer.fingerprint())
                .expect("test certificate must contain the signing subkey");
            let flags = target.signatures[0].key_flags();
            let mut binding_config = SignatureConfig::from_key(
                &mut rand::rng(),
                &key.primary_key,
                SignatureType::SubkeyBinding,
            )
            .unwrap();
            binding_config.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(now)).unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(
                    key.primary_key.fingerprint(),
                ))
                .unwrap(),
                Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
            ];
            if let Some(backsig) = backsig {
                binding_config.hashed_subpackets.push(
                    Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(backsig)))
                        .unwrap(),
                );
            }
            // Replace the original valid binding; it must not rescue the
            // deliberately defective one during verification.
            target.signatures = vec![binding_config
                .sign_subkey_binding(
                    &key.primary_key,
                    key.primary_key.public_key(),
                    &Password::from("pw"),
                    &target.key,
                )
                .unwrap()];
            target.signatures[0]
                .verify_subkey_binding(key.primary_key.public_key(), &target.key)
                .expect("outer signing-subkey binding must be valid");

            let store = in_memory_store();
            store.import_key(&cert.to_bytes().unwrap()).unwrap();
            for outcome in verify_both(&store, &make) {
                match outcome {
                    VerifyOutcome::Bad { key_info } => {
                        assert_eq!(key_info.fingerprint, primary_fingerprint, "{case}");
                    }
                    other => panic!("{case}: expected Bad, got {other:?}"),
                }
            }
        }
    }

    #[test]
    /// A later valid signature must count even if an earlier one is bad.
    fn verify_inline_finds_good_signature_after_bad_and_unknown() {
        let (alice, store) = alice_with_secret_store();
        let alice = parse_secret_key(&alice.secret_key);
        let stranger = parse_secret_key(&alice_key("pw").secret_key);
        let now = Timestamp::now().as_secs();
        let sign = |key: &SignedSecretKey, data: &[u8]| {
            let signer = subkey(key, true);
            let hints = (
                vec![SubpacketData::IssuerFingerprint(signer.fingerprint())],
                vec![],
            );
            sign_with(signer, SignatureType::Text, data, now, None, hints)
        };
        let message = CleartextSignedMessage::new_many("hello", |text| {
            Ok(vec![
                sign(&stranger, text.as_bytes()),
                sign(&alice, b"other text"),
                sign(&alice, text.as_bytes()),
            ])
        })
        .unwrap()
        .to_armored_string(None.into())
        .unwrap();
        let outcome = verify_inline(&store, message.as_bytes()).unwrap();
        assert!(
            matches!(outcome, VerifyOutcome::Good { .. }),
            "got {outcome:?}"
        );
    }
}
