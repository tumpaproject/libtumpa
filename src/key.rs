//! High-level key lifecycle: generate, import, export, add/revoke UID,
//! change password, revoke, update expiry.
//!
//! These wrappers hide the split between `wecanencrypt`'s pure key functions
//! (that take `&[u8]` cert data) and the [`KeyStore`] update step, so
//! callers don't have to juggle the two.
//!
//! Ported from `tumpa/src-tauri/src/commands/keystore.rs` (without the
//! `#[tauri::command]` / `State<_>` wiring).

use jiff::Timestamp;
use wecanencrypt::{
    add_uid as we_add_uid, create_key, create_key_v6,
    export_public_for_autocrypt as we_export_autocrypt, parse_key_bytes,
    revoke_key as we_revoke_key, revoke_uid as we_revoke_uid, update_password,
    update_primary_expiry, update_subkeys_expiry, CipherSuite, GeneratedKey, KeyAlgorithm, KeyInfo,
    KeyStore, KeyType, SubkeyFlags,
};

use crate::error::{Error, Result};
use crate::Passphrase;

/// Software-only suites generated as V6, including the Ed25519 migration
/// suite whose post-quantum component is its encryption subkey.
pub const PQC_V6_SUITES: &[CipherSuite] = &[
    CipherSuite::MlDsa65Ed25519,
    CipherSuite::MlDsa87Ed448,
    CipherSuite::SlhDsaShake128s,
    CipherSuite::SlhDsaShake128f,
    CipherSuite::SlhDsaShake256s,
    CipherSuite::Ed25519MlKem768,
];

/// Whether a primary key or subkey uses a post-quantum algorithm.
pub fn is_pqc_algorithm(algorithm: KeyAlgorithm) -> bool {
    use KeyAlgorithm::*;
    matches!(
        algorithm,
        MlDsa65Ed25519
            | MlDsa87Ed448
            | SlhDsaShake128s
            | SlhDsaShake128f
            | SlhDsaShake256s
            | MlKem768X25519
            | MlKem1024X448
    )
}

/// Parameters for generating a new key.
#[derive(Debug, Clone)]
pub struct GenerateKeyParams {
    /// UIDs (each should be `"Name <email>"` format).
    pub uids: Vec<String>,
    /// Suites in [`PQC_V6_SUITES`] generate V6 keys. Classical suites use V4.
    pub cipher_suite: CipherSuite,
    /// Primary and subkey expiry (`None` = never).
    pub expiry: Option<Timestamp>,
    /// Which subkeys to generate.
    pub subkey_flags: SubkeyFlags,
    /// Whether the primary key can sign.
    pub can_primary_sign: bool,
}

impl Default for GenerateKeyParams {
    fn default() -> Self {
        Self {
            uids: Vec::new(),
            cipher_suite: CipherSuite::Cv25519,
            expiry: None,
            subkey_flags: SubkeyFlags::all(),
            can_primary_sign: true,
        }
    }
}

/// Generate a new keypair. The secret key bytes are wrapped in
/// [`zeroize::Zeroizing`] by wecanencrypt; the caller is responsible for
/// importing them into a keystore (or using them directly) before they go
/// out of scope.
pub fn generate(params: GenerateKeyParams, password: &Passphrase) -> Result<GeneratedKey> {
    let uid_refs: Vec<&str> = params.uids.iter().map(|s| s.as_str()).collect();
    let create = if PQC_V6_SUITES.contains(&params.cipher_suite) {
        create_key_v6
    } else {
        create_key
    };
    let result = create(
        password.as_str(),
        &uid_refs,
        params.cipher_suite,
        None,
        params.expiry,
        params.expiry,
        params.subkey_flags,
        params.can_primary_sign,
        true,
    )?;
    Ok(result)
}

/// Generate a key and import it into the keystore in one shot.
/// Returns the primary fingerprint and up-to-date [`KeyInfo`].
pub fn generate_and_import(
    store: &KeyStore,
    params: GenerateKeyParams,
    password: &Passphrase,
) -> Result<KeyInfo> {
    let generated = generate(params, password)?;
    let fp = store
        .import_key(&generated.secret_key)
        .map_err(|e| Error::KeyStore(format!("import after generate: {e}")))?;
    store
        .get_key_info(&fp)
        .map_err(|e| Error::KeyStore(format!("read info after generate: {e}")))
}

/// Import a secret key from raw bytes. Rejects public-only keys.
pub fn import_secret(store: &KeyStore, data: &[u8]) -> Result<KeyInfo> {
    let info = parse_key_bytes(data, true)?;
    if !info.is_secret {
        return Err(Error::InvalidInput(
            "not a secret key (import_secret rejects public-only input)".into(),
        ));
    }
    let fp = store
        .import_key(data)
        .map_err(|e| Error::KeyStore(format!("import_key: {e}")))?;
    store
        .get_key_info(&fp)
        .map_err(|e| Error::KeyStore(format!("read info after import: {e}")))
}

/// Import either a secret or public key.
pub fn import_any(store: &KeyStore, data: &[u8]) -> Result<KeyInfo> {
    let _info = parse_key_bytes(data, true)?;
    let fp = store
        .import_key(data)
        .map_err(|e| Error::KeyStore(format!("import_key: {e}")))?;
    store
        .get_key_info(&fp)
        .map_err(|e| Error::KeyStore(format!("read info after import: {e}")))
}

/// Delete a key from the store.
pub fn delete(store: &KeyStore, fingerprint: &str) -> Result<()> {
    store
        .delete_key(fingerprint)
        .map_err(|e| Error::KeyStore(format!("delete_key: {e}")))?;
    Ok(())
}

/// Export the ASCII-armored public key for a fingerprint.
pub fn export_public_armored(store: &KeyStore, fingerprint: &str) -> Result<String> {
    store
        .export_key_armored(fingerprint)
        .map_err(|e| Error::KeyStore(format!("export_key_armored: {e}")))
}

/// Export an Autocrypt-minimised transferable public key (binary).
///
/// Returns the binary OpenPGP bytes the caller should base64-encode into
/// the `keydata=` attribute of the outbound `Autocrypt:` mail header
/// (see <https://autocrypt.org/level1.html#openpgp-based-key-data>).
///
/// The key is stripped to just the primary, one UID matching `addr`, and
/// the subkeys' self-signatures. User Attributes and third-party
/// certifications are removed — Autocrypt is per-address and every mail
/// carries this header, so size discipline matters.
pub fn export_public_for_autocrypt(
    store: &KeyStore,
    fingerprint: &str,
    addr: &str,
) -> Result<Vec<u8>> {
    let (cert_data, _) = store
        .get_key(fingerprint)
        .map_err(|e| Error::KeyNotFound(format!("{fingerprint}: {e}")))?;
    we_export_autocrypt(&cert_data, addr).map_err(Into::into)
}

/// Add a new UID (`"Name <email>"`) to an existing key.
pub fn add_uid(
    store: &KeyStore,
    fingerprint: &str,
    uid: &str,
    password: &Passphrase,
) -> Result<KeyInfo> {
    let (cert_data, _) = store
        .get_key(fingerprint)
        .map_err(|e| Error::KeyNotFound(format!("{fingerprint}: {e}")))?;
    let updated = we_add_uid(&cert_data, uid, password.as_str())?;
    store
        .update_key(fingerprint, &updated)
        .map_err(|e| Error::KeyStore(format!("update_key: {e}")))?;
    store
        .get_key_info(fingerprint)
        .map_err(|e| Error::KeyStore(format!("read info: {e}")))
}

/// Revoke a UID on an existing key.
pub fn revoke_uid(
    store: &KeyStore,
    fingerprint: &str,
    uid: &str,
    password: &Passphrase,
) -> Result<KeyInfo> {
    let (cert_data, _) = store
        .get_key(fingerprint)
        .map_err(|e| Error::KeyNotFound(format!("{fingerprint}: {e}")))?;
    let updated = we_revoke_uid(&cert_data, uid, password.as_str())?;
    store
        .update_key(fingerprint, &updated)
        .map_err(|e| Error::KeyStore(format!("update_key: {e}")))?;
    store
        .get_key_info(fingerprint)
        .map_err(|e| Error::KeyStore(format!("read info: {e}")))
}

/// Revoke the primary key.
pub fn revoke(store: &KeyStore, fingerprint: &str, password: &Passphrase) -> Result<KeyInfo> {
    let (cert_data, _) = store
        .get_key(fingerprint)
        .map_err(|e| Error::KeyNotFound(format!("{fingerprint}: {e}")))?;
    let revoked = we_revoke_key(&cert_data, password.as_str())?;
    store
        .update_key(fingerprint, &revoked)
        .map_err(|e| Error::KeyStore(format!("update_key: {e}")))?;
    store
        .get_key_info(fingerprint)
        .map_err(|e| Error::KeyStore(format!("read info: {e}")))
}

/// Change the passphrase protecting the secret key material.
pub fn change_password(
    store: &KeyStore,
    fingerprint: &str,
    old_password: &Passphrase,
    new_password: &Passphrase,
) -> Result<()> {
    let (cert_data, _) = store
        .get_key(fingerprint)
        .map_err(|e| Error::KeyNotFound(format!("{fingerprint}: {e}")))?;
    let updated = update_password(&cert_data, old_password.as_str(), new_password.as_str())?;
    store
        .update_key(fingerprint, &updated)
        .map_err(|e| Error::KeyStore(format!("update_key: {e}")))?;
    Ok(())
}

/// Skip revoked subkeys only for bulk renewal. Explicit selections must
/// reach wecanencrypt unchanged so it can reject revoked targets.
pub(crate) fn bulk_expiry_fingerprints(info: &KeyInfo) -> Vec<&str> {
    info.subkeys
        .iter()
        .filter(|sk| sk.key_type != KeyType::Certification && !sk.is_revoked)
        .map(|sk| sk.fingerprint.as_str())
        .collect()
}

/// Update the primary key and all non-certification subkeys except revoked ones.
pub fn update_expiry(
    store: &KeyStore,
    fingerprint: &str,
    expiry: Timestamp,
    password: &Passphrase,
) -> Result<KeyInfo> {
    let (cert_data, info) = store
        .get_key(fingerprint)
        .map_err(|e| Error::KeyNotFound(format!("{fingerprint}: {e}")))?;

    let updated = update_primary_expiry(&cert_data, expiry, password.as_str())?;

    let subkey_fps = bulk_expiry_fingerprints(&info);
    let final_cert = if subkey_fps.is_empty() {
        updated
    } else {
        update_subkeys_expiry(&updated, &subkey_fps, expiry, password.as_str())?
    };

    store
        .update_key(fingerprint, &final_cert)
        .map_err(|e| Error::KeyStore(format!("update_key: {e}")))?;
    store
        .get_key_info(fingerprint)
        .map_err(|e| Error::KeyStore(format!("read info: {e}")))
}

/// Update the expiry of only the specified subkeys (primary is untouched).
///
/// Pass full V4 or V6 fingerprints or 16-digit hexadecimal key IDs.
/// Revoked subkeys cannot be renewed.
pub fn update_subkey_expiry(
    store: &KeyStore,
    fingerprint: &str,
    subkey_fingerprints: &[&str],
    expiry: Timestamp,
    password: &Passphrase,
) -> Result<KeyInfo> {
    let (cert_data, _) = store
        .get_key(fingerprint)
        .map_err(|e| Error::KeyNotFound(format!("{fingerprint}: {e}")))?;

    let updated =
        update_subkeys_expiry(&cert_data, subkey_fingerprints, expiry, password.as_str())?;

    store
        .update_key(fingerprint, &updated)
        .map_err(|e| Error::KeyStore(format!("update_key: {e}")))?;
    store
        .get_key_info(fingerprint)
        .map_err(|e| Error::KeyStore(format!("read info: {e}")))
}

/// Availability of signing / encryption / authentication capability.
#[derive(Debug, Clone, Copy)]
pub struct SubkeyAvailability {
    pub primary_can_sign: bool,
    pub signing_subkey: bool,
    pub encryption: bool,
    pub authentication: bool,
}

/// Report which capabilities this key currently has from non-revoked,
/// non-expired material.
pub fn available_subkeys(store: &KeyStore, fingerprint: &str) -> Result<SubkeyAvailability> {
    let info = store
        .get_key_info(fingerprint)
        .map_err(|e| Error::KeyNotFound(format!("{fingerprint}: {e}")))?;

    let now = Timestamp::now();
    let mut avail = SubkeyAvailability {
        primary_can_sign: info.can_primary_sign,
        signing_subkey: false,
        encryption: false,
        authentication: false,
    };
    for sk in &info.subkeys {
        if sk.is_revoked {
            continue;
        }
        if let Some(exp) = sk.expiration_time {
            if exp < now {
                continue;
            }
        }
        match sk.key_type {
            KeyType::Encryption => avail.encryption = true,
            KeyType::Signing => avail.signing_subkey = true,
            KeyType::Authentication => avail.authentication = true,
            _ => {}
        }
    }
    Ok(avail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wecanencrypt::KeyStore;

    fn in_memory_store() -> KeyStore {
        KeyStore::open_in_memory().unwrap()
    }

    fn pw(s: &str) -> Passphrase {
        Passphrase::new(s.to_string())
    }

    #[test]
    fn bulk_expiry_skips_revoked_subkeys_but_explicit_renewal_fails() {
        use crate::revocation::test_support::{parse_secret_key, revoke_subkey};

        let store = in_memory_store();
        let key = wecanencrypt::create_key_simple("", &["Alice <alice@example.com>"]).unwrap();
        let revoked = revoke_subkey(&parse_secret_key(&key.secret_key), "", 0);
        let info = import_secret(&store, &revoked).unwrap();
        let revoked_sk = info.subkeys.iter().find(|sk| sk.is_revoked).unwrap();
        assert!(info.subkeys.iter().any(|sk| !sk.is_revoked));
        let expiry = Timestamp::from_second(Timestamp::now().as_second() + 86400).unwrap();

        let updated = update_expiry(&store, &info.fingerprint, expiry, &pw("")).unwrap();
        assert_eq!(updated.expiration_time, Some(expiry));
        assert_eq!(updated.subkeys.len(), info.subkeys.len());
        for sk in &updated.subkeys {
            if sk.fingerprint == revoked_sk.fingerprint {
                assert!(sk.is_revoked);
                assert_eq!(sk.expiration_time, revoked_sk.expiration_time);
            } else {
                assert!(!sk.is_revoked);
                assert_eq!(sk.expiration_time, Some(expiry));
            }
        }

        let result = update_subkey_expiry(
            &store,
            &info.fingerprint,
            &[&revoked_sk.fingerprint],
            expiry,
            &pw(""),
        );
        assert!(matches!(
            result,
            Err(Error::Wecanencrypt(wecanencrypt::Error::KeyRevoked))
        ));
    }

    #[test]
    fn generate_import_delete_roundtrip() {
        let store = in_memory_store();
        let params = GenerateKeyParams {
            uids: vec!["Alice <alice@example.com>".into()],
            ..Default::default()
        };
        let info = generate_and_import(&store, params, &pw("pw")).unwrap();
        assert!(info.is_secret);
        assert_eq!(info.user_ids[0].value, "Alice <alice@example.com>");

        delete(&store, &info.fingerprint).unwrap();
        assert!(store.get_key_info(&info.fingerprint).is_err());
    }

    #[test]
    fn add_and_revoke_uid() {
        let store = in_memory_store();
        let params = GenerateKeyParams {
            uids: vec!["Alice <alice@example.com>".into()],
            ..Default::default()
        };
        let info = generate_and_import(&store, params, &pw("pw")).unwrap();
        let fp = info.fingerprint.clone();

        let info = add_uid(&store, &fp, "Alice 2 <alice2@example.com>", &pw("pw")).unwrap();
        assert_eq!(info.user_ids.len(), 2);

        let info = revoke_uid(&store, &fp, "Alice 2 <alice2@example.com>", &pw("pw")).unwrap();
        let revoked = info
            .user_ids
            .iter()
            .find(|u| u.value == "Alice 2 <alice2@example.com>")
            .unwrap();
        assert!(revoked.revoked);
    }

    #[test]
    fn export_public_armored_works() {
        let store = in_memory_store();
        let params = GenerateKeyParams {
            uids: vec!["Alice <alice@example.com>".into()],
            ..Default::default()
        };
        let info = generate_and_import(&store, params, &pw("pw")).unwrap();

        let armored = export_public_armored(&store, &info.fingerprint).unwrap();
        assert!(armored.contains("BEGIN PGP PUBLIC KEY BLOCK"));
    }

    /// Round-trip: the bytes returned by `export_public_for_autocrypt` must
    /// reparse as a valid OpenPGP key. If they don't, no receiving MUA
    /// will accept the Autocrypt header.
    #[test]
    fn export_for_autocrypt_returns_parseable_binary_key() {
        let store = in_memory_store();
        let params = GenerateKeyParams {
            uids: vec!["Alice <alice@example.com>".into()],
            ..Default::default()
        };
        let info = generate_and_import(&store, params, &pw("pw")).unwrap();

        let keydata =
            export_public_for_autocrypt(&store, &info.fingerprint, "alice@example.com").unwrap();
        assert!(
            !keydata.starts_with(b"-----BEGIN"),
            "autocrypt keydata MUST be binary, not armored"
        );
        let info2 = wecanencrypt::parse_key_bytes(&keydata, false).unwrap();
        assert_eq!(info2.fingerprint, info.fingerprint);
        assert_eq!(info2.user_ids.len(), 1);
    }

    #[test]
    fn export_for_autocrypt_errors_on_unknown_fingerprint() {
        let store = in_memory_store();
        let err = export_public_for_autocrypt(&store, "DEADBEEF", "x@y.z")
            .expect_err("missing key should error");
        assert!(
            matches!(err, Error::KeyNotFound(_)),
            "expected Error::KeyNotFound, got: {err:?}"
        );
    }

    #[test]
    fn change_password_works() {
        let store = in_memory_store();
        let params = GenerateKeyParams {
            uids: vec!["Alice <alice@example.com>".into()],
            ..Default::default()
        };
        let info = generate_and_import(&store, params, &pw("old")).unwrap();

        change_password(&store, &info.fingerprint, &pw("old"), &pw("new")).unwrap();
        // Confirm new password now works by issuing another operation
        add_uid(
            &store,
            &info.fingerprint,
            "Alice 2 <a2@example.com>",
            &pw("new"),
        )
        .unwrap();
    }
}
