//! Run `cargo test --release --test pqc` for every suite, including SLH-DSA.

use libtumpa::{
    decrypt, encrypt, key,
    sign::{self, Secret, SecretRequest, SignBackend},
    store, verify, CipherSuite, KeyAlgorithm, KeyStore, KeyType, KeyVersion, Passphrase,
};

const DATA: &[u8] = b"V6 software key\n";

fn params(cipher_suite: CipherSuite) -> key::GenerateKeyParams {
    key::GenerateKeyParams {
        uids: vec!["Alice <alice@example.org>".into()],
        cipher_suite,
        can_primary_sign: false,
        ..Default::default()
    }
}

fn round_trip(suite: CipherSuite, signer: KeyAlgorithm, kem: KeyAlgorithm) {
    let store = KeyStore::open_in_memory().unwrap();
    let pw = Passphrase::new("test password".into());
    let info = key::generate_and_import(&store, params(suite), &pw).unwrap();
    assert_eq!(info.key_version, KeyVersion::V6);
    assert_eq!(info.primary_algorithm_detail, signer);
    #[cfg(any(feature = "card", feature = "card-mobile"))]
    assert!(matches!(
        libtumpa::card::ensure_card_supported(&info),
        Err(libtumpa::Error::CardUnsupportedAlgorithm { .. })
    ));
    assert!(!info.can_primary_sign);
    assert_eq!(info.fingerprint.len(), 64);
    assert_eq!(info.subkeys.len(), 3);
    for sk in &info.subkeys {
        assert_eq!(sk.key_version, KeyVersion::V6);
        let expected = match sk.key_type {
            KeyType::Encryption => kem,
            KeyType::Signing | KeyType::Authentication => signer,
            _ => panic!("unexpected subkey type"),
        };
        assert_eq!(sk.algorithm_detail, expected);
    }
    let signing = info
        .subkeys
        .iter()
        .find(|s| s.key_type == KeyType::Signing)
        .unwrap();
    let encryption = info
        .subkeys
        .iter()
        .find(|s| s.key_type == KeyType::Encryption)
        .unwrap();
    let id = format!("0x{}", signing.fingerprint.to_ascii_lowercase());
    let (secret, resolved) = store::resolve_signer(&store, &id).unwrap();
    assert_eq!(resolved.fingerprint, info.fingerprint);

    let passphrase = |request: SecretRequest<'_>| {
        assert!(matches!(request, SecretRequest::KeyPassphrase { .. }));
        Ok(Secret::Passphrase(pw.clone()))
    };
    let (sig, backend) = sign::sign_detached(&secret, &info, DATA, passphrase).unwrap();
    assert_eq!(backend, SignBackend::Software);
    let public = KeyStore::open_in_memory().unwrap();
    assert!(matches!(
        verify::verify_detached(&public, DATA, sig.as_bytes()).unwrap(),
        verify::VerifyOutcome::UnknownKey { key_id } if key_id == signing.key_id
    ));
    let armored = key::export_public_armored(&store, &info.fingerprint).unwrap();
    key::import_any(&public, armored.as_bytes()).unwrap();
    assert!(matches!(
        verify::verify_detached(&public, DATA, sig.as_bytes()).unwrap(),
        verify::VerifyOutcome::Good { verifier_fingerprint, .. }
            if verifier_fingerprint == signing.fingerprint
    ));
    let ciphertext =
        encrypt::encrypt_to_recipients(&public, &[&info.fingerprint], DATA, true).unwrap();
    assert_eq!(
        decrypt::recipients_of(&ciphertext).unwrap(),
        [encryption.fingerprint.as_str()]
    );
    let (key, _) = decrypt::find_software_decryption_key(&store, &ciphertext)
        .unwrap()
        .unwrap();
    assert_eq!(
        decrypt::decrypt_with_key(&key, &ciphertext, &pw)
            .unwrap()
            .as_slice(),
        DATA
    );

    #[cfg(feature = "card")]
    assert!(decrypt::find_decryption_card(&store, &ciphertext)
        .unwrap()
        .is_none());

    if suite == CipherSuite::MlDsa65Ed25519 {
        let (signed, _) = sign::sign_cleartext(&secret, &info, DATA, passphrase).unwrap();
        assert!(matches!(
            verify::verify_inline(&public, &signed).unwrap(),
            verify::VerifyOutcome::Good { verifier_fingerprint, .. }
                if verifier_fingerprint == signing.fingerprint
        ));
    }
}

// Keep the debug test fast by using an ephemeral unprotected key. The full
// release matrix below exercises password-protected keys and PIN dispatch.
#[test]
fn composite_signing_and_encryption() {
    let store = KeyStore::open_in_memory().unwrap();
    let pw = Passphrase::new(String::new());
    let info = key::generate_and_import(&store, params(CipherSuite::MlDsa65Ed25519), &pw).unwrap();
    let (secret, _) = store::resolve_signer(&store, &info.fingerprint).unwrap();
    let description = libtumpa::describe::format_key_info(&secret, &info);
    assert!(description.contains("ML-DSA-65+Ed25519  ["));
    assert!(description.contains("ML-KEM-768+X25519  ["));
    let signed = encrypt::sign_and_encrypt_to_recipients(
        &store,
        &secret,
        &pw,
        &[&info.fingerprint],
        DATA,
        false,
    )
    .unwrap();
    let (key, _) = decrypt::find_software_decryption_key(&store, &signed)
        .unwrap()
        .unwrap();
    let result = decrypt::decrypt_and_verify_with_key(&store, &key, &signed, &pw).unwrap();
    assert_eq!(result.plaintext.as_slice(), DATA);
    let signing = info
        .subkeys
        .iter()
        .find(|s| s.key_type == KeyType::Signing)
        .unwrap();
    assert!(
        matches!(result.outcome, decrypt::DecryptVerifyOutcome::Good { verifier_fingerprint, .. }
        if verifier_fingerprint == signing.fingerprint)
    );
}

#[test]
#[cfg_attr(debug_assertions, ignore = "use --release for the full PQC suite")]
fn all_v6_suites() {
    use KeyAlgorithm::*;
    assert_eq!(key::PQC_V6_SUITES.len(), 6);
    for (suite, signer, kem) in [
        (CipherSuite::MlDsa65Ed25519, MlDsa65Ed25519, MlKem768X25519),
        (CipherSuite::MlDsa87Ed448, MlDsa87Ed448, MlKem1024X448),
        (CipherSuite::Ed25519MlKem768, Ed25519, MlKem768X25519),
        (
            CipherSuite::SlhDsaShake128f,
            SlhDsaShake128f,
            MlKem768X25519,
        ),
        (
            CipherSuite::SlhDsaShake128s,
            SlhDsaShake128s,
            MlKem768X25519,
        ),
        (CipherSuite::SlhDsaShake256s, SlhDsaShake256s, MlKem1024X448),
    ] {
        assert!(key::PQC_V6_SUITES.contains(&suite));
        round_trip(suite, signer, kem);
    }
}

#[cfg(any(feature = "card", feature = "card-mobile"))]
#[test]
fn reject_pqc_before_accessing_a_card() {
    use libtumpa::{card, card::upload, Error};
    let store = KeyStore::open_in_memory().unwrap();
    #[cfg(feature = "card")]
    assert!(card::link::auto_detect(&store).unwrap().is_empty());
    let pw = Passphrase::new(String::new());
    for suite in [CipherSuite::MlDsa65Ed25519, CipherSuite::Ed25519MlKem768] {
        let info = key::generate_and_import(&store, params(suite), &pw).unwrap();
        #[cfg(feature = "card")]
        assert!(card::link::auto_detect(&store).unwrap().is_empty());
        let fp = &info.fingerprint;
        let public = key::export_public_armored(&store, fp).unwrap();
        let expiry = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(48);
        let pin = libtumpa::Pin::new(Vec::new());
        assert!(matches!(
            card::expiry::update_key_expiry_on_card(&store, fp, expiry, &pin, Some("absent")),
            Err(Error::CardUnsupportedAlgorithm { .. })
        ));
        assert!(matches!(
            upload::upload(&store, fp, &pw, upload::flags::ENCRYPTION, Some("absent")),
            Err(Error::CardUnsupportedAlgorithm { .. })
        ));
        assert!(matches!(
            card::sign_bytes_detached_on_card(DATA, public.as_bytes(), b"", Some("absent")),
            Err(wecanencrypt::Error::UnsupportedAlgorithm(_))
        ));
        assert!(matches!(
            card::decrypt_bytes_on_card(DATA, public.as_bytes(), b"", Some("absent")),
            Err(wecanencrypt::Error::UnsupportedAlgorithm(_))
        ));
        #[cfg(feature = "card")]
        assert!(sign::find_signing_card(public.as_bytes())
            .unwrap()
            .is_none());
    }
}
