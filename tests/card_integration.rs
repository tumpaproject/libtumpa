//! Card integration tests against a live OpenPGP card.
//!
//! CI runs these against the `jcecard` Java-Card OpenPGP emulator (see
//! `.github/workflows/ci.yml`); locally, run with a connected hardware
//! card or a separately-launched jcecard instance:
//!
//!     cargo test --features card --test card_integration -- --ignored --test-threads=1
//!
//! Each test resets the card to factory defaults (admin PIN: 12345678,
//! user PIN: 123456) and uploads a freshly generated key, so the tests
//! can run in any order. `--test-threads=1` is required because a card
//! is a single serial device.

#![cfg(feature = "card")]

mod common;

use common::{alice_store, in_memory_store, pw};
use libtumpa::{
    card::{admin::factory_reset_card, list_all_cards},
    decrypt::{self, DecryptVerifyOutcome},
    encrypt, key, sign, Pin,
};
use wecanencrypt::card::{upload_key_to_card, CardKeySlot};
use wecanencrypt::{create_key_simple, parse_key_bytes};

const USER_PIN: &[u8] = b"123456";
const ADMIN_PIN: &[u8] = b"12345678";
const KEY_PASSWORD: &str = "pw";

/// Resolve the card these tests should target. Reads `TUMPA_CARD_IDENT`
/// when set; otherwise asserts that exactly one card is attached and uses
/// it. Each test then threads the resolved ident through every card
/// operation so a multi-card setup can't silently send destructive ops to
/// the wrong reader.
fn test_card_ident() -> String {
    if let Ok(ident) = std::env::var("TUMPA_CARD_IDENT") {
        assert!(
            !ident.is_empty(),
            "TUMPA_CARD_IDENT must not be empty when set"
        );
        return ident;
    }

    let cards = list_all_cards().expect("failed to list attached cards");
    assert_eq!(
        cards.len(),
        1,
        "expected exactly one attached card; set TUMPA_CARD_IDENT to pick a specific card"
    );
    cards.into_iter().next().unwrap().ident
}

/// Reset the card to factory defaults via libtumpa's guarded helper:
/// `factory_reset_card` enforces single-card semantics when called with
/// `None` and dynamically drains the admin-PIN retry counter rather than
/// hard-coding a count, so tests work on cards with non-3 retry limits.
fn reset_card_to_defaults(ident: &str) {
    factory_reset_card(Some(ident)).expect("factory_reset_card failed");
}

fn fresh_key_with_uploaded_slot(uid: &str, slot: CardKeySlot) -> (String, Vec<u8>, Vec<u8>) {
    let ident = test_card_ident();
    let key = create_key_simple(KEY_PASSWORD, &[uid]).expect("create_key_simple failed");
    reset_card_to_defaults(&ident);
    upload_key_to_card(
        &key.secret_key,
        KEY_PASSWORD.as_bytes(),
        slot,
        ADMIN_PIN,
        Some(&ident),
    )
    .expect("upload_key_to_card failed");
    (ident, key.secret_key.to_vec(), key.public_key.into_bytes())
}

fn pin(b: &[u8]) -> Pin {
    Pin::new(b.to_vec())
}

#[test]
#[ignore = "requires a connected OpenPGP card (or jcecard emulator)"]
fn find_signing_card_finds_uploaded_key() {
    let (_ident, secret_key, _public_key) =
        fresh_key_with_uploaded_slot("Alice <alice@example.com>", CardKeySlot::Signing);
    let m = sign::find_signing_card(&secret_key)
        .expect("find_signing_card errored")
        .expect("expected a card with the uploaded key");
    assert!(!m.card.ident.is_empty(), "card ident should not be empty");
}

fn check_detached_dispatch(card_pin: &[u8], expected: sign::SignBackend) {
    let (ident, secret_key, public_key) =
        fresh_key_with_uploaded_slot("Alice <alice@example.com>", CardKeySlot::Signing);
    let info = parse_key_bytes(&secret_key, true).unwrap();
    let mut requests = Vec::new();
    let (sig, backend) = sign::sign_detached(&secret_key, &info, b"hello", |req| match req {
        sign::SecretRequest::CardPin { card_ident, .. } => {
            assert_eq!(card_ident, ident);
            requests.push("pin");
            Ok(sign::Secret::Pin(pin(card_pin)))
        }
        sign::SecretRequest::KeyPassphrase { .. } => {
            requests.push("passphrase");
            Ok(sign::Secret::Passphrase(pw(KEY_PASSWORD)))
        }
    })
    .unwrap();

    assert_eq!(backend, expected);
    match expected {
        sign::SignBackend::Card => assert_eq!(requests, ["pin"]),
        sign::SignBackend::Software => assert_eq!(requests, ["pin", "passphrase"]),
    }
    assert!(wecanencrypt::verify_bytes_detached(&public_key, b"hello", sig.as_bytes()).unwrap());
}

#[test]
#[ignore = "requires a connected OpenPGP card (or jcecard emulator)"]
fn sign_detached_dispatches_to_card() {
    check_detached_dispatch(USER_PIN, sign::SignBackend::Card);
}

#[test]
#[ignore = "requires a connected OpenPGP card (or jcecard emulator)"]
fn sign_detached_card_wrong_pin_falls_back_to_software() {
    check_detached_dispatch(b"00000000", sign::SignBackend::Software);
}

#[test]
#[ignore = "requires a connected OpenPGP card (or jcecard emulator)"]
fn sign_detached_with_hash_card_reports_hash() {
    let (_ident, secret_key, public_key) =
        fresh_key_with_uploaded_slot("Alice <alice@example.com>", CardKeySlot::Signing);
    let info = parse_key_bytes(&secret_key, true).unwrap();

    // Card path ignores `hash_preference`; the card chose the hash and
    // the result reports what was actually used.
    let result = sign::sign_detached_with_hash(
        &secret_key,
        &info,
        b"payload",
        Some(libtumpa::HashAlgorithm::Sha256),
        |req| match req {
            sign::SecretRequest::CardPin { .. } => Ok(sign::Secret::Pin(pin(USER_PIN))),
            sign::SecretRequest::KeyPassphrase { .. } => panic!("software fallback unexpected"),
        },
    )
    .expect("sign_detached_with_hash failed");

    assert_eq!(result.backend, sign::SignBackend::Card);
    use libtumpa::HashAlgorithm::*;
    assert!(
        matches!(result.hash_algorithm, Sha256 | Sha384 | Sha512),
        "unexpected hash algorithm: {:?}",
        result.hash_algorithm
    );
    let ok =
        wecanencrypt::verify_bytes_detached(&public_key, b"payload", result.armored.as_bytes())
            .unwrap();
    assert!(ok);
}

#[test]
#[ignore = "requires a connected OpenPGP card (or jcecard emulator)"]
fn sign_cleartext_dispatches_to_card() {
    let (_ident, secret_key, public_key) =
        fresh_key_with_uploaded_slot("Alice <alice@example.com>", CardKeySlot::Signing);
    let info = parse_key_bytes(&secret_key, true).unwrap();

    let (signed, backend) = sign::sign_cleartext(&secret_key, &info, b"hello\n", |req| match req {
        sign::SecretRequest::CardPin { .. } => Ok(sign::Secret::Pin(pin(USER_PIN))),
        sign::SecretRequest::KeyPassphrase { .. } => panic!("should not request passphrase"),
    })
    .expect("sign_cleartext failed");

    assert_eq!(backend, sign::SignBackend::Card);
    let signed_str = std::str::from_utf8(&signed).unwrap();
    assert!(signed_str.contains("-----BEGIN PGP SIGNED MESSAGE-----"));
    assert!(signed_str.contains("-----BEGIN PGP SIGNATURE-----"));

    let ok = wecanencrypt::verify_bytes(&public_key, &signed).unwrap();
    assert!(ok);

    // A failed PIN request should fall back exactly once, in order.
    let mut requests = Vec::new();
    let (fallback, backend) =
        sign::sign_cleartext(&secret_key, &info, b"hello\n", |req| match req {
            sign::SecretRequest::CardPin { .. } => {
                requests.push("pin");
                Err(libtumpa::Error::CardNotConnected)
            }
            sign::SecretRequest::KeyPassphrase { .. } => {
                requests.push("passphrase");
                Ok(sign::Secret::Passphrase(pw(KEY_PASSWORD)))
            }
        })
        .unwrap();
    assert_eq!(requests, ["pin", "passphrase"]);
    assert_eq!(backend, sign::SignBackend::Software);
    assert!(wecanencrypt::verify_bytes(&public_key, &fallback).unwrap());
}

#[test]
#[ignore = "requires a connected OpenPGP card (or jcecard emulator)"]
fn sign_detached_on_card_low_level() {
    let (ident, _secret_key, public_key) =
        fresh_key_with_uploaded_slot("Alice <alice@example.com>", CardKeySlot::Signing);
    let sig = sign::sign_detached_on_card(&public_key, b"low-level", &pin(USER_PIN), Some(&ident))
        .expect("sign_detached_on_card failed");
    let ok =
        wecanencrypt::verify_bytes_detached(&public_key, b"low-level", sig.as_bytes()).unwrap();
    assert!(ok);
}

#[test]
#[ignore = "requires a connected OpenPGP card (or jcecard emulator)"]
fn sign_cleartext_on_card_low_level() {
    let (ident, _secret_key, public_key) =
        fresh_key_with_uploaded_slot("Alice <alice@example.com>", CardKeySlot::Signing);
    let signed =
        sign::sign_cleartext_on_card(&public_key, b"hello\n", &pin(USER_PIN), Some(&ident))
            .expect("sign_cleartext_on_card failed");
    let ok = wecanencrypt::verify_bytes(&public_key, &signed).unwrap();
    assert!(ok);
}

#[test]
#[ignore = "requires a connected OpenPGP card (or jcecard emulator)"]
fn find_decryption_card_finds_uploaded_key() {
    let (_ident, _secret_key, public_key) =
        fresh_key_with_uploaded_slot("Bob <bob@example.com>", CardKeySlot::Decryption);
    // `find_decryption_card` resolves matched fingerprints through the
    // store (`find_by_subkey_fingerprint`), so the public cert needs to
    // be present.
    let store = in_memory_store();
    store.import_key(&public_key).unwrap();

    let ct = wecanencrypt::encrypt_bytes(&public_key, b"sealed", true).unwrap();
    let card = decrypt::find_decryption_card(&store, &ct)
        .expect("find_decryption_card errored")
        .expect("expected a card");
    assert!(!card.encryption_fingerprint.is_empty());
}

#[test]
#[ignore = "requires a connected OpenPGP card (or jcecard emulator)"]
fn decrypt_on_card_low_level() {
    let (ident, _secret_key, public_key) =
        fresh_key_with_uploaded_slot("Bob <bob@example.com>", CardKeySlot::Decryption);
    let ct = wecanencrypt::encrypt_bytes(&public_key, b"top-secret", true).unwrap();
    let pt = decrypt::decrypt_on_card(&public_key, &ct, &pin(USER_PIN), Some(&ident))
        .expect("decrypt_on_card failed");
    assert_eq!(pt.as_slice(), b"top-secret");
}

#[test]
#[ignore = "requires a connected OpenPGP card (or jcecard emulator)"]
fn decrypt_and_verify_on_card_good() {
    // Alice signs in software; Bob's encryption subkey lives on the card.
    let alice = create_key_simple("alice-pw", &["Alice <a@example.com>"]).unwrap();
    let (ident, _bob_secret, bob_public) =
        fresh_key_with_uploaded_slot("Bob <b@example.com>", CardKeySlot::Decryption);

    let store = in_memory_store();
    store.import_key(alice.public_key.as_bytes()).unwrap();
    store.import_key(&bob_public).unwrap();

    let ct = wecanencrypt::sign_and_encrypt_to_multiple(
        &alice.secret_key,
        "alice-pw",
        &[bob_public.as_slice()],
        b"signed and sealed",
        true,
    )
    .unwrap();

    let decrypt = |store| {
        decrypt::decrypt_and_verify_on_card(store, &bob_public, &ct, &pin(USER_PIN), Some(&ident))
            .unwrap()
    };
    let result = decrypt(&store);
    assert_eq!(result.plaintext.as_slice(), b"signed and sealed");
    assert!(
        matches!(result.outcome, DecryptVerifyOutcome::Good { key_info, .. }
        if key_info.user_ids.iter().any(|u| u.value.contains("a@example.com")))
    );

    let unknown = decrypt(&in_memory_store());
    assert_eq!(unknown.plaintext.as_slice(), b"signed and sealed");
    assert!(
        matches!(unknown.outcome, DecryptVerifyOutcome::UnknownKey { issuer_ids }
        if !issuer_ids.is_empty())
    );
}

#[test]
#[ignore = "requires a connected OpenPGP card (or jcecard emulator)"]
fn sign_and_encrypt_on_card_to_recipients_roundtrip() {
    // Alice signs on the card; Bob receives in software.
    let bob = create_key_simple("bob-pw", &["Bob <b@example.com>"]).unwrap();
    let (ident, _alice_secret, alice_public) =
        fresh_key_with_uploaded_slot("Alice <alice@example.com>", CardKeySlot::Signing);

    let store = in_memory_store();
    store.import_key(&alice_public).unwrap();
    store.import_key(&bob.secret_key).unwrap();

    let message = b"hello, signed by card";
    let visible = encrypt::sign_and_encrypt_on_card_to_recipients(
        &store,
        &alice_public,
        &pin(USER_PIN),
        Some(&ident),
        &["b@example.com"],
        message,
        true,
    )
    .unwrap();
    let hidden = encrypt::sign_and_encrypt_on_card_to_recipients_with_hidden(
        &store,
        &alice_public,
        &pin(USER_PIN),
        Some(&ident),
        &[],
        &["b@example.com"],
        message,
        true,
    )
    .unwrap();
    assert_eq!(
        decrypt::recipients_of(&hidden).unwrap(),
        ["0000000000000000"]
    );
    for ct in [visible, hidden] {
        let result =
            decrypt::decrypt_and_verify_with_key(&store, &bob.secret_key, &ct, &pw("bob-pw"))
                .unwrap();
        assert_eq!(result.plaintext.as_slice(), message);
        assert!(
            matches!(result.outcome, DecryptVerifyOutcome::Good { key_info, .. }
            if key_info.user_ids.iter().any(|u| u.value.contains("alice@example.com")))
        );
    }
}

#[test]
#[ignore = "requires a connected OpenPGP card (or jcecard emulator)"]
fn card_expiry_updates_reload_the_public_certificate() {
    use jiff::{SignedDuration, Timestamp};
    use libtumpa::card::expiry::{
        update_key_expiry_on_card, update_selected_subkeys_expiry_on_card,
    };
    use wecanencrypt::card::upload_primary_key_to_card;

    let ident = test_card_ident();
    let (source, info) = alice_store(KEY_PASSWORD);
    let public = key::export_public_armored(&source, &info.fingerprint).unwrap();
    let store = in_memory_store();
    let fp = store.import_key(public.as_bytes()).unwrap();
    reset_card_to_defaults(&ident);
    upload_primary_key_to_card(
        &source.export_key(&fp).unwrap(),
        KEY_PASSWORD.as_bytes(),
        CardKeySlot::Signing,
        ADMIN_PIN,
        Some(&ident),
    )
    .unwrap();

    let expiry = Timestamp::now() + SignedDuration::from_hours(48);
    let all = update_key_expiry_on_card(&store, &fp, expiry, &pin(USER_PIN), Some(&ident)).unwrap();
    assert!(all.expiration_time.is_some());
    assert!(all.subkeys.iter().all(|sk| sk.expiration_time.is_some()));
    let subkey = &all.subkeys[0];
    let selected = update_selected_subkeys_expiry_on_card(
        &store,
        &fp,
        &[&subkey.fingerprint],
        expiry + SignedDuration::from_hours(24),
        &pin(USER_PIN),
        Some(&ident),
    )
    .unwrap();
    assert_eq!(selected.expiration_time, all.expiration_time);
    let stored = store.get_key_info(&fp).unwrap();
    for sk in &selected.subkeys {
        let old = all
            .subkeys
            .iter()
            .find(|old| old.fingerprint == sk.fingerprint)
            .unwrap();
        let saved = stored
            .subkeys
            .iter()
            .find(|saved| saved.fingerprint == sk.fingerprint)
            .unwrap();
        assert_eq!(saved.expiration_time, sk.expiration_time);
        if sk.fingerprint == subkey.fingerprint {
            assert!(sk.expiration_time > old.expiration_time);
        } else {
            assert_eq!(sk.expiration_time, old.expiration_time);
        }
    }
}
