#[path = "../tests/common/mod.rs"]
mod common;
pub use common::{alice_store, in_memory_store, pw};

use jiff::{SignedDuration, Timestamp};
use wecanencrypt::{
    create_key, create_key_simple, CipherSuite, GeneratedKey, KeyStore, SubkeyFlags,
};

pub fn alice_key(password: &str) -> GeneratedKey {
    create_key_simple(password, &["Alice <alice@example.com>"]).unwrap()
}

pub fn alice_and_bob() -> (GeneratedKey, GeneratedKey) {
    let bob = create_key_simple("bob-pw", &["Bob <bob@example.com>"]).unwrap();
    (alice_key("alice-pw"), bob)
}

pub fn alice_with_secret_store() -> (GeneratedKey, KeyStore) {
    let alice = alice_key("pw");
    let store = in_memory_store();
    store.import_key(&alice.secret_key).unwrap();
    (alice, store)
}

pub fn bob_inbox(alice: &GeneratedKey, bob: &GeneratedKey) -> KeyStore {
    let store = in_memory_store();
    store.import_key(&bob.secret_key).unwrap();
    store.import_key(alice.public_key.as_bytes()).unwrap();
    store
}

pub fn key_with_expired_subkeys(password: &str, expire_primary: bool) -> GeneratedKey {
    let now = Timestamp::now();
    let expiry = now - SignedDuration::from_hours(24);
    create_key(
        password,
        &["Alice <alice@example.com>"],
        CipherSuite::Cv25519,
        Some(now - SignedDuration::from_hours(3 * 24)),
        expire_primary.then_some(expiry),
        Some(expiry),
        SubkeyFlags::all(),
        false,
        true,
    )
    .unwrap()
}
