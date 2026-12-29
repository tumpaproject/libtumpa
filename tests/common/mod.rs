use crate::key;
use wecanencrypt::{KeyInfo, KeyStore};
use zeroize::Zeroizing;

pub fn pw(value: &str) -> Zeroizing<String> {
    Zeroizing::new(value.to_owned())
}

pub fn in_memory_store() -> KeyStore {
    KeyStore::open_in_memory().unwrap()
}

pub fn alice_store(password: &str) -> (KeyStore, KeyInfo) {
    let store = in_memory_store();
    let params = key::GenerateKeyParams {
        uids: vec!["Alice <alice@example.com>".into()],
        subkey_flags: wecanencrypt::SubkeyFlags::all(),
        ..Default::default()
    };
    let info = key::generate_and_import(&store, params, &pw(password)).unwrap();
    (store, info)
}
