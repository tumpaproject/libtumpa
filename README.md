# libtumpa

Shared tumpa library: high-level OpenPGP key, smartcard, and keystore
operations on top of [`wecanencrypt`].

libtumpa owns the code that was previously duplicated across
[`tumpa-cli`](https://github.com/tumpaproject/tumpa-cli)'s `store.rs` /
`gpg/*` modules and [`tumpa`](https://github.com/tumpaproject/tumpa)'s
`src-tauri/commands/*`: key resolution, usability checks, the
high-level key lifecycle (generate, import, export, UID add/revoke,
expiry updates, password change, revocation), smartcard operations
(upload, admin, touch modes, card↔key linking via
`wecanencrypt.card_keys`), sign/verify/encrypt/decrypt with card-first
dispatch, and (optionally) WKD fetch + VKS upload/verify.

## Design

- **No UI.** Passphrases and card PINs are always supplied by the
  caller. Pinentry/terminal/agent acquisition stays in tumpa-cli.
- **Secrets are always zeroing.** Every function that takes a
  passphrase or a PIN requires `&Passphrase` (= `&Zeroizing<String>`)
  or `&Pin` (= `&Zeroizing<Vec<u8>>`). Raw `&str` / `&[u8]` won't
  compile.
- **Functional API.** Free functions over `&KeyStore`. Types are
  re-exported from `wecanencrypt` where possible.
- **Deployment-owned keystore identity.** On Unix, `store::open_keystore`
  creates explicitly named parent directories and database files with private
  `0700`/`0600` modes, rejecting group/other access and symlinks on those
  paths. A database named directly in the current directory validates only the
  file, preserving the library's existing behavior. The library deliberately
  does not enforce a file-owning UID because the legitimate owner varies for
  service accounts, containers, and managed mounts. Applications with an
  ownership policy must validate it before opening the keystore.

## Features

- `card` (default) — desktop smartcard operations via PC/SC
  (`wecanencrypt/card-pcsc`).
- `card-mobile` — use an application-provided smartcard transport
  (`wecanencrypt/card-external`). Disable default features to build
  without PC/SC.
- `network` — WKD fetch + keys.openpgp.org (VKS) upload / email
  verification. WKD connects directly over HTTPS without system proxies
  and requires a live, self-certified user ID matching the email address.

## Upgrading to 0.5.3

`verify_inline` now rejects expired and future-dated signatures and
signatures from keys that may not sign, as `verify_detached` already did.
In both functions, `verifier_fingerprint` is now always the key that
verified the signature. Earlier versions copied it from the signature, so
do not rely on fingerprints they reported.

## Upgrading to 0.5.2

If your application passes types such as `KeyStore` or `KeyInfo` between
libtumpa and a direct dependency on wecanencrypt, update that dependency
to `0.20` as well. You can also import these types from `libtumpa`.

On first open, wecanencrypt 0.20 upgrades older keystores to schema v10.
It rebuilds the subkey index from verified bindings and refreshes cached
display user IDs, expiry dates and revocation status. No manual re-import
is needed.

Bulk expiry updates skip revoked subkeys on both software keys and cards.
To renew specific subkeys, pass a full fingerprint (40 hex digits for V4
or 64 for V6) or a 16-digit hexadecimal key ID. Explicitly selecting a
revoked subkey fails the entire request.

## Quick start

```rust
use libtumpa::{key, store, KeyStore, Passphrase, SubkeyFlags};

let store = KeyStore::open_in_memory()?;
let pw = Passphrase::new("my-passphrase".into());

let info = key::generate_and_import(
    &store,
    key::GenerateKeyParams {
        uids: vec!["Alice <alice@example.com>".into()],
        subkey_flags: SubkeyFlags::all(),
        ..Default::default()
    },
    &pw,
)?;

let (key_data, _) = store.get_key(&info.fingerprint)?;
store::ensure_key_usable_for_signing(&info)?;
# Ok::<(), libtumpa::Error>(())
```

See the crate-level rustdoc for the full secret-handling contract and
the `sign::sign_detached` card-first / software-fallback closure API.

## Post-quantum software keys

Set `cipher_suite: libtumpa::CipherSuite::MlDsa65Ed25519` in the example
above to generate a V6 certificate. All six suites in
`libtumpa::key::PQC_V6_SUITES` are available even with
`default-features = false`. Classical suites still generate V4 keys.

| CipherSuite | Signing and authentication | Encryption |
| --- | --- | --- |
| `MlDsa65Ed25519` | ML-DSA-65 + Ed25519 | ML-KEM-768 + X25519 |
| `MlDsa87Ed448` | ML-DSA-87 + Ed448 | ML-KEM-1024 + X448 |
| `SlhDsaShake128s` | SLH-DSA-SHAKE-128s | ML-KEM-768 + X25519 |
| `SlhDsaShake128f` | SLH-DSA-SHAKE-128f | ML-KEM-768 + X25519 |
| `SlhDsaShake256s` | SLH-DSA-SHAKE-256s | ML-KEM-1024 + X448 |
| `Ed25519MlKem768` | Ed25519 (classical) | ML-KEM-768 + X25519 |

`Ed25519MlKem768` requires an encryption subkey. Keep V4 and V6
recipients in separate messages. Use full 64-digit V6 fingerprints for
primary keys and subkeys.

Certificates containing any of these post-quantum algorithms are
software-only, including those with a classical Ed25519 primary key.
Card discovery skips them. Explicit smartcard operations reject them
before PIN use or card reset.

## License

GPL-3.0-or-later.

[`wecanencrypt`]: https://crates.io/crates/wecanencrypt
