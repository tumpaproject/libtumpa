# OpenPGP dependency compatibility

libtumpa 0.5.3 uses wecanencrypt 0.20.1 or later with its `keystore` and
`pqc` features in every build. The `card` and `card-mobile` features select
transports independently of software key support.

Keep the direct pgp dependency aligned with wecanencrypt. Both now use
pgp 0.23.1, so signature parsing and verification share the same packet
types. The revocation tests use rand 0.10 and pass a mutable RNG to
`SignatureConfig::from_key`.

Signature verification needs `verify_bytes_detached_signer`, which
wecanencrypt added in 0.20.1.

## Dependency check on 2026-12-29

The lockfile updates wecanencrypt from 0.19.1 to 0.20.0 and pgp from
0.23.0 to 0.23.1. Confirm the shared
pgp version with `cargo tree --locked --all-features -i pgp`.

The card backend still pulls in sha2 0.10 through openpgp-card 0.7.4.
Its digest 0.10 dependency uses crypto-common 0.1.7, which requires
`generic-array = "=0.14.7"`. Cargo can select 0.14.9 once that exact
requirement is relaxed or the card backend moves off digest 0.10.

## Keystore compatibility

Opening a keystore from libtumpa 0.5.1 migrates it from schema v7 to v10
(`20261226`). The index now stores each verified binding under the pair
of primary and subkey fingerprints. Signing subkeys also need a verified
back-signature. The migration refreshes cached expiry and revocation
information and selects a display user ID from live self-certifications.
Use `KeyStore::get_key_info` for current user ID validity.

The 0.5.2 upgrade check used a 0.5.1 keystore containing a V4 Cv25519 key
and a V6 MlDsa65Ed25519 key. Subkey lookup, signing, verification,
encryption and decryption passed for both keys on migration and again
after reopening the database. SQLite integrity and foreign key checks
passed before and after the upgrade.
