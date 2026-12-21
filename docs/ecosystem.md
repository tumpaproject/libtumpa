# OpenPGP dependency compatibility

libtumpa uses wecanencrypt 0.19.1 with its `keystore` and `pqc` features
in every build. The `card` and `card-mobile` features select transports
independently of software key support.

Keep the direct pgp dependency aligned with wecanencrypt. Both now use
pgp 0.23.0, so signature parsing and verification share the same packet
types. The revocation tests use rand 0.10 and pass a mutable RNG to
`SignatureConfig::from_key`.

## Dependency check on 2026-12-21

`cargo update` upgraded wecanencrypt from 0.19.0 to 0.19.1 and refreshed
23 transitive dependencies, including tokio 1.55.0, rustls 0.23.49 and
aws-lc-rs 1.20.0. `cargo outdated --depth 1 --features card,card-mobile,network`
reported no outdated direct dependencies.

The card backend still pulls in sha2 0.10 through openpgp-card 0.7.4.
Its digest 0.10 dependency uses crypto-common 0.1.7, which requires
`generic-array = "=0.14.7"`. Cargo can select 0.14.9 once that exact
requirement is relaxed or the card backend moves off digest 0.10.

`cargo test --locked --all-features`, `cargo test --locked --release --test pqc`
and `cargo audit --deny warnings` passed. A keystore created with
wecanencrypt 0.19.0 had a stale V4 expiry cleared on upgrade. Adding a
user ID, reopening the store, signing and verifying all succeeded.
