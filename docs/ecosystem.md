# OpenPGP dependency compatibility

libtumpa uses wecanencrypt 0.19.0 with its `keystore` and `pqc` features
in every build. The `card` and `card-mobile` features select transports
independently of software key support.

Keep the direct pgp dependency aligned with wecanencrypt. Both now use
pgp 0.23.0, so signature parsing and verification share the same packet
types. The revocation tests use rand 0.10 and pass a mutable RNG to
`SignatureConfig::from_key`.

Run `cargo test --locked --release --test pqc` to exercise all six V6
suites and `cargo audit --deny warnings` to check the lockfile.
