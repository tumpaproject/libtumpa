# Dependency ecosystem status

Last reviewed: 2026-11-07. Versions were checked against the crates.io index
with `cargo outdated --depth 1` and the downloaded crate manifests.

## Updates applied

| Direct dependency | Previous lockfile | Updated lockfile |
| --- | --- | --- |
| wecanencrypt | 0.16.3 | 0.17.0 |
| pgp | 0.20.0 | 0.21.0 |
| dirs | 6.0.0 | 7.0.0 |
| log | 0.4.33 | 0.4.35 |
| rand (development) | 0.8.7 | 0.8.8 |
| reqwest | 0.13.4 | 0.13.5 |
| serde_json | 1.0.151 | 1.0.154 |
| thiserror | 2.0.19 | 2.0.21 |
| zeroize | 1.9.0 | 1.9.1 |

All remaining direct dependencies were already current. `cargo update` also
refreshed compatible transitive dependencies; the Cargo.lock diff records the
complete set. The wecanencrypt upgrade brings openpgp-card 0.7.0 (from 0.6.1)
and rusqlite 0.41.1 (from 0.39.0), among other changes.

wecanencrypt 0.17.0 requires pgp 0.21.0, so both direct requirements move
together to preserve shared OpenPGP types. Its card support still uses
card-backend 0.2, matching libtumpa's mobile backend. No source API migration
was needed. dirs 7 changes Windows `preference_dir` to use roaming application
data; libtumpa only calls `home_dir`, whose implementation is unchanged.

## Remaining direct dependency blocker

Final `cargo outdated --depth 1` output:

```text
Name  Project  Compat  Latest  Kind         Platform
rand  0.8.8    ---     0.10.3  Development  ---
```

| Consumer | Requirement from its published Cargo.toml |
| --- | --- |
| pgp 0.21.0 | rand = "0.8.6" |
| wecanencrypt 0.17.0 | rand = "0.8" |
| rand 0.8.8 | rand_core = "0.6.0" |

`src/revocation.rs` passes `rand::thread_rng()` to
`pgp::packet::SignatureConfig::from_key`, which requires pgp's
`rand::CryptoRng + rand::Rng` traits. rand 0.10 implements a different trait
generation and cannot replace 0.8 at that boundary. No probe was needed:
the published signature and manifest establish the mismatch. Revisit when
pgp adopts the newer RNG traits, and update wecanencrypt/pgp together as
required. Transitive rand 0.10.3 is independently required elsewhere in
the graph; its presence does not make it compatible with this test API.

## Unresolved security advisory

`cargo audit --deny warnings` reports **RUSTSEC-2026-0387** for
crypto-bigint 0.5.5: multiple timing variability issues in operations intended
to be constant-time. The reported fixed range is >=0.7.6. This finding was
present before the wecanencrypt/pgp upgrade and remains afterward. A temporary,
user-approved exception in `.cargo/audit.toml` suppresses this advisory while
upstream compatibility blocks the fix. It does not remediate the vulnerability.
The pre-existing RSA exception (RUSTSEC-2023-0071) is unchanged.

| Transitive consumer | Requirement from its published Cargo.toml |
| --- | --- |
| cx448 0.1.1 | crypto-bigint = "0.5.5" |
| elliptic-curve 0.13.8 | crypto-bigint = "0.5" |

pgp 0.21.0 requires cx448 0.1.1 and elliptic-curve 0.13, as well as the
0.13 generation of p256/p384/p521. wecanencrypt 0.17.0 also requires those
curve crates. Consequently, a lockfile-only update cannot select the fixed
crypto-bigint release. Resolution needs compatible upstream releases that
move these consumers to crypto-bigint >=0.7.6, or an upstream security
backport to the 0.5 series. Forcing unrelated crypto trait major versions
would not be a safe dependency update.

See the [upstream fix](https://github.com/RustCrypto/crypto-bigint/pull/1365).
Recheck with `cargo tree -i crypto-bigint` and `cargo audit --deny warnings`
after upstream updates, and remove the exception as soon as a compatible fix
is available. The configured audit skips this advisory, so a successful audit
does not establish that it has been fixed. This dependency refresh does not
resolve the advisory.

## Verification

- Compatible-update baseline: all-features build passed; 108 library tests
  passed before the wecanencrypt/pgp/dirs major updates.
- Final `cargo build --locked --all-features`: passed.
- Final `cargo test --locked --all-features`: 108 unit tests, 5 integration
  tests, and 4 documentation tests passed. The 11 tests requiring a physical
  card or jcecard emulator remained ignored; no test card was configured locally.
- `cargo test --locked --no-default-features --lib sign::tests::`: 14 passed.
- `cargo clippy --locked --no-default-features --all-targets -- -D warnings`:
  passed.
- `cargo clippy --locked --all-features --all-targets -- -D warnings`: passed.
- `RUSTDOCFLAGS='-D warnings' cargo doc --locked --all-features --no-deps`:
  passed.
- `cargo fmt --all -- --check` and `git diff --check`: passed.
- `cargo audit --deny warnings`: initially failed with the crypto-bigint
  advisory above, both before and after the major updates. A subsequent
  temporary exception suppresses that advisory; rerunning the command passed.
  Audit results now reflect the configured exceptions rather than remediation.

Checks were run on Linux with rustc 1.98.0. Windows/macOS behavior and real
card operations still need the corresponding CI/hardware coverage.
