# Changelog

## [0.5.0] - 2026-12-10

### Breaking changes

- Key generation, software and card expiry updates, and key metadata now use
  `jiff::Timestamp` in place of `chrono::DateTime<Utc>`. Callers can use
  `jiff::Timestamp::now()` for the current time or parse an RFC 3339 string.

### Changed

- Update wecanencrypt to 0.18.0 and pgp to 0.22.0. Refresh the remaining
  compatible dependencies. Revocation tests use rand 0.8.8 for compatibility
  with pgp's signing API.
- Refresh the pinned GitHub Actions for CI, security audits, and publishing,
  and update sccache to 0.21.0.

### Security

- Add an audit exception for RUSTSEC-2026-0620 while pgp requires
  curve25519-dalek 4. The existing crypto-bigint and RSA exceptions still apply.

## [0.4.6] - 2026-11-07

### Changed

- Update wecanencrypt to 0.17.0, pgp to 0.21, and dirs to 7.
- Refresh compatible dependencies in Cargo.lock.

### Security

- Temporarily except RUSTSEC-2026-0387 from the dependency audit while
  upstream dependencies require crypto-bigint 0.5. The vulnerability remains
  unresolved; remove the exception when a compatible fix becomes available.
- Run the security audit when its configuration changes.
