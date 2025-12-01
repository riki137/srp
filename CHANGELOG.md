# Changelog

## v3.0.0

### Go

- **Changed**: `NewTriplet` now returns `(Triplet, error)` instead of panicking on invalid input
- **Changed**: `SaltLength` increased from 12 to 16 bytes (aligned with JS)
- **Fixed**: Typo `ErrServerNoReady` → `ErrServerNotReady`
- **Added**: Input validation in `Server.Reset()` for username, salt, and verifier
- **Added**: Rate limiting guidance in SECURITY.md
- **Added**: Interoperability tests with RFC 5054 vectors
- **Added**: Makefile with `fmt`, `lint`, and `test` targets

### JavaScript

- **Added**: `generateSalt()` and `generateSaltWithLength()` helper functions
- **Added**: Input validation in `Client.initialize()` and `computeVerifier()`
- **Added**: Constants: `saltLength`, `minSaltLength`, `maxUsernameLength`, `maxPasswordLength`
- **Added**: RFC 5054 test vectors for interoperability testing
- **Added**: Makefile with `fmt`, `lint`, and `test` targets

## v2.0.1

- Updated import paths

## v1.1.2

- Minor fixes

## v1.1.1

- Restored JSON marshalling of Triplet

## v1.1.0

- Added `Server.Reset` and other minor improvements
- Added `Server.Save` for stateless architectures
- Introduced `Params` to separate DH group from hash and KDF

## v1.0.0

- Initial release
