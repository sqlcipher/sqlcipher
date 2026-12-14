# SQLCipher Change Log
Notable changes to this project are documented in this file.

## [5.0.0-rc.1] - (Dec 2026 - [5.0.0-rc.1 changes])
***WARNING***: This release candidate includes major functional, API, and  behavioral changes that are NOT COMPATIBLE
with SQLCipher 4 and earlier by default. Migration and backwards-compatibility options are available
but require application code changes. This should only be used for beta testing at this time, not in
production releases.

- Update to include changes from SQLCipher 4.22.0 and SQLite 3.55.0

**IMPORTANT NOTE**: This release contains API, ABI, and library behavioral changes.
Library integrators that manage `SONAME` are advised to update the version at build time
using `-soname` or `./configure --soname` for this release.


## [5.0.0-rc] - (Dec 2026 - [5.0.0-rc changes])
***WARNING***: This release candidate includes major functional, API, and  behavioral changes that are NOT COMPATIBLE
with SQLCipher 4 and earlier by default. Migration and backwards-compatibility options are available
but require application code changes. This should only be used for beta testing at this time, not in
production releases.

- Refuse keying operations in an active transaction and place the database into a permanent error state
- Normalize errors returned by `sqlcipher_process_page` to satisfy pager requirements
- Adjust error for first page decrypt failure when the key has already been used to report
  `SQLITE_CORRUPT` instead of `SQLITE_NOTADB`
- Fix plaintext-to-encrypted rekey so it works when other databases are attached

**IMPORTANT NOTE**: This release contains API, ABI, and library behavioral changes.
Library integrators that manage `SONAME` are advised to update the version at build time
using `-soname` or `./configure --soname` for this release.

## [5.0.0-beta.1] - (Oct 2026 - [5.0.0-beta.1 changes])

***WARNING***: This beta includes major functional, API, and  behavioral changes that are NOT COMPATIBLE
with SQLCipher 4 and earlier by default. Migration and backwards-compatibility options are available
but require application code changes. This should only be used for beta testing at this time, not in
production releases.

- Changes architecture to use codec
- Adjusts KDF iteration back to 256K
- Rekey support for databases in WAL mode with concurrent connections
- Journal spill behavior is now locked down to prevent plaintext writes
- Fixed a bug where `cipher_hmac_fast_kdf` could write the page HMAC past the reserved area
- Improved error handling and reporting for rekey failures
- Fixed shared cache connections for encrypted databases
- Added `PRAGMA cipher_selftest` for verifying internal implementations

**IMPORTANT NOTE**: This release contains API, ABI, and library behavioral changes.
Library integrators that manage `SONAME` are advised to update the version at build time
using `-soname` or `./configure --soname` for this release.

## [5.0.0-beta] - (Sep 2026 - [5.0.0-beta changes])

***WARNING***: This beta includes major functional, API, and  behavioral changes that are NOT COMPATIBLE
with SQLCipher 4 and earlier by default. Migration and backwards-compatibility options are available
but require application code changes. This should only be used for beta testing at this time, not in
production releases.

- Replaces the pager Codec hook with SQLite Virtual Filesystem (VFS) shims
- Reverts many files previously modified by SQLCipher to unmodified SQLite sources
- Makes AEAD encryption using AES-256-GCM the new default, with per-page subkeys
  derived by a KBKDF (replacing AES-256-CBC+HMAC-SHA512)
- Expands `sqlcipher_provider` interface with AEAD, KBKDF, metadata, and self-test functions
- Adds AEAD and KBKDF implementations to the OpenSSL and LibTomCrypt providers
- Adds `PRAGMA cipher_aead` / `PRAGMA cipher_default_aead` to turn AEAD mode on or off
- Adds `PRAGMA cipher_hmac_fast_kdf` / `PRAGMA cipher_default_hmac_fast_kdf` to control
  the use of legacy HMAC key derivation logic
- Adds `PRAGMA rekey` support for converting plaintext databases to encrypted and vice versa
- Shields rollback journal and WAL checksum values calculated over plaintext page content
- Increases default page size to 8192 bytes (from 4096)
- Increases default PBKDF2-HMAC-SHA512 iterations to 512,000 (from 256,000)
- Adds a reference test database (`sqlcipher-5.0-testkey.db`) for the v5 format
- __BREAKING CHANGE__: The default AEAD mode, 8192 byte page size, and KDF iterations are NOT
  backwards-compatible with previous SQLCipher v4 databases by default. Use `PRAGMA cipher_compatibility`
  to open old databases or `PRAGMA cipher_migrate` to convert them.
- __BREAKING CHANGE__: Requires `-DSQLITE_USE_URI` and `-DSQLITE_DIRECT_OVERFLOW_READ=0` at compile time
- __BREAKING CHANGE__: Keying `:memory:` databases is now an explicit misuse error
- __BREAKING CHANGE__: Removes all historically deprecated PRAGMA settings: `cipher_store_pass`, `cipher`,
  `fast_kdf_iter`, `cipher_hmac_pgno`, `cipher_hmac_salt_mask`, `rekey_cipher`, and `rekey_kdf_iter`
- __BREAKING CHANGE__: Renames internal functions in `sqlcipher.h` (not part of the SQLite API) as
  part of the VFS redesign
- __BREAKING CHANGE__: Makes the CommonCrypto provider deprecated and requires a special override
    define to compile it. The CommonCrypto does not support GCM so it can't be used with the new AEAD default.
- __BREAKING CHANGE__: Includes SQLCipher at compile time by default, so it is no longer necessary to define
    the `SQLITE_HAS_CODEC` macro. SQLCipher can be disabled using `OMIT_SQLCIPHER` instead.

**IMPORTANT NOTE**: This release contains API, ABI, and library behavioral changes.
Library integrators that manage `SONAME` are advised to update the version at build time
using `-soname` or `./configure --soname` for this release.

## [4.22.0] - (December 2026 - [4.22.0 changes])
- Update baseline to SQLite 3.55.0
- Fix `PRAGMA cipher_migrate` following the rebase on SQLite 3.55.0
- Register `sqlcipher_export()` at connection initialization to ensure it is
  available on all connections
- Improve error handling in rekey operation

## [4.21.0] - (December 2026 - [4.21.0 changes])
- Fix a rare cache corruption where the rollback of a schema modification could cause
  the statements to fail with `SQLITE_CORRUPT` while the underlying database is intact
- Allow initialization using the `SQLITE_EXTRA_INIT_MUTEXED` macro to avoid a race
  condition between concurrent connection (note that `SQLITE_EXTRA_INIT` is still required)
- Block `PRAGMA cipher_migrate` when the main database is read-only
- Keep URI parameters when `cipher_migrate` reopens the main database
- When using VFS database file preallocation, generate the random salt when the
  first page is encrypted, prior to a read operation
- Skip automatic cleanup when keyed connections remain open at process exit
- Improve reliability of the CommonCrypto provider version fetch
- Adjust trace level `sqlcipher` log format for memory allocation
- Block and refuse to process if there is a page size mismatch between a
  plaintext header and the current SQLCipher context

## [4.20.0] - (October 2026 - [4.20.0 changes])
- Update SQLite baseline to 3.54.1
- Avoid deferred error when `PRAGMA cipher_migrate` fails before migrating
- Skip the `.fini_array` finalizer on WebAssembly

## [4.19.0] - (September 2026 - [4.19.0 changes])
- Report an error if a database is opened with an invalid hexkey URI parameter 
- Include provider error code in KDF error message
- Fix escaping of migration file names
- Fix escaping of database aliases in `sqlcipher_export()`
- Avoid returning NULL rows when from `cipher_settings` if allocation fails
- Adjust behavior for permanent error states
- Avoid leaking partially initialized context if an initialization error occurs
- Fix error reporting for failed rekey operations
- Improve consistency of internal memory utilization tracking

## [4.18.0] - (August 2026 - [4.18.0 changes])
- Update baseline to SQLite 3.53.4
- Add comment clarifying intent of `crypto_openssl.c`
- Fix relocation truncated to fit error for optimized GCC builds
- Avoid allocating memory on Windows during log writes which could cause a crash on Windows
  under non-default log settings with `PRAGMA cipher_memory_security = ON`

## [4.17.0] - (July 2026 - [4.17.0 changes])
- Update baseline to SQLite 3.53.3
- Normalize error behavior for incorrect keys when first operation attempts to modfiy the schema
- Improve error detection, propagation, and fix fortuna reinitialization in LibTomCrypt provider
- Improve thread safety for debug memory counters and xoshiro state
- Add optional `SQLCIPHER_OMIT_MALLOC` macro to improve testability with Address Sanitizer
- Numerous miscellaneous fixes and general improvements

## [4.16.0] - (May 2026 - [4.16.0 changes])
- Update baseline to SQLite 3.53.1
- Allocate LTC temp variables on stack
- Omit extra warn-level log on lock failure

## [4.15.0] - (April 2026 - [4.15.0 changes])
- Update baseline to SQLite 3.53.0
- Sanitize source database name passed to `sqlcipher_export` (reported by
  Dima Petschke from Deutsche Telekom Security GmbH)
- Improve error handling in `sqlcipher_extra_init`
- Remove const from pzErrMesg in `sqlcipher_export_init` (issue #590)
- Minor code cleanups

## [4.14.0] - (March 2026 - [4.14.0 changes])
- Updates baseline to SQLite 3.51.3
- Restores and improves upon LibTomCrypto provder
- Minor test improvements

## [4.13.0] - (January 2026 - [4.13.0 changes])
- Updates baseline to SQLite 3.51.2
- Corrects encoding for `sqlcipher_export()` function registration

## [4.12.0] - (December 2025 - [4.12.0 changes])
- Updates baseline to SQLite 3.51.1
- Adds `PRAGMA cipher_status` so applications can verify a database handle is using encryption
- Improves guards against key/rekey/attach misuse
- Adds criteria for `PRAGMA cipher_migrate` tests
- Fixes check for `__has_feature` macro to separate it from use
- Fixes CHANGELOG.md markdown formatting, typos, and inline code snippets
- Fixes conditional in SQLCipher pragma handling
- Removes deprecated providers for LibTomCrypt and NSS
- Removes unnecessary shutdown and URI config changes in core tests
- Ensures all test suite database handles are closed before delete

## [4.11.0] - (October 2025 - [4.11.0 changes])
- Converts log output to UTF-16 when writing to stdout or stderr on Windows
- Fixes scope issues to allow `--disable-amalgamation` to work properly
- Replaces fortuna seeding mechanism for libtomcrypt with `rng_get_bytes()`
- Removes CocoaPods support (`SQLCipher.podspec.json`)
- Fixes includes and macros to support non-amalgamated builds
- Fixes check for `__has_feature` to resolve issue with compilers that don't support it
- Corrects return value from `sqlcipher_fprintf`
- Fixes use of provider `free_ctx`
- Fixes some compiler warnings

## [4.10.0] - (August 2025 - [4.10.0 changes])
- Updates baseline to SQLite 3.50.4
- Allows compile time override of default log level via `SQLCIPHER_LOG_LEVEL_DEFAULT` macro
- Fixes issue building with `-fsanitize=address` on macOS
- Fixes detection of CommonCrypto version on macOS
- Improves CommonCrypto version detection on iOS

## [4.9.0] - (May 2025 - [4.9.0 changes])
- Updates baseline to upstream SQLite 3.49.2
- Removes use of static mutex in `sqlcipher_extra_shutdown()`

## [4.8.0] - (April 2025 - [4.8.0 changes])
- Fixes regression in `PRAGMA cipher_migrate` where an error would be thrown when migrating a current-version database
- Adds selective locking in critical sections of the library for shared cache connections (Note: use of shared cache is still strongly discouraged)
- Standardizes initial private heap size to 48KB to ensure `mlock` under constrained limits
- Removes changes to windows working set sizes
- Improvements to logging of memory stats and other cleanup

## [4.7.0] - (March 2025 - [4.7.0 changes])
- Updates baseline to upstream SQLite 3.49.1, including complete upstream SQLite refactoring of build system to use autosetup
- Significantly refactors and optimizes library initialization and cleanup
- Allocates majority of requisite memory at startup to improve memory locking on constrained platforms (i.e. Android and Windows) and reduce fragmentation
- Expands `sqlcipher_provider` interface to include `init` and `shutdown` functions
- Adds support for `.recover` shell command on corrupt databases with a full plaintext first page
- Performs fast random overwrite of freed memory segments for improved security
- Adds basic obfuscation of context key material for improved security
- Generates keyspecs dynamically on demand instead of storing them
- Expands keyspec/raw key format to accept key, HMAC key, and salt
- Improves error handling in `sqlcipher_export()` and `PRAGMA cipher_migrate`
- Allows setting custom compile-time default cryptographic provider via the `SQLCIPHER_CRYPTO_CUSTOM` macro
- Removes support for end-of-life OpenSSL versions older than 3.0
- __BREAKING CHANGE__: `SELECT` statements (now also including schema independent queries like `SELECT 1`) cannot be executed on encrypted databases prior to setting the database key (behavior inherited from upstream SQLite)
- __BREAKING CHANGE__: Renames `configure` flag `--enable-tempstore=yes` to `--with-tempstore=yes` for alignment with SQLite (change required for upstream SQLite autosetup)
- __BREAKING CHANGE__: Renames default executable and library build outputs from `sqlcipher` and `libsqlcipher` to `sqlite3` and `libsqlite3` (for alignment with SQLite)
- __BREAKING CHANGE__: Removes `configure` flag `--with-crypto-lib` (replace with appropriate `-DSQLCIPHER_CRYPTO_*` CFLAG)
- __BREAKING CHANGE__: Requires defining `SQLITE_EXTRA_INIT=sqlcipher_extra_init` and `SQLITE_EXTRA_SHUTDOWN=sqlcipher_extra_shutdown` at compile time for optimized library initialization and cleanup
- __BREAKING CHANGE__: Enforces thread safe mode (i.e. `SQLITE_THREADSAFE` of 1 or 2) and temporary storage (i.e. `SQLITE_TEMP_STORE` of 2 or 3) settings at compile time

## [4.6.1] - (August 2024 - [4.6.1 changes])
- Updates baseline to upstream SQLite 3.46.1
- Significant refactor to merge `crypto.h`, `crypto.c`, and `crypto_impl.c` into a single `sqlcipher.c` source file for simplicity.
- Updates minimum working set size on windows to increase lockable pages
- Adds new `PRAGMA cipher_log_source` for filtering log output on higher verbosity levels
- Improves log output by including the log level and source prior to message
- Improves error logging in `PRAGMA cipher_migrate`
- Fixes issue where log level and target would be overwritten if set prior to initialization
- Corrects Podspec license element to use specific BSD 3 Clause
- Fixes default log output to console for macOS

## [4.6.0] - (May 2024 - [4.6.0 changes])
- Sets default log level to WARN
- Sends default log output to: logcat for Android; Console for iOS and macOS; and stderr for all other platforms
- General improvements to log level assignments, output, and sanitization
- Fixes Apple Privacy Manifest by removing empty NSPrivacyCollectedDataType from PrivacyInfo.xcprivacy
- Moves Swift support defines for podspec user_target_xcconfig so they only apply to the consuming project

## [4.5.7] - (April 2024 - [4.5.7 changes])
- Updates baseline to upstream SQLite 3.45.3
- Adds "device" logging and profile target using `os_log` for Apple (and logcat on Android)
- Fixes issues compiling with `SQLITE_OMIT_LOG`
- Fixes malformed man page caused by old merge conflict
- Updates podspec for current Xcode versions, improved Swift support, and Privacy Manifest

## [4.5.6] - (January 2024 - [4.5.6 changes])
- Updates baseline to upstream SQLite 3.44.2
- Improves `PRAGMA cipher_integrity_check` to report expected page size if invalid
- Implements `PRAGMA page_size` compatibility with `PRAGMA cipher_page_size` so both will operate properly on encrypted databases
- Updates `LICENSE.md` with SQLCipher license to avoid ambiguity and remove redundancy

## [4.5.5] - (August 2023 - [4.5.5 changes])
- Updates baseline to upstream SQLite 3.42.0
- Do not allow key to be changed on a connection after it has been successfully used for an encryption or decryption operation to prevent accidental database corruption
- Raise an error if a rekey operation is attempted on an unencrypted database
- Raise an error when a key or rekey operation is passed an empty key
- Minor improvements to constant time functions
- Miscellaneous code and comment cleanup

## [4.5.4] - (April 2023 - [4.5.4 changes])
- Updates baseline to upstream SQLite 3.41.2
- Updates minimum Apple SDK versions in podspec for new Xcode compatibility
- Return runtime OpenSSL version from `PRAGMA cipher_provider_version` (instead of hardcoded value)
- Adds guard against zero block size and crash if cryptographic provider initialization fails
- When an ATTACH occurs creating a new encrypted database as the first operation after keying the main database, the new database will have the same salt value.

## [4.5.3] - (December 2022 - [4.5.3 changes])
- Updates baseline to upstream SQLite 3.39.4

## [4.5.2] - (August 2022 - [4.5.2 changes])
- Updates source code baseline to upstream SQLite 3.39.2
- Simplifies OpenSSL version conditional code
- Fixes issue where `PRAGMA cipher_memory_security` could report OFF when it was actually ON
- Fixes unfreed OpenSSL allocation when compiled against version 3
- Fixes support for building against recent versions of BoringSSL

## [4.5.1] - (March 2022 - [4.5.1 changes])
- Updates source code baseline to upstream SQLite 3.37.2
- Adds `PRAGMA cipher_log` and `PRAGMA cipher_log_level` features to allow logging of TRACE, DEBUG, INFO, WARN, and ERROR messages to stdout, stderr, file, or logcat
- Modifies `PRAGMA cipher_profile` to use `sqlite3_trace_v2` and adds logcat target for Android
- Updates OpenSSL provider to use `EVP_MAC` API with version 3+
- Adds new `PRAGMA cipher_test_on`, `PRAGMA cipher_test_off`, and `PRAGMA cipher_test_rand` (available when compiled with `-DSQLCIPHER_TEST`) to facilitate simulation of error conditions
- Fixes `PRAGMA cipher_integrity_check` to work properly with databases larger that 2GB
- Fixes missing `munlock` before free for context internal buffer (thanks to Fedor Indutny)

## [4.5.0] - (October 2021 - [4.5.0 changes])
- Updates baseline to upstream SQLite 3.36.0
- Changes the enhanced memory security feature to be DISABLED by default; once enabled by `PRAGMA cipher_memory_security = ON`, it can't be turned off for the lifetime of the process
- Changes `PRAGMA cipher_migrate` to permanently enter an error state if a migration fails
- Fixes memory locking/unlocking issue with realloc implementation on hardened runtimes when memory security is enabled
- Fixes `PRAGMA cipher_migrate` to clean up the temporary database if a migration fails
- Removes logging of non-string pointers when compiling with trace level logging

## [4.4.3] - (February 2021 - [4.4.3 changes])
- Updates baseline to upstream SQLite 3.34.1
- Fixes `sqlcipher_export` handling of NULL parameters
- Removes randomization of rekey-delete tests to avoid false test failures
- Changes internal usage of `sqlite_master` to `sqlite_schema`
- Omits unused profiling function under certain defines to avoid compiler warnings

## [4.4.2] - (November 2020 - [4.4.2 changes])
- Improves error handling to resolve potential corruption if an encryption operation failed while operating in WAL mode
- Changes to OpenSSL library cryptographic provider to reduce initialization complexity
- Adjust `cipher_integrity_check` to skip locking page to avoid a spurious error report for very large databases
- Miscellaneous code and comment cleanup

## [4.4.1] - (October 2020 - [4.4.1 changes])
- Updates baseline to upstream SQLite 3.33.0
- Fixes double-free bug in `cipher_default_plaintext_header_size`
- Changes SQLCipher tests to use suite runner
- Improvement to `cipher_integrity_check` tests to minimize false negatives
- Deprecates `PRAGMA cipher_store_pass`

## [4.4.0] - (May 2020 - [4.4.0 changes])
- Updates baseline to upstream SQLite 3.31.0
- Adjusts shell to report SQLCipher version alongside SQLite version
- Fixes various build warnings under several compilers
- Removes unused id and status functions from provider interface

## [4.3.0] - (November 2019 - [4.3.0 changes])
- Updates baseline to upstream SQLite 3.30.1
- `PRAGMA key` now returns text result value "ok" after execution
- Adjusts backup API so that encrypted to encrypted backups are permitted
- Adds NSS crypto provider implementation
- Fixes OpenSSL provider compatibility with BoringSSL
- Separates memory related traces to reduce verbosity of logging
- Fixes output of `PRAGMA cipher_integrity_check` on big endian platforms
- Cryptographic provider interface cleanup
- Rework of mutex allocation and management
- Resolves miscellaneous build warnings
- Force error state at database pager level if SQLCipher initialization fails

## [4.2.0] - (May 2019 - [4.2.0 changes])
- Adds `PRAGMA cipher_integrity_check` to perform independent verification of page HMACs
- Updates baseline to upstream SQLite 3.28.0
- Improves `PRAGMA cipher_migrate` to handle keys containing non-terminating zero bytes

## [4.1.0] - (March 2019 - [4.1.0 changes])
- Defer reading salt from header until key derivation is triggered
- Clarify usage of `sqlite3_rekey` for plaintext databases in header
- Normalize attach behavior when key is not yet derived
- Adds `PRAGMA cipher_settings` to query current database codec settings
- Adds `PRAGMA cipher_default_settings` to query current default SQLCipher options
- `PRAGMA cipher_hmac_pgno` is now deprecated
- `PRAGMA cipher_hmac_salt_mask` is now deprecated
- `PRAGMA fast_kdf_iter` is now deprecated
- Improve `sqlcipher_export` routine and restore all database flags
- Clear codec data buffers if a cryptographic provider operation fails
- Disable backup API for encrypted databases (this was previously documented as not-working and non-supported, but will now explicitly error out on initialization)
- Updates baseline to upstream SQLite 3.27.2

## [4.0.1] - (December 2018 - [4.0.1 changes])
- Based on upstream SQLite 3.26.0 (addresses SQLite “Magellan” issue)
- Adds `PRAGMA cipher_compatibility` and `PRAGMA cipher_default_compatibility` which automatically configure appropriate compatibility settings for the specified SQLCipher major version number
- Filters attach statements with `KEY` parameters from readline history
- Fixes crash in command line shell with empty input (i.e. ^D)
- Fixes warnings when compiled with strict-prototypes

## [4.0.0] - (November 2018 - [4.0.0 changes])
### Changed
- Default page size for databases increased to 4096 bytes (up from 1024) *
- Default PBKDF2 iterations increased to 256,000 (up from 64,000) *
- Default KDF algorithm is now PBKDF2-HMAC-SHA512 (from PBKDF2-HMAC-SHA1) *
- Default HMAC algorithm is now HMAC-SHA512 (from HMAC-SHA1) *
- `PRAGMA cipher` is now disabled and no longer supported (after multi-year deprecation) *
- `PRAGMA rekey_cipher` is now disabled and no longer supported *
- `PRAGMA rekey_kdf_iter` is now disabled and no longer supported *
- By default all memory allocated internally by SQLite is wiped before it is freed
- `PRAGMA cipher_memory_security`: allows full memory wiping to be disabled for performance when the feature is not required
- `PRAGMA cipher_kdf_algorithm`, `PRAGMA cipher_default_kdf_algorithm` to control KDF algorithm selection between PBKDF2-HMAC-SHA1, PBKDF2-HMAC-SHA256 and PBKDF2-HMAC-SHA512
- `PRAGMA cipher_hmac_algorithm`, `PRAGMA cipher_default_hmac_algorithm` to control HMAC algorithm selection between HMAC-SHA1, HMAC-SHA256 and PBKDF2-HMAC-SHA512
- Based on upstream SQLite 3.25.2
- When compiled with readline support, `PRAGMA key` and `PRAGMA rekey` lines will no longer be
  saved to history
- Adds second optional parameter to `sqlcipher_export` to specify source database to
  support bidirectional exports
- Fixes compatibility with LibreSSL 2.7.0+
- Fixes compatibility with OpenSSL 1.1.x
- Simplified and improved performance for `PRAGMA cipher_migrate` when migrating older database versions
- Refactoring of SQLCipher tests into separate files by test type
- `PRAGMA cipher_plaintext_header_size` and `PRAGMA cipher_default_plaintext_header_size`: allocates a portion of the database header which will not be encrypted to allow identification as a SQLite database
- `PRAGMA cipher_salt`: retrieve or set the salt value for the database
- Adds Podspec for using tagged versions of SQLCipher
- Define `SQLCIPHER_PROFILE_USE_FOPEN` for WinXP support
- Improved error handling for cryptographic providers
- Improved memory handling for `PRAGMA` commands that return values
- Improved version reporting to assist with identification of distribution
- Major rewrite and simplification of internal codec and pager extension
- Fixes compilation with `--disable-amalgamation`
- Removes `sqlcipher.xcodeproj` build support

## [3.4.2] - (December 2017 - [3.4.2 changes])
### Added
- Added support for building with LibreSSL

### Changed
- Merge upstream SQLite 3.20.1
- Text strings for `SQLITE_ERROR` and `SQLITE_NOTADB` changed to match upstream SQLite
- Remove static modifier for codec password functions
- Page alignment for `mlock`
- Fix segfault in `sqlcipher_cipher_ctx_cmp` during rekey operation
- Fix `sqlcipher_export` and `PRAGMA cipher_migrate` when tracing API in use
- Validate codec page size when setting
- Guard OpenSSL initialization and cleanup routines
- Allow additional linker options to be passed via command line for Windows platforms

## [3.4.1] - (December 2016 - [3.4.1 changes])
### Added
- Added support for OpenSSL 1.1.0

### Changed
- Merged upstream SQLite 3.15.2

## [3.4.0] - (April 2016 - [3.4.0 changes])
### Added
- Added `PRAGMA cipher_provider_version`

### Changed
- Merged upstream SQLite 3.11.0

### Deprecated
- Deprecated `PRAGMA cipher` command

## [3.3.1] - (July 2015 - [3.3.1 changes])
### Changed
- Merge upstream SQLite 3.8.10.2
- Fixed segfault when provided an invalid cipher name
- Check for codec context when performing `PRAGMA cipher_store_pass`
- Remove extraneous null check in `PRAGMA cipher_migrate`

## [3.3.0] - (March 2015 - [3.3.0 changes])
### Added
- Added FIPS API calls within the OpenSSL crypto provider
- `PRAGMA cipher_default_page_size` - support for attaching non-default page sizes

### Changed
- Merged upstream SQLite 3.8.8.3

## [3.2.0] - (September 2014 - [3.2.0 changes])
### Added
- Added `PRAGMA cipher_store_pass`

### Changed
- Merged upstream SQLite 3.8.6
- Renamed `README` to `README.md`

## [3.1.0] - (April 2014 - [3.1.0 changes])
### Added
- Added `PRAGMA cipher_profile`

### Changed
- Merged upstream SQLite 3.8.4.3

## [3.0.1] - (December 2013 - [3.0.1 changes])
### Added
- Added `PRAGMA cipher_add_random` to source external entropy

### Changed
- Fix `PRAGMA cipher_migrate` to handle passphrases longer than 64 characters & raw keys
- Improvements to the libtomcrypt provider

## [3.0.0] - (November 2013 - [3.0.0 changes])
### Added
- Added `PRAGMA cipher_migrate` to migrate older database file formats

### Changed
- Merged upstream SQLite 3.8.0.2
- Remove usage of `VirtualLock/Unlock` on WinRT and Windows Phone
- Ignore HMAC read during Btree file copy
- Fix lib naming for pkg-config
- Use _v2 version of `sqlite3_key` and `sqlite3_rekey`
- Update xcodeproj file

### Security
- Change KDF iteration length from 4,000 to 64,000

[5.0.0-rc.1]: https://github.com/sqlcipher/sqlcipher/tree/v5.0.0-rc.1
[5.0.0-rc.1 changes]: https://github.com/sqlcipher/sqlcipher/compare/v5.0.0-rc...v5.0.0-rc.1
[5.0.0-rc]: https://github.com/sqlcipher/sqlcipher/tree/v5.0.0-rc
[5.0.0-rc changes]: https://github.com/sqlcipher/sqlcipher/compare/v5.0.0-beta.1...v5.0.0-rc
[5.0.0-beta.1]: https://github.com/sqlcipher/sqlcipher/tree/v5.0.0-beta.1
[5.0.0-beta.1 changes]: https://github.com/sqlcipher/sqlcipher/compare/v5.0.0-beta...v5.0.0-beta.1
[5.0.0-beta]: https://github.com/sqlcipher/sqlcipher/tree/v5.0.0-beta
[5.0.0-beta changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.19.0...v5.0.0-beta
[4.22.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.22.0
[4.22.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.21.0...v4.22.0
[4.21.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.21.0
[4.21.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.20.0...v4.21.0
[4.20.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.20.0
[4.20.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.19.0...v4.20.0
[4.19.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.19.0
[4.19.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.18.0...v4.19.0
[4.18.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.18.0
[4.18.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.17.0...v4.18.0
[4.17.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.17.0
[4.17.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.16.0...v4.17.0
[4.16.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.16.0
[4.16.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.15.0...v4.16.0
[4.15.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.15.0
[4.15.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.14.0...v4.15.0
[4.14.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.14.0
[4.14.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.13.0...v4.14.0
[4.13.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.13.0
[4.13.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.12.0...v4.13.0
[4.12.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.12.0
[4.12.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.11.0...v4.12.0
[4.11.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.11.0
[4.11.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.10.0...v4.11.0
[4.10.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.10.0
[4.10.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.9.0...v4.10.0
[4.9.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.9.0
[4.9.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.8.0...v4.9.0
[4.8.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.8.0
[4.8.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.7.0...v4.8.0
[4.7.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.7.0
[4.7.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.6.1...v4.7.0
[4.6.1]: https://github.com/sqlcipher/sqlcipher/tree/v4.6.1
[4.6.1 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.6.0...v4.6.1
[4.6.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.6.0
[4.6.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.5.7...v4.6.0
[4.5.7]: https://github.com/sqlcipher/sqlcipher/tree/v4.5.7
[4.5.7 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.5.6...v4.5.7
[4.5.6]: https://github.com/sqlcipher/sqlcipher/tree/v4.5.6
[4.5.6 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.5.5...v4.5.6
[4.5.5]: https://github.com/sqlcipher/sqlcipher/tree/v4.5.5
[4.5.5 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.5.4...v4.5.5
[4.5.4]: https://github.com/sqlcipher/sqlcipher/tree/v4.5.4
[4.5.4 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.5.3...v4.5.4
[4.5.3]: https://github.com/sqlcipher/sqlcipher/tree/v4.5.3
[4.5.3 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.5.2...v4.5.3
[4.5.2]: https://github.com/sqlcipher/sqlcipher/tree/v4.5.2
[4.5.2 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.5.1...v4.5.2
[4.5.1]: https://github.com/sqlcipher/sqlcipher/tree/v4.5.1
[4.5.1 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.5.0...v4.5.1
[4.5.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.5.0
[4.5.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.4.3...v4.5.0
[4.4.3]: https://github.com/sqlcipher/sqlcipher/tree/v4.4.3
[4.4.3 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.4.2...v4.4.3
[4.4.2]: https://github.com/sqlcipher/sqlcipher/tree/v4.4.2
[4.4.2 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.4.1...v4.4.2
[4.4.1]: https://github.com/sqlcipher/sqlcipher/tree/v4.4.1
[4.4.1 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.4.0...v4.4.1
[4.4.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.4.0
[4.4.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.3.0...v4.4.0
[4.3.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.3.0
[4.3.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.2.0...v4.3.0
[4.2.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.2.0
[4.2.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.1.0...v4.2.0
[4.1.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.1.0
[4.1.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.0.1...v4.1.0
[4.0.1]: https://github.com/sqlcipher/sqlcipher/tree/v4.0.1
[4.0.1 changes]: https://github.com/sqlcipher/sqlcipher/compare/v4.0.0...v4.0.1
[4.0.0]: https://github.com/sqlcipher/sqlcipher/tree/v4.0.0
[4.0.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v3.4.2...v4.0.0
[3.4.2]: https://github.com/sqlcipher/sqlcipher/tree/v3.4.2
[3.4.2 changes]: https://github.com/sqlcipher/sqlcipher/compare/v3.4.1...v3.4.2
[3.4.1]: https://github.com/sqlcipher/sqlcipher/tree/v3.4.1
[3.4.1 changes]: https://github.com/sqlcipher/sqlcipher/compare/v3.4.0...v3.4.1
[3.4.0]: https://github.com/sqlcipher/sqlcipher/tree/v3.4.0
[3.4.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v3.3.1...v3.4.0
[3.3.1]: https://github.com/sqlcipher/sqlcipher/tree/v3.3.1
[3.3.1 changes]: https://github.com/sqlcipher/sqlcipher/compare/v3.3.0...v3.3.1
[3.3.0]: https://github.com/sqlcipher/sqlcipher/tree/v3.3.0
[3.3.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v3.2.0...v3.3.0
[3.2.0]: https://github.com/sqlcipher/sqlcipher/tree/v3.2.0
[3.2.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v3.1.0...v3.2.0
[3.1.0]: https://github.com/sqlcipher/sqlcipher/tree/v3.1.0
[3.1.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v3.0.1...v3.1.0
[3.0.1]: https://github.com/sqlcipher/sqlcipher/tree/v3.0.1
[3.0.1 changes]: https://github.com/sqlcipher/sqlcipher/compare/v3.0.0...v3.0.1
[3.0.0]: https://github.com/sqlcipher/sqlcipher/tree/v3.0.0
[3.0.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v2.2.0...v3.0.0
[2.2.0]: https://github.com/sqlcipher/sqlcipher/tree/v2.2.0
[2.2.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v2.1.1...v2.2.0
[2.1.1]: https://github.com/sqlcipher/sqlcipher/tree/v2.1.1
[2.1.1 changes]: https://github.com/sqlcipher/sqlcipher/compare/v2.1.0...v2.1.1
[2.1.0]: https://github.com/sqlcipher/sqlcipher/tree/v2.1.0
[2.1.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v2.0.6...v2.1.0
[2.0.6]: https://github.com/sqlcipher/sqlcipher/tree/v2.0.6
[2.0.6 changes]: https://github.com/sqlcipher/sqlcipher/compare/v2.0.5...v2.0.6
[2.0.5]: https://github.com/sqlcipher/sqlcipher/tree/v2.0.5
[2.0.5 changes]: https://github.com/sqlcipher/sqlcipher/compare/v2.0.3...v2.0.5
[2.0.3]: https://github.com/sqlcipher/sqlcipher/tree/v2.0.3
[2.0.3 changes]: https://github.com/sqlcipher/sqlcipher/compare/v2.0.0...v2.0.3
[2.0.0]: https://github.com/sqlcipher/sqlcipher/tree/v2.0.0
[2.0.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/v1.1.10...v2.0.0
[1.1.10]: https://github.com/sqlcipher/sqlcipher/tree/v1.1.10
[1.1.10 changes]: https://github.com/sqlcipher/sqlcipher/compare/v1.1.9...v1.1.10
[1.1.9]: https://github.com/sqlcipher/sqlcipher/tree/v1.1.9
[1.1.9 changes]: https://github.com/sqlcipher/sqlcipher/compare/v1.1.8...v1.1.9
[1.1.8]: https://github.com/sqlcipher/sqlcipher/tree/v1.1.8
[1.1.8 changes]: https://github.com/sqlcipher/sqlcipher/compare/v1.1.7...v1.1.8
[1.1.7]: https://github.com/sqlcipher/sqlcipher/tree/v1.1.7
[1.1.7 changes]: https://github.com/sqlcipher/sqlcipher/compare/v1.1.6...v1.1.7
[1.1.6]: https://github.com/sqlcipher/sqlcipher/tree/v1.1.6
[1.1.6 changes]: https://github.com/sqlcipher/sqlcipher/compare/v1.1.5...v1.1.6
[1.1.5]: https://github.com/sqlcipher/sqlcipher/tree/v1.1.5
[1.1.5 changes]: https://github.com/sqlcipher/sqlcipher/compare/v1.1.4...v1.1.5
[1.1.4]: https://github.com/sqlcipher/sqlcipher/tree/v1.1.4
[1.1.4 changes]: https://github.com/sqlcipher/sqlcipher/compare/v1.1.3...v1.1.4
[1.1.3]: https://github.com/sqlcipher/sqlcipher/tree/v1.1.3
[1.1.3 changes]: https://github.com/sqlcipher/sqlcipher/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/sqlcipher/sqlcipher/tree/v1.1.2
[1.1.2 changes]: https://github.com/sqlcipher/sqlcipher/compare/v1.1.1...v1.1.1
[1.1.1]: https://github.com/sqlcipher/sqlcipher/tree/v1.1.1
[1.1.1 changes]: https://github.com/sqlcipher/sqlcipher/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/sqlcipher/sqlcipher/tree/v1.1.0
[1.1.0 changes]: https://github.com/sqlcipher/sqlcipher/compare/617ed01...v1.1.0
