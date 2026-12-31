# Third-party notices

The embedded HQC-256 WebAssembly module uses the clean HQC-256 implementation from [PQClean](https://github.com/PQClean/PQClean/tree/0586a824fc0d49df0b6b6e9179d8d15d06d0974f/crypto_kem/hqc-256/clean), including the round-four submission of 2023-04-30 and the decapsulation fix. The upstream license states “Public Domain”.

The build includes PQClean common FIPS 202 and random byte declarations from the same revision. Ultidem supplies randomness through a C adapter and adds compiler barriers to preserve constant-time masks. The source, patch and checksums are in native/hqc-256.

The following dependencies are installed separately and carry their own licences.

- `@digitalbazaar/bbs-signatures` 3.1.0 (BSD-3-Clause)
- `@noble/ciphers` 2.5.0 (MIT)
- `@noble/curves` 2.5.2 (MIT)
- `@noble/hashes` 2.5.1 (MIT)
- `@noble/post-quantum` 0.8.1 (MIT)
