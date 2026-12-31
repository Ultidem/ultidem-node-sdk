# Working on the SDK

Follow [CONTRIBUTING.md](CONTRIBUTING.md). Use package.json exports for the public surface. Keep tests in tests/ and examples in fenced TypeScript blocks. Run the installed-consumer checks after changing declarations, examples or packed files.

Never edit a pinned vector to make a test pass. Ledger rule IDs depend on exact canonical bytes. Keep proof inputs and expected results intact. New randomized proofs can have different bytes.

The reason-code registry in tests/reason-code-registry.test.ts checks every public entry. A removed or renamed code breaks callers. A new code affects exhaustive switches. Check the affected consumers, document the change and update tests/__snapshots__/reason-codes.json only for an intentional API change.

Use the shared digest helpers in src/suite/hash.ts. The backend entry also exposes SHA-512 for protocols that specify it. Keep test issuers isolated from relying-party imports.
