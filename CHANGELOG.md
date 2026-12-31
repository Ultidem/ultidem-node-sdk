# Changelog

## [Unreleased]

## [1.0.1]

- A trusted, unexpired passport with verified chip data, a valid signer and a live face match now reaches `substantial` even when the chip has no anti-clone feature. Sites on 1.0.0 read these proofs of `age` and `document_identity` as `low`. Upgrade to 1.0.1 to recognize them. If your site requires an anti-clone check, [check the evidence bits](docs/assurance.md). Existing `_low` credentials remain capped at `low`.

## [1.0.0]

- Add Sign in with One to a website and verify OpenID Connect ID tokens.
- Request and verify selective disclosures and interpret their assurance levels.
- Check ledger records, signed batches and state proofs.
- Test integrations with credential fixtures and conformance vectors.
