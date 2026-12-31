# Credential wire contract

Use this reference to implement a compatible wallet or diagnose why a verifier rejected a proof. For an application integration, start with [direct sign-in](direct-sign-in.md). The relying party (RP) is the app asking for proof. The holder is the wallet that answers. BBS signatures let the holder prove selected fields of a credential while keeping other fields hidden.

1. Check the origin and client binding before asking for consent.
2. Match each fact ID to a trusted definition and use its layout to encode the disclosed fields.
3. Bind each proof to the original request. Verify with `@ultidem/sdk/credentials` and check the required disclosures.

For example, use `@ultidem/sdk/credentials/wire` to derive your configured origin. A request must already contain that exact canonical value.

```ts
import { canonicalOrigin } from "@ultidem/sdk/credentials/wire";

const origin = canonicalOrigin("https://app.example.com:443/login");
if (origin !== "https://app.example.com") throw new Error("Unexpected origin");
```

## 1. Pinned constants (`CIPHERSUITE.ts`)

| export                                                                                | value                                                         | meaning                                                                                 |
| ------------------------------------------------------------------------------------- | ------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| `BBS_DRAFT`                                                                           | `draft-irtf-cfrg-bbs-signatures-07`                           | core BBS draft                                                                          |
| `BBS_BLIND_DRAFT`                                                                     | `draft-irtf-cfrg-bbs-blind-signatures-01`                     | blind issuance                                                                          |
| `BBS_PSEUDONYM_DRAFT`                                                                 | `draft-irtf-cfrg-bbs-per-verifier-linkability-01`             | pseudonyms                                                                              |
| `REFERENCE_ENGINE`                                                                    | `{ name: "@digitalbazaar/bbs-signatures", version: "3.1.0" }` | defines the wire bytes                                                                  |
| `CIPHERSUITE_ID`                                                                      | `BLS12-381-SHA-256`                                           |                                                                                         |
| `BBS_API_ID`                                                                          | `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2G_HM2S_PSEUDONYM_`      | the draft's `api_id` for every hash-to-curve / hash-to-scalar, including `H2C(context)` |
| `SIGNER_NYM_ENTROPY`                                                                  | `1n`                                                          | fixed for every issuer and re-issuance; `nym_secret = s + 1 mod r`                      |
| `PSEUDONYM_DST`                                                                       | `ULTIDEM-NYM-V1`                                              | prefixes the pseudonym context                                                          |
| `SUBJECT_PREFIX`                                                                      | `nym_`                                                        |                                                                                         |
| `PRESENTATION_VERSION`                                                                | `2`                                                           | the `v` of every JSON shape below                                                       |
| `MAX_PROOFS_PER_REQUEST`                                                              | `8`                                                           | credential entries per request (`identity:core` not counted)                            |
| `MAX_FACTS_PER_ENTRY`                                                                 | `64`                                                          | maximum facts per accept-set. Larger entries return `MALFORMED_REQUEST`                 |
| `MAX_PRESENTATION_BYTES`                                                              | `65536`                                                       | maximum body size in bytes                                                              |
| `PRESENTATION_TS_SKEW_SECONDS`                                                        | `300`                                                         | `abs(ts − now) ≤ 300`                                                                   |
| `MIN_NONCE_CHARS` / `MAX_NONCE_CHARS`                                                 | `22` / `512`                                                  | nonce is printable ASCII (0x21–0x7E), no spaces                                         |
| `SCALAR_BYTES` `G1_POINT_BYTES` `G2_POINT_BYTES` `SIGNATURE_BYTES` `COMMITMENT_BYTES` | 32 / 48 / 96 / 80 / 144                                       |                                                                                         |
| `PROOF_FLOOR_BYTES`                                                                   | 272                                                           | proof length = `272 + 32 × (L − R + 2)` for `L` known messages and `R` disclosed        |
| `SCALAR_FIELD_ORDER`                                                                  | BLS12-381 `r`                                                 |                                                                                         |

Proof size is fixed for a given layout width and disclosure count. Reproducing randomized proof bytes is unnecessary. Use the exact [conformance outcomes](testing.md).

Byte strings use canonical unpadded base64url with zero spare bits. Timestamps are integer Unix seconds.

## 2. Signed layouts

The mandatory identity:core proof has known messages sidc, iat, exp and assurance in that order. The first two remain hidden and the last two are disclosed. The holder secret stays hidden in every proof.

Other facts use the One digest of the canonical definition as a 256-character lowercase hex ID. Pin trusted IDs independently. Verify each definition with `createVerifiedSchemaResolver` before resolving a request. A revision changes the ID.

Layouts f1, f4 and f16 contain one, four and sixteen value slots respectively. Each starts at v1 and ends with verified_at, iat and exp after the value slots. Unused slots are hidden zeroes. Each declared slot specifies its encoding and disclosure policy. A predicate can be disclosed only as 1. Always-disclosed slots are mandatory even for a request with no optional disclosures. See [assurance](assurance.md) for the document age example.

## 3. Encoding

Strings are UTF-8 exactly as signed. Encode non-negative safe integers as unsigned eight-byte big-endian values. Day and month numbers count from January 1970 UTC, starting at zero. The verification month is disclosed only with maxAgeDays. Age is measured from the exclusive end of that month. `monthNumberEnd` returns the exclusive end of a month in Unix seconds, the first second of the next UTC month.

## 4. Expiry

For daily, weekly-sunday and month-end-next, first add validitySeconds to iat. Round daily up to UTC midnight and weekly-sunday up to Sunday UTC midnight, leaving an exact match unchanged. For month-end-next use the last second of the month following the month containing the sum. For year-end-plus-1 and year-end-plus-5 use the last UTC second of the issuance year plus one or five years respectively. Expiry must be on the grid and strictly later than now.

## 5. Canonical origin — `canonicalOrigin(input) → string | null`

`new URL(input).origin` (scheme + host + non-default port, lowercased, no
path, no credentials) when the scheme is `https`, or `http` **only** for
`localhost`, `127.0.0.1`, `[::1]` and `*.onion`. Otherwise `null`. A request's `origin` must equal
`canonicalOrigin(origin)` exactly.

---

## 6. Pseudonym, subject, binding

- **Context bytes**: `pseudonymContext(O) = utf8("ULTIDEM-NYM-V1") || 0x00 || utf8(O)`.
  The draft fixes the hash-to-curve DST to `api_id`, so the Ultidem tag is a
  context prefix rather than a DST. For relying parties `O` is
  `clientPseudonymContext(issuer, client_id) = "client" || 0x00 || issuer || 0x00 || client_id`,
  so a subject belongs to the client, not to one origin.
- **Client binding** (`client-binding.ts`): a compact JWS, `alg` `ML-DSA-87`
  (the `jws-1` suite of `@ultidem/sdk/suite`), `typ`
  `ultidem-client-binding+jwt`, `kid` the signing key's, signed with the IdP's
  id_token key. That key is in the IdP's JWKS as
  `{ kty: "AKP", alg: "ML-DSA-87", pub, kid, use: "sig" }`; a holder uses no
  other kind of entry. The signature part is the 4,627 signature bytes,
  base64url, and a binding is at most 16,384 characters. An `ES256` binding is
  malformed. Payload
  `{ iss, sub: client_id, origins: [canonical origins], iat, exp }`. The
  origins are the client's registered redirect-URI origins. RPs fetch it from
  `GET {issuer}/api/oauth/client-binding` (HTTP Basic client credentials).
- **Pseudonym**: `Nym_O = H2C(context)^nym_secret`, `nym_secret = (s + 1) mod r`;
  48-byte compressed G1 as produced by the engine.
- **Subject**: `encodeSubject(nym) = "nym_" + base64url(nym)`; `decodeSubject`.
- **Request hash**: `computeRequestHash(request) = D(canonicalJson(request))`,
  where `D(m) = SHA-512(m) || SHA3-512(m)` is the One digest
  (128 bytes). BBS operations specified by the ciphersuite still use SHA-256.
  `canonicalJson`: recursively sorted keys, `undefined` dropped, no whitespace,
  arrays in order. Computed over the RP's own copy of the request.
- **Presentation header**:
  `computePresentationHeader({origin, nonce, ts, requestHash})` =
  `D(utf8(origin) || 0x00 || utf8(nonce) || 0x00 || utf8(decimal(ts)) || 0x00 || requestHash[128])`.
  Every proof's `ph` is this value (128 bytes); BBS `header` is `utf8(fact)`.
  A request hash of any other length is refused.

---

## 7. Public messages

### Request

A request has `v`, `origin`, `client`, `nonce` and `credentials`. A direct request must match the verified browser origin. A provider acting for a registered client must establish that binding before requesting consent.

The `client` object contains `issuer`, `id` and `binding`. Each credentials entry has a nonempty facts array, an optional disclose array of slot names (defaults to empty) and optionally a positive integer maxAgeDays. List alternatives in preference order.

A holder must verify the binding before confirming clientBindingVerified and must supply the independently checked origin. A mismatch yields `ORIGIN_MISMATCH`. The verifier checks the request against its own origin and locally resolved layouts.

| reason                          | when                                                                                                             |
| ------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `MALFORMED_REQUEST`             | not an object, unknown keys, `credentials` not an array, bad entry shape, duplicate names in `disclose`          |
| `UNSUPPORTED_VERSION`           | `v !== 2`                                                                                                        |
| `ORIGIN_NOT_CANONICAL`          | `origin !== canonicalOrigin(origin)`                                                                             |
| `CLIENT_INVALID`                | `client` missing, extra keys, non-canonical `issuer`, malformed `id` or binding                                  |
| `CLIENT_BINDING_MISMATCH`       | the decoded binding is for another issuer or client, or does not list `origin` (signature is the holder's check) |
| `NONCE_INVALID`                 | length < 22 or > 512, or non-printable / whitespace                                                              |
| `TOO_MANY_PROOFS`               | more than 8 entries                                                                                              |
| `FACTS_EMPTY`                   | an entry's `facts` is empty                                                                                      |
| `IDENTITY_CORE_NOT_REQUESTABLE` | `identity:core` listed                                                                                           |
| `FACT_ID_MALFORMED`             | a fact ID that is not a One digest (256 lowercase hex)                                                           |
| `DUPLICATE_FACT`                | the same fact ID in two places                                                                                   |
| `UNKNOWN_FACT`                  | a fact the resolver cannot answer for                                                                            |
| `UNKNOWN_MESSAGE`               | a `disclose` name not in the fact's layout                                                                       |
| `MESSAGE_NOT_DISCLOSABLE`       | a `disclose` name whose rule is not `request` (`iat`, `exp`, `verified_at`, `sidc`, `assurance`)                 |
| `ACCEPT_SET_DISAGREES`          | the facts of one entry disagree on the disclosability of a requested name                                        |
| `MAX_AGE_INVALID`               | `maxAgeDays` not a positive integer                                                                              |

### Presentation

A presentation has v, sub, ts and proofs. Each proof contains fact, kid, disclosed, proof and nym. The holder emits identity first and then selected facts in request order. Verification accepts any order with exactly one identity and at most one proof per requested slot. Every supplied proof must disclose all requested names and all mandatory slots.

An omitted fact is indistinguishable from a refusal. Check the returned credentials before granting access. Pseudonyms are client-specific. Identifying disclosures can link accounts.

### Discovery

Fetch the configured issuer’s /.well-known/ultidem-credential-issuers document. It contains v, ciphersuite, signerNymEntropy (decimal string), pseudonymDst and keys. Every key needs a unique kid, issuer, a nonempty list of distinct facts, a 96-byte publicKey and safe integer notBefore and notAfter with notBefore strictly earlier. The verifier requires both membership in the key’s facts and any application issuer restriction. Refresh cached discovery data during overlapping key windows.

`parseDiscoveryDocument(input)` rejects the whole document
on `DISCOVERY_MALFORMED`, `DISCOVERY_UNSUPPORTED_VERSION`,
`DISCOVERY_CIPHERSUITE_MISMATCH`, `DISCOVERY_SIGNER_ENTROPY_MISMATCH`,
`DISCOVERY_PSEUDONYM_DST_MISMATCH`, `DISCOVERY_KEY_INVALID`, `DISCOVERY_DUPLICATE_KID`.
Use `fetchCredentialIssuerKeys` with the issuer origin. It throws on transport or parsing failure.

## 8. Verification

The table groups stable reasons by phase. Input parsing can fail before request validation. The first failure encountered wins, including the order of proofs and disclosed fields. The shared pseudonym check precedes per-proof key, time and engine checks. The reason array is an inventory.

| step | reason                     | condition                                                                                                                                                                                                                                                                                                                           |
| ---- | -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0    | `PRESENTATION_TOO_LARGE`   | body > 65536 bytes (rejected unparsed when a string/bytes is passed; a string longer than the ceiling in UTF-16 units is rejected before UTF-8 encoding, since UTF-8 length ≥ UTF-16 length)                                                                                                                                        |
| 1    | `INVALID_REQUEST`          | the RP's request fails `validatePresentationRequest`                                                                                                                                                                                                                                                                                |
| 1    | `ORIGIN_NOT_CANONICAL`     | `origin` not canonical, or ≠ `request.origin`                                                                                                                                                                                                                                                                                       |
| 1    | `MALFORMED_PRESENTATION`   | not the presentation shape (unknown keys, types, non-`nym_` sub, bad base64url…)                                                                                                                                                                                                                                                    |
| 1    | `UNSUPPORTED_VERSION`      | `v !== 2`                                                                                                                                                                                                                                                                                                                           |
| 1    | `TIMESTAMP_OUT_OF_WINDOW`  | `abs(ts − now) > 300`, or `now` is not a number                                                                                                                                                                                                                                                                                     |
| 1    | `NONCE_REPLAYED`           | Missing or conflicting replay choices, a hook exception, or any hook result other than literal `true`.                                                                                                                                                                                                                              |
| 2    | `PROOF_FACT_NOT_REQUESTED` | a proof's fact is in no request entry (identity exempt)                                                                                                                                                                                                                                                                             |
| 2    | `DUPLICATE_PROOF_FACT`     | a fact appears twice                                                                                                                                                                                                                                                                                                                |
| 2    | `DUPLICATE_PROOF_SLOT`     | two proofs drawn from one request entry's accept-set                                                                                                                                                                                                                                                                                |
| 2    | `DISCLOSURE_NOT_REQUESTED` | a disclosed name not in the layout, not disclosable, or a `request`-rule name the request did not list                                                                                                                                                                                                                              |
| 2    | `IAT_DISCLOSED`            | `iat` in any `disclosed`                                                                                                                                                                                                                                                                                                            |
| 2    | `VERIFIED_AT_UNEXPECTED`   | `verified_at` present without `maxAgeDays`                                                                                                                                                                                                                                                                                          |
| 2    | `EXP_MISSING`              | `exp` absent from any proof                                                                                                                                                                                                                                                                                                         |
| 2    | `ASSURANCE_MISSING`        | an `always`-rule message other than `exp` (such as identity `assurance`) absent from the proof                                                                                                                                                                                                                                      |
| 2    | `VERIFIED_AT_MISSING`      | `maxAgeDays` requested and `verified_at` absent                                                                                                                                                                                                                                                                                     |
| 2    | `MALFORMED_PRESENTATION`   | a name the request entry's `disclose` lists is absent from the proof's `disclosed` (a holder answers every requested name or omits the proof)                                                                                                                                                                                       |
| 2    | `MALFORMED_PROOF`          | `nym` not 48 B, or proof length ≠ `272 + 32 × (L − R + 2)`                                                                                                                                                                                                                                                                          |
| 2    | `IDENTITY_PROOF_MISSING`   | not exactly one `identity:core` proof                                                                                                                                                                                                                                                                                               |
| 4    | `MALFORMED_PROOF`          | the shared `nym` is the G1 point at infinity (`nym_secret = 0`, i.e. `s = r − 1`: one global subject every colluding holder could share). The test is the zcash **infinity bit** — `(nym[0] & 0x40) !== 0` — not equality with the canonical `0xc0`-prefixed encoding, so a non-canonical spelling of the same point is refused too |
| 4    | `PSEUDONYM_MISMATCH`       | `nym` bytes differ between proofs                                                                                                                                                                                                                                                                                                   |
| 4    | `SUBJECT_MISMATCH`         | `sub` ≠ `encodeSubject(nym)`                                                                                                                                                                                                                                                                                                        |
| 3    | `ENGINE_UNAVAILABLE`       | The verification engine could not load. Retry later.                                                                                                                                                                                                                                                                                |
| 3    | `UNKNOWN_ISSUER_KEY`       | `kid` not in `issuerKeys`                                                                                                                                                                                                                                                                                                           |
| 3    | `ISSUER_NOT_ACCEPTED`      | the proof's fact ∉ the key's `facts`, or the RP's `acceptedIssuers` for the fact excludes the key's `issuer`                                                                                                                                                                                                                        |
| 3    | `ISSUER_KEY_NOT_VALID`     | `now` outside `[notBefore, notAfter)`, or key bytes invalid                                                                                                                                                                                                                                                                         |
| 3    | `EXP_OFF_GRID`             | `exp` not on the fact's grid                                                                                                                                                                                                                                                                                                        |
| 3    | `CREDENTIAL_EXPIRED`       | `exp ≤ now`                                                                                                                                                                                                                                                                                                                         |
| 3    | `VERIFIED_AT_TOO_OLD`      | `now − monthNumberEnd(verified_at) > maxAgeDays × 86400`                                                                                                                                                                                                                                                                            |
| 3    | `FACT_VALUE_INVALID`       | a disclosed predicate ≠ 1                                                                                                                                                                                                                                                                                                           |
| 3    | `INVALID_PROOF`            | BBS proof-with-pseudonym fails under the key, `header = utf8(fact)`, the presentation header, and the client's pseudonym context (covers replay at another origin, client, nonce or `ts`, altered disclosed values, stolen credentials with another `s`)                                                                            |

Raw bytes must be valid UTF-8. Use a single atomic nonce spend after timestamp validation via consumeNonce, or atomically take the request first and specify nonceAlreadyConsumed. A later failure still consumes the attempt.

Success returns sub, credentials and omitted (the unanswered sets of fact IDs). A failure returns a reason without partial results. The provenance variant includes the issuer, kid, fact name and assurance level for each credential. See [testing](testing.md) for all 41 cases.
