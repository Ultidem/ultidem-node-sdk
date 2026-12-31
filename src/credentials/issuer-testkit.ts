/**
 * Issue synthetic credentials offline for tests and conformance vectors.
 * The issuer generates keys and blind-signs the commitment with
 * `signer_nym_entropy = 1` and the standard expiry grid. Never use it in
 * production. It skips holder authentication, revocation and record keeping.
 */

import { COMMITMENT_BYTES, PRESENTATION_VERSION } from "./CIPHERSUITE.js";
import { credentialHeader, fromBase64Url, toBase64Url } from "./encoding.js";
import type { MessageValue } from "./encoding.js";
import { getDefaultEngine } from "./engine.js";
import type { BbsEngine, IssuerKeyPair } from "./engine.js";
import { completeIssuedMessages, encodeCredentialMessages } from "./layout.js";
import type { IssuerId, IssuerKeyId } from "./registry.js";
import type { FactDefinition } from "./definition.js";
import { issuanceSchemaFor, schemaFromDefinition } from "./schema.js";
import type { CredentialSchemaId, SchemaResolver } from "./schema.js";
import type { IssuanceRequest, IssuanceResponse, IssuerKeyRecord } from "./types.js";
import { CLIENT_BINDING_TYPE } from "./client-binding.js";
import { JWS_1_ALG, generateJwsKeyPair, jwsPublicJwk, signJws } from "../suite/jws.js";
import type { Jws1Jwk } from "../suite/index.js";

/** Fixture key seed, authorized facts, validity and schema resolution. */
export interface TestIssuerOptions {
  issuer: IssuerId;
  kid: IssuerKeyId;
  /** Facts this key signs: `fact_id`s, or the literal `identity:core`. */
  facts: CredentialSchemaId[];
  /**
   * Definition documents by fact ID, sent with each issuance. Omit for
   * `identity:core`, whose layout is enumerated.
   */
  definitions?: Record<string, FactDefinition>;
  /** ≥32 bytes; the same seed always yields the same key. */
  seed: Uint8Array;
  notBefore: number;
  notAfter: number;
  resolver: SchemaResolver;
  engine?: BbsEngine;
}

/** Committed request and values to sign at the fixture timestamp. */
export interface TestIssueInput {
  request: IssuanceRequest;
  /** Values the issuer "established" — everything but `iat`/`exp` and unset fact members. */
  established: Record<string, MessageValue>;
  iat: number;
}

/** Fixture key pair, discovery record and issuance operation. */
export interface TestIssuer {
  readonly keyPair: IssuerKeyPair;
  readonly record: IssuerKeyRecord;
  issue(input: TestIssueInput): Promise<IssuanceResponse>;
}

/** Create an in-memory issuer for fixture credentials. */
export async function createTestIssuer(options: TestIssuerOptions): Promise<TestIssuer> {
  const engine = options.engine ?? (await getDefaultEngine());
  const keyPair = await engine.generateKeyPair(options.seed);
  const record: IssuerKeyRecord = {
    kid: options.kid,
    issuer: options.issuer,
    facts: [...options.facts],
    publicKey: toBase64Url(keyPair.publicKey),
    notBefore: options.notBefore,
    notAfter: options.notAfter,
  };

  return {
    keyPair,
    record,
    async issue(input: TestIssueInput): Promise<IssuanceResponse> {
      const { request } = input;
      if (request.v !== PRESENTATION_VERSION) throw new Error("unsupported issuance request version");
      if (!options.facts.includes(request.fact)) throw new Error(`${options.kid} does not issue ${request.fact}`);
      // An issuer knows the facts it signs: its own definitions answer first,
      // and the resolver covers identity:core and anything shared.
      const own = options.definitions?.[request.fact];
      const resolved = own ? schemaFromDefinition(request.fact, own) : options.resolver.resolve(request.fact);
      if (!resolved) throw new Error(`unknown fact ${request.fact}`);
      // Same lifetime choice as a real issuer: identity:core on the default
      // weekly grid unless the request lists the current one.
      const entry = issuanceSchemaFor(resolved, request);
      const commitmentWithProof = fromBase64Url(request.commitment);
      if (!commitmentWithProof || commitmentWithProof.length !== COMMITMENT_BYTES) {
        throw new Error("malformed commitment");
      }
      const messages = completeIssuedMessages(entry, input.established, input.iat);
      const encoded = encodeCredentialMessages(entry, messages);
      if (!encoded.ok) throw new Error(`layout: ${encoded.reason} ${encoded.name ?? ""}`);
      const signature = await engine.blindSignWithNym({
        secretKey: keyPair.secretKey,
        publicKey: keyPair.publicKey,
        commitmentWithProof,
        header: credentialHeader(entry.id),
        messages: encoded.messages,
      });
      return {
        v: PRESENTATION_VERSION,
        fact: entry.id,
        // the holder cannot unblind-verify without the layout, and has
        // no registry to look one up in. It rehashes what we send.
        ...(options.definitions?.[request.fact] ? { definition: options.definitions[request.fact] } : {}),
        kid: options.kid,
        signature: toBase64Url(signature),
        messages,
        iat: input.iat,
        exp: messages.exp as number,
      };
    },
  };
}

/**
 * A test IdP that signs client bindings (client-binding.ts): a `jws-1` key
 * pair (ML-DSA-87), its JWKS, and a minter. Production bindings come from the
 * IdP's id_token key. The header's `kid` is the key's own (its JWK thumbprint).
 */
export interface TestClientBindingIssuer {
  readonly issuer: string;
  readonly jwks: { keys: Jws1Jwk[] };
  mint(input: { clientId: string; origins: string[]; iat?: number; exp?: number }): Promise<string>;
  /** A request `client` member for this issuer. */
  client(input: { clientId: string; origins: string[]; iat?: number; exp?: number }): Promise<{
    issuer: string;
    id: string;
    binding: string;
  }>;
}

/** Create a test provider that signs client bindings. */
export async function createTestClientBindingIssuer(issuer = "https://idp.test"): Promise<TestClientBindingIssuer> {
  const pair = generateJwsKeyPair();
  const encode = (value: unknown): string => toBase64Url(new TextEncoder().encode(JSON.stringify(value)));
  const mint = async (input: { clientId: string; origins: string[]; iat?: number; exp?: number }): Promise<string> => {
    const iat = input.iat ?? Math.floor(Date.now() / 1000);
    const header = encode({ alg: JWS_1_ALG, typ: CLIENT_BINDING_TYPE, kid: pair.kid });
    const payload = encode({ iss: issuer, sub: input.clientId, origins: input.origins, iat, exp: input.exp ?? iat + 3600 });
    return `${header}.${payload}.${signJws(pair.secretKey, `${header}.${payload}`)}`;
  };
  return {
    issuer,
    jwks: { keys: [jwsPublicJwk(pair.publicKey)] },
    mint,
    client: async (input) => ({ issuer, id: input.clientId, binding: await mint(input) }),
  };
}
