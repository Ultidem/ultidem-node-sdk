/** BBS engines must produce the same verdicts for the pinned inputs. */

import {
  BBS_API_ID,
  CIPHERSUITE_ID,
  COMMITMENT_BYTES,
  G1_POINT_BYTES,
  G2_POINT_BYTES,
  REFERENCE_ENGINE,
  SCALAR_BYTES,
  SCALAR_FIELD_ORDER,
  SIGNATURE_BYTES,
  SIGNER_NYM_ENTROPY,
} from "./CIPHERSUITE.js";
import { expectedProofLength } from "./proof-length.js";
import { bytesToBigInt } from "./encoding.js";

/** BBS secret and public keys for a fixture issuer. */
export interface IssuerKeyPair {
  /** 32-byte BBS secret key (key material as the draft's `KeyGen` input). */
  secretKey: Uint8Array;
  /** 96-byte compressed G2 public key. */
  publicKey: Uint8Array;
}

/** Blinded commitment and its local opening. */
export interface NymCommitResult {
  /** 144 bytes: the commitment to `s` plus its proof of knowledge. */
  commitmentWithProof: Uint8Array;
  /** Fresh per credential; stored by the holder beside the signature. */
  secretProverBlind: bigint;
}

/** Key material, commitment and ordered messages to sign. */
export interface BlindSignInput {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
  commitmentWithProof: Uint8Array;
  /** `utf8(type_id)`. */
  header: Uint8Array;
  /** Encoded known messages, registry order. */
  messages: Uint8Array[];
}

/** Issued signature, holder opening and signed layout. */
export interface BlindVerifyInput {
  publicKey: Uint8Array;
  signature: Uint8Array;
  header: Uint8Array;
  messages: Uint8Array[];
  /** The holder's nym secret `s`. */
  s: bigint;
  secretProverBlind: bigint;
}

/** Signature verdict and the resulting pseudonym secret. */
export interface BlindVerifyResult {
  verified: boolean;
  /** `s + SIGNER_NYM_ENTROPY`; what proofs are generated with. */
  nymSecret: bigint;
}

/** Signed credential and disclosure selection for proof generation. */
export interface ProofGenInput {
  publicKey: Uint8Array;
  signature: Uint8Array;
  header: Uint8Array;
  presentationHeader: Uint8Array;
  nymSecret: bigint;
  /** `pseudonymContext(O)` bytes. */
  context: Uint8Array;
  messages: Uint8Array[];
  /** Known-message indexes to disclose (0-based). */
  disclosedIndexes: number[];
  secretProverBlind: bigint;
}

/** Proof and pseudonym bound to the client context. */
export interface ProofGenResult {
  proof: Uint8Array;
  /** 48-byte compressed G1 point `Nym_O`. */
  pseudonym: Uint8Array;
}

/** Proof, public key, bound context and disclosed messages for one verification. */
export interface ProofVerifyInput {
  publicKey: Uint8Array;
  proof: Uint8Array;
  header: Uint8Array;
  presentationHeader: Uint8Array;
  pseudonym: Uint8Array;
  context: Uint8Array;
  /** Number of known messages in the credential (registry layout length). */
  messageCount: number;
  disclosedMessages: Uint8Array[];
  disclosedIndexes: number[];
}

/** Complete credential engine used for issuance and conformance. */
export interface BbsEngine {
  readonly name: string;
  readonly version: string;
  generateKeyPair(seed?: Uint8Array): Promise<IssuerKeyPair>;
  nymCommit(s: bigint): Promise<NymCommitResult>;
  blindSignWithNym(input: BlindSignInput): Promise<Uint8Array>;
  blindVerifyWithNym(input: BlindVerifyInput): Promise<BlindVerifyResult>;
  proofGenWithPseudonym(input: ProofGenInput): Promise<ProofGenResult>;
  /** Resolves `false` (never throws) on any malformed or invalid input. */
  proofVerifyWithPseudonym(input: ProofVerifyInput): Promise<boolean>;
}

/** `nym_secret = s + SIGNER_NYM_ENTROPY (mod r)`. */
export function deriveNymSecret(s: bigint): bigint {
  assertScalar(s, "s");
  return (s + SIGNER_NYM_ENTROPY) % SCALAR_FIELD_ORDER;
}

/** Uniform scalar in `[1, r)` from 48 random bytes (the draft's `expand_len`). */
export function randomScalar(): bigint {
  const bytes = crypto.getRandomValues(new Uint8Array(48));
  const n = bytesToBigInt(bytes) % SCALAR_FIELD_ORDER;
  return n === 0n ? 1n : n;
}

// ---------------------------------------------------------------------------
// Reference engine
// ---------------------------------------------------------------------------

// Minimal typings for the library internals this engine drives.
type Point = { multiply(n: bigint): Point; add(p: Point): Point; equals(p: Point): boolean };
type Generators = Point[] & { Q_1?: Point; H?: Point[] };
interface Ciphersuite {
  ciphersuite_id: string;
  name: string;
  r: bigint;
  Fr: { create(n: bigint): bigint; add(a: bigint, b: bigint): bigint };
  Identity_E1: Point;
  octets_to_point_E1(bytes: Uint8Array): Point;
}
interface Lib {
  getCiphersuite(id: string): Ciphersuite;
  createApiId(id: string, suffix: string): Uint8Array;
  create_generators(o: { count: number; api_id: Uint8Array; ciphersuite: Ciphersuite }): Generators;
  concatGenerators(...g: Generators[]): Generators;
  messages_to_scalars(o: { messages: Uint8Array[]; api_id: Uint8Array; ciphersuite: Ciphersuite }): bigint[];
  os2ip(bytes: Uint8Array, len: number): bigint;
  i2osp(n: bigint, len: number): Uint8Array;
  prependBlindApiId(o: { api_id: Uint8Array }): Uint8Array;
  KeyGen(o: { key_material: Uint8Array; ciphersuite: Ciphersuite }): bigint;
  SkToPk(o: { SK: bigint; ciphersuite: Ciphersuite }): Uint8Array;
  CoreCommit(o: {
    committed_message_scalars: bigint[];
    blind_generators: Generators;
    api_id: Uint8Array;
    ciphersuite: Ciphersuite;
  }): Promise<{ commitment_with_proof: Uint8Array; secret_prover_blind: bigint }>;
  deserialize_and_validate_commit(o: {
    commitment_with_proof: Uint8Array;
    blind_generators: Generators;
    api_id: Uint8Array;
    ciphersuite: Ciphersuite;
  }): Point;
  B_calculate_with_nym(o: {
    generators: Generators;
    commitment: Point;
    nym_generator: Point;
    signer_nym_entropy: bigint;
    message_scalars: bigint[];
    ciphersuite: Ciphersuite;
  }): { B: Point };
  FinalizeBlindSign(o: {
    SK: bigint;
    PK: Uint8Array;
    B: Point;
    generators: Generators;
    blind_generators: Generators;
    header: Uint8Array;
    api_id: Uint8Array;
    ciphersuite: Ciphersuite;
  }): Uint8Array;
  CoreVerify(o: {
    PK: Uint8Array;
    signature: Uint8Array;
    generators: Generators;
    header: Uint8Array;
    messages: bigint[];
    api_id: Uint8Array;
    ciphersuite: Ciphersuite;
  }): boolean;
  CoreProofGenWithPseudonym(o: {
    PK: Uint8Array;
    signature: Uint8Array;
    context_id: Uint8Array;
    generators: Generators;
    header: Uint8Array;
    ph: Uint8Array;
    messages: bigint[];
    disclosed_indexes: number[];
    api_id: Uint8Array;
    ciphersuite: Ciphersuite;
  }): Promise<{ proof: Uint8Array; pseudonym: Uint8Array }>;
  CoreProofVerifyWithPseudonym(o: {
    PK: Uint8Array;
    proof: Uint8Array;
    pseudonym: Point;
    context_id: Uint8Array;
    generators: Generators;
    header: Uint8Array;
    ph: Uint8Array;
    disclosed_messages: bigint[];
    disclosed_indexes: number[];
    api_id: Uint8Array;
    ciphersuite: Ciphersuite;
  }): boolean;
}


async function loadLib(): Promise<Lib> {
  const root = import.meta.resolve(REFERENCE_ENGINE.name);
  const at = (rel: string): string => new URL(rel, root).href;
  const [ciphersuites, util, keypair, core, blindCore, blindUtil, blindCommitment, nymCore, nymUtil] =
    await Promise.all([
      import(at("./bbs/ciphersuites.js")),
      import(at("./bbs/util.js")),
      import(at("./bbs/keypair.js")),
      import(at("./bbs/core.js")),
      import(at("./bbs/blind/core.js")),
      import(at("./bbs/blind/util.js")),
      import(at("./bbs/blind/commitment.js")),
      import(at("./bbs/pseudonym/core.js")),
      import(at("./bbs/pseudonym/util.js")),
    ]);
  return {
    getCiphersuite: ciphersuites.getCiphersuite,
    createApiId: util.createApiId,
    create_generators: util.create_generators,
    concatGenerators: util.concatGenerators,
    messages_to_scalars: util.messages_to_scalars,
    os2ip: util.os2ip,
    i2osp: util.i2osp,
    KeyGen: keypair.KeyGen,
    SkToPk: keypair.SkToPk,
    CoreVerify: core.CoreVerify,
    CoreCommit: blindCore.CoreCommit,
    FinalizeBlindSign: blindCore.FinalizeBlindSign,
    prependBlindApiId: blindUtil.prependBlindApiId,
    deserialize_and_validate_commit: blindCommitment.deserialize_and_validate_commit,
    CoreProofGenWithPseudonym: nymCore.CoreProofGenWithPseudonym,
    CoreProofVerifyWithPseudonym: nymCore.CoreProofVerifyWithPseudonym,
    B_calculate_with_nym: nymUtil.B_calculate_with_nym,
  };
}

class ReferenceEngine implements BbsEngine {
  public readonly name = REFERENCE_ENGINE.name;
  public readonly version = REFERENCE_ENGINE.version;

  private readonly cs: Ciphersuite;
  private readonly apiId: Uint8Array;
  private readonly blindApiId: Uint8Array;
  private readonly generatorCache = new Map<string, Generators>();

  public constructor(private readonly lib: Lib) {
    this.cs = lib.getCiphersuite(CIPHERSUITE_ID);
    if (this.cs.name !== CIPHERSUITE_ID) throw new Error("ciphersuite mismatch");
    this.apiId = lib.createApiId(this.cs.ciphersuite_id, "H2G_HM2S_PSEUDONYM_");
    if (new TextDecoder().decode(this.apiId) !== BBS_API_ID) throw new Error("api_id mismatch");
    this.blindApiId = lib.prependBlindApiId({ api_id: this.apiId });
  }

  private generators(blind: boolean, count: number): Generators {
    const key = `${blind ? "B" : "S"}:${count}`;
    let g = this.generatorCache.get(key);
    if (!g) {
      g = this.lib.create_generators({
        count,
        api_id: blind ? this.blindApiId : this.apiId,
        ciphersuite: this.cs,
      });
      this.generatorCache.set(key, g);
    }
    return g;
  }

  private scalars(messages: Uint8Array[]): bigint[] {
    return this.lib.messages_to_scalars({ messages, api_id: this.apiId, ciphersuite: this.cs });
  }

  private secretScalar(secretKey: Uint8Array): bigint {
    if (secretKey.length !== SCALAR_BYTES) throw new Error("secretKey must be 32 bytes");
    const sk = this.cs.Fr.create(this.lib.os2ip(secretKey, SCALAR_BYTES));
    if (sk === 0n) throw new Error("invalid secret key");
    return sk;
  }

  public async generateKeyPair(seed?: Uint8Array): Promise<IssuerKeyPair> {
    const keyMaterial = seed ?? crypto.getRandomValues(new Uint8Array(SCALAR_BYTES));
    if (keyMaterial.length < SCALAR_BYTES) throw new Error("seed must be at least 32 bytes");
    const SK = this.lib.KeyGen({ key_material: keyMaterial, ciphersuite: this.cs });
    return {
      secretKey: this.lib.i2osp(SK, SCALAR_BYTES),
      publicKey: this.lib.SkToPk({ SK, ciphersuite: this.cs }),
    };
  }

  public async nymCommit(s: bigint): Promise<NymCommitResult> {
    assertScalar(s, "s");
    const { commitment_with_proof, secret_prover_blind } = await this.lib.CoreCommit({
      committed_message_scalars: [s],
      blind_generators: this.generators(true, 2),
      api_id: this.apiId,
      ciphersuite: this.cs,
    });
    return { commitmentWithProof: commitment_with_proof, secretProverBlind: secret_prover_blind };
  }

  public async blindSignWithNym(input: BlindSignInput): Promise<Uint8Array> {
    if (input.commitmentWithProof.length !== COMMITMENT_BYTES) {
      throw new Error(`commitment must be ${COMMITMENT_BYTES} bytes (exactly one committed message)`);
    }
    if (input.publicKey.length !== G2_POINT_BYTES) throw new Error("publicKey must be 96 bytes");
    const SK = this.secretScalar(input.secretKey);
    const generators = this.generators(false, input.messages.length + 1);
    const blindGenerators = this.generators(true, 2);
    const commitment = this.lib.deserialize_and_validate_commit({
      commitment_with_proof: input.commitmentWithProof,
      blind_generators: blindGenerators,
      api_id: this.apiId,
      ciphersuite: this.cs,
    });
    const { B } = this.lib.B_calculate_with_nym({
      generators,
      commitment,
      nym_generator: blindGenerators[1] as Point,
      signer_nym_entropy: SIGNER_NYM_ENTROPY,
      message_scalars: this.scalars(input.messages),
      ciphersuite: this.cs,
    });
    return this.lib.FinalizeBlindSign({
      SK,
      PK: input.publicKey,
      B,
      generators,
      blind_generators: blindGenerators,
      header: input.header,
      api_id: this.apiId,
      ciphersuite: this.cs,
    });
  }

  public async blindVerifyWithNym(input: BlindVerifyInput): Promise<BlindVerifyResult> {
    assertScalar(input.s, "s");
    assertScalar(input.secretProverBlind, "secretProverBlind");
    const nymSecret = this.cs.Fr.add(input.s, SIGNER_NYM_ENTROPY);
    if (input.signature.length !== SIGNATURE_BYTES) return { verified: false, nymSecret };
    const generators = this.generators(false, input.messages.length + 1);
    const blindGenerators = this.generators(true, 2);
    let verified = false;
    try {
      verified = this.lib.CoreVerify({
        PK: input.publicKey,
        signature: input.signature,
        generators: this.lib.concatGenerators(generators, blindGenerators),
        header: input.header,
        messages: [...this.scalars(input.messages), input.secretProverBlind, nymSecret],
        api_id: this.apiId,
        ciphersuite: this.cs,
      });
    } catch {
      verified = false;
    }
    return { verified, nymSecret };
  }

  public async proofGenWithPseudonym(input: ProofGenInput): Promise<ProofGenResult> {
    assertScalar(input.nymSecret, "nymSecret");
    assertScalar(input.secretProverBlind, "secretProverBlind");
    const L = input.messages.length;
    if (input.disclosedIndexes.some((i) => !Number.isInteger(i) || i < 0 || i >= L)) {
      throw new Error("disclosedIndexes out of range");
    }
    const generators = this.generators(false, L + 1);
    const blindGenerators = this.generators(true, 2);
    return this.lib.CoreProofGenWithPseudonym({
      PK: input.publicKey,
      signature: input.signature,
      context_id: input.context,
      generators: this.lib.concatGenerators(generators, blindGenerators),
      header: input.header,
      ph: input.presentationHeader,
      messages: [...this.scalars(input.messages), input.secretProverBlind, input.nymSecret],
      disclosed_indexes: [...input.disclosedIndexes].sort((a, b) => a - b),
      api_id: this.apiId,
      ciphersuite: this.cs,
    });
  }

  public async proofVerifyWithPseudonym(input: ProofVerifyInput): Promise<boolean> {
    try {
      const L = input.messageCount;
      if (!expectedProofLength(L, input.disclosedIndexes.length, input.proof.length)) return false;
      if (input.pseudonym.length !== G1_POINT_BYTES || input.publicKey.length !== G2_POINT_BYTES) return false;
      if (input.disclosedMessages.length !== input.disclosedIndexes.length) return false;
      if (input.disclosedIndexes.some((i) => !Number.isInteger(i) || i < 0 || i >= L)) return false;
      const order = input.disclosedIndexes.map((idx, i) => ({ idx, i })).sort((a, b) => a.idx - b.idx);
      if (new Set(order.map((o) => o.idx)).size !== order.length) return false;
      const pseudonym = this.cs.octets_to_point_E1(input.pseudonym);
      const generators = this.generators(false, L + 1);
      const blindGenerators = this.generators(true, 2);
      return this.lib.CoreProofVerifyWithPseudonym({
        PK: input.publicKey,
        proof: input.proof,
        pseudonym,
        context_id: input.context,
        generators: this.lib.concatGenerators(generators, blindGenerators),
        header: input.header,
        ph: input.presentationHeader,
        disclosed_messages: this.scalars(order.map((o) => input.disclosedMessages[o.i] as Uint8Array)),
        disclosed_indexes: order.map((o) => o.idx),
        api_id: this.apiId,
        ciphersuite: this.cs,
      });
    } catch {
      return false;
    }
  }
}

function assertScalar(value: bigint, name: string): void {
  if (typeof value !== "bigint" || value <= 0n || value >= SCALAR_FIELD_ORDER) {
    throw new Error(`${name} must be a scalar in [1, r)`);
  }
}

function unavailable(cause: unknown): never {
  throw Object.assign(new Error("Credential engine temporarily unavailable", { cause }), { code: "ENGINE_UNAVAILABLE" });
}

let referenceEngine: Promise<BbsEngine> | undefined;

/** The pure-JS reference engine, loaded once. */
export function loadReferenceEngine(): Promise<BbsEngine> {
  if (!referenceEngine) {
    referenceEngine = loadLib().then((lib) => new ReferenceEngine(lib)).catch(error => {
      referenceEngine = undefined;
      unavailable(error);
    });
  }
  return referenceEngine;
}

let defaultEngine: Promise<BbsEngine> | undefined;

/** Install a substitute engine (e.g. WASM on mobile) for calls without one. After a rejection, later calls use the reference engine. */
export function setDefaultEngine(engine: BbsEngine | Promise<BbsEngine>): void {
  const pending = Promise.resolve(engine);
  defaultEngine = pending;
  void pending.catch(() => {
    if (defaultEngine === pending) defaultEngine = undefined;
  });
}

/** Load the configured engine for calls without an explicit backend. */
export function getDefaultEngine(): Promise<BbsEngine> {
  return defaultEngine ? defaultEngine.catch(unavailable) : loadReferenceEngine();
}
