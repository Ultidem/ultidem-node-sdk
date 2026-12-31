import type { RecordEntryFields } from "./record.js";
import type { InclusionProof } from "./types.js";

/**
 * The values are derived from the DOCUMENTED schemes, not copied from an
 * implementation's output — a golden vector taken from the code it checks
 * proves only that the code equals itself. They were computed with Python's
 * `hashlib` (`sha512` then `sha3_512` for the One digest
 * `D(m) = SHA-512(m) || SHA3-512(m)`, `sha256` for the CID), and the tests
 * recompute them with `node:crypto`, not with this package.
 *
 * Do not edit a vector to make a test pass. If a vector must change, the wire
 * format changed, and that is a new domain (see `ultidem-record/v1|`).
 *
 * The node's own cross-language vectors (record commitments, the fold,
 * inclusion proofs and sig-1 batch authorship) are in `tests/vectors/node/`,
 * asserted by `tests/node-vectors.test.ts`.
 */

/** The record commitment of a profile record (empty version, no statement). */
export const GOLDEN_RECORD_COMMITMENT: {
  input: RecordEntryFields;
  entryHex: string;
  output: string;
} = {
  input: {
    authorityId: "self-signed:" + "1".repeat(128),
    recordStream: "profile",
    sequence: 7,
    version: "",
    payloadRef: {
      // The CID and One digest of the three bytes "abc".
      cid: "bafkreif2pall7dybz7vecqka3zo24irdwabwdi4wc55jznaq75q7eaavvu",
      digest:
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f" +
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e" +
        "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
    }
  },
  entryHex:
    "0000008c73656c662d7369676e65643a31313131313131313131313131313131" +
    "3131313131313131313131313131313131313131313131313131313131313131" +
    "3131313131313131313131313131313131313131313131313131313131313131" +
    "3131313131313131313131313131313131313131313131313131313131313131" +
    "313131313131313131313131313131310000000770726f66696c650000000000" +
    "000007000000000000003b6261666b726569663270616c6c376479627a377665" +
    "63716b61337a6f323469726477616277646934776335356a7a6e617137357137" +
    "6561617676750000010064646166333561313933363137616261636334313733" +
    "3439616532303431333131326536666134653839613937656132306139656565" +
    "6536346235356433396132313932393932613237346663316138333662613363" +
    "3233613366656562626434353464343432333634336365383065326139616339" +
    "3466613534636134396662373531383530623161353731363861353639336364" +
    "3932346236623039366530386636323138323734343466373064383834663564" +
    "3032343064323731326531306531313665393139326166336339316137656335" +
    "3736343765333933343035373334306234636634303864356135363539326638" +
    "32373465656335336630",
  output:
    "b8f1efe10d5e6638aa663a6d8142fa7bdcbf847adca1968c0f1a922058601298" +
    "ce3c8de79c6b378809036d3d2b076b8a768ff8478b8ef6f6ea1537de03dce3d8" +
    "d3e764e932733e2febf73a93f66e648801465c4467a4df58804f412c697bebe5" +
    "d5a17b3cfaf6a5665c0a858dc96dd065157be87719ca6f7b9f4d0b4ff43e98cd"
};

/** The record commitment of a subject root (version "4.0"; the statement is bound through payloadRef). */
export const GOLDEN_SUBJECT_ROOT_RECORD_COMMITMENT: {
  input: RecordEntryFields;
  entryHex: string;
  output: string;
} = {
  input: {
    authorityId: "self-signed:" + "2".repeat(128),
    recordStream: "subject-root",
    sequence: 1,
    version: "4.0",
    payloadRef: {
      // The CID and One digest of the bytes {"t":"root"}.
      cid: "bafkreidcpu6roo6polaik3vbo4plkva62an7ahmw56asqlzudmect2q76a",
      digest:
        "713acfc0343ee30bc323e01bef19bfa9807168b235e1d0bb282e5277054d9fb9" +
        "eca5e7aa2b08a5d5395edaffae42fc7bbdd62517139c222139f4d31573935452" +
        "db92cb60b48d803f5651db25e8546af2fb1042065914b21a84d98c037d0a5d1b" +
        "05db921cda4aeae5d1520de5755b1c97d57db8a55c395478460224cf5e4256ca"
    }
  },
  entryHex:
    "0000008c73656c662d7369676e65643a32323232323232323232323232323232" +
    "3232323232323232323232323232323232323232323232323232323232323232" +
    "3232323232323232323232323232323232323232323232323232323232323232" +
    "3232323232323232323232323232323232323232323232323232323232323232" +
    "323232323232323232323232323232320000000c7375626a6563742d726f6f74" +
    "000000000000000100000003342e300000003b6261666b726569646370753672" +
    "6f6f36706f6c61696b3376626f34706c6b76613632616e3761686d7735366173" +
    "716c7a75646d6563743271373661000001003731336163666330333433656533" +
    "3062633332336530316265663139626661393830373136386232333565316430" +
    "6262323832653532373730353464396662396563613565376161326230386135" +
    "6435333935656461666661653432666337626264643632353137313339633232" +
    "3231333966346433313537333933353435326462393263623630623438643830" +
    "3366353635316462323565383534366166326662313034323036353931346232" +
    "3161383464393863303337643061356431623035646239323163646134616561" +
    "6535643135323064653537353562316339376435376462386135356333393534" +
    "373834363032323463663565343235366361",
  output:
    "52611811c90aeae5b413106bf58ee053a1357b8bb59283f64a03ffcdfad1658b" +
    "7460f9b00cb0137ceb9501ea24008ab0ba376168cdb8604b35c83f19018b4f90" +
    "32a4336b181d33f1a68a569fa103e545c87abb1be58dd8fbb49a8ab539f1c6e3" +
    "5d484ffe2a02309d1230a90d4c28c60e7eeaac975c8a53f9697adedf8d4e33d7"
};

/**
 * Merkle tree over three record commitments — deliberately ODD, so the vector
 * exercises the rule that the last node of an odd level pairs with itself,
 * which an even-sized tree would hide.
 *
 * The commitments are D("a"), D("b"), D("c"): arbitrary fixed strings, chosen
 * so anyone can regenerate them without this repository. `proofForLast`
 * shows the `null` entry where the last leaf pairs with itself.
 */
export const GOLDEN_MERKLE: {
  recordCommitments: [string, string, string];
  leafOfFirst: string;
  root: string;
  /** Index 0 of a batch of 3. */
  proofForFirst: InclusionProof;
  /** Index 2 of a batch of 3. */
  proofForLast: InclusionProof;
} = {
  recordCommitments: [
    "1f40fc92da241694750979ee6cf582f2d5d7d28e18335de05abc54d0560e0f53" +
      "02860c652bf08d560252aa5e74210546f369fbbbce8c12cfc7957b2652fe9a75" +
      "697f2d856172cb8309d6b8b97dac4de344b549d4dee61edfb4962d8698b7fa80" +
      "3f4f93ff24393586e28b5b957ac3d1d369420ce53332712f997bd336d09ab02a",
    "5267768822ee624d48fce15ec5ca79cbd602cb7f4c2157a516556991f22ef8c7" +
      "b5ef7b18d1ff41c59370efb0858651d44a936c11b7b144c48fe04df3c6a3e8da" +
      "8446c46ee03793ba6e5813ba0db4480008926dd1d19efe2c8eb92f9034da974d" +
      "2171ae483f29ce3a79ed4fdd621ae1ed14fe12532af95ddd0728779ce5aa842d",
    "acc28db2beb7b42baa1cb0243d401ccb4e3fce44d7b02879a52799aadff54152" +
      "2d8822598b2fa664f9d5156c00c924805d75c3868bd56c2acb81d37e98e35adc" +
      "bfe4d7f7377116dc15f794d902621797b72b32396382de2b6e49d4f1d7eabdfd" +
      "dcfc3bc127bb67f92f9458a5733bb21804e7ccd56b4b6f81049339f477cd279d"
  ],
  leafOfFirst:
    "c540e36bf94935f4f8be0f594a9bf8e6d1e49312dce2bf4d197a3cfcb547e379" +
    "49e9cf7d53ae3d55243d745141addfe36d855767f6f0d6027d683089964eef6b" +
    "16a66aade8f9b07e0c8a3a9f221d427f454fc70a9b873eb1371f81ba58fcdb5b" +
    "83968d6291396db85ff279a36ac9a613433add8f4156f0deae84da30e2c49402",
  root:
    "d759b0632a8820136c57220d7536142d3c224a02f0868a2b93e3ea591115a147" +
    "eb979c6eea9fe131fc596e6a1cce8f8618982fd98f706704ad8af06a0012fb5f" +
    "8ec77749f732698f090bf5f5e6700d752e1e682fd13d25f4aeab8861a5473095" +
    "07a93f444efdca2b053bc9b3a475206ec1c53383b7eb1a4089758abfd3ca571a",
  proofForFirst: [
    "5513a1578f55b110aa982ef941dd62d8a564703d93d8132afa18b728ab47e018" +
    "ac4ba86c6593fdc1fb724ca6179d511b16a7971c3928bb00df22e1e7f8f80d76" +
    "419468c5f9596c8a838395a23e2f0ed72557aa874532a4f541624b81c82a36a1" +
    "4c730c600f79b6eb4ba98d9f93f87c8004ee17bccf5c59bdd58306602f9dfc4f",
    "c4f78678af85a39a632a93dae29be318bd57a8d6848cffbab1e19b49bbea002e" +
    "818231b6848e0cedbc3bb90102b8d187a5f6f7061704a7673f217e31b8c97907" +
    "8f7dfa16cd39fab30ff9ca3575de5de9604e2050b99aa0bf566b95349aac0a1d" +
    "0d5fb8a1cdd4ee3a0013580b43f7e567c62e8d24b70fdd968d1876d425bc3bee"
  ],
  proofForLast: [
    null,
    "9ce78aa5b177c7bcd7e0d87eb384c76bdd9c4328c14bd0aedec68118f997a6d8" +
    "73e2b63bca03ca6caa2bdcfe9a3ed8e18e966a8dda5999f11a8e79c2e4ab1dbb" +
    "7febb4c29d881e4b7ab3b9938982788a265e66a430920d0f9393d5d4a820c33e" +
    "b4ab29caee3c54c0e48e6d02299204587bbd5cb6ca9a423fca639c194121c6ed"
  ]
};

/**
 * The root of a zero-record liveness tick: `leafFor("ultidem-batch/tick/v1")`.
 * Derived from the documented scheme, as the Merkle vector above.
 */
export const GOLDEN_TICK_ROOT: string =
  "c55cbfa0feec20d3422f59146e8afd953bdc19f75a0d1e3ea4bf5447a3bc1728" +
  "e3d62349bfbce19dc9a3b0f83bf80604f022f8628e6ab646bdf8f0c249368662" +
  "b6bbf194d611745bb6b7dd1389e6d29e7f9d42aa4b424c98cb2833daa1be95ab" +
  "ba6e1f31e5a3f19380ad0b0efba2f1782d14eebe37ad4e3f358972c1f39c477a";
