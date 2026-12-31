// Match complete names, including suffixes, in paths, prose and string literals.
const publicNames = new Set([
  // Public repositories and protocol identifiers.
  "node-sdk",
  "oauth-examples",
  "logo",
  "logo-dark",
  "client-binding",
  "credential-issuers",
  "nym-v1",
  "age",
  "document",
  "document-low",
  "email",
  "identity",
  // Ledger domains, network IDs and fixture hosts.
  "record",
  "batch",
  "batch-auth",
  "1",
  "dev-1",
  "2",
  "3",
  "node",
  "test",
  "proof-fixture",
  // Issuers and key IDs in the credential vectors.
  "phone",
  "age-2026",
  "identity-2026-08",
  "phone-2026-08",
  "email-2026-08",
  "email-1999-01",
]);

function unknownName(text) {
  for (const [, name] of text.matchAll(/ultidem-([a-z0-9_][a-z0-9_-]*)/giu)) {
    if (!publicNames.has(name.toLowerCase())) return true;
  }
  return false;
}

const injected = /<\/?[\w.:-]+-context\b|localhost[:]37700\b/iu;
const editorial = [
  /\badr[-_ ]?\d+\b/iu,
  // Public standards, build labels and example values also contain numbers.
  /(?<![\w-])(?!(?:AES|BLS12|BSD|CESU|DSA|HQC|KEM|MPL|SHA[23]?|SHAKE|UTF|alpha|base|code|count|jws|mcbits|non|over|pre|round|sig|step)-)[a-z]{2,}\d*-\d+\b/iu,
  /(?:\/home\/|\/Users\/|~\/git\/|[a-z]:\\Users\\)/iu,
  /\b(?:not\s+yet\s+implemented|not\s+published\s+yet|unpublished\s+facts?|future\s+suites?|no\s+caller)\b/iu,
  /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/u,
];

/** Reject internal references in filenames, prose and implementation comments. */
export function checkPublicText(file, source) {
  if (injected.test(source) || injected.test(file))
    throw Error(`${file} contains injected context`);
  if (unknownName(file) || unknownName(source))
    throw Error(`${file} contains an unrecognized Ultidem name`);
  const prose = /\.(?:md|txt|ya?ml|sh)$/iu.test(file);
  const body = prose ? source : commentsAndTitles(source);
  for (const pattern of editorial) {
    if (pattern.test(file) || pattern.test(body))
      throw Error(`${file} contains a private reference (${pattern})`);
  }
}

function commentsAndTitles(source) {
  // Try inline comments only at the start of a whitespace run. Retrying
  // every suffix is quadratic on padded vector inputs.
  const comments =
    source.match(/\/\*[\s\S]*?\*\/|^\s*\/\/.*|(?<!\s)\s+\/\/ .*/gmu) ?? [];
  const titles =
    source.match(/\b(?:it|test|describe)\s*\(\s*["'`][^\n]+/gu) ?? [];
  return [...comments, ...titles].join("\n");
}
