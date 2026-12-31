/** Core identity layout and country codes used by credential definitions. */

/** Issuer ID as it appears in the discovery document's `issuer` field. */
export type IssuerId = string;

/** Key ID as it appears in the discovery document and in every proof. */
export type IssuerKeyId = string;

/** Encoding of one signed message. */
export type MessageEncoding = "utf8" | "u64" | "day-number" | "month-number";

/**
 * When the holder discloses a message:
 *  - `never`: not disclosable at all (`s`, `sidc`, `iat`).
 *  - `always`: disclosed unconditionally (`exp`, identity `assurance`).
 *  - `request`: only when the request names it.
 *  - `max-age`: only when the request carries `maxAgeDays` (`verified_at`).
 */
export type DisclosureRule = "never" | "always" | "request" | "max-age";

/**
 * A message is either a PREDICATE — `u64`, established as exactly `1`, absent
 * as the constant `0`, disclosable only when `1` — or a plain value.
 * Absent means plain value.
 */
export type ValueKind = "predicate" | "value";

/** Slot name, encoding and disclosure policy. */
export interface MessageSpec {
  readonly name: string;
  /** Encoding into a BLS12-381 scalar; see `encoding.ts`. */
  readonly encoding: MessageEncoding;
  /** Whether the holder may disclose it. `s`, `sidc` and `iat` are never disclosable. */
  readonly disclosable: boolean;
  readonly disclosure: DisclosureRule;
  readonly kind?: ValueKind;
  /**
   * The definition's human name for this slot (`email`, `over_18`), present
   * only on a layout composed from a fact definition. The WIRE name is always
   * the slot (`v1`), so this never affects encoding, indexing or the
   * signature — it is what the consent prompt renders and what per-value
   * issuer policy uses to normalize values.
   */
  readonly label?: string;
}

/** `exp` snapping grids. */
export type ExpGrid =
  /** Next UTC midnight on or after `iat + validity`. */
  | "daily"
  /** Next Sunday 00:00 UTC on or after `iat + validity`. */
  | "weekly-sunday"
  /** Last instant of the calendar month AFTER the month of `iat + validity`. */
  | "month-end-next"
  /** 31 Dec 23:59:59 UTC of `year(iat) + 5`. */
  | "year-end-plus-5"
  /** 31 Dec 23:59:59 UTC of `year(iat) + 1`. */
  | "year-end-plus-1";

/** The one enumerated credential ID. Everything else is a `fact_id`. */
export type CredentialTypeId = "identity:core";

/** Fixed layout and expiration rules for a registered credential. */
export interface CredentialTypeEntry {
  readonly id: CredentialTypeId;
  /** Known-message layout after index 0 (= `s`). Positions are frozen. */
  readonly messages: readonly MessageSpec[];
  readonly defaultValiditySeconds: number;
  readonly expGrid: ExpGrid;
  /** Human label and description rendered verbatim in the consent prompt. */
  readonly consent: { readonly label: string; readonly description: string };
  readonly linkableWhenDisclosed?: boolean;
}

/** Lookup of enumerated credential layouts by type. */
export type CredentialRegistry = Readonly<Record<CredentialTypeId, CredentialTypeEntry>>;

const DAY = 86_400;

const msg = (
  name: string,
  encoding: MessageEncoding,
  disclosure: DisclosureRule,
  kind?: ValueKind,
): MessageSpec =>
  Object.freeze({ name, encoding, disclosure, disclosable: disclosure !== "never", ...(kind ? { kind } : {}) });

const EXP: MessageSpec = msg("exp", "u64", "always");
const IAT_HIDDEN: MessageSpec = msg("iat", "u64", "never");

/**
 * ISO 3166-1 alpha-2 → the country's ISO English short name, frozen
 * alphabetical by code.
 *
 * The consent prompt must display `consent.label` verbatim, and a bare alpha-2 code is not
 * something a user can consent to: "Citizenship (BQ)" tells them nothing,
 * "Citizenship (Bonaire, Sint Eustatius and Saba)" tells them exactly what
 * they are about to prove. Holders must not substitute their own table — a
 * label the RP's request and the holder's prompt disagree about is a consent
 * bug, which is why the names live here beside the codes.
 *
 * Appending a country appends a code AND its name. Names may be corrected
 * (ISO renames countries) but the code → credential-type mapping never moves.
 */
export const ISO_3166_1_COUNTRY_NAMES: Readonly<Record<string, string>> = Object.freeze({
  AD: "Andorra",
  AE: "United Arab Emirates",
  AF: "Afghanistan",
  AG: "Antigua and Barbuda",
  AI: "Anguilla",
  AL: "Albania",
  AM: "Armenia",
  AO: "Angola",
  AQ: "Antarctica",
  AR: "Argentina",
  AS: "American Samoa",
  AT: "Austria",
  AU: "Australia",
  AW: "Aruba",
  AX: "Åland Islands",
  AZ: "Azerbaijan",
  BA: "Bosnia and Herzegovina",
  BB: "Barbados",
  BD: "Bangladesh",
  BE: "Belgium",
  BF: "Burkina Faso",
  BG: "Bulgaria",
  BH: "Bahrain",
  BI: "Burundi",
  BJ: "Benin",
  BL: "Saint Barthélemy",
  BM: "Bermuda",
  BN: "Brunei Darussalam",
  BO: "Bolivia (Plurinational State of)",
  BQ: "Bonaire, Sint Eustatius and Saba",
  BR: "Brazil",
  BS: "Bahamas",
  BT: "Bhutan",
  BV: "Bouvet Island",
  BW: "Botswana",
  BY: "Belarus",
  BZ: "Belize",
  CA: "Canada",
  CC: "Cocos (Keeling) Islands",
  CD: "Congo, Democratic Republic of the",
  CF: "Central African Republic",
  CG: "Congo",
  CH: "Switzerland",
  CI: "Côte d'Ivoire",
  CK: "Cook Islands",
  CL: "Chile",
  CM: "Cameroon",
  CN: "China",
  CO: "Colombia",
  CR: "Costa Rica",
  CU: "Cuba",
  CV: "Cabo Verde",
  CW: "Curaçao",
  CX: "Christmas Island",
  CY: "Cyprus",
  CZ: "Czechia",
  DE: "Germany",
  DJ: "Djibouti",
  DK: "Denmark",
  DM: "Dominica",
  DO: "Dominican Republic",
  DZ: "Algeria",
  EC: "Ecuador",
  EE: "Estonia",
  EG: "Egypt",
  EH: "Western Sahara",
  ER: "Eritrea",
  ES: "Spain",
  ET: "Ethiopia",
  FI: "Finland",
  FJ: "Fiji",
  FK: "Falkland Islands (Malvinas)",
  FM: "Micronesia (Federated States of)",
  FO: "Faroe Islands",
  FR: "France",
  GA: "Gabon",
  GB: "United Kingdom of Great Britain and Northern Ireland",
  GD: "Grenada",
  GE: "Georgia",
  GF: "French Guiana",
  GG: "Guernsey",
  GH: "Ghana",
  GI: "Gibraltar",
  GL: "Greenland",
  GM: "Gambia",
  GN: "Guinea",
  GP: "Guadeloupe",
  GQ: "Equatorial Guinea",
  GR: "Greece",
  GS: "South Georgia and the South Sandwich Islands",
  GT: "Guatemala",
  GU: "Guam",
  GW: "Guinea-Bissau",
  GY: "Guyana",
  HK: "Hong Kong",
  HM: "Heard Island and McDonald Islands",
  HN: "Honduras",
  HR: "Croatia",
  HT: "Haiti",
  HU: "Hungary",
  ID: "Indonesia",
  IE: "Ireland",
  IL: "Israel",
  IM: "Isle of Man",
  IN: "India",
  IO: "British Indian Ocean Territory",
  IQ: "Iraq",
  IR: "Iran (Islamic Republic of)",
  IS: "Iceland",
  IT: "Italy",
  JE: "Jersey",
  JM: "Jamaica",
  JO: "Jordan",
  JP: "Japan",
  KE: "Kenya",
  KG: "Kyrgyzstan",
  KH: "Cambodia",
  KI: "Kiribati",
  KM: "Comoros",
  KN: "Saint Kitts and Nevis",
  KP: "Korea (Democratic People's Republic of)",
  KR: "Korea, Republic of",
  KW: "Kuwait",
  KY: "Cayman Islands",
  KZ: "Kazakhstan",
  LA: "Lao People's Democratic Republic",
  LB: "Lebanon",
  LC: "Saint Lucia",
  LI: "Liechtenstein",
  LK: "Sri Lanka",
  LR: "Liberia",
  LS: "Lesotho",
  LT: "Lithuania",
  LU: "Luxembourg",
  LV: "Latvia",
  LY: "Libya",
  MA: "Morocco",
  MC: "Monaco",
  MD: "Moldova, Republic of",
  ME: "Montenegro",
  MF: "Saint Martin (French part)",
  MG: "Madagascar",
  MH: "Marshall Islands",
  MK: "North Macedonia",
  ML: "Mali",
  MM: "Myanmar",
  MN: "Mongolia",
  MO: "Macao",
  MP: "Northern Mariana Islands",
  MQ: "Martinique",
  MR: "Mauritania",
  MS: "Montserrat",
  MT: "Malta",
  MU: "Mauritius",
  MV: "Maldives",
  MW: "Malawi",
  MX: "Mexico",
  MY: "Malaysia",
  MZ: "Mozambique",
  NA: "Namibia",
  NC: "New Caledonia",
  NE: "Niger",
  NF: "Norfolk Island",
  NG: "Nigeria",
  NI: "Nicaragua",
  NL: "Netherlands, Kingdom of the",
  NO: "Norway",
  NP: "Nepal",
  NR: "Nauru",
  NU: "Niue",
  NZ: "New Zealand",
  OM: "Oman",
  PA: "Panama",
  PE: "Peru",
  PF: "French Polynesia",
  PG: "Papua New Guinea",
  PH: "Philippines",
  PK: "Pakistan",
  PL: "Poland",
  PM: "Saint Pierre and Miquelon",
  PN: "Pitcairn",
  PR: "Puerto Rico",
  PS: "Palestine, State of",
  PT: "Portugal",
  PW: "Palau",
  PY: "Paraguay",
  QA: "Qatar",
  RE: "Réunion",
  RO: "Romania",
  RS: "Serbia",
  RU: "Russian Federation",
  RW: "Rwanda",
  SA: "Saudi Arabia",
  SB: "Solomon Islands",
  SC: "Seychelles",
  SD: "Sudan",
  SE: "Sweden",
  SG: "Singapore",
  SH: "Saint Helena, Ascension and Tristan da Cunha",
  SI: "Slovenia",
  SJ: "Svalbard and Jan Mayen",
  SK: "Slovakia",
  SL: "Sierra Leone",
  SM: "San Marino",
  SN: "Senegal",
  SO: "Somalia",
  SR: "Suriname",
  SS: "South Sudan",
  ST: "Sao Tome and Principe",
  SV: "El Salvador",
  SX: "Sint Maarten (Dutch part)",
  SY: "Syrian Arab Republic",
  SZ: "Eswatini",
  TC: "Turks and Caicos Islands",
  TD: "Chad",
  TF: "French Southern Territories",
  TG: "Togo",
  TH: "Thailand",
  TJ: "Tajikistan",
  TK: "Tokelau",
  TL: "Timor-Leste",
  TM: "Turkmenistan",
  TN: "Tunisia",
  TO: "Tonga",
  TR: "Türkiye",
  TT: "Trinidad and Tobago",
  TV: "Tuvalu",
  TW: "Taiwan, Province of China",
  TZ: "Tanzania, United Republic of",
  UA: "Ukraine",
  UG: "Uganda",
  UM: "United States Minor Outlying Islands",
  US: "United States of America",
  UY: "Uruguay",
  UZ: "Uzbekistan",
  VA: "Holy See",
  VC: "Saint Vincent and the Grenadines",
  VE: "Venezuela (Bolivarian Republic of)",
  VG: "Virgin Islands (British)",
  VI: "Virgin Islands (U.S.)",
  VN: "Viet Nam",
  VU: "Vanuatu",
  WF: "Wallis and Futuna",
  WS: "Samoa",
  YE: "Yemen",
  YT: "Mayotte",
  ZA: "South Africa",
  ZM: "Zambia",
  ZW: "Zimbabwe",
});

/** ISO 3166-1 alpha-2, frozen alphabetical. Appending a code appends an index. */
export const ISO_3166_1_ALPHA_2: readonly string[] = Object.freeze(
  Object.keys(ISO_3166_1_COUNTRY_NAMES),
);

/**
 * The consent-prompt name of an ISO 3166-1 alpha-2 code. Falls back to the
 * code itself, which only happens for a code outside the frozen table — i.e.
 * never for a registered credential type.
 */
export const countryName = (code: string): string => Object.hasOwn(ISO_3166_1_COUNTRY_NAMES, code) ? ISO_3166_1_COUNTRY_NAMES[code]! : code;
/** The one enumerated credential. */
export const CREDENTIAL_REGISTRY: CredentialRegistry = Object.freeze({
  "identity:core": Object.freeze({
    id: "identity:core",
    messages: Object.freeze([
      msg("sidc", "utf8", "never"),
      IAT_HIDDEN,
      EXP,
      // Require explicit assurance so applications can enforce a minimum.
      msg("assurance", "u64", "always"),
    ]),
    // One day, snapped up to the next UTC midnight: a credential lives 24 to
    // 48 hours, so a device removed from the identity (which the issuer
    // declines to refresh) stops signing in within two days. Every Sunday
    // 00:00 is a midnight, so this grid also accepts `weekly-sunday`
    // credentials; an issuer gives that pair (`IDENTITY_DEFAULT_EXP`) to a holder that does not list `"daily"` in its
    // request's `expGrids`, because that holder's registry would refuse a
    // daily `exp` (`EXP_OFF_GRID`).
    defaultValiditySeconds: 1 * DAY,
    expGrid: "daily",
    consent: {
      label: "One ID",
      description: "Proves a current One ID is signing in. Shares only a pairwise subject for this site.",
    },
  }),
});

/** Mandatory identity proof type in every presentation. */
export const IDENTITY_CREDENTIAL_TYPE: CredentialTypeId = "identity:core";

/**
 * The default `identity:core` lifetime: 7 days on `weekly-sunday`. An issuer
 * uses it for a holder whose request does not list the registry's grid in
 * `expGrids`, since that holder's own registry checks `exp` against `weekly-sunday`.
 */
export const IDENTITY_DEFAULT_EXP: Readonly<{ expGrid: ExpGrid; validitySeconds: number }> = Object.freeze({
  expGrid: "weekly-sunday",
  validitySeconds: 7 * DAY,
});

/**
 * The grids, beyond the default, that a holder built on this SDK accepts
 * for `identity:core`. `beginIssuance` sends it as the request's `expGrids`.
 */
export const IDENTITY_ACCEPTED_EXP_GRIDS: readonly ExpGrid[] = Object.freeze(["daily"]);

/** Messages a request may name in `disclose`. */
export function requestableMessages(entry: CredentialTypeEntry): readonly MessageSpec[] {
  return entry.messages.filter((m) => m.disclosure === "request");
}
