/** Interpret signed age-estimate thresholds and versioned estimator labels. */

const AGE_ESTIMATE_PREDICATES_VALUES = ["over_13", "over_16", "over_18", "over_21"] as const;

/** Shared slot order for document and estimate thresholds. */
export const AGE_ESTIMATE_PREDICATES: typeof AGE_ESTIMATE_PREDICATES_VALUES = Object.freeze(AGE_ESTIMATE_PREDICATES_VALUES);

/** Threshold that an age estimate can assert. */
export type AgeEstimatePredicate = (typeof AGE_ESTIMATE_PREDICATES)[number];

/** The legal age each predicate is about. Not the age the model must clear. */
export const PREDICATE_AGE: Readonly<Record<AgeEstimatePredicate, number>> = Object.freeze({
  over_13: 13,
  over_16: 16,
  over_18: 18,
  over_21: 21,
});

/**
 * Who estimated, and under what rule.
 *
 * Disclosed on every `age_estimate` credential, always, because an estimate is
 * worth exactly what the estimator is worth and a credential outlives the
 * deployment that minted it. One issued a year ago against a model nobody can
 * now name asserts something nobody can evaluate.
 *
 * The version identifies both the model weights and the decision rule.
 * Changing either requires a new version.
 */
export interface AgeEstimatorIdentity {
  /** Stable, lowercase, no `@`: it is the half before the separator. */
  readonly id: string;
  readonly version: string;
}

const LABEL_PATTERN = /^([a-z0-9][a-z0-9-]{0,62})@([a-z0-9][a-z0-9.-]{0,30})$/u;

/** The disclosed form: `id@version`, e.g. `fairface-vit-b16@2`. */
export function estimatorLabel(estimator: AgeEstimatorIdentity): string {
  const label = `${estimator.id}@${estimator.version}`;
  if (!LABEL_PATTERN.test(label)) {
    throw new Error(`not a usable estimator label: ${JSON.stringify(label)}`);
  }
  return label;
}

/**
 * Read a label back, or null.
 *
 * Null and not a throw: this parses a value that arrived from a device, and a
 * malformed one is a declined issuance rather than a crashed route.
 */
export function parseEstimatorLabel(label: string): AgeEstimatorIdentity | null {
  const matched = LABEL_PATTERN.exec(label);
  return matched ? { id: matched[1] as string, version: matched[2] as string } : null;
}
