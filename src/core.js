// Core parsing logic for Subresource Integrity (SRI) attribute values.
//
// SRI metadata is a whitespace-separated list of tokens of the form
// `<algorithm>-<base64-value>`, optionally followed by `?<options>`. A browser
// ignores tokens it cannot understand, so a parser used for diagnostics should
// report per-token failures rather than reject the whole attribute. This module
// makes that trade-off explicit: `parseIntegrity` collects every token it can
// interpret and, by default, throws only on a completely unusable value.

/**
 * Error thrown when an integrity attribute cannot be parsed at all, or when
 * strict mode is requested and any token is invalid.
 */
export class IntegrityError extends Error {
  /**
   * @param {string} message human readable description
   * @param {object} [details]
   * @param {string} [details.token] the offending token, if any
   * @param {number} [details.index] zero-based token index, if any
   */
  constructor(message, details = {}) {
    super(message);
    this.name = 'IntegrityError';
    if (details.token !== undefined) this.token = details.token;
    if (details.index !== undefined) this.index = details.index;
  }
}

// The digest length in bytes for each algorithm we recognise. SRI uses base64
// digests, so the encoded length is a fixed function of the byte length. We
// keep the byte counts here because they are the authoritative numbers from the
// spec, and base64 length is derived rather than hard-coded.
const ALGORITHM_DIGEST_BYTES = new Map([
  ['sha256', 32],
  ['sha384', 48],
  ['sha512', 64],
]);

/**
 * Convert a digest byte count into the number of base64 characters (including
 * padding) that the encoded digest must have.
 *
 * Base64 encodes 3 bytes into 4 characters. For the SHA family every digest
 * length is a multiple of 4 bytes, so there is never padding; we still compute
 * the general formula so a future algorithm with an odd length works.
 *
 * @param {number} bytes
 * @returns {number}
 */
function base64LengthForBytes(bytes) {
  const groups = Math.ceil(bytes / 3);
  return groups * 4;
}

const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

/**
 * Validate a base64 digest against the expected encoded length.
 *
 * We do not decode the digest. SRI cares about the byte length of the hash, and
 * for a correctly padded base64 string the character length is sufficient and
 * cheaper than allocating a buffer. We do check the alphabet so a token like
 * `sha256-!!!!` is rejected rather than silently accepted.
 *
 * @param {string} value
 * @param {number} expectedLength
 * @returns {boolean}
 */
function isValidBase64OfLength(value, expectedLength) {
  if (value.length !== expectedLength) return false;
  if (!BASE64_RE.test(value)) return false;
  // Padding may only appear at the end, and the regex above already enforces
  // that by anchoring `={0,2}` at the tail.
  const padding = value.endsWith('==') ? 2 : value.endsWith('=') ? 1 : 0;
  if (padding > 2) return false;
  return true;
}

/**
 * Split a single SRI token into algorithm, digest and options.
 *
 * Returns `null` for tokens that do not match the grammar. Callers decide
 * whether that is fatal.
 *
 * @param {string} token
 * @returns {{algorithm: string, digest: string, options: string[]} | null}
 */
function parseToken(token) {
  if (token.length === 0) return null;

  // Options are separated from the digest by the first `?`. A `?` cannot appear
  // in base64, so splitting on the first occurrence is unambiguous.
  const questionMark = token.indexOf('?');
  const body = questionMark === -1 ? token : token.slice(0, questionMark);
  const optionPart = questionMark === -1 ? '' : token.slice(questionMark + 1);

  const dash = body.indexOf('-');
  if (dash <= 0 || dash === body.length - 1) return null;

  const algorithm = body.slice(0, dash).toLowerCase();
  const digest = body.slice(dash + 1);

  // A `?` that is present but introduces no option is malformed: the grammar
  // requires at least one option character after the separator.
  if (questionMark !== -1 && optionPart.length === 0) return null;

  const options = optionPart.length === 0 ? [] : optionPart.split('?');
  for (const option of options) {
    if (option.length === 0) return null;
  }

  return { algorithm, digest, options };
}

/**
 * Parse an SRI integrity attribute value.
 *
 * The returned object contains the valid entries in source order plus the
 * invalid tokens that were skipped. By default a value with no valid entries
 * throws, because an integrity attribute that contributes nothing is almost
 * always a bug worth surfacing. Pass `{ strict: true }` to throw on the first
 * invalid token instead.
 *
 * @param {string} input the raw attribute value
 * @param {{strict?: boolean}} [options]
 * @returns {{entries: Array<{algorithm: string, digest: string, options: string[]}>, invalid: Array<{token: string, index: number, reason: string}>}}
 * @throws {IntegrityError}
 */
export function parseIntegrity(input, options = {}) {
  const strict = options.strict === true;

  if (typeof input !== 'string') {
    throw new IntegrityError('integrity value must be a string');
  }

  const tokens = input.trim().length === 0 ? [] : input.trim().split(/\s+/);
  const entries = [];
  const invalid = [];

  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    const parsed = parseToken(token);

    if (parsed === null) {
      const failure = { token, index, reason: 'malformed token' };
      if (strict) {
        throw new IntegrityError(`malformed integrity token: ${token}`, { token, index });
      }
      invalid.push(failure);
      continue;
    }

    const digestBytes = ALGORITHM_DIGEST_BYTES.get(parsed.algorithm);
    if (digestBytes === undefined) {
      const failure = { token, index, reason: `unsupported algorithm: ${parsed.algorithm}` };
      if (strict) {
        throw new IntegrityError(failure.reason, { token, index });
      }
      invalid.push(failure);
      continue;
    }

    const expectedLength = base64LengthForBytes(digestBytes);
    if (!isValidBase64OfLength(parsed.digest, expectedLength)) {
      const failure = {
        token,
        index,
        reason: `digest length does not match ${parsed.algorithm}`,
      };
      if (strict) {
        throw new IntegrityError(failure.reason, { token, index });
      }
      invalid.push(failure);
      continue;
    }

    entries.push(parsed);
  }

  if (entries.length === 0) {
    throw new IntegrityError('integrity value contains no valid entries', {
      token: tokens.length > 0 ? tokens[0] : '',
      index: 0,
    });
  }

  return { entries, invalid };
}
