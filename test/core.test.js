import test from 'node:test';
import assert from 'node:assert/strict';

import { parseIntegrity, IntegrityError } from '../src/index.js';

// A real sha256 digest is 32 bytes -> 44 base64 characters.
const SHA256 = 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=';
// 48 bytes -> 64 characters.
const SHA384 =
  'sha384-OgVRvuATP1z7JjHLkuOU7Xw704+h835Lr+6QL9UvY6+i6mEEhKfW0lX7d3Q0qkF1';
// 64 bytes -> 88 characters.
const SHA512 =
  'sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==';

test('parses a single sha256 entry', () => {
  const result = parseIntegrity(SHA256);
  assert.equal(result.entries.length, 1);
  assert.equal(result.entries[0].algorithm, 'sha256');
  assert.equal(result.entries[0].digest.length, 44);
  assert.deepEqual(result.entries[0].options, []);
  assert.deepEqual(result.invalid, []);
});

test('parses multiple entries in source order', () => {
  const result = parseIntegrity(`${SHA256} ${SHA384}`);
  assert.deepEqual(
    result.entries.map((e) => e.algorithm),
    ['sha256', 'sha384'],
  );
});

test('tolerates arbitrary whitespace between tokens', () => {
  const result = parseIntegrity(`  ${SHA256}\n\t${SHA384}  `);
  assert.equal(result.entries.length, 2);
});

test('algorithm names are lowercased', () => {
  const upper = SHA256.replace('sha256', 'SHA256');
  const result = parseIntegrity(upper);
  assert.equal(result.entries[0].algorithm, 'sha256');
});

test('collects invalid tokens without throwing by default', () => {
  const result = parseIntegrity(`${SHA256} sha256-short`);
  assert.equal(result.entries.length, 1);
  assert.equal(result.invalid.length, 1);
  assert.equal(result.invalid[0].token, 'sha256-short');
  assert.equal(result.invalid[0].index, 1);
});

test('rejects a digest whose length does not match the algorithm', () => {
  // 43 characters is one short of the 44 required for sha256.
  const bad = `sha256-${'A'.repeat(43)}`;
  assert.throws(
    () => parseIntegrity(bad),
    (err) => err instanceof IntegrityError,
  );
});

test('reports unsupported algorithms as invalid', () => {
  const result = parseIntegrity(`${SHA256} md5-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZ`);
  assert.equal(result.entries.length, 1);
  assert.equal(result.invalid.length, 1);
  assert.match(result.invalid[0].reason, /unsupported algorithm/);
});

test('strict mode throws on the first invalid token', () => {
  assert.throws(
    () => parseIntegrity('not-a-token', { strict: true }),
    (err) => err instanceof IntegrityError && err.index === 0,
  );
});

test('empty input throws because it yields no entries', () => {
  assert.throws(() => parseIntegrity('   '), IntegrityError);
});

test('non-string input throws', () => {
  assert.throws(() => parseIntegrity(null), IntegrityError);
});

test('parses options after a question mark', () => {
  const result = parseIntegrity(`${SHA256}?foo?bar`);
  assert.deepEqual(result.entries[0].options, ['foo', 'bar']);
});

test('a trailing question mark with no option is malformed', () => {
  assert.throws(() => parseIntegrity(`${SHA256}?`), IntegrityError);
});

test('a token missing its digest is malformed', () => {
  assert.throws(() => parseIntegrity('sha256-'), IntegrityError);
});

test('a token missing its algorithm is malformed', () => {
  assert.throws(() => parseIntegrity('-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='), IntegrityError);
});

test('rejects digests containing characters outside the base64 alphabet', () => {
  const bad = `sha256-${'!'.repeat(44)}`;
  assert.throws(() => parseIntegrity(bad), IntegrityError);
});

test('accepts a sha512 digest of the correct length', () => {
  const result = parseIntegrity(SHA512);
  assert.equal(result.entries[0].algorithm, 'sha512');
  assert.equal(result.entries[0].digest.length, 88);
});
