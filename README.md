# sri-integrity-metadata-parse-tools

Parses Subresource Integrity attribute values into algorithm-hash pairs and
rejects pairs whose hash length does not match the declared algorithm.

```js
import { parseIntegrity, IntegrityError } from 'sri-integrity-metadata-parse-tools';

const value =
  'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU= sha384-OgVRvuATP1z7JjHLkuOU7Xw704+h835Lr+6QL9UvY6+i6mEEhKfW0lX7d3Q0qkF1';

const { entries, invalid } = parseIntegrity(value);
// entries[0] === { algorithm: 'sha256', digest: '47DEQpj8…', options: [] }
// invalid === []
```

`parseIntegrity(input, options)` returns `{ entries, invalid }`. Each entry has
`algorithm`, `digest` and `options`. Each invalid record has `token`, `index`
and `reason`. Pass `{ strict: true }` to throw an `IntegrityError` on the first
bad token instead of collecting it.

## Why this exists

A browser silently drops SRI tokens it cannot understand, so a typo in a build
pipeline can leave a page with weaker integrity than intended and no visible
symptom. This library surfaces those dropped tokens: by default it keeps the
good entries and reports the bad ones, which is what a linter or a build check
wants. The trade-off is that the default call does not throw on partial
failure; callers that want hard failure opt in with `strict: true`. A value with
no valid entries always throws, because contributing nothing is never a useful
result.

## The awkward edge

Digest length is checked by counting base64 characters, not by decoding the
digest. For the SHA family every digest length is a multiple of four bytes, so
the encoded form is exactly 44, 64 or 88 characters with no padding ambiguity.
If you feed the parser an algorithm outside `sha256`, `sha384` and `sha512`, it
is reported as unsupported rather than length-checked, which is the same
behaviour a browser has.
