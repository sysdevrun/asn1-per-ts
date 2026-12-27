---
"asn1-per-ts": minor
---

Fix encodings and decoded values that differ from the PER standard. **This changes encoded bytes** for the types in the first list: data written by an earlier version with them must be decoded with that version. All other encodings are unchanged.

Encoding, for schemas parsed from ASN.1:

- `CHOICE` in a module without `AUTOMATIC TAGS`: alternatives are indexed in the order of their tags, not as written. A `CHOICE` written as a `SchemaNode` or with `asn.choice` keeps its order.
- A constraint on a type reference, such as `Base (MIN..50)` or `Base (SIZE (2..MAX))`: `MIN` and `MAX` are the bounds of the referenced type, which used to be lost. A constraint that leaves no value is an error.

Encoding, for every schema:

- `extensible` without any bound, as in `INTEGER (MIN..MAX, ...)` or `SIZE (MIN..MAX, ...)`: the extension bit is written. The marker used to be ignored.
- An extension field given with its `DEFAULT` value is left out, as in the root of a `SEQUENCE`.

Decoding:

- An absent extension field with a `DEFAULT` gets that value. Its inferred and generated types are no longer optional after decoding.
- `UTF8String` keeps a leading U+FEFF, which was dropped.

These now throw instead of giving a wrong value:

- a `UTF8String` that is not valid UTF-8, when decoding, or has an unpaired surrogate, when encoding. Both became U+FFFD
- an `INTEGER` of zero octets, or an extension field or alternative of zero octets. Versions before 2.2.0 wrote the latter for a `NULL` extension
- `INTEGER` bounds, `DEFAULT` values and enumeration numbers beyond 2^53 that were rounded
- `MIN` or `MAX` as a single value or at the wrong end of a range, such as `(MAX..5)`, which was ignored
