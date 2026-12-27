---
"asn1-per-ts": minor
---

Fix encodings that differed from the PER standard, so that other decoders misread them. **This changes encoded bytes**: data written by an earlier version with the types below must be decoded with that version. All other encodings are unchanged.

Strings, lists and numbers:

- `VisibleString`, and in practice any `alphabet` of more than 64 characters: characters are written as their character code, not as an index into the alphabet.
- `UTF8String` with a size constraint: always written with an unconstrained length. The size is now checked in characters rather than octets.
- `maxSize` without `minSize`: the length is written as for a minimum of 0. It used to be written as if there were no constraint, and was not checked.
- `extensible` sizes and integers with only one bound: the extension bit is written.
- Sizes with a maximum of 65536 or more: the bounds no longer shorten the length.
- Negative integers below -2^31: the value was truncated.

Structure:

- An extension field or alternative that takes no bits, such as `NULL`, occupies one octet. So does a top-level value that takes no bits.
- More than 64 extension fields: their number is written as a length.
- `ENUMERATED` with explicit numbers, when parsed from ASN.1: values are ordered by number instead of by position.
- `SEQUENCE` and `CHOICE` with a second `...`, when parsed from ASN.1: additions are no longer dropped, and components after the second marker belong to the root.

Also:

- `INTEGER` ranges wider than 32 bits work, up to 2^53. They used to throw.
- A comment in ASN.1 ends at the next `--`. The rest of the line used to be ignored, which silently dropped any fields on it.
- The parser accepts `SEQUENCE {}`.
