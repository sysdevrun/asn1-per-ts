---
"asn1-per-ts": minor
---

Fix encodings that differed from the PER standard, so that other decoders misread them. **This changes encoded bytes**: data written by an earlier version with the types below must be decoded with that version. All other encodings are unchanged.

- `VisibleString`, and in practice any `alphabet` of more than 64 characters: characters are written as their character code, not as an index into the alphabet.
- `UTF8String` with a size constraint: always written with an unconstrained length. The size is now checked in characters rather than octets.
- `ENUMERATED` with explicit numbers, when parsed from ASN.1: values are ordered by number instead of by position.
- `SEQUENCE` and `CHOICE` with a second `...`, when parsed from ASN.1: additions are no longer dropped, and components after the second marker belong to the root.
- Comments in ASN.1 end at the next `--`. The rest of the line used to be ignored, which silently dropped any fields on it.
