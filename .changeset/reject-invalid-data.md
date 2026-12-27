---
"asn1-per-ts": minor
---

Reject data that used to be silently turned into another value.

Decoding now throws for:

- an `INTEGER` beyond 2^53, which was rounded
- a constrained `INTEGER`, length, `ENUMERATED` or `CHOICE` index outside its range. An `ENUMERATED` used to decode to `undefined`
- hex strings with an odd number of digits or other characters

Encoding now throws for:

- an `INTEGER` value that is not a whole number within 2^53, including numeric strings such as `"5"`
- a string given as an `OCTET STRING`, which became zero bytes
- a `BIT STRING` whose `bitLength` exceeds its data

Also fixed:

- `OBJECT IDENTIFIER` arcs have no size limit. Arcs beyond 2^53, as in UUID-based OIDs (`2.25.…`), were rounded when decoding and refused when encoding.
- An optional field named `constructor`, `toString` or like another built-in property is no longer encoded as present when it is missing.
