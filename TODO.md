# TODO

What is wrong or missing, most serious first. Checked on 2026-12-26 by running
each case through the library. Encodings of supported types are tested against
asn1tools and pycrate in `tests/interop/`.

## To verify

- **`CHOICE` without `AUTOMATIC TAGS`**: X.691 orders alternatives by tag, while
  the parser keeps the written order. This comes from reading the standard;
  asn1tools and pycrate both behave the same way as this library.

## Unsupported encodings

These throw.

- Constrained `INTEGER` ranges wider than 32 bits. Values are JavaScript numbers,
  so anything above 2^53 also needs `bigint`.
- Lengths of 16384 or more, which PER splits into fragments.

## Unsupported ASN.1 notation

The parser throws on all of these.

- **Types**: `REAL`, `SET`, `SET OF`, `NumericString`, `PrintableString`,
  `BMPString`, `GeneralizedTime`, `UTCTime`, `EXTERNAL`, `EMBEDDED PDV`
- **Directly recursive lists**: `T ::= SEQUENCE OF T` overflows the stack.
  Recursion through a SEQUENCE or CHOICE works.
- **Constraints**: `FROM` (use `alphabet` in a `SchemaNode` instead), `PATTERN`,
  `CONTAINING`, `WITH COMPONENTS`, `INCLUDES`, unions and other set operations,
  several constraints in a row, table constraints
- **Inside types**: named numbers (`INTEGER { first(1) }`), explicit tags
  (`[0]`), `COMPONENTS OF`, `[[ ]]` extension groups
- **`DEFAULT` values** other than booleans, `NULL`, integers, strings and
  enumeration names
- **Module level**: `IMPORTS`, `EXPORTS`, value assignments, value sets,
  parameterized types, information object classes, several modules per file
- **Block comments**: `/* */`
