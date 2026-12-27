# TODO

What is wrong or missing, most serious first. Checked on 2026-12-26 by running
each case through the library. `tests/interop/` tests the encodings of supported
types against asn1tools and pycrate.

## To verify

- **`CHOICE` without `AUTOMATIC TAGS`**: X.691 orders alternatives by tag, while
  the parser keeps the written order. This comes from reading the standard;
  asn1tools and pycrate both behave the same way as this library.

## Unsupported encodings

These throw.

- Lengths of 16384 or more, which PER splits into fragments. This includes any
  fixed size of 65536 or more.
- `INTEGER` values or bounds beyond 2^53, such as `(0..18446744073709551615)`.
  Values are JavaScript numbers, so this needs `bigint`.
- Extension values this schema does not know: an unknown `ENUMERATED` value or
  `CHOICE` alternative makes the whole message undecodable. Unknown fields of a
  `SEQUENCE` are skipped.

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
- **Type names that start with a built-in type**, such as `NULLABLE` or `INTEGERS`
