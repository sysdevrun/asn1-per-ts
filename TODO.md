# TODO

What is wrong or missing, most serious first. Checked on 2026-12-26 by running
each case through the library and comparing encodings with
[asn1tools](https://github.com/eerimoq/asn1tools) in `uper` mode.

## Wrong encodings

These are accepted without an error but produce bytes that other PER decoders
read differently. They round-trip through this library, so its own tests do not
catch them. Fixing the first three changes the encoded output.

- **`VisibleString` characters** are written as an index into the alphabet
  (`a` → 65) instead of their character code (`a` → 97). X.691 only uses the
  index when the codes do not fit in the bits available, and here they do. The
  same applies to any custom alphabet of more than 64 characters.
- **`UTF8String` with a `SIZE` constraint** uses the constraint to shorten the
  length field. X.691 ignores it for `UTF8String`: the length is always an
  unconstrained octet count.
- **`ENUMERATED` with explicit numbers**, e.g. `{ c(5), a(1) }`: the numbers are
  discarded and values are indexed in written order. PER sorts them by number.
- **A second `...` in a SEQUENCE or CHOICE**
  (`{ a A, ..., b B, ..., c C }`): the additions before it are dropped and the
  root components after it are treated as additions.
- **Comments closed with `--`** on the same line (`a A, -- note -- b B`): the rest
  of the line is ignored, so `b` disappears.
- **`CHOICE` without `AUTOMATIC TAGS`**: X.691 orders alternatives by tag, while
  the parser keeps the written order. Taken from reading the standard; asn1tools
  behaves the same way as this library.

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
