# Changelog

All notable changes to this project are documented here.

New entries are generated from the files in `.changeset/` (see
[PUBLISH.md](./PUBLISH.md)). This project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).
For a TypeScript library, a change that makes previously-compiling code fail to
compile counts as a breaking change even when the runtime behaviour is untouched.

Releases before this file was added are documented in the
[GitHub releases](https://github.com/sysdevrun/asn1-per-ts/releases)
(`v1.0.2` through `v1.4.0`).

## 2.3.0

### Minor Changes

- 75cc9ab: Fix encodings and decoded values that differ from the PER standard. **This changes encoded bytes** for the types in the first list: data written by an earlier version with them must be decoded with that version. All other encodings are unchanged.
  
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

## 2.2.0

### Minor Changes

- c510a30: Reject data that used to be silently turned into another value.
  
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
- Fix encodings that differed from the PER standard, so that other decoders misread them. **This changes encoded bytes**: data written by an earlier version with the types below must be decoded with that version. All other encodings are unchanged.
  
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

## 2.1.0

### Minor Changes

- 362d887: Releases are now automated with [Changesets](https://changesets.dev). Version bumps, changelog entries, git tags and GitHub releases are generated from the changeset files merged into `main`, and the package is published to npm through OIDC trusted publishing. The library's API and behaviour are unchanged.

## 2.0.0 - 2026-09-29

[Full diff](https://github.com/sysdevrun/asn1-per-ts/compare/v1.4.0...v2.0.0)

Typed encoding and decoding. `decode()` used to return `unknown` and `encode()`
used to accept `unknown`, so callers wrote their own interfaces and cast. The
types are now derived from the schema, three ways: from an inline `SchemaNode`
literal, from the `asn` builder DSL, or from TypeScript generated out of a `.asn`
file. All three compile to a `SchemaNode` — the interchange format — and return
the same `TypedCodec<TOut, TIn, TNode>`.

None of this runs at runtime: no validation was added, no dependency was added,
and the emitted JavaScript is unchanged.

### Added

- `Infer<S>`, `InferInput<S>`, `InferInputRaw<S>` and `InferMetadata<S>`: the
  decoded type, the accepted encode type, the same allowing pre-encoded
  `RawBytes`, and the `decodeWithMetadata` tree, computed from a schema's literal
  type. ENUMERATED narrows to a literal union, CHOICE becomes a discriminated
  union on `key`, OPTIONAL fields become optional properties, and DEFAULT fields
  are required after decoding but omittable when encoding.
- `defineSchema`, `defineSchemas`, `createCodec` and `createCodecs` for declaring
  schemas without `as const`. `createCodecs` resolves `$ref` between the schemas
  of a registry, in the types as well as at runtime.
- `TypedCodec<TOut, TIn, TNode>`, the interface every front-end returns, plus
  `RawInput<T>` and `RawEncoder<TIn>`.
- `codec.raw`, an encoding view accepting pre-encoded `RawBytes` at any node.
- `asn` builder DSL (`src/dsl/`): `asn.sequence`, `asn.choice`, `asn.sequenceOf`,
  the primitive builders, `.optional()`, `.default(value)`, `asn.ref<T>(name)`,
  `asn.codec`, `asn.compile`, `asn.toSchemaNode` and `asn.toSchemaRegistry`.
  Types travel in the value's type parameters rather than being recomputed from
  literals, so a schema keeps its type through a plain `const` and type errors
  name the offending field. `SchemaFor<T>`, `TypeOf`, `InputOf` and `NodeOf`
  read the types back out.
- Code generation (`src/codegen/`): `generateTypeScript(schemas, options)` turns
  a `SchemaNode` registry into a module of named interfaces and typed codecs.
  Structures the ASN.1 parser inlined are matched back to the types they came
  from, so the output references `IssuingDetail` instead of repeating its shape.
  ASN.1 hyphens are handled both ways — type names become PascalCase, field
  names stay verbatim and quoted.
- An `asn1-per-ts` executable, installed by the package:
  `asn1-per-ts types <in.asn|in.json> [out.ts]` generates TypeScript and
  `asn1-per-ts schema <in.asn> [out.json]` generates a `SchemaNode` registry.
  Data goes to stdout and progress to stderr, so redirecting produces a clean
  file; failures print a message and exit `1`.
- `Stripped<N>` and `Simplify<T>` type helpers; `SchemaRegistry`, `SchemaField`
  and `SchemaAlternative` are now exported from `SchemaNode.ts`.
- `SchemaCodec.schema`, returning the schema the codec was built from.
- Guides: `examples/typed-api.md`, `examples/dsl.md`, `examples/codegen.md`.

### Changed

- **Breaking (types).** `SchemaCodec.encode`, `encodeToHex` and
  `encodeToRawBytes` no longer accept `RawBytes` in place of a value. Use
  `codec.raw.encode(...)` and friends instead. Allowing `RawBytes` at every node
  doubled the length of every type printed in an encode error, for a feature most
  values never use. The runtime is unchanged and still accepts `RawBytes`
  anywhere.
- **Breaking (types).** `encode()` now rejects values that do not fit the schema.
  This is the point of the release, but code that compiled against the old
  `unknown` signature may now need fixing — most often because an intermediate
  `const` widened a literal, which annotating with `Infer<typeof schema>` solves.
- **Breaking (types).** `SchemaNode`'s collections are `readonly`, so inline
  schemas keep their literal types. Code that mutated a `SchemaNode`'s `fields`,
  `alternatives` or `values` after construction no longer compiles.
- `Codec<T>` takes a second, optional type parameter: `Codec<T, TInput = T>`.
  Existing single-argument uses are unaffected.
- `DecodedNode` takes an optional type parameter: `DecodedNode<T = unknown>`.
  `stripMetadata` derives its return type from the node it is given rather than
  returning `unknown`.
- `SchemaCodec` is generic in its schema. A schema known only at runtime — parsed
  from JSON or from ASN.1 text — stays the wide `SchemaNode` union and every
  method keeps the `unknown` types it had before.
- `sideEffects` narrowed from `false` to the CLI entry point, which does run on
  import. The library itself stays tree-shakeable.
- `SchemaNode` moved to `src/schema/SchemaNode.ts`. It is still re-exported from
  `SchemaBuilder.ts` and from the package root.

### Removed

- **Breaking.** The `cli/generate-schema.ts` and `cli/generate-types.ts` scripts,
  which could only be run from a checkout with `npx tsx`. They are now the
  `schema` and `types` subcommands of the `asn1-per-ts` executable; from a
  checkout, run `npx tsx src/cli/main.ts <subcommand>`.

### Fixed

- The code generator emitted its type imports unconditionally, so a module
  generated with `--no-runtime` imported `SchemaRegistry` and `TypedCodec`
  without using them and failed to compile under `noUnusedLocals`.
- The CHOICE examples in `examples/encoding.md` and `examples/decoding.md`
  documented a `{ name: value }` shape the codecs stopped producing, with a hex
  string that threw when decoded. They now show `{ key, value }` with working
  hex.

### Website

Updated after the release, on 2026-12-26; the published package is unchanged.

- Schema Explorer: a "Generate TypeScript" view showing the types and codecs
  `asn1-per-ts types` would emit for the parsed module, with copy and download.
- The About panel covers the typed API, the `asn` DSL and code generation, and
  lists `OBJECT IDENTIFIER` among the supported types.
- Schema Explorer: recursive types can be filled in and encoded. They used to
  show as "not editable in form" and fail with an unresolved `$ref`.
- Schema Explorer: BIT STRING values encode. The form passed the codec a bare
  `Uint8Array` instead of `{ data, bitLength }`, so encoding always threw.
