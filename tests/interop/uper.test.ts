import { existsSync, readFileSync } from 'fs';
import { join } from 'path';
import {
  convertModuleToSchemaNodes,
  createCodecs,
  parseAsn1Module,
  stripMetadata,
} from '../../src/index.js';
import type { SchemaNode, SchemaRegistry } from '../../src/index.js';

/** A value and its encoding, for a type given in ASN.1 or as a SchemaNode. */
interface Vector {
  name?: string;
  type?: string;
  /** Other types that `type` refers to. */
  definitions?: string;
  schema?: unknown;
  value: unknown;
  hex: string;
  /** Damaged encodings, and what pycrate decodes and encodes them back to. */
  corrupted?: [string, string | null][];
}

const load = (file: string): Vector[] => {
  const path = join(__dirname, file);
  return existsSync(path) ? JSON.parse(readFileSync(path, 'utf-8')) : [];
};

/** Turn the JSON form of a value into what the codecs take. See generate.py. */
function revive(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(revive);
  if (value === null || typeof value !== 'object') return value;
  if ('hex' in value) {
    const { hex, bitLength } = value as { hex: string; bitLength?: number };
    const data = new Uint8Array(Buffer.from(hex, 'hex'));
    return bitLength === undefined ? data : { data, bitLength };
  }
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, revive(v)]));
}

function schemasFor({ type, definitions = '', schema }: Vector): SchemaRegistry {
  if (type === undefined) return { A: revive(schema) as SchemaNode };
  return convertModuleToSchemaNodes(
    parseAsn1Module(
      `M DEFINITIONS AUTOMATIC TAGS ::= BEGIN\n${definitions}\nA ::= ${type}\nEND`,
    ),
  );
}

function check(vector: Vector, codec = createCodecs(schemasFor(vector)).A): void {
  const value = revive(vector.value);
  expect(codec.encodeToHex(value)).toBe(vector.hex);
  expect(codec.decodeFromHex(vector.hex)).toEqual(value);
  expect(stripMetadata(codec.decodeFromHexWithMetadata(vector.hex))).toEqual(value);
}

const titled = (vectors: Vector[]) =>
  vectors.map((v, i) => {
    const title = v.name ?? `${v.type} = ${JSON.stringify(v.value)}`;
    return [`${i} ${title.slice(0, 100)}`, v] as const;
  });

describe('UPER encodings match other implementations', () => {
  it.each(titled(load('uper-vectors.json')))('%s', (_title, vector) => check(vector));
});

describe("asn1tools' own UPER tests", () => {
  it.each(titled(load('asn1tools-vectors.json')))('%s', (_title, vector) => check(vector));
});

/** The schema as it was before the second half of each list of additions was added. */
function older(node: SchemaNode): SchemaNode {
  const half = <T>(items: readonly T[]) => items.slice(0, Math.floor(items.length / 2));
  const each = <T extends { schema: SchemaNode }>(items: readonly T[]) =>
    items.map(item => ({ ...item, schema: older(item.schema) }));
  switch (node.type) {
    case 'ENUMERATED':
      return node.extensionValues
        ? { ...node, extensionValues: half(node.extensionValues) }
        : node;
    case 'SEQUENCE OF':
      return { ...node, item: older(node.item) };
    case 'SEQUENCE':
      return {
        ...node,
        fields: each(node.fields),
        ...(node.extensionFields && { extensionFields: each(half(node.extensionFields)) }),
      };
    case 'CHOICE':
      return {
        ...node,
        alternatives: each(node.alternatives),
        ...(node.extensionAlternatives && {
          extensionAlternatives: each(half(node.extensionAlternatives)),
        }),
      };
    default:
      return node;
  }
}

/** What is left of a value for a decoder that only knows `node`. Throws for an unknown choice. */
function known(node: SchemaNode, value: any, schemas: SchemaRegistry): unknown {
  switch (node.type) {
    case '$ref':
      return known(schemas[node.ref], value, schemas);
    case 'ENUMERATED':
      if (![...node.values, ...(node.extensionValues ?? [])].includes(value)) throw new Error();
      return value;
    case 'SEQUENCE OF':
      return value.map((item: unknown) => known(node.item, item, schemas));
    case 'SEQUENCE':
      return Object.fromEntries(
        [...node.fields, ...(node.extensionFields ?? [])]
          .filter(f => f.name in value)
          .map(f => [f.name, known(f.schema, value[f.name], schemas)]),
      );
    case 'CHOICE': {
      const all = [...node.alternatives, ...(node.extensionAlternatives ?? [])];
      const alternative = all.find(a => a.name === value.key);
      if (!alternative) throw new Error();
      return { key: value.key, value: known(alternative.schema, value.value, schemas) };
    }
    default:
      return value;
  }
}

function checkOlderDecoder(vector: Vector, schemas: SchemaRegistry): void {
  const old = Object.fromEntries(Object.entries(schemas).map(([k, v]) => [k, older(v)]));
  const codec = createCodecs(old).A;
  let expected: unknown;
  try {
    expected = known(old.A, revive(vector.value), old);
  } catch {
    expect(() => codec.decodeFromHex(vector.hex)).toThrow('out of range');
    return;
  }
  expect(codec.decodeFromHex(vector.hex)).toEqual(expected);
}

// Only there after running fuzz.py.
const fuzz = load('fuzz-vectors.json');
(fuzz.length > 0 ? describe : describe.skip)('random types, encoded by pycrate', () => {
  it(`matches all ${fuzz.length} encodings`, () => {
    for (const vector of fuzz) {
      try {
        const schemas = schemasFor(vector);
        check(vector, createCodecs(schemas).A);
        checkOlderDecoder(vector, schemas);
      } catch (error) {
        const { definitions, type, value } = vector;
        throw new Error(`${definitions}\nA ::= ${type}\n${JSON.stringify(value)}\n${error}`);
      }
    }
  });

  // Whatever a damaged message decodes to must at least be a valid value.
  it('never decodes damaged data to something it cannot encode', () => {
    for (const vector of fuzz) {
      const codec = createCodecs(schemasFor(vector)).A;
      for (const [hex, theirs] of vector.corrupted ?? []) {
        let value: unknown;
        try {
          value = codec.decodeFromHex(hex);
        } catch {
          continue;
        }
        // Bounds PER does not encode, such as (MIN..5), are only checked when encoding.
        if (theirs === null) continue;
        expect(() => codec.encodeToHex(value)).not.toThrow();
      }
    }
  });
});
