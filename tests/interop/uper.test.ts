import { existsSync, readFileSync } from 'fs';
import { join } from 'path';
import {
  convertModuleToSchemaNodes,
  createCodecs,
  parseAsn1Module,
  stripMetadata,
} from '../../src/index.js';
import type { SchemaNode } from '../../src/index.js';

/** A value and its encoding, for a type given in ASN.1 or as a SchemaNode. */
interface Vector {
  name?: string;
  type?: string;
  schema?: unknown;
  value: unknown;
  hex: string;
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

function codecFor({ type, schema }: Vector) {
  const schemas =
    type === undefined
      ? { A: revive(schema) as SchemaNode }
      : convertModuleToSchemaNodes(
          parseAsn1Module(`M DEFINITIONS AUTOMATIC TAGS ::= BEGIN\nA ::= ${type}\nEND`),
        );
  return createCodecs(schemas).A;
}

function check(vector: Vector): void {
  const codec = codecFor(vector);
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

// Only there after running fuzz.py.
const fuzz = load('fuzz-vectors.json');
(fuzz.length > 0 ? describe : describe.skip)('random types, encoded by pycrate', () => {
  it(`matches all ${fuzz.length} encodings`, () => {
    for (const vector of fuzz) {
      try {
        check(vector);
      } catch (error) {
        throw new Error(`${vector.type}\n${JSON.stringify(vector.value)}\n${error}`);
      }
    }
  });
});
