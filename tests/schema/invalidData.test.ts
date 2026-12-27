import { SchemaCodec } from '../../src/index.js';
import type { SchemaNode } from '../../src/index.js';

// Typed as SchemaNode, as for a schema only known at runtime: values are unchecked.
const codec = (schema: SchemaNode) => new SchemaCodec(schema);

describe('invalid data is rejected rather than turned into another value', () => {
  it.each<[string, SchemaNode, string]>([
    ['an ENUMERATED index with no value', { type: 'ENUMERATED', values: ['a', 'b', 'c'] }, 'c0'],
    ['an INTEGER outside its range', { type: 'INTEGER', min: 0, max: 2 }, 'c0'],
    ['a length outside its range', { type: 'OCTET STRING', minSize: 0, maxSize: 2 }, 'c0000000'],
    ['an INTEGER beyond 2^53', { type: 'INTEGER' }, '0720000000000001'],
    ['a semi-constrained INTEGER beyond 2^53', { type: 'INTEGER', min: 0 }, '08ffffffffffffffff'],
    ['an odd number of hex digits', { type: 'INTEGER', min: 0, max: 255 }, 'abc'],
    ['characters that are not hex', { type: 'INTEGER', min: 0, max: 255 }, 'zz'],
  ])('decoding %s', (_name, schema, hex) => {
    expect(() => codec(schema).decodeFromHex(hex)).toThrow();
  });

  it.each<[string, SchemaNode, unknown]>([
    ['a fraction', { type: 'INTEGER' }, 1.5],
    ['NaN', { type: 'INTEGER', min: 0, max: 9 }, NaN],
    ['text for an INTEGER', { type: 'INTEGER', min: 0, max: 255 }, 'x'],
    ['an INTEGER beyond 2^53', { type: 'INTEGER' }, 2 ** 64],
    ['text for an OCTET STRING', { type: 'OCTET STRING' }, 'abcd'],
    ['too little BIT STRING data', { type: 'BIT STRING' }, { data: new Uint8Array(1), bitLength: 12 }],
  ])('encoding %s', (_name, schema, value) => {
    expect(() => codec(schema).encode(value)).toThrow();
  });
});

it('does not mistake inherited properties for fields', () => {
  const schema: SchemaNode = {
    type: 'SEQUENCE',
    fields: [
      { name: 'constructor', schema: { type: 'BOOLEAN' }, optional: true },
      { name: 'toString', schema: { type: 'BOOLEAN' }, optional: true },
    ],
  };
  expect(codec(schema).encodeToHex({})).toBe('00');
  expect(codec(schema).encodeToHex({ constructor: true })).toBe('a0');
});
