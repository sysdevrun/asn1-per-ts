import { convertModuleToSchemaNodes, createCodecs, parseAsn1Module } from '../../src/index.js';
import vectors from './uper-vectors.json';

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

describe('UPER encodings match other implementations', () => {
  it.each(vectors.map(v => [v.type, JSON.stringify(v.value), v] as const))(
    '%s = %s',
    (_type, _value, vector) => {
      const module = parseAsn1Module(
        `M DEFINITIONS AUTOMATIC TAGS ::= BEGIN\nA ::= ${vector.type}\nEND`,
      );
      const codec = createCodecs(convertModuleToSchemaNodes(module)).A;
      const value = revive(vector.value);

      expect(codec.encodeToHex(value)).toBe(vector.hex);
      expect(codec.decodeFromHex(vector.hex)).toEqual(value);
    },
  );
});
