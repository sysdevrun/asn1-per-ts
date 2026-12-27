import {
  convertModuleToSchemaNodes,
  createCodecs,
  parseAsn1Module,
  stripMetadata,
} from '../../src/index.js';

const schemasOf = (body: string, header = 'M DEFINITIONS AUTOMATIC TAGS') =>
  convertModuleToSchemaNodes(parseAsn1Module(`${header} ::= BEGIN\n${body}\nEND`));
const codecsOf = (body: string, header?: string) => createCodecs(schemasOf(body, header));

describe('CHOICE index follows the tags (X.691 §22.2)', () => {
  const body = `C ::= CHOICE {
    s IA5String (SIZE (1..4)),
    o OCTET STRING (SIZE (1)),
    i INTEGER (0..255),
    b BOOLEAN
  }`;

  // Expected bytes from asn1-test-material, ChoiceTagOrder.UniversalOrder. asn1c agrees.
  it.each(['M DEFINITIONS', 'M DEFINITIONS EXPLICIT TAGS', 'M DEFINITIONS IMPLICIT TAGS'])(
    'sorts alternatives with %s',
    header => {
      const { C } = codecsOf(body, header);
      expect(C.encodeToHex({ key: 'b', value: true })).toBe('20');
      expect(C.decodeFromHex('41c0')).toEqual({ key: 'i', value: 7 });
    },
  );

  it('keeps the written order with AUTOMATIC TAGS', () => {
    expect(codecsOf(body).C.encodeToHex({ key: 'b', value: true })).toBe('e0');
  });

  const names = (schema: unknown) =>
    (schema as { alternatives: { name: string }[] }).alternatives.map(a => a.name);

  it('sees through references and constraints', () => {
    const { C } = schemasOf(
      'C ::= CHOICE { t Text, n Num }\nText ::= UTF8String\nNum ::= INTEGER (0..7)',
      'M DEFINITIONS',
    );
    expect(names(C)).toEqual(['n', 't']);
  });

  it('places an untagged CHOICE by the smallest tag of its root (§22.3)', () => {
    const { C } = schemasOf(
      `C ::= CHOICE { o OCTET STRING, sub Sub, i INTEGER }
       Sub ::= CHOICE { v VisibleString, ..., b BOOLEAN }`,
      'M DEFINITIONS',
    );
    expect(names(C)).toEqual(['i', 'o', 'sub']);
  });

  it('leaves extension additions as written', () => {
    const { C } = schemasOf('C ::= CHOICE { n NULL, b BOOLEAN, ..., s IA5String, i INTEGER }', 'M DEFINITIONS');
    expect(names(C)).toEqual(['b', 'n']);
    expect(C).toMatchObject({ extensionAlternatives: [{ name: 's' }, { name: 'i' }] });
  });

  it('handles a recursive CHOICE', () => {
    const { T } = codecsOf('T ::= CHOICE { l SEQUENCE OF T, i INTEGER (0..7) }', 'M DEFINITIONS');
    const value = { key: 'l', value: [{ key: 'i', value: 5 }] };
    expect(T.encodeToHex(value)).toBe('80a8');
    expect(T.decodeFromHex('80a8')).toEqual(value);
  });
});

describe('a constraint on a reference narrows the referenced type', () => {
  it.each([
    ['INTEGER (0..100)', '(MIN..50)', { min: 0, max: 50 }],
    ['INTEGER (0..100)', '(50..MAX)', { min: 50, max: 100 }],
    ['INTEGER (0..100)', '(MIN..MAX)', { min: 0, max: 100 }],
    ['INTEGER (0..100)', '(10..20)', { min: 10, max: 20 }],
    ['INTEGER (0..100, ...)', '(2..MAX)', { min: 2, max: 100, extensible: undefined }],
    ['INTEGER (0..100)', '(2..MAX, ...)', { min: 2, max: 100, extensible: true }],
    ['IA5String (SIZE (1..10))', '(SIZE (2..MAX))', { minSize: 2, maxSize: 10 }],
    ['IA5String (SIZE (1..10))', '(SIZE (10..MAX))', { fixedSize: 10 }],
    ['OCTET STRING (SIZE (4))', '(SIZE (MIN..MAX))', { fixedSize: 4 }],
    ['SEQUENCE (SIZE (1..4)) OF BOOLEAN', '(SIZE (2..MAX))', { minSize: 2, maxSize: 4 }],
  ])('%s then %s', (base, constraint, expected) => {
    const { A } = schemasOf(`Base ::= ${base}\nA ::= Base ${constraint}`);
    expect(A).toMatchObject(expected);
  });

  it('refuses a constraint that leaves no value', () => {
    expect(() => schemasOf('Base ::= INTEGER (0..100)\nA ::= Base (200..MAX)')).toThrow(
      'Constraint (200..MAX) allows no value of its parent type (0..100)',
    );
  });

  it.each(['(MIN)', '(MAX)', '(MAX..5)', '(5..MIN)'])('refuses %s instead of dropping it', constraint => {
    expect(() => schemasOf(`A ::= INTEGER ${constraint}`)).toThrow();
  });
});

describe('numbers beyond 2^53 are refused, not rounded', () => {
  it('refuses a rounded lower bound when parsing', () => {
    expect(() => schemasOf('A ::= INTEGER (-9007199254740993..MAX)')).toThrow('beyond 2^53');
  });

  it('refuses a narrow range on use, and leaves other types usable', () => {
    const { B, C } = codecsOf(`B ::= INTEGER (9007199254740993..9007199254741007)
      C ::= INTEGER (0..18446744073709551615)
      D ::= BOOLEAN`);
    expect(() => B.decodeFromHex('00')).toThrow('beyond 2^53');
    expect(() => B.encodeToHex(5)).toThrow();
    expect(() => C.encodeToHex(5)).toThrow('beyond 2^53');
  });

  it('keeps a lone lower bound that is exact', () => {
    const { A } = codecsOf('A ::= INTEGER (-9223372036854775808..MAX)');
    expect(A.encodeToHex(0)).toBe('088000000000000000');
    expect(A.decodeFromHex('088000000000000000')).toBe(0);
  });

  it('refuses a DEFAULT or an enumeration number that would be rounded', () => {
    expect(() => schemasOf('A ::= SEQUENCE { a INTEGER DEFAULT 9007199254740993 }')).toThrow('beyond 2^53');
    expect(() => schemasOf('A ::= ENUMERATED { a(9007199254740993) }')).toThrow('beyond 2^53');
  });
});

describe('DEFAULT on an extension addition (X.691 §18.5)', () => {
  const { S } = codecsOf(
    'S ::= SEQUENCE { a INTEGER (0..7), ..., b INTEGER (0..255) DEFAULT 9, c BOOLEAN DEFAULT FALSE }',
  );

  it.each([
    [{ a: 1, b: 9, c: false }, '10'],
    [{ a: 1, b: 9, c: true }, '90280c00'],
  ])('%j is %s', (value, hex) => {
    expect(S.encodeToHex(value)).toBe(hex);
    expect(S.decodeFromHex(hex)).toEqual(value);
    expect(stripMetadata(S.decodeFromHexWithMetadata(hex))).toEqual(value);
  });

  it('still decodes a default that was sent', () => {
    expect(S.decodeFromHex('903808480800')).toEqual({ a: 1, b: 9, c: false });
  });

  it('fills in additions the sender did not know', () => {
    const { Old } = codecsOf('Old ::= SEQUENCE { a INTEGER (0..7), ..., b INTEGER (0..255) DEFAULT 9 }');
    expect(S.decodeFromHex(Old.encodeToHex({ a: 1, b: 10 }))).toEqual({ a: 1, b: 10, c: false });
  });

  it('marks the filled in value in the metadata', () => {
    const { value } = S.decodeFromHexWithMetadata('10') as { value: Record<string, { value: unknown; meta: object }> };
    expect(value.b.value).toBe(9);
    expect(value.b.meta).toMatchObject({ present: false, isDefault: true, isExtension: true, bitLength: 0 });
  });
});

describe('encodings that cannot exist are refused', () => {
  const c = codecsOf(`Any ::= INTEGER
    Natural ::= INTEGER (0..MAX)
    Ext ::= SEQUENCE { a BOOLEAN, ..., b NULL OPTIONAL, c BOOLEAN OPTIONAL }
    PickExt ::= CHOICE { a BOOLEAN, ..., b NULL }
    U ::= UTF8String`);

  it.each([
    ['Any', '00', 'at least one octet'],
    ['Natural', '00', 'at least one octet'],
    ['Ext', 'c0c000', 'at least one octet'],
    ['PickExt', '8000', 'at least one octet'],
    ['U', '02c328', 'not valid UTF-8'],
    ['U', '01ff', 'not valid UTF-8'],
    ['U', '01c3', 'not valid UTF-8'],
    ['U', '02c080', 'not valid UTF-8'],
    ['U', '03eda080', 'not valid UTF-8'],
    ['U', '04f4908080', 'not valid UTF-8'],
  ])('%s %s', (type, hex, message) => {
    expect(() => c[type].decodeFromHex(hex)).toThrow(message);
    expect(() => c[type].decodeFromHexWithMetadata(hex)).toThrow(message);
  });

  it('refuses to encode an unpaired surrogate', () => {
    expect(() => c.U.encodeToHex('a\uD800')).toThrow('unpaired surrogate');
    expect(c.U.decodeFromHex(c.U.encodeToHex('\u{1F600}'))).toBe('\u{1F600}');
  });

  it('keeps a leading U+FEFF', () => {
    expect(c.U.encodeToHex('\uFEFFa')).toBe('04efbbbf61');
    expect(c.U.decodeFromHex('04efbbbf61')).toBe('\uFEFFa');
  });
});
