import { convertModuleToSchemaNodes, parseAsn1Module } from '../../src/index.js';

const fieldsOf = (body: string): string[] => {
  const node = convertModuleToSchemaNodes(
    parseAsn1Module(`M DEFINITIONS AUTOMATIC TAGS ::= BEGIN\nA ::= SEQUENCE {\n${body}\n}\nEND`),
  ).A;
  if (node.type !== 'SEQUENCE') throw new Error('expected a SEQUENCE');
  return node.fields.map(f => f.name);
};

describe('comments', () => {
  it.each([
    ['ends at the next --', 'x BOOLEAN, -- note -- y BOOLEAN'],
    ['ends at the end of the line', 'x BOOLEAN, -- note\ny BOOLEAN'],
    ['may contain single hyphens', 'x BOOLEAN, -- a-b - c\ny BOOLEAN'],
    ['starts directly after a name', 'x BOOLEAN,-- note\ny-- note --BOOLEAN'],
    ['can be a ruler of any length', 'x BOOLEAN,\n-----\n------\n-------\ny BOOLEAN'],
    ['can be a banner', 'x BOOLEAN,\n---- Part ----\n----- Part -----\n--- Part ---\ny BOOLEAN'],
  ])('%s', (_name, body) => {
    expect(fieldsOf(body)).toEqual(['x', 'y']);
  });
});

describe('extension markers', () => {
  const parse = (type: string) =>
    parseAsn1Module(`M DEFINITIONS AUTOMATIC TAGS ::= BEGIN\nA ::= ${type}\nEND`);

  it('rejects a third marker', () => {
    expect(() => parse('SEQUENCE { a NULL, ..., b NULL, ..., c NULL, ... }')).toThrow(
      'At most two extension markers',
    );
  });

  it('rejects CHOICE alternatives after the second marker', () => {
    expect(() => parse('CHOICE { a NULL, ..., b NULL, ..., c NULL }')).toThrow(
      'after its second extension marker',
    );
  });
});
