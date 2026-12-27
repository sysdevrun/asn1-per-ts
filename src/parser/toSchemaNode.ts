import type { SchemaNode } from '../schema/SchemaBuilder.js';
import type {
  AsnModule,
  AsnType,
  AsnAlternative,
  AsnField,
  AsnConstraint,
  AsnConstrainedType,
} from './types.js';

/**
 * Convert all type assignments in an ASN.1 module to a map of SchemaNode definitions.
 *
 * Type references are resolved within the module. Each top-level type assignment
 * becomes an entry in the returned record.
 *
 * @param module - Parsed ASN.1 module AST
 * @returns Map of type name to SchemaNode
 */
export function convertModuleToSchemaNodes(
  module: AsnModule,
): Record<string, SchemaNode> {
  const typeMap = new Map<string, AsnType>();
  // Automatic tags number the alternatives of a CHOICE as they are written.
  const context: Context = { typeMap, sortChoices: module.tagMode !== 'AUTOMATIC' };

  // First pass: collect all type assignments
  for (const assignment of module.assignments) {
    typeMap.set(assignment.name, assignment.type);
  }

  // Track which named types are currently being resolved (cycle detection)
  const resolving = new Set<string>();

  // Second pass: convert each assignment to SchemaNode
  const result: Record<string, SchemaNode> = {};
  for (const assignment of module.assignments) {
    result[assignment.name] = convertType(assignment.type, context, resolving, assignment.name);
  }
  return result;
}

interface Context {
  /** Every type of the module, by name. */
  typeMap: Map<string, AsnType>;
  /** Whether CHOICE alternatives have to be put in the order of their tags. */
  sortChoices: boolean;
}

/** Universal class tag numbers (X.680, table 1). */
const UNIVERSAL_TAGS = {
  'BOOLEAN': 1,
  'INTEGER': 2,
  'BIT STRING': 3,
  'OCTET STRING': 4,
  'NULL': 5,
  'OBJECT IDENTIFIER': 6,
  'ENUMERATED': 10,
  'UTF8String': 12,
  'SEQUENCE': 16,
  'SEQUENCE OF': 16,
  'IA5String': 22,
  'VisibleString': 26,
} as const;

/**
 * The tag that decides the place of a type among the alternatives of a CHOICE.
 * A CHOICE has no tag of its own and counts as the smallest one in its root
 * (X.691 §22.3). The parser has no explicit tags, so all tags are universal.
 */
function sortingTag(type: AsnType, typeMap: Map<string, AsnType>, seen: AsnType[] = []): number {
  switch (type.kind) {
    case 'CharString':
      return UNIVERSAL_TAGS[type.charStringType];
    case 'ConstrainedType':
      return sortingTag(type.baseType, typeMap, seen);
    case 'TypeReference': {
      const target = typeMap.get(type.name);
      if (!target) throw new Error(`Unresolved type reference: ${type.name}`);
      return sortingTag(target, typeMap, seen);
    }
    case 'CHOICE':
      // A CHOICE directly inside itself adds no tag.
      if (seen.includes(type)) return Infinity;
      return Math.min(
        ...type.alternatives.map(a => sortingTag(a.type, typeMap, [...seen, type])),
      );
    default:
      return UNIVERSAL_TAGS[type.kind];
  }
}

/**
 * Root alternatives in the order PER indexes them (X.691 §22.2). Additions stay
 * as written: X.680 requires their tags to be in ascending order already.
 */
function orderAlternatives(
  alternatives: AsnAlternative[],
  { typeMap, sortChoices }: Context,
): AsnAlternative[] {
  if (!sortChoices) return alternatives;
  return alternatives
    .map(alternative => ({ alternative, tag: sortingTag(alternative.type, typeMap) }))
    .sort((a, b) => (a.tag === b.tag ? 0 : a.tag - b.tag))
    .map(({ alternative }) => alternative);
}

function convertType(
  type: AsnType,
  context: Context,
  resolving: Set<string>,
  currentTypeName?: string,
): SchemaNode {
  switch (type.kind) {
    case 'BOOLEAN':
      return { type: 'BOOLEAN' };

    case 'NULL':
      return { type: 'NULL' };

    case 'INTEGER':
      return { type: 'INTEGER' };

    case 'BIT STRING':
      return { type: 'BIT STRING' };

    case 'OCTET STRING':
      return { type: 'OCTET STRING' };

    case 'CharString':
      return { type: type.charStringType };

    case 'OBJECT IDENTIFIER':
      return { type: 'OBJECT IDENTIFIER' };

    case 'ENUMERATED': {
      const node: SchemaNode = {
        type: 'ENUMERATED',
        values: type.rootValues,
      };
      if (type.extensionValues !== undefined) {
        (node as { extensionValues?: string[] }).extensionValues = type.extensionValues;
      }
      return node;
    }

    case 'SEQUENCE': {
      // If we're resolving a named type, mark it as in-progress before processing fields
      if (currentTypeName) {
        resolving.add(currentTypeName);
      }
      const fields = convertFields(type.fields, context, resolving);
      const node: SchemaNode & { extensionFields?: unknown[] } = {
        type: 'SEQUENCE',
        fields,
      };
      if (type.extensionFields !== undefined) {
        node.extensionFields = convertFields(type.extensionFields, context, resolving);
      }
      if (currentTypeName) {
        resolving.delete(currentTypeName);
      }
      return node as SchemaNode;
    }

    case 'SEQUENCE OF':
      return {
        type: 'SEQUENCE OF',
        item: convertType(type.itemType, context, resolving),
      };

    case 'CHOICE': {
      if (currentTypeName) {
        resolving.add(currentTypeName);
      }
      const alternatives = orderAlternatives(type.alternatives, context).map(a => ({
        name: a.name,
        schema: convertType(a.type, context, resolving),
      }));
      const node: SchemaNode & { extensionAlternatives?: unknown[] } = {
        type: 'CHOICE',
        alternatives,
      };
      if (type.extensionAlternatives !== undefined) {
        node.extensionAlternatives = type.extensionAlternatives.map(a => ({
          name: a.name,
          schema: convertType(a.type, context, resolving),
        }));
      }
      if (currentTypeName) {
        resolving.delete(currentTypeName);
      }
      return node as SchemaNode;
    }

    case 'TypeReference': {
      // If this type is currently being resolved, emit a $ref to break the cycle
      if (resolving.has(type.name)) {
        return { type: '$ref', ref: type.name };
      }
      const resolved = context.typeMap.get(type.name);
      if (!resolved) {
        throw new Error(`Unresolved type reference: ${type.name}`);
      }
      return convertType(resolved, context, resolving, type.name);
    }

    case 'ConstrainedType':
      return applyConstraint(type, context, resolving);

    default:
      throw new Error(`Unsupported ASN.1 type: ${(type as { kind: string }).kind}`);
  }
}

function applyConstraint(
  constrained: AsnConstrainedType,
  context: Context,
  resolving: Set<string>,
): SchemaNode {
  const base = convertType(constrained.baseType, context, resolving);
  const constraint = constrained.constraint;

  if (constraint.constraintType === 'value') {
    return applyValueConstraint(base, constraint);
  } else {
    return applySizeConstraint(base, constraint);
  }
}

/**
 * The range a constraint leaves of its parent type. MIN and MAX are absent
 * bounds and stand for those of the parent, and a subtype never has more values
 * than its parent, so this is the intersection of the two.
 *
 * The parent's extension marker does not carry over (X.680, serial constraints):
 * only a marker in the constraint itself makes the result extensible.
 */
function narrow(
  parent: { min?: number; max?: number },
  constraint: AsnConstraint,
): { min?: number; max?: number } {
  const min = Math.max(parent.min ?? -Infinity, constraint.min ?? -Infinity);
  const max = Math.min(parent.max ?? Infinity, constraint.max ?? Infinity);
  if (min > max) {
    const show = (range: { min?: number; max?: number }) =>
      `(${range.min ?? 'MIN'}..${range.max ?? 'MAX'})`;
    throw new Error(`Constraint ${show(constraint)} allows no value of its parent type ${show(parent)}`);
  }
  return {
    min: min === -Infinity ? undefined : min,
    max: max === Infinity ? undefined : max,
  };
}

function applyValueConstraint(base: SchemaNode, constraint: AsnConstraint): SchemaNode {
  if (base.type === 'INTEGER') {
    return { type: 'INTEGER', ...narrow(base, constraint), extensible: constraint.extensible };
  }
  // For other types, value constraints are not well-defined in our model
  return base;
}

function applySizeConstraint(base: SchemaNode, constraint: AsnConstraint): SchemaNode {
  switch (base.type) {
    case 'BIT STRING':
    case 'OCTET STRING':
    case 'IA5String':
    case 'VisibleString':
    case 'UTF8String':
    case 'SEQUENCE OF': {
      const { fixedSize, minSize, maxSize, ...unsized } = base;
      const { min, max } = narrow(
        { min: fixedSize ?? minSize, max: fixedSize ?? maxSize },
        constraint,
      );
      return {
        ...unsized,
        ...(min !== undefined && min === max
          ? { fixedSize: min }
          : { minSize: min, maxSize: max }),
        extensible: constraint.extensible,
      };
    }

    default:
      return base;
  }
}

function convertFields(
  fields: AsnField[],
  context: Context,
  resolving: Set<string>,
): Array<{ name: string; schema: SchemaNode; optional?: boolean; defaultValue?: unknown }> {
  const result: Array<{ name: string; schema: SchemaNode; optional?: boolean; defaultValue?: unknown }> = [];

  for (const field of fields) {
    const schema = convertType(field.type, context, resolving);
    const entry: { name: string; schema: SchemaNode; optional?: boolean; defaultValue?: unknown } = {
      name: field.name,
      schema,
    };
    if (field.optional) {
      entry.optional = true;
    }
    if (field.defaultValue !== undefined) {
      entry.defaultValue = field.defaultValue;
    }
    result.push(entry);
  }

  return result;
}
