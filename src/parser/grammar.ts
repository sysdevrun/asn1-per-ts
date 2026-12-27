/**
 * PEG grammar for a subset of ASN.1 notation.
 * Compiled by peggy at runtime.
 */
export const ASN1_GRAMMAR = `
{
  // Helper to filter null entries from arrays
  function compact(arr) {
    return arr.filter(function(x) { return x != null; });
  }

  // Parse an integer that JavaScript has to hold exactly.
  function exactNumber(digits) {
    var value = parseInt(digits, 10);
    if (BigInt(digits) !== BigInt(value)) {
      error("Number " + digits + " is beyond 2^53 and would be rounded, which is not supported");
    }
    return value;
  }

  // Split components around "...". A second marker ends the extension additions
  // and what follows belongs to the root again (X.680, ExtensionEndMarker).
  function splitExtensions(items) {
    var root = [];
    var extensions = null;
    var markers = 0;
    items.forEach(function(item) {
      if (item === "...") {
        markers++;
        if (markers > 2) error("At most two extension markers are allowed");
        extensions = extensions || [];
      } else if (markers === 1) {
        extensions.push(item);
      } else {
        root.push(item);
      }
    });
    return { root: root, extensions: extensions };
  }

  // PER indexes root enumerations by number, not by position. Unnumbered items
  // take the lowest numbers the numbered ones leave free (X.680, EnumerationItem).
  function orderEnumRoot(items) {
    var used = items.map(function(item) { return item.number; });
    var next = 0;
    return items
      .map(function(item) {
        if (item.number !== null) return item;
        while (used.indexOf(next) !== -1) next++;
        return { name: item.name, number: next++ };
      })
      .sort(function(a, b) { return a.number - b.number; })
      .map(function(item) { return item.name; });
  }
}

Module
  = _ name:ModuleIdentifier _ "DEFINITIONS" _ tagMode:TagMode? _ "::=" _ "BEGIN" _
    assignments:AssignmentList _
    "END" _
    {
      return {
        name: name,
        tagMode: tagMode || undefined,
        assignments: assignments
      };
    }

ModuleIdentifier
  = id:TypeReference { return id; }
  / id:Identifier { return id; }

TagMode
  = mode:("AUTOMATIC" / "EXPLICIT" / "IMPLICIT") _ "TAGS" { return mode; }

AssignmentList
  = assignments:TypeAssignment* { return compact(assignments); }

TypeAssignment
  = _ name:TypeReference _ "::=" _ type:Type _
    {
      return { name: name, type: type };
    }

Type
  = ConstrainedType
  / BuiltinType
  / ReferencedType

ConstrainedType
  = base:BaseType _ constraint:Constraint
    {
      return {
        kind: "ConstrainedType",
        baseType: base,
        constraint: constraint
      };
    }

BaseType
  = BuiltinType
  / ReferencedType

BuiltinType
  = SequenceOfType
  / SequenceType
  / ChoiceType
  / EnumeratedType
  / BooleanType
  / NullType
  / IntegerType
  / BitStringType
  / OctetStringType
  / ObjectIdentifierType
  / CharStringType

BooleanType
  = "BOOLEAN" { return { kind: "BOOLEAN" }; }

NullType
  = "NULL" { return { kind: "NULL" }; }

IntegerType
  = "INTEGER" { return { kind: "INTEGER" }; }

BitStringType
  = "BIT" _ "STRING" { return { kind: "BIT STRING" }; }

OctetStringType
  = "OCTET" _ "STRING" { return { kind: "OCTET STRING" }; }

ObjectIdentifierType
  = "OBJECT" _ "IDENTIFIER" { return { kind: "OBJECT IDENTIFIER" }; }

CharStringType
  = type:("IA5String" / "VisibleString" / "UTF8String")
    {
      return { kind: "CharString", charStringType: type };
    }

EnumeratedType
  = "ENUMERATED" _ "{" _ rootValues:EnumRootValues _ extensionAndValues:ExtensionEnumValues? _ "}"
    {
      var result = { kind: "ENUMERATED", rootValues: orderEnumRoot(rootValues) };
      if (extensionAndValues) {
        result.extensionValues = extensionAndValues;
      }
      return result;
    }

EnumRootValues
  = head:EnumValue tail:(_ "," _ EnumValue)* { return [head].concat(tail.map(function(t) { return t[3]; })); }

ExtensionEnumValues
  = _ "," _ "..." extensionValues:(_ "," _ EnumValue)*
    { return extensionValues.map(function(t) { return t[3].name; }); }

EnumValue
  = name:Identifier _ "(" _ val:Number _ ")" { return { name: name, number: val }; }
  / name:Identifier { return { name: name, number: null }; }

SequenceType
  = "SEQUENCE" _ "{" _ fields:ComponentTypeList? _ "}"
    {
      var split = splitExtensions(fields || []);
      var result = { kind: "SEQUENCE", fields: split.root };
      if (split.extensions) {
        result.extensionFields = split.extensions;
      }
      return result;
    }

SequenceOfType
  = "SEQUENCE" _ sizeConstraint:SizeConstraint? _ "OF" _ itemType:Type
    {
      var result = { kind: "SEQUENCE OF", itemType: itemType };
      if (sizeConstraint) {
        result = {
          kind: "ConstrainedType",
          baseType: result,
          constraint: sizeConstraint
        };
      }
      return result;
    }

SizeConstraint
  = "(" _ "SIZE" _ "(" _ constraint:ConstraintSpec _ ")" _ ")"
    {
      constraint.constraintType = "size";
      return constraint;
    }
  / "SIZE" _ "(" _ constraint:ConstraintSpec _ ")"
    {
      constraint.constraintType = "size";
      return constraint;
    }

ChoiceType
  = "CHOICE" _ "{" _ alternatives:AlternativeTypeList _ "}"
    {
      // Unlike a SEQUENCE, a CHOICE has no root alternatives after the second marker.
      if (alternatives.indexOf("...") !== alternatives.lastIndexOf("...")
          && alternatives[alternatives.length - 1] !== "...") {
        error("A CHOICE cannot have alternatives after its second extension marker");
      }
      var split = splitExtensions(alternatives);
      var result = { kind: "CHOICE", alternatives: split.root };
      if (split.extensions) {
        result.extensionAlternatives = split.extensions;
      }
      return result;
    }

AlternativeTypeList
  = head:AlternativeTypeOrExtension tail:(_ "," _ AlternativeTypeOrExtension)*
    { return [head].concat(tail.map(function(t) { return t[3]; })); }

AlternativeTypeOrExtension
  = "..." { return "..."; }
  / NamedType

ComponentTypeList
  = head:ComponentTypeOrExtension tail:(_ "," _ ComponentTypeOrExtension)*
    { return [head].concat(tail.map(function(t) { return t[3]; })); }

ComponentTypeOrExtension
  = "..." { return "..."; }
  / ComponentType

ComponentType
  = name:Identifier _ type:Type _ "DEFAULT" _ defaultVal:DefaultValue
    {
      return { name: name, type: type, optional: false, defaultValue: defaultVal };
    }
  / name:Identifier _ type:Type _ "OPTIONAL"
    {
      return { name: name, type: type, optional: true };
    }
  / name:Identifier _ type:Type
    {
      return { name: name, type: type };
    }

DefaultValue
  = "TRUE" { return true; }
  / "FALSE" { return false; }
  / "NULL" { return null; }
  / n:Number { return n; }
  / s:QuotedString { return s; }
  / id:Identifier { return id; }

NamedType
  = name:Identifier _ type:Type
    {
      return { name: name, type: type };
    }

Constraint
  = "(" _ spec:ConstraintSpec _ ")"
    {
      spec.constraintType = spec.constraintType || "value";
      return spec;
    }

ConstraintSpec
  = "SIZE" _ "(" _ inner:ConstraintSpec _ ")" extMarker:(_ "," _ "...")?
    {
      inner.constraintType = "size";
      if (extMarker) { inner.extensible = true; }
      return inner;
    }
  / min:$LowerBound _ ".." _ max:$UpperBound extMarker:(_ "," _ "...")?
    {
      var result = {};
      // Between two bounds, one beyond 2^53 is left for the codec to refuse on use,
      // so that the other types of the module stay usable. It does not check a lone
      // lower bound, because those are fine when exact.
      if (min !== "MIN") result.min = max === "MAX" ? exactNumber(min) : parseInt(min, 10);
      if (max !== "MAX") result.max = parseInt(max, 10);
      if (extMarker) result.extensible = true;
      return result;
    }
  / val:$Digits extMarker:(_ "," _ "...")?
    {
      var value = parseInt(val, 10);
      var result = { min: value, max: value };
      if (extMarker) result.extensible = true;
      return result;
    }

LowerBound
  = "MIN"
  / Digits

UpperBound
  = "MAX"
  / Digits

ReferencedType
  = name:TypeReference !(_ "::=")
    {
      return { kind: "TypeReference", name: name };
    }

TypeReference
  = first:[A-Z] rest:IdentifierPart* { return first + rest.join(""); }

Identifier
  = first:[a-z] rest:IdentifierPart* { return first + rest.join(""); }

// Hyphens only join: "--" starts a comment, even directly after a name.
IdentifierPart
  = [A-Za-z0-9]
  / $("-" &[A-Za-z0-9])

Number
  = digits:$Digits { return exactNumber(digits); }

Digits
  = "-"? [0-9]+

QuotedString
  = '"' chars:[^"]* '"' { return chars.join(""); }

// Whitespace and comments
_
  = (WhiteSpace / Comment)*

WhiteSpace
  = [ \\t\\n\\r]+

// A comment ends at the next "--" or at the end of the line. Longer runs of
// hyphens are taken whole so that banners such as "---- Section ----" work.
Comment
  = "--" "-"* (!"--" [^\\n])* ("--" ("-" !"-")? / "\\n" / !.)
`;
