#!/usr/bin/env python3
"""Record the UPER assertions of asn1tools' own test suite as asn1tools-vectors.json.

    pip install asn1tools
    pip download --no-deps --no-binary :all: asn1tools && tar xzf asn1tools-*.tar.gz
    python3 tests/interop/record_asn1tools.py asn1tools-*/

Runs their tests with the assertion hooked. The compiled types are converted to
SchemaNodes, so the codecs are tested even on notation the parser rejects. Parts of
a type that a value does not use become NULL, which leaves the encoding unchanged
and keeps the file small.

asn1tools is MIT licensed, Copyright (c) 2017-2019 Erik Moqvist.
"""
import collections
import importlib
import json
import os
import pathlib
import sys
import unittest

OUT = pathlib.Path(__file__).resolve().with_name('asn1tools-vectors.json')
os.chdir(sys.argv[1])
sys.path.insert(0, os.getcwd())

import asn1tools  # noqa: E402
import tests.utils  # noqa: E402
from asn1tools.codecs import compiler, uper  # noqa: E402

MAX_OCTETS = 1000  # leaves out fragmented lengths, which are not supported
STRINGS = {'IA5String': 128, 'VisibleString': 95, 'NumericString': None, 'PrintableString': None}
# It encodes the value and does not fill it in when decoding; X.691 §18.5 omits it.
ADDITION_DEFAULT = 'extension addition with its DEFAULT value, which asn1tools encodes'


class Unsupported(Exception):
    pass


def kind(t):
    return type(t).__name__


def is_number(bound):
    return isinstance(bound, int)


def with_size(t, node):
    if is_number(t.minimum) and t.minimum == t.maximum:
        node['fixedSize'] = t.minimum
    else:
        if is_number(t.minimum):
            node['minSize'] = t.minimum
        if is_number(t.maximum):
            node['maxSize'] = t.maximum
    if t.has_extension_marker:
        node['extensible'] = True
    return node


def unwrap(t):
    return unwrap(t._inner) if isinstance(t, compiler.Recursive) else t


def group_name(index):
    return '$group%d' % index


def additions(t):
    """Extension additions as (name, type). A [[ ]] group is encoded as a SEQUENCE."""
    for i, member in enumerate(t.additions or []):
        yield (group_name(i) if kind(member) == 'AdditionGroup' else member.name), member


def convert(t, value):
    """Return the value in this library's shape."""
    t = unwrap(t)
    name = kind(t)
    if name == 'BitString':
        return {'hex': bytes(value[0]).hex(), 'bitLength': value[1]}
    if name == 'OctetString':
        return {'hex': bytes(value).hex()}
    if name == 'Integer' and abs(value) >= 2 ** 53:
        raise Unsupported('INTEGER beyond 2^53')
    if name == 'Enumerated':
        return str(value)
    if name in ('SequenceOf', 'SetOf'):
        return [convert(t.element_type, item) for item in value]
    if name == 'Choice':
        return {'key': value[0], 'value': convert(alternatives(t)[value[0]], value[1])}
    if name in ('Sequence', 'Set', 'AdditionGroup'):
        out = {m.name: convert(m, value[m.name]) for m in t.root_members if m.name in value}
        for key, member in additions(t):
            if member.default is not None and value.get(key, member.default) == member.default:
                raise Unsupported(ADDITION_DEFAULT)
            if kind(member) == 'AdditionGroup':
                group = convert(member, value)
                if group:
                    out[key] = group
            elif key in value:
                out[key] = convert(member, value[key])
        return out
    return value


def alternatives(t):
    members = list(t.root_index_to_member.values()) + list((t.additions_index_to_member or {}).values())
    return {m.name: m for m in members}


def schema(t, values):
    """Return the SchemaNode for t, keeping only what the given values use."""
    if not values:
        return {'type': 'NULL'}
    t = unwrap(t)
    name = kind(t)
    if name in ('Boolean', 'Null', 'UTF8String', 'ObjectIdentifier'):
        return {'type': {'Boolean': 'BOOLEAN', 'Null': 'NULL', 'ObjectIdentifier': 'OBJECT IDENTIFIER'}.get(name, name)}
    if name == 'Integer':
        node = {'type': 'INTEGER'}
        if t.minimum is not None:
            if max(abs(t.minimum), abs(t.maximum)) >= 2 ** 53:
                raise Unsupported('INTEGER beyond 2^53')
            node.update(min=t.minimum, max=t.maximum)
        if t.has_extension_marker:
            node['extensible'] = True
        return node
    if name in STRINGS:
        node = with_size(t, {'type': 'IA5String' if name == 'IA5String' else 'VisibleString'})
        characters = sorted(chr(c) for c in t.permitted_alphabet.encode_map)
        if len(characters) != STRINGS[name]:
            node['alphabet'] = ''.join(characters)
        return node
    if name == 'BitString':
        return with_size(t, {'type': 'BIT STRING'})
    if name == 'OctetString':
        return with_size(t, {'type': 'OCTET STRING'})
    if name == 'Enumerated':
        ordered = lambda items: [str(items[i]) for i in sorted(items)]
        node = {'type': 'ENUMERATED', 'values': ordered(t.root_index_to_data)}
        if t.additions_index_to_data is not None:
            node['extensionValues'] = ordered(t.additions_index_to_data)
        return node
    if name in ('SequenceOf', 'SetOf'):
        items = [item for value in values for item in value]
        return with_size(t, {'type': 'SEQUENCE OF', 'item': schema(t.element_type, items)})
    if name == 'Choice':
        def nodes(members):
            return [
                {'name': m.name, 'schema': schema(m, [v['value'] for v in values if v['key'] == m.name])}
                for _, m in sorted(members.items())
            ]
        node = {'type': 'CHOICE', 'alternatives': nodes(t.root_index_to_member)}
        if t.additions_index_to_member is not None:
            node['extensionAlternatives'] = nodes(t.additions_index_to_member)
        return node
    if name in ('Sequence', 'Set', 'AdditionGroup'):
        def field(key, member):
            used = [v[key] for v in values if key in v]
            node = {'name': key}
            if member.default is not None:
                node['defaultValue'] = convert(member, member.default)
                used.append(node['defaultValue'])
            elif member.optional:
                node['optional'] = True
            node['schema'] = schema(member, used)
            return node
        node = {'type': 'SEQUENCE', 'fields': [field(m.name, m) for m in t.root_members]}
        if t.additions is not None:
            node['extensionFields'] = [field(key, m) for key, m in additions(t)]
        return node
    raise Unsupported(name)


vectors, skipped = [], collections.Counter()
check = tests.utils.Asn1ToolsBaseTest.assert_encode_decode


def record(self, specification, type_name, decoded, encoded):
    check(self, specification, type_name, decoded, encoded)
    compiled = specification.types[type_name]
    t = compiled._type if hasattr(compiled, '_type') else compiled.type
    if not isinstance(compiled, uper.CompiledType) and 'uper' not in type(compiled).__module__:
        return
    if len(encoded) > MAX_OCTETS:
        skipped['longer than %d octets' % MAX_OCTETS] += 1
        return
    try:
        value = convert(t, decoded)
        node = schema(t, [value])
    except Unsupported as error:
        skipped[str(error)] += 1
        return
    vectors.append({
        'name': '%s %s' % (self._testMethodName, type_name),
        'schema': node,
        'value': value,
        # asn1tools drops the octet that stands for an empty encoding (X.691 §10.1.3).
        'hex': bytes(encoded).hex() or '00',
    })


tests.utils.Asn1ToolsBaseTest.assert_encode_decode = record
result = unittest.TestResult()
unittest.defaultTestLoader.loadTestsFromModule(importlib.import_module('tests.test_uper')).run(result)
if not result.wasSuccessful():
    raise SystemExit('asn1tools tests failed: %s' % (result.errors + result.failures))

lines = ',\n'.join(json.dumps(v, ensure_ascii=False, separators=(',', ':')) for v in vectors)
OUT.write_text('[\n%s\n]\n' % lines)
print('Wrote %d vectors to %s' % (len(vectors), OUT))
print('Skipped: %s' % dict(skipped))
