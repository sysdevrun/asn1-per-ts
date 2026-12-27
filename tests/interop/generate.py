#!/usr/bin/env python3
"""Generate uper-vectors.json from two independent UPER implementations.

    pip install asn1tools pycrate
    python3 tests/interop/generate.py

Both must agree on the encoding. Where one is known to be wrong, the case names
the tool to trust and says why.

Values use this library's shapes: a CHOICE is {"key", "value"}, an OCTET STRING
is {"hex"} and a BIT STRING is {"hex", "bitLength"}.
"""
import contextlib
import importlib.util
import io
import json
import pathlib
import tempfile

import asn1tools
from pycrate_asn1c.asnproc import GLOBAL, PycrateGenerator, compile_text, generate_modules

SIZE_EXT = 'asn1tools does not support values outside an extensible string SIZE'
SEMI = 'asn1tools ignores the lower bound of a semi-constrained INTEGER'
OPEN_END = 'asn1tools does not support an extensible constraint without an upper bound'
MIN = 'asn1tools treats SIZE (MIN..n) as unconstrained'
EMPTY = 'asn1tools drops the octet that stands for an empty encoding; X.691 §10.1.3 requires it'
ADDITIONS = 'pycrate encodes more than 64 additions as a number; X.691 §10.9.3.4 makes it a length'
PARENT = 'asn1tools does not take MIN and MAX from the parent type'
MANY = ', '.join('e%d BOOLEAN' % i for i in range(65))
MARKER = 'pycrate treats components after the second "..." as additions; X.680 makes them root'

# (type notation, value[, tool to trust, reason])
CASES = [
    ('VisibleString', 'ab ~'),
    ('VisibleString (SIZE (3))', 'abc'),
    ('VisibleString (SIZE (1..5))', 'Az'),
    ('VisibleString (SIZE (1..2, ...))', 'a'),
    ('VisibleString (SIZE (1..2, ...))', 'abc', 'pycrate', SIZE_EXT),
    ('IA5String', 'abc'),
    ('IA5String (SIZE (3))', 'abc'),
    ('IA5String (SIZE (1..2, ...))', 'abc', 'pycrate', SIZE_EXT),
    ('UTF8String', 'é'),
    ('UTF8String (SIZE (3))', 'abc'),
    ('UTF8String (SIZE (2))', 'éé'),
    ('UTF8String (SIZE (1..5))', 'éé'),
    ('UTF8String (SIZE (1..5, ...))', 'abc'),
    ('UTF8String (SIZE (1..2, ...))', 'abc'),
    ('ENUMERATED { c(5), a(1), b(3) }', 'c'),
    ('ENUMERATED { c(5), a(1), b(3) }', 'a'),
    ('ENUMERATED { a, b(0), c }', 'a'),
    ('ENUMERATED { a, b(0), c }', 'b'),
    ('ENUMERATED { a, b(0), c }', 'c'),
    ('ENUMERATED { b(1), a(0), ..., c(2) }', 'b'),
    ('ENUMERATED { b(1), a(0), ..., c(2) }', 'c'),
    ('SEQUENCE { x BOOLEAN, ..., e BOOLEAN, ..., z BOOLEAN }', {'x': True, 'z': True}, 'asn1tools', MARKER),
    ('SEQUENCE { x BOOLEAN, ..., e BOOLEAN, ..., z BOOLEAN }', {'x': True, 'e': True, 'z': False}, 'asn1tools', MARKER),
    ('SEQUENCE { x BOOLEAN, ..., ..., z BOOLEAN OPTIONAL }', {'x': True}, 'asn1tools', MARKER),
    ('SEQUENCE { x BOOLEAN, ..., e INTEGER (0..9), f BOOLEAN }', {'x': True, 'e': 3, 'f': True}),
    ('CHOICE { a BOOLEAN, ..., b INTEGER (0..9), ... }', {'key': 'b', 'value': 3}),
    ('SEQUENCE { x BOOLEAN, -- note -- y BOOLEAN,\n z BOOLEAN -- end\n }', {'x': True, 'y': True, 'z': False}),
    ('SEQUENCE { a BOOLEAN OPTIONAL, b INTEGER (0..7) DEFAULT 3, c BOOLEAN }', {'b': 4, 'c': True}),
    ('SEQUENCE { v INTEGER (0..9), k SEQUENCE OF A }', {'v': 1, 'k': [{'v': 2, 'k': []}]}),
    ('SEQUENCE (SIZE (0..1, ...)) OF BOOLEAN', [True, False]),
    ('INTEGER', -129),
    ('INTEGER (-5..5)', -2),
    ('INTEGER (5..MAX)', 300, 'pycrate', SEMI),
    ('INTEGER (0..10, ...)', 300),
    ('INTEGER (0..4294967295)', 4294967295),
    ('INTEGER (0..4294967296)', 4294967296),
    ('INTEGER (0..4398046511103)', 1234567890123),
    ('INTEGER (-9007199254740991..9007199254740991)', 9007199254740990),
    ('INTEGER (-9007199254740991..9007199254740991)', -1),
    ('INTEGER', -5000000000),
    ('INTEGER', -2147483649),
    ('INTEGER (MIN..5, ...)', 3, 'pycrate', OPEN_END),
    ('INTEGER (MIN..5, ...)', 9, 'pycrate', OPEN_END),
    ('INTEGER (-1..MAX, ...)', 7, 'pycrate', OPEN_END),
    ('INTEGER (-1..MAX, ...)', -100, 'pycrate', OPEN_END),
    ('INTEGER (MIN..MAX, ...)', 5, 'pycrate', OPEN_END),
    ('OCTET STRING (SIZE (MIN..MAX, ...))', {'hex': '01'}, 'pycrate', OPEN_END),
    ('IA5String (SIZE (MIN..MAX, ...))', 'a'),
    ('OBJECT IDENTIFIER', '1.2.840.113549'),
    ('OCTET STRING (SIZE (1..MAX, ...))', {'hex': '0102'}, 'pycrate', OPEN_END),
    ('OCTET STRING (SIZE (2..MAX, ...))', {'hex': '01'}),
    ('OCTET STRING (SIZE (MIN..5))', {'hex': '0102'}, 'pycrate', MIN),
    ('OCTET STRING (SIZE (0..65535))', {'hex': '0102'}),
    ('OCTET STRING (SIZE (1..65536))', {'hex': '0102'}),
    ('IA5String (SIZE (1..MAX, ...))', 'ab'),
    ('SEQUENCE (SIZE (1..MAX, ...)) OF BOOLEAN', [True], 'pycrate', OPEN_END),
    ('BIT STRING (SIZE (1..MAX, ...))', {'hex': 'a0', 'bitLength': 3}, 'pycrate', OPEN_END),
    ('NULL', None, 'pycrate', EMPTY),
    ('INTEGER (5)', 5, 'pycrate', EMPTY),
    ('SEQUENCE {}', {}, 'pycrate', EMPTY),
    ('SEQUENCE { x BOOLEAN, ..., n NULL }', {'x': True, 'n': None}, 'pycrate', EMPTY),
    ('CHOICE { x BOOLEAN, ..., n NULL }', {'key': 'n', 'value': None}, 'pycrate', EMPTY),
    ('SEQUENCE { ..., %s }' % MANY, {'e0': True}, 'asn1tools', ADDITIONS),
    ('OCTET STRING (SIZE (1..2, ...))', {'hex': '010203'}),
    ('BIT STRING', {'hex': 'f8', 'bitLength': 5}),
    ('B (MIN..50)\nB ::= INTEGER (0..100)', 0, 'pycrate', PARENT),
    ('B (50..MAX)\nB ::= INTEGER (0..100)', 100, 'pycrate', PARENT),
    ('B (MIN..MAX)\nB ::= INTEGER (0..100)', 7, 'pycrate', PARENT),
    ('B (2..MAX)\nB ::= INTEGER (0..100, ...)', 7, 'pycrate', PARENT),
    ('B (SIZE (2..MAX))\nB ::= IA5String (SIZE (1..10))', 'ab', 'pycrate', PARENT),
    ('B (SIZE (2..MAX))\nB ::= SEQUENCE (SIZE (1..4)) OF BOOLEAN', [True, True], 'pycrate', PARENT),
    ('SEQUENCE { a INTEGER (0..7), ..., b INTEGER (0..255) DEFAULT 9 }', {'a': 1, 'b': 10}),
    ('BIT STRING (SIZE (5))', {'hex': 'f8', 'bitLength': 5}),
]


def module(notation):
    return 'M DEFINITIONS AUTOMATIC TAGS ::= BEGIN\nA ::= %s\nEND' % notation


def convert(value, tool):
    if value is None and tool == 'pycrate':
        return 0
    if isinstance(value, dict) and 'hex' in value:
        data = bytes.fromhex(value['hex'])
        if 'bitLength' not in value:
            return data
        bits = value['bitLength']
        if tool == 'pycrate':
            return (int.from_bytes(data, 'big') >> (len(data) * 8 - bits), bits)
        return (data, bits)
    if isinstance(value, dict) and 'key' in value:
        return (value['key'], convert(value['value'], tool))
    if isinstance(value, dict):
        return {k: convert(v, tool) for k, v in value.items()}
    if isinstance(value, list):
        return [convert(v, tool) for v in value]
    return value


def by_asn1tools(notation, value):
    return asn1tools.compile_string(module(notation), 'uper').encode('A', convert(value, 'asn1tools')).hex()


def by_pycrate(notation, value):
    with contextlib.redirect_stdout(io.StringIO()):
        GLOBAL.clear()
        compile_text(module(notation))
        path = tempfile.mktemp(suffix='.py')
        generate_modules(PycrateGenerator, path)
        spec = importlib.util.spec_from_file_location('generated', path)
        generated = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(generated)
    value = convert(value, 'pycrate')
    if notation == 'OBJECT IDENTIFIER':
        value = tuple(int(arc) for arc in value.split('.'))
    generated.M.A.set_val(value)
    return generated.M.A.to_uper().hex()


vectors = []
for notation, value, *trusted in CASES:
    results = {}
    for tool, encode in (('asn1tools', by_asn1tools), ('pycrate', by_pycrate)):
        try:
            results[tool] = encode(notation, value)
        except Exception as error:
            results[tool] = 'error: %s' % error
    vector = {'type': notation, 'value': value}
    if trusted:
        vector['hex'] = results[trusted[0]]
        vector['note'] = trusted[1]
    elif results['asn1tools'] == results['pycrate']:
        vector['hex'] = results['pycrate']
    else:
        raise SystemExit('Tools disagree on %s %r: %s' % (notation, value, results))
    if vector['hex'].startswith('error'):
        raise SystemExit('No encoding for %s %r: %s' % (notation, value, results))
    vectors.append(vector)

out = pathlib.Path(__file__).with_name('uper-vectors.json')
out.write_text(json.dumps(vectors, indent=2, ensure_ascii=False) + '\n')
print('Wrote %d vectors to %s' % (len(vectors), out))
