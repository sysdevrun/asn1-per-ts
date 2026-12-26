#!/usr/bin/env python3
"""Generate random types and values, encoded by pycrate, as fuzz-vectors.json.

    pip install pycrate
    python3 tests/interop/fuzz.py [seed] [types]
    npx jest tests/interop

The output is not committed; uper.test.ts uses it when it is there.
"""
import contextlib
import importlib.util
import io
import json
import pathlib
import random
import sys
import tempfile

from pycrate_asn1c.asnproc import PycrateGenerator, compile_text, generate_modules
from pycrate_asn1rt.codecs import ASN1CodecPER

SEED = int(sys.argv[1]) if len(sys.argv) > 1 else random.randrange(10 ** 6)
TYPES = int(sys.argv[2]) if len(sys.argv) > 2 else 500
VALUES_PER_TYPE = 5
OUT = pathlib.Path(__file__).with_name('fuzz-vectors.json')

ALPHABETS = {
    'IA5String': ''.join(map(chr, range(127))),
    'VisibleString': ''.join(map(chr, range(32, 127))),
    'UTF8String': ''.join(map(chr, range(32, 127))) + 'éü€😀',
}


class Generator:
    """Each method returns the notation and a function producing (pycrate value, JSON value).

    pycrate misreads components after a second "...". They belong to the root, so
    with `for_pycrate` they are written before the first one instead, which has the
    same encoding. The random choices do not depend on the flag.
    """

    def __init__(self, seed, for_pycrate):
        self.r = random.Random(seed)
        self.for_pycrate = for_pycrate

    def chance(self, p):
        return self.r.random() < p

    def number(self, bits):
        return self.r.getrandbits(self.r.randint(1, bits))

    def size(self, largest=16):
        """Return a SIZE constraint and a function producing a valid length."""
        form = self.r.randrange(8)
        if form < 2:
            return '', lambda: self.r.randint(0, largest)
        extensible = self.chance(.3)
        low = self.r.randint(0, 4)
        high = low + self.r.randint(1, 9)
        if form == 2:
            text, high = str(low), low
        elif form == 3:
            text, high = '%d..MAX' % low, largest
        elif form == 4:
            high = self.r.choice([200, 255, 256, 65535, 65536, 70000])
            text = '%d..%d' % (low, high)
        else:
            text = '%d..%d' % (low, high)

        def length():
            if extensible and self.chance(.4):
                return self.r.randint(0, largest + 4)
            return self.r.randint(low, max(low, min(high, largest)))
        return ' (SIZE (%s%s))' % (text, ', ...' if extensible else ''), length

    def any_type(self, depth=0):
        simple = [self.boolean, self.null, self.integer, self.integer, self.integer, self.enumerated,
                  self.bit_string, self.octet_string, self.string, self.string, self.string, self.oid]
        nested = [self.sequence] * 3 + [self.choice] * 2 + [self.sequence_of] * 2
        return self.r.choice(simple + (nested if depth < 3 else []))(depth)

    def boolean(self, _depth):
        def value():
            v = self.chance(.5)
            return v, v
        return 'BOOLEAN', value

    def null(self, _depth):
        return 'NULL', lambda: (0, None)

    def integer(self, _depth):
        low = self.r.choice([0, 0, 1, -5, -1000, self.r.randint(-10 ** 6, 10 ** 6)])
        high = low + self.r.choice([0, 1, 2, 7, 8, 255, 256, self.r.randint(1, 2 ** 32 - 1), self.r.randint(1, 2 ** 52)])
        text, inside = self.r.choice([
            ('', lambda: self.r.choice([1, -1]) * self.number(50)),
            ('%d..MAX' % low, lambda: low + self.number(45)),
            ('MIN..%d' % low, lambda: low - self.number(45)),
            ('%d..%d' % (low, high), lambda: self.r.randint(low, high)),
            ('%d..%d' % (low, high), lambda: self.r.randint(low, high)),
        ])
        extensible = text != '' and self.chance(.3)

        def value():
            outside = extensible and self.chance(.4)
            v = self.r.choice([1, -1]) * self.number(50) if outside else inside()
            return v, v
        return 'INTEGER' + (' (%s%s)' % (text, ', ...' if extensible else '') if text else ''), value

    def enumerated(self, _depth):
        count = self.r.randint(1, 20)
        numbers = self.r.sample(range(-3, 60), count)
        numbered = self.chance(.5)
        names = ['e%d' % i for i in range(count)]
        items = [n + ('(%d)' % numbers[i] if numbered and self.chance(.8) else '') for i, n in enumerate(names)]
        if self.chance(.4):
            items.append('...')
            for i in range(self.r.choice([0, 1, 3, 70])):
                names.append('x%d' % i)
                items.append('x%d(%d)' % (i, 1000 + i))

        def value():
            v = self.r.choice(names)
            return v, v
        return 'ENUMERATED { %s }' % ', '.join(items), value

    def bit_string(self, _depth):
        size, length = self.size()

        def value():
            bits = length()
            octets = (bits + 7) // 8
            v = self.r.getrandbits(bits) if bits else 0
            return (v, bits), {'hex': (v << (octets * 8 - bits)).to_bytes(octets, 'big').hex(), 'bitLength': bits}
        return 'BIT STRING' + size, value

    def octet_string(self, _depth):
        size, length = self.size()

        def value():
            v = bytes(self.r.randrange(256) for _ in range(length()))
            return v, {'hex': v.hex()}
        return 'OCTET STRING' + size, value

    def string(self, _depth):
        name = self.r.choice(sorted(ALPHABETS))
        size, length = self.size()

        def value():
            v = ''.join(self.r.choice(ALPHABETS[name]) for _ in range(length()))
            return v, v
        return name + size, value

    def oid(self, _depth):
        def value():
            arcs = [self.r.randint(0, 2), self.r.randint(0, 39)]
            arcs += [self.number(17) for _ in range(self.r.randint(1, 5))]
            return tuple(arcs), '.'.join(map(str, arcs))
        return 'OBJECT IDENTIFIER', value

    def sequence_of(self, depth):
        size, length = self.size(6)
        item, item_value = self.any_type(depth + 1)

        def value():
            items = [item_value() for _ in range(length())]
            return [i[0] for i in items], [i[1] for i in items]
        return 'SEQUENCE%s OF %s' % (size, item), value

    def choice(self, depth):
        root = [('c%d' % i, *self.any_type(depth + 1)) for i in range(self.r.randint(1, 6))]
        parts = ['%s %s' % m[:2] for m in root]
        extra = []
        if self.chance(.4):
            extra = [('d%d' % i, *self.any_type(depth + 1)) for i in range(self.r.randint(0, 3))]
            parts += ['...'] + ['%s %s' % m[:2] for m in extra]
            if extra and self.chance(.4):
                parts.append('...')

        def value():
            name, _, member_value = self.r.choice(root + extra)
            theirs, ours = member_value()
            return (name, theirs), {'key': name, 'value': ours}
        return 'CHOICE { %s }' % ', '.join(parts), value

    def members(self, prefix, count, depth, may_omit=True):
        out = []
        for i in range(count):
            text, value = self.any_type(depth + 1)
            default = None
            optional = False
            if may_omit and self.chance(.35):
                optional = True
                text += ' OPTIONAL'
            elif may_omit and text == 'BOOLEAN' and self.chance(.5):
                default = True
                text += ' DEFAULT TRUE'
            out.append((prefix + str(i), text, value, optional, default))
        return out

    def sequence(self, depth):
        root = self.members('a', self.r.randint(0, 7), depth)
        extra, tail = [], []
        extensible = self.chance(.45)
        if extensible:
            counts = [0, 1, 2, 3, 5, 9, 64] if depth < 2 else [0, 1, 2]
            extra = self.members('x', self.r.choice(counts), depth, may_omit=False)
            if extra and self.chance(.3):
                tail = self.members('z', self.r.randint(1, 2), depth)
        text = lambda members: ['%s %s' % m[:2] for m in members]
        parts = text(root)
        if self.for_pycrate:
            parts += text(tail)
        if extensible:
            parts += ['...'] + text(extra)
        if tail and not self.for_pycrate:
            parts += ['...'] + text(tail)

        def value():
            theirs, ours = {}, {}
            for name, _, member_value, optional, default in root + tail:
                if (optional or default is not None) and self.chance(.4):
                    if default is not None:
                        ours[name] = default
                    continue
                theirs[name], ours[name] = member_value()
            for name, _, member_value, _, _ in extra[:self.r.randint(0, len(extra))]:
                theirs[name], ours[name] = member_value()
            return theirs, ours
        return 'SEQUENCE { %s }' % ', '.join(parts), value


ASN1CodecPER.CANONICAL = True
notation = [g.any_type()[0] for g in (Generator(SEED + i, for_pycrate=False) for i in range(TYPES))]
generators = [Generator(SEED + i, for_pycrate=True).any_type() for i in range(TYPES)]
module = '\n'.join('T%d ::= %s' % (i, text) for i, (text, _) in enumerate(generators))
with contextlib.redirect_stdout(io.StringIO()):
    compile_text('M DEFINITIONS AUTOMATIC TAGS ::= BEGIN\n%s\nEND' % module)
    path = tempfile.mktemp(suffix='.py')
    generate_modules(PycrateGenerator, path)
    spec = importlib.util.spec_from_file_location('generated', path)
    generated = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generated)

vectors = []
for i, (_, value) in enumerate(generators):
    codec = getattr(generated.M, 'T%d' % i)
    for _ in range(VALUES_PER_TYPE):
        theirs, ours = value()
        codec.set_val(theirs)
        vectors.append({'type': notation[i], 'value': ours, 'hex': codec.to_uper().hex()})
OUT.write_text(json.dumps(vectors))
print('Wrote %d vectors for seed %d to %s' % (len(vectors), SEED, OUT))
