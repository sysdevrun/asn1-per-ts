#!/usr/bin/env python3
"""Generate random types and values, encoded by pycrate, as fuzz-vectors.json.

    pip install pycrate
    python3 tests/interop/fuzz.py [seed] [types]
    npx jest tests/interop

The output is not committed; uper.test.ts uses it when it is there. Each vector also
has corrupted copies of the encoding, with what pycrate makes of them.
"""
import contextlib
import importlib.util
import io
import json
import pathlib
import random
import resource
import signal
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
        self.definitions = []
        self.prefix = 'S%d' % seed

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
                return self.r.choice([127, 128, 200, self.r.randint(0, largest + 4), self.r.randint(0, largest + 4)])
            return self.r.randint(low, max(low, min(high, largest)))
        return ' (SIZE (%s%s))' % (text, ', ...' if extensible else ''), length

    def any_type(self, depth=0):
        simple = [self.boolean, self.null, self.integer, self.integer, self.integer, self.enumerated,
                  self.bit_string, self.octet_string, self.string, self.string, self.string, self.oid]
        nested = [self.sequence] * 3 + [self.choice] * 2 + [self.sequence_of] * 2
        if depth < 3 and self.chance(.15):
            return self.r.choice([self.named, self.constrained_reference, self.recursive])(depth)
        return self.r.choice(simple + (nested if depth < 3 else []))(depth)

    def define(self, text=None):
        self.definitions.append([self.prefix + '-R%d' % len(self.definitions), text])
        return self.definitions[-1]

    def named(self, depth):
        text, value = self.any_type(depth + 1)
        return self.define(text)[0], value

    def constrained_reference(self, _depth):
        size, length = self.size()

        def value():
            v = ''.join(self.r.choice(ALPHABETS['VisibleString']) for _ in range(length()))
            return v, v
        return self.define('VisibleString')[0] + size, value

    def recursive(self, depth):
        definition = self.define()
        name = definition[0]
        text, inner = self.any_type(depth + 2)
        as_choice = self.chance(.5)
        # The reference comes last: pycrate writes the innermost values for fields after it.
        definition[1] = ('CHOICE { end %s, more %s }' if as_choice else 'SEQUENCE { item %s, next %s OPTIONAL }') % (text, name)

        def value(level=0):
            again = level < 3 and self.chance(.5)
            if as_choice:
                key = 'more' if again else 'end'
                theirs, ours = value(level + 1) if again else inner()
                return (key, theirs), {'key': key, 'value': ours}
            theirs, ours = {}, {}
            if again:
                theirs['next'], ours['next'] = value(level + 1)
            theirs['item'], ours['item'] = inner()
            return theirs, ours
        return name, value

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
            for i in range(self.r.choice([0, 1, 3, 64, 65, 70])):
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
            arcs += [self.number(self.r.choice([7, 14, 32, 128])) for _ in range(self.r.randint(0, 5))]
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
            elif may_omit and self.chance(.5):
                default = self.default_for(text, value()[1])
                if default is not None:
                    text += ' DEFAULT %s' % str(default).upper() if text == 'BOOLEAN' else ' DEFAULT %s' % default
            out.append((prefix + str(i), text, value, optional, default))
        return out

    @staticmethod
    def default_for(text, value):
        if text == 'BOOLEAN' or text.startswith('INTEGER') or (text.startswith('ENUM') and value.startswith('e')):
            return value
        return None

    def sequence(self, depth):
        root = self.members('a', self.r.randint(0, 7), depth)
        extra, tail = [], []
        extensible = self.chance(.45)
        if extensible:
            counts = [0, 1, 2, 3, 5, 9, 64] if depth < 2 else [0, 1, 2]
            extra = self.members('x', self.r.choice(counts), depth)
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
            for name, _, member_value, optional, default in extra[:self.r.randint(0, len(extra))]:
                v = member_value()
                if (optional and self.chance(.4)) or (default is not None and v[1] == default):
                    continue
                theirs[name], ours[name] = v
            # An absent addition decodes to its default. pycrate would encode it if given.
            for name, _, _, _, default in extra:
                if default is not None:
                    ours.setdefault(name, default)
            return theirs, ours
        return 'SEQUENCE { %s }' % ', '.join(parts), value


def corrupt(encoded):
    data = bytearray(encoded)
    form = rng.randrange(4)
    if form == 0:
        data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
    elif form == 1:
        data[rng.randrange(len(data))] = rng.randrange(256)
        data += bytes(8)
    elif form == 2:
        del data[rng.randrange(len(data)):]
    else:
        data = bytearray(rng.randrange(256) for _ in range(rng.randint(1, 12)))
    return bytes(data)


def reencode(codec, data):
    """Decode and encode again, or None if pycrate rejects the data."""
    signal.setitimer(signal.ITIMER_REAL, 0.5)
    try:
        codec.from_uper(data)
        return codec.to_uper().hex()
    except Exception:
        return None
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        codec.reset_val()


def give_up(_signal, _frame):
    raise TimeoutError


def generate(for_pycrate):
    types = []
    for i in range(TYPES):
        generator = Generator(SEED + i, for_pycrate)
        text, value = generator.any_type()
        types.append(('\n'.join('%s ::= %s' % tuple(d) for d in generator.definitions), text, value))
    return types


# A damaged length can ask for an endless list of empty items.
signal.signal(signal.SIGALRM, give_up)
resource.setrlimit(resource.RLIMIT_AS, (3 * 2 ** 30, 3 * 2 ** 30))

rng = random.Random(SEED)
ASN1CodecPER.CANONICAL = True
notation = generate(for_pycrate=False)
generators = generate(for_pycrate=True)
module = '\n'.join('%s\nT%d ::= %s' % (definitions, i, text) for i, (definitions, text, _) in enumerate(generators))
with contextlib.redirect_stdout(io.StringIO()):
    compile_text('M DEFINITIONS AUTOMATIC TAGS ::= BEGIN\n%s\nEND' % module)
    path = tempfile.mktemp(suffix='.py')
    generate_modules(PycrateGenerator, path)
    spec = importlib.util.spec_from_file_location('generated', path)
    generated = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generated)

vectors = []
for i, (_, _, value) in enumerate(generators):
    codec = getattr(generated.M, 'T%d' % i)
    for _ in range(VALUES_PER_TYPE):
        theirs, ours = value()
        codec.set_val(theirs)
        encoded = codec.to_uper()
        corrupted = [corrupt(encoded) for _ in range(2)]
        vectors.append({
            'definitions': notation[i][0],
            'type': notation[i][1],
            'value': ours,
            'hex': encoded.hex(),
            'corrupted': [[data.hex(), reencode(codec, data)] for data in corrupted],
        })
OUT.write_text(json.dumps(vectors))
print('Wrote %d vectors for seed %d to %s' % (len(vectors), SEED, OUT))
