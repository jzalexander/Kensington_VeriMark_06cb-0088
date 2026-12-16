#!/usr/bin/env python3
"""Generate the fixed mathematical extractor profile (standard library only).

The Q16 trigonometric tables use Machin pi bounds and Taylor intervals;
Gaussian weights use sigma=5/2 and exact exponential intervals. Strict rounding
cells certify all integers and the two binary64 angle scalars. The seeded LCG
and fixed lattice constructor select the descriptor regions and pairs.
See docs/architecture.md, Native Driver Integration Direction, and
docs/implementation-plan.md, P3.T2eg, for qualification and source lineage.
No saved arrays, proprietary executable, private import or biometric input.
SPDX-License-Identifier: LGPL-2.1-or-later
"""
import argparse
from pathlib import Path
import struct
import sys
from fractions import Fraction as F

PROFILE_ID = 'independent-gaussian-sigma5over2-lcg1024-v1'
INITIAL_STATE = 1024


def atan_bounds(d):
    total = sum((F((-1)**n, (2*n+1)*d**(2*n+1))
                 for n in range(32)), F(0))
    return total, total + F(1, 65*d**65)


def pi_bounds():
    a, b = atan_bounds(5), atan_bounds(239)
    tangent = F(120, 119)
    assert (tangent-F(1, 239))/(1+tangent/F(239)) == 1
    assert 0 < 4*a[0]-b[1] < 4*a[1]-b[0] < 1
    lo, hi = 16*a[0]-4*b[1], 16*a[1]-4*b[0]
    scale = 1 << 160
    lo, hi = F((lo*scale).__floor__(), scale), F((hi*scale).__ceil__(), scale)
    assert 3 < lo < hi < F(22, 7)
    return lo, hi


def taylor(x, sine):
    assert 0 <= x < 1
    term, total = (x if sine else F(1)), F(0)
    for n in range(32):
        total += term
        term = -term*x*x / ((2*n+2)*(2*n+3) if sine
                           else (2*n+1)*(2*n+2))
    assert term >= 0
    return total, total+term


def integer_cell(lo, hi):
    n = (lo+F(1, 2)).__floor__()
    if not F(n)-F(1, 2) < lo <= hi < F(n)+F(1, 2):
        raise ValueError('interval is not inside one strict integer rounding cell')
    return n


def trig(pi):
    cache, values = {}, {'cos': [], 'sin': []}
    for degree in range(46):
        lo, hi = (F(degree, 180)*p for p in pi)
        sl, _ = taylor(lo, True)
        _, sh = taylor(hi, True)
        cl, _ = taylor(hi, False)
        _, ch = taylor(lo, False)
        cache[degree] = ((cl, ch), (sl, sh))
    negative = lambda span: (-span[1], -span[0])
    for degree in range(360):
        quadrant, r = divmod(degree, 90)
        c, s = cache[90-r if r > 45 else r]
        if r > 45:
            c, s = s, c
        c, s = ((c, s), (negative(s), c),
                (negative(c), negative(s)), (s, negative(c)))[quadrant]
        for name, span in (('cos', c), ('sin', s)):
            values[name].append(integer_cell(span[0]*65536, span[1]*65536))
    return values


def negative_exp_bounds(x):
    assert 0 <= x <= F(144, 25)
    term = total = F(1)
    for n in range(1, 101):
        term *= -x/n
        total += term
    following = term * -x/101
    assert following <= 0 and abs(following) <= abs(term)
    assert 0 < total+following <= total <= 1
    return total+following, total


def gaussian(pi):
    sigma_squared = F(25, 4)
    coefficient = (F(65536)/(2*pi[1]*sigma_squared),
                   F(65536)/(2*pi[0]*sigma_squared))
    weights = []
    for i in range(7):
        for j in range(7):
            lo, hi = negative_exp_bounds(F(i*i+j*j)/(2*sigma_squared))
            weights.append(integer_cell(coefficient[0]*lo, coefficient[1]*hi))
    # Every cell follows the same formula; there is no exceptional tail store.
    return weights


def binary64_cell(lo, hi):
    assert sys.float_info.radix == 2 and sys.float_info.mant_dig == 53
    assert struct.calcsize('<d') == 8 and 0 < lo <= hi
    bits = struct.unpack('<Q', struct.pack('<d', float(lo)))[0]
    assert 1 < bits < 0x7fefffffffffffff
    exact = lambda value: F.from_float(struct.unpack('<d', struct.pack('<Q', value))[0])
    center = exact(bits)
    # float(Fraction) proposes a value only. Exact rational adjacent midpoints
    # certify it independently, so a different rounding environment fails closed.
    if not (exact(bits-1)+center)/2 < lo <= hi < (center+exact(bits+1))/2:
        raise ValueError('interval is not inside one strict binary64 rounding cell')
    return bits


def scalars(pi):
    divisor = (65536*pi[0], 65536*pi[1])
    multiplier = (F(90)/divisor[1], F(90)/divisor[0])
    return [binary64_cell(*divisor), binary64_cell(*multiplier)]


def seeds():
    state, outputs = INITIAL_STATE, []
    for _ in range(64):
        state = (214013*state+2531011) % (1 << 31)
        outputs.append(state >> 16)
    return outputs


def patterns(seed):
    assert len(seed) == 64 and all(type(x) is int and 0 <= x < 32768 for x in seed)
    pool, regions, pairs = [], [], []
    # The qualified fixed-domain float32 spacing expression gives exactly7/5/4.
    for n, spacing in ((2, 7), (3, 5), (4, 4)):
        cell = lambda i: (n-2, (i % n)*spacing-7, (i // n)*spacing-7)
        for i in range(n*n):
            for j in range(i+1, n*n):
                pool.append((cell(i), cell(j)))
    assert len(pool) == 162
    for k in range(64):
        index = k if k < 6 else seed[k] % len(pool)
        left, right = pool[index]
        pool[index] = pool[-1]
        pool.pop()
        for endpoint in (left, right):
            if endpoint not in regions:
                regions.append(endpoint)
        a, b = regions.index(left), regions.index(right)
        pairs.extend(((2*a, 2*b), (2*a+1, 2*b+1)))
    assert len(pool) == 98 and len(regions) == 29 and len(pairs) == 128
    assert all(0 <= x < 58 for pair in pairs for x in pair)
    return [list(x) for x in regions], [list(x) for x in pairs]


def generate():
    pi = pi_bounds()
    tables = trig(pi)
    weights, seed = gaussian(pi), seeds()
    regions, pairs = patterns(seed)
    arrays = dict(orientation_weights=weights, cos=tables['cos'], sin=tables['sin'],
                  regions=regions, pairs=pairs)
    return dict(schema=1, profile_id=PROFILE_ID, arrays=arrays,
                scalar_bits=scalars(pi), seed64=seed,
                certification=dict(integer_rounding_cells=769,
                                   binary64_rounding_cells=2, half_ties=0,
                                   pi_denominator=1 << 160,
                                   pi_bounds=[int(x*(1 << 160)) for x in pi]))


def render(profile):
    lines = ["/* Generated by tools/generate-feature-profile.py; do not edit.",
             " * SPDX-License-Identifier: LGPL-2.1-or-later", " */", "#pragma once", "",
             '#define VALIDITY_FEATURE_PROFILE_ID "' + profile['profile_id'] + '"']
    for name, key, width in [('orientation_weights', 'orientation_weights', 0),
                             ('cosine', 'cos', 0), ('sine', 'sin', 0),
                             ('regions', 'regions', 3), ('pairs', 'pairs', 2)]:
        values = profile['arrays'][key]
        shape = str(len(values)) + ('][' + str(width) if width else '')
        lines.append('static const gint32 profile_' + name + '[' + shape + '] = {')
        rows = values if width else [values[i:i+8] for i in range(0, len(values), 8)]
        for row in rows:
            text = ', '.join(map(str, row))
            lines.append('  ' + ('{ ' + text + ' }' if width else text) + ',')
        lines.extend(['};', ''])
    for name, bits in zip(('ANGLE_DIVISOR', 'FINAL_ANGLE_MULTIPLIER'), profile['scalar_bits']):
        lines.append('#define PROFILE_' + name + '_BITS G_GUINT64_CONSTANT (0x' + format(bits, '016x') + ')')
    return '\n'.join(lines) + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true', help='compare without writing')
    mode.add_argument('--write', action='store_true', help='replace the generated header')
    args = parser.parse_args()
    # Compute and certify everything before opening any output for writing.
    expected = render(generate()).encode('ascii')
    target = Path(__file__).resolve().parents[1] / 'drivers/validity-0088/validity-feature-profile-data.h'
    if args.write:
        target.write_bytes(expected)
    elif not target.is_file() or target.read_bytes() != expected:
        parser.exit(1, 'feature profile data differs; run tools/generate-feature-profile.py --write\n')


if __name__ == '__main__':
    main()
