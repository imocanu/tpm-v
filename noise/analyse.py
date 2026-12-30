#!/usr/bin/env python3
"""Work out how much real randomness the ring oscillators give.

    noise/analyse.py restart FILE.hex ...     noise in restart runs
    noise/analyse.py lines FILE.hex OUT.bin   the four noise lines, for NIST's tool

In a restart run every sample starts from the same state, so whatever differs
from one restart to the next is noise. Neighbouring restarts are compared, not
all of them: a slow drift with temperature would otherwise pass for noise.
"""
import math
import sys

RINGS, LINES, PER_LINE = 64, 4, 16


def load(path):
    with open(path) as f:
        return [int(line, 16) for line in f]


def lines(sample):
    return [(sample >> PER_LINE * l & 0xFFFF).bit_count() & 1 for l in range(LINES)]


def entropy(bits):
    """Min-entropy per bit, given the value a predictor knows: the average."""
    n = len(bits) - 1
    differ = sum(a != b for a, b in zip(bits, bits[1:])) / n
    # differ = 2p(1-p) for the chance p of a one at that moment
    p = (1 + math.sqrt(max(0.0, 1 - 2 * differ))) / 2
    return -math.log2(p), differ


def restart(paths):
    print(f"{'run':14} {'rings: least / median / most':30} still  lines")
    for path in paths:
        data = load(path)
        rings = [entropy([s >> i & 1 for s in data]) for i in range(RINGS)]
        h = sorted(r[0] for r in rings)
        still = sum(r[1] == 0 for r in rings)
        xored = list(zip(*map(lines, data)))
        text = " ".join(f"{entropy(x)[0]:.3f}" for x in xored)
        ones = " ".join(f"{sum(x) / len(x):.3f}" for x in xored)
        name = path.rsplit("/", 1)[-1].removesuffix(".hex")
        print(f"{name:14} {h[0]:.4f} / {h[32]:.4f} / {h[-1]:.4f}       {still:3}    {text}  (ones {ones})")


def pack(path, out):
    # One 4-bit symbol per byte, as the entropy block receives them
    with open(out, "wb") as f:
        f.write(bytes(sum(b << i for i, b in enumerate(lines(s))) for s in load(path)))


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "restart":
        restart(sys.argv[2:])
    elif len(sys.argv) == 4 and sys.argv[1] == "lines":
        pack(*sys.argv[2:])
    else:
        sys.exit(__doc__)
