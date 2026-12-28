"""QR codes for client configurations (ISO 18004, byte mode, error correction M up to version 20; longer texts use level L, up to version 30)."""

# Check bytes per block and number of blocks, by version.
M = ((0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26),
     (0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16))
L = ((0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30),
     (0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15))
MASKS = (lambda x, y: (x + y) % 2, lambda x, y: y % 2, lambda x, y: x % 3, lambda x, y: (x + y) % 3,
         lambda x, y: (x // 3 + y // 2) % 2, lambda x, y: x * y % 2 + x * y % 3,
         lambda x, y: (x * y % 2 + x * y % 3) % 2, lambda x, y: ((x + y) % 2 + x * y % 3) % 2)


def raw_codewords(version):
    bits = (16 * version + 128) * version + 64
    if version >= 2:
        marks = version // 7 + 2
        bits -= (25 * marks - 10) * marks - 55
        if version >= 7:
            bits -= 36
    return bits // 8


def data_codewords(version, level=M):
    return raw_codewords(version) - level[0][version] * level[1][version]


def capacity(version, level=M):
    return (data_codewords(version, level) * 8 - 4 - (8 if version < 10 else 16)) // 8


LONGEST = capacity(len(L[0]) - 1, L)  # Bytes.


def multiply(a, b):
    result = 0
    for i in reversed(range(8)):
        result = (result << 1) ^ (result >> 7) * 0x11D
        result ^= (b >> i & 1) * a
    return result


def remainder(data, degree):
    """Reed-Solomon check bytes of one block."""
    divisor, root = [0] * (degree - 1) + [1], 1
    for _ in range(degree):
        for j in range(degree):
            divisor[j] = multiply(divisor[j], root) ^ (divisor[j + 1] if j + 1 < degree else 0)
        root = multiply(root, 2)
    result = [0] * degree
    for byte in data:
        factor = byte ^ result.pop(0)
        result.append(0)
        result = [r ^ multiply(d, factor) for r, d in zip(result, divisor)]
    return result


def codewords(data, version, level):
    size, ecc = data_codewords(version, level), level[0][version]
    bits = '0100' + format(len(data), '08b' if version < 10 else '016b') + ''.join(format(b, '08b') for b in data)
    bits += '0' * min(4, size * 8 - len(bits))
    bits += '0' * (-len(bits) % 8)
    words = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    words += [(0xEC, 0x11)[i % 2] for i in range(size - len(words))]
    count, total = level[1][version], raw_codewords(version)
    short, blocks, at = total // count - ecc, [], 0
    for i in range(count):
        length = short + (i >= count - total % count)
        blocks.append(words[at:at + length])
        at += length
    checks = [remainder(b, ecc) for b in blocks]
    return ([b[i] for i in range(short + 1) for b in blocks if i < len(b)] +
            [c[i] for i in range(ecc) for c in checks])


def format_bits(mask, level):
    data = rest = mask | (8 if level is L else 0)  # Error correction L is 01, M is 00.
    for _ in range(10):
        rest = (rest << 1) ^ (rest >> 9) * 0x537
    return (data << 10 | rest) ^ 0x5412


def version_bits(version):
    rest = version
    for _ in range(12):
        rest = (rest << 1) ^ (rest >> 11) * 0x1F25
    return version << 12 | rest


def alignment(version):
    if version == 1:
        return []
    marks, size = version // 7 + 2, version * 4 + 17
    step = (version * 4 + marks * 2 + 1) // (marks * 2 - 2) * 2
    return [6] + [size - 7 - i * step for i in reversed(range(marks - 1))]


def penalty(grid):
    size, score = len(grid), 0
    for lines in (grid, list(zip(*grid))):
        for line in lines:
            text = ''.join('1' if c else '0' for c in line)
            run = 1
            for a, b in zip(text, text[1:] + 'x'):
                if a == b:
                    run += 1
                else:
                    score += run - 2 if run >= 5 else 0
                    run = 1
            padded = '0000' + text + '0000'
            score += 40 * sum(padded.startswith(p, i) for i in range(len(padded)) for p in ('00001011101', '10111010000'))
    score += 3 * sum(grid[y][x] == grid[y][x + 1] == grid[y + 1][x] == grid[y + 1][x + 1] for y in range(size - 1) for x in range(size - 1))
    dark = sum(map(sum, grid))
    return score + 10 * ((abs(dark * 20 - size * size * 10) + size * size - 1) // (size * size) - 1)


def encode(text):
    """Rows of booleans, True is dark."""
    data = text.encode()
    version, level = next(((v, kind) for kind in (M, L) for v in range(1, len(kind[0])) if capacity(v, kind) >= len(data)), (0, M))
    if not version:
        raise ValueError('text too long for a QR code')
    size = version * 4 + 17
    grid, fixed = [[False] * size for _ in range(size)], [[False] * size for _ in range(size)]

    def put(x, y, dark):
        if 0 <= x < size and 0 <= y < size:
            grid[y][x], fixed[y][x] = bool(dark), True

    def put_format(mask):
        bits = format_bits(mask, level)
        bit = lambda i: bits >> i & 1
        for i in range(6):
            put(8, i, bit(i))
        put(8, 7, bit(6))
        put(8, 8, bit(7))
        put(7, 8, bit(8))
        for i in range(9, 15):
            put(14 - i, 8, bit(i))
        for i in range(8):
            put(size - 1 - i, 8, bit(i))
        for i in range(8, 15):
            put(8, size - 15 + i, bit(i))
        put(8, size - 8, True)

    for i in range(size):
        put(6, i, i % 2 == 0)
        put(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                put(cx + dx, cy + dy, max(abs(dx), abs(dy)) not in (2, 4))
    marks = alignment(version)
    for cx in marks:
        for cy in marks:
            if (cx, cy) not in ((6, 6), (6, size - 7), (size - 7, 6)):
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        put(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)
    if version >= 7:
        bits = version_bits(version)
        for i in range(18):
            put(size - 11 + i % 3, i // 3, bits >> i & 1)
            put(i // 3, size - 11 + i % 3, bits >> i & 1)
    put_format(0)

    stream = ''.join(format(b, '08b') for b in codewords(data, version, level))
    at = 0
    for index, right in enumerate(r if r > 6 else r - 1 for r in range(size - 1, 0, -2)):
        for step in range(size):
            y = size - 1 - step if index % 2 == 0 else step
            for x in (right, right - 1):
                if not fixed[y][x] and at < len(stream):
                    grid[y][x] = stream[at] == '1'
                    at += 1
    best = None
    for mask, rule in enumerate(MASKS):
        plain = [row[:] for row in grid]
        put_format(mask)
        shown = [[grid[y][x] ^ (not fixed[y][x] and rule(x, y) == 0) for x in range(size)] for y in range(size)]
        score = penalty(shown)
        if best is None or score < best[0]:
            best = score, shown
        grid[:] = plain
    return best[1]


def path(text):
    """(side with a quiet zone of 4, SVG path)."""
    rows = encode(text)
    return len(rows) + 8, ''.join('M%d %dh1v1h-1z' % (x + 4, y + 4) for y, row in enumerate(rows) for x, dark in enumerate(row) if dark)
