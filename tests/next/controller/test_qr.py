"""A separate reader checks the codes: it follows the standard from the picture back to the text."""
import unittest

import qr


def read(rows):
    size = len(rows)
    version = (size - 17) // 4
    word = sum(rows[y][8] << i for i, y in enumerate((0, 1, 2, 3, 4, 5, 7, 8)))
    word |= sum(rows[8][x] << i for i, x in ((8, 7), (9, 5), (10, 4), (11, 3), (12, 2), (13, 1), (14, 0)))
    second = sum(rows[8][size - 1 - i] << i for i in range(8)) | sum(rows[size - 15 + i][8] << i for i in range(8, 15))
    low = word in FORMATS_L
    formats = FORMATS_L if low else FORMATS
    assert word == second and word in formats
    mask = formats.index(word)
    skip = {(x, y) for x in range(9) for y in range(9)} | {(x, y) for x in range(size - 8, size) for y in range(9)}
    skip |= {(y, x) for x, y in skip} | {(6, i) for i in range(size)} | {(i, 6) for i in range(size)}
    centres = CENTRES[version]
    for cx in centres:
        for cy in centres:
            if (cx, cy) not in ((6, 6), (6, size - 7), (size - 7, 6)):
                skip |= {(cx + a, cy + b) for a in range(-2, 3) for b in range(-2, 3)}
    if version >= 7:
        skip |= {(x, y) for x in range(size - 11, size - 8) for y in range(6)} | {(y, x) for x in range(size - 11, size - 8) for y in range(6)}
    bits, up, x = [], True, size - 1
    while x > 0:
        if x == 6:
            x -= 1
        for y in (range(size - 1, -1, -1) if up else range(size)):
            for column in (x, x - 1):
                if (column, y) not in skip:
                    bits.append(rows[y][column] ^ (FLIP[mask](y, column)))
        up, x = not up, x - 2
    words = [int(''.join(str(int(b)) for b in bits[i:i + 8]), 2) for i in range(0, len(bits) - 7, 8)]
    ecc, groups = (LAYOUT_L if low else LAYOUT)[version]
    lengths = [n for count, n in groups for _ in range(count)]
    blocks, at = [[] for _ in lengths], 0
    for i in range(max(lengths)):
        for block, length in zip(blocks, lengths):
            if i < length:
                block.append(words[at])
                at += 1
    for _ in range(ecc):
        for block in blocks:
            block.append(words[at])
            at += 1
    assert at == len(words)
    for block in blocks:  # Every syndrome of a correct Reed-Solomon block is zero.
        for power in range(ecc):
            value = 0
            for byte in block:
                value = times(value, EXP[power]) ^ byte
            assert value == 0
    text = ''.join(format(b, '08b') for block, n in zip(blocks, lengths) for b in block[:n])
    assert text[:4] == '0100'
    width = 8 if version < 10 else 16
    length = int(text[4:4 + width], 2)
    return bytes(int(text[4 + width + i * 8:12 + width + i * 8], 2) for i in range(length)).decode()


EXP = [1]
for _ in range(254):
    EXP.append(EXP[-1] * 2 ^ (0x11D if EXP[-1] > 127 else 0))
LOG = {v: i for i, v in enumerate(EXP)}
times = lambda a, b: 0 if not a or not b else EXP[(LOG[a] + LOG[b]) % 255]
# Tables printed in the standard for level M.
FORMATS = [int(b, 2) for b in ('101010000010010', '101000100100101', '101111001111100', '101101101001011',
                               '100010111111001', '100000011001110', '100111110010111', '100101010100000')]
# Level L, for a configuration with many gateways.
FORMATS_L = [int(b, 2) for b in ('111011111000100', '111001011110011', '111110110101010', '111100010011101',
                                 '110011000101111', '110001100011000', '110110001000001', '110100101110110')]
LAYOUT_L = {18: (30, [(5, 120), (1, 121)]), 19: (28, [(3, 113), (4, 114)]), 25: (26, [(8, 106), (4, 107)]), 30: (30, [(5, 115), (10, 116)])}
CENTRES = {18: (6, 30, 56, 82), 19: (6, 30, 58, 86), 25: (6, 32, 58, 84, 110), 30: (6, 26, 52, 78, 104, 130),
           1: (), 2: (6, 18), 5: (6, 30), 7: (6, 22, 38), 10: (6, 28, 50), 14: (6, 26, 46, 66), 15: (6, 26, 48, 70), 16: (6, 26, 50, 74)}
LAYOUT = {1: (10, [(1, 16)]), 2: (16, [(1, 28)]), 5: (24, [(2, 43)]), 7: (18, [(4, 31)]), 10: (26, [(4, 43), (1, 44)]),
          14: (24, [(4, 40), (5, 41)]), 15: (24, [(5, 41), (5, 42)]), 16: (28, [(7, 45), (3, 46)])}
FLIP = [lambda i, j: (i + j) % 2 == 0, lambda i, j: i % 2 == 0, lambda i, j: j % 3 == 0, lambda i, j: (i + j) % 3 == 0,
        lambda i, j: (i // 2 + j // 3) % 2 == 0, lambda i, j: (i * j) % 2 + (i * j) % 3 == 0,
        lambda i, j: ((i * j) % 2 + (i * j) % 3) % 2 == 0, lambda i, j: ((i * j) % 3 + (i + j) % 2) % 2 == 0]


class QrTests(unittest.TestCase):
    def test_capacities_of_the_standard(self):
        self.assertEqual([qr.capacity(v) for v in range(1, 21)],
                         [14, 26, 42, 62, 84, 106, 122, 152, 180, 213, 251, 287, 331, 362, 412, 450, 504, 560, 624, 666])

    def test_read_back(self):
        for version in LAYOUT:
            text = ('[Interface]\nPrivateKey = Ab9+/=\n' * 30)[:qr.capacity(version)]
            rows = qr.encode(text)
            self.assertEqual(len(rows), version * 4 + 17)
            self.assertEqual(read(rows), text, version)

        self.assertEqual([qr.capacity(v, qr.L) for v in range(1, 31)],
                         [17, 32, 53, 78, 106, 134, 154, 192, 230, 271, 321, 367, 425, 458, 520, 586, 644, 718, 792, 858,
                          929, 1003, 1091, 1171, 1273, 1367, 1465, 1528, 1628, 1732])

    def test_a_configuration_with_many_gateways(self):
        for version in LAYOUT_L:
            text = ('[Peer]\nPublicKey = Ab9+/=\n' * 80)[:qr.capacity(version, qr.L)]
            rows = qr.encode(text)
            self.assertEqual(len(rows), version * 4 + 17)
            self.assertEqual(read(rows), text, version)

    def test_too_long(self):
        with self.assertRaises(ValueError):
            qr.encode('x' * (qr.LONGEST + 1))
        self.assertEqual(qr.LONGEST, 1732)
