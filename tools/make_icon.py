"""Draws the IP Safety Belt shield icon and writes a multi-size .ico (32-bit BMP
entries, no external dependencies). Run: python3 tools/make_icon.py src/gui/ipsb.ico"""
import struct
import sys


RED = (0xD7, 0x26, 0x2E)    # shield
BLUE = (0x1F, 0x4E, 0xB4)   # stripe
WHITE = (0xFF, 0xFF, 0xFF)  # dot


def shield(x, y):
    # Shield outline in unit coordinates (0..1): flat top, curved sides to a point.
    if y < 0.08 or y > 0.95:
        return False
    if y < 0.55:
        half = 0.40 - 0.05 * (0.55 - y) / 0.47 if y < 0.15 else 0.40
    else:
        t = (y - 0.55) / 0.40
        half = 0.40 * (1 - t * t) ** 0.9 if t < 1 else 0
    return abs(x - 0.5) <= half


def belt(x, y):
    # Diagonal "belt" strap across the shield.
    d = (x - 0.5) * 0.8 + (y - 0.48)
    return abs(d) < 0.09


def dot(x, y):
    # White dot in the middle of the stripe.
    return (x - 0.5) ** 2 + (y - 0.48) ** 2 < 0.095 ** 2


def pixel(size, px, py):
    ss = 4
    acc = [0, 0, 0, 0]
    for sy in range(ss):
        for sx in range(ss):
            x = (px + (sx + 0.5) / ss) / size
            y = (py + (sy + 0.5) / ss) / size
            if not shield(x, y):
                continue
            if dot(x, y):
                c = WHITE
            elif belt(x, y):
                c = BLUE
            else:
                shade = 1 - 0.22 * y
                c = (int(RED[0] * shade), int(RED[1] * shade), int(RED[2] * shade))
            acc[0] += c[0]; acc[1] += c[1]; acc[2] += c[2]; acc[3] += 255
    n = ss * ss
    a = acc[3] // n
    if a == 0:
        return (0, 0, 0, 0)
    cov = acc[3] / 255
    return (int(acc[0] / cov), int(acc[1] / cov), int(acc[2] / cov), a)


def bmp_entry(size):
    rows = []
    for py in reversed(range(size)):  # bottom-up
        row = b""
        for px in range(size):
            r, g, b, a = pixel(size, px, py)
            row += bytes((b, g, r, a))
        rows.append(row)
    xor = b"".join(rows)
    mask_row = ((size + 31) // 32) * 4
    and_mask = b"\x00" * (mask_row * size)
    header = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, len(xor) + len(and_mask), 0, 0, 0, 0)
    return header + xor + and_mask


def main(path):
    sizes = [16, 20, 24, 32, 40, 48, 64]
    images = [bmp_entry(s) for s in sizes]
    out = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    for s, img in zip(sizes, images):
        out += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(img), offset)
        offset += len(img)
    out += b"".join(images)
    open(path, "wb").write(out)


main(sys.argv[1] if len(sys.argv) > 1 else "ipsb.ico")
