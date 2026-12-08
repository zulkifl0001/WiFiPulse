"""Pure-Python QR Code SVG generator (ISO/IEC 18004 Byte Mode, ECC Level M, Versions 1-6)."""

from __future__ import annotations

import html

# (total_data_codewords, ec_codewords_per_block, group1_blocks, group1_data_cw, group2_blocks, group2_data_cw)
_LEVEL_M_SPECS: dict[int, tuple[int, int, int, int, int, int]] = {
    1: (16, 10, 1, 16, 0, 0),
    2: (28, 16, 1, 28, 0, 0),
    3: (44, 26, 1, 44, 0, 0),
    4: (64, 18, 2, 32, 0, 0),
    5: (86, 24, 2, 43, 0, 0),
    6: (108, 16, 4, 27, 0, 0),
}

_ALIGNMENT_CENTERS: dict[int, tuple[int, ...]] = {
    1: (),
    2: (6, 18),
    3: (6, 22),
    4: (6, 26),
    5: (6, 30),
    6: (6, 34),
}

# GF(256) with primitive polynomial 0x11D
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_val = 1
for _i in range(255):
    _GF_EXP[_i] = _val
    _GF_LOG[_val] = _i
    _val <<= 1
    if _val & 0x100:
        _val ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator_poly(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        nxt = [0] * (len(poly) + 1)
        factor = _GF_EXP[i]
        for j, coef in enumerate(poly):
            nxt[j] ^= coef
            nxt[j + 1] ^= _gf_mul(coef, factor)
        poly = nxt
    return poly


def _rs_remainder(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_generator_poly(ec_len)
    res = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = res[i]
        if coef != 0:
            for j in range(1, len(gen)):
                res[i + j] ^= _gf_mul(gen[j], coef)
    return res[len(data) :]


def _format_bits_m(mask: int) -> int:
    # Level M = 00 -> 5-bit data = (0b00 << 3) | mask
    data = mask & 0x07
    rem = data << 10
    gen = 0x537
    for i in range(4, -1, -1):
        if rem & (1 << (i + 10)):
            rem ^= gen << i
    return ((data << 10) | rem) ^ 0x5412


def _encode_bytes_m(payload: bytes) -> tuple[int, list[int]]:
    n = len(payload)
    ver = 0
    for v in range(1, 7):
        max_bytes = _LEVEL_M_SPECS[v][0] - 2  # 4-bit mode + 8-bit len + 4-bit term = 16 bits = 2 bytes
        if n <= max_bytes:
            ver = v
            break
    if ver == 0:
        raise ValueError("QR payload too long for Versions 1-6 (max 106 bytes)")

    total_data_cw, ec_cw, g1_blocks, g1_len, _, _ = _LEVEL_M_SPECS[ver]
    bits: list[int] = []

    def _push(v: int, length: int) -> None:
        for shift in range(length - 1, -1, -1):
            bits.append((v >> shift) & 1)

    _push(0b0100, 4)  # Byte mode
    _push(n, 8)
    for b in payload:
        _push(b, 8)

    cap_bits = total_data_cw * 8
    term = min(4, cap_bits - len(bits))
    _push(0, term)
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords = [
        sum(bits[i + j] << (7 - j) for j in range(8))
        for i in range(0, len(bits), 8)
    ]
    pad_bytes = (0xEC, 0x11)
    idx = 0
    while len(codewords) < total_data_cw:
        codewords.append(pad_bytes[idx % 2])
        idx += 1

    blocks_data: list[list[int]] = []
    blocks_ec: list[list[int]] = []
    pos = 0
    for _ in range(g1_blocks):
        blk = codewords[pos : pos + g1_len]
        pos += g1_len
        blocks_data.append(blk)
        blocks_ec.append(_rs_remainder(blk, ec_cw))

    interleaved: list[int] = []
    for i in range(g1_len):
        for blk in blocks_data:
            interleaved.append(blk[i])
    for i in range(ec_cw):
        for ec in blocks_ec:
            interleaved.append(ec[i])

    return ver, interleaved


def _build_matrix(ver: int, codewords: list[int]) -> list[list[int]]:
    size = ver * 4 + 17
    mat = [[0] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def _set_func(r: int, c: int, val: int) -> None:
        mat[r][c] = val
        is_func[r][c] = True

    def _draw_finder(r0: int, c0: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = r0 + dr, c0 + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if 0 <= dr <= 6 and 0 <= dc <= 6:
                    dark = (
                        dr in (0, 6)
                        or dc in (0, 6)
                        or (2 <= dr <= 4 and 2 <= dc <= 4)
                    )
                    _set_func(r, c, 1 if dark else 0)
                else:
                    _set_func(r, c, 0)

    _draw_finder(0, 0)
    _draw_finder(0, size - 7)
    _draw_finder(size - 7, 0)

    # Alignment patterns
    centers = _ALIGNMENT_CENTERS[ver]
    for cr in centers:
        for cc in centers:
            if is_func[cr][cc]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0)
                    _set_func(cr + dr, cc + dc, 1 if dark else 0)

    # Timing patterns
    for i in range(8, size - 8):
        bit = 1 if i % 2 == 0 else 0
        if not is_func[6][i]:
            _set_func(6, i, bit)
        if not is_func[i][6]:
            _set_func(i, 6, bit)

    # Dark module + reserve format info
    _set_func(4 * ver + 9, 8, 1)
    for i in range(9):
        if i != 6:
            is_func[8][i] = True
            is_func[i][8] = True
    for i in range(8):
        is_func[8][size - 1 - i] = True
        if i < 7:
            is_func[size - 1 - i][8] = True

    # Place data bits in zig-zag
    all_bits: list[int] = []
    for cw in codewords:
        for s in range(7, -1, -1):
            all_bits.append((cw >> s) & 1)

    bit_idx = 0
    col = size - 1
    up = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if up else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[r][c]:
                    mat[r][c] = all_bits[bit_idx] if bit_idx < len(all_bits) else 0
                    bit_idx += 1
        col -= 2
        up = not up

    def _apply_mask_and_format(mask_id: int) -> tuple[int, list[list[int]]]:
        grid = [row[:] for row in mat]
        for r in range(size):
            for c in range(size):
                if is_func[r][c]:
                    continue
                if mask_id == 0:
                    inv = (r + c) % 2 == 0
                elif mask_id == 1:
                    inv = r % 2 == 0
                elif mask_id == 2:
                    inv = c % 3 == 0
                elif mask_id == 3:
                    inv = (r + c) % 3 == 0
                elif mask_id == 4:
                    inv = ((r // 2) + (c // 3)) % 2 == 0
                elif mask_id == 5:
                    inv = ((r * c) % 2 + (r * c) % 3) == 0
                elif mask_id == 6:
                    inv = (((r * c) % 2 + (r * c) % 3) % 2) == 0
                else:
                    inv = (((r + c) % 2 + (r * c) % 3) % 2) == 0
                if inv:
                    grid[r][c] ^= 1

        fmt = _format_bits_m(mask_id)
        for i in range(6):
            bit = (fmt >> i) & 1
            grid[8][i] = bit
            grid[size - 1 - i][8] = bit
        grid[8][7] = (fmt >> 6) & 1
        grid[size - 7][8] = (fmt >> 6) & 1
        grid[8][8] = (fmt >> 7) & 1
        grid[8][size - 8] = (fmt >> 7) & 1
        grid[7][8] = (fmt >> 8) & 1
        grid[8][size - 7] = (fmt >> 8) & 1
        for i in range(9, 15):
            bit = (fmt >> i) & 1
            grid[14 - i][8] = bit
            grid[8][size - 15 + i] = bit

        # Simplified standard penalty score
        score = 0
        for r in range(size):
            run = 1
            for c in range(1, size):
                if grid[r][c] == grid[r][c - 1]:
                    run += 1
                    if run == 5:
                        score += 3
                    elif run > 5:
                        score += 1
                else:
                    run = 1
        for c in range(size):
            run = 1
            for r in range(1, size):
                if grid[r][c] == grid[r - 1][c]:
                    run += 1
                    if run == 5:
                        score += 3
                    elif run > 5:
                        score += 1
                else:
                    run = 1
        for r in range(size - 1):
            for c in range(size - 1):
                s = grid[r][c] + grid[r][c + 1] + grid[r + 1][c] + grid[r + 1][c + 1]
                if s in (0, 4):
                    score += 3
        return score, grid

    best_grid = None
    best_score = 10**9
    for mid in range(8):
        sc, gr = _apply_mask_and_format(mid)
        if sc < best_score:
            best_score = sc
            best_grid = gr
    assert best_grid is not None
    return best_grid


def wifi_qr_payload(ssid: str, password: str = "", hidden: bool = False) -> str:
    """Build standard Wi-Fi QR URI payload (WIFI:T:WPA;S:...;P:...;;)."""
    def _esc(val: str) -> str:
        return (
            val.replace("\\", "\\\\")
            .replace(";", "\\;")
            .replace(",", "\\,")
            .replace(":", "\\:")
        )

    s = _esc(ssid)
    if password:
        p = _esc(password)
        h = "H:true;" if hidden else ""
        return f"WIFI:T:WPA;S:{s};P:{p};{h};"
    h = "H:true;" if hidden else ""
    return f"WIFI:T:nopass;S:{s};{h};"


def make_qr_svg(data: str, size: int = 200) -> str:
    """Render a crisp, scannable QR code as an inline SVG string."""
    raw = (data or "").encode("utf-8")
    if not raw:
        return ""
    ver, codewords = _encode_bytes_m(raw)
    grid = _build_matrix(ver, codewords)
    n = len(grid)
    quiet = 4
    total = n + quiet * 2
    rects: list[str] = []
    for r, row in enumerate(grid):
        c = 0
        while c < n:
            if row[c]:
                start = c
                while c < n and row[c]:
                    c += 1
                rects.append(f'<rect x="{start + quiet}" y="{r + quiet}" width="{c - start}" height="1"/>')
            else:
                c += 1
    body = "".join(rects)
    label = html.escape(data, quote=True)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" '
        f'width="{size}" height="{size}" role="img" aria-label="QR Code for {label}" '
        f'shape-rendering="crispEdges">'
        f'<rect width="{total}" height="{total}" fill="#ffffff"/>'
        f'<g fill="#0b1220">{body}</g>'
        f"</svg>"
    )
