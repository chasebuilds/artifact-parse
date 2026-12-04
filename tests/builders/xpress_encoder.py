"""Minimal LZXPRESS Huffman compressor ([MS-XCA] 2.1), used only to make test inputs.

Greedy LZ77 plus a length-limited Huffman code per 64 KiB block. The bit stream layout is
produced by simulating the decoder's 16-bit read-ahead, so extra match-length bytes land
exactly where a spec-compliant decoder reads them.
"""

from __future__ import annotations

import heapq

BLOCK = 65536


def _tokens(data: bytes, max_len: int) -> list[tuple[int, int]]:
    """(literal, 0) or (length, offset) tuples."""
    out: list[tuple[int, int]] = []
    table: dict[bytes, int] = {}
    i = 0
    while i < len(data):
        key = data[i : i + 3]
        cand = table.get(key) if len(key) == 3 else None
        table[key] = i
        if cand is not None and 0 < i - cand < 65536:
            n = 3
            while i + n < len(data) and n < max_len and data[cand + n] == data[i + n]:
                n += 1
            out.append((n, i - cand))
            for j in range(i + 1, i + n):
                if j + 3 <= len(data):
                    table[data[j : j + 3]] = j
            i += n
        else:
            out.append((data[i], 0))
            i += 1
    return out


def _symbol(tok: tuple[int, int]) -> int:
    a, off = tok
    if off == 0:
        return a
    return 256 + ((off.bit_length() - 1) << 4) + min(a - 3, 15)


def _lengths(freq: dict[int, int]) -> list[int]:
    freq = dict(freq)
    for filler in (0, 256):
        if len(freq) < 2:
            freq.setdefault(filler, 1)
    while True:
        heap = [(f, i, (s,)) for i, (s, f) in enumerate(sorted(freq.items()))]
        heapq.heapify(heap)
        depth = dict.fromkeys(freq, 0)
        n = len(heap)
        while len(heap) > 1:
            f1, _, a = heapq.heappop(heap)
            f2, _, b = heapq.heappop(heap)
            for s in a + b:
                depth[s] += 1
            heapq.heappush(heap, (f1 + f2, n, a + b))
            n += 1
        if max(depth.values()) <= 15:
            lengths = [0] * 512
            for s, d in depth.items():
                lengths[s] = d
            return lengths
        freq = {s: max(1, f // 2) for s, f in freq.items()}


def _codes(lengths: list[int]) -> dict[int, tuple[int, int]]:
    codes, code, prev = {}, 0, 0
    for n, s in sorted((n, s) for s, n in enumerate(lengths) if n):
        code <<= n - prev
        prev = n
        codes[s] = (code, n)
        code += 1
    return codes


def compress(data: bytes, max_len: int = 1000) -> bytes:
    tokens = _tokens(data, max_len)
    out = bytearray()
    t = 0
    produced = 0
    while produced < len(data):
        block_end = produced + BLOCK
        start = t
        while t < len(tokens) and produced < block_end:
            a, off = tokens[t]
            produced += 1 if off == 0 else a
            t += 1
        block = tokens[start:t]
        freq: dict[int, int] = {}
        for tok in block:
            s = _symbol(tok)
            freq[s] = freq.get(s, 0) + 1
        lengths = _lengths(freq)
        codes = _codes(lengths)
        out += bytes(lengths[2 * i] | (lengths[2 * i + 1] << 4) for i in range(256))
        _encode_block(out, block, codes)
    return bytes(out)


def _encode_block(out: bytearray, block: list[tuple[int, int]], codes: dict) -> None:
    acc, nbits = 0, 0
    words = [len(out), len(out) + 2]  # the decoder reads two words up front
    out += bytes(4)

    def push(value: int, n: int) -> None:
        nonlocal acc, nbits
        acc = (acc << n) | value
        nbits += n
        while 16 * (len(words) - 1) < nbits:  # decoder refills one 16-bit word here
            words.append(len(out))
            out.extend(b"\0\0")

    for a, off in block:
        code, n = codes[_symbol((a, off))]
        push(code, n)
        if off:
            extra = a - 3
            if extra >= 15:  # extra length bytes sit where the decoder's cursor is now
                if extra - 15 < 255:
                    out.append(extra - 15)
                else:
                    out.append(255)
                    out += extra.to_bytes(2, "little")
            obits = off.bit_length() - 1
            push(off - (1 << obits), obits)
    total = 16 * len(words)
    acc <<= total - nbits
    for k, pos in enumerate(words):
        w = (acc >> (total - 16 * (k + 1))) & 0xFFFF
        out[pos : pos + 2] = w.to_bytes(2, "little")
