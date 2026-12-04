"""LZXPRESS Huffman decompressor ([MS-XCA] section 2.2), written from the spec."""

from __future__ import annotations

from .errors import ParseError

BLOCK = 65536
MAX_OUTPUT = 64 * 1024 * 1024


def _decoding_table(table: bytes) -> tuple[list[int], list[int]]:
    lengths = [0] * 512
    for i, b in enumerate(table):
        lengths[2 * i] = b & 0x0F
        lengths[2 * i + 1] = b >> 4
    decode = [-1] * (1 << 15)
    code = 0
    prev_len = 0
    for length, sym in sorted((n, s) for s, n in enumerate(lengths) if n):
        code <<= length - prev_len
        prev_len = length
        start = code << (15 - length)
        end = (code + 1) << (15 - length)
        if end > len(decode):
            raise ParseError("xpress: Huffman code lengths are over-subscribed")
        decode[start:end] = [sym] * (end - start)
        code += 1
    if prev_len == 0:
        raise ParseError("xpress: empty Huffman table")
    return decode, lengths


def decompress(src: bytes, out_size: int) -> bytes:
    if out_size < 0 or out_size > MAX_OUTPUT:
        raise ParseError(f"xpress: refusing output size {out_size}")
    out = bytearray()
    pos = 0
    n = len(src)

    def word(p: int) -> int:
        if p + 2 <= n:
            return src[p] | (src[p + 1] << 8)
        if p >= n + 4:
            raise ParseError("xpress: compressed stream ended early")
        return 0  # spec readers may run a few bytes past the end; treat as zero padding

    while len(out) < out_size:
        if pos + 256 > n:
            raise ParseError("xpress: truncated Huffman table")
        decode, lengths = _decoding_table(src[pos : pos + 256])
        pos += 256
        bits = (word(pos) << 16) | word(pos + 2)
        pos += 4
        extra = 16
        block_end = min(len(out) + BLOCK, out_size)
        while len(out) < block_end:
            sym = decode[bits >> 17]
            if sym < 0:
                raise ParseError("xpress: bit pattern not in Huffman table")
            length = lengths[sym]
            bits = (bits << length) & 0xFFFFFFFF
            extra -= length
            if extra < 0:
                bits |= word(pos) << -extra
                extra += 16
                pos += 2
            if sym < 256:
                out.append(sym)
                continue
            sym -= 256
            mlen, obits = sym & 15, sym >> 4
            if mlen == 15:
                if pos >= n:
                    raise ParseError("xpress: truncated match length")
                mlen = src[pos]
                pos += 1
                if mlen == 255:
                    if pos + 2 > n:
                        raise ParseError("xpress: truncated match length")
                    mlen = src[pos] | (src[pos + 1] << 8)
                    pos += 2
                    if mlen < 15:
                        raise ParseError("xpress: invalid long match length")
                    mlen -= 15
                mlen += 15
            mlen += 3
            moff = (bits >> (32 - obits)) + (1 << obits) if obits else 1
            bits = (bits << obits) & 0xFFFFFFFF
            extra -= obits
            if extra < 0:
                bits |= word(pos) << -extra
                extra += 16
                pos += 2
            if moff > len(out):
                raise ParseError("xpress: match offset before start of output")
            if moff >= mlen:
                start = len(out) - moff
                out += out[start : start + mlen]
            else:
                chunk = out[-moff:]
                out += (chunk * (mlen // moff + 1))[:mlen]
    return bytes(out[:out_size])
