#!/usr/bin/env python3
"""Decode Icom ID-52 (and similar handheld) firmware .dat containers.

Container (verified on 52E127.dat):
  magic BE 0x33886677, ASCII version banner, BE32 (stored, flash_size) x4,
  then for each section: payload || MD5(payload), then 2-byte footer.

Codec (per MD5 domain):
  1. Autokey: counter starts at 0x43 each domain; plain = stored ^ ((prev+ctr)&0xff)
     IV chosen so first plaintext byte is 0xFF (LZSS flag):
       prev0 = ((stored[0] ^ 0xFF) - 0x43) & 0xff
  2. Okumura LZSS: 4096-byte ring, cursor 0xFEE, LSB-first flags,
     match len=(hi&15)+3, index=lo|((hi&0xF0)<<4).

Usage:
  python3 decode_id52_dat.py 52E127.dat -o extracted/
"""
from __future__ import annotations
import argparse, hashlib, struct, sys
from pathlib import Path

MAGIC = bytes.fromhex("33886677")
C0 = 0x43
HDR = 0x5C


def autokey_decode(stored: bytes, prev: int, c0: int = C0) -> bytes:
    out = bytearray(len(stored))
    prev &= 0xFF
    c = c0 & 0xFF
    for i, s in enumerate(stored):
        p = s ^ ((prev + c) & 0xFF)
        out[i] = p
        prev = p
        c = (c + 1) & 0xFF
    return bytes(out)


def lzss_decompress(data: bytes, out_len: int, n: int = 0x1000, init_pos: int = 0xFEE) -> tuple[bytes, int, bool]:
    dst = bytearray()
    ring = bytearray(n)
    r = init_pos
    i = 0
    while len(dst) < out_len and i < len(data):
        flags = data[i]
        i += 1
        for bit in range(8):
            if len(dst) >= out_len:
                break
            if flags & (1 << bit):
                if i >= len(data):
                    return bytes(dst), i, False
                b = data[i]
                i += 1
                dst.append(b)
                ring[r] = b
                r = (r + 1) % n
            else:
                if i + 1 >= len(data):
                    return bytes(dst), i, False
                lo, hi = data[i], data[i + 1]
                i += 2
                idx = lo | ((hi & 0xF0) << 4)
                ln = (hi & 0xF) + 3
                for j in range(ln):
                    if len(dst) >= out_len:
                        break
                    v = ring[(idx + j) % n]
                    dst.append(v)
                    ring[r] = v
                    r = (r + 1) % n
    return bytes(dst), i, len(dst) == out_len


def parse_header(blob: bytes) -> list[tuple[str, int, int]]:
    if blob[:4] != MAGIC:
        raise ValueError(f"bad magic {blob[:4].hex()} (expected {MAGIC.hex()})")
    # BE pairs at 0x3C: (stored_size, flash_or_flag) x4
    names = ["main", "sub", "dsp", "res"]
    entries = []
    for n, i in enumerate(range(0x3C, 0x5C, 8)):
        stored, flash = struct.unpack_from(">II", blob, i)
        entries.append((names[n], stored, flash))
    return entries


def decode(path: Path, outdir: Path) -> dict:
    blob = path.read_bytes()
    entries = parse_header(blob)
    banner = blob[4:0x3C]
    outdir.mkdir(parents=True, exist_ok=True)
    report = {"banner": banner.decode("ascii", "replace"), "sections": []}

    off = HDR
    # For res, flash field is 1 (flag); decoded size is 16 MiB (observed)
    default_out = {"main": None, "sub": None, "dsp": None, "res": 0x1000000}

    for name, stored_sz, flash in entries:
        payload = blob[off : off + stored_sz]
        digest = blob[off + stored_sz : off + stored_sz + 16]
        if hashlib.md5(payload).digest() != digest:
            raise ValueError(f"MD5 mismatch for {name}")
        prev = ((payload[0] ^ 0xFF) - C0) & 0xFF
        plain = autokey_decode(payload, prev)
        if plain[0] != 0xFF:
            raise ValueError(f"{name}: expected LZSS flag 0xFF after autokey")

        out_len = flash if flash > 1 else default_out[name]
        if out_len is None:
            out_len = flash
        dec, cons, ok = lzss_decompress(plain, out_len)
        out_path = outdir / f"{name}.bin"
        out_path.write_bytes(dec)
        stream_path = outdir / f"{name}_lzss_stream.bin"
        stream_path.write_bytes(plain)
        report["sections"].append(
            {
                "name": name,
                "file_offset": off,
                "stored": stored_sz,
                "flash_field": flash,
                "decoded": len(dec),
                "consumed": cons,
                "ok": ok,
                "prev0": prev,
                "path": str(out_path),
            }
        )
        off += stored_sz + 16

    footer = blob[off : off + 2]
    report["footer"] = footer.hex()
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("dat", type=Path)
    ap.add_argument("-o", "--outdir", type=Path, default=Path("extracted"))
    args = ap.parse_args()
    rep = decode(args.dat, args.outdir)
    print("banner:", rep["banner"])
    print("footer:", rep["footer"])
    for s in rep["sections"]:
        print(
            f"{s['name']:4s} off=0x{s['file_offset']:06x} stored=0x{s['stored']:x} "
            f"-> decoded={s['decoded']} cons={s['consumed']}/{s['stored']} ok={s['ok']} "
            f"-> {s['path']}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
