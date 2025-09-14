
#!/usr/bin/env python3
"""
Quick-and-dirty base address guesser for 32‑bit big‑endian MIPS blobs.

Given a decompressed firmware blob, it scans for plausible pointer-to-string
relationships to score base addresses within a range. This is inspired by
mncoppola/rbasefind ideas but is intentionally simple for triage.

Usage:
  python base-address-guesser.py blob.bin --start 0x80000000 --end 0x80200000 --step 0x1000

Notes:
  - Strings are ASCII, min length 8 by default.
  - Pointers are 4‑byte aligned; values in [start, end).
  - This is a heuristic — verify winners in your disassembler.
"""
import argparse, mmap, os, re, struct
from collections import defaultdict

def find_ascii_strings(buf: bytes, min_len=8):
    out = []
    start = None
    for i,b in enumerate(buf + b"\x00"):
        if 32 <= b <= 126:
            if start is None: start = i
        else:
            if start is not None and i-start >= min_len:
                out.append((start, i-start))
            start = None
    return out

def u32be(b): return struct.unpack(">I", b)[0]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--start", type=lambda x:int(x,0), required=True)
    ap.add_argument("--end", type=lambda x:int(x,0), required=True)
    ap.add_argument("--step", type=lambda x:int(x,0), default=0x1000)
    ap.add_argument("--minstr", type=int, default=8)
    args = ap.parse_args()

    size = os.path.getsize(args.file)
    with open(args.file, "rb") as f:
        data = f.read()

    # Pre-index string offsets for fast membership checks
    strings = find_ascii_strings(data, min_len=args.minstr)
    str_offsets = set([off for off,_ in strings])

    scores = defaultdict(int)
    for off in range(0, size-4, 4):
        val = u32be(data[off:off+4])
        if args.start <= val < args.end:
            # Sweep bases and check if (val-base) matches a string
            for base in range(args.start, args.end, args.step):
                ptr = val - base
                if 0 <= ptr < size and ptr in str_offsets:
                    scores[base] += 1

    winners = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)[:20]
    print("Top candidates:")
    for base, sc in winners:
        print(f"  0x{base:08X}  score={sc}")

if __name__ == "__main__":
    main()
