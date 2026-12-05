"""Writes small PE32+ files for the harmless simulation (M6). They are never run: the scoring only
reads their headers. No imports, no code that does anything.

usage: python make-pe.py packed <out.exe>     section named UPX0 full of random bytes (PE_PACKED)
       python make-pe.py future <out.exe>     compile time in 2035, after any signature or file time (PE_TIMESTAMP_ANOMALY)
"""
import os
import struct
import sys
import datetime

FILE_ALIGN, SECTION_ALIGN, HEADERS, PE_AT = 0x200, 0x1000, 0x400, 0x80
CODE = 0x60000020


def build(sections, timestamp):
    raw, at = [], HEADERS
    for _, data, _ in sections:
        raw.append(at)
        at += (max(len(data), 1) + FILE_ALIGN - 1) // FILE_ALIGN * FILE_ALIGN
    out = bytearray(at)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, PE_AT)
    out[PE_AT:PE_AT + 4] = b"PE\0\0"
    coff = PE_AT + 4
    struct.pack_into("<HHIIIHH", out, coff, 0x8664, len(sections), timestamp, 0, 0, 240, 0x0022)
    opt = coff + 20
    struct.pack_into("<H", out, opt, 0x20B)
    struct.pack_into("<I", out, opt + 16, SECTION_ALIGN)            # entry point in the first section
    struct.pack_into("<Q", out, opt + 24, 0x140000000)
    struct.pack_into("<II", out, opt + 32, SECTION_ALIGN, FILE_ALIGN)
    struct.pack_into("<HH", out, opt + 40, 6, 0)                     # OS version
    struct.pack_into("<HH", out, opt + 48, 6, 0)                     # subsystem version
    struct.pack_into("<I", out, opt + 56, SECTION_ALIGN * (len(sections) + 1))
    struct.pack_into("<I", out, opt + 60, HEADERS)
    struct.pack_into("<H", out, opt + 68, 3)                         # console
    struct.pack_into("<I", out, opt + 108, 16)
    sec = opt + 240
    for i, (name, data, flags) in enumerate(sections):
        o = sec + i * 40
        out[o:o + 8] = name.encode("ascii").ljust(8, b"\0")
        size = (max(len(data), 1) + FILE_ALIGN - 1) // FILE_ALIGN * FILE_ALIGN
        struct.pack_into("<IIII", out, o + 8, len(data), SECTION_ALIGN * (i + 1), size, raw[i])
        struct.pack_into("<I", out, o + 36, flags)
        out[raw[i]:raw[i] + len(data)] = data
    return bytes(out)


def main():
    kind, path = sys.argv[1], sys.argv[2]
    if kind == "packed":
        data = build([("UPX0", os.urandom(8192), 0xE0000080), ("UPX1", os.urandom(4096), 0xE0000040)], 0x5F000000)
    elif kind == "future":
        ts = int(datetime.datetime(2035, 1, 1, tzinfo=datetime.timezone.utc).timestamp())
        data = build([(".text", b"\xC3" + b"\0" * 511, CODE)], ts)
    else:
        raise SystemExit(__doc__)
    with open(path, "wb") as f:
        f.write(data)
    print(f"{kind}: {path} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
