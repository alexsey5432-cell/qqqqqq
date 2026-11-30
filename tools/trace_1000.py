#!/usr/bin/env python3
"""Locate candidate payload for BIOS far calls 1000:4ED5 / 1000:4EF2.

This is static triage only. A matching module offset is not proof of its runtime
segment mapping; correlate the loader/relocation path before assigning identity.
"""
from pathlib import Path
import hashlib, zipfile
from capstone import Cs, CS_ARCH_X86, CS_MODE_16

IMAGE = Path("669F1P63_WOLFDALE_D.BIN")
PATCHER = Path("Foxconn_945G7MD_BuildD_Patcher_RU(1).zip")
TARGETS = (0x4ED5, 0x4EF2)
WINDOW = 0x60

image = IMAGE.read_bytes()
print("IMAGE", IMAGE, "SIZE", len(image), "SHA256", hashlib.sha256(image).hexdigest())
with zipfile.ZipFile(PATCHER) as z:
    lhname = next(n for n in z.namelist() if n.endswith("lh5.py"))
    ns = {"__name__": "lh5_scan"}
    exec(compile(z.read(lhname).decode("utf-8"), lhname, "exec"), ns)
    parse, decode, crc16 = ns["parse"], ns["lh5"], ns["crc16"]

entries, end = parse(image)
print("LHA_COUNT", len(entries), "CHAIN_END", hex(end))
md = Cs(CS_ARCH_X86, CS_MODE_16)
md.skipdata = True

modules = []
for i, e in enumerate(entries):
    raw = image[e["dstart"]:e["dstart"] + e["psz"]]
    data = raw if e["meth"] == b"-lh0-" else decode(raw, e["osz"])
    ok = crc16(data) == e["crc"]
    modules.append((e, data))
    print(f"MODULE {i:02d}: {e['name']} method={e['meth'].decode(errors='replace')} "
          f"rom_off={e['off']:#x} packed={e['psz']:#x} unpacked={len(data):#x} "
          f"crc={'OK' if ok else 'BAD'} sha256={hashlib.sha256(data).hexdigest()}")

print("\n=== Candidate code windows in modules ===")
for i, (e, data) in enumerate(modules):
    if len(data) <= 0x4EF2:
        continue
    print(f"\n--- MODULE {i:02d} {e['name']} len={len(data):#x} ---")
    ranges = [(0x4DC0, 0x4E60), (0x4E80, 0x4F50), (0x4F40, 0x4FA0), (0x4FA0, 0x50A0)]
    for lo, hi in ranges:
        if len(data) <= lo:
            continue
        hi = min(len(data), hi)
        print(f"WINDOW {lo:05X}..{hi:05X}")
        for off in range(lo, hi, 16):
            print(f"{off:05X}: {data[off:off+16].hex(' ')}")
        print("DISASSEMBLY (linear 16-bit, candidate only):")
        for ins in md.disasm(data[lo:hi], lo):
            print(f"  {ins.address:05X}: {ins.bytes.hex(' '):30s} {ins.mnemonic:8s} {ins.op_str}")

print("\n=== Far-call / far-jump references to 1000:4ED5 and 1000:4EF2 ===")
for e, data in modules:
    for target in TARGETS:
        for op, opcode in (("LCALL", 0x9A), ("LJMP", 0xEA)):
            needle = bytes((opcode, target & 0xFF, target >> 8, 0x00, 0x10))
            hits, pos = [], 0
            while True:
                pos = data.find(needle, pos)
                if pos < 0:
                    break
                hits.append(pos)
                pos += 1
            if hits:
                print(e["name"], op, f"1000:{target:04X}", [hex(x) for x in hits])

print("\n=== Candidate offsets containing direct data/code markers ===")
for e, data in modules:
    for target in TARGETS:
        lo, hi = max(0, target - 0x10), min(len(data), target + 0x20)
        if hi > target:
            window = data[lo:hi]
            if any(window):
                print(e["name"], f"offset {target:04X}", window.hex(" "))
