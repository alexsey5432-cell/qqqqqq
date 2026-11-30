#!/usr/bin/env python3
"""Build C = Build B (microcodes) + early-boot CPU-detection fix so that Wolfdale (CPUID 06_17)
is treated like Core 2 (06_0F) instead of NetBurst.  Run: python3 build_c.py in.bin out.bin"""
import sys
src,dst=sys.argv[1],sys.argv[2]
d=bytearray(open(src,'rb').read()); assert len(d)==0x80000
CMP_AH6=bytes.fromhex('80fc06')          # cmp ah,6   (family 6 -> Core path)
OLD=bytes.fromhex('3df006')              # cmp ax,0x6f0
# (offset, old, new, comment)
P=[
 (0x66212,OLD,CMP_AH6,'early module C1: CPU class (ebp flags)'),
 (0x6ac66,OLD,CMP_AH6,'early module: APIC/ratio check, avoid rdmsr 0x2C'),
 (0x6ad65,bytes.fromhex('663d200f0000'),bytes.fromhex('3d200f909090'),'early module: cmp eax,0xF20 -> cmp ax,0xF20 (skip like Conroe)'),
 (0x7ccf6,OLD,CMP_AH6,'boot block copy of 0x6ac66'),
 (0x7cdf5,bytes.fromhex('663d200f0000'),bytes.fromhex('3d200f909090'),'boot block copy of 0x6ad65'),
 (0x7dae7,OLD,CMP_AH6,'boot block: Core2 EIST branch'),
]
for o,old,new,c in P:
    assert d[o:o+len(old)]==old,(hex(o),d[o:o+len(old)].hex())
    d[o:o+len(old)]=new
    print('patched',hex(o),c)
# module 0x66000 internal checksum: sum of first 0x5D55 bytes == byte at 0x66000+0x5D55
M=0x66000; n=0x5d55
d[M+n]=sum(d[M:M+n])&0xff
# AWDFLASH image checksum
d[0x6bffe]=sum(d[:0x6bffe])&0xff
print('module chk',hex(d[M+n]),'file chk',hex(d[0x6bffe]))
open(dst,'wb').write(d)
