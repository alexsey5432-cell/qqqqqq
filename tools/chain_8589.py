from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_16
import hashlib
b=Path("669F1P63_MAINMODULE_WOLFDALE_D_DO_NOT_FLASH(1).BIN").read_bytes()
md=Cs(CS_ARCH_X86,CS_MODE_16); md.detail=True; md.skipdata=True
def dump(a,n):
 print(f"\n--- {a:04X}..{a+n:04X} ---")
 for x in md.disasm(b[a:a+n],a): print(f"{x.address:05X}: {x.bytes.hex(' '):30s} {x.mnemonic:8s} {x.op_str}")
def relrefs(t):
 z=[]
 for i in range(len(b)-2):
  if b[i] not in (0xE8,0xE9): continue
  r=int.from_bytes(b[i+1:i+3],"little",signed=True)
  if ((i+3+r)&0xffff)==t:z.append(i)
 return z
print("SHA256",hashlib.sha256(b).hexdigest())
for a,n in ((0x8187,0x170),(0x81A0,0x180),(0x8230,0x110),(0x25F0,0x180),(0x2630,0x100),(0x8331,0xB0),(0x8580,0x90),(0xB200,0x240),(0xB480,0x220)):
 dump(a,n)
for t in (0x8187,0x81A0,0x81B0,0x81D0,0x81DC,0x8331,0x8392,0x8589,0x859E,0x266D,0xB200,0xB2B0,0xB2CC,0xB480,0xB4FD,0xB55A,0xB55B):
 print("REFS",hex(t),[hex(x) for x in relrefs(t)])
