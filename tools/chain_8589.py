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
for a,n in ((0x8187,0x170),(0x81A0,0x180),(0x8230,0x110),(0x25F0,0x180),(0x2630,0x100),(0x8331,0xB0),(0x8580,0x90),(0xB100,0x120),(0xB200,0x300),(0xB330,0x1C0),(0xB480,0x220)):
 dump(a,n)
for t in (0x8187,0x81A0,0x81B0,0x81D0,0x81DC,0x8331,0x8392,0x8589,0x859E,0x266D,0xB200,0xB20F,0xB213,0xB2B0,0xB2CC,0xB330,0xB348,0xB396,0xB40F,0xB480,0xB4FD,0xB4FE,0xB55A,0xB55F,0xB5C0,0xB633,0xB6AB,0xB6D1):
 print("REFS",hex(t),[hex(x) for x in relrefs(t)])

print("\\n=== ALL DIRECT CONTROL-FLOW TARGETS IN B100..B2FF ===")
for x in ins:
 t=target(x)
 if t is not None and 0xB100 <= t < 0xB300: print(fmt(x),"->",hex(t))
print("\\n=== FAR CALL/JMP REFERENCES INTO B100..B2FF, SEG E000 ===")
for i in range(len(b)-4):
 if b[i] in (0x9A,0xEA):
  off=int.from_bytes(b[i+1:i+3],"little"); seg=int.from_bytes(b[i+3:i+5],"little")
  if seg==0xE000 and 0xB100<=off<0xB300: print(hex(i), "LCALL" if b[i]==0x9A else "LJMP",f"E000:{off:04X}")
