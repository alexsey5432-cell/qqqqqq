from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_16
from capstone.x86_const import X86_OP_IMM
import hashlib
b=Path("669F1P63_MAINMODULE_WOLFDALE_D_DO_NOT_FLASH(1).BIN").read_bytes()
md=Cs(CS_ARCH_X86,CS_MODE_16); md.detail=True; md.skipdata=True
allins=list(md.disasm(b,0))
def fmt(x):return f"{x.address:05X}: {x.bytes.hex(' '):30s} {x.mnemonic:8s} {x.op_str}"
def target(x):
 if x.mnemonic in ("call","jmp") and x.operands and x.operands[0].type==X86_OP_IMM:
  return x.operands[0].imm & 0xffff
 return None
def dump(a,n):
 print(f"\n=== {a:04X}..{a+n:04X} ===")
 for x in md.disasm(b[a:a+n],a):print(fmt(x))
print("SHA256",hashlib.sha256(b).hexdigest())
for a,n in ((0xB1C0,0x100),(0xB200,0x180),(0xB2B0,0x100),(0xB330,0x110),(0xB390,0x90),(0xB440,0x100),(0xB4FD,0x1B0),(0xB5A0,0x120),(0xB6A0,0x160),(0xB760,0x100),(0x4E80,0xA0),(0x81D0,0x80),(0x8320,0x90),(0x8380,0x40),(0x8580,0x70),(0x2660,0x70)):
 dump(a,n)
print("\n=== DIRECT CONTROL-FLOW REFERENCES TO AP STARTUP TARGETS ===")
targets=[0xB20F,0xB213,0xB22B,0xB235,0xB2B0,0xB2C5,0xB2D8,0xB2F8,0xB305,0xB316,0xB338,0xB348,0xB396,0xB410,0xB450,0xB4FD,0xB55A,0xB55F,0xB564,0xB5C0,0xB633,0xB6AB,0xB6D1]
for t in targets:
 hits=[x for x in allins if target(x)==t]
 if hits:
  print(f"TARGET {t:04X}")
  for x in hits:print(fmt(x))
print("\n=== FAR CALL/JMP LITERALS INTO AP PATH ===")
for i in range(len(b)-4):
 if b[i] in (0x9A,0xEA):
  off=int.from_bytes(b[i+1:i+3],"little");seg=int.from_bytes(b[i+3:i+5],"little")
  if seg in (0xE000,0xF000,0x1000) and 0xB000<=off<=0xB700:
   print(f"{i:05X}: {('LCALL' if b[i]==0x9A else 'LJMP')} {seg:04X}:{off:04X}")
print("\n=== 16-BIT RAW POINTER WORDS FOR AP TARGETS IN MAIN MODULE ===")
for t in targets:
 pat=t.to_bytes(2,"little");hits=[];p=0
 while True:
  j=b.find(pat,p)
  if j<0:break
  hits.append(j);p=j+1
 if hits:print(f"{t:04X}: {[hex(x) for x in hits]}")
print("\n=== INDIRECT CALL/JMP INSTRUCTIONS IN AP SETUP AREA ===")
for x in allins:
 if 0xB100<=x.address<0xB700 and x.mnemonic in ("call","lcall","jmp","ljmp"):
  if not x.operands or x.operands[0].type!=X86_OP_IMM:
   print(fmt(x))
