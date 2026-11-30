from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_16
import hashlib
b=Path("669F1P63_MAINMODULE_WOLFDALE_D_DO_NOT_FLASH(1).BIN").read_bytes()
md=Cs(CS_ARCH_X86,CS_MODE_16); md.detail=True; md.skipdata=True
ins=list(md.disasm(b,0))
def fmt(x): return f"{x.address:05X}: {x.bytes.hex(' '):30s} {x.mnemonic:8s} {x.op_str}"
def target(x):
 if x.mnemonic in ("call","jmp") and x.operands and x.operands[0].type==2:
  return x.operands[0].imm & 0xffff
 return None
def refs(t):
 return [x for x in ins if target(x)==t]
def dump(start,end):
 for x in md.disasm(b[start:end],start): print(fmt(x))
print("SHA256",hashlib.sha256(b).hexdigest())
print("=== DIRECT REFERENCES ===")
for t in (0x8589,0x8392,0x8155,0x8157,0x8587):
 print(f"TARGET {t:04X}")
 for x in refs(t): print(fmt(x))
print("\n=== DISASSEMBLY AROUND 0x82F0..0x83F0 ===")
dump(0x82F0,0x83F0)
print("\n=== RAW DATA REFERENCES TO 0x8392 ===")
for i in range(len(b)-1):
 if b[i]==0x92 and b[i+1]==0x83: print(f"WORD 8392 @ {i:05X}")
print("\n=== RAW FAR POINTER REFERENCES F000:8392 ===")
for i in range(len(b)-3):
 if b[i:i+4]==bytes.fromhex("92 83 00 f0"): print(f"FAR PTR @ {i:05X}")
print("\n=== RAW DATA REFERENCES TO 0x8589 ===")
for i in range(len(b)-1):
 if b[i]==0x89 and b[i+1]==0x85: print(f"WORD 8589 @ {i:05X}")
print("\n=== NEAR CALLS TO FUNCTIONS IN 0x8300..0x8400 ===")
for x in ins:
 t=target(x)
 if t is not None and 0x8300<=t<0x8400: print(fmt(x),"->",hex(t))
print("\n=== TABLE POINTERS AT 0x45AA, 0x7E00..0x7F80, 0xCE00..0xCE80 ===")
for start,end in ((0x45AA,0x4630),(0x7E00,0x7F80),(0xCE00,0xCE80)):
 print(f"REGION {start:04X}-{end:04X}")
 for i in range(start,end-1,2):
  v=int.from_bytes(b[i:i+2],"little")
  if 0x8000<=v<=0x8fff: print(f" {i:04X}: {v:04X}")
