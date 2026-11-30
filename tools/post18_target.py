from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_16
import hashlib
b=Path("669F1P63_MAINMODULE_WOLFDALE_D_DO_NOT_FLASH(1).BIN").read_bytes()
md=Cs(CS_ARCH_X86,CS_MODE_16); md.detail=True; md.skipdata=True
ins=list(md.disasm(b,0)); idx={x.address:n for n,x in enumerate(ins)}
def fmt(x): return f"{x.address:05X}: {x.bytes.hex(' '):30s} {x.mnemonic:8s} {x.op_str}"
def win(a,pre=8,post=40):
 n=idx.get(a)
 if n is None:
  print(f"target {a:04X} not decoded as instruction start")
  return
 for x in ins[max(0,n-pre):n+post+1]: print(fmt(x))
print("SHA256",hashlib.sha256(b).hexdigest())
print("TABLE: 16-bit offsets at 6D2B, loop starts CL=1, increments after far-call")
for n in range(1,33):
 o=0x6D2B+2*(n-1); t=int.from_bytes(b[o:o+2],"little")
 print(f"idx={n:02d}/0x{n:02X} table={o:04X} target=F000:{t:04X}")
 if n==0x18:
  print("=== POST 18 routine ===")
  win(t,12,48)
print("=== CPU/vendor region ===")
win(0x7E00,4,90)
print("=== classifier sites ===")
for a in (0x47BD,0x48BC,0x49D1,0x7FAA,0x8157):
 print(f"--- {a:05X} ---"); win(a,8,24)
print("=== CPUID site addresses ===")
for x in ins:
 if x.mnemonic=="cpuid": print(hex(x.address))
