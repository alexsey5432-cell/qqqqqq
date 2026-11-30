from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_16
import hashlib
main=Path("669F1P63_MAINMODULE_WOLFDALE_D_DO_NOT_FLASH(1).BIN").read_bytes()
full=Path("669F1P63_WOLFDALE_D.BIN").read_bytes()
md=Cs(CS_ARCH_X86,CS_MODE_16); md.detail=True; md.skipdata=True
def dis(data,base=0,count=None):
 xs=list(md.disasm(data,base))
 for i,x in enumerate(xs[:count]): print(f"{x.address:05X}: {x.bytes.hex(' '):30s} {x.mnemonic:8s} {x.op_str}")
 return xs
print("MAIN_SIZE",len(main),"MAIN_SHA256",hashlib.sha256(main).hexdigest())
print("FULL_SIZE",len(full),"FULL_SHA256",hashlib.sha256(full).hexdigest())
print("\n=== POST DISPATCHER AND CALLBACK 24 ===")
dis(main[0x6CF0:0x6D80],0x6CF0)
print("\n=== VENDOR DETECTION ENTRY AND INTEL HANDLER ===")
dis(main[0x4520:0x4660],0x4520)
print("\n=== CLASSIFIER FUNCTION AND CALLS ===")
dis(main[0x8100:0x8190],0x8100)
for a in (0x47A0,0x47B0,0x48A0,0x49B0,0x7F90,0x8140):
 print(f"\n--- CALLSITE REGION {a:04X} ---");dis(main[a:a+0x90],a)
print("\n=== FULL ROM TARGET F000:EC30 ===")
# 512-KiB image is mapped to physical 0x80000..0xFFFFF.
# F000:EC30 -> linear 0xFEC30 -> file offset 0x7EC30.
off=0x7EC30
print("TARGET_FILE_OFFSET",hex(off),"TARGET_LEN",len(full)-off)
target=full[off:off+0x1800]
xs=dis(target,0xEC30)
print("\n=== FAR CALL/JMP/RET/OUT/CPUID/MSR IN TARGET ===")
for x in xs:
 if x.mnemonic in ("call","lcall","jmp","ljmp","ret","retf","iret","out","cpuid","rdmsr","wrmsr"):
  print(f"{x.address:05X}: {x.bytes.hex(' '):30s} {x.mnemonic:8s} {x.op_str}")
print("\n=== FIND DIRECT RETURNS TO EC31 OR ROM DISPATCHER ===")
for x in xs:
 if x.mnemonic in ("ret","retf","iret","jmp","ljmp","call","lcall"):
  print(f"{x.address:05X}: {x.bytes.hex(' '):30s} {x.mnemonic:8s} {x.op_str}")
