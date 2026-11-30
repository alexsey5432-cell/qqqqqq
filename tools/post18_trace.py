#!/usr/bin/env python3
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_16
from capstone.x86_const import X86_OP_IMM, X86_OP_REG

p=Path("669F1P63_MAINMODULE_WOLFDALE_D_DO_NOT_FLASH(1).BIN")
b=p.read_bytes()
md=Cs(CS_ARCH_X86, CS_MODE_16); md.detail=True; md.skipdata=True
ins=list(md.disasm(b,0))
real=[i for i in ins if i.mnemonic != ".byte"]
idx={i.address:n for n,i in enumerate(ins)}

def fmt(i):
    return f"{i.address:05X}: {i.bytes.hex(' '):30s} {i.mnemonic:8s} {i.op_str}"
def window(addr,before=8,after=14):
    n=idx.get(addr)
    if n is None:
        # closest previous instruction; report if addr in middle of an instruction
        prev=[j for j,x in enumerate(ins) if x.address < addr]
        if not prev: return [f"{addr:05X}: no preceding decoded instruction"]
        n=prev[-1]
        return [f"NOTE: target {addr:05X} is not a decoded instruction start; previous instruction ends at {ins[n].address+ins[n].size:05X}"]+[fmt(x) for x in ins[max(0,n-before):n+after+1]]
    return [fmt(x) for x in ins[max(0,n-before):n+after+1]]

def immop(i):
    if i.mnemonic in ("call","jmp") and i.operands and i.operands[0].type==X86_OP_IMM:
        return i.operands[0].imm & 0xFFFFFFFF
    return None

print("MODULE_SIZE",len(b),"INSTRUCTIONS",len(ins),"SHA256",__import__("hashlib").sha256(b).hexdigest())
print("\n=== DISASSEMBLY 0x6CC0..0x6D60 (linear from module start) ===")
for i in ins:
    if 0x6CC0 <= i.address < 0x6D60: print(fmt(i))

outs=[i for i in real if i.mnemonic=="out" and ("0x80" in i.op_str or i.op_str.strip().endswith(", 0x80"))]
print("\n=== OUT INSTRUCTIONS REFERENCING PORT 80h ===",len(outs))
for o in outs:
    print("\n-- OUT @",hex(o.address),"--")
    for s in window(o.address,10,8): print(s)

targets={o.address for o in outs}
print("\n=== DIRECT CALL/JMP REFERENCES TO OUT80 INSTRUCTION STARTS ===")
for i in real:
    t=immop(i)
    if t in targets:
        print(fmt(i),"->",hex(t))

print("\n=== DIRECT CALL/JMP REFERENCES TO RANGE 0x6CC0..0x6D60 ===")
for i in real:
    t=immop(i)
    if t is not None and 0x6CC0 <= t < 0x6D60:
        print(fmt(i),"->",hex(t),"target-start",t in idx)

print("\n=== CPUID INSTRUCTIONS (context) ===")
cpus=[i for i in real if i.mnemonic=="cpuid"]
print("CPUID_COUNT",len(cpus))
for o in cpus:
    n=idx[o.address]
    prev=ins[max(0,n-5):n]
    post=ins[n+1:n+8]
    print("\n-- CPUID @",hex(o.address),"--")
    for x in prev+ [o]+post: print(fmt(x))

print("\n=== RDMSR/WRMSR E2/A0 CANDIDATES ===")
msr=[i for i in real if i.mnemonic in ("rdmsr","wrmsr")]
for o in msr:
    n=idx[o.address]
    prev=ins[max(0,n-8):n]
    ecxloads=[x for x in prev if x.mnemonic in ("mov","movabs") and x.operands and x.operands[0].type==X86_OP_REG and x.reg_name(x.operands[0].reg) in ("ecx","cx")]
    if any("0xe2" in x.op_str or "0x1a0" in x.op_str for x in ecxloads):
        print("\n--",o.mnemonic.upper(),"@",hex(o.address),"--")
        for x in prev+[o]+ins[n+1:n+4]: print(fmt(x))
print("MSR_INSTRUCTIONS_TOTAL",len(msr))

print("\n=== ALL LOADED ECX IMMEDIATES E2 / 1A0 WITH FOLLOWING 12 INSTRUCTIONS ===")
for n,i in enumerate(ins):
    if i.mnemonic=="mov" and len(i.operands)>=2 and i.operands[0].type==X86_OP_REG and i.reg_name(i.operands[0].reg)=="ecx" and i.operands[1].type==X86_OP_IMM and (i.operands[1].imm & 0xffffffff) in (0xe2,0x1a0):
        print("\n-- ECX load @",hex(i.address),"value",hex(i.operands[1].imm & 0xffffffff),"--")
        for x in ins[n:n+12]: print(fmt(x))

print("\n=== STRING HITS ===")
for term in (b"GenuineIntel",b"Intel",b"SMI",b"Pentium",b"CPU",b"Processor"):
    hits=[]; pos=0
    while True:
        j=b.find(term,pos)
        if j<0: break
        hits.append(j);pos=j+1
    print(term.decode(),[hex(x) for x in hits[:50]],"count",len(hits))
