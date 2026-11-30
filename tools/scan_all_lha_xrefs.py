import zipfile, hashlib, re
from pathlib import Path
image=Path("669F1P63_WOLFDALE_D.BIN").read_bytes()
zpath="Foxconn_945G7MD_BuildD_Patcher_RU(1).zip"
with zipfile.ZipFile(zpath) as z:
    lhname=next(n for n in z.namelist() if n.endswith("lh5.py"))
    ns={"__name__":"lh5_scan"}
    exec(compile(z.read(lhname).decode("utf-8"),lhname,"exec"),ns)
parse,decode,crc16=ns["parse"],ns["lh5"],ns["crc16"]
entries,end=parse(image)
print("BIOS_SHA256",hashlib.sha256(image).hexdigest(),"SIZE",len(image),"LHA_ENTRIES",len(entries),"CHAIN_END",hex(end))
targets=[0x2388,0x4530,0x45BA,0x81D2,0x8155,0x8331,0x8392,0x8589,0xB20F,0xB213,0xB22B,0xB235,0xB2B0,0xB4FD]
segments=[0xE000,0xF000,0x1000]
def all_hits(data,pat):
    out=[];p=0
    while True:
        i=data.find(pat,p)
        if i<0:break
        out.append(i);p=i+1
    return out
modules=[]
for idx,e in enumerate(entries):
    raw=image[e["dstart"]:e["dstart"]+e["psz"]]
    data=raw if e["meth"]==b"-lh0-" else decode(raw,e["osz"])
    ok=crc16(data)==e["crc"]
    modules.append((e,data))
    print(f"MODULE {idx:02d} {e['name']} {e['meth'].decode()} fileoff={e['off']:#x} size={len(data)} CRC={'OK' if ok else 'BAD'}")
print("\n=== FAR CALL/JMP REFERENCES TO E000/F000 TARGETS ===")
for e,data in modules:
    out=[]
    for t in targets:
      for seg in segments:
        pat=bytes([0x9a,t&255,(t>>8)&255,seg&255,(seg>>8)&255])
        patj=bytes([0xea,t&255,(t>>8)&255,seg&255,(seg>>8)&255])
        a=all_hits(data,pat);b=all_hits(data,patj)
        if a:out.append((t,seg,"LCALL",a))
        if b:out.append((t,seg,"LJMP",b))
    if out:
      print(e["name"])
      for t,seg,op,locs in out:print(f"  {op} {seg:04X}:{t:04X} @ {[hex(x) for x in locs[:30]]}")
print("\n=== RAW NEAR WORD REFERENCES TO TARGET OFFSETS ===")
for e,data in modules:
    found=[]
    for t in targets:
      pat=t.to_bytes(2,"little")
      h=all_hits(data,pat)
      if h:found.append((t,h))
    if found:
      print(e["name"])
      for t,h in found:print(f"  WORD {t:04X} @ {[hex(x) for x in h[:50]]}")
print("\n=== EXACT AP TRAMPOLINE COPY SIGNATURE ===")
sig=bytes.fromhex("66 be 00 00 0e 00 be fd b4 b9 d4 01")
for e,data in modules:
    h=all_hits(data,sig)
    if h: print(e["name"],[hex(x) for x in h])
print("\n=== APIC SIPI COMMAND SIGNATURE ===")
sig=bytes.fromhex("66 0d 50 c6 0c 00")
for e,data in modules:
    h=all_hits(data,sig)
    if h: print(e["name"],[hex(x) for x in h])
print("\n=== CPU STARTUP ENTRYPOINT PATTERNS ===")
for e,data in modules:
    # Far return to E000:81D2 and far call to F000:20E0 occur in AP template.
    for patname,pat in (("LCALL_E000_81D2",bytes.fromhex("9a d2 81 00 e0")),("LCALL_F000_20E0",bytes.fromhex("9a e0 20 00 f0")),("COPY_B4FD",bytes.fromhex("be fd b4"))):
       h=all_hits(data,pat)
       if h:print(e["name"],patname,[hex(x) for x in h[:20]])
