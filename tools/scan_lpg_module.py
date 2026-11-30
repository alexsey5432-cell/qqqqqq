import zipfile, hashlib
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_16
img=Path("669F1P63_WOLFDALE_D.BIN").read_bytes()
with zipfile.ZipFile("Foxconn_945G7MD_BuildD_Patcher_RU(1).zip") as z:
 n=next(n for n in z.namelist() if n.endswith("lh5.py"))
 ns={"__name__":"lh5_scan"};exec(compile(z.read(n).decode(),n,"exec"),ns)
ents,_=ns["parse"](img)
e=next(x for x in ents if x["name"]=="lpg_1374.dat")
raw=img[e["dstart"]:e["dstart"]+e["psz"]]
b=raw if e["meth"]==b"-lh0-" else ns["lh5"](raw,e["osz"])
print("MODULE",e["name"],"SIZE",len(b),"CRC_OK",ns["crc16"](b)==e["crc"],"SHA256",hashlib.sha256(b).hexdigest())
print("FIRST_256",b[:256].hex(" "))
print("LAST_128",b[-128:].hex(" "))
for t in (0x8155,0x8589,0x8392,0xB213,0xB4FD):
 pat=t.to_bytes(2,"little");hits=[];p=0
 while True:
  i=b.find(pat,p)
  if i<0:break
  hits.append(i);p=i+1
 print(f"\nTARGET_WORD_{t:04X}",[hex(x) for x in hits])
 for off in hits[:30]:
  lo=max(0,off-20);hi=min(len(b),off+24)
  print(f"OFFSET {off:05X} HEX {b[lo:hi].hex(' ')}")
  md=Cs(CS_ARCH_X86,CS_MODE_16);md.skipdata=True
  for x in md.disasm(b[lo:hi],lo):
   print(f" {x.address:05X}: {x.bytes.hex(' '):30s} {x.mnemonic:8s} {x.op_str}")
print("\nASCII_STRINGS")
for i in range(len(b)):
 if 32<=b[i]<127 and (i==0 or not 32<=b[i-1]<127):
  j=i
  while j<len(b) and 32<=b[j]<127:j+=1
  if j-i>=5:print(hex(i),b[i:j].decode("ascii","replace"))
